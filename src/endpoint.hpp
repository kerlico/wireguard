#pragma once

#include "ip_stack.hpp"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <netinet/in.h>
#include <optional>
#include <string>
#include <sys/socket.h>

namespace kerlico::wg {

struct SockAddr {
    union {
        sockaddr sa;
        sockaddr_in v4;
        sockaddr_in6 v6;
    };
};

struct ResolvedEndpoint {
    SockAddr addr{};
    socklen_t len{0};
    int family{0};
};

std::string strip_ip_brackets(const std::string& text);
std::optional<stack::IpAddr> parse_local_ip_or_cidr(const std::string& text);
bool parse_ip_endpoint(const std::string& host_or_ip, uint16_t port, ResolvedEndpoint& out);
bool can_route_endpoint(const ResolvedEndpoint& ep) noexcept;

// Readers retry if any field changed while copying the endpoint. Writers
// must serialize publication so an even sequence always means a stable value.
class EndpointSnapshot {
public:
    bool has_endpoint() const noexcept { return valid.load(std::memory_order_acquire); }

    bool load(SockAddr& out, socklen_t& out_len) const noexcept {
        for (;;) {
            const uint64_t s1 = seq.load(std::memory_order_acquire);
            if (s1 & 1u) continue;
            const bool v = valid.load(std::memory_order_relaxed);
            const uint16_t fam = family.load(std::memory_order_relaxed);
            const uint16_t p = port.load(std::memory_order_relaxed);
            const uint32_t sc = scope_id.load(std::memory_order_relaxed);
            const uint64_t hi = addr_hi.load(std::memory_order_relaxed);
            const uint64_t lo = addr_lo.load(std::memory_order_relaxed);
            const uint32_t l = len.load(std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_acquire);
            if (seq.load(std::memory_order_relaxed) != s1) continue;
            if (!v) return false;
            if (fam == AF_INET) {
                std::memset(&out.v4, 0, sizeof(out.v4));
                out.v4.sin_family = AF_INET;
                out.v4.sin_port = p;
                const uint32_t a = static_cast<uint32_t>(lo);
                std::memcpy(&out.v4.sin_addr, &a, 4);
                out_len = l ? l : sizeof(sockaddr_in);
                return true;
            }
            if (fam == AF_INET6) {
                std::memset(&out.v6, 0, sizeof(out.v6));
                out.v6.sin6_family = AF_INET6;
                out.v6.sin6_port = p;
                out.v6.sin6_scope_id = sc;
                std::memcpy(&out.v6.sin6_addr, &hi, 8);
                std::memcpy(reinterpret_cast<uint8_t*>(&out.v6.sin6_addr) + 8, &lo, 8);
                out_len = l ? l : sizeof(sockaddr_in6);
                return true;
            }
            return false;
        }
    }

protected:
    std::atomic<uint64_t> seq{0};  // even = stable, odd = updating
    std::atomic<bool> valid{false};
    std::atomic<uint16_t> family{0};
    std::atomic<uint16_t> port{0};
    std::atomic<uint32_t> scope_id{0};
    std::atomic<uint64_t> addr_hi{0};
    std::atomic<uint64_t> addr_lo{0};
    std::atomic<uint32_t> len{0};

    static bool extract_fields(const sockaddr* sa, socklen_t slen, uint16_t& fam,
                               uint16_t& p, uint32_t& sc, uint64_t& hi,
                               uint64_t& lo, uint32_t& norm_len) noexcept {
        if (sa == nullptr) return false;
        fam = sa->sa_family;
        p = 0;
        sc = 0;
        hi = 0;
        lo = 0;
        norm_len = 0;
        if (fam == AF_INET) {
            if (slen < static_cast<socklen_t>(sizeof(sockaddr_in))) return false;
            const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
            p = sin->sin_port;
            uint32_t a = 0;
            std::memcpy(&a, &sin->sin_addr, 4);
            lo = a;
            norm_len = sizeof(sockaddr_in);
            return true;
        }
        if (fam == AF_INET6) {
            if (slen < static_cast<socklen_t>(sizeof(sockaddr_in6))) return false;
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
            p = sin6->sin6_port;
            sc = sin6->sin6_scope_id;
            std::memcpy(&hi, &sin6->sin6_addr, 8);
            std::memcpy(&lo, reinterpret_cast<const uint8_t*>(&sin6->sin6_addr) + 8, 8);
            norm_len = sizeof(sockaddr_in6);
            return true;
        }
        return false;
    }

    bool matches_relaxed(uint16_t fam, uint16_t p, uint32_t sc, uint64_t hi,
                         uint64_t lo, uint32_t length) const noexcept {
        return valid.load(std::memory_order_relaxed) &&
               family.load(std::memory_order_relaxed) == fam &&
               port.load(std::memory_order_relaxed) == p &&
               scope_id.load(std::memory_order_relaxed) == sc &&
               addr_hi.load(std::memory_order_relaxed) == hi &&
               addr_lo.load(std::memory_order_relaxed) == lo &&
               len.load(std::memory_order_relaxed) == length;
    }

    bool matches_consistent(uint16_t fam, uint16_t p, uint32_t sc, uint64_t hi,
                            uint64_t lo, uint32_t length) const noexcept {
        const uint64_t s1 = seq.load(std::memory_order_acquire);
        if (s1 & 1u) return false;
        const bool eq = matches_relaxed(fam, p, sc, hi, lo, length);
        std::atomic_thread_fence(std::memory_order_acquire);
        return eq && seq.load(std::memory_order_relaxed) == s1;
    }

    void publish(uint16_t fam, uint16_t p, uint32_t sc, uint64_t hi,
                 uint64_t lo, uint32_t length) noexcept {
        seq.fetch_add(1, std::memory_order_acq_rel);
        family.store(fam, std::memory_order_relaxed);
        port.store(p, std::memory_order_relaxed);
        scope_id.store(sc, std::memory_order_relaxed);
        addr_hi.store(hi, std::memory_order_relaxed);
        addr_lo.store(lo, std::memory_order_relaxed);
        len.store(length, std::memory_order_relaxed);
        valid.store(true, std::memory_order_release);
        seq.fetch_add(1, std::memory_order_release);
    }
};

struct AtomicEndpoint : EndpointSnapshot {
    // Single-writer (RX thread), called only after AEAD + replay pass.
    void update_if_changed(const sockaddr_storage& ss, socklen_t slen) noexcept {
        uint16_t fam = 0;
        uint16_t p = 0;
        uint32_t sc = 0;
        uint64_t hi = 0;
        uint64_t lo = 0;
        uint32_t norm_len = 0;
        if (!extract_fields(reinterpret_cast<const sockaddr*>(&ss), slen,
                            fam, p, sc, hi, lo, norm_len)) {
            return;
        }
        if (matches_relaxed(fam, p, sc, hi, lo, norm_len)) return;
        publish(fam, p, sc, hi, lo, norm_len);
    }
};

// DNS candidate selection and authenticated roaming can run concurrently.
// Validate the seqlock before taking the fast-path skip, then recheck under write_mutex.
class LandingAtomicEndpoint : public EndpointSnapshot {
    std::mutex write_mutex;

public:
    void update_if_changed(const sockaddr* sa, socklen_t slen) noexcept {
        uint16_t fam = 0;
        uint16_t p = 0;
        uint32_t sc = 0;
        uint64_t hi = 0;
        uint64_t lo = 0;
        uint32_t norm_len = 0;
        if (!extract_fields(sa, slen, fam, p, sc, hi, lo, norm_len)) {
            return;
        }
        if (matches_consistent(fam, p, sc, hi, lo, norm_len)) return;

        std::lock_guard<std::mutex> lock(write_mutex);
        if (matches_relaxed(fam, p, sc, hi, lo, norm_len)) return;
        publish(fam, p, sc, hi, lo, norm_len);
    }
};

}  // namespace kerlico::wg
