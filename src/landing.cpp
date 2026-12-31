#include "wg.hpp"
#include "ip_stack.hpp"
#include "endpoint.hpp"
#include "udp_io.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace kerlico {

namespace {

using wg::LandingAtomicEndpoint;
using wg::ResolvedEndpoint;
using wg::SockAddr;
using wg::parse_ip_endpoint;
using wg::parse_local_ip_or_cidr;
using wg::strip_ip_brackets;


class WgLandingTunnel : public std::enable_shared_from_this<WgLandingTunnel> {
public:
    explicit WgLandingTunnel(WgLandingConfig config)
        : config_(std::move(config)) {
        uint32_t seed = 0x100;
        if (RAND_bytes(reinterpret_cast<uint8_t*>(&seed), sizeof(seed)) == 1 && seed != 0) {
            next_index_ = seed;
        }
        valid_config_ = init_static_config();
    }

    ~WgLandingTunnel() {
        stop();
    }

    std::shared_ptr<InboundStream> dial(const Destination& destination) {
        if (!valid_config_ || destination.port == 0 || destination.host.empty()) {
            return nullptr;
        }

        auto resolved_pair = resolve_target_ip(destination.host);
        if (!resolved_pair.has_value()) {
            return nullptr;
        }
        const wg::stack::IpAddr& local_ip = resolved_pair->first;
        const wg::stack::IpAddr& target_ip = resolved_pair->second;

        if (!ensure_socket_and_session(3000)) {
            return nullptr;
        }

        if (destination.transport == Transport::Tcp) {
            return stack_->dial_tcp(local_ip, target_ip, destination.port, 3000);
        }
        return stack_->open_udp(local_ip, target_ip, destination.port);
    }

private:
    static constexpr size_t kMaxStagedPackets = 128;

    struct ActiveSession {
        uint32_t local_index{0};
        uint32_t peer_index{0};
        std::shared_ptr<wg::TransportAead> aead;
        std::chrono::steady_clock::time_point established_at{};

        alignas(64) std::atomic<uint64_t> send_counter{0};
        alignas(64) wg::ReplayWindow replay{};

        bool is_valid(std::chrono::steady_clock::time_point now,
                      std::chrono::seconds reject_after) const noexcept {
            return (now - established_at) < reject_after &&
                   send_counter.load(std::memory_order_relaxed) <
                       wg::ReplayWindow::kRejectAfterMessages;
        }

        bool needs_rekey(std::chrono::steady_clock::time_point now,
                         std::chrono::seconds rekey_after,
                         uint64_t counter) const noexcept {
            return (now - established_at) >= rekey_after ||
                   counter >= wg::kRekeyAfterMessages;
        }

        bool next_send_counter(uint64_t& out) noexcept {
            uint64_t cur = send_counter.load(std::memory_order_relaxed);
            for (;;) {
                if (cur >= wg::ReplayWindow::kRejectAfterMessages) return false;
                if (send_counter.compare_exchange_weak(
                        cur, cur + 1, std::memory_order_relaxed, std::memory_order_relaxed)) {
                    out = cur;
                    return true;
                }
            }
        }
    };

    struct LandingSnapshot {
        std::shared_ptr<ActiveSession> active;
        std::shared_ptr<ActiveSession> previous;
        std::shared_ptr<ActiveSession> pending_responder;
    };

    void publish_snapshot_locked() {
        auto next = std::make_shared<LandingSnapshot>();
        next->active = active_session_;
        next->previous = previous_session_;
        next->pending_responder = pending_responder_session_;
        std::lock_guard<std::mutex> lock(snap_lock_);
        snapshot_ = std::move(next);
        snapshot_epoch_.fetch_add(1, std::memory_order_release);
    }

    const LandingSnapshot* refresh_rx_snapshot() {
        const uint64_t ep = snapshot_epoch_.load(std::memory_order_acquire);
        if (ep != rx_snap_epoch_) {
            std::lock_guard<std::mutex> lock(snap_lock_);
            rx_snap_ = snapshot_;
            rx_snap_epoch_ = snapshot_epoch_.load(std::memory_order_acquire);
        }
        return rx_snap_.get();
    }

    static int64_t now_ns(std::chrono::steady_clock::time_point t) noexcept {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(t.time_since_epoch()).count();
    }

    void wake_io() noexcept {
        wakeup_.signal();
    }

    bool init_static_config() {
        if (config_.address.empty() || config_.port == 0) return false;
        if (config_.mtu < 576 || config_.mtu > 65472) return false;

        auto priv = wg::parse_key_b64(config_.private_key);
        auto peer_pub = wg::parse_key_b64(config_.peer_public_key);
        if (!priv.has_value() || !peer_pub.has_value()) return false;

        bool priv_zero = true;
        for (uint8_t b : *priv) {
            if (b != 0) {
                priv_zero = false;
                break;
            }
        }
        if (priv_zero) return false;

        local_private_.bytes = *priv;
        local_public_ = wg::public_of(local_private_);
        peer_public_.bytes = *peer_pub;
        if (local_public_ == peer_public_) return false;
        if (!wg::x25519(local_private_, peer_public_).has_value()) return false;

        if (!config_.preshared_key.empty()) {
            auto psk = wg::parse_key_b64(config_.preshared_key);
            if (!psk.has_value()) return false;
            psk_ = *psk;
        }

        if (!config_.local_ipv4.empty()) {
            auto v4 = parse_local_ip_or_cidr(config_.local_ipv4);
            if (!v4.has_value() || !v4->is_v4()) return false;
            local_v4_ = *v4;
        }
        if (!config_.local_ipv6.empty()) {
            auto v6 = parse_local_ip_or_cidr(config_.local_ipv6);
            if (!v6.has_value() || !v6->is_v6()) return false;
            local_v6_ = *v6;
        }
        if (!local_v4_.valid() && !local_v6_.valid()) return false;

        has_reserved_ = (config_.reserved[0] != 0 ||
                         config_.reserved[1] != 0 ||
                         config_.reserved[2] != 0);

        const uint32_t rekey_sec = std::max<uint32_t>(1u, config_.rekey_after_sec);
        const uint32_t reject_sec = std::max<uint32_t>(1u, config_.reject_after_sec);
        const uint32_t timeout_ms = std::max<uint32_t>(50u, config_.rekey_timeout_ms);
        const uint32_t attempt_ms = std::max<uint32_t>(timeout_ms, config_.rekey_attempt_ms);
        rekey_after_ = std::chrono::seconds(rekey_sec);
        reject_after_ = std::chrono::seconds(reject_sec);
        rekey_timeout_ = std::chrono::milliseconds(timeout_ms);
        rekey_attempt_ = std::chrono::milliseconds(attempt_ms);
        timer_interval_ = std::chrono::milliseconds(
            std::clamp<uint32_t>(timeout_ms / 2u, 25u, 250u));

        has_literal_endpoint_ = parse_ip_endpoint(config_.address, config_.port, literal_endpoint_);

        stack_ = std::make_unique<wg::stack::UserSpaceStack>(
            config_.mtu,
            [this](uint64_t /*peer_id*/, std::vector<uint8_t> ip_pkt) {
                this->send_ip_packet(ip_pkt);
            },
            nullptr);
        return true;
    }

    void clear_pending_handshake_locked() noexcept {
        if (pending_handshake_.has_value()) {
            OPENSSL_cleanse(&*pending_handshake_, sizeof(*pending_handshake_));
            pending_handshake_.reset();
        }
        has_pending_handshake_.store(false, std::memory_order_release);
        handshake_cycle_active_ = false;
    }

    void stop() {
        bool expected = false;
        if (!stopping_.compare_exchange_strong(expected, true)) return;
        wake_io();
        handshake_cv_.notify_all();
        if (io_thread_.joinable()) {
            io_thread_.join();
        }
        {
            std::lock_guard<std::mutex> dlock(dns_refresh_mutex_);
            if (dns_refresh_thread_.joinable()) {
                dns_refresh_thread_.join();
            }
        }
        if (stack_) {
            stack_->close_all();
        }
        {
            std::lock_guard<std::mutex> slock(session_mutex_);
            active_session_.reset();
            previous_session_.reset();
            pending_responder_session_.reset();
            clear_pending_handshake_locked();
            staged_packets_.clear();
            publish_snapshot_locked();
        }
        rx_snap_.reset();
        OPENSSL_cleanse(local_private_.bytes.data(), local_private_.bytes.size());
        OPENSSL_cleanse(psk_.data(), psk_.size());
        if (cookie_.has_value()) {
            OPENSSL_cleanse(cookie_->data(), cookie_->size());
            cookie_.reset();
        }
        int fd4 = udp4_fd_.exchange(-1, std::memory_order_acq_rel);
        if (fd4 >= 0) {
            ::close(fd4);
        }
        int fd6 = udp6_fd_.exchange(-1, std::memory_order_acq_rel);
        if (fd6 >= 0) {
            ::close(fd6);
        }
        wakeup_.reset();
    }

    std::optional<std::pair<wg::stack::IpAddr, wg::stack::IpAddr>> resolve_target_ip(
        const std::string& host) {
        std::string clean_host = strip_ip_brackets(host);
        if (auto literal = wg::stack::IpAddr::parse(clean_host)) {
            if (literal->is_v4() && local_v4_.valid()) {
                return std::make_pair(local_v4_, *literal);
            }
            if (literal->is_v6() && local_v6_.valid()) {
                return std::make_pair(local_v6_, *literal);
            }
            return std::nullopt;
        }

        const DnsResolver& resolver = config_.dns ? *config_.dns : fallback_dns_;
        auto resolved = resolver.resolve(clean_host);
        if (local_v4_.valid()) {
            for (const auto& ip_str : resolved.v4) {
                if (auto ip = wg::stack::IpAddr::parse(ip_str); ip && ip->is_v4()) {
                    return std::make_pair(local_v4_, *ip);
                }
            }
        }
        if (local_v6_.valid()) {
            for (const auto& ip_str : resolved.v6) {
                if (auto ip = wg::stack::IpAddr::parse(ip_str); ip && ip->is_v6()) {
                    return std::make_pair(local_v6_, *ip);
                }
            }
        }
        return std::nullopt;
    }

    // Resolves the WireGuard outer endpoint completely outside handshake_mutex_
    // and session_mutex_ so slow DNS queries never block active tunnel traffic.
    std::vector<ResolvedEndpoint> resolve_peer_endpoints(bool invalidate_cache) const {
        if (has_literal_endpoint_) {
            if (can_route_endpoint(literal_endpoint_)) {
                return {literal_endpoint_};
            }
            return {};
        }

        std::string host = strip_ip_brackets(config_.address);
        if (host.empty()) return {};

        const DnsResolver& resolver = config_.dns ? *config_.dns : fallback_dns_;
        if (invalidate_cache) {
            resolver.invalidate(host);
        }
        auto addrs = resolver.lookup(host);
        std::vector<ResolvedEndpoint> out;
        out.reserve(addrs.size());
        for (const auto& ip_str : addrs) {
            ResolvedEndpoint ep{};
            if (parse_ip_endpoint(ip_str, config_.port, ep) && can_route_endpoint(ep)) {
                out.push_back(ep);
            }
        }
        return out;
    }

    int open_family_socket_locked(int family) {
        if (stopping_.load(std::memory_order_relaxed)) return -1;
        if (family == AF_INET) {
            int cur = udp4_fd_.load(std::memory_order_relaxed);
            if (cur >= 0) return cur;
            int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
            if (fd < 0) return -1;
            wg::set_nosigpipe(fd);
            wg::set_udp_socket_buffers(fd);
            sockaddr_in bind4{};
            bind4.sin_family = AF_INET;
            bind4.sin_addr.s_addr = htonl(INADDR_ANY);
            bind4.sin_port = 0;
            if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind4), sizeof(bind4)) != 0 ||
                !wg::set_nonblocking(fd)) {
                ::close(fd);
                return -1;
            }
            udp4_fd_.store(fd, std::memory_order_release);
            wake_io();
            return fd;
        }
        if (family == AF_INET6) {
            int cur = udp6_fd_.load(std::memory_order_relaxed);
            if (cur >= 0) return cur;
            int fd = ::socket(AF_INET6, SOCK_DGRAM, 0);
            if (fd < 0) return -1;
            wg::set_nosigpipe(fd);
            int one = 1;
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0) {
                ::close(fd);
                return -1;
            }
            wg::set_udp_socket_buffers(fd);
            sockaddr_in6 bind6{};
            bind6.sin6_family = AF_INET6;
            bind6.sin6_addr = in6addr_any;
            bind6.sin6_port = 0;
            if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind6), sizeof(bind6)) != 0 ||
                !wg::set_nonblocking(fd)) {
                ::close(fd);
                return -1;
            }
            udp6_fd_.store(fd, std::memory_order_release);
            wake_io();
            return fd;
        }
        return -1;
    }

    bool ensure_io_thread_locked() {
        if (io_started_.load(std::memory_order_relaxed)) return true;
        if (stopping_.load(std::memory_order_relaxed)) return false;
        if (!wakeup_.open()) {
            return false;
        }
        try {
            io_thread_ = CompactThread([this]() { io_loop(); });
        } catch (...) {
            wakeup_.reset();
            return false;
        }
        io_started_.store(true, std::memory_order_release);
        return true;
    }

    std::vector<ResolvedEndpoint> prepare_candidates_locked(
        const std::vector<ResolvedEndpoint>& candidates) {
        std::vector<ResolvedEndpoint> usable;
        usable.reserve(candidates.size());
        for (const auto& ep : candidates) {
            if (open_family_socket_locked(ep.family) >= 0) {
                usable.push_back(ep);
            }
        }
        if (usable.empty() || !ensure_io_thread_locked()) {
            return {};
        }
        cached_endpoints_ = usable;
        if (!peer_ep_.has_endpoint()) {
            peer_ep_.update_if_changed(&usable[0].addr.sa, usable[0].len);
            endpoint_cursor_ = 1;
        }
        return usable;
    }

    void rotate_cached_endpoint_locked() noexcept {
        if (cached_endpoints_.empty()) return;
        const auto& ep = cached_endpoints_[endpoint_cursor_++ % cached_endpoints_.size()];
        peer_ep_.update_if_changed(&ep.addr.sa, ep.len);
    }

    void start_async_dns_refresh() {
        if (has_literal_endpoint_ || stopping_.load(std::memory_order_relaxed)) return;
        bool expected = false;
        if (!dns_refresh_running_.compare_exchange_strong(expected, true,
                                                          std::memory_order_acq_rel)) {
            return;
        }
        std::lock_guard<std::mutex> dlock(dns_refresh_mutex_);
        if (stopping_.load(std::memory_order_relaxed)) {
            dns_refresh_running_.store(false, std::memory_order_release);
            return;
        }
        if (dns_refresh_thread_.joinable()) {
            dns_refresh_thread_.join();
        }
        try {
            dns_refresh_thread_ = CompactThread([this]() {
                auto refreshed = resolve_peer_endpoints(true);
                if (!refreshed.empty() && !stopping_.load(std::memory_order_relaxed)) {
                    std::lock_guard<std::mutex> slock(session_mutex_);
                    if (!stopping_.load(std::memory_order_relaxed)) {
                        auto usable = prepare_candidates_locked(refreshed);
                        if (!usable.empty()) {
                            rotate_cached_endpoint_locked();
                        }
                    }
                }
                dns_refresh_running_.store(false, std::memory_order_release);
            });
        } catch (...) {
            dns_refresh_running_.store(false, std::memory_order_release);
        }
    }

    void send_outer_datagram(const uint8_t* data, size_t len) const noexcept {
        if (data == nullptr || len == 0 || stopping_.load(std::memory_order_relaxed)) return;
        SockAddr ep{};
        socklen_t ep_len = 0;
        if (!peer_ep_.load(ep, ep_len)) return;
        const int fd = (ep.sa.sa_family == AF_INET6)
                           ? udp6_fd_.load(std::memory_order_acquire)
                           : udp4_fd_.load(std::memory_order_acquire);
        if (fd >= 0) {
            (void)::sendto(fd, data, len, 0, &ep.sa, ep_len);
        }
    }

    void apply_reserved_out(std::span<uint8_t> wire) const {
        if (has_reserved_ && wire.size() >= 4) {
            wire[1] = config_.reserved[0];
            wire[2] = config_.reserved[1];
            wire[3] = config_.reserved[2];
        }
    }

    void clear_reserved_in(uint8_t* wire, size_t len) const {
        if (has_reserved_ && len >= 4) {
            wire[1] = 0;
            wire[2] = 0;
            wire[3] = 0;
        }
    }

    uint32_t allocate_local_index_locked() {
        for (;;) {
            uint32_t idx = next_index_++;
            if (idx == 0) idx = next_index_++;
            if (active_session_ && active_session_->local_index == idx) continue;
            if (previous_session_ && previous_session_->local_index == idx) continue;
            if (pending_responder_session_ && pending_responder_session_->local_index == idx) {
                continue;
            }
            if (pending_handshake_ && pending_handshake_->local_index == idx) continue;
            return idx;
        }
    }

    bool session_valid_locked(std::chrono::steady_clock::time_point now) const {
        return active_session_ && active_session_->is_valid(now, reject_after_);
    }

    bool has_valid_session_fast(std::chrono::steady_clock::time_point now) {
        if (!io_started_.load(std::memory_order_acquire)) return false;
        std::lock_guard<std::mutex> lock(snap_lock_);
        return snapshot_ && snapshot_->active &&
               snapshot_->active->is_valid(now, reject_after_) &&
               snapshot_->active->aead != nullptr;
    }

    // Builds a Type 1 Handshake Initiation (attaching MAC2 if we have a valid cookie)
    // and records `pending_handshake_` & `last_sent_mac1_`.
    std::optional<std::vector<uint8_t>> build_initiation_locked(
        std::chrono::steady_clock::time_point now) {
        uint32_t local_idx = allocate_local_index_locked();
        wg::InitiatorHandshake hs{};
        auto built = wg::initiate_handshake(local_private_, peer_public_, psk_, local_idx, hs);
        if (!built.has_value()) {
            OPENSSL_cleanse(&hs, sizeof(hs));
            return std::nullopt;
        }
        if (cookie_.has_value() &&
            (now - cookie_received_at_) < std::chrono::seconds(wg::kCookieLifetimeSec)) {
            wg::apply_mac2(*built, *cookie_);
        }
        if (pending_handshake_.has_value()) {
            OPENSSL_cleanse(&*pending_handshake_, sizeof(*pending_handshake_));
        }
        last_sent_mac1_ = hs.last_mac1;
        last_sent_index_ = local_idx;
        has_last_sent_ = true;
        last_rekey_attempt_at_ = now;
        pending_handshake_ = hs;
        OPENSSL_cleanse(&hs, sizeof(hs));
        has_pending_handshake_.store(true, std::memory_order_release);
        wake_io();
        return built;
    }

    void promote_session_locked(std::shared_ptr<ActiveSession> next) {
        if (active_session_) {
            previous_session_ = std::move(active_session_);
        }
        active_session_ = std::move(next);
        publish_snapshot_locked();
    }

    bool ensure_socket_and_session(int timeout_ms) {
        if (has_valid_session_fast(std::chrono::steady_clock::now())) {
            return true;
        }

        // Resolve endpoint hostname outside handshake_mutex_ and session_mutex_.
        auto initial_candidates = resolve_peer_endpoints(false);
        if (initial_candidates.empty()) {
            return false;
        }

        active_dialers_.fetch_add(1, std::memory_order_acq_rel);
        struct DialerGuard {
            std::atomic<uint32_t>& counter;
            ~DialerGuard() { counter.fetch_sub(1, std::memory_order_acq_rel); }
        } dialer_guard{active_dialers_};

        std::unique_lock<std::mutex> hlock(handshake_mutex_);
        if (has_valid_session_fast(std::chrono::steady_clock::now())) {
            return true;
        }

        std::vector<ResolvedEndpoint> usable;
        {
            std::lock_guard<std::mutex> slock(session_mutex_);
            usable = prepare_candidates_locked(initial_candidates);
            if (usable.empty()) return false;
            if (session_valid_locked(std::chrono::steady_clock::now())) return true;
        }

        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(timeout_ms);
        size_t attempt = 0;
        size_t cand_idx = 0;

        while (std::chrono::steady_clock::now() < deadline &&
               !stopping_.load(std::memory_order_relaxed)) {
            const auto base_slice =
                std::chrono::milliseconds(usable.size() > 1 ? 250 : 500);
            const auto retry_slice = std::min(base_slice, rekey_timeout_);

            std::vector<uint8_t> init_wire;
            auto wait_until = deadline;
            {
                std::lock_guard<std::mutex> slock(session_mutex_);
                auto now = std::chrono::steady_clock::now();
                if (session_valid_locked(now)) return true;

                // If a background re-handshake already transmitted an initiation
                // within the current retry slice, wait for its response before replacing it.
                if (attempt == 0 && pending_handshake_.has_value() &&
                    (now - last_rekey_attempt_at_) < retry_slice) {
                    wait_until = std::min(deadline, last_rekey_attempt_at_ + retry_slice);
                } else {
                    const auto& ep = usable[cand_idx % usable.size()];
                    ++cand_idx;
                    peer_ep_.update_if_changed(&ep.addr.sa, ep.len);
                    if (!handshake_cycle_active_) {
                        handshake_cycle_active_ = true;
                        handshake_cycle_started_at_ = now;
                    }
                    auto built = build_initiation_locked(now);
                    if (!built.has_value()) {
                        if (staged_packets_.empty()) {
                            clear_pending_handshake_locked();
                        }
                        return false;
                    }
                    init_wire = std::move(*built);
                    wait_until = std::min(deadline, now + retry_slice);
                }
            }
            ++attempt;

            if (!init_wire.empty()) {
                apply_reserved_out(init_wire);
                send_outer_datagram(init_wire.data(), init_wire.size());
            }

            {
                std::unique_lock<std::mutex> slock(session_mutex_);
                bool ok = handshake_cv_.wait_until(slock, wait_until, [&] {
                    return session_valid_locked(std::chrono::steady_clock::now()) ||
                           stopping_.load(std::memory_order_relaxed);
                });
                if (ok && session_valid_locked(std::chrono::steady_clock::now())) {
                    return true;
                }
            }

            // Refresh non-literal DNS answers outside all mutexes after cycling
            // through the initial candidate set once.
            if (!has_literal_endpoint_ && attempt == usable.size() &&
                std::chrono::steady_clock::now() < deadline &&
                !stopping_.load(std::memory_order_relaxed)) {
                hlock.unlock();
                auto refreshed = resolve_peer_endpoints(true);
                hlock.lock();
                if (has_valid_session_fast(std::chrono::steady_clock::now())) {
                    return true;
                }
                if (!refreshed.empty()) {
                    std::lock_guard<std::mutex> slock(session_mutex_);
                    auto next_usable = prepare_candidates_locked(refreshed);
                    if (!next_usable.empty()) {
                        usable = std::move(next_usable);
                        cand_idx = 0;
                    }
                }
            }
        }

        {
            std::lock_guard<std::mutex> slock(session_mutex_);
            if (session_valid_locked(std::chrono::steady_clock::now())) {
                return true;
            }
            if (staged_packets_.empty()) {
                clear_pending_handshake_locked();
            }
        }
        return false;
    }

    bool seal_and_send_on_session(ActiveSession& sess,
                                  const uint8_t* ip_data,
                                  size_t ip_len,
                                  std::chrono::steady_clock::time_point now) {
        if (stopping_.load(std::memory_order_relaxed) || !sess.aead) return false;
        SockAddr dst_ep{};
        socklen_t dst_len = 0;
        if (!peer_ep_.load(dst_ep, dst_len)) return false;
        const int out_fd = (dst_ep.sa.sa_family == AF_INET6)
                               ? udp6_fd_.load(std::memory_order_acquire)
                               : udp4_fd_.load(std::memory_order_acquire);
        if (out_fd < 0) return false;

        uint64_t counter = 0;
        if (!sess.next_send_counter(counter)) return false;

        const size_t needed = wg::kTransportHeaderSize + ip_len + 16 + wg::kTagSize;

#ifdef __linux__
        const bool on_rx_thread = (current_rx_owner() == this);
        if (on_rx_thread && rx_tx_batch_.active) {
            auto output = rx_tx_batch_.prepare(out_fd, needed);
            auto wire = wg::seal_transport_packet_direct(
                sess.peer_index, counter, *sess.aead,
                ip_data, ip_len, config_.mtu,
                output.data(), output.size());
            if (wire.empty()) return false;
            need_passive_keepalive_.store(false, std::memory_order_relaxed);
            last_tx_ns_.store(now_ns(now), std::memory_order_relaxed);
            apply_reserved_out(wire);
            rx_tx_batch_.commit(out_fd, wire.size(), dst_ep, dst_len);
            if (ip_len > 0 && sess.needs_rekey(now, rekey_after_, counter) &&
                !has_pending_handshake_.load(std::memory_order_relaxed)) {
                maybe_start_async_handshake(now, nullptr);
            }
            return true;
        }
#endif

        static thread_local AlignedRawBuf storage;
        if (storage.capacity() < std::max<size_t>(2048, needed)) {
            storage.ensure_capacity(std::max<size_t>(2048, needed));
        }
        auto wire = wg::seal_transport_packet_direct(
            sess.peer_index, counter, *sess.aead,
            ip_data, ip_len, config_.mtu,
            storage.data(), storage.capacity());
        if (wire.empty()) return false;

        need_passive_keepalive_.store(false, std::memory_order_relaxed);
        last_tx_ns_.store(now_ns(now), std::memory_order_relaxed);
        apply_reserved_out(wire);
        (void)::sendto(out_fd, wire.data(), wire.size(), 0, &dst_ep.sa, dst_len);

        if (ip_len > 0 && sess.needs_rekey(now, rekey_after_, counter) &&
            !has_pending_handshake_.load(std::memory_order_relaxed)) {
            maybe_start_async_handshake(now, nullptr);
        }
        return true;
    }

    void maybe_start_async_handshake(std::chrono::steady_clock::time_point now,
                                     const std::vector<uint8_t>* stage_pkt) {
        std::shared_ptr<ActiveSession> recovered;
        std::vector<uint8_t> init_wire;
        bool trigger_bg_dns_refresh = false;
        {
            std::lock_guard<std::mutex> slock(session_mutex_);
            if (stopping_.load(std::memory_order_relaxed) ||
                !io_started_.load(std::memory_order_relaxed)) {
                return;
            }

            if (stage_pkt != nullptr) {
                if (session_valid_locked(now) && active_session_->aead) {
                    recovered = active_session_;
                } else {
                    if (active_session_ && !active_session_->is_valid(now, reject_after_)) {
                        active_session_.reset();
                        need_passive_keepalive_.store(false, std::memory_order_relaxed);
                        publish_snapshot_locked();
                    }
                    if (staged_packets_.size() >= kMaxStagedPackets) {
                        staged_packets_.pop_front();
                    }
                    staged_packets_.push_back(*stage_pkt);
                }
            }

            if (!recovered) {
                const bool should_send =
                    !pending_handshake_.has_value() ||
                    (now - last_rekey_attempt_at_) >= rekey_timeout_;
                if (should_send) {
                    const bool is_retry = pending_handshake_.has_value();
                    if (!handshake_cycle_active_) {
                        handshake_cycle_active_ = true;
                        handshake_cycle_started_at_ = now;
                    }
                    if (is_retry) {
                        rotate_cached_endpoint_locked();
                        if (!has_literal_endpoint_) {
                            trigger_bg_dns_refresh = true;
                        }
                    }
                    auto built = build_initiation_locked(now);
                    if (built.has_value()) {
                        init_wire = std::move(*built);
                    }
                }
            }
        }

        if (recovered && stage_pkt != nullptr) {
            (void)seal_and_send_on_session(*recovered, stage_pkt->data(), stage_pkt->size(), now);
            return;
        }
        if (trigger_bg_dns_refresh) {
            start_async_dns_refresh();
        }
        if (!init_wire.empty()) {
            apply_reserved_out(init_wire);
            send_outer_datagram(init_wire.data(), init_wire.size());
        }
    }

    void run_session_timers(std::chrono::steady_clock::time_point now) {
        const size_t active_flows = stack_->active_tcp_count() + stack_->active_udp_count();
        const bool has_dialers = active_dialers_.load(std::memory_order_acquire) > 0;
        std::vector<uint8_t> rekey_init;
        std::vector<uint8_t> keepalive_wire;
        bool trigger_bg_dns_refresh = false;
        {
            std::lock_guard<std::mutex> slock(session_mutex_);

            bool changed = false;
            // All three session slots share REJECT_AFTER_TIME (180 s by default).
            if (previous_session_ && !previous_session_->is_valid(now, reject_after_)) {
                previous_session_.reset();
                changed = true;
            }
            if (pending_responder_session_ &&
                !pending_responder_session_->is_valid(now, reject_after_)) {
                pending_responder_session_.reset();
                changed = true;
            }
            if (active_session_ && !active_session_->is_valid(now, reject_after_)) {
                active_session_.reset();
                need_passive_keepalive_.store(false, std::memory_order_relaxed);
                changed = true;
            }
            if (changed) publish_snapshot_locked();

            // A synchronous dial owns its attempt. With no dialer, stop after
            // REKEY_ATTEMPT_TIME (90 s) or one REKEY_TIMEOUT when fully idle.
            if (pending_handshake_.has_value() && !has_dialers) {
                const bool attempt_budget_exhausted =
                    handshake_cycle_active_ &&
                    (now - handshake_cycle_started_at_) >= rekey_attempt_;
                const bool idle_handshake_expired =
                    !active_session_ && active_flows == 0 && staged_packets_.empty() &&
                    (now - last_rekey_attempt_at_) >= rekey_timeout_;
                if (attempt_budget_exhausted || idle_handshake_expired) {
                    clear_pending_handshake_locked();
                    staged_packets_.clear();
                }
            }

            // Active traffic can rekey at REKEY_AFTER_TIME (120 s) or
            // REKEY_AFTER_MESSAGES. Keep retrying for staged packets after expiry.
            if (!has_dialers) {
                bool want_rekey = false;
                if (active_session_) {
                    const uint64_t cnt =
                        active_session_->send_counter.load(std::memory_order_relaxed);
                    if (active_session_->needs_rekey(now, rekey_after_, cnt) &&
                        (active_flows > 0 || !staged_packets_.empty() ||
                         pending_handshake_.has_value())) {
                        want_rekey = true;
                    }
                } else if (pending_handshake_.has_value() || !staged_packets_.empty()) {
                    want_rekey = true;
                }

                if (want_rekey) {
                    const bool should_send =
                        !pending_handshake_.has_value() ||
                        (now - last_rekey_attempt_at_) >= rekey_timeout_;
                    if (should_send) {
                        const bool is_retry = pending_handshake_.has_value();
                        if (!handshake_cycle_active_) {
                            handshake_cycle_active_ = true;
                            handshake_cycle_started_at_ = now;
                        }
                        if (is_retry) {
                            rotate_cached_endpoint_locked();
                            if (!has_literal_endpoint_) {
                                trigger_bg_dns_refresh = true;
                            }
                        }
                        auto built = build_initiation_locked(now);
                        if (built.has_value()) {
                            rekey_init = std::move(*built);
                        }
                    }
                }
            }

            // Authenticated data needs an empty Type 4 reply only after
            // KEEPALIVE_TIMEOUT (10 s) with no intervening transmission.
            if (active_session_) {
                const int64_t t_now = now_ns(now);
                constexpr int64_t kKeepaliveNs =
                    int64_t(wg::kKeepaliveTimeoutSec) * 1'000'000'000LL;
                if (need_passive_keepalive_.load(std::memory_order_relaxed) &&
                    (t_now - last_rx_data_ns_.load(std::memory_order_relaxed)) >= kKeepaliveNs &&
                    (t_now - last_tx_ns_.load(std::memory_order_relaxed)) >= kKeepaliveNs &&
                    active_session_->aead) {
                    uint64_t counter = 0;
                    if (active_session_->next_send_counter(counter)) {
                        keepalive_wire.resize(wg::kMinTransportSize);
                        auto wire = wg::seal_transport_packet_direct(
                            active_session_->peer_index, counter, *active_session_->aead,
                            nullptr, 0, config_.mtu,
                            keepalive_wire.data(), keepalive_wire.size());
                        if (!wire.empty()) {
                            keepalive_wire.resize(wire.size());
                            need_passive_keepalive_.store(false, std::memory_order_relaxed);
                            last_tx_ns_.store(t_now, std::memory_order_relaxed);
                        } else {
                            keepalive_wire.clear();
                        }
                    }
                }
            }
        }

        if (trigger_bg_dns_refresh) {
            start_async_dns_refresh();
        }
        if (!rekey_init.empty()) {
            apply_reserved_out(rekey_init);
            send_outer_datagram(rekey_init.data(), rekey_init.size());
        }
        if (!keepalive_wire.empty()) {
            apply_reserved_out(keepalive_wire);
            send_outer_datagram(keepalive_wire.data(), keepalive_wire.size());
        }
    }

    static WgLandingTunnel*& current_rx_owner() noexcept {
        thread_local WgLandingTunnel* owner = nullptr;
        return owner;
    }

    void io_loop() {
        current_rx_owner() = this;
        struct ResetRxOwner {
            ~ResetRxOwner() { current_rx_owner() = nullptr; }
        } reset_owner;
        wg::UdpReceiver receiver(config_.mtu);
        auto last_tick = std::chrono::steady_clock::now();
        auto last_timer = last_tick;
        bool drain_more4 = false;
        bool drain_more6 = false;

        while (!stopping_.load(std::memory_order_relaxed)) {
            const int fd4 = udp4_fd_.load(std::memory_order_acquire);
            const int fd6 = udp6_fd_.load(std::memory_order_acquire);
            bool ready4 = drain_more4;
            bool ready6 = drain_more6;
            drain_more4 = false;
            drain_more6 = false;

            if (!ready4 && !ready6) {
                const size_t active_flows = stack_->active_tcp_count() + stack_->active_udp_count();
                const LandingSnapshot* snap = refresh_rx_snapshot();
                int timeout_ms = -1;
                if (active_flows > 0) {
                    timeout_ms = 25;
                } else if ((snap && (snap->active || snap->previous || snap->pending_responder)) ||
                           has_pending_handshake_.load(std::memory_order_acquire)) {
                    timeout_ms = static_cast<int>(timer_interval_.count());
                }

                pollfd pfds[3]{};
                pfds[0].fd = wakeup_.fd();
                pfds[0].events = POLLIN;
                nfds_t nfds = 1;
                int idx4 = -1;
                int idx6 = -1;
                if (fd4 >= 0) {
                    idx4 = static_cast<int>(nfds);
                    pfds[nfds].fd = fd4;
                    pfds[nfds].events = POLLIN;
                    ++nfds;
                }
                if (fd6 >= 0) {
                    idx6 = static_cast<int>(nfds);
                    pfds[nfds].fd = fd6;
                    pfds[nfds].events = POLLIN;
                    ++nfds;
                }

                int rc = ::poll(pfds, nfds, timeout_ms);
                if (stopping_.load(std::memory_order_relaxed)) break;

                if (rc > 0 && (pfds[0].revents & POLLIN)) {
                    wakeup_.drain();
                    if (stopping_.load(std::memory_order_relaxed)) break;
                }

                if (rc > 0 && idx4 >= 0) {
                    if (pfds[idx4].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                        wg::clear_udp_socket_error(fd4);
                        if (pfds[idx4].revents & POLLNVAL) break;
                    }
                    ready4 = (pfds[idx4].revents & POLLIN) != 0;
                }
                if (rc > 0 && idx6 >= 0) {
                    if (pfds[idx6].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                        wg::clear_udp_socket_error(fd6);
                        if (pfds[idx6].revents & POLLNVAL) break;
                    }
                    ready6 = (pfds[idx6].revents & POLLIN) != 0;
                }
            }

            if (ready4 || ready6) {
                const auto wave_now = std::chrono::steady_clock::now();
                rx_wave_now_ = wave_now;
                in_rx_wave_ = true;
#ifdef __linux__
                rx_tx_batch_.active = true;
#endif
                auto receive = [&](uint8_t* pkt, size_t len, const sockaddr_storage& from,
                                   socklen_t from_len) {
                    clear_reserved_in(pkt, len);
                    handle_incoming_packet(pkt, len, from, from_len, wave_now);
                };
                if (ready4) drain_more4 = receiver.drain(fd4, receive);
                if (ready6) drain_more6 = receiver.drain(fd6, receive);
#ifdef __linux__
                rx_tx_batch_.flush();
                rx_tx_batch_.active = false;
#endif
                in_rx_wave_ = false;
                const size_t active_flows =
                    stack_->active_tcp_count() + stack_->active_udp_count();
                if (wave_now - last_tick >= std::chrono::milliseconds(25)) {
                    if (active_flows > 0) {
                        last_tick = wave_now;
                        stack_->tick();
                    }
                }
                if (wave_now - last_timer >= timer_interval_) {
                    const LandingSnapshot* snap = refresh_rx_snapshot();
                    if (active_flows > 0 ||
                        (snap && (snap->active || snap->previous || snap->pending_responder)) ||
                        has_pending_handshake_.load(std::memory_order_acquire)) {
                        last_timer = wave_now;
                        run_session_timers(wave_now);
                    }
                }
            } else {
                const auto now = std::chrono::steady_clock::now();
                const size_t active_flows =
                    stack_->active_tcp_count() + stack_->active_udp_count();
                if (active_flows > 0 && now - last_tick >= std::chrono::milliseconds(25)) {
                    last_tick = now;
                    stack_->tick();
                }
                const LandingSnapshot* snap = refresh_rx_snapshot();
                if (active_flows > 0 ||
                    (snap && (snap->active || snap->previous || snap->pending_responder)) ||
                    has_pending_handshake_.load(std::memory_order_acquire)) {
                    if (now - last_timer >= timer_interval_) {
                        last_timer = now;
                        run_session_timers(now);
                    }
                }
            }
        }
    }

    void handle_incoming_packet(uint8_t* data, size_t len,
                                const sockaddr_storage& from, socklen_t from_len,
                                std::chrono::steady_clock::time_point now) {
        if (len < 4) return;
        const uint8_t type = data[0];

        if (type == 1 && len == wg::kInitiationSize) {
            // Upstream WireGuard server initiated a Type 1 rekey / restart handshake.
            auto parsed = wg::verify_and_extract_peer(local_private_, local_public_, data, len);
            if (!parsed.has_value() || parsed->initiator_static != peer_public_) {
                return;
            }
            std::vector<uint8_t> resp_wire;
            {
                std::lock_guard<std::mutex> slock(session_mutex_);
                if (has_responder_hs_time_ &&
                    (now - last_responder_hs_at_) <
                        std::chrono::milliseconds(wg::kMinHandshakeIntervalMs)) {
                    return;
                }
                uint32_t local_idx = allocate_local_index_locked();
                auto accepted = wg::respond_handshake(local_private_, *parsed,
                                                      psk_, peer_last_tai64n_, local_idx);
                if (!accepted.has_value()) return;
                peer_last_tai64n_ = accepted->tai64n;
                last_responder_hs_at_ = now;
                has_responder_hs_time_ = true;
                peer_ep_.update_if_changed(reinterpret_cast<const sockaddr*>(&from), from_len);

                if (cookie_.has_value() &&
                    (now - cookie_received_at_) < std::chrono::seconds(wg::kCookieLifetimeSec)) {
                    wg::apply_mac2(accepted->response_wire, *cookie_);
                }
                if (accepted->response_wire.size() == wg::kResponseSize) {
                    std::memcpy(last_sent_mac1_.data(),
                                accepted->response_wire.data() + wg::kResponseSize - 32, 16);
                    last_sent_index_ = local_idx;
                    has_last_sent_ = true;
                }

                auto pending = std::make_shared<ActiveSession>();
                pending->local_index = accepted->session.local_index;
                pending->peer_index = accepted->session.peer_index;
                pending->aead = std::move(accepted->session.keys.aead);
                pending->established_at = now;
                accepted->session.keys.cleanse();
                pending_responder_session_ = std::move(pending);
                publish_snapshot_locked();
                resp_wire = std::move(accepted->response_wire);
            }
            if (!resp_wire.empty()) {
                apply_reserved_out(resp_wire);
                send_outer_datagram(resp_wire.data(), resp_wire.size());
            }
            return;
        }

        if (type == 2 && len == wg::kResponseSize) {
            std::shared_ptr<ActiveSession> established;
            std::deque<std::vector<uint8_t>> to_flush;
            {
                std::lock_guard<std::mutex> slock(session_mutex_);
                if (!pending_handshake_.has_value()) return;
                auto completed = wg::complete_handshake(*pending_handshake_, data, len);
                if (!completed.has_value()) return;

                peer_ep_.update_if_changed(reinterpret_cast<const sockaddr*>(&from), from_len);

                auto next = std::make_shared<ActiveSession>();
                next->local_index = completed->local_index;
                next->peer_index = completed->peer_index;
                next->aead = std::move(completed->keys.aead);
                next->established_at = now;
                completed->keys.cleanse();

                established = next;
                promote_session_locked(std::move(next));
                clear_pending_handshake_locked();
                to_flush.swap(staged_packets_);
            }

            if (established) {
                bool sent_any = false;
                for (const auto& pkt : to_flush) {
                    if (seal_and_send_on_session(*established, pkt.data(), pkt.size(), now)) {
                        sent_any = true;
                    }
                }
                // Always send at least one Type 4 frame (empty keepalive when no staged
                // data packet was sent) so the responder confirms and promotes its session.
                if (!sent_any) {
                    (void)seal_and_send_on_session(*established, nullptr, 0, now);
                }
            }
            handshake_cv_.notify_all();
            return;
        }

        if (type == 3 && len == wg::kCookieReplySize) {
            // WireGuard Type 3 CookieReply (whitepaper §5.4.7).
            std::lock_guard<std::mutex> slock(session_mutex_);
            if (!has_last_sent_) return;
            uint32_t rx_idx = 0;
            auto decrypted = wg::consume_cookie_reply(
                peer_public_, last_sent_mac1_, data, len, &rx_idx);
            if (decrypted.has_value() && rx_idx == last_sent_index_) {
                peer_ep_.update_if_changed(reinterpret_cast<const sockaddr*>(&from), from_len);
                cookie_ = *decrypted;
                cookie_received_at_ = now;
            }
            return;
        }

        if (type == 4 && len >= wg::kMinTransportSize) {
            uint32_t receiver_idx = 0;
            std::memcpy(&receiver_idx, data + 4, 4);
            const LandingSnapshot* snap = refresh_rx_snapshot();
            if (!snap) return;

            std::span<const uint8_t> rx_plain_buf;
            bool opened = false;
            bool is_pending_match = false;
            ActiveSession* matched = nullptr;
            if (snap->active && snap->active->local_index == receiver_idx &&
                snap->active->is_valid(now, reject_after_) && snap->active->aead) {
                matched = snap->active.get();
            } else if (snap->previous && snap->previous->local_index == receiver_idx &&
                       snap->previous->is_valid(now, reject_after_) && snap->previous->aead) {
                matched = snap->previous.get();
            } else if (snap->pending_responder &&
                       snap->pending_responder->local_index == receiver_idx &&
                       snap->pending_responder->is_valid(now, reject_after_) &&
                       snap->pending_responder->aead) {
                matched = snap->pending_responder.get();
                is_pending_match = true;
            }
            if (!matched) return;
            opened = wg::open_transport_packet_direct(
                matched->local_index, *matched->aead, matched->replay,
                data, len, rx_plain_buf);
            if (!opened) return;

            peer_ep_.update_if_changed(reinterpret_cast<const sockaddr*>(&from), from_len);

            std::shared_ptr<ActiveSession> promoted_sess;
            std::deque<std::vector<uint8_t>> to_flush;
            if (is_pending_match) {
                std::lock_guard<std::mutex> slock(session_mutex_);
                if (pending_responder_session_.get() == matched) {
                    auto confirmed = std::move(pending_responder_session_);
                    pending_responder_session_.reset();
                    promoted_sess = confirmed;
                    promote_session_locked(std::move(confirmed));
                    if (active_dialers_.load(std::memory_order_acquire) == 0) {
                        clear_pending_handshake_locked();
                    } else {
                        handshake_cycle_active_ = false;
                    }
                    to_flush.swap(staged_packets_);
                }
            }
            if (!rx_plain_buf.empty()) {
                need_passive_keepalive_.store(true, std::memory_order_relaxed);
                last_rx_data_ns_.store(now_ns(now), std::memory_order_relaxed);
            }
            if (promoted_sess) {
                for (const auto& pkt : to_flush) {
                    (void)seal_and_send_on_session(*promoted_sess, pkt.data(), pkt.size(), now);
                }
                handshake_cv_.notify_all();
            }
            if (rx_plain_buf.empty()) return;  // keepalive
            wg::stack::IpAddr src_ip, dst_ip;
            if (!wg::stack::trim_and_extract_ips(rx_plain_buf, src_ip, dst_ip)) return;
            stack_->receive_ip_packet(0, rx_plain_buf.data(), rx_plain_buf.size());
        }
    }

    void send_ip_packet(const std::vector<uint8_t>& ip_pkt) {
        if (stopping_.load(std::memory_order_relaxed) ||
            !io_started_.load(std::memory_order_acquire)) {
            return;
        }
        const bool on_rx_thread = (current_rx_owner() == this);
        std::shared_ptr<ActiveSession> pinned;
        ActiveSession* sess = nullptr;
        if (on_rx_thread) {
            const LandingSnapshot* snap = refresh_rx_snapshot();
            if (snap) sess = snap->active.get();
        } else {
            std::lock_guard<std::mutex> lock(snap_lock_);
            if (snapshot_) pinned = snapshot_->active;
            sess = pinned.get();
        }
        const auto now = (on_rx_thread && in_rx_wave_) ? rx_wave_now_
                                                       : std::chrono::steady_clock::now();
        if (sess && sess->is_valid(now, reject_after_) && sess->aead) {
            if (seal_and_send_on_session(*sess, ip_pkt.data(), ip_pkt.size(), now)) {
                return;
            }
        }
        // Active session is missing or expired (REJECT_AFTER_TIME / kRejectAfterMessages):
        // stage the packet and initiate an automatic on-demand re-handshake.
        maybe_start_async_handshake(now, &ip_pkt);
    }

    WgLandingConfig config_;
    DnsResolver fallback_dns_{};
    bool valid_config_{false};
    bool has_reserved_{false};
    bool has_literal_endpoint_{false};
    ResolvedEndpoint literal_endpoint_{};

    std::chrono::seconds rekey_after_{wg::kRekeyAfterTimeSec};
    std::chrono::seconds reject_after_{wg::kRejectAfterTimeSec};
    std::chrono::milliseconds rekey_timeout_{wg::kRekeyTimeoutSec * 1000};
    std::chrono::milliseconds rekey_attempt_{wg::kRekeyAttemptTimeSec * 1000};
    std::chrono::milliseconds timer_interval_{250};

    wg::PrivateKey local_private_{};
    wg::PublicKey local_public_{};
    wg::PublicKey peer_public_{};
    std::array<uint8_t, 32> psk_{};
    wg::stack::IpAddr local_v4_{};
    wg::stack::IpAddr local_v6_{};

    std::atomic<int> udp4_fd_{-1};
    std::atomic<int> udp6_fd_{-1};
    std::atomic<bool> io_started_{false};
    wg::IoWakeup wakeup_;
    std::atomic<bool> stopping_{false};
    std::atomic<bool> has_pending_handshake_{false};
    std::atomic<uint32_t> active_dialers_{0};
    LandingAtomicEndpoint peer_ep_{};
    CompactThread io_thread_;

    std::mutex dns_refresh_mutex_;
    CompactThread dns_refresh_thread_;
    std::atomic<bool> dns_refresh_running_{false};

#ifdef __linux__
    wg::TxBatch rx_tx_batch_;
#endif
    bool in_rx_wave_{false};
    std::chrono::steady_clock::time_point rx_wave_now_{};
    std::unique_ptr<wg::stack::UserSpaceStack> stack_;

    // A synchronous dial can hold handshake_mutex_ across retries. Take
    // session_mutex_ inside that lock and resolve endpoints outside both.
    std::mutex handshake_mutex_;
    std::mutex session_mutex_;
    std::condition_variable handshake_cv_;
    uint32_t next_index_{1};
    std::vector<ResolvedEndpoint> cached_endpoints_;
    size_t endpoint_cursor_{0};
    std::optional<wg::InitiatorHandshake> pending_handshake_;
    bool handshake_cycle_active_{false};
    std::chrono::steady_clock::time_point handshake_cycle_started_at_{};
    std::chrono::steady_clock::time_point last_rekey_attempt_at_{};
    std::deque<std::vector<uint8_t>> staged_packets_;

    std::shared_ptr<ActiveSession> active_session_;
    std::shared_ptr<ActiveSession> previous_session_;
    std::shared_ptr<ActiveSession> pending_responder_session_;

    std::mutex snap_lock_;
    std::shared_ptr<const LandingSnapshot> snapshot_;
    std::atomic<uint64_t> snapshot_epoch_{1};
    uint64_t rx_snap_epoch_{0};
    std::shared_ptr<const LandingSnapshot> rx_snap_;

    std::optional<std::array<uint8_t, 12>> peer_last_tai64n_;
    bool has_responder_hs_time_{false};
    std::chrono::steady_clock::time_point last_responder_hs_at_{};

    bool has_last_sent_{false};
    uint32_t last_sent_index_{0};
    std::array<uint8_t, 16> last_sent_mac1_{};
    std::optional<std::array<uint8_t, 16>> cookie_;
    std::chrono::steady_clock::time_point cookie_received_at_{};

    std::atomic<bool> need_passive_keepalive_{false};
    std::atomic<int64_t> last_rx_data_ns_{0};
    std::atomic<int64_t> last_tx_ns_{0};
};

}  // namespace

LandFn make_wg_landing(WgLandingConfig config) {
    auto tunnel = std::make_shared<WgLandingTunnel>(std::move(config));
    return [tunnel](const Destination& destination) -> std::shared_ptr<InboundStream> {
        return tunnel->dial(destination);
    };
}

}  // namespace kerlico
