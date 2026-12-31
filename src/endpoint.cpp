#include "endpoint.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>

namespace kerlico::wg {

std::string strip_ip_brackets(const std::string& text) {
    if (text.size() >= 2 && text.front() == '[' && text.back() == ']') {
        return text.substr(1, text.size() - 2);
    }
    return text;
}

std::optional<stack::IpAddr> parse_local_ip_or_cidr(const std::string& text) {
    if (text.empty()) return std::nullopt;
    auto slash = text.find('/');
    std::string bare = (slash == std::string::npos) ? text : text.substr(0, slash);
    return stack::IpAddr::parse(strip_ip_brackets(bare));
}

bool parse_ip_endpoint(const std::string& host_or_ip, uint16_t port, ResolvedEndpoint& out) {
    std::string clean = strip_ip_brackets(host_or_ip);
    if (clean.empty()) return false;

    in_addr v4{};
    if (::inet_pton(AF_INET, clean.c_str(), &v4) == 1) {
        std::memset(&out.addr.v4, 0, sizeof(out.addr.v4));
        out.addr.v4.sin_family = AF_INET;
        out.addr.v4.sin_addr = v4;
        out.addr.v4.sin_port = htons(port);
        out.len = sizeof(sockaddr_in);
        out.family = AF_INET;
        return true;
    }

    in6_addr v6{};
    if (::inet_pton(AF_INET6, clean.c_str(), &v6) == 1) {
        std::memset(&out.addr.v6, 0, sizeof(out.addr.v6));
        out.addr.v6.sin6_family = AF_INET6;
        out.addr.v6.sin6_addr = v6;
        out.addr.v6.sin6_port = htons(port);
        out.len = sizeof(sockaddr_in6);
        out.family = AF_INET6;
        return true;
    }

    // Scoped IPv6 literal fallback (e.g. fe80::1%lo0).
    if (clean.find(':') != std::string::npos) {
        addrinfo hints{};
        hints.ai_flags = AI_NUMERICHOST;
        hints.ai_family = AF_INET6;
        hints.ai_socktype = SOCK_DGRAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(clean.c_str(), nullptr, &hints, &res) == 0 && res != nullptr) {
            bool ok = false;
            if (res->ai_family == AF_INET6 && res->ai_addrlen >= sizeof(sockaddr_in6)) {
                std::memcpy(&out.addr.v6, res->ai_addr, sizeof(sockaddr_in6));
                out.addr.v6.sin6_port = htons(port);
                out.len = sizeof(sockaddr_in6);
                out.family = AF_INET6;
                ok = true;
            }
            ::freeaddrinfo(res);
            if (ok) return true;
        }
    }
    return false;
}

bool can_route_endpoint(const ResolvedEndpoint& ep) noexcept {
    int probe = ::socket(ep.family, SOCK_DGRAM, 0);
    if (probe < 0) return false;
    bool routable = (::connect(probe, &ep.addr.sa, ep.len) == 0);
    ::close(probe);
    return routable;
}

}  // namespace kerlico::wg
