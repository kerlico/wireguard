#include "peer_link.hpp"

#include "endpoint.hpp"
#include "faketcp.hpp"
#include "ip_stack.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/socket_tune.hpp"
#include "kerlico/dns/dns.hpp"
#include "udp_io.hpp"
#include "wg.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <optional>
#include <poll.h>
#include <set>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace kerlico::wg {

namespace {

using Clock = std::chrono::steady_clock;

constexpr uint16_t kMinWgLinkMtu = 1280;
constexpr uint16_t kMaxWgLinkMtu = 9000;
constexpr uint16_t kBgpTcpPort = 179;
constexpr uint32_t kBgpIdleTimeoutSec = 600;
constexpr uint16_t kBgpDialPortMin = 40000;
constexpr uint16_t kBgpDialPortSpan = 20000;
constexpr uint32_t kBothNonPreferredDelayMs = 250;
constexpr uint32_t kDnsRefreshIntervalSec = 30;
constexpr uint32_t kBgpDialRetryMs = 500;
constexpr size_t kMaxKeyFileBytes = 256;

// RFC 3927 link-local endpoints reserved inside a WireGuard PeerLink for the
// in-band BgpByteChannel TCP session. Deterministic key ordering assigns `.1`
// to the smaller static public key (passive BGP listener) and `.2` to the
// larger static public key (active BGP dialer).
constexpr uint32_t kBgpIpLowHostOrder = (169u << 24) | (254u << 16) | (254u << 8) | 1u;
constexpr uint32_t kBgpIpHighHostOrder = (169u << 24) | (254u << 16) | (254u << 8) | 2u;

bool read_strict_u64(const nlohmann::json& val, uint64_t& out) noexcept {
    if (val.is_number_unsigned()) {
        out = val.get<uint64_t>();
        return true;
    }
    if (val.is_number_integer()) {
        const int64_t s = val.get<int64_t>();
        if (s < 0) return false;
        out = static_cast<uint64_t>(s);
        return true;
    }
    return false;
}

std::string trim_ascii(std::string_view sv) {
    size_t b = 0;
    while (b < sv.size() &&
           (sv[b] == ' ' || sv[b] == '\t' || sv[b] == '\r' || sv[b] == '\n')) {
        ++b;
    }
    size_t e = sv.size();
    while (e > b &&
           (sv[e - 1] == ' ' || sv[e - 1] == '\t' || sv[e - 1] == '\r' || sv[e - 1] == '\n')) {
        --e;
    }
    return std::string(sv.substr(b, e - b));
}

bool load_key_file_32(const std::string& link_name,
                      const char* field_name,
                      const std::string& path,
                      std::array<uint8_t, kKeySize>& out,
                      std::string& error) {
    const std::string prefix = "link " + link_name + ": ";
    if (path.empty()) {
        error = prefix + field_name + " must be a non-empty path";
        return false;
    }
    int flags = O_RDONLY;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    const int fd = ::open(path.c_str(), flags);
    if (fd < 0) {
        error = prefix + "failed to open " + field_name;
        return false;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        error = prefix + field_name + " must be a regular file";
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        ::close(fd);
        error = prefix + field_name + " permissions must be 0600 or stricter";
        return false;
    }
    if (st.st_size <= 0 || static_cast<uint64_t>(st.st_size) > kMaxKeyFileBytes) {
        ::close(fd);
        error = prefix + field_name + " has invalid file size";
        return false;
    }
    std::string raw(static_cast<size_t>(st.st_size), '\0');
    size_t off = 0;
    while (off < raw.size()) {
        const ssize_t n = ::read(fd, raw.data() + off, raw.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            OPENSSL_cleanse(raw.data(), raw.size());
            ::close(fd);
            error = prefix + "failed to read " + field_name;
            return false;
        }
        if (n == 0) break;
        off += static_cast<size_t>(n);
    }
    ::close(fd);
    raw.resize(off);
    std::string trimmed = trim_ascii(raw);
    OPENSSL_cleanse(raw.data(), raw.size());

    auto parsed = parse_key_b64(trimmed);
    if (!trimmed.empty()) OPENSSL_cleanse(trimmed.data(), trimmed.size());
    if (!parsed.has_value()) {
        error = prefix + field_name + " must contain a valid 32-byte base64 or hex key";
        return false;
    }
    out = *parsed;
    return true;
}

struct AllowCidr {
    bool is_v6{false};
    uint8_t prefix{0};
    std::array<uint8_t, 16> network{};
};

bool parse_allow_cidr(const std::string& text, AllowCidr& out) noexcept {
    const auto slash = text.find('/');
    const std::string ip_part = (slash == std::string::npos) ? text : text.substr(0, slash);
    auto ip = stack::IpAddr::parse(strip_ip_brackets(ip_part));
    if (!ip.has_value()) return false;

    uint32_t plen = ip->is_v6() ? 128u : 32u;
    if (slash != std::string::npos) {
        const std::string len_str = text.substr(slash + 1);
        if (len_str.empty() || len_str.size() > 3) return false;
        uint32_t v = 0;
        for (char c : len_str) {
            if (c < '0' || c > '9') return false;
            v = v * 10u + static_cast<uint32_t>(c - '0');
        }
        if (v > (ip->is_v6() ? 128u : 32u)) return false;
        plen = v;
    }

    out = AllowCidr{};
    if (ip->is_v4()) {
        out.is_v6 = false;
        out.prefix = static_cast<uint8_t>(plen);
        std::memcpy(out.network.data(), ip->bytes.data(), 4);
    } else {
        // Normalize IPv4-mapped IPv6 rules (::ffff:0:0/96) to IPv4.
        static constexpr uint8_t kV4MappedPrefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (plen >= 96 && std::memcmp(ip->bytes.data(), kV4MappedPrefix, 12) == 0) {
            out.is_v6 = false;
            out.prefix = static_cast<uint8_t>(plen - 96);
            std::memcpy(out.network.data(), ip->bytes.data() + 12, 4);
        } else {
            out.is_v6 = true;
            out.prefix = static_cast<uint8_t>(plen);
            std::memcpy(out.network.data(), ip->bytes.data(), 16);
        }
    }
    return true;
}

bool match_allow_list(const std::vector<AllowCidr>& rules,
                      const sockaddr_storage& src,
                      socklen_t src_len) noexcept {
    if (rules.empty()) return true;
    bool is_v6 = false;
    uint8_t bytes[16]{};
    if (src.ss_family == AF_INET) {
        if (src_len < static_cast<socklen_t>(sizeof(sockaddr_in))) return false;
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&src);
        std::memcpy(bytes, &sin->sin_addr, 4);
    } else if (src.ss_family == AF_INET6) {
        if (src_len < static_cast<socklen_t>(sizeof(sockaddr_in6))) return false;
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&src);
        static constexpr uint8_t kV4MappedPrefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        const auto* raw = reinterpret_cast<const uint8_t*>(&sin6->sin6_addr);
        if (std::memcmp(raw, kV4MappedPrefix, 12) == 0) {
            is_v6 = false;
            std::memcpy(bytes, raw + 12, 4);
        } else {
            is_v6 = true;
            std::memcpy(bytes, raw, 16);
        }
    } else {
        return false;
    }

    for (const auto& rule : rules) {
        if (rule.is_v6 != is_v6) continue;
        const uint8_t full_bytes = rule.prefix / 8u;
        const uint8_t rem_bits = rule.prefix % 8u;
        if (full_bytes > 0 && std::memcmp(bytes, rule.network.data(), full_bytes) != 0) {
            continue;
        }
        if (rem_bits > 0) {
            const uint8_t mask = static_cast<uint8_t>(0xffu << (8u - rem_bits));
            if ((bytes[full_bytes] & mask) != (rule.network[full_bytes] & mask)) {
                continue;
            }
        }
        return true;
    }
    return false;
}

enum class WgTransport : uint8_t {
    Udp = 0,
    FakeTcp = 1,
};

struct ParsedWgLinkConfig {
    std::string name;
    LinkMode mode{LinkMode::Dial};
    WgTransport transport{WgTransport::Udp};
    std::string address;
    uint16_t port{0};
    std::string listen;
    uint16_t listen_port{0};
    uint16_t mtu{1360};
    uint32_t probe_timeout_ms{15000};
    uint16_t persistent_keepalive_sec{0};
    uint32_t rekey_after_sec{kRekeyAfterTimeSec};
    uint32_t reject_after_sec{kRejectAfterTimeSec};
    std::array<uint8_t, 3> reserved{0, 0, 0};
    std::vector<AllowCidr> allow_from;

    std::string private_key_file;
    std::string psk_file;
    bool has_inline_private_key{false};
    bool has_inline_psk{false};
    PrivateKey local_private{};
    PublicKey local_public{};
    PublicKey peer_public{};
    std::array<uint8_t, kKeySize> psk{};
};

bool parse_and_validate_wg_link(const LinkSpec& spec,
                                bool load_files,
                                ParsedWgLinkConfig& out,
                                LinkDefaults* defaults_out,
                                std::string& error) {
    const std::string prefix = "link " + spec.name + ": ";
    if (spec.via.has_value()) {
        error = prefix + "wireguard links do not support via";
        return false;
    }
    if (spec.p2p_enabled) {
        error = prefix + "wireguard links do not support p2p";
        return false;
    }
    if (spec.reliability.has_value() && spec.reliability->enabled) {
        error = prefix + "wireguard links do not support reliability FEC";
        return false;
    }
    if (spec.streams_explicit && spec.streams != 1) {
        error = prefix + "wireguard links use a single UDP transport (streams must be 1)";
        return false;
    }
    if (spec.mtu < kMinWgLinkMtu || spec.mtu > kMaxWgLinkMtu) {
        error = prefix + "mtu must be in 1280..9000";
        return false;
    }

    const uint16_t eff_listen_port =
        (spec.mode == LinkMode::Dial)
            ? spec.listen_port
            : ((spec.listen_port != 0) ? spec.listen_port : spec.port);
    if (spec.mode == LinkMode::Dial) {
        if (spec.address.empty() || spec.port == 0) {
            error = prefix + "dial mode requires address and nonzero port";
            return false;
        }
    } else if (spec.mode == LinkMode::Listen) {
        if (eff_listen_port == 0) {
            error = prefix + "listen mode requires nonzero listenPort/port";
            return false;
        }
        if (dns_wire::ip_literal_family(strip_ip_brackets(spec.listen)) == 0) {
            error = prefix + "listen mode requires a literal IPv4 or IPv6 listen address";
            return false;
        }
    } else {
        if (spec.address.empty() || spec.port == 0 || eff_listen_port == 0) {
            error = prefix + "both mode requires address, port, and listenPort";
            return false;
        }
        if (dns_wire::ip_literal_family(strip_ip_brackets(spec.listen)) == 0) {
            error = prefix + "both mode requires a literal IPv4 or IPv6 listen address";
            return false;
        }
    }

    if (!spec.settings.is_object()) {
        error = prefix + "settings must be a JSON object";
        return false;
    }
    static const std::set<std::string> kAllowedSettings = {
        "transport",
        "privateKey", "secretKey", "privateKeyFile",
        "peerPublicKey", "publicKey",
        "presharedKey", "psk", "pskFile",
        "persistentKeepalive", "rekeyAfterSec", "rejectAfterSec", "reserved",
    };
    for (auto it = spec.settings.begin(); it != spec.settings.end(); ++it) {
        if (kAllowedSettings.count(it.key()) == 0) {
            error = prefix + "unknown wireguard setting '" + it.key() + "'";
            return false;
        }
    }

    out = ParsedWgLinkConfig{};
    out.name = spec.name;
    out.mode = spec.mode;
    out.address = spec.address;
    out.port = spec.port;
    out.listen = strip_ip_brackets(spec.listen);
    out.listen_port = eff_listen_port;
    out.mtu = spec.mtu;
    out.probe_timeout_ms =
        (spec.probe_timeout_ms > 0) ? spec.probe_timeout_ms : ((kKeepaliveTimeoutSec + kRekeyTimeoutSec) * 1000u);
    out.persistent_keepalive_sec = (spec.mode == LinkMode::Listen) ? 0u : 25u;

    for (const auto& entry : spec.allow_from) {
        AllowCidr rule{};
        if (!parse_allow_cidr(entry, rule)) {
            error = prefix + "invalid allowFrom entry '" + entry + "'";
            return false;
        }
        out.allow_from.push_back(rule);
    }

    const auto& s = spec.settings;
    if (s.contains("transport")) {
        if (!s["transport"].is_string()) {
            error = prefix + "transport must be a string ('udp' or 'faketcp')";
            return false;
        }
        const std::string t = s["transport"].get<std::string>();
        if (t == "udp") {
            out.transport = WgTransport::Udp;
        } else if (t == "faketcp") {
            out.transport = WgTransport::FakeTcp;
        } else {
            error = prefix + "transport must be 'udp' or 'faketcp'";
            return false;
        }
    }
    const bool has_priv_inline_a = s.contains("privateKey");
    const bool has_priv_inline_b = s.contains("secretKey");
    const bool has_priv_file = s.contains("privateKeyFile");
    const int priv_sources =
        (has_priv_inline_a ? 1 : 0) + (has_priv_inline_b ? 1 : 0) + (has_priv_file ? 1 : 0);
    if (priv_sources != 1) {
        error = prefix + "specify exactly one of privateKeyFile or privateKey";
        return false;
    }
    if (has_priv_file) {
        if (!s["privateKeyFile"].is_string() || s["privateKeyFile"].get<std::string>().empty()) {
            error = prefix + "privateKeyFile must be a non-empty string";
            return false;
        }
        out.private_key_file = s["privateKeyFile"].get<std::string>();
    } else {
        const auto& v = has_priv_inline_a ? s["privateKey"] : s["secretKey"];
        if (!v.is_string()) {
            error = prefix + "privateKey must be a string";
            return false;
        }
        auto parsed = parse_key_b64(trim_ascii(v.get<std::string>()));
        if (!parsed.has_value()) {
            error = prefix + "privateKey must be a valid 32-byte base64 or hex key";
            return false;
        }
        out.local_private.bytes = *parsed;
        out.has_inline_private_key = true;
    }

    const bool has_peer_a = s.contains("peerPublicKey");
    const bool has_peer_b = s.contains("publicKey");
    if ((has_peer_a ? 1 : 0) + (has_peer_b ? 1 : 0) != 1) {
        error = prefix + "specify exactly one of peerPublicKey or publicKey";
        return false;
    }
    {
        const auto& v = has_peer_a ? s["peerPublicKey"] : s["publicKey"];
        if (!v.is_string()) {
            error = prefix + "peerPublicKey must be a string";
            return false;
        }
        auto parsed = parse_key_b64(trim_ascii(v.get<std::string>()));
        if (!parsed.has_value()) {
            error = prefix + "peerPublicKey must be a valid 32-byte base64 or hex key";
            return false;
        }
        out.peer_public.bytes = *parsed;
    }

    const bool has_psk_a = s.contains("presharedKey");
    const bool has_psk_b = s.contains("psk");
    const bool has_psk_file = s.contains("pskFile");
    const int psk_sources =
        (has_psk_a ? 1 : 0) + (has_psk_b ? 1 : 0) + (has_psk_file ? 1 : 0);
    if (psk_sources > 1) {
        error = prefix + "specify at most one of pskFile, presharedKey, or psk";
        return false;
    }
    if (has_psk_file) {
        if (!s["pskFile"].is_string() || s["pskFile"].get<std::string>().empty()) {
            error = prefix + "pskFile must be a non-empty string";
            return false;
        }
        out.psk_file = s["pskFile"].get<std::string>();
    } else if (has_psk_a || has_psk_b) {
        const auto& v = has_psk_a ? s["presharedKey"] : s["psk"];
        if (!v.is_string()) {
            error = prefix + "presharedKey must be a string";
            return false;
        }
        const std::string trimmed = trim_ascii(v.get<std::string>());
        if (!trimmed.empty()) {
            auto parsed = parse_key_b64(trimmed);
            if (!parsed.has_value()) {
                error = prefix + "presharedKey must be a valid 32-byte base64 or hex key";
                return false;
            }
            out.psk = *parsed;
            out.has_inline_psk = true;
        }
    }

    if (s.contains("persistentKeepalive")) {
        uint64_t ka = 0;
        if (!read_strict_u64(s["persistentKeepalive"], ka) || ka > 65535u) {
            error = prefix + "persistentKeepalive must be in 0..65535";
            return false;
        }
        out.persistent_keepalive_sec = static_cast<uint16_t>(ka);
    }
    if (s.contains("rekeyAfterSec")) {
        uint64_t r = 0;
        if (!read_strict_u64(s["rekeyAfterSec"], r) || r < 5u || r > 3600u) {
            error = prefix + "rekeyAfterSec must be in 5..3600";
            return false;
        }
        out.rekey_after_sec = static_cast<uint32_t>(r);
    }
    if (s.contains("rejectAfterSec")) {
        uint64_t r = 0;
        if (!read_strict_u64(s["rejectAfterSec"], r) || r < 10u || r > 7200u) {
            error = prefix + "rejectAfterSec must be in 10..7200";
            return false;
        }
        out.reject_after_sec = static_cast<uint32_t>(r);
    }
    if (out.reject_after_sec <= out.rekey_after_sec) {
        error = prefix + "rejectAfterSec must be greater than rekeyAfterSec";
        return false;
    }
    if (s.contains("reserved")) {
        if (!s["reserved"].is_array() || s["reserved"].size() != 3) {
            error = prefix + "reserved must be an array of 3 bytes";
            return false;
        }
        for (size_t i = 0; i < 3; ++i) {
            uint64_t b = 0;
            if (!read_strict_u64(s["reserved"][i], b) || b > 255u) {
                error = prefix + "reserved entries must be integers in 0..255";
                return false;
            }
            out.reserved[i] = static_cast<uint8_t>(b);
        }
    }

    if (out.has_inline_private_key) {
        out.local_public = public_of(out.local_private);
        if (out.local_public == out.peer_public) {
            error = prefix + "peerPublicKey cannot equal the local public key";
            return false;
        }
    }

    if (load_files) {
        if (!out.private_key_file.empty()) {
            if (!load_key_file_32(spec.name, "privateKeyFile", out.private_key_file,
                                  out.local_private.bytes, error)) {
                return false;
            }
            out.local_public = public_of(out.local_private);
            if (out.local_public == out.peer_public) {
                OPENSSL_cleanse(out.local_private.bytes.data(), out.local_private.bytes.size());
                error = prefix + "peerPublicKey cannot equal the local public key";
                return false;
            }
        }
        if (!out.psk_file.empty()) {
            if (!load_key_file_32(spec.name, "pskFile", out.psk_file, out.psk, error)) {
                OPENSSL_cleanse(out.local_private.bytes.data(), out.local_private.bytes.size());
                return false;
            }
        }
    }

    if (defaults_out != nullptr) {
        defaults_out->streams = 1;
        defaults_out->probe_interval_ms = 1000;
        defaults_out->probe_timeout_ms = 3000;
        defaults_out->fast_failover_ms = 1500;
        defaults_out->bgp_keepalive_sec = 60;
        defaults_out->bgp_hold_time_sec = 180;
    }
    return true;
}

bool resolve_udp_endpoint(const std::string& host, uint16_t port, ResolvedEndpoint& out) noexcept {
    if (parse_ip_endpoint(host, port, out)) return true;

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* res = nullptr;
    const std::string port_str = std::to_string(port);
    if (::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || res == nullptr) {
        return false;
    }

    ResolvedEndpoint first_v4{};
    ResolvedEndpoint first_v6{};
    bool has_v4 = false;
    bool has_v6 = false;
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
        if (p->ai_family == AF_INET && p->ai_addrlen >= sizeof(sockaddr_in) && !has_v4) {
            std::memcpy(&first_v4.addr.v4, p->ai_addr, sizeof(sockaddr_in));
            first_v4.len = sizeof(sockaddr_in);
            first_v4.family = AF_INET;
            has_v4 = true;
        } else if (p->ai_family == AF_INET6 && p->ai_addrlen >= sizeof(sockaddr_in6) && !has_v6) {
            std::memcpy(&first_v6.addr.v6, p->ai_addr, sizeof(sockaddr_in6));
            first_v6.len = sizeof(sockaddr_in6);
            first_v6.family = AF_INET6;
            has_v6 = true;
        }
    }
    ::freeaddrinfo(res);

    if (has_v4 && can_route_endpoint(first_v4)) {
        out = first_v4;
        return true;
    }
    if (has_v6 && can_route_endpoint(first_v6)) {
        out = first_v6;
        return true;
    }
    if (has_v4) {
        out = first_v4;
        return true;
    }
    if (has_v6) {
        out = first_v6;
        return true;
    }
    return false;
}

int bind_udp_listener(const std::string& listen_ip,
                      uint16_t port,
                      int& family_out,
                      bool& dual_stack_out,
                      std::string& error) {
    ResolvedEndpoint bind_ep{};
    if (!parse_ip_endpoint(listen_ip, port, bind_ep)) {
        error = "invalid listen IP";
        return -1;
    }
    const int fd = ::socket(bind_ep.family, SOCK_DGRAM, 0);
    if (fd < 0) {
        error = "socket() failed";
        return -1;
    }
    set_nosigpipe(fd);
    const int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    dual_stack_out = false;
    if (bind_ep.family == AF_INET6) {
        const bool is_any_v6 = IN6_IS_ADDR_UNSPECIFIED(&bind_ep.addr.v6.sin6_addr);
        const int v6only = is_any_v6 ? 0 : 1;
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) == 0 && is_any_v6) {
            dual_stack_out = true;
        }
    }
    set_udp_socket_buffers(fd);

    if (::bind(fd, &bind_ep.addr.sa, bind_ep.len) != 0) {
        const int saved = errno;
        ::close(fd);
        error = "bind(" + listen_ip + ":" + std::to_string(port) + ") failed: errno=" +
                std::to_string(saved);
        return -1;
    }
    if (!set_nonblocking(fd)) {
        ::close(fd);
        error = "failed to set nonblocking UDP socket";
        return -1;
    }
    family_out = bind_ep.family;
    return fd;
}

void adapt_dest_for_socket(int sock_family,
                           bool dual_stack,
                           SockAddr& dst,
                           socklen_t& dst_len) noexcept {
    if (sock_family == AF_INET6 && dual_stack && dst.sa.sa_family == AF_INET) {
        const sockaddr_in orig = dst.v4;
        std::memset(&dst.v6, 0, sizeof(dst.v6));
        dst.v6.sin6_family = AF_INET6;
        dst.v6.sin6_port = orig.sin_port;
        uint8_t* b = reinterpret_cast<uint8_t*>(&dst.v6.sin6_addr);
        b[10] = 0xff;
        b[11] = 0xff;
        std::memcpy(b + 12, &orig.sin_addr, 4);
        dst_len = sizeof(sockaddr_in6);
    }
}

bool trim_wg_ip_padding(std::span<const uint8_t> padded,
                        std::span<const uint8_t>& out_pkt) noexcept {
    if (padded.size() < 20) return false;
    const uint8_t ver = padded[0] >> 4;
    if (ver == 4) {
        const uint8_t ihl = static_cast<uint8_t>((padded[0] & 0x0fu) * 4u);
        if (ihl < 20) return false;
        const uint16_t total_len =
            static_cast<uint16_t>((uint16_t(padded[2]) << 8) | uint16_t(padded[3]));
        if (total_len < ihl || total_len > padded.size()) return false;
        out_pkt = padded.subspan(0, total_len);
        return true;
    }
    if (ver == 6) {
        if (padded.size() < 40) return false;
        const uint16_t payload_len =
            static_cast<uint16_t>((uint16_t(padded[4]) << 8) | uint16_t(padded[5]));
        const size_t total_len = 40u + static_cast<size_t>(payload_len);
        if (total_len > padded.size()) return false;
        out_pkt = padded.subspan(0, total_len);
        return true;
    }
    return false;
}

inline uint32_t read_be32(const uint8_t* p) noexcept {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

inline uint16_t read_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | uint16_t(p[1]));
}

inline bool is_internal_bgp_packet(std::span<const uint8_t> pkt) noexcept {
    if (pkt.size() < 40) return false;
    if ((pkt[0] >> 4) != 4 || pkt[9] != 6) return false;
    const uint32_t src = read_be32(pkt.data() + 12);
    const uint32_t dst = read_be32(pkt.data() + 16);
    if (!((src == kBgpIpLowHostOrder && dst == kBgpIpHighHostOrder) ||
          (src == kBgpIpHighHostOrder && dst == kBgpIpLowHostOrder))) {
        return false;
    }
    const uint8_t ihl = static_cast<uint8_t>((pkt[0] & 0x0fu) * 4u);
    if (pkt.size() < static_cast<size_t>(ihl) + 4u) return false;
    const uint16_t sport = read_be16(pkt.data() + ihl);
    const uint16_t dport = read_be16(pkt.data() + ihl + 2);
    return sport == kBgpTcpPort || dport == kBgpTcpPort;
}

inline uint32_t read_le32(const uint8_t* p) noexcept {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

#ifdef __linux__
TxBatch& tls_wave_tx_batch() noexcept {
    thread_local TxBatch batch{};
    return batch;
}

void flush_tls_wave_tx_batch() noexcept {
    tls_wave_tx_batch().flush();
}
#endif

int64_t steady_now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               Clock::now().time_since_epoch())
        .count();
}

int64_t tp_to_ns(Clock::time_point tp) noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(tp.time_since_epoch()).count();
}

std::atomic<uint64_t> g_next_wg_link_id{1};

struct TlsWgSessionSlot {
    uint64_t link_id{0};
    uint64_t generation{0};
    uint32_t pin_depth{0};
    std::shared_ptr<const void> session;
};

thread_local std::array<TlsWgSessionSlot, 16> g_tls_wg_session_cache{};

inline bool same_sockaddr_ip_port(const sockaddr_storage& a,
                                  socklen_t alen,
                                  const sockaddr_storage& b,
                                  socklen_t blen) noexcept {
    if (alen == 0 || alen != blen || a.ss_family != b.ss_family) return false;
    if (a.ss_family == AF_INET) {
        const auto* sa = reinterpret_cast<const sockaddr_in*>(&a);
        const auto* sb = reinterpret_cast<const sockaddr_in*>(&b);
        return sa->sin_port == sb->sin_port && sa->sin_addr.s_addr == sb->sin_addr.s_addr;
    }
    if (a.ss_family == AF_INET6) {
        const auto* sa = reinterpret_cast<const sockaddr_in6*>(&a);
        const auto* sb = reinterpret_cast<const sockaddr_in6*>(&b);
        return sa->sin6_port == sb->sin6_port &&
               std::memcmp(&sa->sin6_addr, &sb->sin6_addr, 16) == 0;
    }
    return false;
}

class WgPeerLink final : public PeerLink {
public:
    WgPeerLink(ParsedWgLinkConfig cfg, Stats& stats)
        : cfg_(std::move(cfg)),
          uplink_bytes_counter_(stats.counter_handle("link>>>" + cfg_.name + ">>>traffic>>>uplink")),
          downlink_bytes_counter_(
              stats.counter_handle("link>>>" + cfg_.name + ">>>traffic>>>downlink")),
          prefer_initiate_(cfg_.local_public.bytes < cfg_.peer_public.bytes),
          is_bgp_dialer_(cfg_.local_public.bytes > cfg_.peer_public.bytes),
          local_bgp_ip_(*stack::IpAddr::parse(is_bgp_dialer_ ? "169.254.254.2" : "169.254.254.1")),
          peer_bgp_ip_(*stack::IpAddr::parse(is_bgp_dialer_ ? "169.254.254.1" : "169.254.254.2")),
          local_bgp_ip_str_(local_bgp_ip_.to_string()),
          bgp_channel_(*this) {
        uint32_t seed = 0x100u;
        if (RAND_bytes(reinterpret_cast<uint8_t*>(&seed), sizeof(seed)) == 1 && seed != 0) {
            next_index_ = seed;
        }
        mac1_key_local_ = mac1_key_for(cfg_.local_public);
        uint16_t port_seed = 0;
        if (RAND_bytes(reinterpret_cast<uint8_t*>(&port_seed), sizeof(port_seed)) == 1) {
            bgp_next_port_ = static_cast<uint16_t>(kBgpDialPortMin + (port_seed % kBgpDialPortSpan));
        }
    }

    ~WgPeerLink() override {
        stop();
        auto& slot = g_tls_wg_session_cache[link_id_ & 15u];
        if (slot.link_id == link_id_ && slot.pin_depth == 0) {
            slot.link_id = 0;
            slot.generation = 0;
            slot.session.reset();
        }
        OPENSSL_cleanse(cfg_.local_private.bytes.data(), cfg_.local_private.bytes.size());
        OPENSSL_cleanse(cfg_.psk.data(), cfg_.psk.size());
        OPENSSL_cleanse(mac1_key_local_.data(), mac1_key_local_.size());
    }

    bool start(std::string& error) {
        if (!wakeup_.open()) {
            error = "failed to create wakeup pipe";
            return false;
        }

        if (cfg_.transport == WgTransport::FakeTcp) {
            if (cfg_.mode == LinkMode::Listen || cfg_.mode == LinkMode::Both) {
                faketcp_local_port_ = cfg_.listen_port;
            } else if (cfg_.listen_port != 0) {
                faketcp_local_port_ = cfg_.listen_port;
            } else {
                uint16_t rp = 0;
                if (RAND_bytes(reinterpret_cast<uint8_t*>(&rp), sizeof(rp)) != 1) rp = 12345;
                faketcp_local_port_ = static_cast<uint16_t>(40000u + (rp % 20000u));
            }

            ResolvedEndpoint peer_ep{};
            bool has_peer_ep = false;
            if (cfg_.mode == LinkMode::Dial || cfg_.mode == LinkMode::Both) {
                has_peer_ep = resolve_udp_endpoint(cfg_.address, cfg_.port, peer_ep);
                last_dns_resolve_at_ = Clock::now();
            }

            int fam = AF_INET;
            std::string bind_ip;
            if (cfg_.mode == LinkMode::Listen) {
                ResolvedEndpoint lep{};
                if (!parse_ip_endpoint(cfg_.listen, 0, lep)) {
                    wakeup_.reset();
                    error = "invalid listen IP for faketcp";
                    return false;
                }
                fam = lep.family;
                bind_ip = cfg_.listen;
                store_local_ip_if_non_wildcard(lep);
            } else if (cfg_.mode == LinkMode::Both) {
                ResolvedEndpoint lep{};
                if (!parse_ip_endpoint(cfg_.listen, 0, lep)) {
                    wakeup_.reset();
                    error = "invalid listen IP for faketcp";
                    return false;
                }
                const bool listen_any_v6 =
                    (lep.family == AF_INET6 && IN6_IS_ADDR_UNSPECIFIED(&lep.addr.v6.sin6_addr));
                const bool listen_any_v4 =
                    (lep.family == AF_INET && lep.addr.v4.sin_addr.s_addr == htonl(INADDR_ANY));
                if (has_peer_ep && (listen_any_v6 || listen_any_v4)) {
                    fam = peer_ep.family;
                    bind_ip = (fam == AF_INET6) ? "::" : "0.0.0.0";
                } else {
                    fam = lep.family;
                    bind_ip = cfg_.listen;
                    store_local_ip_if_non_wildcard(lep);
                }
                if (has_peer_ep && peer_ep.family != fam) {
                    wakeup_.reset();
                    error = "faketcp listen IP family does not match peer address family";
                    return false;
                }
            } else {
                if (!has_peer_ep) {
                    wakeup_.reset();
                    error = "faketcp dial mode could not resolve peer address";
                    return false;
                }
                fam = peer_ep.family;
            }

            const uint16_t filter_peer_port =
                (cfg_.mode == LinkMode::Listen) ? 0u : cfg_.port;
            const int raw_fd = open_faketcp_raw_socket(
                fam, bind_ip, faketcp_local_port_, filter_peer_port, error);
            if (raw_fd < 0) {
                wakeup_.reset();
                return false;
            }
            bound_family_ = fam;
            bound_dual_stack_ = false;
            bound_fd_.store(raw_fd, std::memory_order_release);

            if (has_peer_ep) {
                peer_endpoint_.update_if_changed(&peer_ep.addr.sa, peer_ep.len);
                refresh_faketcp_local_ip(peer_ep.addr, peer_ep.len);
            }
        } else {
            if (cfg_.mode == LinkMode::Listen || cfg_.mode == LinkMode::Both) {
                int fam = 0;
                bool ds = false;
                const int fd = bind_udp_listener(cfg_.listen, cfg_.listen_port, fam, ds, error);
                if (fd < 0) {
                    wakeup_.reset();
                    return false;
                }
                bound_family_ = fam;
                bound_dual_stack_ = ds;
                bound_fd_.store(fd, std::memory_order_release);
            }

            if (cfg_.mode == LinkMode::Dial || cfg_.mode == LinkMode::Both) {
                ResolvedEndpoint ep{};
                if (resolve_udp_endpoint(cfg_.address, cfg_.port, ep)) {
                    peer_endpoint_.update_if_changed(&ep.addr.sa, ep.len);
                    if (cfg_.mode == LinkMode::Dial) {
                        (void)dial_sockets_.ensure(ep.family, wakeup_);
                    }
                }
                last_dns_resolve_at_ = Clock::now();
            }
        }

        bgp_stack_ = std::make_unique<stack::UserSpaceStack>(
            std::min<uint16_t>(cfg_.mtu, 1420u),
            [this](uint64_t, std::vector<uint8_t> ip_pkt) {
                this->send_internal_bgp_packet(ip_pkt);
            },
            [this](uint64_t, Destination dest, std::shared_ptr<stack::TunnelStream> stream) {
                this->on_incoming_bgp_flow(dest, std::move(stream));
            });

        boot_time_ = Clock::now();
        coarse_now_ns_.store(tp_to_ns(boot_time_), std::memory_order_release);
        io_thread_ = CompactThread([this]() { this->io_loop(); });
        return true;
    }

    bool send_ip_packet(std::span<const uint8_t> ip_packet, uint32_t flow_hash) override {
        (void)flow_hash;
        if (stopped_.load(std::memory_order_acquire) || ip_packet.size() < 20 ||
            ip_packet.size() > cfg_.mtu) {
            return false;
        }
        const uint8_t ver = ip_packet[0] >> 4;
        if (ver != 4 && ver != 6) return false;
        return send_wire_ip_packet(ip_packet, /*is_user_data=*/true);
    }

    uint16_t effective_mtu() const override { return cfg_.mtu; }

    bool is_datagram_transport() const noexcept override { return true; }

    void set_packet_sink(PacketSinkFn sink) override {
        auto wrapped = sink ? std::make_shared<const PacketSinkFn>(std::move(sink)) : nullptr;
        std::lock_guard<std::mutex> lock(cb_mu_);
        sink_ptr_ = std::move(wrapped);
        sink_gen_.fetch_add(1, std::memory_order_release);
    }

    void set_state_callback(StateCallbackFn on_state) override {
        LinkMetrics snap{};
        StateCallbackFn cb;
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            state_callback_ = std::move(on_state);
            cb = state_callback_;
        }
        if (cb) {
            snap = metrics();
            cb(snap);
        }
    }

    BgpByteChannel& bgp_channel() override { return bgp_channel_; }

    LinkMetrics metrics() const override {
        LinkMetrics m{};
        {
            std::lock_guard<std::mutex> lock(metrics_mu_);
            m = metrics_;
        }
        m.tx_packets = tx_packets_.load(std::memory_order_relaxed);
        m.rx_packets = rx_packets_.load(std::memory_order_relaxed);
        m.tx_queue_drops = tx_queue_drops_.load(std::memory_order_relaxed);
        return m;
    }

    bool fast_data_ready() const noexcept override {
        return fast_data_ready_.load(std::memory_order_acquire);
    }

    bool fast_congested() const noexcept override { return false; }

    uint32_t fast_rtt_us() const noexcept override {
        return rtt_us_.load(std::memory_order_relaxed);
    }

    void stop() override {
        if (stopped_.exchange(true, std::memory_order_acq_rel)) return;
        fast_data_ready_.store(false, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            sink_ptr_.reset();
            sink_gen_.fetch_add(1, std::memory_order_release);
            state_callback_ = {};
        }
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            bgp_event_cb_ = {};
        }
        wakeup_.signal();
        if (io_thread_.joinable()) {
            io_thread_.join();
        }
        local_sink_.reset();
        {
            std::shared_ptr<stack::TunnelStream> s1;
            std::shared_ptr<stack::TunnelStream> s2;
            {
                std::lock_guard<std::mutex> lock(bgp_mu_);
                s1 = std::move(bgp_stream_);
                s2 = std::move(pending_bgp_stream_);
                bgp_open_.store(false, std::memory_order_release);
            }
            if (s1) s1->abort();
            if (s2) s2->abort();
        }
        if (bgp_stack_) {
            bgp_stack_->close_all();
            bgp_stack_.reset();
        }
        {
            std::lock_guard<std::mutex> lock(session_pub_mu_);
            published_active_.reset();
            published_gen_.fetch_add(1, std::memory_order_release);
        }
        active_.reset();
        previous_.reset();
        next_.reset();
        pending_init_.reset();
        const int fd = bound_fd_.exchange(-1, std::memory_order_acq_rel);
        if (fd >= 0) ::close(fd);
        dial_sockets_.reset();
        wakeup_.reset();
    }

private:
    struct ActiveSession {
        uint32_t local_index{0};
        uint32_t peer_index{0};
        std::shared_ptr<TransportAead> aead;
        Clock::time_point established_at{};
        int64_t rekey_at_ns{0};
        int64_t reject_at_ns{0};
        bool initiated_by_us{false};

        alignas(64) std::atomic<uint64_t> send_counter{0};
        // Accessed exclusively on the single io_loop thread.
        alignas(64) ReplayWindow replay{};

        bool is_valid(Clock::time_point now, std::chrono::seconds reject_after) const noexcept {
            return (now - established_at) < reject_after &&
                   send_counter.load(std::memory_order_relaxed) <
                       ReplayWindow::kRejectAfterMessages;
        }

        bool is_valid_ns(int64_t now_ns) const noexcept {
            return now_ns < reject_at_ns &&
                   send_counter.load(std::memory_order_relaxed) <
                       ReplayWindow::kRejectAfterMessages;
        }

        bool needs_rekey(Clock::time_point now,
                         std::chrono::seconds rekey_after,
                         uint64_t counter) const noexcept {
            return (now - established_at) >= rekey_after || counter >= kRekeyAfterMessages;
        }

        bool needs_rekey_ns(int64_t now_ns, uint64_t counter) const noexcept {
            return now_ns >= rekey_at_ns || counter >= kRekeyAfterMessages;
        }

        bool next_send_counter(uint64_t& out) noexcept {
            const uint64_t cur = send_counter.fetch_add(1, std::memory_order_relaxed);
            if (cur >= ReplayWindow::kRejectAfterMessages) return false;
            out = cur;
            return true;
        }
    };

    struct PendingInit {
        InitiatorHandshake state{};
        Clock::time_point sent_at{};
    };

    class WgBgpChannel final : public BgpByteChannel {
    public:
        explicit WgBgpChannel(WgPeerLink& parent) : parent_(parent) {}

        size_t try_write(std::span<const uint8_t> bytes) override {
            return parent_.bgp_try_write(bytes);
        }
        size_t try_read(std::span<uint8_t> out) override {
            return parent_.bgp_try_read(out);
        }
        bool session_open() const override {
            return parent_.bgp_open_.load(std::memory_order_acquire);
        }
        uint64_t session_epoch() const override {
            return parent_.bgp_epoch_.load(std::memory_order_acquire);
        }
        void reset_session() override { parent_.bgp_request_reset(); }
        void set_event_callback(std::function<void()> on_event) override {
            parent_.bgp_set_event_callback(std::move(on_event));
        }

    private:
        WgPeerLink& parent_;
    };

    int select_tx_fd(int dest_family) const noexcept {
        if (cfg_.transport == WgTransport::FakeTcp) {
            return (dest_family == bound_family_)
                       ? bound_fd_.load(std::memory_order_acquire)
                       : -1;
        }
        if (cfg_.mode == LinkMode::Dial) {
            return dial_sockets_.fd(dest_family);
        }
        return bound_fd_.load(std::memory_order_acquire);
    }

    void store_faketcp_local_ip(const uint8_t ip[16]) noexcept {
        uint64_t lo = 0;
        uint64_t hi = 0;
        std::memcpy(&lo, ip, 8);
        std::memcpy(&hi, ip + 8, 8);
        const uint32_t seq = faketcp_local_ip_seq_.load(std::memory_order_relaxed);
        faketcp_local_ip_seq_.store(seq + 1u, std::memory_order_release);
        faketcp_local_ip_lo_.store(lo, std::memory_order_relaxed);
        faketcp_local_ip_hi_.store(hi, std::memory_order_relaxed);
        faketcp_local_ip_seq_.store(seq + 2u, std::memory_order_release);
        faketcp_has_local_ip_.store(true, std::memory_order_release);
    }

    bool load_faketcp_local_ip(uint8_t out_ip[16]) const noexcept {
        if (!faketcp_has_local_ip_.load(std::memory_order_acquire)) return false;
        for (int tries = 0; tries < 8; ++tries) {
            const uint32_t s1 = faketcp_local_ip_seq_.load(std::memory_order_acquire);
            if (s1 & 1u) continue;
            const uint64_t lo = faketcp_local_ip_lo_.load(std::memory_order_relaxed);
            const uint64_t hi = faketcp_local_ip_hi_.load(std::memory_order_relaxed);
            const uint32_t s2 = faketcp_local_ip_seq_.load(std::memory_order_acquire);
            if (s1 == s2) {
                std::memcpy(out_ip, &lo, 8);
                std::memcpy(out_ip + 8, &hi, 8);
                return true;
            }
        }
        return false;
    }

    void store_local_ip_if_non_wildcard(const ResolvedEndpoint& lep) noexcept {
        uint8_t ip[16]{};
        if (lep.family == AF_INET) {
            if (lep.addr.v4.sin_addr.s_addr == htonl(INADDR_ANY)) return;
            std::memcpy(ip, &lep.addr.v4.sin_addr, 4);
            store_faketcp_local_ip(ip);
        } else if (lep.family == AF_INET6) {
            if (IN6_IS_ADDR_UNSPECIFIED(&lep.addr.v6.sin6_addr)) return;
            std::memcpy(ip, &lep.addr.v6.sin6_addr, 16);
            store_faketcp_local_ip(ip);
        }
    }

    void refresh_faketcp_local_ip(const SockAddr& peer, socklen_t peer_len) noexcept {
        uint8_t probed[16]{};
        if (probe_local_ip_for_peer(peer, peer_len, probed)) {
            store_faketcp_local_ip(probed);
        }
    }

    static bool extract_dst_ip_port(const SockAddr& dst,
                                    bool& is_v6,
                                    uint8_t ip_out[16],
                                    uint16_t& port_out) noexcept {
        std::memset(ip_out, 0, 16);
        if (dst.sa.sa_family == AF_INET) {
            is_v6 = false;
            std::memcpy(ip_out, &dst.v4.sin_addr, 4);
            port_out = ntohs(dst.v4.sin_port);
            return port_out != 0;
        }
        if (dst.sa.sa_family == AF_INET6) {
            is_v6 = true;
            std::memcpy(ip_out, &dst.v6.sin6_addr, 16);
            port_out = ntohs(dst.v6.sin6_port);
            return port_out != 0;
        }
        return false;
    }

    bool send_faketcp_control(int fd,
                              uint32_t seq,
                              uint32_t ack,
                              uint8_t flags,
                              const SockAddr& dst,
                              socklen_t dst_len) noexcept {
        (void)dst_len;
        if (fd < 0) return false;
        bool is_v6 = false;
        uint8_t dst_ip[16]{};
        uint16_t dst_port = 0;
        if (!extract_dst_ip_port(dst, is_v6, dst_ip, dst_port)) return false;
        uint8_t local_ip[16]{};
        if (!load_faketcp_local_ip(local_ip)) return false;

        uint32_t cur_seq = 0;
        uint32_t cur_ack = 0;
        uint16_t cur_wnd = 0;
        faketcp_session_.current_seq_ack(cur_seq, cur_ack, cur_wnd);
        alignas(8) uint8_t seg[kFakeTcpSynHdrLen + 8];
        const size_t seg_len = build_faketcp_segment(
            is_v6, local_ip, dst_ip, faketcp_local_port_, dst_port,
            seq, ack, flags, cur_wnd, nullptr, 0, seg, sizeof(seg));
        if (seg_len == 0) return false;

        socklen_t raw_len = 0;
        const SockAddr raw_dst = make_raw_dest_addr(dst, raw_len);
        ssize_t n = 0;
        do {
            n = ::sendto(fd, seg, seg_len, MSG_DONTWAIT, &raw_dst.sa, raw_len);
        } while (n < 0 && errno == EINTR);
        return n >= 0;
    }

    bool send_raw_datagram(int fd,
                           const uint8_t* data,
                           size_t len,
                           const SockAddr& raw_dst,
                           socklen_t raw_len,
                           bool allow_wave_batch) noexcept {
        if (fd < 0 || data == nullptr || len == 0) return false;

        if (cfg_.transport == WgTransport::FakeTcp) {
            bool is_v6 = false;
            uint8_t dst_ip[16]{};
            uint16_t dst_port = 0;
            if (!extract_dst_ip_port(raw_dst, is_v6, dst_ip, dst_port)) return false;
            uint8_t local_ip[16]{};
            if (!load_faketcp_local_ip(local_ip)) return false;

            uint32_t seq = 0;
            uint32_t ack = 0;
            uint16_t wnd = 0;
            faketcp_session_.allocate_tx_seq_ack(len, seq, ack, wnd);

            alignas(8) uint8_t seg_buf[kFakeTcpHdrLen + kMaxWgLinkMtu + kMinTransportSize + 48];
            // PSH|ACK flushes Linux NIC GRO after each datagram so SOCK_RAW never receives
            // coalesced multi-datagram segments with partial checksums.
            const size_t seg_len = build_faketcp_segment(
                is_v6, local_ip, dst_ip, faketcp_local_port_, dst_port,
                seq, ack, static_cast<uint8_t>(kFakeTcpPsh | kFakeTcpAck), wnd,
                data, len, seg_buf, sizeof(seg_buf));
            if (seg_len == 0) return false;

            socklen_t tx_len = 0;
            const SockAddr tx_dst = make_raw_dest_addr(raw_dst, tx_len);
            ssize_t n = 0;
            do {
                n = ::sendto(fd, seg_buf, seg_len, MSG_DONTWAIT, &tx_dst.sa, tx_len);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
                    tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
                }
                return false;
            }
            return true;
        }

        SockAddr dst = raw_dst;
        socklen_t dst_len = raw_len;
        if (cfg_.mode != LinkMode::Dial) {
            adapt_dest_for_socket(bound_family_, bound_dual_stack_, dst, dst_len);
        }

#ifdef __linux__
        if (allow_wave_batch && PeerLinkTxWave::active()) {
            if (PeerLinkTxWave::register_flush_hook(&flush_tls_wave_tx_batch)) {
                auto& batch = tls_wave_tx_batch();
                std::span<uint8_t> slot = batch.prepare(fd, len);
                if (slot.size() >= len) {
                    std::memcpy(slot.data(), data, len);
                    batch.commit(fd, len, dst, dst_len);
                    return true;
                }
            }
        }
#else
        (void)allow_wave_batch;
#endif

        ssize_t n = 0;
        do {
            n = ::sendto(fd, data, len, MSG_DONTWAIT, &dst.sa, dst_len);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
                tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
            }
            return false;
        }
        return true;
    }

    std::shared_ptr<ActiveSession> load_published_session_slow(uint64_t& out_gen) const noexcept {
        std::lock_guard<std::mutex> lock(session_pub_mu_);
        out_gen = published_gen_.load(std::memory_order_relaxed);
        return published_active_;
    }

    bool send_wire_ip_packet(std::span<const uint8_t> ip_packet, bool is_user_data) noexcept {
        // Lock-free thread-local generation-cached ActiveSession pin (zero mutex, zero refcount).
        struct ScopedSessionPin {
            TlsWgSessionSlot* pinned{nullptr};
            std::shared_ptr<ActiveSession> fallback_owner;
            ActiveSession* ptr{nullptr};
            ~ScopedSessionPin() {
                if (pinned != nullptr) --pinned->pin_depth;
            }
        } sess_guard;

        const uint64_t gen = published_gen_.load(std::memory_order_acquire);
        auto& slot = g_tls_wg_session_cache[link_id_ & 15u];
        if (slot.link_id == link_id_ && slot.generation == gen) [[likely]] {
            if (!slot.session) {
                if (is_user_data) tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
                return false;
            }
            ++slot.pin_depth;
            sess_guard.pinned = &slot;
            sess_guard.ptr = const_cast<ActiveSession*>(
                static_cast<const ActiveSession*>(slot.session.get()));
        } else {
            uint64_t fresh_gen = 0;
            auto fresh = load_published_session_slow(fresh_gen);
            if (slot.pin_depth == 0) {
                slot.link_id = link_id_;
                slot.generation = fresh_gen;
                slot.session = fresh;
                if (!fresh) {
                    if (is_user_data) tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
                    return false;
                }
                ++slot.pin_depth;
                sess_guard.pinned = &slot;
                sess_guard.ptr = fresh.get();
            } else {
                if (!fresh) {
                    if (is_user_data) tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
                    return false;
                }
                sess_guard.ptr = fresh.get();
                sess_guard.fallback_owner = std::move(fresh);
            }
        }
        ActiveSession* sess = sess_guard.ptr;
        if (sess == nullptr || !sess->aead) {
            if (is_user_data) tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }

        const int64_t now_ns = coarse_now_ns_.load(std::memory_order_relaxed);
        if (!sess->is_valid_ns(now_ns)) {
            wakeup_.signal();
            if (is_user_data) tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }

        SockAddr dst{};
        socklen_t dst_len = 0;
        if (!peer_endpoint_.load(dst, dst_len)) {
            if (is_user_data) tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        const int fd = select_tx_fd(dst.sa.sa_family);
        if (fd < 0) {
            if (is_user_data) tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }

        uint64_t counter = 0;
        if (!sess->next_send_counter(counter)) {
            wakeup_.signal();
            if (is_user_data) tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }

        alignas(8) uint8_t wire_stack[kMaxWgLinkMtu + kMinTransportSize + 32];
        const size_t wire_cap = sizeof(wire_stack);

#ifdef __linux__
        if (is_user_data && PeerLinkTxWave::active()) {
            const size_t tcp_prefix =
                (cfg_.transport == WgTransport::FakeTcp) ? kFakeTcpHdrLen : 0u;
            const size_t max_need =
                tcp_prefix + kTransportHeaderSize +
                ((ip_packet.size() + 15u) & ~size_t(15u)) + kTagSize;
            if (max_need <= wire_cap + kFakeTcpHdrLen &&
                PeerLinkTxWave::register_flush_hook(&flush_tls_wave_tx_batch)) {
                auto& batch = tls_wave_tx_batch();
                std::span<uint8_t> dst_buf = batch.prepare(fd, max_need);
                if (dst_buf.size() >= max_need) {
                    if (cfg_.transport == WgTransport::FakeTcp) {
                        bool is_v6 = false;
                        uint8_t dst_ip[16]{};
                        uint16_t dst_port = 0;
                        uint8_t local_ip[16]{};
                        if (extract_dst_ip_port(dst, is_v6, dst_ip, dst_port) &&
                            load_faketcp_local_ip(local_ip)) {
                            std::span<uint8_t> sealed = seal_transport_packet_direct(
                                sess->peer_index, counter, *sess->aead,
                                ip_packet.data(), ip_packet.size(), cfg_.mtu,
                                dst_buf.data() + kFakeTcpHdrLen,
                                dst_buf.size() - kFakeTcpHdrLen);
                            if (sealed.empty()) return false;
                            sealed[1] = cfg_.reserved[0];
                            sealed[2] = cfg_.reserved[1];
                            sealed[3] = cfg_.reserved[2];
                            uint32_t seq = 0;
                            uint32_t ack = 0;
                            uint16_t wnd = 0;
                            faketcp_session_.allocate_tx_seq_ack(sealed.size(), seq, ack, wnd);
                            const size_t seg_len = build_faketcp_segment(
                                is_v6, local_ip, dst_ip, faketcp_local_port_, dst_port,
                                seq, ack, static_cast<uint8_t>(kFakeTcpPsh | kFakeTcpAck), wnd,
                                dst_buf.data() + kFakeTcpHdrLen, sealed.size(),
                                dst_buf.data(), dst_buf.size());
                            if (seg_len == 0) return false;
                            socklen_t adj_len = 0;
                            const SockAddr adj_dst = make_raw_dest_addr(dst, adj_len);
                            batch.commit(fd, seg_len, adj_dst, adj_len);
                            tx_packets_.fetch_add(1, std::memory_order_relaxed);
                            if (uplink_bytes_counter_) {
                                uplink_bytes_counter_->fetch_add(ip_packet.size(),
                                                                 std::memory_order_relaxed);
                            }
                            last_tx_ns_.store(now_ns, std::memory_order_relaxed);
                            if (sess->needs_rekey_ns(now_ns, counter)) {
                                if (!rekey_requested_.exchange(true, std::memory_order_acq_rel)) {
                                    wakeup_.signal();
                                }
                            }
                            return true;
                        }
                    } else {
                        std::span<uint8_t> sealed = seal_transport_packet_direct(
                            sess->peer_index, counter, *sess->aead,
                            ip_packet.data(), ip_packet.size(), cfg_.mtu,
                            dst_buf.data(), dst_buf.size());
                        if (sealed.empty()) return false;
                        sealed[1] = cfg_.reserved[0];
                        sealed[2] = cfg_.reserved[1];
                        sealed[3] = cfg_.reserved[2];
                        SockAddr adj_dst = dst;
                        socklen_t adj_len = dst_len;
                        if (cfg_.mode != LinkMode::Dial) {
                            adapt_dest_for_socket(bound_family_, bound_dual_stack_, adj_dst, adj_len);
                        }
                        batch.commit(fd, sealed.size(), adj_dst, adj_len);
                        tx_packets_.fetch_add(1, std::memory_order_relaxed);
                        if (uplink_bytes_counter_) {
                            uplink_bytes_counter_->fetch_add(ip_packet.size(), std::memory_order_relaxed);
                        }
                        last_tx_ns_.store(now_ns, std::memory_order_relaxed);
                        if (sess->needs_rekey_ns(now_ns, counter)) {
                            if (!rekey_requested_.exchange(true, std::memory_order_acq_rel)) {
                                wakeup_.signal();
                            }
                        }
                        return true;
                    }
                }
            }
        }
#endif

        std::span<uint8_t> sealed = seal_transport_packet_direct(
            sess->peer_index, counter, *sess->aead,
            ip_packet.data(), ip_packet.size(), cfg_.mtu,
            wire_stack, wire_cap);
        if (sealed.empty()) return false;
        sealed[1] = cfg_.reserved[0];
        sealed[2] = cfg_.reserved[1];
        sealed[3] = cfg_.reserved[2];

        const bool ok = send_raw_datagram(fd, sealed.data(), sealed.size(), dst, dst_len, false);
        if (ok) {
            if (is_user_data) {
                tx_packets_.fetch_add(1, std::memory_order_relaxed);
                if (uplink_bytes_counter_) {
                    uplink_bytes_counter_->fetch_add(ip_packet.size(), std::memory_order_relaxed);
                }
            }
            last_tx_ns_.store(now_ns, std::memory_order_relaxed);
            if (sess->needs_rekey_ns(now_ns, counter)) {
                if (!rekey_requested_.exchange(true, std::memory_order_acq_rel)) {
                    wakeup_.signal();
                }
            }
        }
        return ok;
    }

    void send_keepalive_on_io(const std::shared_ptr<ActiveSession>& sess) noexcept {
        if (!sess || !sess->aead) return;
        SockAddr dst{};
        socklen_t dst_len = 0;
        if (!peer_endpoint_.load(dst, dst_len)) return;
        const int fd = select_tx_fd(dst.sa.sa_family);
        if (fd < 0) return;

        uint64_t counter = 0;
        if (!sess->next_send_counter(counter)) return;
        uint8_t wire[kMinTransportSize + 16];
        std::span<uint8_t> sealed = seal_transport_packet_direct(
            sess->peer_index, counter, *sess->aead, nullptr, 0, cfg_.mtu, wire, sizeof(wire));
        if (sealed.empty()) return;
        sealed[1] = cfg_.reserved[0];
        sealed[2] = cfg_.reserved[1];
        sealed[3] = cfg_.reserved[2];
        if (send_raw_datagram(fd, sealed.data(), sealed.size(), dst, dst_len, false)) {
            last_tx_ns_.store(steady_now_ns(), std::memory_order_relaxed);
            passive_ka_pending_ = false;
        }
    }

    void send_internal_bgp_packet(std::span<const uint8_t> ip_pkt) {
        if (stopped_.load(std::memory_order_acquire) || ip_pkt.empty()) return;
        (void)send_wire_ip_packet(ip_pkt, /*is_user_data=*/false);
    }

    void publish_active_session(std::shared_ptr<ActiveSession> next_active,
                                LinkActiveRole role) {
        active_ = std::move(next_active);
        {
            std::lock_guard<std::mutex> lock(session_pub_mu_);
            published_active_ = active_;
            published_gen_.fetch_add(1, std::memory_order_release);
        }
        const bool ready = (active_ != nullptr);
        fast_data_ready_.store(ready, std::memory_order_release);
        rekey_requested_.store(false, std::memory_order_release);
        if (ready) active_role_ = role;
        update_metrics_and_notify();
    }

    void update_metrics_and_notify() {
        LinkMetrics snap{};
        bool changed = false;
        {
            std::lock_guard<std::mutex> lock(metrics_mu_);
            const bool data_ok = fast_data_ready_.load(std::memory_order_acquire);
            const bool ctrl_ok = bgp_open_.load(std::memory_order_acquire);
            LinkHealthState next_state = LinkHealthState::Down;
            if (data_ok && ctrl_ok) {
                next_state = LinkHealthState::Ready;
            } else if (data_ok) {
                next_state = LinkHealthState::Binding;
            } else if (pending_init_.has_value()) {
                next_state = LinkHealthState::Recovering;
            }

            if (metrics_.state != next_state || metrics_.data_ready != data_ok ||
                metrics_.control_up != ctrl_ok || metrics_.active_role != active_role_ ||
                metrics_.active_data_slots != (data_ok ? 1u : 0u)) {
                changed = true;
            }
            metrics_.state = next_state;
            metrics_.active_role = active_role_;
            metrics_.control_up = ctrl_ok;
            metrics_.data_ready = data_ok;
            metrics_.congested = false;
            metrics_.carrier_sharing = CarrierSharing::Dedicated;
            metrics_.active_data_slots = data_ok ? 1u : 0u;
            metrics_.data_rtt_us = rtt_us_.load(std::memory_order_relaxed);
            metrics_.control_rtt_us = metrics_.data_rtt_us;
            snap = metrics_;
        }
        if (changed) {
            StateCallbackFn cb;
            {
                std::lock_guard<std::mutex> lock(cb_mu_);
                cb = state_callback_;
            }
            if (cb) {
                snap.tx_packets = tx_packets_.load(std::memory_order_relaxed);
                snap.rx_packets = rx_packets_.load(std::memory_order_relaxed);
                snap.tx_queue_drops = tx_queue_drops_.load(std::memory_order_relaxed);
                cb(snap);
            }
        }
    }

    void fire_bgp_event() {
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            cb = bgp_event_cb_;
        }
        if (cb) cb();
    }

    void on_incoming_bgp_flow(const Destination& dest,
                              std::shared_ptr<stack::TunnelStream> stream) {
        if (!stream) return;
        if (stopped_.load(std::memory_order_acquire) || is_bgp_dialer_ ||
            dest.transport != Transport::Tcp || dest.port != kBgpTcpPort ||
            dest.host != local_bgp_ip_str_) {
            stream->abort();
            return;
        }
        stream->set_idle_timeout_sec(kBgpIdleTimeoutSec);
        stream->set_event_callback([this]() { this->on_bgp_stream_event(); });

        std::shared_ptr<stack::TunnelStream> old_stream;
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            old_stream = std::move(bgp_stream_);
            bgp_stream_ = std::move(stream);
            bgp_epoch_.fetch_add(1, std::memory_order_acq_rel);
            bgp_open_.store(true, std::memory_order_release);
        }
        if (old_stream) old_stream->abort();
        update_metrics_and_notify();
        fire_bgp_event();
    }

    void maybe_start_bgp_dial(Clock::time_point now) {
        if (!is_bgp_dialer_ || !bgp_stack_ || !fast_data_ready_.load(std::memory_order_acquire)) {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            if (bgp_stream_ || pending_bgp_stream_) return;
        }
        if (last_bgp_dial_at_.time_since_epoch().count() != 0 &&
            (now - last_bgp_dial_at_) < std::chrono::milliseconds(kBgpDialRetryMs)) {
            return;
        }

        last_bgp_dial_at_ = now;
        const uint16_t src_port = bgp_next_port_;
        bgp_next_port_ = static_cast<uint16_t>(
            kBgpDialPortMin + ((bgp_next_port_ - kBgpDialPortMin + 1u) % kBgpDialPortSpan));
        const uint64_t attempt_id = ++bgp_attempt_seq_;

        auto stream = bgp_stack_->open_tcp_client_exact(
            local_bgp_ip_, src_port, peer_bgp_ip_, kBgpTcpPort,
            [this, attempt_id](bool connected) {
                this->on_bgp_dial_result(attempt_id, connected);
            },
            kBgpIdleTimeoutSec);
        if (!stream) return;

        bool already_connected = false;
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            if (bgp_attempt_ready_id_ == attempt_id) {
                bgp_attempt_ready_id_ = 0;
                if (bgp_attempt_ready_ok_) {
                    bgp_stream_ = stream;
                    already_connected = true;
                }
            } else {
                pending_bgp_attempt_id_ = attempt_id;
                pending_bgp_stream_ = stream;
            }
        }
        if (already_connected) {
            stream->set_event_callback([this]() { this->on_bgp_stream_event(); });
            bgp_epoch_.fetch_add(1, std::memory_order_acq_rel);
            bgp_open_.store(true, std::memory_order_release);
            update_metrics_and_notify();
            fire_bgp_event();
        }
    }

    void on_bgp_dial_result(uint64_t attempt_id, bool connected) {
        std::shared_ptr<stack::TunnelStream> established;
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            if (pending_bgp_attempt_id_ == attempt_id && pending_bgp_stream_) {
                auto s = std::move(pending_bgp_stream_);
                pending_bgp_attempt_id_ = 0;
                if (connected) {
                    bgp_stream_ = s;
                    established = std::move(s);
                }
            } else if (pending_bgp_attempt_id_ == 0 && !bgp_stream_) {
                // Synchronous completion before open_tcp_client_exact returned.
                bgp_attempt_ready_id_ = attempt_id;
                bgp_attempt_ready_ok_ = connected;
                return;
            }
        }
        if (established) {
            established->set_event_callback([this]() { this->on_bgp_stream_event(); });
            bgp_epoch_.fetch_add(1, std::memory_order_acq_rel);
            bgp_open_.store(true, std::memory_order_release);
            update_metrics_and_notify();
            fire_bgp_event();
        } else {
            wakeup_.signal();
        }
    }

    void reap_dead_bgp_stream() {
        std::shared_ptr<stack::TunnelStream> stream;
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            stream = bgp_stream_;
        }
        if (!stream) return;
        bool eof = false;
        bool err = false;
        (void)stream->try_read_nonblock(nullptr, 0, eof, err);
        if (eof || err) {
            drop_dead_bgp_stream(stream);
        }
    }

    void on_bgp_stream_event() {
        reap_dead_bgp_stream();
        fire_bgp_event();
    }

    size_t bgp_try_write(std::span<const uint8_t> bytes) {
        if (bytes.empty()) return 0;
        std::shared_ptr<stack::TunnelStream> stream;
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            stream = bgp_stream_;
        }
        if (!stream) return 0;
        bool err = false;
        const size_t n = stream->try_write_nonblock(bytes.data(), bytes.size(), err);
        if (err) {
            drop_dead_bgp_stream(stream);
            return 0;
        }
        return n;
    }

    size_t bgp_try_read(std::span<uint8_t> out) {
        if (out.empty()) return 0;
        std::shared_ptr<stack::TunnelStream> stream;
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            stream = bgp_stream_;
        }
        if (!stream) return 0;
        bool eof = false;
        bool err = false;
        const size_t n = stream->try_read_nonblock(out.data(), out.size(), eof, err);
        if (n == 0 && (eof || err)) {
            drop_dead_bgp_stream(stream);
        }
        return n;
    }

    void drop_dead_bgp_stream(const std::shared_ptr<stack::TunnelStream>& dead) {
        bool dropped = false;
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            if (bgp_stream_ == dead) {
                bgp_stream_.reset();
                bgp_open_.store(false, std::memory_order_release);
                dropped = true;
            }
        }
        if (dropped) {
            dead->abort();
            wakeup_.signal();
            update_metrics_and_notify();
            fire_bgp_event();
        }
    }

    void bgp_request_reset() {
        std::shared_ptr<stack::TunnelStream> s1;
        std::shared_ptr<stack::TunnelStream> s2;
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            s1 = std::move(bgp_stream_);
            s2 = std::move(pending_bgp_stream_);
            pending_bgp_attempt_id_ = 0;
            bgp_open_.store(false, std::memory_order_release);
        }
        if (s1) s1->abort();
        if (s2) s2->abort();
        wakeup_.signal();
        update_metrics_and_notify();
        fire_bgp_event();
    }

    void bgp_set_event_callback(std::function<void()> on_event) {
        {
            std::lock_guard<std::mutex> lock(bgp_mu_);
            bgp_event_cb_ = std::move(on_event);
        }
        if (bgp_open_.load(std::memory_order_acquire)) {
            fire_bgp_event();
        }
    }

    uint32_t allocate_index() noexcept {
        uint32_t idx = ++next_index_;
        if (idx == 0) idx = ++next_index_;
        return idx;
    }

    bool start_handshake_initiation(Clock::time_point now) {
        SockAddr dst{};
        socklen_t dst_len = 0;
        if (!peer_endpoint_.load(dst, dst_len)) return false;

        int fd = select_tx_fd(dst.sa.sa_family);
        if (fd < 0 && cfg_.mode == LinkMode::Dial) {
            if (dial_sockets_.ensure(dst.sa.sa_family, wakeup_)) {
                fd = dial_sockets_.fd(dst.sa.sa_family);
            }
        }
        if (fd < 0) return false;

        const uint32_t local_idx = allocate_index();
        InitiatorHandshake hs{};
        auto wire = initiate_handshake(
            cfg_.local_private, cfg_.peer_public, cfg_.psk, local_idx, hs);
        if (!wire.has_value() || wire->size() != kInitiationSize) return false;

        if (cookie_valid_ &&
            (now - cookie_received_at_) < std::chrono::seconds(kCookieLifetimeSec)) {
            apply_mac2(*wire, cookie_);
        }
        (*wire)[1] = cfg_.reserved[0];
        (*wire)[2] = cfg_.reserved[1];
        (*wire)[3] = cfg_.reserved[2];

        if (!send_raw_datagram(fd, wire->data(), wire->size(), dst, dst_len, false)) {
            return false;
        }
        pending_init_ = PendingInit{std::move(hs), now};
        last_tx_ns_.store(steady_now_ns(), std::memory_order_relaxed);
        update_metrics_and_notify();
        return true;
    }

    void record_rtt_sample(Clock::time_point sent_at, Clock::time_point now) noexcept {
        const auto rtt = std::chrono::duration_cast<std::chrono::microseconds>(now - sent_at);
        if (rtt.count() > 0 && rtt.count() < 60'000'000) {
            rtt_us_.store(static_cast<uint32_t>(rtt.count()), std::memory_order_relaxed);
        }
    }

    bool handle_datagram(uint8_t* data,
                         size_t len,
                         const sockaddr_storage& from,
                         socklen_t from_len,
                         int rx_fd,
                         Clock::time_point batch_now,
                         int64_t batch_now_ns) {
        if (len < 4) return false;
        const bool same_peer = same_sockaddr_ip_port(from, from_len, last_auth_from_, last_auth_from_len_);
        if (!same_peer && !cfg_.allow_from.empty() &&
            !match_allow_list(cfg_.allow_from, from, from_len)) {
            return false;
        }

        const uint8_t msg_type = data[0];
        if (msg_type == 4) {
            if (len < kMinTransportSize) return false;
            const uint32_t recv_idx = read_le32(data + 4);

            std::shared_ptr<ActiveSession> matched;
            bool promote_next = false;
            if (active_ && active_->local_index == recv_idx) {
                matched = active_;
            } else if (next_ && next_->local_index == recv_idx) {
                matched = next_;
                promote_next = true;
            } else if (previous_ && previous_->local_index == recv_idx) {
                matched = previous_;
            } else {
                return false;
            }

            if (!matched->aead || batch_now_ns >= matched->reject_at_ns) {
                return false;
            }

            std::span<const uint8_t> plaintext;
            if (!open_transport_packet_direct(
                    matched->local_index, *matched->aead, matched->replay,
                    data, len, plaintext)) {
                return false;
            }

            // Authenticated packet: update roaming endpoint only when source changes.
            if (!same_peer) {
                last_auth_from_ = from;
                last_auth_from_len_ = from_len;
                peer_endpoint_.update_if_changed(reinterpret_cast<const sockaddr*>(&from), from_len);
            }
            last_rx_ns_.store(batch_now_ns, std::memory_order_relaxed);
            faketcp_wg_retries_ = 0;

            if (awaiting_resp_rtt_ && recv_idx == awaiting_resp_rtt_idx_) {
                awaiting_resp_rtt_ = false;
                record_rtt_sample(last_resp_sent_at_, Clock::now());
            }

            if (promote_next) {
                previous_ = active_;
                auto promoted = std::move(next_);
                publish_active_session(std::move(promoted), LinkActiveRole::Listener);
            }

            if (plaintext.empty()) {
                return true;  // WireGuard keepalive.
            }

            passive_ka_pending_ = true;
            std::span<const uint8_t> ip_pkt;
            if (!trim_wg_ip_padding(plaintext, ip_pkt)) return true;

            if (is_internal_bgp_packet(ip_pkt)) {
                if (bgp_stack_) {
                    bgp_stack_->receive_ip_packet(0, ip_pkt.data(), ip_pkt.size());
                }
                return true;
            }

            rx_packets_.fetch_add(1, std::memory_order_relaxed);
            if (downlink_bytes_counter_) {
                downlink_bytes_counter_->fetch_add(ip_pkt.size(), std::memory_order_relaxed);
            }

            const uint64_t cur_gen = sink_gen_.load(std::memory_order_acquire);
            if (cur_gen != local_sink_gen_) [[unlikely]] {
                std::lock_guard<std::mutex> lock(cb_mu_);
                local_sink_ = sink_ptr_;
                local_sink_gen_ = sink_gen_.load(std::memory_order_relaxed);
            }
            if (local_sink_) {
                (*local_sink_)(ip_pkt);
            }
            return true;
        }

        if (msg_type == 1 && len == kInitiationSize) {
            if (!verify_initiation_mac1_with_key(mac1_key_local_, data, len)) {
                return false;
            }
            auto parsed = verify_and_extract_peer(
                cfg_.local_private, cfg_.local_public, data, len);
            if (!parsed.has_value() || parsed->initiator_static != cfg_.peer_public) {
                return false;
            }

            const uint32_t resp_idx = allocate_index();
            auto accepted = respond_handshake(
                cfg_.local_private, *parsed, cfg_.psk, last_peer_tai64n_, resp_idx);
            if (!accepted.has_value()) return false;
            if (!accepted->session.keys.init_aead()) return false;

            const auto now = Clock::now();
            const int64_t now_ns = tp_to_ns(now);
            last_peer_tai64n_ = accepted->tai64n;
            last_auth_from_ = from;
            last_auth_from_len_ = from_len;
            peer_endpoint_.update_if_changed(reinterpret_cast<const sockaddr*>(&from), from_len);
            last_rx_ns_.store(now_ns, std::memory_order_relaxed);
            faketcp_wg_retries_ = 0;

            accepted->response_wire[1] = cfg_.reserved[0];
            accepted->response_wire[2] = cfg_.reserved[1];
            accepted->response_wire[3] = cfg_.reserved[2];

            SockAddr dst{};
            std::memcpy(&dst.sa, &from, std::min<size_t>(sizeof(dst), from_len));
            (void)send_raw_datagram(
                rx_fd, accepted->response_wire.data(), accepted->response_wire.size(),
                dst, from_len, false);
            last_tx_ns_.store(now_ns, std::memory_order_relaxed);
            last_resp_sent_at_ = now;
            awaiting_resp_rtt_idx_ = accepted->session.local_index;
            awaiting_resp_rtt_ = true;

            auto sess = std::make_shared<ActiveSession>();
            sess->local_index = accepted->session.local_index;
            sess->peer_index = accepted->session.peer_index;
            sess->aead = std::move(accepted->session.keys.aead);
            sess->established_at = now;
            sess->rekey_at_ns =
                now_ns + static_cast<int64_t>(cfg_.rekey_after_sec) * 1'000'000'000LL;
            sess->reject_at_ns =
                now_ns + static_cast<int64_t>(cfg_.reject_after_sec) * 1'000'000'000LL;
            sess->initiated_by_us = false;
            accepted->session.keys.cleanse();

            if (!active_ ||
                !active_->is_valid(sess->established_at,
                                   std::chrono::seconds(cfg_.reject_after_sec))) {
                previous_ = active_;
                publish_active_session(std::move(sess), LinkActiveRole::Listener);
            } else {
                // Keep current active session until initiator confirms with first Type 4.
                next_ = std::move(sess);
            }
            return true;
        }

        if (msg_type == 2 && len == kResponseSize) {
            if (!pending_init_.has_value()) return false;
            auto completed = complete_handshake(pending_init_->state, data, len);
            if (!completed.has_value()) return false;
            if (!completed->keys.init_aead()) return false;

            const auto now = Clock::now();
            const int64_t now_ns = tp_to_ns(now);
            record_rtt_sample(pending_init_->sent_at, now);

            last_auth_from_ = from;
            last_auth_from_len_ = from_len;
            peer_endpoint_.update_if_changed(reinterpret_cast<const sockaddr*>(&from), from_len);
            last_rx_ns_.store(now_ns, std::memory_order_relaxed);
            faketcp_wg_retries_ = 0;

            auto sess = std::make_shared<ActiveSession>();
            sess->local_index = completed->local_index;
            sess->peer_index = completed->peer_index;
            sess->aead = std::move(completed->keys.aead);
            sess->established_at = now;
            sess->rekey_at_ns =
                now_ns + static_cast<int64_t>(cfg_.rekey_after_sec) * 1'000'000'000LL;
            sess->reject_at_ns =
                now_ns + static_cast<int64_t>(cfg_.reject_after_sec) * 1'000'000'000LL;
            sess->initiated_by_us = true;
            completed->keys.cleanse();

            pending_init_.reset();
            previous_ = active_;
            publish_active_session(sess, LinkActiveRole::Dialer);

            // Confirm the new session immediately so the responder promotes its `next_`.
            send_keepalive_on_io(sess);
            return true;
        }

        if (msg_type == 3 && len == kCookieReplySize) {
            if (!pending_init_.has_value()) return false;
            uint32_t rx_idx = 0;
            auto cookie = consume_cookie_reply(
                cfg_.peer_public, pending_init_->state.last_mac1, data, len, &rx_idx);
            if (cookie.has_value() && rx_idx == pending_init_->state.local_index) {
                cookie_ = *cookie;
                cookie_received_at_ = batch_now;
                cookie_valid_ = true;
                return true;
            }
        }
        return false;
    }

    void handle_faketcp_packet(uint8_t* raw_data,
                               size_t raw_len,
                               const sockaddr_storage& from,
                               socklen_t from_len,
                               int rx_fd,
                               Clock::time_point batch_now,
                               int64_t batch_now_ns) {
        uint8_t local_v6_fallback[16]{};
        const bool is_v6 = (bound_family_ == AF_INET6);
        if (is_v6 && !load_faketcp_local_ip(local_v6_fallback)) {
            SockAddr probe_peer{};
            std::memcpy(&probe_peer.sa, &from, std::min<size_t>(sizeof(probe_peer), from_len));
            if (probe_local_ip_for_peer(probe_peer, from_len, local_v6_fallback)) {
                store_faketcp_local_ip(local_v6_fallback);
            }
        }

        uint8_t src_ip[16]{};
        uint8_t dst_ip[16]{};
        const uint8_t* tcp_ptr = nullptr;
        size_t tcp_len = 0;
        if (!extract_raw_tcp_frame(bound_family_, raw_data, raw_len, from, from_len,
                                   local_v6_fallback, src_ip, dst_ip, tcp_ptr, tcp_len)) {
            return;
        }

        // Parse header first; verify TCP checksum on control segments (empty payload),
        // skipping redundant software checksum over WireGuard data segments already
        // authenticated by 128-bit Poly1305 AEAD.
        ParsedFakeTcp parsed{};
        if (!parse_faketcp_segment(is_v6, src_ip, dst_ip, tcp_ptr, tcp_len, parsed,
                                   /*verify_checksum=*/false)) {
            return;
        }
        if (parsed.dst_port != faketcp_local_port_) return;
        if ((cfg_.mode == LinkMode::Dial || cfg_.mode == LinkMode::Both) &&
            parsed.src_port != cfg_.port) {
            return;
        }
        if (parsed.payload.empty()) {
            const uint16_t check = is_v6
                                       ? compute_faketcp_checksum_v6(src_ip, dst_ip, tcp_ptr, tcp_len)
                                       : compute_faketcp_checksum_v4(src_ip, dst_ip, tcp_ptr, tcp_len);
            if (check != 0) return;
        }

        sockaddr_storage from_with_port{};
        socklen_t from_wp_len = 0;
        if (!is_v6) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&from_with_port);
            sin->sin_family = AF_INET;
            std::memcpy(&sin->sin_addr, src_ip, 4);
            sin->sin_port = htons(parsed.src_port);
            from_wp_len = sizeof(sockaddr_in);
        } else {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&from_with_port);
            sin6->sin6_family = AF_INET6;
            std::memcpy(&sin6->sin6_addr, src_ip, 16);
            sin6->sin6_port = htons(parsed.src_port);
            from_wp_len = sizeof(sockaddr_in6);
        }

        const bool same_peer = same_sockaddr_ip_port(
            from_with_port, from_wp_len, last_auth_from_, last_auth_from_len_);
        if (!same_peer) {
            if (!cfg_.allow_from.empty() &&
                !match_allow_list(cfg_.allow_from, from_with_port, from_wp_len)) {
                return;
            }
        }

        // Fast steady-state path: established Fake-TCP carrying WireGuard data (no SYN/RST).
        if (!parsed.payload.empty() &&
            (parsed.flags & (kFakeTcpSyn | kFakeTcpRst)) == 0 &&
            faketcp_session_.is_established() && same_peer) [[likely]] {
            if (!is_v6 && (!has_cached_rx_local_ip_v4_ ||
                           std::memcmp(cached_rx_local_ip_v4_, dst_ip, 4) != 0)) {
                std::memcpy(cached_rx_local_ip_v4_, dst_ip, 4);
                has_cached_rx_local_ip_v4_ = true;
                store_faketcp_local_ip(dst_ip);
            }
            const ptrdiff_t pay_off = parsed.payload.data() - raw_data;
            if (pay_off >= 0 &&
                static_cast<size_t>(pay_off) + parsed.payload.size() <= raw_len) {
                uint8_t* mut_pay = raw_data + pay_off;
                if (handle_datagram(mut_pay, parsed.payload.size(),
                                    from_with_port, from_wp_len, rx_fd,
                                    batch_now, batch_now_ns)) {
                    if (faketcp_session_.on_authenticated_rx(parsed.seq, parsed.payload.size())) {
                        uint32_t wseq = 0;
                        uint32_t wack = 0;
                        uint16_t wwnd = 0;
                        faketcp_session_.current_seq_ack(wseq, wack, wwnd);
                        SockAddr wdst{};
                        std::memcpy(&wdst.sa, &from_with_port, from_wp_len);
                        if (send_faketcp_control(rx_fd, wseq, wack, kFakeTcpAck, wdst, from_wp_len)) {
                            last_tx_ns_.store(batch_now_ns, std::memory_order_relaxed);
                        }
                    }
                }
            }
            return;
        }

        // Control or roaming/re-open path.
        SockAddr cur_peer{};
        socklen_t cur_peer_len = 0;
        const bool has_cur_peer = peer_endpoint_.load(cur_peer, cur_peer_len);
        bool matches_cur_peer_ip = false;
        if (has_cur_peer) {
            if (!is_v6 && cur_peer.sa.sa_family == AF_INET) {
                matches_cur_peer_ip = (std::memcmp(&cur_peer.v4.sin_addr, src_ip, 4) == 0);
            } else if (is_v6 && cur_peer.sa.sa_family == AF_INET6) {
                matches_cur_peer_ip = (std::memcmp(&cur_peer.v6.sin6_addr, src_ip, 16) == 0);
            }
        }
        if ((cfg_.mode == LinkMode::Dial || cfg_.mode == LinkMode::Both) &&
            has_cur_peer && !matches_cur_peer_ip) {
            return;
        }

        if (!is_v6 && (!has_cached_rx_local_ip_v4_ ||
                       std::memcmp(cached_rx_local_ip_v4_, dst_ip, 4) != 0)) {
            std::memcpy(cached_rx_local_ip_v4_, dst_ip, 4);
            has_cached_rx_local_ip_v4_ = true;
            store_faketcp_local_ip(dst_ip);
        }

        const auto now = Clock::now();
        const int64_t lrx = last_rx_ns_.load(std::memory_order_relaxed);
        const bool peer_silent = (lrx == 0) || ((batch_now_ns - lrx) >= 2'000'000'000LL);
        const bool allow_reopen_syn = !active_ || matches_cur_peer_ip || peer_silent;
        const bool was_established = faketcp_session_.is_established();
        const FakeTcpHandshakeAction act =
            faketcp_session_.on_rx_control(parsed, allow_reopen_syn, now);

        if (!was_established && faketcp_session_.is_established()) {
            if (faketcp_syn_sent_at_.time_since_epoch().count() != 0) {
                record_rtt_sample(faketcp_syn_sent_at_, now);
                faketcp_syn_sent_at_ = {};
            } else if (faketcp_synack_sent_at_.time_since_epoch().count() != 0) {
                record_rtt_sample(faketcp_synack_sent_at_, now);
                faketcp_synack_sent_at_ = {};
            }
        }

        if (act.send) {
            SockAddr reply_dst{};
            std::memcpy(&reply_dst.sa, &from_with_port, from_wp_len);
            if ((parsed.flags & kFakeTcpSyn) != 0) {
                peer_endpoint_.update_if_changed(
                    reinterpret_cast<const sockaddr*>(&from_with_port), from_wp_len);
                if (is_v6) {
                    refresh_faketcp_local_ip(reply_dst, from_wp_len);
                }
            }
            if ((act.flags & (kFakeTcpSyn | kFakeTcpAck)) == (kFakeTcpSyn | kFakeTcpAck)) {
                faketcp_synack_sent_at_ = now;
            }
            if (send_faketcp_control(rx_fd, act.seq, act.ack, act.flags, reply_dst, from_wp_len)) {
                last_tx_ns_.store(tp_to_ns(now), std::memory_order_relaxed);
            }
            if (!was_established && faketcp_session_.is_established() && !active_) {
                (void)start_handshake_initiation(now);
            }
        }

        if (!parsed.payload.empty()) {
            const ptrdiff_t pay_off = parsed.payload.data() - raw_data;
            if (pay_off >= 0 &&
                static_cast<size_t>(pay_off) + parsed.payload.size() <= raw_len) {
                uint8_t* mut_pay = raw_data + pay_off;
                if (handle_datagram(mut_pay, parsed.payload.size(),
                                    from_with_port, from_wp_len, rx_fd,
                                    batch_now, batch_now_ns)) {
                    if (faketcp_session_.on_authenticated_rx(parsed.seq, parsed.payload.size())) {
                        uint32_t wseq = 0;
                        uint32_t wack = 0;
                        uint16_t wwnd = 0;
                        faketcp_session_.current_seq_ack(wseq, wack, wwnd);
                        SockAddr wdst{};
                        std::memcpy(&wdst.sa, &from_with_port, from_wp_len);
                        if (send_faketcp_control(rx_fd, wseq, wack, kFakeTcpAck, wdst, from_wp_len)) {
                            last_tx_ns_.store(batch_now_ns, std::memory_order_relaxed);
                        }
                    }
                }
            }
        }
    }

    void run_timers(Clock::time_point now) {
        const auto rekey_after = std::chrono::seconds(cfg_.rekey_after_sec);
        const auto reject_after = std::chrono::seconds(cfg_.reject_after_sec);
        const auto retry_interval = std::min(
            std::chrono::milliseconds(kRekeyTimeoutSec * 1000u),
            std::max(std::chrono::milliseconds(1000u),
                     std::chrono::milliseconds(cfg_.rekey_after_sec * 500u)));

        // Expire stale previous/next/active sessions.
        if (previous_ && !previous_->is_valid(now, reject_after)) {
            previous_.reset();
        }
        if (next_ && !next_->is_valid(now, reject_after)) {
            next_.reset();
        }
        if (active_ && !active_->is_valid(now, reject_after)) {
            publish_active_session(nullptr, LinkActiveRole::None);
        }

        // Refresh DNS periodically in Dial/Both mode when peer is silent.
        if ((cfg_.mode == LinkMode::Dial || cfg_.mode == LinkMode::Both) &&
            dns_wire::ip_literal_family(strip_ip_brackets(cfg_.address)) == 0 &&
            (now - last_dns_resolve_at_) >= std::chrono::seconds(kDnsRefreshIntervalSec)) {
            const int64_t now_ns = steady_now_ns();
            const int64_t last_rx = last_rx_ns_.load(std::memory_order_relaxed);
            if (last_rx == 0 || (now_ns - last_rx) >= 15'000'000'000LL) {
                last_dns_resolve_at_ = now;
                ResolvedEndpoint ep{};
                if (resolve_udp_endpoint(cfg_.address, cfg_.port, ep)) {
                    peer_endpoint_.update_if_changed(&ep.addr.sa, ep.len);
                    if (cfg_.transport == WgTransport::FakeTcp) {
                        refresh_faketcp_local_ip(ep.addr, ep.len);
                    } else if (cfg_.mode == LinkMode::Dial) {
                        (void)dial_sockets_.ensure(ep.family, wakeup_);
                    }
                }
            }
        }

        // Determine whether we should initiate or re-initiate a WireGuard handshake.
        bool need_init = false;
        const bool can_initiate_now =
            (cfg_.mode == LinkMode::Dial) ||
            (cfg_.mode == LinkMode::Both &&
             (prefer_initiate_ ||
              (now - boot_time_) >= std::chrono::milliseconds(kBothNonPreferredDelayMs))) ||
            (cfg_.mode == LinkMode::Listen && peer_endpoint_.has_endpoint() && active_ != nullptr);

        if (can_initiate_now) {
            if (!active_) {
                need_init = true;
            } else {
                const uint64_t cnt = active_->send_counter.load(std::memory_order_relaxed);
                if (rekey_requested_.load(std::memory_order_acquire) ||
                    active_->needs_rekey(now, rekey_after, cnt)) {
                    need_init = true;
                } else {
                    // Liveness check: if we transmitted after last RX and peer stays silent.
                    const int64_t now_ns = steady_now_ns();
                    const int64_t ltx = last_tx_ns_.load(std::memory_order_relaxed);
                    const int64_t lrx = last_rx_ns_.load(std::memory_order_relaxed);
                    const int64_t silent_ns = static_cast<int64_t>(cfg_.probe_timeout_ms) * 1'000'000LL;
                    if (ltx > lrx && (now_ns - lrx) >= silent_ns) {
                        need_init = true;
                    }
                }
            }
        }

        // For Fake-TCP, complete synthetic TCP 3-way handshake before sending WG Type 1,
        // and send periodic idle ACK keepalives so stateful firewalls retain TCP state.
        if (cfg_.transport == WgTransport::FakeTcp) {
            SockAddr dst{};
            socklen_t dst_len = 0;
            const bool has_dst = peer_endpoint_.load(dst, dst_len);
            const int fd = has_dst ? select_tx_fd(dst.sa.sa_family) : -1;
            const bool can_send_syn =
                (cfg_.mode == LinkMode::Dial) ||
                (cfg_.mode == LinkMode::Both &&
                 (prefer_initiate_ ||
                  (now - boot_time_) >= std::chrono::milliseconds(kBothNonPreferredDelayMs)));

            if (!faketcp_session_.is_established()) {
                if (can_send_syn && has_dst && fd >= 0 &&
                    (faketcp_session_.state() == FakeTcpState::Idle ||
                     faketcp_session_.needs_syn_retry(now))) {
                    const auto act = faketcp_session_.initiate_syn(now);
                    if (act.send) {
                        faketcp_syn_sent_at_ = now;
                        if (send_faketcp_control(fd, act.seq, act.ack, act.flags, dst, dst_len)) {
                            last_tx_ns_.store(tp_to_ns(now), std::memory_order_relaxed);
                        }
                    }
                }
                need_init = false;
            } else if (has_dst && fd >= 0 &&
                       faketcp_session_.needs_keepalive_ack(
                           now, last_tx_ns_.load(std::memory_order_relaxed))) {
                uint32_t seq = 0;
                uint32_t ack = 0;
                uint16_t wnd = 0;
                faketcp_session_.current_seq_ack(seq, ack, wnd);
                if (send_faketcp_control(fd, seq, ack, kFakeTcpAck, dst, dst_len)) {
                    last_tx_ns_.store(steady_now_ns(), std::memory_order_relaxed);
                }
            }
        }

        if (need_init) {
            if (!pending_init_.has_value() || (now - pending_init_->sent_at) >= retry_interval) {
                if (cfg_.transport == WgTransport::FakeTcp && ++faketcp_wg_retries_ >= 3 &&
                    cfg_.mode != LinkMode::Listen) {
                    // Re-establish synthetic TCP state in case middlebox conntrack expired.
                    faketcp_wg_retries_ = 0;
                    faketcp_session_.reset();
                    pending_init_.reset();
                } else {
                    (void)start_handshake_initiation(now);
                }
            }
        }

        // Keepalive timers when an active session is established.
        if (active_) {
            const int64_t now_ns = steady_now_ns();
            const int64_t ltx = last_tx_ns_.load(std::memory_order_relaxed);
            const int64_t since_tx_ns = (ltx > 0) ? (now_ns - ltx) : INT64_MAX;
            bool send_ka = false;
            if (cfg_.persistent_keepalive_sec > 0 &&
                since_tx_ns >= static_cast<int64_t>(cfg_.persistent_keepalive_sec) * 1'000'000'000LL) {
                send_ka = true;
            } else if (passive_ka_pending_ &&
                       since_tx_ns >= static_cast<int64_t>(kKeepaliveTimeoutSec) * 1'000'000'000LL) {
                send_ka = true;
            }
            if (send_ka) {
                send_keepalive_on_io(active_);
            }
        }

        // Drive in-band link-local BGP TCP connection.
        reap_dead_bgp_stream();
        maybe_start_bgp_dial(now);
        if (bgp_stack_ && (now - last_bgp_tick_at_) >= std::chrono::milliseconds(15)) {
            last_bgp_tick_at_ = now;
            bgp_stack_->tick();
        }
    }

    void io_loop() {
        UdpReceiver receiver(cfg_.mtu);
        while (!stopped_.load(std::memory_order_acquire)) {
            pollfd fds[3]{};
            nfds_t nfds = 0;

            const int wfd = wakeup_.fd();
            if (wfd >= 0) {
                fds[nfds].fd = wfd;
                fds[nfds].events = POLLIN;
                ++nfds;
            }

            int sock_fds[2]{-1, -1};
            size_t nsocks = 0;
            if (cfg_.transport == WgTransport::Udp && cfg_.mode == LinkMode::Dial) {
                const int fd4 = dial_sockets_.fd(AF_INET);
                const int fd6 = dial_sockets_.fd(AF_INET6);
                if (fd4 >= 0) sock_fds[nsocks++] = fd4;
                if (fd6 >= 0) sock_fds[nsocks++] = fd6;
            } else {
                const int bfd = bound_fd_.load(std::memory_order_acquire);
                if (bfd >= 0) sock_fds[nsocks++] = bfd;
            }
            for (size_t i = 0; i < nsocks; ++i) {
                fds[nfds].fd = sock_fds[i];
                fds[nfds].events = POLLIN;
                ++nfds;
            }

            const int timeout_ms =
                (!fast_data_ready_.load(std::memory_order_acquire) ||
                 !bgp_open_.load(std::memory_order_acquire))
                    ? 15
                    : 50;

            const int rc = ::poll(fds, nfds, timeout_ms);
            if (stopped_.load(std::memory_order_acquire)) break;

            const auto loop_now = Clock::now();
            const int64_t loop_now_ns = tp_to_ns(loop_now);
            coarse_now_ns_.store(loop_now_ns, std::memory_order_relaxed);

            if (rc > 0) {
                nfds_t idx = 0;
                if (wfd >= 0) {
                    if (fds[idx].revents & POLLIN) {
                        wakeup_.drain();
                    }
                    ++idx;
                }
                for (size_t i = 0; i < nsocks; ++i, ++idx) {
                    const int sfd = sock_fds[i];
                    if (fds[idx].revents & POLLERR) {
                        clear_udp_socket_error(sfd);
                    }
                    if (fds[idx].revents & POLLIN) {
                        // Batch forwarded transit packets (and Linux TUN GRO coalescing)
                        // into one flush per RX wave.
                        PeerLinkTxWave tx_wave;
                        for (int burst = 0; burst < 16; ++burst) {
                            const auto b_now = (burst == 0) ? loop_now : Clock::now();
                            const int64_t b_now_ns = (burst == 0) ? loop_now_ns : tp_to_ns(b_now);
                            if (burst > 0) {
                                coarse_now_ns_.store(b_now_ns, std::memory_order_relaxed);
                            }
                            const bool full = receiver.drain(
                                sfd,
                                [this, sfd, b_now, b_now_ns](uint8_t* data, size_t len,
                                                             const sockaddr_storage& from,
                                                             socklen_t from_len) {
                                    if (cfg_.transport == WgTransport::FakeTcp) {
                                        this->handle_faketcp_packet(
                                            data, len, from, from_len, sfd, b_now, b_now_ns);
                                    } else {
                                        (void)this->handle_datagram(
                                            data, len, from, from_len, sfd, b_now, b_now_ns);
                                    }
                                });
                            if (!full || stopped_.load(std::memory_order_acquire)) break;
                        }
                    }
                }
            }

            const auto timer_now = Clock::now();
            coarse_now_ns_.store(tp_to_ns(timer_now), std::memory_order_relaxed);
            run_timers(timer_now);
        }
    }

    ParsedWgLinkConfig cfg_;
    std::shared_ptr<std::atomic<uint64_t>> uplink_bytes_counter_;
    std::shared_ptr<std::atomic<uint64_t>> downlink_bytes_counter_;
    std::array<uint8_t, 32> mac1_key_local_{};
    bool prefer_initiate_{false};
    bool is_bgp_dialer_{false};
    stack::IpAddr local_bgp_ip_{};
    stack::IpAddr peer_bgp_ip_{};
    std::string local_bgp_ip_str_;

    IoWakeup wakeup_;
    std::atomic<int> bound_fd_{-1};
    int bound_family_{0};
    bool bound_dual_stack_{false};
    uint16_t faketcp_local_port_{0};
    uint32_t faketcp_wg_retries_{0};
    FakeTcpSession faketcp_session_;
    std::atomic<bool> faketcp_has_local_ip_{false};
    std::atomic<uint32_t> faketcp_local_ip_seq_{0};
    std::atomic<uint64_t> faketcp_local_ip_lo_{0};
    std::atomic<uint64_t> faketcp_local_ip_hi_{0};
    LandingSockets dial_sockets_;
    LandingAtomicEndpoint peer_endpoint_;

    // Published active session snapshot for lock-free TLS-cached TX hot path.
    const uint64_t link_id_{g_next_wg_link_id.fetch_add(1, std::memory_order_relaxed)};
    std::atomic<uint64_t> published_gen_{1};
    mutable std::mutex session_pub_mu_;
    std::shared_ptr<ActiveSession> published_active_;

    // Owned exclusively by io_loop thread.
    std::shared_ptr<ActiveSession> active_;
    std::shared_ptr<ActiveSession> previous_;
    std::shared_ptr<ActiveSession> next_;
    std::optional<PendingInit> pending_init_;
    std::optional<std::array<uint8_t, 12>> last_peer_tai64n_;
    std::array<uint8_t, 16> cookie_{};
    Clock::time_point cookie_received_at_{};
    bool cookie_valid_{false};
    bool passive_ka_pending_{false};
    uint32_t next_index_{0x100u};
    LinkActiveRole active_role_{LinkActiveRole::None};
    Clock::time_point boot_time_{};
    Clock::time_point last_dns_resolve_at_{};
    Clock::time_point last_bgp_tick_at_{};
    Clock::time_point last_bgp_dial_at_{};
    Clock::time_point last_resp_sent_at_{};
    uint32_t awaiting_resp_rtt_idx_{0};
    bool awaiting_resp_rtt_{false};
    Clock::time_point faketcp_syn_sent_at_{};
    Clock::time_point faketcp_synack_sent_at_{};
    sockaddr_storage last_auth_from_{};
    socklen_t last_auth_from_len_{0};
    uint8_t cached_rx_local_ip_v4_[4]{};
    bool has_cached_rx_local_ip_v4_{false};
    std::shared_ptr<const PacketSinkFn> local_sink_;
    uint64_t local_sink_gen_{0};

    // In-band BGP over UserSpaceStack.
    std::unique_ptr<stack::UserSpaceStack> bgp_stack_;
    mutable std::mutex bgp_mu_;
    std::shared_ptr<stack::TunnelStream> bgp_stream_;
    std::shared_ptr<stack::TunnelStream> pending_bgp_stream_;
    uint64_t pending_bgp_attempt_id_{0};
    uint64_t bgp_attempt_seq_{0};
    uint64_t bgp_attempt_ready_id_{0};
    bool bgp_attempt_ready_ok_{false};
    uint16_t bgp_next_port_{kBgpDialPortMin};
    std::function<void()> bgp_event_cb_;
    std::atomic<bool> bgp_open_{false};
    std::atomic<uint64_t> bgp_epoch_{0};
    WgBgpChannel bgp_channel_;

    // Callbacks and metrics.
    mutable std::mutex cb_mu_;
    std::atomic<uint64_t> sink_gen_{0};
    std::shared_ptr<const PacketSinkFn> sink_ptr_;
    StateCallbackFn state_callback_;

    mutable std::mutex metrics_mu_;
    LinkMetrics metrics_{};

    // Cache-line isolated hot atomics to prevent TX/RX false sharing across cores.
    alignas(64) std::atomic<bool> fast_data_ready_{false};
    std::atomic<bool> rekey_requested_{false};
    std::atomic<bool> stopped_{false};

    alignas(64) std::atomic<int64_t> last_tx_ns_{0};
    std::atomic<uint64_t> tx_packets_{0};
    std::atomic<uint64_t> tx_queue_drops_{0};

    alignas(64) std::atomic<int64_t> last_rx_ns_{0};
    std::atomic<uint64_t> rx_packets_{0};
    std::atomic<uint32_t> rtt_us_{0};
    std::atomic<int64_t> coarse_now_ns_{0};

    CompactThread io_thread_;
};

}  // namespace

bool validate_wg_link_spec(const LinkSpec& spec,
                           LinkDefaults* defaults_out,
                           std::string& error) {
    ParsedWgLinkConfig cfg{};
    const bool ok = parse_and_validate_wg_link(spec, /*load_files=*/false, cfg, defaults_out, error);
    OPENSSL_cleanse(cfg.local_private.bytes.data(), cfg.local_private.bytes.size());
    OPENSSL_cleanse(cfg.psk.data(), cfg.psk.size());
    return ok;
}

std::unique_ptr<PeerLink> make_wg_peer_link(const LinkSpec& spec,
                                            Stats& stats,
                                            std::string& error) {
    ParsedWgLinkConfig cfg{};
    if (!parse_and_validate_wg_link(spec, /*load_files=*/true, cfg, nullptr, error)) {
        OPENSSL_cleanse(cfg.local_private.bytes.data(), cfg.local_private.bytes.size());
        OPENSSL_cleanse(cfg.psk.data(), cfg.psk.size());
        return nullptr;
    }
    auto link = std::make_unique<WgPeerLink>(std::move(cfg), stats);
    if (!link->start(error)) {
        return nullptr;
    }
    return link;
}

}  // namespace kerlico::wg
