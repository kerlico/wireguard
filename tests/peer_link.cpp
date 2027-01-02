#include "peer_link.hpp"
#include "wg.hpp"

#include "kerlico/bgp/bgp.hpp"
#include "kerlico/module/module.hpp"

#include <openssl/rand.h>

#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <mutex>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;
using namespace kerlico::wg;

namespace {

uint16_t pick_free_udp_port(const char* ip = "127.0.0.1") {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0);
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = 0;
    assert(::inet_pton(AF_INET, ip, &sin.sin_addr) == 1);
    assert(::bind(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0);
    socklen_t len = sizeof(sin);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&sin), &len) == 0);
    const uint16_t port = ntohs(sin.sin_port);
    ::close(fd);
    return port;
}

struct KeyPair {
    PrivateKey priv;
    PublicKey pub;
    std::string priv_b64;
    std::string pub_b64;
};

KeyPair make_keypair() {
    KeyPair kp{};
    assert(RAND_bytes(kp.priv.bytes.data(), static_cast<int>(kp.priv.bytes.size())) == 1);
    kp.pub = public_of(kp.priv);
    kp.priv_b64 = encode_key_b64(kp.priv.bytes);
    kp.pub_b64 = encode_key_b64(kp.pub.bytes);
    return kp;
}

std::string make_psk_b64() {
    std::array<uint8_t, kKeySize> psk{};
    assert(RAND_bytes(psk.data(), static_cast<int>(psk.size())) == 1);
    return encode_key_b64(psk);
}

std::string write_temp_key_file(const std::string& content, mode_t mode) {
    char tmpl[] = "/tmp/kerlico-wg-link-test-XXXXXX";
    int fd = ::mkstemp(tmpl);
    assert(fd >= 0);
    assert(::fchmod(fd, mode) == 0);
    const ssize_t n = ::write(fd, content.data(), content.size());
    assert(n == static_cast<ssize_t>(content.size()));
    ::close(fd);
    return std::string(tmpl);
}

std::vector<uint8_t> make_ipv4_udp_packet(const char* src_ip,
                                          const char* dst_ip,
                                          uint16_t sport,
                                          uint16_t dport,
                                          const std::string& payload) {
    const uint16_t total_len = static_cast<uint16_t>(20 + 8 + payload.size());
    std::vector<uint8_t> pkt(total_len, 0);
    pkt[0] = 0x45;
    pkt[2] = static_cast<uint8_t>(total_len >> 8);
    pkt[3] = static_cast<uint8_t>(total_len & 0xff);
    pkt[8] = 64;
    pkt[9] = 17;  // UDP
    assert(::inet_pton(AF_INET, src_ip, pkt.data() + 12) == 1);
    assert(::inet_pton(AF_INET, dst_ip, pkt.data() + 16) == 1);
    // IPv4 header checksum
    uint32_t sum = 0;
    for (size_t i = 0; i < 20; i += 2) {
        sum += (uint32_t(pkt[i]) << 8) | uint32_t(pkt[i + 1]);
    }
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    const uint16_t csum = static_cast<uint16_t>(~sum);
    pkt[10] = static_cast<uint8_t>(csum >> 8);
    pkt[11] = static_cast<uint8_t>(csum & 0xff);

    const uint16_t ulen = static_cast<uint16_t>(8 + payload.size());
    pkt[20] = static_cast<uint8_t>(sport >> 8);
    pkt[21] = static_cast<uint8_t>(sport & 0xff);
    pkt[22] = static_cast<uint8_t>(dport >> 8);
    pkt[23] = static_cast<uint8_t>(dport & 0xff);
    pkt[24] = static_cast<uint8_t>(ulen >> 8);
    pkt[25] = static_cast<uint8_t>(ulen & 0xff);
    std::memcpy(pkt.data() + 28, payload.data(), payload.size());
    return pkt;
}

template <class Pred>
bool wait_until(Pred&& pred, int timeout_ms = 5000) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return pred();
}

void test_validation_and_key_file_permissions() {
    auto a = make_keypair();
    auto b = make_keypair();
    std::string err;
    LinkDefaults defs{};

    LinkSpec spec;
    spec.name = "wg-val";
    spec.protocol = "wireguard";
    spec.mode = LinkMode::Dial;
    spec.address = "127.0.0.1";
    spec.port = 51820;
    spec.mtu = 1420;
    spec.settings = nlohmann::json{
        {"privateKey", a.priv_b64},
        {"peerPublicKey", b.pub_b64},
    };
    assert(validate_wg_link_spec(spec, &defs, err));
    assert(defs.streams == 1);

    // Reject unknown setting
    {
        LinkSpec bad = spec;
        bad.settings["bogus"] = true;
        assert(!validate_wg_link_spec(bad, nullptr, err));
    }
    // Reject self peer public key
    {
        LinkSpec bad = spec;
        bad.settings["peerPublicKey"] = a.pub_b64;
        assert(!validate_wg_link_spec(bad, nullptr, err));
    }
    // Reject streams != 1
    {
        LinkSpec bad = spec;
        bad.streams = 4;
        bad.streams_explicit = true;
        assert(!validate_wg_link_spec(bad, nullptr, err));
    }
    // Reject via / p2p / reliability
    {
        LinkSpec bad = spec;
        bad.via = "landing:foo";
        assert(!validate_wg_link_spec(bad, nullptr, err));
    }
    {
        LinkSpec bad = spec;
        bad.p2p_enabled = true;
        assert(!validate_wg_link_spec(bad, nullptr, err));
    }
    {
        LinkSpec bad = spec;
        LinkReliabilityConfig rel{};
        rel.enabled = true;
        bad.reliability = rel;
        assert(!validate_wg_link_spec(bad, nullptr, err));
    }
    // Reject world-readable privateKeyFile (0644) during make_wg_peer_link
    {
        const std::string bad_file = write_temp_key_file(a.priv_b64 + "\n", 0644);
        LinkSpec bad = spec;
        bad.settings = nlohmann::json{
            {"privateKeyFile", bad_file},
            {"peerPublicKey", b.pub_b64},
        };
        assert(validate_wg_link_spec(bad, nullptr, err));
        Stats stats;
        auto link = make_wg_peer_link(bad, stats, err);
        assert(!link);
        ::unlink(bad_file.c_str());
    }
    std::cout << "[PASS] test_validation_and_key_file_permissions\n";
}

void test_dial_listen_and_allow_from() {
    auto a = make_keypair();
    auto b = make_keypair();
    const std::string psk = make_psk_b64();
    const std::string a_priv_file = write_temp_key_file(a.priv_b64 + "\n", 0600);
    const std::string psk_file = write_temp_key_file(psk + "\n", 0600);
    const uint16_t port = pick_free_udp_port();

    Stats stats_a, stats_b;
    std::string err;

    // First verify allowFrom blocks non-matching source (10.0.0.0/8 cannot match 127.0.0.1).
    {
        LinkSpec lspec;
        lspec.name = "wg-acl-deny";
        lspec.protocol = "wireguard";
        lspec.mode = LinkMode::Listen;
        lspec.listen = "127.0.0.1";
        lspec.listen_port = port;
        lspec.mtu = 1420;
        lspec.allow_from = {"10.0.0.0/8"};
        lspec.settings = nlohmann::json{
            {"privateKey", b.priv_b64},
            {"peerPublicKey", a.pub_b64},
            {"presharedKey", psk},
        };
        auto listener = make_wg_peer_link(lspec, stats_b, err);
        assert(listener != nullptr);

        LinkSpec dspec;
        dspec.name = "wg-acl-dial";
        dspec.protocol = "wireguard";
        dspec.mode = LinkMode::Dial;
        dspec.address = "127.0.0.1";
        dspec.port = port;
        dspec.mtu = 1420;
        dspec.settings = nlohmann::json{
            {"privateKeyFile", a_priv_file},
            {"peerPublicKey", b.pub_b64},
            {"pskFile", psk_file},
        };
        auto dialer = make_wg_peer_link(dspec, stats_a, err);
        assert(dialer != nullptr);

        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        assert(!listener->fast_data_ready());
        assert(!dialer->fast_data_ready());
        dialer->stop();
        listener->stop();
    }

    // Now allow 127.0.0.1/32 and verify handshake + bidirectional IP packets + BGP bytes.
    const uint16_t port2 = pick_free_udp_port();
    LinkSpec lspec;
    lspec.name = "wg-l";
    lspec.protocol = "wireguard";
    lspec.mode = LinkMode::Listen;
    lspec.listen = "127.0.0.1";
    lspec.listen_port = port2;
    lspec.mtu = 1420;
    lspec.allow_from = {"127.0.0.1/32"};
    lspec.settings = nlohmann::json{
        {"privateKey", b.priv_b64},
        {"peerPublicKey", a.pub_b64},
        {"presharedKey", psk},
    };
    auto listener = make_wg_peer_link(lspec, stats_b, err);
    assert(listener != nullptr);

    LinkSpec dspec;
    dspec.name = "wg-d";
    dspec.protocol = "wireguard";
    dspec.mode = LinkMode::Dial;
    dspec.address = "127.0.0.1";
    dspec.port = port2;
    dspec.mtu = 1420;
    dspec.settings = nlohmann::json{
        {"privateKeyFile", a_priv_file},
        {"peerPublicKey", b.pub_b64},
        {"pskFile", psk_file},
    };
    auto dialer = make_wg_peer_link(dspec, stats_a, err);
    assert(dialer != nullptr);

    std::mutex rx_mu;
    std::vector<std::vector<uint8_t>> rx_on_l;
    std::vector<std::vector<uint8_t>> rx_on_d;
    listener->set_packet_sink([&](std::span<const uint8_t> pkt) {
        std::lock_guard<std::mutex> lock(rx_mu);
        rx_on_l.emplace_back(pkt.begin(), pkt.end());
    });
    dialer->set_packet_sink([&](std::span<const uint8_t> pkt) {
        std::lock_guard<std::mutex> lock(rx_mu);
        rx_on_d.emplace_back(pkt.begin(), pkt.end());
    });

    assert(wait_until([&]() {
        return listener->metrics().state == LinkHealthState::Ready &&
               dialer->metrics().state == LinkHealthState::Ready;
    }, 5000));

    // Send 16 packets each way inside PeerLinkTxWave to exercise batching.
    const auto p_ab = make_ipv4_udp_packet("10.200.1.1", "10.200.2.1", 10001, 20001, "hello-wg-ab");
    const auto p_ba = make_ipv4_udp_packet("10.200.2.1", "10.200.1.1", 20001, 10001, "hello-wg-ba");
    {
        PeerLinkTxWave wave;
        for (int i = 0; i < 16; ++i) {
            assert(dialer->send_ip_packet(p_ab, static_cast<uint32_t>(i + 1)));
            assert(listener->send_ip_packet(p_ba, static_cast<uint32_t>(i + 1)));
        }
    }

    assert(wait_until([&]() {
        std::lock_guard<std::mutex> lock(rx_mu);
        return rx_on_l.size() == 16 && rx_on_d.size() == 16;
    }, 3000));
    {
        std::lock_guard<std::mutex> lock(rx_mu);
        assert(rx_on_l[0] == p_ab);
        assert(rx_on_d[0] == p_ba);
    }

    // Exercise BgpByteChannel round-trip + reset_session recovery.
    const std::string msg = "bgp-channel-payload-test-1234567890";
    assert(dialer->bgp_channel().try_write(
               std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size())) ==
           msg.size());
    std::string got;
    assert(wait_until([&]() {
        uint8_t buf[64];
        size_t n = listener->bgp_channel().try_read(buf);
        if (n > 0) got.append(reinterpret_cast<const char*>(buf), n);
        return got == msg;
    }, 3000));

    // Exercise reset_session() recovery initiated from BOTH sides (covers both
    // BGP-dialer-initiated and BGP-listener-initiated resets regardless of key order).
    const uint64_t ep_d0 = dialer->bgp_channel().session_epoch();
    const uint64_t ep_l0 = listener->bgp_channel().session_epoch();
    dialer->bgp_channel().reset_session();
    assert(wait_until([&]() {
        return dialer->bgp_channel().session_open() &&
               listener->bgp_channel().session_open() &&
               dialer->bgp_channel().session_epoch() > ep_d0 &&
               listener->bgp_channel().session_epoch() > ep_l0;
    }, 5000));

    const uint64_t ep_d1 = dialer->bgp_channel().session_epoch();
    const uint64_t ep_l1 = listener->bgp_channel().session_epoch();
    listener->bgp_channel().reset_session();
    assert(wait_until([&]() {
        return dialer->bgp_channel().session_open() &&
               listener->bgp_channel().session_open() &&
               dialer->bgp_channel().session_epoch() > ep_d1 &&
               listener->bgp_channel().session_epoch() > ep_l1;
    }, 5000));

    dialer->stop();
    listener->stop();
    ::unlink(a_priv_file.c_str());
    ::unlink(psk_file.c_str());
    std::cout << "[PASS] test_dial_listen_and_allow_from\n";
}

void test_both_mode_bgp_overlay_and_hitless_rekey() {
    auto a = make_keypair();
    auto b = make_keypair();
    const std::string psk = make_psk_b64();
    const uint16_t port_a = pick_free_udp_port();
    const uint16_t port_b = pick_free_udp_port();

    Stats stats_a, stats_b;
    std::string err;

    LinkSpec spec_a;
    spec_a.name = "ab";
    spec_a.protocol = "wg";
    spec_a.mode = LinkMode::Both;
    spec_a.listen = "127.0.0.1";
    spec_a.listen_port = port_a;
    spec_a.address = "127.0.0.1";
    spec_a.port = port_b;
    spec_a.mtu = 1420;
    spec_a.settings = nlohmann::json{
        {"privateKey", a.priv_b64},
        {"peerPublicKey", b.pub_b64},
        {"presharedKey", psk},
        {"rekeyAfterSec", 5},
        {"rejectAfterSec", 15},
    };

    LinkSpec spec_b = spec_a;
    spec_b.listen_port = port_b;
    spec_b.port = port_a;
    spec_b.settings["privateKey"] = b.priv_b64;
    spec_b.settings["peerPublicKey"] = a.pub_b64;

    auto link_a = std::shared_ptr<PeerLink>(make_wg_peer_link(spec_a, stats_a, err));
    auto link_b = std::shared_ptr<PeerLink>(make_wg_peer_link(spec_b, stats_b, err));
    assert(link_a && link_b);

    // Mount full BGP OverlayRouters over both WireGuard PeerLinks.
    auto make_router = [](uint32_t asn, const char* rid, const char* tun_cidr,
                          uint32_t remote_asn) {
        bgp::RouterConfig cfg;
        cfg.asn = asn;
        cfg.router_id = *ip_stack::IpAddr::parse(rid);
        cfg.tun.enabled = true;
        cfg.tun.name = "wgtest0";
        cfg.tun.mtu = 1420;
        cfg.tun.addresses.push_back(*bgp::parse_interface_cidr(tun_cidr));
        cfg.networks.push_back(*bgp::parse_strict_cidr(tun_cidr));
        bgp::LinkNeighborConfig nb;
        nb.link = "ab";
        nb.remote_asn = remote_asn;
        nb.keepalive_sec = 5;
        nb.hold_time_sec = 15;
        const auto rule = bgp::PrefixRule(*bgp::parse_strict_cidr("10.200.0.0/16"), 32);
        nb.allow_in_prefixes.push_back(rule);
        nb.allow_out_prefixes.push_back(rule);
        cfg.neighbors.push_back(nb);
        return cfg;
    };

    auto tun_a = std::make_shared<bgp::MemoryTunDevice>("wga0", 1420);
    auto tun_b = std::make_shared<bgp::MemoryTunDevice>("wgb0", 1420);

    bgp::OverlayRouter::Options opts_a;
    opts_a.custom_tun = tun_a;
    opts_a.custom_route_backend = std::make_shared<bgp::MockRouteBackend>();
    bgp::OverlayRouter::Options opts_b;
    opts_b.custom_tun = tun_b;
    opts_b.custom_route_backend = std::make_shared<bgp::MockRouteBackend>();

    bgp::OverlayRouter router_a(make_router(65100, "10.200.1.1", "10.200.1.1/32", 65200), opts_a);
    bgp::OverlayRouter router_b(make_router(65200, "10.200.2.1", "10.200.2.1/32", 65100), opts_b);

    assert(router_a.add_peer_link("ab", link_a, err));
    assert(router_b.add_peer_link("ab", link_b, err));
    assert(router_a.start(err));
    assert(router_b.start(err));

    const auto ip_a = *ip_stack::IpAddr::parse("10.200.1.1");
    const auto ip_b = *ip_stack::IpAddr::parse("10.200.2.1");

    // Wait for BGP Established and both /32 routes installed.
    assert(wait_until([&]() {
        auto na = router_a.engine()->neighbor_snapshots();
        auto nb = router_b.engine()->neighbor_snapshots();
        auto fa = router_a.current_fib();
        auto fb = router_b.current_fib();
        return !na.empty() && na[0].fsm_state == bgp::BgpFsmState::Established &&
               !nb.empty() && nb[0].fsm_state == bgp::BgpFsmState::Established &&
               fa && fb && fa->lookup(ip_b) != nullptr && fb->lookup(ip_a) != nullptr;
    }, 6000));

    const uint64_t epoch_a0 = link_a->bgp_channel().session_epoch();
    const uint64_t epoch_b0 = link_b->bgp_channel().session_epoch();

    // Forward real IPv4 packets through MemoryTun -> FibRouter -> WireGuard -> FibRouter -> MemoryTun.
    const auto pkt = make_ipv4_udp_packet("10.200.1.1", "10.200.2.1", 12345, 54321, "wg-bgp-routed");
    tun_a->inject_from_host(pkt);
    assert(wait_until([&]() { return tun_b->pending_to_host() >= 1; }, 3000));
    auto delivered = tun_b->pop_to_host();
    assert(delivered.has_value() && delivered->size() == pkt.size());

    // Wait past rekeyAfterSec (5s) while sending traffic, verify BGP stays Established with ZERO flap!
    const auto rekey_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(5600);
    while (std::chrono::steady_clock::now() < rekey_deadline) {
        tun_a->inject_from_host(pkt);
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    while (tun_b->pop_to_host().has_value()) {}
    tun_a->inject_from_host(pkt);
    assert(wait_until([&]() { return tun_b->pending_to_host() >= 1; }, 3000));

    auto na_after = router_a.engine()->neighbor_snapshots();
    auto nb_after = router_b.engine()->neighbor_snapshots();
    assert(na_after[0].fsm_state == bgp::BgpFsmState::Established);
    assert(nb_after[0].fsm_state == bgp::BgpFsmState::Established);
    assert(link_a->bgp_channel().session_epoch() == epoch_a0);
    assert(link_b->bgp_channel().session_epoch() == epoch_b0);

    router_a.stop();
    router_b.stop();
    link_a->stop();
    link_b->stop();
    std::cout << "[PASS] test_both_mode_bgp_overlay_and_hitless_rekey\n";
}

}  // namespace

int main() {
    test_validation_and_key_file_permissions();
    test_dial_listen_and_allow_from();
    test_both_mode_bgp_overlay_and_hitless_rekey();
    return 0;
}
