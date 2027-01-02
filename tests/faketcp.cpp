#undef NDEBUG

#include "faketcp.hpp"
#include "peer_link.hpp"
#include "wg.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace kerlico;
using namespace kerlico::wg;

namespace {

void test_ipv4_and_ipv6_framing_and_checksum() {
    const uint8_t src4[4] = {198, 51, 100, 10};
    const uint8_t dst4[4] = {203, 0, 113, 20};
    const uint8_t payload[] = {4, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};

    const uint16_t data_wnd = static_cast<uint16_t>(kFakeTcpDefaultWindow >> kFakeTcpWindowScale);
    uint8_t buf[128]{};
    const size_t n = build_faketcp_segment(
        /*is_v6=*/false, src4, dst4, 41234, 51820, 0x11223344u, 0x55667788u,
        kFakeTcpAck, data_wnd,
        payload, sizeof(payload), buf, sizeof(buf));
    assert(n == kFakeTcpHdrLen + sizeof(payload));

    ParsedFakeTcp parsed{};
    assert(parse_faketcp_segment(false, src4, dst4, buf, n, parsed, true));
    assert(parsed.src_port == 41234);
    assert(parsed.dst_port == 51820);
    assert(parsed.seq == 0x11223344u);
    assert(parsed.ack == 0x55667788u);
    assert(parsed.flags == kFakeTcpAck);
    assert(parsed.window == data_wnd);
    assert(parsed.payload.size() == sizeof(payload));
    assert(std::memcmp(parsed.payload.data(), payload, sizeof(payload)) == 0);

    // Zero-copy in-place build when payload is already positioned at `buf + kFakeTcpHdrLen`.
    uint8_t inplace[128]{};
    std::memcpy(inplace + kFakeTcpHdrLen, payload, sizeof(payload));
    const size_t n_in = build_faketcp_segment(
        false, src4, dst4, 41234, 51820, 0x11223344u, 0x55667788u,
        kFakeTcpAck, data_wnd,
        inplace + kFakeTcpHdrLen, sizeof(payload), inplace, sizeof(inplace));
    assert(n_in == n);
    assert(std::memcmp(inplace, buf, n) == 0);

    // Bit flip must fail checksum verification.
    buf[n - 1] ^= 0x01u;
    assert(!parse_faketcp_segment(false, src4, dst4, buf, n, parsed, true));
    buf[n - 1] ^= 0x01u;

    // SYN segment includes 12-byte options (MSS, NOP+WS=12, NOP+NOP+SACK-OK).
    const size_t syn_len = build_faketcp_segment(
        false, src4, dst4, 41234, 51820, 1000u, 0u, kFakeTcpSyn, 0,
        nullptr, 0, buf, sizeof(buf));
    assert(syn_len == kFakeTcpSynHdrLen);
    assert(parse_faketcp_segment(false, src4, dst4, buf, syn_len, parsed, true));
    assert(parsed.flags == kFakeTcpSyn && parsed.payload.empty());
    assert(parsed.window == kFakeTcpSynWindow);
    assert(buf[24] == 1 && buf[25] == 3 && buf[26] == 3 && buf[27] == kFakeTcpWindowScale);
    assert(buf[28] == 1 && buf[29] == 1 && buf[30] == 4 && buf[31] == 2);

    // IPv6 framing + odd payload length checksum.
    const uint8_t src6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const uint8_t dst6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    const uint8_t odd_payload[17] = {
        4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const size_t n6 = build_faketcp_segment(
        /*is_v6=*/true, src6, dst6, 51821, 51821, 0xFFFFFFF0u, 0x00000010u,
        kFakeTcpAck, data_wnd,
        odd_payload, sizeof(odd_payload), buf, sizeof(buf));
    assert(n6 == kFakeTcpHdrLen + sizeof(odd_payload));
    assert(parse_faketcp_segment(true, src6, dst6, buf, n6, parsed, true));
    assert(parsed.seq == 0xFFFFFFF0u && parsed.ack == 0x00000010u);
    assert(parsed.payload.size() == sizeof(odd_payload));
    assert(std::memcmp(parsed.payload.data(), odd_payload, sizeof(odd_payload)) == 0);

    // Exhaustive cross-check of 64-bit unrolled checksum vs reference 16-bit byte loop across
    // odd/even lengths, unaligned buffer offsets, and all-0xFF carry-overflow patterns.
    auto ref_csum_v4 = [](const uint8_t s4[4], const uint8_t d4[4],
                          const uint8_t* seg, size_t len) -> uint16_t {
        uint32_t sum = 0;
        auto add = [&](const uint8_t* p, size_t n) {
            for (size_t i = 0; i + 1 < n; i += 2) {
                sum += (uint32_t(p[i]) << 8) | uint32_t(p[i + 1]);
            }
            if (n & 1u) sum += uint32_t(p[n - 1]) << 8;
        };
        add(s4, 4);
        add(d4, 4);
        sum += 6u + static_cast<uint32_t>(len);
        add(seg, len);
        while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
        return static_cast<uint16_t>(~sum & 0xFFFFu);
    };

    std::vector<uint8_t> raw(1540);
    for (size_t i = 0; i < raw.size(); ++i) {
        raw[i] = static_cast<uint8_t>((i * 131u + 17u) & 0xFFu);
    }
    for (size_t align_off : {size_t(0), size_t(1), size_t(2), size_t(3), size_t(7)}) {
        for (size_t len : {size_t(0), size_t(1), size_t(2), size_t(3), size_t(7), size_t(8),
                           size_t(15), size_t(31), size_t(32), size_t(33), size_t(63), size_t(64),
                           size_t(148), size_t(1420), size_t(1451), size_t(1452)}) {
            const uint16_t got = compute_faketcp_checksum_v4(src4, dst4, raw.data() + align_off, len);
            const uint16_t want = ref_csum_v4(src4, dst4, raw.data() + align_off, len);
            assert(got == want);
        }
    }
    std::vector<uint8_t> ones(1453, 0xFFu);
    assert(compute_faketcp_checksum_v4(src4, dst4, ones.data() + 1, 1451) ==
           ref_csum_v4(src4, dst4, ones.data() + 1, 1451));
    assert(compute_faketcp_checksum_v4(src4, dst4, ones.data(), 1452) ==
           ref_csum_v4(src4, dst4, ones.data(), 1452));
}

void test_handshake_glare_rst_immunity_and_wraparound() {
    using Clock = FakeTcpSession::Clock;
    const auto t0 = Clock::now();

    // 1. Standard 3-way handshake: A (SYN) -> B (SYN|ACK) -> A (ACK) -> both Established.
    FakeTcpSession a;
    FakeTcpSession b;
    const auto syn = a.initiate_syn(t0);
    assert(syn.send && syn.flags == kFakeTcpSyn);
    assert(!a.is_established() && a.state() == FakeTcpState::SynSent);

    ParsedFakeTcp seg{};
    seg.seq = syn.seq;
    seg.ack = syn.ack;
    seg.flags = syn.flags;
    const auto synack = b.on_rx_control(seg, true, t0);
    assert(synack.send && synack.flags == (kFakeTcpSyn | kFakeTcpAck));
    assert(synack.ack == syn.seq + 1u);
    assert(!b.is_established() && b.state() == FakeTcpState::SynReceived);

    seg.seq = synack.seq;
    seg.ack = synack.ack;
    seg.flags = synack.flags;
    const auto ack = a.on_rx_control(seg, true, t0);
    assert(ack.send && ack.flags == kFakeTcpAck);
    assert(a.is_established());

    seg.seq = ack.seq;
    seg.ack = ack.ack;
    seg.flags = ack.flags;
    const auto done = b.on_rx_control(seg, true, t0);
    assert(!done.send);
    assert(b.is_established());

    // 2. Blind RST must be ignored (session stays Established).
    ParsedFakeTcp rst{};
    rst.seq = synack.seq + 1u;
    rst.ack = ack.seq;
    rst.flags = kFakeTcpRst;
    assert(!a.on_rx_control(rst, true, t0).send);
    assert(a.is_established());

    // 3. Monotonic TX seq advance and authenticated RX ack tracking + dynamic window refill.
    uint32_t s1 = 0, a1 = 0, s2 = 0, a2 = 0;
    uint16_t w1 = 0, w2 = 0;
    a.allocate_tx_seq_ack(148, s1, a1, w1);
    a.allocate_tx_seq_ack(1408, s2, a2, w2);
    assert(s2 == s1 + 148u);
    assert(a1 == synack.seq + 1u);
    assert(w1 == static_cast<uint16_t>(kFakeTcpDefaultWindow >> kFakeTcpWindowScale));

    assert(!b.on_authenticated_rx(s1, 148));
    assert(!b.on_authenticated_rx(s2, 1408));
    // Out-of-order older packet must not regress rcv_ack.
    (void)b.on_authenticated_rx(s1, 148);
    uint32_t b_seq = 0, b_ack = 0;
    uint16_t b_wnd = 0;
    b.current_seq_ack(b_seq, b_ack, b_wnd);
    assert(b_ack == s2 + 1408u);
    assert(b_wnd <= w1);

    // 4. Simultaneous open (glare): both C and D send SYN simultaneously.
    FakeTcpSession c;
    FakeTcpSession d;
    const auto c_syn = c.initiate_syn(t0);
    const auto d_syn = d.initiate_syn(t0);
    ParsedFakeTcp p_c{0, 0, c_syn.seq, 0, c_syn.flags, 0, {}};
    ParsedFakeTcp p_d{0, 0, d_syn.seq, 0, d_syn.flags, 0, {}};
    const auto d_sa = d.on_rx_control(p_c, true, t0);
    const auto c_sa = c.on_rx_control(p_d, true, t0);
    assert(d_sa.send && d_sa.flags == (kFakeTcpSyn | kFakeTcpAck));
    assert(c_sa.send && c_sa.flags == (kFakeTcpSyn | kFakeTcpAck));

    ParsedFakeTcp p_dsa{0, 0, d_sa.seq, d_sa.ack, d_sa.flags, 0, {}};
    ParsedFakeTcp p_csa{0, 0, c_sa.seq, c_sa.ack, c_sa.flags, 0, {}};
    assert(c.on_rx_control(p_dsa, true, t0).send);
    assert(d.on_rx_control(p_csa, true, t0).send);
    assert(c.is_established() && d.is_established());

    // 5. Peer restart SYN re-establishes an active session when allowed.
    FakeTcpSession e;
    const auto e_syn = e.initiate_syn(t0 + std::chrono::seconds(5));
    ParsedFakeTcp p_esyn{0, 0, e_syn.seq, 0, e_syn.flags, 0, {}};
    const auto b_sa2 = b.on_rx_control(p_esyn, /*allow_reopen_syn=*/true,
                                       t0 + std::chrono::seconds(5));
    assert(b_sa2.send && b_sa2.flags == (kFakeTcpSyn | kFakeTcpAck));
    assert(b.state() == FakeTcpState::SynReceived);
}

std::string hex32(const std::array<uint8_t, 32>& key) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (size_t i = 0; i < 32; ++i) {
        out[2 * i] = kHex[key[i] >> 4];
        out[2 * i + 1] = kHex[key[i] & 0x0Fu];
    }
    return out;
}

void test_transport_config_validation() {
    auto priv_a = parse_key_b64("aW5pdF9wcml2YXRlX2tleV9mb3JfdGVzdF9hMTIzNDU=");
    auto priv_b = parse_key_b64("aW5pdF9wcml2YXRlX2tleV9mb3JfdGVzdF9iMTIzNDU=");
    assert(priv_a.has_value() && priv_b.has_value());
    PrivateKey ka{*priv_a};
    PrivateKey kb{*priv_b};
    const PublicKey pb = public_of(kb);

    auto make_spec = [&](const char* transport) {
        LinkSpec spec;
        spec.name = "ft-test";
        spec.protocol = "wireguard";
        spec.mode = LinkMode::Both;
        spec.address = "198.51.100.2";
        spec.port = 51820;
        spec.listen = "0.0.0.0";
        spec.listen_port = 51820;
        spec.mtu = 1408;
        spec.settings = nlohmann::json{
            {"transport", transport},
            {"privateKey", hex32(ka.bytes)},
            {"peerPublicKey", hex32(pb.bytes)},
        };
        return spec;
    };

    std::string err;
    assert(validate_wg_link_spec(make_spec("udp"), nullptr, err));
    assert(validate_wg_link_spec(make_spec("faketcp"), nullptr, err));
    assert(!validate_wg_link_spec(make_spec("quic"), nullptr, err));
    assert(err.find("transport") != std::string::npos);
}

}  // namespace

int main() {
    std::printf("[1/3] Fake-TCP IPv4/IPv6 framing, in-place zero-copy & checksum...\n");
    test_ipv4_and_ipv6_framing_and_checksum();
    std::printf("[2/3] Fake-TCP 3-way handshake, glare, RST immunity & seq tracking...\n");
    test_handshake_glare_rst_immunity_and_wraparound();
    std::printf("[3/3] WireGuard link settings.transport validation...\n");
    test_transport_config_validation();
    std::printf("ALL WG FAKETCP TESTS PASSED.\n");
    return 0;
}
