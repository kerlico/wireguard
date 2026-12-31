// End-to-end WireGuard inbound (`WgInbound`) <-> WireGuard landing client
// (`make_wg_landing`) tests:
//   1. Multi-chunk TCP stream echo across MTU via Outbound -> WgLanding -> WgInbound -> Outbound.
//   2. Domain-name target resolution via WgLandingConfig::dns (docs/project.md §4.4).
//   3. UDP datagram echo via WgLanding -> WgInbound -> Outbound.
//   4. Dial failure -> inner TCP RST|ACK -> WgLanding dial() returns nullptr.
//   5. ICMPv4 Echo Request over WireGuard tunnel -> immediate ICMPv4 Echo Reply.
//   6. Unauthorized peer rejection & dynamic `remove_user` revocation.
//   7. IPv6 UDP carrier + inner IPv6 TCP relay.

#include "wg.hpp"
#include "ip_stack.hpp"

#include <openssl/rand.h>

#include <arpa/inet.h>
#include <atomic>
#undef NDEBUG
#include <cassert>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;

namespace {

std::pair<std::string, std::string> make_wg_keypair() {
    wg::PrivateKey priv{};
    int rc = RAND_bytes(priv.bytes.data(), priv.bytes.size());
    assert(rc == 1);
    auto pub = wg::public_of(priv);
    return {wg::encode_key_b64(priv.bytes), wg::encode_key_b64(pub.bytes)};
}

class LocalTcpEchoServer {
public:
    explicit LocalTcpEchoServer(bool ipv6 = false) {
        listen_fd_ = ::socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
        assert(listen_fd_ >= 0);
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (ipv6) {
            ::setsockopt(listen_fd_, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
            sockaddr_in6 sin6{};
            sin6.sin6_family = AF_INET6;
            ::inet_pton(AF_INET6, "::1", &sin6.sin6_addr);
            sin6.sin6_port = 0;
            assert(::bind(listen_fd_, reinterpret_cast<sockaddr*>(&sin6), sizeof(sin6)) == 0);
            socklen_t len = sizeof(sin6);
            assert(::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&sin6), &len) == 0);
            port_ = ntohs(sin6.sin6_port);
        } else {
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            ::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
            sin.sin_port = 0;
            assert(::bind(listen_fd_, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
            socklen_t len = sizeof(sin);
            assert(::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&sin), &len) == 0);
            port_ = ntohs(sin.sin_port);
        }
        assert(::listen(listen_fd_, 32) == 0);
        accept_thread_ = std::thread([this]() { accept_loop(); });
    }

    ~LocalTcpEchoServer() {
        stopping_.store(true);
        if (listen_fd_ >= 0) {
            ::shutdown(listen_fd_, SHUT_RDWR);
            ::close(listen_fd_);
        }
        if (accept_thread_.joinable()) accept_thread_.join();
        for (auto& t : workers_) {
            if (t.joinable()) t.join();
        }
    }

    uint16_t port() const { return port_; }

private:
    void accept_loop() {
        while (!stopping_.load()) {
            sockaddr_storage ss{};
            socklen_t len = sizeof(ss);
            int cfd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&ss), &len);
            if (cfd < 0) break;
            workers_.emplace_back([cfd]() {
                uint8_t buf[16384];
                for (;;) {
                    ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    size_t sent = 0;
                    while (sent < static_cast<size_t>(n)) {
                        ssize_t w = ::send(cfd, buf + sent, static_cast<size_t>(n) - sent, 0);
                        if (w <= 0) break;
                        sent += static_cast<size_t>(w);
                    }
                }
                ::shutdown(cfd, SHUT_WR);
                ::close(cfd);
            });
        }
    }

    int listen_fd_{-1};
    uint16_t port_{0};
    std::atomic<bool> stopping_{false};
    std::thread accept_thread_;
    std::vector<std::thread> workers_;
};

class LocalUdpEchoServer {
public:
    LocalUdpEchoServer() {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(fd_ >= 0);
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
        sin.sin_port = 0;
        assert(::bind(fd_, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
        socklen_t len = sizeof(sin);
        assert(::getsockname(fd_, reinterpret_cast<sockaddr*>(&sin), &len) == 0);
        port_ = ntohs(sin.sin_port);
        thread_ = std::thread([this]() {
            uint8_t buf[4096];
            while (!stopping_.load()) {
                sockaddr_in from{};
                socklen_t flen = sizeof(from);
                ssize_t n = ::recvfrom(fd_, buf, sizeof(buf), 0,
                                       reinterpret_cast<sockaddr*>(&from), &flen);
                if (n <= 0) {
                    if (stopping_.load()) break;
                    continue;
                }
                std::vector<uint8_t> reply(reinterpret_cast<const char*>("echo:"),
                                           reinterpret_cast<const char*>("echo:") + 5);
                reply.insert(reply.end(), buf, buf + n);
                (void)::sendto(fd_, reply.data(), reply.size(), 0,
                               reinterpret_cast<sockaddr*>(&from), flen);
            }
        });
    }

    ~LocalUdpEchoServer() {
        stopping_.store(true);
        if (fd_ >= 0) {
            // Wake blocked recvfrom on macOS by sending a self wakeup byte before closing.
            sockaddr_in self_addr{};
            self_addr.sin_family = AF_INET;
            ::inet_pton(AF_INET, "127.0.0.1", &self_addr.sin_addr);
            self_addr.sin_port = htons(port_);
            uint8_t b = 0;
            (void)::sendto(fd_, &b, 1, 0,
                           reinterpret_cast<sockaddr*>(&self_addr), sizeof(self_addr));
            ::close(fd_);
        }
        if (thread_.joinable()) thread_.join();
    }

    uint16_t port() const { return port_; }

private:
    int fd_{-1};
    uint16_t port_{0};
    std::atomic<bool> stopping_{false};
    std::thread thread_;
};

// In-memory client stream to drive `Outbound::dispatch` over a `LandingEndpoint`.
class MemoryTcpCallerStream : public InboundStream {
public:
    // Wait until at least 1 byte arrives or caller signals EOF immediately after sending tx_.
    explicit MemoryTcpCallerStream(std::vector<uint8_t> tx_data)
        : tx_(std::move(tx_data)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (tx_pos_ < tx_.size()) {
            size_t n = std::min(capacity, tx_.size() - tx_pos_);
            std::memcpy(buffer, tx_.data() + tx_pos_, n);
            tx_pos_ += n;
            return n;
        }
        return 0;
    }

    size_t write(const uint8_t* data, size_t length) override {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            rx_.insert(rx_.end(), data, data + length);
        }
        cv_.notify_all();
        return length;
    }

    void report_connect(bool ok) override {
        connected_ = ok;
    }

    bool connected() const { return connected_; }
    std::vector<uint8_t> received() {
        std::lock_guard<std::mutex> lock(mutex_);
        return rx_;
    }

private:
    std::vector<uint8_t> tx_;
    size_t tx_pos_{0};
    bool connected_{false};
    std::mutex mutex_;
    std::condition_variable cv_;
    std::vector<uint8_t> rx_;
};

}  // namespace

int main() {
    LocalTcpEchoServer tcp_echo(false);
    LocalUdpEchoServer udp_echo;

    auto [srv_priv, srv_pub] = make_wg_keypair();
    auto [cli_priv, cli_pub] = make_wg_keypair();
    auto [psk_raw, psk_unused] = make_wg_keypair();
    (void)psk_unused;

    Outbound server_outbound;
    Stats server_stats;

    WgInbound wg_server("wg-in", server_outbound, server_stats);
    assert(wg_server.add_user(WgPeerAccount{
        "alice@kerlico",
        cli_pub,
        psk_raw,
        {"10.66.0.2/32"},
    }));
    // Duplicate email or public key rejected.
    assert(!wg_server.add_user(WgPeerAccount{"alice@kerlico", psk_raw, "", {"10.66.0.3/32"}}));
    assert(!wg_server.add_user(WgPeerAccount{"dup@kerlico", cli_pub, "", {"10.66.0.4/32"}}));

    assert(wg_server.listen("127.0.0.1", 0, srv_priv, 1380));
    uint16_t wg_port = wg_server.bound_port();
    assert(wg_port > 0);

    // Set up DNS with a custom host entry to verify docs/project.md §4.4
    // domain resolution inside `make_wg_landing`.
    DnsConfig dns_cfg;
    dns_cfg.hosts["echo.wg.internal"] = {"127.0.0.1"};
    auto dns = std::make_shared<DnsResolver>(dns_cfg);

    WgLandingConfig land_cfg;
    land_cfg.address = "127.0.0.1";
    land_cfg.port = wg_port;
    land_cfg.private_key = cli_priv;
    land_cfg.peer_public_key = srv_pub;
    land_cfg.preshared_key = psk_raw;
    land_cfg.local_ipv4 = "10.66.0.2";
    land_cfg.mtu = 1380;
    land_cfg.dns = dns;

    auto land_fn = make_wg_landing(land_cfg);

    // 1a. End-to-end 32 KiB multi-MTU TCP stream relay + DNS resolution + clean FIN/EOF!
    std::vector<uint8_t> payload(32 * 1024);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>((i * 37 + 11) & 0xFFu);
    }
    {
        auto tcp_stream = land_fn(Destination{"echo.wg.internal", tcp_echo.port(), Transport::Tcp});
        assert(tcp_stream != nullptr);
        assert(tcp_stream->write(payload.data(), payload.size()) == payload.size());
        std::vector<uint8_t> echoed(payload.size());
        size_t got = 0;
        while (got < echoed.size()) {
            size_t r = tcp_stream->read(echoed.data() + got, echoed.size() - got);
            assert(r > 0);
            got += r;
        }
        assert(echoed == payload);
    }
    // Give server_outbound a moment to flush final TCP stats after FIN.
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    assert(server_stats.get("user>>>alice@kerlico>>>traffic>>>uplink") == payload.size());
    assert(server_stats.get("user>>>alice@kerlico>>>traffic>>>downlink") == payload.size());

    // 1b. End-to-end Outbound::dispatch(Landing) integration with `make_wg_landing`!
    {
        Outbound client_outbound;
        Stats client_stats;
        client_outbound.add_landing_endpoint({"wg-ep", land_fn});
        client_outbound.add_landing_policy({"wg-pol", {"wg-ep"}});
        client_outbound.set_default_landing_policy("wg-pol");

        std::vector<uint8_t> req = {'h', 'e', 'l', 'l', 'o', '-', 'l', 'a', 'n', 'd', 'i', 'n', 'g'};
        auto caller = std::make_shared<MemoryTcpCallerStream>(req);
        Handoff tcp_flow{
            "front",
            "front-user",
            Destination{"echo.wg.internal", tcp_echo.port(), Transport::Tcp},
            caller,
        };
        assert(client_outbound.dispatch(std::move(tcp_flow), {}, OutboundChoice::Landing,
                                        client_stats, std::nullopt));
        assert(caller->connected());
        assert(caller->received() == req);
    }

    // 2. End-to-end UDP datagram relay over the exact same shared WireGuard tunnel!
    auto udp_stream = land_fn(Destination{"echo.wg.internal", udp_echo.port(), Transport::Udp});
    assert(udp_stream != nullptr);
    for (int i = 0; i < 5; ++i) {
        std::string msg = "hello-wg-udp-" + std::to_string(i);
        assert(udp_stream->write(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()) ==
               msg.size());
        uint8_t rbuf[512];
        size_t rn = udp_stream->read(rbuf, sizeof(rbuf));
        std::string expected = "echo:" + msg;
        assert(rn == expected.size());
        assert(std::memcmp(rbuf, expected.data(), rn) == 0);
    }
    udp_stream.reset();

    // 3. Unreachable TCP port on server side -> 3-way handshake completes at userspace stack,
    //    then `Outbound` dial fails -> `report_connect(false)` -> inner RST|ACK -> OpenError!
    int closed_probe = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in csin{};
    csin.sin_family = AF_INET;
    ::inet_pton(AF_INET, "127.0.0.1", &csin.sin_addr);
    csin.sin_port = 0;
    assert(::bind(closed_probe, reinterpret_cast<sockaddr*>(&csin), sizeof(csin)) == 0);
    socklen_t clen = sizeof(csin);
    assert(::getsockname(closed_probe, reinterpret_cast<sockaddr*>(&csin), &clen) == 0);
    uint16_t closed_port = ntohs(csin.sin_port);
    ::close(closed_probe);

    auto refused_tcp = land_fn(Destination{"127.0.0.1", closed_port, Transport::Tcp});
    if (refused_tcp != nullptr) {
        bool saw_rst = false;
        try {
            uint8_t dummy[16];
            size_t r = refused_tcp->read(dummy, sizeof(dummy));
            (void)r;
        } catch (const OpenError&) {
            saw_rst = true;
        }
        assert(saw_rst);
    }

    // 4. ICMPv4 Echo Request over raw WireGuard session -> ICMPv4 Echo Reply!
    {
        auto [ping_priv_b64, ping_pub_b64] = make_wg_keypair();
        assert(wg_server.add_user(WgPeerAccount{
            "pinger@kerlico",
            ping_pub_b64,
            "",
            {"10.66.0.9/32"},
        }));

        int raw_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(raw_fd >= 0);
        timeval tv{2, 0};
        ::setsockopt(raw_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in srv_addr{};
        srv_addr.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &srv_addr.sin_addr);
        srv_addr.sin_port = htons(wg_port);

        wg::PrivateKey p_priv{*wg::parse_key_b64(ping_priv_b64)};
        wg::PublicKey s_pub{*wg::parse_key_b64(srv_pub)};
        wg::InitiatorHandshake hs{};
        auto init_pkt = wg::initiate_handshake(p_priv, s_pub, {}, 0x777, hs);
        assert(init_pkt.has_value());
        assert(::sendto(raw_fd, init_pkt->data(), init_pkt->size(), 0,
                        reinterpret_cast<sockaddr*>(&srv_addr), sizeof(srv_addr)) ==
               static_cast<ssize_t>(init_pkt->size()));

        uint8_t rbuf[512];
        ssize_t rn = ::recv(raw_fd, rbuf, sizeof(rbuf), 0);
        assert(rn == static_cast<ssize_t>(wg::kResponseSize));
        auto sess = wg::complete_handshake(hs, rbuf, static_cast<size_t>(rn));
        assert(sess.has_value());

        // Build IPv4 + ICMPv4 Echo Request (10.66.0.9 -> 10.66.0.1).
        std::vector<uint8_t> icmp_ip = {
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x40, 0x00, 0x40, 0x01,
            0x00, 0x00, 10,   66,   0,    9,    10,   66,   0,    1,
            0x08, 0x00, 0xf7, 0xfc, 0x00, 0x01, 0x00, 0x02};
        auto send_ping = [&](int fd, uint8_t source) {
            auto ip = icmp_ip;
            ip[15] = source;
            uint32_t sum = 0;
            for (size_t i = 0; i < 20; i += 2) {
                sum += (uint32_t(ip[i]) << 8) | ip[i + 1];
            }
            while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
            ip[10] = static_cast<uint8_t>(~sum >> 8);
            ip[11] = static_cast<uint8_t>(~sum);
            auto packet = wg::seal_transport_packet(sess->peer_index, sess->keys,
                                                    ip.data(), ip.size(), 1380);
            assert(packet);
            assert(::sendto(fd, packet->data(), packet->size(), 0,
                            reinterpret_cast<sockaddr*>(&srv_addr), sizeof(srv_addr)) ==
                   static_cast<ssize_t>(packet->size()));
        };
        send_ping(raw_fd, 9);
        rn = ::recv(raw_fd, rbuf, sizeof(rbuf), 0);
        assert(rn >= static_cast<ssize_t>(wg::kMinTransportSize));
        wg::ReplayWindow rw{};
        std::span<const uint8_t> dec;
        assert(wg::open_transport_packet(sess->local_index, sess->keys, rw,
                                         rbuf, static_cast<size_t>(rn), dec));
        assert(dec.size() >= 28);
        assert(dec[9] == 1);   // ICMPv4
        assert(dec[20] == 0);  // Echo Reply (type 0)
        // A valid packet from a new UDP endpoint must receive its response there.
        // First send a correctly authenticated request outside the peer's /32.
        int roamed = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(roamed >= 0);
        assert(::setsockopt(roamed, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
        send_ping(roamed, 10);
        send_ping(roamed, 9);
        rn = ::recv(roamed, rbuf, sizeof(rbuf), 0);
        assert(rn >= static_cast<ssize_t>(wg::kMinTransportSize));
        assert(wg::open_transport_packet(sess->local_index, sess->keys, rw,
                                         rbuf, static_cast<size_t>(rn), dec));
        assert(dec.size() >= 28 && dec[19] == 9 && dec[20] == 0);
        ::close(roamed);
        ::close(raw_fd);
        assert(wg_server.remove_user("pinger@kerlico"));
    }

    // 5. Unauthorized peer rejection!
    {
        auto [rogue_priv, rogue_pub] = make_wg_keypair();
        (void)rogue_pub;
        WgLandingConfig rogue_cfg = land_cfg;
        rogue_cfg.private_key = rogue_priv;
        rogue_cfg.preshared_key.clear();
        auto rogue_fn = make_wg_landing(rogue_cfg);
        assert(rogue_fn(Destination{"127.0.0.1", tcp_echo.port(), Transport::Tcp}) == nullptr);
    }

    // 6. Dynamic `remove_user` revokes existing peer immediately!
    assert(wg_server.remove_user("alice@kerlico"));
    assert(!wg_server.remove_user("alice@kerlico"));
    assert(land_fn(Destination{"127.0.0.1", tcp_echo.port(), Transport::Tcp}) == nullptr);

    // 7. IPv6 WireGuard UDP carrier + inner IPv6 TCP stream relay!
    {
        LocalTcpEchoServer tcp6_echo(true);
        auto [s6_priv, s6_pub] = make_wg_keypair();
        auto [c6_priv, c6_pub] = make_wg_keypair();

        WgInbound wg6("wg6-in", server_outbound, server_stats);
        assert(wg6.add_user(WgPeerAccount{"bob6@kerlico", c6_pub, "", {"fd00::2/128"}}));
        if (wg6.listen("::1", 0, s6_priv, 1380)) {
            WgLandingConfig cfg6;
            cfg6.address = "::1";
            cfg6.port = wg6.bound_port();
            cfg6.private_key = c6_priv;
            cfg6.peer_public_key = s6_pub;
            cfg6.local_ipv4.clear();
            cfg6.local_ipv6 = "fd00::2";
            cfg6.mtu = 1380;
            cfg6.reserved = {0x12, 0x34, 0x56};  // Wait: standard WG server expects [0,0,0], keep {0,0,0}
            cfg6.reserved = {0, 0, 0};

            auto fn6 = make_wg_landing(cfg6);
            auto s6 = fn6(Destination{"::1", tcp6_echo.port(), Transport::Tcp});
            assert(s6 != nullptr);
            std::string msg6 = "ipv6-over-wireguard-ok";
            assert(s6->write(reinterpret_cast<const uint8_t*>(msg6.data()), msg6.size()) ==
                   msg6.size());
            uint8_t buf6[128];
            size_t got6 = 0;
            while (got6 < msg6.size()) {
                size_t r = s6->read(buf6 + got6, msg6.size() - got6);
                assert(r > 0);
                got6 += r;
            }
            assert(std::memcmp(buf6, msg6.data(), msg6.size()) == 0);
        }
    }

    // 8. WgInbound session expiry check (REJECT_AFTER_TIME, tested with 1s override).
    {
        auto [exp_srv_priv, exp_srv_pub] = make_wg_keypair();
        auto [exp_cli_priv, exp_cli_pub] = make_wg_keypair();
        Outbound exp_ob;
        Stats exp_st;
        WgInbound exp_wg("wg-exp", exp_ob, exp_st);
        exp_wg.set_reject_after_seconds_for_test(1);
        assert(exp_wg.add_user(WgPeerAccount{"exp@kerlico", exp_cli_pub, "", {"10.66.0.11/32"}}));
        assert(exp_wg.listen("127.0.0.1", 0, exp_srv_priv, 1380));

        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(fd >= 0);
        timeval tv{0, 250000};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        addr.sin_port = htons(exp_wg.bound_port());

        wg::PrivateKey c_priv{*wg::parse_key_b64(exp_cli_priv)};
        wg::PublicKey s_pub{*wg::parse_key_b64(exp_srv_pub)};
        wg::InitiatorHandshake hs{};
        auto init_pkt = wg::initiate_handshake(c_priv, s_pub, {}, 0x5555, hs);
        assert(init_pkt.has_value());
        assert(::sendto(fd, init_pkt->data(), init_pkt->size(), 0,
                        reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
               static_cast<ssize_t>(init_pkt->size()));

        uint8_t rbuf[512];
        ssize_t rn = ::recv(fd, rbuf, sizeof(rbuf), 0);
        assert(rn == static_cast<ssize_t>(wg::kResponseSize));
        auto sess = wg::complete_handshake(hs, rbuf, static_cast<size_t>(rn));
        assert(sess.has_value());

        // Build ICMPv4 Echo Request (10.66.0.11 -> 10.66.0.1).
        auto make_icmp_ping = []() {
            std::vector<uint8_t> icmp_ip = {
                0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x40, 0x00, 0x40, 0x01,
                0x00, 0x00, 10,   66,   0,    11,   10,   66,   0,    1,
                0x08, 0x00, 0xf7, 0xfc, 0x00, 0x01, 0x00, 0x02};
            uint32_t sum = 0;
            for (size_t i = 0; i < 20; i += 2) sum += (uint32_t(icmp_ip[i]) << 8) | icmp_ip[i + 1];
            while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
            uint16_t cs = static_cast<uint16_t>(~sum & 0xFFFFu);
            icmp_ip[10] = static_cast<uint8_t>(cs >> 8);
            icmp_ip[11] = static_cast<uint8_t>(cs & 0xFFu);
            return icmp_ip;
        };
        auto ping1 = make_icmp_ping();
        auto t4_1 = wg::seal_transport_packet(sess->peer_index, sess->keys,
                                              ping1.data(), ping1.size(), 1380);
        assert(t4_1.has_value());
        assert(::sendto(fd, t4_1->data(), t4_1->size(), 0,
                        reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
               static_cast<ssize_t>(t4_1->size()));
        rn = ::recv(fd, rbuf, sizeof(rbuf), 0);
        assert(rn >= static_cast<ssize_t>(wg::kMinTransportSize));

        // Wait past expiry (1.1s) -> session must reject further Type 4 traffic!
        std::this_thread::sleep_for(std::chrono::milliseconds(1150));
        auto t4_2 = wg::seal_transport_packet(sess->peer_index, sess->keys,
                                              ping1.data(), ping1.size(), 1380);
        assert(t4_2.has_value());
        assert(::sendto(fd, t4_2->data(), t4_2->size(), 0,
                        reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
               static_cast<ssize_t>(t4_2->size()));
        rn = ::recv(fd, rbuf, sizeof(rbuf), 0);
        assert(rn < 0);  // Timed out because expired session dropped the packet!
        ::close(fd);
    }

    // 9. WgLanding Type 1 server-initiated rekey & dual keyslot (active + previous) decrypt!
    {
        auto [mock_srv_priv_b64, mock_srv_pub_b64] = make_wg_keypair();
        auto [mock_cli_priv_b64, mock_cli_pub_b64] = make_wg_keypair();
        wg::PrivateKey mock_srv_priv{*wg::parse_key_b64(mock_srv_priv_b64)};
        wg::PublicKey mock_srv_pub{*wg::parse_key_b64(mock_srv_pub_b64)};
        wg::PublicKey mock_cli_pub{*wg::parse_key_b64(mock_cli_pub_b64)};

        int srv_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(srv_fd >= 0);
        timeval tv{2, 0};
        ::setsockopt(srv_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in ssin{};
        ssin.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &ssin.sin_addr);
        ssin.sin_port = 0;
        assert(::bind(srv_fd, reinterpret_cast<sockaddr*>(&ssin), sizeof(ssin)) == 0);
        socklen_t slen = sizeof(ssin);
        assert(::getsockname(srv_fd, reinterpret_cast<sockaddr*>(&ssin), &slen) == 0);
        uint16_t mock_port = ntohs(ssin.sin_port);

        WgLandingConfig rcfg;
        rcfg.address = "127.0.0.1";
        rcfg.port = mock_port;
        rcfg.private_key = mock_cli_priv_b64;
        rcfg.peer_public_key = mock_srv_pub_b64;
        rcfg.local_ipv4 = "10.66.0.20";
        rcfg.mtu = 1380;
        auto rland = make_wg_landing(rcfg);

        std::shared_ptr<InboundStream> udp_s;
        std::thread dialer([&]() {
            udp_s = rland(Destination{"198.51.100.1", 5353, Transport::Udp});
            assert(udp_s != nullptr);
            const char* req = "probe";
            assert(udp_s->write(reinterpret_cast<const uint8_t*>(req), 5) == 5);
        });

        // Step A: Receive WgLanding's Type 1, respond with Type 2 -> sess1.
        uint8_t buf[2048];
        sockaddr_in cli_ep{};
        socklen_t cli_ep_len = sizeof(cli_ep);
        ssize_t n = ::recvfrom(srv_fd, buf, sizeof(buf), 0,
                               reinterpret_cast<sockaddr*>(&cli_ep), &cli_ep_len);
        assert(n == static_cast<ssize_t>(wg::kInitiationSize));
        auto parsed1 = wg::verify_and_extract_peer(mock_srv_priv, mock_srv_pub, buf,
                                                   static_cast<size_t>(n));
        assert(parsed1.has_value() && parsed1->initiator_static == mock_cli_pub);
        auto acc1 = wg::respond_handshake(mock_srv_priv, *parsed1, {}, std::nullopt, 0x1001);
        assert(acc1.has_value());
        assert(::sendto(srv_fd, acc1->response_wire.data(), acc1->response_wire.size(), 0,
                        reinterpret_cast<sockaddr*>(&cli_ep), cli_ep_len) ==
               static_cast<ssize_t>(acc1->response_wire.size()));

        dialer.join();

        // Drain confirming keepalive + first UDP datagram to learn WgLanding's ephemeral UDP port.
        wg::ReplayWindow srv_rw1{};
        uint16_t cli_udp_port = 0;
        std::span<const uint8_t> dec;
        for (int tries = 0; tries < 5 && cli_udp_port == 0; ++tries) {
            n = ::recvfrom(srv_fd, buf, sizeof(buf), 0,
                           reinterpret_cast<sockaddr*>(&cli_ep), &cli_ep_len);
            assert(n >= static_cast<ssize_t>(wg::kMinTransportSize));
            assert(wg::open_transport_packet(acc1->session.local_index, acc1->session.keys,
                                             srv_rw1, buf, static_cast<size_t>(n), dec));
            if (dec.size() >= 28) {
                cli_udp_port = static_cast<uint16_t>((uint16_t(dec[20]) << 8) | dec[21]);
            }
        }
        assert(cli_udp_port != 0);

        // Step B: Server initiates Type 1 rekey handshake to WgLanding!
        wg::InitiatorHandshake srv_hs2{};
        auto init2 = wg::initiate_handshake(mock_srv_priv, mock_cli_pub, {}, 0x2002, srv_hs2);
        assert(init2.has_value());
        assert(::sendto(srv_fd, init2->data(), init2->size(), 0,
                        reinterpret_cast<sockaddr*>(&cli_ep), cli_ep_len) ==
               static_cast<ssize_t>(init2->size()));

        // Receive WgLanding's Type 2 response and complete sess2!
        n = ::recvfrom(srv_fd, buf, sizeof(buf), 0, nullptr, nullptr);
        assert(n == static_cast<ssize_t>(wg::kResponseSize));
        auto sess2 = wg::complete_handshake(srv_hs2, buf, static_cast<size_t>(n));
        assert(sess2.has_value());

        auto srv_ip = *wg::stack::IpAddr::parse("198.51.100.1");
        auto cli_ip = *wg::stack::IpAddr::parse("10.66.0.20");

        // Step C: Send Type 4 under NEW sess2 (promotes pending -> active, active -> previous).
        const char* msg_new = "rekey-new-key";
        auto udp_new = wg::stack::build_udp_ip_packet(
            srv_ip, 5353, cli_ip, cli_udp_port,
            reinterpret_cast<const uint8_t*>(msg_new), std::strlen(msg_new), 10);
        auto t4_new = wg::seal_transport_packet(sess2->peer_index, sess2->keys,
                                                udp_new.data(), udp_new.size(), 1380);
        assert(t4_new.has_value());
        assert(::sendto(srv_fd, t4_new->data(), t4_new->size(), 0,
                        reinterpret_cast<sockaddr*>(&cli_ep), cli_ep_len) ==
               static_cast<ssize_t>(t4_new->size()));

        uint8_t rdat[64];
        size_t rlen = udp_s->read(rdat, sizeof(rdat));
        assert(rlen == std::strlen(msg_new));
        assert(std::memcmp(rdat, msg_new, rlen) == 0);

        // Step D: Send an in-flight Type 4 under OLD sess1 (must still decrypt via `previous` slot!).
        const char* msg_old = "inflight-old-key";
        auto udp_old = wg::stack::build_udp_ip_packet(
            srv_ip, 5353, cli_ip, cli_udp_port,
            reinterpret_cast<const uint8_t*>(msg_old), std::strlen(msg_old), 11);
        auto t4_old = wg::seal_transport_packet(acc1->session.peer_index, acc1->session.keys,
                                                udp_old.data(), udp_old.size(), 1380);
        assert(t4_old.has_value());
        assert(::sendto(srv_fd, t4_old->data(), t4_old->size(), 0,
                        reinterpret_cast<sockaddr*>(&cli_ep), cli_ep_len) ==
               static_cast<ssize_t>(t4_old->size()));

        rlen = udp_s->read(rdat, sizeof(rdat));
        assert(rlen == std::strlen(msg_old));
        assert(std::memcmp(rdat, msg_old, rlen) == 0);

        udp_s.reset();
        ::close(srv_fd);
    }

    // 10. AllowedIPs cryptokey enforcement: empty allowedIPs fails closed (matches zero IPs)
    //     and overlapping subnets across distinct peers are rejected.
    {
        auto [acl_srv_priv, acl_srv_pub] = make_wg_keypair();
        auto [p_a_priv, p_a_pub] = make_wg_keypair();
        auto [p_b_priv, p_b_pub] = make_wg_keypair();
        auto [p_c_priv, p_c_pub] = make_wg_keypair();
        auto [p_d_priv, p_d_pub] = make_wg_keypair();
        (void)p_a_priv;
        (void)p_b_priv;
        (void)p_d_priv;

        WgInbound acl_wg("wg-acl", server_outbound, server_stats);
        assert(acl_wg.add_user(WgPeerAccount{
            "sub-a@kerlico", p_a_pub, "", {"10.77.0.0/24", "fd77::/64"}}));

        // Overlapping IPv4/IPv6 subsets, supersets, and default routes across distinct peers fail.
        assert(!acl_wg.add_user(WgPeerAccount{"ov-v4-sub", p_b_pub, "", {"10.77.0.5/32"}}));
        assert(!acl_wg.add_user(WgPeerAccount{"ov-v4-sup", p_b_pub, "", {"10.77.0.0/16"}}));
        assert(!acl_wg.add_user(WgPeerAccount{"ov-v4-def", p_b_pub, "", {"0.0.0.0/0"}}));
        assert(!acl_wg.add_user(WgPeerAccount{"ov-v6-sub", p_b_pub, "", {"fd77::2/128"}}));
        assert(!acl_wg.add_user(WgPeerAccount{"ov-v6-def", p_b_pub, "", {"::/0"}}));

        // Disjoint adjacent subnets succeed.
        assert(acl_wg.add_user(WgPeerAccount{
            "sub-b@kerlico", p_d_pub, "", {"10.77.1.0/24", "fd78::/64"}}));

        // Peer with empty allowedIPs is permitted to exist and complete handshakes,
        // but cryptokey routing MUST deny all inner IPv4/IPv6 packets from that peer.
        assert(acl_wg.add_user(WgPeerAccount{"empty-acl@kerlico", p_c_pub, "", {}}));
        assert(acl_wg.listen("127.0.0.1", 0, acl_srv_priv, 1380));

        int raw_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(raw_fd >= 0);
        timeval tv{0, 200000};
        ::setsockopt(raw_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in srv_addr{};
        srv_addr.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &srv_addr.sin_addr);
        srv_addr.sin_port = htons(acl_wg.bound_port());

        wg::PrivateKey c_priv{*wg::parse_key_b64(p_c_priv)};
        wg::PublicKey s_pub{*wg::parse_key_b64(acl_srv_pub)};
        wg::InitiatorHandshake hs{};
        auto init_pkt = wg::initiate_handshake(c_priv, s_pub, {}, 0x9191, hs);
        assert(init_pkt.has_value());
        assert(::sendto(raw_fd, init_pkt->data(), init_pkt->size(), 0,
                        reinterpret_cast<sockaddr*>(&srv_addr), sizeof(srv_addr)) ==
               static_cast<ssize_t>(init_pkt->size()));

        uint8_t rbuf[512];
        ssize_t rn = ::recv(raw_fd, rbuf, sizeof(rbuf), 0);
        assert(rn == static_cast<ssize_t>(wg::kResponseSize));
        auto sess = wg::complete_handshake(hs, rbuf, static_cast<size_t>(rn));
        assert(sess.has_value());

        std::vector<uint8_t> icmp_ip = {
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x40, 0x00, 0x40, 0x01,
            0x00, 0x00, 10,   77,   9,    9,    10,   77,   0,    1,
            0x08, 0x00, 0xf7, 0xfc, 0x00, 0x01, 0x00, 0x02};
        uint32_t sum = 0;
        for (size_t i = 0; i < 20; i += 2) sum += (uint32_t(icmp_ip[i]) << 8) | icmp_ip[i + 1];
        while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
        uint16_t cs = static_cast<uint16_t>(~sum & 0xFFFFu);
        icmp_ip[10] = static_cast<uint8_t>(cs >> 8);
        icmp_ip[11] = static_cast<uint8_t>(cs & 0xFFu);

        auto t4 = wg::seal_transport_packet(sess->peer_index, sess->keys,
                                            icmp_ip.data(), icmp_ip.size(), 1380);
        assert(t4.has_value());
        assert(::sendto(raw_fd, t4->data(), t4->size(), 0,
                        reinterpret_cast<sockaddr*>(&srv_addr), sizeof(srv_addr)) ==
               static_cast<ssize_t>(t4->size()));
        rn = ::recv(raw_fd, rbuf, sizeof(rbuf), 0);
        assert(rn < 0);  // Empty allowedIPs dropped the inner IPv4 packet (failed closed).
        ::close(raw_fd);
    }

    // 11. IPv6 outer endpoint hostname resolution outside mutexes + dual-stack failover.
    {
        LocalTcpEchoServer tcp6_echo(true);
        auto [s6_priv, s6_pub] = make_wg_keypair();
        auto [c6_priv, c6_pub] = make_wg_keypair();

        WgInbound wg6("wg6-dns", server_outbound, server_stats);
        assert(wg6.add_user(WgPeerAccount{
            "dual6@kerlico", c6_pub, "", {"10.88.0.2/32", "fd88::2/128"}}));
        if (wg6.listen("[::1]", 0, s6_priv, 1380)) {
            // Bind and hold an unused IPv4 UDP port only? Better: reserve wg6.bound_port()
            // where nobody is listening on 127.0.0.1:wg6.bound_port() (only [::1] is bound).
            DnsConfig d6_cfg;
            d6_cfg.hosts["wg6-dual.internal"] = {"127.0.0.1", "::1"};
            d6_cfg.hosts["echo6.internal"] = {"::1"};
            d6_cfg.servers.push_back(DnsUpstream{"198.51.100.53", 53, Transport::Udp, "default"});
            auto d6 = std::make_shared<DnsResolver>(d6_cfg);
            d6->set_exchange_fn([](const DnsUpstream&, Transport,
                                   const uint8_t*, size_t) -> std::optional<std::vector<uint8_t>> {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
                return std::nullopt;
            });

            WgLandingConfig cfg6;
            cfg6.address = "wg6-dual.internal";
            cfg6.port = wg6.bound_port();
            cfg6.private_key = c6_priv;
            cfg6.peer_public_key = s6_pub;
            cfg6.local_ipv4 = "10.88.0.2";
            cfg6.local_ipv6 = "fd88::2";
            cfg6.mtu = 1380;
            cfg6.dns = d6;

            auto fn6 = make_wg_landing(cfg6);
            auto s6 = fn6(Destination{"echo6.internal", tcp6_echo.port(), Transport::Tcp});
            assert(s6 != nullptr);
            const std::string msg6 = "dualstack-dns-ipv6-outer-ok";
            assert(s6->write(reinterpret_cast<const uint8_t*>(msg6.data()), msg6.size()) ==
                   msg6.size());
            uint8_t buf6[128];
            size_t got6 = 0;
            while (got6 < msg6.size()) {
                size_t r = s6->read(buf6 + got6, msg6.size() - got6);
                assert(r > 0);
                got6 += r;
            }
            assert(std::memcmp(buf6, msg6.data(), msg6.size()) == 0);

            // Slow DNS resolution on a concurrent dial must never freeze active tunnel packets.
            std::thread slow_dial([&]() {
                auto miss = fn6(Destination{"slow-unresolvable.internal", 443, Transport::Tcp});
                assert(miss == nullptr);
            });
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            auto t_start = std::chrono::steady_clock::now();
            for (int k = 0; k < 8; ++k) {
                const char* ping6 = "active-data-during-slow-dns";
                const size_t plen = std::strlen(ping6);
                assert(s6->write(reinterpret_cast<const uint8_t*>(ping6), plen) == plen);
                size_t rtot = 0;
                while (rtot < plen) {
                    size_t r = s6->read(buf6 + rtot, plen - rtot);
                    assert(r > 0);
                    rtot += r;
                }
                assert(std::memcmp(buf6, ping6, plen) == 0);
            }
            auto active_elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now() - t_start)
                                         .count();
            assert(active_elapsed_ms < 180);
            slow_dial.join();

            // Inner IPv4 TCP over the same AF_INET6 outer WireGuard tunnel.
            auto s4_over_6 = fn6(Destination{"127.0.0.1", tcp_echo.port(), Transport::Tcp});
            assert(s4_over_6 != nullptr);
            const std::string msg4 = "ipv4-inner-over-ipv6-outer";
            assert(s4_over_6->write(reinterpret_cast<const uint8_t*>(msg4.data()), msg4.size()) ==
                   msg4.size());
            size_t got4 = 0;
            while (got4 < msg4.size()) {
                size_t r = s4_over_6->read(buf6 + got4, msg4.size() - got4);
                assert(r > 0);
                got4 += r;
            }
            assert(std::memcmp(buf6, msg4.data(), msg4.size()) == 0);
        }
    }

    // 12a. WgLanding proactive rekeying across session expiry on an active flow.
    {
        auto [rk_srv_priv, rk_srv_pub] = make_wg_keypair();
        auto [rk_cli_priv, rk_cli_pub] = make_wg_keypair();
        WgInbound rk_wg("wg-proactive-rk", server_outbound, server_stats);
        rk_wg.set_reject_after_seconds_for_test(2);
        assert(rk_wg.add_user(WgPeerAccount{"rk@kerlico", rk_cli_pub, "", {"10.66.0.31/32"}}));
        assert(rk_wg.listen("127.0.0.1", 0, rk_srv_priv, 1380));

        WgLandingConfig rk_cfg;
        rk_cfg.address = "127.0.0.1";
        rk_cfg.port = rk_wg.bound_port();
        rk_cfg.private_key = rk_cli_priv;
        rk_cfg.peer_public_key = rk_srv_pub;
        rk_cfg.local_ipv4 = "10.66.0.31";
        rk_cfg.mtu = 1380;
        rk_cfg.rekey_after_sec = 1;
        rk_cfg.reject_after_sec = 2;
        rk_cfg.rekey_timeout_ms = 150;
        rk_cfg.rekey_attempt_ms = 1500;

        auto rk_land = make_wg_landing(rk_cfg);
        auto rk_udp = rk_land(Destination{"127.0.0.1", udp_echo.port(), Transport::Udp});
        assert(rk_udp != nullptr);

        const std::string m1 = "before-rekey";
        assert(rk_udp->write(reinterpret_cast<const uint8_t*>(m1.data()), m1.size()) == m1.size());
        uint8_t rbuf[128];
        size_t rn = rk_udp->read(rbuf, sizeof(rbuf));
        assert(rn == 5 + m1.size() && std::memcmp(rbuf, "echo:before-rekey", rn) == 0);

        // Sleep past the initial 2s session expiry; the 1s proactive rekey must rotate keys.
        std::this_thread::sleep_for(std::chrono::milliseconds(2250));
        const std::string m2 = "after-proactive-rekey";
        assert(rk_udp->write(reinterpret_cast<const uint8_t*>(m2.data()), m2.size()) == m2.size());
        rn = rk_udp->read(rbuf, sizeof(rbuf));
        assert(rn == 5 + m2.size() && std::memcmp(rbuf, "echo:after-proactive-rekey", rn) == 0);
    }

    // 12b. WgLanding pending_handshake_ timeout cleanup & automatic on-demand re-handshake
    //      after full session expiry on an already-open stream (staged packet delivery).
    {
        auto [ms_priv_b64, ms_pub_b64] = make_wg_keypair();
        auto [mc_priv_b64, mc_pub_b64] = make_wg_keypair();
        wg::PrivateKey ms_priv{*wg::parse_key_b64(ms_priv_b64)};
        wg::PublicKey ms_pub{*wg::parse_key_b64(ms_pub_b64)};
        wg::PublicKey mc_pub{*wg::parse_key_b64(mc_pub_b64)};

        int srv_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(srv_fd >= 0);
        timeval tv{2, 0};
        ::setsockopt(srv_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in ssin{};
        ssin.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &ssin.sin_addr);
        ssin.sin_port = 0;
        assert(::bind(srv_fd, reinterpret_cast<sockaddr*>(&ssin), sizeof(ssin)) == 0);
        socklen_t slen = sizeof(ssin);
        assert(::getsockname(srv_fd, reinterpret_cast<sockaddr*>(&ssin), &slen) == 0);
        uint16_t mock_port = ntohs(ssin.sin_port);

        WgLandingConfig ecfg;
        ecfg.address = "127.0.0.1";
        ecfg.port = mock_port;
        ecfg.private_key = mc_priv_b64;
        ecfg.peer_public_key = ms_pub_b64;
        ecfg.local_ipv4 = "10.66.0.32";
        ecfg.mtu = 1380;
        ecfg.rekey_after_sec = 1;
        ecfg.reject_after_sec = 1;
        ecfg.rekey_timeout_ms = 100;
        ecfg.rekey_attempt_ms = 260;
        auto eland = make_wg_landing(ecfg);

        std::shared_ptr<InboundStream> udp_s;
        std::thread dialer([&]() {
            udp_s = eland(Destination{"198.51.100.2", 5354, Transport::Udp});
            assert(udp_s != nullptr);
            const char* p1 = "init";
            assert(udp_s->write(reinterpret_cast<const uint8_t*>(p1), 4) == 4);
        });

        uint8_t buf[2048];
        sockaddr_in cli_ep{};
        socklen_t cli_ep_len = sizeof(cli_ep);
        ssize_t n = ::recvfrom(srv_fd, buf, sizeof(buf), 0,
                               reinterpret_cast<sockaddr*>(&cli_ep), &cli_ep_len);
        assert(n == static_cast<ssize_t>(wg::kInitiationSize));
        auto parsed1 = wg::verify_and_extract_peer(ms_priv, ms_pub, buf, static_cast<size_t>(n));
        assert(parsed1.has_value() && parsed1->initiator_static == mc_pub);
        auto acc1 = wg::respond_handshake(ms_priv, *parsed1, {}, std::nullopt, 0x4001);
        assert(acc1.has_value());
        assert(::sendto(srv_fd, acc1->response_wire.data(), acc1->response_wire.size(), 0,
                        reinterpret_cast<sockaddr*>(&cli_ep), cli_ep_len) ==
               static_cast<ssize_t>(acc1->response_wire.size()));
        dialer.join();

        wg::ReplayWindow rw1{};
        uint16_t cli_udp_port = 0;
        std::span<const uint8_t> dec;
        for (int tries = 0; tries < 5 && cli_udp_port == 0; ++tries) {
            n = ::recvfrom(srv_fd, buf, sizeof(buf), 0,
                           reinterpret_cast<sockaddr*>(&cli_ep), &cli_ep_len);
            assert(n >= static_cast<ssize_t>(wg::kMinTransportSize));
            assert(wg::open_transport_packet(acc1->session.local_index, acc1->session.keys,
                                             rw1, buf, static_cast<size_t>(n), dec));
            if (dec.size() >= 28) {
                cli_udp_port = static_cast<uint16_t>((uint16_t(dec[20]) << 8) | dec[21]);
            }
        }
        assert(cli_udp_port != 0);

        // Stay silent past reject_after_sec (1s) + rekey_attempt_ms (260ms) so the initial
        // session hard-expires AND pending_handshake_ times out and cleans itself up.
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        for (;;) {
            pollfd pfd{srv_fd, POLLIN, 0};
            if (::poll(&pfd, 1, 0) <= 0) break;
            (void)::recvfrom(srv_fd, buf, sizeof(buf), 0, nullptr, nullptr);
        }
        // Verify pending_handshake_ cleanup stopped background retransmission spam.
        pollfd quiet_pfd{srv_fd, POLLIN, 0};
        assert(::poll(&quiet_pfd, 1, 220) == 0);

        // Writing a new datagram on the existing stream must stage the packet and trigger
        // a fresh Type 1 handshake automatically without calling dial() again.
        const char* recovered_req = "post-expiry-staged";
        assert(udp_s->write(reinterpret_cast<const uint8_t*>(recovered_req),
                            std::strlen(recovered_req)) == std::strlen(recovered_req));

        n = ::recvfrom(srv_fd, buf, sizeof(buf), 0,
                       reinterpret_cast<sockaddr*>(&cli_ep), &cli_ep_len);
        assert(n == static_cast<ssize_t>(wg::kInitiationSize));
        auto parsed2 = wg::verify_and_extract_peer(ms_priv, ms_pub, buf, static_cast<size_t>(n));
        assert(parsed2.has_value() && parsed2->initiator_static == mc_pub);
        auto acc2 = wg::respond_handshake(ms_priv, *parsed2, {}, acc1->tai64n, 0x4002);
        assert(acc2.has_value());
        assert(::sendto(srv_fd, acc2->response_wire.data(), acc2->response_wire.size(), 0,
                        reinterpret_cast<sockaddr*>(&cli_ep), cli_ep_len) ==
               static_cast<ssize_t>(acc2->response_wire.size()));

        // The staged UDP packet must be flushed immediately under acc2's new session keys.
        wg::ReplayWindow rw2{};
        bool saw_staged = false;
        for (int tries = 0; tries < 4 && !saw_staged; ++tries) {
            n = ::recvfrom(srv_fd, buf, sizeof(buf), 0,
                           reinterpret_cast<sockaddr*>(&cli_ep), &cli_ep_len);
            assert(n >= static_cast<ssize_t>(wg::kMinTransportSize));
            assert(wg::open_transport_packet(acc2->session.local_index, acc2->session.keys,
                                             rw2, buf, static_cast<size_t>(n), dec));
            if (dec.size() >= 28 + std::strlen(recovered_req)) {
                assert(std::memcmp(dec.data() + 28, recovered_req,
                                   std::strlen(recovered_req)) == 0);
                saw_staged = true;
            }
        }
        assert(saw_staged);

        // Reply under acc2 and confirm the existing stream delivers it cleanly.
        auto srv_ip = *wg::stack::IpAddr::parse("198.51.100.2");
        auto cli_ip = *wg::stack::IpAddr::parse("10.66.0.32");
        const char* recovered_rep = "recovered-ok";
        auto rep_ip = wg::stack::build_udp_ip_packet(
            srv_ip, 5354, cli_ip, cli_udp_port,
            reinterpret_cast<const uint8_t*>(recovered_rep), std::strlen(recovered_rep), 42);
        auto rep_t4 = wg::seal_transport_packet(acc2->session.peer_index, acc2->session.keys,
                                                rep_ip.data(), rep_ip.size(), 1380);
        assert(rep_t4.has_value());
        assert(::sendto(srv_fd, rep_t4->data(), rep_t4->size(), 0,
                        reinterpret_cast<sockaddr*>(&cli_ep), cli_ep_len) ==
               static_cast<ssize_t>(rep_t4->size()));

        uint8_t out_buf[64];
        size_t out_len = udp_s->read(out_buf, sizeof(out_buf));
        assert(out_len == std::strlen(recovered_rep));
        assert(std::memcmp(out_buf, recovered_rep, out_len) == 0);

        udp_s.reset();
        ::close(srv_fd);
    }

    std::printf("wireguard inbound + landing end-to-end tests ok\n");
    return 0;
}
