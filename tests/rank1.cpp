// Type 4 peer lifetime, shared landing writes and reusable I/O wakeups.
#include "wg.hpp"
#include "ip_stack.hpp"
#include "udp_io.hpp"

#include <openssl/rand.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <barrier>
#undef NDEBUG
#include <cassert>
#include <chrono>
#include <cerrno>
#include <cstring>
#include <thread>

using namespace kerlico;
namespace {
using Bytes = std::vector<uint8_t>;
constexpr uint16_t kMtu = 1380;
constexpr uint16_t kSrcPort = 32123;
constexpr uint8_t kPrimary = 9, kObserver = 10;

struct Identity {
    wg::PrivateKey priv;
    wg::PublicKey pub;
    Identity() {
        assert(RAND_bytes(priv.bytes.data(), priv.bytes.size()) == 1);
        pub = wg::public_of(priv);
    }
    std::string secret() const { return wg::encode_key_b64(priv.bytes); }
    std::string public_key() const { return wg::encode_key_b64(pub.bytes); }
};

uint64_t counter(const Bytes& wire) {
    assert(wire.size() >= wg::kMinTransportSize && wire[0] == 4);
    uint64_t value = 0;
    for (int i = 0; i != 8; ++i) value |= uint64_t(wire[8+i]) << (8*i);
    return value;
}

void check_landing_sockets() {
    wg::LandingSockets sockets;
    wg::IoWakeup wake;
    assert(wake.open());
    pollfd event{wake.fd(), POLLIN, 0};
    assert(!sockets.ensure(AF_UNSPEC, wake));
    assert(::poll(&event, 1, 0) == 0);

    for (int family : {AF_INET, AF_INET6}) {
        assert(sockets.fd(family) == -1);
        if (family == AF_INET6) {
            int probe = ::socket(AF_INET6, SOCK_DGRAM, 0);
            if (probe < 0 && errno == EAFNOSUPPORT) continue;
            assert(probe >= 0);
            ::close(probe);
        }
        assert(sockets.ensure(family, wake));
        assert(::poll(&event, 1, 0) == 1 && (event.revents & POLLIN));
        wake.drain();
        const int socket = sockets.fd(family);
        assert(socket >= 0);
        const int flags = ::fcntl(socket, F_GETFL, 0);
        assert(flags >= 0 && (flags & O_NONBLOCK));
        sockaddr_storage local{};
        socklen_t length = sizeof(local);
        assert(::getsockname(socket, reinterpret_cast<sockaddr*>(&local), &length) == 0);
        assert(local.ss_family == family);
        if (family == AF_INET6) {
            int v6only = 0;
            length = sizeof(v6only);
            assert(::getsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &length) == 0);
            assert(v6only && sockets.fd(AF_INET) != socket);
        }
        assert(sockets.ensure(family, wake) && sockets.fd(family) == socket);
        assert(::poll(&event, 1, 0) == 0);
    }

    const int ipv4 = sockets.fd(AF_INET);
    sockets.reset();
    assert(::fcntl(ipv4, F_GETFD) == -1 && errno == EBADF);
    assert(sockets.fd(AF_INET) == -1 && sockets.fd(AF_INET6) == -1);
    sockets.reset();
    assert(sockets.ensure(AF_INET, wake));
}

void check_io_wakeup() {
    assert(!wg::set_nonblocking(-1));
    wg::IoWakeup wake;
    assert(wake.fd() == -1);
    wake.signal();
    for (int round = 0; round < 2; ++round) {
        assert(wake.open());
        assert(!wake.open());
        const int flags = ::fcntl(wake.fd(), F_GETFL, 0);
        assert(flags >= 0 && (flags & O_NONBLOCK) != 0);
        pollfd event{wake.fd(), POLLIN, 0};
        assert(::poll(&event, 1, 0) == 0);
        wake.signal();
        wake.signal();
        assert(::poll(&event, 1, 0) == 1 && (event.revents & POLLIN));
        wake.drain();
        assert(::poll(&event, 1, 0) == 0);
        wake.signal();
        assert(::poll(&event, 1, 0) == 1 && (event.revents & POLLIN));
        wake.reset();
        wake.reset();
        assert(wake.fd() == -1);
    }
}

void check_counter_limit() {
    wg::TransportKeys tx, rx;
    tx.send_key.fill(0xa5);
    rx.recv_key = tx.send_key;
    assert(tx.init_aead() && rx.init_aead());
    constexpr uint32_t index = 0x12345678;
    constexpr auto limit = wg::ReplayWindow::kRejectAfterMessages;
    tx.send_counter = limit - 2;
    auto seal = [&] { return wg::seal_transport_packet(index, tx, nullptr, 0, kMtu); };
    auto first = seal(), last = seal();
    assert(first && last && counter(*first) == limit - 2 && counter(*last) == limit - 1);
    // A rejected fetch_add must never wrap around and allow counter zero again.
    for (size_t i = 0; i < wg::ReplayWindow::kWindowSize + 4; ++i) assert(!seal());
    wg::ReplayWindow replay;
    auto open = [&](Bytes packet) {
        std::span<const uint8_t> plain;
        return wg::open_transport_packet(index, rx, replay, packet.data(), packet.size(), plain);
    };
    auto damaged = *first;
    damaged.back() ^= 1;
    assert(open(*last) && !open(damaged) && open(*first));
    assert(!open(*first) && !open(*last));
    replay.reset();
    assert(open(*first) && !open(*first));
}

// Leave the origin unconnected so it can defer a reply until after a roaming event.
struct Socket {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    uint16_t port;
    explicit Socket(uint16_t server = 0) {
        assert(fd >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        socklen_t len = sizeof(addr);
        assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        port = ntohs(addr.sin_port);
        if (server) {
            addr.sin_port = htons(server);
            assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        }
    }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    ~Socket() { ::close(fd); }
    void send(const Bytes& data, const sockaddr_in* to = nullptr) const {
        auto n = to ? ::sendto(fd, data.data(), data.size(), 0,
                               reinterpret_cast<const sockaddr*>(to), sizeof(*to))
                    : ::send(fd, data.data(), data.size(), 0);
        assert(n == static_cast<ssize_t>(data.size()));
    }
    Bytes read(sockaddr_in* from = nullptr) const {
        pollfd interest{fd, POLLIN, 0};
        assert(::poll(&interest, 1, 3000) == 1 && (interest.revents & POLLIN));
        Bytes data(2048);
        socklen_t size = sizeof(sockaddr_in);
        auto n = ::recvfrom(fd, data.data(), data.size(), MSG_DONTWAIT,
                            reinterpret_cast<sockaddr*>(from), from ? &size : nullptr);
        assert(n > 0);
        data.resize(static_cast<size_t>(n));
        return data;
    }
    void expect_empty() const {
        pollfd interest{fd, POLLIN, 0};
        assert(::poll(&interest, 1, 0) == 0);
    }
};

// Use the Echo Request from the existing inbound test, with a distinct sequence per probe.
Bytes ping(uint8_t ip, uint8_t id) {
    Bytes p = {0x45,0,0,28,0,1,0x40,0,64,1,0,0,10,66,0,ip,10,66,0,1,
               8,0,0,0,0,1,0,id};
    for (auto [offset, length, at] : {std::array{0,20,10}, std::array{20,8,22}}) {
        uint32_t sum = 0;
        for (int j = offset; j < offset+length; j += 2) sum += (p[j] << 8) | p[j+1];
        while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
        p[at] = static_cast<uint8_t>((~sum) >> 8);
        p[at+1] = static_cast<uint8_t>(~sum);
    }
    return p;
}

struct Reply {
    uint64_t seq;
    uint8_t protocol, id;
};

struct Session {
    wg::CompletedSession session;
    wg::ReplayWindow replay;
    uint8_t ip;
    Session(const Socket& socket, const Identity& who, const Identity& server,
            uint32_t index, uint8_t address = kPrimary) : ip(address) {
        wg::InitiatorHandshake hs;
        auto init = wg::initiate_handshake(who.priv, server.pub, {}, index, hs);
        assert(init);
        socket.send(*init);
        auto response = socket.read();
        assert(response.size() == wg::kResponseSize);
        auto keys = wg::complete_handshake(hs, response.data(), response.size());
        assert(keys && keys->local_index == index);
        session = std::move(*keys);
    }
    Bytes seal(const Bytes& packet) {
        auto wire = wg::seal_transport_packet(session.peer_index, session.keys,
                                               packet.data(), packet.size(), kMtu);
        assert(wire);
        return std::move(*wire);
    }
    Bytes probe(uint8_t id) { return seal(ping(ip, id)); }
    Bytes udp(const Socket& origin, uint8_t id) {
        return seal(wg::stack::build_udp_ip_packet(
            wg::stack::IpAddr::from_v4_host_u32(0x0a420000u | ip), kSrcPort,
            wg::stack::IpAddr::from_v4_host_u32(INADDR_LOOPBACK), origin.port, &id, 1));
    }
    Reply open(Bytes wire) {
        auto seq = counter(wire);
        std::span<const uint8_t> packet;
        assert(wg::open_transport_packet(session.local_index, session.keys, replay,
                                         wire.data(), wire.size(), packet));
        wg::stack::IpAddr src, dst;
        assert(wg::stack::trim_and_extract_ips(packet, src, dst));
        assert(dst.to_v4_host_u32() == (0x0a420000u | ip));
        if (packet.size() == 28) {
            assert(packet[9] == IPPROTO_ICMP && packet[20] == 0);
            assert(src.to_v4_host_u32() == 0x0a420001u);
        } else {
            assert(packet.size() == 29 && packet[9] == IPPROTO_UDP);
            assert(src.to_v4_host_u32() == INADDR_LOOPBACK);
            assert(((packet[22] << 8) | packet[23]) == kSrcPort);
        }
        return {seq, packet[9], packet.back()};
    }
    uint64_t expect(const Socket& socket, uint8_t protocol, uint8_t id) {
        auto frame = open(socket.read());
        assert(frame.protocol == protocol && frame.id == id);
        return frame.seq;
    }
    void roundtrip(const Socket& socket, uint8_t id) {
        socket.send(probe(id));
        expect(socket, IPPROTO_ICMP, id);
    }
};

// An inline ICMP reply runs on the receive thread. A native UDP reply runs on the
// relay shard. They share one server session and must reserve distinct counters.
void check_parallel_replies(Session& current, const Socket& client, const Socket& origin,
                            const sockaddr_in& relay, WgInbound& inbound) {
    constexpr uint8_t rounds = 12;
    std::array<Bytes, rounds> requests;
    for (uint8_t i=0; i<rounds; ++i) requests[i] = current.probe(i);
    origin.send({99}, &relay);
    auto start = current.expect(client, IPPROTO_UDP, 99) + 1;
    Identity transient;
    WgPeerAccount other{"temporary", transient.public_key(), "", {"10.66.0.21/32"}};
    std::barrier<> step(4);
    std::thread sender([&] {
        for (auto& p : requests) {
            step.arrive_and_wait();
            client.send(p);
        }
    });
    std::thread responder([&] {
        for (uint8_t i=0; i<rounds; ++i) {
            step.arrive_and_wait();
            origin.send({i}, &relay);
        }
    });
    std::thread updater([&] {
        for (uint8_t i=0; i<rounds; ++i) {
            step.arrive_and_wait();
            assert(inbound.add_user(other));
            assert(inbound.remove_user(other.email));
        }
    });
    for (uint8_t i=0; i<rounds; ++i) {
        step.arrive_and_wait();
        auto first = current.open(client.read());
        auto second = current.open(client.read());
        assert(first.id == i && second.id == i && first.protocol != second.protocol);
        assert(std::min(first.seq, second.seq) == start + 2*i);
        assert(std::max(first.seq, second.seq) == start + 2*i + 1);
    }
    sender.join();
    responder.join();
    updater.join();
}

void check_peer_updates() {
    Outbound outbound;
    Stats stats;
    NodeRoute route;
    route.default_choice = OutboundChoice::NativeV4;
    outbound.set_node_route("test", route);
    Identity server, client, observer, replacement;
    WgInbound inbound("test", outbound, stats);
    assert(inbound.add_user({"primary", client.public_key(), "", {"10.66.0.9/32"}}));
    assert(inbound.add_user({"observer", observer.public_key(), "", {"10.66.0.10/32"}}));
    assert(inbound.listen("127.0.0.1", 0, server.secret(), kMtu));
    Socket a(inbound.bound_port()), b(inbound.bound_port()), origin;
    assert(a.port != b.port);
    Session first(a, client, server, 0x101);
    Session marker(b, observer, server, 0x102, kObserver);
    sockaddr_in relay{};
    a.send(first.udp(origin, 1));
    assert(origin.read(&relay) == Bytes{1});
    auto used = first.probe(2);
    a.send(used);
    assert(first.expect(a, IPPROTO_ICMP, 2) == 0);

    // A second peer on the same socket marks the receive loop's progress without
    // authenticating the primary peer or changing its last known endpoint.
    b.send(used);
    marker.roundtrip(b, 3);
    origin.send({4}, &relay);
    first.expect(a, IPPROTO_UDP, 4);
    b.expect_empty();

    auto delayed = first.probe(5);
    auto corrupt = delayed;
    corrupt.back() ^= 1;
    b.send(corrupt);
    marker.roundtrip(b, 6);
    origin.send({7}, &relay);
    first.expect(a, IPPROTO_UDP, 7);
    b.expect_empty();
    b.send(delayed);
    first.expect(b, IPPROTO_ICMP, 5);
    origin.send({8}, &relay);
    first.expect(b, IPPROTO_UDP, 8);
    a.expect_empty();

    // Respect the protocol's handshake rate limit before making a new pending slot.
    std::this_thread::sleep_for(std::chrono::milliseconds(wg::kMinHandshakeIntervalMs + 5));
    Session next(a, client, server, 0x103);
    auto confirmation = next.probe(9);
    corrupt = confirmation;
    corrupt.back() ^= 1;
    a.send(corrupt);
    marker.roundtrip(a, 10);
    origin.send({11}, &relay);
    first.expect(b, IPPROTO_UDP, 11);
    a.expect_empty();
    a.send(confirmation);
    assert(next.expect(a, IPPROTO_ICMP, 9) == 0);
    // A previous-slot request must still decrypt. Respond using the active slot.
    a.send(first.probe(12));
    assert(next.expect(a, IPPROTO_ICMP, 12) == 1);
    a.send(next.seal(ping(22, 13)));
    marker.roundtrip(a, 14);
    a.expect_empty();

    check_parallel_replies(next, a, origin, relay, inbound);

    // Leave a third receiver index pending when all three slots are revoked.
    std::this_thread::sleep_for(std::chrono::milliseconds(wg::kMinHandshakeIntervalMs + 5));
    Session pending(b, client, server, 0x105);

    // Race the receive thread against removal. Replies already queued before
    // revocation are legal. Drain them up to a separate authenticated marker.
    std::array<Bytes, 8> crossed;
    for (uint8_t i = 0; i < crossed.size(); ++i) crossed[i] = next.probe(40+i);
    std::barrier<> go(2);
    std::thread writer([&] {
        go.arrive_and_wait();
        for (auto& p : crossed) a.send(p);
    });
    go.arrive_and_wait();
    assert(inbound.remove_user("primary"));
    writer.join();
    a.send(marker.probe(50));
    for (size_t i=0;; ++i) {
        assert(i <= crossed.size());
        auto wire = a.read();
        assert(wire.size() >= wg::kMinTransportSize);
        uint32_t receiver = uint32_t(wire[4]) | (uint32_t(wire[5]) << 8) |
                            (uint32_t(wire[6]) << 16) | (uint32_t(wire[7]) << 24);
        if (receiver == marker.session.local_index) {
            auto r = marker.open(std::move(wire));
            assert(r.protocol == IPPROTO_ICMP && r.id == 50);
            break;
        }
        auto r = next.open(std::move(wire));
        assert(r.protocol == IPPROTO_ICMP && r.id >= 40 && r.id < 40 + crossed.size());
    }
    assert(!inbound.remove_user("primary"));
    assert(inbound.add_user({"primary", replacement.public_key(), "", {"10.66.0.9/32"}}));
    Session fresh(b, replacement, server, 0x104);
    fresh.roundtrip(b, 51);
    a.send(first.probe(52));
    a.send(next.probe(53));
    a.send(pending.probe(58));
    a.send(next.udp(origin, 54));
    marker.roundtrip(a, 55);
    a.expect_empty();
    b.expect_empty();
    b.send(fresh.udp(origin, 56));
    assert(origin.read(&relay) == Bytes{56});
    origin.send({57}, &relay);
    fresh.expect(b, IPPROTO_UDP, 57);
    origin.expect_empty();
    a.expect_empty();
    assert(inbound.remove_user("primary"));
}

// Exercise both landing writers on the same session. Delay each pair of replies
// until both uplinks arrive, then release them in reverse arrival order.
void check_shared_landing() {
    Outbound outbound;
    Stats stats;
    NodeRoute route;
    route.default_choice = OutboundChoice::NativeV4;
    outbound.set_node_route("shared", route);
    Identity server, client;
    WgInbound inbound("shared", outbound, stats);
    assert(inbound.add_user({"shared", client.public_key(), "", {"10.66.0.2/32"}}));
    assert(inbound.listen("127.0.0.1", 0, server.secret(), kMtu));
    WgLandingConfig cfg;
    cfg.address = "127.0.0.1";
    cfg.port = inbound.bound_port();
    cfg.private_key = client.secret();
    cfg.peer_public_key = server.public_key();
    cfg.local_ipv4 = "10.66.0.2";
    cfg.mtu = kMtu;
    Socket origin;
    auto landing = make_wg_landing(cfg);
    Destination dst{"127.0.0.1", origin.port, Transport::Udp};
    auto streams = std::array{landing(dst), landing(dst)};
    assert(streams[0] && streams[1]);
    constexpr uint8_t rounds = 8;
    std::barrier<> step(2);
    auto exchange = [&](uint8_t lane) {
        auto& stream = streams[lane];
        for (uint8_t i=0; i<rounds; ++i) {
            uint8_t msg[] = {lane, i, 0x42};
            step.arrive_and_wait();
            assert(stream->write(msg, sizeof(msg)) == sizeof(msg));
            uint8_t buf[16];
            assert(stream->read(buf, sizeof(buf)) == sizeof(msg));
            assert(std::memcmp(buf, msg, sizeof(msg)) == 0);
        }
    };
    std::thread a(exchange, 0), b(exchange, 1);
    for (uint8_t i=0; i<rounds; ++i) {
        sockaddr_in one{}, two{};
        auto p = origin.read(&one), q = origin.read(&two);
        assert(p.size() == 3 && q.size() == 3 && p[0] != q[0] && p[1] == i && q[1] == i);
        origin.send(q, &two);
        origin.send(p, &one);
    }
    a.join();
    b.join();
    assert(inbound.remove_user("shared"));
}
}  // namespace

int main() {
    ::alarm(30);
    check_io_wakeup();
    check_landing_sockets();
    check_counter_limit();
    check_peer_updates();
    check_shared_landing();
    ::alarm(0);
}
