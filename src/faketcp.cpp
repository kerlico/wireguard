#include "faketcp.hpp"

#include "udp_io.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/filter.h>
#endif

namespace kerlico::wg {

namespace {

inline uint16_t read_be16_ft(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | uint16_t(p[1]));
}

inline uint32_t read_be32_ft(const uint8_t* p) noexcept {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

inline void write_be16_ft(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

inline void write_be32_ft(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

inline bool seq_gt_ft(uint32_t a, uint32_t b) noexcept {
    return static_cast<int32_t>(a - b) > 0;
}

// 64-bit word-wide RFC 1071 ones'-complement accumulator (unrolled 4x = 32 B/iter).
// End-around carry mod (2^64 - 1) folds cleanly to 16-bit host order and converts to
// big-endian via a single `ntohs` since 1's-complement addition is byte-swap equivariant.
uint32_t ones_complement_sum_ft(const uint8_t* data, size_t len, uint32_t sum = 0) noexcept {
    uint64_t acc = 0;
    size_t i = 0;
    while (i + 32 <= len) {
        uint64_t v0 = 0, v1 = 0, v2 = 0, v3 = 0;
        std::memcpy(&v0, data + i + 0, 8);
        std::memcpy(&v1, data + i + 8, 8);
        std::memcpy(&v2, data + i + 16, 8);
        std::memcpy(&v3, data + i + 24, 8);
        acc += v0;
        if (acc < v0) ++acc;
        acc += v1;
        if (acc < v1) ++acc;
        acc += v2;
        if (acc < v2) ++acc;
        acc += v3;
        if (acc < v3) ++acc;
        i += 32;
    }
    while (i + 8 <= len) {
        uint64_t v = 0;
        std::memcpy(&v, data + i, 8);
        acc += v;
        if (acc < v) ++acc;
        i += 8;
    }
    if (i + 4 <= len) {
        uint32_t v = 0;
        std::memcpy(&v, data + i, 4);
        acc += v;
        if (acc < v) ++acc;
        i += 4;
    }
    if (i + 2 <= len) {
        uint16_t v = 0;
        std::memcpy(&v, data + i, 2);
        acc += v;
        if (acc < v) ++acc;
        i += 2;
    }
    if (i < len) {
        uint8_t tail[2] = {data[i], 0};
        uint16_t v = 0;
        std::memcpy(&v, tail, 2);
        acc += v;
        if (acc < v) ++acc;
    }
    acc = (acc & 0xFFFFFFFFu) + (acc >> 32);
    acc = (acc & 0xFFFFFFFFu) + (acc >> 32);
    uint32_t s = static_cast<uint32_t>((acc & 0xFFFFu) + (acc >> 16));
    s = (s & 0xFFFFu) + (s >> 16);
    sum += static_cast<uint32_t>(ntohs(static_cast<uint16_t>(s)));
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return sum;
}

uint16_t finalize_csum_ft(uint32_t sum) noexcept {
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

constexpr uint32_t kMaxAckAdvanceJump = 16u * 1024u * 1024u;
constexpr int64_t kSynRetryIntervalMs = 1000;
constexpr int64_t kKeepaliveAckIdleSec = 20;

}  // namespace

uint16_t compute_faketcp_checksum_v4(const uint8_t src_ip[4],
                                     const uint8_t dst_ip[4],
                                     const uint8_t* tcp_seg,
                                     size_t tcp_len) noexcept {
    uint32_t sum = 0;
    sum = ones_complement_sum_ft(src_ip, 4, sum);
    sum = ones_complement_sum_ft(dst_ip, 4, sum);
    sum += 6u;  // IPPROTO_TCP
    sum += static_cast<uint32_t>(tcp_len & 0xFFFFu);
    sum += static_cast<uint32_t>((tcp_len >> 16) & 0xFFFFu);
    sum = ones_complement_sum_ft(tcp_seg, tcp_len, sum);
    return finalize_csum_ft(sum);
}

uint16_t compute_faketcp_checksum_v6(const uint8_t src_ip[16],
                                     const uint8_t dst_ip[16],
                                     const uint8_t* tcp_seg,
                                     size_t tcp_len) noexcept {
    uint32_t sum = 0;
    sum = ones_complement_sum_ft(src_ip, 16, sum);
    sum = ones_complement_sum_ft(dst_ip, 16, sum);
    const uint32_t len32 = static_cast<uint32_t>(tcp_len);
    sum += (len32 >> 16) & 0xFFFFu;
    sum += len32 & 0xFFFFu;
    sum += 6u;  // IPPROTO_TCP
    sum = ones_complement_sum_ft(tcp_seg, tcp_len, sum);
    return finalize_csum_ft(sum);
}

size_t build_faketcp_segment(bool is_v6,
                             const uint8_t* src_ip,
                             const uint8_t* dst_ip,
                             uint16_t src_port,
                             uint16_t dst_port,
                             uint32_t seq,
                             uint32_t ack,
                             uint8_t flags,
                             uint16_t window,
                             const uint8_t* payload,
                             size_t payload_len,
                             uint8_t* out_buf,
                             size_t out_cap) noexcept {
    if (src_ip == nullptr || dst_ip == nullptr || out_buf == nullptr) return 0;
    const bool is_syn = (flags & kFakeTcpSyn) != 0;
    const size_t hdr_len = is_syn ? kFakeTcpSynHdrLen : kFakeTcpHdrLen;
    const size_t total_len = hdr_len + payload_len;
    if (total_len > out_cap || total_len > 65535u) return 0;

    if (payload != nullptr && payload_len > 0 && payload != out_buf + hdr_len) {
        std::memmove(out_buf + hdr_len, payload, payload_len);
    }

    write_be16_ft(out_buf + 0, src_port);
    write_be16_ft(out_buf + 2, dst_port);
    write_be32_ft(out_buf + 4, seq);
    write_be32_ft(out_buf + 8, ack);
    out_buf[12] = static_cast<uint8_t>((hdr_len / 4u) << 4);
    out_buf[13] = flags;
    write_be16_ft(out_buf + 14, is_syn ? kFakeTcpSynWindow : window);
    out_buf[16] = 0;  // Checksum zeroed prior to computation
    out_buf[17] = 0;
    out_buf[18] = 0;  // Urgent pointer
    out_buf[19] = 0;

    if (is_syn) {
        const uint16_t mss = is_v6 ? 1440u : 1460u;
        // 12-byte SYN options matching standard Fake-TCP: MSS(4) + NOP,WS=12(4) + NOP,NOP,SACK-OK(4).
        out_buf[20] = 2;
        out_buf[21] = 4;
        write_be16_ft(out_buf + 22, mss);
        out_buf[24] = 1;  // NOP
        out_buf[25] = 3;  // Window Scale
        out_buf[26] = 3;
        out_buf[27] = kFakeTcpWindowScale;
        out_buf[28] = 1;  // NOP
        out_buf[29] = 1;  // NOP
        out_buf[30] = 4;  // SACK Permitted
        out_buf[31] = 2;
    }

    const uint16_t csum = is_v6
                              ? compute_faketcp_checksum_v6(src_ip, dst_ip, out_buf, total_len)
                              : compute_faketcp_checksum_v4(src_ip, dst_ip, out_buf, total_len);
    write_be16_ft(out_buf + 16, csum);
    return total_len;
}

bool parse_faketcp_segment(bool is_v6,
                           const uint8_t* src_ip,
                           const uint8_t* dst_ip,
                           const uint8_t* tcp_seg,
                           size_t tcp_len,
                           ParsedFakeTcp& out,
                           bool verify_checksum) noexcept {
    if (tcp_seg == nullptr || tcp_len < kFakeTcpHdrLen) return false;
    const size_t data_off = static_cast<size_t>((tcp_seg[12] >> 4) & 0x0Fu) * 4u;
    if (data_off < kFakeTcpHdrLen || data_off > tcp_len) return false;

    if (verify_checksum) {
        if (src_ip == nullptr || dst_ip == nullptr) return false;
        const uint16_t check = is_v6
                                   ? compute_faketcp_checksum_v6(src_ip, dst_ip, tcp_seg, tcp_len)
                                   : compute_faketcp_checksum_v4(src_ip, dst_ip, tcp_seg, tcp_len);
        if (check != 0) return false;
    }

    out.src_port = read_be16_ft(tcp_seg + 0);
    out.dst_port = read_be16_ft(tcp_seg + 2);
    out.seq = read_be32_ft(tcp_seg + 4);
    out.ack = read_be32_ft(tcp_seg + 8);
    out.flags = tcp_seg[13];
    out.window = read_be16_ft(tcp_seg + 14);
    out.payload = std::span<const uint8_t>(tcp_seg + data_off, tcp_len - data_off);
    return true;
}

uint32_t FakeTcpSession::random_isn() noexcept {
    uint32_t v = 0;
    if (RAND_bytes(reinterpret_cast<uint8_t*>(&v), sizeof(v)) != 1 || v == 0) {
        v = 0x5A3C1E79u;
    }
    return v;
}

void FakeTcpSession::reset() noexcept {
    state_ = FakeTcpState::Idle;
    iss_ = 0;
    peer_syn_seq_ = 0;
    has_peer_syn_seq_ = false;
    last_syn_at_ = {};
    last_ka_ack_at_ = {};
    established_.store(false, std::memory_order_release);
    snd_seq_.store(0, std::memory_order_relaxed);
    rcv_ack_.store(0, std::memory_order_relaxed);
    rcv_window_.store(kFakeTcpDefaultWindow, std::memory_order_relaxed);
}

void FakeTcpSession::allocate_tx_seq_ack(size_t payload_len,
                                         uint32_t& out_seq,
                                         uint32_t& out_ack,
                                         uint16_t& out_window) noexcept {
    out_seq = snd_seq_.fetch_add(static_cast<uint32_t>(payload_len), std::memory_order_relaxed);
    out_ack = rcv_ack_.load(std::memory_order_relaxed);
    out_window = static_cast<uint16_t>(
        std::min<uint32_t>(rcv_window_.load(std::memory_order_relaxed) >> kFakeTcpWindowScale,
                           65535u));
}

void FakeTcpSession::current_seq_ack(uint32_t& out_seq,
                                     uint32_t& out_ack,
                                     uint16_t& out_window) const noexcept {
    out_seq = snd_seq_.load(std::memory_order_relaxed);
    out_ack = rcv_ack_.load(std::memory_order_relaxed);
    out_window = static_cast<uint16_t>(
        std::min<uint32_t>(rcv_window_.load(std::memory_order_relaxed) >> kFakeTcpWindowScale,
                           65535u));
}

bool FakeTcpSession::on_authenticated_rx(uint32_t seg_seq, size_t payload_len) noexcept {
    // Called exclusively on the single io_loop thread (single writer).
    const uint32_t seg_end = seg_seq + static_cast<uint32_t>(payload_len);
    const uint32_t cur = rcv_ack_.load(std::memory_order_relaxed);
    if (seq_gt_ft(seg_end, cur) && static_cast<uint32_t>(seg_end - cur) <= kMaxAckAdvanceJump) {
        rcv_ack_.store(seg_end, std::memory_order_relaxed);
    }

    const uint32_t wnd = rcv_window_.load(std::memory_order_relaxed);
    const uint32_t dec = static_cast<uint32_t>(payload_len);
    if (wnd <= kFakeTcpRefillThreshold + dec) {
        rcv_window_.store(kFakeTcpDefaultWindow, std::memory_order_relaxed);
        return true;  // Emit pure ACK window update to refresh peer view
    }
    rcv_window_.store(wnd - dec, std::memory_order_relaxed);
    return false;
}

FakeTcpHandshakeAction FakeTcpSession::initiate_syn(Clock::time_point now) noexcept {
    if (state_ != FakeTcpState::SynSent) {
        iss_ = random_isn();
        snd_seq_.store(iss_ + 1u, std::memory_order_relaxed);
        rcv_ack_.store(0, std::memory_order_relaxed);
        state_ = FakeTcpState::SynSent;
        established_.store(false, std::memory_order_release);
    }
    last_syn_at_ = now;
    return FakeTcpHandshakeAction{true, iss_, 0, kFakeTcpSyn};
}

FakeTcpHandshakeAction FakeTcpSession::on_rx_control(const ParsedFakeTcp& seg,
                                                     bool allow_reopen_syn,
                                                     Clock::time_point now) noexcept {
    if (seg.flags & kFakeTcpRst) {
        return {};
    }

    const bool has_syn = (seg.flags & kFakeTcpSyn) != 0;
    const bool has_ack = (seg.flags & kFakeTcpAck) != 0;

    if (has_syn && !has_ack) {
        if (state_ == FakeTcpState::SynSent) {
            // Simultaneous open (glare): respond with SYN|ACK using our existing ISS.
            peer_syn_seq_ = seg.seq;
            has_peer_syn_seq_ = true;
            rcv_ack_.store(seg.seq + 1u, std::memory_order_relaxed);
            state_ = FakeTcpState::SynReceived;
            last_syn_at_ = now;
            return FakeTcpHandshakeAction{true, iss_, seg.seq + 1u,
                                          static_cast<uint8_t>(kFakeTcpSyn | kFakeTcpAck)};
        }
        if (state_ == FakeTcpState::SynReceived && has_peer_syn_seq_ &&
            seg.seq == peer_syn_seq_) {
            // Retransmitted SYN from peer while awaiting final ACK.
            return FakeTcpHandshakeAction{true, iss_, seg.seq + 1u,
                                          static_cast<uint8_t>(kFakeTcpSyn | kFakeTcpAck)};
        }
        if (state_ == FakeTcpState::Idle || state_ == FakeTcpState::SynReceived ||
            allow_reopen_syn) {
            iss_ = random_isn();
            peer_syn_seq_ = seg.seq;
            has_peer_syn_seq_ = true;
            snd_seq_.store(iss_ + 1u, std::memory_order_relaxed);
            rcv_ack_.store(seg.seq + 1u, std::memory_order_relaxed);
            state_ = FakeTcpState::SynReceived;
            established_.store(false, std::memory_order_release);
            last_syn_at_ = now;
            return FakeTcpHandshakeAction{true, iss_, seg.seq + 1u,
                                          static_cast<uint8_t>(kFakeTcpSyn | kFakeTcpAck)};
        }
        return {};
    }

    if (has_syn && has_ack) {
        if ((state_ == FakeTcpState::SynSent || state_ == FakeTcpState::SynReceived) &&
            seg.ack == iss_ + 1u) {
            peer_syn_seq_ = seg.seq;
            has_peer_syn_seq_ = true;
            rcv_ack_.store(seg.seq + 1u, std::memory_order_relaxed);
            state_ = FakeTcpState::Established;
            established_.store(true, std::memory_order_release);
            last_ka_ack_at_ = now;
            return FakeTcpHandshakeAction{true, snd_seq_.load(std::memory_order_relaxed),
                                          seg.seq + 1u, kFakeTcpAck};
        }
        if (state_ == FakeTcpState::Established && seg.ack == iss_ + 1u) {
            // Peer retransmitted SYN|ACK because our ACK was dropped.
            last_ka_ack_at_ = now;
            return FakeTcpHandshakeAction{true, snd_seq_.load(std::memory_order_relaxed),
                                          rcv_ack_.load(std::memory_order_relaxed), kFakeTcpAck};
        }
        return {};
    }

    if (has_ack && !has_syn) {
        if (state_ == FakeTcpState::SynReceived && seg.ack == iss_ + 1u) {
            state_ = FakeTcpState::Established;
            established_.store(true, std::memory_order_release);
            last_ka_ack_at_ = now;
        }
    }
    return {};
}

bool FakeTcpSession::needs_syn_retry(Clock::time_point now) const noexcept {
    if (state_ != FakeTcpState::SynSent) return false;
    return std::chrono::duration_cast<std::chrono::milliseconds>(now - last_syn_at_).count() >=
           kSynRetryIntervalMs;
}

bool FakeTcpSession::needs_keepalive_ack(Clock::time_point now, int64_t last_tx_ns) const noexcept {
    if (state_ != FakeTcpState::Established) return false;
    const int64_t now_ns =
        std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
    const int64_t idle_ns = (last_tx_ns > 0) ? (now_ns - last_tx_ns) : INT64_MAX;
    if (idle_ns < kKeepaliveAckIdleSec * 1'000'000'000LL) return false;
    return std::chrono::duration_cast<std::chrono::seconds>(now - last_ka_ack_at_).count() >=
           kKeepaliveAckIdleSec;
}

int open_faketcp_raw_socket(int family,
                            const std::string& bind_ip,
                            uint16_t local_port,
                            uint16_t filter_peer_port,
                            std::string& error) {
#ifndef __linux__
    (void)family;
    (void)bind_ip;
    (void)local_port;
    (void)filter_peer_port;
    error = "wireguard faketcp transport requires Linux SOCK_RAW(IPPROTO_TCP)";
    return -1;
#else
    if (family != AF_INET && family != AF_INET6) {
        error = "faketcp requires AF_INET or AF_INET6";
        return -1;
    }
    const int fd = ::socket(family, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd < 0) {
        const int saved = errno;
        error = "socket(SOCK_RAW, IPPROTO_TCP) failed (requires CAP_NET_RAW): errno=" +
                std::to_string(saved);
        return -1;
    }
    set_nosigpipe(fd);
    set_udp_socket_buffers(fd);

    if (!bind_ip.empty()) {
        ResolvedEndpoint ep{};
        if (parse_ip_endpoint(bind_ip, 0, ep) && ep.family == family) {
            bool is_wildcard = false;
            if (family == AF_INET) {
                is_wildcard = (ep.addr.v4.sin_addr.s_addr == htonl(INADDR_ANY));
            } else {
                is_wildcard = IN6_IS_ADDR_UNSPECIFIED(&ep.addr.v6.sin6_addr);
            }
            if (!is_wildcard) {
                if (::bind(fd, &ep.addr.sa, ep.len) != 0) {
                    const int saved = errno;
                    ::close(fd);
                    error = "raw bind(" + bind_ip + ") failed: errno=" + std::to_string(saved);
                    return -1;
                }
            }
        }
    }

    // Attach a classic cBPF socket filter so unrelated host TCP traffic never wakes io_loop.
    if (family == AF_INET) {
        if (filter_peer_port != 0) {
            sock_filter prog[] = {
                BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),            // X = IHL * 4
                BPF_STMT(BPF_LD | BPF_H | BPF_IND, 2),             // A = tcp.dst_port
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, local_port, 0, 3),
                BPF_STMT(BPF_LD | BPF_H | BPF_IND, 0),             // A = tcp.src_port
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, filter_peer_port, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, 0xFFFFu),
                BPF_STMT(BPF_RET | BPF_K, 0),
            };
            sock_fprog fprog{static_cast<unsigned short>(sizeof(prog) / sizeof(prog[0])), prog};
            (void)::setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog));
        } else {
            sock_filter prog[] = {
                BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),            // X = IHL * 4
                BPF_STMT(BPF_LD | BPF_H | BPF_IND, 2),             // A = tcp.dst_port
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, local_port, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, 0xFFFFu),
                BPF_STMT(BPF_RET | BPF_K, 0),
            };
            sock_fprog fprog{static_cast<unsigned short>(sizeof(prog) / sizeof(prog[0])), prog};
            (void)::setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog));
        }
    } else {
        // Linux rawv6_rcv delivers skb starting at the TCP header (offset 0 = sport, 2 = dport).
        if (filter_peer_port != 0) {
            sock_filter prog[] = {
                BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),             // A = tcp.dst_port
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, local_port, 0, 3),
                BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 0),             // A = tcp.src_port
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, filter_peer_port, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, 0xFFFFu),
                BPF_STMT(BPF_RET | BPF_K, 0),
            };
            sock_fprog fprog{static_cast<unsigned short>(sizeof(prog) / sizeof(prog[0])), prog};
            (void)::setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog));
        } else {
            sock_filter prog[] = {
                BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),             // A = tcp.dst_port
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, local_port, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, 0xFFFFu),
                BPF_STMT(BPF_RET | BPF_K, 0),
            };
            sock_fprog fprog{static_cast<unsigned short>(sizeof(prog) / sizeof(prog[0])), prog};
            (void)::setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog));
        }
    }

    if (!set_nonblocking(fd)) {
        ::close(fd);
        error = "failed to set nonblocking on SOCK_RAW";
        return -1;
    }
    return fd;
#endif
}

bool probe_local_ip_for_peer(const SockAddr& peer,
                             socklen_t peer_len,
                             uint8_t out_ip[16]) noexcept {
    if (out_ip == nullptr) return false;
    const int family = peer.sa.sa_family;
    if (family != AF_INET && family != AF_INET6) return false;

    const int fd = ::socket(family, SOCK_DGRAM, 0);
    if (fd < 0) return false;

    SockAddr target = peer;
    if (family == AF_INET) {
        if (target.v4.sin_port == 0) target.v4.sin_port = htons(53);
    } else {
        if (target.v6.sin6_port == 0) target.v6.sin6_port = htons(53);
    }
    const bool ok = (::connect(fd, &target.sa, peer_len) == 0);
    sockaddr_storage local{};
    socklen_t local_len = sizeof(local);
    const bool got = ok && (::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &local_len) == 0);
    ::close(fd);
    if (!got) return false;

    std::memset(out_ip, 0, 16);
    if (family == AF_INET && local.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&local);
        std::memcpy(out_ip, &sin->sin_addr, 4);
        return true;
    }
    if (family == AF_INET6 && local.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&local);
        std::memcpy(out_ip, &sin6->sin6_addr, 16);
        return true;
    }
    return false;
}

SockAddr make_raw_dest_addr(const SockAddr& peer_ep, socklen_t& out_len) noexcept {
    SockAddr raw = peer_ep;
    if (raw.sa.sa_family == AF_INET) {
        raw.v4.sin_port = 0;
        out_len = sizeof(sockaddr_in);
    } else if (raw.sa.sa_family == AF_INET6) {
        raw.v6.sin6_port = 0;
        out_len = sizeof(sockaddr_in6);
    } else {
        out_len = 0;
    }
    return raw;
}

bool extract_raw_tcp_frame(int family,
                           const uint8_t* raw_buf,
                           size_t raw_len,
                           const sockaddr_storage& from,
                           socklen_t from_len,
                           const uint8_t local_ip_v6_fallback[16],
                           uint8_t out_src_ip[16],
                           uint8_t out_dst_ip[16],
                           const uint8_t*& out_tcp,
                           size_t& out_tcp_len) noexcept {
    if (raw_buf == nullptr || out_src_ip == nullptr || out_dst_ip == nullptr) return false;
    std::memset(out_src_ip, 0, 16);
    std::memset(out_dst_ip, 0, 16);

    if (family == AF_INET) {
        if (raw_len < 40) return false;
        if ((raw_buf[0] >> 4) != 4 || raw_buf[9] != 6) return false;
        const size_t ihl = static_cast<size_t>(raw_buf[0] & 0x0Fu) * 4u;
        const uint16_t total_len = read_be16_ft(raw_buf + 2);
        if (ihl < 20 || total_len < ihl + kFakeTcpHdrLen || total_len > raw_len) return false;
        std::memcpy(out_src_ip, raw_buf + 12, 4);
        std::memcpy(out_dst_ip, raw_buf + 16, 4);
        out_tcp = raw_buf + ihl;
        out_tcp_len = static_cast<size_t>(total_len) - ihl;
        return true;
    }

    if (family == AF_INET6) {
        if (raw_len < kFakeTcpHdrLen) return false;
        if (from.ss_family != AF_INET6 || from_len < static_cast<socklen_t>(sizeof(sockaddr_in6))) {
            return false;
        }
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&from);
        std::memcpy(out_src_ip, &sin6->sin6_addr, 16);
        if (local_ip_v6_fallback != nullptr) {
            std::memcpy(out_dst_ip, local_ip_v6_fallback, 16);
        }
        out_tcp = raw_buf;
        out_tcp_len = raw_len;
        return true;
    }
    return false;
}

}  // namespace kerlico::wg
