#pragma once

// Clean-room RFC 9293 Fake-TCP framing, synthetic 3-way handshake state machine,
// and Linux SOCK_RAW(IPPROTO_TCP) carrier helpers for WireGuard PeerLinks.
//
// WireGuard Type 1-4 datagrams travel as PSH|ACK TCP segment payloads (PSH flushes
// Linux NIC GRO per datagram so SOCK_RAW never receives coalesced segments) with valid
// RFC 9293 headers, monotonically advancing seq/ack numbers, dynamic scaled receive
// windows (WS=12), and a synthetic SYN / SYN|ACK / ACK handshake.

#include "endpoint.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace kerlico::wg {

inline constexpr uint8_t kFakeTcpFin = 0x01;
inline constexpr uint8_t kFakeTcpSyn = 0x02;
inline constexpr uint8_t kFakeTcpRst = 0x04;
inline constexpr uint8_t kFakeTcpPsh = 0x08;
inline constexpr uint8_t kFakeTcpAck = 0x10;

inline constexpr size_t kFakeTcpHdrLen = 20;
inline constexpr size_t kFakeTcpSynHdrLen = 32;  // 20 B base + 12 B options (MSS, WS=12, SACK-OK)
inline constexpr uint16_t kFakeTcpSynWindow = 65535;
inline constexpr uint8_t kFakeTcpWindowScale = 12;
inline constexpr uint32_t kFakeTcpDefaultWindow = 0x3400000u;  // 52 MiB -> 13312 scaled (WS=12)
inline constexpr uint32_t kFakeTcpRefillThreshold = 0x1A00000u;

enum class FakeTcpState : uint8_t {
    Idle = 0,
    SynSent = 1,
    SynReceived = 2,
    Established = 3,
};

struct ParsedFakeTcp {
    uint16_t src_port{0};
    uint16_t dst_port{0};
    uint32_t seq{0};
    uint32_t ack{0};
    uint8_t flags{0};
    uint16_t window{0};
    std::span<const uint8_t> payload;
};

struct FakeTcpHandshakeAction {
    bool send{false};
    uint32_t seq{0};
    uint32_t ack{0};
    uint8_t flags{0};
};

// RFC 1071 / RFC 9293 TCP checksum over IPv4 or IPv6 pseudo-header + TCP segment.
uint16_t compute_faketcp_checksum_v4(const uint8_t src_ip[4],
                                     const uint8_t dst_ip[4],
                                     const uint8_t* tcp_seg,
                                     size_t tcp_len) noexcept;

uint16_t compute_faketcp_checksum_v6(const uint8_t src_ip[16],
                                     const uint8_t dst_ip[16],
                                     const uint8_t* tcp_seg,
                                     size_t tcp_len) noexcept;

// Builds a complete RFC 9293 TCP segment (header + payload + checksum) into `out_buf`.
// Supports zero-copy in-place sealing when `payload == out_buf + kFakeTcpHdrLen` and
// `(flags & kFakeTcpSyn) == 0`. Returns total segment length or 0 on buffer overflow.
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
                             size_t out_cap) noexcept;

// Parses and validates a TCP segment starting at the L4 header (`tcp_seg`).
// When `verify_checksum` is true, rejects segments whose TCP checksum does not match
// the supplied IPv4 (4-byte) or IPv6 (16-byte) pseudo-header addresses.
bool parse_faketcp_segment(bool is_v6,
                           const uint8_t* src_ip,
                           const uint8_t* dst_ip,
                           const uint8_t* tcp_seg,
                           size_t tcp_len,
                           ParsedFakeTcp& out,
                           bool verify_checksum = true) noexcept;

// Synthetic TCP handshake and monotonic sequence/ack tracker for one Fake-TCP link.
// `allocate_tx_seq_ack` and `is_established` are lock-free for the TX fast path;
// handshake transitions are driven exclusively by the single `io_loop` thread.
class FakeTcpSession {
public:
    using Clock = std::chrono::steady_clock;

    FakeTcpSession() = default;

    bool is_established() const noexcept {
        return established_.load(std::memory_order_acquire);
    }

    FakeTcpState state() const noexcept { return state_; }

    void reset() noexcept;

    // Lock-free TX fast path: atomically advances `snd_seq` by `payload_len` and
    // returns the starting `seq`, current `ack`, and scaled advertised `window`.
    void allocate_tx_seq_ack(size_t payload_len,
                             uint32_t& out_seq,
                             uint32_t& out_ack,
                             uint16_t& out_window) noexcept;

    void current_seq_ack(uint32_t& out_seq,
                         uint32_t& out_ack,
                         uint16_t& out_window) const noexcept;

    // Advances `rcv_ack` monotonically after a payload has been authenticated by WireGuard
    // and decays the advertised receive window. Returns true when a pure ACK window update
    // should be emitted to refill the advertised window.
    bool on_authenticated_rx(uint32_t seg_seq, size_t payload_len) noexcept;

    // Initiates or retries a synthetic 3-way handshake (`SYN`).
    FakeTcpHandshakeAction initiate_syn(Clock::time_point now) noexcept;

    // Processes an incoming TCP segment's handshake control flags (`SYN`, `SYN|ACK`, `ACK`).
    // Ignores `RST` to resist blind reset injection and local kernel RST interference.
    // `allow_reopen_syn` permits a peer restart `SYN` to re-establish an active session.
    FakeTcpHandshakeAction on_rx_control(const ParsedFakeTcp& seg,
                                         bool allow_reopen_syn,
                                         Clock::time_point now) noexcept;

    bool needs_syn_retry(Clock::time_point now) const noexcept;
    bool needs_keepalive_ack(Clock::time_point now, int64_t last_tx_ns) const noexcept;

private:
    static uint32_t random_isn() noexcept;

    FakeTcpState state_{FakeTcpState::Idle};
    uint32_t iss_{0};
    uint32_t peer_syn_seq_{0};
    bool has_peer_syn_seq_{false};
    Clock::time_point last_syn_at_{};
    Clock::time_point last_ka_ack_at_{};

    alignas(64) std::atomic<bool> established_{false};
    alignas(64) std::atomic<uint32_t> snd_seq_{0};
    alignas(64) std::atomic<uint32_t> rcv_ack_{0};
    alignas(64) std::atomic<uint32_t> rcv_window_{kFakeTcpDefaultWindow};
};

// Linux SOCK_RAW(IPPROTO_TCP) helpers. On non-Linux hosts `open_faketcp_raw_socket`
// returns -1 with an explicit platform error message.
int open_faketcp_raw_socket(int family,
                            const std::string& bind_ip,
                            uint16_t local_port,
                            uint16_t filter_peer_port,
                            std::string& error);

// Queries the OS routing table via a temporary connected UDP socket (sends no traffic)
// to determine the exact local source IPv4 (4 B) or IPv6 (16 B) address for `peer`.
bool probe_local_ip_for_peer(const SockAddr& peer,
                             socklen_t peer_len,
                             uint8_t out_ip[16]) noexcept;

// Copies `peer_ep` with its port zeroed as required by Linux SOCK_RAW sendto/sendmmsg.
SockAddr make_raw_dest_addr(const SockAddr& peer_ep, socklen_t& out_len) noexcept;

// Extracts outer IP addresses and the L4 TCP span from a raw socket receive buffer.
// On Linux AF_INET raw sockets include the IPv4 header; AF_INET6 raw sockets begin at TCP.
bool extract_raw_tcp_frame(int family,
                           const uint8_t* raw_buf,
                           size_t raw_len,
                           const sockaddr_storage& from,
                           socklen_t from_len,
                           const uint8_t local_ip_v6_fallback[16],
                           uint8_t out_src_ip[16],
                           uint8_t out_dst_ip[16],
                           const uint8_t*& out_tcp,
                           size_t& out_tcp_len) noexcept;

}  // namespace kerlico::wg
