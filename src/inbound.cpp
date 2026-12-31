#include "wg.hpp"
#include "ip_stack.hpp"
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
#include <fcntl.h>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#ifdef __linux__
#include <sys/uio.h>
#endif
#include <thread>
#include <unistd.h>
#include <unordered_map>

namespace kerlico {

namespace {

void set_nonblocking(int fd) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

void set_nosigpipe(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

void set_udp_socket_buffers(int fd) {
    for (int sz : {4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) == 0) break;
    }
    for (int sz : {4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) == 0) break;
    }
}

void clear_udp_socket_error(int fd) {
    int so_err = 0;
    socklen_t err_len = sizeof(so_err);
    (void)::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len);
#ifdef __linux__
    uint8_t err_buf[256];
    while (::recv(fd, err_buf, sizeof(err_buf), MSG_ERRQUEUE | MSG_DONTWAIT) > 0) {}
#endif
}

std::array<uint8_t, 16> cookie_for_sockaddr(const std::array<uint8_t, 32>& secret,
                                            const sockaddr_storage& ss) {
    if (ss.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
        return wg::compute_peer_cookie(secret,
                                       reinterpret_cast<const uint8_t*>(&sin->sin_addr), 4,
                                       ntohs(sin->sin_port));
    }
    if (ss.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        return wg::compute_peer_cookie(secret,
                                       reinterpret_cast<const uint8_t*>(&sin6->sin6_addr), 16,
                                       ntohs(sin6->sin6_port));
    }
    return {};
}

bool cidrs_overlap(const wg::stack::IpCidr& a, const wg::stack::IpCidr& b) noexcept {
    if (a.network.family != b.network.family || !a.network.valid()) return false;
    return a.contains(b.network) || b.contains(a.network);
}

}  // namespace

struct SockAddr {
    union {
        sockaddr sa;
        sockaddr_in v4;
        sockaddr_in6 v6;
    };
};

struct AtomicEndpoint {
    std::atomic<uint64_t> seq{0};  // even = stable, odd = updating
    std::atomic<bool> valid{false};
    std::atomic<uint16_t> family{0};
    std::atomic<uint16_t> port{0};
    std::atomic<uint32_t> scope_id{0};
    std::atomic<uint64_t> addr_hi{0};
    std::atomic<uint64_t> addr_lo{0};
    std::atomic<uint32_t> len{0};

    // Single-writer (RX thread), called only after AEAD + replay pass.
    void update_if_changed(const sockaddr_storage& ss, socklen_t slen) noexcept {
        uint16_t fam = ss.ss_family;
        uint16_t p = 0;
        uint32_t sc = 0;
        uint64_t hi = 0;
        uint64_t lo = 0;
        if (fam == AF_INET) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
            p = sin->sin_port;
            uint32_t a = 0;
            std::memcpy(&a, &sin->sin_addr, 4);
            lo = a;
        } else if (fam == AF_INET6) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
            p = sin6->sin6_port;
            sc = sin6->sin6_scope_id;
            std::memcpy(&hi, &sin6->sin6_addr, 8);
            std::memcpy(&lo, reinterpret_cast<const uint8_t*>(&sin6->sin6_addr) + 8, 8);
        } else {
            return;
        }
        if (valid.load(std::memory_order_relaxed) &&
            family.load(std::memory_order_relaxed) == fam &&
            port.load(std::memory_order_relaxed) == p &&
            scope_id.load(std::memory_order_relaxed) == sc &&
            addr_hi.load(std::memory_order_relaxed) == hi &&
            addr_lo.load(std::memory_order_relaxed) == lo &&
            len.load(std::memory_order_relaxed) == static_cast<uint32_t>(slen)) {
            return;
        }
        seq.fetch_add(1, std::memory_order_acq_rel);
        family.store(fam, std::memory_order_relaxed);
        port.store(p, std::memory_order_relaxed);
        scope_id.store(sc, std::memory_order_relaxed);
        addr_hi.store(hi, std::memory_order_relaxed);
        addr_lo.store(lo, std::memory_order_relaxed);
        len.store(static_cast<uint32_t>(slen), std::memory_order_relaxed);
        valid.store(true, std::memory_order_relaxed);
        seq.fetch_add(1, std::memory_order_release);
    }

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
};

struct WgInbound::Impl {
    static constexpr uint32_t kUnderLoadHandshakesPerSec = 64;

    struct PeerSession {
        uint32_t local_index{0};
        uint32_t peer_index{0};
        std::shared_ptr<wg::TransportAead> aead;
        std::chrono::steady_clock::time_point created_at{std::chrono::steady_clock::now()};
        std::atomic<bool> is_pending{true};

        alignas(64) std::atomic<uint64_t> send_counter{0};
        alignas(64) wg::ReplayWindow replay{};

        bool is_expired(std::chrono::steady_clock::time_point now, uint32_t reject_sec) const noexcept {
            return (now - created_at) >= std::chrono::seconds(reject_sec);
        }

        bool should_zeroize(std::chrono::steady_clock::time_point now, uint32_t reject_sec) const noexcept {
            return (now - created_at) >= std::chrono::seconds(static_cast<uint64_t>(reject_sec) * 3);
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

    struct PeerEntry {
        uint64_t peer_id{0};
        std::string email;
        wg::PublicKey public_key{};
        std::array<uint8_t, 32> psk{};
        bool has_fast_v4_exact{false};
        uint32_t fast_v4_exact_bits{0};
        std::vector<wg::stack::IpCidr> allowed_cidrs;
        std::optional<std::array<uint8_t, 12>> last_tai64n;
        bool has_handshake_time{false};
        std::chrono::steady_clock::time_point last_handshake_at{};

        AtomicEndpoint endpoint{};
        // Single-thread (serve_thread_ RX owner only) cached endpoint avoiding seq-lock fences.
        SockAddr rx_cached_ep{};
        socklen_t rx_cached_ep_len{0};
        bool rx_cached_ep_valid{false};

        std::shared_ptr<PeerSession> active_session;
        std::shared_ptr<PeerSession> pending_session;
        std::shared_ptr<PeerSession> previous_session;
        std::atomic<bool> revoked{false};
    };

    struct PublishedPeer {
        std::shared_ptr<PeerEntry> entry;
        std::shared_ptr<PeerSession> active_session;
    };

    struct PeerSnapshot {
        FlatHashMap<uint32_t, std::pair<std::shared_ptr<PeerEntry>, std::shared_ptr<PeerSession>>>
            by_index;
        FlatHashMap<uint64_t, PublishedPeer> by_peer_id;
        bool has_sessions{false};
        std::chrono::steady_clock::time_point earliest_session_created{};
    };

    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;

    int udp_fd_{-1};
    int wake_pipe_[2]{-1, -1};
    uint16_t bound_port_{0};
    uint16_t mtu_{1420};
    std::atomic<uint32_t> reject_after_sec_{wg::kRejectAfterTimeSec};

    struct CompactWorkerReaper {
        struct Entry {
            CompactThread thread;
            std::atomic<bool> done{false};
        };
        std::mutex mutex;
        bool shutdown{false};
        std::vector<std::shared_ptr<Entry>> workers;

        ~CompactWorkerReaper() { join_all(); }

        void begin_shutdown() {
            std::lock_guard<std::mutex> lock(mutex);
            shutdown = true;
        }

        bool spawn(std::function<void()> fn) {
            std::vector<std::shared_ptr<Entry>> finished;
            auto entry = std::make_shared<Entry>();
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (shutdown) return false;
                for (auto it = workers.begin(); it != workers.end();) {
                    if ((*it)->done.load(std::memory_order_acquire)) {
                        finished.push_back(std::move(*it));
                        it = workers.erase(it);
                    } else {
                        ++it;
                    }
                }
                try {
                    entry->thread = CompactThread([entry, fn = std::move(fn)]() mutable {
                        fn();
                        entry->done.store(true, std::memory_order_release);
                    });
                } catch (...) {
                    return false;
                }
                workers.push_back(entry);
            }
            for (auto& w : finished) {
                if (w->thread.joinable()) w->thread.join();
            }
            return true;
        }

        void reap_finished() {
            std::vector<std::shared_ptr<Entry>> finished;
            {
                std::lock_guard<std::mutex> lock(mutex);
                for (auto it = workers.begin(); it != workers.end();) {
                    if ((*it)->done.load(std::memory_order_acquire)) {
                        finished.push_back(std::move(*it));
                        it = workers.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
            for (auto& w : finished) {
                if (w->thread.joinable()) w->thread.join();
            }
        }

        void join_all() {
            std::vector<std::shared_ptr<Entry>> all;
            {
                std::lock_guard<std::mutex> lock(mutex);
                shutdown = true;
                all.swap(workers);
            }
            for (auto& w : all) {
                if (w->thread.joinable()) w->thread.join();
            }
        }
    };

    bool has_server_key_{false};
    wg::PrivateKey server_private_{};
    wg::PublicKey server_public_{};
    std::array<uint8_t, 32> server_mac1_key_{};
    std::array<uint8_t, 32> server_cookie_key_{};

    std::array<uint8_t, 32> cookie_secret_{};
    std::chrono::steady_clock::time_point cookie_secret_rotated_at_{std::chrono::steady_clock::now()};
    std::chrono::steady_clock::time_point hs_window_start_{std::chrono::steady_clock::now()};
    uint32_t hs_window_count_{0};

    std::mutex peers_mutex_;
    uint64_t next_peer_id_{1};
    uint32_t next_session_index_{1};
    std::map<std::string, std::shared_ptr<PeerEntry>> peers_by_email_;
    std::map<wg::PublicKey, std::shared_ptr<PeerEntry>> peers_by_pubkey_;
    std::unordered_map<uint64_t, std::shared_ptr<PeerEntry>> peers_by_id_;
    std::unordered_map<uint32_t, std::pair<std::shared_ptr<PeerEntry>, std::shared_ptr<PeerSession>>>
        sessions_by_index_;

    // Lock-free RX / leaf-lock TX snapshot publication (never held across AEAD or sendto).
    std::mutex snap_lock_;
    std::shared_ptr<const PeerSnapshot> snapshot_;
    std::atomic<uint64_t> snapshot_epoch_{1};

    // Single-RX-thread snapshot cache + MRU caches (no mutex or refcount ops on steady-state RX).
    uint64_t rx_snap_epoch_{0};
    std::shared_ptr<const PeerSnapshot> rx_snap_;
    uint32_t rx_mru_idx_[2]{0, 0};
    std::pair<PeerEntry*, PeerSession*> rx_mru_val_[2]{};
    size_t rx_mru_next_{0};
    uint64_t rx_tx_mru_pid_{0};
    PeerEntry* rx_tx_mru_peer_{nullptr};
    PeerSession* rx_tx_mru_sess_{nullptr};

#ifdef __linux__
    // RX-wave outbound batching: seal synchronous replies back-to-back into a
    // contiguous AlignedRawBuf and flush once at wave end via sendmmsg.
    struct TxBatch {
        static constexpr size_t kMaxPackets = 32;
        static constexpr size_t kBufCap = 4096;
        bool active{false};
        size_t count{0};
        size_t used{0};
        AlignedRawBuf buf;
        size_t offsets[kMaxPackets]{};
        size_t lens[kMaxPackets]{};
        SockAddr eps[kMaxPackets]{};
        socklen_t ep_lens[kMaxPackets]{};

        void ensure_buf(size_t need) {
            if (buf.capacity() < std::max(kBufCap, need)) {
                buf.ensure_capacity(std::max(kBufCap, need), used);
            }
        }

        void flush(int fd) noexcept {
            if (count == 0 || fd < 0) {
                count = 0;
                used = 0;
                return;
            }
            iovec iovs[kMaxPackets];
            mmsghdr msgs[kMaxPackets]{};
            for (size_t i = 0; i < count; ++i) {
                iovs[i].iov_base = buf.data() + offsets[i];
                iovs[i].iov_len = lens[i];
                msgs[i].msg_hdr.msg_name = &eps[i].sa;
                msgs[i].msg_hdr.msg_namelen = ep_lens[i];
                msgs[i].msg_hdr.msg_iov = &iovs[i];
                msgs[i].msg_hdr.msg_iovlen = 1;
            }
            size_t sent = 0;
            while (sent < count) {
                int rc = ::sendmmsg(fd, msgs + sent,
                                    static_cast<unsigned int>(count - sent), MSG_DONTWAIT);
                if (rc <= 0) {
                    if (rc < 0 && errno == EINTR) continue;
                    break;
                }
                sent += static_cast<size_t>(rc);
            }
            count = 0;
            used = 0;
        }
    };
    TxBatch rx_tx_batch_;
#endif
    bool in_rx_wave_{false};
    std::chrono::steady_clock::time_point rx_wave_now_{};
    std::unique_ptr<wg::stack::UserSpaceStack> stack_;
    CompactWorkerReaper worker_reaper_;
    std::atomic<uint32_t> pending_reap_{0};
    std::atomic<bool> stopping_{false};
    CompactThread serve_thread_;

    static const Impl*& current_rx_owner() noexcept {
        thread_local const Impl* owner = nullptr;
        return owner;
    }

    void publish_snapshot_locked() {
        auto next = std::make_shared<PeerSnapshot>();
        for (const auto& [idx, pair] : sessions_by_index_) {
            next->by_index.insert_or_assign(idx, pair);
            if (pair.second) {
                if (!next->has_sessions || pair.second->created_at < next->earliest_session_created) {
                    next->has_sessions = true;
                    next->earliest_session_created = pair.second->created_at;
                }
            }
        }
        for (const auto& [pid, peer] : peers_by_id_) {
            next->by_peer_id.insert_or_assign(pid, PublishedPeer{peer, peer->active_session});
        }
        {
            std::lock_guard<std::mutex> slock(snap_lock_);
            snapshot_ = std::move(next);
            snapshot_epoch_.fetch_add(1, std::memory_order_release);
        }
    }

    const PeerSnapshot* refresh_rx_snapshot() {
        const uint64_t ep = snapshot_epoch_.load(std::memory_order_acquire);
        if (ep != rx_snap_epoch_) {
            std::lock_guard<std::mutex> slock(snap_lock_);
            rx_snap_ = snapshot_;
            rx_snap_epoch_ = snapshot_epoch_.load(std::memory_order_acquire);
            rx_mru_val_[0] = {};
            rx_mru_val_[1] = {};
            rx_tx_mru_pid_ = 0;
            rx_tx_mru_peer_ = nullptr;
            rx_tx_mru_sess_ = nullptr;
        }
        return rx_snap_.get();
    }

    Impl(std::string tag, Outbound& outbound, Stats& stats)
        : tag_(std::move(tag)), outbound_(outbound), stats_(stats) {
        uint32_t seed = 1;
        if (RAND_bytes(reinterpret_cast<uint8_t*>(&seed), sizeof(seed)) == 1 && seed != 0) {
            next_session_index_ = seed;
        }
        (void)RAND_bytes(cookie_secret_.data(), cookie_secret_.size());
        stack_ = std::make_unique<wg::stack::UserSpaceStack>(
            mtu_,
            [this](uint64_t peer_id, std::vector<uint8_t> ip_pkt) {
                this->send_tunnel_ip_packet(peer_id, ip_pkt);
            },
            [this](uint64_t peer_id, Destination dest,
                   std::shared_ptr<wg::stack::TunnelStream> stream) {
                this->dispatch_tunnel_flow(peer_id, std::move(dest), std::move(stream));
            });
    }

    ~Impl() {
        stop();
    }

    void wake() {
        if (wake_pipe_[1] >= 0) {
            uint8_t b = 1;
            (void)::write(wake_pipe_[1], &b, 1);
        }
    }

    void stop() {
        bool expected = false;
        if (!stopping_.compare_exchange_strong(expected, true)) {
            return;
        }
        worker_reaper_.begin_shutdown();
        wake();
        if (serve_thread_.joinable()) {
            serve_thread_.join();
        }
        if (stack_) {
            stack_->close_all();
        }
        worker_reaper_.join_all();
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            for (auto& [email, peer] : peers_by_email_) {
                (void)email;
                peer->active_session.reset();
                peer->pending_session.reset();
                peer->previous_session.reset();
            }
            sessions_by_index_.clear();
            publish_snapshot_locked();
        }
        rx_snap_.reset();
        rx_mru_val_[0] = {};
        rx_mru_val_[1] = {};
        rx_tx_mru_pid_ = 0;
        rx_tx_mru_peer_ = nullptr;
        rx_tx_mru_sess_ = nullptr;
        OPENSSL_cleanse(server_private_.bytes.data(), server_private_.bytes.size());
        OPENSSL_cleanse(cookie_secret_.data(), cookie_secret_.size());
        if (udp_fd_ >= 0) {
            ::close(udp_fd_);
            udp_fd_ = -1;
        }
        if (wake_pipe_[0] >= 0) {
            ::close(wake_pipe_[0]);
            wake_pipe_[0] = -1;
        }
        if (wake_pipe_[1] >= 0) {
            ::close(wake_pipe_[1]);
            wake_pipe_[1] = -1;
        }
    }

    uint32_t allocate_session_index_locked() {
        for (;;) {
            uint32_t idx = next_session_index_++;
            if (idx == 0) idx = next_session_index_++;
            if (sessions_by_index_.find(idx) == sessions_by_index_.end()) {
                return idx;
            }
        }
    }

    bool listen(const std::string& address, uint16_t port,
                const std::string& private_key_b64, uint16_t mtu) {
        if (udp_fd_ >= 0 || mtu < 576 || mtu > 65472) return false;

        auto parsed_priv = wg::parse_key_b64(private_key_b64);
        if (!parsed_priv.has_value()) return false;
        bool all_zero = true;
        for (uint8_t b : *parsed_priv) {
            if (b != 0) {
                all_zero = false;
                break;
            }
        }
        if (all_zero) return false;

        wg::PrivateKey priv{*parsed_priv};
        wg::PublicKey pub = wg::public_of(priv);

        // Reject if any pre-added peer has the exact same public key as the server.
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            if (peers_by_pubkey_.find(pub) != peers_by_pubkey_.end()) {
                return false;
            }
            server_private_ = priv;
            server_public_ = pub;
            server_mac1_key_ = wg::mac1_key_for(pub);
            server_cookie_key_ = wg::cookie_key_for(pub);
            has_server_key_ = true;
        }

        mtu_ = mtu;
        stack_->set_mtu(mtu_);

        sockaddr_storage bind_ss{};
        socklen_t bind_len = 0;
        int family = 0;

        std::string bind_host = address;
        if (bind_host.size() >= 2 && bind_host.front() == '[' && bind_host.back() == ']') {
            bind_host = bind_host.substr(1, bind_host.size() - 2);
        }

        in_addr v4{};
        in6_addr v6{};
        if (::inet_pton(AF_INET, bind_host.c_str(), &v4) == 1) {
            family = AF_INET;
            auto* sin = reinterpret_cast<sockaddr_in*>(&bind_ss);
            sin->sin_family = AF_INET;
            sin->sin_addr = v4;
            sin->sin_port = htons(port);
            bind_len = sizeof(sockaddr_in);
        } else if (::inet_pton(AF_INET6, bind_host.c_str(), &v6) == 1) {
            family = AF_INET6;
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&bind_ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr = v6;
            sin6->sin6_port = htons(port);
            bind_len = sizeof(sockaddr_in6);
        } else {
            return false;
        }

        int fd = ::socket(family, SOCK_DGRAM, 0);
        if (fd < 0) return false;
        set_nosigpipe(fd);

        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (family == AF_INET6) {
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0) {
                ::close(fd);
                return false;
            }
        }

        set_udp_socket_buffers(fd);

        if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_ss), bind_len) != 0) {
            ::close(fd);
            return false;
        }

        sockaddr_storage actual_ss{};
        socklen_t actual_len = sizeof(actual_ss);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&actual_ss), &actual_len) == 0) {
            if (actual_ss.ss_family == AF_INET) {
                bound_port_ = ntohs(reinterpret_cast<sockaddr_in*>(&actual_ss)->sin_port);
            } else if (actual_ss.ss_family == AF_INET6) {
                bound_port_ = ntohs(reinterpret_cast<sockaddr_in6*>(&actual_ss)->sin6_port);
            }
        }

        if (::pipe(wake_pipe_) != 0) {
            ::close(fd);
            return false;
        }
        set_nonblocking(fd);
        set_nonblocking(wake_pipe_[0]);
        set_nonblocking(wake_pipe_[1]);

        udp_fd_ = fd;
        serve_thread_ = CompactThread([this]() { serve_loop(); });
        return true;
    }

    bool add_user(const WgPeerAccount& account) {
        if (account.email.empty()) return false;
        auto pub_bytes = wg::parse_key_b64(account.public_key);
        if (!pub_bytes.has_value()) return false;
        wg::PublicKey pub{*pub_bytes};

        std::array<uint8_t, 32> psk{};
        if (!account.preshared_key.empty()) {
            auto psk_bytes = wg::parse_key_b64(account.preshared_key);
            if (!psk_bytes.has_value()) return false;
            psk = *psk_bytes;
        }

        std::vector<wg::stack::IpCidr> cidrs;
        cidrs.reserve(account.allowed_ips.size());
        for (const auto& cidr_str : account.allowed_ips) {
            auto parsed = wg::stack::IpCidr::parse(cidr_str);
            if (!parsed.has_value()) return false;
            if (std::find(cidrs.begin(), cidrs.end(), *parsed) == cidrs.end()) {
                cidrs.push_back(*parsed);
            }
        }

        std::lock_guard<std::mutex> lock(peers_mutex_);
        if (has_server_key_) {
            if (pub == server_public_) return false;
            if (!wg::x25519(server_private_, pub).has_value()) return false;
        }
        if (peers_by_email_.find(account.email) != peers_by_email_.end()) return false;
        if (peers_by_pubkey_.find(pub) != peers_by_pubkey_.end()) return false;

        // Disallow overlapping AllowedIPs subnets across distinct peers.
        for (const auto& [existing_email, existing_peer] : peers_by_email_) {
            (void)existing_email;
            for (const auto& ec : existing_peer->allowed_cidrs) {
                for (const auto& nc : cidrs) {
                    if (cidrs_overlap(ec, nc)) return false;
                }
            }
        }

        auto entry = std::make_shared<PeerEntry>();
        entry->peer_id = next_peer_id_++;
        entry->email = account.email;
        entry->public_key = pub;
        entry->psk = psk;
        if (cidrs.size() == 1 && cidrs[0].network.is_v4() && cidrs[0].prefix == 32) {
            entry->has_fast_v4_exact = true;
            std::memcpy(&entry->fast_v4_exact_bits, cidrs[0].network.bytes.data(), 4);
        }
        entry->allowed_cidrs = std::move(cidrs);

        peers_by_email_[entry->email] = entry;
        peers_by_pubkey_[entry->public_key] = entry;
        peers_by_id_[entry->peer_id] = entry;
        publish_snapshot_locked();
        return true;
    }

    bool remove_user(const std::string& email) {
        uint64_t removed_peer_id = 0;
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            auto it = peers_by_email_.find(email);
            if (it == peers_by_email_.end()) return false;
            auto peer = it->second;
            peer->revoked.store(true, std::memory_order_release);
            removed_peer_id = peer->peer_id;

            if (peer->active_session) {
                sessions_by_index_.erase(peer->active_session->local_index);
                peer->active_session.reset();
            }
            if (peer->pending_session) {
                sessions_by_index_.erase(peer->pending_session->local_index);
                peer->pending_session.reset();
            }
            if (peer->previous_session) {
                sessions_by_index_.erase(peer->previous_session->local_index);
                peer->previous_session.reset();
            }
            peers_by_pubkey_.erase(peer->public_key);
            peers_by_id_.erase(peer->peer_id);
            peers_by_email_.erase(it);
            publish_snapshot_locked();
        }
        wake();
        if (removed_peer_id != 0 && stack_) {
            stack_->remove_peer(removed_peer_id);
        }
        return true;
    }

    void maintain_sessions(std::chrono::steady_clock::time_point now) {
        const uint32_t reject_sec = reject_after_sec_.load(std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(peers_mutex_);
        bool changed = false;
        auto zeroize_if_old = [&](std::shared_ptr<PeerSession>& slot) {
            if (slot && slot->should_zeroize(now, reject_sec)) {
                sessions_by_index_.erase(slot->local_index);
                slot.reset();
                changed = true;
            }
        };
        for (auto& [email, peer] : peers_by_email_) {
            (void)email;
            zeroize_if_old(peer->active_session);
            zeroize_if_old(peer->pending_session);
            zeroize_if_old(peer->previous_session);
        }
        if (changed) publish_snapshot_locked();
    }

    void serve_loop() {
        current_rx_owner() = this;
        struct RxGuard {
            ~RxGuard() { current_rx_owner() = nullptr; }
        } rx_guard;
#ifdef __linux__
        constexpr unsigned int kBatchSize = 64;
        const size_t slot_size = std::max<size_t>(
            2048, std::min<size_t>(65'536, static_cast<size_t>(mtu_) + 256));
        AlignedRawBuf batch_buf;
        batch_buf.ensure_capacity(kBatchSize * slot_size);
        std::array<iovec, kBatchSize> iovs{};
        std::array<mmsghdr, kBatchSize> msgs{};
        std::array<sockaddr_storage, kBatchSize> addrs{};
        for (unsigned int i = 0; i < kBatchSize; ++i) {
            iovs[i].iov_base = batch_buf.data() + i * slot_size;
            iovs[i].iov_len = slot_size;
            msgs[i].msg_hdr.msg_name = &addrs[i];
            msgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
            msgs[i].msg_hdr.msg_iov = &iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
#else
        AlignedRawBuf buffer;
        buffer.ensure_capacity(std::max<size_t>(
            8192, std::min<size_t>(65'536, static_cast<size_t>(mtu_) + 512)));
        sockaddr_storage from{};
#endif
        auto last_tick = std::chrono::steady_clock::now();
        bool drain_more = false;

        while (!stopping_.load(std::memory_order_relaxed)) {
            if (pending_reap_.exchange(0, std::memory_order_acq_rel) > 0) {
                worker_reaper_.reap_finished();
            }

            bool rx_ready = drain_more;
            drain_more = false;
            if (!rx_ready) {
                const size_t active_flows = stack_->active_tcp_count() + stack_->active_udp_count();
                const PeerSnapshot* snap = refresh_rx_snapshot();
                int timeout_ms = -1;
                if (active_flows > 0) {
                    timeout_ms = 25;
                } else if (snap && snap->has_sessions) {
                    const auto zeroize_at = snap->earliest_session_created +
                        std::chrono::seconds(
                            static_cast<uint64_t>(reject_after_sec_.load(std::memory_order_relaxed)) * 3);
                    const auto now_t = std::chrono::steady_clock::now();
                    if (zeroize_at <= now_t) {
                        timeout_ms = 1;
                    } else {
                        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                            zeroize_at - now_t).count();
                        timeout_ms = static_cast<int>(std::clamp<int64_t>(rem, 1, 60'000));
                    }
                }

                pollfd pfds[2]{};
                pfds[0].fd = udp_fd_;
                pfds[0].events = POLLIN;
                pfds[1].fd = wake_pipe_[0];
                pfds[1].events = POLLIN;

                int rc = ::poll(pfds, 2, timeout_ms);
                if (stopping_.load(std::memory_order_relaxed)) break;

                if (rc > 0 && (pfds[1].revents & POLLIN)) {
                    uint8_t drain[64];
                    while (::read(wake_pipe_[0], drain, sizeof(drain)) > 0) {}
                    refresh_rx_snapshot();
                    if (stopping_.load(std::memory_order_relaxed)) break;
                }

                if (rc > 0 && (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL))) {
                    clear_udp_socket_error(udp_fd_);
                    if (pfds[0].revents & POLLNVAL) break;
                }

                rx_ready = (rc > 0 && (pfds[0].revents & POLLIN));
            }

            if (rx_ready) {
                const auto wave_now = std::chrono::steady_clock::now();
                rx_wave_now_ = wave_now;
                in_rx_wave_ = true;
#ifdef __linux__
                rx_tx_batch_.active = true;
                int got = ::recvmmsg(udp_fd_, msgs.data(), kBatchSize, MSG_DONTWAIT, nullptr);
                if (got > 0) {
                    for (int i = 0; i < got; ++i) {
                        const size_t idx = static_cast<size_t>(i);
                        const size_t dlen = msgs[idx].msg_len;
                        const socklen_t flen = msgs[idx].msg_hdr.msg_namelen;
                        if (dlen > 0 && !(msgs[idx].msg_hdr.msg_flags & MSG_TRUNC)) {
                            handle_udp_datagram(batch_buf.data() + idx * slot_size,
                                                dlen, addrs[idx], flen, wave_now);
                        }
                        msgs[idx].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
                        msgs[idx].msg_hdr.msg_flags = 0;
                    }
                    drain_more = (static_cast<unsigned int>(got) == kBatchSize);
                }
                rx_tx_batch_.flush(udp_fd_);
                rx_tx_batch_.active = false;
#else
                int batch = 0;
                for (; batch < 64; ++batch) {
                    socklen_t from_len = sizeof(from);
                    ssize_t n = ::recvfrom(udp_fd_, buffer.data(), buffer.capacity(), 0,
                                           reinterpret_cast<sockaddr*>(&from), &from_len);
                    if (n <= 0) break;
                    handle_udp_datagram(buffer.data(), static_cast<size_t>(n),
                                        from, from_len, wave_now);
                }
                drain_more = (batch == 64);
#endif
                in_rx_wave_ = false;
                if (wave_now - last_tick >= std::chrono::milliseconds(25)) {
                    const size_t active_flows =
                        stack_->active_tcp_count() + stack_->active_udp_count();
                    if (active_flows > 0) {
                        last_tick = wave_now;
                        stack_->tick();
                    }
                    const PeerSnapshot* snap = refresh_rx_snapshot();
                    if (snap && snap->has_sessions) {
                        const auto zeroize_at = snap->earliest_session_created +
                            std::chrono::seconds(
                                static_cast<uint64_t>(
                                    reject_after_sec_.load(std::memory_order_relaxed)) * 3);
                        if (wave_now >= zeroize_at) {
                            maintain_sessions(wave_now);
                        }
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
                const PeerSnapshot* snap = refresh_rx_snapshot();
                if (snap && snap->has_sessions) {
                    const auto zeroize_at = snap->earliest_session_created +
                        std::chrono::seconds(
                            static_cast<uint64_t>(
                                reject_after_sec_.load(std::memory_order_relaxed)) * 3);
                    if (now >= zeroize_at) {
                        maintain_sessions(now);
                    }
                }
            }
        }
    }

    void handle_udp_datagram(uint8_t* data, size_t len,
                             const sockaddr_storage& from, socklen_t from_len,
                             std::chrono::steady_clock::time_point now) {
        if (len < 4) return;
        uint8_t msg_type = data[0];
        if (msg_type == 1 && len == wg::kInitiationSize) {
            handle_handshake_initiation(data, len, from, from_len, now);
        } else if (msg_type == 4 && len >= wg::kMinTransportSize) {
            handle_transport_data(data, len, from, from_len, now);
        }
    }

    void handle_handshake_initiation(const uint8_t* data, size_t len,
                                     const sockaddr_storage& from, socklen_t from_len,
                                     std::chrono::steady_clock::time_point now) {
        // 1. Validate MAC1 before any X25519 or CookieReply emission (whitepaper §5.4.7).
        uint32_t sender_idx = 0;
        std::array<uint8_t, 16> msg_mac1{};
        if (!wg::verify_initiation_mac1_with_key(server_mac1_key_, data, len,
                                                 &sender_idx, &msg_mac1)) {
            return;
        }

        // 2. Under-load CookieReply (Type 3) / MAC2 verification.
        if (now - cookie_secret_rotated_at_ >= std::chrono::seconds(wg::kCookieLifetimeSec)) {
            (void)RAND_bytes(cookie_secret_.data(), cookie_secret_.size());
            cookie_secret_rotated_at_ = now;
        }
        if (now - hs_window_start_ >= std::chrono::seconds(1)) {
            hs_window_start_ = now;
            hs_window_count_ = 0;
        }
        ++hs_window_count_;
        if (hs_window_count_ > kUnderLoadHandshakesPerSec) {
            auto expected_cookie = cookie_for_sockaddr(cookie_secret_, from);
            if (!wg::verify_mac2(data, len, expected_cookie)) {
                auto cookie_wire = wg::create_cookie_reply_with_key(
                    server_cookie_key_, sender_idx, msg_mac1, expected_cookie);
                if (cookie_wire.has_value() && udp_fd_ >= 0) {
                    (void)::sendto(udp_fd_, cookie_wire->data(), cookie_wire->size(), 0,
                                   reinterpret_cast<const sockaddr*>(&from), from_len);
                }
                return;
            }
        }

        auto parsed = wg::verify_and_extract_peer(server_private_, server_public_, data, len);
        if (!parsed.has_value()) return;

        // Snapshot peer metadata under peers_mutex_, run X25519 DH unlocked, then re-verify.
        std::shared_ptr<PeerEntry> peer;
        std::array<uint8_t, 32> psk{};
        std::optional<std::array<uint8_t, 12>> last_tai64n;
        uint32_t local_idx = 0;
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            auto it = peers_by_pubkey_.find(parsed->initiator_static);
            if (it == peers_by_pubkey_.end() ||
                it->second->revoked.load(std::memory_order_acquire)) {
                return;
            }
            peer = it->second;
            if (peer->has_handshake_time &&
                (now - peer->last_handshake_at) <
                    std::chrono::milliseconds(wg::kMinHandshakeIntervalMs)) {
                return;
            }
            psk = peer->psk;
            last_tai64n = peer->last_tai64n;
            local_idx = allocate_session_index_locked();
        }

        auto accepted = wg::respond_handshake(server_private_, *parsed,
                                              psk, last_tai64n, local_idx);
        OPENSSL_cleanse(psk.data(), psk.size());
        if (!accepted.has_value()) return;

        std::vector<uint8_t> response_wire;
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            if (stopping_.load(std::memory_order_relaxed) ||
                peer->revoked.load(std::memory_order_acquire)) {
                accepted->session.keys.cleanse();
                return;
            }
            auto it = peers_by_pubkey_.find(parsed->initiator_static);
            if (it == peers_by_pubkey_.end() || it->second != peer) {
                accepted->session.keys.cleanse();
                return;
            }
            if (peer->has_handshake_time &&
                (now - peer->last_handshake_at) <
                    std::chrono::milliseconds(wg::kMinHandshakeIntervalMs)) {
                accepted->session.keys.cleanse();
                return;
            }
            if (peer->last_tai64n.has_value() &&
                std::memcmp(accepted->tai64n.data(), peer->last_tai64n->data(), 12) <= 0) {
                accepted->session.keys.cleanse();
                return;
            }
            if (sessions_by_index_.find(local_idx) != sessions_by_index_.end()) {
                accepted->session.keys.cleanse();
                return;
            }

            peer->last_tai64n = accepted->tai64n;
            peer->last_handshake_at = now;
            peer->has_handshake_time = true;

            auto new_sess = std::make_shared<PeerSession>();
            new_sess->local_index = accepted->session.local_index;
            new_sess->peer_index = accepted->session.peer_index;
            new_sess->aead = std::move(accepted->session.keys.aead);
            new_sess->created_at = now;
            accepted->session.keys.cleanse();

            // Retire any stale unconfirmed pending session before installing the new one.
            // Do NOT activate `active_session` until the peer sends its first authenticated
            // Type 4 packet (matching subsequent rekeys and preventing spoofed activation).
            if (peer->pending_session) {
                sessions_by_index_.erase(peer->pending_session->local_index);
            }
            peer->pending_session = new_sess;
            sessions_by_index_[new_sess->local_index] = {peer, new_sess};
            publish_snapshot_locked();
            response_wire = std::move(accepted->response_wire);
        }

        if (!response_wire.empty() && udp_fd_ >= 0) {
            (void)::sendto(udp_fd_, response_wire.data(), response_wire.size(), 0,
                           reinterpret_cast<const sockaddr*>(&from), from_len);
        }
    }

    void handle_transport_data(uint8_t* data, size_t len,
                               const sockaddr_storage& from, socklen_t from_len,
                               std::chrono::steady_clock::time_point now) {
        uint32_t receiver_idx = 0;
        std::memcpy(&receiver_idx, data + 4, 4);
        const uint32_t reject_sec = reject_after_sec_.load(std::memory_order_relaxed);

        const PeerSnapshot* snap = refresh_rx_snapshot();
        if (!snap) return;

        PeerEntry* peer = nullptr;
        PeerSession* sess = nullptr;
        if (rx_mru_val_[0].first && rx_mru_idx_[0] == receiver_idx) {
            peer = rx_mru_val_[0].first;
            sess = rx_mru_val_[0].second;
        } else if (rx_mru_val_[1].first && rx_mru_idx_[1] == receiver_idx) {
            peer = rx_mru_val_[1].first;
            sess = rx_mru_val_[1].second;
        } else if (const auto* found = snap->by_index.find(receiver_idx)) {
            peer = found->first.get();
            sess = found->second.get();
            const size_t slot = rx_mru_next_++ & 1u;
            rx_mru_idx_[slot] = receiver_idx;
            rx_mru_val_[slot] = {peer, sess};
        } else {
            return;
        }

        if (peer->revoked.load(std::memory_order_acquire)) return;
        if (sess->is_expired(now, reject_sec) || !sess->aead) return;

        std::span<const uint8_t> rx_plain_buf;
        if (!wg::open_transport_packet_direct(receiver_idx, *sess->aead, sess->replay,
                                              data, len, rx_plain_buf)) {
            return;
        }

        if (sess->is_pending.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            if (peer->revoked.load(std::memory_order_acquire)) return;
            if (peer->pending_session.get() == sess) {
                auto confirmed = peer->pending_session;
                if (peer->previous_session && peer->previous_session != peer->active_session) {
                    sessions_by_index_.erase(peer->previous_session->local_index);
                }
                if (peer->active_session && peer->active_session != confirmed) {
                    peer->previous_session = std::move(peer->active_session);
                }
                confirmed->is_pending.store(false, std::memory_order_release);
                peer->active_session = std::move(confirmed);
                peer->pending_session.reset();
                publish_snapshot_locked();
            }
        }
        peer->endpoint.update_if_changed(from, from_len);
        if (from.ss_family == AF_INET) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(&from);
            if (!peer->rx_cached_ep_valid || peer->rx_cached_ep.sa.sa_family != AF_INET ||
                peer->rx_cached_ep.v4.sin_port != sin->sin_port ||
                peer->rx_cached_ep.v4.sin_addr.s_addr != sin->sin_addr.s_addr) {
                peer->rx_cached_ep.v4 = *sin;
                peer->rx_cached_ep_len = from_len ? from_len : sizeof(sockaddr_in);
                peer->rx_cached_ep_valid = true;
            }
        } else if (from.ss_family == AF_INET6) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&from);
            if (!peer->rx_cached_ep_valid || peer->rx_cached_ep.sa.sa_family != AF_INET6 ||
                peer->rx_cached_ep.v6.sin6_port != sin6->sin6_port ||
                peer->rx_cached_ep.v6.sin6_scope_id != sin6->sin6_scope_id ||
                std::memcmp(&peer->rx_cached_ep.v6.sin6_addr, &sin6->sin6_addr, 16) != 0) {
                peer->rx_cached_ep.v6 = *sin6;
                peer->rx_cached_ep_len = from_len ? from_len : sizeof(sockaddr_in6);
                peer->rx_cached_ep_valid = true;
            }
        }

        if (rx_plain_buf.empty()) {
            return;  // Keepalive.
        }

        wg::stack::IpAddr src_ip, dst_ip;
        if (!wg::stack::trim_and_extract_ips(rx_plain_buf, src_ip, dst_ip)) {
            return;
        }
        // Always enforce cryptokey routing; an empty allowed_cidrs list fails closed.
        if (peer->has_fast_v4_exact) {
            if (!src_ip.is_v4() ||
                std::memcmp(src_ip.bytes.data(), &peer->fast_v4_exact_bits, 4) != 0) {
                return;
            }
        } else {
            bool matched = false;
            for (const auto& cidr : peer->allowed_cidrs) {
                if (cidr.contains(src_ip)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) return;
        }
        stack_->receive_ip_packet(peer->peer_id, rx_plain_buf.data(), rx_plain_buf.size());
    }

    void send_tunnel_ip_packet(uint64_t peer_id, const std::vector<uint8_t>& ip_pkt) {
        if (stopping_.load(std::memory_order_relaxed) || udp_fd_ < 0) return;

        static thread_local AlignedRawBuf storage;
        if (storage.capacity() < 2048) {
            storage.ensure_capacity(2048);
        }

        const bool on_rx_thread = (current_rx_owner() == this);
        std::shared_ptr<const PeerSnapshot> pinned;
        const PeerSnapshot* snap = nullptr;
        PeerEntry* peer = nullptr;
        PeerSession* sess = nullptr;
        if (on_rx_thread) {
            snap = refresh_rx_snapshot();
            if (!snap) return;
            if (rx_tx_mru_peer_ && rx_tx_mru_pid_ == peer_id) {
                peer = rx_tx_mru_peer_;
                sess = rx_tx_mru_sess_;
            } else {
                const auto* pub = snap->by_peer_id.find(peer_id);
                if (!pub || !pub->entry || !pub->active_session) return;
                peer = pub->entry.get();
                sess = pub->active_session.get();
                rx_tx_mru_pid_ = peer_id;
                rx_tx_mru_peer_ = peer;
                rx_tx_mru_sess_ = sess;
            }
        } else {
            std::lock_guard<std::mutex> slock(snap_lock_);
            pinned = snapshot_;
            snap = pinned.get();
            if (!snap) return;
            const auto* pub = snap->by_peer_id.find(peer_id);
            if (!pub || !pub->entry || !pub->active_session) return;
            peer = pub->entry.get();
            sess = pub->active_session.get();
        }
        const auto now = (on_rx_thread && in_rx_wave_) ? rx_wave_now_
                                                       : std::chrono::steady_clock::now();
        const uint32_t reject_sec = reject_after_sec_.load(std::memory_order_relaxed);
        if (peer->revoked.load(std::memory_order_acquire) ||
            sess->is_expired(now, reject_sec) || !sess->aead) {
            return;
        }

        SockAddr dst_ep;
        const SockAddr* ep_ptr = &dst_ep;
        socklen_t dst_len = 0;
        if (on_rx_thread && peer->rx_cached_ep_valid) {
            ep_ptr = &peer->rx_cached_ep;
            dst_len = peer->rx_cached_ep_len;
        } else {
            if (!peer->endpoint.load(dst_ep, dst_len)) return;
        }

        uint64_t counter = 0;
        if (!sess->next_send_counter(counter)) return;

        const size_t needed = wg::kTransportHeaderSize + ip_pkt.size() + 16 + wg::kTagSize;
#ifdef __linux__
        if (on_rx_thread && rx_tx_batch_.active) {
            rx_tx_batch_.ensure_buf(needed);
            if (rx_tx_batch_.count >= TxBatch::kMaxPackets ||
                rx_tx_batch_.used + needed > rx_tx_batch_.buf.capacity()) {
                rx_tx_batch_.flush(udp_fd_);
            }
            const size_t off = rx_tx_batch_.used;
            auto wire = wg::seal_transport_packet_direct(
                sess->peer_index, counter, *sess->aead,
                ip_pkt.data(), ip_pkt.size(), mtu_,
                rx_tx_batch_.buf.data() + off, rx_tx_batch_.buf.capacity() - off);
            if (!wire.empty()) {
                const size_t idx = rx_tx_batch_.count++;
                rx_tx_batch_.offsets[idx] = off;
                rx_tx_batch_.lens[idx] = wire.size();
                rx_tx_batch_.eps[idx] = *ep_ptr;
                rx_tx_batch_.ep_lens[idx] = dst_len;
                rx_tx_batch_.used += wire.size();
            }
            return;
        }
#endif

        if (storage.capacity() < needed) storage.ensure_capacity(needed);
        auto wire = wg::seal_transport_packet_direct(
            sess->peer_index, counter, *sess->aead,
            ip_pkt.data(), ip_pkt.size(), mtu_,
            storage.data(), storage.capacity());

        if (!wire.empty() && udp_fd_ >= 0) {
            (void)::sendto(udp_fd_, wire.data(), wire.size(), 0,
                           &ep_ptr->sa, dst_len);
        }
    }

    void dispatch_tunnel_flow(uint64_t peer_id, Destination dest,
                              std::shared_ptr<wg::stack::TunnelStream> stream) {
        if (stopping_.load(std::memory_order_relaxed)) {
            stream->abort();
            return;
        }

        std::string email;
        std::shared_ptr<PeerEntry> peer_ref;
        {
            std::lock_guard<std::mutex> slock(snap_lock_);
            if (snapshot_) {
                if (const auto* pub = snapshot_->by_peer_id.find(peer_id)) {
                    peer_ref = pub->entry;
                }
            }
        }
        if (!peer_ref || peer_ref->revoked.load(std::memory_order_acquire)) {
            stream->abort();
            return;
        }
        email = peer_ref->email;

        Outbound* ob = &outbound_;
        Stats* st = &stats_;
        std::string node_tag = tag_;
        bool spawned = worker_reaper_.spawn(
            [this, ob, st, node_tag = std::move(node_tag),
             peer_ref = std::move(peer_ref), email = std::move(email),
             dest = std::move(dest), stream]() mutable {
                if (!peer_ref->revoked.load(std::memory_order_acquire)) {
                    Handoff flow{std::move(node_tag), std::move(email), std::move(dest), stream};
                    ob->dispatch_node(std::move(flow), *st);
                    if (!stream->is_adopted()) {
                        stream->finish_downlink();
                    }
                } else {
                    stream->abort();
                }
                pending_reap_.fetch_add(1, std::memory_order_release);
                wake();
            });
        if (!spawned) {
            stream->abort();
        }
    }
};

WgInbound::WgInbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_unique<Impl>(std::move(tag), outbound, stats)) {}

WgInbound::~WgInbound() = default;

bool WgInbound::listen(const std::string& address, uint16_t port,
                       const std::string& private_key_b64, uint16_t mtu) {
    return impl_->listen(address, port, private_key_b64, mtu);
}

bool WgInbound::add_user(const WgPeerAccount& peer) {
    return impl_->add_user(peer);
}

bool WgInbound::remove_user(const std::string& email) {
    return impl_->remove_user(email);
}

uint16_t WgInbound::bound_port() const {
    return impl_->bound_port_;
}

void WgInbound::set_reject_after_seconds_for_test(uint32_t seconds) {
    impl_->reject_after_sec_.store(std::max<uint32_t>(1u, seconds), std::memory_order_relaxed);
    impl_->wake();
}

}  // namespace kerlico
