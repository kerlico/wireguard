#pragma once

#include "endpoint.hpp"
#include "kerlico/core/fast_containers.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <mutex>
#include <span>
#ifdef __linux__
#include <sys/uio.h>
#endif

namespace kerlico::wg {

// All socket helpers borrow descriptors owned by the tunnel.
[[nodiscard]] bool set_nonblocking(int fd);
void set_nosigpipe(int fd);
void set_udp_socket_buffers(int fd);
void clear_udp_socket_error(int fd);

// Unlike a permanent stop event, these notifications are drained after
// each poll. The tunnel opens before launching its sole reader and resets
// after joining it. Producers may signal while the writer is being retired.
class IoWakeup {
public:
    IoWakeup() = default;
    ~IoWakeup() { reset(); }
    IoWakeup(const IoWakeup&) = delete;
    IoWakeup& operator=(const IoWakeup&) = delete;

    bool open() noexcept;
    int fd() const noexcept { return reader_; }
    void signal() noexcept;
    void drain() noexcept;
    void reset() noexcept;

private:
    std::mutex writer_lock_;
    int reader_{-1};
    int writer_{-1};
};

// The landing serializes creation under the session mutex. Readers borrow
// each published descriptor until stop() joins the I/O and DNS workers and
// closes the stack. A new family wakes the poller to rebuild its fd list.
class LandingSockets {
public:
    LandingSockets() = default;
    ~LandingSockets() { reset(); }
    LandingSockets(const LandingSockets&) = delete;
    LandingSockets& operator=(const LandingSockets&) = delete;

    bool ensure(int family, IoWakeup& wakeup) noexcept;
    int fd(int family) const noexcept {
        if (family == AF_INET) return ipv4_.load(std::memory_order_acquire);
        if (family == AF_INET6) return ipv6_.load(std::memory_order_acquire);
        return -1;
    }
    void reset() noexcept;

private:
    std::atomic<int> ipv4_{-1};
    std::atomic<int> ipv6_{-1};
};

// One receiver per I/O thread. The callback may modify packet bytes in place
// but must finish with both the address and packet before returning. Linux
// message vectors point into this object, so it must stay at a fixed address.
class UdpReceiver {
public:
    explicit UdpReceiver(uint16_t mtu);
    UdpReceiver(const UdpReceiver&) = delete;
    UdpReceiver& operator=(const UdpReceiver&) = delete;

    // A full batch asks the caller to drain again without polling first.
    template<class Consume>
    bool drain(int fd, Consume&& consume) {
        if (fd < 0) return false;
#ifdef __linux__
        int got = 0;
        do {
            got = ::recvmmsg(fd, messages_.data(), kBatchSize, MSG_DONTWAIT, nullptr);
        } while (got < 0 && errno == EINTR);
        if (got <= 0) return false;
        for (int i = 0; i < got; ++i) {
            auto& msg = messages_[i];
            if (msg.msg_len > 0 && !(msg.msg_hdr.msg_flags & MSG_TRUNC)) {
                consume(static_cast<uint8_t*>(iovecs_[i].iov_base), msg.msg_len,
                        addresses_[i], msg.msg_hdr.msg_namelen);
            }
            msg.msg_hdr.msg_namelen = sizeof(sockaddr_storage);
            msg.msg_hdr.msg_flags = 0;
        }
        return static_cast<unsigned>(got) == kBatchSize;
#else
        for (unsigned i = 0; i < kBatchSize; ++i) {
            sockaddr_storage from{};
            socklen_t len = sizeof(from);
            ssize_t n = 0;
            do {
                n = ::recvfrom(fd, buffer_.data(), buffer_.capacity(), MSG_DONTWAIT,
                               reinterpret_cast<sockaddr*>(&from), &len);
            } while (n < 0 && errno == EINTR);
            if (n < 0) return false;
            if (n > 0) {
                consume(buffer_.data(), static_cast<size_t>(n), from, len);
            }
        }
        return true;
#endif
    }

private:
    static constexpr unsigned kBatchSize = 64;
    AlignedRawBuf buffer_;
#ifdef __linux__
    std::array<iovec, kBatchSize> iovecs_{};
    std::array<mmsghdr, kBatchSize> messages_{};
    std::array<sockaddr_storage, kBatchSize> addresses_{};
#endif
};

#ifdef __linux__
// Only synchronous replies on the receiver thread may borrow this buffer.
// Every batch targets one socket. Changing address families forces a flush.
class TxBatch {
public:
    bool active{false};

    // Commit only a successful seal, before the next prepare or flush.
    std::span<uint8_t> prepare(int out_fd, size_t need);
    void commit(int out_fd, size_t size, const SockAddr& dest, socklen_t len) noexcept;
    void flush() noexcept;

private:
    static constexpr size_t kMaxPackets = 64;
    static constexpr size_t kBufCap = 131072;
    int fd{-1};
    size_t count{0};
    size_t used{0};
    AlignedRawBuf buf;
    size_t offsets[kMaxPackets]{};
    size_t lens[kMaxPackets]{};
    SockAddr eps[kMaxPackets]{};
    socklen_t ep_lens[kMaxPackets]{};
};
#endif

}  // namespace kerlico::wg
