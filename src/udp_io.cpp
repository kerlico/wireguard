#include "udp_io.hpp"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>

namespace kerlico::wg {

bool set_nonblocking(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

bool IoWakeup::open() noexcept {
    std::lock_guard lock(writer_lock_);
    if (reader_ >= 0) return false;
    int pair[2];
    if (::pipe(pair) != 0) return false;
    if (!set_nonblocking(pair[0]) || !set_nonblocking(pair[1])) {
        ::close(pair[0]);
        ::close(pair[1]);
        return false;
    }
    reader_ = pair[0];
    writer_ = pair[1];
    return true;
}

void IoWakeup::reset() noexcept {
    std::lock_guard lock(writer_lock_);
    if (writer_ >= 0) ::close(writer_);
    if (reader_ >= 0) ::close(reader_);
    writer_ = reader_ = -1;
}

void IoWakeup::signal() noexcept {
    std::lock_guard lock(writer_lock_);
    if (writer_ < 0) return;
    // A full pipe already makes the read end ready.
    const uint8_t byte = 1;
    while (::write(writer_, &byte, 1) < 0 && errno == EINTR) {}
}

void IoWakeup::drain() noexcept {
    uint8_t bytes[64];
    while (::read(reader_, bytes, sizeof(bytes)) > 0) {}
}

bool LandingSockets::ensure(int family, IoWakeup& wakeup) noexcept {
    if (family != AF_INET && family != AF_INET6) return false;
    if (fd(family) >= 0) return true;

    const int socket = ::socket(family, SOCK_DGRAM, 0);
    if (socket < 0) return false;
    set_nosigpipe(socket);
    if (family == AF_INET6) {
        const int one = 1;
        if (::setsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0) {
            ::close(socket);
            return false;
        }
    }
    set_udp_socket_buffers(socket);
    sockaddr_storage local{};
    local.ss_family = family;
    const socklen_t length = family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    if (::bind(socket, reinterpret_cast<const sockaddr*>(&local), length) != 0 ||
        !set_nonblocking(socket)) {
        ::close(socket);
        return false;
    }

    auto& slot = family == AF_INET6 ? ipv6_ : ipv4_;
    slot.store(socket, std::memory_order_release);
    wakeup.signal();
    return true;
}

void LandingSockets::reset() noexcept {
    for (auto* slot : {&ipv4_, &ipv6_}) {
        const int socket = slot->exchange(-1, std::memory_order_acq_rel);
        if (socket >= 0) ::close(socket);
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
    for (int sz : {16 * 1024 * 1024, 8 * 1024 * 1024, 4 * 1024 * 1024,
                   2 * 1024 * 1024, 1024 * 1024, 512 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) == 0) break;
    }
    for (int sz : {16 * 1024 * 1024, 8 * 1024 * 1024, 4 * 1024 * 1024,
                   2 * 1024 * 1024, 1024 * 1024, 512 * 1024}) {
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

UdpReceiver::UdpReceiver(uint16_t mtu) {
#ifdef __linux__
    const size_t slot = std::clamp<size_t>(static_cast<size_t>(mtu) + 256, 2048, 65'536);
    buffer_.ensure_capacity(kBatchSize * slot);
    for (unsigned i = 0; i < kBatchSize; ++i) {
        iovecs_[i].iov_base = buffer_.data() + i * slot;
        iovecs_[i].iov_len = slot;
        auto& header = messages_[i].msg_hdr;
        header.msg_name = &addresses_[i];
        header.msg_namelen = sizeof(sockaddr_storage);
        header.msg_iov = &iovecs_[i];
        header.msg_iovlen = 1;
    }
#else
    buffer_.ensure_capacity(std::clamp<size_t>(static_cast<size_t>(mtu) + 512, 8192, 65'536));
#endif
}

#ifdef __linux__
std::span<uint8_t> TxBatch::prepare(int out_fd, size_t need) {
    if ((fd >= 0 && fd != out_fd) || count >= kMaxPackets || used + need > buf.capacity()) {
        flush();
    }
    const size_t capacity = std::max(kBufCap, need);
    if (buf.capacity() < capacity) buf.ensure_capacity(capacity, used);
    return {buf.data() + used, buf.capacity() - used};
}

void TxBatch::commit(int out_fd, size_t size, const SockAddr& dest, socklen_t len) noexcept {
    fd = out_fd;
    offsets[count] = used;
    lens[count] = size;
    eps[count] = dest;
    ep_lens[count] = len;
    used += size;
    ++count;
}

void TxBatch::flush() noexcept {
    if (count == 0 || fd < 0) {
        count = 0;
        used = 0;
        fd = -1;
        return;
    }
    iovec iovs[kMaxPackets];
    mmsghdr msgs[kMaxPackets];
    for (size_t i = 0; i < count; ++i) {
        iovs[i].iov_base = buf.data() + offsets[i];
        iovs[i].iov_len = lens[i];
        msgs[i] = {};
        msgs[i].msg_hdr.msg_name = &eps[i].sa;
        msgs[i].msg_hdr.msg_namelen = ep_lens[i];
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }
    size_t sent = 0;
    while (sent < count) {
        int rc = ::sendmmsg(fd, msgs + sent,
                            static_cast<unsigned int>(count - sent), MSG_DONTWAIT);
        if (rc > 0) {
            sent += static_cast<size_t>(rc);
            continue;
        }
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 && (errno == EAGAIN || errno == EWOULDBLOCK ||
                       errno == ENOBUFS || errno == EBADF)) {
            break;
        }
        // Skip a single destination-rejected datagram so remaining peers in the batch proceed.
        ++sent;
    }
    count = 0;
    used = 0;
    fd = -1;
}
#endif

}  // namespace kerlico::wg
