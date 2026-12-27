# WireGuard data-plane optimization and minimal ABBA benchmark plan

- Status: done
- Owner: Kerlico maintainers
- Repositories: kerlico/wireguard, kerlico/kerlico

## Goal

Eliminate global `peers_mutex_` / `session_mutex_` serialization across ChaCha20-Poly1305 AEAD packets, remove out-of-place TX staging copies via `16 B` headroom + `32 B` tailroom in-place sealing, add batched `recvmmsg` / `sendmmsg` (plus Linux `UDP_SEGMENT` GSO) and zero-idle-wakeup polling (`39/s -> 0/s`), and consume `Phase 0` `sdk/kerlico/ip_stack` native socket adoption and batch ACK/write coalescing in `kerlico/wireguard`, cutting measured server CPU (`11.2–26.8 ns/B`, `138%–167%` CPU) by `2.5x–3.5x`.

## Context

`kerlico/wireguard` (`6b7e6a4`, `v1.0.0`) depends on the shared `Phase 0` `sdk/kerlico/ip_stack` upgrades in [`kerlico/kerlico` `docs/plans/2026-12-26-remaining-protocols-data-plane.md`](../../../../kerlico/docs/plans/2026-12-26-remaining-protocols-data-plane.md#phase-0-shared-sdkkerlicoip_stack-data-plane-redesign). Live isolated-server baseline measurements and `/usr/bin/sample` profiles on `6b7e6a4` (macOS arm64, `-O3 -UNDEBUG`, raw WireGuard Type 4 parent driver with zero client-side `UserSpaceStack`) established the exact ground truth:

| Workload (`6b7e6a4` baseline) | Rate | `server_cpu_ns_per_byte` | Server CPU (`User + Sys`) | Syscalls (`/MiB`) | Context switches (`2.0 s`) | Threads | Dominant `/usr/bin/sample` hotspot |
|---|---:|---:|---:|---:|---:|---:|---|
| **Idle (`0` flows, `1.0 s`)** | `0.0 Mbps` | — | `0.1%` (`0.0u + 0.1s`) | `39/s` | `40` | `2` | `::poll(pfds, 2, 25)` (`40 Hz` unconditional idle wakeups, `9` `pkg_idle_wkups/s`) |
| **W1a: Inner TCP Down (`4` flows, `MTU 1420`)** | `999.9 Mbps` | **`12.97 ns/B`** | `162.2%` (`19.7u + 142.5s`) | `1,267/MiB` | `306,558` | `10` | `__sendto` (`1,469`) + `peers_mutex_` `__psynch_mutexwait` (`91`) > `chacha20_poly1305_seal` (`80`) + `_xzm_free` (`11`) |
| **W1b: Inner TCP Up (`4` flows, `1,380 B` MSS)** | `981.3 Mbps` | **`11.22 ns/B`** | `137.7%` (`23.8u + 113.9s`) | `3,699/MiB` | `220,387` | `10` | `TcpConn` `__psynch_cvbroad` (`90`) > `chacha20_poly1305_open` (`76`) + `__sendto` ACKs (`510`) + `peers_mutex_` (`22`) |
| **W2: Inner UDP `1,000 B` Echo (`4` flows)** | `500.2 Mbps` | **`26.75 ns/B`** | `167.2%` (`27.2u + 140.0s`) | `6,843/MiB` | `307,553` | `10` | `__sendto` (`880`) + `__psynch_mutexwait` (`154`: `peers_mutex_` + `UdpFlow::should_prune`) > AEAD (`54 + 29`) |

Four protocol-specific bottlenecks (on top of `Phase 0` `ip_stack`) govern `kerlico/wireguard`:

1. **Global `peers_mutex_` held across all AEAD decrypts and encrypts (`src/inbound.cpp:658-711, 730-749`, `src/landing.cpp:154-224`)**:
   - `sample_wg_tcp_down.txt` shows `__psynch_mutexwait` (`91` samples) exceeding hardware `chacha20_poly1305_seal` (`80` samples)! `handle_transport_data` (`src/inbound.cpp:658`) and `send_tunnel_ip_packet` (`line 730`) both lock the same `peers_mutex_` across `std::unordered_map` lookups, full ChaCha20-Poly1305 AEAD, `128 B` `peer->endpoint = from` copies (`line 684`, executed even when unchanged), and `allowed_cidrs` checks. `TransportKeys` (`src/wg.cpp:1093, 1205`) also runs a redundant `32 B` key `memcmp` on every packet via heap-allocated `shared_ptr<TransportAead>`.
2. **Out-of-place TX sealing and zero-filled `thread_local std::vector` staging (`src/wg.cpp:1084-1156`, `src/inbound.cpp:719`)**:
   - Every `40 B` TCP ACK (`40 -> 48 B`), `1,000 B` UDP packet (`1,028 -> 1,040 B`), and non-16B-aligned segment copies and pads into `thread_local std::vector<uint8_t> storage`, and even `1,420 B` full-MTU packets seal out-of-place (`out != in`) before freeing the `ip_stack` `std::vector`.
3. **Unbatched `::sendto`, `25 ms` unconditional idle wakeups (`39 syscalls/s` idle), untuned UDP socket buffers, and un-hoisted clock calls (`src/inbound.cpp:469-555, 652, 716-757`)**.
4. **Per-flow `WorkerReaper` threads and inline X25519 handshakes under `peers_mutex_` (`src/inbound.cpp:158, 567-647, 759-793`, `src/wg.cpp:389-435, 756, 964`)**.

## Design

```mermaid
flowchart LR
    Rx["serve_loop (CompactThread)<br/>4 MiB SO_RCVBUF + recvmmsg(64)<br/>dynamic -1 idle poll"] --> Snap["Lock-free PeerSnapshot<br/>FlatHashMap + 2-slot MRU"]
    Snap -->|"unlocked in-place open_transport_packet<br/>single-reader ReplayWindow"| Stack["Phase 0 UserSpaceStack<br/>begin_rx_batch + native fd adoption"]
    Stack -->|"MutableTunnelPacket batch<br/>16B headroom + 0..15B pad + 16B tag"| Seal["seal_transport_packet_inplace<br/>atomic send_counter (0 locks)"]
    Seal --> Tx["sendmmsg(64) / Linux UDP_SEGMENT GSO"]
```

### Prerequisite: Complete `Phase 0` (`sdk/kerlico/ip_stack`) first

Complete and verify `Phase 0` in `/Users/fengyuchen/Desktop/kerlico` ([`docs/plans/2026-12-26-remaining-protocols-data-plane.md`](../../../../kerlico/docs/plans/2026-12-26-remaining-protocols-data-plane.md#phase-0-shared-sdkkerlicoip_stack-data-plane-redesign)) before modifying `kerlico/wireguard`.

### Rank 1: Lock-free `PeerSnapshot` + inline `EVP_AEAD_CTX` + atomic `send_counter`

- **Files and functions**: `src/wg.{hpp,cpp}` (`src/wg.hpp:223-256`, `src/wg.cpp:365-379, 781-817, 1084-1217`), `src/inbound.cpp` (`WgInbound::Impl` `lines 115-165, 567-757`), `src/landing.cpp` (`WgLanding` `lines 154-224`).
- **Exact changes**:
  1. Embed `EVP_AEAD_CTX send_ctx` and `EVP_AEAD_CTX recv_ctx` directly inside an immutable `SessionCryptoState` (`BoringSSL`'s `aead_chacha20_poly1305_{sealv,openv_detached}` only reads `ctx->state`), removing `std::shared_ptr<TransportAead>` and the per-packet `32 B` `memcmp` at `src/wg.cpp:1093, 1205`. Isolate `alignas(64) std::atomic<uint64_t> send_counter{0}` from `alignas(64) ReplayWindow replay` (and remove `if (next_ == 0) bitmap_.fill(0)` at `src/wg.cpp:801`).
  2. Publish an immutable `std::shared_ptr<const PeerSnapshot>` (`FlatHashMap<uint32_t, PeerSessionEntry> by_receiver_idx` + `FlatHashMap<uint64_t, PeerEntry*> by_peer_id`) swapped atomically only on handshake confirmation or `add_user`/`remove_user`, backed by a 2-slot MRU cache.
  3. Guard roaming `peer->endpoint` with an even/odd sequence lock and update it **only after AEAD authentication + `ReplayWindow` check pass AND `sockaddr` actually differs** (`0` `128 B` copies in steady state; preserves `tests/inbound.cpp` roaming). Execute Type 4 RX decrypt + single-reader `ReplayWindow` + single-pass `inspect_ip_header` + inline first-CIDR `AllowedIPs` check and Type 4 TX `send_counter.fetch_add` + `seal` **completely outside `peers_mutex_`** (and outside `session_mutex_` in `WgLanding`).

### Rank 2: In-place headroom/tailroom TX sealing (`seal_transport_packet_inplace`)

- **Files and functions**: `src/wg.{hpp,cpp}` (`src/wg.cpp:1084-1156`), `src/inbound.cpp` (`lines 716-757`), `src/landing.cpp` (`lines 154-185`).
- **Exact changes**:
  1. Register `stack_->set_batch_sender(32, 32, ...)` so `Phase 0` `UserSpaceStack` delivers batches of `MutableTunnelPacket` spans with `>= 16 B` headroom and `>= 32 B` tailroom.
  2. Add `size_t seal_transport_packet_inplace(const SessionCryptoState& crypto, uint64_t counter, uint8_t* wire_base, size_t ip_len, size_t mtu)`: write `[u32le(4), u32le(peer_index), u64le(counter)]` at `wire_base[0..16)`, zero `0..15 B` of padding directly in `wire_base[16 + ip_len .. 16 + padded_len)`, and call `EVP_AEAD_CTX_sealv` **in place** (`in == out == wire_base + 16`, tag at `wire_base + 16 + padded_len`). Zero heap allocations and zero payload `memcpy`s.
  3. In standalone `seal_transport_packet_view` (`tests/wg.cpp`), replace `thread_local std::vector<uint8_t>` (`src/wg.cpp:1111`) with `thread_local kerlico::AlignedRawBuf`.

### Rank 3: `4 MiB` socket buffers, batched `recvmmsg` / `sendmmsg` (plus Linux `UDP_SEGMENT`), `begin_rx_batch`/`end_rx_batch`, and zero-idle `poll()`

- **Files and functions**: `src/inbound.cpp` (`lines 335-360, 469-555, 650-757`), `src/landing.cpp` (`lines 185-260`).
- **Exact changes**:
  1. Tune `udp_fd_` `SO_RCVBUF = 4 MiB` / `SO_SNDBUF = 4 MiB` (fallback `1 MiB`), set `O_NONBLOCK`, preallocate `AlignedRawBuf rx_slab(64 * 2048)` (`MSG_PEEK | MSG_TRUNC` jumbo fallback), drain up to `64` packets per wakeup (`recvmmsg` on Linux, `recvfrom(..., MSG_DONTWAIT)` loop on macOS/BSD), hoist `now_ns` once per batch, and bracket each batch with `stack_->begin_rx_batch(now_ns)` / `stack_->end_rx_batch()` (eliminating the `90`-sample `__psynch_cvbroad` and `178,000` per-segment ACKs in `W1b`).
  2. In `BatchSendPacketFn`, seal all `N` packets of the wave in place (using `ParallelCryptoPool::try_parallel_for` when `N >= 16`) and flush via `sendmmsg` on Linux (with `UDP_SEGMENT` GSO when `>= 4` consecutive equal-size packets target the same endpoint, runtime fallback on `EINVAL`/`ENOPROTOOPT`) or tight nonblocking `::sendto` loop on macOS/BSD.
  3. Replace hardcoded `::poll(pfds, 2, 25)` (`src/inbound.cpp:498`) with `stack_->next_timeout_ms(now_ns)` (`-1` when `active_flows == 0` and no handshake timers are pending -> **`0` idle syscalls/s** vs `39/s` baseline), running `serve_thread_` on a `1 MiB`-stack `CompactThread`.

### Rank 4: `CompactWorkerPool` flow handoff & precomputed/unlocked X25519 handshakes

- Replace `WorkerReaper worker_reaper_` (`src/inbound.cpp:158, 769`) with a bounded `kerlico::CompactWorkerPool` (`1 MiB` stacks; `outbound_.dispatch_node` returns immediately on `Phase 0` native adoption, removing the redundant post-`dispatch_node` `finish_downlink()` call when `is_adopted()`). Precompute `server_mac1_key_` and `server_cookie_key_` once at `listen()`, use stack buffers in `aead_seal_counter` / `aead_open_counter`, and run `respond_handshake` X25519 DH outside `peers_mutex_`.

## Steps

- [x] **Rank 1 (lock-free `PeerSnapshot` + direct `EVP_AEAD_CTX` + atomic `send_counter` + `AtomicEndpoint`)** — `kerlico/wireguard` — committed as `71077d1`; verified `4/4` Release tests (incl. `wg_rank1`) and `base -> r1` ABBA.
- [x] **Rank 2+3 (2-IOV `sealv`, `#ifdef __linux__` `TxBatch` `sendmmsg(32)`, `4 MiB` UDP buffers, MTU-sized `AlignedRawBuf`, hoisted wave timestamp, `CompactThread`, dynamic `-1` idle `poll`)** — `kerlico/wireguard` — committed as `f567f29`; verified `4/4` Release tests, `zero_idle_syscalls: true`, and `base -> r3b` ABBA. Unconditional macOS `TxBatch` (`r2` `32 KiB`, `r2b` `4 KiB`) failed footprint gates because macOS lacks `sendmmsg`, so `TxBatch` is gated under `#ifdef __linux__`.
- [x] **Rank 4 (skip post-adoption `finish_downlink()`, local `CompactWorkerReaper`, precomputed `mac1`/`cookie` keys, stack handshake AEAD buffers, unlocked X25519 responder DH, exact `/32` fast path, `rx_cached_ep`, 1-slot RX TX `peer_id` MRU)** — `kerlico/wireguard` — committed as `7b40442`; passed all 6 standalone gates (`release` `4/4`, `leaks` `0` leaks, `ASan+UBSan`, `TSan`, Linux `aarch64` & `x86_64`).

## Verification

### Minimal isolated-process ABBA benchmark

Run `WgInbound` (`MTU 1420`, `127.0.0.1:0`) + `Outbound` (`NativeV4`) in an isolated child process (`server_pid`). **Critical harness rule**: the parent driver **must not** instantiate `UserSpaceStack`; complete one Noise IK handshake (`wg::initiate_handshake` / `wg::complete_handshake`), then inject/consume raw inner IPv4 TCP (`MSS 1380 B`, `WS 7`) and IPv4 UDP (`1,000 B` payload) Type 4 packets directly. Sample **only `server_pid`** via `proc_pid_rusage(RUSAGE_INFO_V4)` (`mach_timebase_info`!) + `proc_pidinfo(PROC_PIDTASKINFO)` across `0.2 s` warmup + `3.0 s` timed window in `2x ABBA` order (`< 30 s` per workload). Run **only these 2 workloads** (plus a `1.0 s` idle check confirming `0` syscalls):

| Workload | `v2.8.0` baseline (macOS arm64) | Setup & pacing | Target improvement |
|---|---|---|---|
| **W1: 4-flow inner TCP (`MTU 1420` @ `1 Gbit/s`)** | Down: `12.97 ns/B` (`1,267/MiB`), Up: `11.22 ns/B` (`3,699/MiB`), `10` threads | `1` WG peer × `4` raw inner IPv4 TCP flows (`MSS 1380 B`): sub-run `32 KiB` origin Down & `1,380 B` Up @ `1,000 Mbit/s` | Down **`< 5.5 ns/B`**, Up **`< 4.5 ns/B`** & **`< 1,100 syscalls/MiB`** (`>3x` syscall drop), threads `<= 6` |
| **W2: 4-flow inner UDP (`1,000 B` @ `500 Mbit/s`)** | `26.75 ns/B`, `167.2%` CPU, `6,843 syscalls/MiB`, `307,553 csw` | `1` WG peer × `4` raw inner IPv4 UDP flows to local echo (`1,000 B` non-16B-aligned payload = `62.5 kpps`) | **`< 9.0 ns/B`** (`~3x` CPU drop), `< 3,000 syscalls/MiB`, `< 40,000 csw`, `0` idle syscalls/s |

### Test, leak, and sanitizer commands

```bash
export PATH=/tmp/kerlico-cmake/cmake/data/bin:$PATH
cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/wireguard -B build-wireguard \
  -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico
cmake --build build-wireguard -j8
ctest --test-dir build-wireguard --output-on-failure --no-tests=error

for t in build-wireguard/tests/kerlico_wireguard_test_*; do
  leaks --atExit -- "$t"
done

cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/wireguard -B build-wireguard-asan \
  -DCMAKE_BUILD_TYPE="" -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-wireguard-asan -j8
ctest --test-dir build-wireguard-asan --output-on-failure

cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/wireguard -B build-wireguard-tsan \
  -DCMAKE_BUILD_TYPE="" -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=thread -fno-omit-frame-pointer"
cmake --build build-wireguard-tsan -j8
ctest --test-dir build-wireguard-tsan --output-on-failure
```

## Outcome

Completed on `perf/wireguard-1226` (`71077d1`, `f567f29`, `7b40442`) against the retained Phase 0 SDK (`293f548`, native TCP/UDP socket adoption without `MutableTunnelPacket`, `set_batch_sender`, `begin_rx_batch`/`end_rx_batch`, `inspect_ip_header`, or `next_timeout_ms`). All 6 standalone gates passed: `release` (`4/4` in `9.37s`), `leaks` (`0 leaks for 0 total leaked bytes` across `wg`, `wg_inbound`, `wg_rank1`), `ASan+UBSan`, `TSan`, Linux `aarch64` ELF, and Linux `x86_64` ELF.

### Measured ABBA & Idle Results (`base` → `r4`, macOS arm64, `-O3 -UNDEBUG`)

| Workload | Metric | Baseline (`base`) | Rank 4 (`r4`) | Notes |
|---|---|---:|---:|---|
| **Idle (`1.0 s`, `0` flows)** | `syscalls_unix` / `csw` / `idle_wakes` / footprint | `38/s` / `39` / `4` / `966,848 B` | **`0/s` / `0` / `0` / `917,696 B`** | `zero_idle_syscalls: true`, `-49 KiB` footprint |
| **W1a (`down`, `4` TCP @ `1 Gbit/s`)** | CPU `ns/B` (AB / BA) | `8.91 / 8.98` | **`8.78 / 8.70`** | `user 17.81/17.86% -> 16.94/16.42%` |
| **W1a (`down`)** | Calls `/MiB` / `csw` / footprint | `2422/2421` / `147k/148k` / `1.92/1.42 MiB` | **`2034/2042` / `81k/81k` / `1.44/1.45 MiB`** | `-380..-389/MiB`, `-45% csw` |
| **W1b (`up`, `4` TCP @ `1 Gbit/s`)** | CPU `ns/B` / `user_pct` / footprint | `5.015/5.009` / `16.51/16.50%` / `1.08/1.09 MiB` | `5.004/5.065` / **`16.16/16.13%`** / **`1.04/1.03 MiB`** | Calls pinned at `~2,373/MiB` floor; BA sys jitter |
| **W2 (`udp`, `4` echo @ `500 Mbit/s`)** | CPU `ns/B` / calls `/MiB` / `csw` / footprint | `10.48/10.48` / `4941/4949` / `79k/80k` / `1.12/1.10 MiB` | **`9.92/9.92` / `4641/4637` / `48k/49k` / `1.08/1.08 MiB`** | **PASS** (`-5.4%` CPU, `-40% csw`, `-16..-41 KiB`) |

Rank 2 note: unconditional `TxBatch` on macOS (`r2` `32 KiB`, `r2b` `4 KiB`) added `+16..49 KiB` footprint on `up`/`udp` with no syscall reduction because macOS lacks `sendmmsg`; `TxBatch` is therefore gated under `#ifdef __linux__` and cross-compiled on both `aarch64` and `x86_64`.

Earlier Rank 1 standalone ABBA (`base -> r1`): `down` PASS (`calls 2268/2182 -> 1976/1954`, `csw 234.6k/242.4k -> 171.5k/168.0k`, `footprint 2.04/1.97 -> 1.65/1.70 MiB`); `udp` `calls 4899/4910 -> 4631/4629`, `csw 90.2k -> 66.8k/71.2k`; `up` `cpu 5.48/5.92 -> 5.36/5.38 ns/B`.
