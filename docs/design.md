# WireGuard Design

- Repository: `kerlico/wireguard` (module `wireguard`, config aliases `wg`, `wireguard`)
- Role: server inbound and landing dialer
- Interoperability: RFC 7764 (WireGuard protocol), wireguard-go, and any official WireGuard client
- Upstream design: [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## 1. Scope

**Supported inbound**: WireGuard Noise_IKpsk2 over a UDP socket, with the built-in user-space IPv4/IPv6 TCP/UDP stack terminating inner traffic and relaying through `kerlico-outbound`. Peers are managed with `allowedIPs`; ICMPv4 Echo is answered directly.
**Supported landing**: `make_wg_landing`, including the Cloudflare WARP `reserved` bytes.
**Not supported**: TCP-carrier WireGuard (TCP-over-TCP), and roaming peers with sticky per-endpoint states beyond the standard index tables.

## 2. Interoperability

The references are RFC 7764 and wireguard-go (`device/noise-{protocol,helpers,types}.go`). `tests/wg.cpp` checks BLAKE2s against the RFC 7693 vectors, HMAC, the KDF chain, TAI64N and message roundtrips; `tests/inbound.cpp` runs the full inbound ↔ landing path including ICMPv4 and revocation.

## 3. Architecture

```mermaid
flowchart TB
    CLI["official WireGuard client"]
    subgraph IN["src/inbound.cpp · WgInbound"]
        NOISE["Noise_IKpsk2 handshake<br/>index tables, replay window"]
        TRAN["transport: ChaCha20-Poly1305<br/>8-byte LE counter"]
    end
    WG["src/wg.cpp<br/>protocol core + BLAKE2s (RFC 7693)"]
    STACK["user-space IP stack<br/>sdk/kerlico/ip_stack<br/>(aliased by src/ip_stack.hpp)"]
    LAND["src/landing.cpp<br/>make_wg_landing"]
    OUT["kerlico-outbound (SDK)"]
    RMT["remote WireGuard endpoint"]
    CLI --> NOISE --> WG
    NOISE --> TRAN
    TRAN --> STACK
    STACK -- "Handoff per inner flow" --> OUT
    STACK -->|"ICMPv4 Echo"| TRAN
    OUT --> LAND --> RMT
```

| File | Role |
|---|---|
| `src/wg.cpp/.hpp` | Noise core: handshake messages, KDF chain, BLAKE2s (in-house, RFC 7693 — BoringSSL has none), transport AEAD, index tables, replay window, `WgPeerAccount` |
| `src/inbound.cpp` | `WgInbound`: UDP listener, handshakes, peer table, inner-packet dispatch |
| `src/landing.cpp` | `make_wg_landing`: the client-side Noise_IKpsk2 dialer |
| `src/ip_stack.hpp` | alias of the SDK's `kerlico/ip_stack` (`kerlico::wg::stack`) |
| `src/module.cpp` | `kerlico::modules::wireguard()`: JSON → inbound / landing |

## 4. Wire format

Handshake initiation: `type(1)=1 | sender_index(4) | ephemeral(32) | enc_static(48) | enc_timestamp(28) | mac1(16) | mac2(16)`; response: `type(1)=2 | sender_index(4) | receiver_index(4) | ephemeral(32) | enc_empty(16) | mac1(16) | mac2(16)`. `KDFn` is HKDF over HMAC-BLAKE2s with the standard mixKey / mixHash chain; timestamps are TAI64N; the handshake AEAD is ChaCha20-Poly1305 with a zero nonce; `mac1` is keyed-BLAKE2s over the chaining key. Transport data: `type(1)=4 | receiver_index(4) | counter(8)`, encrypted with ChaCha20-Poly1305 whose 8-byte little-endian counter extends into the 12-byte nonce.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as WireGuard client (peer)
    participant I as WgInbound
    participant S as user-space IP stack
    participant O as Outbound
    participant T as inner target
    C->>I: initiation (Noise_IKpsk2 msg 1)
    I->>I: decrypt static, check timestamp, find peer, check replay window
    I-->>C: response (msg 2)
    C->>I: transport data (inner IP packets)
    I->>S: terminate TCP / UDP flows
    S->>O: Handoff(tag, peer, inner target)
    O->>T: dial
    T-->>C: replies re-encrypted to the peer
    C->>I: keepalives
```

```mermaid
stateDiagram-v2
    [*] --> Initiation
    Initiation --> Responded : peer known, timestamp fresh
    Initiation --> Dropped : unknown peer / replay
    Responded --> Transport : first data packet
    Transport --> Transport : 2-minute REKEY_AFTER_TIME window
    Transport --> Initiation : rekey / expiry
    Transport --> Revoked : remove_user
    Revoked --> [*]
```

## 6. Data plane

Each tunnel runs a single `1 MiB`-stack `CompactThread` receive loop with `4 MiB` UDP socket buffers (falling back through `2 MiB`, `1 MiB`, `512 KiB`) and dynamic `::poll` timeouts: `25 ms` while `UserSpaceStack` has active flows, the exact remaining deadline until earliest session zeroization (clamped to `[1, 60000] ms`, or `250 ms` on landing) while sessions exist, and `-1` (zero idle syscalls/s) when completely idle.

Linux drains up to `64` datagrams per wakeup with `recvmmsg(..., MSG_DONTWAIT)` into an `AlignedRawBuf` and coalesces synchronous RX-wave replies into a `TxBatch` (`sendmmsg(32)`). Other platforms drain up to `64` datagrams with `recvfrom` into an MTU-sized `AlignedRawBuf`, looping straight into the next wave when full before calling `::poll`, and send directly via `sendto` using a compact 28-byte `SockAddr` union without per-wave `TxBatch` page overhead. `steady_clock::now()` is hoisted once per RX wave.

```mermaid
flowchart LR
    RX["CompactThread RX loop<br/>4 MiB buffers + dynamic -1 poll"] --> SNAP["PeerSnapshot (FlatHashMap + 2-slot MRU)<br/>lock-free RX / leaf-lock TX"]
    SNAP --> OPEN["open_transport_packet_direct<br/>unlocked AEAD + alignas(64) ReplayWindow"]
    OPEN -->|"success only"| ROAM["AtomicEndpoint seq-lock + rx_cached_ep<br/>update only if changed"]
    ROAM -->|"nonempty"| TRIM["Trim IP length + exact /32 fast path"]
    TRIM --> STACK["User-space IP stack<br/>native fd adoption"]
    STACK -->|"atomic send_counter"| SEAL["seal_transport_packet_direct<br/>2-IOV sealv (>128 B) / contiguous (<=128 B)"]
    SEAL --> TX["Linux: sendmmsg(32) / BSD: sendto"]
```

Control mutations, handshake state, session promotion, expiry, and snapshot publication hold `peers_mutex_`. Handshake initiations validate precomputed `server_mac1_key_` (and `server_cookie_key_` under load) before running X25519 DH, execute `respond_handshake` outside `peers_mutex_` using stack AEAD buffers, and re-verify revocation, the 20 ms per-peer rate limit, and monotonic TAI64N timestamps before installing the pending session.

Steady-state Type 4 RX and TX never acquire `peers_mutex_`:

- `PeerSnapshot` (`FlatHashMap` by receiver index and peer ID) keeps referenced `PeerEntry` and `PeerSession` objects alive while readers hold a snapshot; the RX thread caches `rx_snap_` plus a 2-slot receiver-index MRU and a 1-slot TX `peer_id` MRU refreshed only when `snapshot_epoch_` advances.
- Each `PeerSession` (and landing `ActiveSession`) embeds immutable BoringSSL `TransportAead` contexts without per-packet 32-byte key comparisons and separates `alignas(64) std::atomic<uint64_t> send_counter` (CAS cutoff at `kRejectAfterMessages`) from `alignas(64) ReplayWindow`.
- `EVP_AEAD_CTX_openv_detached` overwrites only the ciphertext region in place and advances the replay window or roaming `AtomicEndpoint` only after authentication succeeds. Cryptokey routing always enforces per-peer `allowedIPs` (an empty list matches zero inner IPs and fails closed); exact single-`/32` IPv4 policies use a direct 4-byte comparison before calling `stack_->receive_ip_packet`.
- `seal_transport_packet_direct` uses 2-`CRYPTO_IOVEC` `EVP_AEAD_CTX_sealv` for padded packets larger than `128 B` and a contiguous copy-and-zero fast path for small packets (`<= 128 B`, e.g. TCP ACKs). Flow handoff spawns transient `1 MiB` `CompactThread` workers via `CompactWorkerReaper` and skips `finish_downlink()` after native socket adoption.
- `WgLandingTunnel` resolves endpoint hostnames outside `handshake_mutex_` and `session_mutex_`, opens unconnected IPv4 (`AF_INET`) and IPv6 (`AF_INET6`) outer UDP sockets on demand with candidate failover, proactively rekeys active flows at `REKEY_AFTER_TIME` (`120 s`), stages outbound packets to trigger on-demand re-handshakes after `REJECT_AFTER_TIME` (`180 s`) expiry, and cleanses `pending_handshake_` after `REKEY_ATTEMPT_TIME` (`90 s`) or dial timeout.

## 7. Configuration

Inbound `settings` (`src/module.cpp`):

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `privateKey` | string | required | `secretKey` | base64 |
| `mtu` | number | `1420` | | |

Per-user (peer) fields: `email`, `publicKey`, `presharedKey` (alias `psk`), `allowedIPs` (alias `allowedIps`, list of disjoint CIDRs across peers; an empty list denies all inner IP packets).

Landing `settings`:

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `privateKey` | string | required | `secretKey` | our local key |
| `publicKey` | string | required | `peerPublicKey` | the remote peer's key |
| `presharedKey` | string | — | `psk` | |
| `localAddress` | string | — | `localIpv4` | inside the tunnel, CIDR stripped |
| `localIpv6` | string | — | | |
| `mtu` | number | `1420` | | |
| `reserved` | number[3] | `[0,0,0]` | | Cloudflare WARP reserved bytes |

## 8. Security notes

- Handshake replay is stopped by the TAI64N timestamp monotonicity check plus the per-peer replay window. `tai64n_now()` uses 1-nanosecond resolution and bounds sub-tick monotonic increments to at most `2 ms` ahead of wall-clock time so tight handshake bursts cannot push timestamps into the future and lock out a restarted client.
- Per-peer `allowedIPs` subnets are validated to be pairwise disjoint across peers, and cryptokey routing fails closed when `allowedIPs` is empty.
- An unknown peer's initiation is dropped without any response (the standard behavior).
- Private keys, preshared keys and peer public keys never appear in logs, the API or error messages.

## 9. Testing

| Test | Covers |
|---|---|
| `wg` | BLAKE2s RFC 7693 vectors, HMAC, KDF, AEAD, key parsing, TAI64N nanosecond monotonicity and wall-clock bound, message roundtrips, in-place authentication and replay rejection, transport padding and exact send lengths |
| `wg_inbound` | inbound ↔ landing: multi-chunk TCP across MTU, domain targets via DNS, UDP datagrams, dial failure → inner TCP RST and ACK, ICMPv4 Echo, roaming and source CIDR checks (empty `allowedIPs` fail-closed and overlapping subnet rejection), unauthorized peer rejection and `remove_user` revocation, IPv6 carrier + dual-stack DNS failover + inner IPv6, proactive rekeying and post-expiry on-demand re-handshake |

## 10. Performance

A local macOS arm64 Release microbenchmark compared the transport routines with `b56095f` using the same SDK (`da1411f`) and BoringSSL. Each iteration sealed and opened one packet with cached contexts and replay checking. Figures are medians of four runs per build in alternating order, with 1,024 warm-up iterations and 180,000 measured iterations per run. MTU was 1,380 bytes.

| Inner bytes | Baseline CPU per iteration | Updated CPU per iteration | Baseline staging bytes per packet | Updated staging bytes per packet |
|---|---:|---:|---:|---:|
| Alternating 1,380 and 40 | 1,092 ns | 1,061 ns | 710 | 20 |
| 1,380 | 1,798 ns | 1,783 ns | 1,380 | 0 |
| 1,228 | 1,575 ns | 1,578 ns | 1,228 | 1,228 |
| 40 | 350 ns | 336 ns | 40 | 40 |

Staging counts only the IP bytes copied before sealing. With alternating sizes, the new path avoids zero-initializing an average of 1,332 bytes per iteration when the vectors grow back to full size. Both builds made zero steady-state C++ allocations in the measured loop. These figures exclude sockets and the IP stack. See [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for the shared measurement method.
