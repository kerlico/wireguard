# WireGuard design

[English](design.md) · [简体中文](zh/design.md)

## 1. Scope

[Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) loads `kerlico/wireguard` as `wireguard` or `wg`. Both aliases select the same `Noise_IKpsk2` module over UDP. The inbound checks inner source addresses against `allowedIPs`. The SDK’s user-space IPv4/IPv6 stack hands TCP and UDP flows to `kerlico-outbound` and answers ICMP Echo locally.

The landing dialer `make_wg_landing` supports Cloudflare WARP `reserved` bytes. WireGuard has no TCP carrier. Roaming updates a peer’s endpoint without keeping separate sticky state per address.

`make_wg_peer_link` exposes the same standard `Noise_IKpsk2` protocol as a `PeerLink` for Kerlico’s BGP overlay (`links.<name>.protocol: "wireguard"` or `"wg"`). Data packets traverse the tunnel verbatim as Type 4 transport datagrams over UDP (`transport: "udp"`, default) or Linux Fake-TCP (`transport: "faketcp"`, `SOCK_RAW(IPPROTO_TCP)` with synthetic `SYN`/`SYN|ACK`/`ACK` framing, monotonically advancing sequence/ack numbers, cBPF port filtering, and zero outer TCP retransmission). The link’s `BgpByteChannel` runs over an internal RFC 3927 link-local TCP connection (`169.254.254.1` ↔ `169.254.254.2`, port `179`) deterministically assigned by comparing static public keys.

## 2. Interoperability

The wire reference is wireguard-go (`device/noise-{protocol,helpers,types}.go`). `tests/wg.cpp` checks BLAKE2s against RFC 7693 vectors and exercises HMAC, KDF, TAI64N and message round trips. `tests/inbound.cpp` connects this module’s landing to its inbound, including ICMPv4 and revocation. The suite does not pin or run a specific wireguard-go release.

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
    UDP["src/udp_io.cpp<br/>UDP receives, wakeups and batching"]
    SOCKETS["LandingSockets<br/>one UDP socket per address family"]
    EP["src/endpoint.cpp<br/>address parsing and endpoint snapshots"]
    TRAN --> UDP
    TRAN --> EP
    LAND --> UDP
    LAND --> SOCKETS
    SOCKETS --> UDP
    LAND --> EP
    LAND --> WG
    STACK -- "Handoff per inner flow" --> OUT
    STACK -->|"ICMPv4 Echo"| TRAN
    OUT --> LAND --> RMT
```

The inbound and landing share the protocol core. Each maintains its own UDP sockets, session indices and IP stack.

| File | Role |
|---|---|
| `src/wg.cpp/.hpp` | Noise handshake, KDF, local BLAKE2s implementation (RFC 7693), transport AEAD, replay window and `WgPeerAccount` |
| `src/inbound.cpp` | `WgInbound`: UDP listener, handshakes, peer table, inner-packet dispatch |
| `src/landing.cpp` | `make_wg_landing`: the client-side Noise_IKpsk2 dialer |
| `src/peer_link.cpp/.hpp` | `WgPeerLink`: WireGuard UDP and Fake-TCP `PeerLink` (`dial`/`listen`/`both`), `PeerLinkTxWave` `sendmmsg` batching, and in-band link-local BGP TCP channel (`169.254.254.{1,2}:179`) |
| `src/faketcp.cpp/.hpp` | Clean-room RFC 9293 Fake-TCP header framing, IPv4/IPv6 checksum, synthetic 3-way handshake state machine, and Linux `SOCK_RAW(IPPROTO_TCP)` + cBPF `SO_ATTACH_FILTER` transport helpers |
| `src/udp_io.cpp/.hpp` | `LandingSockets` opens one nonblocking UDP socket per address family under `session_mutex_`. Publication wakes the I/O thread. The tunnel closes both sockets after the I/O and DNS workers have joined and the IP stack has closed its flows. |
| `src/udp_io.cpp/.hpp` | `UdpReceiver` for both roles and the Linux-only `TxBatch`. Each receive thread owns its buffers. Both roles close the socket if nonblocking setup fails. `IoWakeup` drains notifications between polls and releases its pipe after the reader joins. |
| `src/endpoint.cpp/.hpp` | Literal and scoped IP parsing, candidate checks, `EndpointSnapshot` reads and publication. Only the inbound reader updates `AtomicEndpoint`. `LandingAtomicEndpoint` serializes concurrent writers. |
| `src/ip_stack.hpp` | alias of the SDK's `kerlico/ip_stack` (`kerlico::wg::stack`) |
| `src/module.cpp` | `kerlico::modules::wireguard()`: JSON → inbound / landing / peer link |

## 4. Wire format

Each UDP datagram starts with a one-byte type and three reserved bytes (normally zero). Indices and counters are little-endian. Brackets give field lengths in bytes after this four-byte prefix.

| Type | Datagram size | Fields after prefix |
|---|---|---|
| `1` Initiation | `148 B` | `sender_index[4] ephemeral[32] enc_static[48] enc_timestamp[28] mac1[16] mac2[16]` |
| `2` Response | `92 B` | `sender_index[4] receiver_index[4] ephemeral[32] enc_empty[16] mac1[16] mac2[16]` |
| `3` Cookie reply | `64 B` | `receiver_index[4] nonce[24] encrypted_cookie[32]` |
| `4` Transport | `32 B` + padded payload | `receiver_index[4] counter[8] ciphertext tag[16]` |

`KDFn` uses HKDF with HMAC-BLAKE2s in the Noise `mixKey` and `mixHash` sequence. The handshake encrypts fields with ChaCha20-Poly1305 and a zero nonce under each fresh key. The timestamp is TAI64N. `mac1` covers the bytes preceding both MACs using keyed BLAKE2s with `HASH("mac1----" || peer_static_pub)`.

The transport ChaCha20-Poly1305 nonce is four zero bytes followed by the 8-byte counter. Nonempty packets are zero-padded toward a multiple of 16 bytes up to the MTU. An empty packet is a keepalive.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as WireGuard client
    participant I as WgInbound
    participant S as User-space IP stack
    participant O as Outbound
    participant T as Inner target
    C->>I: Noise_IKpsk2 initiation
    opt Under load, valid mac1 but invalid mac2
        I-->>C: Cookie reply
        C->>I: Initiation with mac2
    end
    I->>I: Identify peer and check TAI64N
    I-->>C: Handshake response
    C->>I: Authenticated transport packet
    I->>I: Confirm session and check inner source
    I->>S: Inner TCP or UDP packet
    S->>O: Handoff(tag, peer, inner target)
    O->>T: Dial
    T-->>O: Reply
    O-->>S: Flow data
    S-->>I: Inner packet
    I-->>C: Encrypted transport
    C->>I: Keepalive
```

A responder installs a pending session after the handshake. Its first authenticated transport packet can be a keepalive.

```mermaid
stateDiagram-v2
    [*] --> Initiation
    Initiation --> Pending : known peer and fresh timestamp
    Initiation --> Dropped : unknown peer or replay
    Dropped --> [*]
    Pending --> Active : authenticated transport
    Active --> Previous : replacement confirmed
    Active --> Expired : reject deadline
    Previous --> Expired : reject deadline
    Pending --> Expired : reject deadline
    Active --> Revoked : remove_user
    Pending --> Revoked : remove_user
    Previous --> Revoked : remove_user
    Revoked --> [*]
    Expired --> [*]
```

The inbound keeps the active, pending and previous sessions separate. A still-valid previous session can receive packets while replies use the active session. `remove_user` revokes all three.

## 6. Data plane

Each tunnel has a receive loop on a `1 MiB` `CompactThread` stack. UDP socket buffers request `16 MiB`, falling back through `8 MiB`, `4 MiB`, `2 MiB`, `1 MiB` and `512 KiB`. `::poll` waits `25 ms` with active `UserSpaceStack` flows and indefinitely (`-1`, no periodic wakeups) when idle. With sessions but no flows, the inbound waits until the earliest session zeroization deadline, clamped to `[1, 60000] ms`. The landing uses a timer interval of `250 ms` by default, including pending handshakes.

Linux drains up to `64` datagrams per wakeup with `recvmmsg(..., MSG_DONTWAIT)` into an `AlignedRawBuf` and coalesces synchronous RX-wave replies (and `WgPeerLink` `PeerLinkTxWave` bursts) into a `64 KiB` `TxBatch` (`sendmmsg(32)`). Other platforms drain up to `64` datagrams with `recvfrom` into an MTU-sized `AlignedRawBuf`, looping straight into the next wave when full before calling `::poll`, and send directly via `sendto` using a compact 28-byte `SockAddr` union without per-wave `TxBatch` page overhead. `steady_clock::now()` is hoisted once per RX wave.

```mermaid
flowchart TB
    RX["UdpReceiver on CompactThread<br/>4 MiB buffers + dynamic -1 poll"] --> SNAP["PeerSnapshot (FlatHashMap + 2-slot MRU)<br/>lock-free RX / leaf-lock TX"]
    SNAP --> OPEN["open_transport_packet_direct<br/>unlocked AEAD + alignas(64) ReplayWindow"]
    OPEN -->|"success only"| ROAM["AtomicEndpoint seq-lock + rx_cached_ep<br/>update only if changed"]
    ROAM -->|"nonempty"| TRIM["Trim IP length + exact /32 fast path"]
    TRIM --> STACK["User-space IP stack<br/>native fd adoption"]
    STACK -->|"atomic send_counter"| SEAL["seal_transport_packet_direct<br/>2-IOV sealv (over 128 B) / contiguous (≤128 B)"]
    SEAL --> TX["Linux: sendmmsg(32) / BSD: sendto"]
```

Control mutations, handshake state, session promotion, expiry, and snapshot publication hold `peers_mutex_`. Handshake initiations validate precomputed `server_mac1_key_` (and `server_cookie_key_` under load) before running X25519 DH, execute `respond_handshake` outside `peers_mutex_` using stack AEAD buffers, and re-verify revocation, the 20 ms per-peer rate limit, and monotonic TAI64N timestamps before installing the pending session.

Steady-state Type 4 receive and transmit paths do not acquire `peers_mutex_`.

- `PeerSnapshot` (`FlatHashMap` by receiver index and peer ID) keeps referenced `PeerEntry` and `PeerSession` objects alive while readers hold a snapshot; the RX thread caches `rx_snap_` plus a 2-slot receiver-index MRU and a 1-slot TX `peer_id` MRU refreshed only when `snapshot_epoch_` advances.
- Each `PeerSession` and landing `ActiveSession` references immutable BoringSSL `TransportAead` contexts without per-packet 32-byte key comparisons. The `alignas(64) std::atomic<uint64_t> send_counter` uses a CAS cutoff at `kRejectAfterMessages` and is separate from `alignas(64) ReplayWindow`.
- `EVP_AEAD_CTX_openv_detached` overwrites only the ciphertext region in place and advances the replay window or roaming `AtomicEndpoint` only after authentication succeeds. Cryptokey routing always enforces per-peer `allowedIPs` (an empty list matches zero inner IPs and fails closed); exact single-`/32` IPv4 policies use a direct 4-byte comparison before calling `stack_->receive_ip_packet`.
- `seal_transport_packet_direct` uses 2-`CRYPTO_IOVEC` `EVP_AEAD_CTX_sealv` for padded packets larger than `128 B` and a contiguous copy-and-zero fast path for small packets (`<= 128 B`, e.g. TCP ACKs). Flow handoff spawns transient `1 MiB` `CompactThread` workers via `CompactWorkerReaper` and skips `finish_downlink()` after native socket adoption.
- `WgLandingTunnel` resolves endpoint hostnames outside `handshake_mutex_` and `session_mutex_`, opens unconnected IPv4 (`AF_INET`) and IPv6 (`AF_INET6`) outer UDP sockets on demand with candidate failover, proactively rekeys active flows at `REKEY_AFTER_TIME` (`120 s`), stages outbound packets to trigger on-demand re-handshakes after `REJECT_AFTER_TIME` (`180 s`) expiry, and cleanses `pending_handshake_` after `REKEY_ATTEMPT_TIME` (`90 s`) or dial timeout.

## 7. Configuration

`src/module.cpp` reads inbound `settings` and account fields under `users`. Private, public and preshared keys are Base64-encoded 32-byte values.

| Key | Type | Default | Alias | Meaning |
|---|---|---|---|---|
| `privateKey` | string | required | `secretKey` | Inbound private key |
| `mtu` | integer | `1420` | — | `576..65472` bytes |
| `users[].email` | string | required | — | Account ID |
| `users[].publicKey` | string | required | — | Peer public key |
| `users[].presharedKey` | string | — | `psk` | Optional shared key |
| `users[].allowedIPs` | string array | `[]` | `allowedIps` | Disjoint source CIDRs across peers |

The landing takes `address`, `port` and `dns` from the SDK’s `LandingSpec`. Its `settings` are listed below.

| Key | Type | Default | Alias | Meaning |
|---|---|---|---|---|
| `privateKey` | string | required | `secretKey` | Local key |
| `publicKey` | string | required | `peerPublicKey` | Remote peer key |
| `presharedKey` | string | — | `psk` | Optional shared key |
| `localAddress` | string | `"10.66.0.2"` | `localIpv4` | Inner IPv4 address, CIDR suffix removed |
| `localIpv6` | string | — | — | Inner IPv6 address, CIDR suffix removed |
| `mtu` | integer | `1420` | — | `576..65472` bytes |
| `reserved` | number[3] | `[0,0,0]` | — | Cloudflare WARP reserved bytes |

Overlay peer links (`links.<name>` with `protocol: "wireguard"` or `"wg"`) support `mode` (`dial`, `listen`, or `both`), `mtu` (`1280..9000`, default `1360`), and `allowFrom` source CIDR filtering (applied before handshake and decryption; IPv4-mapped IPv6 sources are normalized to IPv4). They reject `via`, `p2p`, `reliability.enabled`, and explicit `streams != 1`. Their `settings` keys are listed below.

| Key | Type | Default | Alias | Meaning |
|---|---|---|---|---|
| `transport` | string | `"udp"` | — | Outer carrier: `"udp"` or `"faketcp"` (Linux `SOCK_RAW(IPPROTO_TCP)`, requires `CAP_NET_RAW` and an outbound kernel `RST` drop rule for the link port) |
| `privateKeyFile` | string | — | — | Path to `0600` regular file with 32-byte Base64/hex private key (mutually exclusive with `privateKey`) |
| `privateKey` | string | — | `secretKey` | Inline 32-byte Base64/hex private key |
| `peerPublicKey` | string | required | `publicKey` | Remote peer static X25519 public key (must differ from local public key) |
| `pskFile` | string | — | — | Optional path to `0600` regular file with 32-byte Base64/hex preshared key |
| `presharedKey` | string | — | `psk` | Optional inline 32-byte Base64/hex preshared key |
| `persistentKeepalive` | integer | `25` (`dial`/`both`), `0` (`listen`) | — | Seconds between keepalives (`0..65535`) |
| `rekeyAfterSec` | integer | `120` | — | Proactive session rekey interval (`5..3600`) |
| `rejectAfterSec` | integer | `180` | — | Hard session expiry (`10..7200`, must exceed `rekeyAfterSec`) |
| `reserved` | number[3] | `[0,0,0]` | — | Optional 3-byte wire header reserved field |

## 8. Security notes

- A monotonic TAI64N timestamp protects handshake initiations. `tai64n_now()` uses 1-nanosecond resolution and bounds sub-tick increments to `2 ms` ahead of wall time to avoid locking out restarted clients after a burst. Each transport session has an 8,128-packet replay window.
- Per-peer `allowedIPs` subnets are validated to be pairwise disjoint across peers, and cryptokey routing fails closed when `allowedIPs` is empty.
- Unknown peers cannot establish a session. Under load the listener may send a cookie challenge before identifying a peer. Private keys, preshared keys and peer public keys must stay out of logs, API responses and errors.

## 9. Testing

| Test | Coverage |
|---|---|
| `wg` | BLAKE2s RFC 7693 vectors, HMAC, KDF, AEAD, key parsing, TAI64N nanosecond monotonicity and wall-clock bound, message roundtrips, in-place authentication and replay rejection, transport padding and exact send lengths |
| `wg_inbound` | inbound ↔ landing: multi-chunk TCP across MTU, domain targets via DNS, UDP datagrams, dial failure → inner TCP RST and ACK, ICMPv4 Echo, roaming and source CIDR checks (empty `allowedIPs` fail-closed and overlapping subnet rejection), unauthorized peer rejection and `remove_user` revocation, IPv6 carrier + dual-stack DNS failover + inner IPv6, proactive rekeying and post-expiry on-demand re-handshake |
| `wg_rank1` | Per-family socket creation and reuse, poll notification on first publication, descriptor cleanup, wakeup draining and reopening |
| `wg_rank1` | Counter exhaustion, concurrent replies, peer updates, previous and pending session handling, revocation during receive and concurrent writers on one landing |
| `wg_peer_link` | Link config validation and `0600` key-file enforcement, `allowFrom` ACL, `dial` ↔ `listen` and `both` ↔ `both` handshakes, `PeerLinkTxWave` packet batching, in-band `BgpByteChannel` round-trip and `reset_session()` recovery, and full `OverlayRouter` BGP establishment surviving hitless WireGuard rekeys |
| `wg_faketcp` | Fake-TCP IPv4/IPv6 framing, zero-copy in-place checksum, synthetic 3-way handshake, glare resolution, blind `RST` immunity, monotonic `seq`/`ack` tracking, and `settings.transport` validation |

## 10. Performance

A local macOS arm64 Release microbenchmark compared the transport routines with `b56095f` using the same SDK (`da1411f`) and BoringSSL. Each iteration sealed and opened one packet with cached contexts and replay checking. Figures are medians of four runs per build in alternating order, with 1,024 warm-up iterations and 180,000 measured iterations per run. MTU was 1,380 bytes.

| Inner bytes | Baseline CPU per iteration | Updated CPU per iteration | Baseline staging bytes per packet | Updated staging bytes per packet |
|---|---:|---:|---:|---:|
| Alternating 1,380 and 40 | 1,092 ns | 1,061 ns | 710 | 20 |
| 1,380 | 1,798 ns | 1,783 ns | 1,380 | 0 |
| 1,228 | 1,575 ns | 1,578 ns | 1,228 | 1,228 |
| 40 | 350 ns | 336 ns | 40 | 40 |

Staging counts only the IP bytes copied before sealing. With alternating sizes, the new path avoids zero-initializing an average of 1,332 bytes per iteration when the vectors grow back to full size. Both builds made zero steady-state C++ allocations in the measured loop. These figures exclude sockets and the IP stack. See [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for the shared measurement method.
