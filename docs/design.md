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

Each tunnel has a single receive loop. Linux drains up to four batches of 16 datagrams with `recvmmsg`. Other platforms drain at most 64 datagrams with `recvfrom` per poll. Inbound and landing use the same transport functions.

```mermaid
flowchart LR
    RX["UDP receive slot"] --> CHECK["Check index, key lifetime and replay window"]
    CHECK --> OPEN["Authenticate and decrypt in place"]
    OPEN -->|"success only"| ACCEPT["Advance replay window and confirm session"]
    ACCEPT -->|"nonempty"| TRIM["Trim IP padding and enforce inbound source policy"]
    TRIM --> STACK["User-space IP stack"]
    STACK --> PAD{"Padding needed?"}
    PAD -->|"yes"| COPY["Copy IP packet and append zeros"]
    COPY --> SEAL["Seal into the wire buffer"]
    PAD -->|"no"| SEAL
    SEAL --> TX["Send the initialized prefix"]
```

`EVP_AEAD_CTX_openv_detached` overwrites only the ciphertext region. A successful open lends a read-only span into the datagram. A failed open exposes no plaintext and cannot move the replay window or roaming endpoint. The SDK trims the span to the IPv4 or IPv6 length. The inbound checks the source against the peer's allowed CIDRs before calling the stack. The stack consumes the packet synchronously before the next receive reuses its slot. Inner TCP and UDP flows become ordinary `Handoff` objects. ICMPv4 Echo is answered inline.

`EVP_AEAD_CTX_sealv` reads a full-MTU or already aligned IP packet directly from the stack's buffer. When padding is needed, the sender stages the packet and its zero suffix together and seals in place. Each sending thread keeps its vector at the largest size used. A wire packet is at most 65,504 bytes. Only the returned span reaches `send` or `sendto`, including when a short packet follows a long one. The landing applies reserved bytes to that same span.

## 7. Configuration

Inbound `settings` (`src/module.cpp`):

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `privateKey` | string | required | `secretKey` | base64 |
| `mtu` | number | `1420` | | |

Per-user (peer) fields: `email`, `publicKey`, `presharedKey` (alias `psk`), `allowedIPs` (alias `allowedIps`, list).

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

- Handshake replay is stopped by the TAI64N timestamp monotonicity check plus the per-peer replay window.
- An unknown peer's initiation is dropped without any response (the standard behavior).
- Private keys, preshared keys and peer public keys never appear in logs, the API or error messages.

## 9. Testing

| Test | Covers |
|---|---|
| `wg` | BLAKE2s RFC 7693 vectors, HMAC, KDF, AEAD, key parsing, TAI64N, message roundtrips, in-place authentication and replay rejection, transport padding and exact send lengths |
| `wg_inbound` | inbound ↔ landing: multi-chunk TCP across MTU, domain targets via DNS, UDP datagrams, dial failure → inner TCP RST and ACK, ICMPv4 Echo, roaming and source CIDR checks, unauthorized peer rejection and `remove_user` revocation, IPv6 carrier + inner IPv6 |

## 10. Performance

A local macOS arm64 Release microbenchmark compared the transport routines with `b56095f` using the same SDK (`da1411f`) and BoringSSL. Each iteration sealed and opened one packet with cached contexts and replay checking. Figures are medians of four runs per build in alternating order, with 1,024 warm-up iterations and 180,000 measured iterations per run. MTU was 1,380 bytes.

| Inner bytes | Baseline CPU per iteration | Updated CPU per iteration | Baseline staging bytes per packet | Updated staging bytes per packet |
|---|---:|---:|---:|---:|
| Alternating 1,380 and 40 | 1,092 ns | 1,061 ns | 710 | 20 |
| 1,380 | 1,798 ns | 1,783 ns | 1,380 | 0 |
| 1,228 | 1,575 ns | 1,578 ns | 1,228 | 1,228 |
| 40 | 350 ns | 336 ns | 40 | 40 |

Staging counts only the IP bytes copied before sealing. With alternating sizes, the new path avoids zero-initializing an average of 1,332 bytes per iteration when the vectors grow back to full size. Both builds made zero steady-state C++ allocations in the measured loop. These figures exclude sockets and the IP stack. See [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for the shared measurement method.
