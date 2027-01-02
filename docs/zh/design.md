# WireGuard 设计

[English](../design.md) · [简体中文](design.md)

## 1. 适用范围

[Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md) 通过 `wireguard` 或 `wg` 加载 `kerlico/wireguard`。两个别名均指向通过 UDP 运行的 `Noise_IKpsk2` 模块。入站模块按 `allowedIPs` 检查内层源地址。SDK 的用户态 IPv4/IPv6 协议栈将 TCP 和 UDP 流交给 `kerlico-outbound`，并在本地应答 ICMP Echo。

落地拨号器 `make_wg_landing` 支持 Cloudflare WARP 的 `reserved` 字节。WireGuard 不支持 TCP 承载。对端漫游时更新其端点，不为每个地址单独保留绑定状态。

`make_wg_peer_link` 将同一标准 `Noise_IKpsk2` 协议接入 Kerlico BGP 组网的 `PeerLink`（`links.<name>.protocol: "wireguard"` 或 `"wg"`）。业务报文直接以类型 4 传输数据报穿过隧道，支持 UDP（`transport: "udp"`，默认）或 Linux Fake-TCP（`transport: "faketcp"`，基于 `SOCK_RAW(IPPROTO_TCP)` 实现模拟 `SYN`/`SYN|ACK`/`ACK` 握手、单调递增序号/确认号、cBPF 端口过滤且无外层 TCP 重传）。链路的 `BgpByteChannel` 运行在同一隧道内的 RFC 3927 链路本地 TCP 连接（`169.254.254.1` ↔ `169.254.254.2`，端口 `179`）上，角色由双方静态公钥字节序确定性分配。

## 2. 互操作性

报文格式参考 wireguard-go 的 `device/noise-{protocol,helpers,types}.go`。`tests/wg.cpp` 使用 RFC 7693 测试向量验证 BLAKE2s，并检查 HMAC、KDF、TAI64N 和消息编解码往返。`tests/inbound.cpp` 将本模块的落地端与入站端连接起来，覆盖 ICMPv4 和撤销操作。测试未指定或运行某个 wireguard-go 发行版本。

## 3. 架构

```mermaid
flowchart TB
    CLI["WireGuard 官方客户端"]
    subgraph IN["src/inbound.cpp · WgInbound"]
        NOISE["Noise_IKpsk2 握手<br/>索引表与防重放窗口"]
        TRAN["传输层 ChaCha20-Poly1305<br/>8 字节小端计数器"]
    end
    WG["src/wg.cpp<br/>协议核心与 BLAKE2s（RFC 7693）"]
    STACK["用户态 IP 协议栈<br/>sdk/kerlico/ip_stack<br/>（别名见 src/ip_stack.hpp）"]
    LAND["src/landing.cpp<br/>make_wg_landing"]
    OUT["kerlico-outbound (SDK)"]
    RMT["远端 WireGuard 端点"]
    CLI --> NOISE --> WG
    NOISE --> TRAN
    TRAN --> STACK
    UDP["src/udp_io.cpp<br/>UDP 收包、唤醒与批量收发"]
    SOCKETS["LandingSockets<br/>每个地址族一个 UDP 套接字"]
    EP["src/endpoint.cpp<br/>地址解析和端点快照"]
    TRAN --> UDP
    TRAN --> EP
    LAND --> UDP
    LAND --> SOCKETS
    SOCKETS --> UDP
    LAND --> EP
    LAND --> WG
    STACK -- "逐流交接 Handoff" --> OUT
    STACK -->|"ICMPv4 Echo"| TRAN
    OUT --> LAND --> RMT
```

入站和落地共用协议核心，各自管理 UDP 套接字、会话索引和 IP 协议栈。

| 文件 | 职责 |
|---|---|
| `src/wg.cpp/.hpp` | Noise 握手、KDF、自行实现的 BLAKE2s（RFC 7693）、传输层 AEAD、防重放窗口和 `WgPeerAccount` |
| `src/inbound.cpp` | `WgInbound` 负责 UDP 监听、握手、对端表和内层报文分发 |
| `src/landing.cpp` | `make_wg_landing` 创建客户端 Noise_IKpsk2 拨号器 |
| `src/peer_link.cpp/.hpp` | `WgPeerLink` 实现 WireGuard UDP 与 Fake-TCP `PeerLink`（`dial`/`listen`/`both`）、`PeerLinkTxWave` `sendmmsg` 批量发送及隧道内链路本地 BGP TCP 通道（`169.254.254.{1,2}:179`） |
| `src/faketcp.cpp/.hpp` | 独立实现的 RFC 9293 Fake-TCP 报文封装、IPv4/IPv6 校验和、模拟三次握手状态机以及 Linux `SOCK_RAW(IPPROTO_TCP)` 与 cBPF `SO_ATTACH_FILTER` 传输辅助 |
| `src/udp_io.cpp/.hpp` | `LandingSockets` 在 `session_mutex_` 保护下为每个地址族按需打开一个非阻塞 UDP 套接字。发布新描述符后唤醒 I/O 线程。I/O 与 DNS 线程退出且 IP 栈关闭所有流后，隧道再关闭两个套接字。 |
| `src/udp_io.cpp/.hpp` | 两种角色共用的 `UdpReceiver` 和 Linux 专用的 `TxBatch`。各接收线程独占自己的缓冲区。若无法切换到非阻塞模式，入站和落地端都会关闭套接字。`IoWakeup` 在两次轮询间排空通知，读取线程退出后才释放管道。 |
| `src/endpoint.cpp/.hpp` | 解析 IP 字面量和带作用域的地址、检查候选端点、读写 `EndpointSnapshot`。只有入站读取线程更新 `AtomicEndpoint`，`LandingAtomicEndpoint` 则将并发写入串行化。 |
| `src/ip_stack.hpp` | 将 SDK 的 `kerlico/ip_stack` 映射到 `kerlico::wg::stack` |
| `src/module.cpp` | `kerlico::modules::wireguard()` 解析 JSON，创建入站、落地或组网对等链路实例 |

## 4. 报文格式

每个 UDP 数据报以 1 字节类型和 3 个保留字节开头，保留字节通常为零。索引和计数器采用小端序。下表列出 4 字节前缀之后的字段，方括号内为字节数。

| 类型 | 数据报长度 | 前缀后的字段 |
|---|---|---|
| `1` 握手发起 | `148 B` | `sender_index[4] ephemeral[32] enc_static[48] enc_timestamp[28] mac1[16] mac2[16]` |
| `2` 握手响应 | `92 B` | `sender_index[4] receiver_index[4] ephemeral[32] enc_empty[16] mac1[16] mac2[16]` |
| `3` Cookie 响应 | `64 B` | `receiver_index[4] nonce[24] encrypted_cookie[32]` |
| `4` 传输 | `32 B` 加填充后的载荷 | `receiver_index[4] counter[8] ciphertext tag[16]` |

`KDFn` 在 Noise 的 `mixKey` 和 `mixHash` 流程中使用基于 HMAC-BLAKE2s 的 HKDF。握手字段使用 ChaCha20-Poly1305 加密，每个新密钥搭配全零 nonce。时间戳采用 TAI64N。`mac1` 使用以 `HASH("mac1----" || peer_static_pub)` 为密钥的 BLAKE2s，覆盖两个 MAC 字段之前的字节。

传输阶段的 ChaCha20-Poly1305 nonce 由 4 个零字节和 8 字节计数器组成。非空报文用零填充至 16 字节的整数倍，最多补到 MTU。空报文用于保活。

## 5. 握手与会话生命周期

```mermaid
sequenceDiagram
    participant C as WireGuard 客户端
    participant I as WgInbound
    participant S as 用户态 IP 协议栈
    participant O as Outbound
    participant T as 隧道内目标
    C->>I: 发起 Noise_IKpsk2 握手
    opt 高负载，mac1 有效但 mac2 无效
        I-->>C: Cookie 响应
        C->>I: 携带 mac2 再次发起握手
    end
    I->>I: 识别对端并检查 TAI64N
    I-->>C: 握手响应
    C->>I: 已认证的传输报文
    I->>I: 确认会话并检查内层源地址
    I->>S: 内层 TCP 或 UDP 报文
    S->>O: Handoff(tag, peer, 隧道内目标)
    O->>T: 拨号
    T-->>O: 回复
    O-->>S: 流数据
    S-->>I: 内层报文
    I-->>C: 加密传输报文
    C->>I: 保活报文
```

响应方在握手后创建待确认会话。首个通过认证的传输报文可以是保活报文。

```mermaid
stateDiagram-v2
    [*] --> Initiation
    Initiation --> Pending : 对端已登记，时间戳有效
    Initiation --> Dropped : 未知对端或报文重放
    Dropped --> [*]
    Pending --> Active : 传输报文认证通过
    Active --> Previous : 新会话确认完成
    Active --> Expired : 达到拒收时限
    Previous --> Expired : 达到拒收时限
    Pending --> Expired : 达到拒收时限
    Active --> Revoked : remove_user
    Pending --> Revoked : remove_user
    Previous --> Revoked : remove_user
    Revoked --> [*]
    Expired --> [*]
```

入站端分别保存活跃、待确认和上一代会话。上一代会话在有效期内仍可收包，回包使用活跃会话。`remove_user` 同时撤销三者。

## 6. 数据面

每个隧道由一个栈大小为 `1 MiB` 的 `CompactThread` 负责接收。UDP 套接字缓冲区优先申请 `16 MiB`，失败时依次尝试 `8 MiB`、`4 MiB`、`2 MiB`、`1 MiB` 和 `512 KiB`。`UserSpaceStack` 有活跃流时，`::poll` 等待 `25 ms`，完全空闲时无限等待（`-1`，无周期性唤醒）。有会话但没有流时，入站端按最近的会话清零时刻设置超时，范围为 `[1, 60000] ms`。落地端默认使用 `250 ms` 的定时器间隔，待处理握手也适用。

Linux 每次唤醒用 `recvmmsg(..., MSG_DONTWAIT)` 向 `AlignedRawBuf` 最多读入 `64` 个数据报，并把本批同步回复（及 `WgPeerLink` 的 `PeerLinkTxWave` 突发报文）合并到 `64 KiB` 的 `TxBatch` 中，用 `sendmmsg(32)` 发送。其他平台用 `recvfrom` 向按 MTU 调整大小的 `AlignedRawBuf` 最多读入 `64` 个数据报。若读满就直接处理下一批，再调用 `::poll`。发送时直接用 `sendto` 和紧凑的 28 字节 `SockAddr` 联合体，省去每批 `TxBatch` 的内存页开销。每批只调用一次 `steady_clock::now()`。

```mermaid
flowchart TB
    RX["CompactThread 上的 UdpReceiver<br/>4 MiB 缓冲区，空闲时 poll 超时为 -1"] --> SNAP["PeerSnapshot（FlatHashMap + 2 项 MRU）<br/>接收无锁，发送只持快照锁"]
    SNAP --> OPEN["open_transport_packet_direct<br/>锁外 AEAD + alignas(64) ReplayWindow"]
    OPEN -->|"仅认证成功时"| ROAM["AtomicEndpoint 顺序锁 + rx_cached_ep<br/>仅在地址变化时更新"]
    ROAM -->|"非空报文"| TRIM["按 IP 长度裁剪，/32 直接匹配"]
    TRIM --> STACK["用户态 IP 协议栈<br/>接管原生 fd"]
    STACK -->|"原子计数器 send_counter"| SEAL["seal_transport_packet_direct<br/>超过 128 B 用 2-IOV sealv<br/>≤128 B 用连续缓冲区"]
    SEAL --> TX["Linux 用 sendmmsg(32)，BSD 用 sendto"]
```

修改控制状态、握手状态、提升会话、令会话过期或发布快照时持有 `peers_mutex_`。收到握手请求后，在 X25519 DH 之前使用预计算的 `server_mac1_key_` 验证请求，负载高时还会用到 `server_cookie_key_`。`respond_handshake` 在 `peers_mutex_` 锁外使用栈上的 AEAD 缓冲区。安装待确认会话前，再次检查撤销状态、每个对端 20 ms 的限速间隔和 TAI64N 时间戳的单调性。

稳定运行时，类型 4 报文的收发路径均不获取 `peers_mutex_`。

- `PeerSnapshot` 用 `FlatHashMap` 按接收索引和对端 ID 建表，读者持有快照期间，其中的 `PeerEntry` 和 `PeerSession` 保持有效。接收线程缓存 `rx_snap_`、两个最近使用的接收索引和一个最近使用的发送 `peer_id`。仅当 `snapshot_epoch_` 递增时才刷新快照。
- 每个 `PeerSession` 和落地端 `ActiveSession` 引用不可变的 BoringSSL `TransportAead` 上下文，无需逐包比较 32 字节密钥。`alignas(64) std::atomic<uint64_t> send_counter` 用 CAS 在 `kRejectAfterMessages` 截止，并与 `alignas(64) ReplayWindow` 分开存放。
- `EVP_AEAD_CTX_openv_detached` 只原地覆盖密文区域。认证成功后才推进防重放窗口或更新漫游端点 `AtomicEndpoint`。密钥路由始终检查每个对端的 `allowedIPs`，空列表拒绝所有内层 IP。若只配置一个 IPv4 `/32`，则在调用 `stack_->receive_ip_packet` 前直接比较 4 字节。
- 对于需要填充且大于 `128 B` 的报文，`seal_transport_packet_direct` 使用两个 `CRYPTO_IOVEC` 和 `EVP_AEAD_CTX_sealv`。小报文（`<= 128 B`，如 TCP ACK）用连续缓冲区复制并补零。流交接通过 `CompactWorkerReaper` 创建栈大小为 `1 MiB` 的短期 `CompactThread` 工作线程，接管原生套接字后跳过 `finish_downlink()`。
- `WgLandingTunnel` 在 `handshake_mutex_` 和 `session_mutex_` 锁外解析端点域名，按需打开未连接的 IPv4（`AF_INET`）和 IPv6（`AF_INET6`）外层 UDP 套接字，失败时切换候选地址。在 `REKEY_AFTER_TIME`（`120 s`）时主动为活跃流换钥。超过 `REJECT_AFTER_TIME`（`180 s`）后暂存待发报文，按需触发重新握手。达到 `REKEY_ATTEMPT_TIME`（`90 s`）或拨号超时时清除 `pending_handshake_`。

## 7. 配置

`src/module.cpp` 读取入站 `settings` 和 `users` 下的账户字段。私钥、公钥和预共享密钥均为经 Base64 编码的 32 字节值。

| 字段 | 类型 | 默认值 | 别名 | 说明 |
|---|---|---|---|---|
| `privateKey` | 字符串 | 必填 | `secretKey` | 入站端私钥 |
| `mtu` | 整数 | `1420` | — | `576..65472` 字节 |
| `users[].email` | 字符串 | 必填 | — | 账户标识 |
| `users[].publicKey` | 字符串 | 必填 | — | 对端公钥 |
| `users[].presharedKey` | 字符串 | — | `psk` | 可选的共享密钥 |
| `users[].allowedIPs` | 字符串数组 | `[]` | `allowedIps` | 不同对端的源 CIDR 不得重叠 |

落地端从 SDK 的 `LandingSpec` 读取 `address`、`port` 和 `dns`。下表列出落地端的 `settings`。

| 字段 | 类型 | 默认值 | 别名 | 说明 |
|---|---|---|---|---|
| `privateKey` | 字符串 | 必填 | `secretKey` | 本地私钥 |
| `publicKey` | 字符串 | 必填 | `peerPublicKey` | 远端公钥 |
| `presharedKey` | 字符串 | — | `psk` | 可选的共享密钥 |
| `localAddress` | 字符串 | `"10.66.0.2"` | `localIpv4` | 隧道内 IPv4 地址，去除 CIDR 后缀 |
| `localIpv6` | 字符串 | — | — | 隧道内 IPv6 地址，去除 CIDR 后缀 |
| `mtu` | 整数 | `1420` | — | `576..65472` 字节 |
| `reserved` | 数值数组，长度为 3 | `[0,0,0]` | — | Cloudflare WARP 保留字节 |

组网对等链路（`links.<name>` 中 `protocol` 为 `"wireguard"` 或 `"wg"`）支持 `mode`（`dial`、`listen` 或 `both`）、`mtu`（`1280..9000`，默认 `1360`）以及 `allowFrom` 源 CIDR 白名单（在握手与解密前校验，IPv4 映射的 IPv6 地址会先归一化为 IPv4）。不支持 `via`、`p2p`、`reliability.enabled` 以及显式设置 `streams != 1`。其 `settings` 字段如下。

| 字段 | 类型 | 默认值 | 别名 | 说明 |
|---|---|---|---|---|
| `transport` | 字符串 | `"udp"` | — | 外层传输载体：`"udp"` 或 `"faketcp"`（Linux `SOCK_RAW(IPPROTO_TCP)`，需 `CAP_NET_RAW` 并在主机防火墙丢弃本链路端口内核出站 `RST`） |
| `privateKeyFile` | 字符串 | — | — | `0600` 权限普通文件路径，内含 32 字节 Base64/Hex 私钥（与 `privateKey` 互斥） |
| `privateKey` | 字符串 | — | `secretKey` | 内联 32 字节 Base64/Hex 私钥 |
| `peerPublicKey` | 字符串 | 必填 | `publicKey` | 远端静态 X25519 公钥（不可与本端公钥相同） |
| `pskFile` | 字符串 | — | — | 可选的 `0600` 权限普通文件路径，内含 32 字节 Base64/Hex 预共享密钥 |
| `presharedKey` | 字符串 | — | `psk` | 可选的内联 32 字节 Base64/Hex 预共享密钥 |
| `persistentKeepalive` | 整数 | `25`（`dial`/`both`）、`0`（`listen`） | — | 保活间隔秒数（`0..65535`） |
| `rekeyAfterSec` | 整数 | `120` | — | 主动换钥周期秒数（`5..3600`） |
| `rejectAfterSec` | 整数 | `180` | — | 会话硬过期秒数（`10..7200`，须大于 `rekeyAfterSec`） |
| `reserved` | 数值数组，长度为 3 | `[0,0,0]` | — | 可选 3 字节报文保留字段 |

## 8. 安全注意事项

- 握手发起报文使用单调递增的 TAI64N 时间戳防止重放。`tai64n_now()` 的分辨率为 1 纳秒，同一时钟刻度内的递增最多领先墙上时钟 `2 ms`，避免突发握手导致客户端重启后无法连接。每个传输会话都有可容纳 8,128 个报文的防重放窗口。
- 不同对端的 `allowedIPs` 子网必须两两不相交。`allowedIPs` 为空时，密钥路由拒绝所有内层报文。
- 未知对端无法建立会话。负载高时，监听端可能在确认对端身份前发出 Cookie 质询。日志、API 响应和错误消息均不得包含私钥、预共享密钥或对端公钥。

## 9. 测试

| 测试 | 覆盖范围 |
|---|---|
| `wg` | BLAKE2s RFC 7693 向量、HMAC、KDF、AEAD、密钥解析、TAI64N 纳秒级单调性与实际时间上界、消息编解码往返、原地认证、防重放、传输填充和实际发送长度 |
| `wg_inbound` | 入站与落地互通，包括跨 MTU 的多段 TCP、DNS 域名目标、UDP 数据报、拨号失败时的内层 TCP RST 和 ACK、ICMPv4 Echo、漫游、源 CIDR 检查（`allowedIPs` 为空时拒绝所有报文和拒绝网段重叠）、拒绝未授权对端、`remove_user` 撤销、IPv6 承载、双栈 DNS 故障切换、内层 IPv6、主动换钥和过期后按需重新握手 |
| `wg_rank1` | 按地址族创建与复用套接字、首次发布时唤醒轮询线程、描述符回收、唤醒通知的排空和管道重新打开 |
| `wg_rank1` | 计数器耗尽、并发回复、对端更新、上一代与待确认会话处理、接收期间撤销和同一落地上的并发写入 |
| `wg_peer_link` | 链路配置校验与 `0600` 密钥文件权限检查、`allowFrom` 白名单、`dial` ↔ `listen` 与 `both` ↔ `both` 握手、`PeerLinkTxWave` 批量发送、带内 `BgpByteChannel` 收发与 `reset_session()` 恢复，以及完整 `OverlayRouter` BGP 会话跨越无损 WireGuard 换钥 |
| `wg_faketcp` | Fake-TCP IPv4/IPv6 封装、原地零拷贝校验和、模拟三次握手、并发握手冲突处理、抗伪造 `RST`、单调序号/确认号跟踪以及 `settings.transport` 校验 |

## 10. 性能

本地微基准测试在 macOS arm64 上使用 Release 构建，固定 SDK（`da1411f`）和 BoringSSL，与 `b56095f` 的传输函数进行比较。每次迭代用缓存的上下文加密和解密一个报文，并检查重放。两种构建交替运行，各取四轮中位数。每轮预热 1,024 次，测量 180,000 次，MTU 为 1,380 字节。

| 内层字节数 | 基线每次迭代 CPU 时间 | 优化后每次迭代 CPU 时间 | 基线每包暂存字节数 | 优化后每包暂存字节数 |
|---|---:|---:|---:|---:|
| 1,380 与 40 交替 | 1,092 ns | 1,061 ns | 710 | 20 |
| 1,380 | 1,798 ns | 1,783 ns | 1,380 | 0 |
| 1,228 | 1,575 ns | 1,578 ns | 1,228 | 1,228 |
| 40 | 350 ns | 336 ns | 40 | 40 |

暂存量只统计加密前复制的 IP 数据。报文大小交替时，向量恢复到完整大小的过程中，优化路径平均每次迭代省去 1,332 字节的清零。两种构建在测量循环的稳定阶段均未发生 C++ 内存分配。数据不含套接字和 IP 协议栈开销。共享测量方法见 [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)。
