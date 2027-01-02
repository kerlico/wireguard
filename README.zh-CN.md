# kerlico/wireguard

[English](README.md) · [简体中文](README.zh-CN.md)

[Kerlico](https://github.com/kerlico/kerlico) 的 `wg` 和 `wireguard` 都指向同一个模块，支持 UDP 入站、落地拨号和 BGP 组网对等链路（`PeerLink`）。

- `Noise_IKpsk2` 使用模块内实现的 BLAKE2s（RFC 7693）和 TAI64N 握手时间戳，每个传输会话都有独立的防重放窗口。
- 模块与 OpenVPN 共用 SDK 的用户态 IPv4/IPv6 协议栈。协议栈把 TCP 和 UDP 流交给 `kerlico-outbound`，在本地应答 ICMP Echo。每个对端的 `allowedIPs` 限制隧道内的源地址。空列表拒绝所有内层报文。
- 落地拨号支持 Cloudflare WARP 的 `reserved` 字节。
- 组网 `links` 直接以标准类型 4 传输数据报承载 L3 IPv4/IPv6 报文，支持 UDP 或 Linux Fake-TCP（`settings.transport: "faketcp"`，基于 `SOCK_RAW(IPPROTO_TCP)` 构造模拟三次握手且无外层 TCP 重传）及 `dial`、`listen`、`both` 模式，并在同一隧道内通过链路本地 TCP（`169.254.254.{1,2}:179`）承载带内 BGP 通道，常规 WireGuard 换钥不中断 BGP 会话。

## 构建与测试

需要 CMake 3.22 或更高版本和支持 C++20 的编译器。以下命令从仓库根目录运行，假设 Kerlico 主仓位于 `../kerlico`。要自动拉取 SDK，请使用新的构建目录并省略 `-DKERLICO_SDK_DIR`。可用 `-DKERLICO_SDK_REF` 指定分支或标签，默认为 `main`。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-wireguard-server --version
```

## 配置与运行

独立服务器与 `kerlico-server` 使用相同的配置格式。先修改 [examples/config.json](examples/config.json)，再用 `-t` 检查配置，检查通过后启动服务器。替换示例中的 `privateKey` 和 `publicKey` 占位值。在两端设置相同的 `presharedKey`，或删除该字段。密钥用 Base64 编码，分配给不同对端的 `allowedIPs` 网段不能重叠。

```bash
./build/kerlico-wireguard-server -t -c examples/config.json
./build/kerlico-wireguard-server -c examples/config.json
```

## 文档

- [协议设计、报文格式、生命周期与配置](docs/zh/design.md)
- [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)

## 许可证

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
