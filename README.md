# kerlico/wireguard

[English](README.md) · [简体中文](README.zh-CN.md)

The `wg` and `wireguard` aliases select the same [Kerlico](https://github.com/kerlico/kerlico) UDP inbound, landing dialer and BGP overlay peer link.

- `Noise_IKpsk2` uses the module’s BLAKE2s implementation (RFC 7693), TAI64N handshake timestamps and a replay window per transport session.
- The SDK’s user-space IPv4/IPv6 stack, shared with OpenVPN, hands TCP and UDP flows to `kerlico-outbound` and answers ICMP Echo locally. Each peer’s `allowedIPs` controls inner source addresses. An empty list denies all inner packets.
- The landing supports Cloudflare WARP `reserved` bytes.
- Overlay `links` carry L3 IPv4/IPv6 packets directly as standard Type 4 transport datagrams over UDP or Linux Fake-TCP (`settings.transport: "faketcp"`, `SOCK_RAW(IPPROTO_TCP)` with a synthetic 3-way TCP handshake and zero outer TCP retransmission) in `dial`, `listen`, or `both` mode, and run the in-band BGP byte channel over an internal link-local TCP session (`169.254.254.{1,2}:179`) that survives routine WireGuard rekeys without flapping BGP.

## Build and test

Use CMake 3.22 or later and a C++20 compiler. Run these commands from the repository root with a sibling Kerlico checkout at `../kerlico`. To fetch the SDK instead, use a fresh build directory and omit `-DKERLICO_SDK_DIR`. Select a branch or tag with `-DKERLICO_SDK_REF` (default `main`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-wireguard-server --version
```

## Configure and run

The standalone server reads the same format as `kerlico-server`. Edit [examples/config.json](examples/config.json) before checking the configuration with `-t` and starting the server. Replace the example’s `privateKey` and `publicKey` placeholders. Set `presharedKey` on both peers or remove it. Use Base64 keys and give each peer disjoint `allowedIPs` ranges.

```bash
./build/kerlico-wireguard-server -t -c examples/config.json
./build/kerlico-wireguard-server -c examples/config.json
```

## Documentation

- [Protocol design, wire format, lifecycle and configuration](docs/design.md)
- [Kerlico system architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
