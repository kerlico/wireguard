#pragma once

// Standard WireGuard (Noise_IKpsk2 over UDP) PeerLink for Kerlico's BGP overlay.
// Carries IP packets directly as Type 4 WireGuard transport datagrams and runs
// the in-band BgpByteChannel over an internal RFC 3927 link-local TCP session
// (169.254.254.{1,2}:179) inside the same WireGuard tunnel.

#include "kerlico/module/module.hpp"

#include <memory>
#include <string>

namespace kerlico::wg {

/// Validates a `links.<name>` specification for `protocol: "wireguard"` / `"wg"`.
/// Does not read key files on disk; file permissions and contents are checked in
/// `make_wg_peer_link`. Populates `defaults_out` when non-null.
bool validate_wg_link_spec(const LinkSpec& spec,
                           LinkDefaults* defaults_out,
                           std::string& error);

/// Constructs and starts one WireGuard PeerLink. Returns nullptr with `error` set
/// if key files fail permission/parse checks or socket binding fails.
std::unique_ptr<PeerLink> make_wg_peer_link(const LinkSpec& spec,
                                            Stats& stats,
                                            std::string& error);

}  // namespace kerlico::wg
