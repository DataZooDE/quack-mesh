#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace quack_mesh {

struct TunnelPeerCandidate {
	std::string backend;
	std::string host_name;
	std::string dns_name;
	std::string mesh_ip;
	std::vector<std::string> tags;
	bool online = false;
};

/// Parses "quack:<host>:<port>" (IPv4, DNS hostname, or bracketed "[ipv6]").
/// Validates port is strictly numeric in [1, 65535].
bool ParseQuackHostPort(const std::string &uri, std::string &out_host, uint16_t &out_port, std::string &err);

/// Trims whitespace and lowercases tunnel tags:
///   "" -> ""
///   "quack-mesh" -> "tag:quack-mesh"
///   "tag:erpl-tunnel" -> "tag:erpl-tunnel"
std::string NormalizeTunnelTag(const std::string &tag);

/// Filters a tunnel_peers() row for discovery:
/// - peer.online == true
/// - valid node_id (non-empty, no whitespace/control chars)
/// - excludes self (case-insensitive host_name or exact mesh_ip)
/// - requires required_tag in peer.tags when non-empty (after NormalizeTunnelTag)
/// - picks dial target: mesh_ip preferred over dns_name (trailing '.' stripped)
bool MatchesTunnelPeerFilter(const TunnelPeerCandidate &peer, const std::string &required_tag,
                             const std::string &self_host, const std::string &self_ip,
                             std::string &out_dial_target);

/// Binds 127.0.0.1:0 (SOCK_STREAM), reads getsockname() port, closes socket cleanly, returns port (0 on failure).
uint16_t PickEphemeralLoopbackPort();

/// Parses RFC 6763 key=value TXT strings (separate entries or semicolon-delimited):
///   "v=1", "node=<rfc1123-label>", "pk=<43-char-canonical-base64url>", "tls=0|1"
bool ParseMdnsTxtRecord(const std::vector<std::string> &txt_strings, std::string &out_node, std::string &out_pubkey,
                        bool &out_tls, std::string &err);

} // namespace quack_mesh
