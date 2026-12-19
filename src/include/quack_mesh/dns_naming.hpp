#pragma once

#include <cstdint>
#include <string>

namespace quack_mesh {

/// Returns true iff `label` is a valid single RFC 1123 DNS label:
/// 1..63 chars, ASCII [a-zA-Z0-9-], no leading or trailing '-'.
/// Exact match only: underscores, dots, slashes, spaces are rejected.
bool IsValidDnsLabel(const std::string &label);

/// Validates and normalizes a multi-label RFC 1123 DNS domain (e.g. "tail12345.ts.net"
/// or "quack-mesh.prod.svc.cluster.local."). Strips at most one leading and one trailing '.',
/// lowercases ASCII, and rejects empty domains, single labels, whitespace, IP literals,
/// path chars, underscores, empty labels, and total lengths > 253.
bool NormalizeDnsDomain(const std::string &domain, std::string &out, std::string &err);

/// Builds the exact lowercase FQDN "<node_id>.<dns_domain>" with NO '_' -> '-' translation.
bool BuildDnsFqdnForNode(const std::string &node_id, const std::string &dns_domain, std::string &fqdn_out,
                         std::string &err);

/// Extracts the exact single RFC 1123 node_id label from "<node_id>.<dns_domain>[.]".
/// Rejects multi-label prefixes, underscores, or domain mismatches.
bool DnsNodeIdFromFqdn(const std::string &fqdn, const std::string &dns_domain, std::string &node_id_out,
                       std::string &err);

/// Strictly parses a DNS TXT record formatted as "v=1;pk=<base64url>", validating that
/// `<base64url>` is unpadded RFC 4648 base64url decoding to exactly 32 Ed25519 pubkey bytes.
bool ParseDnsTxtPubkeyRecord(const std::string &txt, std::string &pubkey_b64url_out, std::string &err);

/// Returns "quack:<fqdn>:<port>".
std::string BuildDnsPeerUri(const std::string &fqdn, uint16_t port);

} // namespace quack_mesh
