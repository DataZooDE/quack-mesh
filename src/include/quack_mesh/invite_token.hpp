#pragma once

#include "quack_mesh/crypto_ed25519.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace quack_mesh {

inline constexpr int32_t kInviteTokenVersion = 1;
inline constexpr const char *kInviteTokenPrefix = "qmesh-join-v1-";

/// Tailscale-style decentralized pairing invite token (IMPLEMENTATION-PLAN §2.2).
struct InviteToken {
	int32_t v = kInviteTokenVersion;
	std::string inviter_id;
	std::string inviter_uri;
	std::string inviter_pubkey;
	std::string token_id;
	std::string secret_nonce;
	int64_t expires_ms = 0;
	bool reusable = false;
	bool ephemeral = false;
	bool auto_approve = false;
	std::vector<std::string> tags;
	std::string sig;
};

/// Canonical compact sorted-key JSON over all fields except `sig`.
std::string InviteTokenCanonicalBytes(const InviteToken &token);

/// Populates missing `token_id`/`secret_nonce`/`inviter_pubkey`, signs with `inviter_keys`,
/// and encodes as `qmesh-join-v1-<base64url(json)>`.
bool MintInviteToken(InviteToken &token, const Ed25519KeyPair &inviter_keys, std::string &encoded_out,
                     std::string &err);

/// Parses `qmesh-join-v1-<base64url(json)>` without checking expiry or signature.
bool ParseInviteToken(const std::string &encoded, InviteToken &out, std::string &err);

/// Verifies `token.sig` against `token.inviter_pubkey`.
bool VerifyInviteTokenSignature(const InviteToken &token, std::string &err);

/// Checks signature validity AND `now_ms < token.expires_ms`.
bool ValidateInviteToken(const InviteToken &token, int64_t now_ms, std::string &err);

/// Parses, verifies Ed25519 signature, and validates non-expiry in one step.
bool ParseAndVerifyInviteToken(const std::string &encoded, int64_t now_ms, InviteToken &out, std::string &err);

} // namespace quack_mesh
