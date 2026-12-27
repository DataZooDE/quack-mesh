#pragma once

#include "quack_mesh/crypto_ed25519.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace quack_mesh {

inline constexpr int64_t kDefaultLsaTtlMs = 120000; // 120 s per HLD §6.3

enum class LinkState {
	UP,
	SUSPECT,
	DEAD
};

std::string LinkStateToString(LinkState state);
bool ParseLinkState(const std::string &s, LinkState &out);

struct LsaLink {
	std::string peer_id;
	std::string uri;
	LinkState state = LinkState::UP;
	double rtt_ms = 0.0;
	double mbps = 0.0;

	bool IsUsable() const {
		return state == LinkState::UP;
	}
};

/// Strict parser for the signed `links_json` array of an LSA. Returns false on any wrongly typed field.
bool DecodeLsaLinksJson(const std::string &links_json, std::vector<LsaLink> &out);

struct RevocationRecord {
	std::string revoked_node_id;
	std::string revoked_pubkey;
	int64_t revoked_at_ms = 0;
	std::string reason;
	std::string issuer_id;
	std::string issuer_sig;
};

/// Canonical compact sorted-key JSON over all revocation fields except `issuer_sig`.
std::string RevocationCanonicalBytes(const RevocationRecord &rev);

/// Signs `RevocationCanonicalBytes(rev)` using issuer's Ed25519 private key.
bool SignRevocation(RevocationRecord &rev, const std::array<uint8_t, kEd25519PrivateKeyBytes> &issuer_private_key,
                    std::string &err);

/// Verifies `rev.issuer_sig` against issuer's Ed25519 public key.
bool VerifyRevocationSignature(const RevocationRecord &rev, const std::string &issuer_pubkey_b64url);

/// Canonical compact JSON over LSA fields (`node_id`, `epoch`, `seq`, `links_json`, `catalog_digest`,
/// `stats_digest`, `pubkey`, `prev_pubkey`) for Ed25519 signing/verification.
std::string LsaCanonicalBytes(const std::string &node_id, int64_t epoch, int64_t seq, const std::string &links_json,
                              const std::string &catalog_digest, const std::string &stats_digest,
                              const std::string &pubkey, const std::string &prev_pubkey);

/// Signs canonical LSA bytes using the node's Ed25519 private key.
bool SignLsaFields(const std::string &node_id, int64_t epoch, int64_t seq, const std::string &links_json,
                   const std::string &catalog_digest, const std::string &stats_digest, const std::string &pubkey,
                   const std::string &prev_pubkey, const std::array<uint8_t, kEd25519PrivateKeyBytes> &private_key,
                   std::string &sig_out, std::string &err);

/// Verifies an LSA signature against `pubkey_b64url`.
bool VerifyLsaFields(const std::string &node_id, int64_t epoch, int64_t seq, const std::string &links_json,
                     const std::string &catalog_digest, const std::string &stats_digest, const std::string &pubkey,
                     const std::string &prev_pubkey, const std::string &sig_b64url,
                     const std::string &verify_pubkey_b64url);

/// Canonical payload `"rotate|<node_id>|<new_pubkey>"` signed by the old private key on `mesh_rotate_key()`.
std::string LsaRotationCanonicalBytes(const std::string &node_id, const std::string &new_pubkey);
bool SignLsaRotation(const std::string &node_id, const std::string &new_pubkey,
                     const std::array<uint8_t, kEd25519PrivateKeyBytes> &old_private_key, std::string &sig_out,
                     std::string &err);
bool VerifyLsaRotation(const std::string &node_id, const std::string &new_pubkey,
                       const std::string &rotation_sig_b64url, const std::string &old_pubkey_b64url);

/// Canonical payload `"admin_rotate|<node_id>|<old_pubkey>|<new_pubkey>"` signed by the single mesh admin key.
std::string LsaAdminRotationCanonicalBytes(const std::string &node_id, const std::string &old_pubkey,
                                           const std::string &new_pubkey);
bool SignLsaAdminRotation(const std::string &node_id, const std::string &old_pubkey, const std::string &new_pubkey,
                          const std::array<uint8_t, kEd25519PrivateKeyBytes> &admin_private_key, std::string &sig_out,
                          std::string &err);
bool VerifyLsaAdminRotation(const std::string &node_id, const std::string &old_pubkey, const std::string &new_pubkey,
                            const std::string &admin_sig_b64url, const std::string &admin_pubkey_b64url);

struct Lsa {
	std::string node_id;
	uint64_t epoch = 0;
	uint64_t seq = 0;
	std::vector<LsaLink> links;
	std::string pubkey;
	std::string prev_pubkey;
	std::string admin_rotation_sig;
	int64_t received_at_ms = 0;
};

enum class LsaMergeStatus {
	ACCEPTED,
	IGNORED_STALE,
	REJECTED_MALFORMED,
	REJECTED_REVOKED
};

class Lsdb {
public:
	/// Merges a single LSA keeping strictly higher `(epoch, seq)`.
	/// Rejects LSAs from revoked nodes/pubkeys. On ACCEPTED, sets `received_at_ms = now_ms`.
	LsaMergeStatus MergeLsa(const Lsa &lsa, int64_t now_ms);

	/// Configures the single concrete mesh admin public key authorized for membership revocations.
	/// When empty (unmanaged mode), only self-revocations with matching non-empty `revoked_pubkey` are accepted;
	/// arbitrary peer-revokes-peer is always rejected.
	void SetAdminPubkey(const std::string &admin_pubkey_b64url);
	const std::string &GetAdminPubkey() const;

	/// Checks whether `rev` is authorized under the configured admin authority (or self-revocation when unmanaged).
	bool IsRevocationAuthorized(const RevocationRecord &rev, const std::string &issuer_pubkey_b64url) const;

	/// Verifies authority and signature of a revocation against `issuer_pubkey_b64url` and records it.
	/// Also purges any active LSA belonging to the revoked node_id or pubkey.
	bool RecordRevocation(const RevocationRecord &rev, const std::string &issuer_pubkey_b64url, std::string &err);

	/// Records an already-authorized/verified revocation directly without re-verifying signatures.
	bool RecordTrustedRevocation(const std::string &revoked_node_id, const std::string &revoked_pubkey);

	bool IsRevoked(const std::string &node_id) const;
	bool IsPubkeyRevoked(const std::string &pubkey_b64url) const;
	bool IsRevoked(const std::string &node_id, const std::string &pubkey_b64url) const;

	std::vector<Lsa> GetAllLsas() const;

private:
	bool ApplyVerifiedRevocation(const RevocationRecord &rev);

	std::string admin_pubkey_;
	std::map<std::string, Lsa> lsas_;
	std::map<std::string, RevocationRecord> revocations_by_node_;
	std::map<std::string, RevocationRecord> revocations_by_pubkey_;
};

} // namespace quack_mesh
