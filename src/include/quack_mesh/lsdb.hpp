#pragma once

#include "quack_mesh/crypto_ed25519.hpp"

#include <cstdint>
#include <map>
#include <optional>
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
bool VerifyRevocationSignature(const RevocationRecord &rev,
                               const std::array<uint8_t, kEd25519PublicKeyBytes> &issuer_pubkey);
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

struct Lsa {
	std::string node_id;
	uint64_t epoch = 0;
	uint64_t seq = 0;
	std::vector<LsaLink> links;
	std::vector<RevocationRecord> revocations;
	std::string catalog_digest;
	std::string stats_digest;
	std::string pubkey;
	std::string prev_pubkey;
	int64_t received_at_ms = 0;
	uint64_t rx_seq = 0;
};

/// HLD §6.3 LSDB_DELTA response payload.
struct LsdbDeltaPayload {
	std::string node_id;
	uint64_t epoch = 0;
	int64_t uptime_ms = 0;
	uint64_t head_rx_seq = 0;
	std::vector<Lsa> lsas;
};

std::string EncodeLsaJson(const Lsa &lsa);
bool DecodeLsaJson(const std::string &json_str, Lsa &out, std::string &err);

std::string EncodeLsdbDeltaJson(const LsdbDeltaPayload &payload);
bool DecodeLsdbDeltaJson(const std::string &json_str, LsdbDeltaPayload &out, std::string &err);

enum class LsaMergeStatus {
	ACCEPTED,
	IGNORED_STALE,
	REJECTED_MALFORMED,
	REJECTED_REVOKED,
	REJECTED_INVALID_REVOCATION
};

class Lsdb {
public:
	/// Merges a single LSA keeping strictly higher `(epoch, seq)`.
	/// Validates any embedded signed revocations and rejects LSAs from revoked nodes/pubkeys.
	/// On ACCEPTED, assigns a monotonically increasing `rx_seq` and sets `received_at_ms = now_ms`.
	LsaMergeStatus MergeLsa(const Lsa &lsa, int64_t now_ms, std::string *err_out = nullptr);

	/// Merges a batch of LSAs, returning the number of ACCEPTED entries.
	size_t MergeDeltas(const std::vector<Lsa> &deltas, int64_t now_ms);

	/// Returns all active LSAs with `rx_seq > since_rx_seq`, ordered by `rx_seq` ascending.
	std::vector<Lsa> GetDeltasSince(uint64_t since_rx_seq) const;

	/// Builds an HLD §6.3 delta payload for a puller with cursor `since_rx_seq`.
	LsdbDeltaPayload BuildDeltaPayload(uint64_t since_rx_seq, const std::string &self_id, uint64_t self_epoch,
	                                   int64_t uptime_ms) const;

	/// Removes LSAs where `now_ms - received_at_ms > ttl_ms` (default 120s).
	/// Returns the pruned node IDs in sorted order.
	std::vector<std::string> PruneExpired(int64_t now_ms, int64_t ttl_ms = kDefaultLsaTtlMs);

	/// Verifies a signed revocation against `issuer_pubkey_b64url` (or raw key) and records it.
	/// Also purges any active LSA belonging to the revoked node_id or pubkey.
	bool RecordRevocation(const RevocationRecord &rev, const std::string &issuer_pubkey_b64url, std::string &err);
	bool RecordRevocation(const RevocationRecord &rev,
	                      const std::array<uint8_t, kEd25519PublicKeyBytes> &issuer_pubkey, std::string &err);

	bool IsRevoked(const std::string &node_id) const;
	bool IsPubkeyRevoked(const std::string &pubkey_b64url) const;
	bool IsRevoked(const std::string &node_id, const std::string &pubkey_b64url) const;

	std::optional<Lsa> GetLsa(const std::string &node_id) const;
	std::vector<Lsa> GetAllLsas() const;
	std::vector<RevocationRecord> GetRevocations() const;

	size_t Size() const;
	uint64_t HeadRxSeq() const;

private:
	bool ApplyVerifiedRevocation(const RevocationRecord &rev);
	bool ResolveIssuerPubkey(const RevocationRecord &rev, const Lsa &incoming, std::string &pubkey_out) const;

	std::map<std::string, Lsa> lsas_;
	std::map<std::string, RevocationRecord> revocations_by_node_;
	std::map<std::string, RevocationRecord> revocations_by_pubkey_;
	uint64_t next_rx_seq_ = 1;
};

} // namespace quack_mesh
