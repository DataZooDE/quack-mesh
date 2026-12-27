#include "quack_mesh/lsdb.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cmath>
#include <utility>

namespace quack_mesh {

namespace {

using Json = nlohmann::json;

struct LinkStateMapping {
	LinkState state;
	const char *name;
};

constexpr LinkStateMapping kLinkStateMappings[] = {
    {LinkState::UP, "UP"},
    {LinkState::SUSPECT, "SUSPECT"},
    {LinkState::DEAD, "DEAD"},
};

bool ReadOptionalString(const Json &obj, const char *key, std::string &out) {
	auto it = obj.find(key);
	if (it == obj.end()) {
		out.clear();
		return true;
	}
	if (!it->is_string()) {
		return false;
	}
	out = it->get<std::string>();
	return true;
}

bool ReadOptionalNonNegDouble(const Json &obj, const char *key, double &out) {
	auto it = obj.find(key);
	if (it == obj.end()) {
		out = 0.0;
		return true;
	}
	if (!it->is_number()) {
		return false;
	}
	out = it->get<double>();
	return std::isfinite(out) && out >= 0.0;
}

bool DecodeLinkJsonObj(const Json &j, LsaLink &out) {
	std::string state;
	return j.is_object() && ReadOptionalString(j, "peer_id", out.peer_id) && !out.peer_id.empty() &&
	       ReadOptionalString(j, "uri", out.uri) && ReadOptionalNonNegDouble(j, "rtt_ms", out.rtt_ms) &&
	       ReadOptionalNonNegDouble(j, "mbps", out.mbps) && ReadOptionalString(j, "state", state) &&
	       (state.empty() || ParseLinkState(state, out.state));
}

bool IsNewerSequence(const Lsa &incoming, const Lsa &existing) {
	if (incoming.epoch != existing.epoch) {
		return incoming.epoch > existing.epoch;
	}
	return incoming.seq > existing.seq;
}

} // namespace

std::string LinkStateToString(LinkState state) {
	for (const auto &m : kLinkStateMappings) {
		if (m.state == state) {
			return m.name;
		}
	}
	return "UP";
}

bool ParseLinkState(const std::string &s, LinkState &out) {
	for (const auto &m : kLinkStateMappings) {
		if (s == m.name) {
			out = m.state;
			return true;
		}
	}
	return false;
}

bool DecodeLsaLinksJson(const std::string &links_json, std::vector<LsaLink> &out) {
	out.clear();
	const Json arr = Json::parse(links_json, nullptr, false);
	if (!arr.is_array()) {
		return false;
	}
	for (const auto &item : arr) {
		LsaLink link;
		if (!DecodeLinkJsonObj(item, link)) {
			return false;
		}
		out.push_back(std::move(link));
	}
	return true;
}

std::string RevocationCanonicalBytes(const RevocationRecord &rev) {
	const Json j = {
	    {"issuer_id", rev.issuer_id},
	    {"reason", rev.reason},
	    {"revoked_at_ms", rev.revoked_at_ms},
	    {"revoked_node_id", rev.revoked_node_id},
	    {"revoked_pubkey", rev.revoked_pubkey},
	};
	return j.dump();
}

bool SignRevocation(RevocationRecord &rev, const std::array<uint8_t, kEd25519PrivateKeyBytes> &issuer_private_key,
                    std::string &err) {
	return SignEd25519(issuer_private_key, RevocationCanonicalBytes(rev), rev.issuer_sig, err);
}

bool VerifyRevocationSignature(const RevocationRecord &rev, const std::string &issuer_pubkey_b64url) {
	if (issuer_pubkey_b64url.empty() || rev.issuer_sig.empty()) {
		return false;
	}
	return VerifyEd25519(issuer_pubkey_b64url, RevocationCanonicalBytes(rev), rev.issuer_sig);
}

std::string LsaCanonicalBytes(const std::string &node_id, int64_t epoch, int64_t seq, const std::string &links_json,
                              const std::string &catalog_digest, const std::string &stats_digest,
                              const std::string &pubkey, const std::string &prev_pubkey) {
	nlohmann::json j = {
	    {"catalog_digest", catalog_digest}, {"epoch", epoch},      {"links_json", links_json},
	    {"node_id", node_id},               {"prev_pubkey", prev_pubkey}, {"pubkey", pubkey},
	    {"seq", seq},                       {"stats_digest", stats_digest},
	};
	return j.dump();
}

bool SignLsaFields(const std::string &node_id, int64_t epoch, int64_t seq, const std::string &links_json,
                   const std::string &catalog_digest, const std::string &stats_digest, const std::string &pubkey,
                   const std::string &prev_pubkey, const std::array<uint8_t, kEd25519PrivateKeyBytes> &private_key,
                   std::string &sig_out, std::string &err) {
	const std::string msg =
	    LsaCanonicalBytes(node_id, epoch, seq, links_json, catalog_digest, stats_digest, pubkey, prev_pubkey);
	return SignEd25519(private_key, msg, sig_out, err);
}

bool VerifyLsaFields(const std::string &node_id, int64_t epoch, int64_t seq, const std::string &links_json,
                     const std::string &catalog_digest, const std::string &stats_digest, const std::string &pubkey,
                     const std::string &prev_pubkey, const std::string &sig_b64url,
                     const std::string &verify_pubkey_b64url) {
	if (sig_b64url.empty() || verify_pubkey_b64url.empty()) {
		return false;
	}
	const std::string msg =
	    LsaCanonicalBytes(node_id, epoch, seq, links_json, catalog_digest, stats_digest, pubkey, prev_pubkey);
	return VerifyEd25519(verify_pubkey_b64url, msg, sig_b64url);
}

std::string LsaRotationCanonicalBytes(const std::string &node_id, const std::string &new_pubkey) {
	return "rotate|" + node_id + "|" + new_pubkey;
}

bool SignLsaRotation(const std::string &node_id, const std::string &new_pubkey,
                     const std::array<uint8_t, kEd25519PrivateKeyBytes> &old_private_key, std::string &sig_out,
                     std::string &err) {
	if (node_id.empty() || new_pubkey.empty()) {
		err = "empty node_id or new_pubkey";
		return false;
	}
	return SignEd25519(old_private_key, LsaRotationCanonicalBytes(node_id, new_pubkey), sig_out, err);
}

bool VerifyLsaRotation(const std::string &node_id, const std::string &new_pubkey,
                       const std::string &rotation_sig_b64url, const std::string &old_pubkey_b64url) {
	if (node_id.empty() || new_pubkey.empty() || rotation_sig_b64url.empty() || old_pubkey_b64url.empty()) {
		return false;
	}
	return VerifyEd25519(old_pubkey_b64url, LsaRotationCanonicalBytes(node_id, new_pubkey), rotation_sig_b64url);
}

std::string LsaAdminRotationCanonicalBytes(const std::string &node_id, const std::string &old_pubkey,
                                           const std::string &new_pubkey) {
	return "admin_rotate|" + node_id + "|" + old_pubkey + "|" + new_pubkey;
}

bool SignLsaAdminRotation(const std::string &node_id, const std::string &old_pubkey, const std::string &new_pubkey,
                          const std::array<uint8_t, kEd25519PrivateKeyBytes> &admin_private_key, std::string &sig_out,
                          std::string &err) {
	if (node_id.empty() || old_pubkey.empty() || new_pubkey.empty()) {
		err = "empty node_id, old_pubkey, or new_pubkey";
		return false;
	}
	return SignEd25519(admin_private_key, LsaAdminRotationCanonicalBytes(node_id, old_pubkey, new_pubkey), sig_out,
	                   err);
}

bool VerifyLsaAdminRotation(const std::string &node_id, const std::string &old_pubkey, const std::string &new_pubkey,
                            const std::string &admin_sig_b64url, const std::string &admin_pubkey_b64url) {
	if (node_id.empty() || old_pubkey.empty() || new_pubkey.empty() || admin_sig_b64url.empty() ||
	    admin_pubkey_b64url.empty()) {
		return false;
	}
	return VerifyEd25519(admin_pubkey_b64url, LsaAdminRotationCanonicalBytes(node_id, old_pubkey, new_pubkey),
	                     admin_sig_b64url);
}

void Lsdb::SetAdminPubkey(const std::string &admin_pubkey_b64url) {
	admin_pubkey_ = admin_pubkey_b64url;
}

const std::string &Lsdb::GetAdminPubkey() const {
	return admin_pubkey_;
}

bool Lsdb::IsRevocationAuthorized(const RevocationRecord &rev, const std::string &issuer_pubkey_b64url) const {
	if (rev.revoked_node_id.empty() || rev.issuer_id.empty() || issuer_pubkey_b64url.empty()) {
		return false;
	}
	if (!admin_pubkey_.empty()) {
		// Managed mesh: single concrete admin key is sole revocation authority.
		return issuer_pubkey_b64url == admin_pubkey_;
	}
	// Unmanaged mesh: reject arbitrary peer-revokes-peer; allow self-revocation only with matching non-empty key.
	return rev.issuer_id == rev.revoked_node_id && !rev.revoked_pubkey.empty() &&
	       rev.revoked_pubkey == issuer_pubkey_b64url;
}

bool Lsdb::ApplyVerifiedRevocation(const RevocationRecord &rev) {
	if (rev.revoked_node_id.empty() && rev.revoked_pubkey.empty()) {
		return false;
	}
	if (!rev.revoked_node_id.empty()) {
		revocations_by_node_[rev.revoked_node_id] = rev;
		lsas_.erase(rev.revoked_node_id);
	}
	if (!rev.revoked_pubkey.empty()) {
		revocations_by_pubkey_[rev.revoked_pubkey] = rev;
		for (auto it = lsas_.begin(); it != lsas_.end();) {
			if (it->second.pubkey == rev.revoked_pubkey || it->second.prev_pubkey == rev.revoked_pubkey) {
				it = lsas_.erase(it);
			} else {
				++it;
			}
		}
	}
	return true;
}

LsaMergeStatus Lsdb::MergeLsa(const Lsa &lsa, int64_t now_ms) {
	if (lsa.node_id.empty()) {
		return LsaMergeStatus::REJECTED_MALFORMED;
	}

	if (IsRevoked(lsa.node_id, lsa.pubkey) || (!lsa.prev_pubkey.empty() && IsPubkeyRevoked(lsa.prev_pubkey))) {
		return LsaMergeStatus::REJECTED_REVOKED;
	}

	auto existing = lsas_.find(lsa.node_id);
	if (existing != lsas_.end()) {
		if (!IsNewerSequence(lsa, existing->second)) {
			return LsaMergeStatus::IGNORED_STALE;
		}
		if (!admin_pubkey_.empty() && !existing->second.pubkey.empty() && lsa.pubkey != existing->second.pubkey) {
			if (!VerifyLsaAdminRotation(lsa.node_id, existing->second.pubkey, lsa.pubkey, lsa.admin_rotation_sig,
			                            admin_pubkey_)) {
				return LsaMergeStatus::REJECTED_MALFORMED;
			}
		}
	}

	Lsa stored = lsa;
	stored.received_at_ms = now_ms;
	lsas_[stored.node_id] = std::move(stored);
	return LsaMergeStatus::ACCEPTED;
}

bool Lsdb::RecordRevocation(const RevocationRecord &rev, const std::string &issuer_pubkey_b64url, std::string &err) {
	err.clear();
	if (rev.revoked_node_id.empty() && rev.revoked_pubkey.empty()) {
		err = "revocation must target a node_id or pubkey";
		return false;
	}
	if (!IsRevocationAuthorized(rev, issuer_pubkey_b64url)) {
		err = "revocation issuer is not authorized";
		return false;
	}
	if (!VerifyRevocationSignature(rev, issuer_pubkey_b64url)) {
		err = "revocation signature verification failed";
		return false;
	}
	return ApplyVerifiedRevocation(rev);
}

bool Lsdb::RecordTrustedRevocation(const std::string &revoked_node_id, const std::string &revoked_pubkey) {
	RevocationRecord rev;
	rev.revoked_node_id = revoked_node_id;
	rev.revoked_pubkey = revoked_pubkey;
	return ApplyVerifiedRevocation(rev);
}

bool Lsdb::IsRevoked(const std::string &node_id) const {
	return !node_id.empty() && revocations_by_node_.find(node_id) != revocations_by_node_.end();
}

bool Lsdb::IsPubkeyRevoked(const std::string &pubkey_b64url) const {
	return !pubkey_b64url.empty() && revocations_by_pubkey_.find(pubkey_b64url) != revocations_by_pubkey_.end();
}

bool Lsdb::IsRevoked(const std::string &node_id, const std::string &pubkey_b64url) const {
	return IsRevoked(node_id) || IsPubkeyRevoked(pubkey_b64url);
}

std::vector<Lsa> Lsdb::GetAllLsas() const {
	std::vector<Lsa> out;
	out.reserve(lsas_.size());
	for (const auto &kv : lsas_) {
		out.push_back(kv.second);
	}
	return out;
}

} // namespace quack_mesh
