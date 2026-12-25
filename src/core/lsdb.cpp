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

bool IsStrictInt(const Json &j) {
	return j.is_number_integer() && !j.is_boolean();
}

bool IsStrictNumber(const Json &j) {
	return j.is_number() && !j.is_boolean();
}

bool ReadOptionalString(const Json &obj, const char *key, std::string &out, std::string &err) {
	auto it = obj.find(key);
	if (it == obj.end()) {
		out.clear();
		return true;
	}
	if (!it->is_string()) {
		err = std::string("non-string field: ") + key;
		return false;
	}
	out = it->get<std::string>();
	return true;
}

bool ReadRequiredString(const Json &obj, const char *key, bool allow_empty, std::string &out, std::string &err) {
	auto it = obj.find(key);
	if (it == obj.end() || !it->is_string()) {
		err = std::string("missing or non-string field: ") + key;
		return false;
	}
	out = it->get<std::string>();
	if (!allow_empty && out.empty()) {
		err = std::string("empty required field: ") + key;
		return false;
	}
	return true;
}

bool ReadNonNegUint64(const Json &obj, const char *key, bool required, uint64_t &out, std::string &err) {
	auto it = obj.find(key);
	if (it == obj.end()) {
		if (required) {
			err = std::string("missing integer field: ") + key;
			return false;
		}
		out = 0;
		return true;
	}
	if (!IsStrictInt(*it)) {
		err = std::string("non-integer field: ") + key;
		return false;
	}
	if (it->is_number_unsigned()) {
		out = it->get<uint64_t>();
		return true;
	}
	int64_t signed_val = it->get<int64_t>();
	if (signed_val < 0) {
		err = std::string("negative unsigned field: ") + key;
		return false;
	}
	out = static_cast<uint64_t>(signed_val);
	return true;
}

bool ReadInt64(const Json &obj, const char *key, bool required, int64_t &out, std::string &err) {
	auto it = obj.find(key);
	if (it == obj.end()) {
		if (required) {
			err = std::string("missing integer field: ") + key;
			return false;
		}
		out = 0;
		return true;
	}
	if (!IsStrictInt(*it)) {
		err = std::string("non-integer field: ") + key;
		return false;
	}
	out = it->get<int64_t>();
	return true;
}

bool ReadOptionalNonNegDouble(const Json &obj, const char *key, double &out, std::string &err) {
	auto it = obj.find(key);
	if (it == obj.end()) {
		out = 0.0;
		return true;
	}
	if (!IsStrictNumber(*it)) {
		err = std::string("non-numeric field: ") + key;
		return false;
	}
	double v = it->get<double>();
	if (!std::isfinite(v) || v < 0.0) {
		err = std::string("invalid negative or non-finite field: ") + key;
		return false;
	}
	out = v;
	return true;
}

Json RevocationCanonicalJson(const RevocationRecord &rev) {
	Json j = Json::object();
	j["issuer_id"] = rev.issuer_id;
	j["reason"] = rev.reason;
	j["revoked_at_ms"] = rev.revoked_at_ms;
	j["revoked_node_id"] = rev.revoked_node_id;
	j["revoked_pubkey"] = rev.revoked_pubkey;
	return j;
}

Json EncodeRevocationJsonObj(const RevocationRecord &rev) {
	Json j = RevocationCanonicalJson(rev);
	j["issuer_sig"] = rev.issuer_sig;
	return j;
}

bool DecodeRevocationJsonObj(const Json &j, RevocationRecord &out, std::string &err) {
	if (!j.is_object()) {
		err = "revocation entry must be a JSON object";
		return false;
	}
	RevocationRecord rev;
	if (!ReadOptionalString(j, "revoked_node_id", rev.revoked_node_id, err) ||
	    !ReadOptionalString(j, "revoked_pubkey", rev.revoked_pubkey, err) ||
	    !ReadInt64(j, "revoked_at_ms", false, rev.revoked_at_ms, err) ||
	    !ReadOptionalString(j, "reason", rev.reason, err) ||
	    !ReadOptionalString(j, "issuer_id", rev.issuer_id, err) ||
	    !ReadOptionalString(j, "issuer_sig", rev.issuer_sig, err)) {
		return false;
	}
	if (rev.revoked_node_id.empty() && rev.revoked_pubkey.empty()) {
		err = "revocation entry must specify revoked_node_id or revoked_pubkey";
		return false;
	}
	out = std::move(rev);
	return true;
}

Json EncodeLinkJsonObj(const LsaLink &link) {
	Json j = Json::object();
	j["peer_id"] = link.peer_id;
	j["uri"] = link.uri;
	j["state"] = LinkStateToString(link.state);
	j["rtt_ms"] = link.rtt_ms;
	j["mbps"] = link.mbps;
	return j;
}

bool DecodeLinkJsonObj(const Json &j, LsaLink &out, std::string &err) {
	if (!j.is_object()) {
		err = "link entry must be a JSON object";
		return false;
	}
	LsaLink link;
	if (!ReadRequiredString(j, "peer_id", false, link.peer_id, err) ||
	    !ReadOptionalString(j, "uri", link.uri, err) ||
	    !ReadOptionalNonNegDouble(j, "rtt_ms", link.rtt_ms, err) ||
	    !ReadOptionalNonNegDouble(j, "mbps", link.mbps, err)) {
		return false;
	}
	std::string state_str;
	if (!ReadOptionalString(j, "state", state_str, err)) {
		return false;
	}
	if (!state_str.empty() && !ParseLinkState(state_str, link.state)) {
		err = "unknown link state: " + state_str;
		return false;
	}
	out = std::move(link);
	return true;
}

Json EncodeLsaJsonObj(const Lsa &lsa) {
	Json j = Json::object();
	j["node_id"] = lsa.node_id;
	j["epoch"] = lsa.epoch;
	j["seq"] = lsa.seq;

	Json links_arr = Json::array();
	for (const auto &link : lsa.links) {
		links_arr.push_back(EncodeLinkJsonObj(link));
	}
	j["links"] = std::move(links_arr);

	Json rev_arr = Json::array();
	for (const auto &rev : lsa.revocations) {
		rev_arr.push_back(EncodeRevocationJsonObj(rev));
	}
	j["revocations"] = std::move(rev_arr);

	j["catalog_digest"] = lsa.catalog_digest;
	j["stats_digest"] = lsa.stats_digest;
	j["pubkey"] = lsa.pubkey;
	j["prev_pubkey"] = lsa.prev_pubkey;
	j["received_at_ms"] = lsa.received_at_ms;
	j["rx_seq"] = lsa.rx_seq;
	return j;
}

bool DecodeLsaJsonObj(const Json &j, Lsa &out, std::string &err) {
	if (!j.is_object()) {
		err = "LSA must be a JSON object";
		return false;
	}

	Lsa lsa;
	if (!ReadRequiredString(j, "node_id", false, lsa.node_id, err) ||
	    !ReadNonNegUint64(j, "epoch", true, lsa.epoch, err) ||
	    !ReadNonNegUint64(j, "seq", true, lsa.seq, err) ||
	    !ReadOptionalString(j, "catalog_digest", lsa.catalog_digest, err) ||
	    !ReadOptionalString(j, "stats_digest", lsa.stats_digest, err) ||
	    !ReadOptionalString(j, "pubkey", lsa.pubkey, err) ||
	    !ReadOptionalString(j, "prev_pubkey", lsa.prev_pubkey, err) ||
	    !ReadInt64(j, "received_at_ms", false, lsa.received_at_ms, err) ||
	    !ReadNonNegUint64(j, "rx_seq", false, lsa.rx_seq, err)) {
		return false;
	}

	if (auto it = j.find("links"); it != j.end()) {
		if (!it->is_array()) {
			err = "LSA field 'links' must be an array";
			return false;
		}
		for (const auto &item : *it) {
			LsaLink link;
			if (!DecodeLinkJsonObj(item, link, err)) {
				return false;
			}
			lsa.links.push_back(std::move(link));
		}
	}

	if (auto it = j.find("revocations"); it != j.end()) {
		if (!it->is_array()) {
			err = "LSA field 'revocations' must be an array";
			return false;
		}
		for (const auto &item : *it) {
			RevocationRecord rev;
			if (!DecodeRevocationJsonObj(item, rev, err)) {
				return false;
			}
			lsa.revocations.push_back(std::move(rev));
		}
	}

	out = std::move(lsa);
	return true;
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
		std::string err;
		if (!DecodeLinkJsonObj(item, link, err)) {
			return false;
		}
		out.push_back(std::move(link));
	}
	return true;
}

std::string RevocationCanonicalBytes(const RevocationRecord &rev) {
	return RevocationCanonicalJson(rev).dump();
}

bool SignRevocation(RevocationRecord &rev, const std::array<uint8_t, kEd25519PrivateKeyBytes> &issuer_private_key,
                    std::string &err) {
	return SignEd25519(issuer_private_key, RevocationCanonicalBytes(rev), rev.issuer_sig, err);
}

bool VerifyRevocationSignature(const RevocationRecord &rev,
                               const std::array<uint8_t, kEd25519PublicKeyBytes> &issuer_pubkey) {
	if (rev.issuer_sig.empty()) {
		return false;
	}
	std::vector<uint8_t> sig_bytes;
	if (!Base64UrlDecode(rev.issuer_sig, sig_bytes) || sig_bytes.size() != kEd25519SignatureBytes) {
		return false;
	}
	std::array<uint8_t, kEd25519SignatureBytes> sig_arr{};
	std::copy(sig_bytes.begin(), sig_bytes.end(), sig_arr.begin());
	const std::string msg = RevocationCanonicalBytes(rev);
	return VerifyEd25519(issuer_pubkey, reinterpret_cast<const uint8_t *>(msg.data()), msg.size(), sig_arr);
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

std::string EncodeLsaJson(const Lsa &lsa) {
	return EncodeLsaJsonObj(lsa).dump();
}

bool DecodeLsaJson(const std::string &json_str, Lsa &out, std::string &err) {
	err.clear();
	Json j = Json::parse(json_str, nullptr, false);
	if (j.is_discarded()) {
		err = "invalid LSA JSON";
		return false;
	}
	return DecodeLsaJsonObj(j, out, err);
}

std::string EncodeLsdbDeltaJson(const LsdbDeltaPayload &payload) {
	Json j = Json::object();
	j["node_id"] = payload.node_id;
	j["epoch"] = payload.epoch;
	j["uptime_ms"] = payload.uptime_ms;
	j["head_rx_seq"] = payload.head_rx_seq;

	Json lsas_arr = Json::array();
	for (const auto &lsa : payload.lsas) {
		lsas_arr.push_back(EncodeLsaJsonObj(lsa));
	}
	j["lsas"] = std::move(lsas_arr);
	return j.dump();
}

bool DecodeLsdbDeltaJson(const std::string &json_str, LsdbDeltaPayload &out, std::string &err) {
	err.clear();
	Json j = Json::parse(json_str, nullptr, false);
	if (j.is_discarded() || !j.is_object()) {
		err = "invalid LSDB delta JSON";
		return false;
	}

	LsdbDeltaPayload payload;
	if (!ReadRequiredString(j, "node_id", false, payload.node_id, err) ||
	    !ReadNonNegUint64(j, "epoch", true, payload.epoch, err) ||
	    !ReadInt64(j, "uptime_ms", false, payload.uptime_ms, err) ||
	    !ReadNonNegUint64(j, "head_rx_seq", false, payload.head_rx_seq, err)) {
		return false;
	}

	auto it = j.find("lsas");
	if (it == j.end() || !it->is_array()) {
		err = "missing or non-array field: lsas";
		return false;
	}
	for (const auto &item : *it) {
		Lsa lsa;
		if (!DecodeLsaJsonObj(item, lsa, err)) {
			return false;
		}
		payload.lsas.push_back(std::move(lsa));
	}

	out = std::move(payload);
	return true;
}

bool Lsdb::ResolveIssuerPubkey(const RevocationRecord &rev, const Lsa &incoming, std::string &pubkey_out) const {
	pubkey_out.clear();
	if (rev.issuer_id.empty() || rev.issuer_id == incoming.node_id) {
		if (incoming.pubkey.empty() || IsPubkeyRevoked(incoming.pubkey)) {
			return false;
		}
		pubkey_out = incoming.pubkey;
		return true;
	}

	auto it = lsas_.find(rev.issuer_id);
	if (it == lsas_.end() || it->second.pubkey.empty() || IsRevoked(rev.issuer_id, it->second.pubkey)) {
		return false;
	}
	pubkey_out = it->second.pubkey;
	return true;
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

LsaMergeStatus Lsdb::MergeLsa(const Lsa &lsa, int64_t now_ms, std::string *err_out) {
	auto set_err = [&](const std::string &msg) {
		if (err_out != nullptr) {
			*err_out = msg;
		}
	};
	if (err_out != nullptr) {
		err_out->clear();
	}

	if (lsa.node_id.empty()) {
		set_err("LSA node_id cannot be empty");
		return LsaMergeStatus::REJECTED_MALFORMED;
	}

	if (IsRevoked(lsa.node_id, lsa.pubkey) || (!lsa.prev_pubkey.empty() && IsPubkeyRevoked(lsa.prev_pubkey))) {
		set_err("LSA originates from a revoked node or key");
		return LsaMergeStatus::REJECTED_REVOKED;
	}

	auto existing = lsas_.find(lsa.node_id);
	if (existing != lsas_.end() && !IsNewerSequence(lsa, existing->second)) {
		return LsaMergeStatus::IGNORED_STALE;
	}

	// Validate all embedded revocations atomically before mutating LSDB state.
	for (const auto &rev : lsa.revocations) {
		if (rev.revoked_node_id.empty() && rev.revoked_pubkey.empty()) {
			set_err("embedded revocation missing target");
			return LsaMergeStatus::REJECTED_INVALID_REVOCATION;
		}
		std::string issuer_pk;
		if (!ResolveIssuerPubkey(rev, lsa, issuer_pk)) {
			set_err("cannot resolve non-revoked issuer public key for revocation");
			return LsaMergeStatus::REJECTED_INVALID_REVOCATION;
		}
		if (!VerifyRevocationSignature(rev, issuer_pk)) {
			set_err("invalid Ed25519 signature on embedded revocation");
			return LsaMergeStatus::REJECTED_INVALID_REVOCATION;
		}
	}

	Lsa stored = lsa;
	stored.received_at_ms = now_ms;
	stored.rx_seq = next_rx_seq_++;
	lsas_[stored.node_id] = stored;

	for (const auto &rev : stored.revocations) {
		ApplyVerifiedRevocation(rev);
	}
	return LsaMergeStatus::ACCEPTED;
}

size_t Lsdb::MergeDeltas(const std::vector<Lsa> &deltas, int64_t now_ms) {
	size_t accepted = 0;
	for (const auto &lsa : deltas) {
		if (MergeLsa(lsa, now_ms) == LsaMergeStatus::ACCEPTED) {
			++accepted;
		}
	}
	return accepted;
}

std::vector<Lsa> Lsdb::GetDeltasSince(uint64_t since_rx_seq) const {
	std::vector<Lsa> out;
	for (const auto &kv : lsas_) {
		if (kv.second.rx_seq > since_rx_seq) {
			out.push_back(kv.second);
		}
	}
	std::sort(out.begin(), out.end(), [](const Lsa &a, const Lsa &b) {
		if (a.rx_seq != b.rx_seq) {
			return a.rx_seq < b.rx_seq;
		}
		return a.node_id < b.node_id;
	});
	return out;
}

LsdbDeltaPayload Lsdb::BuildDeltaPayload(uint64_t since_rx_seq, const std::string &self_id, uint64_t self_epoch,
                                         int64_t uptime_ms) const {
	LsdbDeltaPayload payload;
	payload.node_id = self_id;
	payload.epoch = self_epoch;
	payload.uptime_ms = uptime_ms;
	payload.head_rx_seq = HeadRxSeq();
	payload.lsas = GetDeltasSince(since_rx_seq);
	return payload;
}

std::vector<std::string> Lsdb::PruneExpired(int64_t now_ms, int64_t ttl_ms) {
	std::vector<std::string> pruned;
	for (auto it = lsas_.begin(); it != lsas_.end();) {
		if (now_ms - it->second.received_at_ms > ttl_ms) {
			pruned.push_back(it->first);
			it = lsas_.erase(it);
		} else {
			++it;
		}
	}
	return pruned;
}

bool Lsdb::RecordRevocation(const RevocationRecord &rev, const std::string &issuer_pubkey_b64url, std::string &err) {
	err.clear();
	if (rev.revoked_node_id.empty() && rev.revoked_pubkey.empty()) {
		err = "revocation must target a node_id or pubkey";
		return false;
	}
	if (!VerifyRevocationSignature(rev, issuer_pubkey_b64url)) {
		err = "revocation signature verification failed";
		return false;
	}
	return ApplyVerifiedRevocation(rev);
}

bool Lsdb::RecordRevocation(const RevocationRecord &rev,
                            const std::array<uint8_t, kEd25519PublicKeyBytes> &issuer_pubkey, std::string &err) {
	err.clear();
	if (rev.revoked_node_id.empty() && rev.revoked_pubkey.empty()) {
		err = "revocation must target a node_id or pubkey";
		return false;
	}
	if (!VerifyRevocationSignature(rev, issuer_pubkey)) {
		err = "revocation signature verification failed";
		return false;
	}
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

std::optional<Lsa> Lsdb::GetLsa(const std::string &node_id) const {
	auto it = lsas_.find(node_id);
	if (it == lsas_.end()) {
		return std::nullopt;
	}
	return it->second;
}

std::vector<Lsa> Lsdb::GetAllLsas() const {
	std::vector<Lsa> out;
	out.reserve(lsas_.size());
	for (const auto &kv : lsas_) {
		out.push_back(kv.second);
	}
	return out;
}

std::vector<RevocationRecord> Lsdb::GetRevocations() const {
	std::vector<RevocationRecord> out;
	std::map<std::string, RevocationRecord> dedup;
	for (const auto &kv : revocations_by_node_) {
		dedup[kv.first + "|" + kv.second.revoked_pubkey] = kv.second;
	}
	for (const auto &kv : revocations_by_pubkey_) {
		dedup[kv.second.revoked_node_id + "|" + kv.first] = kv.second;
	}
	out.reserve(dedup.size());
	for (const auto &kv : dedup) {
		out.push_back(kv.second);
	}
	return out;
}

size_t Lsdb::Size() const {
	return lsas_.size();
}

uint64_t Lsdb::HeadRxSeq() const {
	return next_rx_seq_ - 1;
}

} // namespace quack_mesh
