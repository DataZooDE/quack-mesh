#include "quack_mesh/envelope.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <utility>

namespace quack_mesh {

namespace {

using Json = nlohmann::json;

struct KindMapping {
	EnvelopeKind kind;
	const char *name;
};

constexpr KindMapping kKindMappings[] = {
    {EnvelopeKind::QUERY, "QUERY"},
    {EnvelopeKind::WRITE, "WRITE"},
    {EnvelopeKind::WRITE_STAGE, "WRITE_STAGE"},
    {EnvelopeKind::WRITE_COMMIT, "WRITE_COMMIT"},
    {EnvelopeKind::TX_BEGIN, "TX_BEGIN"},
    {EnvelopeKind::TX_COMMIT, "TX_COMMIT"},
    {EnvelopeKind::TX_ROLLBACK, "TX_ROLLBACK"},
    {EnvelopeKind::CATALOG, "CATALOG"},
    {EnvelopeKind::STATS, "STATS"},
    {EnvelopeKind::LSDB_DELTA, "LSDB_DELTA"},
    {EnvelopeKind::TRACE, "TRACE"},
    {EnvelopeKind::PING, "PING"},
    {EnvelopeKind::PAIR_HELLO, "PAIR_HELLO"},
    {EnvelopeKind::PAIR_STATUS, "PAIR_STATUS"},
};

struct ErrorMapping {
	EnvelopeErrorCode code;
	const char *name;
};

constexpr ErrorMapping kErrorMappings[] = {
    {EnvelopeErrorCode::OK, "OK"},
    {EnvelopeErrorCode::MESH_MALFORMED, "MESH_MALFORMED"},
    {EnvelopeErrorCode::MESH_MISROUTED, "MESH_MISROUTED"},
    {EnvelopeErrorCode::MESH_LOOP, "MESH_LOOP"},
    {EnvelopeErrorCode::MESH_TTL_EXCEEDED, "MESH_TTL_EXCEEDED"},
    {EnvelopeErrorCode::MESH_DEADLINE, "MESH_DEADLINE"},
    {EnvelopeErrorCode::MESH_BAD_SIGNATURE, "MESH_BAD_SIGNATURE"},
};

bool IsStrictInteger(const Json &j) {
	return j.is_number_integer() && !j.is_boolean();
}

Json CanonicalJsonObject(const Envelope &env) {
	// nlohmann::json stores object keys in std::map (sorted alphabetically),
	// ensuring deterministic canonical serialization over all fields except hop and sig.
	Json j = Json::object();
	j["v"] = env.v;
	j["qid"] = env.qid;
	j["kind"] = EnvelopeKindToString(env.kind);
	j["origin"] = env.origin;
	j["route"] = env.route;
	j["deadline_ms"] = env.deadline_ms;
	j["principal"] = env.principal;
	j["sql"] = env.sql;
	j["schema_hash"] = env.schema_hash;
	j["batch"] = env.batch;
	if (!env.origin_pubkey.empty()) {
		j["origin_pubkey"] = env.origin_pubkey;
	}
	if (!env.tz.empty()) {
		j["tz"] = env.tz;
	}
	if (!env.tx_id.empty()) {
		j["tx_id"] = env.tx_id;
	}
	return j;
}

bool RequireStringField(const Json &obj, const char *key, bool allow_empty, std::string &out, std::string &err) {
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

bool RequireIntField(const Json &obj, const char *key, int64_t &out, std::string &err) {
	auto it = obj.find(key);
	if (it == obj.end() || !IsStrictInteger(*it)) {
		err = std::string("missing or non-integer field: ") + key;
		return false;
	}
	out = it->get<int64_t>();
	return true;
}

} // namespace

std::string EnvelopeKindToString(EnvelopeKind kind) {
	for (const auto &m : kKindMappings) {
		if (m.kind == kind) {
			return m.name;
		}
	}
	return "QUERY";
}

bool ParseEnvelopeKind(const std::string &s, EnvelopeKind &out) {
	for (const auto &m : kKindMappings) {
		if (s == m.name) {
			out = m.kind;
			return true;
		}
	}
	return false;
}

std::string EnvelopeErrorCodeToString(EnvelopeErrorCode code) {
	for (const auto &m : kErrorMappings) {
		if (m.code == code) {
			return m.name;
		}
	}
	return "MESH_MALFORMED";
}

std::string EnvelopeCanonicalBytes(const Envelope &env) {
	return CanonicalJsonObject(env).dump();
}

std::string EncodeEnvelopeJson(const Envelope &env) {
	Json j = CanonicalJsonObject(env);
	j["hop"] = env.hop;
	j["sig"] = env.sig;
	return j.dump();
}

bool DecodeEnvelopeJson(const std::string &json_str, Envelope &out, std::string &err) {
	err.clear();
	Json j = Json::parse(json_str, nullptr, false);
	if (j.is_discarded() || !j.is_object()) {
		err = "invalid envelope JSON";
		return false;
	}

	int64_t v = 0;
	if (!RequireIntField(j, "v", v, err) || v != kEnvelopeVersion) {
		if (err.empty()) {
			err = "unsupported envelope version";
		}
		return false;
	}

	Envelope env;
	env.v = static_cast<int32_t>(v);

	if (!RequireStringField(j, "qid", false, env.qid, err)) {
		return false;
	}

	std::string kind_str;
	if (!RequireStringField(j, "kind", false, kind_str, err) || !ParseEnvelopeKind(kind_str, env.kind)) {
		if (err.empty()) {
			err = "unknown envelope kind: " + kind_str;
		}
		return false;
	}

	if (!RequireStringField(j, "origin", false, env.origin, err)) {
		return false;
	}

	auto route_it = j.find("route");
	if (route_it == j.end() || !route_it->is_array() || route_it->empty()) {
		err = "route must be a non-empty array of node IDs";
		return false;
	}
	env.route.reserve(route_it->size());
	for (const auto &elem : *route_it) {
		if (!elem.is_string() || elem.get_ref<const std::string &>().empty()) {
			err = "route elements must be non-empty strings";
			return false;
		}
		env.route.push_back(elem.get<std::string>());
	}

	int64_t hop = -1;
	if (!RequireIntField(j, "hop", hop, err) || hop < 0) {
		if (err.empty()) {
			err = "hop must be a non-negative integer";
		}
		return false;
	}
	env.hop = static_cast<size_t>(hop);

	if (!RequireIntField(j, "deadline_ms", env.deadline_ms, err)) {
		return false;
	}
	if (!RequireStringField(j, "principal", true, env.principal, err)) {
		return false;
	}
	if (!RequireStringField(j, "sql", true, env.sql, err)) {
		return false;
	}
	if (!RequireStringField(j, "schema_hash", true, env.schema_hash, err)) {
		return false;
	}

	int64_t batch = -1;
	if (!RequireIntField(j, "batch", batch, err)) {
		return false;
	}
	const bool valid_batch = (batch >= 0) || (env.kind == EnvelopeKind::WRITE_COMMIT && batch == -1);
	if (!valid_batch) {
		err = "batch must be a non-negative integer (or -1 for WRITE_COMMIT)";
		return false;
	}
	env.batch = batch;

	auto opk_it = j.find("origin_pubkey");
	if (opk_it != j.end()) {
		if (!opk_it->is_string()) {
			err = "non-string field: origin_pubkey";
			return false;
		}
		env.origin_pubkey = opk_it->get<std::string>();
	}

	auto tz_it = j.find("tz");
	if (tz_it != j.end()) {
		if (!tz_it->is_string()) {
			err = "non-string field: tz";
			return false;
		}
		env.tz = tz_it->get<std::string>();
	}

	auto tx_it = j.find("tx_id");
	if (tx_it != j.end()) {
		if (!tx_it->is_string()) {
			err = "non-string field: tx_id";
			return false;
		}
		env.tx_id = tx_it->get<std::string>();
	}

	if (!RequireStringField(j, "sig", true, env.sig, err)) {
		return false;
	}

	out = std::move(env);
	return true;
}

std::string EncodeEnvelopeWire(const Envelope &env) {
	return Base64UrlEncode(EncodeEnvelopeJson(env));
}

bool DecodeEnvelopeWire(const std::string &wire, Envelope &out, std::string &err) {
	err.clear();
	constexpr size_t kMaxEnvelopeWireBytes = 16U * 1024U * 1024U;
	if (wire.empty()) {
		err = "empty envelope wire payload";
		return false;
	}
	if (wire.size() > kMaxEnvelopeWireBytes) {
		err = "MESH_PAYLOAD_TOO_LARGE: envelope wire payload exceeds 16 MiB cap";
		return false;
	}
	std::vector<uint8_t> raw;
	if (!Base64UrlDecode(wire, raw)) {
		err = "invalid base64url envelope wire encoding";
		return false;
	}
	std::string json_str(raw.begin(), raw.end());
	return DecodeEnvelopeJson(json_str, out, err);
}

bool SignEnvelope(Envelope &env, const std::array<uint8_t, kEd25519PrivateKeyBytes> &private_key, std::string &err) {
	const std::string canonical = EnvelopeCanonicalBytes(env);
	return SignEd25519(private_key, canonical, env.sig, err);
}

bool VerifyEnvelopeSignature(const Envelope &env, const std::array<uint8_t, kEd25519PublicKeyBytes> &origin_pubkey) {
	if (env.sig.empty()) {
		return false;
	}
	std::vector<uint8_t> sig_bytes;
	if (!Base64UrlDecode(env.sig, sig_bytes) || sig_bytes.size() != kEd25519SignatureBytes) {
		return false;
	}
	std::array<uint8_t, kEd25519SignatureBytes> sig_arr{};
	std::copy(sig_bytes.begin(), sig_bytes.end(), sig_arr.begin());
	const std::string canonical = EnvelopeCanonicalBytes(env);
	return VerifyEd25519(origin_pubkey, reinterpret_cast<const uint8_t *>(canonical.data()), canonical.size(), sig_arr);
}

bool VerifyEnvelopeSignature(const Envelope &env, const std::string &origin_pubkey_b64url) {
	if (env.sig.empty()) {
		return false;
	}
	return VerifyEd25519(origin_pubkey_b64url, EnvelopeCanonicalBytes(env), env.sig);
}

EnvelopeValidationResult ValidateEnvelopeForHop(const Envelope &env, const std::string &self_node_id, int64_t now_ms,
                                                size_t max_hops) {
	if (env.v != kEnvelopeVersion || env.qid.empty() || env.origin.empty() || env.route.empty() ||
	    self_node_id.empty()) {
		return {EnvelopeErrorCode::MESH_MALFORMED, "MESH_MALFORMED: missing required envelope fields"};
	}

	for (const auto &node : env.route) {
		if (node.empty()) {
			return {EnvelopeErrorCode::MESH_MALFORMED, "MESH_MALFORMED: empty node ID in route"};
		}
	}

	if (env.route.front() != env.origin) {
		return {EnvelopeErrorCode::MESH_MALFORMED, "MESH_MALFORMED: route[0] must match origin"};
	}

	if (env.route.size() > max_hops + 1) {
		return {EnvelopeErrorCode::MESH_TTL_EXCEEDED, "MESH_TTL_EXCEEDED: route exceeds max_hops"};
	}

	if (env.hop >= env.route.size() || env.route[env.hop] != self_node_id) {
		return {EnvelopeErrorCode::MESH_MISROUTED, "MESH_MISROUTED: route[hop] does not match local node"};
	}

	for (size_t i = 0; i < env.hop; ++i) {
		if (env.route[i] == self_node_id) {
			return {EnvelopeErrorCode::MESH_LOOP, "MESH_LOOP: local node already visited in route[0..hop-1]"};
		}
	}

	if (now_ms >= env.deadline_ms) {
		return {EnvelopeErrorCode::MESH_DEADLINE, "MESH_DEADLINE: envelope deadline exceeded"};
	}

	return {EnvelopeErrorCode::OK, {}};
}

EnvelopeValidationResult ValidateAndVerifyEnvelope(const Envelope &env, const std::string &self_node_id,
                                                   int64_t now_ms,
                                                   const std::array<uint8_t, kEd25519PublicKeyBytes> &origin_pubkey,
                                                   size_t max_hops) {
	auto res = ValidateEnvelopeForHop(env, self_node_id, now_ms, max_hops);
	if (!res.ok()) {
		return res;
	}
	if (!VerifyEnvelopeSignature(env, origin_pubkey)) {
		return {EnvelopeErrorCode::MESH_BAD_SIGNATURE, "MESH_BAD_SIGNATURE: origin signature invalid"};
	}
	return {EnvelopeErrorCode::OK, {}};
}

bool ForwardEnvelope(Envelope &env, std::string &err) {
	err.clear();
	if (env.route.empty() || env.hop + 1 >= env.route.size()) {
		err = "cannot forward envelope past final route hop";
		return false;
	}
	++env.hop;
	return true;
}

} // namespace quack_mesh
