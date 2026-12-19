#include "quack_mesh/invite_token.hpp"

#include <nlohmann/json.hpp>

#include <array>

namespace quack_mesh {

namespace {

using Json = nlohmann::json;

Json CanonicalJsonObject(const InviteToken &token) {
	Json j = Json::object();
	j["v"] = token.v;
	j["inviter_id"] = token.inviter_id;
	j["inviter_uri"] = token.inviter_uri;
	j["inviter_pubkey"] = token.inviter_pubkey;
	j["token_id"] = token.token_id;
	j["secret_nonce"] = token.secret_nonce;
	j["expires_ms"] = token.expires_ms;
	j["reusable"] = token.reusable;
	j["ephemeral"] = token.ephemeral;
	j["auto_approve"] = token.auto_approve;
	j["tags"] = token.tags;
	return j;
}

bool RequireNonEmptyString(const Json &obj, const char *key, std::string &out, std::string &err) {
	auto it = obj.find(key);
	if (it == obj.end() || !it->is_string() || it->get_ref<const std::string &>().empty()) {
		err = std::string("missing or invalid string field: ") + key;
		return false;
	}
	out = it->get<std::string>();
	return true;
}

bool RequireBool(const Json &obj, const char *key, bool &out, std::string &err) {
	auto it = obj.find(key);
	if (it == obj.end() || !it->is_boolean()) {
		err = std::string("missing or non-boolean field: ") + key;
		return false;
	}
	out = it->get<bool>();
	return true;
}

} // namespace

std::string InviteTokenCanonicalBytes(const InviteToken &token) {
	return CanonicalJsonObject(token).dump();
}

bool MintInviteToken(InviteToken &token, const Ed25519KeyPair &inviter_keys, std::string &encoded_out,
                     std::string &err) {
	err.clear();
	encoded_out.clear();

	if (token.v != kInviteTokenVersion) {
		err = "unsupported invite token version";
		return false;
	}
	if (token.inviter_id.empty() || token.inviter_uri.empty()) {
		err = "inviter_id and inviter_uri are required";
		return false;
	}

	const std::string expected_pubkey =
	    Base64UrlEncode(inviter_keys.public_key.data(), inviter_keys.public_key.size());
	if (token.inviter_pubkey.empty()) {
		token.inviter_pubkey = expected_pubkey;
	} else if (!ConstantTimeEquals(token.inviter_pubkey, expected_pubkey)) {
		err = "inviter_pubkey does not match inviter_keys.public_key";
		return false;
	}

	if (token.token_id.empty()) {
		std::array<uint8_t, 16> raw_id{};
		if (!RandomBytes(raw_id.data(), raw_id.size(), err)) {
			return false;
		}
		token.token_id = "tok-" + Base64UrlEncode(raw_id.data(), raw_id.size());
	}

	if (token.secret_nonce.empty()) {
		std::array<uint8_t, 24> raw_nonce{};
		if (!RandomBytes(raw_nonce.data(), raw_nonce.size(), err)) {
			return false;
		}
		token.secret_nonce = Base64UrlEncode(raw_nonce.data(), raw_nonce.size());
	}

	const std::string canonical = InviteTokenCanonicalBytes(token);
	if (!SignEd25519(inviter_keys.private_key, canonical, token.sig, err)) {
		return false;
	}

	Json full = CanonicalJsonObject(token);
	full["sig"] = token.sig;
	encoded_out = std::string(kInviteTokenPrefix) + Base64UrlEncode(full.dump());
	return true;
}

bool ParseInviteToken(const std::string &encoded, InviteToken &out, std::string &err) {
	err.clear();
	const std::string prefix(kInviteTokenPrefix);
	if (encoded.size() <= prefix.size() || encoded.compare(0, prefix.size(), prefix) != 0) {
		err = "invalid invite token prefix";
		return false;
	}

	const std::string payload_b64 = encoded.substr(prefix.size());
	std::vector<uint8_t> raw_json;
	if (!Base64UrlDecode(payload_b64, raw_json)) {
		err = "invalid base64url invite token payload";
		return false;
	}

	Json j = Json::parse(std::string(raw_json.begin(), raw_json.end()), nullptr, false);
	if (j.is_discarded() || !j.is_object()) {
		err = "invalid invite token JSON";
		return false;
	}

	auto v_it = j.find("v");
	if (v_it == j.end() || v_it->is_boolean() || !v_it->is_number_integer() ||
	    v_it->get<int64_t>() != kInviteTokenVersion) {
		err = "unsupported invite token version";
		return false;
	}

	InviteToken tok;
	tok.v = kInviteTokenVersion;

	if (!RequireNonEmptyString(j, "inviter_id", tok.inviter_id, err) ||
	    !RequireNonEmptyString(j, "inviter_uri", tok.inviter_uri, err) ||
	    !RequireNonEmptyString(j, "inviter_pubkey", tok.inviter_pubkey, err) ||
	    !RequireNonEmptyString(j, "token_id", tok.token_id, err) ||
	    !RequireNonEmptyString(j, "secret_nonce", tok.secret_nonce, err) ||
	    !RequireNonEmptyString(j, "sig", tok.sig, err)) {
		return false;
	}

	auto exp_it = j.find("expires_ms");
	if (exp_it == j.end() || exp_it->is_boolean() || !exp_it->is_number_integer()) {
		err = "missing or non-integer field: expires_ms";
		return false;
	}
	tok.expires_ms = exp_it->get<int64_t>();

	if (!RequireBool(j, "reusable", tok.reusable, err) || !RequireBool(j, "ephemeral", tok.ephemeral, err) ||
	    !RequireBool(j, "auto_approve", tok.auto_approve, err)) {
		return false;
	}

	auto tags_it = j.find("tags");
	if (tags_it == j.end() || !tags_it->is_array()) {
		err = "missing or non-array field: tags";
		return false;
	}
	tok.tags.reserve(tags_it->size());
	for (const auto &t : *tags_it) {
		if (!t.is_string()) {
			err = "tags must be strings";
			return false;
		}
		tok.tags.push_back(t.get<std::string>());
	}

	out = std::move(tok);
	return true;
}

bool VerifyInviteTokenSignature(const InviteToken &token, std::string &err) {
	err.clear();
	if (token.inviter_pubkey.empty() || token.sig.empty()) {
		err = "missing inviter_pubkey or sig";
		return false;
	}
	if (!VerifyEd25519(token.inviter_pubkey, InviteTokenCanonicalBytes(token), token.sig)) {
		err = "invite token signature verification failed";
		return false;
	}
	return true;
}

bool ValidateInviteToken(const InviteToken &token, int64_t now_ms, std::string &err) {
	if (!VerifyInviteTokenSignature(token, err)) {
		return false;
	}
	if (now_ms >= token.expires_ms) {
		err = "invite token expired";
		return false;
	}
	return true;
}

bool ParseAndVerifyInviteToken(const std::string &encoded, int64_t now_ms, InviteToken &out, std::string &err) {
	InviteToken parsed;
	if (!ParseInviteToken(encoded, parsed, err)) {
		return false;
	}
	if (!ValidateInviteToken(parsed, now_ms, err)) {
		return false;
	}
	out = std::move(parsed);
	return true;
}

} // namespace quack_mesh
