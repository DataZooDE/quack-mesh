#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/envelope.hpp"

#include <string>
#include <vector>

using namespace quack_mesh;

namespace {

Envelope MakeSampleEnvelope() {
	Envelope env;
	env.v = 1;
	env.qid = "q-01JGX000000000000000000001";
	env.kind = EnvelopeKind::QUERY;
	env.origin = "hub";
	env.route = {"hub", "region_south", "plant_17"};
	env.hop = 0;
	env.deadline_ms = 1766050000000LL;
	env.principal = "eyJhbGciOiJFZERTQSJ9.demo";
	env.sql = "SELECT matnr, qty FROM mes.orders WHERE mat = 7";
	env.schema_hash = "sha256:abcd1234";
	env.batch = 0;
	return env;
}

} // namespace

TEST_CASE("Envelope JSON and base64url wire encode/decode roundtrip", "[envelope][codec]") {
	Ed25519KeyPair kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));

	Envelope env = MakeSampleEnvelope();
	env.hop = 1;
	env.batch = 3;
	REQUIRE(SignEnvelope(env, kp.private_key, err));

	const std::string json_str = EncodeEnvelopeJson(env);
	Envelope decoded_json;
	REQUIRE(DecodeEnvelopeJson(json_str, decoded_json, err));
	REQUIRE(decoded_json.v == env.v);
	REQUIRE(decoded_json.qid == env.qid);
	REQUIRE(decoded_json.kind == env.kind);
	REQUIRE(decoded_json.origin == env.origin);
	REQUIRE(decoded_json.route == env.route);
	REQUIRE(decoded_json.hop == env.hop);
	REQUIRE(decoded_json.deadline_ms == env.deadline_ms);
	REQUIRE(decoded_json.principal == env.principal);
	REQUIRE(decoded_json.sql == env.sql);
	REQUIRE(decoded_json.schema_hash == env.schema_hash);
	REQUIRE(decoded_json.batch == env.batch);
	REQUIRE(decoded_json.sig == env.sig);

	const std::string wire = EncodeEnvelopeWire(env);
	REQUIRE(wire.find('+') == std::string::npos);
	REQUIRE(wire.find('/') == std::string::npos);
	REQUIRE(wire.find('=') == std::string::npos);

	Envelope decoded_wire;
	REQUIRE(DecodeEnvelopeWire(wire, decoded_wire, err));
	REQUIRE(decoded_wire.qid == env.qid);
	REQUIRE(decoded_wire.sig == env.sig);
	REQUIRE(VerifyEnvelopeSignature(decoded_wire, kp.public_key));

	EnvelopeKind pk1, pk2;
	REQUIRE(ParseEnvelopeKind("PAIR_HELLO", pk1));
	REQUIRE(pk1 == EnvelopeKind::PAIR_HELLO);
	REQUIRE(EnvelopeKindToString(pk1) == "PAIR_HELLO");
	REQUIRE(ParseEnvelopeKind("PAIR_STATUS", pk2));
	REQUIRE(pk2 == EnvelopeKind::PAIR_STATUS);
	REQUIRE(EnvelopeKindToString(pk2) == "PAIR_STATUS");
}

TEST_CASE("Envelope rejects malformed JSON and invalid fields", "[envelope][codec]") {
	Envelope out;
	std::string err;

	REQUIRE_FALSE(DecodeEnvelopeJson("{not json", out, err));
	REQUIRE_FALSE(DecodeEnvelopeWire("not+valid/wire=", out, err));

	// Unsupported version
	REQUIRE_FALSE(DecodeEnvelopeJson(
	    R"({"v":2,"qid":"q1","kind":"QUERY","origin":"hub","route":["hub"],"hop":0,"deadline_ms":100,"principal":"","sql":"SELECT 1","schema_hash":"","batch":0,"sig":""})",
	    out, err));

	// Unknown kind
	REQUIRE_FALSE(DecodeEnvelopeJson(
	    R"({"v":1,"qid":"q1","kind":"BOGUS","origin":"hub","route":["hub"],"hop":0,"deadline_ms":100,"principal":"","sql":"SELECT 1","schema_hash":"","batch":0,"sig":""})",
	    out, err));

	// Negative hop
	REQUIRE_FALSE(DecodeEnvelopeJson(
	    R"({"v":1,"qid":"q1","kind":"QUERY","origin":"hub","route":["hub"],"hop":-1,"deadline_ms":100,"principal":"","sql":"SELECT 1","schema_hash":"","batch":0,"sig":""})",
	    out, err));

	// Empty route
	REQUIRE_FALSE(DecodeEnvelopeJson(
	    R"({"v":1,"qid":"q1","kind":"QUERY","origin":"hub","route":[],"hop":0,"deadline_ms":100,"principal":"","sql":"SELECT 1","schema_hash":"","batch":0,"sig":""})",
	    out, err));
}

TEST_CASE("Envelope signature covers canonical fields excluding hop and sig, surviving forwarding",
          "[envelope][crypto]") {
	Ed25519KeyPair kp;
	Ed25519KeyPair other_kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));
	REQUIRE(GenerateEd25519KeyPair(other_kp, err));

	Envelope env = MakeSampleEnvelope();
	const std::string canonical0 = EnvelopeCanonicalBytes(env);
	REQUIRE(SignEnvelope(env, kp.private_key, err));
	REQUIRE(VerifyEnvelopeSignature(env, kp.public_key));
	REQUIRE_FALSE(VerifyEnvelopeSignature(env, other_kp.public_key));

	// Forwarding increments hop without invalidating origin sig
	REQUIRE(ForwardEnvelope(env, err));
	REQUIRE(env.hop == 1);
	REQUIRE(EnvelopeCanonicalBytes(env) == canonical0);
	REQUIRE(VerifyEnvelopeSignature(env, kp.public_key));

	REQUIRE(ForwardEnvelope(env, err));
	REQUIRE(env.hop == 2);
	REQUIRE(VerifyEnvelopeSignature(env, kp.public_key));

	// Cannot forward past the final owner hop
	REQUIRE_FALSE(ForwardEnvelope(env, err));

	// Tampering any signed field invalidates signature
	{
		Envelope tampered = env;
		tampered.sql = "DROP TABLE mes.orders";
		REQUIRE_FALSE(VerifyEnvelopeSignature(tampered, kp.public_key));
	}
	{
		Envelope tampered = env;
		tampered.route.push_back("evil_node");
		REQUIRE_FALSE(VerifyEnvelopeSignature(tampered, kp.public_key));
	}
	{
		Envelope tampered = env;
		tampered.principal = "admin";
		REQUIRE_FALSE(VerifyEnvelopeSignature(tampered, kp.public_key));
	}
	{
		Envelope tampered = env;
		tampered.deadline_ms += 1000;
		REQUIRE_FALSE(VerifyEnvelopeSignature(tampered, kp.public_key));
	}
	{
		Envelope tampered = env;
		tampered.kind = EnvelopeKind::WRITE;
		REQUIRE_FALSE(VerifyEnvelopeSignature(tampered, kp.public_key));
	}
}

TEST_CASE("Envelope receiver rules: hop, loop, max_hops, deadline, and signature", "[envelope][validation]") {
	Ed25519KeyPair kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));

	const int64_t now_ms = 1766049990000LL;
	Envelope env = MakeSampleEnvelope();
	env.hop = 1;
	REQUIRE(SignEnvelope(env, kp.private_key, err));

	SECTION("valid relay hop passes") {
		auto res = ValidateAndVerifyEnvelope(env, "region_south", now_ms, kp.public_key);
		REQUIRE(res.ok());
		REQUIRE(res.code == EnvelopeErrorCode::OK);
	}

	SECTION("wrong node for route[hop] yields MESH_MISROUTED") {
		auto res = ValidateEnvelopeForHop(env, "plant_17", now_ms);
		REQUIRE_FALSE(res.ok());
		REQUIRE(res.code == EnvelopeErrorCode::MESH_MISROUTED);

		Envelope oob = env;
		oob.hop = 99;
		auto res_oob = ValidateEnvelopeForHop(oob, "region_south", now_ms);
		REQUIRE_FALSE(res_oob.ok());
		REQUIRE(res_oob.code == EnvelopeErrorCode::MESH_MISROUTED);
	}

	SECTION("self appearing in route[0..hop-1] yields MESH_LOOP") {
		Envelope looped = env;
		looped.route = {"hub", "region_south", "hub"};
		looped.hop = 2;
		auto res = ValidateEnvelopeForHop(looped, "hub", now_ms);
		REQUIRE_FALSE(res.ok());
		REQUIRE(res.code == EnvelopeErrorCode::MESH_LOOP);
	}

	SECTION("route longer than max_hops + 1 yields MESH_TTL_EXCEEDED") {
		Envelope long_route = env;
		long_route.origin = "n0";
		long_route.route = {"n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9"}; // 10 nodes = 9 hops > 8
		long_route.hop = 1;
		auto res = ValidateEnvelopeForHop(long_route, "n1", now_ms, 8);
		REQUIRE_FALSE(res.ok());
		REQUIRE(res.code == EnvelopeErrorCode::MESH_TTL_EXCEEDED);

		// Exactly max_hops + 1 nodes (9 nodes = 8 hops) is allowed
		long_route.route.pop_back();
		auto res_ok = ValidateEnvelopeForHop(long_route, "n1", now_ms, 8);
		REQUIRE(res_ok.ok());
	}

	SECTION("route[0] != origin or empty route element yields MESH_MALFORMED") {
		Envelope spoofed_origin = env;
		spoofed_origin.origin = "hub";
		spoofed_origin.route = {"attacker", "region_south", "plant_17"};
		spoofed_origin.hop = 1;
		auto res_origin = ValidateEnvelopeForHop(spoofed_origin, "region_south", now_ms);
		REQUIRE_FALSE(res_origin.ok());
		REQUIRE(res_origin.code == EnvelopeErrorCode::MESH_MALFORMED);

		Envelope empty_hop = env;
		empty_hop.route = {"hub", "", "plant_17"};
		empty_hop.hop = 2;
		auto res_empty = ValidateEnvelopeForHop(empty_hop, "plant_17", now_ms);
		REQUIRE_FALSE(res_empty.ok());
		REQUIRE(res_empty.code == EnvelopeErrorCode::MESH_MALFORMED);
	}

	SECTION("expired deadline (now_ms >= deadline_ms) yields MESH_DEADLINE") {
		auto res_eq = ValidateEnvelopeForHop(env, "region_south", env.deadline_ms);
		REQUIRE_FALSE(res_eq.ok());
		REQUIRE(res_eq.code == EnvelopeErrorCode::MESH_DEADLINE);

		auto res_past = ValidateEnvelopeForHop(env, "region_south", env.deadline_ms + 5000);
		REQUIRE_FALSE(res_past.ok());
		REQUIRE(res_past.code == EnvelopeErrorCode::MESH_DEADLINE);
	}

	SECTION("bad signature yields MESH_BAD_SIGNATURE") {
		Ed25519KeyPair wrong_kp;
		REQUIRE(GenerateEd25519KeyPair(wrong_kp, err));
		auto res = ValidateAndVerifyEnvelope(env, "region_south", now_ms, wrong_kp.public_key);
		REQUIRE_FALSE(res.ok());
		REQUIRE(res.code == EnvelopeErrorCode::MESH_BAD_SIGNATURE);
	}

	SECTION("WRITE_COMMIT allows batch = -1 while other kinds reject negative batch") {
		Envelope commit_env = env;
		commit_env.kind = EnvelopeKind::WRITE_COMMIT;
		commit_env.batch = -1;
		REQUIRE(SignEnvelope(commit_env, kp.private_key, err));
		const std::string wire = EncodeEnvelopeWire(commit_env);
		Envelope decoded;
		REQUIRE(DecodeEnvelopeWire(wire, decoded, err));
		REQUIRE(decoded.kind == EnvelopeKind::WRITE_COMMIT);
		REQUIRE(decoded.batch == -1);
		REQUIRE(VerifyEnvelopeSignature(decoded, kp.public_key));

		Envelope bad_query = env;
		bad_query.kind = EnvelopeKind::QUERY;
		bad_query.batch = -1;
		const std::string bad_json = EncodeEnvelopeJson(bad_query);
		Envelope bad_decoded;
		REQUIRE_FALSE(DecodeEnvelopeJson(bad_json, bad_decoded, err));
	}

	SECTION("oversized envelope wire payload rejected by DecodeEnvelopeWire (LOW-02)") {
		const std::string huge_wire(17U * 1024U * 1024U, 'A');
		Envelope decoded;
		REQUIRE_FALSE(DecodeEnvelopeWire(huge_wire, decoded, err));
	}
}

TEST_CASE("Envelope optional origin_pubkey preserves backward compatibility and is covered by signature",
          "[envelope][dns][crypto]") {
	Ed25519KeyPair kp;
	Ed25519KeyPair other_kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));
	REQUIRE(GenerateEd25519KeyPair(other_kp, err));

	const std::string pk_b64 = Base64UrlEncode(kp.public_key.data(), kp.public_key.size());
	const std::string other_pk_b64 = Base64UrlEncode(other_kp.public_key.data(), other_kp.public_key.size());

	// Empty origin_pubkey is omitted from JSON and canonical bytes (backward-compatible)
	Envelope legacy = MakeSampleEnvelope();
	REQUIRE(legacy.origin_pubkey.empty());
	REQUIRE(SignEnvelope(legacy, kp.private_key, err));
	const std::string legacy_json = EncodeEnvelopeJson(legacy);
	REQUIRE(legacy_json.find("origin_pubkey") == std::string::npos);
	REQUIRE(EnvelopeCanonicalBytes(legacy).find("origin_pubkey") == std::string::npos);

	Envelope legacy_decoded;
	REQUIRE(DecodeEnvelopeJson(legacy_json, legacy_decoded, err));
	REQUIRE(legacy_decoded.origin_pubkey.empty());
	REQUIRE(VerifyEnvelopeSignature(legacy_decoded, kp.public_key));

	// Non-empty origin_pubkey roundtrips and is covered by canonical signature
	Envelope dns_env = MakeSampleEnvelope();
	dns_env.origin_pubkey = pk_b64;
	REQUIRE(SignEnvelope(dns_env, kp.private_key, err));
	const std::string dns_json = EncodeEnvelopeJson(dns_env);
	REQUIRE(dns_json.find("\"origin_pubkey\":\"" + pk_b64 + "\"") != std::string::npos);

	Envelope dns_decoded;
	REQUIRE(DecodeEnvelopeJson(dns_json, dns_decoded, err));
	REQUIRE(dns_decoded.origin_pubkey == pk_b64);
	REQUIRE(VerifyEnvelopeSignature(dns_decoded, kp.public_key));

	// Tampering, stripping, or injecting origin_pubkey invalidates signature
	Envelope tampered = dns_decoded;
	tampered.origin_pubkey = other_pk_b64;
	REQUIRE_FALSE(VerifyEnvelopeSignature(tampered, kp.public_key));

	Envelope stripped = dns_decoded;
	stripped.origin_pubkey.clear();
	REQUIRE_FALSE(VerifyEnvelopeSignature(stripped, kp.public_key));

	Envelope injected = legacy_decoded;
	injected.origin_pubkey = pk_b64;
	REQUIRE_FALSE(VerifyEnvelopeSignature(injected, kp.public_key));

	// Non-string origin_pubkey rejected on decode
	Envelope bad;
	REQUIRE_FALSE(DecodeEnvelopeJson(
	    R"({"v":1,"qid":"q1","kind":"QUERY","origin":"hub","origin_pubkey":123,"route":["hub"],"hop":0,"deadline_ms":100,"principal":"","sql":"SELECT 1","schema_hash":"","batch":0,"sig":""})",
	    bad, err));
}

TEST_CASE("Envelope optional tz preserves backward compatibility and is covered by signature",
          "[envelope][tz][crypto]") {
	Ed25519KeyPair kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));

	// Empty tz is omitted from JSON and canonical bytes (backward-compatible)
	Envelope legacy = MakeSampleEnvelope();
	REQUIRE(legacy.tz.empty());
	REQUIRE(SignEnvelope(legacy, kp.private_key, err));
	const std::string legacy_json = EncodeEnvelopeJson(legacy);
	REQUIRE(legacy_json.find("\"tz\"") == std::string::npos);
	REQUIRE(EnvelopeCanonicalBytes(legacy).find("\"tz\"") == std::string::npos);

	Envelope legacy_decoded;
	REQUIRE(DecodeEnvelopeJson(legacy_json, legacy_decoded, err));
	REQUIRE(legacy_decoded.tz.empty());
	REQUIRE(VerifyEnvelopeSignature(legacy_decoded, kp.public_key));

	// Non-empty tz roundtrips via JSON and wire and is covered by canonical signature
	Envelope tz_env = MakeSampleEnvelope();
	tz_env.tz = "America/New_York";
	REQUIRE(SignEnvelope(tz_env, kp.private_key, err));
	const std::string tz_json = EncodeEnvelopeJson(tz_env);
	REQUIRE(tz_json.find("\"tz\":\"America/New_York\"") != std::string::npos);

	Envelope tz_decoded;
	REQUIRE(DecodeEnvelopeWire(EncodeEnvelopeWire(tz_env), tz_decoded, err));
	REQUIRE(tz_decoded.tz == "America/New_York");
	REQUIRE(VerifyEnvelopeSignature(tz_decoded, kp.public_key));

	// Tampering, stripping, or injecting tz invalidates signature
	Envelope tampered = tz_decoded;
	tampered.tz = "Asia/Tokyo";
	REQUIRE_FALSE(VerifyEnvelopeSignature(tampered, kp.public_key));

	Envelope stripped = tz_decoded;
	stripped.tz.clear();
	REQUIRE_FALSE(VerifyEnvelopeSignature(stripped, kp.public_key));

	Envelope injected = legacy_decoded;
	injected.tz = "UTC";
	REQUIRE_FALSE(VerifyEnvelopeSignature(injected, kp.public_key));

	// Non-string tz rejected on decode
	Envelope bad;
	REQUIRE_FALSE(DecodeEnvelopeJson(
	    R"({"v":1,"qid":"q1","kind":"QUERY","origin":"hub","tz":42,"route":["hub"],"hop":0,"deadline_ms":100,"principal":"","sql":"SELECT 1","schema_hash":"","batch":0,"sig":""})",
	    bad, err));
}

TEST_CASE("Envelope TX kinds and optional tx_id preserve backward compatibility and signature integrity",
          "[envelope][tx][crypto]") {
	Ed25519KeyPair kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));

	// TX_BEGIN / TX_COMMIT / TX_ROLLBACK kind parsing & stringification
	for (const auto &pair : std::vector<std::pair<EnvelopeKind, std::string>>{
	         {EnvelopeKind::TX_BEGIN, "TX_BEGIN"},
	         {EnvelopeKind::TX_COMMIT, "TX_COMMIT"},
	         {EnvelopeKind::TX_ROLLBACK, "TX_ROLLBACK"}}) {
		REQUIRE(EnvelopeKindToString(pair.first) == pair.second);
		EnvelopeKind parsed;
		REQUIRE(ParseEnvelopeKind(pair.second, parsed));
		REQUIRE(parsed == pair.first);
	}

	// Legacy empty tx_id is omitted from JSON and canonical bytes (100% wire backwards-compatible)
	Envelope legacy = MakeSampleEnvelope();
	REQUIRE(legacy.tx_id.empty());
	REQUIRE(SignEnvelope(legacy, kp.private_key, err));
	const std::string legacy_json = EncodeEnvelopeJson(legacy);
	REQUIRE(legacy_json.find("\"tx_id\"") == std::string::npos);
	REQUIRE(EnvelopeCanonicalBytes(legacy).find("\"tx_id\"") == std::string::npos);

	Envelope legacy_decoded;
	REQUIRE(DecodeEnvelopeJson(legacy_json, legacy_decoded, err));
	REQUIRE(legacy_decoded.tx_id.empty());
	REQUIRE(VerifyEnvelopeSignature(legacy_decoded, kp.public_key));

	// Non-empty tx_id round-trips via JSON and base64url wire, survives hop forwarding, and is covered by signature
	Envelope tx_env = MakeSampleEnvelope();
	tx_env.kind = EnvelopeKind::TX_BEGIN;
	tx_env.tx_id = "tx-01JGX000000000000000000099";
	tx_env.sql = "";
	REQUIRE(SignEnvelope(tx_env, kp.private_key, err));
	const std::string tx_json = EncodeEnvelopeJson(tx_env);
	REQUIRE(tx_json.find("\"kind\":\"TX_BEGIN\"") != std::string::npos);
	REQUIRE(tx_json.find("\"tx_id\":\"tx-01JGX000000000000000000099\"") != std::string::npos);

	REQUIRE(ForwardEnvelope(tx_env, err));
	Envelope tx_decoded;
	REQUIRE(DecodeEnvelopeWire(EncodeEnvelopeWire(tx_env), tx_decoded, err));
	REQUIRE(tx_decoded.kind == EnvelopeKind::TX_BEGIN);
	REQUIRE(tx_decoded.tx_id == "tx-01JGX000000000000000000099");
	REQUIRE(tx_decoded.hop == 1);
	REQUIRE(VerifyEnvelopeSignature(tx_decoded, kp.public_key));

	// Tampering, stripping, or injecting tx_id invalidates Ed25519 signature
	Envelope tampered = tx_decoded;
	tampered.tx_id = "tx-hijacked";
	REQUIRE_FALSE(VerifyEnvelopeSignature(tampered, kp.public_key));

	Envelope stripped = tx_decoded;
	stripped.tx_id.clear();
	REQUIRE_FALSE(VerifyEnvelopeSignature(stripped, kp.public_key));

	Envelope injected = legacy_decoded;
	injected.tx_id = "tx-injected";
	REQUIRE_FALSE(VerifyEnvelopeSignature(injected, kp.public_key));

	// Non-string tx_id rejected on decode
	Envelope bad;
	REQUIRE_FALSE(DecodeEnvelopeJson(
	    R"({"v":1,"qid":"q1","kind":"TX_BEGIN","origin":"hub","tx_id":999,"route":["hub"],"hop":0,"deadline_ms":100,"principal":"","sql":"","schema_hash":"","batch":0,"sig":""})",
	    bad, err));
}
