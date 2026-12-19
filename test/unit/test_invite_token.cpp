#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/invite_token.hpp"

#include <string>
#include <vector>

using namespace quack_mesh;

TEST_CASE("Invite token mint, parse, and verify roundtrips all fields", "[invite_token]") {
	Ed25519KeyPair inviter;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(inviter, err));

	InviteToken tok;
	tok.v = 1;
	tok.inviter_id = "hub";
	tok.inviter_uri = "quack:hub.internal:9494";
	tok.expires_ms = 1766050900000LL;
	tok.reusable = true;
	tok.ephemeral = true;
	tok.auto_approve = false;
	tok.tags = {"plant", "eu-central"};

	std::string encoded;
	REQUIRE(MintInviteToken(tok, inviter, encoded, err));
	REQUIRE(err.empty());
	REQUIRE(encoded.rfind("qmesh-join-v1-", 0) == 0);
	REQUIRE_FALSE(tok.token_id.empty());
	REQUIRE_FALSE(tok.secret_nonce.empty());
	REQUIRE_FALSE(tok.sig.empty());
	REQUIRE(tok.inviter_pubkey == Base64UrlEncode(inviter.public_key.data(), inviter.public_key.size()));

	const int64_t now_ms = 1766050000000LL;
	InviteToken parsed;
	REQUIRE(ParseAndVerifyInviteToken(encoded, now_ms, parsed, err));
	REQUIRE(parsed.v == 1);
	REQUIRE(parsed.inviter_id == "hub");
	REQUIRE(parsed.inviter_uri == "quack:hub.internal:9494");
	REQUIRE(parsed.inviter_pubkey == tok.inviter_pubkey);
	REQUIRE(parsed.token_id == tok.token_id);
	REQUIRE(parsed.secret_nonce == tok.secret_nonce);
	REQUIRE(parsed.expires_ms == tok.expires_ms);
	REQUIRE(parsed.reusable == true);
	REQUIRE(parsed.ephemeral == true);
	REQUIRE(parsed.auto_approve == false);
	REQUIRE(parsed.tags == std::vector<std::string>{"plant", "eu-central"});
	REQUIRE(parsed.sig == tok.sig);
}

TEST_CASE("Invite token mint generates unique nonces and token IDs", "[invite_token]") {
	Ed25519KeyPair inviter;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(inviter, err));

	InviteToken t1;
	t1.inviter_id = "hub";
	t1.inviter_uri = "quack:hub.internal:9494";
	t1.expires_ms = 1766050900000LL;

	InviteToken t2 = t1;
	std::string enc1, enc2;
	REQUIRE(MintInviteToken(t1, inviter, enc1, err));
	REQUIRE(MintInviteToken(t2, inviter, enc2, err));
	REQUIRE(t1.token_id != t2.token_id);
	REQUIRE(t1.secret_nonce != t2.secret_nonce);
	REQUIRE(enc1 != enc2);
}

TEST_CASE("Invite token rejects expired tokens and tampered fields", "[invite_token][security]") {
	Ed25519KeyPair inviter;
	Ed25519KeyPair attacker;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(inviter, err));
	REQUIRE(GenerateEd25519KeyPair(attacker, err));

	InviteToken tok;
	tok.inviter_id = "hub";
	tok.inviter_uri = "quack:hub.internal:9494";
	tok.token_id = "tok-fixed-01";
	tok.secret_nonce = "nonce-fixed-01";
	tok.expires_ms = 1766050900000LL;
	tok.reusable = false;
	tok.ephemeral = false;
	tok.auto_approve = true;
	tok.tags = {"edge"};

	std::string encoded;
	REQUIRE(MintInviteToken(tok, inviter, encoded, err));

	SECTION("expiry boundary and past expiry rejected") {
		InviteToken out;
		REQUIRE_FALSE(ParseAndVerifyInviteToken(encoded, tok.expires_ms, out, err));
		REQUIRE_FALSE(ParseAndVerifyInviteToken(encoded, tok.expires_ms + 1, out, err));
	}

	SECTION("tampered base64url payload rejected") {
		std::string tampered = encoded;
		const size_t idx = std::string(kInviteTokenPrefix).size() + 4;
		tampered[idx] = (tampered[idx] == 'A') ? 'B' : 'A';
		InviteToken out;
		REQUIRE_FALSE(ParseAndVerifyInviteToken(tampered, 1766050000000LL, out, err));
	}

	SECTION("tampered field on parsed token fails signature verification") {
		InviteToken tampered = tok;
		tampered.auto_approve = false;
		REQUIRE_FALSE(VerifyInviteTokenSignature(tampered, err));

		tampered = tok;
		tampered.tags.push_back("admin");
		REQUIRE_FALSE(VerifyInviteTokenSignature(tampered, err));

		tampered = tok;
		tampered.inviter_pubkey = Base64UrlEncode(attacker.public_key.data(), attacker.public_key.size());
		REQUIRE_FALSE(VerifyInviteTokenSignature(tampered, err));
	}

	SECTION("wrong prefix or malformed payload rejected") {
		InviteToken out;
		REQUIRE_FALSE(ParseInviteToken("qmesh-join-v2-abc", out, err));
		REQUIRE_FALSE(ParseInviteToken("qmesh-join-v1-", out, err));
		REQUIRE_FALSE(ParseInviteToken("qmesh-join-v1-not+valid/", out, err));
		REQUIRE_FALSE(ParseInviteToken(std::string(kInviteTokenPrefix) + Base64UrlEncode("{}"), out, err));
	}
}
