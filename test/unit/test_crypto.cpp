#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/crypto_ed25519.hpp"

#include <openssl/err.h>

#include <algorithm>
#include <array>
#include <string>
#include <vector>

using namespace quack_mesh;

TEST_CASE("Base64Url encode and decode roundtrips and validates strictly", "[crypto][base64url]") {
	SECTION("empty input") {
		std::vector<uint8_t> empty;
		REQUIRE(Base64UrlEncode(empty).empty());
		std::vector<uint8_t> decoded{1, 2, 3};
		REQUIRE(Base64UrlDecode("", decoded));
		REQUIRE(decoded.empty());
	}

	SECTION("uses URL-safe alphabet without padding across all lengths mod 3") {
		// Bytes chosen to force '+' (62) and '/' (63) in standard base64 -> '-' and '_' in base64url.
		std::vector<uint8_t> bytes = {0xfb, 0xff, 0xbf, 0x00, 0x10, 0x83, 0xef};
		for (size_t len = 1; len <= bytes.size(); ++len) {
			std::vector<uint8_t> slice(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(len));
			std::string enc = Base64UrlEncode(slice);
			REQUIRE(enc.find('+') == std::string::npos);
			REQUIRE(enc.find('/') == std::string::npos);
			REQUIRE(enc.find('=') == std::string::npos);

			std::vector<uint8_t> dec;
			REQUIRE(Base64UrlDecode(enc, dec));
			REQUIRE(dec == slice);
		}
	}

	SECTION("rejects malformed base64url inputs") {
		std::vector<uint8_t> out;
		REQUIRE_FALSE(Base64UrlDecode("a", out));          // invalid length % 4 == 1
		REQUIRE_FALSE(Base64UrlDecode("ab+d", out));       // '+' not allowed
		REQUIRE_FALSE(Base64UrlDecode("ab/d", out));       // '/' not allowed
		REQUIRE_FALSE(Base64UrlDecode("ab==", out));       // '=' padding rejected
		REQUIRE_FALSE(Base64UrlDecode("ab c", out));       // whitespace rejected
		REQUIRE_FALSE(Base64UrlDecode("AB", out));         // non-canonical trailing bits (0x41 -> trailing bits non-zero)
	}
}

TEST_CASE("Ed25519 keygen, derive, sign, verify, and scrub", "[crypto][ed25519]") {
	Ed25519KeyPair kp1;
	Ed25519KeyPair kp2;
	std::string err;

	REQUIRE(GenerateEd25519KeyPair(kp1, err));
	REQUIRE(err.empty());
	REQUIRE(GenerateEd25519KeyPair(kp2, err));
	REQUIRE(kp1.public_key != kp2.public_key);
	REQUIRE(kp1.private_key != kp2.private_key);

	std::array<uint8_t, kEd25519PublicKeyBytes> derived{};
	REQUIRE(DeriveEd25519PublicKey(kp1.private_key, derived, err));
	REQUIRE(derived == kp1.public_key);

	const std::string msg = "SELECT matnr, qty FROM mes.orders WHERE plant = 'P17'";
	std::string sig_b64;
	REQUIRE(SignEd25519(kp1.private_key, msg, sig_b64, err));
	REQUIRE(err.empty());
	REQUIRE_FALSE(sig_b64.empty());

	const std::string pub_b64 = Base64UrlEncode(kp1.public_key.data(), kp1.public_key.size());
	REQUIRE(VerifyEd25519(pub_b64, msg, sig_b64));

	SECTION("rejects tampered message") {
		std::string tampered = msg;
		tampered.back() = '8';
		REQUIRE_FALSE(VerifyEd25519(pub_b64, tampered, sig_b64));
	}

	SECTION("rejects wrong public key") {
		const std::string wrong_pub_b64 = Base64UrlEncode(kp2.public_key.data(), kp2.public_key.size());
		REQUIRE_FALSE(VerifyEd25519(wrong_pub_b64, msg, sig_b64));
	}

	SECTION("rejects tampered signature and invalid sizes") {
		std::string bad_sig = sig_b64;
		bad_sig[0] = (bad_sig[0] == 'A') ? 'B' : 'A';
		REQUIRE_FALSE(VerifyEd25519(pub_b64, msg, bad_sig));
		REQUIRE_FALSE(VerifyEd25519(pub_b64, msg, "AAAA"));
		REQUIRE_FALSE(VerifyEd25519("AAAA", msg, sig_b64));
	}

	SECTION("scrub zeroes private key buffer") {
		kp1.Scrub();
		const bool all_zero = std::all_of(kp1.private_key.begin(), kp1.private_key.end(),
		                                  [](uint8_t b) { return b == 0; });
		REQUIRE(all_zero);
	}
}

TEST_CASE("SHA-256 digest and key fingerprint", "[crypto][sha256]") {
	std::array<uint8_t, kSha256DigestBytes> digest{};
	const std::string abc = "abc";
	REQUIRE(Sha256(reinterpret_cast<const uint8_t *>(abc.data()), abc.size(), digest));

	// NIST SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
	const std::array<uint8_t, 32> expected_abc = {
	    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
	    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
	REQUIRE(digest == expected_abc);

	Ed25519KeyPair kp1;
	Ed25519KeyPair kp2;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp1, err));
	REQUIRE(GenerateEd25519KeyPair(kp2, err));

	const std::string fp1 = KeyFingerprintSha256(kp1.public_key);
	const std::string fp2 = KeyFingerprintSha256(kp2.public_key);
	REQUIRE(fp1.size() == 64);
	REQUIRE(fp2.size() == 64);
	REQUIRE(fp1 != fp2);
	for (char c : fp1) {
		REQUIRE(((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')));
	}

	std::string fp1_from_b64;
	const std::string pub1_b64 = Base64UrlEncode(kp1.public_key.data(), kp1.public_key.size());
	REQUIRE(KeyFingerprintSha256FromB64Url(pub1_b64, fp1_from_b64));
	REQUIRE(fp1_from_b64 == fp1);

	std::string dummy;
	REQUIRE_FALSE(KeyFingerprintSha256FromB64Url("not-a-32-byte-key", dummy));
}

TEST_CASE("ConstantTimeEquals behaves accurately", "[crypto][consttime]") {
	REQUIRE(ConstantTimeEquals("secret_token_123", "secret_token_123"));
	REQUIRE_FALSE(ConstantTimeEquals("secret_token_123", "secret_token_124"));
	REQUIRE_FALSE(ConstantTimeEquals("short", "longer_string"));
}

TEST_CASE("OpenSSL thread error queue stays clean across failed verify and subsequent ops", "[crypto][openssl]") {
	Ed25519KeyPair kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));

	const std::string msg = "hello mesh";
	std::array<uint8_t, kEd25519SignatureBytes> bad_sig{};
	bad_sig.fill(0x42);

	// Failed EVP_DigestVerify must leave zero stale entries on OpenSSL's thread error queue.
	REQUIRE_FALSE(
	    VerifyEd25519(kp.public_key, reinterpret_cast<const uint8_t *>(msg.data()), msg.size(), bad_sig));
	REQUIRE(ERR_peek_error() == 0);

	// Failed SHA-256 on null pointer must also leave the error queue empty.
	std::array<uint8_t, kSha256DigestBytes> digest{};
	REQUIRE_FALSE(Sha256(nullptr, 10, digest));
	REQUIRE(ERR_peek_error() == 0);

	// Even if a prior OpenSSL caller left a stale error, subsequent operations clear and succeed cleanly.
	ERR_put_error(ERR_LIB_EVP, 0, ERR_R_INTERNAL_ERROR, __FILE__, __LINE__);
	REQUIRE(ERR_peek_error() != 0);
	std::string sig_b64;
	REQUIRE(SignEd25519(kp.private_key, msg, sig_b64, err));
	REQUIRE(err.empty());
	REQUIRE(ERR_peek_error() == 0);
}
