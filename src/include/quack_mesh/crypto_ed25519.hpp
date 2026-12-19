#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace quack_mesh {

inline constexpr size_t kEd25519PublicKeyBytes = 32;
inline constexpr size_t kEd25519PrivateKeyBytes = 32;
inline constexpr size_t kEd25519SignatureBytes = 64;
inline constexpr size_t kSha256DigestBytes = 32;

/// Scrubs sensitive bytes in memory using OpenSSL's OPENSSL_cleanse.
void SecureCleanse(void *ptr, size_t len);

/// Constant-time comparison of two byte buffers (returns false if lengths differ).
bool ConstantTimeEquals(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len);
bool ConstantTimeEquals(const std::string &a, const std::string &b);

/// Ed25519 keypair with RAII cleansing of the private key seed on destruction/move.
struct Ed25519KeyPair {
	std::array<uint8_t, kEd25519PublicKeyBytes> public_key{};
	std::array<uint8_t, kEd25519PrivateKeyBytes> private_key{};

	Ed25519KeyPair() = default;
	Ed25519KeyPair(const Ed25519KeyPair &) = default;
	Ed25519KeyPair &operator=(const Ed25519KeyPair &) = default;

	Ed25519KeyPair(Ed25519KeyPair &&other) noexcept;
	Ed25519KeyPair &operator=(Ed25519KeyPair &&other) noexcept;
	~Ed25519KeyPair();

	void Scrub();
};

/// Unpadded RFC 4648 section 5 base64url encoding/decoding.
std::string Base64UrlEncode(const uint8_t *data, size_t len);
std::string Base64UrlEncode(const std::vector<uint8_t> &data);
std::string Base64UrlEncode(const std::string &data);
bool Base64UrlDecode(const std::string &encoded, std::vector<uint8_t> &out);

/// Cryptographically secure random bytes via OpenSSL RAND_bytes.
bool RandomBytes(uint8_t *out, size_t len, std::string &err);

/// Ed25519 key generation, public key derivation, signing, and verification via OpenSSL EVP.
bool GenerateEd25519KeyPair(Ed25519KeyPair &out, std::string &err);
bool DeriveEd25519PublicKey(const std::array<uint8_t, kEd25519PrivateKeyBytes> &private_key,
                            std::array<uint8_t, kEd25519PublicKeyBytes> &public_key_out, std::string &err);

bool SignEd25519(const std::array<uint8_t, kEd25519PrivateKeyBytes> &private_key, const uint8_t *msg, size_t msg_len,
                 std::array<uint8_t, kEd25519SignatureBytes> &sig_out, std::string &err);
bool SignEd25519(const std::array<uint8_t, kEd25519PrivateKeyBytes> &private_key, const std::string &msg,
                 std::string &sig_b64url_out, std::string &err);

bool VerifyEd25519(const std::array<uint8_t, kEd25519PublicKeyBytes> &public_key, const uint8_t *msg, size_t msg_len,
                   const std::array<uint8_t, kEd25519SignatureBytes> &sig);
bool VerifyEd25519(const std::string &pubkey_b64url, const std::string &msg, const std::string &sig_b64url);

/// SHA-256 digest and 64-char lowercase hex public-key fingerprint.
bool Sha256(const uint8_t *data, size_t len, std::array<uint8_t, kSha256DigestBytes> &digest_out);
std::string KeyFingerprintSha256(const std::array<uint8_t, kEd25519PublicKeyBytes> &public_key);
bool KeyFingerprintSha256FromB64Url(const std::string &pubkey_b64url, std::string &fingerprint_out);

} // namespace quack_mesh
