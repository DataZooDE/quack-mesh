#include "quack_mesh/crypto_ed25519.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <limits>
#include <memory>

namespace quack_mesh {

namespace {

struct EvpPkeyDeleter {
	void operator()(EVP_PKEY *p) const noexcept {
		EVP_PKEY_free(p);
	}
};

struct EvpPkeyCtxDeleter {
	void operator()(EVP_PKEY_CTX *c) const noexcept {
		EVP_PKEY_CTX_free(c);
	}
};

struct EvpMdCtxDeleter {
	void operator()(EVP_MD_CTX *c) const noexcept {
		EVP_MD_CTX_free(c);
	}
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

std::string LastOpenSslError(const char *context) {
	unsigned long code = ERR_get_error();
	ERR_clear_error();
	if (code == 0) {
		return std::string(context) + ": OpenSSL error";
	}
	char buf[256] = {};
	ERR_error_string_n(code, buf, sizeof(buf));
	return std::string(context) + ": " + buf;
}

int DecodeBase64UrlChar(unsigned char c) {
	if (c >= 'A' && c <= 'Z') {
		return c - 'A';
	}
	if (c >= 'a' && c <= 'z') {
		return 26 + (c - 'a');
	}
	if (c >= '0' && c <= '9') {
		return 52 + (c - '0');
	}
	if (c == '-') {
		return 62;
	}
	if (c == '_') {
		return 63;
	}
	return -1;
}

} // namespace

void SecureCleanse(void *ptr, size_t len) {
	if (ptr != nullptr && len > 0) {
		OPENSSL_cleanse(ptr, len);
	}
}

bool ConstantTimeEquals(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
	if (a_len != b_len) {
		return false;
	}
	if (a_len == 0) {
		return true;
	}
	if (a == nullptr || b == nullptr) {
		return false;
	}
	return CRYPTO_memcmp(a, b, a_len) == 0;
}

bool ConstantTimeEquals(const std::string &a, const std::string &b) {
	return ConstantTimeEquals(reinterpret_cast<const uint8_t *>(a.data()), a.size(),
	                          reinterpret_cast<const uint8_t *>(b.data()), b.size());
}

Ed25519KeyPair::Ed25519KeyPair(Ed25519KeyPair &&other) noexcept
    : public_key(other.public_key), private_key(other.private_key) {
	other.Scrub();
}

Ed25519KeyPair &Ed25519KeyPair::operator=(Ed25519KeyPair &&other) noexcept {
	if (this != &other) {
		Scrub();
		public_key = other.public_key;
		private_key = other.private_key;
		other.Scrub();
	}
	return *this;
}

Ed25519KeyPair::~Ed25519KeyPair() {
	Scrub();
}

void Ed25519KeyPair::Scrub() {
	SecureCleanse(private_key.data(), private_key.size());
}

std::string Base64UrlEncode(const uint8_t *data, size_t len) {
	static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	if (data == nullptr || len == 0) {
		return {};
	}

	std::string out;
	out.reserve(((len + 2) / 3) * 4);

	size_t i = 0;
	while (i + 3 <= len) {
		uint32_t triple = (static_cast<uint32_t>(data[i]) << 16) | (static_cast<uint32_t>(data[i + 1]) << 8) |
		                  static_cast<uint32_t>(data[i + 2]);
		out.push_back(kAlphabet[(triple >> 18) & 0x3F]);
		out.push_back(kAlphabet[(triple >> 12) & 0x3F]);
		out.push_back(kAlphabet[(triple >> 6) & 0x3F]);
		out.push_back(kAlphabet[triple & 0x3F]);
		i += 3;
	}

	const size_t rem = len - i;
	if (rem == 1) {
		uint32_t val = static_cast<uint32_t>(data[i]) << 16;
		out.push_back(kAlphabet[(val >> 18) & 0x3F]);
		out.push_back(kAlphabet[(val >> 12) & 0x3F]);
	} else if (rem == 2) {
		uint32_t val = (static_cast<uint32_t>(data[i]) << 16) | (static_cast<uint32_t>(data[i + 1]) << 8);
		out.push_back(kAlphabet[(val >> 18) & 0x3F]);
		out.push_back(kAlphabet[(val >> 12) & 0x3F]);
		out.push_back(kAlphabet[(val >> 6) & 0x3F]);
	}
	return out;
}

std::string Base64UrlEncode(const std::vector<uint8_t> &data) {
	return Base64UrlEncode(data.data(), data.size());
}

std::string Base64UrlEncode(const std::string &data) {
	return Base64UrlEncode(reinterpret_cast<const uint8_t *>(data.data()), data.size());
}

bool Base64UrlDecode(const std::string &encoded, std::vector<uint8_t> &out) {
	out.clear();
	if (encoded.empty()) {
		return true;
	}
	if (encoded.size() % 4 == 1) {
		return false;
	}

	std::vector<uint8_t> decoded;
	decoded.reserve((encoded.size() / 4) * 3 + 2);

	size_t i = 0;
	while (i + 4 <= encoded.size()) {
		int v0 = DecodeBase64UrlChar(static_cast<unsigned char>(encoded[i]));
		int v1 = DecodeBase64UrlChar(static_cast<unsigned char>(encoded[i + 1]));
		int v2 = DecodeBase64UrlChar(static_cast<unsigned char>(encoded[i + 2]));
		int v3 = DecodeBase64UrlChar(static_cast<unsigned char>(encoded[i + 3]));
		if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
			return false;
		}
		uint32_t triple = (static_cast<uint32_t>(v0) << 18) | (static_cast<uint32_t>(v1) << 12) |
		                  (static_cast<uint32_t>(v2) << 6) | static_cast<uint32_t>(v3);
		decoded.push_back(static_cast<uint8_t>((triple >> 16) & 0xFF));
		decoded.push_back(static_cast<uint8_t>((triple >> 8) & 0xFF));
		decoded.push_back(static_cast<uint8_t>(triple & 0xFF));
		i += 4;
	}

	const size_t rem = encoded.size() - i;
	if (rem == 2) {
		int v0 = DecodeBase64UrlChar(static_cast<unsigned char>(encoded[i]));
		int v1 = DecodeBase64UrlChar(static_cast<unsigned char>(encoded[i + 1]));
		if (v0 < 0 || v1 < 0 || (v1 & 0x0F) != 0) {
			return false;
		}
		uint32_t val = (static_cast<uint32_t>(v0) << 18) | (static_cast<uint32_t>(v1) << 12);
		decoded.push_back(static_cast<uint8_t>((val >> 16) & 0xFF));
	} else if (rem == 3) {
		int v0 = DecodeBase64UrlChar(static_cast<unsigned char>(encoded[i]));
		int v1 = DecodeBase64UrlChar(static_cast<unsigned char>(encoded[i + 1]));
		int v2 = DecodeBase64UrlChar(static_cast<unsigned char>(encoded[i + 2]));
		if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) != 0) {
			return false;
		}
		uint32_t val =
		    (static_cast<uint32_t>(v0) << 18) | (static_cast<uint32_t>(v1) << 12) | (static_cast<uint32_t>(v2) << 6);
		decoded.push_back(static_cast<uint8_t>((val >> 16) & 0xFF));
		decoded.push_back(static_cast<uint8_t>((val >> 8) & 0xFF));
	}

	out = std::move(decoded);
	return true;
}

bool RandomBytes(uint8_t *out, size_t len, std::string &err) {
	err.clear();
	ERR_clear_error();
	if (len == 0) {
		return true;
	}
	if (out == nullptr || len > static_cast<size_t>(std::numeric_limits<int>::max())) {
		err = "invalid random byte buffer";
		return false;
	}
	if (RAND_bytes(out, static_cast<int>(len)) != 1) {
		err = LastOpenSslError("RAND_bytes");
		return false;
	}
	return true;
}

bool GenerateEd25519KeyPair(Ed25519KeyPair &out, std::string &err) {
	err.clear();
	ERR_clear_error();
	out.Scrub();
	out.public_key.fill(0);

	EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
	if (!ctx) {
		err = LastOpenSslError("EVP_PKEY_CTX_new_id");
		return false;
	}
	if (EVP_PKEY_keygen_init(ctx.get()) <= 0) {
		err = LastOpenSslError("EVP_PKEY_keygen_init");
		return false;
	}

	EVP_PKEY *raw_pkey = nullptr;
	if (EVP_PKEY_keygen(ctx.get(), &raw_pkey) <= 0 || raw_pkey == nullptr) {
		err = LastOpenSslError("EVP_PKEY_keygen");
		return false;
	}
	EvpPkeyPtr pkey(raw_pkey);

	size_t pub_len = out.public_key.size();
	size_t priv_len = out.private_key.size();
	if (EVP_PKEY_get_raw_public_key(pkey.get(), out.public_key.data(), &pub_len) != 1 ||
	    pub_len != kEd25519PublicKeyBytes) {
		out.Scrub();
		err = LastOpenSslError("EVP_PKEY_get_raw_public_key");
		return false;
	}
	if (EVP_PKEY_get_raw_private_key(pkey.get(), out.private_key.data(), &priv_len) != 1 ||
	    priv_len != kEd25519PrivateKeyBytes) {
		out.Scrub();
		err = LastOpenSslError("EVP_PKEY_get_raw_private_key");
		return false;
	}
	return true;
}

bool DeriveEd25519PublicKey(const std::array<uint8_t, kEd25519PrivateKeyBytes> &private_key,
                            std::array<uint8_t, kEd25519PublicKeyBytes> &public_key_out, std::string &err) {
	err.clear();
	ERR_clear_error();
	public_key_out.fill(0);

	EvpPkeyPtr pkey(
	    EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, private_key.data(), private_key.size()));
	if (!pkey) {
		err = LastOpenSslError("EVP_PKEY_new_raw_private_key");
		return false;
	}
	size_t pub_len = public_key_out.size();
	if (EVP_PKEY_get_raw_public_key(pkey.get(), public_key_out.data(), &pub_len) != 1 ||
	    pub_len != kEd25519PublicKeyBytes) {
		err = LastOpenSslError("EVP_PKEY_get_raw_public_key");
		return false;
	}
	return true;
}

bool SignEd25519(const std::array<uint8_t, kEd25519PrivateKeyBytes> &private_key, const uint8_t *msg, size_t msg_len,
                 std::array<uint8_t, kEd25519SignatureBytes> &sig_out, std::string &err) {
	err.clear();
	ERR_clear_error();
	sig_out.fill(0);
	if (msg == nullptr && msg_len > 0) {
		err = "null message pointer with non-zero length";
		return false;
	}

	EvpPkeyPtr pkey(
	    EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, private_key.data(), private_key.size()));
	if (!pkey) {
		err = LastOpenSslError("EVP_PKEY_new_raw_private_key");
		return false;
	}

	EvpMdCtxPtr md_ctx(EVP_MD_CTX_new());
	if (!md_ctx) {
		err = LastOpenSslError("EVP_MD_CTX_new");
		return false;
	}
	if (EVP_DigestSignInit(md_ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
		err = LastOpenSslError("EVP_DigestSignInit");
		return false;
	}

	size_t sig_len = sig_out.size();
	static constexpr uint8_t kEmptyByte = 0;
	const uint8_t *msg_ptr = (msg_len == 0 && msg == nullptr) ? &kEmptyByte : msg;
	if (EVP_DigestSign(md_ctx.get(), sig_out.data(), &sig_len, msg_ptr, msg_len) != 1 ||
	    sig_len != kEd25519SignatureBytes) {
		sig_out.fill(0);
		err = LastOpenSslError("EVP_DigestSign");
		return false;
	}
	return true;
}

bool SignEd25519(const std::array<uint8_t, kEd25519PrivateKeyBytes> &private_key, const std::string &msg,
                 std::string &sig_b64url_out, std::string &err) {
	sig_b64url_out.clear();
	std::array<uint8_t, kEd25519SignatureBytes> sig{};
	if (!SignEd25519(private_key, reinterpret_cast<const uint8_t *>(msg.data()), msg.size(), sig, err)) {
		return false;
	}
	sig_b64url_out = Base64UrlEncode(sig.data(), sig.size());
	return true;
}

bool VerifyEd25519(const std::array<uint8_t, kEd25519PublicKeyBytes> &public_key, const uint8_t *msg, size_t msg_len,
                   const std::array<uint8_t, kEd25519SignatureBytes> &sig) {
	if (msg == nullptr && msg_len > 0) {
		return false;
	}
	ERR_clear_error();

	EvpPkeyPtr pkey(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, public_key.data(), public_key.size()));
	if (!pkey) {
		ERR_clear_error();
		return false;
	}

	EvpMdCtxPtr md_ctx(EVP_MD_CTX_new());
	if (!md_ctx) {
		ERR_clear_error();
		return false;
	}
	if (EVP_DigestVerifyInit(md_ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
		ERR_clear_error();
		return false;
	}

	static constexpr uint8_t kEmptyByte = 0;
	const uint8_t *msg_ptr = (msg_len == 0 && msg == nullptr) ? &kEmptyByte : msg;
	const int rc = EVP_DigestVerify(md_ctx.get(), sig.data(), sig.size(), msg_ptr, msg_len);
	if (rc != 1) {
		ERR_clear_error();
		return false;
	}
	return true;
}

bool VerifyEd25519(const std::string &pubkey_b64url, const std::string &msg, const std::string &sig_b64url) {
	std::vector<uint8_t> pub_bytes;
	std::vector<uint8_t> sig_bytes;
	if (!Base64UrlDecode(pubkey_b64url, pub_bytes) || pub_bytes.size() != kEd25519PublicKeyBytes) {
		return false;
	}
	if (!Base64UrlDecode(sig_b64url, sig_bytes) || sig_bytes.size() != kEd25519SignatureBytes) {
		return false;
	}

	std::array<uint8_t, kEd25519PublicKeyBytes> pub_arr{};
	std::array<uint8_t, kEd25519SignatureBytes> sig_arr{};
	std::copy(pub_bytes.begin(), pub_bytes.end(), pub_arr.begin());
	std::copy(sig_bytes.begin(), sig_bytes.end(), sig_arr.begin());
	return VerifyEd25519(pub_arr, reinterpret_cast<const uint8_t *>(msg.data()), msg.size(), sig_arr);
}

bool Sha256(const uint8_t *data, size_t len, std::array<uint8_t, kSha256DigestBytes> &digest_out) {
	digest_out.fill(0);
	if (data == nullptr && len > 0) {
		return false;
	}
	ERR_clear_error();

	EvpMdCtxPtr md_ctx(EVP_MD_CTX_new());
	if (!md_ctx) {
		ERR_clear_error();
		return false;
	}
	if (EVP_DigestInit_ex(md_ctx.get(), EVP_sha256(), nullptr) != 1) {
		ERR_clear_error();
		return false;
	}
	if (len > 0 && EVP_DigestUpdate(md_ctx.get(), data, len) != 1) {
		ERR_clear_error();
		return false;
	}
	unsigned int out_len = 0;
	if (EVP_DigestFinal_ex(md_ctx.get(), digest_out.data(), &out_len) != 1 || out_len != kSha256DigestBytes) {
		digest_out.fill(0);
		ERR_clear_error();
		return false;
	}
	return true;
}

std::string KeyFingerprintSha256(const std::array<uint8_t, kEd25519PublicKeyBytes> &public_key) {
	static constexpr char kHex[] = "0123456789abcdef";
	std::array<uint8_t, kSha256DigestBytes> digest{};
	if (!Sha256(public_key.data(), public_key.size(), digest)) {
		return {};
	}
	std::string hex;
	hex.reserve(kSha256DigestBytes * 2);
	for (uint8_t byte : digest) {
		hex.push_back(kHex[(byte >> 4) & 0x0F]);
		hex.push_back(kHex[byte & 0x0F]);
	}
	return hex;
}

bool KeyFingerprintSha256FromB64Url(const std::string &pubkey_b64url, std::string &fingerprint_out) {
	fingerprint_out.clear();
	std::vector<uint8_t> pub_bytes;
	if (!Base64UrlDecode(pubkey_b64url, pub_bytes) || pub_bytes.size() != kEd25519PublicKeyBytes) {
		return false;
	}
	std::array<uint8_t, kEd25519PublicKeyBytes> pub_arr{};
	std::copy(pub_bytes.begin(), pub_bytes.end(), pub_arr.begin());
	fingerprint_out = KeyFingerprintSha256(pub_arr);
	return !fingerprint_out.empty();
}

} // namespace quack_mesh
