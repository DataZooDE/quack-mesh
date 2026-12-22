#pragma once

#include "quack_mesh/crypto_ed25519.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace quack_mesh {

inline constexpr int32_t kEnvelopeVersion = 1;
inline constexpr size_t kDefaultMaxHops = 8;

enum class EnvelopeKind {
	QUERY,
	WRITE,
	WRITE_STAGE,
	WRITE_COMMIT,
	TX_BEGIN,
	TX_COMMIT,
	TX_ROLLBACK,
	CATALOG,
	STATS,
	LSDB_DELTA,
	TRACE,
	PING,
	PAIR_HELLO,
	PAIR_STATUS
};

std::string EnvelopeKindToString(EnvelopeKind kind);
bool ParseEnvelopeKind(const std::string &s, EnvelopeKind &out);

enum class EnvelopeErrorCode {
	OK = 0,
	MESH_MALFORMED,
	MESH_MISROUTED,
	MESH_LOOP,
	MESH_TTL_EXCEEDED,
	MESH_DEADLINE,
	MESH_BAD_SIGNATURE
};

std::string EnvelopeErrorCodeToString(EnvelopeErrorCode code);

struct EnvelopeValidationResult {
	EnvelopeErrorCode code = EnvelopeErrorCode::OK;
	std::string message;

	bool ok() const {
		return code == EnvelopeErrorCode::OK;
	}
};

/// Wire envelope per HLD section 8.2.
struct Envelope {
	int32_t v = kEnvelopeVersion;
	std::string qid;
	EnvelopeKind kind = EnvelopeKind::QUERY;
	std::string origin;
	std::vector<std::string> route;
	size_t hop = 0;
	int64_t deadline_ms = 0;
	std::string principal;
	std::string sql;
	std::string schema_hash;
	int64_t batch = 0;
	/// Optional base64url-encoded 32-byte Ed25519 pubkey for first-contact TOFU/OAuth flat-DNS pinning.
	/// Omitted from canonical JSON & wire JSON when empty for full backward compatibility.
	std::string origin_pubkey;
	/// Optional coordinator session TimeZone (e.g., "America/New_York").
	/// Omitted from canonical JSON & wire JSON when empty for full backward compatibility.
	std::string tz;
	/// Optional owner-side explicit transaction session ID (Wave 3 Feature C).
	/// Omitted from canonical JSON & wire JSON when empty for full backward compatibility.
	std::string tx_id;
	std::string sig;
};

/// Canonical compact sorted-key JSON over all envelope fields except `hop` and `sig`.
std::string EnvelopeCanonicalBytes(const Envelope &env);

/// JSON and base64url wire codecs.
std::string EncodeEnvelopeJson(const Envelope &env);
bool DecodeEnvelopeJson(const std::string &json_str, Envelope &out, std::string &err);

std::string EncodeEnvelopeWire(const Envelope &env);
bool DecodeEnvelopeWire(const std::string &wire, Envelope &out, std::string &err);

/// Signs `EnvelopeCanonicalBytes(env)` with the origin's Ed25519 private key.
bool SignEnvelope(Envelope &env, const std::array<uint8_t, kEd25519PrivateKeyBytes> &private_key, std::string &err);

/// Verifies `env.sig` over `EnvelopeCanonicalBytes(env)` against the origin's public key.
bool VerifyEnvelopeSignature(const Envelope &env, const std::array<uint8_t, kEd25519PublicKeyBytes> &origin_pubkey);
bool VerifyEnvelopeSignature(const Envelope &env, const std::string &origin_pubkey_b64url);

/// Validates hop, loop, max_hops (route.size() <= max_hops + 1), and deadline (now_ms < deadline_ms).
EnvelopeValidationResult ValidateEnvelopeForHop(const Envelope &env, const std::string &self_node_id, int64_t now_ms,
                                                size_t max_hops = kDefaultMaxHops);

/// Validates hop/route/deadline rules AND Ed25519 origin signature.
EnvelopeValidationResult ValidateAndVerifyEnvelope(const Envelope &env, const std::string &self_node_id,
                                                   int64_t now_ms,
                                                   const std::array<uint8_t, kEd25519PublicKeyBytes> &origin_pubkey,
                                                   size_t max_hops = kDefaultMaxHops);

/// Increments `env.hop` for relay forwarding if `env.hop + 1 < env.route.size()`.
bool ForwardEnvelope(Envelope &env, std::string &err);

} // namespace quack_mesh
