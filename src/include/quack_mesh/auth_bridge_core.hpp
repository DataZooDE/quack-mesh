#pragma once

#include <string>

namespace quack_mesh {

enum class AuthMode {
	QUACK_OAUTH,
	MESH_KEY
};

std::string AuthModeToString(AuthMode mode);
bool ParseAuthMode(const std::string &s, AuthMode &out);

struct AuthzDecision {
	bool allowed = false;
	std::string code;
	std::string reason;
};

/// Strict allowlist of pure/analytical scalar, aggregate, window, and operator functions permitted in remote SQL.
bool IsAllowedRemoteMeshFunction(const std::string &lower_name);

/// Strict allowlist of pure table functions permitted in remote SQL FROM clauses.
bool IsAllowedRemoteMeshTableFunction(const std::string &lower_name);

/// Convenience inverse of `IsAllowedRemoteMeshFunction`.
bool IsForbiddenRemoteMeshFunction(const std::string &lower_name);

/// Builds `SELECT r.allowed, r.reason, r.subject, r."action" FROM (SELECT
/// system.main.quack_oauth_authorize_sql('<escaped_jwt>', <sql_or_NULL>) AS r)`. When `fragment_sql` is empty, passes
/// `NULL` for AuthN-only verification.
bool BuildQuackOAuthAuthorizeSql(const std::string &jwt, const std::string &fragment_sql, std::string &sql_out,
                                 std::string &err);

/// Evaluates `mesh_key` dev/IdP-less fallback mode (IMPLEMENTATION-PLAN §2.3):
/// denies writes by default unless `allow_writes` is true, and always requires `signature_verified`.
AuthzDecision EvaluateMeshKeyFallback(bool is_write, bool allow_writes, bool signature_verified = true);

} // namespace quack_mesh
