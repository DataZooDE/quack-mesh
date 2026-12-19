#pragma once

#include <string>

namespace quack_mesh {

enum class AuthMode {
	QUACK_OAUTH,
	MESH_KEY
};

std::string AuthModeToString(AuthMode mode);
bool ParseAuthMode(const std::string &s, AuthMode &out);

struct SqlGuardResult {
	bool allowed = false;
	std::string code;
	std::string reason;
};

struct AuthzDecision {
	bool allowed = false;
	std::string code;
	std::string reason;
};

/// Comment- and quote-aware SQL guard for remote `mesh_exec` queries.
/// Rejects empty/malformed/unterminated SQL, references to `_quack_mesh` schema,
/// control/secret functions (`mesh_up`, `mesh_invite`, `mesh_approve`, `mesh_revoke`,
/// `quack_serve`, `quack_stop`, `duckdb_secrets`, etc.), and statement-level admin
/// commands (`PRAGMA`, `SET`, `RESET`, `ATTACH`, `DETACH`, `LOAD`, `INSTALL`, `COPY`).
/// Allows `UPDATE ... SET ...` and ignores keywords inside string literals or comments.
SqlGuardResult CheckRemoteMeshSqlAllowed(const std::string &sql);

/// Returns true if a lower-cased function name is forbidden in remote `mesh_exec` queries.
bool IsForbiddenRemoteMeshFunction(const std::string &lower_name);

/// Builds `SELECT quack_oauth_check_token('<escaped_jwt>')` for owner-side token validation.
bool BuildQuackOAuthVerifySql(const std::string &jwt, std::string &sql_out, std::string &err);

/// Builds `SELECT quack_oauth_check_authorization('<escaped_session_id>', '<escaped_sql>')`
/// for owner-side AST policy authorization.
bool BuildQuackOAuthAuthzSql(const std::string &session_id, const std::string &fragment_sql, std::string &sql_out,
                             std::string &err);

/// Builds `SELECT action, objects, columns, unsafe, error FROM quack_oauth_inspect_sql('<escaped_sql>')`.
bool BuildQuackOAuthInspectSql(const std::string &fragment_sql, std::string &sql_out, std::string &err);

/// Evaluates `mesh_key` dev/IdP-less fallback mode (IMPLEMENTATION-PLAN §2.3):
/// denies writes by default unless `allow_writes` is true, and always requires `signature_verified`.
AuthzDecision EvaluateMeshKeyFallback(bool is_write, bool allow_writes, bool signature_verified = true);

} // namespace quack_mesh
