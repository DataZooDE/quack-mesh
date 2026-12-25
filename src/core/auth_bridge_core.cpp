#include "quack_mesh/auth_bridge_core.hpp"

#include <cctype>
#include <string>
#include <vector>

namespace quack_mesh {

namespace {

std::string ToLowerAscii(const std::string &s) {
	std::string out;
	out.reserve(s.size());
	for (unsigned char c : s) {
		out.push_back(static_cast<char>(std::tolower(c)));
	}
	return out;
}

std::string EscapeSingleQuoted(const std::string &s) {
	std::string out;
	out.reserve(s.size() + 2);
	out.push_back('\'');
	for (char c : s) {
		if (c == '\'') {
			out.push_back('\'');
		}
		out.push_back(c);
	}
	out.push_back('\'');
	return out;
}

} // namespace

bool IsForbiddenRemoteMeshFunction(const std::string &lower_name) {
	if (lower_name == "mesh_bloom_contains") {
		return false;
	}
	static constexpr const char *kForbiddenPrefixes[] = {"mesh_", "quack_", "tunnel_", "http_"};
	for (const char *prefix : kForbiddenPrefixes) {
		if (lower_name.rfind(prefix, 0) == 0) {
			return true;
		}
	}
	// json_serialize_plan binds and optimizes the SQL string it is given.
	static constexpr const char *kForbidden[] = {"getenv", "current_setting", "nextval",
	                                             "setval", "write_log",       "json_serialize_plan"};
	for (const char *name : kForbidden) {
		if (lower_name == name) {
			return true;
		}
	}
	return false;
}

std::string AuthModeToString(AuthMode mode) {
	return (mode == AuthMode::QUACK_OAUTH) ? "quack_oauth" : "mesh_key";
}

bool ParseAuthMode(const std::string &s, AuthMode &out) {
	const std::string lower = ToLowerAscii(s);
	if (lower == "quack_oauth") {
		out = AuthMode::QUACK_OAUTH;
		return true;
	}
	if (lower == "mesh_key") {
		out = AuthMode::MESH_KEY;
		return true;
	}
	return false;
}

bool BuildQuackOAuthAuthorizeSql(const std::string &jwt, const std::string &fragment_sql, std::string &sql_out,
                                 std::string &err) {
	sql_out.clear();
	err.clear();
	if (jwt.empty() || jwt.find('\0') != std::string::npos) {
		err = "JWT must be non-empty and cannot contain NUL bytes";
		return false;
	}
	if (fragment_sql.find('\0') != std::string::npos) {
		err = "fragment_sql cannot contain NUL bytes";
		return false;
	}
	const std::string sql_arg = fragment_sql.empty() ? "NULL" : EscapeSingleQuoted(fragment_sql);
	// Fully qualified: a macro of the same name in a user schema must not replace the authorizer.
	sql_out =
	    "SELECT r.allowed, r.reason, r.subject, r.\"action\" FROM (SELECT system.main.quack_oauth_authorize_sql(" +
	    EscapeSingleQuoted(jwt) + ", " + sql_arg + ") AS r)";
	return true;
}

AuthzDecision EvaluateMeshKeyFallback(bool is_write, bool allow_writes, bool signature_verified) {
	if (!signature_verified) {
		return {false, "MESH_BAD_SIGNATURE", "Ed25519 envelope signature verification failed"};
	}
	if (is_write && !allow_writes) {
		return {false, "MESH_AUTHZ_DENIED", "writes are denied by default in mesh_key fallback mode"};
	}
	return {true, "OK", "authorized via Ed25519 mesh_key fallback"};
}

} // namespace quack_mesh
