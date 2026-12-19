#include "quack_mesh/auth_bridge_core.hpp"

#include <cctype>
#include <string>
#include <vector>

namespace quack_mesh {

bool IsForbiddenRemoteMeshFunction(const std::string &lower_name);

namespace {

std::string ToLowerAscii(const std::string &s) {
	std::string out;
	out.reserve(s.size());
	for (unsigned char c : s) {
		out.push_back(static_cast<char>(std::tolower(c)));
	}
	return out;
}

bool IsIdentStart(unsigned char c) {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool IsIdentContinue(unsigned char c) {
	return IsIdentStart(c) || (c >= '0' && c <= '9');
}

bool IsForbiddenIdentifierAlways(const std::string &lower) {
	if (lower == "_quack_mesh") {
		return true;
	}
	if (lower == "query") {
		// Checked specifically as a function call in IsForbiddenRemoteMeshFunction / AST guard
		// so legitimate column names like `SELECT query FROM ...` are not blocked.
		return false;
	}
	return IsForbiddenRemoteMeshFunction(lower);
}

bool IsForbiddenStatementStarter(const std::string &lower) {
	static constexpr const char *kStarters[] = {
	    "pragma",
	    "set",
	    "reset",
	    "attach",
	    "detach",
	    "load",
	    "install",
	    "copy",
	    "export",
	    "import",
	    "use",
	};
	for (const char *kw : kStarters) {
		if (lower == kw) {
			return true;
		}
	}
	return false;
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
	if (lower_name.rfind("pragma_", 0) == 0 || lower_name.rfind("mesh_", 0) == 0 ||
	    lower_name.rfind("quack_", 0) == 0 || lower_name.rfind("read_csv", 0) == 0 ||
	    lower_name.rfind("read_json", 0) == 0 || lower_name.rfind("read_ndjson", 0) == 0 ||
	    lower_name.rfind("read_parquet", 0) == 0 || lower_name.rfind("read_text", 0) == 0 ||
	    lower_name.rfind("read_blob", 0) == 0 || lower_name.rfind("duckdb_", 0) == 0) {
		return true;
	}
	static constexpr const char *kForbidden[] = {
	    "which_secret", "parquet_scan", "csv_scan", "json_scan", "ndjson_scan", "sqlite_scan",
	    "sqlite_attach", "postgres_scan", "postgres_attach", "mysql_scan", "iceberg_scan", "delta_scan",
	    "glob", "query", "query_table", "current_setting", "getenv", "sniff_csv",
	    "http_get", "http_post", "http_put", "http_delete",
	};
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

SqlGuardResult CheckRemoteMeshSqlAllowed(const std::string &sql) {
	if (sql.empty() || sql.find('\0') != std::string::npos) {
		return {false, "MESH_AUTHZ_DENIED", "empty or NUL-containing SQL rejected"};
	}

	const size_t n = sql.size();
	size_t i = 0;
	bool at_statement_start = true;
	size_t meaningful_tokens = 0;

	while (i < n) {
		unsigned char c = static_cast<unsigned char>(sql[i]);

		// Whitespace
		if (std::isspace(c)) {
			++i;
			continue;
		}

		// Line comment: -- ... \n
		if (c == '-' && i + 1 < n && sql[i + 1] == '-') {
			i += 2;
			while (i < n && sql[i] != '\n') {
				++i;
			}
			continue;
		}

		// Nested block comment: /* ... */
		if (c == '/' && i + 1 < n && sql[i + 1] == '*') {
			i += 2;
			int depth = 1;
			while (i < n && depth > 0) {
				if (sql[i] == '/' && i + 1 < n && sql[i + 1] == '*') {
					++depth;
					i += 2;
				} else if (sql[i] == '*' && i + 1 < n && sql[i + 1] == '/') {
					--depth;
					i += 2;
				} else {
					++i;
				}
			}
			if (depth > 0) {
				return {false, "MESH_AUTHZ_DENIED", "unterminated block comment in remote SQL"};
			}
			continue;
		}

		// Escape string literal: E'...' or e'...'
		if ((c == 'E' || c == 'e') && i + 1 < n && sql[i + 1] == '\'') {
			i += 2;
			bool closed = false;
			while (i < n) {
				if (sql[i] == '\\') {
					i += 2;
					continue;
				}
				if (sql[i] == '\'') {
					if (i + 1 < n && sql[i + 1] == '\'') {
						i += 2;
						continue;
					}
					++i;
					closed = true;
					break;
				}
				++i;
			}
			if (!closed) {
				return {false, "MESH_AUTHZ_DENIED", "unterminated escape string literal in remote SQL"};
			}
			at_statement_start = false;
			++meaningful_tokens;
			continue;
		}

		// Standard SQL string literal: '...' (only '' escapes ')
		if (c == '\'') {
			++i;
			bool closed = false;
			while (i < n) {
				if (sql[i] == '\'') {
					if (i + 1 < n && sql[i + 1] == '\'') {
						i += 2;
						continue;
					}
					++i;
					closed = true;
					break;
				}
				++i;
			}
			if (!closed) {
				return {false, "MESH_AUTHZ_DENIED", "unterminated string literal in remote SQL"};
			}
			at_statement_start = false;
			++meaningful_tokens;
			continue;
		}

		// Dollar-quoted string: $tag$...$tag$
		if (c == '$') {
			size_t tag_end = i + 1;
			while (tag_end < n && IsIdentContinue(static_cast<unsigned char>(sql[tag_end]))) {
				++tag_end;
			}
			if (tag_end < n && sql[tag_end] == '$') {
				const std::string tag = sql.substr(i, tag_end - i + 1);
				size_t close_pos = sql.find(tag, tag_end + 1);
				if (close_pos == std::string::npos) {
					return {false, "MESH_AUTHZ_DENIED", "unterminated dollar-quoted string in remote SQL"};
				}
				i = close_pos + tag.size();
				at_statement_start = false;
				++meaningful_tokens;
				continue;
			}
		}

		// Double-quoted identifier: "..."
		if (c == '"') {
			++i;
			std::string ident;
			bool closed = false;
			while (i < n) {
				if (sql[i] == '"') {
					if (i + 1 < n && sql[i + 1] == '"') {
						ident.push_back('"');
						i += 2;
						continue;
					}
					++i;
					closed = true;
					break;
				}
				ident.push_back(sql[i]);
				++i;
			}
			if (!closed || ident.empty()) {
				return {false, "MESH_AUTHZ_DENIED", "unterminated or empty quoted identifier in remote SQL"};
			}
			const std::string lower = ToLowerAscii(ident);
			size_t look = i;
			while (look < n && std::isspace(static_cast<unsigned char>(sql[look]))) {
				++look;
			}
			const bool is_call = (look < n && sql[look] == '(');
			if (IsForbiddenIdentifierAlways(lower) || (is_call && IsForbiddenRemoteMeshFunction(lower))) {
				return {false, "MESH_AUTHZ_DENIED", "forbidden identifier in remote SQL: " + lower};
			}
			if (at_statement_start && IsForbiddenStatementStarter(lower)) {
				return {false, "MESH_AUTHZ_DENIED", "forbidden statement keyword in remote SQL: " + lower};
			}
			at_statement_start = false;
			++meaningful_tokens;
			continue;
		}

		// Unquoted identifier or keyword
		if (IsIdentStart(c)) {
			size_t start = i;
			++i;
			while (i < n && IsIdentContinue(static_cast<unsigned char>(sql[i]))) {
				++i;
			}
			const std::string lower = ToLowerAscii(sql.substr(start, i - start));
			size_t look = i;
			while (look < n && std::isspace(static_cast<unsigned char>(sql[look]))) {
				++look;
			}
			const bool is_call = (look < n && sql[look] == '(');
			if (IsForbiddenIdentifierAlways(lower) || (is_call && IsForbiddenRemoteMeshFunction(lower))) {
				return {false, "MESH_AUTHZ_DENIED", "forbidden identifier in remote SQL: " + lower};
			}
			if (at_statement_start && IsForbiddenStatementStarter(lower)) {
				return {false, "MESH_AUTHZ_DENIED", "forbidden statement keyword in remote SQL: " + lower};
			}
			at_statement_start = false;
			++meaningful_tokens;
			continue;
		}

		// Semicolon resets statement-start state
		if (c == ';') {
			at_statement_start = true;
			++i;
			continue;
		}

		// Punctuation / numbers / operators
		at_statement_start = false;
		++meaningful_tokens;
		++i;
	}

	if (meaningful_tokens == 0) {
		return {false, "MESH_AUTHZ_DENIED", "empty remote SQL statement"};
	}
	return {true, "OK", ""};
}

bool BuildQuackOAuthVerifySql(const std::string &jwt, std::string &sql_out, std::string &err) {
	sql_out.clear();
	err.clear();
	if (jwt.empty() || jwt.find('\0') != std::string::npos) {
		err = "JWT must be non-empty and cannot contain NUL bytes";
		return false;
	}
	sql_out = "SELECT quack_oauth_check_token(" + EscapeSingleQuoted(jwt) + ")";
	return true;
}

bool BuildQuackOAuthAuthzSql(const std::string &session_id, const std::string &fragment_sql, std::string &sql_out,
                             std::string &err) {
	sql_out.clear();
	err.clear();
	if (session_id.empty() || session_id.find('\0') != std::string::npos) {
		err = "session_id must be non-empty and cannot contain NUL bytes";
		return false;
	}
	if (fragment_sql.empty() || fragment_sql.find('\0') != std::string::npos) {
		err = "fragment_sql must be non-empty and cannot contain NUL bytes";
		return false;
	}
	sql_out = "SELECT quack_oauth_check_authorization(" + EscapeSingleQuoted(session_id) + ", " +
	          EscapeSingleQuoted(fragment_sql) + ")";
	return true;
}

bool BuildQuackOAuthInspectSql(const std::string &fragment_sql, std::string &sql_out, std::string &err) {
	sql_out.clear();
	err.clear();
	if (fragment_sql.empty() || fragment_sql.find('\0') != std::string::npos) {
		err = "fragment_sql must be non-empty and cannot contain NUL bytes";
		return false;
	}
	sql_out = "SELECT action, objects, columns, unsafe, error FROM quack_oauth_inspect_sql(" +
	          EscapeSingleQuoted(fragment_sql) + ")";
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
