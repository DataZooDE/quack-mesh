#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/auth_bridge_core.hpp"

#include <string>

using namespace quack_mesh;

TEST_CASE("AuthMode parsing and string conversion", "[auth_bridge][mode]") {
	REQUIRE(AuthModeToString(AuthMode::QUACK_OAUTH) == "quack_oauth");
	REQUIRE(AuthModeToString(AuthMode::MESH_KEY) == "mesh_key");

	AuthMode mode = AuthMode::MESH_KEY;
	REQUIRE(ParseAuthMode("quack_oauth", mode));
	REQUIRE(mode == AuthMode::QUACK_OAUTH);
	REQUIRE(ParseAuthMode("mesh_key", mode));
	REQUIRE(mode == AuthMode::MESH_KEY);
	REQUIRE_FALSE(ParseAuthMode("unknown", mode));
}

TEST_CASE("quack-oauth SQL builders and mesh_key fallback evaluation", "[auth_bridge][oauth]") {
	std::string sql;
	std::string err;

	// AuthN-only mode (empty fragment_sql -> NULL)
	REQUIRE(BuildQuackOAuthAuthorizeSql("eyJhbGci.eyJzdWIi.sig'test", "", sql, err));
	REQUIRE(sql == "SELECT r.allowed, r.reason, r.subject, r.\"action\" "
	               "FROM (SELECT system.main.quack_oauth_authorize_sql('eyJhbGci.eyJzdWIi.sig''test', NULL) AS r)");

	// Full AuthN + SQL AST AuthZ mode (quotes escaped, "action" quoted)
	REQUIRE(BuildQuackOAuthAuthorizeSql("eyJhbGci.eyJzdWIi.sig", "SELECT * FROM mes.orders WHERE status = 'OPEN'", sql,
	                                    err));
	REQUIRE(sql == "SELECT r.allowed, r.reason, r.subject, r.\"action\" "
	               "FROM (SELECT system.main.quack_oauth_authorize_sql('eyJhbGci.eyJzdWIi.sig', "
	               "'SELECT * FROM mes.orders WHERE status = ''OPEN''') AS r)");

	// Rejects empty JWT and embedded NUL bytes
	REQUIRE_FALSE(BuildQuackOAuthAuthorizeSql("", "SELECT 1", sql, err));
	REQUIRE_FALSE(BuildQuackOAuthAuthorizeSql("", "", sql, err));
	std::string nul_jwt = "a.b";
	nul_jwt.push_back('\0');
	nul_jwt += ".c";
	REQUIRE_FALSE(BuildQuackOAuthAuthorizeSql(nul_jwt, "SELECT 1", sql, err));
	std::string nul_sql = "SELECT ";
	nul_sql.push_back('\0');
	nul_sql += "1";
	REQUIRE_FALSE(BuildQuackOAuthAuthorizeSql("a.b.c", nul_sql, sql, err));

	// mesh_key fallback: reads allowed if sig valid, writes denied by default
	auto read_ok = EvaluateMeshKeyFallback(/*is_write=*/false, /*allow_writes=*/false, /*signature_verified=*/true);
	REQUIRE(read_ok.allowed);

	auto write_denied = EvaluateMeshKeyFallback(/*is_write=*/true, /*allow_writes=*/false, /*signature_verified=*/true);
	REQUIRE_FALSE(write_denied.allowed);
	REQUIRE(write_denied.code == "MESH_AUTHZ_DENIED");

	auto write_ok = EvaluateMeshKeyFallback(/*is_write=*/true, /*allow_writes=*/true, /*signature_verified=*/true);
	REQUIRE(write_ok.allowed);

	auto bad_sig = EvaluateMeshKeyFallback(/*is_write=*/false, /*allow_writes=*/true, /*signature_verified=*/false);
	REQUIRE_FALSE(bad_sig.allowed);
	REQUIRE(bad_sig.code == "MESH_BAD_SIGNATURE");
}

TEST_CASE("S4: Remote SQL function guard uses strict allowlist, not denylist", "[auth_bridge][s4][security]") {
	// Previously unblocked under denylist: mcp_*, SAP/ERPL readers, arbitrary UDFs, dynamic SQL/file readers.
	for (const char *blocked : {"mcp_call",
	                            "mcp_tools",
	                            "mcp_resources",
	                            "mcp_read_resource",
	                            "sap_read_table",
	                            "sap_query",
	                            "erpl_query",
	                            "rfc_call",
	                            "evil_udf",
	                            "custom_secret_reader",
	                            "read_csv",
	                            "read_csv_auto",
	                            "read_parquet",
	                            "read_text",
	                            "read_blob",
	                            "glob",
	                            "getenv",
	                            "current_setting",
	                            "which_secret",
	                            "nextval",
	                            "setval",
	                            "write_log",
	                            "json_serialize_plan",
	                            "json_serialize_sql",
	                            "json_execute_serialized_sql",
	                            "parse_filename",
	                            "mesh_invite",
	                            "mesh_revoke",
	                            "quack_query",
	                            "tunnel_list",
	                            "http_get",
	                            "query",
	                            "query_table",
	                            "shell",
	                            "eval",
	                            "exec"}) {
		INFO("Expected forbidden function: " << blocked);
		CHECK(IsForbiddenRemoteMeshFunction(blocked));
	}

	// Safe analytical built-in functions and operators remain allowed.
	for (const char *allowed : {"+",           "-",           "*",          "/",
	                            "=",           "<>",          "<",          "<=",
	                            ">",           ">=",          "||",         "~~",
	                            "abs",         "round",       "sum",        "count",
	                            "avg",         "min",         "max",        "lower",
	                            "upper",       "concat",      "coalesce",   "nullif",
	                            "length",      "substring",   "trim",       "json_extract",
	                            "json_extract_string",        "regexp_matches",
	                            "date_trunc",  "strftime",    "list_value", "struct_pack",
	                            "array_slice", "mesh_bloom_contains",
	                            "->>",         "->",          "strlen",     "today",
	                            "row",         "overlay",     "str_split",  "sha1",
	                            "bit_length",  "octet_length", "list_avg",  "list_count",
	                            "list_first",  "map_contains", "json_exists", "struct_concat",
	                            "fmod",        "wavg",        "days_in_month"}) {
		INFO("Expected allowed function: " << allowed);
		CHECK_FALSE(IsForbiddenRemoteMeshFunction(allowed));
	}
}
