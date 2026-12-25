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
