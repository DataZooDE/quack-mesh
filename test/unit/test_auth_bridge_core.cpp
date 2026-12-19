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

TEST_CASE("Remote SQL guard blocks _quack_mesh access, control functions, and admin commands",
          "[auth_bridge][sql_guard]") {
	// Valid owner-local queries and writes pass
	REQUIRE(CheckRemoteMeshSqlAllowed("SELECT matnr, qty FROM mes.orders WHERE day >= DATE '2026-12-01'").allowed);
	REQUIRE(CheckRemoteMeshSqlAllowed("INSERT INTO mes.work_instructions VALUES (1, 'ok')").allowed);
	REQUIRE(CheckRemoteMeshSqlAllowed("UPDATE mes.work_instructions SET status = 'DONE' WHERE id = 1").allowed);
	REQUIRE(CheckRemoteMeshSqlAllowed("DELETE FROM mes.tmp_rows WHERE id = 9").allowed);

	// Keywords inside string literals or comments are NOT false-positived
	REQUIRE(CheckRemoteMeshSqlAllowed(
	            "SELECT * FROM mes.orders WHERE note = 'do not ATTACH or COPY _quack_mesh or mesh_up()'")
	            .allowed);
	REQUIRE(CheckRemoteMeshSqlAllowed(
	            "SELECT /* PRAGMA _quack_mesh.config */ matnr FROM mes.orders -- SET x = 1\nWHERE qty > 0")
	            .allowed);
	REQUIRE(CheckRemoteMeshSqlAllowed(
	            "SELECT * FROM mes.orders WHERE note = $tag$ATTACH '_quack_mesh.duckdb'$tag$")
	            .allowed);

	// Any reference to _quack_mesh (unquoted, mixed-case, double-quoted, or after comments) is rejected
	REQUIRE_FALSE(CheckRemoteMeshSqlAllowed("SELECT * FROM _quack_mesh.config").allowed);
	REQUIRE_FALSE(CheckRemoteMeshSqlAllowed("SELECT * FROM \"_QUACK_MESH\".links").allowed);
	REQUIRE_FALSE(CheckRemoteMeshSqlAllowed("SELECT * FROM /*hide*/_quack_mesh/*x*/.invites").allowed);

	// Forbidden control / quack / secret functions are rejected
	const char *forbidden_funcs[] = {
	    "CALL mesh_up()",
	    "SELECT * FROM mesh_invite()",
	    "CALL mesh_approve('plant_17')",
	    "CALL mesh_revoke('plant_17')",
	    "CALL quack_serve('quack:0.0.0.0:9494')",
	    "CALL quack_stop()",
	    "SELECT * FROM duckdb_secrets()",
	    "SELECT * FROM \"DUCKDB_SECRETS\"()",
	};
	for (const char *sql : forbidden_funcs) {
		auto res = CheckRemoteMeshSqlAllowed(sql);
		REQUIRE_FALSE(res.allowed);
		REQUIRE(res.code == "MESH_AUTHZ_DENIED");
	}

	// Statement-level admin commands (including after `;` or comments) are rejected
	const char *forbidden_stmts[] = {
	    "PRAGMA database_list",
	    "SET mesh_allow_writes = true",
	    "SELECT 1; SET threads = 4",
	    "ATTACH '/tmp/other.db' AS other",
	    "DETACH db1",
	    "LOAD '/tmp/evil.duckdb_extension'",
	    "INSTALL httpfs",
	    "COPY mes.orders TO '/tmp/leak.csv'",
	    "/* comment */ COPY (SELECT 1) TO '/tmp/x.csv'",
	};
	for (const char *sql : forbidden_stmts) {
		auto res = CheckRemoteMeshSqlAllowed(sql);
		REQUIRE_FALSE(res.allowed);
		REQUIRE(res.code == "MESH_AUTHZ_DENIED");
	}

	// Malformed / unterminated SQL or embedded NUL fails closed
	REQUIRE_FALSE(CheckRemoteMeshSqlAllowed("").allowed);
	REQUIRE_FALSE(CheckRemoteMeshSqlAllowed("   -- only comment").allowed);
	REQUIRE_FALSE(CheckRemoteMeshSqlAllowed("SELECT 'unterminated").allowed);
	REQUIRE_FALSE(CheckRemoteMeshSqlAllowed("SELECT /* unterminated").allowed);
	REQUIRE_FALSE(CheckRemoteMeshSqlAllowed("SELECT * FROM \"unterminated").allowed);
	REQUIRE_FALSE(CheckRemoteMeshSqlAllowed("SELECT 'x\\' ; ATTACH 'evil.db'").allowed);

	// CRIT-09: Block file/external/meta/nested-query/setting/env functions
	const std::vector<std::string> crit09_blocked = {
	    "SELECT * FROM read_text('/etc/passwd')",
	    "SELECT * FROM read_blob('/etc/passwd')",
	    "SELECT * FROM read_csv_auto('/tmp/x.csv')",
	    "SELECT * FROM read_json('/tmp/x.json')",
	    "SELECT * FROM read_parquet('/tmp/x.parquet')",
	    "SELECT * FROM parquet_scan('/tmp/x.parquet')",
	    "SELECT * FROM glob('/etc/*')",
	    "SELECT * FROM query('SELECT 1')",
	    "SELECT * FROM query_table('main', 't')",
	    "SELECT current_setting('mesh_principal_token')",
	    "SELECT getenv('HOME')",
	    "SELECT * FROM duckdb_secrets()",
	    "SELECT * FROM duckdb_settings()",
	};
	for (const auto &sql : crit09_blocked) {
		auto res = CheckRemoteMeshSqlAllowed(sql);
		REQUIRE_FALSE(res.allowed);
		REQUIRE(res.code == "MESH_AUTHZ_DENIED");
	}
}

TEST_CASE("quack-oauth SQL builders and mesh_key fallback evaluation", "[auth_bridge][oauth]") {
	std::string sql;
	std::string err;

	REQUIRE(BuildQuackOAuthVerifySql("eyJhbGci.eyJzdWIi.sig'test", sql, err));
	REQUIRE(sql == "SELECT quack_oauth_check_token('eyJhbGci.eyJzdWIi.sig''test')");
	REQUIRE_FALSE(BuildQuackOAuthVerifySql("", sql, err));

	REQUIRE(BuildQuackOAuthAuthzSql("sess-1", "SELECT * FROM mes.orders WHERE status = 'OPEN'", sql, err));
	REQUIRE(sql ==
	        "SELECT quack_oauth_check_authorization('sess-1', 'SELECT * FROM mes.orders WHERE status = ''OPEN''')");
	REQUIRE_FALSE(BuildQuackOAuthAuthzSql("", "SELECT 1", sql, err));
	REQUIRE_FALSE(BuildQuackOAuthAuthzSql("sess-1", "", sql, err));

	REQUIRE(BuildQuackOAuthInspectSql("SELECT matnr FROM mes.orders", sql, err));
	REQUIRE(sql ==
	        "SELECT action, objects, columns, unsafe, error FROM quack_oauth_inspect_sql('SELECT matnr FROM mes.orders')");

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
