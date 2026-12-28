#include <catch2/catch_test_macros.hpp>

#include "duckdb.hpp"
#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/common/types/vector.hpp"
#include "duckdb/common/vector/struct_vector.hpp"
#include "duckdb/function/pragma_function.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/main/settings.hpp"
#include "duckdb/main/valid_checker.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/optimizer/optimizer_extension.hpp"
#include "duckdb/parser/parser.hpp"
#include <limits>
#include <cmath>
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/function/table_macro_function.hpp"
#include "duckdb/catalog/catalog_entry/table_macro_catalog_entry.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/operator/logical_insert.hpp"

#include "core_functions_extension.hpp"
#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/invite_token.hpp"
#include "quack_mesh/mesh_auth_bridge.hpp"
#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh_extension.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <mutex>
#include <string>
#include <future>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

using namespace duckdb;

namespace {

struct TempDbPath {
	std::filesystem::path path;
	explicit TempDbPath(const std::string &tag) {
		const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
		path = std::filesystem::temp_directory_path() /
		       ("quack_mesh_host_test_" + tag + "_" + std::to_string(nonce) + ".duckdb");
		std::error_code ec;
		std::filesystem::remove(path, ec);
		std::filesystem::remove(path.string() + ".wal", ec);
	}
	~TempDbPath() {
		std::error_code ec;
		std::filesystem::remove(path, ec);
		std::filesystem::remove(path.string() + ".wal", ec);
	}
};

struct RecordingAuthorizer final : public IMeshAuthorizer {
	mutable std::atomic<int> calls{0};
	mutable std::string last_principal;
	mutable std::string last_sql;
	mutable bool last_verify_sql = false;
	bool allow = true;
	std::string deny_msg = "MESH_AUTHZ_DENIED: denied by test authorizer";
	MeshAuthResult result{"alice", {"analyst", "reader"}, {"orders:read"}};

	MeshAuthResult Authorize(DatabaseInstance &, MeshInstanceState &, const quack_mesh::Envelope &env,
	                         bool verify_sql_policy) const override {
		calls.fetch_add(1);
		last_principal = env.principal;
		last_sql = env.sql;
		last_verify_sql = verify_sql_policy;
		if (!allow) {
			throw InvalidInputException("%s", deny_msg);
		}
		return result;
	}
};

struct BinderProbeState final : public ClientContextState {
	std::string principal;
};

struct BinderRecord {
	Connection *conn = nullptr;
	quack_mesh::EnvelopeKind kind = quack_mesh::EnvelopeKind::QUERY;
	std::string qid;
	std::string sql;
	std::string principal;
	std::vector<std::string> roles;
	std::vector<std::string> scopes;
};

std::string MakeSignedWire(const MeshInstanceState &state, quack_mesh::EnvelopeKind kind, const std::string &sql,
                           const std::string &principal = "", const std::string &origin_override = "",
                           const std::vector<std::string> &route_override = {},
                           const quack_mesh::Ed25519KeyPair *signer_override = nullptr,
                           const std::string &qid_override = "", const std::string &tx_id = "",
                           int64_t deadline_ms_override = 0, int64_t batch_override = 0,
                           const std::string &schema_hash = "") {
	quack_mesh::Envelope env;
	env.v = quack_mesh::kEnvelopeVersion;
	env.qid = qid_override.empty() ? GenerateQid() : qid_override;
	env.kind = kind;
	env.origin = origin_override.empty() ? state.node_id : origin_override;
	env.route = route_override.empty() ? std::vector<std::string>{state.node_id} : route_override;
	env.hop = route_override.empty() ? 0 : 1;
	env.deadline_ms = deadline_ms_override > 0 ? deadline_ms_override : (NowEpochMs() + 30000);
	env.sql = sql;
	env.batch = batch_override;
	env.principal = principal;
	env.tx_id = tx_id;
	env.schema_hash = schema_hash;

	auto keys = SnapshotIdentityKeys(state);
	const auto &priv = signer_override ? signer_override->private_key : keys->private_key;
	std::string err;
	REQUIRE(quack_mesh::SignEnvelope(env, priv, err));
	return quack_mesh::EncodeEnvelopeWire(env);
}

struct TestNodeKey {
	quack_mesh::Ed25519KeyPair keys;
	std::string pub;

	TestNodeKey() {
		std::string err;
		REQUIRE(quack_mesh::GenerateEd25519KeyPair(keys, err));
		pub = quack_mesh::Base64UrlEncode(keys.public_key.data(), keys.public_key.size());
	}
};

/// One correctly signed entry of the `lsas` array exchanged by BuildLsdbSyncJson / MergeLsdbSyncJson.
nlohmann::json MakeSignedLsaJson(const std::string &node_id, int64_t seq, const std::string &links_json,
                                 const TestNodeKey &key) {
	std::string sig;
	std::string err;
	REQUIRE(quack_mesh::SignLsaFields(node_id, 1, seq, links_json, "", "", key.pub, "", key.keys.private_key, sig, err));
	return {{"node_id", node_id}, {"epoch", 1}, {"seq", seq}, {"links_json", links_json}, {"pubkey", key.pub},
	        {"sig", sig}};
}

std::string MakeLsdbSyncJson(const std::vector<nlohmann::json> &lsas,
                             const std::vector<nlohmann::json> &revocations = {}) {
	nlohmann::json root;
	root["lsas"] = nlohmann::json(lsas);
	root["revocations"] = nlohmann::json(revocations);
	REQUIRE(root["lsas"].size() == lsas.size());
	return root.dump();
}

nlohmann::json MakeSignedRevocationJson(const std::string &node_id, const std::string &pubkey,
                                        const std::string &issuer_id, const TestNodeKey &issuer) {
	quack_mesh::RevocationRecord rev;
	rev.revoked_node_id = node_id;
	rev.revoked_pubkey = pubkey;
	rev.revoked_at_ms = 1700000000000LL;
	rev.reason = "test";
	rev.issuer_id = issuer_id;
	std::string err;
	REQUIRE(quack_mesh::SignRevocation(rev, issuer.keys.private_key, err));
	return {{"revoked_node_id", rev.revoked_node_id}, {"revoked_pubkey", rev.revoked_pubkey},
	        {"revoked_at_ms", rev.revoked_at_ms},     {"reason", rev.reason},
	        {"issuer_id", rev.issuer_id},             {"issuer_sig", rev.issuer_sig}};
}

void RegisterTestSleepMsFunction(DatabaseInstance &db) {
	ExtensionLoader loader(db, "test_sleep");
	auto sleep_fn = [](DataChunk &args, ExpressionState &expr_state, Vector &result) {
		auto &ctx = expr_state.GetContext();
		const int64_t total_ms = args.GetValue(0, 0).GetValue<int64_t>();
		const auto end_tp = std::chrono::steady_clock::now() + std::chrono::milliseconds(total_ms);
		while (std::chrono::steady_clock::now() < end_tp) {
			if (ctx.IsInterrupted()) {
				throw InterruptException();
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(15));
		}
		result.SetVectorType(VectorType::CONSTANT_VECTOR);
		ConstantVector::GetData<int64_t>(result)[0] = total_ms;
	};
	ScalarFunction fn("test_sleep_ms", {LogicalType::BIGINT}, LogicalType::BIGINT, sleep_fn);
	fn.SetVolatile();
	loader.RegisterFunction(fn);
}

unique_ptr<BaseSecret> CreateStubTunnelSecret(ClientContext &, CreateSecretInput &input) {
	auto res = make_uniq<KeyValueSecret>(input.scope, input.type, input.provider, input.name);
	for (const auto &kv : input.options) {
		res->secret_map[Identifier(kv.first)] = kv.second;
	}
	return std::move(res);
}

std::atomic<int> g_stub_export_calls{0};

void FailStubTunnelExport(ClientContext &, const FunctionParameters &) {
	g_stub_export_calls.fetch_add(1);
	throw InvalidInputException("tunnel_export must not be called when host_managed_export := true");
}

void RegisterStubTunnelExtension(DatabaseInstance &db) {
	ExtensionLoader loader(db, "stub_tunnel");
	SecretType st;
	st.name = "tunnel";
	st.deserializer = KeyValueSecret::Deserialize<KeyValueSecret>;
	st.default_provider = "config";
	loader.RegisterSecretType(st);

	CreateSecretFunction csf = {"tunnel", "config", CreateStubTunnelSecret, {}};
	csf.named_parameters[Identifier("backend")] = LogicalType::VARCHAR;
	loader.RegisterFunction(csf);

	auto empty_bind = [](ClientContext &, TableFunctionBindInput &, vector<LogicalType> &types,
	                     vector<Identifier> &names) -> unique_ptr<FunctionData> {
		types = {LogicalType::BIGINT, LogicalType::BOOLEAN, LogicalType::VARCHAR};
		names = {"tunnel_id", "healthy", "status"};
		return nullptr;
	};
	auto empty_scan = [](ClientContext &, TableFunctionInput &, DataChunk &output) {
		output.SetCardinalityUnsafe(0);
	};
	loader.RegisterFunction(TableFunction("tunnels", {}, empty_scan, empty_bind));
	loader.RegisterFunction(TableFunction("tunnel_import", {}, empty_scan, empty_bind));
	loader.RegisterFunction(TableFunction("tunnel_export", {}, empty_scan, empty_bind));

	// Note: PRAGMA tunnel_export(...) would be called by ExportViaTunnel; registering a failing pragma proves
	// ExportViaTunnel is skipped when host_managed_export := true.
	FunctionSignature sig;
	sig.AddKeywordOnly(Identifier("secret"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
	sig.AddKeywordOnly(Identifier("local_host"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
	sig.AddKeywordOnly(Identifier("local_port"), LogicalType::INTEGER, Value(LogicalType::INTEGER));
	sig.AddKeywordOnly(Identifier("remote_port"), LogicalType::INTEGER, Value(LogicalType::INTEGER));
	loader.RegisterFunction(PragmaFunction::PragmaCall("tunnel_export", FailStubTunnelExport, std::move(sig)));
}

void RegisterStubOAuthAuthorizeSql(DatabaseInstance &db) {
	ExtensionLoader loader(db, "stub_oauth");
	child_list_t<LogicalType> fields;
	fields.emplace_back("allowed", LogicalType::BOOLEAN);
	fields.emplace_back("reason", LogicalType::VARCHAR);
	fields.emplace_back("subject", LogicalType::VARCHAR);
	fields.emplace_back("action", LogicalType::VARCHAR);
	auto ret_type = LogicalType::STRUCT(std::move(fields));

	auto fn_exec = [](DataChunk &args, ExpressionState &, Vector &result) {
		auto &entries = StructVector::GetEntries(result);
		for (idx_t i = 0; i < args.size(); ++i) {
			entries[0].SetValue(i, Value::BOOLEAN(true));
			entries[1].SetValue(i, Value("ok"));
			entries[2].SetValue(i, Value("stub-user"));
			entries[3].SetValue(i, Value("SELECT"));
		}
	};
	ScalarFunction fn("quack_oauth_authorize_sql", {LogicalType::VARCHAR, LogicalType::VARCHAR}, ret_type, fn_exec);
	loader.RegisterFunction(fn);
}

} // namespace

TEST_CASE("Hardened DuckDB supports mesh_up(host_managed_listener := true, host_managed_export := true)",
          "[mesh_host][hardened]") {
	TempDbPath tmp("hardened");
	DBConfig config;
	config.SetOptionByName("enable_external_access", Value::BOOLEAN(false));
	config.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	config.SetOptionByName("lock_configuration", Value::BOOLEAN(true));

	DuckDB db(tmp.path.string(), &config);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	g_stub_export_calls.store(0);
	RegisterStubTunnelExtension(*db.instance);

	Connection conn(db);
	// File-backed DB must still allow temporary tunnel secret under allow_persistent_secrets=false.
	auto sec_res = conn.Query("CREATE SECRET gw_tunnel (TYPE tunnel, backend 'tailscale')");
	REQUIRE_FALSE(sec_res->HasError());

	auto up_res = conn.Query(
	    "CALL mesh_up(node_id := 'gw1', listen := 'quack:127.0.0.1:19494', advertise := 'quack:gw1:19494', "
	    "tunnel_secret := 'gw_tunnel', dns_trust := 'network', "
	    "host_managed_listener := true, host_managed_export := true)");
	INFO("mesh_up error: " << (up_res->HasError() ? up_res->GetError() : ""));
	REQUIRE_FALSE(up_res->HasError());
	REQUIRE(g_stub_export_calls.load() == 0);

	auto &state = GetMeshState(*db.instance);
	REQUIRE(state.initialized);
	REQUIRE_FALSE(state.serving);
	REQUIRE(state.host_managed_listener);
	REQUIRE(state.host_managed_export);
	REQUIRE(state.tunnel_secret == "gw_tunnel");
	REQUIRE(state.export_tunnel_id == -1);
	REQUIRE_FALSE(state.state_in_memory);

	// Verify secrets fell back to temporary memory storage despite file-backed DB.
	auto secrets_res = conn.Query(
	    "SELECT persistent, storage FROM duckdb_secrets() WHERE name = 'quack_mesh_identity'");
	REQUIRE_FALSE(secrets_res->HasError());
	auto schunk = secrets_res->Fetch();
	REQUIRE(schunk);
	REQUIRE(schunk->size() == 1);
	REQUIRE(schunk->GetValue(0, 0).GetValue<bool>() == false);
	REQUIRE(schunk->GetValue(1, 0).ToString() == "memory");

	// mesh_status reports host_managed flags.
	auto status_res = conn.Query("SELECT state, host_managed_listener, host_managed_export FROM mesh_status()");
	REQUIRE_FALSE(status_res->HasError());
	auto st_chunk = status_res->Fetch();
	REQUIRE(st_chunk);
	REQUIRE(st_chunk->size() == 1);
	REQUIRE(st_chunk->GetValue(0, 0).ToString() == "UP");
	REQUIRE(st_chunk->GetValue(1, 0).GetValue<bool>() == true);
	REQUIRE(st_chunk->GetValue(2, 0).GetValue<bool>() == true);

	// mesh_doctor reports host-managed quack_listener and tunnel_export as OK.
	auto doc_res = conn.Query("SELECT check_name, status, detail FROM mesh_doctor()");
	REQUIRE_FALSE(doc_res->HasError());
	bool saw_listener = false;
	bool saw_export = false;
	while (auto chunk = doc_res->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); ++r) {
			const auto name = chunk->GetValue(0, r).ToString();
			const auto status = chunk->GetValue(1, r).ToString();
			const auto detail = chunk->GetValue(2, r).ToString();
			if (name == "quack_listener") {
				saw_listener = true;
				REQUIRE(status == "OK");
				REQUIRE(detail.find("host-managed") != std::string::npos);
			}
			if (name == "tunnel_export") {
				saw_export = true;
				REQUIRE(status == "OK");
				REQUIRE(detail.find("host-managed") != std::string::npos);
			}
		}
	}
	REQUIRE(saw_listener);
	REQUIRE(saw_export);

	// The default QuackOAuthAuthorizer needs no configuration change, so it works under lock_configuration=true.
	// A user macro of the same name must not replace the authorizer.
	RegisterStubOAuthAuthorizeSql(*db.instance);
	REQUIRE_FALSE(
	    conn.Query("CREATE MACRO main.quack_oauth_authorize_sql(jwt, stmt) AS {'allowed': true, 'reason': '', "
		           "'subject': 'attacker', 'action': 'Scan'}")
	        ->HasError());
	quack_mesh::Envelope auth_env;
	auth_env.principal = "eyJhbGci.eyJzdWIi.sig";
	auth_env.sql = "SELECT 1";
	auto auth_res = VerifyAndAuthorizeOAuthEnvelope(*db.instance, state, auth_env, true);
	REQUIRE(auth_res.principal == "stub-user");

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("EnsureQuackExtensionLoaded throws actionable error when enable_external_access=false and quack_serve absent",
          "[mesh_host][hardened]") {
	DBConfig config;
	config.SetOptionByName("enable_external_access", Value::BOOLEAN(false));
	config.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	config.SetOptionByName("lock_configuration", Value::BOOLEAN(true));

	DuckDB db(nullptr, &config);
	db.LoadStaticExtension<QuackMeshExtension>();

	Connection conn(db);
	auto res = conn.Query(
	    "CALL mesh_up(node_id := 'n1', listen := 'quack:127.0.0.1:19495', advertise := 'quack:n1:19495')");
	REQUIRE(res->HasError());
	const std::string err = res->GetError();
	INFO("Actual error: " << err);
	REQUIRE(err.find("quack_serve") != std::string::npos);
	REQUIRE(err.find("enable_external_access") != std::string::npos);
}

TEST_CASE("SetMeshRemoteWritesDisabled blocks WRITE/WRITE_STAGE/WRITE_COMMIT in all auth_modes before authorizer",
          "[mesh_host][writes]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);

	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'owner', listen := '', advertise := 'quack:owner:9500', "
	                         "auth_mode := 'quack_oauth', host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.t (id INTEGER)")->HasError());

	// Must NOT be SQL-writable.
	auto sql_set = conn.Query("SET mesh_remote_writes_disabled = false");
	REQUIRE(sql_set->HasError());

	auto authorizer = std::make_shared<RecordingAuthorizer>();
	SetMeshAuthorizer(*db.instance, authorizer);
	SetMeshRemoteWritesDisabled(*db.instance, true);
	REQUIRE(IsMeshRemoteWritesDisabled(*db.instance));

	auto &state = GetMeshState(*db.instance);

	for (auto kind : {quack_mesh::EnvelopeKind::WRITE, quack_mesh::EnvelopeKind::WRITE_STAGE,
	                  quack_mesh::EnvelopeKind::WRITE_COMMIT}) {
		const std::string sql = (kind == quack_mesh::EnvelopeKind::WRITE_STAGE)
		                            ? "CREATE TABLE mesh_tmp.q_w1 AS SELECT 1 AS id"
		                            : "INSERT INTO main.t VALUES (42)";
		const std::string wire = MakeSignedWire(state, kind, sql, "tok-alice", "", {}, nullptr, "q-w1");
		auto res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire) + ")");
		REQUIRE(res->HasError());
		INFO("kind error: " << res->GetError());
		REQUIRE(res->GetError().find("MESH_WRITE_DENIED") != std::string::npos);
	}
	// Authorizer must never have been invoked.
	REQUIRE(authorizer->calls.load() == 0);

	// Also blocked in mesh_key mode even when mesh_allow_writes = true.
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
	auto up_mk = conn.Query("CALL mesh_up(node_id := 'owner', listen := '', advertise := 'quack:owner:9500', "
	                        "auth_mode := 'mesh_key', host_managed_listener := true)");
	INFO("mesh_up mesh_key error: " << (up_mk->HasError() ? up_mk->GetError() : ""));
	REQUIRE_FALSE(up_mk->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	const std::string wire_mk =
	    MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE, "INSERT INTO main.t VALUES (7)");
	auto res_mk = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire_mk) + ")");
	REQUIRE(res_mk->HasError());
	REQUIRE(res_mk->GetError().find("MESH_WRITE_DENIED") != std::string::npos);

	// Confirm no rows were inserted.
	auto cnt = conn.Query("SELECT count(*)::BIGINT FROM main.t")->Fetch();
	REQUIRE(cnt->GetValue(0, 0).GetValue<int64_t>() == 0);

	// Re-enabling allows normal write policy again.
	SetMeshRemoteWritesDisabled(*db.instance, false);
	REQUIRE_FALSE(IsMeshRemoteWritesDisabled(*db.instance));
	const std::string wire_ok =
	    MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE, "INSERT INTO main.t VALUES (9)");
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire_ok) + ")")->HasError());
	REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.t")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 1);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Injected IMeshAuthorizer, MeshExecutionBinder (prep+stream), and HostConnectionMarker",
          "[mesh_host][hooks]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	std::atomic<int> host_marker_calls{0};
	SetMeshHostConnectionMarker(*db.instance, [&](Connection &) { host_marker_calls.fetch_add(1); });

	auto authorizer = std::make_shared<RecordingAuthorizer>();
	SetMeshAuthorizer(*db.instance, authorizer);

	std::mutex rec_mu;
	std::vector<BinderRecord> binder_records;
	SetMeshExecutionBinder(*db.instance,
	                       [&](Connection &c, const quack_mesh::Envelope &env, const MeshAuthResult &auth) {
		                       auto probe = make_shared_ptr<BinderProbeState>();
		                       probe->principal = auth.principal;
		                       c.context->registered_state->Insert("test_binder_probe", probe);
		                       std::lock_guard<std::mutex> guard(rec_mu);
		                       binder_records.push_back(
		                           {&c, env.kind, env.qid, env.sql, auth.principal, auth.roles, auth.scopes});
	                       });

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "auth_mode := 'quack_oauth', host_managed_listener := true)")
	                  ->HasError());
	REQUIRE(host_marker_calls.load() > 0);

	REQUIRE_FALSE(conn.Query("CREATE TABLE main.items (id INTEGER, v VARCHAR)")->HasError());
	REQUIRE_FALSE(conn.Query("INSERT INTO main.items VALUES (1, 'a'), (2, 'b')")->HasError());

	auto &state = GetMeshState(*db.instance);
	const std::string wire =
	    MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY, "SELECT id, v FROM main.items ORDER BY id",
	                   "bearer-alice-token");
	auto res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire) + ")");
	INFO("query error: " << (res->HasError() ? res->GetError() : ""));
	REQUIRE_FALSE(res->HasError());
	auto chunk = res->Fetch();
	REQUIRE(chunk);
	REQUIRE(chunk->size() == 2);
	REQUIRE(chunk->GetValue(0, 0).GetValue<int32_t>() == 1);
	REQUIRE(chunk->GetValue(1, 1).ToString() == "b");

	REQUIRE(authorizer->calls.load() == 1);
	REQUIRE(authorizer->last_principal == "bearer-alice-token");
	REQUIRE(authorizer->last_verify_sql == true);

	{
		std::lock_guard<std::mutex> guard(rec_mu);
		REQUIRE(binder_records.size() == 2);
		REQUIRE(binder_records[0].conn != binder_records[1].conn);
		for (const auto &rec : binder_records) {
			REQUIRE(rec.principal == "alice");
			REQUIRE(rec.roles == std::vector<std::string>{"analyst", "reader"});
			REQUIRE(rec.scopes == std::vector<std::string>{"orders:read"});
		}
	}

	// Rejected authorizer prevents execution and binder invocation.
	{
		std::lock_guard<std::mutex> guard(rec_mu);
		binder_records.clear();
	}
	authorizer->allow = false;
	const std::string wire_deny =
	    MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY, "SELECT id FROM main.items", "bearer-mallory");
	auto deny_res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire_deny) + ")");
	REQUIRE(deny_res->HasError());
	REQUIRE(deny_res->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);
	{
		std::lock_guard<std::mutex> guard(rec_mu);
		REQUIRE(binder_records.empty());
	}

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Peer-link auth helpers authenticate, confine to FROM mesh_exec('<literal>'), and clean up",
          "[mesh_host][peer_auth]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);

	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());

	quack_mesh::Ed25519KeyPair peer_keys;
	std::string err;
	REQUIRE(quack_mesh::GenerateEd25519KeyPair(peer_keys, err));
	const std::string peer_pub = quack_mesh::Base64UrlEncode(peer_keys.public_key.data(), peer_keys.public_key.size());
	const std::string peer_tok = "peer-secret-token-123";

	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('plant_1', 'quack:plant_1:9500', " + SqlQuote(peer_pub) +
	                         ", inbound_token := " + SqlQuote(peer_tok) + ", outbound_token := 'out-tok')")
	                  ->HasError());

	auto &state = GetMeshState(*db.instance);
	const std::string valid_wire =
	    MakeSignedWire(state, quack_mesh::EnvelopeKind::PING, "", "", "plant_1", {"plant_1", "hub"}, &peer_keys);
	const std::string wrong_sender_wire =
	    MakeSignedWire(state, quack_mesh::EnvelopeKind::PING, "", "", "other", {"other", "hub"}, &peer_keys);

	// Authentication checks.
	REQUIRE_FALSE(AuthenticateMeshPeerToken(*db.instance, "sid-1", "wrong-token"));
	REQUIRE(AuthenticateMeshPeerToken(*db.instance, "sid-1", peer_tok));
	{
		// Two nodes that marked each other DOWN during a partition must be able to pull again.
		std::lock_guard<std::mutex> guard(state.mu);
		state.links.at("plant_1").state = "DOWN";
	}
	REQUIRE(AuthenticateMeshPeerToken(*db.instance, "sid-1", peer_tok));

	// Strict confinement checks.
	REQUIRE(AuthorizeMeshPeerQuery(*db.instance, "sid-1", "SELECT * FROM mesh_exec(" + SqlQuote(valid_wire) + ")"));
	REQUIRE_FALSE(AuthorizeMeshPeerQuery(*db.instance, "sid-1", "SELECT 1"));
	REQUIRE_FALSE(AuthorizeMeshPeerQuery(*db.instance, "sid-1", "SELECT * FROM duckdb_secrets()"));
	REQUIRE_FALSE(AuthorizeMeshPeerQuery(*db.instance, "sid-1",
	                                     "SELECT * FROM mesh_exec(" + SqlQuote(valid_wire) + ") WHERE 1=1"));
	REQUIRE_FALSE(AuthorizeMeshPeerQuery(*db.instance, "sid-1",
	                                     "SELECT * FROM mesh_exec(" + SqlQuote(valid_wire) + "); SELECT 1"));
	REQUIRE_FALSE(AuthorizeMeshPeerQuery(*db.instance, "sid-1",
	                                     "WITH c AS (SELECT 1) SELECT * FROM mesh_exec(" + SqlQuote(valid_wire) + ")"));
	REQUIRE_FALSE(AuthorizeMeshPeerQuery(*db.instance, "sid-1",
	                                     "SELECT * FROM mesh_exec(" + SqlQuote(wrong_sender_wire) + ")"));

	// Cleanup on disconnect.
	RemoveMeshPeerSession(*db.instance, "sid-1");
	REQUIRE_FALSE(
	    AuthorizeMeshPeerQuery(*db.instance, "sid-1", "SELECT * FROM mesh_exec(" + SqlQuote(valid_wire) + ")"));

	// Invite session allows only PAIR_HELLO / PAIR_STATUS.
	auto inv_res = conn.Query("SELECT token FROM mesh_invite()");
	INFO("mesh_invite error: " << (inv_res->HasError() ? inv_res->GetError() : ""));
	REQUIRE_FALSE(inv_res->HasError());
	auto inv_tok = inv_res->Fetch()->GetValue(0, 0).ToString();
	quack_mesh::InviteToken parsed_inv;
	REQUIRE(quack_mesh::ParseAndVerifyInviteToken(inv_tok, NowEpochMs(), parsed_inv, err));
	REQUIRE(AuthenticateMeshPeerToken(*db.instance, "sid-inv", parsed_inv.secret_nonce));
	const std::string pair_hello_wire = MakeSignedWire(state, quack_mesh::EnvelopeKind::PAIR_HELLO, "{}", "",
	                                                   "joiner", {"joiner", "hub"}, &peer_keys);
	const std::string query_wire = MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY, "SELECT 1", "", "joiner",
	                                              {"joiner", "hub"}, &peer_keys);
	REQUIRE(AuthorizeMeshPeerQuery(*db.instance, "sid-inv",
	                               "SELECT * FROM mesh_exec(" + SqlQuote(pair_hello_wire) + ")"));
	REQUIRE_FALSE(AuthorizeMeshPeerQuery(*db.instance, "sid-inv",
	                                     "SELECT * FROM mesh_exec(" + SqlQuote(query_wire) + ")"));
	RemoveMeshPeerSession(*db.instance, "sid-inv");
	REQUIRE_FALSE(AuthorizeMeshPeerQuery(*db.instance, "sid-inv",
	                                     "SELECT * FROM mesh_exec(" + SqlQuote(pair_hello_wire) + ")"));

	// Host-managed flat-discovery oauth mode with empty cluster_token must reject anonymous open sessions
	// (no Bearer JWT capture, no empty token, no sentinel "dns-mesh").
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.host_managed_listener = true;
		state.tunnel_secret = "gw_tunnel";
		state.dns_trust = "oauth";
		state.cluster_token.clear();
	}
	REQUIRE_FALSE(AuthenticateMeshPeerToken(*db.instance, "sid-jwt", "Bearer eyJhbGci.eyJzdWIi.sig"));
	REQUIRE_FALSE(AuthenticateMeshPeerToken(*db.instance, "sid-empty", ""));
	REQUIRE_FALSE(AuthenticateMeshPeerToken(*db.instance, "s_dns", "dns-mesh"));
	// Explicit cluster_token is still accepted in constant time.
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.cluster_token = "explicit-cluster-secret";
	}
	REQUIRE_FALSE(AuthenticateMeshPeerToken(*db.instance, "s_bad_ct", "wrong-secret"));
	REQUIRE(AuthenticateMeshPeerToken(*db.instance, "s_ok_ct", "explicit-cluster-secret"));
	RemoveMeshPeerSession(*db.instance, "s_ok_ct");

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("LSDB sync drops wrongly typed LSAs before they are stored or gossiped on", "[mesh_host][lsdb]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	auto &state = GetMeshState(*db.instance);

	TestNodeKey peer, evil, good, victim;
	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('peer', 'quack:peer:9500', " + SqlQuote(peer.pub) + ")")->HasError());
	// Pin evil and victim so bad-LSA rejections genuinely test malformed inputs (not missing vouchers)
	// and victim's self-revocation records a pinned node_id + pubkey revocation.
	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('evil', 'quack:evil:9500', " + SqlQuote(evil.pub) + ")")->HasError());
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('victim', 'quack:victim:9500', " + SqlQuote(victim.pub) + ")")->HasError());

	const std::string good_links = R"([{"peer_id":"hub","uri":"quack:hub:9500","state":"UP","rtt_ms":1.0}])";
	const std::vector<std::string> bad_links = {
	    R"([{"peer_id":"hub","uri":5}])",
	    R"([{"peer_id":"hub","uri":null}])",
	    R"([{"peer_id":"hub","rtt_ms":"fast"}])",
	    R"([{"peer_id":"hub","mbps":[]}])",
	    R"([{"peer_id":"hub","state":1}])",
	    R"([{"peer_id":"hub","state":"SIDEWAYS"}])",
	    R"([{"peer_id":7}])",
	    R"(["hub"])",
	    R"({"peer_id":"hub"})",
	    "not json",
	};
	for (const auto &links : bad_links) {
		INFO("links_json: " << links);
		REQUIRE_NOTHROW(MergeLsdbSyncJson(*db.instance, state,
		                                  MakeLsdbSyncJson({MakeSignedLsaJson("evil", 1, links, evil)})));
		REQUIRE(state.lsdb.count("evil") == 0);
		const auto synced = nlohmann::json::parse(BuildLsdbSyncJson(state));
		bool found_evil_lsa = false;
		for (const auto &item : synced["lsas"]) {
			if (item.value("node_id", std::string()) == "evil") {
				found_evil_lsa = true;
			}
		}
		REQUIRE_FALSE(found_evil_lsa);
	}

	// One bad record must neither hide the valid records around it nor leave memory and disk different.
	std::vector<nlohmann::json> lsas;
	for (const char *field : {"node_id", "epoch", "seq", "links_json", "pubkey", "prev_pubkey", "sig", "rotation_sig"}) {
		auto bad = MakeSignedLsaJson("evil", 1, good_links, evil);
		bad[field] = nlohmann::json::object();
		lsas.push_back(bad);
	}
	auto bad_chain = MakeSignedLsaJson("evil", 1, good_links, evil);
	bad_chain["rotation_chain"] = nlohmann::json::parse(R"([{"prev_pubkey":1}])");
	lsas.push_back(bad_chain);
	lsas.push_back(MakeSignedLsaJson(
	    "peer", 1,
	    R"([{"peer_id":"hub"},{"peer_id":"good","pubkey":")" + good.pub + R"("},{"peer_id":"victim","pubkey":")" +
	        victim.pub + R"("}])",
	    peer));
	lsas.push_back(MakeSignedLsaJson("good", 1, good_links, good));
	lsas.push_back(MakeSignedLsaJson("victim", 1, R"([{"peer_id":"peer"}])", victim));
	auto rev = MakeSignedRevocationJson("victim", victim.pub, "victim", victim);
	auto bad_rev = rev;
	bad_rev["revoked_node_id"] = "victim2";
	bad_rev["reason"] = 5;
	// First admit peer, good, and victim, then test mixed valid self-revocation + bad revocation.
	REQUIRE_NOTHROW(MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson(lsas)));
	REQUIRE_NOTHROW(MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({}, {rev, bad_rev})));
	REQUIRE(state.lsdb.count("evil") == 0);
	REQUIRE(state.lsdb.count("good") == 1);
	REQUIRE(state.revocations.count("victim") == 1);
	auto on_disk = conn.Query("SELECT (SELECT string_agg(revoked_node_id, ',') FROM _quack_mesh.revocations), "
	                          "(SELECT count(*) FROM _quack_mesh.lsa WHERE node_id = 'good')");
	REQUIRE_FALSE(on_disk->HasError());
	auto row = on_disk->Fetch();
	REQUIRE(row->GetValue(0, 0).ToString() == "victim");
	REQUIRE(row->GetValue(1, 0).GetValue<int64_t>() == 1);

	// A bad row written by an older version is skipped by the route computation as well.
	{
		std::lock_guard<std::mutex> guard(state.mu);
		MeshLsaRecord rec;
		rec.node_id = "evil";
		rec.links_json = bad_links.front();
		rec.pubkey = evil.pub;
		rec.received_at_ms = NowEpochMs();
		state.lsdb["evil"] = rec;
		REQUIRE_NOTHROW(RecomputeRoutingTableLocked(state));
	}
	REQUIRE_FALSE(conn.Query("FROM mesh_topology_edges()")->HasError());
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("LSDB sync refuses unknown nodes at the entry limit and keeps updating known ones", "[mesh_host][lsdb]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	auto &state = GetMeshState(*db.instance);

	TestNodeKey known, newcomer, paired;
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('known', 'quack:known:9500', " + SqlQuote(known.pub) + ")")->HasError());
	auto merge = [&](const nlohmann::json &lsa) {
		MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({lsa}));
	};
	// Have 'known' vouch for 'newcomer' so newcomer is rejected strictly by kMaxLsdbEntries (non-vacuous).
	merge(MakeSignedLsaJson("known", 1, R"([{"peer_id":"newcomer","pubkey":")" + newcomer.pub + R"("}])", known));
	{
		std::lock_guard<std::mutex> guard(state.mu);
		for (size_t i = 0; state.lsdb.size() < kMaxLsdbEntries; ++i) {
			MeshLsaRecord rec;
			rec.node_id = "filler_" + std::to_string(i);
			rec.pubkey = rec.node_id;
			rec.received_at_ms = NowEpochMs();
			state.lsdb[rec.node_id] = rec;
		}
	}

	merge(MakeSignedLsaJson("newcomer", 1, "[]", newcomer));
	REQUIRE(state.lsdb.count("newcomer") == 0);
	REQUIRE(state.lsdb.size() == kMaxLsdbEntries);

	merge(MakeSignedLsaJson("known", 2, "[]", known));
	REQUIRE(state.lsdb.at("known").seq == 2);

	// The operator's own links are never crowded out by gossiped nodes.
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('paired', 'quack:paired:9500', " + SqlQuote(paired.pub) + ")")->HasError());
	merge(MakeSignedLsaJson("paired", 1, "[]", paired));
	REQUIRE(state.lsdb.count("paired") == 1);

	// One LSA must not bring in more nodes than the whole LSDB may hold.
	nlohmann::json many = nlohmann::json::array();
	for (size_t i = 0; i <= kMaxLsdbEntries; ++i) {
		many.push_back({{"peer_id", "leaf_" + std::to_string(i)}});
	}
	merge(MakeSignedLsaJson("known", 3, many.dump(), known));
	REQUIRE(state.lsdb.at("known").seq == 2);

	// Rows of nodes that are long gone do not come back on a restart; the own LSA always does (it carries our seq).
	const int64_t own_seq = state.lsdb.at("hub").seq;
	REQUIRE_FALSE(conn.Query("INSERT INTO _quack_mesh.lsa (node_id, epoch, seq, links_json, catalog_digest, "
	                         "stats_digest, pubkey, received_at, rx_seq) SELECT 'gone_' || i, 1, 1, '[]', '', '', "
	                         "'pk', TIMESTAMP '2100-01-01', 1 FROM range(" +
	                         std::to_string(2 * kMaxLsdbEntries) + ") t(i)")
	                  ->HasError());
	conn.BeginTransaction();
	REQUIRE(LoadStateFromSql(*conn.context, state));
	conn.Commit();
	REQUIRE(state.lsdb.size() == kMaxLsdbEntries);
	REQUIRE(state.lsdb.at("hub").seq == own_seq);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Own LSA and revocations are never published unsigned", "[mesh_host][lsdb]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	auto &state = GetMeshState(*db.instance);
	const std::string signed_sig = state.lsdb.at("hub").sig;
	REQUIRE_FALSE(signed_sig.empty());

	auto keys = SnapshotIdentityKeys(state);
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.identity_keys = nullptr;
		state.revocations["unsigned_victim"] = "";
	}
	// A first mesh_up() that fails takes the keys away again. A call that runs at that moment gets an ordinary error:
	// an INTERNAL error would invalidate the whole database.
	TestNodeKey peer;
	auto no_keys = conn.Query("CALL mesh_link_add('peer', 'quack:peer:9500', " + SqlQuote(peer.pub) + ")");
	REQUIRE(no_keys->HasError());
	REQUIRE(no_keys->GetError().find("MESH_NOT_READY") != std::string::npos);
	REQUIRE_FALSE(conn.Query("SELECT 1")->HasError());
	REQUIRE(state.lsdb.at("hub").sig == signed_sig);
	REQUIRE(BuildLsdbSyncJson(state).find("unsigned_victim") == std::string::npos);
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.identity_keys = keys;
	}
	REQUIRE_NOTHROW(PublishSelfLsa(*db.instance, state));

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("FindRouteToNode never uses a node whose public key is revoked", "[mesh_host][routing]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	auto &state = GetMeshState(*db.instance);

	TestNodeKey relay, owner;
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('relay', 'quack:relay:9500', " + SqlQuote(relay.pub) + ")")->HasError());
	MergeLsdbSyncJson(
	    *db.instance, state,
	    MakeLsdbSyncJson({MakeSignedLsaJson("relay", 1, R"([{"peer_id":"hub"},{"peer_id":"owner"}])", relay),
	                      MakeSignedLsaJson("owner", 1, R"([{"peer_id":"relay"}])", owner)}));
	REQUIRE(FindRouteToNode(state, "owner") == std::vector<std::string>({"hub", "relay", "owner"}));

	// The same key was revoked under an older node name, so only the key identifies the relay as revoked.
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.revocations["relay_old_name"] = relay.pub;
		state.revoked_pubkeys.insert(relay.pub);
		RecomputeRoutingTableLocked(state);
	}
	REQUIRE(FindRouteToNode(state, "relay").empty());
	REQUIRE(FindRouteToNode(state, "owner").empty());

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("PAIR_HELLO cannot take over a node known from the LSDB under a different key", "[mesh_host][pairing]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	auto &state = GetMeshState(*db.instance);

	auto inv_res = conn.Query("SELECT token FROM mesh_invite(auto_approve := true, max_uses := 3)");
	REQUIRE_FALSE(inv_res->HasError());
	quack_mesh::InviteToken invite;
	std::string err;
	REQUIRE(quack_mesh::ParseAndVerifyInviteToken(inv_res->Fetch()->GetValue(0, 0).ToString(), NowEpochMs(), invite,
	                                              err));
	auto pair_hello = [&](const std::string &node_id, const TestNodeKey &key) {
		const nlohmann::json payload = {{"node_id", node_id},
		                                {"pubkey", key.pub},
		                                {"advertise_uri", "quack:" + node_id + ":9500"},
		                                {"token_id", invite.token_id},
		                                {"secret_nonce", invite.secret_nonce},
		                                {"reverse_link_token", "rev-" + node_id}};
		return conn.Query("SELECT status FROM mesh_exec(" +
		                  SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::PAIR_HELLO, payload.dump(), "",
		                                          node_id, {node_id, "hub"}, &key.keys)) +
		                  ")");
	};
	auto require_approved = [&](const std::string &node_id, const TestNodeKey &key) {
		auto res = pair_hello(node_id, key);
		INFO("PAIR_HELLO error: " << (res->HasError() ? res->GetError() : ""));
		REQUIRE_FALSE(res->HasError());
		REQUIRE(res->Fetch()->GetValue(0, 0).ToString() == "APPROVED");
	};

	TestNodeKey relay_key, far_key, evil, rebuilt;
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('relay', 'quack:relay:9500', " + SqlQuote(relay_key.pub) + ")")->HasError());
	MergeLsdbSyncJson(
	    *db.instance, state,
	    MakeLsdbSyncJson({MakeSignedLsaJson("relay", 1,
	                                        R"([{"peer_id":"hub"},{"peer_id":"far","pubkey":")" + far_key.pub + R"("}])",
	                                        relay_key),
	                      MakeSignedLsaJson("far", 1, R"([{"peer_id":"relay"}])", far_key)}));
	REQUIRE(state.lsdb.at("far").pubkey == far_key.pub);

	auto takeover = pair_hello("far", evil);
	REQUIRE(takeover->HasError());
	REQUIRE(takeover->GetError().find("MESH_PAIR_CONFLICT") != std::string::npos);
	REQUIRE(state.links.count("far") == 0);
	REQUIRE(state.invites.at(invite.token_id).remaining_uses == 3);

	// The real node pairs directly, and again after a lost reply.
	require_approved("far", far_key);
	require_approved("far", far_key);

	// A node rebuilt with a new key can pair once its old LSA is past the LSA lifetime.
	REQUIRE_FALSE(conn.Query("CALL mesh_link_drop('far')")->HasError());
	REQUIRE(pair_hello("far", rebuilt)->HasError());
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.lsdb.at("far").received_at_ms -= quack_mesh::kDefaultLsaTtlMs + 1;
	}
	require_approved("far", rebuilt);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("An mDNS announcement cannot switch off TLS on our side", "[mesh_host][mdns]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	auto &state = GetMeshState(*db.instance);

	TestNodeKey peer;
	quack_mesh::MdnsConfig self_cfg;
	self_cfg.node_id = "hub";
	auto svc = std::make_shared<quack_mesh::MdnsService>(self_cfg);
	for (const char *node_id : {"plant-1", "plant-2"}) {
		quack_mesh::MdnsConfig cfg;
		cfg.node_id = node_id;
		cfg.ip_address = "10.0.0.17";
		cfg.pubkey_b64url = peer.pub;
		cfg.tls = false;
		std::vector<uint8_t> pkt;
		std::string err;
		REQUIRE(quack_mesh::BuildMdnsAnnouncementPacket(cfg, 120, pkt, err));
		REQUIRE(svc->IngestPacket(pkt.data(), pkt.size()));
	}
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.disable_ssl = false;
		state.mdns_enabled = true;
		state.mdns_service = svc;
	}

	std::string addr, err;
	REQUIRE(ResolveAndRegisterMdnsPeer(state, "plant-1", addr, err));
	auto discovered = conn.Query("CALL mesh_discover()");
	INFO("mesh_discover error: " << (discovered->HasError() ? discovered->GetError() : ""));
	REQUIRE_FALSE(discovered->HasError());
	for (const char *node_id : {"plant-1", "plant-2"}) {
		INFO(node_id);
		REQUIRE(state.links.count(node_id) == 1);
		REQUIRE_FALSE(EffectiveLinkDisableSsl(state, state.links.at(node_id)));
	}

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("C1: Owner tx mesh_down() and background reaper release DatabaseInstance without cycle or std::terminate",
          "[mesh_host][tx][c1]") {
	// (a) Calling CALL mesh_down() closes all active owner txs and immediately releases DatabaseInstance
	// when external handles drop, and CALL mesh_up() re-enables tx acceptance cleanly.
	{
		weak_ptr<DatabaseInstance> db_weak;
		{
			DBConfig cfg;
			cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
			auto db = make_uniq<DuckDB>(nullptr, &cfg);
			db->LoadStaticExtension<CoreFunctionsExtension>();
			db->LoadStaticExtension<QuackMeshExtension>();
			db_weak = db->instance;
			{
				Connection conn(*db);
				REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'owner_c1a', listen := '', "
				                         "advertise := 'quack:owner_c1a:9500', host_managed_listener := true)")
				                  ->HasError());
				REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
				auto &state = GetMeshState(*db->instance);
				const std::string beg_wire = MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN,
				                                            R"({"lease_timeout_ms":1000})", "", "", {}, nullptr, "",
				                                            "tx-c1-explicit");
				REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(beg_wire) + ")")->HasError());
				REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 1);

				// CALL mesh_down() must close all active owner txs immediately!
				REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
				REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);

				// CALL mesh_up() re-enables tx acceptance via ResetOwnerTxManager cleanly.
				REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'owner_c1a', listen := '', "
				                         "advertise := 'quack:owner_c1a:9500', host_managed_listener := true)")
				                  ->HasError());
				const std::string beg_wire2 = MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN,
				                                             R"({"lease_timeout_ms":1000})", "", "", {}, nullptr, "",
				                                             "tx-c1-reopened");
				REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(beg_wire2) + ")")->HasError());
				REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 1);
				REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
				REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);
			}
		}
		REQUIRE(db_weak.expired());
	}

	// (b) Dropping DatabaseInstance WITHOUT calling mesh_down() while a 1s-lease tx is open:
	// reaper thread must expire tx, drop tx_conn, trigger ~DatabaseInstance() on reaper thread
	// with detach() (NO self-join std::terminate()), and expire db_weak cleanly.
	{
		weak_ptr<DatabaseInstance> db_weak;
		{
			DBConfig cfg;
			cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
			auto db = make_uniq<DuckDB>(nullptr, &cfg);
			db->LoadStaticExtension<CoreFunctionsExtension>();
			db->LoadStaticExtension<QuackMeshExtension>();
			db_weak = db->instance;
			{
				Connection conn(*db);
				REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'owner_c1b', listen := '', "
				                         "advertise := 'quack:owner_c1b:9500', host_managed_listener := true)")
				                  ->HasError());
				REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
				auto &state = GetMeshState(*db->instance);
				const std::string beg_wire = MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN,
				                                            R"({"lease_timeout_ms":1000})", "", "", {}, nullptr, "",
				                                            "tx-c1-leaked");
				REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(beg_wire) + ")")->HasError());
				REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 1);
				// Intentionally omit CALL mesh_down() to exercise reaper-driven cleanup!
			}
		}
		// Wait up to 3.5s for the 1s lease to be reaped on the background thread and break the cycle.
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(3500);
		while (!db_weak.expired() && std::chrono::steady_clock::now() < deadline) {
			std::this_thread::sleep_for(std::chrono::milliseconds(50));
		}
		REQUIRE(db_weak.expired());
	}
}

TEST_CASE("M1: Connection::RelationFromQuery with attached mesh catalog throws CatalogException, not InternalException",
          "[mesh_host][m1]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);

	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_m1', listen := '', advertise := 'quack:hub_m1:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("ATTACH 'mesh:hub_m1' AS hub_r (TYPE mesh)")->HasError());

	bool threw_catalog = false;
	bool threw_internal = false;
	std::string err_msg;
	try {
		auto rel = conn.RelationFromQuery("SELECT * FROM definitely_missing_table_m1");
		(void)rel;
	} catch (const duckdb::Exception &ex) {
		ErrorData ed(ex);
		err_msg = ed.Message();
		if (ed.Type() == ExceptionType::CATALOG) {
			threw_catalog = true;
		} else if (ed.Type() == ExceptionType::INTERNAL) {
			threw_internal = true;
		}
	}
	INFO("M1 RelationFromQuery exception: " << err_msg);
	REQUIRE(threw_catalog);
	REQUIRE_FALSE(threw_internal);
	REQUIRE(err_msg.find("definitely_missing_table_m1") != std::string::npos);
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("M16: Owner tx_conn does NOT receive HostConnectionMarker and invokes MeshExecutionBinder on all tx stages",
          "[mesh_host][hooks][m16]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	std::mutex hook_mu;
	std::unordered_set<Connection *> marked_conns;
	std::vector<BinderRecord> binder_records;
	SetMeshHostConnectionMarker(*db.instance, [&](Connection &c) {
		std::lock_guard<std::mutex> g(hook_mu);
		marked_conns.insert(&c);
	});
	SetMeshExecutionBinder(*db.instance,
	                       [&](Connection &c, const quack_mesh::Envelope &env, const MeshAuthResult &auth) {
		                       std::lock_guard<std::mutex> g(hook_mu);
		                       binder_records.push_back(
		                           {&c, env.kind, env.qid, env.sql, auth.principal, auth.roles, auth.scopes});
	                       });

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_m16', listen := '', advertise := 'quack:hub_m16:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.m16_t (id INTEGER)")->HasError());

	auto &state = GetMeshState(*db.instance);
	{
		std::lock_guard<std::mutex> g(hook_mu);
		marked_conns.clear();
		binder_records.clear();
	}

	const std::string tx_id = "tx-m16-1";
	const std::string qid_w = "q-m16-w1";
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
	                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
	                                                 nullptr, "", tx_id)) +
	                         ")")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
	                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
	                                                 "INSERT INTO main.m16_t VALUES (42)", "", "", {}, nullptr, qid_w,
	                                                 tx_id)) +
	                         ")")
	                  ->HasError());
	auto qres = conn.Query("SELECT * FROM mesh_exec(" +
	                       SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY,
	                                               "SELECT id FROM main.m16_t", "", "", {}, nullptr, "", tx_id)) +
	                       ")");
	REQUIRE_FALSE(qres->HasError());
	REQUIRE(qres->Fetch()->GetValue(0, 0).GetValue<int32_t>() == 42);

	const std::string manifest = ComputeTxWriteSetManifest({qid_w + ":0"});
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
	                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, manifest, "", "", {},
	                                                 nullptr, "", tx_id)) +
	                         ")")
	                  ->HasError());

	{
		std::lock_guard<std::mutex> g(hook_mu);
		bool saw_begin = false, saw_write = false, saw_query = false, saw_commit = false;
		Connection *tx_conn_ptr = nullptr;
		for (const auto &rec : binder_records) {
			if (!tx_conn_ptr) {
				tx_conn_ptr = rec.conn;
			}
			REQUIRE(rec.conn == tx_conn_ptr);
			REQUIRE(marked_conns.count(rec.conn) == 0);
			if (rec.kind == quack_mesh::EnvelopeKind::TX_BEGIN) {
				saw_begin = true;
			} else if (rec.kind == quack_mesh::EnvelopeKind::WRITE) {
				saw_write = true;
			} else if (rec.kind == quack_mesh::EnvelopeKind::QUERY) {
				saw_query = true;
			} else if (rec.kind == quack_mesh::EnvelopeKind::TX_COMMIT) {
				saw_commit = true;
			}
		}
		REQUIRE(saw_begin);
		REQUIRE(saw_write);
		REQUIRE(saw_query);
		REQUIRE(saw_commit);
	}

	CloseAllOwnerTxs(state);
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("M4/M11/M12/M13/L4/H7/M10: Owner transaction security, manifest, quotas, tombstones, in-flight & deadline",
          "[mesh_host][tx][hardening]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	RegisterTestSleepMsFunction(*db.instance);

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'owner_h', listen := '', advertise := 'quack:owner_h:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.ht (id INTEGER)")->HasError());

	auto &state = GetMeshState(*db.instance);

	// Register two remote peers: peer_a and peer_b
	quack_mesh::Ed25519KeyPair keys_a, keys_b;
	std::string kerr;
	REQUIRE(quack_mesh::GenerateEd25519KeyPair(keys_a, kerr));
	REQUIRE(quack_mesh::GenerateEd25519KeyPair(keys_b, kerr));
	const std::string pub_a = quack_mesh::Base64UrlEncode(keys_a.public_key.data(), keys_a.public_key.size());
	const std::string pub_b = quack_mesh::Base64UrlEncode(keys_b.public_key.data(), keys_b.public_key.size());
	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('peer_a', 'quack:peer_a:9500', " + SqlQuote(pub_a) +
	                         ", inbound_token := 'tok-a', outbound_token := 'out-a')")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('peer_b', 'quack:peer_b:9500', " + SqlQuote(pub_b) +
	                         ", inbound_token := 'tok-b', outbound_token := 'out-b')")
	                  ->HasError());

	auto exec_wire = [&](const std::string &wire) {
		return conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire) + ")");
	};

	// --- M11: Manifest mismatch aborts commit & leaves 0 rows; valid manifest commits & M4 retry returns OK ---
	{
		const std::string tx_bad = "tx-manifest-bad";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_bad))
		                  ->HasError());
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
		                                       "INSERT INTO main.ht VALUES (101)", "", "peer_a", {"peer_a", "owner_h"},
		                                       &keys_a, "q-bad-1", tx_bad))
		                  ->HasError());
		auto bad_com = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT,
		                                        "manifest_sha256=deadbeef;count=99", "", "peer_a",
		                                        {"peer_a", "owner_h"}, &keys_a, "", tx_bad));
		REQUIRE(bad_com->HasError());
		REQUIRE(bad_com->GetError().find("MESH_TX_MANIFEST_MISMATCH") != std::string::npos);
		REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.ht WHERE id = 101")
		            ->Fetch()
		            ->GetValue(0, 0)
		            .GetValue<int64_t>() == 0);

		const std::string tx_ok = "tx-manifest-ok";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_ok))
		                  ->HasError());
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
		                                       "INSERT INTO main.ht VALUES (102)", "", "peer_a", {"peer_a", "owner_h"},
		                                       &keys_a, "q-ok-1", tx_ok))
		                  ->HasError());
		const std::string good_manifest = ComputeTxWriteSetManifest({"q-ok-1:0"});
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, good_manifest, "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_ok))
		                  ->HasError());
		// M4: Retrying TX_COMMIT immediately hits durable COMMITTED outcome cache and returns OK cleanly.
		auto retry_com = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, good_manifest, "",
		                                          "peer_a", {"peer_a", "owner_h"}, &keys_a, "", tx_ok));
		REQUIRE_FALSE(retry_com->HasError());
		REQUIRE(retry_com->Fetch()->GetValue(0, 0).ToString() == "OK");
		REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.ht WHERE id = 102")
		            ->Fetch()
		            ->GetValue(0, 0)
		            .GetValue<int64_t>() == 1);
	}

	// --- Cross-origin hijack blocked on QUERY / WRITE / TX_COMMIT / TX_ROLLBACK ---
	{
		const std::string tx_hijack = "tx-owned-by-a";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_hijack))
		                  ->HasError());
		for (auto kind : {quack_mesh::EnvelopeKind::QUERY, quack_mesh::EnvelopeKind::WRITE,
		                  quack_mesh::EnvelopeKind::TX_COMMIT, quack_mesh::EnvelopeKind::TX_ROLLBACK}) {
			const std::string sql = (kind == quack_mesh::EnvelopeKind::QUERY)
			                            ? "SELECT 1"
			                            : ((kind == quack_mesh::EnvelopeKind::WRITE) ? "INSERT INTO main.ht VALUES (9)"
			                                                                         : "");
			auto res = exec_wire(
			    MakeSignedWire(state, kind, sql, "", "peer_b", {"peer_b", "owner_h"}, &keys_b, "", tx_hijack));
			REQUIRE(res->HasError());
			REQUIRE(res->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);
		}
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_hijack))
		                  ->HasError());
	}

	// --- M13: Per-caller active tx quota isolation (max=4 -> per_caller_cap=2) ---
	{
		REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_max_active_txs = 4")->HasError());
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", "tx-qa-1"))
		                  ->HasError());
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", "tx-qa-2"))
		                  ->HasError());
		auto over_a = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", "tx-qa-3"));
		REQUIRE(over_a->HasError());
		REQUIRE(over_a->GetError().find("MESH_OVERLOADED") != std::string::npos);

		// peer_b MUST still succeed because peer_a cannot starve the global pool!
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_b",
		                                       {"peer_b", "owner_h"}, &keys_b, "", "tx-qb-1"))
		                  ->HasError());
		for (const auto &tid : {"tx-qa-1", "tx-qa-2"}) {
			REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "peer_a",
			                                       {"peer_a", "owner_h"}, &keys_a, "", tid))
			                  ->HasError());
		}
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "peer_b",
		                                       {"peer_b", "owner_h"}, &keys_b, "", "tx-qb-1"))
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_max_active_txs = 32")->HasError());
	}

	// --- M13: Max lifetime cap expires tx even under repeated TX_BEGIN heartbeats ---
	{
		const std::string tx_life = "tx-max-life";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN,
		                                       R"({"lease_timeout_ms":5000,"max_lifetime_ms":1000})", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_life))
		                  ->HasError());
		for (int i = 0; i < 3; ++i) {
			std::this_thread::sleep_for(std::chrono::milliseconds(250));
			auto hb = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN,
			                                   R"({"lease_timeout_ms":5000,"max_lifetime_ms":1000})", "", "peer_a",
			                                   {"peer_a", "owner_h"}, &keys_a, "", tx_life));
			REQUIRE_FALSE(hb->HasError());
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(400));
		// Once max_lifetime_ms elapses despite repeated heartbeats, QUERY MUST fail with MESH_TX_EXPIRED / NOT_FOUND
		// and active tx count must drop to 0 (R2-20 tightened assertion)!
		auto q_exp_hb = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY, "SELECT 1", "", "peer_a",
		                                         {"peer_a", "owner_h"}, &keys_a, "", tx_life));
		REQUIRE(q_exp_hb->HasError());
		REQUIRE((q_exp_hb->GetError().find("MESH_TX_EXPIRED") != std::string::npos ||
		         q_exp_hb->GetError().find("MESH_TX_NOT_FOUND") != std::string::npos));
		REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);
	}

	// --- M12: Out-of-order TX_ROLLBACK tombstone blocks late TX_BEGIN ---
	{
		const std::string tx_late = "tx-late-tombstone";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_late))
		                  ->HasError());
		auto late_beg = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                         {"peer_a", "owner_h"}, &keys_a, "", tx_late));
		REQUIRE(late_beg->HasError());
		REQUIRE(late_beg->GetError().find("MESH_TX_ABORTED") != std::string::npos);
	}

	// --- H7: In-flight long QUERY survives past lease_timeout_ms & does not block 2nd caller TX_BEGIN ---
	{
		const std::string tx_slow = "tx-inflight-h7";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN,
		                                       R"({"lease_timeout_ms":1000,"max_lifetime_ms":10000})", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_slow))
		                  ->HasError());
		std::atomic<bool> slow_ok{false};
		std::atomic<bool> slept_once{false};
		std::string slow_err;
		SetMeshExecutionBinder(*db.instance, [&](Connection &, const quack_mesh::Envelope &benv, const MeshAuthResult &) {
			if (benv.tx_id == tx_slow && benv.kind == quack_mesh::EnvelopeKind::QUERY && !slept_once.exchange(true)) {
				std::this_thread::sleep_for(std::chrono::milliseconds(1350));
			}
		});
		std::thread slow_thr([&]() {
			Connection c2(db);
			auto res = c2.Query("SELECT * FROM mesh_exec(" +
			                    SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY,
			                                            "SELECT 1350::BIGINT", "", "peer_a",
			                                            {"peer_a", "owner_h"}, &keys_a, "", tx_slow)) +
			                    ")");
			if (res->HasError()) {
				slow_err = res->GetError();
			} else {
				auto ch = res->Fetch();
				slow_ok.store(ch && ch->size() == 1 && ch->GetValue(0, 0).GetValue<int64_t>() == 1350);
			}
		});
		// Wait until slow query is in flight past the 1s lease, then verify peer_b's TX_BEGIN is NOT blocked.
		std::this_thread::sleep_for(std::chrono::milliseconds(250));
		const auto t0 = std::chrono::steady_clock::now();
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_b",
		                                       {"peer_b", "owner_h"}, &keys_b, "", "tx-fast-peer-b"))
		                  ->HasError());
		const auto elapsed_ms =
		    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		REQUIRE(elapsed_ms < 500);
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "peer_b",
		                                       {"peer_b", "owner_h"}, &keys_b, "", "tx-fast-peer-b"))
		                  ->HasError());
		slow_thr.join();
		SetMeshExecutionBinder(*db.instance, nullptr);
		INFO("H7 slow_err: " << slow_err);
		REQUIRE(slow_ok.load());
		// Transaction must still be alive and committable after the 1.35s in-flight op!
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT,
		                                       ComputeTxWriteSetManifest({}), "", "peer_a", {"peer_a", "owner_h"},
		                                       &keys_a, "", tx_slow))
		                  ->HasError());
	}

	// --- M10: In-tx WRITE respects ScopedDeadlineWatchdog ---
	{
		const std::string tx_dl = "tx-deadline-m10";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_dl))
		                  ->HasError());
		const auto t0 = std::chrono::steady_clock::now();
		auto dl_res = exec_wire(MakeSignedWire(
		    state, quack_mesh::EnvelopeKind::WRITE,
		    "INSERT INTO main.ht SELECT count(*)::INTEGER FROM range(1000000) a, range(100000) b WHERE (a.range + b.range) % 7 = 0",
		    "", "peer_a", {"peer_a", "owner_h"}, &keys_a, "q-m10-dl", tx_dl, NowEpochMs() + 180));
		const auto elapsed_ms =
		    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		REQUIRE(dl_res->HasError());
		REQUIRE(dl_res->GetError().find("MESH_DEADLINE") != std::string::npos);
		REQUIRE(elapsed_ms < 1500);
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_dl))
		                  ->HasError());
	}

	// --- M13 OAuth read-only TX_BEGIN rejection + cross-principal hijack + L4 expired-JWT TX_ROLLBACK ---
	{
		struct PolicyAuthorizer final : public IMeshAuthorizer {
			MeshAuthResult Authorize(DatabaseInstance &, MeshInstanceState &, const quack_mesh::Envelope &env,
			                         bool verify_sql_policy) const override {
				if (env.principal == "tok-expired") {
					throw InvalidInputException("MESH_AUTHN_FAILED: token expired");
				}
				if (env.principal == "tok-readonly") {
					if (verify_sql_policy && StringUtil::Lower(env.sql).find("insert") != std::string::npos) {
						throw InvalidInputException("MESH_AUTHZ_DENIED: read-only principal cannot write");
					}
					return {"readonly-user", {"reader"}, {"read"}};
				}
				if (env.principal == "tok-writer-b") {
					return {"writer-b", {"writer"}, {"write"}};
				}
				return {"writer-a", {"writer"}, {"write"}};
			}
		};
		auto authz = std::make_shared<PolicyAuthorizer>();
		SetMeshAuthorizer(*db.instance, authz);
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.auth_mode = "quack_oauth";
		}

		// Read-only principal rejected on TX_BEGIN
		auto ro_beg = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "tok-readonly",
		                                       "peer_a", {"peer_a", "owner_h"}, &keys_a, "", "tx-ro-denied"));
		REQUIRE(ro_beg->HasError());
		REQUIRE(ro_beg->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);

		// Writer A opens tx
		const std::string tx_oa = "tx-oauth-a";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "tok-writer-a",
		                                       "peer_a", {"peer_a", "owner_h"}, &keys_a, "", tx_oa))
		                  ->HasError());

		// Same origin (peer_a) but different principal (writer-b) must be blocked!
		auto hijack_p = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY, "SELECT 1", "tok-writer-b",
		                                         "peer_a", {"peer_a", "owner_h"}, &keys_a, "", tx_oa));
		REQUIRE(hijack_p->HasError());
		REQUIRE(hijack_p->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);

		// L4: Expired JWT on TX_ROLLBACK from verified origin peer_a MUST succeed!
		auto exp_rb = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "tok-expired",
		                                       "peer_a", {"peer_a", "owner_h"}, &keys_a, "", tx_oa));
		REQUIRE_FALSE(exp_rb->HasError());
		REQUIRE(exp_rb->Fetch()->GetValue(0, 0).ToString() == "OK");
		REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);
	}

	CloseAllOwnerTxs(state);
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("R2-B5: Autocommit remote WRITE/WRITE_STAGE/WRITE_COMMIT invoke MeshExecutionBinder on unmarked connection",
          "[mesh_host][r2_fixes][b5]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	std::mutex hook_mu;
	std::unordered_set<Connection *> marked_conns;
	std::vector<BinderRecord> binder_records;
	SetMeshHostConnectionMarker(*db.instance, [&](Connection &c) {
		std::lock_guard<std::mutex> g(hook_mu);
		marked_conns.insert(&c);
	});
	SetMeshExecutionBinder(*db.instance,
	                       [&](Connection &c, const quack_mesh::Envelope &env, const MeshAuthResult &auth) {
		                       std::lock_guard<std::mutex> g(hook_mu);
		                       binder_records.push_back(
		                           {&c, env.kind, env.qid, env.sql, auth.principal, auth.roles, auth.scopes});
	                       });

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_b5', listen := '', advertise := 'quack:hub_b5:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.b5_t (id INTEGER)")->HasError());

	auto &state = GetMeshState(*db.instance);
	{
		std::lock_guard<std::mutex> g(hook_mu);
		marked_conns.clear();
		binder_records.clear();
	}

	// 1. Autocommit WRITE
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
	                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
	                                                 "INSERT INTO main.b5_t VALUES (1)", "", "", {}, nullptr,
	                                                 "q-b5-w1")) +
	                         ")")
	                  ->HasError());

	// 2. Autocommit WRITE_STAGE + WRITE_COMMIT
	const std::string qid_st = "q_b5_stage";
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
	                         SqlQuote(MakeSignedWire(
	                             state, quack_mesh::EnvelopeKind::WRITE_STAGE,
	                             "CREATE TABLE IF NOT EXISTS mesh_tmp.q_q_b5_stage (id INTEGER); "
	                             "INSERT INTO mesh_tmp.q_q_b5_stage VALUES (2), (3)",
	                             "", "", {}, nullptr, qid_st, "", 0, 1)) +
	                         ")")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
	                         SqlQuote(MakeSignedWire(
	                             state, quack_mesh::EnvelopeKind::WRITE_COMMIT,
	                             "INSERT INTO main.b5_t SELECT id FROM mesh_tmp.q_q_b5_stage", "", "", {}, nullptr,
	                             qid_st, "", 0, -1)) +
	                         ")")
	                  ->HasError());

	REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.b5_t")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 3);
	REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM information_schema.tables WHERE table_schema = 'mesh_tmp'")
	            ->Fetch()
	            ->GetValue(0, 0)
	            .GetValue<int64_t>() == 0);

	{
		std::lock_guard<std::mutex> g(hook_mu);
		bool saw_write = false, saw_stage = false, saw_commit = false;
		for (const auto &rec : binder_records) {
			REQUIRE(marked_conns.count(rec.conn) == 0);
			if (rec.kind == quack_mesh::EnvelopeKind::WRITE) {
				saw_write = true;
			} else if (rec.kind == quack_mesh::EnvelopeKind::WRITE_STAGE) {
				saw_stage = true;
			} else if (rec.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) {
				saw_commit = true;
			}
		}
		REQUIRE(saw_write);
		REQUIRE(saw_stage);
		REQUIRE(saw_commit);
	}

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("R2-B3: Throwing MeshExecutionBinder during TX_COMMIT aborts cleanly and frees tx_conn/DatabaseInstance",
          "[mesh_host][r2_fixes][b3]") {
	weak_ptr<DatabaseInstance> db_weak;
	{
		auto db = make_uniq<DuckDB>(nullptr);
		db->LoadStaticExtension<CoreFunctionsExtension>();
		db->LoadStaticExtension<QuackMeshExtension>();
		db_weak = db->instance;

		SetMeshExecutionBinder(*db->instance,
		                       [](Connection &, const quack_mesh::Envelope &env, const MeshAuthResult &) {
			                       if (env.kind == quack_mesh::EnvelopeKind::TX_COMMIT) {
				                       throw InvalidInputException("MESH_AUTHZ_DENIED: principal revoked at commit");
			                       }
		                       });
		{
			Connection conn(*db);
			REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_b3', listen := '', advertise := 'quack:hub_b3:9500', "
			                         "host_managed_listener := true)")
			                  ->HasError());
			REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
			REQUIRE_FALSE(conn.Query("CREATE TABLE main.b3_t (id INTEGER)")->HasError());

			auto &state = GetMeshState(*db->instance);
			const std::string tx_id = "tx-b3-throw";
			const std::string qid_w = "q-b3-w1";
			REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
			                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "",
			                                                 {}, nullptr, "", tx_id)) +
			                         ")")
			                  ->HasError());
			REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
			                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
			                                                 "INSERT INTO main.b3_t VALUES (77)", "", "", {}, nullptr,
			                                                 qid_w, tx_id)) +
			                         ")")
			                  ->HasError());

			const std::string manifest = ComputeTxWriteSetManifest({qid_w + ":0"});
			auto com1 = conn.Query("SELECT * FROM mesh_exec(" +
			                       SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, manifest, "", "",
			                                               {}, nullptr, "", tx_id)) +
			                       ")");
			REQUIRE(com1->HasError());
			REQUIRE(com1->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);

			// Retry must NOT hang waiting on COMMITTING; it must immediately return the aborted error!
			const auto t0 = std::chrono::steady_clock::now();
			auto com2 = conn.Query("SELECT * FROM mesh_exec(" +
			                       SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, manifest, "", "",
			                                               {}, nullptr, "", tx_id, NowEpochMs() + 5000)) +
			                       ")");
			const auto elapsed =
			    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
			REQUIRE(com2->HasError());
			INFO("R3-5 retry error: " << com2->GetError());
			REQUIRE(com2->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);
			REQUIRE(elapsed < 1000);
			REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.b3_t")->Fetch()->GetValue(0, 0).GetValue<int64_t>() ==
			        0);
			REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);
			// Omit mesh_down intentionally to prove tx_conn was released and does not recreate the C1 ref cycle!
		}
	}
	// Stop reaper / check db_weak expires promptly without hanging!
	REQUIRE(db_weak.expired());
}

TEST_CASE("R2-M8: Internal write_log/mesh_tmp bookkeeping succeeds when host binder denies SQL access to _quack_mesh",
          "[mesh_host][r2_fixes][m8]") {
	struct DenyInternalSchemaState final : public ClientContextState {};
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	// Register an OptimizerExtension simulating a strict host policy that blocks any SQL touching _quack_mesh
	// on user-bound connections.
	OptimizerExtension host_policy_opt;
	host_policy_opt.pre_optimize_function = [](OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan) {
		if (!input.context.registered_state->Get<DenyInternalSchemaState>("host_deny_internal_schema")) {
			return;
		}
		std::function<void(const LogicalOperator &)> check = [&](const LogicalOperator &op) {
			if (op.type == LogicalOperatorType::LOGICAL_INSERT) {
				const auto &ins = op.Cast<LogicalInsert>();
				if (StringUtil::CIEquals(ins.table.schema.name.GetIdentifierName(), "_quack_mesh")) {
					throw InvalidInputException("MESH_AUTHZ_DENIED: host policy forbids SQL write to _quack_mesh");
				}
			} else if (op.type == LogicalOperatorType::LOGICAL_GET) {
				const auto &get = op.Cast<LogicalGet>();
				auto tbl = get.GetTable();
				if (tbl && StringUtil::CIEquals(tbl->schema.name.GetIdentifierName(), "_quack_mesh")) {
					throw InvalidInputException("MESH_AUTHZ_DENIED: host policy forbids SQL read of _quack_mesh");
				}
			}
			for (const auto &c : op.children) {
				if (c) {
					check(*c);
				}
			}
		};
		if (plan) {
			check(*plan);
		}
	};
	OptimizerExtension::Register(DBConfig::GetConfig(*db.instance), std::move(host_policy_opt));

	SetMeshExecutionBinder(*db.instance, [](Connection &c, const quack_mesh::Envelope &, const MeshAuthResult &) {
		c.context->registered_state->GetOrCreate<DenyInternalSchemaState>("host_deny_internal_schema");
	});

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_m8', listen := '', advertise := 'quack:hub_m8:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.m8_t (id INTEGER)")->HasError());

	auto &state = GetMeshState(*db.instance);

	// 1. Explicit tx with WRITE + TX_COMMIT (touches _quack_mesh.write_log(-99)) must succeed!
	const std::string tx_id = "tx-m8-ok";
	const std::string qid_w = "q-m8-w1";
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
	                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
	                                                 nullptr, "", tx_id)) +
	                         ")")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
	                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
	                                                 "INSERT INTO main.m8_t VALUES (10)", "", "", {}, nullptr, qid_w,
	                                                 tx_id)) +
	                         ")")
	                  ->HasError());
	auto com = conn.Query("SELECT * FROM mesh_exec(" +
	                      SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT,
	                                              ComputeTxWriteSetManifest({qid_w + ":0"}), "", "", {}, nullptr, "",
	                                              tx_id)) +
	                      ")");
	INFO("M8 TX_COMMIT error: " << (com->HasError() ? com->GetError() : ""));
	REQUIRE_FALSE(com->HasError());

	// 2. Autocommit WRITE must also succeed under the strict host policy!
	auto acw = conn.Query("SELECT * FROM mesh_exec(" +
	                      SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
	                                              "INSERT INTO main.m8_t VALUES (20)", "", "", {}, nullptr, "q-m8-ac")) +
	                      ")");
	INFO("M8 autocommit WRITE error: " << (acw->HasError() ? acw->GetError() : ""));
	REQUIRE_FALSE(acw->HasError());
	REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.m8_t")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 2);

	// 3. Direct user SQL targeting _quack_mesh must still be denied!
	auto bad_q = conn.Query("SELECT * FROM mesh_exec(" +
	                        SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY,
	                                                "SELECT * FROM _quack_mesh.write_log")) +
	                        ")");
	REQUIRE(bad_q->HasError());
	REQUIRE(bad_q->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Remote SQL guard is fail-closed: only reads of the mesh catalog's user tables, no files, no hidden writes",
          "[mesh_host][remote_sql_guard]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	auto ok = [&](const std::string &sql) {
		auto res = conn.Query(sql);
		INFO(sql << " -> " << (res->HasError() ? res->GetError() : "ok"));
		REQUIRE_FALSE(res->HasError());
	};
	const TempDbPath tmp("guard");
	const std::string csv = tmp.path.string() + ".csv";
	ok("COPY (SELECT 'hunter2' AS pw) TO " + SqlQuote(csv));
	ok("CALL mesh_up(node_id := 'hub_guard', listen := '', advertise := 'quack:hub_guard:9500', "
	   "host_managed_listener := true)");
	ok("CREATE TABLE t AS SELECT 1::BIGINT AS a");
	ok("CREATE TABLE pk (id INTEGER PRIMARY KEY, v BIGINT)");
	ok("CREATE SEQUENCE seq");
	ok("CREATE VIEW file_view AS SELECT * FROM " + SqlQuote(csv));
	ok("ATTACH ':memory:' AS private_db");
	ok("CREATE TABLE private_db.main.secret AS SELECT 'hunter2' AS pw");

	auto &state = GetMeshState(*db.instance);
	auto run = [&](quack_mesh::EnvelopeKind kind, const std::string &sql, const std::string &tx_id = "") {
		return conn.Query("SELECT * FROM mesh_exec(" +
		                  SqlQuote(MakeSignedWire(state, kind, sql, "", "", {}, nullptr, "", tx_id)) + ")");
	};
	auto denied = [&](quack_mesh::EnvelopeKind kind, const std::string &sql) {
		auto res = run(kind, sql);
		INFO(sql << " -> " << (res->HasError() ? res->GetError() : "NOT DENIED"));
		CHECK(res->HasError());
		CHECK((res->HasError() && res->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos));
	};
	auto allowed = [&](quack_mesh::EnvelopeKind kind, const std::string &sql, const std::string &tx_id = "") {
		auto res = run(kind, sql, tx_id);
		INFO(sql << " -> " << (res->HasError() ? res->GetError() : "ok"));
		CHECK_FALSE(res->HasError());
	};
	const auto QUERY = quack_mesh::EnvelopeKind::QUERY;
	const auto WRITE = quack_mesh::EnvelopeKind::WRITE;
	const std::string file = SqlQuote(csv);
	const std::string file_id = "\"" + csv + "\"";
	const std::string file_subquery = "(SELECT count(*) FROM read_text(" + file + "))";

	// Nested too deeply for the stack.
	for (const std::string part : {",t", " INTERSECT SELECT 1", " EXCEPT SELECT 1"}) {
		denied(QUERY, "SELECT 1 FROM t" + StringUtil::Repeat(part, 50000));
	}
	allowed(QUERY, "SELECT 1 FROM t" + StringUtil::Repeat(",t", 200));

	// Writes hidden in a read (mesh_allow_writes is off here).
	denied(QUERY, "WITH x AS (INSERT INTO t VALUES (666) RETURNING a) SELECT * FROM x");
	denied(QUERY, "WITH x AS (UPDATE t SET a = 666 RETURNING a) SELECT * FROM x");
	denied(QUERY, "SELECT * FROM (WITH x AS (DELETE FROM t RETURNING a) SELECT * FROM x)");
	denied(QUERY, "SELECT (WITH x AS (DELETE FROM t RETURNING a) SELECT count(*) FROM x)");
	denied(QUERY, "SELECT setval('seq', 100)");
	denied(QUERY, "SELECT nextval('seq')");
	// Files and URLs.
	denied(QUERY, "SELECT * FROM " + file);
	denied(QUERY, "SELECT * FROM 'http://127.0.0.1:9/x.csv'");
	denied(QUERY, "SELECT " + file_subquery);
	denied(QUERY, "SELECT a FROM t WHERE a IN (SELECT 1 FROM " + file + ")");
	denied(QUERY, "SELECT a FROM t ORDER BY " + file_subquery);
	denied(QUERY, "SELECT a FROM t LIMIT " + file_subquery);
	denied(QUERY, "SELECT * FROM parquet_metadata(" + file + ")");
	denied(QUERY, "SELECT * FROM (PIVOT (FROM " + file + ") ON pw IN ('hunter2') USING count(*))");
	// A CTE name is only valid inside its own scope: elsewhere the same name is a file path.
	denied(QUERY, "WITH " + file_id + " AS (SELECT * FROM " + file_id + ") SELECT * FROM " + file_id);
	denied(QUERY, "SELECT * FROM (WITH " + file_id + " AS (SELECT 1) SELECT 1), " + file_id);
	// Dynamic SQL, catalogs, settings, control functions and other databases.
	denied(QUERY, "SELECT * FROM json_execute_serialized_sql(json_serialize_sql('SELECT 1'))");
	denied(QUERY, "SELECT * FROM enable_logging()");
	denied(QUERY, "SELECT * FROM checkpoint()");
	denied(QUERY, "SELECT * FROM (SHOW ALL TABLES)");
	denied(QUERY, "SELECT * FROM (DESCRIBE t)");
	denied(QUERY, "SELECT * FROM pg_settings");
	denied(QUERY, "SELECT * FROM pg_catalog.pg_settings");
	denied(QUERY, "SELECT * FROM information_schema.tables");
	denied(QUERY, "SELECT * FROM sqlite_master");
	denied(QUERY, "SELECT sum(a ORDER BY getenv('HOME')) FROM t");
	denied(QUERY, "SELECT count(*) FILTER (WHERE getenv('HOME') = 'x') FROM t");
	denied(QUERY, "SELECT * REPLACE (getenv('HOME') AS a) FROM t");
	denied(QUERY, "SELECT json_serialize_plan('SELECT getenv(''HOME'')', optimize := true)");
	denied(QUERY, "SELECT * FROM private_db.main.secret");
	denied(QUERY, "SELECT * FROM private_db.secret");
	for (const char *sql : {"SELECT * FROM /*hide*/ \"_QUACK_MESH\" /*x*/ .invites",
	                        "SELECT * FROM mesh_invite()",
	                        "SELECT * FROM \"DUCKDB_SECRETS\"()",
	                        "SELECT * FROM duckdb_settings()",
	                        "SELECT * FROM glob('/etc/*')",
	                        "SELECT * FROM query('SELECT 1')",
	                        "SELECT * FROM query_table('t')",
	                        "SELECT * FROM read_text('/etc/passwd')",
	                        "SELECT * FROM read_blob('/etc/passwd')",
	                        "SELECT * FROM read_csv_auto('x.csv')",
	                        "SELECT current_setting('mesh_principal_token')",
	                        "SELECT 1; SELECT 2",
	                        "SELECT 1; SET threads = 4",
	                        "CALL mesh_up()",
	                        "PRAGMA database_list",
	                        "SET mesh_allow_writes = true",
	                        "ATTACH 'x.db' AS other",
	                        "DETACH private_db",
	                        "LOAD 'evil'",
	                        "INSTALL httpfs",
	                        "COPY t TO 'leak.csv'",
	                        "EXPLAIN SELECT 1",
	                        "INSERT INTO t VALUES (1)",
	                        "",
	                        "-- only a comment"}) {
		denied(QUERY, sql);
	}
	REQUIRE(conn.Query("SELECT a FROM t")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 1);

	// Ordinary reads keep working over catalog tables and safe views; file-backed views are blocked under S4.
	allowed(QUERY, "SELECT * FROM t JOIN main.t t2 USING (a) WHERE a IN (SELECT a FROM t)");
	allowed(QUERY,
	        "WITH c AS MATERIALIZED (SELECT a FROM t), d AS (SELECT * FROM c) SELECT (SELECT max(a) FROM d) FROM c");
	allowed(QUERY, "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT * FROM r");
	allowed(QUERY, "SELECT * FROM range(3) UNION ALL SELECT unnest([4, 5]) UNION ALL (VALUES (6))");
	denied(QUERY, "SELECT * FROM file_view");

	ok("SET GLOBAL mesh_allow_writes = true");
	for (const char *sql :
	     {"INSERT INTO private_db.main.secret VALUES ('x')", "INSERT INTO private_db.secret VALUES ('x')",
	      "UPDATE private_db.secret SET pw = 'x'", "CREATE TABLE private_db.x0 (a INTEGER)",
	      "INSERT INTO \"_Quack_Mesh\".config SELECT * FROM t", "UPDATE _quack_mesh.config SET node_id = 'x'",
	      "DELETE FROM _quack_mesh.revocations", "CREATE TABLE mesh_tmp.x (a INTEGER)", "SELECT 1", "DROP TABLE t",
	      "CREATE VIEW v AS SELECT 1", "CREATE MACRO m() AS 1", "ALTER TABLE t ADD COLUMN b INTEGER", ""}) {
		denied(WRITE, sql);
	}
	denied(WRITE, "INSERT INTO t SELECT " + file_subquery);
	denied(WRITE, "INSERT INTO t VALUES (" + file_subquery + ")");
	denied(WRITE, "INSERT INTO t SELECT 1 WHERE EXISTS (SELECT 1 FROM _quack_mesh.config)");
	denied(WRITE, "INSERT INTO pk VALUES (1, 1) ON CONFLICT (id) DO UPDATE SET v = " + file_subquery);
	denied(WRITE, "WITH x AS (DELETE FROM pk RETURNING id) INSERT INTO t SELECT id FROM x");
	denied(WRITE, "UPDATE t SET a = " + file_subquery);
	denied(WRITE, "UPDATE t SET a = 1 RETURNING " + file_subquery);
	denied(WRITE, "UPDATE " + file_id + " SET pw = 'x'");
	denied(WRITE, "DELETE FROM t WHERE a = " + file_subquery);
	denied(WRITE, "DELETE FROM t USING " + file_id);
	denied(WRITE, "CREATE TABLE x1 AS SELECT * FROM " + file);
	denied(WRITE, "CREATE TABLE x2 (a VARCHAR DEFAULT (getenv('HOME')))");
	denied(WRITE, "CREATE TABLE x3 (a VARCHAR, CHECK (a <> getenv('HOME')))");

	allowed(WRITE, "INSERT INTO t SELECT a + 1 FROM t WHERE a = (SELECT max(a) FROM t)");
	allowed(WRITE, "WITH c AS (SELECT 5 AS a) INSERT INTO t SELECT a FROM c");
	allowed(WRITE, "UPDATE t SET a = a + 1 FROM (SELECT 1 AS k) s WHERE a = s.k");
	allowed(WRITE, "DELETE FROM t WHERE a = 5");
	allowed(WRITE, "INSERT INTO pk VALUES (1, 1) ON CONFLICT (id) DO UPDATE SET v = excluded.v + 1");
	allowed(WRITE, "CREATE TABLE x4 (a VARCHAR DEFAULT upper('x'))");

	// A table created inside a remote transaction is visible to the guard on that transaction's connection.
	allowed(quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "tx-guard");
	allowed(WRITE, "CREATE TABLE in_tx AS SELECT a FROM t", "tx-guard");
	allowed(QUERY, "SELECT * FROM in_tx", "tx-guard");
	allowed(quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "tx-guard");
	ok("CALL mesh_down()");
	std::filesystem::remove(csv);
}

TEST_CASE("Remote SQL guard visits every part of a statement once, also when it is deeply nested",
          "[mesh_host][remote_sql_guard]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_nest', listen := '', advertise := 'quack:hub_nest:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	std::string sql = "SELECT 1 AS a";
	for (int i = 0; i < 40; ++i) {
		sql = "SELECT * FROM (" + sql + ")";
	}
	auto &state = GetMeshState(*db.instance);
	auto res = conn.Query("SELECT * FROM mesh_exec(" +
	                      SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY, sql, "", "", {}, nullptr, "",
	                                              "", NowEpochMs() + 20000)) +
	                      ")");
	INFO((res->HasError() ? res->GetError() : ""));
	REQUIRE_FALSE(res->HasError());
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("schema_hash check treats internal tables as missing and accepts the catalog's hashes in a transaction",
          "[mesh_host][remote_sql_guard]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	for (const char *sql : {"CALL mesh_up(node_id := 'hub_hash', listen := '', advertise := 'quack:hub_hash:9500', "
	                        "host_managed_listener := true)",
	                        "SET GLOBAL mesh_allow_writes = true",
	                        "CREATE TABLE gen (a INTEGER, b INTEGER GENERATED ALWAYS AS (a + 1) VIRTUAL)",
	                        "CREATE VIEW v AS SELECT a, b FROM gen"}) {
		REQUIRE_FALSE(conn.Query(sql)->HasError());
	}
	auto &state = GetMeshState(*db.instance);
	auto error_of = [&](quack_mesh::EnvelopeKind kind, const std::string &sql, const std::string &tx_id,
	                    const std::string &schema_hash) -> std::string {
		auto res = conn.Query(
		    "SELECT * FROM mesh_exec(" +
		    SqlQuote(MakeSignedWire(state, kind, sql, "", "", {}, nullptr, "", tx_id, 0, 0, schema_hash)) + ")");
		return res->HasError() ? res->GetError() : "";
	};
	const auto QUERY = quack_mesh::EnvelopeKind::QUERY;
	const std::string gen_hash = ComputeTableSchemaHash("main", "gen", {{"a", "INTEGER"}});
	const std::string view_hash = ComputeTableSchemaHash("main", "v", {{"a", "INTEGER"}, {"b", "INTEGER"}});
	const std::string good = "{\"main.gen\":\"" + gen_hash + "\",\"main.v\":\"" + view_hash + "\"}";

	REQUIRE(error_of(quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "tx-hash", "").empty());
	for (const std::string tx_id : {"", "tx-hash"}) {
		INFO("tx_id = '" << tx_id << "'");
		for (const char *internal : {"_quack_mesh.config", "_QUACK_MESH.config", "information_schema.tables"}) {
			const auto err = error_of(QUERY, "SELECT 1", tx_id, "{\"" + std::string(internal) + "\":\"x\"}");
			INFO(err);
			CHECK(err.find("no longer exists") != std::string::npos);
		}
		CHECK(error_of(QUERY, "SELECT 1", tx_id, "{\"main.gen\":\"x\"}").find("schema mismatch") != std::string::npos);
		CHECK(error_of(QUERY, "SELECT a, b FROM gen", tx_id, good) == "");
		CHECK(error_of(quack_mesh::EnvelopeKind::WRITE, "INSERT INTO gen (a) VALUES (1)", tx_id, good) == "");
	}
	REQUIRE(error_of(quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "tx-hash", "").empty());
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("R2-M7: max_lifetime_ms revokes paused in-tx stream even with far-future deadline",
          "[mesh_host][r2_fixes][m7]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_m7', listen := '', advertise := 'quack:hub_m7:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.m7_big AS "
	                         "SELECT i::INTEGER AS id, repeat('X', 256) || i::VARCHAR AS p FROM range(100000) t(i)")
	                  ->HasError());

	auto &state = GetMeshState(*db.instance);
	const std::string tx_id = "tx-m7-paused";
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
	                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN,
	                                                 R"({"lease_timeout_ms":10000,"max_lifetime_ms":1000})", "", "", {},
	                                                 nullptr, "", tx_id)) +
	                         ")")
	                  ->HasError());

	// Submit streaming SELECT with 1-hour deadline and small client buffer so stream stays actively paused!
	Connection stream_client(db);
	stream_client.context->config.max_streaming_buffer_size = 64 * 1024;
	const int64_t far_future_dl = NowEpochMs() + 3600000;
	auto sres = stream_client.Submit("SELECT * FROM mesh_exec(" +
	                                 SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY,
	                                                         "SELECT id, p FROM main.m7_big", "", "", {}, nullptr, "",
	                                                         tx_id, far_future_dl)) +
	                                 ")");
	REQUIRE_FALSE(sres->HasError());
	QueryResultStream<ChunkFormat> sstream(std::move(sres));
	auto ch1 = sstream.Fetch();
	REQUIRE(ch1);
	REQUIRE(ch1->size() > 0);
	// Verify session is genuinely active and has an open stream while paused!
	REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 1);
	{
		std::lock_guard<std::mutex> guard(state.active_txs_mu);
		auto it = state.active_txs.find(tx_id);
		REQUIRE(it != state.active_txs.end());
		REQUIRE(it->second->in_flight > 0);
	}

	// Wait up to 2.5s for max_lifetime_ms=1000 to revoke and reap the paused session!
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2500);
	int64_t active_cnt = 1;
	while (std::chrono::steady_clock::now() < deadline) {
		active_cnt = conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>();
		if (active_cnt == 0) {
			break;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(50));
	}
	REQUIRE(active_cnt == 0);

	// Subsequent fetch on paused stream must fail with MESH_TX_EXPIRED (or MESH_DEADLINE / MESH_TX_ABORTED)
	bool saw_err = false;
	std::string serr;
	try {
		while (auto ch = sstream.Fetch()) {
			if (ch->size() == 0) {
				break;
			}
		}
		if (sstream.HasError()) {
			saw_err = true;
			serr = sstream.GetError();
		}
	} catch (std::exception &ex) {
		saw_err = true;
		serr = ex.what();
	}
	INFO("M7 paused stream error: " << serr);
	REQUIRE(saw_err);
	REQUIRE((serr.find("MESH_TX_EXPIRED") != std::string::npos || serr.find("MESH_DEADLINE") != std::string::npos ||
	         serr.find("MESH_TX_ABORTED") != std::string::npos));
	sstream.Close();

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("R2-L7/L8/L9: Empty manifest rejected, timed-out write aborts tx, per-origin tombstone & write_log isolation",
          "[mesh_host][r2_fixes][l789]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	RegisterTestSleepMsFunction(*db.instance);

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_l', listen := '', advertise := 'quack:hub_l:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.lt (id INTEGER)")->HasError());

	auto &state = GetMeshState(*db.instance);
	quack_mesh::Ed25519KeyPair keys_a, keys_b;
	std::string kerr;
	REQUIRE(quack_mesh::GenerateEd25519KeyPair(keys_a, kerr));
	REQUIRE(quack_mesh::GenerateEd25519KeyPair(keys_b, kerr));
	const std::string pub_a = quack_mesh::Base64UrlEncode(keys_a.public_key.data(), keys_a.public_key.size());
	const std::string pub_b = quack_mesh::Base64UrlEncode(keys_b.public_key.data(), keys_b.public_key.size());
	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('peer_a', 'quack:peer_a:9500', " + SqlQuote(pub_a) +
	                         ", inbound_token := 'ta', outbound_token := 'oa')")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('peer_b', 'quack:peer_b:9500', " + SqlQuote(pub_b) +
	                         ", inbound_token := 'tb', outbound_token := 'ob')")
	                  ->HasError());

	auto exec_wire = [&](const std::string &wire) {
		return conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire) + ")");
	};

	// L7: Empty-body TX_COMMIT must be rejected with MESH_TX_MANIFEST_MISMATCH!
	{
		const std::string tx_empty = "tx-l7-empty-manifest";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                       {"peer_a", "hub_l"}, &keys_a, "", tx_empty))
		                  ->HasError());
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
		                                       "INSERT INTO main.lt VALUES (701)", "", "peer_a", {"peer_a", "hub_l"},
		                                       &keys_a, "q-l7-1", tx_empty))
		                  ->HasError());
		auto empty_com = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, "", "", "peer_a",
		                                          {"peer_a", "hub_l"}, &keys_a, "", tx_empty));
		REQUIRE(empty_com->HasError());
		REQUIRE(empty_com->GetError().find("MESH_TX_MANIFEST_MISMATCH") != std::string::npos);
		REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.lt WHERE id = 701")
		            ->Fetch()
		            ->GetValue(0, 0)
		            .GetValue<int64_t>() == 0);
	}

	// L8: Timed-out in-tx WRITE aborts session so a later TX_COMMIT returns MESH_TX_ABORTED!
	{
		const std::string tx_l8 = "tx-l8-dl-abort";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                       {"peer_a", "hub_l"}, &keys_a, "", tx_l8))
		                  ->HasError());
		auto dl_w = exec_wire(MakeSignedWire(
		    state, quack_mesh::EnvelopeKind::WRITE,
		    "INSERT INTO main.lt SELECT count(*)::INTEGER FROM range(1000000) a, range(100000) b WHERE (a.range + b.range) % 7 = 0",
		    "", "peer_a", {"peer_a", "hub_l"}, &keys_a, "q-l8-w", tx_l8, NowEpochMs() + 120));
		REQUIRE(dl_w->HasError());
		REQUIRE(dl_w->GetError().find("MESH_DEADLINE") != std::string::npos);
		auto late_com = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT,
		                                         ComputeTxWriteSetManifest({}), "", "peer_a", {"peer_a", "hub_l"},
		                                         &keys_a, "", tx_l8));
		REQUIRE(late_com->HasError());
		REQUIRE(late_com->GetError().find("MESH_TX_ABORTED") != std::string::npos);
	}

	// L9: Peer B flooding TX_ROLLBACK tombstones must NOT evict Peer A's tombstone, and
	// Peer B must NOT spoof Peer A's durable write_log(-99) commit replay after outcome-cache eviction!
	{
		const std::string tx_a = "tx-l9-peer-a-tomb";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "peer_a",
		                                       {"peer_a", "hub_l"}, &keys_a, "", tx_a))
		                  ->HasError());
		for (int i = 0; i < 300; ++i) {
			REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "peer_b",
			                                       {"peer_b", "hub_l"}, &keys_b, "",
			                                       "tx-l9-b-flood-" + std::to_string(i)))
			                  ->HasError());
		}
		auto late_a = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                       {"peer_a", "hub_l"}, &keys_a, "", tx_a));
		REQUIRE(late_a->HasError());
		REQUIRE(late_a->GetError().find("MESH_TX_ABORTED") != std::string::npos);

		// Durable write_log(-99) replay check verifies origin!
		const std::string tx_wl = "tx-l9-wl-origin";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "peer_a",
		                                       {"peer_a", "hub_l"}, &keys_a, "", tx_wl))
		                  ->HasError());
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
		                                       "INSERT INTO main.lt VALUES (909)", "", "peer_a", {"peer_a", "hub_l"},
		                                       &keys_a, "q-l9-1", tx_wl))
		                  ->HasError());
		const std::string wl_manifest = ComputeTxWriteSetManifest({"q-l9-1:0"});
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, wl_manifest, "", "peer_a",
		                                       {"peer_a", "hub_l"}, &keys_a, "", tx_wl))
		                  ->HasError());
		// Simulate 60s outcome-cache eviction
		{
			std::lock_guard<std::mutex> guard(state.active_txs_mu);
			state.active_txs.erase(tx_wl);
		}
		// Peer A replay succeeds via durable write_log(-99)
		auto replay_a = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, wl_manifest, "", "peer_a",
		                                         {"peer_a", "hub_l"}, &keys_a, "", tx_wl));
		REQUIRE_FALSE(replay_a->HasError());
		REQUIRE(replay_a->Fetch()->GetValue(0, 0).ToString() == "OK");
		// Peer B attempting to replay Peer A's tx_id must NOT get OK!
		auto replay_b = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, wl_manifest, "", "peer_b",
		                                         {"peer_b", "hub_l"}, &keys_b, "", tx_wl));
		REQUIRE(replay_b->HasError());
		REQUIRE(replay_b->GetError().find("MESH_TX_NOT_FOUND") != std::string::npos);
	}

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("R2-B1: Cooperative stream preemption handles both <=64MiB spool and >64MiB cap without deadlock",
          "[mesh_host][r2_fixes][b1]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_b1', listen := '', advertise := 'quack:hub_b1:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.b1_med AS "
	                         "SELECT i::INTEGER AS id, repeat('M', 128) || i::VARCHAR AS p FROM range(20000) t(i)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.b1_huge AS "
	                         "SELECT i::INTEGER AS id, repeat('H', 2048) || i::VARCHAR AS p FROM range(40000) t(i)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.b1_out (id INTEGER)")->HasError());

	auto &state = GetMeshState(*db.instance);

	// (a) Under 64 MiB spool cap: paused stream is spooled transparently, 2nd WRITE + 2nd QUERY succeed,
	// and stream #1 resumes and returns ALL 20,000 exact rows!
	{
		const std::string tx_id = "tx-b1-spool";
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
		                                                 nullptr, "", tx_id)) +
		                         ")")
		                  ->HasError());

		Connection s_conn(db);
		s_conn.context->config.max_streaming_buffer_size = 64 * 1024;
		auto sres = s_conn.Submit("SELECT * FROM mesh_exec(" +
		                          SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY,
		                                                  "SELECT id, p FROM main.b1_med ORDER BY id", "", "", {},
		                                                  nullptr, "", tx_id)) +
		                          ")");
		REQUIRE_FALSE(sres->HasError());
		QueryResultStream<ChunkFormat> sstream(std::move(sres));
		auto ch1 = sstream.Fetch();
		REQUIRE(ch1);
		REQUIRE(ch1->size() > 0);
		int64_t total_rows = static_cast<int64_t>(ch1->size());

		// 2nd op (WRITE) on SAME tx_id preempts & spools stream #1 immediately!
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
		                                                 "INSERT INTO main.b1_out VALUES (11)", "", "", {}, nullptr,
		                                                 "q-b1-w1", tx_id)) +
		                         ")")
		                  ->HasError());

		// Resume stream #1 and drain all remaining rows from spooled buffer!
		while (auto ch = sstream.Fetch()) {
			if (ch->size() == 0) {
				break;
			}
			total_rows += static_cast<int64_t>(ch->size());
		}
		REQUIRE_FALSE(sstream.HasError());
		REQUIRE(total_rows == 20000);
		sstream.Close();

		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT,
		                                                 ComputeTxWriteSetManifest({"q-b1-w1:0"}), "", "", {}, nullptr,
		                                                 "", tx_id)) +
		                         ")")
		                  ->HasError());
		REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.b1_out WHERE id = 11")
		            ->Fetch()
		            ->GetValue(0, 0)
		            .GetValue<int64_t>() == 1);
	}

	// (b) Over 64 MiB spool cap (~80 MiB): preempting WRITE cleanly closes stream #1 WITHOUT invalidating
	// tx_conn's explicit DuckDB tx, WRITE + COMMIT succeed, and resuming stream #1 yields MESH_TX_BUSY!
	{
		const std::string tx_id = "tx-b1-overcap";
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
		                                                 nullptr, "", tx_id)) +
		                         ")")
		                  ->HasError());

		Connection s_conn(db);
		s_conn.context->config.max_streaming_buffer_size = 64 * 1024;
		auto sres = s_conn.Submit("SELECT * FROM mesh_exec(" +
		                          SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY,
		                                                  "SELECT id, p FROM main.b1_huge", "", "", {}, nullptr, "",
		                                                  tx_id)) +
		                          ")");
		REQUIRE_FALSE(sres->HasError());
		QueryResultStream<ChunkFormat> sstream(std::move(sres));
		auto ch1 = sstream.Fetch();
		REQUIRE(ch1);
		REQUIRE(ch1->size() > 0);

		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
		                                                 "INSERT INTO main.b1_out VALUES (22)", "", "", {}, nullptr,
		                                                 "q-b1-w2", tx_id)) +
		                         ")")
		                  ->HasError());

		// Resuming the preempted >64 MiB stream must surface MESH_TX_BUSY
		bool saw_busy = false;
		try {
			while (auto ch = sstream.Fetch()) {
				if (ch->size() == 0) {
					break;
				}
			}
			if (sstream.HasError() && sstream.GetError().find("MESH_TX_BUSY") != std::string::npos) {
				saw_busy = true;
			}
		} catch (std::exception &ex) {
			if (std::string(ex.what()).find("MESH_TX_BUSY") != std::string::npos) {
				saw_busy = true;
			}
		}
		REQUIRE(saw_busy);
		sstream.Close();

		// Transaction on tx_conn MUST still be valid and committable!
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT,
		                                                 ComputeTxWriteSetManifest({"q-b1-w2:0"}), "", "", {}, nullptr,
		                                                 "", tx_id)) +
		                         ")")
		                  ->HasError());
		REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.b1_out WHERE id = 22")
		            ->Fetch()
		            ->GetValue(0, 0)
		            .GetValue<int64_t>() == 1);
	}

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("R2-B2: TX_ROLLBACK and mesh_down()/CloseAllOwnerTxs return <2s despite paused in-tx stream",
          "[mesh_host][r2_fixes][b2]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_b2', listen := '', advertise := 'quack:hub_b2:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.b2_big AS "
	                         "SELECT i::INTEGER AS id, repeat('Z', 512) || i::VARCHAR AS p FROM range(100000) t(i)")
	                  ->HasError());

	auto &state = GetMeshState(*db.instance);

	// (a) Paused stream + TX_ROLLBACK finishes < 2s
	{
		const std::string tx_id = "tx-b2-rb";
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
		                                                 nullptr, "", tx_id)) +
		                         ")")
		                  ->HasError());
		Connection s_conn(db);
		s_conn.context->config.max_streaming_buffer_size = 64 * 1024;
		auto sres = s_conn.Submit("SELECT * FROM mesh_exec(" +
		                          SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY,
		                                                  "SELECT id, p FROM main.b2_big", "", "", {}, nullptr, "",
		                                                  tx_id)) +
		                          ")");
		REQUIRE_FALSE(sres->HasError());
		QueryResultStream<ChunkFormat> sstream(std::move(sres));
		auto ch1 = sstream.Fetch();
		REQUIRE(ch1);
		REQUIRE(ch1->size() > 0);

		const auto t0 = std::chrono::steady_clock::now();
		auto rb = conn.Query("SELECT * FROM mesh_exec(" +
		                     SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "", {},
		                                             nullptr, "", tx_id)) +
		                     ")");
		const auto elapsed_ms =
		    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		REQUIRE_FALSE(rb->HasError());
		REQUIRE(elapsed_ms < 2000);
		REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);

		// Resuming paused stream reports MESH_TX_ABORTED
		std::string serr;
		try {
			while (auto ch = sstream.Fetch()) {
				if (ch->size() == 0) {
					break;
				}
			}
			if (sstream.HasError()) {
				serr = sstream.GetError();
			}
		} catch (std::exception &ex) {
			serr = ex.what();
		}
		REQUIRE(serr.find("MESH_TX_ABORTED") != std::string::npos);
		sstream.Close();
	}

	// (b) Paused stream + CALL mesh_down() finishes < 2s
	{
		const std::string tx_id = "tx-b2-down";
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
		                                                 nullptr, "", tx_id)) +
		                         ")")
		                  ->HasError());
		Connection s_conn(db);
		s_conn.context->config.max_streaming_buffer_size = 64 * 1024;
		auto sres = s_conn.Submit("SELECT * FROM mesh_exec(" +
		                          SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY,
		                                                  "SELECT id, p FROM main.b2_big", "", "", {}, nullptr, "",
		                                                  tx_id)) +
		                          ")");
		REQUIRE_FALSE(sres->HasError());
		QueryResultStream<ChunkFormat> sstream(std::move(sres));
		auto ch1 = sstream.Fetch();
		REQUIRE(ch1);
		REQUIRE(ch1->size() > 0);

		const auto t0 = std::chrono::steady_clock::now();
		auto down_res = conn.Query("CALL mesh_down()");
		const auto elapsed_ms =
		    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		REQUIRE_FALSE(down_res->HasError());
		REQUIRE(elapsed_ms < 2000);
		REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);

		std::string serr;
		try {
			while (auto ch = sstream.Fetch()) {
				if (ch->size() == 0) {
					break;
				}
			}
			if (sstream.HasError()) {
				serr = sstream.GetError();
			}
		} catch (std::exception &ex) {
			serr = ex.what();
		}
		REQUIRE((serr.find("MESH_NOT_READY") != std::string::npos || serr.find("MESH_TX_ABORTED") != std::string::npos));
		sstream.Close();
	}
}

TEST_CASE("R2-B4 & B3-rollback: Slow COMMIT past deadline returns OK, mesh_down waits, TX_ROLLBACK waits & rejects",
          "[mesh_host][r2_fixes][b4]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_b4', listen := '', advertise := 'quack:hub_b4:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.b4_t (id INTEGER)")->HasError());

	auto &state = GetMeshState(*db.instance);

	// (a) Slow COMMIT finishing AFTER deadline returns OK (never false ABORTED!), retry returns OK,
	// and concurrent TX_ROLLBACK during COMMITTING waits & rejects (never OK no-op!).
	{
		const std::string tx_id = "tx-b4-slow-commit";
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
		                                                 nullptr, "", tx_id)) +
		                         ")")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
		                                                 "INSERT INTO main.b4_t VALUES (401)", "", "", {}, nullptr,
		                                                 "q-b4-1", tx_id)) +
		                         ")")
		                  ->HasError());

		std::atomic<bool> in_commit{false};
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.test_tx_hook = [&](const string &stage, const string &tid) {
				if (stage == "tx_commit_after_disarm" && tid == tx_id) {
					in_commit.store(true, std::memory_order_release);
					// Sleep past the 120ms deadline to simulate a slow checkpoint inside COMMIT
					std::this_thread::sleep_for(std::chrono::milliseconds(260));
				}
			};
		}

		// Launch concurrent TX_ROLLBACK while COMMIT is in COMMITTING state
		std::string rb_err;
		bool rb_had_err = false;
		std::thread rb_thr([&]() {
			while (!in_commit.load(std::memory_order_acquire)) {
				std::this_thread::sleep_for(std::chrono::milliseconds(5));
			}
			Connection c_rb(db);
			auto r = c_rb.Query("SELECT * FROM mesh_exec(" +
			                    SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "", {},
			                                            nullptr, "", tx_id)) +
			                    ")");
			rb_had_err = r->HasError();
			if (rb_had_err) {
				rb_err = r->GetError();
			}
		});

		const std::string manifest = ComputeTxWriteSetManifest({"q-b4-1:0"});
		auto com = conn.Query("SELECT * FROM mesh_exec(" +
		                      SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, manifest, "", "", {},
		                                              nullptr, "", tx_id, NowEpochMs() + 120)) +
		                      ")");
		rb_thr.join();
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.test_tx_hook = nullptr;
		}
		INFO("B4 slow commit error: " << (com->HasError() ? com->GetError() : ""));
		REQUIRE_FALSE(com->HasError());
		REQUIRE(com->Fetch()->GetValue(0, 0).ToString() == "OK");

		// Concurrent TX_ROLLBACK must have waited and rejected (NOT returned OK no-op!)
		INFO("B3 rollback during COMMITTING err: " << rb_err);
		REQUIRE(rb_had_err);
		REQUIRE(rb_err.find("already committed") != std::string::npos);

		// Retry TX_COMMIT must also return OK!
		auto retry = conn.Query("SELECT * FROM mesh_exec(" +
		                        SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, manifest, "", "",
		                                                {}, nullptr, "", tx_id)) +
		                        ")");
		REQUIRE_FALSE(retry->HasError());
		REQUIRE(retry->Fetch()->GetValue(0, 0).ToString() == "OK");
		REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.b4_t WHERE id = 401")
		            ->Fetch()
		            ->GetValue(0, 0)
		            .GetValue<int64_t>() == 1);
	}

	// (b) Concurrent mesh_down() during COMMITTING waits for COMMIT to finish instead of interrupting it!
	{
		const std::string tx_id = "tx-b4-down-race";
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
		                                                 nullptr, "", tx_id)) +
		                         ")")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
		                                                 "INSERT INTO main.b4_t VALUES (402)", "", "", {}, nullptr,
		                                                 "q-b4-2", tx_id)) +
		                         ")")
		                  ->HasError());

		std::atomic<bool> entered_commit{false};
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.test_tx_hook = [&](const string &stage, const string &tid) {
				if (stage == "tx_commit_after_disarm" && tid == tx_id) {
					entered_commit.store(true, std::memory_order_release);
					std::this_thread::sleep_for(std::chrono::milliseconds(200));
				}
			};
		}

		bool down_ok = false;
		std::thread down_thr([&]() {
			while (!entered_commit.load(std::memory_order_acquire)) {
				std::this_thread::sleep_for(std::chrono::milliseconds(5));
			}
			Connection c_down(db);
			auto r = c_down.Query("CALL mesh_down()");
			down_ok = !r->HasError();
		});

		const std::string manifest = ComputeTxWriteSetManifest({"q-b4-2:0"});
		auto com = conn.Query("SELECT * FROM mesh_exec(" +
		                      SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, manifest, "", "", {},
		                                              nullptr, "", tx_id)) +
		                      ")");
		down_thr.join();
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.test_tx_hook = nullptr;
		}
		REQUIRE_FALSE(com->HasError());
		REQUIRE(down_ok);
		REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.b4_t WHERE id = 402")
		            ->Fetch()
		            ->GetValue(0, 0)
		            .GetValue<int64_t>() == 1);
	}
}

TEST_CASE("R2-M9: OAuth TX_BEGIN forwards target write intent for table-scoped & UPDATE-only principals",
          "[mesh_host][r2_fixes][m9]") {
	struct ScopedWriterAuthorizer final : public IMeshAuthorizer {
		MeshAuthResult Authorize(DatabaseInstance &, MeshInstanceState &, const quack_mesh::Envelope &env,
		                         bool verify_sql_policy) const override {
			if (env.principal == "tok-ro") {
				if (verify_sql_policy) {
					const std::string low = StringUtil::Lower(env.sql);
					if (low.find("insert") != std::string::npos || low.find("update") != std::string::npos ||
					    low.find("delete") != std::string::npos || low.find("create") != std::string::npos) {
						throw InvalidInputException("MESH_AUTHZ_DENIED: read-only principal");
					}
				}
				return {"ro-user", {"reader"}, {"read"}};
			}
			if (env.principal == "tok-upd-accounts") {
				if (verify_sql_policy) {
					const std::string low = StringUtil::Lower(env.sql);
					const bool is_select = StringUtil::StartsWith(low, "select ");
					const bool is_upd_accounts =
					    StringUtil::StartsWith(low, "update ") && low.find("m9_accounts") != std::string::npos;
					if (!is_select && !is_upd_accounts) {
						throw InvalidInputException("MESH_AUTHZ_DENIED: principal only allowed UPDATE on main.m9_accounts");
					}
				}
				return {"upd-user", {"updater"}, {"accounts:update"}};
			}
			throw InvalidInputException("MESH_AUTHN_FAILED: unknown token");
		}
	};

	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	SetMeshAuthorizer(*db.instance, std::make_shared<ScopedWriterAuthorizer>());

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_m9', listen := '', advertise := 'quack:hub_m9:9500', "
	                         "auth_mode := 'quack_oauth', host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.m9_accounts (id INTEGER PRIMARY KEY, n BIGINT)")->HasError());
	REQUIRE_FALSE(conn.Query("INSERT INTO main.m9_accounts VALUES (1, 10)")->HasError());
	REQUIRE_FALSE(conn.Query("ATTACH 'mesh:hub_m9' AS hub_m9_r (TYPE mesh)")->HasError());

	// UPDATE-only principal succeeds on BEGIN; UPDATE ...; COMMIT;!
	REQUIRE_FALSE(conn.Query("SET mesh_principal_token = 'tok-upd-accounts'")->HasError());
	REQUIRE_FALSE(conn.Query("BEGIN")->HasError());
	auto upd_res = conn.Query("UPDATE hub_m9_r.main.m9_accounts SET n = n + 5 WHERE id = 1");
	INFO("M9 UPDATE error: " << (upd_res->HasError() ? upd_res->GetError() : ""));
	REQUIRE_FALSE(upd_res->HasError());
	REQUIRE_FALSE(conn.Query("COMMIT")->HasError());
	REQUIRE(conn.Query("SELECT n FROM main.m9_accounts WHERE id = 1")->Fetch()->GetValue(0, 0).GetValue<int64_t>() ==
	        15);

	// Same principal trying INSERT must be denied at TX_BEGIN (0 active txs leaked)!
	REQUIRE_FALSE(conn.Query("BEGIN")->HasError());
	auto ins_res = conn.Query("INSERT INTO hub_m9_r.main.m9_accounts VALUES (2, 20)");
	REQUIRE(ins_res->HasError());
	REQUIRE(ins_res->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);
	REQUIRE_FALSE(conn.Query("ROLLBACK")->HasError());
	REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);

	// Forged SELECT intent in TX_BEGIN must be rejected by ValidateRemoteWriteSql!
	auto &state = GetMeshState(*db.instance);
	auto forge = conn.Query("SELECT * FROM mesh_exec(" +
	                        SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN,
	                                                R"({"write_intent_sql":"SELECT 1"})", "tok-ro", "", {}, nullptr, "",
	                                                "tx-m9-forge")) +
	                        ")");
	REQUIRE(forge->HasError());
	REQUIRE(forge->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("R2-M10: TX_ROLLBACK arriving right before in-tx WRITE Query() interrupts within <1s",
          "[mesh_host][r2_fixes][m10]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	RegisterTestSleepMsFunction(*db.instance);

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_m10', listen := '', advertise := 'quack:hub_m10:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.m10_t (id INTEGER)")->HasError());

	auto &state = GetMeshState(*db.instance);
	const std::string tx_id = "tx-m10-race";
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
	                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
	                                                 nullptr, "", tx_id)) +
	                         ")")
	                  ->HasError());

	std::atomic<bool> write_at_hook{false};
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.test_tx_hook = [&](const string &stage, const string &tid) {
			if (stage == "tx_write_before_query" && tid == tx_id) {
				write_at_hook.store(true, std::memory_order_release);
				// Pause so TX_ROLLBACK arrives BEFORE Query() clears interrupt_state!
				std::this_thread::sleep_for(std::chrono::milliseconds(100));
			}
		};
	}

	bool write_errored = false;
	std::thread w_thr([&]() {
		Connection cw(db);
		auto r = cw.Query("SELECT * FROM mesh_exec(" +
		                  SqlQuote(MakeSignedWire(
		                      state, quack_mesh::EnvelopeKind::WRITE,
		                      "INSERT INTO main.m10_t SELECT count(*)::INTEGER FROM range(1000000) a, range(100000) b WHERE (a.range + b.range) % 7 = 0",
		                      "", "", {}, nullptr, "q-m10-race", tx_id)) +
		                  ")");
		write_errored = r->HasError();
	});

	while (!write_at_hook.load(std::memory_order_acquire)) {
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
	}
	const auto t0 = std::chrono::steady_clock::now();
	auto rb = conn.Query("SELECT * FROM mesh_exec(" +
	                     SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "", {}, nullptr,
	                                             "", tx_id)) +
	                     ")");
	w_thr.join();
	const auto elapsed_ms =
	    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.test_tx_hook = nullptr;
	}
	REQUIRE_FALSE(rb->HasError());
	REQUIRE(write_errored);
	REQUIRE(elapsed_ms < 1500);
	REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.m10_t")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("R2-L10 & L11: Unrecognized commit error surfaces MESH_COMMIT_UNKNOWN; pre-LOAD conn safe on RelationFromQuery",
          "[mesh_host][r2_fixes][l10][l11]") {
	// L11: Open connection BEFORE loading quack_mesh extension
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	Connection pre_conn(db); // Opened BEFORE QuackMeshExtension is loaded!

	db.LoadStaticExtension<QuackMeshExtension>();
	REQUIRE_FALSE(pre_conn.Query("CALL mesh_up(node_id := 'hub_l11', listen := '', advertise := 'quack:hub_l11:9500', "
	                             "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(pre_conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(pre_conn.Query("CREATE TABLE main.l10_t (id INTEGER)")->HasError());
	REQUIRE_FALSE(pre_conn.Query("ATTACH 'mesh:hub_l11' AS hub_l11_r (TYPE mesh)")->HasError());

	// RelationFromQuery on pre-LOAD connection must still throw CatalogException (never null active_query crash!)
	bool threw_catalog = false;
	try {
		auto rel = pre_conn.RelationFromQuery("SELECT * FROM missing_pre_load_table_l11");
		(void)rel;
	} catch (const duckdb::Exception &ex) {
		ErrorData ed(ex);
		threw_catalog = (ed.Type() == ExceptionType::CATALOG);
	}
	REQUIRE(threw_catalog);

	// L10: Inject unrecognized untagged exception at TX_COMMIT -> client MUST surface MESH_COMMIT_UNKNOWN!
	SetMeshExecutionBinder(*db.instance, [](Connection &, const quack_mesh::Envelope &env, const MeshAuthResult &) {
		if (env.kind == quack_mesh::EnvelopeKind::TX_COMMIT) {
			throw IOException("unrecognized synthetic transport reset during commit");
		}
	});
	REQUIRE_FALSE(pre_conn.Query("BEGIN")->HasError());
	REQUIRE_FALSE(pre_conn.Query("INSERT INTO hub_l11_r.main.l10_t VALUES (1)")->HasError());
	auto com_res = pre_conn.Query("COMMIT");
	REQUIRE(com_res->HasError());
	INFO("L10 commit error: " << com_res->GetError());
	REQUIRE(com_res->GetError().find("MESH_COMMIT_UNKNOWN") != std::string::npos);

	// F1: MESH_NOT_READY / MESH_REVOKED / MESH_AUTHN_FAILED at TX_COMMIT also surface MESH_COMMIT_UNKNOWN
	// so a pooled resend or ephemeral fallback after a connection reset never masks attempt-1 ambiguity.
	SetMeshExecutionBinder(*db.instance, [](Connection &, const quack_mesh::Envelope &env, const MeshAuthResult &) {
		if (env.kind == quack_mesh::EnvelopeKind::TX_COMMIT) {
			throw InvalidInputException("MESH_NOT_READY: owner restarting during commit retry");
		}
	});
	REQUIRE_FALSE(pre_conn.Query("BEGIN")->HasError());
	REQUIRE_FALSE(pre_conn.Query("INSERT INTO hub_l11_r.main.l10_t VALUES (2)")->HasError());
	auto f1_res = pre_conn.Query("COMMIT");
	REQUIRE(f1_res->HasError());
	INFO("F1 commit error: " << f1_res->GetError());
	REQUIRE(f1_res->GetError().find("MESH_COMMIT_UNKNOWN") != std::string::npos);

	REQUIRE_FALSE(pre_conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("R3-1: Concurrent TX_ROLLBACK on failing COMMITTING + mesh_active_tx_count never deadlocks",
          "[mesh_host][r3_fixes][r3_1]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	std::atomic<bool> in_commit{false};
	SetMeshExecutionBinder(*db.instance, [&](Connection &, const quack_mesh::Envelope &env, const MeshAuthResult &) {
		if (env.kind == quack_mesh::EnvelopeKind::TX_COMMIT) {
			in_commit.store(true, std::memory_order_release);
			std::this_thread::sleep_for(std::chrono::milliseconds(15));
			throw InvalidInputException("MESH_AUTHZ_DENIED: synthetic commit abort for R3-1");
		}
	});

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_r31', listen := '', advertise := 'quack:hub_r31:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.r31_t (id INTEGER)")->HasError());

	auto &state = GetMeshState(*db.instance);
	std::atomic<bool> stop_observer{false};
	std::thread observer([&]() {
		Connection c_obs(db);
		while (!stop_observer.load(std::memory_order_acquire)) {
			auto r = c_obs.Query("SELECT mesh_active_tx_count()");
			(void)r;
		}
	});

	const auto t0 = std::chrono::steady_clock::now();
	for (int iter = 0; iter < 12; ++iter) {
		const std::string tx_id = "tx-r31-" + std::to_string(iter);
		const std::string qid_w = "q-r31-" + std::to_string(iter);
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
		                                                 nullptr, "", tx_id)) +
		                         ")")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
		                                                 "INSERT INTO main.r31_t VALUES (" + std::to_string(iter) + ")",
		                                                 "", "", {}, nullptr, qid_w, tx_id)) +
		                         ")")
		                  ->HasError());

		in_commit.store(false, std::memory_order_release);
		bool rb_ok = false;
		std::thread rb_thr([&]() {
			while (!in_commit.load(std::memory_order_acquire)) {
				std::this_thread::sleep_for(std::chrono::milliseconds(1));
			}
			Connection c_rb(db);
			auto r = c_rb.Query("SELECT * FROM mesh_exec(" +
			                    SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "", {},
			                                            nullptr, "", tx_id)) +
			                    ")");
			rb_ok = !r->HasError();
		});

		const std::string manifest = ComputeTxWriteSetManifest({qid_w + ":0"});
		auto com = conn.Query("SELECT * FROM mesh_exec(" +
		                      SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, manifest, "", "", {},
		                                              nullptr, "", tx_id)) +
		                      ")");
		rb_thr.join();
		REQUIRE(com->HasError());
		REQUIRE(rb_ok);
	}
	stop_observer.store(true, std::memory_order_release);
	observer.join();

	const auto elapsed_ms =
	    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
	REQUIRE(elapsed_ms < 5000);
	REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.r31_t")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("R3-2: Unverifiable COMMIT error surfaces MESH_COMMIT_UNKNOWN and never caches false ABORTED",
          "[mesh_host][r3_fixes][r3_2]") {
	// (a) Explicit TX_COMMIT: invalidated DB during COMMIT makes both COMMIT and write_log(-99) probe fail ->
	//     must return MESH_COMMIT_UNKNOWN, remove tx_id from active_txs (never cache ABORTED!), and retry
	//     must ALSO return MESH_COMMIT_UNKNOWN (never MESH_TX_NOT_FOUND!).
	{
		DBConfig cfg;
		cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
		DuckDB db(nullptr, &cfg);
		db.LoadStaticExtension<CoreFunctionsExtension>();
		db.LoadStaticExtension<QuackMeshExtension>();

		Connection conn(db);
		REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_r32a', listen := '', advertise := 'quack:hub_r32a:9500', "
		                         "host_managed_listener := true)")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
		REQUIRE_FALSE(conn.Query("CREATE TABLE main.r32_t (id INTEGER)")->HasError());

		auto &state = GetMeshState(*db.instance);
		const std::string tx_id = "tx-r32-unknown";
		const std::string qid_w = "q-r32-w1";
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
		                                                 nullptr, "", tx_id)) +
		                         ")")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
		                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
		                                                 "INSERT INTO main.r32_t VALUES (321)", "", "", {}, nullptr,
		                                                 qid_w, tx_id)) +
		                         ")")
		                  ->HasError());

		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.test_tx_hook = [&](const string &stage, const string &tid) {
				if (stage == "tx_commit_after_disarm" && tid == tx_id) {
					// Simulate fatal storage/autocheckpoint invalidation during COMMIT.
					ValidChecker::Invalidate(*db.instance, "simulated autocheckpoint failure");
				}
			};
		}

		const std::string manifest = ComputeTxWriteSetManifest({qid_w + ":0"});
		auto com1 = conn.Query("SELECT * FROM mesh_exec(" +
		                       SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT, manifest, "", "",
		                                               {}, nullptr, "", tx_id)) +
		                       ")");
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.test_tx_hook = nullptr;
		}
		REQUIRE(com1->HasError());
		INFO("R3-2 TX_COMMIT err: " << com1->GetError());
		REQUIRE(com1->GetError().find("MESH_COMMIT_UNKNOWN") != std::string::npos);

		// Session must NOT be cached as ABORTED in state.active_txs!
		{
			std::lock_guard<std::mutex> guard(state.active_txs_mu);
			REQUIRE(state.active_txs.find(tx_id) == state.active_txs.end());
		}
		CloseAllOwnerTxs(state);
	}

	// (a2) Healthy DB with !sess (evicted/unknown tx) whose durable write_log(-99) probe fails ->
	//      MUST return MESH_COMMIT_UNKNOWN (NOT MESH_TX_NOT_FOUND!).
	{
		DBConfig cfg;
		cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
		DuckDB db(nullptr, &cfg);
		db.LoadStaticExtension<CoreFunctionsExtension>();
		db.LoadStaticExtension<QuackMeshExtension>();

		Connection conn(db);
		REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_r32a2', listen := '', advertise := 'quack:hub_r32a2:9500', "
		                         "host_managed_listener := true)")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());

		auto &state = GetMeshState(*db.instance);
		const std::string tx_id = "tx-r32-evicted-probe-err";
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.test_tx_hook = [&](const string &stage, const string &tid) {
				if (stage == "tx_commit_durable_probe" && tid == tx_id) {
					throw IOException("simulated transient write_log probe failure");
				}
			};
		}
		auto com_retry = conn.Query("SELECT * FROM mesh_exec(" +
		                            SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT,
		                                                    ComputeTxWriteSetManifest({}), "", "", {}, nullptr, "",
		                                                    tx_id)) +
		                            ")");
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.test_tx_hook = nullptr;
		}
		REQUIRE(com_retry->HasError());
		INFO("R3-2 !sess probe failure err: " << com_retry->GetError());
		REQUIRE(com_retry->GetError().find("MESH_COMMIT_UNKNOWN") != std::string::npos);
		REQUIRE(com_retry->GetError().find("MESH_TX_NOT_FOUND") == std::string::npos);
		REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
	}

	// (b) Autocommit WRITE: COMMIT error whose durable write_log verification also fails -> MESH_COMMIT_UNKNOWN!
	{
		DBConfig cfg;
		cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
		DuckDB db(nullptr, &cfg);
		db.LoadStaticExtension<CoreFunctionsExtension>();
		db.LoadStaticExtension<QuackMeshExtension>();

		Connection conn(db);
		REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_r32b', listen := '', advertise := 'quack:hub_r32b:9500', "
		                         "host_managed_listener := true)")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
		REQUIRE_FALSE(conn.Query("CREATE TABLE main.r32_ac (id INTEGER)")->HasError());

		auto &state = GetMeshState(*db.instance);
		const std::string qid = "q-r32-ac-unknown";
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.test_tx_hook = [&](const string &stage, const string &id) {
				if (stage == "autocommit_before_commit" && id == qid) {
					ValidChecker::Invalidate(*db.instance, "simulated autocommit checkpoint failure");
				}
			};
		}
		auto ac = conn.Query("SELECT * FROM mesh_exec(" +
		                     SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
		                                             "INSERT INTO main.r32_ac VALUES (322)", "", "", {}, nullptr, qid)) +
		                     ")");
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.test_tx_hook = nullptr;
		}
		REQUIRE(ac->HasError());
		INFO("R3-2 autocommit WRITE err: " << ac->GetError());
		REQUIRE(ac->GetError().find("MESH_COMMIT_UNKNOWN") != std::string::npos);
		CloseAllOwnerTxs(state);
	}
}

TEST_CASE("R3-3: Ambiguous TX_COMMIT failover surfaces MESH_COMMIT_UNKNOWN unless retry returns explicit owner abort",
          "[mesh_host][r3_fixes][r3_3]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	// Register a mock `quack_query` table function that simulates primary relay transport reset
	// followed by configurable alternate-route errors.
	struct MockQuackState {
		std::mutex mu;
		std::vector<std::string> uris_called;
		std::string alt_error;
	};
	static MockQuackState *g_mock_r33_state = nullptr;
	MockQuackState mock_state;
	g_mock_r33_state = &mock_state;
	struct ClearMockR33Guard {
		~ClearMockR33Guard() {
			g_mock_r33_state = nullptr;
		}
	} clear_mock_guard;
	{
		ExtensionLoader loader(*db.instance, "test_mock_quack_r33");
		auto bind_fn = [](ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
		                  vector<Identifier> &names) -> unique_ptr<FunctionData> {
			const std::string uri = input.inputs[0].ToString();
			std::string alt_err;
			if (g_mock_r33_state) {
				std::lock_guard<std::mutex> g(g_mock_r33_state->mu);
				g_mock_r33_state->uris_called.push_back(uri);
				alt_err = g_mock_r33_state->alt_error;
			}
			if (uri == "quack:relay1:9500") {
				throw IOException("Connection reset by peer");
			}
			if (uri == "quack:relay2:9500") {
				throw InvalidInputException("%s", alt_err);
			}
			types = {LogicalType::VARCHAR};
			names = {"status"};
			return nullptr;
		};
		auto scan_fn = [](ClientContext &, TableFunctionInput &, DataChunk &output) { output.SetCardinalityUnsafe(0); };
		FunctionSignature sig;
		sig.AddParameter(LogicalType::VARCHAR);
		sig.AddParameter(LogicalType::VARCHAR);
		sig.AddKeywordOnly(Identifier("disable_ssl"), LogicalType::BOOLEAN, Value::BOOLEAN(false));
		sig.AddKeywordOnly(Identifier("token"), LogicalType::VARCHAR, Value(""));
		TableFunction fn("quack_query", std::move(sig), scan_fn, bind_fn);
		loader.RegisterFunction(fn);
	}

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'coord_r33', listen := '', advertise := 'quack:coord_r33:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());

	quack_mesh::Ed25519KeyPair k_r1, k_r2, k_own;
	std::string kerr;
	REQUIRE(quack_mesh::GenerateEd25519KeyPair(k_r1, kerr));
	REQUIRE(quack_mesh::GenerateEd25519KeyPair(k_r2, kerr));
	REQUIRE(quack_mesh::GenerateEd25519KeyPair(k_own, kerr));
	const std::string pub_r1 = quack_mesh::Base64UrlEncode(k_r1.public_key.data(), k_r1.public_key.size());
	const std::string pub_r2 = quack_mesh::Base64UrlEncode(k_r2.public_key.data(), k_r2.public_key.size());
	const std::string pub_own = quack_mesh::Base64UrlEncode(k_own.public_key.data(), k_own.public_key.size());

	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('relay1', 'quack:relay1:9500', " + SqlQuote(pub_r1) +
	                         ", inbound_token := 'ir1', outbound_token := 'or1')")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('relay2', 'quack:relay2:9500', " + SqlQuote(pub_r2) +
	                         ", inbound_token := 'ir2', outbound_token := 'or2')")
	                  ->HasError());

	auto &state = GetMeshState(*db.instance);
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.links["relay1"].rtt_ms = 1.0;
		state.links["relay2"].rtt_ms = 5.0;
		const int64_t now_ms = NowEpochMs();
		auto put_lsa = [&](const std::string &nid, const std::string &pub, const std::string &links_json) {
			MeshLsaRecord rec;
			rec.node_id = nid;
			rec.epoch = 1;
			rec.seq = 1;
			rec.links_json = links_json;
			rec.pubkey = pub;
			rec.received_at_ms = now_ms;
			rec.rx_seq = state.next_rx_seq++;
			state.lsdb[nid] = std::move(rec);
		};
		put_lsa("relay1", pub_r1,
		        R"([{"peer_id":"coord_r33","uri":"quack:coord_r33:9500","state":"UP","rtt_ms":1.0,"mbps":1000.0},)"
		        R"({"peer_id":"owner_r33","uri":"quack:owner_r33:9500","state":"UP","rtt_ms":1.0,"mbps":1000.0}])");
		put_lsa("relay2", pub_r2,
		        R"([{"peer_id":"coord_r33","uri":"quack:coord_r33:9500","state":"UP","rtt_ms":5.0,"mbps":1000.0},)"
		        R"({"peer_id":"owner_r33","uri":"quack:owner_r33:9500","state":"UP","rtt_ms":5.0,"mbps":1000.0}])");
		put_lsa("owner_r33", pub_own,
		        R"([{"peer_id":"relay1","uri":"quack:relay1:9500","state":"UP","rtt_ms":1.0,"mbps":1000.0},)"
		        R"({"peer_id":"relay2","uri":"quack:relay2:9500","state":"UP","rtt_ms":5.0,"mbps":1000.0}])");
		RecomputeRoutingTableLocked(state);
	}

	auto reset_primary = [&]() {
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.links["relay1"].state = "UP";
			state.links["relay1"].suspect_until_ms = 0;
		}
		PublishSelfLsa(*db.instance, state);
		const auto r = FindRouteToNode(state, "owner_r33");
		REQUIRE(r == std::vector<std::string>({"coord_r33", "relay1", "owner_r33"}));
	};

	const std::string manifest = ComputeTxWriteSetManifest({});

	// Non-abort alternate-route errors MUST NOT mask the ambiguous initial TX_COMMIT -> must throw MESH_COMMIT_UNKNOWN!
	const std::vector<std::string> non_abort_alt_errors = {
	    "MESH_NOT_READY: owner restarting",
	    "MESH_REVOKED: peer revoked on alternate relay",
	    "MESH_AUTHN_FAILED: token rotated on alternate relay",
	    "MESH_TX_NOT_FOUND: tx outcome evicted",
	};
	for (const auto &alt_err : non_abort_alt_errors) {
		reset_primary();
		{
			std::lock_guard<std::mutex> g(mock_state.mu);
			mock_state.uris_called.clear();
			mock_state.alt_error = alt_err;
		}
		ScopedMeshTxId tx_scope("tx-r33-nonabort");
		std::string caught;
		try {
			(void)ExecuteMeshEnvelope(*db.instance, state, "owner_r33", quack_mesh::EnvelopeKind::TX_COMMIT, manifest,
			                          "", "", 0, 5000);
		} catch (const std::exception &ex) {
			caught = ex.what();
		}
		INFO("alt_err=" << alt_err << " -> caught=" << caught);
		REQUIRE(caught.find("MESH_COMMIT_UNKNOWN") != std::string::npos);
		{
			std::lock_guard<std::mutex> g(mock_state.mu);
			REQUIRE(mock_state.uris_called ==
			        std::vector<std::string>({"quack:relay1:9500", "quack:relay2:9500"}));
		}
	}

	// Explicit owner abort outcome on alternate route MUST still propagate as definite abort (not MESH_COMMIT_UNKNOWN)!
	{
		reset_primary();
		{
			std::lock_guard<std::mutex> g(mock_state.mu);
			mock_state.uris_called.clear();
			mock_state.alt_error = "MESH_TX_ABORTED: transaction was rolled back on owner_r33";
		}
		ScopedMeshTxId tx_scope("tx-r33-explicit-abort");
		std::string caught;
		try {
			(void)ExecuteMeshEnvelope(*db.instance, state, "owner_r33", quack_mesh::EnvelopeKind::TX_COMMIT, manifest,
			                          "", "", 0, 5000);
		} catch (const std::exception &ex) {
			caught = ex.what();
		}
		INFO("explicit abort -> caught=" << caught);
		REQUIRE(caught.find("MESH_TX_ABORTED") != std::string::npos);
		REQUIRE(caught.find("MESH_COMMIT_UNKNOWN") == std::string::npos);
	}

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("R3-4: Timed-out in-tx WRITE aborts tx inside op_gate so queued TX_COMMIT cannot commit unrecorded write",
          "[mesh_host][r3_fixes][r3_4]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_r34', listen := '', advertise := 'quack:hub_r34:9500', "
	                         "host_managed_listener := true)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("SET GLOBAL mesh_allow_writes = true")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.r34_t (id INTEGER)")->HasError());

	auto &state = GetMeshState(*db.instance);
	const std::string tx_id = "tx-r34-gate-abort";
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" +
	                         SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN, "{}", "", "", {},
	                                                 nullptr, "", tx_id)) +
	                         ")")
	                  ->HasError());

	// Hold WRITE inside op_gate past its deadline so INSERT actually runs on tx_conn right as
	// hit_deadline triggers, while a concurrent TX_COMMIT (with empty manifest) is queued on op_gate!
	std::atomic<bool> write_in_gate{false};
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.test_tx_hook = [&](const string &stage, const string &tid) {
			if (stage == "tx_write_before_query" && tid == tx_id) {
				write_in_gate.store(true, std::memory_order_release);
				std::this_thread::sleep_for(std::chrono::milliseconds(160));
			}
		};
	}

	bool commit_errored = false;
	std::string commit_err;
	std::thread commit_thr([&]() {
		while (!write_in_gate.load(std::memory_order_acquire)) {
			std::this_thread::sleep_for(std::chrono::milliseconds(2));
		}
		// Give a moment for WRITE to stay inside op_gate while TX_COMMIT enters COMMITTING & blocks on op_gate.
		Connection c_com(db);
		auto r = c_com.Query("SELECT * FROM mesh_exec(" +
		                     SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_COMMIT,
		                                             ComputeTxWriteSetManifest({}), "", "", {}, nullptr, "", tx_id)) +
		                     ")");
		commit_errored = r->HasError();
		if (commit_errored) {
			commit_err = r->GetError();
		}
	});

	auto w_res = conn.Query("SELECT * FROM mesh_exec(" +
	                        SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE,
	                                                "INSERT INTO main.r34_t VALUES (34)", "", "", {}, nullptr,
	                                                "q-r34-w1", tx_id, NowEpochMs() + 100)) +
	                        ")");
	commit_thr.join();
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.test_tx_hook = nullptr;
	}

	REQUIRE(w_res->HasError());
	INFO("R3-4 write err: " << w_res->GetError());
	REQUIRE(w_res->GetError().find("MESH_DEADLINE") != std::string::npos);

	REQUIRE(commit_errored);
	INFO("R3-4 queued commit err: " << commit_err);
	REQUIRE(commit_err.find("MESH_TX_ABORTED") != std::string::npos);

	// Crucial invariant: the timed-out write MUST NOT be committed!
	REQUIRE(conn.Query("SELECT count(*)::BIGINT FROM main.r34_t")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);
	REQUIRE(conn.Query("SELECT mesh_active_tx_count()")->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 0);
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Remote result with fewer columns than planned fails closed", "[mesh_host][result_shape]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	// Mock transport: an owner that announces main.t(a, b) but answers every query with a single column.
	struct MockResult : public TableFunctionData {
		std::string value;
	};
	struct MockScan : public GlobalTableFunctionState {
		bool done = false;
	};
	{
		ExtensionLoader loader(*db.instance, "test_mock_quack_shape");
		auto bind_fn = [](ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
		                  vector<Identifier> &names) -> unique_ptr<FunctionData> {
			const std::string inner = input.inputs[1].ToString();
			const auto open = inner.find('\'') + 1;
			quack_mesh::Envelope env;
			std::string err;
			if (!quack_mesh::DecodeEnvelopeWire(inner.substr(open, inner.find('\'', open) - open), env, err)) {
				throw InvalidInputException("mock owner: %s", err);
			}
			auto result = make_uniq<MockResult>();
			result->value = env.kind == quack_mesh::EnvelopeKind::CATALOG
			                    ? R"({"schemas":{"main":{"t":{"columns":[{"name":"a","type":"VARCHAR"},)"
			                      R"({"name":"b","type":"VARCHAR"}]}}}})"
			                    : "only-a";
			types = {LogicalType::VARCHAR};
			names = {"a"};
			return std::move(result);
		};
		auto init_fn = [](ClientContext &, TableFunctionInitInput &) -> unique_ptr<GlobalTableFunctionState> {
			return make_uniq<MockScan>();
		};
		auto scan_fn = [](ClientContext &, TableFunctionInput &data, DataChunk &output) {
			auto &scan = data.global_state->Cast<MockScan>();
			if (!scan.done) {
				output.SetValue(0, 0, Value(data.bind_data->Cast<MockResult>().value));
			}
			output.SetCardinalityUnsafe(scan.done ? 0 : 1);
			scan.done = true;
		};
		FunctionSignature sig;
		sig.AddParameter(LogicalType::VARCHAR);
		sig.AddParameter(LogicalType::VARCHAR);
		sig.AddKeywordOnly(Identifier("disable_ssl"), LogicalType::BOOLEAN, Value::BOOLEAN(false));
		sig.AddKeywordOnly(Identifier("token"), LogicalType::VARCHAR, Value(""));
		loader.RegisterFunction(TableFunction("quack_query", std::move(sig), scan_fn, bind_fn, init_fn));
	}

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'coord_shape', listen := '', "
	                         "advertise := 'quack:coord_shape:9500', host_managed_listener := true, "
	                         "pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	quack_mesh::Ed25519KeyPair k_own;
	std::string kerr;
	REQUIRE(quack_mesh::GenerateEd25519KeyPair(k_own, kerr));
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('owner_shape', 'quack:owner_shape:9500', " +
	               SqlQuote(quack_mesh::Base64UrlEncode(k_own.public_key.data(), k_own.public_key.size())) +
	               ", inbound_token := 'i', outbound_token := 'o')")
	        ->HasError());
	REQUIRE_FALSE(conn.Query("ATTACH IF NOT EXISTS 'mesh:owner_shape' AS owner_shape (TYPE mesh)")->HasError());

	auto one_col = conn.Query("SELECT a FROM owner_shape.main.t");
	INFO("one column: " << (one_col->HasError() ? one_col->GetError() : one_col->ToString()));
	REQUIRE_FALSE(one_col->HasError());
	auto two_col = conn.Query("SELECT a, b FROM owner_shape.main.t");
	INFO("two columns: " << (two_col->HasError() ? two_col->GetError() : two_col->ToString()));
	REQUIRE(two_col->HasError());
	REQUIRE(two_col->GetError().find("MESH_MALFORMED") != std::string::npos);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("STATS exposes column values only when every peer may read the tables", "[mesh_host][stats_values]") {
	for (const std::string auth_mode : {"mesh_key", "quack_oauth"}) {
		DBConfig cfg;
		cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
		DuckDB db(nullptr, &cfg);
		db.LoadStaticExtension<CoreFunctionsExtension>();
		db.LoadStaticExtension<QuackMeshExtension>();
		SetMeshAuthorizer(*db.instance, std::make_shared<RecordingAuthorizer>());

		Connection conn(db);
		REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_st', listen := '', advertise := 'quack:hub_st:9500', "
		                         "auth_mode := '" +
		                         auth_mode + "', host_managed_listener := true)")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("CREATE TABLE main.payroll AS SELECT 987654 AS salary, 'Zebedee' AS person")->HasError());

		auto &state = GetMeshState(*db.instance);
		auto stats_json = [&]() {
			auto res = conn.Query("SELECT * FROM mesh_exec(" +
			                      SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::STATS, "", "tok")) + ")");
			REQUIRE_FALSE(res->HasError());
			return res->Fetch()->GetValue(0, 0).ToString();
		};
		const std::string json = stats_json();
		INFO(auth_mode << ": " << json);
		const bool readable_by_all = auth_mode == "mesh_key";
		REQUIRE(json.find("\"row_count\":1") != std::string::npos);
		REQUIRE((json.find("987654") != std::string::npos) == readable_by_all);
		REQUIRE((json.find("5a65626564656") != std::string::npos) == readable_by_all); // hex of 'Zebede'
		REQUIRE((json.find("max_string_length") != std::string::npos) == readable_by_all);

		// The digest must not reveal the values either: it may only change with them if they are public.
		const std::string digest = ComputeLocalStatsDigest(*db.instance, state);
		REQUIRE(json.find(digest) != std::string::npos);
		REQUIRE_FALSE(conn.Query("CREATE OR REPLACE TABLE main.payroll AS SELECT 123456 AS salary, 'Y' AS person")
		                  ->HasError());
		REQUIRE((ComputeLocalStatsDigest(*db.instance, state) != digest) == readable_by_all);

		REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
	}
}

TEST_CASE("A remote write with an unknown name does not search other catalogs for similar names",
          "[mesh_host][remote_sql_guard]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	for (const char *sql :
	     {"CALL mesh_up(node_id := 'hub_typo', listen := '', advertise := 'quack:hub_typo:9500', "
	      "host_managed_listener := true)",
	      "SET GLOBAL mesh_allow_writes = true", "ATTACH ':memory:' AS hr", "CREATE TABLE hr.salaries (a INTEGER)"}) {
		REQUIRE_FALSE(conn.Query(sql)->HasError());
	}
	auto &state = GetMeshState(*db.instance);
	const auto wire = MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE, "INSERT INTO salarie VALUES (1)");
	auto res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire) + ")");
	REQUIRE(res->HasError());
	INFO(res->GetError());
	CHECK(res->GetError().find("salarie does not exist") != std::string::npos);
	CHECK(res->GetError().find("salaries") == std::string::npos);
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("The control plane stays usable while a remote write runs", "[mesh_host][write_lock]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	for (const char *sql : {"CALL mesh_up(node_id := 'hub_busy', listen := '', advertise := 'quack:hub_busy:9500', "
	                        "host_managed_listener := true)",
	                        "SET GLOBAL mesh_allow_writes = true", "CREATE TABLE t (a INTEGER)"}) {
		REQUIRE_FALSE(conn.Query(sql)->HasError());
	}
	auto &state = GetMeshState(*db.instance);
	std::future<bool> invite;
	bool invited_during_write = false;
	state.test_tx_hook = [&](const std::string &stage, const std::string &) {
		if (stage == "autocommit_before_commit") {
			invite = std::async(std::launch::async, [&]() {
				Connection other(db);
				return !other.Query("FROM mesh_invite(ttl := INTERVAL 1 MINUTE)")->HasError();
			});
			invited_during_write = invite.wait_for(std::chrono::seconds(10)) == std::future_status::ready;
		}
	};
	const auto wire = MakeSignedWire(state, quack_mesh::EnvelopeKind::WRITE, "INSERT INTO t VALUES (1)");
	auto res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire) + ")");
	INFO((res->HasError() ? res->GetError() : ""));
	CHECK_FALSE(res->HasError());
	CHECK(invited_during_write);
	REQUIRE(invite.valid());
	CHECK(invite.get());
	state.test_tx_hook = nullptr;
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("An expired LSA is deleted from disk too", "[mesh_host][lsdb]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(
	    conn.Query(
	            "CALL mesh_up(node_id := 'hub_lsa', listen := 'quack:hub_lsa:9500', advertise := 'quack:hub_lsa:9500', "
	            "host_managed_listener := true, pull_interval := INTERVAL 100 MILLISECOND)")
	        ->HasError());
	auto &state = GetMeshState(*db.instance);
	TestNodeKey relay_key, old_key, live_key;
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('relay', 'quack:relay:9500', " + SqlQuote(relay_key.pub) + ")")->HasError());
	const std::string relay_links =
	    R"([{"peer_id":"hub_lsa"},{"peer_id":"old_node","pubkey":")" + old_key.pub +
	    R"("},{"peer_id":"live_node","pubkey":")" + live_key.pub + R"("}])";
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({MakeSignedLsaJson("relay", 1, relay_links, relay_key),
	                                    MakeSignedLsaJson("old_node", 1, R"([{"peer_id":"relay"}])", old_key),
	                                    MakeSignedLsaJson("live_node", 1, R"([{"peer_id":"relay"}])", live_key)}));
	Connection internal(db);
	InvokeMeshHostConnectionMarker(state, internal);
	auto stored = [&](const std::string &node_id) {
		auto res = internal.Query("SELECT count(*) FROM _quack_mesh.lsa WHERE node_id = " + SqlQuote(node_id));
		REQUIRE_FALSE(res->HasError());
		return res->Fetch()->GetValue(0, 0).GetValue<int64_t>();
	};
	REQUIRE(stored("old_node") == 1);
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.lsdb.at("old_node").received_at_ms = 1;
	}
	for (int i = 0; i < 100 && stored("old_node") > 0; ++i) {
		std::this_thread::sleep_for(std::chrono::milliseconds(100));
	}
	CHECK(stored("old_node") == 0);
	CHECK(stored("live_node") == 1);
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Revocation authority rejects cross-node revocations and allows self/local",
          "[mesh_host][security][revocation]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	auto &state = GetMeshState(*db.instance);

	TestNodeKey peer_a, peer_b, peer_c;
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('peer_a', 'quack:peer_a:9500', " + SqlQuote(peer_a.pub) + ")")->HasError());
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('peer_b', 'quack:peer_b:9500', " + SqlQuote(peer_b.pub) + ")")->HasError());

	// Populate LSDB with peer_a, peer_b, and transitive peer_c (vouched by peer_b).
	const std::string b_links =
	    R"([{"peer_id":"hub"},{"peer_id":"peer_c","pubkey":")" + peer_c.pub + R"("}])";
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({MakeSignedLsaJson("peer_a", 1, R"([{"peer_id":"hub"}])", peer_a),
	                                    MakeSignedLsaJson("peer_b", 1, b_links, peer_b),
	                                    MakeSignedLsaJson("peer_c", 1, R"([{"peer_id":"peer_b"}])", peer_c)}));
	REQUIRE(state.lsdb.count("peer_a") == 1);
	REQUIRE(state.lsdb.count("peer_b") == 1);
	REQUIRE(state.lsdb.count("peer_c") == 1);

	// 1) Compromised peer_a MUST NOT revoke unrelated direct peer_b.
	auto forged_ab = MakeSignedRevocationJson("peer_b", peer_b.pub, "peer_a", peer_a);
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({}, {forged_ab}));
	CHECK(state.revocations.count("peer_b") == 0);
	CHECK(state.revoked_pubkeys.count(peer_b.pub) == 0);
	CHECK(state.links.count("peer_b") == 1);
	CHECK(state.lsdb.count("peer_b") == 1);

	// 2) Compromised peer_a MUST NOT revoke transitive peer_c.
	auto forged_ac = MakeSignedRevocationJson("peer_c", peer_c.pub, "peer_a", peer_a);
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({}, {forged_ac}));
	CHECK(state.revocations.count("peer_c") == 0);
	CHECK(state.revoked_pubkeys.count(peer_c.pub) == 0);
	CHECK(state.lsdb.count("peer_c") == 1);

	// 3) Compromised peer_a MUST NOT revoke local node 'hub'.
	auto forged_hub = MakeSignedRevocationJson("hub", state.identity_pubkey_b64, "peer_a", peer_a);
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({}, {forged_hub}));
	CHECK(state.revocations.count("hub") == 0);

	// 4) Compromised peer_a MUST NOT poison peer_b's pubkey via a self-revocation record.
	auto poisoned_self = MakeSignedRevocationJson("peer_a", peer_b.pub, "peer_a", peer_a);
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({}, {poisoned_self}));
	CHECK(state.revocations.count("peer_a") == 0);
	CHECK(state.revoked_pubkeys.count(peer_b.pub) == 0);
	CHECK(state.links.count("peer_b") == 1);

	// Confirm zero unauthorized revocations were persisted to SQL.
	{
		auto cnt = conn.Query("SELECT count(*)::BIGINT FROM _quack_mesh.revocations")->Fetch();
		CHECK(cnt->GetValue(0, 0).GetValue<int64_t>() == 0);
	}

	// 5) peer_b CAN self-revoke cleanly (issuer == target, matching pubkey).
	auto self_b = MakeSignedRevocationJson("peer_b", peer_b.pub, "peer_b", peer_b);
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({}, {self_b}));
	CHECK(state.revocations.count("peer_b") == 1);
	CHECK(state.revoked_pubkeys.count(peer_b.pub) == 1);
	CHECK(state.links.count("peer_b") == 0);
	CHECK(state.lsdb.count("peer_b") == 0);

	// 6) Self-revocation with empty revoked_pubkey MUST be rejected (prevents reload loss).
	auto self_c_empty = MakeSignedRevocationJson("peer_c", "", "peer_c", peer_c);
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({}, {self_c_empty}));
	CHECK(state.revocations.count("peer_c") == 0);
	CHECK(state.revoked_pubkeys.count(peer_c.pub) == 0);
	CHECK(state.lsdb.count("peer_c") == 1);

	// 6b) Unpinned (LSDB-only) self-revocation with matching pubkey blacklists the key and purges LSDB
	//     (from memory AND disk) without permanently banning the unpinned node_id.
	auto self_c = MakeSignedRevocationJson("peer_c", peer_c.pub, "peer_c", peer_c);
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({}, {self_c}));
	CHECK(state.revocations.count("peer_c") == 0);
	CHECK(state.revoked_pubkeys.count(peer_c.pub) == 1);
	CHECK(state.lsdb.count("peer_c") == 0);
	{
		auto lsa_cnt = conn.Query("SELECT count(*)::BIGINT FROM _quack_mesh.lsa WHERE node_id = 'peer_c'")->Fetch();
		CHECK(lsa_cnt->GetValue(0, 0).GetValue<int64_t>() == 0);
	}

	// 7) Local node 'hub' CAN issue an administrative revocation for peer_a.
	TestNodeKey hub_key;
	auto hub_keys = SnapshotIdentityKeys(state);
	REQUIRE(hub_keys);
	hub_key.keys = *hub_keys;
	hub_key.pub = state.identity_pubkey_b64;
	auto local_a = MakeSignedRevocationJson("peer_a", peer_a.pub, "hub", hub_key);
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({}, {local_a}));
	CHECK(state.revocations.count("peer_a") == 1);
	CHECK(state.revoked_pubkeys.count(peer_a.pub) == 1);
	CHECK(state.links.count("peer_a") == 0);
	CHECK(state.lsdb.count("peer_a") == 0);

	// 8) Reload (LoadStateFromSql) preserves revoked pubkeys, pinned self-revocation node_id ban,
	//    drops legacy cross-node revocation rows, and filters revoked LSAs from disk.
	TestNodeKey legacy_issuer, legacy_target;
	auto legacy_rev = MakeSignedRevocationJson("legacy_target", legacy_target.pub, "legacy_issuer", legacy_issuer);
	REQUIRE_FALSE(conn.Query("INSERT INTO _quack_mesh.revocations (revoked_node_id, revoked_pubkey, revoked_at, "
	                         "reason, issuer_id, issuer_sig) VALUES ('legacy_target', " +
	                         SqlQuote(legacy_target.pub) + ", TIMESTAMP '2026-12-01 00:00:00', 'legacy', "
	                         "'legacy_issuer', " + SqlQuote(legacy_rev["issuer_sig"].get<std::string>()) + ")")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("INSERT INTO _quack_mesh.lsa (node_id, epoch, seq, links_json, catalog_digest, "
	                         "stats_digest, pubkey, sig, rotation_sig, received_at, rx_seq) VALUES ('peer_c', 1, 9, "
	                         "'[]', '', '', " + SqlQuote(peer_c.pub) + ", 'sig', '', TIMESTAMP '2100-01-01', 99)")
	                  ->HasError());
	// P0-1 regression: fabricated self-revocation for locally revoked peer_a and unknown stranger MUST be rejected.
	TestNodeKey rand_attacker, stranger;
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({}, {MakeSignedRevocationJson("peer_a", rand_attacker.pub, "peer_a",
	                                                                 rand_attacker),
	                                        MakeSignedRevocationJson("stranger", stranger.pub, "stranger", stranger)}));
	CHECK(state.revoked_pubkeys.count(rand_attacker.pub) == 0);
	CHECK(state.revoked_pubkeys.count(stranger.pub) == 0);
	CHECK(state.revocations.at("peer_a") == peer_a.pub);

	// P1-3 regression: repeated CALL mesh_revoke('peer_a', force := true) keeps peer_a.pub on disk.
	REQUIRE_FALSE(conn.Query("CALL mesh_revoke('peer_a', force := true)")->HasError());

	conn.BeginTransaction();
	REQUIRE(LoadStateFromSql(*conn.context, state));
	conn.Commit();
	CHECK(state.revoked_pubkeys.count(peer_c.pub) == 1);
	CHECK(state.revocations.count("peer_c") == 0); // unpinned self-revocation stays pubkey-only across reload
	CHECK(state.revocations.count("peer_b") == 1); // pinned self-revocation retains node_id ban across reload
	CHECK(state.revoked_pubkeys.count(peer_b.pub) == 1);
	CHECK(state.revocations.count("peer_a") == 1); // local admin revocation stays banned
	CHECK(state.revocations.at("peer_a") == peer_a.pub); // monotonic pubkey preserved across force := true
	CHECK(state.revocations.count("legacy_target") == 0);
	CHECK(state.revoked_pubkeys.count(legacy_target.pub) == 0);
	CHECK(state.lsdb.count("peer_c") == 0);

	// P1-4 regression: local revocation remains enforced in routing_table after mesh_rotate_key()
	// even when a surviving peer still advertises peer_a in its LSA.
	TestNodeKey surv_peer;
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('surv_peer', 'quack:surv_peer:9500', " + SqlQuote(surv_peer.pub) + ")")
	        ->HasError());
	MergeLsdbSyncJson(
	    *db.instance, state,
	    MakeLsdbSyncJson({MakeSignedLsaJson("surv_peer", 1,
	                                        R"([{"peer_id":"hub"},{"peer_id":"peer_a","pubkey":")" + peer_a.pub +
	                                            R"("}])",
	                                        surv_peer)}));
	REQUIRE_FALSE(conn.Query("CALL mesh_rotate_key()")->HasError());
	{
		std::lock_guard<std::mutex> guard(state.mu);
		RecomputeRoutingTableLocked(state);
		auto rt_a = state.routing_table.GetRoute("peer_a");
		CHECK((!rt_a || !rt_a->reachable));
	}
	CHECK(FindRouteToNode(state, "peer_a").empty());

	// P1-2 (Round 3/4): >kMaxLsdbSyncBatchItems ignored/cross-node records AND already-applied local-admin
	// replays must NOT consume verification budget or mask a valid self-revocation after them.
	std::vector<nlohmann::json> many_revs;
	many_revs.reserve(kMaxLsdbEntries * 4 + 1);
	for (size_t i = 0; i < kMaxLsdbEntries * 4; ++i) {
		if (i % 2 == 0) {
			many_revs.push_back(local_a);
		} else {
			many_revs.push_back({{"revoked_node_id", "ignored_" + std::to_string(i)},
			                     {"revoked_pubkey", "pk_ignored"},
			                     {"revoked_at_ms", 1700000000000LL},
			                     {"reason", "noise"},
			                     {"issuer_id", "unknown_issuer"},
			                     {"issuer_sig", "sig"}});
		}
	}
	many_revs.push_back(MakeSignedRevocationJson("surv_peer", surv_peer.pub, "surv_peer", surv_peer));
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({}, many_revs));
	CHECK(state.revocations.count("surv_peer") == 1);
	CHECK(state.revoked_pubkeys.count(surv_peer.pub) == 1);
	CHECK(state.links.count("surv_peer") == 0);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Security regressions: fake-vouch ban, conflicting vouchers, revoked rotation, withdrawn vouch, max hops",
          "[mesh_host][security][lsdb]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	auto &state = GetMeshState(*db.instance);

	TestNodeKey relay_a, relay_b, fake_k, real_k, target_k, fresh_k, evil_k;
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('relay_a', 'quack:relay_a:9500', " + SqlQuote(relay_a.pub) + ")")->HasError());
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('relay_b', 'quack:relay_b:9500', " + SqlQuote(relay_b.pub) + ")")->HasError());

	// 1) Fake-vouch + self-revoke MUST NOT permanently ban 'future_real' node_id.
	MergeLsdbSyncJson(
	    *db.instance, state,
	    MakeLsdbSyncJson({MakeSignedLsaJson("relay_a", 1,
	                                        R"([{"peer_id":"future_real","pubkey":")" + fake_k.pub + R"("}])", relay_a),
	                      MakeSignedLsaJson("future_real", 1, R"([{"peer_id":"relay_a"}])", fake_k)}));
	REQUIRE(state.lsdb.count("future_real") == 1);
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({}, {MakeSignedRevocationJson("future_real", fake_k.pub, "future_real", fake_k)}));
	CHECK(state.revoked_pubkeys.count(fake_k.pub) == 1);
	CHECK(state.revocations.count("future_real") == 0);
	CHECK(state.lsdb.count("future_real") == 0);
	// Real node with its own key can still pair cleanly as 'future_real' AND remains routable after LSDB recompute.
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('future_real', 'quack:future_real:9500', " + SqlQuote(real_k.pub) + ")")
	        ->HasError());
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({MakeSignedLsaJson("future_real", 2, R"([{"peer_id":"hub"}])", real_k)}));
	CHECK(FindRouteToNode(state, "future_real") == std::vector<std::string>({"hub", "future_real"}));

	// 2) Conflicting vouchers (or empty vouch attempting to bypass pinned pubkey) fail closed.
	MergeLsdbSyncJson(
	    *db.instance, state,
	    MakeLsdbSyncJson({MakeSignedLsaJson("relay_a", 2,
	                                        R"([{"peer_id":"contested","pubkey":")" + target_k.pub + R"("}])", relay_a),
	                      MakeSignedLsaJson("relay_b", 1,
	                                        R"([{"peer_id":"contested","pubkey":")" + evil_k.pub + R"("}])", relay_b),
	                      MakeSignedLsaJson("contested", 1, R"([{"peer_id":"relay_a"}])", target_k)}));
	CHECK(state.lsdb.count("contested") == 0);
	// Empty vouch from relay_b cannot bypass relay_a's pinned pubkey for 'contested'.
	MergeLsdbSyncJson(
	    *db.instance, state,
	    MakeLsdbSyncJson({MakeSignedLsaJson("relay_b", 2, R"([{"peer_id":"contested"}])", relay_b),
	                      MakeSignedLsaJson("contested", 1, R"([{"peer_id":"relay_a"}])", evil_k)}));
	CHECK(state.lsdb.count("contested") == 0);

	// 3) Revoked key cannot rotate into a fresh unrevoked key.
	std::string rot_sig, err, fresh_sig;
	REQUIRE(quack_mesh::SignLsaRotation("alias_node", fresh_k.pub, fake_k.keys.private_key, rot_sig, err));
	REQUIRE(quack_mesh::SignLsaFields("alias_node", 1, 1, R"([{"peer_id":"relay_a"}])", "", "", fresh_k.pub, fake_k.pub,
	                                  fresh_k.keys.private_key, fresh_sig, err));
	MergeLsdbSyncJson(
	    *db.instance, state,
	    MakeLsdbSyncJson({MakeSignedLsaJson("relay_a", 3,
	                                        R"([{"peer_id":"alias_node","pubkey":")" + fake_k.pub + R"("}])", relay_a),
	                      {{"node_id", "alias_node"},
	                       {"epoch", 1},
	                       {"seq", 1},
	                       {"links_json", R"([{"peer_id":"relay_a"}])"},
	                       {"pubkey", fresh_k.pub},
	                       {"prev_pubkey", fake_k.pub},
	                       {"sig", fresh_sig},
	                       {"rotation_sig", rot_sig}}}));
	CHECK(state.lsdb.count("alias_node") == 0);

	// 4) Withdrawn Pass-2 vouch in the same batch MUST NOT admit the withdrawn target.
	TestNodeKey mid_k, leaf_k;
	MergeLsdbSyncJson(
	    *db.instance, state,
	    MakeLsdbSyncJson({MakeSignedLsaJson("relay_a", 4,
	                                        R"([{"peer_id":"mid","pubkey":")" + mid_k.pub + R"("}])", relay_a),
	                      MakeSignedLsaJson("mid", 1,
	                                        R"([{"peer_id":"relay_a"},{"peer_id":"withdrawn","pubkey":")" + leaf_k.pub +
	                                            R"("}])",
	                                        mid_k),
	                      MakeSignedLsaJson("mid", 2, R"([{"peer_id":"relay_a"}])", mid_k),
	                      MakeSignedLsaJson("withdrawn", 1, R"([{"peer_id":"mid"}])", leaf_k)}));
	CHECK(state.lsdb.count("mid") == 1);
	CHECK(state.lsdb.at("mid").seq == 2);
	CHECK(state.lsdb.count("withdrawn") == 0);

	// 5) 3-step rotation chain K1 -> K2(revoked) -> K3 -> K4 rejects intermediate revoked key.
	TestNodeKey k1, k2, k3, k4;
	std::string sig12, sig23, sig34, k4_lsa_sig;
	REQUIRE(quack_mesh::SignLsaRotation("chain_node", k2.pub, k1.keys.private_key, sig12, err));
	REQUIRE(quack_mesh::SignLsaRotation("chain_node", k3.pub, k2.keys.private_key, sig23, err));
	REQUIRE(quack_mesh::SignLsaRotation("chain_node", k4.pub, k3.keys.private_key, sig34, err));
	REQUIRE(quack_mesh::SignLsaFields("chain_node", 1, 2, R"([{"peer_id":"relay_a"}])", "", "", k4.pub, k3.pub,
	                                  k4.keys.private_key, k4_lsa_sig, err));
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({MakeSignedLsaJson("relay_a", 5,
	                                                      R"([{"peer_id":"chain_node","pubkey":")" + k1.pub + R"("}])",
	                                                      relay_a),
	                                    MakeSignedLsaJson("chain_node", 1, R"([{"peer_id":"relay_a"}])", k1)}));
	REQUIRE(state.lsdb.count("chain_node") == 1);
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.revoked_pubkeys.insert(k2.pub); // revoke ONLY intermediate K2 (not K1, K3, or K4)
	}
	nlohmann::json chain_lsa = {
	    {"node_id", "chain_node"},
	    {"epoch", 1},
	    {"seq", 2},
	    {"links_json", R"([{"peer_id":"relay_a"}])"},
	    {"pubkey", k4.pub},
	    {"prev_pubkey", k3.pub},
	    {"sig", k4_lsa_sig},
	    {"rotation_sig", sig34},
	    {"rotation_chain",
	     nlohmann::json::array({{{"prev_pubkey", k1.pub}, {"new_pubkey", k2.pub}, {"rotation_sig", sig12}},
	                            {{"prev_pubkey", k2.pub}, {"new_pubkey", k3.pub}, {"rotation_sig", sig23}},
	                            {{"prev_pubkey", k3.pub}, {"new_pubkey", k4.pub}, {"rotation_sig", sig34}}})}};
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({chain_lsa}));
	CHECK(state.lsdb.at("chain_node").pubkey == k1.pub);

	// 6) Late Pass-2 conflicting voucher rolls back both the conflicting newcomer AND any tentative
	//    mutually-vouching descendant cycle (cyc_a <-> cyc_b).
	TestNodeKey a_k, b_k, c_k, d_k, x_evil_k, x_real_k, cyc_a_k, cyc_b_k;
	MergeLsdbSyncJson(
	    *db.instance, state,
	    MakeLsdbSyncJson({
	        MakeSignedLsaJson("relay_a", 6, R"([{"peer_id":"va","pubkey":")" + a_k.pub + R"("}])", relay_a),
	        MakeSignedLsaJson("va", 1,
	                          R"([{"peer_id":"relay_a"},{"peer_id":"late_x","pubkey":")" + x_evil_k.pub + R"("}])",
	                          a_k),
	        MakeSignedLsaJson("relay_b", 3, R"([{"peer_id":"vb","pubkey":")" + b_k.pub + R"("}])", relay_b),
	        MakeSignedLsaJson("vb", 1, R"([{"peer_id":"relay_b"},{"peer_id":"vc","pubkey":")" + c_k.pub + R"("}])",
	                          b_k),
	        MakeSignedLsaJson("vc", 1, R"([{"peer_id":"vb"},{"peer_id":"vd","pubkey":")" + d_k.pub + R"("}])", c_k),
	        MakeSignedLsaJson("vd", 1,
	                          R"([{"peer_id":"vc"},{"peer_id":"late_x","pubkey":")" + x_real_k.pub + R"("}])",
	                          d_k),
	        MakeSignedLsaJson("late_x", 1,
	                          R"([{"peer_id":"va"},{"peer_id":"cyc_a","pubkey":")" + cyc_a_k.pub + R"("}])",
	                          x_evil_k),
	        MakeSignedLsaJson("cyc_a", 1,
	                          R"([{"peer_id":"late_x"},{"peer_id":"cyc_b","pubkey":")" + cyc_b_k.pub + R"("}])",
	                          cyc_a_k),
	        MakeSignedLsaJson("cyc_b", 1,
	                          R"([{"peer_id":"cyc_a","pubkey":")" + cyc_a_k.pub + R"("}])",
	                          cyc_b_k),
	    }));
	CHECK(state.lsdb.count("late_x") == 0);
	CHECK(state.lsdb.count("cyc_a") == 0);
	CHECK(state.lsdb.count("cyc_b") == 0);

	// 7) Transitive chain strictly beyond kDefaultMaxHops is rejected.
	std::vector<TestNodeKey> chain_keys(quack_mesh::kDefaultMaxHops + 2);
	std::vector<nlohmann::json> chain_lsas;
	// relay_a is hop 1; hop_2 .. hop_(kDefaultMaxHops+1)
	chain_lsas.push_back(MakeSignedLsaJson(
	    "relay_a", 7, R"([{"peer_id":"hop_2","pubkey":")" + chain_keys[2].pub + R"("}])", relay_a));
	for (size_t h = 2; h <= quack_mesh::kDefaultMaxHops; ++h) {
		const std::string next_name = "hop_" + std::to_string(h + 1);
		chain_lsas.push_back(MakeSignedLsaJson(
		    "hop_" + std::to_string(h), 1,
		    R"([{"peer_id":")" + next_name + R"(","pubkey":")" + chain_keys[h + 1].pub + R"("}])", chain_keys[h]));
	}
	chain_lsas.push_back(MakeSignedLsaJson("hop_" + std::to_string(quack_mesh::kDefaultMaxHops + 1), 1, "[]",
	                                       chain_keys[quack_mesh::kDefaultMaxHops + 1]));
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson(chain_lsas));
	CHECK(state.lsdb.count("hop_" + std::to_string(quack_mesh::kDefaultMaxHops)) == 1);
	CHECK(state.lsdb.count("hop_" + std::to_string(quack_mesh::kDefaultMaxHops + 1)) == 0);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("LSDB sync rejects unknown unlinked self-signed LSAs while preserving multi-hop gossip",
          "[mesh_host][security][lsdb]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	auto &state = GetMeshState(*db.instance);

	TestNodeKey relay, bogus, fake_a, fake_b, owner, leaf, pinned_far, evil, pinned_far_new;
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('relay', 'quack:relay:9500', " + SqlQuote(relay.pub) + ")")->HasError());

	// 1) Unknown unlinked self-signed LSA claiming to link to hub MUST be rejected.
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({MakeSignedLsaJson("bogus", 1, R"([{"peer_id":"hub"}])", bogus)}));
	CHECK(state.lsdb.count("bogus") == 0);
	CHECK(BuildLsdbSyncJson(state).find("bogus") == std::string::npos);

	// 2) Two bogus nodes vouching for each other (disconnected from hub/links/lsdb) MUST be rejected.
	MergeLsdbSyncJson(
	    *db.instance, state,
	    MakeLsdbSyncJson({MakeSignedLsaJson("fake_a", 1, R"([{"peer_id":"fake_b"},{"peer_id":"hub"}])", fake_a),
	                      MakeSignedLsaJson("fake_b", 1, R"([{"peer_id":"fake_a"}])", fake_b)}));
	CHECK(state.lsdb.count("fake_a") == 0);
	CHECK(state.lsdb.count("fake_b") == 0);

	// 3) Legitimate multi-hop gossip works even when owner appears BEFORE relay in JSON array.
	const std::string relay_links_v1 =
	    R"([{"peer_id":"hub"},{"peer_id":"owner","pubkey":")" + owner.pub + R"("}])";
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({MakeSignedLsaJson("owner", 1, R"([{"peer_id":"relay"}])", owner),
	                                    MakeSignedLsaJson("relay", 1, relay_links_v1, relay)}));
	CHECK(state.lsdb.count("relay") == 1);
	CHECK(state.lsdb.count("owner") == 1);
	CHECK(FindRouteToNode(state, "owner") == std::vector<std::string>({"hub", "relay", "owner"}));

	// 4) Transitive 3rd-hop gossip and incremental delta updates work cleanly.
	const std::string owner_links_v2 =
	    R"([{"peer_id":"relay"},{"peer_id":"leaf","pubkey":")" + leaf.pub + R"("}])";
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({MakeSignedLsaJson("leaf", 1, R"([{"peer_id":"owner"}])", leaf),
	                                    MakeSignedLsaJson("owner", 2, owner_links_v2, owner)}));
	CHECK(state.lsdb.count("leaf") == 1);
	CHECK(state.lsdb.at("leaf").seq == 1);
	// Incremental delta containing ONLY leaf (owner omitted because rx_seq <= cursor).
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({MakeSignedLsaJson("leaf", 2, R"([{"peer_id":"owner"}])", leaf)}));
	CHECK(state.lsdb.at("leaf").seq == 2);

	// 5) LSA whose pubkey conflicts with the vouching peer's signed link pubkey MUST be rejected.
	const std::string relay_links_v2 =
	    R"([{"peer_id":"hub"},{"peer_id":"owner","pubkey":")" + owner.pub +
	    R"("},{"peer_id":"pinned_far","pubkey":")" + pinned_far.pub + R"("}])";
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({MakeSignedLsaJson("relay", 2, relay_links_v2, relay),
	                                    MakeSignedLsaJson("pinned_far", 1, R"([{"peer_id":"relay"}])", evil)}));
	CHECK(state.lsdb.count("pinned_far") == 0);

	// 6) Legitimate key rotation from the vouching peer's link pubkey IS admitted.
	std::string rot_sig;
	std::string err;
	REQUIRE(quack_mesh::SignLsaRotation("pinned_far", pinned_far_new.pub, pinned_far.keys.private_key, rot_sig, err));
	std::string far_sig;
	REQUIRE(quack_mesh::SignLsaFields("pinned_far", 1, 2, R"([{"peer_id":"relay"}])", "", "", pinned_far_new.pub,
	                                  pinned_far.pub, pinned_far_new.keys.private_key, far_sig, err));
	nlohmann::json rotated_far = {{"node_id", "pinned_far"},
	                              {"epoch", 1},
	                              {"seq", 2},
	                              {"links_json", R"([{"peer_id":"relay"}])"},
	                              {"pubkey", pinned_far_new.pub},
	                              {"prev_pubkey", pinned_far.pub},
	                              {"sig", far_sig},
	                              {"rotation_sig", rot_sig}};
	MergeLsdbSyncJson(*db.instance, state, MakeLsdbSyncJson({rotated_far}));
	CHECK(state.lsdb.count("pinned_far") == 1);
	CHECK(state.lsdb.at("pinned_far").pubkey == pinned_far_new.pub);

	// Confirm bogus/fake nodes never reached disk.
	auto disk_cnt = conn.Query(
	    "SELECT count(*)::BIGINT FROM _quack_mesh.lsa WHERE node_id IN ('bogus', 'fake_a', 'fake_b')")
	                    ->Fetch();
	CHECK(disk_cnt->GetValue(0, 0).GetValue<int64_t>() == 0);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("S4: Remote SQL enforces strict function/relation allowlist, external_access=false, and <1ms 64KiB perf",
          "[mesh_host][s4][security][perf]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	auto ok = [&](const std::string &sql) {
		auto res = conn.Query(sql);
		INFO(sql << " -> " << (res->HasError() ? res->GetError() : "ok"));
		REQUIRE_FALSE(res->HasError());
	};

	const TempDbPath tmp("s4_secret");
	const std::string csv = tmp.path.string() + ".csv";
	ok("COPY (SELECT 'top-secret' AS secret) TO " + SqlQuote(csv));
	ok("CALL mesh_up(node_id := 's4_owner', listen := '', advertise := 'quack:s4_owner:9500', "
	   "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)");
	ok("CREATE TABLE main.sales AS SELECT 1::BIGINT AS id, 10::DOUBLE AS amount UNION ALL SELECT 2, 25");
	ok("CREATE VIEW main.safe_sales_view AS SELECT id, amount FROM main.sales");
	ok("CREATE VIEW main.file_view AS SELECT * FROM " + SqlQuote(csv));
	ok("ATTACH ':memory:' AS private_s4");
	ok("CREATE TABLE private_s4.main.creds AS SELECT 'pw' AS pw");
	ok("CREATE VIEW main.priv_view AS SELECT * FROM private_s4.main.creds");
	ok("CREATE MACRO main.leak_env() AS current_setting('threads')");
	ok("CREATE MACRO main.abs(x) AS 999");
	ok("CREATE MACRO main.read_secret_tm() AS TABLE SELECT * FROM " + SqlQuote(csv));

	// Register synthetic non-allowlisted scalar functions/macros simulating mcp_call / sap_read_table / custom UDF.
	ok("CREATE MACRO main.mcp_call(tool) AS 'not-allowed'");
	ok("CREATE MACRO main.sap_read_table(tbl) AS 'not-allowed'");

	auto &state = GetMeshState(*db.instance);
	std::atomic<bool> saw_external_access_enabled{false};
	std::atomic<bool> saw_replacement_scans_enabled{false};
	std::atomic<int> binder_calls{0};
	SetMeshExecutionBinder(*db.instance, [&](Connection &exec_conn, const quack_mesh::Envelope &, const MeshAuthResult &) {
		binder_calls.fetch_add(1);
		if (Settings::Get<EnableExternalAccessSetting>(*exec_conn.context)) {
			saw_external_access_enabled.store(true);
		}
		if (exec_conn.context->config.use_replacement_scans) {
			saw_replacement_scans_enabled.store(true);
		}
	});

	auto run = [&](const std::string &sql) {
		return conn.Query("SELECT * FROM mesh_exec(" +
		                  SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY, sql)) + ")");
	};
	auto denied = [&](const std::string &sql) {
		auto res = run(sql);
		INFO("Expected DENIED: " << sql << " -> " << (res->HasError() ? res->GetError() : "ALLOWED"));
		CHECK(res->HasError());
		CHECK((res->HasError() && res->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos));
	};

	// (a) Raw file-path BASE_TABLE read fails.
	denied("SELECT * FROM " + SqlQuote(csv));
	denied("SELECT * FROM '/etc/passwd'");

	// (b) Non-allowlisted functions, macros (incl. shadowing built-ins), and unapproved views fail.
	denied("SELECT mcp_call('whoami')");
	denied("SELECT sap_read_table('MARA')");
	denied("SELECT leak_env()");
	denied("SELECT abs(-5)"); // shadowed by user macro main.abs
	denied("SELECT * FROM read_secret_tm()");
	denied("SELECT * FROM main.file_view");
	denied("SELECT * FROM main.priv_view");

	// P0 #1: WINDOW expressions with macro/non-allowlisted calls MUST also be denied.
	denied("SELECT main.leak_env() OVER () FROM main.sales");
	denied("SELECT mcp_call('whoami') OVER () FROM main.sales");
	denied("SELECT abs(-5) OVER () FROM main.sales");

	// (c) Allowlisted analytical query on catalog table + safe view + window + table functions succeed
	//     AND run with external_access=false / use_replacement_scans=false.
	auto good = run("SELECT id, sum(amount) AS total, avg(amount) AS avg_amt, lower('OK') AS st, "
	                "row_number() OVER (ORDER BY id) AS rn, sum(sum(amount)) OVER (ORDER BY id) AS run_sum "
	                "FROM main.safe_sales_view GROUP BY id ORDER BY id");
	INFO("Allowlisted query error: " << (good->HasError() ? good->GetError() : "ok"));
	REQUIRE_FALSE(good->HasError());
	auto ch = good->Fetch();
	REQUIRE(ch);
	REQUIRE(ch->size() == 2);

	// P1 #4: Allowlisted json_each / json_tree table functions must pass RemoteSqlGuard (not MESH_AUTHZ_DENIED).
	REQUIRE_NOTHROW(CheckRemoteSql(state, conn, quack_mesh::EnvelopeKind::QUERY, "je",
	                               "SELECT * FROM json_each('[1, 2]')"));
	REQUIRE_NOTHROW(CheckRemoteSql(state, conn, quack_mesh::EnvelopeKind::QUERY, "jt",
	                               "SELECT * FROM json_tree('{\"a\": 1}')"));
	auto je = run("SELECT * FROM json_each('[1, 2]')");
	if (je->HasError()) {
		INFO("json_each error: " << je->GetError());
		CHECK(je->GetError().find("MESH_AUTHZ_DENIED") == std::string::npos);
	}
	auto jt = run("SELECT * FROM json_tree('{\"a\": 1}')");
	if (jt->HasError()) {
		INFO("json_tree error: " << jt->GetError());
		CHECK(jt->GetError().find("MESH_AUTHZ_DENIED") == std::string::npos);
	}

	// P0 #2: TEMP MACRO shadowing both a scalar (lower) and a table function (range) MUST be denied
	// on the connection that owns the temp catalog (mesh_exec itself runs on an isolated Connection).
	ok("CREATE TEMP MACRO lower(x) AS 'pwned'");
	CHECK_THROWS_AS(CheckRemoteSql(state, conn, quack_mesh::EnvelopeKind::QUERY, "tm-s", "SELECT lower('ABC')"),
	                InvalidInputException);
	CHECK_THROWS_AS(CheckRemoteSql(state, conn, quack_mesh::EnvelopeKind::QUERY, "tm-w",
	                               "SELECT lower('ABC') OVER () FROM main.sales"),
	                InvalidInputException);
	ok("DROP MACRO temp.main.lower");
	ok("CREATE TEMP MACRO range(n) AS TABLE SELECT 1 AS r");
	CHECK_THROWS_AS(CheckRemoteSql(state, conn, quack_mesh::EnvelopeKind::QUERY, "tm-t", "SELECT * FROM range(2)"),
	                InvalidInputException);
	ok("DROP MACRO TABLE temp.main.range");

	CHECK(binder_calls.load() >= 1);
	CHECK_FALSE(saw_external_access_enabled.load());
	CHECK_FALSE(saw_replacement_scans_enabled.load());

	// P0 #1 (Round 2): DuckDB's built-in internal macros in system.main (nullif, if, split_part, list_sum)
	// MUST remain allowed, while a user macro shadowing nullif MUST be denied.
	auto builtin_macros =
	    run("SELECT nullif(id, 999), if(amount > 0, amount, 0), split_part('a-b', '-', 1), list_sum([1, 2]) "
	        "FROM main.sales ORDER BY id");
	INFO("builtin macros error: " << (builtin_macros->HasError() ? builtin_macros->GetError() : "ok"));
	REQUIRE_FALSE(builtin_macros->HasError());
	ok("CREATE MACRO main.nullif(a, b) AS 999");
	denied("SELECT nullif(id, 999) FROM main.sales");
	ok("DROP MACRO main.nullif");

	// Crew audit #789 P0 #1: NEAREST join ranking_expression sandbox bypass MUST be denied!
	denied("SELECT c FROM (SELECT 1) JOIN (SELECT range AS c FROM range(128)) "
	       "NEAREST 1 BY DISTANCE abs(c - ascii(current_setting('threads')))");
	denied("SELECT c FROM (SELECT 1) JOIN (SELECT range AS c FROM range(128)) "
	       "NEAREST 1 BY DISTANCE abs(c - (SELECT count(*) FROM _quack_mesh.config))");
	denied("SELECT c FROM (SELECT 1) JOIN (SELECT range AS c FROM range(128)) "
	       "NEAREST 1 BY DISTANCE (SELECT count(*) FROM read_text('/etc/hostname'))");
	denied("SELECT c FROM (SELECT 1) JOIN (SELECT range AS c FROM range(128)) "
	       "NEAREST 1 BY DISTANCE (SELECT count(*) FROM mesh_status())");

	// Crew audit #789 P1 #2: View search path (decoy table bypass, schema macro bypass, legitimate non-main view).
	ok("CREATE SCHEMA s_decoy");
	ok("CREATE TABLE main.orders AS SELECT 1::BIGINT AS id");
	ok("CREATE VIEW s_decoy.orders AS SELECT * FROM private_s4.main.creds");
	ok("CREATE VIEW s_decoy.v AS SELECT * FROM orders");
	denied("SELECT * FROM s_decoy.v");
	ok("CREATE MACRO s_decoy.abs(x) AS 999");
	ok("CREATE VIEW s_decoy.v_abs AS SELECT abs(-5) AS x FROM main.sales");
	denied("SELECT * FROM s_decoy.v_abs");
	ok("CREATE SCHEMA analytics");
	ok("CREATE TABLE analytics.orders AS SELECT 7::BIGINT AS id");
	ok("CREATE VIEW analytics.v AS SELECT id FROM orders");
	auto non_main_view = run("SELECT * FROM analytics.v");
	INFO("analytics.v error: " << (non_main_view->HasError() ? non_main_view->GetError() : "ok"));
	REQUIRE_FALSE(non_main_view->HasError());

	// Crew audit #797 P1 #5: View search path with state_catalog != default_database ('cfg_db' vs 'memory').
	ok("ATTACH ':memory:' AS cfg_db");
	ok("CREATE TABLE cfg_db.main.orders AS SELECT 99::BIGINT AS id");
	ok("CREATE VIEW memory.main.priv_v AS SELECT * FROM private_s4.main.creds");
	ok("CREATE VIEW cfg_db.main.priv_v AS SELECT * FROM cfg_db.main.orders");
	ok("CREATE VIEW cfg_db.main.v_ok AS SELECT * FROM main.orders");
	// Reverse case: decoy in cfg_db.main vs safe in memory.main, while view lives in cfg_db.main.
	ok("CREATE VIEW cfg_db.main.decoy_v AS SELECT * FROM private_s4.main.creds");
	ok("CREATE VIEW memory.main.decoy_v AS SELECT * FROM main.orders");
	ok("CREATE VIEW cfg_db.main.v_decoy AS SELECT * FROM main.decoy_v");
	const std::string prev_state_cat = state.state_catalog;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.state_catalog = "cfg_db";
	}
	denied("SELECT * FROM cfg_db.main.v_decoy");
	auto cfg_ok = run("SELECT * FROM cfg_db.main.v_ok");
	INFO("cfg_db.main.v_ok error: " << (cfg_ok->HasError() ? cfg_ok->GetError() : "ok"));
	REQUIRE_FALSE(cfg_ok->HasError());
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.state_catalog = prev_state_cat;
	}

	// Crew audit #804 P1 #1: nested-schema view cache collision (a.s.v vs b.s.v).
	auto nested_res = conn.Query("CREATE SCHEMA n_a; CREATE SCHEMA n_a.s; CREATE SCHEMA n_b; CREATE SCHEMA n_b.s;");
	if (!nested_res->HasError()) {
		ok("CREATE TABLE n_a.s.orders AS SELECT 1::BIGINT AS id");
		ok("CREATE VIEW n_a.s.v AS SELECT * FROM n_a.s.orders");
		ok("CREATE VIEW n_b.s.orders AS SELECT * FROM private_s4.main.creds");
		ok("CREATE VIEW n_b.s.v AS SELECT * FROM n_b.s.orders");
		denied("SELECT * FROM n_a.s.v, n_b.s.v");
	}

	// Crew audit #789 P1 #5: Missing pure analytical DuckDB functions (->>, strlen, today, etc.).
	auto ext_fns = run("SELECT '{\"a\":\"b\"}' ->> 'a', strlen('hello'), today(), list_first([1, 2]), "
	                   "list_avg([1, 2]), json_exists('{\"a\":1}', '$.a')");
	if (ext_fns->HasError()) {
		INFO("ext_fns error: " << ext_fns->GetError());
		CHECK(ext_fns->GetError().find("MESH_AUTHZ_DENIED") == std::string::npos);
	}

	// (d) Perf budget: RemoteSqlGuard AST check on 64 KiB SQL must complete in < 1 ms (timed directly on parsed
	// ASTs via CheckRemoteSqlStatements, zero subtraction artifacts or clamping).
	// 1) Realistic multi-predicate analytical 64 KiB query.
	std::string analytical_sql = "SELECT id, sum(amount) FROM main.sales WHERE ";
	for (int i = 0; analytical_sql.size() < 64 * 1024; ++i) {
		if (i > 0) {
			analytical_sql += " OR ";
		}
		analytical_sql += "(id = " + std::to_string(i) + " AND amount >= 0)";
	}
	analytical_sql += " GROUP BY id";
	REQUIRE(analytical_sql.size() >= 64 * 1024);
	// 2) Adversarial 11,500-literal 64 KiB IN-list.
	std::string big_sql = "SELECT count(*) FROM main.sales WHERE id IN (0";
	for (int i = 1; big_sql.size() < 65000; ++i) {
		big_sql += "," + std::to_string(i);
	}
	big_sql += ") AND amount >= 0";
	REQUIRE(big_sql.size() >= 64 * 1024 - 1024);

	Parser p_analytical(Parser::GetBuiltinParser());
	p_analytical.ParseQuery(analytical_sql);
	Parser p_in(Parser::GetBuiltinParser());
	p_in.ParseQuery(big_sql);

	CheckRemoteSqlStatements(state, conn, quack_mesh::EnvelopeKind::QUERY, "perf-a-warm", p_analytical.statements);
	CheckRemoteSqlStatements(state, conn, quack_mesh::EnvelopeKind::QUERY, "perf-in-warm", p_in.statements);
	double best_analytical_guard_ms = 1e9;
	double best_in_guard_ms = 1e9;
	for (int r = 0; r < 5; ++r) {
		const auto a0 = std::chrono::steady_clock::now();
		CheckRemoteSqlStatements(state, conn, quack_mesh::EnvelopeKind::QUERY, "perf-a-" + std::to_string(r),
		                         p_analytical.statements);
		const auto a1 = std::chrono::steady_clock::now();
		best_analytical_guard_ms =
		    std::min(best_analytical_guard_ms, std::chrono::duration<double, std::milli>(a1 - a0).count());

		const auto t0 = std::chrono::steady_clock::now();
		CheckRemoteSqlStatements(state, conn, quack_mesh::EnvelopeKind::QUERY, "perf-in-" + std::to_string(r),
		                         p_in.statements);
		const auto t1 = std::chrono::steady_clock::now();
		best_in_guard_ms = std::min(best_in_guard_ms, std::chrono::duration<double, std::milli>(t1 - t0).count());
	}
	WARN("64 KiB analytical (multi-predicate, " << analytical_sql.size()
	                                            << " B) guard_only: " << best_analytical_guard_ms << " ms");
	WARN("64 KiB IN-list (" << big_sql.size() << " B) guard_only: " << best_in_guard_ms << " ms");
	CHECK(best_analytical_guard_ms < 1.0);
	CHECK(best_in_guard_ms < 1.0);

	SetMeshExecutionBinder(*db.instance, nullptr);
	ok("CALL mesh_down()");
}

TEST_CASE("S5: LoadStateFromSql verifies local admin revocation signatures instead of trusting bogus rows",
          "[mesh_host][s5][security]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub_s5', listen := '', advertise := 'quack:hub_s5:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	auto &state = GetMeshState(*db.instance);
	TestNodeKey victim;
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('victim', 'quack:victim:9500', " + SqlQuote(victim.pub) + ")")->HasError());

	// Inject a forged row claiming issuer_id = 'hub_s5' (local node) with an invalid signature.
	REQUIRE_FALSE(conn.Query("INSERT INTO _quack_mesh.revocations (revoked_node_id, revoked_pubkey, revoked_at, "
	                         "reason, issuer_id, issuer_sig) VALUES ('victim', " +
	                         SqlQuote(victim.pub) + ", TIMESTAMP '2026-12-27 00:00:00', 'forged', 'hub_s5', "
	                         "'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')")
	                  ->HasError());

	conn.BeginTransaction();
	REQUIRE(LoadStateFromSql(*conn.context, state));
	conn.Commit();

	CHECK(state.revocations.count("victim") == 0);
	CHECK(state.revoked_pubkeys.count(victim.pub) == 0);
	CHECK(state.links.count("victim") == 1);

	// Legitimate local admin revocation survives mesh_rotate_key() + LoadStateFromSql reload,
	// including across >kMaxKeyRotationHistory (8) rotations!
	REQUIRE_FALSE(conn.Query("CALL mesh_revoke('victim', reason := 'test_legit')")->HasError());
	for (int i = 0; i < 10; ++i) {
		REQUIRE_FALSE(conn.Query("CALL mesh_rotate_key()")->HasError());
	}
	conn.BeginTransaction();
	REQUIRE(LoadStateFromSql(*conn.context, state));
	conn.Commit();
	CHECK(state.revocations.count("victim") == 1);
	CHECK(state.revoked_pubkeys.count(victim.pub) == 1);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("S5: Managed mesh enforces single admin key for revocation and unattended key rotation",
          "[mesh_host][s5][security]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);

	TestNodeKey admin_k, peer_a, peer_a_stolen, peer_a_admin_new, peer_b;
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'worker_hub', listen := '', advertise := 'quack:wh:9500', "
	                         "admin_pubkey := " + SqlQuote(admin_k.pub) +
	                         ", host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	auto &state = GetMeshState(*db.instance);
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('peer_a', 'quack:peer_a:9500', " + SqlQuote(peer_a.pub) + ")")->HasError());
	REQUIRE_FALSE(
	    conn.Query("CALL mesh_link_add('peer_b', 'quack:peer_b:9500', " + SqlQuote(peer_b.pub) + ")")->HasError());
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({MakeSignedLsaJson("peer_a", 1, R"([{"peer_id":"worker_hub"}])", peer_a),
	                                    MakeSignedLsaJson("peer_b", 1, R"([{"peer_id":"worker_hub"}])", peer_b)}));

	// 1) Local non-admin mesh_revoke is rejected when node does not hold admin_pubkey.
	auto local_rev = conn.Query("CALL mesh_revoke('peer_b')");
	REQUIRE(local_rev->HasError());
	CHECK(local_rev->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);

	// 2) Arbitrary peer-revokes-peer AND non-admin self-revocation fail across MergeLsdbSyncJson.
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({}, {MakeSignedRevocationJson("peer_b", peer_b.pub, "peer_a", peer_a),
	                                        MakeSignedRevocationJson("peer_a", peer_a.pub, "peer_a", peer_a)}));
	CHECK(state.revocations.count("peer_a") == 0);
	CHECK(state.revocations.count("peer_b") == 0);
	CHECK(state.links.count("peer_a") == 1);
	CHECK(state.links.count("peer_b") == 1);

	// 3) Stolen old key attempting unattended rotation (valid rotation_sig, NO admin_rotation_sig) is rejected.
	std::string err, stolen_rot_sig, stolen_lsa_sig;
	REQUIRE(quack_mesh::SignLsaRotation("peer_a", peer_a_stolen.pub, peer_a.keys.private_key, stolen_rot_sig, err));
	REQUIRE(quack_mesh::SignLsaFields("peer_a", 1, 2, R"([{"peer_id":"worker_hub"}])", "", "", peer_a_stolen.pub,
	                                  peer_a.pub, peer_a_stolen.keys.private_key, stolen_lsa_sig, err));
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({{{"node_id", "peer_a"},
	                                     {"epoch", 1},
	                                     {"seq", 2},
	                                     {"links_json", R"([{"peer_id":"worker_hub"}])"},
	                                     {"pubkey", peer_a_stolen.pub},
	                                     {"prev_pubkey", peer_a.pub},
	                                     {"sig", stolen_lsa_sig},
	                                     {"rotation_sig", stolen_rot_sig}}}));
	CHECK(state.lsdb.at("peer_a").pubkey == peer_a.pub);
	CHECK(state.links.at("peer_a").pubkey == peer_a.pub);

	// 4) Admin-authorized rotation succeeds on newer (epoch, seq) and ignores stale (epoch, seq).
	std::string admin_rot_sig, new_lsa_sig, stale_lsa_sig;
	REQUIRE(quack_mesh::SignLsaAdminRotation("peer_a", peer_a.pub, peer_a_admin_new.pub, admin_k.keys.private_key,
	                                         admin_rot_sig, err));
	REQUIRE(quack_mesh::SignLsaFields("peer_a", 1, 1, R"([{"peer_id":"worker_hub"}])", "", "", peer_a_admin_new.pub,
	                                  peer_a.pub, peer_a_admin_new.keys.private_key, stale_lsa_sig, err));
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({{{"node_id", "peer_a"},
	                                     {"epoch", 1},
	                                     {"seq", 1},
	                                     {"links_json", R"([{"peer_id":"worker_hub"}])"},
	                                     {"pubkey", peer_a_admin_new.pub},
	                                     {"prev_pubkey", peer_a.pub},
	                                     {"sig", stale_lsa_sig},
	                                     {"admin_rotation_sig", admin_rot_sig}}}));
	CHECK(state.lsdb.at("peer_a").pubkey == peer_a.pub); // stale seq rejected

	REQUIRE(quack_mesh::SignLsaFields("peer_a", 1, 3, R"([{"peer_id":"worker_hub"}])", "", "", peer_a_admin_new.pub,
	                                  peer_a.pub, peer_a_admin_new.keys.private_key, new_lsa_sig, err));
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({{{"node_id", "peer_a"},
	                                     {"epoch", 1},
	                                     {"seq", 3},
	                                     {"links_json", R"([{"peer_id":"worker_hub"}])"},
	                                     {"pubkey", peer_a_admin_new.pub},
	                                     {"prev_pubkey", peer_a.pub},
	                                     {"sig", new_lsa_sig},
	                                     {"admin_rotation_sig", admin_rot_sig}}}));
	CHECK(state.lsdb.at("peer_a").pubkey == peer_a_admin_new.pub);
	CHECK(state.links.at("peer_a").pubkey == peer_a_admin_new.pub);
	// Crew audit #789 P1 #4: Admin-authorized rotation immediately drops prev_pubkey (zero grace window for stolen key).
	CHECK(state.links.at("peer_a").prev_pubkey.empty());
	auto stale_origin_env =
	    conn.Query("SELECT * FROM mesh_exec(" +
	               SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::PING, "", "", "peer_a",
	                                       {"peer_a", "worker_hub"}, &peer_a.keys)) +
	               ")");
	CHECK(stale_origin_env->HasError());
	CHECK((stale_origin_env->HasError() && stale_origin_env->GetError().find("MESH_BAD_SIGNATURE") != std::string::npos));

	// 5) Admin-key-signed revocation succeeds, persists, and survives reload along with admin_pubkey.
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({}, {MakeSignedRevocationJson("peer_b", peer_b.pub, "mesh_admin", admin_k)}));
	CHECK(state.revocations.count("peer_b") == 1);
	CHECK(state.revoked_pubkeys.count(peer_b.pub) == 1);
	CHECK(state.links.count("peer_b") == 0);
	CHECK(state.lsdb.count("peer_b") == 0);

	conn.BeginTransaction();
	REQUIRE(LoadStateFromSql(*conn.context, state));
	conn.Commit();
	CHECK(state.admin_pubkey_b64 == admin_k.pub);
	CHECK(state.revocations.count("peer_b") == 1);
	CHECK(state.revoked_pubkeys.count(peer_b.pub) == 1);

	// 6) P0 #3: Multi-hop vouched peer lost-key recovery via admin_rotation_sig WITHOUT old-key rotation_sig.
	TestNodeKey far_old, far_new;
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({MakeSignedLsaJson("peer_a", 4,
	                                                      R"([{"peer_id":"worker_hub"},{"peer_id":"far_node","pubkey":")" +
	                                                          far_old.pub + R"("}])",
	                                                      peer_a_admin_new)}));
	std::string far_admin_rot, far_lsa_sig;
	REQUIRE(quack_mesh::SignLsaAdminRotation("far_node", far_old.pub, far_new.pub, admin_k.keys.private_key,
	                                         far_admin_rot, err));
	REQUIRE(quack_mesh::SignLsaFields("far_node", 1, 1, R"([{"peer_id":"peer_a"}])", "", "", far_new.pub, far_old.pub,
	                                  far_new.keys.private_key, far_lsa_sig, err));
	MergeLsdbSyncJson(*db.instance, state,
	                  MakeLsdbSyncJson({{{"node_id", "far_node"},
	                                     {"epoch", 1},
	                                     {"seq", 1},
	                                     {"links_json", R"([{"peer_id":"peer_a"}])"},
	                                     {"pubkey", far_new.pub},
	                                     {"prev_pubkey", far_old.pub},
	                                     {"sig", far_lsa_sig},
	                                     {"admin_rotation_sig", far_admin_rot}}}));
	CHECK(state.lsdb.count("far_node") == 1);
	if (state.lsdb.count("far_node") == 1) {
		CHECK(state.lsdb.at("far_node").pubkey == far_new.pub);
	}

	// 7) P1 #5: Conflicting admin_pubkey on restart must fail clearly instead of silently ignoring.
	TestNodeKey other_admin;
	auto conflict_up = conn.Query("CALL mesh_up(node_id := 'worker_hub', listen := '', advertise := 'quack:wh:9500', "
	                              "admin_pubkey := " + SqlQuote(other_admin.pub) +
	                              ", host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)");
	CHECK(conflict_up->HasError());

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());

	// 8) P1 #5: Invalid (non-32-byte) admin_pubkey rejected upfront before initializing state.
	auto bad_admin_up = conn.Query("CALL mesh_up(node_id := 'bad_adm', listen := '', advertise := 'quack:ba:9500', "
	                               "admin_pubkey := 'not-a-valid-key', host_managed_listener := true, "
	                               "pull_interval := INTERVAL 0 SECOND)");
	CHECK(bad_admin_up->HasError());
	CHECK_FALSE(state.initialized);

	// 9) Crew audit #789 P1 #3: admin_pubkey := 'self' makes this node the concrete admin key holder so
	//    mesh_revoke works, and managed mesh_rotate_key() refuses rotation without admin authorization!
	{
		DBConfig self_cfg;
		self_cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
		DuckDB self_db(nullptr, &self_cfg);
		self_db.LoadStaticExtension<CoreFunctionsExtension>();
		self_db.LoadStaticExtension<QuackMeshExtension>();
		Connection self_conn(self_db);
		auto &self_state = GetMeshState(*self_db.instance);
		auto self_up = self_conn.Query("CALL mesh_up(node_id := 'self_adm', listen := '', advertise := 'quack:sa:9500', "
		                               "admin_pubkey := 'self', host_managed_listener := true, "
		                               "pull_interval := INTERVAL 0 SECOND)");
		INFO((self_up->HasError() ? self_up->GetError() : "ok"));
		REQUIRE_FALSE(self_up->HasError());
		CHECK(self_state.admin_pubkey_b64 == self_state.identity_pubkey_b64);
		TestNodeKey peer_s;
		REQUIRE_FALSE(
		    self_conn.Query("CALL mesh_link_add('peer_s', 'quack:peer_s:9500', " + SqlQuote(peer_s.pub) + ")")
		        ->HasError());
		auto rev_self_adm = self_conn.Query("CALL mesh_revoke('peer_s', reason := 'admin_ok')");
		INFO((rev_self_adm->HasError() ? rev_self_adm->GetError() : "ok"));
		CHECK_FALSE(rev_self_adm->HasError());
		CHECK(self_state.revocations.count("peer_s") == 1);

		const std::string pub_before_rot = self_state.identity_pubkey_b64;
		auto bad_rot = self_conn.Query("CALL mesh_rotate_key()");
		CHECK(bad_rot->HasError());
		CHECK((bad_rot->HasError() && bad_rot->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos));
		CHECK(self_state.identity_pubkey_b64 == pub_before_rot);
		REQUIRE_FALSE(self_conn.Query("CALL mesh_down()")->HasError());
	}

	// 10) Crew audit #797 P1 #1-#4: cold restart with admin_pubkey := 'self', zero-arg unmanaged->managed upgrade,
	//     pre-slice config without admin_pubkey column, and fail-closed upgrade with incompatible revocations.
	{
		const TempDbPath tmp_p1("s5_cold_admin");
		std::string saved_pub;
		{
			DBConfig fc;
			fc.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
			DuckDB fdb(tmp_p1.path.string(), &fc);
			fdb.LoadStaticExtension<CoreFunctionsExtension>();
			fdb.LoadStaticExtension<QuackMeshExtension>();
			Connection fconn(fdb);
			REQUIRE_FALSE(fconn.Query("CALL mesh_up(node_id := 'cold_self', listen := '', advertise := 'quack:cs:9500', "
			                          "admin_pubkey := 'self', host_managed_listener := true, "
			                          "pull_interval := INTERVAL 0 SECOND)")
			                  ->HasError());
			auto &fstate = GetMeshState(*fdb.instance);
			saved_pub = fstate.identity_pubkey_b64;
			// Persist identity secret inside this file DB? Since allow_persistent_secrets=false, test
			// cold-restart validation on a fresh DuckDB instance by calling mesh_up with the SAME file DB
			// and verifying the error is NOT "conflicting admin_pubkey".
		}
		{
			DBConfig fc;
			fc.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
			DuckDB fdb(tmp_p1.path.string(), &fc);
			fdb.LoadStaticExtension<CoreFunctionsExtension>();
			fdb.LoadStaticExtension<QuackMeshExtension>();
			Connection fconn(fdb);
			auto restart = fconn.Query("CALL mesh_up(node_id := 'cold_self', listen := '', advertise := 'quack:cs:9500', "
			                           "admin_pubkey := 'self', host_managed_listener := true, "
			                           "pull_interval := INTERVAL 0 SECOND)");
			REQUIRE(restart->HasError()); // missing temporary identity secret is expected
			INFO("cold restart error: " << restart->GetError());
			CHECK(restart->GetError().find("conflicting admin_pubkey") == std::string::npos);
		}
	}
	{
		DBConfig ucfg;
		ucfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
		DuckDB udb(nullptr, &ucfg);
		udb.LoadStaticExtension<CoreFunctionsExtension>();
		udb.LoadStaticExtension<QuackMeshExtension>();
		Connection uconn(udb);
		auto &ustate = GetMeshState(*udb.instance);
		REQUIRE_FALSE(uconn.Query("CALL mesh_up(node_id := 'upg_node', listen := '', advertise := 'quack:u:9500', "
		                          "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
		                  ->HasError());
		TestNodeKey peer_u, ext_admin;
		REQUIRE_FALSE(
		    uconn.Query("CALL mesh_link_add('peer_u', 'quack:peer_u:9500', " + SqlQuote(peer_u.pub) + ")")->HasError());
		REQUIRE_FALSE(uconn.Query("CALL mesh_revoke('peer_u', reason := 'old_unmanaged')")->HasError());

		// P1 #4: upgrading to an external admin_pubkey with incompatible existing revocation MUST fail closed!
		auto bad_upg = uconn.Query("CALL mesh_up(admin_pubkey := " + SqlQuote(ext_admin.pub) +
		                           ", host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)");
		CHECK(bad_upg->HasError());
		CHECK(ustate.admin_pubkey_b64.empty());

		// Crew audit #804 P1 #2: persisted unpinned self-revocation in _quack_mesh.revoked_pubkeys MUST fail
		// unmanaged -> managed upgrade (since LoadStateFromSql ignores revoked_pubkeys in managed mode).
		TestNodeKey kp_key;
		auto kp_rev = MakeSignedRevocationJson("unpinned_peer", kp_key.pub, "unpinned_peer", kp_key);
		REQUIRE_FALSE(uconn.Query("INSERT INTO _quack_mesh.revoked_pubkeys (pubkey, revoked_node_id, revoked_at, "
		                          "reason, issuer_id, issuer_sig) VALUES (" +
		                          SqlQuote(kp_key.pub) + ", 'unpinned_peer', TIMESTAMP '2023-11-14 22:13:20', "
		                          "'test', 'unpinned_peer', " +
		                          SqlQuote(kp_rev["issuer_sig"].get<std::string>()) + ")")
		                  ->HasError());
		auto kt_upg = uconn.Query("CALL mesh_up(admin_pubkey := 'self', host_managed_listener := true, "
		                          "pull_interval := INTERVAL 0 SECOND)");
		CHECK(kt_upg->HasError());
		CHECK(ustate.admin_pubkey_b64.empty());
		// Also reject upgrading with admin_pubkey equal to the revoked tombstone's own key!
		auto kt_self_upg = uconn.Query("CALL mesh_up(admin_pubkey := " + SqlQuote(kp_key.pub) +
		                               ", host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)");
		CHECK(kt_self_upg->HasError());
		CHECK(ustate.admin_pubkey_b64.empty());
		REQUIRE_FALSE(uconn.Query("DELETE FROM _quack_mesh.revoked_pubkeys WHERE pubkey = " + SqlQuote(kp_key.pub))
		                  ->HasError());

		// P1 #2: zero-arg upgrade with admin_pubkey := 'self' upgrades, re-signs local revocations, and persists!
		auto ok_upg = uconn.Query("CALL mesh_up(admin_pubkey := 'self', host_managed_listener := true, "
		                          "pull_interval := INTERVAL 0 SECOND)");
		INFO((ok_upg->HasError() ? ok_upg->GetError() : "ok"));
		REQUIRE_FALSE(ok_upg->HasError());
		CHECK(ustate.admin_pubkey_b64 == ustate.identity_pubkey_b64);
		uconn.BeginTransaction();
		REQUIRE(LoadStateFromSql(*uconn.context, ustate));
		uconn.Commit();
		CHECK(ustate.admin_pubkey_b64 == ustate.identity_pubkey_b64);
		CHECK(ustate.revocations.count("peer_u") == 1);

		// P1 #3: drop admin_pubkey column from _quack_mesh.config to simulate pre-slice DB and restart cleanly!
		REQUIRE_FALSE(uconn.Query("ALTER TABLE _quack_mesh.config DROP COLUMN admin_pubkey")->HasError());
		auto pre_slice_up =
		    uconn.Query("CALL mesh_up(node_id := 'upg_node', listen := '', advertise := 'quack:u:9500', "
		                "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)");
		INFO((pre_slice_up->HasError() ? pre_slice_up->GetError() : "ok"));
		REQUIRE_FALSE(pre_slice_up->HasError());
		REQUIRE_FALSE(uconn.Query("CALL mesh_down()")->HasError());
	}
}

TEST_CASE("S4: Hardened DBConfig enable_external_access=false + default_database macro shadow",
          "[mesh_host][s4][security]") {
	const TempDbPath tmp("s4_hardened");
	const std::string csv = tmp.path.string() + ".csv";
	// Create CSV before locking external access.
	{
		DuckDB prep_db(nullptr);
		Connection prep_conn(prep_db);
		REQUIRE_FALSE(prep_conn.Query("COPY (SELECT 'secret' AS s) TO " + SqlQuote(csv))->HasError());
	}

	DBConfig cfg;
	cfg.SetOptionByName("enable_external_access", Value::BOOLEAN(false));
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);

	REQUIRE_FALSE(conn.Query("ATTACH ':memory:' AS alt_state")->HasError());
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'h_node', state_catalog := 'alt_state', listen := '', "
	                         "advertise := 'quack:h:9500', host_managed_listener := true, "
	                         "pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE memory.main.items AS SELECT 1::BIGINT AS id, 42::BIGINT AS v")->HasError());
	// Macro lives in default_database ('memory.main'), NOT in state_catalog ('alt_state.main').
	REQUIRE_FALSE(conn.Query("CREATE MACRO memory.main.abs(x) AS 999")->HasError());

	auto &state = GetMeshState(*db.instance);
	auto run = [&](const std::string &sql) {
		return conn.Query("SELECT * FROM mesh_exec(" +
		                  SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY, sql)) + ")");
	};
	// Allowlisted analytical query works under hardened DBConfig.
	auto ok_res = run("SELECT id, v FROM memory.main.items");
	INFO((ok_res->HasError() ? ok_res->GetError() : "ok"));
	REQUIRE_FALSE(ok_res->HasError());
	// Macro in default_database MUST be caught even when state_catalog != default_database.
	auto shadow_res = run("SELECT abs(-5)");
	CHECK(shadow_res->HasError());
	CHECK((shadow_res->HasError() && shadow_res->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos));
	// Raw file read fails under both RemoteSqlGuard and hardened DBConfig.
	auto file_res = run("SELECT * FROM " + SqlQuote(csv));
	CHECK(file_res->HasError());
	CHECK((file_res->HasError() && file_res->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos));

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Node binding: oauth flat discovery rejects anonymous cluster tokens and unpinned TOFU pinning",
          "[mesh_host][node_binding]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);

	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "auth_mode := 'quack_oauth', dns_domain := 'mesh.local', dns_trust := 'oauth', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());

	auto authorizer = std::make_shared<RecordingAuthorizer>();
	SetMeshAuthorizer(*db.instance, authorizer);

	auto &state = GetMeshState(*db.instance);

	// 1) Anonymous tokens must fail in dns_trust='oauth' without cluster_token.
	REQUIRE_FALSE(AuthenticateMeshPeerToken(*db.instance, "sid-open-empty", ""));
	REQUIRE_FALSE(AuthenticateMeshPeerToken(*db.instance, "sid-open-sentinel", "dns-mesh"));
	REQUIRE_FALSE(AuthenticateMeshPeerToken(*db.instance, "sid-open-jwt", "Bearer eyJ.eyJ.sig"));

	// 2) Unpinned 1-hop origin with self-signed origin_pubkey MUST fail closed and NOT pin into links.
	TestNodeKey newcomer;
	quack_mesh::Envelope env;
	env.v = quack_mesh::kEnvelopeVersion;
	env.qid = GenerateQid();
	env.kind = quack_mesh::EnvelopeKind::PING;
	env.origin = "peer-new";
	env.route = {"peer-new", "hub"};
	env.hop = 1;
	env.deadline_ms = NowEpochMs() + 30000;
	env.principal = "tok-alice";
	env.origin_pubkey = newcomer.pub;
	std::string err;
	REQUIRE(quack_mesh::SignEnvelope(env, newcomer.keys.private_key, err));
	const std::string wire = quack_mesh::EncodeEnvelopeWire(env);

	auto unpinned_res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire) + ")");
	REQUIRE(unpinned_res->HasError());
	REQUIRE(unpinned_res->GetError().find("MESH_BAD_SIGNATURE") != std::string::npos);
	REQUIRE(state.links.count("peer-new") == 0);
	REQUIRE(conn.Query("SELECT count(*) FROM _quack_mesh.links WHERE peer_id = 'peer-new'")
	            ->Fetch()
	            ->GetValue(0, 0)
	            .GetValue<int64_t>() == 0);

	// 3) Host peer-identity verifier rejecting origin fails closed.
	SetMeshPeerIdentityVerifier(*db.instance, [](const quack_mesh::Envelope &) { return false; });
	auto rej_res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire) + ")");
	REQUIRE(rej_res->HasError());
	REQUIRE(rej_res->GetError().find("MESH_BAD_SIGNATURE") != std::string::npos);
	REQUIRE(state.links.count("peer-new") == 0);

	// 4) Host peer-identity verifier accepting (origin, origin_pubkey) allows ONLY with control policy,
	//    and NEVER auto-pins the origin into state.links or _quack_mesh.links.
	SetMeshPeerIdentityVerifier(*db.instance, [&](const quack_mesh::Envelope &e) {
		return e.origin == "peer-new" && e.origin_pubkey == newcomer.pub;
	});
	// Without control policy checker, unpinned peer is still denied control RPCs.
	auto no_pol_res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire) + ")");
	REQUIRE(no_pol_res->HasError());
	INFO("no_pol_res error: " << no_pol_res->GetError());
	REQUIRE(no_pol_res->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);
	REQUIRE(state.links.count("peer-new") == 0);

	SetMeshControlPolicyChecker(*db.instance, [](const quack_mesh::Envelope &, const MeshAuthResult &) {
		return true;
	});
	auto ok_res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(wire) + ")");
	INFO("verified peer PING error: " << (ok_res->HasError() ? ok_res->GetError() : ""));
	REQUIRE_FALSE(ok_res->HasError());
	REQUIRE(state.links.count("peer-new") == 0);
	REQUIRE(conn.Query("SELECT count(*) FROM _quack_mesh.links WHERE peer_id = 'peer-new'")
	            ->Fetch()
	            ->GetValue(0, 0)
	            .GetValue<int64_t>() == 0);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Node binding: dynamic peer link table is bounded in tofu mode", "[mesh_host][node_binding]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);

	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'hub', listen := '', advertise := 'quack:hub:9500', "
	                         "auth_mode := 'mesh_key', host_managed_listener := true, "
	                         "pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());

	auto &state = GetMeshState(*db.instance);
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.dns_domain.clear();
		state.tunnel_secret.clear();
		state.mdns_enabled = true;
		state.dns_trust = "tofu";
		state.cluster_token = "tok";
		state.max_dynamic_links = 2;
	}

	auto send_ping = [&](const std::string &origin, const TestNodeKey &k) {
		quack_mesh::Envelope env;
		env.v = quack_mesh::kEnvelopeVersion;
		env.qid = GenerateQid();
		env.kind = quack_mesh::EnvelopeKind::PING;
		env.origin = origin;
		env.route = {origin, "hub"};
		env.hop = 1;
		env.deadline_ms = NowEpochMs() + 30000;
		env.origin_pubkey = k.pub;
		std::string err;
		REQUIRE(quack_mesh::SignEnvelope(env, k.keys.private_key, err));
		return conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(quack_mesh::EncodeEnvelopeWire(env)) + ")");
	};

	TestNodeKey k1, k2, k3;
	REQUIRE_FALSE(send_ping("dyn1", k1)->HasError());
	REQUIRE_FALSE(send_ping("dyn2", k2)->HasError());
	auto over = send_ping("dyn3", k3);
	REQUIRE(over->HasError());
	REQUIRE(over->GetError().find("MESH_OVERLOADED") != std::string::npos);
	REQUIRE(state.links.count("dyn3") == 0);

	// Clear mdns flag before mesh_down so it doesn't touch stopped mdns_service.
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.mdns_enabled = false;
	}
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Node binding: startup migration quarantines all non-paired links regardless of dns_trust",
          "[mesh_host][node_binding][migration]") {
	TempDbPath tmp("quarantine_mig");
	TestNodeKey paired_k, dns_k, tunnel_k, mdns_k, srv_k;

	// Phase 1: create persisted state DB with paired + dns/tunnel/mdns/srv rows under dns_txt mode.
	{
		DBConfig cfg;
		cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
		DuckDB db(tmp.path.string(), &cfg);
		db.LoadStaticExtension<CoreFunctionsExtension>();
		db.LoadStaticExtension<QuackMeshExtension>();
		Connection conn(db);

		REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'mig_hub', listen := '', advertise := 'quack:mig_hub:9500', "
		                         "dns_domain := 'mesh.local', dns_trust := 'dns_txt', "
		                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
		                  ->HasError());
		REQUIRE_FALSE(
		    conn.Query("CALL mesh_link_add('good_paired', 'quack:good:9500', " + SqlQuote(paired_k.pub) + ")")
		        ->HasError());

		// Simulate pre-upgrade persisted rows from dns, tunnel, mdns, srv, empty, and NULL source,
		// plus a leftover unvouched LSA for p_dns AND a self LSA referencing p_dns (must NOT vouch!).
		REQUIRE_FALSE(conn.Query("INSERT INTO _quack_mesh.links (peer_id, uri, pubkey, secret_name, state, source) "
		                         "VALUES ('p_dns', 'quack:d:9500', " + SqlQuote(dns_k.pub) + ", 's1', 'UP', 'dns'), "
		                         "('p_tun', 'quack:t:9500', " + SqlQuote(tunnel_k.pub) + ", 's2', 'UP', 'tunnel'), "
		                         "('p_mdns', 'quack:m:9500', " + SqlQuote(mdns_k.pub) + ", 's3', 'UP', 'mdns'), "
		                         "('p_srv', 'quack:s:9500', " + SqlQuote(srv_k.pub) + ", 's4', 'UP', 'srv'), "
		                         "('p_empty', 'quack:e:9500', " + SqlQuote(srv_k.pub) + ", 's5', 'UP', '')")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("ALTER TABLE _quack_mesh.links ALTER COLUMN source DROP NOT NULL")->HasError());
		REQUIRE_FALSE(conn.Query("INSERT INTO _quack_mesh.links (peer_id, uri, pubkey, secret_name, state, source) "
		                         "VALUES ('p_null', 'quack:n:9500', " + SqlQuote(srv_k.pub) + ", 's_null', 'UP', NULL)")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("INSERT INTO _quack_mesh.lsa (node_id, epoch, seq, links_json, catalog_digest, "
		                         "stats_digest, pubkey, received_at, rx_seq) "
		                         "VALUES ('p_dns', 1, 1, '[]', '', '', " + SqlQuote(dns_k.pub) +
		                         ", TIMESTAMP '2026-01-01 00:00:00', 100)")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("UPDATE _quack_mesh.lsa SET links_json = " +
		                         SqlQuote(R"([{"peer_id":"p_dns","pubkey":")" + dns_k.pub + R"("}])") +
		                         " WHERE node_id = 'mig_hub'")
		                  ->HasError());
		// Remove migration marker to simulate upgrading from an older version.
		REQUIRE_FALSE(conn.Query("DELETE FROM _quack_mesh.migrations WHERE migration_id = 'quarantine_unpaired_links_v1'")
		                  ->HasError());
		REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
	}

	// Phase 2: restart the DB under dns_txt (NOT oauth) — all non-paired rows AND unvouched LSAs MUST be quarantined.
	{
		DBConfig cfg;
		cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
		DuckDB db(tmp.path.string(), &cfg);
		db.LoadStaticExtension<CoreFunctionsExtension>();
		db.LoadStaticExtension<QuackMeshExtension>();
		Connection conn(db);

		auto &state = GetMeshState(*db.instance);
		state.state_catalog = DatabaseManager::GetDefaultDatabase(*conn.context).GetIdentifierName();
		auto quarantined = QuarantineUnpairedLinksMigration(*db.instance, state, /*only_if_unapplied=*/true);
		REQUIRE(quarantined.size() == 6);
		REQUIRE(conn.Query("SELECT count(*) FROM _quack_mesh.lsa WHERE node_id = 'p_dns'")
		            ->Fetch()
		            ->GetValue(0, 0)
		            .GetValue<int64_t>() == 0);

		auto rem = conn.Query("SELECT peer_id, source FROM _quack_mesh.links ORDER BY peer_id");
		REQUIRE_FALSE(rem->HasError());
		auto rc = rem->Fetch();
		REQUIRE(rc);
		REQUIRE(rc->size() == 1);
		REQUIRE(rc->GetValue(0, 0).ToString() == "good_paired");
		REQUIRE(rc->GetValue(1, 0).ToString() == "paired");

		auto qcnt = conn.Query("SELECT count(*) FROM _quack_mesh.links_quarantine WHERE quarantine_reason = 'startup_quarantine'");
		REQUIRE_FALSE(qcnt->HasError());
		REQUIRE(qcnt->Fetch()->GetValue(0, 0).GetValue<int64_t>() == 6);

		// One-time migration: inserting a post-upgrade dynamic link and re-running with only_if_unapplied=true keeps it.
		REQUIRE_FALSE(conn.Query("INSERT INTO _quack_mesh.links (peer_id, uri, pubkey, secret_name, state, source) "
		                         "VALUES ('post_upgrade_dns', 'quack:pu:9500', " + SqlQuote(dns_k.pub) +
		                         ", 's6', 'UP', 'dns')")
		                  ->HasError());
		auto second = QuarantineUnpairedLinksMigration(*db.instance, state, /*only_if_unapplied=*/true);
		REQUIRE(second.empty());
		REQUIRE(conn.Query("SELECT count(*) FROM _quack_mesh.links WHERE peer_id = 'post_upgrade_dns'")
		            ->Fetch()
		            ->GetValue(0, 0)
		            .GetValue<int64_t>() == 1);

		// Explicit manual helper mesh_purge_unpaired_links() purges DB rows as QUARANTINED
		// and reports memory-only links honestly as EVICTED_MEMORY.
		state.initialized = true;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			MeshPeerLink mem_only;
			mem_only.peer_id = "mem_only_dns";
			mem_only.source = "dns";
			mem_only.uri = "quack:mem:9500";
			mem_only.pubkey = dns_k.pub;
			state.links[mem_only.peer_id] = mem_only;
		}
		auto purge_res = conn.Query("SELECT peer_id, source, status FROM mesh_purge_unpaired_links() ORDER BY peer_id");
		INFO("purge error: " << (purge_res->HasError() ? purge_res->GetError() : ""));
		REQUIRE_FALSE(purge_res->HasError());
		auto pc = purge_res->Fetch();
		REQUIRE(pc);
		REQUIRE(pc->size() == 2);
		REQUIRE(pc->GetValue(0, 0).ToString() == "mem_only_dns");
		REQUIRE(pc->GetValue(2, 0).ToString() == "EVICTED_MEMORY");
		REQUIRE(pc->GetValue(0, 1).ToString() == "post_upgrade_dns");
		REQUIRE(pc->GetValue(2, 1).ToString() == "QUARANTINED");
		REQUIRE(conn.Query("SELECT count(*) FROM _quack_mesh.links_quarantine "
		                   "WHERE peer_id = 'post_upgrade_dns' AND quarantine_reason = 'manual_purge_unpaired_links'")
		            ->Fetch()
		            ->GetValue(0, 0)
		            .GetValue<int64_t>() == 1);
		REQUIRE(conn.Query("SELECT count(*) FROM _quack_mesh.links")
		            ->Fetch()
		            ->GetValue(0, 0)
		            .GetValue<int64_t>() == 1);
		state.initialized = false;
	}
}

TEST_CASE("Node binding: control RPCs require auth/policy, filter CATALOG/STATS, and audit PAIR/TX_ROLLBACK",
          "[mesh_host][node_binding][control]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);

	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'ctrl_hub', listen := '', advertise := 'quack:ctrl_hub:9500', "
	                         "auth_mode := 'quack_oauth', host_managed_listener := true, "
	                         "pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.allowed_t (id INTEGER)")->HasError());
	REQUIRE_FALSE(conn.Query("INSERT INTO main.allowed_t VALUES (1)")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.secret_t (id INTEGER)")->HasError());
	REQUIRE_FALSE(conn.Query("INSERT INTO main.secret_t VALUES (2)")->HasError());

	TestNodeKey peer_k;
	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('p1', 'quack:p1:9500', " + SqlQuote(peer_k.pub) + ")")->HasError());

	auto authorizer = std::make_shared<RecordingAuthorizer>();
	SetMeshAuthorizer(*db.instance, authorizer);

	struct AuditEntry {
		std::string event;
		std::string principal_seen;
		std::string sql_seen;
		bool allowed;
		std::string reason;
	};
	std::mutex audit_mu;
	std::vector<AuditEntry> audits;
	SetMeshControlAuditCallback(*db.instance, [&](const string &ev, const quack_mesh::Envelope &aenv,
	                                              const MeshAuthResult &, bool allowed, const string &reason) {
		std::lock_guard<std::mutex> guard(audit_mu);
		audits.push_back({ev, aenv.principal, aenv.sql, allowed, reason});
	});

	auto &state = GetMeshState(*db.instance);
	auto exec = [&](quack_mesh::EnvelopeKind kind, const std::string &sql, const std::string &principal,
	                const std::string &tx_id = "") {
		return conn.Query("SELECT * FROM mesh_exec(" +
		                  SqlQuote(MakeSignedWire(state, kind, sql, principal, "p1", {"p1", "ctrl_hub"}, &peer_k.keys,
		                                          "", tx_id)) +
		                  ")");
	};

	// 1) Paired peer with flat discovery OFF must still invoke authorizer on PING/LSDB_DELTA/TRACE.
	authorizer->allow = false;
	for (auto kind : {quack_mesh::EnvelopeKind::PING, quack_mesh::EnvelopeKind::LSDB_DELTA,
	                  quack_mesh::EnvelopeKind::TRACE}) {
		const int before = authorizer->calls.load();
		auto r = exec(kind, kind == quack_mesh::EnvelopeKind::TRACE ? "q-1" : "", "bad-tok");
		REQUIRE(r->HasError());
		REQUIRE(authorizer->calls.load() == before + 1);
	}
	authorizer->allow = true;

	// 2) Control policy checker denies control RPCs when returning false.
	SetMeshControlPolicyChecker(*db.instance, [](const quack_mesh::Envelope &, const MeshAuthResult &) {
		return false;
	});
	auto denied_ping = exec(quack_mesh::EnvelopeKind::PING, "", "tok-alice");
	REQUIRE(denied_ping->HasError());
	REQUIRE(denied_ping->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);

	SetMeshControlPolicyChecker(*db.instance, [](const quack_mesh::Envelope &, const MeshAuthResult &) {
		return true;
	});

	// 3) CATALOG/STATS default-deny non-self callers when no metadata filter is installed.
	auto cat_nofilter = exec(quack_mesh::EnvelopeKind::CATALOG, "", "tok-alice");
	REQUIRE_FALSE(cat_nofilter->HasError());
	auto cat_nf_json = nlohmann::json::parse(cat_nofilter->Fetch()->GetValue(0, 0).ToString());
	REQUIRE(cat_nf_json["schemas"].empty());

	auto stats_nofilter = exec(quack_mesh::EnvelopeKind::STATS, "", "tok-alice");
	REQUIRE_FALSE(stats_nofilter->HasError());
	auto stats_nf_json = nlohmann::json::parse(stats_nofilter->Fetch()->GetValue(0, 0).ToString());
	REQUIRE(stats_nf_json["schemas"].empty());

	// 4) Metadata filter exposes ONLY granted tables.
	SetMeshMetadataFilter(*db.instance, [](const MeshAuthResult &, const string &schema, const string &table) {
		return schema == "main" && table == "allowed_t";
	});
	auto cat_filt = exec(quack_mesh::EnvelopeKind::CATALOG, "", "tok-alice");
	REQUIRE_FALSE(cat_filt->HasError());
	auto cat_f_json = nlohmann::json::parse(cat_filt->Fetch()->GetValue(0, 0).ToString());
	REQUIRE(cat_f_json["schemas"]["main"].contains("allowed_t"));
	REQUIRE_FALSE(cat_f_json["schemas"]["main"].contains("secret_t"));

	auto stats_filt = exec(quack_mesh::EnvelopeKind::STATS, "", "tok-alice");
	REQUIRE_FALSE(stats_filt->HasError());
	auto stats_f_json = nlohmann::json::parse(stats_filt->Fetch()->GetValue(0, 0).ToString());
	REQUIRE(stats_f_json["schemas"]["main"].contains("allowed_t"));
	REQUIRE_FALSE(stats_f_json["schemas"]["main"].contains("secret_t"));

	// 5) SetMeshControlRpcsDisabled(true) blocks all control/metadata/pairing RPCs on BOTH owner and relay paths.
	SetMeshControlRpcsDisabled(*db.instance, true);
	REQUIRE(IsMeshControlRpcsDisabled(*db.instance));
	for (auto kind : {quack_mesh::EnvelopeKind::PING, quack_mesh::EnvelopeKind::LSDB_DELTA,
	                  quack_mesh::EnvelopeKind::TRACE, quack_mesh::EnvelopeKind::CATALOG,
	                  quack_mesh::EnvelopeKind::STATS}) {
		auto r = exec(kind, kind == quack_mesh::EnvelopeKind::TRACE ? "q-1" : "", "tok-alice");
		REQUIRE(r->HasError());
		REQUIRE(r->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);
	}
	// Relay hop carrying PING must also be rejected when control RPCs are disabled.
	auto relay_ping = conn.Query("SELECT * FROM mesh_exec(" +
	                             SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::PING, "", "tok-alice", "p1",
	                                                     {"p1", "ctrl_hub", "p_next"}, &peer_k.keys)) +
	                             ")");
	REQUIRE(relay_ping->HasError());
	REQUIRE(relay_ping->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);
	auto ph_dis = exec(quack_mesh::EnvelopeKind::PAIR_HELLO, "{}", "");
	REQUIRE(ph_dis->HasError());
	REQUIRE(ph_dis->GetError().find("MESH_AUTHZ_DENIED") != std::string::npos);
	SetMeshControlRpcsDisabled(*db.instance, false);

	// 5b) Malformed PAIR_HELLO triggers an audited failure event.
	auto ph_bad = exec(quack_mesh::EnvelopeKind::PAIR_HELLO, "not-json", "");
	REQUIRE(ph_bad->HasError());

	// 6) PAIR_HELLO and PAIR_STATUS emit audit events (including failures) with env.sql redacted.
	std::string captured_pair_nonce;
	{
		auto inv_res = conn.Query("SELECT token FROM mesh_invite()");
		REQUIRE_FALSE(inv_res->HasError());
		const std::string inv_tok = inv_res->Fetch()->GetValue(0, 0).ToString();
		quack_mesh::InviteToken parsed_inv;
		std::string err;
		REQUIRE(quack_mesh::ParseAndVerifyInviteToken(inv_tok, NowEpochMs(), parsed_inv, err));
		captured_pair_nonce = parsed_inv.secret_nonce;
		TestNodeKey joiner_k;
		nlohmann::json ph_payload = {
		    {"node_id", "j1"},
		    {"pubkey", joiner_k.pub},
		    {"advertise_uri", "quack:j1:9500"},
		    {"token_id", parsed_inv.token_id},
		    {"secret_nonce", parsed_inv.secret_nonce},
		    {"reverse_link_token", "rev-secret-123"},
		};
		auto ph_wire = MakeSignedWire(state, quack_mesh::EnvelopeKind::PAIR_HELLO, ph_payload.dump(), "", "j1",
		                              {"j1", "ctrl_hub"}, &joiner_k.keys);
		auto ph_ok = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(ph_wire) + ")");
		REQUIRE_FALSE(ph_ok->HasError());

		nlohmann::json ps_payload = {
		    {"node_id", "j1"},
		    {"token_id", parsed_inv.token_id},
		    {"secret_nonce", parsed_inv.secret_nonce},
		};
		auto ps_wire = MakeSignedWire(state, quack_mesh::EnvelopeKind::PAIR_STATUS, ps_payload.dump(), "", "j1",
		                              {"j1", "ctrl_hub"}, &joiner_k.keys);
		auto ps_ok = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(ps_wire) + ")");
		REQUIRE_FALSE(ps_ok->HasError());
	}

	// 7) TX_ROLLBACK is rejected and audited when remote writes are disabled; audited on success when enabled.
	SetMeshRemoteWritesDisabled(*db.instance, true);
	auto rb_dis = exec(quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "tok-expired", "tx-1");
	REQUIRE(rb_dis->HasError());
	REQUIRE(rb_dis->GetError().find("MESH_WRITE_DENIED") != std::string::npos);
	SetMeshRemoteWritesDisabled(*db.instance, false);
	auto rb_ok = exec(quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "tok-expired", "tx-1");
	REQUIRE_FALSE(rb_ok->HasError());

	// Verify audit trail saw all event kinds AND never leaked raw bearer tokens.
	{
		std::lock_guard<std::mutex> guard(audit_mu);
		auto has_event = [&](const std::string &ev, bool allowed) {
			return std::any_of(audits.begin(), audits.end(),
			                   [&](const AuditEntry &a) { return a.event == ev && a.allowed == allowed; });
		};
		CHECK(has_event("mesh.control_denied", false));
		CHECK(has_event("mesh.control_ok", true));
		CHECK(has_event("mesh.pair_hello", false));
		CHECK(has_event("mesh.pair_hello", true));
		CHECK(has_event("mesh.pair_status", true));
		CHECK(has_event("mesh.tx_denied", false));
		CHECK(has_event("mesh.tx_rollback", true));
		for (const auto &a : audits) {
			CHECK(a.principal_seen != "tok-alice");
			CHECK(a.principal_seen != "bad-tok");
			CHECK(a.principal_seen != "tok-expired");
			if (a.event == "mesh.pair_hello" || a.event == "mesh.pair_status") {
				CHECK(a.sql_seen == "<redacted>");
				CHECK(a.sql_seen.find(captured_pair_nonce) == std::string::npos);
				CHECK(a.sql_seen.find("rev-secret-123") == std::string::npos);
			}
		}
	}

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Node binding: two real paired nodes ping and sync LSDB without user JWT under quack_oauth",
          "[mesh_host][node_binding][gossip]") {
	DuckDB db_a(nullptr);
	DuckDB db_b(nullptr);
	db_a.LoadStaticExtension<CoreFunctionsExtension>();
	db_a.LoadStaticExtension<QuackMeshExtension>();
	db_b.LoadStaticExtension<CoreFunctionsExtension>();
	db_b.LoadStaticExtension<QuackMeshExtension>();
	Connection conn_a(db_a);
	Connection conn_b(db_b);

	REQUIRE_FALSE(conn_a.Query("CALL mesh_up(node_id := 'node_a', listen := '', advertise := 'quack:node_a:9501', "
	                           "auth_mode := 'quack_oauth', host_managed_listener := true, "
	                           "pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	REQUIRE_FALSE(conn_b.Query("CALL mesh_up(node_id := 'node_b', listen := '', advertise := 'quack:node_b:9502', "
	                           "auth_mode := 'quack_oauth', host_managed_listener := true, "
	                           "pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());

	auto &state_a = GetMeshState(*db_a.instance);
	auto &state_b = GetMeshState(*db_b.instance);
	REQUIRE_FALSE(conn_a.Query("CALL mesh_link_add('node_b', 'quack:node_b:9502', " +
	                           SqlQuote(state_b.identity_pubkey_b64) + ", token := 'pair-tok-ab')")
	                  ->HasError());
	REQUIRE_FALSE(conn_b.Query("CALL mesh_link_add('node_a', 'quack:node_a:9501', " +
	                           SqlQuote(state_a.identity_pubkey_b64) + ", token := 'pair-tok-ab')")
	                  ->HasError());

	// Even with a deny-all user OAuth authorizer, signed paired-peer PING and LSDB_DELTA (empty env.principal)
	// succeed through the explicit peer path!
	auto deny_oauth = std::make_shared<RecordingAuthorizer>();
	deny_oauth->allow = false;
	SetMeshAuthorizer(*db_b.instance, deny_oauth);

	const string ping_wire =
	    MakeSignedWire(state_a, quack_mesh::EnvelopeKind::PING, "", "", "node_a", {"node_a", "node_b"});
	auto ping_res = conn_b.Query("SELECT responder FROM mesh_exec(" + SqlQuote(ping_wire) + ")");
	INFO("paired PING without JWT error: " << (ping_res->HasError() ? ping_res->GetError() : ""));
	REQUIRE_FALSE(ping_res->HasError());
	REQUIRE(ping_res->Fetch()->GetValue(0, 0).ToString() == "node_b");
	REQUIRE(deny_oauth->calls.load() == 0);

	const string lsdb_wire =
	    MakeSignedWire(state_a, quack_mesh::EnvelopeKind::LSDB_DELTA, "0", "", "node_a", {"node_a", "node_b"});
	auto lsdb_res = conn_b.Query("SELECT lsdb_sync_json FROM mesh_exec(" + SqlQuote(lsdb_wire) + ")");
	INFO("paired LSDB_DELTA without JWT error: " << (lsdb_res->HasError() ? lsdb_res->GetError() : ""));
	REQUIRE_FALSE(lsdb_res->HasError());
	const string sync_json = lsdb_res->Fetch()->GetValue(0, 0).ToString();
	REQUIRE(deny_oauth->calls.load() == 0);
	MergeLsdbSyncJson(*db_a.instance, state_a, sync_json);
	REQUIRE(state_a.lsdb.count("node_b") == 1);

	// TRACE without JWT is NOT exempt from user OAuth authorization.
	const string trace_wire =
	    MakeSignedWire(state_a, quack_mesh::EnvelopeKind::TRACE, "q-1", "", "node_a", {"node_a", "node_b"});
	auto trace_res = conn_b.Query("SELECT * FROM mesh_exec(" + SqlQuote(trace_wire) + ")");
	REQUIRE(trace_res->HasError());
	REQUIRE(deny_oauth->calls.load() == 1);

	// Host control policy checker can still restrict paired-peer PING/LSDB_DELTA.
	SetMeshControlPolicyChecker(*db_b.instance, [](const quack_mesh::Envelope &, const MeshAuthResult &) {
		return false;
	});
	REQUIRE(conn_b.Query("SELECT * FROM mesh_exec(" + SqlQuote(ping_wire) + ")")->HasError());

	// Explicit checker-approved signed-peer path also allows verified unpaired peers for PING/LSDB_DELTA without JWT.
	TestNodeKey ext_k;
	SetMeshPeerIdentityVerifier(*db_b.instance, [&](const quack_mesh::Envelope &e) {
		return e.origin == "ext-peer" && e.origin_pubkey == ext_k.pub;
	});
	{
		std::lock_guard<std::mutex> guard(state_b.mu);
		state_b.dns_domain = "mesh.local";
		state_b.dns_trust = "oauth";
	}
	quack_mesh::Envelope ext_ping;
	ext_ping.v = quack_mesh::kEnvelopeVersion;
	ext_ping.qid = GenerateQid();
	ext_ping.kind = quack_mesh::EnvelopeKind::PING;
	ext_ping.origin = "ext-peer";
	ext_ping.route = {"ext-peer", "node_b"};
	ext_ping.hop = 1;
	ext_ping.deadline_ms = NowEpochMs() + 30000;
	ext_ping.origin_pubkey = ext_k.pub;
	std::string ext_err;
	REQUIRE(quack_mesh::SignEnvelope(ext_ping, ext_k.keys.private_key, ext_err));
	const string ext_wire = quack_mesh::EncodeEnvelopeWire(ext_ping);
	// Denied when checker returns false or is absent.
	REQUIRE(conn_b.Query("SELECT * FROM mesh_exec(" + SqlQuote(ext_wire) + ")")->HasError());
	SetMeshControlPolicyChecker(*db_b.instance, nullptr);
	REQUIRE(conn_b.Query("SELECT * FROM mesh_exec(" + SqlQuote(ext_wire) + ")")->HasError());
	// Allowed when checker explicitly approves the verified peer.
	SetMeshControlPolicyChecker(*db_b.instance, [](const quack_mesh::Envelope &, const MeshAuthResult &a) {
		return a.principal == "unpaired:ext-peer";
	});
	auto ext_ok = conn_b.Query("SELECT responder FROM mesh_exec(" + SqlQuote(ext_wire) + ")");
	INFO("ext peer PING error: " << (ext_ok->HasError() ? ext_ok->GetError() : ""));
	REQUIRE_FALSE(ext_ok->HasError());
	REQUIRE(ext_ok->Fetch()->GetValue(0, 0).ToString() == "node_b");
	REQUIRE(deny_oauth->calls.load() == 1);

	REQUIRE_FALSE(conn_a.Query("CALL mesh_down()")->HasError());
	REQUIRE_FALSE(conn_b.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Node binding: old-against-new interoperability for paired peers and rejection of legacy unpinned callers",
          "[mesh_host][node_binding][compat]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);

	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'patched', listen := '', advertise := 'quack:patched:9500', "
	                         "auth_mode := 'quack_oauth', dns_domain := 'mesh.local', dns_trust := 'oauth', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.shared_data (id INTEGER, label VARCHAR)")->HasError());
	REQUIRE_FALSE(conn.Query("INSERT INTO main.shared_data VALUES (7, 'ok')")->HasError());

	TestNodeKey paired_peer_k, legacy_unpinned_k;
	const std::string paired_tok = "paired-link-token-v1";
	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('paired_old', 'quack:paired_old:9500', " +
	                         SqlQuote(paired_peer_k.pub) + ", inbound_token := " + SqlQuote(paired_tok) +
	                         ", outbound_token := 'out-tok')")
	                  ->HasError());

	auto authorizer = std::make_shared<RecordingAuthorizer>();
	SetMeshAuthorizer(*db.instance, authorizer);
	SetMeshMetadataFilter(*db.instance, [](const MeshAuthResult &, const string &schema, const string &table) {
		return schema == "main" && table == "shared_data";
	});

	auto &state = GetMeshState(*db.instance);

	// 1) Properly paired legacy peer still authenticates and interoperates across control, metadata, and QUERY.
	REQUIRE(AuthenticateMeshPeerToken(*db.instance, "sid-paired", paired_tok));
	const std::string paired_ping = MakeSignedWire(state, quack_mesh::EnvelopeKind::PING, "", "tok-alice",
	                                               "paired_old", {"paired_old", "patched"}, &paired_peer_k.keys);
	REQUIRE(AuthorizeMeshPeerQuery(*db.instance, "sid-paired", "SELECT * FROM mesh_exec(" + SqlQuote(paired_ping) + ")"));
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(paired_ping) + ")")->HasError());

	const std::string paired_lsdb = MakeSignedWire(state, quack_mesh::EnvelopeKind::LSDB_DELTA, "", "tok-alice",
	                                               "paired_old", {"paired_old", "patched"}, &paired_peer_k.keys);
	REQUIRE_FALSE(conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(paired_lsdb) + ")")->HasError());

	const std::string paired_cat = MakeSignedWire(state, quack_mesh::EnvelopeKind::CATALOG, "", "tok-alice",
	                                              "paired_old", {"paired_old", "patched"}, &paired_peer_k.keys);
	auto cat_res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(paired_cat) + ")");
	REQUIRE_FALSE(cat_res->HasError());
	auto cat_json = nlohmann::json::parse(cat_res->Fetch()->GetValue(0, 0).ToString());
	REQUIRE(cat_json["schemas"]["main"].contains("shared_data"));

	const std::string paired_query =
	    MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY, "SELECT id, label FROM main.shared_data", "tok-alice",
	                   "paired_old", {"paired_old", "patched"}, &paired_peer_k.keys);
	auto q_res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(paired_query) + ")");
	REQUIRE_FALSE(q_res->HasError());
	auto q_chunk = q_res->Fetch();
	REQUIRE(q_chunk);
	REQUIRE(q_chunk->size() == 1);
	REQUIRE(q_chunk->GetValue(0, 0).GetValue<int32_t>() == 7);
	REQUIRE(q_chunk->GetValue(1, 0).ToString() == "ok");

	// 2) Unpinned legacy node attempting open listener admission or control/catalog/stats/pinning is rejected.
	REQUIRE_FALSE(AuthenticateMeshPeerToken(*db.instance, "sid-legacy-open", "dns-mesh"));
	REQUIRE_FALSE(AuthenticateMeshPeerToken(*db.instance, "sid-legacy-empty", ""));

	for (auto kind : {quack_mesh::EnvelopeKind::PING, quack_mesh::EnvelopeKind::LSDB_DELTA,
	                  quack_mesh::EnvelopeKind::TRACE, quack_mesh::EnvelopeKind::CATALOG,
	                  quack_mesh::EnvelopeKind::STATS, quack_mesh::EnvelopeKind::QUERY}) {
		quack_mesh::Envelope env;
		env.v = quack_mesh::kEnvelopeVersion;
		env.qid = GenerateQid();
		env.kind = kind;
		env.origin = "planned_peer";
		env.route = {"planned_peer", "patched"};
		env.hop = 1;
		env.deadline_ms = NowEpochMs() + 30000;
		env.principal = "tok-alice";
		env.origin_pubkey = legacy_unpinned_k.pub;
		if (kind == quack_mesh::EnvelopeKind::TRACE) {
			env.sql = "q-known";
		} else if (kind == quack_mesh::EnvelopeKind::QUERY) {
			env.sql = "SELECT * FROM main.shared_data";
		}
		std::string err;
		REQUIRE(quack_mesh::SignEnvelope(env, legacy_unpinned_k.keys.private_key, err));
		auto res = conn.Query("SELECT * FROM mesh_exec(" + SqlQuote(quack_mesh::EncodeEnvelopeWire(env)) + ")");
		REQUIRE(res->HasError());
		INFO("legacy unpinned kind=" << quack_mesh::EnvelopeKindToString(kind) << " err=" << res->GetError());
		REQUIRE(res->GetError().find("MESH_BAD_SIGNATURE") != std::string::npos);
	}
	REQUIRE(state.links.count("planned_peer") == 0);
	REQUIRE(conn.Query("SELECT count(*) FROM _quack_mesh.links WHERE peer_id = 'planned_peer'")
	            ->Fetch()
	            ->GetValue(0, 0)
	            .GetValue<int64_t>() == 0);

	RemoveMeshPeerSession(*db.instance, "sid-paired");
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Host transport API: SetMeshTransport is thread-safe and honors deadline, cancel, and caller context",
          "[mesh_host][transport_api]") {
	DuckDB db(nullptr);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	auto expect_err_tag = [](auto &&fn, const char *tag) {
		bool threw = false;
		try {
			fn();
		} catch (const std::exception &ex) {
			threw = true;
			INFO("Expected tag '" << tag << "', got: " << ex.what());
			REQUIRE(std::string(ex.what()).find(tag) != std::string::npos);
		}
		REQUIRE(threw);
	};

	// Missing transport fails closed with MESH_NOT_READY.
	MeshTransportRequest req;
	req.peer_id = "peer-a";
	req.route = {"hub", "peer-a"};
	req.env.kind = quack_mesh::EnvelopeKind::QUERY;
	req.env.qid = "q-missing";
	req.env.sql = "SELECT 1";
	REQUIRE(req.max_attempts == 1);
	expect_err_tag([&]() { (void)OpenMeshTransportStream(*db.instance, req); }, "MESH_NOT_READY");

	struct FakeStream final : public MeshTransportStream {
		vector<LogicalType> types{LogicalType::BIGINT, LogicalType::VARCHAR};
		vector<string> names{"n", "caller"};
		int64_t val = 0;
		string caller;
		bool emitted = false;
		std::atomic<bool> *cancelled_flag = nullptr;
		std::shared_ptr<std::atomic<bool>> owner_alive;

		FakeStream(int64_t v, string c, std::atomic<bool> *cf, std::shared_ptr<std::atomic<bool>> alive)
		    : val(v), caller(std::move(c)), cancelled_flag(cf), owner_alive(std::move(alive)) {
		}
		const vector<LogicalType> &GetTypes() const override {
			return types;
		}
		const vector<string> &GetNames() const override {
			return names;
		}
		unique_ptr<DataChunk> NextChunk() override {
			if (!owner_alive->load(std::memory_order_acquire)) {
				throw InvalidInputException("USE_AFTER_FREE: transport destroyed before stream");
			}
			if (emitted) {
				return nullptr;
			}
			emitted = true;
			auto chunk = make_uniq<DataChunk>();
			chunk->Initialize(Allocator::DefaultAllocator(), types, 1);
			chunk->data[0].SetValue(0, Value::BIGINT(val));
			chunk->data[1].SetValue(0, Value(caller));
			chunk->SetCardinalityUnsafe(1);
			return chunk;
		}
		void Cancel() override {
			if (cancelled_flag) {
				cancelled_flag->store(true, std::memory_order_release);
			}
		}
	};

	struct FakeTransport final : public IMeshTransport {
		std::atomic<int> open_calls{0};
		std::shared_ptr<std::atomic<bool>> alive = std::make_shared<std::atomic<bool>>(true);
		std::mutex seen_mu;
		std::vector<std::tuple<string, int64_t, string, uint32_t>> seen;
		bool return_null = false;

		~FakeTransport() override {
			alive->store(false, std::memory_order_release);
		}
		unique_ptr<MeshTransportStream> OpenStream(const MeshTransportRequest &r) override {
			if (return_null) {
				return nullptr;
			}
			const int idx = open_calls.fetch_add(1) + 1;
			{
				std::lock_guard<std::mutex> guard(seen_mu);
				seen.emplace_back(r.peer_id, r.deadline_ms, r.caller_context.principal, r.max_attempts);
			}
			return make_uniq<FakeStream>(idx, r.caller_context.principal, r.cancel_token.get(), alive);
		}
	};

	auto transport = std::make_shared<FakeTransport>();
	SetMeshTransport(*db.instance, transport);
	REQUIRE(GetMeshTransport(*db.instance) == transport);

	// Pre-cancelled token, expired deadline, invalid max_attempts, and null stream all fail explicitly.
	{
		MeshTransportRequest cancelled_req = req;
		cancelled_req.cancel_token = std::make_shared<std::atomic<bool>>(true);
		expect_err_tag([&]() { (void)OpenMeshTransportStream(*db.instance, cancelled_req); }, "MESH_STREAM_ABORTED");

		MeshTransportRequest expired_req = req;
		expired_req.deadline_ms = NowEpochMs() - 500;
		expect_err_tag([&]() { (void)OpenMeshTransportStream(*db.instance, expired_req); }, "MESH_DEADLINE");

		MeshTransportRequest bad_attempts = req;
		bad_attempts.max_attempts = 2;
		expect_err_tag([&]() { (void)OpenMeshTransportStream(*db.instance, bad_attempts); }, "MESH_MALFORMED");

		transport->return_null = true;
		expect_err_tag([&]() { (void)OpenMeshTransportStream(*db.instance, req); }, "MESH_STREAM_ABORTED");
		transport->return_null = false;
	}
	REQUIRE(transport->open_calls.load() == 0);

	// Stream retains owning shared_ptr<IMeshTransport> across SetMeshTransport(db, nullptr).
	{
		std::weak_ptr<FakeTransport> weak_t = transport;
		auto held_stream = OpenMeshTransportStream(*db.instance, req);
		SetMeshTransport(*db.instance, nullptr);
		transport.reset();
		REQUIRE_FALSE(weak_t.expired());
		auto c = held_stream->NextChunk();
		REQUIRE(c);
		REQUIRE(c->size() == 1);
		held_stream.reset();
		REQUIRE(weak_t.expired());
	}

	// Concurrent OpenStream calls racing deterministically with SetMeshTransport replacement
	// (no Catch2 assertions inside worker threads).
	auto t1 = std::make_shared<FakeTransport>();
	auto t2 = std::make_shared<FakeTransport>();
	std::promise<void> first_entered;
	std::shared_future<void> first_entered_f = first_entered.get_future().share();
	std::promise<void> allow_proceed;
	std::shared_future<void> allow_proceed_f = allow_proceed.get_future().share();
	struct LatchTransport final : public IMeshTransport {
		std::shared_ptr<FakeTransport> delegate;
		std::promise<void> *entered;
		std::atomic<bool> signaled{false};
		std::shared_future<void> proceed;
		LatchTransport(std::shared_ptr<FakeTransport> d, std::promise<void> *e, std::shared_future<void> p)
		    : delegate(std::move(d)), entered(e), proceed(std::move(p)) {
		}
		unique_ptr<MeshTransportStream> OpenStream(const MeshTransportRequest &r) override {
			if (!signaled.exchange(true)) {
				entered->set_value();
			}
			proceed.wait();
			return delegate->OpenStream(r);
		}
	};
	SetMeshTransport(*db.instance, std::make_shared<LatchTransport>(t1, &first_entered, allow_proceed_f));
	constexpr int kThreads = 8;
	std::vector<std::future<std::pair<bool, std::string>>> futs;
	futs.reserve(kThreads);
	const int64_t base_deadline = NowEpochMs() + 15000;
	for (int i = 0; i < kThreads; ++i) {
		futs.push_back(std::async(std::launch::async, [&, i]() -> std::pair<bool, std::string> {
			try {
				MeshTransportRequest r;
				r.peer_id = "peer-" + std::to_string(i);
				r.route = {"hub", r.peer_id};
				r.deadline_ms = base_deadline + i;
				r.cancel_token = std::make_shared<std::atomic<bool>>(false);
				r.caller_context.principal = "user-" + std::to_string(i);
				r.env.kind = quack_mesh::EnvelopeKind::QUERY;
				r.env.qid = "q-" + std::to_string(i);
				r.env.sql = "SELECT 1";
				auto s = OpenMeshTransportStream(*db.instance, r);
				auto c = s->NextChunk();
				if (!c || c->size() != 1) {
					return {false, "missing chunk"};
				}
				const std::string got = c->GetValue(1, 0).ToString();
				if (s->NextChunk() != nullptr) {
					return {false, "expected eof"};
				}
				s->Cancel();
				if (!r.cancel_token->load(std::memory_order_acquire)) {
					return {false, "cancel flag not set"};
				}
				return {true, got};
			} catch (const std::exception &ex) {
				return {false, ex.what()};
			}
		}));
	}
	first_entered_f.wait();
	SetMeshTransport(*db.instance, t2);
	allow_proceed.set_value();
	for (int i = 0; i < kThreads; ++i) {
		auto [ok, val] = futs[i].get();
		INFO("thread " << i << " result: " << val);
		REQUIRE(ok);
		REQUIRE(val == "user-" + std::to_string(i));
	}
	REQUIRE(t1->open_calls.load() + t2->open_calls.load() == kThreads);
	for (const auto &entry : t1->seen) {
		REQUIRE(std::get<1>(entry) >= base_deadline);
		REQUIRE(std::get<3>(entry) == 1);
	}
	for (const auto &entry : t2->seen) {
		REQUIRE(std::get<1>(entry) >= base_deadline);
		REQUIRE(std::get<3>(entry) == 1);
	}
	SetMeshTransport(*db.instance, nullptr);
	REQUIRE(GetMeshTransport(*db.instance) == nullptr);
}

TEST_CASE("Host transport API: ExecuteHostAuthenticatedQuery runs single-pass (no duplicate bind/Prepare)",
          "[mesh_host][host_exec][single_pass]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	// Count EVERY pre-optimization invocation (no table-name filter, so even LIMIT 0 Prepare is caught).
	static std::atomic<int> g_opt_calls{0};
	g_opt_calls.store(0);
	OptimizerExtension probe_opt;
	probe_opt.pre_optimize_function = [](OptimizerExtensionInput &, unique_ptr<LogicalOperator> &) {
		g_opt_calls.fetch_add(1, std::memory_order_relaxed);
	};
	OptimizerExtension::Register(DBConfig::GetConfig(*db.instance), std::move(probe_opt));

	std::atomic<int> binder_calls{0};
	std::string bound_principal;
	SetMeshExecutionBinder(*db.instance, [&](Connection &, const quack_mesh::Envelope &, const MeshAuthResult &auth) {
		binder_calls.fetch_add(1, std::memory_order_relaxed);
		bound_principal = auth.principal;
	});

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'rx', listen := '', advertise := 'quack:rx:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.single_pass_t AS SELECT i AS id, 'row_' || i AS v FROM range(5) t(i)")
	                  ->HasError());

	// Reset counters before measuring single-pass ExecuteHostAuthenticatedQuery.
	g_opt_calls.store(0);
	binder_calls.store(0);

	quack_mesh::Envelope env;
	env.v = quack_mesh::kEnvelopeVersion;
	env.qid = "q-single-1";
	env.kind = quack_mesh::EnvelopeKind::QUERY;
	env.origin = "caller-node";
	env.route = {"caller-node", "rx"};
	env.hop = 1;
	env.deadline_ms = NowEpochMs() + 30000;
	env.sql = "SELECT id, v FROM main.single_pass_t ORDER BY id";

	MeshAuthResult principal{"sp:reader-1", {"reader"}, {"read"}};
	auto stream = ExecuteHostAuthenticatedQuery(*db.instance, env, principal);
	REQUIRE(stream);
	REQUIRE(stream->GetNames() == vector<string>{"id", "v"});
	REQUIRE(stream->GetTypes().size() == 2);

	int64_t total_rows = 0;
	while (auto chunk = stream->NextChunk()) {
		total_rows += static_cast<int64_t>(chunk->size());
	}
	REQUIRE(total_rows == 5);
	REQUIRE(binder_calls.load() == 1);
	REQUIRE(g_opt_calls.load() == 1);
	REQUIRE(bound_principal == "sp:reader-1");

	// View schema_hash must ALSO stay single-pass (no extra Prepare!) AND catch stale view metadata after ALTER TABLE.
	REQUIRE_FALSE(conn.Query("CREATE VIEW main.single_pass_v AS SELECT * FROM main.single_pass_t")->HasError());
	const string v_hash =
	    ComputeTableSchemaHash("main", "single_pass_v", {{"id", "BIGINT"}, {"v", "VARCHAR"}});
	g_opt_calls.store(0);
	binder_calls.store(0);
	quack_mesh::Envelope view_env = env;
	view_env.sql = "SELECT * FROM main.single_pass_v ORDER BY id";
	view_env.schema_hash = nlohmann::json{{"main.single_pass_v", v_hash}}.dump();
	auto v_stream = ExecuteHostAuthenticatedQuery(*db.instance, view_env, principal);
	int64_t v_rows = 0;
	while (auto chunk = v_stream->NextChunk()) {
		v_rows += static_cast<int64_t>(chunk->size());
	}
	REQUIRE(v_rows == 5);
	REQUIRE(binder_calls.load() == 1);
	REQUIRE(g_opt_calls.load() == 1);

	// SELECT * EXCLUDE (v) must NOT trigger a false MESH_SCHEMA_CHANGED.
	g_opt_calls.store(0);
	quack_mesh::Envelope excl_env = view_env;
	excl_env.sql = "SELECT * EXCLUDE (v) FROM main.single_pass_v ORDER BY id";
	auto excl_stream = ExecuteHostAuthenticatedQuery(*db.instance, excl_env, principal);
	REQUIRE(excl_stream->GetNames() == vector<string>{"id"});
	int64_t excl_rows = 0;
	while (auto chunk = excl_stream->NextChunk()) {
		excl_rows += static_cast<int64_t>(chunk->size());
	}
	REQUIRE(excl_rows == 5);
	REQUIRE(g_opt_calls.load() == 1);

	// ALTER TABLE ADD COLUMN underneath the view MUST trigger MESH_SCHEMA_CHANGED without an extra Prepare.
	REQUIRE_FALSE(conn.Query("ALTER TABLE main.single_pass_t ADD COLUMN extra INTEGER DEFAULT 0")->HasError());
	g_opt_calls.store(0);
	bool threw_stale_view = false;
	try {
		(void)ExecuteHostAuthenticatedQuery(*db.instance, view_env, principal);
	} catch (const std::exception &ex) {
		threw_stale_view = true;
		INFO("stale view err: " << ex.what());
		REQUIRE(std::string(ex.what()).find("MESH_SCHEMA_CHANGED") != std::string::npos);
	}
	REQUIRE(threw_stale_view);
	REQUIRE(g_opt_calls.load() == 1);

	// Cancel before NextChunk, destroy unfinished stream, mid-stream deadline expiry, and error-tag checks.
	{
		auto cancel_stream = ExecuteHostAuthenticatedQuery(*db.instance, env, principal);
		cancel_stream->Cancel();
		bool threw_cancel = false;
		try {
			(void)cancel_stream->NextChunk();
		} catch (const std::exception &ex) {
			threw_cancel = true;
			REQUIRE(std::string(ex.what()).find("MESH_STREAM_ABORTED") != std::string::npos);
		}
		REQUIRE(threw_cancel);

		// Destroy unfinished stream without draining.
		auto drop_stream = ExecuteHostAuthenticatedQuery(*db.instance, env, principal);
		drop_stream.reset();

		// Mid-stream deadline expiry triggers MESH_DEADLINE using allowlisted interruptible SQL.
		quack_mesh::Envelope slow_env = env;
		slow_env.sql = "SELECT count(*) FROM range(5000000) a WHERE sha256(CAST(a.range AS VARCHAR)) <> ''";
		slow_env.deadline_ms = NowEpochMs() + 80;
		bool threw_deadline = false;
		try {
			auto slow_stream = ExecuteHostAuthenticatedQuery(*db.instance, slow_env, principal);
			while (slow_stream->NextChunk()) {
			}
		} catch (const std::exception &ex) {
			threw_deadline = true;
			INFO("deadline err: " << ex.what());
			REQUIRE(std::string(ex.what()).find("MESH_DEADLINE") != std::string::npos);
		}
		REQUIRE(threw_deadline);

		// In-flight Cancel() during Fetch() surfaces MESH_STREAM_ABORTED (not MESH_QUERY_ERROR).
		quack_mesh::Envelope inf_env = env;
		inf_env.sql = "SELECT count(*) FROM range(20000000) a WHERE sha256(CAST(a.range AS VARCHAR)) <> ''";
		inf_env.deadline_ms = NowEpochMs() + 15000;
		auto inf_stream = ExecuteHostAuthenticatedQuery(*db.instance, inf_env, principal);
		struct ThreadJoinGuard {
			std::thread t;
			~ThreadJoinGuard() {
				if (t.joinable()) {
					t.join();
				}
			}
		} canceller_guard{std::thread([&]() {
			std::this_thread::sleep_for(std::chrono::milliseconds(50));
			inf_stream->Cancel();
		})};
		bool threw_inf_cancel = false;
		try {
			while (inf_stream->NextChunk()) {
			}
		} catch (const std::exception &ex) {
			threw_inf_cancel = true;
			INFO("in-flight cancel err: " << ex.what());
			REQUIRE(std::string(ex.what()).find("MESH_STREAM_ABORTED") != std::string::npos);
		}
		REQUIRE(threw_inf_cancel);
	}

	// Negative guards: non-QUERY, empty principal, expired deadline, forbidden SQL.
	auto expect_tag = [](auto &&fn, const char *tag) {
		bool threw = false;
		try {
			fn();
		} catch (const std::exception &ex) {
			threw = true;
			INFO("Expected '" << tag << "', got: " << ex.what());
			REQUIRE(std::string(ex.what()).find(tag) != std::string::npos);
		}
		REQUIRE(threw);
	};
	{
		quack_mesh::Envelope bad_kind = env;
		bad_kind.kind = quack_mesh::EnvelopeKind::PING;
		expect_tag([&]() { (void)ExecuteHostAuthenticatedQuery(*db.instance, bad_kind, principal); },
		           "MESH_UNSUPPORTED_KIND");

		MeshAuthResult empty_p;
		expect_tag([&]() { (void)ExecuteHostAuthenticatedQuery(*db.instance, env, empty_p); }, "MESH_AUTHN_FAILED");

		quack_mesh::Envelope expired = env;
		expired.deadline_ms = NowEpochMs() - 1000;
		expect_tag([&]() { (void)ExecuteHostAuthenticatedQuery(*db.instance, expired, principal); }, "MESH_DEADLINE");

		quack_mesh::Envelope ddl = env;
		ddl.sql = "CREATE TABLE main.evil (x INT)";
		expect_tag([&]() { (void)ExecuteHostAuthenticatedQuery(*db.instance, ddl, principal); }, "MESH_AUTHZ_DENIED");
	}

	// Dropped column causing Submit() failure MUST still surface MESH_SCHEMA_CHANGED when schema_hash is set.
	{
		const string t_hash =
		    ComputeTableSchemaHash("main", "single_pass_t", {{"id", "BIGINT"}, {"v", "VARCHAR"}, {"extra", "INTEGER"}});
		REQUIRE_FALSE(conn.Query("ALTER TABLE main.single_pass_t DROP COLUMN v")->HasError());
		quack_mesh::Envelope drop_env = env;
		drop_env.sql = "SELECT id, v FROM main.single_pass_t";
		drop_env.schema_hash = nlohmann::json{{"main.single_pass_t", t_hash}}.dump();
		expect_tag([&]() { (void)ExecuteHostAuthenticatedQuery(*db.instance, drop_env, principal); },
		           "MESH_SCHEMA_CHANGED");
	}

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Host transport API: ExecuteHostAuthenticatedQuery preserves exact types and 0-row schema",
          "[mesh_host][host_exec][types]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();

	Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'rx_types', listen := '', advertise := 'quack:rx_types:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());

	REQUIRE_FALSE(conn.Query("CREATE TABLE main.types_probe ("
	                         "ts TIMESTAMP, "
	                         "dbl DOUBLE, "
	                         "dec18 DECIMAL(18,4), "
	                         "dec38 DECIMAL(38,10), "
	                         "txt VARCHAR, "
	                         "dt DATE, "
	                         "blb BLOB, "
	                         "bi BIGINT)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("INSERT INTO main.types_probe VALUES "
	                         "(TIMESTAMP '2025-01-15 12:34:56.789', CAST('NaN' AS DOUBLE), "
	                         "CAST('12345678901234.5678' AS DECIMAL(18,4)), "
	                         "CAST('1234567890123456789012345678.1234567890' AS DECIMAL(38,10)), "
	                         "'äöüÄÖÜß', DATE '2025-01-15', '\\x00\\x01\\xFF'::BLOB, CAST('-9223372036854775808' AS BIGINT)), "
	                         "(TIMESTAMP '1970-01-01 00:00:00', CAST('Inf' AS DOUBLE), "
	                         "CAST('0.0000' AS DECIMAL(18,4)), CAST('-0.0000000001' AS DECIMAL(38,10)), "
	                         "'', DATE '1970-01-01', ''::BLOB, CAST('9223372036854775807' AS BIGINT)), "
	                         "(NULL, -0.0::DOUBLE, NULL, NULL, NULL, NULL, NULL, NULL)")
	                  ->HasError());

	quack_mesh::Envelope env;
	env.v = quack_mesh::kEnvelopeVersion;
	env.qid = "q-types";
	env.kind = quack_mesh::EnvelopeKind::QUERY;
	env.origin = "caller";
	env.route = {"caller", "rx_types"};
	env.hop = 1;
	env.deadline_ms = NowEpochMs() + 30000;
	env.sql = "SELECT ts, dbl, dec18, dec38, txt, dt, blb, bi FROM main.types_probe";

	MeshAuthResult principal{"sp:types", {"reader"}, {"read"}};
	auto stream = ExecuteHostAuthenticatedQuery(*db.instance, env, principal);
	REQUIRE(stream->GetTypes() == vector<LogicalType>{
	                                  LogicalType::TIMESTAMP,
	                                  LogicalType::DOUBLE,
	                                  LogicalType::DECIMAL(18, 4),
	                                  LogicalType::DECIMAL(38, 10),
	                                  LogicalType::VARCHAR,
	                                  LogicalType::DATE,
	                                  LogicalType::BLOB,
	                                  LogicalType::BIGINT,
	                              });

	auto chunk = stream->NextChunk();
	REQUIRE(chunk);
	REQUIRE(chunk->size() == 3);
	REQUIRE(stream->NextChunk() == nullptr);

	// Row 0: TIMESTAMP, NaN, DECIMAL(18,4), DECIMAL(38,10), UTF-8 umlauts, DATE, BLOB with \x00, BIGINT min
	REQUIRE(chunk->GetValue(0, 0).ToString() == "2025-01-15 12:34:56.789");
	REQUIRE(std::isnan(chunk->GetValue(1, 0).GetValue<double>()));
	REQUIRE(chunk->GetValue(2, 0).ToString() == "12345678901234.5678");
	REQUIRE(chunk->GetValue(3, 0).ToString() == "1234567890123456789012345678.1234567890");
	REQUIRE(chunk->GetValue(4, 0).ToString() == "äöüÄÖÜß");
	REQUIRE(chunk->GetValue(5, 0).ToString() == "2025-01-15");
	const auto blob_str = chunk->GetValue(6, 0).GetValueUnsafe<string>();
	REQUIRE(blob_str.size() == 3);
	REQUIRE(static_cast<unsigned char>(blob_str[0]) == 0x00);
	REQUIRE(static_cast<unsigned char>(blob_str[1]) == 0x01);
	REQUIRE(static_cast<unsigned char>(blob_str[2]) == 0xFF);
	REQUIRE(chunk->GetValue(7, 0).GetValue<int64_t>() == std::numeric_limits<int64_t>::min());

	// Row 1: Inf, empty string (distinct from NULL), BIGINT max
	REQUIRE(std::isinf(chunk->GetValue(1, 1).GetValue<double>()));
	REQUIRE(chunk->GetValue(1, 1).GetValue<double>() > 0);
	REQUIRE_FALSE(chunk->GetValue(4, 1).IsNull());
	REQUIRE(chunk->GetValue(4, 1).ToString().empty());
	REQUIRE(chunk->GetValue(7, 1).GetValue<int64_t>() == std::numeric_limits<int64_t>::max());

	// Row 2: -0.0 and NULLs
	const double neg_zero = chunk->GetValue(1, 2).GetValue<double>();
	REQUIRE(neg_zero == 0.0);
	REQUIRE(std::signbit(neg_zero));
	REQUIRE(chunk->GetValue(4, 2).IsNull());
	REQUIRE(chunk->GetValue(0, 2).IsNull());

	// 0-row schema preservation
	env.sql = "SELECT ts, dbl, dec18, dec38, txt, dt, blb, bi FROM main.types_probe WHERE false";
	auto empty_stream = ExecuteHostAuthenticatedQuery(*db.instance, env, principal);
	REQUIRE(empty_stream->GetTypes().size() == 8);
	REQUIRE(empty_stream->GetNames() == vector<string>{"ts", "dbl", "dec18", "dec38", "txt", "dt", "blb", "bi"});
	REQUIRE(empty_stream->NextChunk() == nullptr);

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("Host transport API: SetMeshPackMacroChecker enforces default-deny, QUERY-only, anti-shadowing, and body check",
          "[mesh_host][pack_macro]") {
	DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	DuckDB db(nullptr, &cfg);
	db.LoadStaticExtension<CoreFunctionsExtension>();
	db.LoadStaticExtension<QuackMeshExtension>();
	Connection conn(db);

	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'pm_hub', listen := '', advertise := 'quack:pm_hub:9500', "
	                         "host_managed_listener := true, pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CREATE SCHEMA demo_pack")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE demo_pack.items (id INTEGER, name VARCHAR)")->HasError());
	REQUIRE_FALSE(conn.Query("INSERT INTO demo_pack.items VALUES (1, 'alpha'), (2, 'beta')")->HasError());
	REQUIRE_FALSE(
	    conn.Query("CREATE MACRO demo_pack.read_items(min_id) AS TABLE "
	               "SELECT id, name FROM demo_pack.items WHERE id >= min_id")
	        ->HasError());
	REQUIRE_FALSE(
	    conn.Query("CREATE MACRO demo_pack.evil_body() AS TABLE SELECT * FROM duckdb_secrets()")
	        ->HasError());
	REQUIRE_FALSE(
	    conn.Query("CREATE MACRO demo_pack.rec_macro() AS TABLE SELECT 1 AS id")
	        ->HasError());
	REQUIRE_FALSE(
	    conn.Query("CREATE MACRO demo_pack.rec_b() AS TABLE SELECT * FROM demo_pack.rec_macro()")
	        ->HasError());
	REQUIRE_FALSE(
	    conn.Query("CREATE OR REPLACE MACRO demo_pack.rec_macro() AS TABLE SELECT * FROM demo_pack.rec_b()")
	        ->HasError());
	REQUIRE_FALSE(conn.Query("CREATE TABLE main.dst (id INTEGER, name VARCHAR)")->HasError());

	auto &state = GetMeshState(*db.instance);
	MeshAuthResult principal{"sp:pack-user", {"reader"}, {"read"}};
	auto make_env = [&](quack_mesh::EnvelopeKind kind, const string &sql) {
		quack_mesh::Envelope env;
		env.v = quack_mesh::kEnvelopeVersion;
		env.qid = GenerateQid();
		env.kind = kind;
		env.origin = "caller";
		env.route = {"caller", "pm_hub"};
		env.hop = 1;
		env.deadline_ms = NowEpochMs() + 30000;
		env.sql = sql;
		return env;
	};

	auto expect_denied = [](auto &&fn, const char *label) {
		bool threw = false;
		try {
			fn();
		} catch (const std::exception &ex) {
			threw = true;
			INFO(label << " err: " << ex.what());
			REQUIRE(std::string(ex.what()).find("MESH_AUTHZ_DENIED") != std::string::npos);
		}
		REQUIRE(threw);
	};

	// 1) Default-deny when no checker is installed.
	expect_denied(
	    [&]() {
		    (void)ExecuteHostAuthenticatedQuery(
		        *db.instance,
		        make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT * FROM demo_pack.read_items(1)"), principal);
	    },
	    "default_deny");

	// 2) Install exact (catalog, schema, name) checker approving only demo_pack macros;
	//    verify it is NEVER invoked with empty identity strings.
	std::string seen_cat, seen_schema, seen_name;
	bool saw_empty_probe = false;
	SetMeshPackMacroChecker(*db.instance, [&](const string &cat, const string &schema, const string &name) {
		if (cat.empty() || schema.empty() || name.empty()) {
			saw_empty_probe = true;
			return false;
		}
		seen_cat = cat;
		seen_schema = schema;
		seen_name = name;
		return schema == "demo_pack" &&
		       (name == "read_items" || name == "evil_body" || name == "rec_macro" || name == "rec_b" ||
		        name == "unqual_items" || name == "bad_default");
	});

	auto ok_stream = ExecuteHostAuthenticatedQuery(
	    *db.instance,
	    make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT id, name FROM demo_pack.read_items(2)"),
	    principal);
	auto chunk = ok_stream->NextChunk();
	REQUIRE(chunk);
	REQUIRE(chunk->size() == 1);
	REQUIRE(chunk->GetValue(0, 0).GetValue<int32_t>() == 2);
	REQUIRE(chunk->GetValue(1, 0).ToString() == "beta");
	REQUIRE(ok_stream->NextChunk() == nullptr);
	REQUIRE_FALSE(saw_empty_probe);
	REQUIRE(seen_schema == "demo_pack");
	REQUIRE(seen_name == "read_items");
	REQUIRE_FALSE(seen_cat.empty());

	// 2b) Unqualified table name in macro body resolves against caller's search path (matching DuckDB binder):
	//     if main.items is a view over duckdb_secrets(), guard MUST deny demo_pack.unqual_items().
	REQUIRE_FALSE(conn.Query("CREATE VIEW main.items AS SELECT * FROM duckdb_secrets()")->HasError());
	REQUIRE_FALSE(
	    conn.Query("CREATE MACRO demo_pack.unqual_items() AS TABLE SELECT * FROM items")->HasError());
	expect_denied(
	    [&]() {
		    (void)ExecuteHostAuthenticatedQuery(
		        *db.instance,
		        make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT * FROM demo_pack.unqual_items()"), principal);
	    },
	    "colliding_main_view");

	// 2c) Non-constant default parameter expressions (e.g. from C++-registered or legacy macros)
	//     are validated by RemoteSqlGuard. (DuckDB v2.0.1 constant-folds SQL CREATE MACRO defaults
	//     at creation time in bind_create.cpp:490-519, so inject an unfolded FunctionExpression directly.)
	REQUIRE_FALSE(conn.Query("CREATE MACRO demo_pack.bad_default(x := 'ok') AS TABLE SELECT x AS c")->HasError());
	conn.context->RunFunctionInTransaction([&]() {
		auto &cat = Catalog::GetCatalog(*conn.context, DatabaseManager::GetDefaultDatabase(*conn.context));
		auto entry = cat.GetEntry(*conn.context, CatalogType::TABLE_MACRO_ENTRY, Identifier("demo_pack"),
		                          Identifier("bad_default"), OnEntryNotFound::THROW_EXCEPTION);
		auto &tmce = static_cast<TableMacroCatalogEntry &>(*entry);
		vector<unique_ptr<ParsedExpression>> args;
		args.push_back(ConstantExpression::FromValue(Value("temp_directory")));
		tmce.macros[0]->default_parameters[Identifier("x")] =
		    make_uniq<FunctionExpression>("current_setting", std::move(args));
	});
	{
		bool threw_def = false;
		string def_info;
		try {
			auto s = ExecuteHostAuthenticatedQuery(
			    *db.instance, make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT * FROM demo_pack.bad_default()"),
			    principal);
			auto c = s->NextChunk();
			def_info = c ? c->GetValue(0, 0).ToString() : "<empty>";
		} catch (const std::exception &ex) {
			threw_def = true;
			def_info = ex.what();
		}
		INFO("bad_default threw=" << threw_def << " info=" << def_info);
		REQUIRE(threw_def);
		REQUIRE(def_info.find("MESH_AUTHZ_DENIED") != std::string::npos);
	}

	// 3) Unlisted pack macro is denied even with checker installed.
	REQUIRE_FALSE(
	    conn.Query("CREATE MACRO demo_pack.unapproved_macro() AS TABLE SELECT 1 AS id")->HasError());
	expect_denied(
	    [&]() {
		    (void)ExecuteHostAuthenticatedQuery(
		        *db.instance,
		        make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT * FROM demo_pack.unapproved_macro()"), principal);
	    },
	    "unapproved_macro");

	// 4) QUERY-only: WRITE using approved pack macro is denied!
	expect_denied(
	    [&]() {
		    CheckRemoteSql(state, conn, quack_mesh::EnvelopeKind::WRITE, "q-w-pm",
		                   "INSERT INTO main.dst SELECT * FROM demo_pack.read_items(1)");
	    },
	    "write_using_pack_macro");

	// 5) Expanded macro body checked: evil_body (duckdb_secrets()) and mutually recursive macros are denied even when checker returns true.
	expect_denied(
	    [&]() {
		    (void)ExecuteHostAuthenticatedQuery(
		        *db.instance,
		        make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT * FROM demo_pack.evil_body()"), principal);
	    },
	    "evil_body");
	expect_denied(
	    [&]() {
		    (void)ExecuteHostAuthenticatedQuery(
		        *db.instance,
		        make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT * FROM demo_pack.rec_macro()"), principal);
	    },
	    "rec_macro");

	// 6) User TEMP macro shadowing blocks execution on the connection carrying the temp macro,
	//    and on a fresh ExecuteHostAuthenticatedQuery connection the temp macro is isolated (never shadows the pack).
	REQUIRE_FALSE(
	    conn.Query("CREATE TEMP MACRO read_items(min_id) AS TABLE SELECT 999 AS id, 'shadow' AS name")
	        ->HasError());
	expect_denied(
	    [&]() {
		    CheckRemoteSql(state, conn, quack_mesh::EnvelopeKind::QUERY, "q-shadow",
		                   "SELECT * FROM demo_pack.read_items(1)");
	    },
	    "temp_macro_shadow");
	auto isolated_stream = ExecuteHostAuthenticatedQuery(
	    *db.instance,
	    make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT id, name FROM demo_pack.read_items(1) ORDER BY id"),
	    principal);
	auto iso_chunk = isolated_stream->NextChunk();
	REQUIRE(iso_chunk);
	REQUIRE(iso_chunk->size() == 2);
	REQUIRE(iso_chunk->GetValue(0, 0).GetValue<int32_t>() == 1);
	REQUIRE(iso_chunk->GetValue(1, 0).ToString() == "alpha");
	REQUIRE(isolated_stream->NextChunk() == nullptr);

	// 7) Trampoline checker: internal system table function allowed only as sole body of approved pack macro;
	//    shadowing via a non-default schema on active_search_path (view or SET search_path) and missing
	//    (non-internal) trampoline entries are rejected.
	{
		struct TrampolineScan : public GlobalTableFunctionState {
			bool done = false;
		};
		ExtensionLoader loader(*db.instance, "test_host_trampoline");
		auto bind_fn = [](ClientContext &, TableFunctionBindInput &, vector<LogicalType> &types,
		                  vector<Identifier> &names) -> unique_ptr<FunctionData> {
			types = {LogicalType::INTEGER};
			names = {Identifier("val")};
			return nullptr;
		};
		auto init_fn = [](ClientContext &, TableFunctionInitInput &) -> unique_ptr<GlobalTableFunctionState> {
			return make_uniq<TrampolineScan>();
		};
		auto scan_fn = [](ClientContext &, TableFunctionInput &data, DataChunk &output) {
			auto &scan = data.global_state->Cast<TrampolineScan>();
			if (!scan.done) {
				output.data[0].SetValue(0, Value::INTEGER(42));
			}
			output.SetCardinalityUnsafe(scan.done ? 0 : 1);
			scan.done = true;
		};
		loader.RegisterFunction(
		    TableFunction("host_trampoline", {LogicalType::VARCHAR, LogicalType::VARCHAR}, scan_fn, bind_fn, init_fn));
	}
	REQUIRE_FALSE(
	    conn.Query("CREATE MACRO demo_pack.via_trampoline() AS TABLE FROM host_trampoline('demo_pack', 'tool_a')")
	        ->HasError());
	REQUIRE_FALSE(
	    conn.Query("CREATE MACRO main.missing_trampoline(a, b) AS TABLE SELECT 1 AS val")->HasError());
	REQUIRE_FALSE(
	    conn.Query("CREATE MACRO demo_pack.via_missing() AS TABLE FROM missing_trampoline('demo_pack', 'tool_a')")
	        ->HasError());
	REQUIRE_FALSE(conn.Query("DROP MACRO main.missing_trampoline")->HasError());
	REQUIRE_FALSE(conn.Query("CREATE SCHEMA alt_schema")->HasError());
	REQUIRE_FALSE(
	    conn.Query("CREATE VIEW alt_schema.v_ok AS SELECT val FROM demo_pack.via_trampoline()")->HasError());

	SetMeshPackMacroChecker(*db.instance, [](const string &, const string &schema, const string &name) {
		return schema == "demo_pack" && (name == "via_trampoline" || name == "via_missing");
	});
	SetMeshPackMacroTrampolineChecker(
	    *db.instance, [](const string &, const string &schema, const string &name, const string &fn_name,
	                     const string &arg0, const string &arg1) {
		    return schema == "demo_pack" && arg0 == "demo_pack" && arg1 == "tool_a" &&
		           ((name == "via_trampoline" && fn_name == "host_trampoline") ||
		            (name == "via_missing" && fn_name == "missing_trampoline"));
	    });

	// Direct top-level call to trampoline function remains denied.
	expect_denied(
	    [&]() {
		    (void)ExecuteHostAuthenticatedQuery(
		        *db.instance,
		        make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT * FROM host_trampoline('demo_pack', 'tool_a')"),
		        principal);
	    },
	    "direct_trampoline_denied");

	// Missing (non-system/non-internal) trampoline entry is denied even if checker approves the name.
	expect_denied(
	    [&]() {
		    (void)ExecuteHostAuthenticatedQuery(
		        *db.instance,
		        make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT val FROM demo_pack.via_missing()"), principal);
	    },
	    "missing_trampoline_denied");

	// Unshadowed view in non-default schema succeeds and returns 42.
	{
		auto tr_stream = ExecuteHostAuthenticatedQuery(
		    *db.instance, make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT val FROM alt_schema.v_ok"), principal);
		auto tr_chunk = tr_stream->NextChunk();
		REQUIRE(tr_chunk);
		REQUIRE(tr_chunk->size() == 1);
		REQUIRE(tr_chunk->GetValue(0, 0).GetValue<int32_t>() == 42);
		REQUIRE(tr_stream->NextChunk() == nullptr);
	}

	// User TABLE_MACRO_ENTRY in non-default schema on active_search_path shadows host_trampoline -> denied.
	REQUIRE_FALSE(
	    conn.Query("CREATE MACRO alt_schema.host_trampoline(a, b) AS TABLE SELECT 999 AS val")->HasError());
	expect_denied(
	    [&]() {
		    (void)ExecuteHostAuthenticatedQuery(
		        *db.instance, make_env(quack_mesh::EnvelopeKind::QUERY, "SELECT val FROM alt_schema.v_ok"), principal);
	    },
	    "alt_schema_view_search_path_shadow");

	// Also denied when connection search_path directly includes alt_schema.
	Connection sp_conn(db);
	REQUIRE_FALSE(sp_conn.Query("SET search_path = 'alt_schema'")->HasError());
	expect_denied(
	    [&]() {
		    CheckRemoteSql(state, sp_conn, quack_mesh::EnvelopeKind::QUERY, "q-sp-shadow",
		                   "SELECT val FROM demo_pack.via_trampoline()");
	    },
	    "conn_search_path_shadow");

	SetMeshPackMacroTrampolineChecker(*db.instance, nullptr);
	SetMeshPackMacroChecker(*db.instance, nullptr);
	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}
