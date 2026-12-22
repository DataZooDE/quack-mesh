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
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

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
#include <thread>
#include <vector>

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
                           int64_t deadline_ms_override = 0) {
	quack_mesh::Envelope env;
	env.v = quack_mesh::kEnvelopeVersion;
	env.qid = qid_override.empty() ? GenerateQid() : qid_override;
	env.kind = kind;
	env.origin = origin_override.empty() ? state.node_id : origin_override;
	env.route = route_override.empty() ? std::vector<std::string>{state.node_id} : route_override;
	env.hop = route_override.empty() ? 0 : 1;
	env.deadline_ms = deadline_ms_override > 0 ? deadline_ms_override : (NowEpochMs() + 30000);
	env.sql = sql;
	env.principal = principal;
	env.tx_id = tx_id;

	auto keys = SnapshotIdentityKeys(state);
	const auto &priv = signer_override ? signer_override->private_key : keys->private_key;
	std::string err;
	REQUIRE(quack_mesh::SignEnvelope(env, priv, err));
	return quack_mesh::EncodeEnvelopeWire(env);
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

	// Default QuackOAuthAuthorizer must NOT fail on SET quack_oauth_trust_plaintext under lock_configuration=true.
	RegisterStubOAuthAuthorizeSql(*db.instance);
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
	DuckDB db(nullptr);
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

	// Host-managed flat-discovery oauth mode with empty cluster_token must NOT capture Bearer JWTs as peer links.
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.host_managed_listener = true;
		state.tunnel_secret = "gw_tunnel";
		state.dns_trust = "oauth";
		state.cluster_token.clear();
	}
	REQUIRE_FALSE(AuthenticateMeshPeerToken(*db.instance, "sid-jwt", "Bearer eyJhbGci.eyJzdWIi.sig"));
	REQUIRE(AuthenticateMeshPeerToken(*db.instance, "sid-empty", ""));
	RemoveMeshPeerSession(*db.instance, "sid-empty");
	REQUIRE(AuthenticateMeshPeerToken(*db.instance, "s_dns", "dns-mesh"));
	RemoveMeshPeerSession(*db.instance, "s_dns");

	REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
}

TEST_CASE("C1: Owner tx mesh_down() and background reaper release DatabaseInstance without cycle or std::terminate",
          "[mesh_host][tx][c1]") {
	// (a) Calling CALL mesh_down() closes all active owner txs and immediately releases DatabaseInstance
	// when external handles drop, and CALL mesh_up() re-enables tx acceptance cleanly.
	{
		weak_ptr<DatabaseInstance> db_weak;
		{
			auto db = make_uniq<DuckDB>(nullptr);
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
			auto db = make_uniq<DuckDB>(nullptr);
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
			(void)exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN,
			                               R"({"lease_timeout_ms":5000,"max_lifetime_ms":1000})", "", "peer_a",
			                               {"peer_a", "owner_h"}, &keys_a, "", tx_life));
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(400));
		auto life_res = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN,
		                                         R"({"lease_timeout_ms":5000,"max_lifetime_ms":1000})", "", "peer_a",
		                                         {"peer_a", "owner_h"}, &keys_a, "", tx_life));
		// Once max_lifetime_ms elapses, either reaper already evicted it or TX_BEGIN rejects with MESH_TX_EXPIRED.
		if (!life_res->HasError()) {
			// If reaper already evicted it right before TX_BEGIN, the fresh retry shouldn't happen on QUERY; verify via
			// a second lifetime-capped tx checked via QUERY.
			REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", "peer_a",
			                                       {"peer_a", "owner_h"}, &keys_a, "", tx_life))
			                  ->HasError());
		} else {
			REQUIRE(life_res->GetError().find("MESH_TX_EXPIRED") != std::string::npos);
		}
		const std::string tx_life2 = "tx-max-life-query";
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::TX_BEGIN,
		                                       R"({"lease_timeout_ms":5000,"max_lifetime_ms":1000})", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_life2))
		                  ->HasError());
		std::this_thread::sleep_for(std::chrono::milliseconds(600));
		REQUIRE_FALSE(exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY, "SELECT 1", "", "peer_a",
		                                       {"peer_a", "owner_h"}, &keys_a, "", tx_life2))
		                  ->HasError());
		std::this_thread::sleep_for(std::chrono::milliseconds(600));
		auto q_exp = exec_wire(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY, "SELECT 1", "", "peer_a",
		                                      {"peer_a", "owner_h"}, &keys_a, "", tx_life2));
		REQUIRE(q_exp->HasError());
		REQUIRE((q_exp->GetError().find("MESH_TX_EXPIRED") != std::string::npos ||
		         q_exp->GetError().find("MESH_TX_NOT_FOUND") != std::string::npos));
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
		std::string slow_err;
		std::thread slow_thr([&]() {
			Connection c2(db);
			auto res = c2.Query("SELECT * FROM mesh_exec(" +
			                    SqlQuote(MakeSignedWire(state, quack_mesh::EnvelopeKind::QUERY,
			                                            "SELECT test_sleep_ms(1350)", "", "peer_a",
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
		    state, quack_mesh::EnvelopeKind::WRITE, "INSERT INTO main.ht SELECT test_sleep_ms(3000)::INTEGER", "",
		    "peer_a", {"peer_a", "owner_h"}, &keys_a, "q-m10-dl", tx_dl, NowEpochMs() + 180));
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
