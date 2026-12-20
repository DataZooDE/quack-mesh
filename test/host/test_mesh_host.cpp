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
                           const std::string &qid_override = "") {
	quack_mesh::Envelope env;
	env.v = quack_mesh::kEnvelopeVersion;
	env.qid = qid_override.empty() ? GenerateQid() : qid_override;
	env.kind = kind;
	env.origin = origin_override.empty() ? state.node_id : origin_override;
	env.route = route_override.empty() ? std::vector<std::string>{state.node_id} : route_override;
	env.hop = route_override.empty() ? 0 : 1;
	env.deadline_ms = NowEpochMs() + 30000;
	env.sql = sql;
	env.principal = principal;

	auto keys = SnapshotIdentityKeys(state);
	const auto &priv = signer_override ? signer_override->private_key : keys->private_key;
	std::string err;
	REQUIRE(quack_mesh::SignEnvelope(env, priv, err));
	return quack_mesh::EncodeEnvelopeWire(env);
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
		                       binder_records.push_back({&c, env.qid, env.sql, auth.principal, auth.roles, auth.scopes});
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
