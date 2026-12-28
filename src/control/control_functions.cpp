#include "quack_mesh/control_functions.hpp"
#include "quack_mesh/auth_bridge_core.hpp"
#include "quack_mesh/dns_naming.hpp"
#include "quack_mesh/mdns_sd.hpp"
#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh/mesh_storage.hpp"
#include "quack_mesh/quack_transport.hpp"
#include "quack_mesh/transport_pool.hpp"
#include "quack_mesh/tunnel_bridge.hpp"
#include "quack_mesh/tunnel_spec.hpp"
#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/invite_token.hpp"
#include "quack_mesh/reconcile_plan.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/view_catalog_entry.hpp"
#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/interval.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/common/vector_operations/binary_executor.hpp"
#include "duckdb/common/vector_operations/ternary_executor.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/main/settings.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/literal.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/parser_options.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <thread>

namespace duckdb {

namespace {

void SetEnvCompat(const char *name, const char *value) {
#ifdef _WIN32
	_putenv_s(name, value);
#else
	setenv(name, value, 1);
#endif
}

using Json = nlohmann::json;

// ---------------------------------------------------------------------------
// DuckDB Secret Types (quack_mesh_identity, quack_mesh_peer)
// ---------------------------------------------------------------------------

unique_ptr<BaseSecret> CreateMeshIdentitySecret(ClientContext &, CreateSecretInput &input) {
	auto res = make_uniq<KeyValueSecret>(input.scope, input.type, input.provider, input.name);
	for (const char *key : {"node_id", "public_key", "private_key"}) {
		auto it = input.options.find(key);
		if (it != input.options.end()) {
			res->secret_map[Identifier(key)] = it->second;
		}
	}
	res->redact_keys.insert(Identifier("private_key"));
	return std::move(res);
}

unique_ptr<BaseSecret> CreateMeshPeerSecret(ClientContext &, CreateSecretInput &input) {
	auto res = make_uniq<KeyValueSecret>(input.scope, input.type, input.provider, input.name);
	for (const auto &kv : input.options) {
		res->secret_map[Identifier(kv.first)] = kv.second;
	}
	for (const char *rk : {"inbound_token", "outbound_token", "secret_nonce", "reverse_link_token", "peer_link_token",
	                       "cluster_token"}) {
		res->redact_keys.insert(Identifier(rk));
	}
	return std::move(res);
}

// ---------------------------------------------------------------------------
// Quack Authentication & Authorization Callbacks
// ---------------------------------------------------------------------------

bool CheckTokenImpl(MeshInstanceState &mesh, const string &sid, const string &tok, int64_t now_ms) {
	if (sid.empty()) {
		return false;
	}

	std::lock_guard<std::mutex> guard(mesh.mu);
	mesh.auth_sessions.erase(sid);

	auto record_session = [&](MeshAuthSession::Kind kind, const string &id) {
		constexpr size_t kMaxAuthSessions = 10000;
		const uint64_t seq = mesh.next_auth_session_seq++;
		mesh.auth_sessions[sid] = {kind, id, seq};
		mesh.auth_session_order.emplace_back(sid, seq);
		while ((mesh.auth_sessions.size() > kMaxAuthSessions ||
		        mesh.auth_session_order.size() > kMaxAuthSessions * 2) &&
		       !mesh.auth_session_order.empty()) {
			const auto oldest = std::move(mesh.auth_session_order.front());
			mesh.auth_session_order.pop_front();
			auto it = mesh.auth_sessions.find(oldest.first);
			if (it != mesh.auth_sessions.end() && it->second.seq == oldest.second) {
				mesh.auth_sessions.erase(it);
			}
		}
	};

	// 1) Check active peer link inbound tokens (constant-time comparison).
	if (!tok.empty()) {
		for (const auto &kv : mesh.links) {
			// A DOWN link counts too: a peer that pulls again is how it recovers after a network partition.
			const auto &link = kv.second;
			if (link.inbound_token.empty()) {
				continue;
			}
			if (mesh.revocations.find(link.peer_id) != mesh.revocations.end() ||
			    mesh.revoked_pubkeys.find(link.pubkey) != mesh.revoked_pubkeys.end()) {
				continue;
			}
			if (quack_mesh::ConstantTimeEquals(tok, link.inbound_token)) {
				record_session(MeshAuthSession::Kind::LINK, link.peer_id);
				return true;
			}
		}

		// 2) Check active non-expired invite secret nonces for PAIR_HELLO / PAIR_STATUS
		// (allow exhausted single-use nonces only while a peer is PENDING or APPROVED awaiting token pickup).
		const bool has_pending = std::any_of(
		    mesh.pending_peers.begin(), mesh.pending_peers.end(), [](const auto &kv) {
			    return kv.second.status == "PENDING" ||
			           (kv.second.status == "APPROVED" && !kv.second.peer_link_token.empty());
		    });
		for (const auto &kv : mesh.invites) {
			const auto &inv = kv.second;
			if (inv.secret_nonce.empty() || now_ms >= inv.expires_ms) {
				continue;
			}
			if (inv.remaining_uses == 0 && !has_pending) {
				continue;
			}
			if (quack_mesh::ConstantTimeEquals(tok, inv.secret_nonce)) {
				record_session(MeshAuthSession::Kind::INVITE, inv.token_id);
				return true;
			}
		}
	}

	// 3) Flat-mesh discovery admission (dns_domain / tunnel_secret / mdns): shared cluster_token
	//    (constant-time) or envelope-level trust ('dns_txt', or WireGuard-ACL 'network') strictly
	//    confined to 1-hop mesh_exec.
	//    Anonymous open sessions are NOT permitted when dns_trust == 'oauth'; callers must present
	//    a paired LINK token, a valid INVITE nonce, or an explicit cluster_token.
	//    M4: Distinguish token-verified CLUSTER sessions ("__cluster_tok__") from tokenless flat-trust
	//    sessions ("__cluster_open__") so adding a cluster_token later never upgrades an open session.
	const bool flat_discovery_active =
	    !mesh.dns_domain.empty() || !mesh.tunnel_secret.empty() || mesh.mdns_enabled;
	if (flat_discovery_active) {
		if (!mesh.cluster_token.empty()) {
			if (!tok.empty() && quack_mesh::ConstantTimeEquals(tok, mesh.cluster_token)) {
				record_session(MeshAuthSession::Kind::CLUSTER, "__cluster_tok__");
				return true;
			}
		} else if ((!mesh.host_managed_listener || tok.empty() || tok == "dns-mesh") &&
		           (mesh.dns_trust == "dns_txt" || mesh.dns_trust == "network")) {
			record_session(MeshAuthSession::Kind::CLUSTER, "__cluster_open__");
			return true;
		}
	}

	return false;
}

void CheckTokenScalarFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &mesh = GetMeshState(state.GetContext());
	const int64_t now_ms = NowEpochMs();

	TernaryExecutor::Execute<string_t, string_t, string_t, bool>(
	    args.data[0], args.data[1], args.data[2], result, args.size(),
	    [&](string_t sid_s, string_t client_tok_s, string_t) -> bool {
		    return CheckTokenImpl(mesh, sid_s.GetString(), client_tok_s.GetString(), now_ms);
	    });
}

bool ExtractMeshExecWireArg(const string &query_string, string &wire_out) {
	wire_out.clear();
	try {
		Parser parser(Parser::GetBuiltinParser());
		parser.ParseQuery(query_string);
		if (parser.statements.size() != 1) {
			return false;
		}
		if (parser.statements[0]->type != StatementType::SELECT_STATEMENT) {
			return false;
		}
		auto &sel_stmt = parser.statements[0]->Cast<SelectStatement>();
		if (!sel_stmt.node || sel_stmt.node->type != QueryNodeType::SELECT_NODE) {
			return false;
		}
		auto &sel = sel_stmt.node->Cast<SelectNode>();
		if (!sel.cte_map.map.empty() || sel.where_clause || sel.having || sel.qualify || sel.sample ||
		    !sel.groups.group_expressions.empty() || !sel.modifiers.empty()) {
			return false;
		}
		for (const auto &expr : sel.select_list) {
			if (!expr || (expr->GetExpressionType() != ExpressionType::STAR &&
			              expr->GetExpressionType() != ExpressionType::COLUMN_REF)) {
				return false;
			}
		}
		if (!sel.from_table || sel.from_table->type != TableReferenceType::TABLE_FUNCTION) {
			return false;
		}
		auto &tf_ref = sel.from_table->Cast<TableFunctionRef>();
		if (!tf_ref.function || tf_ref.function->GetExpressionType() != ExpressionType::FUNCTION) {
			return false;
		}
		auto &fn = tf_ref.function->Cast<FunctionExpression>();
		auto children = fn.Children();
		if (StringUtil::Lower(fn.FunctionName().GetIdentifierName()) != "mesh_exec" || children.size() != 1) {
			return false;
		}
		const auto &arg = *children.begin();
		if (arg.GetExpressionType() != ExpressionType::VALUE_CONSTANT) {
			return false;
		}
		const auto &lit = arg.Cast<ConstantExpression>().GetLiteral();
		if (lit.kind != LiteralKind::STRING || lit.text.empty()) {
			return false;
		}
		wire_out = lit.text;
		return true;
	} catch (...) {
		return false;
	}
}

bool CheckAuthorizationImpl(MeshInstanceState &mesh, const string &sid, const string &query) {
	MeshAuthSession session;
	string self_id;
	string auth_mode;
	string dns_trust;
	bool has_cluster_token = false;
	bool revocations_empty = false;
	bool has_host_execution_binder = false;
	bool session_valid = false;
	{
		std::lock_guard<std::mutex> guard(mesh.mu);
		self_id = mesh.node_id;
		auth_mode = mesh.auth_mode;
		dns_trust = mesh.dns_trust;
		has_cluster_token = !mesh.cluster_token.empty();
		revocations_empty = mesh.revocations.empty();
		has_host_execution_binder = static_cast<bool>(mesh.host_execution_binder);
		auto it = mesh.auth_sessions.find(sid);
		if (it != mesh.auth_sessions.end()) {
			session = it->second;
			if (session.kind == MeshAuthSession::Kind::LINK) {
				session_valid = mesh.revocations.find(session.id) == mesh.revocations.end() &&
				                mesh.links.find(session.id) != mesh.links.end();
			} else if (session.kind == MeshAuthSession::Kind::CLUSTER) {
				session_valid = !mesh.dns_domain.empty() || !mesh.tunnel_secret.empty() || mesh.mdns_enabled;
			} else {
				session_valid = true;
			}
		}
	}
	if (!session_valid) {
		return false;
	}

	// Feature B (H1 + M4): Allow ONLY the 2 exact read-only `ATTACH (TYPE quack)` catalog-introspection
	// queries when auth_mode != 'quack_oauth', no host_execution_binder is installed, AND either:
	// - authenticated non-revoked LINK session, OR
	// - CLUSTER session that explicitly authenticated with cluster_token ("__cluster_tok__"),
	//   while dns_trust == 'tofu', cluster_token is still non-empty, AND revocations is empty
	//   (shared-token CLUSTER sessions are anonymous so any revocation or dns_txt/network trust
	//   falls back cleanly to ephemeral mesh_exec where per-node Ed25519 identity & revocations apply).
	const bool attach_introspection_session_allowed =
	    (session.kind == MeshAuthSession::Kind::LINK) ||
	    (session.kind == MeshAuthSession::Kind::CLUSTER && session.id == "__cluster_tok__" && has_cluster_token &&
	     dns_trust == "tofu" && revocations_empty);
	if (auth_mode != "quack_oauth" && !has_host_execution_binder && attach_introspection_session_allowed &&
	    quack_mesh::IsAllowedQuackAttachIntrospectionQuery(query)) {
		return true;
	}

	string wire;
	if (!ExtractMeshExecWireArg(query, wire)) {
		return false;
	}

	quack_mesh::Envelope env;
	string err;
	if (!quack_mesh::DecodeEnvelopeWire(wire, env, err)) {
		return false;
	}

	if (session.kind == MeshAuthSession::Kind::INVITE) {
		return env.kind == quack_mesh::EnvelopeKind::PAIR_HELLO ||
		       env.kind == quack_mesh::EnvelopeKind::PAIR_STATUS;
	}

	// Flat-mesh CLUSTER sessions are strictly limited to direct 1-hop calls from a peer to self.
	if (session.kind == MeshAuthSession::Kind::CLUSTER) {
		return env.hop == 1 && env.route.size() == 2 && env.route[0] == env.origin && env.route[1] == self_id;
	}

	// HLD §8.2 Rule 2: caller link identity must match route[hop - 1].
	if (env.hop < 1 || env.hop >= env.route.size()) {
		return false;
	}
	return env.route[env.hop - 1] == session.id;
}

void CheckAuthorizationScalarFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &mesh = GetMeshState(state.GetContext());

	BinaryExecutor::Execute<string_t, string_t, bool>(
	    args.data[0], args.data[1], result, args.size(), [&](string_t sid_s, string_t query_s) -> bool {
		    return CheckAuthorizationImpl(mesh, sid_s.GetString(), query_s.GetString());
	    });
}

// ---------------------------------------------------------------------------
// Quack Server Lifecycle Helpers
// ---------------------------------------------------------------------------

void EnsureQuackExtensionLoaded(DatabaseInstance &db) {
	Connection conn(db);
	InvokeMeshHostConnectionMarker(GetMeshState(db), conn);
	auto probe = conn.Query("SELECT 1 FROM duckdb_functions() WHERE function_name = 'quack_serve' LIMIT 1");
	if (!probe->HasError()) {
		auto chunk = probe->Fetch();
		if (chunk && chunk->size() > 0) {
			return;
		}
	}
	if (!Settings::Get<EnableExternalAccessSetting>(db)) {
		throw InvalidInputException(
		    "quack_mesh: quack_serve is not loaded and enable_external_access=false; "
		    "link or load quack before enabling mesh");
	}
	auto res = conn.Query("LOAD httpfs; LOAD quack;");
	if (res->HasError()) {
		throw InvalidInputException("quack_mesh: failed to load httpfs/quack extensions: %s", res->GetError());
	}
}

void ApplyQuackStreamingTuning(ClientContext &context, MeshInstanceState &state) {
	if (Settings::Get<LockConfigurationSetting>(*context.db)) {
		return;
	}
	if (!GetMeshConfigBool(context, "mesh_tune_quack_streaming", true)) {
		return;
	}
	auto &db_config = DBConfig::GetConfig(*context.db);
	vector<std::pair<const char *, uint64_t>> to_apply;
	for (const auto &spec : quack_mesh::kQuackStreamingTuningSpecs) {
		ExtensionOption ext_opt;
		if (!db_config.TryGetExtensionOption(Identifier(spec.name), ext_opt)) {
			continue;
		}
		Value cur_val;
		if (!context.TryGetCurrentSetting(Identifier(spec.name), cur_val) || cur_val.IsNull()) {
			continue;
		}
		try {
			const uint64_t cur_u64 = cur_val.DefaultCastAs(LogicalType::UBIGINT).GetValue<uint64_t>();
			if (cur_u64 == spec.factory_default) {
				to_apply.emplace_back(spec.name, spec.tuned_value);
			}
		} catch (...) {
		}
	}
	if (to_apply.empty()) {
		return;
	}
	Connection tune_conn(*context.db);
	InvokeMeshHostConnectionMarker(state, tune_conn);
	for (const auto &kv : to_apply) {
		try {
			tune_conn.Query(StringUtil::Format("SET GLOBAL %s = %llu", kv.first,
			                                   static_cast<unsigned long long>(kv.second)));
		} catch (...) {
		}
	}
}

void StartQuackListener(ClientContext &context, MeshInstanceState &state, const string &ssl_cert_file,
                        const string &ssl_key_file) {
	if (state.host_managed_listener || state.listen.empty() || state.serving) {
		return;
	}
	EnsureQuackExtensionLoaded(*context.db);
	ApplyQuackStreamingTuning(context, state);

	Connection conn(*context.db);
	InvokeMeshHostConnectionMarker(state, conn);
	const bool config_locked = Settings::Get<LockConfigurationSetting>(*context.db);
	if (!state.ssl_ca_file.empty()) {
		if (!config_locked) {
			conn.Query("SET GLOBAL ca_cert_file = " + SqlQuote(state.ssl_ca_file) +
			           "; SET GLOBAL enable_server_cert_verification = true;");
		}
		SetEnvCompat("SSL_CERT_FILE", state.ssl_ca_file.c_str());
		SetEnvCompat("CURL_CA_BUNDLE", state.ssl_ca_file.c_str());
	}
	if (!config_locked) {
		auto set_res = conn.Query("SET GLOBAL quack_authentication_function = 'quack_mesh_check_token'; "
		                          "SET GLOBAL quack_authorization_function = 'quack_mesh_check_authorization';");
		if (set_res->HasError()) {
			throw InvalidInputException("quack_mesh: failed to configure quack auth callbacks: %s",
			                            set_res->GetError());
		}
	}

	state.server_internal_token = GenerateRandomBase64UrlToken(24);
	string sql = StringUtil::Format(
	    "CALL quack_serve(%s, disable_ssl=%s, allow_other_hostname=true, token=%s", SqlQuote(state.listen),
	    state.disable_ssl ? "true" : "false", SqlQuote(state.server_internal_token));
	if (!ssl_cert_file.empty()) {
		sql += ", ssl_cert_file=" + SqlQuote(ssl_cert_file);
	}
	if (!ssl_key_file.empty()) {
		sql += ", ssl_key_file=" + SqlQuote(ssl_key_file);
	}
	sql += ")";

	auto serve_res = conn.Query(sql);
	if (serve_res->HasError()) {
		throw InvalidInputException("quack_mesh: quack_serve(%s) failed: %s", state.listen, serve_res->GetError());
	}
	state.serving = true;
}

void StopQuackListener(DatabaseInstance &db, MeshInstanceState &state) {
	if (state.host_managed_listener || !state.serving || state.listen.empty()) {
		return;
	}
	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
	conn.Query("CALL quack_stop(" + SqlQuote(state.listen) + ")");
	state.serving = false;
}

// ---------------------------------------------------------------------------
// Pairing Handshake Client (mesh_up join / mesh_join)
// ---------------------------------------------------------------------------

struct PairingResponse {
	string status;
	string inviter_id;
	string inviter_pubkey;
	string peer_link_token;
	string initial_lsdb;
	string message;
};

PairingResponse SendPairingEnvelope(DatabaseInstance &db, const MeshInstanceState &state,
                                    const quack_mesh::InviteToken &inv_tok, quack_mesh::EnvelopeKind kind,
                                    const Json &payload_json, bool disable_ssl) {
	quack_mesh::Envelope env;
	env.v = quack_mesh::kEnvelopeVersion;
	env.qid = GenerateQid();
	env.kind = kind;
	env.origin = state.node_id;
	env.route = {state.node_id, inv_tok.inviter_id};
	env.hop = 1;
	env.deadline_ms = NowEpochMs() + 15000;
	env.sql = payload_json.dump();

	string err;
	auto keys = SnapshotIdentityKeys(state);
	if (!keys || !quack_mesh::SignEnvelope(env, keys->private_key, err)) {
		throw InternalException("mesh_join: failed to sign pairing envelope: %s", err);
	}
	const string wire = quack_mesh::EncodeEnvelopeWire(env);
	const string inner = "FROM mesh_exec(" + SqlQuote(wire) + ")";
	const string query = BuildQuackQueryCall(inv_tok.inviter_uri, inner, disable_ssl, inv_tok.secret_nonce);

	Connection conn(db);
	InvokeMeshHostConnectionMarker(GetMeshState(db), conn);
	auto res = conn.Query(query);
	if (res->HasError()) {
		throw InvalidInputException("mesh_join: pairing request to %s failed: %s", inv_tok.inviter_uri, res->GetError());
	}
	auto chunk = res->Fetch();
	if (!chunk || chunk->size() == 0 || chunk->ColumnCount() < 6) {
		throw InvalidInputException("mesh_join: empty or invalid pairing response from %s", inv_tok.inviter_uri);
	}
	PairingResponse resp;
	resp.status = chunk->GetValue(0, 0).ToString();
	resp.inviter_id = chunk->GetValue(1, 0).ToString();
	resp.inviter_pubkey = chunk->GetValue(2, 0).ToString();
	resp.peer_link_token = chunk->GetValue(3, 0).ToString();
	resp.initial_lsdb = chunk->GetValue(4, 0).ToString();
	resp.message = chunk->GetValue(5, 0).ToString();
	return resp;
}

void PerformJoin(ClientContext &context, MeshInstanceState &state, const string &token_str, int64_t timeout_ms,
                 const string &via_tunnel = "") {
	quack_mesh::InviteToken inv_tok;
	string err;
	if (!quack_mesh::ParseAndVerifyInviteToken(token_str, NowEpochMs(), inv_tok, err)) {
		throw InvalidInputException("mesh_join: invalid invite token: %s", err);
	}
	if (inv_tok.inviter_id == state.node_id) {
		throw InvalidInputException("mesh_join: cannot join self (%s)", state.node_id);
	}

	EnsureQuackExtensionLoaded(*context.db);

	string dial_uri = inv_tok.inviter_uri;
	string remote_uri;
	int64_t join_tunnel_id = -1;
	bool link_disable_ssl = false;
	bool link_has_ssl_override = false;
	if (!via_tunnel.empty()) {
		EnsureErplTunnelLoaded(*context.db);
		(void)GetTunnelSecretBackend(context, via_tunnel);
		string rhost;
		uint16_t rport = 0;
		string perr;
		if (!quack_mesh::ParseQuackHostPort(inv_tok.inviter_uri, rhost, rport, perr)) {
			throw InvalidInputException("mesh_join: invalid inviter URI '%s' for via_tunnel: %s",
			                            inv_tok.inviter_uri, perr);
		}
		auto imp = EnsureImportTunnel(*context.db, state, inv_tok.inviter_id, via_tunnel, rhost, rport);
		remote_uri = inv_tok.inviter_uri;
		dial_uri = imp.local_uri;
		join_tunnel_id = imp.tunnel_id;
		link_disable_ssl = true;
		link_has_ssl_override = true;
		inv_tok.inviter_uri = dial_uri;
	}

	const string reverse_token = GenerateRandomBase64UrlToken(24);
	// Pre-register temporary inbound token so inviter can connect back as soon as approved.
	{
		std::lock_guard<std::mutex> guard(state.mu);
		MeshPeerLink pre;
		pre.peer_id = inv_tok.inviter_id;
		pre.uri = dial_uri;
		pre.remote_uri = remote_uri;
		pre.via_tunnel = via_tunnel;
		pre.tunnel_id = join_tunnel_id;
		pre.disable_ssl = link_disable_ssl;
		pre.has_disable_ssl_override = link_has_ssl_override;
		pre.pubkey = inv_tok.inviter_pubkey;
		pre.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(inv_tok.inviter_id);
		pre.state = "UP";
		pre.inbound_token = reverse_token;
		state.links[pre.peer_id] = pre;
	}

	Json hello_payload = Json::object();
	hello_payload["node_id"] = state.node_id;
	hello_payload["pubkey"] = state.identity_pubkey_b64;
	hello_payload["advertise_uri"] = state.advertise;
	hello_payload["token_id"] = inv_tok.token_id;
	hello_payload["secret_nonce"] = inv_tok.secret_nonce;
	hello_payload["reverse_link_token"] = reverse_token;

	const bool pairing_disable_ssl = !via_tunnel.empty() ? true : state.disable_ssl;
	PairingResponse resp;
	try {
		resp = SendPairingEnvelope(*context.db, state, inv_tok, quack_mesh::EnvelopeKind::PAIR_HELLO, hello_payload,
		                           pairing_disable_ssl);
	} catch (...) {
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.links.erase(inv_tok.inviter_id);
		}
		if (join_tunnel_id >= 0) {
			CloseManagedTunnel(*context.db, state, join_tunnel_id);
		}
		throw;
	}

	const int64_t deadline_ms = NowEpochMs() + timeout_ms;
	int64_t backoff_ms = 100;
	while (resp.status == "PENDING") {
		if (NowEpochMs() >= deadline_ms) {
			{
				std::lock_guard<std::mutex> guard(state.mu);
				state.links.erase(inv_tok.inviter_id);
			}
			if (join_tunnel_id >= 0) {
				CloseManagedTunnel(*context.db, state, join_tunnel_id);
			}
			throw InvalidInputException("mesh_join: timed out waiting for approval from '%s'", inv_tok.inviter_id);
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(backoff_ms));
		backoff_ms = std::min<int64_t>(backoff_ms * 2, 500);

		Json status_payload = Json::object();
		status_payload["node_id"] = state.node_id;
		status_payload["token_id"] = inv_tok.token_id;
		status_payload["secret_nonce"] = inv_tok.secret_nonce;
		try {
			resp = SendPairingEnvelope(*context.db, state, inv_tok, quack_mesh::EnvelopeKind::PAIR_STATUS,
			                           status_payload, pairing_disable_ssl);
		} catch (...) {
			{
				std::lock_guard<std::mutex> guard(state.mu);
				state.links.erase(inv_tok.inviter_id);
			}
			if (join_tunnel_id >= 0) {
				CloseManagedTunnel(*context.db, state, join_tunnel_id);
			}
			throw;
		}
	}

	if (resp.status != "APPROVED") {
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.links.erase(inv_tok.inviter_id);
		}
		if (join_tunnel_id >= 0) {
			CloseManagedTunnel(*context.db, state, join_tunnel_id);
		}
		throw InvalidInputException("mesh_join: pairing rejected by '%s': %s", inv_tok.inviter_id, resp.message);
	}

	MeshPeerLink finalized;
	finalized.peer_id = inv_tok.inviter_id;
	finalized.uri = dial_uri;
	finalized.remote_uri = remote_uri;
	finalized.via_tunnel = via_tunnel;
	finalized.tunnel_id = join_tunnel_id;
	finalized.disable_ssl = link_disable_ssl;
	finalized.has_disable_ssl_override = link_has_ssl_override;
	finalized.pubkey = inv_tok.inviter_pubkey;
	finalized.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(inv_tok.inviter_id);
	finalized.state = "UP";
	finalized.inbound_token = reverse_token;
	finalized.outbound_token = resp.peer_link_token;
	finalized.last_ok_ms = NowEpochMs();

	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.links[finalized.peer_id] = finalized;
	}
	PersistPeerSecrets(context, state, finalized);
	PersistLinkRow(*context.db, state, finalized);
	MergeLsdbSyncJson(*context.db, state, resp.initial_lsdb);
	PublishSelfLsa(*context.db, state);
	SyncAttachedPeerCatalogs(*context.db, state);
}

// ---------------------------------------------------------------------------
// Generic Bind-Once / Execute-In-InitGlobal TableFunction Helpers
// ---------------------------------------------------------------------------

struct CallArgsBindData : public TableFunctionData {
	vector<Value> inputs;
	named_argument_map_t named_parameters;

	static unique_ptr<CallArgsBindData> Capture(const TableFunctionBindInput &input) {
		auto bd = make_uniq<CallArgsBindData>();
		bd->inputs = input.inputs;
		bd->named_parameters = input.named_parameters;
		return bd;
	}
};

struct VectorRowsGlobalState : public GlobalTableFunctionState {
	vector<vector<Value>> rows;
	idx_t offset = 0;
};

void ScanVectorRows(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<VectorRowsGlobalState>();
	idx_t count = 0;
	while (state.offset < state.rows.size() && count < STANDARD_VECTOR_SIZE) {
		const auto &row = state.rows[state.offset++];
		for (idx_t c = 0; c < row.size(); ++c) {
			output.data[c].SetValue(count, row[c]);
		}
		++count;
	}
	output.SetCardinalityUnsafe(count);
}

string GetStringParam(const CallArgsBindData &input, const char *name, const string &fallback = "") {
	auto it = input.named_parameters.find(Identifier(name));
	if (it == input.named_parameters.end() || it->second.IsNull()) {
		return fallback;
	}
	return it->second.ToString();
}

bool GetBoolParam(const CallArgsBindData &input, const char *name, bool fallback) {
	auto it = input.named_parameters.find(Identifier(name));
	if (it == input.named_parameters.end() || it->second.IsNull()) {
		return fallback;
	}
	return it->second.GetValue<bool>();
}

int64_t IntervalToMs(interval_t iv) {
	constexpr int64_t kMaxMs = std::numeric_limits<int64_t>::max() / 2;
	constexpr int64_t kMsPerDay = 86400LL * 1000LL;
	constexpr int64_t kMsPerMonth = 30LL * kMsPerDay;
	auto saturating_add = [kMaxMs](int64_t a, int64_t b) {
		if (b > 0 && a > kMaxMs - b) {
			return kMaxMs;
		}
		if (b < 0 && a < -kMaxMs - b) {
			return -kMaxMs;
		}
		return a + b;
	};
	int64_t total = std::clamp(static_cast<int64_t>(iv.months) * kMsPerMonth, -kMaxMs, kMaxMs);
	total = saturating_add(total, static_cast<int64_t>(iv.days) * kMsPerDay);
	total = saturating_add(total, iv.micros / 1000);
	return total;
}

bool HasNamedParam(const CallArgsBindData &input, const char *name) {
	auto it = input.named_parameters.find(Identifier(name));
	return it != input.named_parameters.end() && !it->second.IsNull();
}

void ValidateNodeId(const string &node_id, const char *fn_name) {
	if (node_id.empty() || node_id.size() > 128) {
		throw InvalidInputException("%s: invalid node_id '%s' (must be 1..128 characters)", fn_name, node_id);
	}
	for (unsigned char c : node_id) {
		const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
		                c == '_' || c == '-';
		if (!ok) {
			throw InvalidInputException(
			    "%s: invalid node_id '%s' (allowed characters: A-Z, a-z, 0-9, '.', '_', '-')", fn_name, node_id);
		}
	}
}

void ValidateMeshUri(const string &uri, const char *fn_name, const char *param_name) {
	string normalized = uri;
	if (StringUtil::StartsWith(uri, "quacks:")) {
		normalized = "quack:" + uri.substr(7);
	} else if (!StringUtil::StartsWith(uri, "quack:")) {
		throw InvalidInputException("%s: invalid %s URI '%s' (must start with 'quack:' or 'quacks:')", fn_name,
		                            param_name, uri);
	}
	string host;
	uint16_t port = 0;
	string err;
	if (!quack_mesh::ParseQuackHostPort(normalized, host, port, err)) {
		throw InvalidInputException("%s: invalid %s URI '%s': %s", fn_name, param_name, uri, err);
	}
}

void ValidatePubkeyArg(const string &pubkey, const char *fn_name) {
	if (pubkey.empty()) {
		throw InvalidInputException("%s: pubkey must not be empty", fn_name);
	}
	for (unsigned char c : pubkey) {
		if (c <= 0x20 || c == 0x7F) {
			throw InvalidInputException("%s: pubkey must not contain whitespace or control characters", fn_name);
		}
	}
}

void ValidateReadableFile(const string &path, const char *param_name) {
	std::ifstream ifs(path);
	if (!ifs.good()) {
		throw InvalidInputException("MESH_TLS_CONFIG_MISSING: %s '%s' does not exist or is not readable", param_name,
		                            path);
	}
}

uint16_t InferPortFromUri(const string &uri, uint16_t fallback) {
	const auto colon = uri.rfind(':');
	if (colon == string::npos || colon + 1 >= uri.size()) {
		return fallback;
	}
	try {
		const long val = std::stol(uri.substr(colon + 1));
		if (val > 0 && val <= 65535) {
			return static_cast<uint16_t>(val);
		}
	} catch (...) {
	}
	return fallback;
}

bool ValidateFlatDnsTrust(const string &dns_domain, const string &tunnel_secret, bool mdns_enabled,
                          const string &auth_mode, const string &cluster_token, string &dns_trust_inout) {
	dns_trust_inout = StringUtil::Lower(dns_trust_inout);
	if (dns_trust_inout.empty()) {
		dns_trust_inout = "auto";
	}
	if (dns_trust_inout != "auto" && dns_trust_inout != "oauth" && dns_trust_inout != "tofu" &&
	    dns_trust_inout != "dns_txt" && dns_trust_inout != "network") {
		throw InvalidInputException(
		    "mesh_up: invalid dns_trust '%s' (expected 'oauth', 'tofu', 'dns_txt', or 'network')", dns_trust_inout);
	}
	const bool flat_discovery = !dns_domain.empty() || !tunnel_secret.empty() || mdns_enabled;
	if (!flat_discovery) {
		return true;
	}
	const string mode_label = !dns_domain.empty() ? ("dns_domain '" + dns_domain + "'")
	                          : (!tunnel_secret.empty() ? ("tunnel_secret '" + tunnel_secret + "'") : "mdns := true");
	if (dns_trust_inout == "auto") {
		if (auth_mode == "quack_oauth") {
			dns_trust_inout = "oauth";
		} else if (!cluster_token.empty()) {
			dns_trust_inout = "tofu";
		} else {
			throw InvalidInputException(
			    "MESH_DNS_AUTH_REQUIRED: %s requires auth_mode := 'quack_oauth', "
			    "cluster_token := '...', dns_trust := 'dns_txt', or explicit dns_trust := 'network'",
			    mode_label);
		}
	} else if (dns_trust_inout == "tofu" && cluster_token.empty()) {
		throw InvalidInputException(
		    "MESH_DNS_AUTH_REQUIRED: dns_trust := 'tofu' requires cluster_token := '...'");
	} else if (dns_trust_inout == "oauth" && auth_mode != "quack_oauth") {
		throw InvalidInputException(
		    "MESH_DNS_AUTH_REQUIRED: dns_trust := 'oauth' requires auth_mode := 'quack_oauth'");
	}
	return true;
}

vector<vector<Value>> RunSrvDiscovery(DatabaseInstance &db, MeshInstanceState &state) {
	string dns_domain;
	string dns_srv_name;
	string tunnel_secret;
	string tunnel_tag;
	string tunnel_self_ip;
	uint16_t tunnel_port = 9494;
	bool mdns_enabled = false;
	std::shared_ptr<quack_mesh::MdnsService> mdns_svc;
	string self_id;
	uint16_t default_port = 9494;
	string cluster_token;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (!state.initialized) {
			throw InvalidInputException(
			    "MESH_NOT_READY: mesh_discover: node is not initialized; run CALL mesh_up(...) first");
		}
		if (state.dns_domain.empty() && state.tunnel_secret.empty() && !state.mdns_enabled) {
			throw InvalidInputException(
			    "mesh_discover: configure dns_domain, tunnel_secret, or mdns := true in CALL mesh_up(...)");
		}
		dns_domain = state.dns_domain;
		dns_srv_name = state.dns_srv_name;
		tunnel_secret = state.tunnel_secret;
		tunnel_tag = state.tunnel_tag;
		tunnel_self_ip = state.tunnel_self_ip;
		tunnel_port = state.tunnel_port;
		mdns_enabled = state.mdns_enabled;
		mdns_svc = state.mdns_service;
		self_id = state.node_id;
		default_port = state.dns_port;
		cluster_token = state.cluster_token;
	}

	vector<vector<Value>> rows;

	// 1) DNS SRV discovery (Kubernetes headless Service / custom SRV)
	if (!dns_domain.empty()) {
		auto resolver = GetOrCreateDnsResolver(state);
		vector<string> candidates;
		if (!dns_srv_name.empty()) {
			candidates.push_back(dns_srv_name);
		} else {
			candidates.push_back("_quack-mesh._tcp." + dns_domain);
			candidates.push_back(dns_domain);
		}

		quack_mesh::DnsSrvResult srv_res;
		for (const auto &qname : candidates) {
			srv_res = resolver->ResolveSrv(qname);
			if (srv_res.found && !srv_res.records.empty()) {
				break;
			}
		}

		if (srv_res.found && !srv_res.records.empty()) {
			for (const auto &rec : srv_res.records) {
				string peer_id;
				string err;
				if (!quack_mesh::DnsNodeIdFromFqdn(rec.target, dns_domain, peer_id, err)) {
					continue;
				}
				if (peer_id == self_id) {
					continue;
				}
				const uint16_t port = rec.port > 0 ? rec.port : default_port;
				string fqdn;
				if (!quack_mesh::BuildDnsFqdnForNode(peer_id, dns_domain, fqdn, err)) {
					continue;
				}
				string status = "DISCOVERED";
				{
					std::lock_guard<std::mutex> guard(state.mu);
					if (state.revocations.find(peer_id) != state.revocations.end()) {
						status = "REVOKED";
					} else {
						auto it = state.links.find(peer_id);
						if (it != state.links.end()) {
							status = (it->second.source == "paired") ? "PAIRED" : "KNOWN";
						} else {
							size_t dyn_cnt = 0;
							for (const auto &kv : state.links) {
								if (kv.second.source != "paired") {
									++dyn_cnt;
								}
							}
							if (dyn_cnt >= state.max_dynamic_links) {
								status = "LIMIT_REACHED";
							} else {
								MeshPeerLink link;
								link.peer_id = peer_id;
								link.uri = quack_mesh::BuildDnsPeerUri(fqdn, port);
								link.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(peer_id);
								link.state = "UP";
								link.source = "srv";
								link.outbound_token = cluster_token;
								link.last_ok_ms = NowEpochMs();
								state.links[peer_id] = std::move(link);
								RecomputeRoutingTableLocked(state);
							}
						}
					}
				}
				rows.push_back({Value(peer_id), Value(fqdn), Value::INTEGER(static_cast<int32_t>(port)), Value("srv"),
				                Value(status)});
			}
		}
	}

	// 2) erpl_tunnel discovery (mesh backends only: tailscale / netbird; SSH has no peer directory)
	if (!tunnel_secret.empty()) {
		string tbackend;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			tbackend = state.tunnel_backend;
		}
		if (tbackend == "tailscale" || tbackend == "netbird") {
			// NetBird manages access groups server-side and returns empty tags from tunnel_peers().
			const string eff_tag = (tbackend == "netbird") ? "" : tunnel_tag;
			const auto raw_peers = QueryRawTunnelPeers(db, tunnel_secret, eff_tag, /*online_only=*/true);
			for (const auto &rp : raw_peers) {
				quack_mesh::TunnelPeerCandidate cand{rp.backend, rp.host_name, rp.dns_name, rp.mesh_ip, rp.tags,
				                                     rp.online};
				string dial_target;
				if (!quack_mesh::MatchesTunnelPeerFilter(cand, eff_tag, self_id, tunnel_self_ip, dial_target)) {
					continue;
				}
				const string peer_id = rp.host_name;
				const string host_fmt =
				    (dial_target.find(':') != string::npos && dial_target.front() != '[') ? ("[" + dial_target + "]")
				                                                                          : dial_target;
				const string remote_uri =
				    StringUtil::Format("quack:%s:%u", host_fmt, static_cast<unsigned>(tunnel_port));
				string status = "DISCOVERED";
				bool is_revoked = false;
				bool is_paired_direct = false;
				bool already_known = false;
				{
					std::lock_guard<std::mutex> guard(state.mu);
					if (state.revocations.find(peer_id) != state.revocations.end()) {
						status = "REVOKED";
						is_revoked = true;
					} else {
						auto it = state.links.find(peer_id);
						if (it != state.links.end()) {
							if (it->second.source == "paired" && it->second.via_tunnel.empty()) {
								status = "PAIRED";
								is_paired_direct = true;
							} else if (it->second.tunnel_id >= 0) {
								status = "KNOWN";
								already_known = true;
							}
						}
					}
				}
				if (!is_revoked && !is_paired_direct) {
					bool at_limit = false;
					if (!already_known) {
						std::lock_guard<std::mutex> guard(state.mu);
						if (state.links.find(peer_id) == state.links.end()) {
							size_t dyn_cnt = 0;
							for (const auto &kv : state.links) {
								if (kv.second.source != "paired") {
									++dyn_cnt;
								}
							}
							at_limit = (dyn_cnt >= state.max_dynamic_links);
						}
					}
					if (at_limit) {
						status = "LIMIT_REACHED";
					} else try {
						auto imp = EnsureImportTunnel(db, state, peer_id, tunnel_secret, dial_target, tunnel_port);
						std::lock_guard<std::mutex> guard(state.mu);
						auto &link = state.links[peer_id];
						if (link.peer_id.empty()) {
							link.peer_id = peer_id;
							link.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(peer_id);
							link.source = "tunnel";
						}
						link.uri = imp.local_uri;
						link.remote_uri = remote_uri;
						link.via_tunnel = tunnel_secret;
						link.tunnel_id = imp.tunnel_id;
						link.disable_ssl = true;
						link.has_disable_ssl_override = true;
						if (link.outbound_token.empty()) {
							link.outbound_token = cluster_token;
						}
						link.state = "UP";
						link.last_ok_ms = NowEpochMs();
						RecomputeRoutingTableLocked(state);
						if (already_known) {
							status = "KNOWN";
						}
					} catch (const std::exception &ex) {
						status = string("ERROR: ") + SanitizeMeshError(ex.what());
					}
				}
				rows.push_back({Value(peer_id), Value(dial_target), Value::INTEGER(static_cast<int32_t>(tunnel_port)),
				                Value("tunnel"), Value(status)});
			}
		}
	}

	// 3) Local LAN mDNS / DNS-SD (_quack-mesh._tcp.local)
	if (mdns_enabled && mdns_svc) {
		const auto peers = mdns_svc->Browse(600);
		for (const auto &rec : peers) {
			if (rec.node_id.empty() || rec.node_id == self_id) {
				continue;
			}
			const string addr = !rec.ip.empty() ? rec.ip : rec.host;
			if (addr.empty() || rec.port == 0) {
				continue;
			}
			string status = "DISCOVERED";
			{
				std::lock_guard<std::mutex> guard(state.mu);
				if (state.revocations.find(rec.node_id) != state.revocations.end()) {
					status = "REVOKED";
				} else {
					auto it = state.links.find(rec.node_id);
					if (it != state.links.end()) {
						status = (it->second.source == "paired") ? "PAIRED" : "KNOWN";
					} else {
						size_t dyn_cnt = 0;
						for (const auto &kv : state.links) {
							if (kv.second.source != "paired") {
								++dyn_cnt;
							}
						}
						if (dyn_cnt >= state.max_dynamic_links) {
							status = "LIMIT_REACHED";
						} else {
							MeshPeerLink link;
							link.peer_id = rec.node_id;
							link.uri = quack_mesh::BuildDnsPeerUri(addr, rec.port);
							link.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(rec.node_id);
							link.state = "UP";
							link.source = "mdns";
							link.outbound_token = cluster_token;
							link.last_ok_ms = NowEpochMs();
							state.links[rec.node_id] = std::move(link);
							RecomputeRoutingTableLocked(state);
						}
					}
				}
			}
			rows.push_back({Value(rec.node_id), Value(addr), Value::INTEGER(static_cast<int32_t>(rec.port)),
			                Value("mdns"), Value(status)});
		}
	}

	SyncAttachedPeerCatalogs(db, state);
	return rows;
}

// ---------------------------------------------------------------------------
// mesh_up
// ---------------------------------------------------------------------------

/// Striped per-instance lifecycle mutex serializing `mesh_up` and `mesh_down` (L1 + M2)
/// without colliding with `state.lifecycle_mu` (which `Start/StopBackgroundGossipAgent` lock internally).
std::mutex &GetMeshControlLifecycleMutex(const MeshInstanceState &state) {
	static std::array<std::mutex, 64> stripes;
	return stripes[std::hash<const MeshInstanceState *>{}(&state) % stripes.size()];
}

unique_ptr<FunctionData> MeshUpBind(ClientContext &, TableFunctionBindInput &input,
                                    vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"node_id", "status", "pubkey", "fingerprint", "listen", "advertise"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshUpInit(ClientContext &context, TableFunctionInitInput &init_input) {
	const auto &input = init_input.bind_data->Cast<CallArgsBindData>();
	auto &state = GetMeshState(context);
	std::lock_guard<std::mutex> control_lifecycle_guard(GetMeshControlLifecycleMutex(state));
	const string req_catalog = GetStringParam(input, "state_catalog");
	const string req_node_id = GetStringParam(input, "node_id");
	const string req_listen = GetStringParam(input, "listen");
	const string req_advertise = GetStringParam(input, "advertise");
	const string req_join = GetStringParam(input, "join");

	// Upfront parameter validation BEFORE stopping gossip or mutating state (BUG-7 F6/F7/F14).
	if (!req_node_id.empty()) {
		ValidateNodeId(req_node_id, "mesh_up");
	}
	if (!req_listen.empty()) {
		ValidateMeshUri(req_listen, "mesh_up", "listen");
	}
	if (!req_advertise.empty()) {
		ValidateMeshUri(req_advertise, "mesh_up", "advertise");
	}

	const bool has_auth_mode_param = HasNamedParam(input, "auth_mode");
	const string req_auth_mode =
	    has_auth_mode_param ? GetStringParam(input, "auth_mode", "mesh_key")
	                        : GetMeshConfigString(context, "mesh_auth_mode", "mesh_key");
	quack_mesh::AuthMode parsed_auth_mode = quack_mesh::AuthMode::MESH_KEY;
	if (!quack_mesh::ParseAuthMode(req_auth_mode, parsed_auth_mode)) {
		throw InvalidInputException("mesh_up: invalid auth_mode '%s' (expected 'mesh_key' or 'quack_oauth')",
		                            req_auth_mode);
	}
	const string canonical_auth_mode = quack_mesh::AuthModeToString(parsed_auth_mode);

	const bool has_dns_domain_param = HasNamedParam(input, "dns_domain");
	const bool has_dns_port_param = HasNamedParam(input, "dns_port");
	const bool has_dns_trust_param = HasNamedParam(input, "dns_trust");
	const bool has_dns_srv_param = HasNamedParam(input, "dns_srv");
	const bool has_dns_srv_name_param = HasNamedParam(input, "dns_srv_name");
	const bool has_cluster_token_param = HasNamedParam(input, "cluster_token");
	const bool has_tunnel_secret_param = HasNamedParam(input, "tunnel_secret");
	const bool has_tunnel_tag_param = HasNamedParam(input, "tunnel_tag");
	const bool has_tunnel_port_param = HasNamedParam(input, "tunnel_port");
	const bool has_tunnel_remote_port_param = HasNamedParam(input, "tunnel_remote_port");
	const bool has_mdns_param = HasNamedParam(input, "mdns");
	const bool has_admin_pubkey_param = HasNamedParam(input, "admin_pubkey");
	const string req_admin_pubkey_raw = has_admin_pubkey_param ? GetStringParam(input, "admin_pubkey") : "";
	const bool req_admin_self = (req_admin_pubkey_raw == "self");
	const string req_admin_pubkey = req_admin_self ? "" : req_admin_pubkey_raw;
	if (!req_admin_pubkey.empty()) {
		std::vector<uint8_t> decoded_admin;
		if (!quack_mesh::Base64UrlDecode(req_admin_pubkey, decoded_admin) ||
		    decoded_admin.size() != quack_mesh::kEd25519PublicKeyBytes) {
			throw InvalidInputException(
			    "mesh_up: invalid admin_pubkey (expected 'self' or base64url-encoded 32-byte Ed25519 public key)");
		}
	}
	const bool has_disable_ssl_param = HasNamedParam(input, "disable_ssl");
	const bool has_pull_interval_param = HasNamedParam(input, "pull_interval");

	if (has_pull_interval_param) {
		const int64_t raw_ms =
		    IntervalToMs(input.named_parameters.at(Identifier("pull_interval")).GetValue<interval_t>());
		if (raw_ms < 0) {
			throw InvalidInputException("mesh_up: pull_interval must be >= 0");
		}
	}

	string req_dns_domain;
	if (has_dns_domain_param) {
		const string raw_domain = GetStringParam(input, "dns_domain");
		string norm_err;
		if (!raw_domain.empty() && !quack_mesh::NormalizeDnsDomain(raw_domain, req_dns_domain, norm_err)) {
			throw InvalidInputException("mesh_up: invalid dns_domain '%s': %s", raw_domain, norm_err);
		}
	}
	int64_t req_dns_port = 0;
	if (has_dns_port_param) {
		req_dns_port = input.named_parameters.at(Identifier("dns_port")).GetValue<int64_t>();
		if (req_dns_port <= 0 || req_dns_port > 65535) {
			throw InvalidInputException("mesh_up: invalid dns_port %lld (expected 1..65535)",
			                            static_cast<long long>(req_dns_port));
		}
	}
	const string req_dns_trust = has_dns_trust_param ? GetStringParam(input, "dns_trust") : "";
	const bool req_dns_srv = has_dns_srv_param ? GetBoolParam(input, "dns_srv", false) : false;
	const string req_dns_srv_name = has_dns_srv_name_param ? GetStringParam(input, "dns_srv_name") : "";
	const string req_cluster_token = has_cluster_token_param ? GetStringParam(input, "cluster_token") : "";
	const string req_tunnel_secret = has_tunnel_secret_param ? GetStringParam(input, "tunnel_secret") : "";
	const string req_tunnel_tag =
	    has_tunnel_tag_param ? quack_mesh::NormalizeTunnelTag(GetStringParam(input, "tunnel_tag")) : "tag:quack-tunnel";
	int64_t req_tunnel_port = 0;
	if (has_tunnel_port_param) {
		req_tunnel_port = input.named_parameters.at(Identifier("tunnel_port")).GetValue<int64_t>();
		if (req_tunnel_port <= 0 || req_tunnel_port > 65535) {
			throw InvalidInputException("mesh_up: invalid tunnel_port %lld (expected 1..65535)",
			                            static_cast<long long>(req_tunnel_port));
		}
	}
	int64_t req_tunnel_remote_port = -1;
	if (has_tunnel_remote_port_param) {
		req_tunnel_remote_port = input.named_parameters.at(Identifier("tunnel_remote_port")).GetValue<int64_t>();
		if (req_tunnel_remote_port < 0 || req_tunnel_remote_port > 65535) {
			throw InvalidInputException("mesh_up: invalid tunnel_remote_port %lld (expected 0..65535)",
			                            static_cast<long long>(req_tunnel_remote_port));
		}
	}
	const bool req_mdns = has_mdns_param ? GetBoolParam(input, "mdns", false) : false;
	const bool req_host_managed_listener = GetBoolParam(input, "host_managed_listener", false);
	const bool req_host_managed_export = GetBoolParam(input, "host_managed_export", false);

	const string ssl_cert = GetStringParam(input, "ssl_cert_file");
	const string ssl_key = GetStringParam(input, "ssl_key_file");
	const string ssl_ca = GetStringParam(input, "ssl_ca_file");
	const bool default_disable_ssl = ssl_cert.empty() && ssl_key.empty();
	const bool req_disable_ssl = GetBoolParam(input, "disable_ssl", default_disable_ssl);

	// Resolve target state_catalog into locals first (do NOT mutate state yet).
	string target_catalog;
	bool target_in_memory = true;
	{
		auto &db_mgr = DatabaseManager::Get(context);
		string cat_req = req_catalog.empty() ? db_mgr.GetDefaultDatabase(context).GetIdentifierName() : req_catalog;
		auto attached = db_mgr.GetDatabase(context, Identifier(cat_req));
		if (!attached) {
			throw InvalidInputException("quack_mesh: state_catalog '%s' is not attached", cat_req);
		}
		target_catalog = attached->GetName().GetIdentifierName();
		target_in_memory = attached->GetStorageManager().InMemory();
	}

	bool was_initialized = false;
	string prev_state_catalog;
	string prev_node_id;
	string prev_cluster_token;
	string prev_dns_trust;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		was_initialized = state.initialized;
		prev_state_catalog = state.state_catalog;
		prev_node_id = state.node_id;
		prev_cluster_token = state.cluster_token;
		prev_dns_trust = state.dns_trust;
	}
	if (was_initialized && prev_state_catalog == target_catalog && !req_node_id.empty() &&
	    req_node_id != prev_node_id) {
		throw InvalidInputException("mesh_up: catalog '%s' is already initialized as node '%s'", target_catalog,
		                            prev_node_id);
	}

	// Read-only peek of persisted config so ALL validation runs BEFORE stopping gossip or mutating state.
	MeshPersistedConfigPreview persisted;
	const bool has_persisted = PeekPersistedConfig(context, target_catalog, persisted);
	if (has_persisted) {
		if (!req_node_id.empty() && req_node_id != persisted.node_id) {
			throw InvalidInputException("mesh_up: catalog '%s' is already initialized as node '%s'", target_catalog,
			                            persisted.node_id);
		}
	} else if (req_node_id.empty()) {
		throw InvalidInputException(
		    "mesh_up: no existing _quack_mesh.config in catalog '%s'; pass node_id and advertise to bootstrap",
		    target_catalog);
	}

	// Compute ALL effective configuration values into locals and validate fail-closed BEFORE any mutation.
	const string eff_listen = !req_listen.empty() ? req_listen : (has_persisted ? persisted.listen : "");
	const string eff_advertise =
	    !req_advertise.empty() ? req_advertise : (has_persisted ? persisted.advertise : eff_listen);
	const string eff_ssl_cert = !ssl_cert.empty() ? ssl_cert : (has_persisted ? persisted.ssl_cert_file : "");
	const string eff_ssl_key = !ssl_key.empty() ? ssl_key : (has_persisted ? persisted.ssl_key_file : "");
	const string eff_ssl_ca = !ssl_ca.empty() ? ssl_ca : (has_persisted ? persisted.ssl_ca_file : "");
	const bool eff_disable_ssl = (has_disable_ssl_param || !ssl_cert.empty() || !ssl_key.empty() || !has_persisted)
	                                 ? req_disable_ssl
	                                 : persisted.disable_ssl;

	// BUG-7 (F6): Check TLS config against effective requested listen & disable_ssl AND verify files exist!
	if (!eff_disable_ssl && !eff_listen.empty() && !req_host_managed_listener) {
		if (eff_ssl_cert.empty() || eff_ssl_key.empty()) {
			throw InvalidInputException(
			    "MESH_TLS_CONFIG_MISSING: disable_ssl=false requires ssl_cert_file and ssl_key_file");
		}
		ValidateReadableFile(eff_ssl_cert, "ssl_cert_file");
		ValidateReadableFile(eff_ssl_key, "ssl_key_file");
	}
	if (!eff_ssl_ca.empty()) {
		ValidateReadableFile(eff_ssl_ca, "ssl_ca_file");
	}

	string eff_dns_domain = has_dns_domain_param ? req_dns_domain : (has_persisted ? persisted.dns_domain : "");
	uint16_t eff_dns_port = has_persisted ? persisted.dns_port : 9494;
	if (has_dns_port_param) {
		eff_dns_port = static_cast<uint16_t>(req_dns_port);
	} else if (!has_persisted || (has_dns_domain_param && eff_dns_port == 9494)) {
		eff_dns_port = InferPortFromUri(eff_listen, eff_dns_port);
	}
	string eff_dns_trust = has_dns_trust_param ? req_dns_trust : (has_persisted ? persisted.dns_trust : "auto");
	bool eff_dns_srv = has_dns_srv_param ? req_dns_srv : (has_persisted ? persisted.dns_srv : false);
	string eff_dns_srv_name = has_dns_srv_name_param ? req_dns_srv_name : (has_persisted ? persisted.dns_srv_name : "");
	string eff_tunnel_secret =
	    has_tunnel_secret_param ? req_tunnel_secret : (has_persisted ? persisted.tunnel_secret : "");
	string eff_tunnel_tag =
	    has_tunnel_tag_param ? req_tunnel_tag : (has_persisted ? persisted.tunnel_tag : "tag:quack-tunnel");
	uint16_t eff_tunnel_port = has_persisted ? persisted.tunnel_port : 9494;
	if (has_tunnel_port_param) {
		eff_tunnel_port = static_cast<uint16_t>(req_tunnel_port);
	} else if (!has_persisted || (has_tunnel_secret_param && eff_tunnel_port == 9494)) {
		eff_tunnel_port = InferPortFromUri(eff_listen, eff_tunnel_port);
	}
	int32_t eff_tunnel_remote_port = has_tunnel_remote_port_param
	                                     ? static_cast<int32_t>(req_tunnel_remote_port)
	                                     : (has_persisted ? persisted.tunnel_remote_port : -1);
	bool eff_mdns_enabled = has_mdns_param ? req_mdns : (has_persisted ? persisted.mdns_enabled : false);
	string eff_cluster_token =
	    has_cluster_token_param ? req_cluster_token : (has_persisted ? persisted.cluster_token : "");
	string eff_auth_mode = (!req_node_id.empty() && (!has_persisted || has_auth_mode_param))
	                           ? canonical_auth_mode
	                           : (has_persisted ? persisted.auth_mode : canonical_auth_mode);
	if (!has_dns_trust_param) {
		// When explicitly switching auth_mode or cluster_token on an existing node without pinning dns_trust,
		// re-derive the default trust mode cleanly instead of keeping a stale mode from an earlier mesh_up.
		if (has_auth_mode_param && eff_auth_mode == "quack_oauth") {
			eff_dns_trust = "auto";
			if (!has_cluster_token_param) {
				eff_cluster_token.clear();
			}
		} else if (has_cluster_token_param && !eff_cluster_token.empty() && eff_auth_mode != "quack_oauth") {
			eff_dns_trust = "auto";
		}
	}
	if (has_dns_trust_param && !has_cluster_token_param &&
	    (StringUtil::Lower(req_dns_trust) == "dns_txt" || StringUtil::Lower(req_dns_trust) == "network" ||
	     StringUtil::Lower(req_dns_trust) == "oauth")) {
		// Explicit envelope-trust reconfig without cluster_token should not keep requiring an old cluster_token.
		eff_cluster_token.clear();
	}
	if (has_persisted && has_admin_pubkey_param && !persisted.admin_pubkey_b64.empty()) {
		const bool matches_self = req_admin_self && persisted.admin_pubkey_b64 == persisted.pubkey_b64;
		if (!matches_self && req_admin_pubkey != persisted.admin_pubkey_b64) {
			throw InvalidInputException(
			    "mesh_up: conflicting admin_pubkey for existing node '%s' (cannot change mesh admin authority on "
			    "restart)",
			    persisted.node_id);
		}
	}
	ValidateFlatDnsTrust(eff_dns_domain, eff_tunnel_secret, eff_mdns_enabled, eff_auth_mode, eff_cluster_token,
	                     eff_dns_trust);

	// Fail closed BEFORE stopping gossip or mutating state on disk if erpl_tunnel is requested but not loaded.
	string eff_tunnel_backend;
	if (!eff_tunnel_secret.empty()) {
		EnsureErplTunnelLoaded(*context.db);
		eff_tunnel_backend = GetTunnelSecretBackend(context, eff_tunnel_secret);
	}

	// All validation succeeded! Now stop gossip and perform transactional startup/reconfiguration.
	StopBackgroundGossipAgent(state);

	bool wrote_config = false;
	const bool is_fresh_bootstrap = !has_persisted;
	try {
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.owner_db = context.db.get();
		}
		ResetOwnerTxManager(state);
		state.state_catalog = target_catalog;
		state.state_in_memory = target_in_memory;
		const bool loaded = has_persisted ? LoadStateFromSql(context, state) : false;
		if (loaded) {
			// Migrate pre-slice schemas (e.g. missing config.admin_pubkey) before any PersistConfigRow call.
			EnsureMeshSchema(*context.db, state);
		}

		state.ssl_cert_file = eff_ssl_cert;
		state.ssl_key_file = eff_ssl_key;
		state.ssl_ca_file = eff_ssl_ca;
		state.disable_ssl = eff_disable_ssl;

		if (!state.ssl_ca_file.empty()) {
			if (!Settings::Get<LockConfigurationSetting>(*context.db)) {
				EnsureQuackExtensionLoaded(*context.db);
				Connection ca_conn(*context.db);
				InvokeMeshHostConnectionMarker(state, ca_conn);
				ca_conn.Query("SET GLOBAL ca_cert_file = " + SqlQuote(state.ssl_ca_file) +
				              "; SET GLOBAL enable_server_cert_verification = true;");
			}
			SetEnvCompat("SSL_CERT_FILE", state.ssl_ca_file.c_str());
			SetEnvCompat("CURL_CA_BUNDLE", state.ssl_ca_file.c_str());
		}
		state.started_at_ms = NowEpochMs();
		const bool has_paired_links = std::any_of(state.links.begin(), state.links.end(),
		                                          [](const auto &kv) { return kv.second.source == "paired"; });
		const bool has_flat_discovery = !eff_dns_domain.empty() || !eff_tunnel_secret.empty() || eff_mdns_enabled;
		if (has_pull_interval_param) {
			const int64_t raw_ms =
			    IntervalToMs(input.named_parameters.at(Identifier("pull_interval")).GetValue<interval_t>());
			state.pull_interval_ms = raw_ms <= 0 ? 0 : std::max<int64_t>(200, raw_ms);
		} else if (has_flat_discovery && !has_paired_links) {
			// Standard/provider-native discovery modes default to 0s idle gossip (0 bytes/sec).
			state.pull_interval_ms = 0;
		} else if (!loaded && state.pull_interval_ms <= 0) {
			state.pull_interval_ms = 5000;
		} else if (loaded && !has_flat_discovery && state.pull_interval_ms <= 0) {
			state.pull_interval_ms = 5000;
		}

		const bool dns_config_changed =
		    (state.dns_domain != eff_dns_domain) || (state.dns_trust != eff_dns_trust);
		const bool cluster_auth_changed =
		    (prev_cluster_token != eff_cluster_token) || (prev_dns_trust != eff_dns_trust) ||
		    (state.cluster_token != eff_cluster_token) || (state.dns_trust != eff_dns_trust);
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.dns_domain = std::move(eff_dns_domain);
			state.dns_port = eff_dns_port;
			state.dns_trust = std::move(eff_dns_trust);
			state.dns_srv = eff_dns_srv;
			state.dns_srv_name = std::move(eff_dns_srv_name);
			state.tunnel_secret = std::move(eff_tunnel_secret);
			state.tunnel_tag = std::move(eff_tunnel_tag);
			state.tunnel_port = eff_tunnel_port;
			state.tunnel_remote_port = eff_tunnel_remote_port;
			state.tunnel_backend = std::move(eff_tunnel_backend);
			state.mdns_enabled = eff_mdns_enabled;
			state.host_managed_listener = req_host_managed_listener;
			state.host_managed_export = req_host_managed_export;
			state.cluster_token = std::move(eff_cluster_token);
			RefreshLazyDiscoveryFlagLocked(state);
			// M4: Invalidate cached CLUSTER sessions whenever cluster_token or dns_trust changes.
			if (cluster_auth_changed) {
				for (auto it = state.auth_sessions.begin(); it != state.auth_sessions.end();) {
					if (it->second.kind == MeshAuthSession::Kind::CLUSTER) {
						it = state.auth_sessions.erase(it);
					} else {
						++it;
					}
				}
			}
		}
		if (dns_config_changed) {
			ClearDnsCache(state);
		}

		// Shared one-way unmanaged -> managed upgrade helper (fails closed if any existing revocation or
		// key-only tombstone would be dropped/resurrected on reload under the new admin_pubkey).
		// Runs under state.mu for identity snapshot + check + mutation; returns rollback closure on SQL failure.
		std::vector<quack_mesh::RevocationRecord> prev_rev_records_snapshot;
		string prev_admin_pubkey_snapshot;
		bool admin_upgrade_applied = false;
		auto rollback_admin_upgrade = [&]() {
			if (!admin_upgrade_applied) {
				return;
			}
			std::lock_guard<std::mutex> guard(state.mu);
			state.admin_pubkey_b64 = std::move(prev_admin_pubkey_snapshot);
			state.revocation_records = std::move(prev_rev_records_snapshot);
			admin_upgrade_applied = false;
		};
		auto apply_admin_upgrade = [&]() -> bool {
			if (!has_admin_pubkey_param) {
				return false;
			}
			vector<quack_mesh::RevocationRecord> resigned_revs;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				if (!state.admin_pubkey_b64.empty()) {
					return false;
				}
				const string target_admin_pub = req_admin_self ? state.identity_pubkey_b64 : req_admin_pubkey;
				if (target_admin_pub.empty()) {
					throw InvalidInputException(
					    "mesh_up: cannot set admin_pubkey := 'self' when local identity public key is empty");
				}
				if (state.revoked_pubkeys.count(target_admin_pub) > 0) {
					throw InvalidInputException(
					    "mesh_up: cannot upgrade to a revoked public key as admin_pubkey");
				}
				const bool is_self_admin = (target_admin_pub == state.identity_pubkey_b64);
				// Verify every active revocation/tombstone is compatible with target_admin_pub.
				std::unordered_set<string> covered_nodes;
				std::unordered_set<string> covered_pubkeys;
				for (const auto &rev : state.revocation_records) {
					// LoadStateFromSql only loads _quack_mesh.revoked_pubkeys in unmanaged mode, so any
					// key-only tombstone (not backed by state.revocations) would vanish on reload in managed mode.
					if (rev.revoked_node_id.empty() || state.revocations.count(rev.revoked_node_id) == 0) {
						throw InvalidInputException(
						    "mesh_up: cannot upgrade to admin_pubkey while key-only revoked_pubkeys tombstone "
						    "exists for '%s' (would be dropped on reload)",
						    rev.revoked_pubkey);
					}
					const bool verifies_new = quack_mesh::VerifyRevocationSignature(rev, target_admin_pub);
					if (verifies_new) {
						covered_nodes.insert(rev.revoked_node_id);
						if (!rev.revoked_pubkey.empty()) {
							covered_pubkeys.insert(rev.revoked_pubkey);
						}
					} else if (is_self_admin && rev.issuer_id == state.node_id && state.identity_keys) {
						quack_mesh::RevocationRecord updated = rev;
						updated.issuer_sig.clear();
						string sign_err;
						if (!quack_mesh::SignRevocation(updated, state.identity_keys->private_key, sign_err)) {
							throw InvalidInputException(
							    "mesh_up: failed to re-sign local revocation during admin_pubkey upgrade: %s",
							    sign_err);
						}
						covered_nodes.insert(updated.revoked_node_id);
						if (!updated.revoked_pubkey.empty()) {
							covered_pubkeys.insert(updated.revoked_pubkey);
						}
						resigned_revs.push_back(std::move(updated));
					} else {
						throw InvalidInputException(
						    "mesh_up: cannot upgrade to admin_pubkey while incompatible revocation exists for "
						    "'%s' (would be dropped on reload)",
						    rev.revoked_node_id);
					}
				}
				for (const auto &kv : state.revocations) {
					if (covered_nodes.count(kv.first) == 0) {
						throw InvalidInputException(
						    "mesh_up: cannot upgrade to admin_pubkey while unverified revocation exists for '%s'",
						    kv.first);
					}
				}
				for (const auto &pk : state.revoked_pubkeys) {
					if (covered_pubkeys.count(pk) == 0) {
						throw InvalidInputException(
						    "mesh_up: cannot upgrade to admin_pubkey while unverified revoked pubkey tombstone "
						    "exists");
					}
				}
				// Snapshot before committing in-memory mutation so SQL failure can roll back cleanly.
				prev_admin_pubkey_snapshot = state.admin_pubkey_b64;
				prev_rev_records_snapshot = state.revocation_records;
				for (const auto &up : resigned_revs) {
					for (auto &rec : state.revocation_records) {
						if (rec.revoked_node_id == up.revoked_node_id && rec.issuer_id == state.node_id) {
							rec.issuer_sig = up.issuer_sig;
						}
					}
				}
				state.admin_pubkey_b64 = target_admin_pub;
				admin_upgrade_applied = true;
			}
			try {
				for (const auto &up : resigned_revs) {
					PersistRevocationRow(*context.db, state, up.revoked_node_id, up.revoked_pubkey, up.revoked_at_ms,
					                     up.reason, up.issuer_id, up.issuer_sig);
				}
			} catch (...) {
				rollback_admin_upgrade();
				throw;
			}
			return true;
		};

		if (req_node_id.empty()) {
			// Zero-arg restart recovery: CALL mesh_up()
			const bool upgraded_admin = apply_admin_upgrade();
			try {
				if (!req_listen.empty()) {
					if (!state.host_managed_listener && state.serving &&
					    (req_listen != state.listen || !ssl_cert.empty())) {
						StopQuackListener(*context.db, state);
					}
					state.listen = req_listen;
				}
				if (!req_advertise.empty()) {
					state.advertise = req_advertise;
				}
				if (!state.listen.empty() && !state.host_managed_listener) {
					StartQuackListener(context, state, state.ssl_cert_file, state.ssl_key_file);
				}
				if (has_cluster_token_param || has_dns_trust_param) {
					PersistClusterTokenSecret(context, state);
				}
				if (upgraded_admin || has_dns_domain_param || has_dns_port_param || has_dns_trust_param ||
				    has_dns_srv_param || has_dns_srv_name_param || has_pull_interval_param || has_tunnel_secret_param ||
				    has_tunnel_tag_param || has_tunnel_port_param || has_tunnel_remote_port_param || has_mdns_param ||
				    !req_listen.empty() || !req_advertise.empty()) {
					PersistConfigRow(*context.db, state, NowEpochMs());
					admin_upgrade_applied = false; // committed to SQL; do not roll back memory afterwards
				}
			} catch (...) {
				rollback_admin_upgrade();
				throw;
			}
		} else if (loaded && state.node_id == req_node_id) {
			apply_admin_upgrade();
			try {
				if (!req_listen.empty()) {
					if (!state.host_managed_listener && state.serving &&
					    (req_listen != state.listen || !ssl_cert.empty())) {
						StopQuackListener(*context.db, state);
					}
					state.listen = req_listen;
				}
				if (!req_advertise.empty()) {
					state.advertise = req_advertise;
				}
				if (has_auth_mode_param) {
					state.auth_mode = canonical_auth_mode;
				}
				if (!state.listen.empty() && !state.host_managed_listener) {
					StartQuackListener(context, state, state.ssl_cert_file, state.ssl_key_file);
				}
				PersistClusterTokenSecret(context, state);
				PersistConfigRow(*context.db, state, NowEpochMs());
				admin_upgrade_applied = false;
			} catch (...) {
				rollback_admin_upgrade();
				throw;
			}
		} else {
			// BUG-7 (F2): On initial bootstrap, bind Quack listener BEFORE persisting _quack_mesh.config
			// or setting state.initialized = true so port-in-use errors never brick the database!
			state.listen = eff_listen;
			if (!state.listen.empty() && !state.host_managed_listener) {
				StartQuackListener(context, state, state.ssl_cert_file, state.ssl_key_file);
			}

			string err;
			auto gen_keys = std::make_shared<quack_mesh::Ed25519KeyPair>();
			if (!quack_mesh::GenerateEd25519KeyPair(*gen_keys, err)) {
				throw InternalException("mesh_up: Ed25519 keygen failed: %s", err);
			}
			EnsureMeshSchema(*context.db, state);
			{
				std::lock_guard<std::mutex> guard(state.mu);
				// Clear any stale in-memory state from a prior dropped node in the same DatabaseInstance.
				state.links.clear();
				state.invites.clear();
				state.pending_peers.clear();
				state.revocations.clear();
				state.revoked_pubkeys.clear();
				state.revocation_records.clear();
				state.lsdb.clear();
				state.auth_sessions.clear();
				state.auth_session_order.clear();
				state.prev_identity_keys_history.clear();
				state.prev_identity_pubkey_b64.clear();
				state.key_rotated_at_ms = 0;
				state.key_rotation_sig.clear();
				state.key_rotation_chain.clear();
				state.node_id = req_node_id;
				state.listen = eff_listen;
				state.advertise = eff_advertise;
				state.epoch = 1;
				state.lsa_seq = 0;
				state.auth_mode = canonical_auth_mode;
				state.identity_pubkey_b64 =
				    quack_mesh::Base64UrlEncode(gen_keys->public_key.data(), gen_keys->public_key.size());
				state.admin_pubkey_b64 = req_admin_self ? state.identity_pubkey_b64 : req_admin_pubkey;
				state.identity_fingerprint = quack_mesh::KeyFingerprintSha256(gen_keys->public_key);
				state.identity_keys = std::move(gen_keys);
				RecomputeRoutingTableLocked(state);
			}

			PersistIdentitySecret(context, state);
			PersistClusterTokenSecret(context, state);
			PersistConfigRow(*context.db, state, NowEpochMs());
			wrote_config = true;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				state.initialized = true;
			}
		}

		EnsureMeshSchema(*context.db, state);
		PublishSelfLsa(*context.db, state);

		if (!state.listen.empty()) {
			// Auto-export local Quack listener via erpl_tunnel when tunnel_secret is configured.
			if (!state.tunnel_secret.empty() && !state.host_managed_export) {
				string lhost = "127.0.0.1";
				uint16_t lport = state.tunnel_port;
				string perr;
				if (quack_mesh::ParseQuackHostPort(state.listen, lhost, lport, perr)) {
					if (lhost == "0.0.0.0" || lhost == "::" || lhost.empty()) {
						lhost = "127.0.0.1";
					}
				}
				const int32_t exp_remote_port =
				    state.tunnel_remote_port >= 0 ? state.tunnel_remote_port : static_cast<int32_t>(lport);
				auto exp = ExportViaTunnel(*context.db, state, state.tunnel_secret, state.tunnel_backend, lhost, lport,
				                           exp_remote_port);
				state.tunnel_self_ip = exp.self_mesh_ip;
				if (req_advertise.empty() && !exp.advertise_uri.empty()) {
					state.advertise = exp.advertise_uri;
					PersistConfigRow(*context.db, state, NowEpochMs());
					// Re-publish self LSA with the tunnel mesh advertise URI instead of 127.0.0.1.
					PublishSelfLsa(*context.db, state);
				}
			}
		}

		// Re-open persisted via_tunnel links transparently on restart (including client-only listen := '' hubs).
		{
			vector<MeshPeerLink> snapshot;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				for (const auto &kv : state.links) {
					snapshot.push_back(kv.second);
				}
			}
			for (const auto &link : snapshot) {
				MeshPeerLink updated = link;
				if (!link.via_tunnel.empty() && !link.remote_uri.empty()) {
					try {
						string rhost;
						uint16_t rport = 0;
						string perr;
						if (quack_mesh::ParseQuackHostPort(link.remote_uri, rhost, rport, perr)) {
							auto imp =
							    EnsureImportTunnel(*context.db, state, link.peer_id, link.via_tunnel, rhost, rport);
							std::lock_guard<std::mutex> guard(state.mu);
							auto it = state.links.find(link.peer_id);
							if (it != state.links.end()) {
								it->second.uri = imp.local_uri;
								it->second.tunnel_id = imp.tunnel_id;
								it->second.disable_ssl = true;
								it->second.has_disable_ssl_override = true;
								updated = it->second;
							}
						}
					} catch (...) {
						// Best-effort on startup; mesh_doctor() reports tunnel health.
					}
				}
				if (!state.listen.empty()) {
					PersistPeerSecrets(context, state, updated);
				}
			}
		}

		if (state.mdns_enabled) {
			StartMdnsService(state);
		}

		if (!req_join.empty()) {
			PerformJoin(context, state, req_join, 30000);
		}

		if (state.dns_srv && !state.dns_domain.empty()) {
			try {
				RunSrvDiscovery(*context.db, state);
			} catch (...) {
				// Best-effort on startup; peers may still be booting.
			}
		}

		ApplyQuackStreamingTuning(context, state);
		SyncAttachedPeerCatalogs(*context.db, state);
		StartBackgroundGossipAgent(*context.db, state);
	} catch (...) {
		if (is_fresh_bootstrap) {
			bool host_managed = false;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				host_managed = state.host_managed_listener;
				state.initialized = false;
				state.has_lazy_discovery.store(false, std::memory_order_release);
			}
			if (!host_managed) {
				StopQuackListener(*context.db, state);
			}
			CloseAllOwnerTxs(state);
			ShutdownTransportPool(state);
			StopMdnsService(state);
			CloseAllManagedTunnels(*context.db, state);
			if (wrote_config) {
				ClearConfigRow(*context.db, state);
			}
			std::lock_guard<std::mutex> guard(state.mu);
			state.initialized = false;
			state.serving = false;
			state.host_managed_listener = false;
			state.host_managed_export = false;
			state.node_id.clear();
			state.listen.clear();
			state.advertise.clear();
			state.identity_keys.reset();
			state.prev_identity_keys_history.clear();
			state.identity_pubkey_b64.clear();
			state.prev_identity_pubkey_b64.clear();
			state.admin_pubkey_b64.clear();
			state.key_rotation_sig.clear();
			state.key_rotation_chain.clear();
			state.identity_fingerprint.clear();
			state.links.clear();
			state.lsdb.clear();
			state.has_lazy_discovery.store(false, std::memory_order_release);
		} else if (!was_initialized) {
			// L1 (Pass A F5): Failed persisted restart must tear down listener, active owner txs,
			// transport pool, mDNS, and managed tunnels in the same B2/M2-safe order as mesh_down().
			bool host_managed = false;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				host_managed = state.host_managed_listener;
				state.initialized = false;
				state.has_lazy_discovery.store(false, std::memory_order_release);
			}
			if (!host_managed) {
				StopQuackListener(*context.db, state);
			}
			CloseAllOwnerTxs(state);
			ShutdownTransportPool(state);
			StopMdnsService(state);
			CloseAllManagedTunnels(*context.db, state);
			{
				std::lock_guard<std::mutex> guard(state.mu);
				state.host_managed_listener = false;
				state.host_managed_export = false;
			}
		} else {
			// Running node failed reconfiguration — keep gossip alive.
			bool still_init = false;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				still_init = state.initialized;
			}
			if (still_init) {
				StartBackgroundGossipAgent(*context.db, state);
			}
		}
		throw;
	}

	auto gs = make_uniq<VectorRowsGlobalState>();
	gs->rows.push_back({Value(state.node_id), Value("UP"), Value(state.identity_pubkey_b64),
	                    Value(state.identity_fingerprint), Value(state.listen), Value(state.advertise)});
	return std::move(gs);
}

// ---------------------------------------------------------------------------
// mesh_down
// ---------------------------------------------------------------------------

unique_ptr<FunctionData> MeshDownBind(ClientContext &, TableFunctionBindInput &input,
                                      vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"node_id", "status"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshDownInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	std::lock_guard<std::mutex> control_lifecycle_guard(GetMeshControlLifecycleMutex(state));

	// M2: Mark initialized = false under state.mu FIRST so concurrent queries/link ops cannot
	// recreate a transport pool or restart gossip after teardown starts.
	bool host_managed_listener = false;
	string node_id_snapshot;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		host_managed_listener = state.host_managed_listener;
		node_id_snapshot = state.node_id;
		state.initialized = false;
		state.auth_sessions.clear();
		state.auth_session_order.clear();
		state.has_lazy_discovery.store(false, std::memory_order_release);
	}

	// B2: Stop the Quack listener BEFORE CloseAllOwnerTxs so no new remote requests arrive and
	// paused in-tx streams unwind cleanly instead of stalling shutdown.
	if (!host_managed_listener) {
		StopQuackListener(*context.db, state);
	}
	CloseAllOwnerTxs(state);
	StopBackgroundGossipAgent(state);
	StopMdnsService(state);
	ShutdownTransportPool(state);
	CloseAllManagedTunnels(*context.db, state);
	ClearDnsCache(state);

	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.host_managed_listener = false;
		state.host_managed_export = false;
	}

	auto gs = make_uniq<VectorRowsGlobalState>();
	gs->rows.push_back({Value(node_id_snapshot), Value("DOWN")});
	return std::move(gs);
}

// ---------------------------------------------------------------------------
// mesh_invite
// ---------------------------------------------------------------------------

unique_ptr<FunctionData> MeshInviteBind(ClientContext &, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::TIMESTAMP, LogicalType::VARCHAR};
	names = {"token", "expires_at", "token_id"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshInviteInit(ClientContext &context, TableFunctionInitInput &init_input) {
	const auto &input = init_input.bind_data->Cast<CallArgsBindData>();
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException(
		    "MESH_NOT_READY: mesh_invite: node is not initialized; run CALL mesh_up(...) first");
	}

	int64_t ttl_ms = 15LL * 60LL * 1000LL;
	auto ttl_it = input.named_parameters.find(Identifier("ttl"));
	if (ttl_it != input.named_parameters.end() && !ttl_it->second.IsNull()) {
		ttl_ms = IntervalToMs(ttl_it->second.GetValue<interval_t>());
		if (ttl_ms <= 0) {
			throw InvalidInputException("mesh_invite: ttl must be positive");
		}
	}

	const bool reusable = GetBoolParam(input, "reusable", false);
	const bool ephemeral = GetBoolParam(input, "ephemeral", false);
	const bool auto_approve = GetBoolParam(input, "auto_approve", false);

	int32_t max_uses = reusable ? -1 : 1;
	auto max_it = input.named_parameters.find(Identifier("max_uses"));
	if (max_it != input.named_parameters.end() && !max_it->second.IsNull()) {
		max_uses = max_it->second.GetValue<int32_t>();
		if (max_uses <= 0) {
			throw InvalidInputException("mesh_invite: max_uses must be positive");
		}
	}

	vector<string> tags;
	auto tags_it = input.named_parameters.find(Identifier("tags"));
	if (tags_it != input.named_parameters.end() && !tags_it->second.IsNull()) {
		for (const auto &el : ListValue::GetChildren(tags_it->second)) {
			tags.push_back(el.ToString());
		}
	}

	const int64_t expires_ms = NowEpochMs() + ttl_ms;
	quack_mesh::InviteToken tok;
	tok.v = quack_mesh::kInviteTokenVersion;
	tok.inviter_id = state.node_id;
	tok.inviter_uri = state.advertise;
	tok.expires_ms = expires_ms;
	tok.reusable = reusable;
	tok.ephemeral = ephemeral;
	tok.auto_approve = auto_approve;
	tok.tags = tags;

	string encoded;
	string err;
	auto keys = SnapshotIdentityKeys(state);
	if (!keys || !quack_mesh::MintInviteToken(tok, *keys, encoded, err)) {
		throw InternalException("mesh_invite: failed to mint invite token: %s", err);
	}

	MeshInviteRecord rec;
	rec.token_id = tok.token_id;
	rec.secret_nonce = tok.secret_nonce;
	rec.expires_ms = expires_ms;
	rec.reusable = reusable;
	rec.remaining_uses = max_uses;
	rec.ephemeral = ephemeral;
	rec.auto_approve = auto_approve;
	rec.tags = tags;

	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.invites[rec.token_id] = rec;
	}
	PersistInviteSecret(context, state, rec);
	PersistInviteRow(*context.db, state, rec);

	auto gs = make_uniq<VectorRowsGlobalState>();
	gs->rows.push_back({Value(encoded), Value::TIMESTAMP(Timestamp::FromEpochMs(expires_ms)), Value(rec.token_id)});
	return std::move(gs);
}

// ---------------------------------------------------------------------------
// mesh_join
// ---------------------------------------------------------------------------

unique_ptr<FunctionData> MeshJoinBind(ClientContext &, TableFunctionBindInput &input,
                                      vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"node_id", "status"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshJoinInit(ClientContext &context, TableFunctionInitInput &init_input) {
	const auto &input = init_input.bind_data->Cast<CallArgsBindData>();
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException("MESH_NOT_READY: mesh_join: node is not initialized; run CALL mesh_up(...) first");
	}
	if (input.inputs.empty() || input.inputs[0].IsNull()) {
		throw InvalidInputException("mesh_join: token argument is required");
	}
	const string token_str = input.inputs[0].ToString();
	if (token_str.empty()) {
		throw InvalidInputException("mesh_join: token argument must not be empty");
	}
	int64_t timeout_ms = 30000;
	auto to_it = input.named_parameters.find(Identifier("timeout_ms"));
	if (to_it != input.named_parameters.end() && !to_it->second.IsNull()) {
		timeout_ms = to_it->second.GetValue<int64_t>();
		if (timeout_ms < 0) {
			throw InvalidInputException("mesh_join: timeout_ms must be >= 0");
		}
	}

	const string via_tunnel = GetStringParam(input, "via_tunnel");
	PerformJoin(context, state, token_str, timeout_ms, via_tunnel);

	auto gs = make_uniq<VectorRowsGlobalState>();
	gs->rows.push_back({Value(state.node_id), Value("APPROVED")});
	return std::move(gs);
}

// ---------------------------------------------------------------------------
// mesh_pending / mesh_approve / mesh_reject
// ---------------------------------------------------------------------------

unique_ptr<FunctionData> MeshPendingBind(ClientContext &, TableFunctionBindInput &input,
                                         vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::TIMESTAMP,
	                LogicalType::VARCHAR};
	names = {"node_id", "pubkey", "advertise_uri", "requested_at", "status"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshPendingInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	auto gs = make_uniq<VectorRowsGlobalState>();
	std::lock_guard<std::mutex> guard(state.mu);
	for (const auto &kv : state.pending_peers) {
		if (kv.second.status == "PENDING") {
			gs->rows.push_back({Value(kv.second.node_id), Value(kv.second.pubkey), Value(kv.second.advertise_uri),
			                    Value::TIMESTAMP(Timestamp::FromEpochMs(kv.second.requested_at_ms)),
			                    Value(kv.second.status)});
		}
	}
	return std::move(gs);
}

unique_ptr<FunctionData> MeshApproveBind(ClientContext &, TableFunctionBindInput &input,
                                         vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"node_id", "status"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshApproveInit(ClientContext &context, TableFunctionInitInput &init_input) {
	const auto &input = init_input.bind_data->Cast<CallArgsBindData>();
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException(
		    "MESH_NOT_READY: mesh_approve: node is not initialized; run CALL mesh_up(...) first");
	}
	if (input.inputs.empty() || input.inputs[0].IsNull()) {
		throw InvalidInputException("mesh_approve: node_id argument is required");
	}
	const string target_id = input.inputs[0].ToString();
	if (target_id.empty()) {
		throw InvalidInputException("mesh_approve: node_id argument must not be empty");
	}

	MeshPendingPeer approved;
	MeshPeerLink link;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto it = state.pending_peers.find(target_id);
		if (it == state.pending_peers.end()) {
			throw InvalidInputException("mesh_approve: no pending peer '%s'", target_id);
		}
		if (it->second.status != "PENDING") {
			throw InvalidInputException("mesh_approve: peer '%s' has status '%s'", target_id, it->second.status);
		}
		if (it->second.peer_link_token.empty()) {
			it->second.peer_link_token = GenerateRandomBase64UrlToken(24);
		}
		it->second.status = "APPROVED";
		approved = it->second;

		link.peer_id = approved.node_id;
		link.uri = approved.advertise_uri;
		link.pubkey = approved.pubkey;
		link.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(approved.node_id);
		link.state = "UP";
		link.inbound_token = approved.peer_link_token;
		link.outbound_token = approved.reverse_link_token;
		link.last_ok_ms = NowEpochMs();
		state.links[link.peer_id] = link;
	}

	PersistPendingSecret(context, state, approved);
	PersistPendingRow(*context.db, state, approved);
	PersistPeerSecrets(context, state, link);
	PersistLinkRow(*context.db, state, link);
	EvictTransportPoolPeer(state, link.peer_id);
	PublishSelfLsa(*context.db, state);
	SyncAttachedPeerCatalogs(*context.db, state);
	StartBackgroundGossipAgent(*context.db, state);

	auto gs = make_uniq<VectorRowsGlobalState>();
	gs->rows.push_back({Value(target_id), Value("APPROVED")});
	return std::move(gs);
}

unique_ptr<FunctionData> MeshRejectBind(ClientContext &, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"node_id", "status"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshRejectInit(ClientContext &context, TableFunctionInitInput &init_input) {
	const auto &input = init_input.bind_data->Cast<CallArgsBindData>();
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException(
		    "MESH_NOT_READY: mesh_reject: node is not initialized; run CALL mesh_up(...) first");
	}
	if (input.inputs.empty() || input.inputs[0].IsNull()) {
		throw InvalidInputException("mesh_reject: node_id argument is required");
	}
	const string target_id = input.inputs[0].ToString();
	if (target_id.empty()) {
		throw InvalidInputException("mesh_reject: node_id argument must not be empty");
	}

	MeshPendingPeer rejected;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto it = state.pending_peers.find(target_id);
		if (it == state.pending_peers.end()) {
			throw InvalidInputException("mesh_reject: no pending peer '%s'", target_id);
		}
		it->second.status = "REJECTED";
		rejected = it->second;
	}
	PersistPendingRow(*context.db, state, rejected);

	auto gs = make_uniq<VectorRowsGlobalState>();
	gs->rows.push_back({Value(target_id), Value("REJECTED")});
	return std::move(gs);
}

// ---------------------------------------------------------------------------
// mesh_link_add / mesh_link_drop / mesh_revoke
// ---------------------------------------------------------------------------

unique_ptr<FunctionData> MeshLinkAddBind(ClientContext &, TableFunctionBindInput &input,
                                         vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"peer_id", "state"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshLinkAddInit(ClientContext &context, TableFunctionInitInput &init_input) {
	const auto &input = init_input.bind_data->Cast<CallArgsBindData>();
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException(
		    "MESH_NOT_READY: mesh_link_add: node is not initialized; run CALL mesh_up(...) first");
	}
	if (input.inputs.size() < 3 || input.inputs[0].IsNull() || input.inputs[1].IsNull() || input.inputs[2].IsNull()) {
		throw InvalidInputException("mesh_link_add: peer_id, uri, and pubkey arguments must not be NULL");
	}

	MeshPeerLink link;
	link.peer_id = input.inputs[0].ToString();
	link.uri = input.inputs[1].ToString();
	link.pubkey = input.inputs[2].ToString();
	ValidateNodeId(link.peer_id, "mesh_link_add");
	if (link.peer_id == state.node_id) {
		throw InvalidInputException("mesh_link_add: cannot add link to self ('%s')", state.node_id);
	}
	ValidateMeshUri(link.uri, "mesh_link_add", "uri");
	ValidatePubkeyArg(link.pubkey, "mesh_link_add");
	link.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(link.peer_id);
	link.state = "UP";
	{
		// Check revocations BEFORE opening any managed erpl_tunnel import.
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.revocations.find(link.peer_id) != state.revocations.end() ||
		    state.revoked_pubkeys.find(link.pubkey) != state.revoked_pubkeys.end()) {
			throw InvalidInputException("MESH_REVOKED: peer '%s' is revoked", link.peer_id);
		}
	}
	const string via_tunnel = GetStringParam(input, "via_tunnel");
	if (!via_tunnel.empty()) {
		EnsureErplTunnelLoaded(*context.db);
		(void)GetTunnelSecretBackend(context, via_tunnel);
		string rhost;
		uint16_t rport = 0;
		string perr;
		if (!quack_mesh::ParseQuackHostPort(link.uri, rhost, rport, perr)) {
			throw InvalidInputException("mesh_link_add: invalid URI '%s' for via_tunnel: %s", link.uri, perr);
		}
		auto imp = EnsureImportTunnel(*context.db, state, link.peer_id, via_tunnel, rhost, rport);
		link.remote_uri = link.uri;
		link.uri = imp.local_uri;
		link.via_tunnel = via_tunnel;
		link.tunnel_id = imp.tunnel_id;
		link.disable_ssl = true;
		link.has_disable_ssl_override = true;
	}
	const string tok = GetStringParam(input, "token", GenerateRandomBase64UrlToken(24));
	link.inbound_token = GetStringParam(input, "inbound_token", tok);
	link.outbound_token = GetStringParam(input, "outbound_token", tok);
	link.last_ok_ms = NowEpochMs();

	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.revocations.find(link.peer_id) != state.revocations.end() ||
		    state.revoked_pubkeys.find(link.pubkey) != state.revoked_pubkeys.end()) {
			throw InvalidInputException("MESH_REVOKED: peer '%s' is revoked", link.peer_id);
		}
		state.links[link.peer_id] = link;
	}
	PersistPeerSecrets(context, state, link);
	PersistLinkRow(*context.db, state, link);
	EvictTransportPoolPeer(state, link.peer_id);
	PublishSelfLsa(*context.db, state);
	SyncAttachedPeerCatalogs(*context.db, state);
	StartBackgroundGossipAgent(*context.db, state);

	auto gs = make_uniq<VectorRowsGlobalState>();
	gs->rows.push_back({Value(link.peer_id), Value(link.state)});
	return std::move(gs);
}

void EvictAuthSessionsLocked(MeshInstanceState &state, const string &id) {
	for (auto it = state.auth_sessions.begin(); it != state.auth_sessions.end();) {
		if (it->second.id == id) {
			it = state.auth_sessions.erase(it);
		} else {
			++it;
		}
	}
}

unique_ptr<FunctionData> MeshLinkDropBind(ClientContext &, TableFunctionBindInput &input,
                                          vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"peer_id", "status"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshLinkDropInit(ClientContext &context, TableFunctionInitInput &init_input) {
	const auto &input = init_input.bind_data->Cast<CallArgsBindData>();
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException(
		    "MESH_NOT_READY: mesh_link_drop: node is not initialized; run CALL mesh_up(...) first");
	}
	if (input.inputs.empty() || input.inputs[0].IsNull()) {
		throw InvalidInputException("mesh_link_drop: peer_id argument is required");
	}
	const string peer_id = input.inputs[0].ToString();
	if (peer_id.empty()) {
		throw InvalidInputException("mesh_link_drop: peer_id argument must not be empty");
	}
	int64_t drop_tunnel_id = -1;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto it = state.links.find(peer_id);
		if (it != state.links.end()) {
			drop_tunnel_id = it->second.tunnel_id;
			state.links.erase(it);
		}
		EvictAuthSessionsLocked(state, peer_id);
	}
	if (drop_tunnel_id >= 0) {
		CloseManagedTunnel(*context.db, state, drop_tunnel_id);
	}
	DeletePeerSecrets(context, state, peer_id);
	DeleteLinkRow(*context.db, state, peer_id);
	EvictTransportPoolPeer(state, peer_id);
	PublishSelfLsa(*context.db, state);

	auto gs = make_uniq<VectorRowsGlobalState>();
	gs->rows.push_back({Value(peer_id), Value("DROPPED")});
	return std::move(gs);
}

unique_ptr<FunctionData> MeshRevokeBind(ClientContext &, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"revoked_node_id", "status"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshRevokeInit(ClientContext &context, TableFunctionInitInput &init_input) {
	const auto &input = init_input.bind_data->Cast<CallArgsBindData>();
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException(
		    "MESH_NOT_READY: mesh_revoke: node is not initialized; run CALL mesh_up(...) first");
	}
	if (input.inputs.empty() || input.inputs[0].IsNull()) {
		throw InvalidInputException("mesh_revoke: node_id argument is required");
	}
	const string target_id = input.inputs[0].ToString();
	if (target_id.empty()) {
		throw InvalidInputException("mesh_revoke: node_id argument must not be empty");
	}
	if (target_id == state.node_id) {
		throw InvalidInputException("mesh_revoke: cannot revoke self ('%s')", state.node_id);
	}
	const string reason = GetStringParam(input, "reason", "revoked");
	const bool force = GetBoolParam(input, "force", false);
	const int64_t now_ms = NowEpochMs();

	string revoked_pubkey;
	const bool known = LookupNodePubkey(state, target_id, revoked_pubkey);
	if (!known && !force) {
		throw InvalidInputException(
		    "MESH_UNKNOWN_NODE: node '%s' is not known in links or LSDB (pass force := true to revoke anyway)",
		    target_id);
	}
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (!state.admin_pubkey_b64.empty() && state.identity_pubkey_b64 != state.admin_pubkey_b64) {
			throw InvalidInputException(
			    "MESH_AUTHZ_DENIED: mesh_revoke requires the configured mesh admin key on this node");
		}
		auto existing_rev = state.revocations.find(target_id);
		if (existing_rev != state.revocations.end() && !existing_rev->second.empty() && revoked_pubkey.empty()) {
			revoked_pubkey = existing_rev->second; // monotonic: sign & persist existing known key
		}
	}

	quack_mesh::RevocationRecord rev;
	rev.revoked_node_id = target_id;
	rev.revoked_pubkey = revoked_pubkey;
	rev.revoked_at_ms = now_ms;
	rev.reason = reason;
	rev.issuer_id = state.node_id;

	string err;
	auto keys = SnapshotIdentityKeys(state);
	if (!keys || !quack_mesh::SignRevocation(rev, keys->private_key, err)) {
		throw InternalException("mesh_revoke: failed to sign revocation: %s", err);
	}

	int64_t revoke_tunnel_id = -1;
	vector<string> lsas_to_delete;
	bool should_persist_rev = false;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto existing_rev = state.revocations.find(target_id);
		const bool already_same_or_stronger =
		    existing_rev != state.revocations.end() && (!existing_rev->second.empty() || revoked_pubkey.empty());
		if (!already_same_or_stronger) {
			state.revocations[target_id] = revoked_pubkey;
			state.revocation_records.push_back(rev);
			should_persist_rev = true;
		}
		if (!revoked_pubkey.empty()) {
			state.revoked_pubkeys.insert(revoked_pubkey);
		}
		auto lit = state.links.find(target_id);
		if (lit != state.links.end()) {
			revoke_tunnel_id = lit->second.tunnel_id;
			state.links.erase(lit);
		}
		if (state.lsdb.erase(target_id) > 0) {
			lsas_to_delete.push_back(target_id);
		}
		if (!revoked_pubkey.empty()) {
			for (auto it = state.lsdb.begin(); it != state.lsdb.end();) {
				if (it->second.pubkey == revoked_pubkey || it->second.prev_pubkey == revoked_pubkey) {
					lsas_to_delete.push_back(it->first);
					it = state.lsdb.erase(it);
				} else {
					++it;
				}
			}
		}
		state.pending_peers.erase(target_id);
		EvictAuthSessionsLocked(state, target_id);
		RecomputeRoutingTableLocked(state);
	}
	if (revoke_tunnel_id >= 0) {
		CloseManagedTunnel(*context.db, state, revoke_tunnel_id);
	}
	DeletePeerSecrets(context, state, target_id);
	DeleteLinkRow(*context.db, state, target_id);
	DeleteLsaRow(*context.db, state, target_id);
	for (const auto &nid : lsas_to_delete) {
		if (nid != target_id) {
			DeleteLsaRow(*context.db, state, nid);
		}
	}
	if (should_persist_rev) {
		PersistRevocationRow(*context.db, state, target_id, revoked_pubkey, now_ms, reason, state.node_id,
		                     rev.issuer_sig);
	}
	EvictTransportPoolPeer(state, target_id);
	PublishSelfLsa(*context.db, state);

	auto gs = make_uniq<VectorRowsGlobalState>();
	gs->rows.push_back({Value(target_id), Value("REVOKED")});
	return std::move(gs);
}

// ---------------------------------------------------------------------------
// M2 Observability & Key Rotation: mesh_nodes, mesh_links, mesh_routes,
// mesh_trace, mesh_last_query_info, mesh_rotate_key
// ---------------------------------------------------------------------------

unique_ptr<FunctionData> MeshNodesBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                       vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::BIGINT, LogicalType::BIGINT, LogicalType::BIGINT,
	                LogicalType::BOOLEAN};
	names = {"node", "epoch", "last_seq", "age_ms", "reachable"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshNodesInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	auto gs = make_uniq<VectorRowsGlobalState>();
	const int64_t now_ms = NowEpochMs();
	std::lock_guard<std::mutex> guard(state.mu);
	for (const auto &kv : state.lsdb) {
		const auto &rec = kv.second;
		bool reachable = (rec.node_id == state.node_id);
		if (!reachable) {
			if (auto rt = state.routing_table.GetRoute(rec.node_id); rt && rt->reachable) {
				reachable = true;
			} else if (auto lit = state.links.find(rec.node_id);
			           lit != state.links.end() && lit->second.state != "DOWN") {
				reachable = true;
			}
		}
		const int64_t age_ms = rec.received_at_ms > 0 ? std::max<int64_t>(0, now_ms - rec.received_at_ms) : 0;
		gs->rows.push_back({Value(rec.node_id), Value::BIGINT(rec.epoch), Value::BIGINT(rec.seq),
		                    Value::BIGINT(age_ms), Value::BOOLEAN(reachable)});
	}
	return std::move(gs);
}

unique_ptr<FunctionData> MeshLinksBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                       vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::DOUBLE,
	                LogicalType::DOUBLE,  LogicalType::INTEGER, LogicalType::TIMESTAMP};
	names = {"peer_id", "uri", "state", "rtt_ms", "mbps", "failures", "last_ok"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshLinksInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	auto gs = make_uniq<VectorRowsGlobalState>();
	std::lock_guard<std::mutex> guard(state.mu);
	for (const auto &kv : state.links) {
		const auto &l = kv.second;
		Value last_ok_val(LogicalType::TIMESTAMP);
		if (l.last_ok_ms > 0) {
			last_ok_val = Value::TIMESTAMP(Timestamp::FromEpochMs(l.last_ok_ms));
		}
		gs->rows.push_back({Value(l.peer_id), Value(l.uri), Value(l.state), Value::DOUBLE(l.rtt_ms),
		                    Value::DOUBLE(l.mbps), Value::INTEGER(l.failures), last_ok_val});
	}
	return std::move(gs);
}

template <class Vec>
Value StringVectorToVarcharList(const Vec &items) {
	vector<Value> vals;
	vals.reserve(items.size());
	for (const auto &s : items) {
		vals.emplace_back(s);
	}
	return Value::LIST(LogicalType::VARCHAR, std::move(vals));
}

unique_ptr<FunctionData> MeshRoutesBind(ClientContext &, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::LIST(LogicalType::VARCHAR), LogicalType::DOUBLE,
	                LogicalType::INTEGER, LogicalType::LIST(LogicalType::VARCHAR), LogicalType::BOOLEAN};
	names = {"dest", "path", "cost", "hops", "alt_path", "reachable"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshRoutesInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	auto gs = make_uniq<VectorRowsGlobalState>();
	std::lock_guard<std::mutex> guard(state.mu);
	RecomputeRoutingTableLocked(state);
	for (const auto &rt : state.routing_table.AllRoutes()) {
		const int32_t hops = rt.path.size() > 1 ? static_cast<int32_t>(rt.path.size() - 1) : 0;
		gs->rows.push_back({Value(rt.dest), StringVectorToVarcharList(rt.path), Value::DOUBLE(rt.cost),
		                    Value::INTEGER(hops), StringVectorToVarcharList(rt.alt_path), Value::BOOLEAN(rt.reachable)});
	}
	return std::move(gs);
}

unique_ptr<FunctionData> MeshLastQueryInfoBind(ClientContext &, TableFunctionBindInput &input,
                                               vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::LIST(LogicalType::VARCHAR),
	                LogicalType::INTEGER, LogicalType::BIGINT,  LogicalType::BIGINT,
	                LogicalType::BIGINT,  LogicalType::VARCHAR};
	names = {"qid", "dest", "route", "attempts", "rows", "bytes", "elapsed_ms", "error"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshLastQueryInfoInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	auto gs = make_uniq<VectorRowsGlobalState>();
	std::lock_guard<std::mutex> guard(state.mu);
	if (!state.last_query_info.qid.empty()) {
		const auto &lqi = state.last_query_info;
		gs->rows.push_back({Value(lqi.qid), Value(lqi.dest), StringVectorToVarcharList(lqi.route),
		                    Value::INTEGER(lqi.attempts), Value::BIGINT(lqi.rows), Value::BIGINT(lqi.bytes),
		                    Value::BIGINT(lqi.elapsed_ms), Value(lqi.error)});
	}
	return std::move(gs);
}

unique_ptr<FunctionData> MeshTraceBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                       vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::INTEGER, LogicalType::INTEGER, LogicalType::VARCHAR,
	                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BIGINT,
	                LogicalType::BIGINT,  LogicalType::BIGINT,  LogicalType::BIGINT,  LogicalType::BIGINT,
	                LogicalType::VARCHAR};
	names = {"qid", "attempt", "hop",   "node", "role",  "peer_in", "peer_out",
	         "t0",  "t_first", "t_end", "rows", "bytes", "error"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshTraceInit(ClientContext &context, TableFunctionInitInput &init_input) {
	const auto &input = init_input.bind_data->Cast<CallArgsBindData>();
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException(
		    "MESH_NOT_READY: mesh_trace: node is not initialized; run CALL mesh_up(...) first");
	}
	string qid;
	if (!input.inputs.empty() && !input.inputs[0].IsNull()) {
		qid = input.inputs[0].ToString();
	} else {
		std::lock_guard<std::mutex> guard(state.mu);
		qid = state.last_query_info.qid;
	}
	auto gs = make_uniq<VectorRowsGlobalState>();
	if (qid.empty()) {
		return std::move(gs);
	}

	// OPT-3: Read local trace records directly from O(1) bounded in-memory ring buffer.
	auto local_traces = SnapshotTraceLocal(state, qid);
	for (const auto &rec : local_traces) {
		gs->rows.push_back({Value(rec.qid), Value::INTEGER(rec.attempt), Value::INTEGER(rec.hop), Value(rec.node_id),
		                    Value(rec.role), Value(rec.peer_in), Value(rec.peer_out), Value::BIGINT(rec.t0),
		                    Value::BIGINT(rec.t_first > 0 ? rec.t_first : 0),
		                    Value::BIGINT(rec.t_end > 0 ? rec.t_end : 0), Value::BIGINT(rec.rows),
		                    Value::BIGINT(rec.bytes), Value(rec.error)});
	}

	if (!state.listen.empty()) {
		vector<string> remote_peers;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			std::unordered_set<string> seen;
			for (const auto &rt : state.routing_table.AllRoutes()) {
				if (rt.reachable && rt.dest != state.node_id && seen.insert(rt.dest).second) {
					remote_peers.push_back(rt.dest);
				}
			}
			for (const auto &kv : state.links) {
				if (kv.second.state != "DOWN" && kv.first != state.node_id && seen.insert(kv.first).second) {
					remote_peers.push_back(kv.first);
				}
			}
		}
		for (const auto &peer : remote_peers) {
			try {
				auto rres = ExecuteMeshEnvelope(*context.db, state, peer, quack_mesh::EnvelopeKind::TRACE, qid, "", "", 0,
				                                5000);
				while (auto chunk = rres->Fetch()) {
					for (idx_t r = 0; r < chunk->size(); ++r) {
						vector<Value> row;
						for (idx_t c = 0; c < chunk->ColumnCount(); ++c) {
							row.push_back(chunk->GetValue(c, r));
						}
						gs->rows.push_back(std::move(row));
					}
				}
			} catch (...) {
				// Downed or unreachable peers must not fail mesh_trace().
			}
		}
	}

	std::sort(gs->rows.begin(), gs->rows.end(), [](const vector<Value> &a, const vector<Value> &b) {
		const auto a_att = a[1].GetValue<int32_t>();
		const auto b_att = b[1].GetValue<int32_t>();
		if (a_att != b_att) {
			return a_att < b_att;
		}
		const auto a_hop = a[2].GetValue<int32_t>();
		const auto b_hop = b[2].GetValue<int32_t>();
		if (a_hop != b_hop) {
			return a_hop < b_hop;
		}
		return a[7].GetValue<int64_t>() < b[7].GetValue<int64_t>();
	});
	return std::move(gs);
}

// ---------------------------------------------------------------------------
// mesh_trace_local() — O(1) bounded in-memory trace ring buffer table function
// ---------------------------------------------------------------------------

unique_ptr<FunctionData> MeshTraceLocalBind(ClientContext &, TableFunctionBindInput &input,
                                            vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::BIGINT,  LogicalType::VARCHAR, LogicalType::INTEGER, LogicalType::INTEGER,
	                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::BIGINT,  LogicalType::BIGINT,  LogicalType::BIGINT,  LogicalType::BIGINT,
	                LogicalType::BIGINT,  LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"rowid", "qid", "attempt", "hop", "node_id", "role",     "peer_in", "peer_out",
	         "t0",    "t_first", "t_end", "rows", "bytes", "snapshot", "error"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshTraceLocalInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	auto gs = make_uniq<VectorRowsGlobalState>();
	auto traces = SnapshotTraceLocal(state);
	gs->rows.reserve(traces.size());
	for (const auto &rec : traces) {
		gs->rows.push_back({Value::BIGINT(rec.rowid),
		                    Value(rec.qid),
		                    Value::INTEGER(rec.attempt),
		                    Value::INTEGER(rec.hop),
		                    Value(rec.node_id),
		                    Value(rec.role),
		                    rec.peer_in.empty() ? Value(LogicalType::VARCHAR) : Value(rec.peer_in),
		                    rec.peer_out.empty() ? Value(LogicalType::VARCHAR) : Value(rec.peer_out),
		                    Value::BIGINT(rec.t0),
		                    rec.t_first > 0 ? Value::BIGINT(rec.t_first) : Value(LogicalType::BIGINT),
		                    rec.t_end > 0 ? Value::BIGINT(rec.t_end) : Value(LogicalType::BIGINT),
		                    Value::BIGINT(rec.rows),
		                    Value::BIGINT(rec.bytes),
		                    Value(LogicalType::VARCHAR),
		                    rec.error.empty() ? Value(LogicalType::VARCHAR) : Value(rec.error)});
	}
	return std::move(gs);
}

// ---------------------------------------------------------------------------
// Graph-contract views for anofox-visualization:
//   mesh_topology_nodes(), mesh_topology_edges(include_trace := false)
//   and desired-state reconciliation: mesh_reconcile(...)
// ---------------------------------------------------------------------------

string ExtractHostPortDisplay(const string &uri) {
	if (StringUtil::StartsWith(uri, "quack:")) {
		return uri.substr(6);
	}
	return uri;
}

string QuoteQualifiedRelation(const string &raw) {
	const string low = StringUtil::Lower(raw);
	if (StringUtil::EndsWith(low, ".jsonl") || StringUtil::EndsWith(low, ".json")) {
		return "read_json_auto(" + SqlQuote(raw) + ")";
	}
	vector<string> parts;
	size_t start = 0;
	while (start <= raw.size()) {
		const size_t dot = raw.find('.', start);
		const string part = (dot == string::npos) ? raw.substr(start) : raw.substr(start, dot - start);
		if (part.empty()) {
			throw InvalidInputException("mesh_reconcile: invalid table reference '%s'", raw);
		}
		parts.push_back(QuoteMeshSqlIdentifier(part));
		if (dot == string::npos) {
			break;
		}
		start = dot + 1;
	}
	string out;
	for (size_t i = 0; i < parts.size(); ++i) {
		if (i > 0) {
			out.push_back('.');
		}
		out += parts[i];
	}
	return out;
}

std::unordered_set<string> QueryRelationColumns(Connection &conn, const string &rel_sql) {
	std::unordered_set<string> cols;
	auto res = conn.Query("DESCRIBE SELECT * FROM " + rel_sql);
	if (res->HasError()) {
		throw InvalidInputException("mesh_reconcile: failed to read '%s': %s", rel_sql, res->GetError());
	}
	while (auto chunk = res->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); ++r) {
			if (!chunk->GetValue(0, r).IsNull()) {
				cols.insert(StringUtil::Lower(chunk->GetValue(0, r).ToString()));
			}
		}
	}
	return cols;
}

string OptionalColExpr(const std::unordered_set<string> &cols, const char *name, const char *fallback_sql) {
	return cols.count(name) ? StringUtil::Format("coalesce(CAST(%s AS VARCHAR), %s)", name, fallback_sql)
	                        : string(fallback_sql);
}

string OptionalBoolColExpr(const std::unordered_set<string> &cols, const char *name) {
	return cols.count(name) ? StringUtil::Format("coalesce(CAST(%s AS BOOLEAN), false)", name) : string("false");
}

string MapLinkStateToBadge(const string &link_state) {
	const string up = StringUtil::Upper(link_state);
	if (up == "DOWN" || up == "REVOKED") {
		return "bad";
	}
	if (up == "SUSPECT" || up == "PENDING") {
		return "warn";
	}
	return "ok";
}

string ExtractHostFromUri(const string &raw_uri) {
	string ep = ExtractHostPortDisplay(raw_uri);
	if (ep.empty()) {
		return "";
	}
	if (ep.front() == '[') {
		const auto close = ep.find(']');
		if (close != string::npos) {
			return ep.substr(1, close - 1);
		}
		return ep;
	}
	const auto colon = ep.rfind(':');
	if (colon != string::npos) {
		const string tail = ep.substr(colon + 1);
		bool all_digits = !tail.empty();
		for (unsigned char c : tail) {
			if (c < '0' || c > '9') {
				all_digits = false;
				break;
			}
		}
		if (all_digits) {
			return ep.substr(0, colon);
		}
	}
	return ep;
}

bool IsLoopbackHost(const string &host) {
	const string low = StringUtil::Lower(host);
	return low == "127.0.0.1" || low == "localhost" || low == "::1";
}

string InferMeshZone(const string &uri, const string &source, const string &dns_domain, const string &tunnel_secret,
                     bool mdns_enabled, const std::unordered_map<string, size_t> &host_counts, bool is_self) {
	const string host = ExtractHostFromUri(uri);
	if (!host.empty()) {
		auto hit = host_counts.find(StringUtil::Lower(host));
		const bool shared = (hit != host_counts.end() && hit->second >= 2);
		if (IsLoopbackHost(host) || shared) {
			return "Host " + host;
		}
	}
	if (is_self) {
		if (mdns_enabled) {
			return "Local LAN (mDNS)";
		}
		if (!tunnel_secret.empty()) {
			return "WireGuard / Tunnel";
		}
		if (!dns_domain.empty()) {
			return "DNS · " + dns_domain;
		}
		if (!host.empty()) {
			return "Host " + host;
		}
		return "Local Mesh";
	}
	const string src = StringUtil::Lower(source);
	if (src == "mdns") {
		return "Local LAN (mDNS)";
	}
	if (src == "tunnel") {
		return "WireGuard / Tunnel";
	}
	if (src == "ssh") {
		return "SSH Tunnel";
	}
	if (src == "dns" || src == "srv") {
		return !dns_domain.empty() ? ("DNS · " + dns_domain) : "Flat DNS";
	}
	return "Paired Mesh";
}

string FormatAuthModeLabel(const string &auth_mode, const string &dns_trust, const string &source,
                           bool flat_discovery_active) {
	if (auth_mode == "quack_oauth") {
		return "quack_oauth";
	}
	if (source == "paired" || source == "lsdb") {
		return "mesh_key (paired)";
	}
	if (flat_discovery_active && !dns_trust.empty() && dns_trust != "auto") {
		return "mesh_key (" + dns_trust + ")";
	}
	return "mesh_key (" + (source.empty() || source == "self" ? "paired" : source) + ")";
}

string InferTunnelBackend(const string &via_tunnel, const string &source) {
	if (via_tunnel.empty() && source != "tunnel" && source != "ssh") {
		return "none";
	}
	const string low = StringUtil::Lower(via_tunnel);
	if (source == "ssh" || low.find("ssh") != string::npos || low.find("bastion") != string::npos) {
		return "ssh";
	}
	if (low.find("netbird") != string::npos || low.find("nb") != string::npos) {
		return "netbird";
	}
	if (source == "tunnel" || low.find("tailscale") != string::npos || low.find("headscale") != string::npos ||
	    low.find("ts") != string::npos) {
		return "tailscale";
	}
	return "ssh";
}

string FormatTransportSecurity(bool effective_tls, bool has_ca, const string &tunnel_backend) {
	if (tunnel_backend == "tailscale") {
		return "Tailscale WireGuard";
	}
	if (tunnel_backend == "netbird") {
		return "NetBird WireGuard";
	}
	if (tunnel_backend == "ssh") {
		return "SSH tunnel";
	}
	if (effective_tls) {
		return has_ca ? "TLS (CA verified)" : "TLS";
	}
	return "Plaintext (disable_ssl)";
}

string FormatEdgeAuthentication(const string &auth_mode, const string &dns_trust, const string &source,
                                const string &pubkey_b64) {
	string fp12;
	if (!pubkey_b64.empty()) {
		string fp;
		if (quack_mesh::KeyFingerprintSha256FromB64Url(pubkey_b64, fp) && fp.size() >= 12) {
			fp12 = " · fp:" + fp.substr(0, 12);
		}
	}
	if (auth_mode == "quack_oauth") {
		return "quack-oauth JWT + Ed25519" + fp12;
	}
	if (source == "paired" || source == "lsdb") {
		return "Ed25519 signed envelope" + fp12 + " · paired invite";
	}
	if (dns_trust == "dns_txt") {
		return "Ed25519 + DNS TXT pin" + fp12;
	}
	if (dns_trust == "tofu") {
		return "Ed25519 + TOFU + cluster_token" + fp12;
	}
	if (dns_trust == "network") {
		return "WireGuard ACL (network trust)" + fp12;
	}
	return "Ed25519 signed envelope" + fp12;
}

string FormatEdgeAuthorization(const string &auth_mode, bool writes_allowed) {
	if (auth_mode == "quack_oauth") {
		return "quack-oauth SQL AuthZ";
	}
	return writes_allowed ? "Ed25519 link-caller binding · writes enabled"
	                      : "Ed25519 link-caller binding · read-only";
}

string FingerprintFromPubkeySafe(const string &pubkey_b64) {
	if (pubkey_b64.empty()) {
		return "";
	}
	string fp;
	if (quack_mesh::KeyFingerprintSha256FromB64Url(pubkey_b64, fp)) {
		return fp;
	}
	return "";
}

string CollectLocalAvailableDataJson(ClientContext &context) {
	nlohmann::json arr = nlohmann::json::array();
	auto &db_mgr = DatabaseManager::Get(*context.db);
	for (auto &adb : db_mgr.GetDatabases()) {
		if (!adb) {
			continue;
		}
		auto &cat = adb->GetCatalog();
		const string cat_type = StringUtil::Lower(cat.GetCatalogType());
		if (cat_type == "mesh") {
			continue;
		}
		const string db_name = StringUtil::Lower(adb->GetName().GetIdentifierName());
		if (db_name == "system" || db_name == "temp") {
			continue;
		}
		try {
			cat.ScanSchemas(context, [&](SchemaCatalogEntry &schema_entry) {
				const string sname = schema_entry.name.GetIdentifierName();
				const string ls = StringUtil::Lower(sname);
				if (ls == "_quack_mesh" || ls == "mesh_tmp" || ls == "information_schema" || ls == "pg_catalog") {
					return;
				}
				schema_entry.Scan(context, CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
					if (entry.internal) {
						return;
					}
					if (entry.type == CatalogType::VIEW_ENTRY) {
						auto &view = entry.Cast<ViewCatalogEntry>();
						nlohmann::json cols = nlohmann::json::array();
						auto col_info = view.GetColumnInfo();
						if (col_info && !col_info->names.empty()) {
							for (const auto &cname : col_info->names) {
								cols.push_back(cname.GetIdentifierName());
							}
						} else {
							for (const auto &alias : view.aliases) {
								cols.push_back(alias.GetIdentifierName());
							}
						}
						arr.push_back({{"schema", sname},
						               {"table", view.name.GetIdentifierName()},
						               {"type", "VIEW"},
						               {"columns", std::move(cols)}});
						return;
					}
					if (entry.type != CatalogType::TABLE_ENTRY) {
						return;
					}
					auto &tbl = entry.Cast<TableCatalogEntry>();
					nlohmann::json cols = nlohmann::json::array();
					for (const auto &col : tbl.GetColumns().Physical()) {
						cols.push_back(col.Name().GetIdentifierName());
					}
					arr.push_back(
					    {{"schema", sname}, {"table", tbl.name.GetIdentifierName()}, {"columns", std::move(cols)}});
				});
			});
		} catch (...) {
			// Skip unreadable/uninitialized attached catalogs cleanly without failing inspection.
		}
	}
	return arr.dump();
}

std::unordered_map<string, string> CollectRemoteCachedAvailableData(ClientContext &context) {
	std::unordered_map<string, string> out;
	auto &db_mgr = DatabaseManager::Get(*context.db);
	for (auto &adb : db_mgr.GetDatabases()) {
		if (!adb) {
			continue;
		}
		auto &cat = adb->GetCatalog();
		if (StringUtil::Lower(cat.GetCatalogType()) != "mesh") {
			continue;
		}
		auto &mcat = cat.Cast<MeshCatalog>();
		out[mcat.remote_node_id] = mcat.GetCachedTablesJson();
	}
	return out;
}

unique_ptr<FunctionData> MeshTopologyNodesBind(ClientContext &, TableFunctionBindInput &input,
                                               vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::DOUBLE,
	                LogicalType::INTEGER, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::VARCHAR, LogicalType::BOOLEAN, LogicalType::BOOLEAN, LogicalType::VARCHAR};
	names = {"id",     "title",          "mainstat",    "status",   "group",          "lane",
	         "story",  "rtt_ms",         "hops",        "source",   "endpoint",       "fingerprint",
	         "auth_mode", "tls",         "writes_allowed", "available_data"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshTopologyNodesInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	auto gs = make_uniq<VectorRowsGlobalState>();

	// Collect catalog metadata outside state.mu (zero network RPCs, zero nested SQL).
	const string self_available_data = CollectLocalAvailableDataJson(context);
	const auto remote_cached_data = CollectRemoteCachedAvailableData(context);
	bool self_writes_allowed = false;
	{
		Value aw_val;
		if (context.TryGetCurrentSetting(Identifier("mesh_allow_writes"), aw_val) && !aw_val.IsNull()) {
			self_writes_allowed = aw_val.GetValue<bool>();
		}
	}

	std::lock_guard<std::mutex> guard(state.mu);
	if (!state.initialized) {
		return std::move(gs);
	}
	RecomputeRoutingTableLocked(state);

	const bool flat_discovery_active =
	    !state.dns_domain.empty() || !state.tunnel_secret.empty() || state.mdns_enabled;

	// Count hosts across self and peer links so multi-instance hosts group into "Host <host>" zones.
	std::unordered_map<string, size_t> host_counts;
	const string self_endpoint = !state.listen.empty() ? state.listen : state.advertise;
	const string self_host = StringUtil::Lower(ExtractHostFromUri(self_endpoint));
	if (!self_host.empty()) {
		host_counts[self_host]++;
	}
	for (const auto &kv : state.links) {
		const auto &l = kv.second;
		if (l.peer_id == state.node_id) {
			continue;
		}
		const string display_uri = l.via_tunnel.empty() ? l.uri : (l.remote_uri.empty() ? l.uri : l.remote_uri);
		const string h = StringUtil::Lower(ExtractHostFromUri(display_uri));
		if (!h.empty()) {
			host_counts[h]++;
		}
	}

	auto remote_data_for = [&](const string &nid) -> string {
		auto it = remote_cached_data.find(nid);
		return (it != remote_cached_data.end()) ? it->second : "[]";
	};

	std::unordered_map<string, size_t> emitted_idx;
	auto upsert_node = [&](const string &id, const string &title, const string &mainstat, const string &status,
	                       const string &group, const string &lane, const string &story, double rtt_ms, int32_t hops,
	                       const string &source, const string &endpoint, const string &fingerprint,
	                       const string &auth_mode, bool tls, bool writes_allowed, const string &available_data) {
		vector<Value> row = {Value(id),
		                     Value(title),
		                     Value(mainstat),
		                     Value(status),
		                     Value(group),
		                     Value(lane),
		                     Value(story),
		                     Value::DOUBLE(rtt_ms),
		                     Value::INTEGER(hops),
		                     Value(source),
		                     Value(endpoint),
		                     Value(fingerprint),
		                     Value(auth_mode),
		                     Value::BOOLEAN(tls),
		                     Value::BOOLEAN(writes_allowed),
		                     Value(available_data)};
		auto it = emitted_idx.find(id);
		if (it != emitted_idx.end()) {
			gs->rows[it->second] = std::move(row);
		} else {
			emitted_idx[id] = gs->rows.size();
			gs->rows.push_back(std::move(row));
		}
	};

	// 1. Local session node (equal peer placed in its real network/host zone)
	const string self_pub_ep = !state.advertise.empty() ? state.advertise : state.listen;
	const string self_hp = ExtractHostPortDisplay(self_endpoint);
	const string self_stat = self_hp.empty() ? "local" : self_hp;
	const string self_story = self_hp.empty() ? ("This node (" + state.auth_mode + ")")
	                                          : (self_hp + " · This node (" + state.auth_mode + ")");
	const string self_zone = InferMeshZone(self_endpoint, "self", state.dns_domain, state.tunnel_secret,
	                                       state.mdns_enabled, host_counts, true);
	const string self_fp = !state.identity_fingerprint.empty() ? state.identity_fingerprint
	                                                           : FingerprintFromPubkeySafe(state.identity_pubkey_b64);
	const string self_auth_mode = FormatAuthModeLabel(state.auth_mode, state.dns_trust, "self", flat_discovery_active);
	upsert_node(state.node_id, state.node_id, self_stat, "ok", "self", self_zone, self_story, 0.0, 0, "self",
	            self_pub_ep, self_fp, self_auth_mode, !state.disable_ssl, self_writes_allowed, self_available_data);

	// 2. Direct links
	for (const auto &kv : state.links) {
		const auto &l = kv.second;
		if (l.peer_id == state.node_id) {
			continue;
		}
		const string src = l.source.empty() ? "paired" : l.source;
		const string status = MapLinkStateToBadge(l.state);
		const string display_uri = l.via_tunnel.empty() ? l.uri : (l.remote_uri.empty() ? l.uri : l.remote_uri);
		const string zone = InferMeshZone(display_uri, src, state.dns_domain, state.tunnel_secret,
		                                  state.mdns_enabled, host_counts, false);
		int32_t hops = 1;
		if (auto rt = state.routing_table.GetRoute(l.peer_id); rt && rt->reachable && rt->path.size() > 1) {
			hops = static_cast<int32_t>(rt->path.size() - 1);
		}
		const string mainstat =
		    l.rtt_ms > 0.0 ? StringUtil::Format("%.1f ms", l.rtt_ms) : (l.state.empty() ? "UP" : l.state);
		string story = ExtractHostPortDisplay(display_uri);
		if (!l.via_tunnel.empty()) {
			story += " via " + l.via_tunnel;
		}
		const string fp = FingerprintFromPubkeySafe(l.pubkey);
		const string auth_lbl = FormatAuthModeLabel(state.auth_mode, state.dns_trust, src, flat_discovery_active);
		const bool tls = !EffectiveLinkDisableSsl(state, l);
		upsert_node(l.peer_id, l.peer_id, mainstat, status, src, zone, story, l.rtt_ms, hops, src, display_uri, fp,
		            auth_lbl, tls, false, remote_data_for(l.peer_id));
	}

	// 3. Multi-hop LSDB peers not directly linked
	for (const auto &kv : state.lsdb) {
		const string &nid = kv.first;
		if (nid == state.node_id || emitted_idx.count(nid) != 0) {
			continue;
		}
		bool reachable = false;
		int32_t hops = -1;
		double cost = 0.0;
		string path_str;
		if (auto rt = state.routing_table.GetRoute(nid); rt) {
			reachable = rt->reachable;
			if (reachable && rt->path.size() > 1) {
				hops = static_cast<int32_t>(rt->path.size() - 1);
				cost = rt->cost;
				for (size_t i = 0; i < rt->path.size(); ++i) {
					if (i > 0) {
						path_str += " -> ";
					}
					path_str += rt->path[i];
				}
			}
		}
		const string status = reachable ? "ok" : "bad";
		const string zone = InferMeshZone("", "lsdb", state.dns_domain, state.tunnel_secret, state.mdns_enabled,
		                                  host_counts, false);
		const string mainstat = reachable ? StringUtil::Format("%d hop%s", hops, hops == 1 ? "" : "s") : "unreachable";
		const string story = path_str.empty() ? "Known via LSDB" : ("Route: " + path_str);
		const string fp = FingerprintFromPubkeySafe(kv.second.pubkey);
		const string auth_lbl = FormatAuthModeLabel(state.auth_mode, state.dns_trust, "lsdb", flat_discovery_active);
		upsert_node(nid, nid, mainstat, status, "lsdb", zone, story, cost, hops, "lsdb", "", fp, auth_lbl,
		            !state.disable_ssl, false, remote_data_for(nid));
	}

	// 3b. Reachable routed destinations referenced by a peer LSA before their own LSA arrives
	for (const auto &rt : state.routing_table.AllRoutes()) {
		if (rt.dest == state.node_id || emitted_idx.count(rt.dest) != 0) {
			continue;
		}
		const int32_t hops = (rt.reachable && rt.path.size() > 1) ? static_cast<int32_t>(rt.path.size() - 1) : -1;
		string path_str;
		for (size_t i = 0; i < rt.path.size(); ++i) {
			if (i > 0) {
				path_str += " -> ";
			}
			path_str += rt.path[i];
		}
		const string status = rt.reachable ? "ok" : "bad";
		const string zone = InferMeshZone("", "lsdb", state.dns_domain, state.tunnel_secret, state.mdns_enabled,
		                                  host_counts, false);
		const string mainstat = rt.reachable ? StringUtil::Format("%d hop%s", hops, hops == 1 ? "" : "s") : "unreachable";
		const string story = path_str.empty() ? "Known via LSDB" : ("Route: " + path_str);
		const string auth_lbl = FormatAuthModeLabel(state.auth_mode, state.dns_trust, "lsdb", flat_discovery_active);
		upsert_node(rt.dest, rt.dest, mainstat, status, "lsdb", zone, story, rt.cost, hops, "lsdb", "", "", auth_lbl,
		            !state.disable_ssl, false, remote_data_for(rt.dest));
	}

	// 4. Pending peers awaiting approval
	for (const auto &kv : state.pending_peers) {
		const auto &p = kv.second;
		if (p.node_id == state.node_id || emitted_idx.count(p.node_id) != 0) {
			continue;
		}
		const string fp = FingerprintFromPubkeySafe(p.pubkey);
		upsert_node(p.node_id, p.node_id, p.status, "warn", "pending", "Pending",
		            p.advertise_uri.empty() ? "Awaiting approval" : p.advertise_uri, 0.0, -1, "pending",
		            p.advertise_uri, fp, "pending approval", false, false, "[]");
	}

	// 5. Revoked nodes (always override status to 'bad')
	for (const auto &kv : state.revocations) {
		const string &nid = kv.first;
		if (nid == state.node_id) {
			continue;
		}
		const string reason = kv.second.empty() ? "revoked" : kv.second;
		upsert_node(nid, nid, "REVOKED", "bad", "revoked", "Revoked", reason, 0.0, -1, "revoked", "", "",
		            "revoked", false, false, "[]");
	}

	// Deterministic ordering (lane, id) prevents visual layout jitter across refreshes.
	std::sort(gs->rows.begin(), gs->rows.end(), [](const vector<Value> &a, const vector<Value> &b) {
		const string lane_a = a[5].ToString();
		const string lane_b = b[5].ToString();
		if (lane_a != lane_b) {
			return lane_a < lane_b;
		}
		return a[0].ToString() < b[0].ToString();
	});

	return std::move(gs);
}

unique_ptr<FunctionData> MeshTopologyEdgesBind(ClientContext &, TableFunctionBindInput &input,
                                               vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::DOUBLE,  LogicalType::VARCHAR,
	                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::DOUBLE,  LogicalType::DOUBLE,  LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::VARCHAR};
	names = {"source",         "target",       "value",          "label",              "style",          "status",
	         "tip",            "endpoint",     "rtt_ms",         "mbps",               "discovery",      "tunnel_name",
	         "tunnel_backend", "tunnel_remote_uri", "transport_security", "authentication", "authorization"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshTopologyEdgesInit(ClientContext &context,
                                                           TableFunctionInitInput &init_input) {
	const auto &args = init_input.bind_data->Cast<CallArgsBindData>();
	const bool include_trace = GetBoolParam(args, "include_trace", false);

	bool writes_allowed = false;
	{
		Value aw_val;
		if (context.TryGetCurrentSetting(Identifier("mesh_allow_writes"), aw_val) && !aw_val.IsNull()) {
			writes_allowed = aw_val.GetValue<bool>();
		}
	}

	auto &state = GetMeshState(context);
	auto gs = make_uniq<VectorRowsGlobalState>();

	string self_id;
	string state_catalog;
	string trace_qid;
	string auth_mode;
	string dns_trust;
	bool has_ca = false;
	bool state_disable_ssl = true;
	bool initialized = false;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		initialized = state.initialized;
		if (!initialized) {
			return std::move(gs);
		}
		self_id = state.node_id;
		state_catalog = state.state_catalog;
		trace_qid = state.last_query_info.qid;
		auth_mode = state.auth_mode;
		dns_trust = state.dns_trust;
		has_ca = !state.ssl_ca_file.empty();
		state_disable_ssl = state.disable_ssl;

		// 1. Direct outbound links from self
		for (const auto &kv : state.links) {
			const auto &l = kv.second;
			const double val = l.mbps > 0.0 ? l.mbps : 1.0;
			const string src = l.source.empty() ? "paired" : l.source;
			const string style = (!l.via_tunnel.empty() || src == "tunnel") ? "dashed" : "solid";
			const string status = MapLinkStateToBadge(l.state);
			const string label =
			    l.rtt_ms > 0.0 ? StringUtil::Format("%.1f ms · %s", l.rtt_ms, src) : src;
			string tip = l.uri;
			if (!l.via_tunnel.empty()) {
				tip += " (via " + l.via_tunnel + ")";
			}
			if (l.failures > 0) {
				tip += StringUtil::Format(" · failures=%d", l.failures);
			}
			const string tunnel_name =
			    !l.via_tunnel.empty() ? l.via_tunnel : (src == "tunnel" ? state.tunnel_secret : "");
			const string tunnel_backend = InferTunnelBackend(tunnel_name, src);
			const bool eff_tls = !EffectiveLinkDisableSsl(state, l);
			const string tsec = FormatTransportSecurity(eff_tls, has_ca, tunnel_backend);
			const string authn = FormatEdgeAuthentication(auth_mode, dns_trust, src, l.pubkey);
			const string authz = FormatEdgeAuthorization(auth_mode, writes_allowed);
			gs->rows.push_back({Value(self_id), Value(l.peer_id), Value::DOUBLE(val), Value(label),
			                    Value(style), Value(status), Value(tip), Value(l.uri), Value::DOUBLE(l.rtt_ms),
			                    Value::DOUBLE(l.mbps), Value(src), Value(tunnel_name), Value(tunnel_backend),
			                    Value(l.remote_uri), Value(tsec), Value(authn), Value(authz)});
		}

		// 2. Peer-advertised links from LSDB
		for (const auto &kv : state.lsdb) {
			if (kv.first == self_id) {
				continue;
			}
			vector<quack_mesh::LsaLink> links;
			if (!quack_mesh::DecodeLsaLinksJson(kv.second.links_json, links)) {
				continue;
			}
			for (const auto &ll : links) {
				const double val = ll.mbps > 0.0 ? ll.mbps : 1.0;
				const string status = MapLinkStateToBadge(quack_mesh::LinkStateToString(ll.state));
				const string label = ll.rtt_ms > 0.0 ? StringUtil::Format("%.1f ms · lsdb", ll.rtt_ms) : "lsdb";
				const string tsec = FormatTransportSecurity(!state_disable_ssl, has_ca, "none");
				const string authn = FormatEdgeAuthentication(auth_mode, dns_trust, "lsdb", kv.second.pubkey);
				const string authz = FormatEdgeAuthorization(auth_mode, false);
				gs->rows.push_back({Value(kv.first), Value(ll.peer_id), Value::DOUBLE(val), Value(label),
				                    Value("solid"), Value(status), Value(ll.uri), Value(ll.uri),
				                    Value::DOUBLE(ll.rtt_ms), Value::DOUBLE(ll.mbps), Value("lsdb"), Value(""),
				                    Value("none"), Value(""),
				                    Value(tsec), Value(authn), Value(authz)});
			}
		}
	}

	// 3. Optional trace flow overlay from in-memory trace ring buffer (OPT-3)
	if (include_trace) {
		auto all_traces = SnapshotTraceLocal(state);
		if (trace_qid.empty() && !all_traces.empty()) {
			int64_t best_t0 = std::numeric_limits<int64_t>::min();
			for (const auto &r : all_traces) {
				if (r.t0 >= best_t0) {
					best_t0 = r.t0;
					trace_qid = r.qid;
				}
			}
		}
		if (!trace_qid.empty()) {
			vector<MeshTraceRecord> filtered;
			for (const auto &r : all_traces) {
				if (r.qid == trace_qid) {
					filtered.push_back(r);
				}
			}
			std::sort(filtered.begin(), filtered.end(), [](const MeshTraceRecord &a, const MeshTraceRecord &b) {
				if (a.attempt != b.attempt) {
					return a.attempt < b.attempt;
				}
				if (a.hop != b.hop) {
					return a.hop < b.hop;
				}
				return a.t0 < b.t0;
			});
			for (const auto &rec : filtered) {
				const string &src = rec.node_id;
				const string &dst = rec.peer_out;
				if (src.empty() || dst.empty()) {
					continue;
				}
				const string label = StringUtil::Format("%lld rows · %lld B", static_cast<long long>(rec.rows),
				                                        static_cast<long long>(rec.bytes));
				const string status = rec.error.empty() ? "ok" : "bad";
				const string tip = rec.error.empty() ? ("qid=" + trace_qid) : ("qid=" + trace_qid + " err=" + rec.error);
				const string tsec = FormatTransportSecurity(!state_disable_ssl, has_ca, "none");
				const string authn = FormatEdgeAuthentication(auth_mode, dns_trust, "paired", "");
				const string authz = FormatEdgeAuthorization(auth_mode, writes_allowed);
				gs->rows.push_back({Value(src), Value(dst), Value::DOUBLE(static_cast<double>(rec.bytes)),
				                    Value(label), Value("flow"), Value(status), Value(tip), Value(""),
				                    Value::DOUBLE(0.0), Value::DOUBLE(0.0), Value("trace"), Value(""),
				                    Value("none"), Value(""), Value(tsec), Value(authn), Value(authz)});
			}
		}
	}

	// Deterministic ordering (source, target, style) prevents layout jitter across refreshes.
	std::sort(gs->rows.begin(), gs->rows.end(), [](const vector<Value> &a, const vector<Value> &b) {
		const string sa = a[0].ToString();
		const string sb = b[0].ToString();
		if (sa != sb) {
			return sa < sb;
		}
		const string ta = a[1].ToString();
		const string tb = b[1].ToString();
		if (ta != tb) {
			return ta < tb;
		}
		return a[4].ToString() < b[4].ToString();
	});

	return std::move(gs);
}

// ---------------------------------------------------------------------------
// Desired-state reconciliation: CALL mesh_reconcile(desired_links, decisions, dry_run)
// ---------------------------------------------------------------------------

unique_ptr<FunctionData> MeshReconcileBind(ClientContext &, TableFunctionBindInput &input,
                                           vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"action", "target", "detail", "status"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshReconcileInit(ClientContext &context, TableFunctionInitInput &init_input) {
	const auto &args = init_input.bind_data->Cast<CallArgsBindData>();
	const string desired_links_src = GetStringParam(args, "desired_links");
	const string decisions_src = GetStringParam(args, "decisions");
	const bool dry_run = GetBoolParam(args, "dry_run", true);

	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException(
		    "MESH_NOT_READY: mesh_reconcile: node is not initialized; run CALL mesh_up(...) first");
	}

	// Load desired_links & decisions outside state.mu.
	std::vector<quack_mesh::DesiredLinkSpec> desired_links;
	std::vector<quack_mesh::DesiredDecision> decisions;
	Connection read_conn(*context.db);
	InvokeMeshHostConnectionMarker(state, read_conn);

	if (!desired_links_src.empty()) {
		const string rel = QuoteQualifiedRelation(desired_links_src);
		const auto cols = QueryRelationColumns(read_conn, rel);
		if (!cols.count("peer_id") || !cols.count("uri")) {
			throw InvalidInputException("mesh_reconcile: desired_links '%s' requires columns 'peer_id' and 'uri'",
			                            desired_links_src);
		}
		const string q = StringUtil::Format(
		    "SELECT coalesce(CAST(peer_id AS VARCHAR), ''), coalesce(CAST(uri AS VARCHAR), ''), %s, %s, %s FROM %s",
		    OptionalColExpr(cols, "pubkey", "''"), OptionalColExpr(cols, "via_tunnel", "''"),
		    OptionalBoolColExpr(cols, "remove"), rel);
		auto res = read_conn.Query(q);
		if (res->HasError()) {
			throw InvalidInputException("mesh_reconcile: failed to query desired_links '%s': %s", desired_links_src,
			                            res->GetError());
		}
		while (auto chunk = res->Fetch()) {
			for (idx_t r = 0; r < chunk->size(); ++r) {
				quack_mesh::DesiredLinkSpec spec;
				spec.peer_id = chunk->GetValue(0, r).ToString();
				spec.uri = chunk->GetValue(1, r).ToString();
				spec.pubkey = chunk->GetValue(2, r).ToString();
				spec.via_tunnel = chunk->GetValue(3, r).ToString();
				spec.remove = chunk->GetValue(4, r).GetValue<bool>();
				desired_links.push_back(std::move(spec));
			}
		}
	}

	if (!decisions_src.empty()) {
		const string rel = QuoteQualifiedRelation(decisions_src);
		const auto cols = QueryRelationColumns(read_conn, rel);
		const char *id_col = cols.count("node_id") ? "node_id" : (cols.count("id") ? "id" : nullptr);
		if (!id_col || !cols.count("action")) {
			throw InvalidInputException(
			    "mesh_reconcile: decisions '%s' requires columns 'node_id' (or 'id') and 'action'", decisions_src);
		}
		const string stamped_expr =
		    cols.count("stamped_by") ? OptionalColExpr(cols, "stamped_by", "''") : OptionalColExpr(cols, "who", "''");
		const string q = StringUtil::Format(
		    "SELECT coalesce(CAST(%s AS VARCHAR), ''), coalesce(CAST(action AS VARCHAR), ''), %s, %s FROM %s",
		    QuoteMeshSqlIdentifier(id_col), OptionalColExpr(cols, "reason", "''"), stamped_expr, rel);
		auto res = read_conn.Query(q);
		if (res->HasError()) {
			throw InvalidInputException("mesh_reconcile: failed to query decisions '%s': %s", decisions_src,
			                            res->GetError());
		}
		while (auto chunk = res->Fetch()) {
			for (idx_t r = 0; r < chunk->size(); ++r) {
				quack_mesh::DesiredDecision dec;
				dec.node_id = chunk->GetValue(0, r).ToString();
				dec.action = chunk->GetValue(1, r).ToString();
				dec.reason = chunk->GetValue(2, r).ToString();
				dec.stamped_by = chunk->GetValue(3, r).ToString();
				decisions.push_back(std::move(dec));
			}
		}
	}

	// Snapshot current state under state.mu.
	quack_mesh::ReconcileStateSnapshot snap;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		snap.self_node_id = state.node_id;
		for (const auto &kv : state.links) {
			const auto &l = kv.second;
			quack_mesh::CurrentPeerLink cur;
			cur.peer_id = l.peer_id;
			// Compare desired URIs against the original remote URI for tunneled links (#303).
			cur.uri = l.via_tunnel.empty() ? l.uri : (l.remote_uri.empty() ? l.uri : l.remote_uri);
			cur.pubkey = l.pubkey;
			cur.via_tunnel = l.via_tunnel;
			cur.source = l.source;
			cur.state = l.state;
			snap.links.push_back(std::move(cur));
		}
		for (const auto &kv : state.pending_peers) {
			const auto &p = kv.second;
			if (p.status == "PENDING") {
				snap.pending.push_back({p.node_id, p.pubkey, p.advertise_uri});
			}
		}
		for (const auto &kv : state.revocations) {
			snap.revoked_nodes.insert(kv.first);
		}
		snap.revoked_pubkeys = state.revoked_pubkeys;
	}

	const auto plan = quack_mesh::ComputeReconcilePlan(snap, desired_links, decisions);
	auto gs = make_uniq<VectorRowsGlobalState>();

	Connection exec_conn(*context.db);
	InvokeMeshHostConnectionMarker(state, exec_conn);
	for (const auto &act : plan) {
		const string op_str = quack_mesh::ReconcileOpToString(act.op);
		if (act.op == quack_mesh::ReconcileOp::CONFLICT) {
			gs->rows.push_back({Value(op_str), Value(act.target), Value(act.detail), Value("CONFLICT")});
			continue;
		}
		if (act.op == quack_mesh::ReconcileOp::NOOP) {
			gs->rows.push_back({Value(op_str), Value(act.target), Value(act.detail), Value("NOOP")});
			continue;
		}
		if (dry_run) {
			gs->rows.push_back({Value(op_str), Value(act.target), Value(act.detail), Value("PLANNED")});
			continue;
		}

		string cmd;
		switch (act.op) {
		case quack_mesh::ReconcileOp::APPROVE:
			cmd = "CALL mesh_approve(" + SqlQuote(act.target) + ")";
			break;
		case quack_mesh::ReconcileOp::REJECT:
			cmd = "CALL mesh_reject(" + SqlQuote(act.target) + ")";
			break;
		case quack_mesh::ReconcileOp::REVOKE:
			cmd = "CALL mesh_revoke(" + SqlQuote(act.target) + ", reason := " +
			      SqlQuote(act.detail.empty() ? "revoked" : act.detail) + ", force := true)";
			break;
		case quack_mesh::ReconcileOp::LINK_DROP:
			cmd = "CALL mesh_link_drop(" + SqlQuote(act.target) + ")";
			break;
		case quack_mesh::ReconcileOp::LINK_ADD:
			cmd = "CALL mesh_link_add(" + SqlQuote(act.target) + ", " + SqlQuote(act.uri) + ", " +
			      SqlQuote(act.pubkey);
			if (!act.via_tunnel.empty()) {
				cmd += ", via_tunnel := " + SqlQuote(act.via_tunnel);
			}
			cmd += ")";
			break;
		default:
			break;
		}
		auto eres = exec_conn.Query(cmd);
		if (eres->HasError()) {
			gs->rows.push_back({Value(op_str), Value(act.target), Value(eres->GetError()), Value("FAILED")});
		} else {
			gs->rows.push_back({Value(op_str), Value(act.target), Value(act.detail), Value("APPLIED")});
		}
	}

	return std::move(gs);
}

// ---------------------------------------------------------------------------
// mesh_rotate_key()
// ---------------------------------------------------------------------------

unique_ptr<FunctionData> MeshRotateKeyBind(ClientContext &, TableFunctionBindInput &input,
                                           vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"node_id", "pubkey", "prev_pubkey", "fingerprint"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshRotateKeyInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException(
		    "MESH_NOT_READY: mesh_rotate_key: node is not initialized; run CALL mesh_up(...) first");
	}
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (!state.admin_pubkey_b64.empty()) {
			throw InvalidInputException(
			    "MESH_AUTHZ_DENIED: mesh_rotate_key cannot rotate a managed node's identity key without mesh admin "
			    "authorization");
		}
	}
	auto next_keys = std::make_shared<quack_mesh::Ed25519KeyPair>();
	string err;
	if (!quack_mesh::GenerateEd25519KeyPair(*next_keys, err)) {
		throw InternalException("mesh_rotate_key: Ed25519 keygen failed: %s", err);
	}
	const string new_pub_b64 =
	    quack_mesh::Base64UrlEncode(next_keys->public_key.data(), next_keys->public_key.size());
	vector<quack_mesh::RevocationRecord> resigned_local_revs;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (!state.admin_pubkey_b64.empty()) {
			throw InvalidInputException(
			    "MESH_AUTHZ_DENIED: mesh_rotate_key cannot rotate a managed node's identity key without mesh admin "
			    "authorization");
		}
		string rot_sig;
		if (state.identity_keys &&
		    !quack_mesh::SignLsaRotation(state.node_id, new_pub_b64, state.identity_keys->private_key, rot_sig, err)) {
			throw InternalException("mesh_rotate_key: rotation proof signing failed: %s", err);
		}
		// BUG-9: Retain bounded history of previous identity keypairs & signed rotation chain
		// so simultaneous adjacent rotation and back-to-back double rotation never deadlock/isolate.
		if (state.identity_keys) {
			state.prev_identity_keys_history.push_back(state.identity_keys);
			if (state.prev_identity_keys_history.size() > kMaxKeyRotationHistory) {
				state.prev_identity_keys_history.erase(state.prev_identity_keys_history.begin());
			}
		}
		if (!state.identity_pubkey_b64.empty() && !rot_sig.empty()) {
			state.key_rotation_chain.push_back({state.identity_pubkey_b64, new_pub_b64, rot_sig});
			if (state.key_rotation_chain.size() > kMaxKeyRotationHistory) {
				state.key_rotation_chain.erase(state.key_rotation_chain.begin());
			}
		}
		// Re-sign active local-admin revocations with the new key before pruning old rotation chain entries
		// so durable local revocations survive >kMaxKeyRotationHistory rotations across reload.
		for (auto &rev : state.revocation_records) {
			if (rev.issuer_id == state.node_id && !rev.revoked_node_id.empty()) {
				quack_mesh::RevocationRecord updated = rev;
				updated.issuer_sig.clear();
				if (quack_mesh::SignRevocation(updated, next_keys->private_key, err)) {
					rev = updated;
					resigned_local_revs.push_back(std::move(updated));
				}
			}
		}
		state.prev_identity_pubkey_b64 = state.identity_pubkey_b64;
		state.key_rotated_at_ms = NowEpochMs();
		state.key_rotation_sig = std::move(rot_sig);
		state.identity_pubkey_b64 = new_pub_b64;
		state.identity_fingerprint = quack_mesh::KeyFingerprintSha256(next_keys->public_key);
		state.identity_keys = std::move(next_keys);
	}
	PersistIdentitySecret(context, state);
	PersistConfigRow(*context.db, state, NowEpochMs());
	for (const auto &rev : resigned_local_revs) {
		PersistRevocationRow(*context.db, state, rev.revoked_node_id, rev.revoked_pubkey, rev.revoked_at_ms,
		                     rev.reason, rev.issuer_id, rev.issuer_sig);
	}
	PublishSelfLsa(*context.db, state);
	WakeBackgroundGossipAgent(state);

	auto gs = make_uniq<VectorRowsGlobalState>();
	gs->rows.push_back({Value(state.node_id), Value(state.identity_pubkey_b64), Value(state.prev_identity_pubkey_b64),
	                    Value(state.identity_fingerprint)});
	return std::move(gs);
}

// ---------------------------------------------------------------------------
// mesh_status / mesh_doctor
// ---------------------------------------------------------------------------

unique_ptr<FunctionData> MeshDiscoverBind(ClientContext &, TableFunctionBindInput &input,
                                          vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::INTEGER,
	                LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"node_id", "fqdn", "port", "source", "status"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshDiscoverInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	auto gs = make_uniq<VectorRowsGlobalState>();
	gs->rows = RunSrvDiscovery(*context.db, state);
	return std::move(gs);
}

unique_ptr<FunctionData> MeshStatusBind(ClientContext &, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BIGINT,  LogicalType::BIGINT,
	                LogicalType::BIGINT,  LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::INTEGER,
	                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BOOLEAN, LogicalType::BOOLEAN,
	                LogicalType::BOOLEAN};
	names = {"node_id",               "state",               "pubkey",        "fingerprint", "listen",
	         "advertise",             "epoch",               "link_count",    "pending_count", "auth_mode",
	         "dns_domain",            "dns_port",            "dns_trust",     "tunnel_secret", "mdns",
	         "host_managed_listener", "host_managed_export"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshStatusInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	auto gs = make_uniq<VectorRowsGlobalState>();
	std::lock_guard<std::mutex> guard(state.mu);
	int64_t pending_cnt = 0;
	for (const auto &kv : state.pending_peers) {
		if (kv.second.status == "PENDING") {
			++pending_cnt;
		}
	}
	gs->rows.push_back({Value(state.node_id), Value(state.initialized ? "UP" : "DOWN"), Value(state.identity_pubkey_b64),
	                    Value(state.identity_fingerprint), Value(state.listen), Value(state.advertise),
	                    Value::BIGINT(state.epoch), Value::BIGINT(static_cast<int64_t>(state.links.size())),
	                    Value::BIGINT(pending_cnt), Value(state.auth_mode), Value(state.dns_domain),
	                    Value::INTEGER(static_cast<int32_t>(state.dns_port)), Value(state.dns_trust),
	                    Value(state.tunnel_secret), Value::BOOLEAN(state.mdns_enabled),
	                    Value::BOOLEAN(state.host_managed_listener), Value::BOOLEAN(state.host_managed_export)});
	return std::move(gs);
}

unique_ptr<FunctionData> MeshDoctorBind(ClientContext &, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"check_name", "status", "detail"};
	return CallArgsBindData::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshDoctorInit(ClientContext &context, TableFunctionInitInput &) {
	auto &state = GetMeshState(context);
	auto gs = make_uniq<VectorRowsGlobalState>();

	gs->rows.push_back(
	    {Value("node_initialized"), Value(state.initialized ? "OK" : "FAIL"),
	     Value(state.initialized ? ("node_id=" + state.node_id + ", state_catalog=" + state.state_catalog)
	                             : "not initialized")});

	auto &sm = SecretManager::Get(context);
	auto txn = CatalogTransaction::GetSystemCatalogTransaction(context);
	const bool has_id_secret = sm.GetSecretByName(txn, "quack_mesh_identity") != nullptr;
	gs->rows.push_back({Value("identity_secret"), Value(has_id_secret ? "OK" : "FAIL"),
	                    Value(has_id_secret ? ("fingerprint=" + state.identity_fingerprint)
	                                        : "quack_mesh_identity secret missing")});

	const auto secret_types = sm.AllSecretTypes();
	const bool quack_loaded =
	    std::any_of(secret_types.begin(), secret_types.end(), [](const SecretType &t) { return t.name == "quack"; });
	gs->rows.push_back({Value("quack_extension"), Value(quack_loaded ? "OK" : "WARN"),
	                    Value(quack_loaded ? "quack loaded" : "quack not loaded (offline/client-only)")});

	if (state.host_managed_listener) {
		gs->rows.push_back({Value("quack_listener"), Value("OK"),
		                    Value(state.listen.empty() ? "host-managed" : ("host-managed (" + state.listen + ")"))});
	} else {
		gs->rows.push_back({Value("quack_listener"),
		                    Value(state.serving ? "OK" : (state.listen.empty() ? "SKIP" : "WARN")),
		                    Value(state.serving ? ("serving on " + state.listen) : "listener inactive")});
	}

	{
		std::lock_guard<std::mutex> guard(state.mu);
		size_t down_links = 0;
		for (const auto &kv : state.links) {
			if (kv.second.state == "DOWN") {
				++down_links;
			}
		}
		string link_status = "OK";
		if (state.links.empty()) {
			link_status = "WARN";
		} else if (down_links == state.links.size()) {
			link_status = "FAIL";
		} else if (down_links > 0) {
			link_status = "WARN";
		}
		gs->rows.push_back({Value("peer_links"), Value(link_status),
		                    Value(StringUtil::Format("%zu configured links (%zu DOWN), %zu revocations",
		                                             state.links.size(), down_links, state.revocations.size()))});
	}

	gs->rows.push_back({Value("tls_transport"), Value(state.disable_ssl ? "WARN" : "OK"),
	                    Value(state.disable_ssl ? "disable_ssl=true (plaintext)" : "TLS enabled")});
	gs->rows.push_back({Value("auth_mode"), Value("OK"), Value("mode=" + state.auth_mode)});

	string dns_domain_snap;
	string dns_trust_snap;
	uint16_t dns_port_snap = 9494;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		dns_domain_snap = state.dns_domain;
		dns_trust_snap = state.dns_trust;
		dns_port_snap = state.dns_port;
	}
	if (!dns_domain_snap.empty()) {
		const auto ns = quack_mesh::SystemDnsResolver::ReadSystemNameservers();
		gs->rows.push_back({Value("dns_resolver"), Value(ns.empty() ? "WARN" : "OK"),
		                    Value(StringUtil::Format("domain=%s, port=%u, trust=%s, nameservers=%zu",
		                                             dns_domain_snap, static_cast<unsigned>(dns_port_snap),
		                                             dns_trust_snap, ns.size()))});
	}

	string tunnel_secret_snap;
	string tunnel_backend_snap;
	int64_t export_tid_snap = -1;
	size_t managed_tunnels_cnt = 0;
	bool mdns_enabled_snap = false;
	std::shared_ptr<quack_mesh::MdnsService> mdns_svc_snap;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		tunnel_secret_snap = state.tunnel_secret;
		tunnel_backend_snap = state.tunnel_backend;
		export_tid_snap = state.export_tunnel_id;
		managed_tunnels_cnt = state.managed_tunnels.size();
		mdns_enabled_snap = state.mdns_enabled;
		mdns_svc_snap = state.mdns_service;
	}
	if (!tunnel_secret_snap.empty()) {
		if (state.host_managed_export) {
			gs->rows.push_back({Value("tunnel_export"), Value("OK"),
			                    Value(StringUtil::Format("host-managed (secret=%s, backend=%s)",
			                                             tunnel_secret_snap, tunnel_backend_snap))});
		} else {
			const bool ok = export_tid_snap >= 0 || state.listen.empty();
			gs->rows.push_back({Value("tunnel_export"), Value(ok ? "OK" : "FAIL"),
			                    Value(StringUtil::Format("secret=%s, backend=%s, export_tunnel_id=%lld",
			                                             tunnel_secret_snap, tunnel_backend_snap,
			                                             static_cast<long long>(export_tid_snap)))});
		}
	}
	if (!tunnel_secret_snap.empty() || managed_tunnels_cnt > 0) {
		auto report = CheckManagedTunnelsHealth(*context.db, state);
		const string st = report.unhealthy_count > 0 ? "FAIL" : (report.managed_count == 0 ? "SKIP" : "OK");
		gs->rows.push_back({Value("tunnel_links"), Value(st), Value(report.detail)});
	}
	if (mdns_enabled_snap) {
		const bool running = mdns_svc_snap && mdns_svc_snap->IsRunning();
		const size_t cached = mdns_svc_snap ? mdns_svc_snap->CachedPeers().size() : 0;
		gs->rows.push_back({Value("mdns_sd"), Value(running ? "OK" : "WARN"),
		                    Value(StringUtil::Format("service=_quack-mesh._tcp.local, running=%s, cached_peers=%zu",
		                                             running ? "true" : "false", cached))});
	}
	return std::move(gs);
}

} // namespace

void RegisterMeshSecrets(ExtensionLoader &loader) {
	{
		SecretType type;
		type.name = "quack_mesh_identity";
		type.deserializer = KeyValueSecret::Deserialize<KeyValueSecret>;
		type.default_provider = "config";
		loader.RegisterSecretType(type);

		CreateSecretFunction fn = {"quack_mesh_identity", "config", CreateMeshIdentitySecret, {}};
		fn.named_parameters[Identifier("node_id")] = LogicalType::VARCHAR;
		fn.named_parameters[Identifier("public_key")] = LogicalType::VARCHAR;
		fn.named_parameters[Identifier("private_key")] = LogicalType::VARCHAR;
		loader.RegisterFunction(fn);
	}
	{
		SecretType type;
		type.name = "quack_mesh_peer";
		type.deserializer = KeyValueSecret::Deserialize<KeyValueSecret>;
		type.default_provider = "config";
		loader.RegisterSecretType(type);

		CreateSecretFunction fn = {"quack_mesh_peer", "config", CreateMeshPeerSecret, {}};
		fn.named_parameters[Identifier("kind")] = LogicalType::VARCHAR;
		fn.named_parameters[Identifier("peer_id")] = LogicalType::VARCHAR;
		fn.named_parameters[Identifier("node_id")] = LogicalType::VARCHAR;
		fn.named_parameters[Identifier("token_id")] = LogicalType::VARCHAR;
		fn.named_parameters[Identifier("inbound_token")] = LogicalType::VARCHAR;
		fn.named_parameters[Identifier("outbound_token")] = LogicalType::VARCHAR;
		fn.named_parameters[Identifier("secret_nonce")] = LogicalType::VARCHAR;
		fn.named_parameters[Identifier("reverse_link_token")] = LogicalType::VARCHAR;
		fn.named_parameters[Identifier("peer_link_token")] = LogicalType::VARCHAR;
		fn.named_parameters[Identifier("cluster_token")] = LogicalType::VARCHAR;
		loader.RegisterFunction(fn);
	}
}

void RegisterMeshControlFunctions(ExtensionLoader &loader) {
	// Quack authentication & authorization callbacks
	{
		ScalarFunction fn("quack_mesh_check_token",
		                  {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR}, LogicalType::BOOLEAN,
		                  CheckTokenScalarFun);
		fn.SetStability(FunctionStability::VOLATILE);
		loader.RegisterFunction(fn);
	}
	{
		ScalarFunction fn("quack_mesh_check_authorization", {LogicalType::VARCHAR, LogicalType::VARCHAR},
		                  LogicalType::BOOLEAN, CheckAuthorizationScalarFun);
		fn.SetStability(FunctionStability::VOLATILE);
		loader.RegisterFunction(fn);
	}

	// mesh_up(...)
	{
		FunctionSignature sig;
		sig.AddKeywordOnly(Identifier("node_id"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("listen"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("advertise"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("join"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("state_catalog"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("auth_mode"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("disable_ssl"), LogicalType::BOOLEAN, Value(LogicalType::BOOLEAN));
		sig.AddKeywordOnly(Identifier("ssl_cert_file"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("ssl_key_file"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("ssl_ca_file"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("pull_interval"), LogicalType::INTERVAL, Value(LogicalType::INTERVAL));
		sig.AddKeywordOnly(Identifier("dns_domain"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("dns_port"), LogicalType::INTEGER, Value(LogicalType::INTEGER));
		sig.AddKeywordOnly(Identifier("dns_trust"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("dns_srv"), LogicalType::BOOLEAN, Value(LogicalType::BOOLEAN));
		sig.AddKeywordOnly(Identifier("dns_srv_name"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("cluster_token"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("tunnel_secret"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("tunnel_tag"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("tunnel_port"), LogicalType::INTEGER, Value(LogicalType::INTEGER));
		sig.AddKeywordOnly(Identifier("tunnel_remote_port"), LogicalType::INTEGER, Value(LogicalType::INTEGER));
		sig.AddKeywordOnly(Identifier("mdns"), LogicalType::BOOLEAN, Value(LogicalType::BOOLEAN));
		sig.AddKeywordOnly(Identifier("admin_pubkey"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("host_managed_listener"), LogicalType::BOOLEAN, Value(LogicalType::BOOLEAN));
		sig.AddKeywordOnly(Identifier("host_managed_export"), LogicalType::BOOLEAN, Value(LogicalType::BOOLEAN));
		TableFunction fn("mesh_up", std::move(sig), ScanVectorRows, MeshUpBind, MeshUpInit);
		loader.RegisterFunction(fn);
	}

	// mesh_discover()
	{
		TableFunction fn("mesh_discover", {}, ScanVectorRows, MeshDiscoverBind, MeshDiscoverInit);
		loader.RegisterFunction(fn);
	}

	// mesh_down()
	{
		TableFunction fn("mesh_down", {}, ScanVectorRows, MeshDownBind, MeshDownInit);
		loader.RegisterFunction(fn);
	}

	// mesh_invite(...)
	{
		FunctionSignature sig;
		sig.AddKeywordOnly(Identifier("ttl"), LogicalType::INTERVAL, Value(LogicalType::INTERVAL));
		sig.AddKeywordOnly(Identifier("reusable"), LogicalType::BOOLEAN, Value(false));
		sig.AddKeywordOnly(Identifier("ephemeral"), LogicalType::BOOLEAN, Value(false));
		sig.AddKeywordOnly(Identifier("auto_approve"), LogicalType::BOOLEAN, Value(false));
		sig.AddKeywordOnly(Identifier("tags"), LogicalType::LIST(LogicalType::VARCHAR),
		                   Value(LogicalType::LIST(LogicalType::VARCHAR)));
		sig.AddKeywordOnly(Identifier("max_uses"), LogicalType::INTEGER, Value(LogicalType::INTEGER));
		TableFunction fn("mesh_invite", std::move(sig), ScanVectorRows, MeshInviteBind, MeshInviteInit);
		loader.RegisterFunction(fn);
	}

	// mesh_join(token)
	{
		FunctionSignature sig;
		sig.AddParameter(LogicalType::VARCHAR);
		sig.AddKeywordOnly(Identifier("timeout_ms"), LogicalType::BIGINT, Value::BIGINT(30000));
		sig.AddKeywordOnly(Identifier("via_tunnel"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		TableFunction fn("mesh_join", std::move(sig), ScanVectorRows, MeshJoinBind, MeshJoinInit);
		loader.RegisterFunction(fn);
	}

	// mesh_pending()
	{
		TableFunction fn("mesh_pending", {}, ScanVectorRows, MeshPendingBind, MeshPendingInit);
		loader.RegisterFunction(fn);
	}

	// mesh_approve(node_id)
	{
		TableFunction fn("mesh_approve", {LogicalType::VARCHAR}, ScanVectorRows, MeshApproveBind, MeshApproveInit);
		loader.RegisterFunction(fn);
	}

	// mesh_reject(node_id)
	{
		TableFunction fn("mesh_reject", {LogicalType::VARCHAR}, ScanVectorRows, MeshRejectBind, MeshRejectInit);
		loader.RegisterFunction(fn);
	}

	// mesh_link_add(peer_id, uri, pubkey, ...)
	{
		FunctionSignature sig;
		sig.AddParameter(LogicalType::VARCHAR);
		sig.AddParameter(LogicalType::VARCHAR);
		sig.AddParameter(LogicalType::VARCHAR);
		sig.AddKeywordOnly(Identifier("token"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("inbound_token"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("outbound_token"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("via_tunnel"), LogicalType::VARCHAR, Value(LogicalType::VARCHAR));
		TableFunction fn("mesh_link_add", std::move(sig), ScanVectorRows, MeshLinkAddBind, MeshLinkAddInit);
		loader.RegisterFunction(fn);
	}

	// mesh_link_drop(peer_id)
	{
		TableFunction fn("mesh_link_drop", {LogicalType::VARCHAR}, ScanVectorRows, MeshLinkDropBind, MeshLinkDropInit);
		loader.RegisterFunction(fn);
	}

	// mesh_revoke(node_id, reason := ..., force := ...)
	{
		FunctionSignature sig;
		sig.AddParameter(LogicalType::VARCHAR);
		sig.AddKeywordOnly(Identifier("reason"), LogicalType::VARCHAR, Value("revoked"));
		sig.AddKeywordOnly(Identifier("force"), LogicalType::BOOLEAN, Value::BOOLEAN(false));
		TableFunction fn("mesh_revoke", std::move(sig), ScanVectorRows, MeshRevokeBind, MeshRevokeInit);
		loader.RegisterFunction(fn);
	}

	// mesh_status()
	{
		TableFunction fn("mesh_status", {}, ScanVectorRows, MeshStatusBind, MeshStatusInit);
		loader.RegisterFunction(fn);
	}

	// mesh_doctor()
	{
		TableFunction fn("mesh_doctor", {}, ScanVectorRows, MeshDoctorBind, MeshDoctorInit);
		loader.RegisterFunction(fn);
	}

	// mesh_nodes()
	{
		TableFunction fn("mesh_nodes", {}, ScanVectorRows, MeshNodesBind, MeshNodesInit);
		loader.RegisterFunction(fn);
	}

	// mesh_links()
	{
		TableFunction fn("mesh_links", {}, ScanVectorRows, MeshLinksBind, MeshLinksInit);
		loader.RegisterFunction(fn);
	}

	// mesh_routes()
	{
		TableFunction fn("mesh_routes", {}, ScanVectorRows, MeshRoutesBind, MeshRoutesInit);
		loader.RegisterFunction(fn);
	}

	// mesh_last_query_info()
	{
		TableFunction fn("mesh_last_query_info", {}, ScanVectorRows, MeshLastQueryInfoBind, MeshLastQueryInfoInit);
		loader.RegisterFunction(fn);
	}

	// mesh_trace([qid])
	{
		TableFunctionSet trace_set("mesh_trace");
		trace_set.AddFunction(TableFunction({}, ScanVectorRows, MeshTraceBind, MeshTraceInit));
		trace_set.AddFunction(
		    TableFunction({LogicalType::VARCHAR}, ScanVectorRows, MeshTraceBind, MeshTraceInit));
		loader.RegisterFunction(trace_set);
	}

	// mesh_trace_local()
	{
		TableFunction fn("mesh_trace_local", {}, ScanVectorRows, MeshTraceLocalBind, MeshTraceLocalInit);
		loader.RegisterFunction(fn);
	}

	// mesh_topology_nodes()
	{
		TableFunction fn("mesh_topology_nodes", {}, ScanVectorRows, MeshTopologyNodesBind, MeshTopologyNodesInit);
		loader.RegisterFunction(fn);
	}

	// mesh_topology_edges(include_trace := false)
	{
		FunctionSignature sig;
		sig.AddKeywordOnly(Identifier("include_trace"), LogicalType::BOOLEAN, Value::BOOLEAN(false));
		TableFunction fn("mesh_topology_edges", std::move(sig), ScanVectorRows, MeshTopologyEdgesBind,
		                 MeshTopologyEdgesInit);
		loader.RegisterFunction(fn);
	}

	// mesh_reconcile(desired_links := '', decisions := '', dry_run := true)
	{
		FunctionSignature sig;
		sig.AddKeywordOnly(Identifier("desired_links"), LogicalType::VARCHAR, Value(""));
		sig.AddKeywordOnly(Identifier("decisions"), LogicalType::VARCHAR, Value(""));
		sig.AddKeywordOnly(Identifier("dry_run"), LogicalType::BOOLEAN, Value::BOOLEAN(true));
		TableFunction fn("mesh_reconcile", std::move(sig), ScanVectorRows, MeshReconcileBind, MeshReconcileInit);
		loader.RegisterFunction(fn);
	}

	// mesh_purge_unpaired_links()
	{
		auto bind_fn = [](ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
		                  vector<Identifier> &names) -> unique_ptr<FunctionData> {
			return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
			                LogicalType::VARCHAR, LogicalType::VARCHAR};
			names = {"peer_id", "source", "pubkey", "uri", "status"};
			return CallArgsBindData::Capture(input);
		};
		auto init_fn = [](ClientContext &context,
		                  TableFunctionInitInput &) -> unique_ptr<GlobalTableFunctionState> {
			auto &state = GetMeshState(context);
			if (!state.initialized) {
				throw InvalidInputException(
				    "MESH_NOT_READY: mesh_purge_unpaired_links: node is not initialized; run CALL mesh_up(...) first");
			}
			auto quarantined = QuarantineUnpairedLinksMigration(*context.db, state, /*only_if_unapplied=*/false,
			                                                   "manual_purge_unpaired_links");
			vector<QuarantinedLinkInfo> memory_only;
			vector<string> evicted_ids;
			vector<int64_t> tunnels_to_close;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				for (auto it = state.links.begin(); it != state.links.end();) {
					if (it->second.source != "paired") {
						const string pid = it->first;
						if (it->second.tunnel_id >= 0) {
							tunnels_to_close.push_back(it->second.tunnel_id);
						}
						const bool already_recorded = std::any_of(
						    quarantined.begin(), quarantined.end(),
						    [&](const QuarantinedLinkInfo &q) { return q.peer_id == pid; });
						if (!already_recorded) {
							memory_only.push_back({pid, it->second.source, it->second.pubkey, it->second.uri});
						}
						evicted_ids.push_back(pid);
						it = state.links.erase(it);
					} else {
						++it;
					}
				}
				for (const auto &q : quarantined) {
					if (std::find(evicted_ids.begin(), evicted_ids.end(), q.peer_id) == evicted_ids.end()) {
						evicted_ids.push_back(q.peer_id);
					}
				}
				for (const auto &pid : evicted_ids) {
					EvictAuthSessionsLocked(state, pid);
					auto ls_it = state.lsdb.find(pid);
					if (ls_it != state.lsdb.end()) {
						state.lsdb.erase(ls_it);
					}
				}
				if (!evicted_ids.empty()) {
					RecomputeRoutingTableLocked(state);
				}
			}
			for (int64_t tid : tunnels_to_close) {
				CloseManagedTunnel(*context.db, state, tid);
			}
			for (const auto &pid : evicted_ids) {
				EvictTransportPoolPeer(state, pid);
			}
			if (!evicted_ids.empty()) {
				try {
					PublishSelfLsa(*context.db, state);
				} catch (...) {
				}
			}
			auto gs = make_uniq<VectorRowsGlobalState>();
			for (const auto &q : quarantined) {
				gs->rows.push_back({Value(q.peer_id), Value(q.source), Value(q.pubkey), Value(q.uri),
				                    Value("QUARANTINED")});
			}
			for (const auto &m : memory_only) {
				gs->rows.push_back({Value(m.peer_id), Value(m.source), Value(m.pubkey), Value(m.uri),
				                    Value("EVICTED_MEMORY")});
			}
			return std::move(gs);
		};
		TableFunction fn("mesh_purge_unpaired_links", {}, ScanVectorRows, bind_fn, init_fn);
		loader.RegisterFunction(fn);
	}

	// mesh_rotate_key()
	{
		TableFunction fn("mesh_rotate_key", {}, ScanVectorRows, MeshRotateKeyBind, MeshRotateKeyInit);
		loader.RegisterFunction(fn);
	}
}

bool AuthenticateMeshPeerToken(DatabaseInstance &db, const string &session_id, const string &client_token) {
	return CheckTokenImpl(GetMeshState(db), session_id, client_token, NowEpochMs());
}

bool AuthorizeMeshPeerQuery(DatabaseInstance &db, const string &session_id, const string &query) {
	return CheckAuthorizationImpl(GetMeshState(db), session_id, query);
}

void RemoveMeshPeerSession(DatabaseInstance &db, const string &session_id) {
	auto &mesh = GetMeshState(db);
	std::lock_guard<std::mutex> guard(mesh.mu);
	mesh.auth_sessions.erase(session_id);
}

} // namespace duckdb
