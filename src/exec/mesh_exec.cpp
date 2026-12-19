#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/envelope.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/prepared_statement.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/parser/common_table_expression_info.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node/cte_node.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/query_node/set_operation_node.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"
#include "duckdb/parser/tableref/joinref.hpp"
#include "duckdb/parser/tableref/subqueryref.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <memory>

namespace duckdb {

namespace {

using Json = nlohmann::json;

// ---------------------------------------------------------------------------
// Remote SQL Guard (Blocks _quack_mesh.* and secrets/control functions)
// ---------------------------------------------------------------------------

void CheckExpressionSafe(const ParsedExpression &expr) {
	if (expr.GetExpressionType() == ExpressionType::FUNCTION) {
		const auto &fn = expr.Cast<FunctionExpression>();
		const string lname = StringUtil::Lower(fn.FunctionName().GetIdentifierName());
		if (lname == "duckdb_secrets" || lname == "duckdb_settings" || lname == "which_secret" ||
		    lname.rfind("pragma_", 0) == 0 || lname.rfind("mesh_", 0) == 0 || lname.rfind("quack_", 0) == 0) {
			throw InvalidInputException("MESH_AUTHZ_DENIED: function '%s' is forbidden via remote mesh_exec",
			                            fn.FunctionName().GetIdentifierName());
		}
	}
	ParsedExpressionIterator::EnumerateChildren(
	    expr, [&](const ParsedExpression &child) { CheckExpressionSafe(child); });
}

void CheckQueryNodeSafe(QueryNode &node);

void CheckTableRefSafe(TableRef &ref) {
	if (ref.type == TableReferenceType::BASE_TABLE) {
		const auto &bt = ref.Cast<BaseTableRef>();
		const auto &qname = bt.GetQualifiedName();
		const string lschema = StringUtil::Lower(qname.Schema().GetIdentifierName());
		const string ltable = StringUtil::Lower(qname.Name().GetIdentifierName());
		if (lschema == "_quack_mesh" || ltable.rfind("_quack_mesh", 0) == 0 || ltable == "duckdb_secrets" ||
		    ltable == "duckdb_settings" || ltable.rfind("pragma_", 0) == 0) {
			throw InvalidInputException("MESH_AUTHZ_DENIED: access to internal table '%s.%s' is forbidden",
			                            qname.Schema().GetIdentifierName(), qname.Name().GetIdentifierName());
		}
	} else if (ref.type == TableReferenceType::TABLE_FUNCTION) {
		const auto &tf = ref.Cast<TableFunctionRef>();
		if (tf.function) {
			CheckExpressionSafe(*tf.function);
		}
	} else if (ref.type == TableReferenceType::SUBQUERY) {
		auto &sq = ref.Cast<SubqueryRef>();
		if (sq.subquery && sq.subquery->node) {
			CheckQueryNodeSafe(*sq.subquery->node);
		}
	} else if (ref.type == TableReferenceType::JOIN) {
		auto &jr = ref.Cast<JoinRef>();
		if (jr.left) {
			CheckTableRefSafe(*jr.left);
		}
		if (jr.right) {
			CheckTableRefSafe(*jr.right);
		}
	}
	ParsedExpressionIterator::EnumerateTableRefChildren(
	    ref, [&](unique_ptr<ParsedExpression> &expr) { CheckExpressionSafe(*expr); },
	    [&](TableRef &child_ref) { CheckTableRefSafe(child_ref); });
}

void CheckQueryNodeSafe(QueryNode &node) {
	for (auto &cte : node.cte_map.map) {
		if (cte.second && cte.second->query_node) {
			CheckQueryNodeSafe(*cte.second->query_node);
		}
	}
	if (node.type == QueryNodeType::SELECT_NODE) {
		auto &sel = node.Cast<SelectNode>();
		if (sel.from_table) {
			CheckTableRefSafe(*sel.from_table);
		}
	} else if (node.type == QueryNodeType::SET_OPERATION_NODE) {
		auto &setop = node.Cast<SetOperationNode>();
		for (auto &child : setop.children) {
			if (child) {
				CheckQueryNodeSafe(*child);
			}
		}
	}
	ParsedExpressionIterator::EnumerateQueryNodeChildren(
	    node, [&](unique_ptr<ParsedExpression> &expr) { CheckExpressionSafe(*expr); },
	    [&](TableRef &child_ref) { CheckTableRefSafe(child_ref); });
}

void ValidateRemoteQuerySql(const string &sql) {
	Parser parser(Parser::GetBuiltinParser());
	parser.ParseQuery(sql);
	if (parser.statements.size() != 1 || parser.statements[0]->type != StatementType::SELECT_STATEMENT) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: remote QUERY only permits a single SELECT statement");
	}
	auto &sel_stmt = parser.statements[0]->Cast<SelectStatement>();
	if (!sel_stmt.node) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: empty SELECT statement");
	}
	CheckQueryNodeSafe(*sel_stmt.node);
}

// ---------------------------------------------------------------------------
// On-demand LSDB_DELTA pull from a direct link peer
// ---------------------------------------------------------------------------

bool PullLsdbDeltaFromPeer(DatabaseInstance &db, MeshInstanceState &state, const string &peer_id) {
	MeshPeerLink peer;
	quack_mesh::Envelope env;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto it = state.links.find(peer_id);
		if (it == state.links.end() || it->second.state == "DOWN" || it->second.uri.empty()) {
			return false;
		}
		peer = it->second;
		env.v = quack_mesh::kEnvelopeVersion;
		env.qid = GenerateQid();
		env.kind = quack_mesh::EnvelopeKind::LSDB_DELTA;
		env.origin = state.node_id;
		env.route = {state.node_id, peer_id};
		env.hop = 1;
		env.deadline_ms = NowEpochMs() + 5000;
	}

	string err;
	if (!quack_mesh::SignEnvelope(env, state.identity_keys.private_key, err)) {
		return false;
	}
	const string wire = quack_mesh::EncodeEnvelopeWire(env);
	const string inner = "FROM mesh_exec(" + SqlQuote(wire) + ")";
	string q = StringUtil::Format("FROM quack_query(%s, %s, disable_ssl=%s", SqlQuote(peer.uri), SqlQuote(inner),
	                              state.disable_ssl ? "true" : "false");
	if (!peer.outbound_token.empty()) {
		q += ", token=" + SqlQuote(peer.outbound_token);
	}
	q += ")";

	Connection conn(db);
	auto res = conn.Query(q);
	if (res->HasError()) {
		return false;
	}
	auto chunk = res->Fetch();
	if (!chunk || chunk->size() == 0) {
		return false;
	}
	const string sync_json = chunk->GetValue(0, 0).ToString();
	MergeLsdbSyncJson(db, state, sync_json);
	return true;
}

// ---------------------------------------------------------------------------
// mesh_exec TableFunction (Streaming Relay + Owner Execution)
// ---------------------------------------------------------------------------

struct MeshExecBindData : public TableFunctionData {
	quack_mesh::Envelope env;
	bool is_relay = false;
	string next_hop_id;
	string downstream_sql;
};

struct MeshExecGlobalState : public GlobalTableFunctionState {
	unique_ptr<Connection> stream_conn;
	unique_ptr<QueryResultStream<ChunkFormat>> stream;
	unique_ptr<DataChunk> current_chunk;

	vector<vector<Value>> static_rows;
	idx_t static_offset = 0;

	int64_t t0_ms = 0;
	int64_t t_first_ms = 0;
	int64_t total_rows = 0;
	int64_t total_bytes = 0;
	bool trace_recorded = false;
};

bool VerifyOriginForMeshExec(DatabaseInstance &db, MeshInstanceState &state, const quack_mesh::Envelope &env) {
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.revocations.find(env.origin) != state.revocations.end()) {
			throw InvalidInputException("MESH_REVOKED: origin '%s' has been revoked", env.origin);
		}
	}

	string pubkey_b64;
	if (!LookupNodePubkey(state, env.origin, pubkey_b64) && env.hop > 0) {
		// Pull LSDB delta from authenticated previous hop to discover new peers.
		PullLsdbDeltaFromPeer(db, state, env.route[env.hop - 1]);
		{
			std::lock_guard<std::mutex> guard(state.mu);
			if (state.revocations.find(env.origin) != state.revocations.end()) {
				throw InvalidInputException("MESH_REVOKED: origin '%s' has been revoked", env.origin);
			}
		}
		LookupNodePubkey(state, env.origin, pubkey_b64);
	}

	if (pubkey_b64.empty()) {
		throw InvalidInputException("MESH_BAD_SIGNATURE: unknown origin '%s'", env.origin);
	}
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.revoked_pubkeys.find(pubkey_b64) != state.revoked_pubkeys.end()) {
			throw InvalidInputException("MESH_REVOKED: origin public key is revoked");
		}
	}
	if (!quack_mesh::VerifyEnvelopeSignature(env, pubkey_b64)) {
		throw InvalidInputException("MESH_BAD_SIGNATURE: invalid Ed25519 signature from '%s'", env.origin);
	}
	return true;
}

unique_ptr<FunctionData> MeshExecBind(ClientContext &context, TableFunctionBindInput &input,
                                      vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException("MESH_NOT_READY: local node is not initialized (run CALL mesh_up)");
	}
	if (input.inputs.empty() || input.inputs[0].IsNull()) {
		throw InvalidInputException("MESH_MALFORMED: missing envelope argument");
	}

	const string wire = input.inputs[0].ToString();
	quack_mesh::Envelope env;
	string err;
	if (!quack_mesh::DecodeEnvelopeWire(wire, env, err)) {
		throw InvalidInputException("MESH_MALFORMED: %s", err);
	}

	const int64_t now_ms = NowEpochMs();
	auto vres = quack_mesh::ValidateEnvelopeForHop(env, state.node_id, now_ms);
	if (!vres.ok()) {
		throw InvalidInputException("%s", vres.message);
	}

	auto bind_data = make_uniq<MeshExecBindData>();
	bind_data->env = env;
	bind_data->is_relay = (env.hop + 1 < env.route.size());

	if (bind_data->is_relay) {
		// Relay path: verify non-pairing envelopes and forward with hop + 1.
		VerifyOriginForMeshExec(*context.db, state, env);

		bind_data->next_hop_id = env.route[env.hop + 1];
		MeshPeerLink next_link;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			auto it = state.links.find(bind_data->next_hop_id);
			if (it == state.links.end() || it->second.state == "DOWN") {
				throw InvalidInputException("MESH_NO_LINK: no active link from '%s' to '%s'", state.node_id,
				                            bind_data->next_hop_id);
			}
			if (state.revocations.find(bind_data->next_hop_id) != state.revocations.end()) {
				throw InvalidInputException("MESH_REVOKED: next hop '%s' is revoked", bind_data->next_hop_id);
			}
			next_link = it->second;
		}

		quack_mesh::Envelope fwd = env;
		if (!quack_mesh::ForwardEnvelope(fwd, err)) {
			throw InvalidInputException("MESH_MISROUTED: %s", err);
		}
		const string fwd_wire = quack_mesh::EncodeEnvelopeWire(fwd);
		const string inner = "FROM mesh_exec(" + SqlQuote(fwd_wire) + ")";
		bind_data->downstream_sql = StringUtil::Format("FROM quack_query(%s, %s, disable_ssl=%s", SqlQuote(next_link.uri),
		                                               SqlQuote(inner), state.disable_ssl ? "true" : "false");
		if (!next_link.outbound_token.empty()) {
			bind_data->downstream_sql += ", token=" + SqlQuote(next_link.outbound_token);
		}
		bind_data->downstream_sql += ")";

		Connection prep_conn(*context.db);
		auto prep = prep_conn.Prepare(bind_data->downstream_sql);
		if (prep->HasError()) {
			throw InvalidInputException("MESH_LINK_DOWN(%s->%s): %s", state.node_id, bind_data->next_hop_id,
			                            prep->GetError());
		}
		return_types = prep->GetTypes();
		names.clear();
		for (const auto &col_name : prep->GetNames()) {
			names.emplace_back(col_name);
		}
		return std::move(bind_data);
	}

	// Owner path
	if (env.kind == quack_mesh::EnvelopeKind::PAIR_HELLO) {
		Json payload = Json::parse(env.sql, nullptr, false);
		if (payload.is_discarded() || !payload.is_object() || !payload.contains("node_id") ||
		    !payload.contains("pubkey") || !payload.contains("advertise_uri") || !payload.contains("token_id") ||
		    !payload.contains("secret_nonce")) {
			throw InvalidInputException("MESH_MALFORMED: invalid PAIR_HELLO payload");
		}
		const string joiner_id = payload["node_id"].get<string>();
		const string joiner_pub = payload["pubkey"].get<string>();
		if (joiner_id != env.origin || joiner_pub.empty()) {
			throw InvalidInputException("MESH_BAD_SIGNATURE: PAIR_HELLO node_id/pubkey mismatch");
		}
		if (!quack_mesh::VerifyEnvelopeSignature(env, joiner_pub)) {
			throw InvalidInputException("MESH_BAD_SIGNATURE: invalid PAIR_HELLO signature");
		}
		return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
		                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
		names = {"status", "inviter_id", "inviter_pubkey", "peer_link_token", "initial_lsdb", "message"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::PAIR_STATUS) {
		Json payload = Json::parse(env.sql, nullptr, false);
		if (payload.is_discarded() || !payload.is_object() || !payload.contains("node_id") ||
		    !payload.contains("token_id") || !payload.contains("secret_nonce")) {
			throw InvalidInputException("MESH_MALFORMED: invalid PAIR_STATUS payload");
		}
		const string joiner_id = payload["node_id"].get<string>();
		if (joiner_id != env.origin) {
			throw InvalidInputException("MESH_BAD_SIGNATURE: PAIR_STATUS node_id mismatch");
		}
		string joiner_pub;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			auto pit = state.pending_peers.find(joiner_id);
			if (pit != state.pending_peers.end()) {
				joiner_pub = pit->second.pubkey;
			} else {
				auto lit = state.links.find(joiner_id);
				if (lit != state.links.end()) {
					joiner_pub = lit->second.pubkey;
				}
			}
		}
		if (joiner_pub.empty() || !quack_mesh::VerifyEnvelopeSignature(env, joiner_pub)) {
			throw InvalidInputException("MESH_BAD_SIGNATURE: invalid PAIR_STATUS signature");
		}
		return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
		                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
		names = {"status", "inviter_id", "inviter_pubkey", "peer_link_token", "initial_lsdb", "message"};
		return std::move(bind_data);
	}

	VerifyOriginForMeshExec(*context.db, state, env);

	if (env.kind == quack_mesh::EnvelopeKind::PING) {
		return_types = {LogicalType::VARCHAR, LogicalType::BIGINT, LogicalType::BIGINT};
		names = {"responder", "hop", "ts_ms"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::LSDB_DELTA) {
		return_types = {LogicalType::VARCHAR};
		names = {"lsdb_sync_json"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::QUERY) {
		ValidateRemoteQuerySql(env.sql);
		bind_data->downstream_sql = env.sql;
		Connection prep_conn(*context.db);
		auto prep = prep_conn.Prepare(bind_data->downstream_sql);
		if (prep->HasError()) {
			throw InvalidInputException("MESH_QUERY_ERROR: %s", prep->GetError());
		}
		return_types = prep->GetTypes();
		names.clear();
		for (const auto &col_name : prep->GetNames()) {
			names.emplace_back(col_name);
		}
		return std::move(bind_data);
	}

	throw InvalidInputException("MESH_UNSUPPORTED_KIND: %s", quack_mesh::EnvelopeKindToString(env.kind));
}

void HandlePairHello(ClientContext &context, MeshInstanceState &state, const quack_mesh::Envelope &env,
                     MeshExecGlobalState &gs) {
	Json payload = Json::parse(env.sql);
	const string joiner_id = payload["node_id"].get<string>();
	const string joiner_pub = payload["pubkey"].get<string>();
	const string advertise_uri = payload["advertise_uri"].get<string>();
	const string token_id = payload["token_id"].get<string>();
	const string secret_nonce = payload["secret_nonce"].get<string>();
	const string reverse_token = payload.value("reverse_link_token", string());
	const int64_t now_ms = NowEpochMs();

	bool auto_approve = false;
	int32_t new_remaining = 0;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.revocations.find(joiner_id) != state.revocations.end() ||
		    state.revoked_pubkeys.find(joiner_pub) != state.revoked_pubkeys.end()) {
			throw InvalidInputException("MESH_REVOKED: peer '%s' is revoked", joiner_id);
		}
		auto inv_it = state.invites.find(token_id);
		if (inv_it == state.invites.end()) {
			throw InvalidInputException("MESH_PAIR_INVALID: unknown invite token_id '%s'", token_id);
		}
		auto &inv = inv_it->second;
		if (!quack_mesh::ConstantTimeEquals(secret_nonce, inv.secret_nonce)) {
			throw InvalidInputException("MESH_PAIR_INVALID: invalid invite secret_nonce");
		}
		if (now_ms >= inv.expires_ms) {
			throw InvalidInputException("MESH_PAIR_EXPIRED: invite token expired");
		}
		auto existing_pend = state.pending_peers.find(joiner_id);
		const bool is_retry = existing_pend != state.pending_peers.end();
		if (!is_retry) {
			if (inv.remaining_uses == 0) {
				throw InvalidInputException("MESH_PAIR_EXHAUSTED: invite token already consumed");
			}
			if (inv.remaining_uses > 0) {
				--inv.remaining_uses;
			}
		}
		new_remaining = inv.remaining_uses;
		auto_approve = inv.auto_approve;
	}
	UpdateInviteRemainingUses(*context.db, state, token_id, new_remaining);

	if (auto_approve) {
		const string peer_link_token = GenerateRandomBase64UrlToken(24);
		MeshPeerLink link;
		link.peer_id = joiner_id;
		link.uri = advertise_uri;
		link.pubkey = joiner_pub;
		link.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(joiner_id);
		link.state = "UP";
		link.inbound_token = peer_link_token;
		link.outbound_token = reverse_token;
		link.last_ok_ms = now_ms;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			state.links[link.peer_id] = link;
			state.pending_peers.erase(joiner_id);
		}
		PersistPeerSecrets(context, state, link);
		PersistLinkRow(*context.db, state, link);
		PublishSelfLsa(*context.db, state);
		const string lsdb_json = BuildLsdbSyncJson(state);

		gs.static_rows.push_back({Value("APPROVED"), Value(state.node_id), Value(state.identity_pubkey_b64),
		                          Value(peer_link_token), Value(lsdb_json), Value("approved")});
		return;
	}

	MeshPendingPeer pending;
	pending.node_id = joiner_id;
	pending.pubkey = joiner_pub;
	pending.advertise_uri = advertise_uri;
	pending.requested_at_ms = now_ms;
	pending.status = "PENDING";
	pending.reverse_link_token = reverse_token;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto existing = state.pending_peers.find(joiner_id);
		if (existing != state.pending_peers.end() && existing->second.status == "APPROVED") {
			pending = existing->second;
		} else {
			state.pending_peers[joiner_id] = pending;
		}
	}
	if (pending.status == "APPROVED") {
		const string lsdb_json = BuildLsdbSyncJson(state);
		gs.static_rows.push_back({Value("APPROVED"), Value(state.node_id), Value(state.identity_pubkey_b64),
		                          Value(pending.peer_link_token), Value(lsdb_json), Value("approved")});
		return;
	}
	PersistPendingSecret(context, state, pending);
	PersistPendingRow(*context.db, state, pending);
	gs.static_rows.push_back({Value("PENDING"), Value(state.node_id), Value(state.identity_pubkey_b64), Value(""),
	                          Value(""), Value("pending approval")});
}

void HandlePairStatus(MeshInstanceState &state, const quack_mesh::Envelope &env, MeshExecGlobalState &gs) {
	Json payload = Json::parse(env.sql);
	const string joiner_id = payload["node_id"].get<string>();
	const string token_id = payload["token_id"].get<string>();
	const string secret_nonce = payload["secret_nonce"].get<string>();

	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto inv_it = state.invites.find(token_id);
		if (inv_it == state.invites.end() || !quack_mesh::ConstantTimeEquals(secret_nonce, inv_it->second.secret_nonce)) {
			throw InvalidInputException("MESH_PAIR_INVALID: invalid invite credentials");
		}
		auto pit = state.pending_peers.find(joiner_id);
		if (pit == state.pending_peers.end()) {
			auto lit = state.links.find(joiner_id);
			if (lit != state.links.end()) {
				const string tok = lit->second.inbound_token;
				// Unlock via scope exit before BuildLsdbSyncJson
				gs.static_rows.push_back({Value("APPROVED"), Value(state.node_id), Value(state.identity_pubkey_b64),
				                          Value(tok), Value(""), Value("approved")});
			} else {
				throw InvalidInputException("MESH_PAIR_UNKNOWN: no pending request for '%s'", joiner_id);
			}
		} else if (pit->second.status == "APPROVED") {
			gs.static_rows.push_back({Value("APPROVED"), Value(state.node_id), Value(state.identity_pubkey_b64),
			                          Value(pit->second.peer_link_token), Value(""), Value("approved")});
		} else if (pit->second.status == "REJECTED") {
			gs.static_rows.push_back({Value("REJECTED"), Value(state.node_id), Value(state.identity_pubkey_b64),
			                          Value(""), Value(""), Value("rejected")});
		} else {
			gs.static_rows.push_back({Value("PENDING"), Value(state.node_id), Value(state.identity_pubkey_b64),
			                          Value(""), Value(""), Value("pending approval")});
		}
	}
	if (!gs.static_rows.empty() && gs.static_rows[0][0].ToString() == "APPROVED") {
		gs.static_rows[0][4] = Value(BuildLsdbSyncJson(state));
	}
}

unique_ptr<GlobalTableFunctionState> MeshExecInitGlobal(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<MeshExecBindData>();
	auto &state = GetMeshState(context);
	auto gs = make_uniq<MeshExecGlobalState>();
	gs->t0_ms = NowEpochMs();

	if (!bind.is_relay) {
		if (bind.env.kind == quack_mesh::EnvelopeKind::PAIR_HELLO) {
			HandlePairHello(context, state, bind.env, *gs);
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::PAIR_STATUS) {
			HandlePairStatus(state, bind.env, *gs);
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::PING) {
			gs->static_rows.push_back(
			    {Value(state.node_id), Value::BIGINT(static_cast<int64_t>(bind.env.hop)), Value::BIGINT(NowEpochMs())});
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::LSDB_DELTA) {
			gs->static_rows.push_back({Value(BuildLsdbSyncJson(state))});
			return std::move(gs);
		}
	}

	// Streaming path (relay OR owner QUERY)
	gs->stream_conn = make_uniq<Connection>(*context.db);
	auto res = gs->stream_conn->Submit(bind.downstream_sql);
	if (res->HasError()) {
		const string err_msg = res->GetError();
		RecordTraceLocal(*context.db, state, bind.env.qid, bind.is_relay ? "relay" : "owner",
		                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", bind.next_hop_id, gs->t0_ms, 0,
		                 NowEpochMs(), 0, 0, err_msg);
		if (bind.is_relay) {
			throw InvalidInputException("MESH_LINK_DOWN(%s->%s): %s", state.node_id, bind.next_hop_id, err_msg);
		}
		throw InvalidInputException("MESH_QUERY_ERROR: %s", err_msg);
	}
	gs->stream = make_uniq<QueryResultStream<ChunkFormat>>(std::move(res));
	return std::move(gs);
}

void MeshExecScan(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	const auto &bind = data.bind_data->Cast<MeshExecBindData>();
	auto &gs = data.global_state->Cast<MeshExecGlobalState>();
	auto &state = GetMeshState(context);

	if (!gs.stream) {
		idx_t count = 0;
		while (gs.static_offset < gs.static_rows.size() && count < STANDARD_VECTOR_SIZE) {
			const auto &row = gs.static_rows[gs.static_offset++];
			for (idx_t c = 0; c < row.size(); ++c) {
				output.data[c].SetValue(count, row[c]);
			}
			++count;
		}
		output.SetCardinalityUnsafe(count);
		return;
	}

	if (NowEpochMs() >= bind.env.deadline_ms) {
		gs.stream->Close();
		RecordTraceLocal(*context.db, state, bind.env.qid, bind.is_relay ? "relay" : "owner",
		                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", bind.next_hop_id, gs.t0_ms,
		                 gs.t_first_ms, NowEpochMs(), gs.total_rows, gs.total_bytes, "MESH_DEADLINE");
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded during stream");
	}

	try {
		gs.current_chunk = gs.stream->Fetch();
	} catch (std::exception &ex) {
		const string msg = ex.what();
		RecordTraceLocal(*context.db, state, bind.env.qid, bind.is_relay ? "relay" : "owner",
		                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", bind.next_hop_id, gs.t0_ms,
		                 gs.t_first_ms, NowEpochMs(), gs.total_rows, gs.total_bytes, msg);
		if (bind.is_relay) {
			if (gs.total_rows > 0) {
				throw InvalidInputException("MESH_STREAM_ABORTED(%s, hop=%llu): %s", bind.next_hop_id,
				                            static_cast<unsigned long long>(bind.env.hop), msg);
			}
			throw InvalidInputException("MESH_LINK_DOWN(%s->%s): %s", state.node_id, bind.next_hop_id, msg);
		}
		throw;
	}

	if (!gs.current_chunk || gs.current_chunk->size() == 0) {
		output.SetCardinalityUnsafe(0);
		if (!gs.trace_recorded) {
			gs.trace_recorded = true;
			RecordTraceLocal(*context.db, state, bind.env.qid, bind.is_relay ? "relay" : "owner",
			                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", bind.next_hop_id, gs.t0_ms,
			                 gs.t_first_ms, NowEpochMs(), gs.total_rows, gs.total_bytes, "");
		}
		return;
	}

	if (gs.t_first_ms == 0) {
		gs.t_first_ms = NowEpochMs();
	}
	gs.total_rows += static_cast<int64_t>(gs.current_chunk->size());
	gs.total_bytes += static_cast<int64_t>(gs.current_chunk->GetAllocationSize());
	output.Reference(*gs.current_chunk);
}

// ---------------------------------------------------------------------------
// mesh_ping(dest_node, count := 1)
// ---------------------------------------------------------------------------

struct MeshPingBindData : public TableFunctionData {
	string dest_node;
	int32_t count = 1;
};

struct MeshPingGlobalState : public GlobalTableFunctionState {
	vector<vector<Value>> rows;
	idx_t offset = 0;
};

unique_ptr<FunctionData> MeshPingBind(ClientContext &context, TableFunctionBindInput &input,
                                      vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException("mesh_ping: node is not initialized");
	}
	auto bd = make_uniq<MeshPingBindData>();
	bd->dest_node = input.inputs[0].ToString();
	auto cnt_it = input.named_parameters.find(Identifier("count"));
	if (cnt_it != input.named_parameters.end() && !cnt_it->second.IsNull()) {
		bd->count = cnt_it->second.GetValue<int32_t>();
		if (bd->count <= 0) {
			throw InvalidInputException("mesh_ping: count must be positive");
		}
	}

	return_types = {LogicalType::VARCHAR, LogicalType::BIGINT, LogicalType::DOUBLE, LogicalType::BIGINT};
	names = {"responder", "hop", "rtt_ms", "ts_ms"};
	return std::move(bd);
}

unique_ptr<GlobalTableFunctionState> MeshPingInitGlobal(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bd = input.bind_data->Cast<MeshPingBindData>();
	auto &state = GetMeshState(context);
	const string &dest_node = bd.dest_node;
	const int32_t count = bd.count;

	vector<string> route = FindRouteToNode(state, dest_node);
	if (route.empty()) {
		vector<string> peer_ids;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			for (const auto &kv : state.links) {
				if (kv.second.state != "DOWN") {
					peer_ids.push_back(kv.first);
				}
			}
		}
		for (const auto &pid : peer_ids) {
			PullLsdbDeltaFromPeer(*context.db, state, pid);
		}
		route = FindRouteToNode(state, dest_node);
	}
	if (route.empty()) {
		throw InvalidInputException("MESH_OWNER_UNREACHABLE: no route from '%s' to '%s'", state.node_id, dest_node);
	}

	auto gs = make_uniq<MeshPingGlobalState>();
	if (route.size() == 1) {
		for (int32_t i = 0; i < count; ++i) {
			gs->rows.push_back(
			    {Value(state.node_id), Value::BIGINT(0), Value::DOUBLE(0.0), Value::BIGINT(NowEpochMs())});
		}
		return std::move(gs);
	}

	MeshPeerLink first_hop;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto it = state.links.find(route[1]);
		if (it == state.links.end()) {
			throw InvalidInputException("MESH_OWNER_UNREACHABLE: missing first-hop link '%s'", route[1]);
		}
		first_hop = it->second;
	}

	Connection conn(*context.db);
	for (int32_t i = 0; i < count; ++i) {
		quack_mesh::Envelope env;
		env.v = quack_mesh::kEnvelopeVersion;
		env.qid = GenerateQid();
		env.kind = quack_mesh::EnvelopeKind::PING;
		env.origin = state.node_id;
		env.route = route;
		env.hop = 1;
		env.deadline_ms = NowEpochMs() + 10000;

		string err;
		if (!quack_mesh::SignEnvelope(env, state.identity_keys.private_key, err)) {
			throw InternalException("mesh_ping: failed to sign PING envelope: %s", err);
		}
		const string wire = quack_mesh::EncodeEnvelopeWire(env);
		const string inner = "FROM mesh_exec(" + SqlQuote(wire) + ")";
		string q = StringUtil::Format("FROM quack_query(%s, %s, disable_ssl=%s", SqlQuote(first_hop.uri),
		                              SqlQuote(inner), state.disable_ssl ? "true" : "false");
		if (!first_hop.outbound_token.empty()) {
			q += ", token=" + SqlQuote(first_hop.outbound_token);
		}
		q += ")";

		const auto t0 = std::chrono::steady_clock::now();
		auto qr = conn.Query(q);
		const auto t1 = std::chrono::steady_clock::now();
		if (qr->HasError()) {
			throw InvalidInputException("mesh_ping('%s') failed: %s", dest_node, qr->GetError());
		}
		auto chunk = qr->Fetch();
		if (!chunk || chunk->size() == 0) {
			throw InvalidInputException("mesh_ping('%s'): empty PING reply", dest_node);
		}
		const double rtt_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
		gs->rows.push_back(
		    {chunk->GetValue(0, 0), chunk->GetValue(1, 0), Value::DOUBLE(rtt_ms), chunk->GetValue(2, 0)});
	}
	return std::move(gs);
}

void MeshPingScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &gs = data.global_state->Cast<MeshPingGlobalState>();
	idx_t count = 0;
	while (gs.offset < gs.rows.size() && count < STANDARD_VECTOR_SIZE) {
		const auto &row = gs.rows[gs.offset++];
		for (idx_t c = 0; c < row.size(); ++c) {
			output.data[c].SetValue(count, row[c]);
		}
		++count;
	}
	output.SetCardinalityUnsafe(count);
}

} // namespace

void RegisterMeshExecFunctions(ExtensionLoader &loader) {
	{
		TableFunction fn("mesh_exec", {LogicalType::VARCHAR}, MeshExecScan, MeshExecBind, MeshExecInitGlobal);
		loader.RegisterFunction(fn);
	}
	{
		FunctionSignature sig;
		sig.AddParameter(LogicalType::VARCHAR);
		sig.AddKeywordOnly(Identifier("count"), LogicalType::INTEGER, Value::INTEGER(1));
		TableFunction fn("mesh_ping", std::move(sig), MeshPingScan, MeshPingBind, MeshPingInitGlobal);
		loader.RegisterFunction(fn);
	}
}

} // namespace duckdb
