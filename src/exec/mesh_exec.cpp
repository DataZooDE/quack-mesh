#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh/mesh_storage.hpp"
#include "quack_mesh/quack_transport.hpp"
#include "quack_mesh/auth_bridge_core.hpp"
#include "quack_mesh/bloom.hpp"
#include "quack_mesh/cost_model.hpp"
#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/mesh_auth_bridge.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/view_catalog_entry.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/vector_operations/binary_executor.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/prepared_statement.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/storage/data_table.hpp"
#include "duckdb/storage/statistics/base_statistics.hpp"
#include "duckdb/parser/common_table_expression_info.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node/cte_node.hpp"
#include "duckdb/parser/query_node/delete_query_node.hpp"
#include "duckdb/parser/query_node/insert_query_node.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/query_node/set_operation_node.hpp"
#include "duckdb/parser/query_node/update_query_node.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/delete_statement.hpp"
#include "duckdb/parser/statement/insert_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/statement/update_statement.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"
#include "duckdb/parser/tableref/joinref.hpp"
#include "duckdb/parser/tableref/subqueryref.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <map>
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
		if (quack_mesh::IsForbiddenRemoteMeshFunction(lname)) {
			throw InvalidInputException("MESH_AUTHZ_DENIED: function '%s' is forbidden via remote mesh_exec",
			                            fn.FunctionName().GetIdentifierName());
		}
	}
	ParsedExpressionIterator::EnumerateChildren(
	    expr, [&](const ParsedExpression &child) { CheckExpressionSafe(child); });
}

void CheckQueryNodeSafe(QueryNode &node, const string &allowed_mesh_tmp_table = "");

bool IsForbiddenInternalSchema(const string &lschema) {
	return lschema == "_quack_mesh" || lschema == "information_schema" || lschema == "pg_catalog" ||
	       lschema == "system" || lschema == "temp";
}

void CheckTableRefSafe(TableRef &ref, const string &allowed_mesh_tmp_table = "") {
	if (ref.type == TableReferenceType::BASE_TABLE) {
		const auto &bt = ref.Cast<BaseTableRef>();
		const auto &qname = bt.GetQualifiedName();
		const string lschema = StringUtil::Lower(qname.Schema().GetIdentifierName());
		const string ltable = StringUtil::Lower(qname.Name().GetIdentifierName());
		const bool is_allowed_stage =
		    !allowed_mesh_tmp_table.empty() && lschema == "mesh_tmp" && ltable == allowed_mesh_tmp_table;
		if (!is_allowed_stage &&
		    (lschema == "_quack_mesh" || lschema == "mesh_tmp" || ltable.rfind("_quack_mesh", 0) == 0 ||
		     ltable == "duckdb_secrets" || ltable == "duckdb_settings" || ltable.rfind("pragma_", 0) == 0)) {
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
			CheckQueryNodeSafe(*sq.subquery->node, allowed_mesh_tmp_table);
		}
	} else if (ref.type == TableReferenceType::JOIN) {
		auto &jr = ref.Cast<JoinRef>();
		if (jr.left) {
			CheckTableRefSafe(*jr.left, allowed_mesh_tmp_table);
		}
		if (jr.right) {
			CheckTableRefSafe(*jr.right, allowed_mesh_tmp_table);
		}
	}
	ParsedExpressionIterator::EnumerateTableRefChildren(
	    ref, [&](unique_ptr<ParsedExpression> &expr) { CheckExpressionSafe(*expr); }, [](TableRef &) {});
}

void CheckQueryNodeSafe(QueryNode &node, const string &allowed_mesh_tmp_table) {
	for (auto &cte : node.cte_map.map) {
		if (cte.second && cte.second->query_node) {
			CheckQueryNodeSafe(*cte.second->query_node, allowed_mesh_tmp_table);
		}
	}
	if (node.type == QueryNodeType::SELECT_NODE) {
		auto &sel = node.Cast<SelectNode>();
		if (sel.from_table) {
			CheckTableRefSafe(*sel.from_table, allowed_mesh_tmp_table);
		}
	} else if (node.type == QueryNodeType::SET_OPERATION_NODE) {
		auto &setop = node.Cast<SetOperationNode>();
		for (auto &child : setop.children) {
			if (child) {
				CheckQueryNodeSafe(*child, allowed_mesh_tmp_table);
			}
		}
	}
	ParsedExpressionIterator::EnumerateQueryNodeChildren(
	    node, [&](unique_ptr<ParsedExpression> &expr) { CheckExpressionSafe(*expr); },
	    [&](TableRef &child_ref) { CheckTableRefSafe(child_ref, allowed_mesh_tmp_table); });
}

void ValidateRemoteQuerySql(const string &sql) {
	const auto guard_res = quack_mesh::CheckRemoteMeshSqlAllowed(sql);
	if (!guard_res.allowed) {
		throw InvalidInputException("%s: %s", guard_res.code, guard_res.reason);
	}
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

void ValidateTargetSchemaAndTable(const string &schema_raw, const string &table_raw, bool stage_only,
                                  const string &expected_stage_table) {
	const string lschema = StringUtil::Lower(schema_raw.empty() ? "main" : schema_raw);
	const string ltable = StringUtil::Lower(table_raw);
	if (stage_only) {
		if (lschema != "mesh_tmp" || ltable != expected_stage_table) {
			throw InvalidInputException("MESH_AUTHZ_DENIED: WRITE_STAGE may only modify 'mesh_tmp.%s'",
			                            expected_stage_table);
		}
		return;
	}
	if (IsForbiddenInternalSchema(lschema) || lschema == "mesh_tmp" || ltable.rfind("_quack_mesh", 0) == 0) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: remote write to internal table '%s.%s' is forbidden",
		                            schema_raw, table_raw);
	}
}

void ValidateRemoteWriteSql(const string &sql, quack_mesh::EnvelopeKind kind, const string &qid) {
	Parser parser(Parser::GetBuiltinParser());
	parser.ParseQuery(sql);
	const string expected_stage = StringUtil::Lower("q_" + SanitizeIdentifierSuffix(qid));

	if (kind == quack_mesh::EnvelopeKind::WRITE_STAGE) {
		if (parser.statements.empty() || parser.statements.size() > 2) {
			throw InvalidInputException("MESH_AUTHZ_DENIED: WRITE_STAGE permits 1 or 2 statements");
		}
	} else {
		if (parser.statements.empty()) {
			throw InvalidInputException("MESH_AUTHZ_DENIED: remote write requires at least one statement");
		}
	}

	const bool stage_only = (kind == quack_mesh::EnvelopeKind::WRITE_STAGE);
	const string allowed_read_stage = (kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) ? expected_stage : "";

	for (const auto &stmt : parser.statements) {
		if (stmt->type == StatementType::INSERT_STATEMENT) {
			auto &ins = stmt->Cast<InsertStatement>();
			if (!ins.node) {
				throw InvalidInputException("MESH_AUTHZ_DENIED: malformed INSERT");
			}
			ValidateTargetSchemaAndTable(ins.node->qualified_name.Schema().GetIdentifierName(),
			                             ins.node->qualified_name.Name().GetIdentifierName(), stage_only, expected_stage);
			if (ins.node->select_statement && ins.node->select_statement->node) {
				CheckQueryNodeSafe(*ins.node->select_statement->node, allowed_read_stage);
			}
			for (const auto &ret : ins.node->returning_list) {
				if (ret) {
					CheckExpressionSafe(*ret);
				}
			}
		} else if (!stage_only && stmt->type == StatementType::UPDATE_STATEMENT) {
			auto &upd = stmt->Cast<UpdateStatement>();
			if (!upd.node || !upd.node->table || upd.node->table->type != TableReferenceType::BASE_TABLE) {
				throw InvalidInputException("MESH_AUTHZ_DENIED: malformed UPDATE");
			}
			const auto &qname = upd.node->table->Cast<BaseTableRef>().GetQualifiedName();
			ValidateTargetSchemaAndTable(qname.Schema().GetIdentifierName(), qname.Name().GetIdentifierName(), false, "");
			if (upd.node->from_table) {
				CheckTableRefSafe(*upd.node->from_table, allowed_read_stage);
			}
			if (upd.node->set_info) {
				if (upd.node->set_info->condition) {
					CheckExpressionSafe(*upd.node->set_info->condition);
				}
				for (const auto &expr : upd.node->set_info->expressions) {
					if (expr) {
						CheckExpressionSafe(*expr);
					}
				}
			}
		} else if (!stage_only && stmt->type == StatementType::DELETE_STATEMENT) {
			auto &del = stmt->Cast<DeleteStatement>();
			if (!del.node || !del.node->table || del.node->table->type != TableReferenceType::BASE_TABLE) {
				throw InvalidInputException("MESH_AUTHZ_DENIED: malformed DELETE");
			}
			const auto &qname = del.node->table->Cast<BaseTableRef>().GetQualifiedName();
			ValidateTargetSchemaAndTable(qname.Schema().GetIdentifierName(), qname.Name().GetIdentifierName(), false, "");
			for (auto &using_ref : del.node->using_clauses) {
				if (using_ref) {
					CheckTableRefSafe(*using_ref, allowed_read_stage);
				}
			}
			if (del.node->condition) {
				CheckExpressionSafe(*del.node->condition);
			}
		} else if (stmt->type == StatementType::CREATE_STATEMENT) {
			auto &cr = stmt->Cast<CreateStatement>();
			if (!cr.info || cr.info->type != CatalogType::TABLE_ENTRY) {
				throw InvalidInputException("MESH_AUTHZ_DENIED: remote CREATE only permits TABLE entries");
			}
			auto &tbl_info = cr.info->Cast<CreateTableInfo>();
			ValidateTargetSchemaAndTable(tbl_info.GetQualifiedName().Schema().GetIdentifierName(),
			                             tbl_info.GetTableName().GetIdentifierName(), stage_only, expected_stage);
			if (tbl_info.query && tbl_info.query->node) {
				CheckQueryNodeSafe(*tbl_info.query->node, allowed_read_stage);
			}
		} else {
			throw InvalidInputException("MESH_AUTHZ_DENIED: statement type not permitted via remote write");
		}
	}
}

string HexEncodeSha256(const std::array<uint8_t, quack_mesh::kSha256DigestBytes> &digest) {
	static constexpr char kHex[] = "0123456789abcdef";
	string out;
	out.reserve(digest.size() * 2);
	for (uint8_t b : digest) {
		out.push_back(kHex[(b >> 4) & 0x0F]);
		out.push_back(kHex[b & 0x0F]);
	}
	return out;
}

string QualifiedMeshTmpTable(const MeshInstanceState &state, const string &table_name) {
	return QuoteMeshSqlIdentifier(state.state_catalog) + ".mesh_tmp." + QuoteMeshSqlIdentifier(table_name);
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
	auto keys = SnapshotIdentityKeys(state);
	if (!keys || !quack_mesh::SignEnvelope(env, keys->private_key, err)) {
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
	SyncAttachedPeerCatalogs(db, state);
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
	string prev_pubkey_b64;
	if (!LookupNodePubkeys(state, env.origin, pubkey_b64, prev_pubkey_b64) && env.hop > 0) {
		// Pull LSDB delta from authenticated previous hop to discover new peers.
		PullLsdbDeltaFromPeer(db, state, env.route[env.hop - 1]);
		{
			std::lock_guard<std::mutex> guard(state.mu);
			if (state.revocations.find(env.origin) != state.revocations.end()) {
				throw InvalidInputException("MESH_REVOKED: origin '%s' has been revoked", env.origin);
			}
		}
		LookupNodePubkeys(state, env.origin, pubkey_b64, prev_pubkey_b64);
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
	bool sig_ok = quack_mesh::VerifyEnvelopeSignature(env, pubkey_b64);
	if (!sig_ok && !prev_pubkey_b64.empty()) {
		const int64_t kKeyRotationGraceMs = 24LL * 60LL * 60LL * 1000LL;
		const int64_t rotated_at = (env.origin == state.node_id) ? state.key_rotated_at_ms : 0;
		if (rotated_at == 0 || (NowEpochMs() - rotated_at) <= kKeyRotationGraceMs) {
			sig_ok = quack_mesh::VerifyEnvelopeSignature(env, prev_pubkey_b64);
		}
	}
	if (!sig_ok) {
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
		    !payload["node_id"].is_string() || !payload.contains("pubkey") || !payload["pubkey"].is_string() ||
		    !payload.contains("advertise_uri") || !payload["advertise_uri"].is_string() ||
		    !payload.contains("token_id") || !payload["token_id"].is_string() || !payload.contains("secret_nonce") ||
		    !payload["secret_nonce"].is_string() ||
		    (payload.contains("reverse_link_token") && !payload["reverse_link_token"].is_string())) {
			throw InvalidInputException("MESH_MALFORMED: invalid PAIR_HELLO payload");
		}
		const string joiner_id = payload["node_id"].get<string>();
		const string joiner_pub = payload["pubkey"].get<string>();
		const string adv_uri = payload["advertise_uri"].get<string>();
		if (joiner_id == state.node_id) {
			throw InvalidInputException("MESH_PAIR_CONFLICT: joiner_id '%s' cannot match inviter node_id", joiner_id);
		}
		const bool valid_scheme = (adv_uri.rfind("quack:", 0) == 0 || adv_uri.rfind("quacks:", 0) == 0);
		if (!valid_scheme || adv_uri.find(' ') != string::npos || adv_uri.find('\'') != string::npos) {
			throw InvalidInputException("MESH_MALFORMED: invalid PAIR_HELLO advertise_uri");
		}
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
		    !payload["node_id"].is_string() || !payload.contains("token_id") || !payload["token_id"].is_string() ||
		    !payload.contains("secret_nonce") || !payload["secret_nonce"].is_string()) {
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

	if (env.kind == quack_mesh::EnvelopeKind::TRACE) {
		if (env.sql.empty()) {
			throw InvalidInputException("MESH_MALFORMED: TRACE envelope missing qid");
		}
		return_types = {LogicalType::VARCHAR, LogicalType::INTEGER, LogicalType::INTEGER, LogicalType::VARCHAR,
		                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BIGINT,
		                LogicalType::BIGINT,  LogicalType::BIGINT,  LogicalType::BIGINT,  LogicalType::BIGINT,
		                LogicalType::VARCHAR};
		names = {"qid", "attempt", "hop",   "node", "role",  "peer_in", "peer_out",
		         "t0",  "t_first", "t_end", "rows", "bytes", "error"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::CATALOG) {
		if (state.auth_mode == "quack_oauth") {
			VerifyAndAuthorizeOAuthEnvelope(*context.db, state, env, false);
		}
		return_types = {LogicalType::VARCHAR};
		names = {"catalog_json"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::STATS) {
		if (state.auth_mode == "quack_oauth") {
			VerifyAndAuthorizeOAuthEnvelope(*context.db, state, env, false);
		}
		return_types = {LogicalType::VARCHAR};
		names = {"stats_json"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::QUERY) {
		ValidateRemoteQuerySql(env.sql);
		if (state.auth_mode == "quack_oauth") {
			VerifyAndAuthorizeOAuthEnvelope(*context.db, state, env, true);
		}
		if (!env.schema_hash.empty()) {
			VerifySchemaHashOnOwner(*context.db, state, env.schema_hash);
		}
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

	if (env.kind == quack_mesh::EnvelopeKind::WRITE || env.kind == quack_mesh::EnvelopeKind::WRITE_STAGE ||
	    env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) {
		if (env.qid.empty()) {
			throw InvalidInputException("MESH_MALFORMED: write envelope missing qid");
		}
		ValidateRemoteWriteSql(env.sql, env.kind, env.qid);
		if (state.auth_mode == "quack_oauth") {
			VerifyAndAuthorizeOAuthEnvelope(*context.db, state, env, true);
		} else {
			Value aw_val;
			bool allow_writes = false;
			if (context.TryGetCurrentSetting(Identifier("mesh_allow_writes"), aw_val) && !aw_val.IsNull()) {
				allow_writes = aw_val.GetValue<bool>();
			}
			const auto dec = quack_mesh::EvaluateMeshKeyFallback(true, allow_writes, true);
			if (!dec.allowed) {
				throw InvalidInputException(
				    "MESH_WRITE_DENIED(%s): remote writes are disabled by default in mesh_key mode; "
				    "run SET GLOBAL mesh_allow_writes = true on owner '%s' to enable",
				    state.node_id, state.node_id);
			}
		}
		if ((env.kind == quack_mesh::EnvelopeKind::WRITE || env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) &&
		    !env.schema_hash.empty()) {
			VerifySchemaHashOnOwner(*context.db, state, env.schema_hash);
		}
		return_types = {LogicalType::BIGINT};
		names = {"rows"};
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
		if (joiner_id == state.node_id) {
			throw InvalidInputException("MESH_PAIR_CONFLICT: joiner_id '%s' cannot match self node_id", joiner_id);
		}
		auto existing_link = state.links.find(joiner_id);
		if (existing_link != state.links.end() && existing_link->second.pubkey != joiner_pub) {
			throw InvalidInputException("MESH_PAIR_CONFLICT: peer '%s' is already registered with a different pubkey",
			                            joiner_id);
		}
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
		if (existing_pend != state.pending_peers.end()) {
			if (existing_pend->second.pubkey != joiner_pub) {
				throw InvalidInputException("MESH_PAIR_CONFLICT: pending peer '%s' pubkey mismatch", joiner_id);
			}
			if (existing_pend->second.status == "REJECTED") {
				throw InvalidInputException("MESH_PAIR_REJECTED: peer '%s' was rejected", joiner_id);
			}
		}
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
		SyncAttachedPeerCatalogs(*context.db, state);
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
			if (pending.peer_link_token.empty()) {
				throw InvalidInputException("MESH_PAIR_CONFLICT: peer '%s' already retrieved its pairing token",
				                            joiner_id);
			}
			existing->second.peer_link_token.clear();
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
			uint64_t since_rx = 0;
			if (!bind.env.sql.empty()) {
				try {
					since_rx = std::stoull(bind.env.sql);
				} catch (...) {
					since_rx = 0;
				}
			}
			gs->static_rows.push_back({Value(BuildLsdbSyncJson(state, since_rx))});
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::TRACE) {
			const string tbl = QuoteMeshSqlIdentifier(state.state_catalog) + "._quack_mesh.trace_local";
			Connection tconn(*context.db);
			auto tres = tconn.Query(StringUtil::Format(
			    "SELECT qid, attempt, hop, node_id, role, coalesce(peer_in, ''), coalesce(peer_out, ''), t0, "
			    "coalesce(t_first, 0), coalesce(t_end, 0), rows, bytes, coalesce(error, '') "
			    "FROM %s WHERE qid = %s ORDER BY attempt, hop, t0",
			    tbl, SqlQuote(bind.env.sql)));
			if (!tres->HasError()) {
				while (auto chunk = tres->Fetch()) {
					for (idx_t r = 0; r < chunk->size(); ++r) {
						vector<Value> row;
						for (idx_t c = 0; c < chunk->ColumnCount(); ++c) {
							row.push_back(chunk->GetValue(c, r));
						}
						gs->static_rows.push_back(std::move(row));
					}
				}
			}
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::CATALOG) {
			gs->static_rows.push_back({Value(ComputeCatalogJsonAndDigest(*context.db, state))});
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::STATS) {
			gs->static_rows.push_back({Value(ComputeStatsJsonAndDigest(*context.db, state))});
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::QUERY && !bind.env.schema_hash.empty()) {
			VerifySchemaHashOnOwner(*context.db, state, bind.env.schema_hash);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::WRITE ||
		    bind.env.kind == quack_mesh::EnvelopeKind::WRITE_STAGE ||
		    bind.env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) {
			RunWriteTmpTtlGc(*context.db, state);
			if ((bind.env.kind == quack_mesh::EnvelopeKind::WRITE ||
			     bind.env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) &&
			    !bind.env.schema_hash.empty()) {
				VerifySchemaHashOnOwner(*context.db, state, bind.env.schema_hash);
			}
			int64_t affected_rows = 0;
			bool was_replay = false;
			string write_err;
			{
				std::lock_guard<std::mutex> write_guard(state.db_write_mu);
				const string wl_tbl = QuoteMeshSqlIdentifier(state.state_catalog) + "._quack_mesh.write_log";
				const int32_t batch_i32 = static_cast<int32_t>(bind.env.batch);
				Connection check_conn(*context.db);
				auto dup_res = check_conn.Query(StringUtil::Format(
				    "SELECT rows FROM %s WHERE qid = %s AND batch = %d LIMIT 1", wl_tbl, SqlQuote(bind.env.qid),
				    batch_i32));
				if (dup_res->HasError()) {
					throw InvalidInputException("MESH_WRITE_ERROR: write_log lookup failed: %s", dup_res->GetError());
				}
				if (auto dup_chunk = dup_res->Fetch(); dup_chunk && dup_chunk->size() > 0) {
					affected_rows = dup_chunk->GetValue(0, 0).GetValue<int64_t>();
					was_replay = true;
				} else {
					if (bind.env.kind == quack_mesh::EnvelopeKind::WRITE_STAGE) {
						auto mk_schema = check_conn.Query(
						    "CREATE SCHEMA IF NOT EXISTS " + QuoteMeshSqlIdentifier(state.state_catalog) + ".mesh_tmp");
						if (mk_schema->HasError()) {
							throw InvalidInputException("MESH_WRITE_ERROR: failed to create mesh_tmp schema: %s",
							                            mk_schema->GetError());
						}
					}

					auto beg = check_conn.Query("BEGIN TRANSACTION");
					if (beg->HasError()) {
						throw InvalidInputException("MESH_WRITE_ERROR: BEGIN failed: %s", beg->GetError());
					}
					auto exec_res = check_conn.Query(bind.env.sql);
					if (exec_res->HasError()) {
						check_conn.Query("ROLLBACK");
						write_err = exec_res->GetError();
					} else {
						if (auto res_chunk = exec_res->Fetch();
						    res_chunk && res_chunk->size() > 0 && res_chunk->ColumnCount() > 0 &&
						    res_chunk->data[0].GetType().IsIntegral()) {
							affected_rows = res_chunk->GetValue(0, 0).GetValue<int64_t>();
						}
						auto log_res = check_conn.Query(StringUtil::Format(
						    "INSERT INTO %s (qid, batch, applied_at, rows) VALUES (%s, %d, TIMESTAMP %s, %lld)", wl_tbl,
						    SqlQuote(bind.env.qid), batch_i32, SqlQuote(FormatEpochMsUtc(NowEpochMs())),
						    static_cast<long long>(affected_rows)));
						if (log_res->HasError()) {
							check_conn.Query("ROLLBACK");
							throw InvalidInputException("MESH_WRITE_ERROR: write_log insert failed: %s",
							                            log_res->GetError());
						}
						if (bind.env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) {
							const string stage_tbl =
							    QualifiedMeshTmpTable(state, "q_" + SanitizeIdentifierSuffix(bind.env.qid));
							check_conn.Query("DROP TABLE IF EXISTS " + stage_tbl);
						}
						auto com = check_conn.Query("COMMIT");
						if (com->HasError()) {
							check_conn.Query("ROLLBACK");
							throw InvalidInputException("MESH_WRITE_ERROR: COMMIT failed: %s", com->GetError());
						}
					}
				}
			}

			if (!write_err.empty()) {
				RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
				                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, 0,
				                 NowEpochMs(), 0, 0, write_err);
				throw InvalidInputException("MESH_WRITE_ERROR: %s", write_err);
			}
			RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
			                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, NowEpochMs(),
			                 NowEpochMs(), affected_rows, 0, was_replay ? "idempotent_replay" : "");
			gs->static_rows.push_back({Value::BIGINT(affected_rows)});
			return std::move(gs);
		}
	}

	// Streaming path (relay OR owner QUERY)
	gs->stream_conn = make_uniq<Connection>(*context.db);
	if (bind.is_relay) {
		gs->stream_conn->Query("SET GLOBAL http_retries = 0; SET GLOBAL http_timeout = 10;");
	}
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
		                 gs.t_first_ms, NowEpochMs(), gs.total_rows, gs.total_bytes, "MESH_DEADLINE", 1,
		                 static_cast<int32_t>(bind.env.hop));
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded during stream");
	}

	try {
		gs.current_chunk = gs.stream->Fetch();
	} catch (std::exception &ex) {
		const string msg = ex.what();
		RecordTraceLocal(*context.db, state, bind.env.qid, bind.is_relay ? "relay" : "owner",
		                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", bind.next_hop_id, gs.t0_ms,
		                 gs.t_first_ms, NowEpochMs(), gs.total_rows, gs.total_bytes, msg, 1,
		                 static_cast<int32_t>(bind.env.hop));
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
			                 gs.t_first_ms, NowEpochMs(), gs.total_rows, gs.total_bytes, "", 1,
			                 static_cast<int32_t>(bind.env.hop));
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
		if (bd->count <= 0 || bd->count > 100) {
			throw InvalidInputException("mesh_ping: count must be between 1 and 100");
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
		auto keys = SnapshotIdentityKeys(state);
		if (!keys || !quack_mesh::SignEnvelope(env, keys->private_key, err)) {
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

string QuoteMeshSqlIdentifier(const string &ident) {
	string out = "\"";
	for (char c : ident) {
		if (c == '"') {
			out += "\"\"";
		} else {
			out.push_back(c);
		}
	}
	out.push_back('"');
	return out;
}

string FormatMeshSqlLiteral(const Value &val, const LogicalType &type) {
	if (val.IsNull()) {
		return "NULL::" + type.ToString();
	}
	switch (type.id()) {
	case LogicalTypeId::BOOLEAN:
		return val.GetValue<bool>() ? "TRUE" : "FALSE";
	case LogicalTypeId::TINYINT:
	case LogicalTypeId::SMALLINT:
	case LogicalTypeId::INTEGER:
	case LogicalTypeId::BIGINT:
	case LogicalTypeId::UTINYINT:
	case LogicalTypeId::USMALLINT:
	case LogicalTypeId::UINTEGER:
	case LogicalTypeId::UBIGINT:
	case LogicalTypeId::HUGEINT:
	case LogicalTypeId::UHUGEINT:
		return val.ToString();
	case LogicalTypeId::FLOAT:
	case LogicalTypeId::DOUBLE: {
		const string s = val.ToString();
		if (s == "nan" || s == "NaN" || s == "inf" || s == "Infinity" || s == "-inf" || s == "-Infinity") {
			return "CAST(" + SqlQuote(s) + " AS " + type.ToString() + ")";
		}
		return s;
	}
	case LogicalTypeId::DECIMAL:
		return val.ToString() + "::" + type.ToString();
	case LogicalTypeId::VARCHAR:
		return SqlQuote(val.ToString());
	case LogicalTypeId::BLOB: {
		const string raw = StringValue::Get(val);
		static constexpr char kHex[] = "0123456789abcdef";
		string hex;
		hex.reserve(raw.size() * 2);
		for (unsigned char b : raw) {
			hex.push_back(kHex[(b >> 4) & 0x0F]);
			hex.push_back(kHex[b & 0x0F]);
		}
		return "from_hex('" + hex + "')";
	}
	default:
		return "CAST(" + SqlQuote(val.ToString()) + " AS " + type.ToString() + ")";
	}
}

string ComputeTableSchemaHash(const string &schema_name, const string &table_name,
                              const vector<std::pair<string, string>> &columns) {
	string canonical = schema_name + "." + table_name + ":";
	for (size_t i = 0; i < columns.size(); ++i) {
		if (i > 0) {
			canonical.push_back(';');
		}
		canonical += columns[i].first + "=" + columns[i].second;
	}
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> digest{};
	quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(canonical.data()), canonical.size(), digest);
	return HexEncodeSha256(digest);
}

string ComputeCatalogJsonAndDigest(DatabaseInstance &db, MeshInstanceState &state) {
	struct TableEntryMeta {
		string table_type;
		vector<std::pair<string, string>> columns;
	};
	std::map<string, std::map<string, TableEntryMeta>> schemas;
	vector<std::pair<string, string>> views_to_prepare;

	Connection conn(db);
	conn.BeginTransaction();
	try {
		auto &local_cat = Catalog::GetCatalog(*conn.context, Identifier(state.state_catalog));
		local_cat.ScanSchemas(*conn.context, [&](SchemaCatalogEntry &schema_entry) {
			const string sname = schema_entry.name.GetIdentifierName();
			const string lsname = StringUtil::Lower(sname);
			if (lsname == "_quack_mesh" || lsname == "mesh_tmp" || lsname == "information_schema" ||
			    lsname == "pg_catalog") {
				return;
			}
			schema_entry.Scan(*conn.context, CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
				if (entry.internal) {
					return;
				}
				if (entry.type == CatalogType::VIEW_ENTRY) {
					views_to_prepare.emplace_back(sname, entry.name.GetIdentifierName());
					return;
				}
				if (entry.type != CatalogType::TABLE_ENTRY) {
					return;
				}
				auto &tbl = entry.Cast<TableCatalogEntry>();
				auto &meta = schemas[sname][tbl.name.GetIdentifierName()];
				meta.table_type = "BASE TABLE";
				for (const auto &col : tbl.GetColumns().Physical()) {
					meta.columns.emplace_back(col.Name().GetIdentifierName(), col.Type().ToString());
				}
			});
		});
		for (const auto &vp : views_to_prepare) {
			const string q = "SELECT * FROM " + QuoteMeshSqlIdentifier(state.state_catalog) + "." +
			                 QuoteMeshSqlIdentifier(vp.first) + "." + QuoteMeshSqlIdentifier(vp.second) + " LIMIT 0";
			auto prep = conn.Prepare(q);
			if (prep->HasError()) {
				continue;
			}
			auto &meta = schemas[vp.first][vp.second];
			meta.table_type = "VIEW";
			const auto &vnames = prep->GetNames();
			const auto &vtypes = prep->GetTypes();
			for (size_t i = 0; i < vnames.size() && i < vtypes.size(); ++i) {
				meta.columns.emplace_back(vnames[i], vtypes[i].ToString());
			}
		}
		conn.Commit();
	} catch (...) {
		conn.Rollback();
		throw;
	}

	Json root = Json::object();
	Json schemas_json = Json::object();
	string digest_input;
	for (const auto &sp : schemas) {
		Json tables_json = Json::object();
		for (const auto &tp : sp.second) {
			const string shash = ComputeTableSchemaHash(sp.first, tp.first, tp.second.columns);
			digest_input += sp.first + "." + tp.first + "=" + shash + "\n";

			Json tbl = Json::object();
			tbl["table_type"] = tp.second.table_type;
			tbl["schema_hash"] = shash;
			Json cols = Json::array();
			for (const auto &cp : tp.second.columns) {
				Json c = Json::object();
				c["name"] = cp.first;
				c["type"] = cp.second;
				cols.push_back(std::move(c));
			}
			tbl["columns"] = std::move(cols);
			tables_json[tp.first] = std::move(tbl);
		}
		schemas_json[sp.first] = std::move(tables_json);
	}
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> cat_digest{};
	quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(digest_input.data()), digest_input.size(), cat_digest);
	root["catalog_digest"] = HexEncodeSha256(cat_digest);
	root["schemas"] = std::move(schemas_json);
	return root.dump();
}

void VerifySchemaHashOnOwner(DatabaseInstance &db, MeshInstanceState &state, const string &schema_hash_spec) {
	Json spec = Json::parse(schema_hash_spec, nullptr, false);
	if (spec.is_discarded() || !spec.is_object()) {
		throw InvalidInputException("MESH_SCHEMA_CHANGED: invalid schema_hash specification");
	}
	Connection conn(db);
	for (auto it = spec.begin(); it != spec.end(); ++it) {
		if (!it.value().is_string()) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: malformed schema_hash value");
		}
		const string &qualified = it.key();
		const auto dot_pos = qualified.find('.');
		if (dot_pos == string::npos) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: invalid qualified table '%s'", qualified);
		}
		const string sname = qualified.substr(0, dot_pos);
		const string tname = qualified.substr(dot_pos + 1);
		const string expected = it.value().get<string>();

		vector<std::pair<string, string>> cols;
		bool is_view = false;
		bool found = false;
		conn.BeginTransaction();
		try {
			auto &local_cat = Catalog::GetCatalog(*conn.context, Identifier(state.state_catalog));
			auto entry = local_cat.GetEntry(*conn.context, CatalogType::TABLE_ENTRY, Identifier(sname),
			                                Identifier(tname), OnEntryNotFound::RETURN_NULL);
			if (entry) {
				if (entry->type == CatalogType::VIEW_ENTRY) {
					is_view = true;
					found = true;
				} else if (entry->type == CatalogType::TABLE_ENTRY) {
					auto &tbl = entry->Cast<TableCatalogEntry>();
					for (const auto &col : tbl.GetColumns().Physical()) {
						cols.emplace_back(col.Name().GetIdentifierName(), col.Type().ToString());
					}
					found = true;
				}
			}
			conn.Commit();
		} catch (...) {
			conn.Rollback();
			throw;
		}
		if (is_view) {
			const string q = "SELECT * FROM " + QuoteMeshSqlIdentifier(state.state_catalog) + "." +
			                 QuoteMeshSqlIdentifier(sname) + "." + QuoteMeshSqlIdentifier(tname) + " LIMIT 0";
			auto prep = conn.Prepare(q);
			if (prep->HasError()) {
				found = false;
			} else {
				const auto &vnames = prep->GetNames();
				const auto &vtypes = prep->GetTypes();
				for (size_t i = 0; i < vnames.size() && i < vtypes.size(); ++i) {
					cols.emplace_back(vnames[i], vtypes[i].ToString());
				}
			}
		}
		if (!found || cols.empty()) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: table '%s.%s' no longer exists on '%s'", sname, tname,
			                            state.node_id);
		}
		const string live_hash = ComputeTableSchemaHash(sname, tname, cols);
		if (live_hash != expected) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: schema mismatch for '%s.%s' on '%s' (expected %s, got %s)",
			                            sname, tname, state.node_id, expected, live_hash);
		}
	}
}

void RunWriteTmpTtlGc(DatabaseInstance &db, MeshInstanceState &state, int64_t ttl_ms) {
	if (ttl_ms <= 0) {
		return;
	}
	const int64_t cutoff_ms = NowEpochMs() - ttl_ms;
	std::lock_guard<std::mutex> write_guard(state.db_write_mu);
	Connection conn(db);
	const string wl_tbl = QuoteMeshSqlIdentifier(state.state_catalog) + "._quack_mesh.write_log";
	auto expired = conn.Query(StringUtil::Format(
	    "SELECT w.qid FROM %s w "
	    "WHERE w.batch > 0 "
	    "  AND NOT EXISTS (SELECT 1 FROM %s c WHERE c.qid = w.qid AND c.batch = -1) "
	    "GROUP BY w.qid HAVING MAX(epoch_ms(w.applied_at)) < %lld",
	    wl_tbl, wl_tbl, static_cast<long long>(cutoff_ms)));
	if (expired->HasError()) {
		return;
	}
	vector<string> stale_qids;
	while (auto chunk = expired->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); ++r) {
			stale_qids.push_back(chunk->GetValue(0, r).ToString());
		}
	}
	for (const auto &qid : stale_qids) {
		const string stbl = QualifiedMeshTmpTable(state, "q_" + SanitizeIdentifierSuffix(qid));
		conn.Query("DROP TABLE IF EXISTS " + stbl);
		conn.Query(StringUtil::Format("DELETE FROM %s WHERE qid = %s AND batch > 0", wl_tbl, SqlQuote(qid)));
	}
}

namespace {

thread_local string g_tls_principal_token;

string BuildRouteDispatchSqlForPath(MeshInstanceState &state, const vector<string> &route,
                                    quack_mesh::EnvelopeKind kind, const string &sql, const string &schema_hash,
                                    const string &qid, int64_t batch, int64_t timeout_ms) {
	bool disable_ssl = true;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		disable_ssl = state.disable_ssl;
	}
	quack_mesh::Envelope env;
	env.v = quack_mesh::kEnvelopeVersion;
	env.qid = qid.empty() ? GenerateQid() : qid;
	env.kind = kind;
	env.origin = state.node_id;
	env.route = route;
	env.hop = 0;
	env.deadline_ms = NowEpochMs() + timeout_ms;
	env.sql = sql;
	env.schema_hash = schema_hash;
	env.batch = batch;
	env.principal = g_tls_principal_token;

	string err;
	auto keys = SnapshotIdentityKeys(state);
	if (!keys || !quack_mesh::SignEnvelope(env, keys->private_key, err)) {
		throw InternalException("BuildRouteDispatchSql: signing failed: %s", err);
	}

	if (route.size() == 1 && route[0] == state.node_id) {
		const string wire = quack_mesh::EncodeEnvelopeWire(env);
		return "FROM mesh_exec(" + SqlQuote(wire) + ")";
	}

	if (!quack_mesh::ForwardEnvelope(env, err)) {
		throw InvalidInputException("MESH_MISROUTED: %s", err);
	}
	const string &next_hop = route[1];
	string next_uri;
	string next_token;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto it = state.links.find(next_hop);
		if (it == state.links.end() || it->second.state == "DOWN") {
			throw InvalidInputException("MESH_OWNER_UNREACHABLE: next hop '%s' is unavailable", next_hop);
		}
		next_uri = it->second.uri;
		next_token = it->second.outbound_token;
	}
	const string wire = quack_mesh::EncodeEnvelopeWire(env);
	const string inner = "FROM mesh_exec(" + SqlQuote(wire) + ")";
	string exec_sql = StringUtil::Format("FROM quack_query(%s, %s, disable_ssl=%s", SqlQuote(next_uri), SqlQuote(inner),
	                                     disable_ssl ? "true" : "false");
	if (!next_token.empty()) {
		exec_sql += ", token=" + SqlQuote(next_token);
	}
	exec_sql += ")";
	return exec_sql;
}

vector<string> ResolveRouteWithPull(DatabaseInstance &db, MeshInstanceState &state, const string &dest_node) {
	if (!state.initialized) {
		throw InvalidInputException("MESH_NOT_READY: local node is not initialized (run CALL mesh_up)");
	}
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.revocations.find(dest_node) != state.revocations.end()) {
			throw InvalidInputException("MESH_REVOKED: destination '%s' has been revoked", dest_node);
		}
	}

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
			PullLsdbDeltaFromPeer(db, state, pid);
		}
		route = FindRouteToNode(state, dest_node);
	}
	if (route.empty()) {
		throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): no route to node '%s'", dest_node, dest_node);
	}
	return route;
}

} // namespace

void MarkLinkSuspect(DatabaseInstance &db, MeshInstanceState &state, const string &peer_id) {
	MeshPeerLink updated;
	bool found = false;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto it = state.links.find(peer_id);
		if (it != state.links.end()) {
			it->second.suspect_until_ms = NowEpochMs() + 15000;
			++it->second.failures;
			updated = it->second;
			found = true;
		}
		RecomputeRoutingTableLocked(state);
	}
	if (found) {
		try {
			PersistLinkRow(db, state, updated);
		} catch (...) {
		}
	}
}

vector<string> FindAlternativeRoute(MeshInstanceState &state, const string &dest_node,
                                    const vector<string> &failed_route) {
	if (failed_route.size() < 2) {
		return {};
	}
	std::lock_guard<std::mutex> guard(state.mu);
	if (failed_route.size() > 2) {
		auto alt = state.routing_table.ComputeAlternativePathAvoidingNode(dest_node, failed_route[1]);
		if (alt && alt->reachable) {
			return vector<string>(alt->path.begin(), alt->path.end());
		}
	}
	auto alt = state.routing_table.ComputeAlternativePath(dest_node, failed_route[0], failed_route[1]);
	if (alt && alt->reachable) {
		return vector<string>(alt->path.begin(), alt->path.end());
	}
	return {};
}

std::pair<unique_ptr<Connection>, unique_ptr<QueryResult>>
SubmitMeshEnvelopeForRoute(DatabaseInstance &db, MeshInstanceState &state, const vector<string> &route,
                           quack_mesh::EnvelopeKind kind, const string &sql, const string &schema_hash,
                           const string &qid, int64_t batch, int64_t timeout_ms) {
	const string exec_sql = BuildRouteDispatchSqlForPath(state, route, kind, sql, schema_hash, qid, batch, timeout_ms);
	auto conn = make_uniq<Connection>(db);
	conn->Query("SET GLOBAL http_retries = 0; SET GLOBAL http_timeout = 10;");
	auto res = conn->Submit(exec_sql);
	if (res->HasError()) {
		throw InvalidInputException("%s", res->GetError());
	}
	return {std::move(conn), std::move(res)};
}

std::pair<unique_ptr<Connection>, unique_ptr<QueryResult>>
SubmitMeshEnvelope(DatabaseInstance &db, MeshInstanceState &state, const string &dest_node, quack_mesh::EnvelopeKind kind,
                   const string &sql, const string &schema_hash, const string &qid, int64_t batch, int64_t timeout_ms) {
	const vector<string> route = ResolveRouteWithPull(db, state, dest_node);
	return SubmitMeshEnvelopeForRoute(db, state, route, kind, sql, schema_hash, qid, batch, timeout_ms);
}

unique_ptr<QueryResult> ExecuteMeshEnvelope(DatabaseInstance &db, MeshInstanceState &state, const string &dest_node,
                                            quack_mesh::EnvelopeKind kind, const string &sql,
                                            const string &schema_hash, const string &qid, int64_t batch,
                                            int64_t timeout_ms) {
	const string effective_qid = qid.empty() ? GenerateQid() : qid;
	const vector<string> route = ResolveRouteWithPull(db, state, dest_node);
	try {
		const string exec_sql =
		    BuildRouteDispatchSqlForPath(state, route, kind, sql, schema_hash, effective_qid, batch, timeout_ms);
		Connection conn(db);
		auto res = conn.Query(exec_sql);
		if (res->HasError()) {
			throw InvalidInputException("%s", res->GetError());
		}
		return res;
	} catch (std::exception &ex) {
		const string msg = ex.what();
		if (!IsRetryableMeshTransportError(msg) || route.size() < 2) {
			throw;
		}
		MarkLinkSuspect(db, state, route[1]);
		const vector<string> alt = FindAlternativeRoute(state, dest_node, route);
		if (alt.empty()) {
			throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): %s", dest_node, msg);
		}
		const string alt_sql =
		    BuildRouteDispatchSqlForPath(state, alt, kind, sql, schema_hash, effective_qid, batch, timeout_ms);
		Connection conn(db);
		auto res = conn.Query(alt_sql);
		if (res->HasError()) {
			throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): %s", dest_node, res->GetError());
		}
		return res;
	}
}

string ComputeStatsJsonAndDigest(DatabaseInstance &db, MeshInstanceState &state) {
	struct ColStatsMeta {
		string name;
		uint64_t ndv = 0;
		uint64_t width_bytes = 8;
	};
	struct TableStatsMeta {
		uint64_t row_count = 0;
		uint64_t approx_bytes = 0;
		vector<ColStatsMeta> columns;
	};
	std::map<string, std::map<string, TableStatsMeta>> schemas;

	auto estimate_type_width = [](const LogicalType &t) -> uint64_t {
		switch (t.id()) {
		case LogicalTypeId::BOOLEAN:
		case LogicalTypeId::TINYINT:
		case LogicalTypeId::UTINYINT:
			return 1;
		case LogicalTypeId::SMALLINT:
		case LogicalTypeId::USMALLINT:
			return 2;
		case LogicalTypeId::INTEGER:
		case LogicalTypeId::UINTEGER:
		case LogicalTypeId::FLOAT:
		case LogicalTypeId::DATE:
			return 4;
		case LogicalTypeId::BIGINT:
		case LogicalTypeId::UBIGINT:
		case LogicalTypeId::DOUBLE:
		case LogicalTypeId::TIMESTAMP:
		case LogicalTypeId::DECIMAL:
			return 8;
		case LogicalTypeId::HUGEINT:
		case LogicalTypeId::UHUGEINT:
		case LogicalTypeId::UUID:
			return 16;
		default:
			return 24;
		}
	};

	Connection conn(db);
	conn.BeginTransaction();
	try {
		auto &local_cat = Catalog::GetCatalog(*conn.context, Identifier(state.state_catalog));
		local_cat.ScanSchemas(*conn.context, [&](SchemaCatalogEntry &schema_entry) {
			const string sname = schema_entry.name.GetIdentifierName();
			const string lsname = StringUtil::Lower(sname);
			if (lsname == "_quack_mesh" || lsname == "mesh_tmp" || lsname == "information_schema" ||
			    lsname == "pg_catalog") {
				return;
			}
			schema_entry.Scan(*conn.context, CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
				if (entry.internal || entry.type != CatalogType::TABLE_ENTRY) {
					return;
				}
				auto &tbl = entry.Cast<TableCatalogEntry>();
				auto &meta = schemas[sname][tbl.name.GetIdentifierName()];
				meta.row_count = tbl.GetStorage().GetTotalRows();
				uint64_t row_width = 0;
				for (const auto &col : tbl.GetColumns().Physical()) {
					ColStatsMeta cmeta;
					cmeta.name = col.Name().GetIdentifierName();
					cmeta.width_bytes = estimate_type_width(col.Type());
					row_width += cmeta.width_bytes;
					auto st = tbl.GetStatistics(*conn.context, col.Oid());
					if (st) {
						idx_t dc = st->GetDistinctCount();
						cmeta.ndv = dc > 0 ? std::min<uint64_t>(dc, meta.row_count) : meta.row_count;
					} else {
						cmeta.ndv = meta.row_count;
					}
					meta.columns.push_back(std::move(cmeta));
				}
				meta.approx_bytes = meta.row_count * std::max<uint64_t>(row_width, 8);
			});
		});
		conn.Commit();
	} catch (...) {
		conn.Rollback();
		throw;
	}

	Json root = Json::object();
	Json schemas_json = Json::object();
	string digest_input;
	for (const auto &sp : schemas) {
		Json tables_json = Json::object();
		for (const auto &tp : sp.second) {
			digest_input += sp.first + "." + tp.first + "=" + std::to_string(tp.second.row_count) + ":" +
			                std::to_string(tp.second.approx_bytes) + "\n";
			Json tbl = Json::object();
			tbl["row_count"] = tp.second.row_count;
			tbl["approx_bytes"] = tp.second.approx_bytes;
			Json cols = Json::object();
			for (const auto &c : tp.second.columns) {
				Json cj = Json::object();
				cj["ndv"] = c.ndv;
				cols[c.name] = std::move(cj);
			}
			tbl["columns"] = std::move(cols);
			tables_json[tp.first] = std::move(tbl);
		}
		schemas_json[sp.first] = std::move(tables_json);
	}
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> st_digest{};
	quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(digest_input.data()), digest_input.size(), st_digest);
	root["stats_digest"] = HexEncodeSha256(st_digest);
	root["schemas"] = std::move(schemas_json);
	return root.dump();
}

uint64_t GetMeshConfigUInt64(ClientContext &context, const string &name, uint64_t default_val) {
	Value val;
	if (context.TryGetCurrentSetting(Identifier(name), val) && !val.IsNull()) {
		try {
			return val.GetValue<uint64_t>();
		} catch (...) {
			return default_val;
		}
	}
	return default_val;
}

string GetMeshConfigString(ClientContext &context, const string &name, const string &default_val) {
	Value val;
	if (context.TryGetCurrentSetting(Identifier(name), val) && !val.IsNull()) {
		return val.ToString();
	}
	return default_val;
}

bool GetMeshConfigBool(ClientContext &context, const string &name, bool default_val) {
	Value val;
	if (context.TryGetCurrentSetting(Identifier(name), val) && !val.IsNull()) {
		try {
			return val.GetValue<bool>();
		} catch (...) {
			return default_val;
		}
	}
	return default_val;
}

ScopedMeshPrincipalToken::ScopedMeshPrincipalToken(const string &token) : prev_(g_tls_principal_token) {
	g_tls_principal_token = token;
}

ScopedMeshPrincipalToken::~ScopedMeshPrincipalToken() {
	g_tls_principal_token = prev_;
}

MeshInflightGuard::MeshInflightGuard(MeshInstanceState &state, uint64_t max_inflight) : state_(&state) {
	const uint64_t cap = std::max<uint64_t>(max_inflight, 1);
	std::unique_lock<std::mutex> lock(state_->inflight_mu);
	state_->inflight_cv.wait(lock, [&]() { return state_->inflight_count < cap; });
	state_->inflight_count++;
}

MeshInflightGuard::~MeshInflightGuard() {
	if (!state_) {
		return;
	}
	{
		std::lock_guard<std::mutex> lock(state_->inflight_mu);
		if (state_->inflight_count > 0) {
			state_->inflight_count--;
		}
	}
	state_->inflight_cv.notify_one();
}

namespace {

struct CachedBloom {
	string raw_bytes;
	quack_mesh::BloomFilter filter;
};

const quack_mesh::BloomFilter &GetOrDeserializeBloom(const string_t &blob) {
	thread_local CachedBloom tls_cache;
	const char *ptr = blob.GetData();
	const size_t len = blob.GetSize();
	if (!tls_cache.raw_bytes.empty() && tls_cache.raw_bytes.size() == len &&
	    std::memcmp(tls_cache.raw_bytes.data(), ptr, len) == 0) {
		return tls_cache.filter;
	}
	quack_mesh::BloomFilter parsed;
	string err;
	if (!quack_mesh::BloomFilter::Deserialize(reinterpret_cast<const uint8_t *>(ptr), len, parsed, err)) {
		throw InvalidInputException("mesh_bloom_contains: Invalid bloom filter blob: %s", err);
	}
	tls_cache.raw_bytes.assign(ptr, len);
	tls_cache.filter = std::move(parsed);
	return tls_cache.filter;
}

void MeshBloomContainsVarchar(DataChunk &args, ExpressionState &, Vector &result) {
	BinaryExecutor::Execute<string_t, string_t, bool>(
	    args.data[0], args.data[1], result, args.size(), [](string_t blob, string_t key) {
		    const auto &bf = GetOrDeserializeBloom(blob);
		    return bf.Contains(reinterpret_cast<const uint8_t *>(key.GetData()), key.GetSize());
	    });
}

template <class T>
void MeshBloomContainsInt(DataChunk &args, ExpressionState &, Vector &result) {
	BinaryExecutor::Execute<string_t, T, bool>(args.data[0], args.data[1], result, args.size(),
	                                           [](string_t blob, T key) {
		                                           const auto &bf = GetOrDeserializeBloom(blob);
		                                           return bf.ContainsInt64(static_cast<int64_t>(key));
	                                           });
}

void MeshBloomContainsAny(DataChunk &args, ExpressionState &, Vector &result) {
	const idx_t count = args.size();
	result.SetVectorType(VectorType::FLAT_VECTOR);
	auto res_data = FlatVector::GetDataMutable<bool>(result);
	auto &res_validity = FlatVector::ValidityMutable(result);
	for (idx_t i = 0; i < count; ++i) {
		Value bval = args.data[0].GetValue(i);
		Value kval = args.data[1].GetValue(i);
		if (bval.IsNull() || kval.IsNull()) {
			res_validity.SetInvalid(i);
			continue;
		}
		const string blob_str = bval.GetValueUnsafe<string>();
		string_t blob_st(blob_str.data(), static_cast<uint32_t>(blob_str.size()));
		const auto &bf = GetOrDeserializeBloom(blob_st);
		if (kval.type().IsIntegral()) {
			res_data[i] = bf.ContainsInt64(kval.GetValue<int64_t>());
		} else {
			const string ks = kval.ToString();
			res_data[i] = bf.Contains(ks);
		}
	}
}

} // namespace

void RegisterMeshExecFunctions(ExtensionLoader &loader) {
	auto &db = loader.GetDatabaseInstance();
	auto &config = DBConfig::GetConfig(db);
	auto add_global_opt = [&](const string &name, const string &desc, LogicalType type, Value def_val,
	                          SetScope scope = SetScope::GLOBAL, set_option_callback_t set_fn = nullptr) {
		ExtensionOption opt(desc, std::move(type), set_fn, std::move(def_val), scope, false, false);
		config.AddExtensionOption(Identifier(name), std::move(opt));
	};
	auto reject_global_scope = [](ClientContext &, SetScope scope, Value &) {
		if (scope == SetScope::GLOBAL) {
			throw InvalidInputException("mesh_principal_token cannot be set globally; use session-local SET");
		}
	};
	add_global_opt("mesh_inline_limit",
	               "Maximum bytes for inline VALUES shipping in federated joins (default 4 MiB)",
	               LogicalType::UBIGINT, Value::UBIGINT(quack_mesh::kDefaultMeshInlineLimitBytes));
	add_global_opt("mesh_in_list_max",
	               "Maximum distinct keys for runtime IN-list semi-join before switching to Bloom filter",
	               LogicalType::UBIGINT, Value::UBIGINT(quack_mesh::kDefaultMeshInListMax));
	add_global_opt("mesh_max_inflight", "Maximum concurrent remote mesh fragment executions",
	               LogicalType::UBIGINT, Value::UBIGINT(16));
	add_global_opt("mesh_auth_mode", "Mesh authentication mode ('mesh_key' or 'quack_oauth')",
	               LogicalType::VARCHAR, Value("mesh_key"));
	add_global_opt("mesh_principal_token", "Caller bearer JWT forwarded in quack_oauth mode",
	               LogicalType::VARCHAR, Value(""), SetScope::SESSION, reject_global_scope);
	add_global_opt("mesh_query_timeout", "Default remote query deadline in milliseconds (default 60000)",
	               LogicalType::UBIGINT, Value::UBIGINT(60000));
	add_global_opt("mesh_allow_writes", "Allow remote writes in mesh_key mode (default false)",
	               LogicalType::BOOLEAN, Value::BOOLEAN(false));

	{
		ScalarFunctionSet bloom_set("mesh_bloom_contains");
		auto add_bloom_fn = [&](ScalarFunction fn) {
			fn.SetFallible();
			bloom_set.AddFunction(std::move(fn));
		};
		add_bloom_fn(ScalarFunction({LogicalType::BLOB, LogicalType::VARCHAR}, LogicalType::BOOLEAN,
		                            MeshBloomContainsVarchar));
		add_bloom_fn(ScalarFunction({LogicalType::BLOB, LogicalType::BIGINT}, LogicalType::BOOLEAN,
		                            MeshBloomContainsInt<int64_t>));
		add_bloom_fn(ScalarFunction({LogicalType::BLOB, LogicalType::INTEGER}, LogicalType::BOOLEAN,
		                            MeshBloomContainsInt<int32_t>));
		add_bloom_fn(ScalarFunction({LogicalType::BLOB, LogicalType::SMALLINT}, LogicalType::BOOLEAN,
		                            MeshBloomContainsInt<int16_t>));
		add_bloom_fn(ScalarFunction({LogicalType::BLOB, LogicalType::TINYINT}, LogicalType::BOOLEAN,
		                            MeshBloomContainsInt<int8_t>));
		add_bloom_fn(
		    ScalarFunction({LogicalType::BLOB, LogicalType::ANY}, LogicalType::BOOLEAN, MeshBloomContainsAny));
		loader.RegisterFunction(bloom_set);
	}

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
