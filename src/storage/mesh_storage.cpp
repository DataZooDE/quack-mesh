#include "quack_mesh/mesh_storage.hpp"
#include "quack_mesh/bloom.hpp"
#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_state.hpp"

#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/common/constants.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/column/column_data_collection.hpp"
#include "duckdb/common/vector_operations/vector_operations.hpp"
#include "duckdb/execution/expression_executor.hpp"
#include "duckdb/execution/physical_operator.hpp"
#include "duckdb/execution/physical_plan_generator.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/optimizer/optimizer_extension.hpp"
#include "duckdb/parser/column_definition.hpp"
#include "duckdb/parser/parsed_data/attach_info.hpp"
#include "duckdb/parser/parsed_data/create_schema_info.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/planner/expression/bound_between_expression.hpp"
#include "duckdb/planner/expression/bound_cast_expression.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression/bound_comparison_expression.hpp"
#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "duckdb/planner/expression/bound_operator_expression.hpp"
#include "duckdb/planner/expression/bound_reference_expression.hpp"
#include "duckdb/planner/operator/logical_create_table.hpp"
#include "duckdb/planner/operator/logical_delete.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/operator/logical_insert.hpp"
#include "duckdb/planner/operator/logical_merge_into.hpp"
#include "duckdb/planner/operator/logical_update.hpp"
#include "duckdb/transaction/meta_transaction.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <unordered_set>

namespace duckdb {

namespace {

using Json = nlohmann::json;

inline constexpr idx_t kMaxWriteStageBatchBytes = 4ULL * 1024ULL * 1024ULL;

// ---------------------------------------------------------------------------
// Complex Filter -> SQL Serializer (for MeshFragmentScan predicate pushdown)
// ---------------------------------------------------------------------------

bool TrySerializeBoundExprToSql(const Expression &expr, const vector<ColumnIndex> &column_ids,
                                const vector<string> &table_columns, string &sql_out) {
	switch (expr.GetExpressionClass()) {
	case ExpressionClass::BOUND_COLUMN_REF: {
		const auto &col_ref = expr.Cast<BoundColumnRefExpression>();
		const auto col_idx = col_ref.Binding().column_index;
		if (col_idx >= column_ids.size()) {
			return false;
		}
		const auto primary = column_ids[col_idx].GetPrimaryIndex();
		if (primary == COLUMN_IDENTIFIER_ROW_ID) {
			sql_out = "rowid";
			return true;
		}
		if (primary >= table_columns.size()) {
			return false;
		}
		sql_out = QuoteMeshSqlIdentifier(table_columns[primary]);
		return true;
	}
	case ExpressionClass::BOUND_CONSTANT: {
		const auto &c = expr.Cast<BoundConstantExpression>();
		sql_out = FormatMeshSqlLiteral(c.GetValue(), c.GetReturnType());
		return true;
	}
	case ExpressionClass::BOUND_CONJUNCTION: {
		const auto &conj = expr.Cast<BoundConjunctionExpression>();
		const auto &children = conj.GetChildren();
		if (children.empty()) {
			return false;
		}
		const char *op = (conj.GetExpressionType() == ExpressionType::CONJUNCTION_AND) ? " AND " : " OR ";
		string parts = "(";
		for (size_t i = 0; i < children.size(); ++i) {
			string part;
			if (!TrySerializeBoundExprToSql(*children[i], column_ids, table_columns, part)) {
				return false;
			}
			if (i > 0) {
				parts += op;
			}
			parts += part;
		}
		parts.push_back(')');
		sql_out = std::move(parts);
		return true;
	}
	case ExpressionClass::BOUND_OPERATOR: {
		const auto &op = expr.Cast<BoundOperatorExpression>();
		const auto &children = op.GetChildren();
		switch (op.GetExpressionType()) {
		case ExpressionType::OPERATOR_IS_NULL:
		case ExpressionType::OPERATOR_IS_NOT_NULL: {
			if (children.size() != 1) {
				return false;
			}
			string inner;
			if (!TrySerializeBoundExprToSql(*children[0], column_ids, table_columns, inner)) {
				return false;
			}
			sql_out = "(" + inner +
			          (op.GetExpressionType() == ExpressionType::OPERATOR_IS_NULL ? " IS NULL)" : " IS NOT NULL)");
			return true;
		}
		case ExpressionType::OPERATOR_NOT: {
			if (children.size() != 1) {
				return false;
			}
			string inner;
			if (!TrySerializeBoundExprToSql(*children[0], column_ids, table_columns, inner)) {
				return false;
			}
			sql_out = "(NOT " + inner + ")";
			return true;
		}
		case ExpressionType::COMPARE_IN:
		case ExpressionType::COMPARE_NOT_IN: {
			if (children.size() < 2) {
				return false;
			}
			string lhs;
			if (!TrySerializeBoundExprToSql(*children[0], column_ids, table_columns, lhs)) {
				return false;
			}
			string rhs_list;
			for (size_t i = 1; i < children.size(); ++i) {
				string item;
				if (!TrySerializeBoundExprToSql(*children[i], column_ids, table_columns, item)) {
					return false;
				}
				if (i > 1) {
					rhs_list += ", ";
				}
				rhs_list += item;
			}
			sql_out = "(" + lhs + (op.GetExpressionType() == ExpressionType::COMPARE_IN ? " IN (" : " NOT IN (") +
			          rhs_list + "))";
			return true;
		}
		default:
			return false;
		}
	}
	case ExpressionClass::BOUND_FUNCTION: {
		const auto &fn = expr.Cast<BoundFunctionExpression>();
		if (BoundComparisonExpression::IsComparison(expr)) {
			string lhs;
			string rhs;
			if (!TrySerializeBoundExprToSql(BoundComparisonExpression::Left(fn), column_ids, table_columns, lhs) ||
			    !TrySerializeBoundExprToSql(BoundComparisonExpression::Right(fn), column_ids, table_columns, rhs)) {
				return false;
			}
			const char *cmp = nullptr;
			switch (expr.GetExpressionType()) {
			case ExpressionType::COMPARE_EQUAL:
				cmp = " = ";
				break;
			case ExpressionType::COMPARE_NOTEQUAL:
				cmp = " <> ";
				break;
			case ExpressionType::COMPARE_LESSTHAN:
				cmp = " < ";
				break;
			case ExpressionType::COMPARE_LESSTHANOREQUALTO:
				cmp = " <= ";
				break;
			case ExpressionType::COMPARE_GREATERTHAN:
				cmp = " > ";
				break;
			case ExpressionType::COMPARE_GREATERTHANOREQUALTO:
				cmp = " >= ";
				break;
			case ExpressionType::COMPARE_DISTINCT_FROM:
				cmp = " IS DISTINCT FROM ";
				break;
			case ExpressionType::COMPARE_NOT_DISTINCT_FROM:
				cmp = " IS NOT DISTINCT FROM ";
				break;
			default:
				return false;
			}
			sql_out = "(" + lhs + cmp + rhs + ")";
			return true;
		}
		if (BoundCastExpression::IsCast(expr)) {
			if (BoundCastExpression::IsTryCast(fn)) {
				return false;
			}
			string inner;
			if (!TrySerializeBoundExprToSql(BoundCastExpression::Child(fn), column_ids, table_columns, inner)) {
				return false;
			}
			sql_out = "CAST(" + inner + " AS " + BoundCastExpression::TargetType(fn).ToString() + ")";
			return true;
		}
		if (expr.GetExpressionType() == ExpressionType::COMPARE_BETWEEN ||
		    expr.GetExpressionType() == ExpressionType::COMPARE_NOT_BETWEEN) {
			string input_sql;
			string lower_sql;
			string upper_sql;
			if (!TrySerializeBoundExprToSql(BoundBetweenExpression::Input(fn), column_ids, table_columns, input_sql) ||
			    !TrySerializeBoundExprToSql(BoundBetweenExpression::LowerBound(fn), column_ids, table_columns,
			                                lower_sql) ||
			    !TrySerializeBoundExprToSql(BoundBetweenExpression::UpperBound(fn), column_ids, table_columns,
			                                upper_sql)) {
				return false;
			}
			string op_low = BoundBetweenExpression::LowerInclusive(fn) ? " >= " : " > ";
			string op_high = BoundBetweenExpression::UpperInclusive(fn) ? " <= " : " < ";
			string between_sql = "((" + input_sql + op_low + lower_sql + ") AND (" + input_sql + op_high + upper_sql + "))";
			if (expr.GetExpressionType() == ExpressionType::COMPARE_NOT_BETWEEN) {
				between_sql = "(NOT " + between_sql + ")";
			}
			sql_out = std::move(between_sql);
			return true;
		}
		const string &fname = fn.Function().GetName().GetIdentifierName();
		const auto &fn_children = fn.GetChildren();
		if ((fname == "~~" || fname == "!~~") && fn_children.size() == 2) {
			string lhs;
			string rhs;
			if (!TrySerializeBoundExprToSql(*fn_children[0], column_ids, table_columns, lhs) ||
			    !TrySerializeBoundExprToSql(*fn_children[1], column_ids, table_columns, rhs)) {
				return false;
			}
			sql_out = "(" + lhs + (fname == "~~" ? " LIKE " : " NOT LIKE ") + rhs + ")";
			return true;
		}
		return false;
	}
	default:
		return false;
	}
}

// ---------------------------------------------------------------------------
// MeshFragmentScan TableFunction
// ---------------------------------------------------------------------------

struct MeshScanGlobalState : public GlobalTableFunctionState {
	unique_ptr<Connection> conn;
	unique_ptr<QueryResultStream<ChunkFormat>> stream;
	unique_ptr<DataChunk> current_chunk;
	unique_ptr<DataChunk> prefetched_first_chunk;
	bool first_chunk_consumed = false;
	vector<LogicalType> expected_types;
	bool closed = false;
	std::unique_ptr<MeshInflightGuard> inflight_guard;

	string qid;
	vector<string> route;
	int32_t attempt = 1;
	int64_t t0_ms = 0;
	int64_t t_first_ms = 0;
	int64_t total_rows = 0;
	int64_t total_bytes = 0;
	bool trace_recorded = false;
};

void MeshScanPushdownComplexFilter(ClientContext &, LogicalGet &get, FunctionData *bind_data_p,
                                   vector<unique_ptr<Expression>> &filters) {
	if (!bind_data_p) {
		return;
	}
	auto &bind = bind_data_p->Cast<MeshScanBindData>();
	const auto &column_ids = get.GetColumnIds();
	vector<unique_ptr<Expression>> remaining;
	for (auto &expr : filters) {
		string clause;
		if (expr && TrySerializeBoundExprToSql(*expr, column_ids, bind.column_names, clause)) {
			bind.pushed_where_clauses.push_back(std::move(clause));
		} else {
			remaining.push_back(std::move(expr));
		}
	}
	filters = std::move(remaining);
}

unique_ptr<GlobalTableFunctionState> MeshScanInitGlobal(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<MeshScanBindData>();
	auto gs = make_uniq<MeshScanGlobalState>();

	vector<column_t> projected;
	if (!input.projection_ids.empty()) {
		projected.reserve(input.projection_ids.size());
		for (idx_t p : input.projection_ids) {
			projected.push_back(input.column_ids[p]);
		}
	} else {
		projected = input.column_ids;
	}

	string select_list;
	if (projected.empty()) {
		select_list = "TRUE";
		gs->expected_types.push_back(LogicalType::BOOLEAN);
	} else {
		for (size_t i = 0; i < projected.size(); ++i) {
			if (i > 0) {
				select_list += ", ";
			}
			const auto col_id = projected[i];
			if (col_id == COLUMN_IDENTIFIER_EMPTY) {
				select_list += "TRUE";
				gs->expected_types.push_back(LogicalType::BOOLEAN);
			} else if (col_id == COLUMN_IDENTIFIER_ROW_ID) {
				select_list += "rowid::BIGINT AS rowid";
				gs->expected_types.push_back(LogicalType::ROW_TYPE);
			} else if (col_id < bind.column_names.size()) {
				select_list += QuoteMeshSqlIdentifier(bind.column_names[col_id]);
				gs->expected_types.push_back(bind.column_types[col_id]);
			} else {
				throw InternalException("MeshScanInitGlobal: column index %llu out of range",
				                        static_cast<unsigned long long>(col_id));
			}
		}
	}

	string sql = "SELECT " + select_list + " FROM " + QuoteMeshSqlIdentifier(bind.schema_name) + "." +
	             QuoteMeshSqlIdentifier(bind.table_name);
	if (!bind.pushed_where_clauses.empty()) {
		sql += " WHERE ";
		for (size_t i = 0; i < bind.pushed_where_clauses.size(); ++i) {
			if (i > 0) {
				sql += " AND ";
			}
			sql += bind.pushed_where_clauses[i];
		}
	}

	Json sh_spec = Json::object();
	sh_spec[bind.schema_name + "." + bind.table_name] = bind.schema_hash;

	auto &state = GetMeshState(context);
	ScopedMeshPrincipalToken principal_scope(GetMeshConfigString(context, "mesh_principal_token", ""));
	gs->inflight_guard =
	    std::make_unique<MeshInflightGuard>(state, GetMeshConfigUInt64(context, "mesh_max_inflight", 16));
	gs->qid = GenerateQid();
	gs->t0_ms = NowEpochMs();

	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.revocations.find(bind.remote_node_id) != state.revocations.end()) {
			throw InvalidInputException("MESH_REVOKED: node '%s' has been revoked", bind.remote_node_id);
		}
	}

	vector<string> primary_route = FindRouteToNode(state, bind.remote_node_id);
	if (primary_route.empty()) {
		throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): no route to node '%s'", bind.remote_node_id,
		                            bind.remote_node_id);
	}

	auto try_route = [&](const vector<string> &route_to_try, int32_t attempt_no) -> string {
		try {
			auto pair = SubmitMeshEnvelopeForRoute(*context.db, state, route_to_try, quack_mesh::EnvelopeKind::QUERY,
			                                       sql, sh_spec.dump(), gs->qid);
			gs->conn = std::move(pair.first);
			gs->stream = make_uniq<QueryResultStream<ChunkFormat>>(std::move(pair.second));
			gs->prefetched_first_chunk = gs->stream->Fetch();
			gs->t_first_ms = NowEpochMs();
			gs->route = route_to_try;
			gs->attempt = attempt_no;
			return "";
		} catch (std::exception &ex) {
			gs->stream.reset();
			gs->conn.reset();
			return ex.what();
		}
	};

	string err_msg = try_route(primary_route, 1);
	if (!err_msg.empty()) {
		if (err_msg.find("MESH_SCHEMA_CHANGED") != string::npos) {
			InvalidatePeerCatalogCache(*context.db, bind.remote_node_id);
			throw InvalidInputException("%s", err_msg);
		}
		if (err_msg.find("MESH_STREAM_ABORTED") != string::npos ||
		    err_msg.find("Transferred a partial file") != string::npos) {
			throw InvalidInputException("MESH_STREAM_ABORTED(%s): %s", bind.remote_node_id, err_msg);
		}
		if (err_msg.find("MESH_REVOKED") != string::npos || err_msg.find("MESH_AUTHZ_DENIED") != string::npos ||
		    err_msg.find("MESH_AUTHN_FAILED") != string::npos || err_msg.find("MESH_BAD_SIGNATURE") != string::npos) {
			throw InvalidInputException("%s", err_msg);
		}

		const string peer_out = primary_route.size() > 1 ? primary_route[1] : "";
		RecordTraceLocal(*context.db, state, gs->qid, "coordinator", "", peer_out, gs->t0_ms, 0, NowEpochMs(), 0, 0,
		                 err_msg, 1, 0);

		vector<string> alt_route;
		if (primary_route.size() >= 2) {
			MarkLinkSuspect(*context.db, state, primary_route[1]);
			alt_route = FindAlternativeRoute(state, bind.remote_node_id, primary_route);
		}
		if (alt_route.empty()) {
			std::lock_guard<std::mutex> guard(state.mu);
			state.last_query_info = {gs->qid, bind.remote_node_id, primary_route, 1, 0, 0,
			                         NowEpochMs() - gs->t0_ms, err_msg};
			throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): %s", bind.remote_node_id, err_msg);
		}

		string alt_err = try_route(alt_route, 2);
		if (!alt_err.empty()) {
			if (alt_err.find("MESH_SCHEMA_CHANGED") != string::npos) {
				InvalidatePeerCatalogCache(*context.db, bind.remote_node_id);
				throw InvalidInputException("%s", alt_err);
			}
			const string alt_out = alt_route.size() > 1 ? alt_route[1] : "";
			RecordTraceLocal(*context.db, state, gs->qid, "coordinator", "", alt_out, gs->t0_ms, 0, NowEpochMs(), 0, 0,
			                 alt_err, 2, 0);
			{
				std::lock_guard<std::mutex> guard(state.mu);
				state.last_query_info = {gs->qid, bind.remote_node_id, alt_route, 2, 0, 0,
				                         NowEpochMs() - gs->t0_ms, alt_err};
			}
			throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): %s", bind.remote_node_id, alt_err);
		}
	}

	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.last_query_info = {gs->qid, bind.remote_node_id, gs->route, gs->attempt, 0, 0,
		                         NowEpochMs() - gs->t0_ms, ""};
	}
	return std::move(gs);
}

void MeshScanExecute(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	const auto &bind = data.bind_data->Cast<MeshScanBindData>();
	auto &gs = data.global_state->Cast<MeshScanGlobalState>();
	auto &state = GetMeshState(context);
	if (gs.closed || !gs.stream) {
		output.SetCardinalityUnsafe(0);
		return;
	}

	const string peer_out = gs.route.size() > 1 ? gs.route[1] : "";
	if (!gs.first_chunk_consumed) {
		gs.first_chunk_consumed = true;
		gs.current_chunk = std::move(gs.prefetched_first_chunk);
	} else {
		try {
			gs.current_chunk = gs.stream->Fetch();
		} catch (std::exception &ex) {
			const string msg = ex.what();
			if (msg.find("MESH_SCHEMA_CHANGED") != string::npos) {
				InvalidatePeerCatalogCache(*context.db, bind.remote_node_id);
				throw;
			}
			const string err_out = (gs.total_rows > 0 && msg.find("MESH_STREAM_ABORTED") == string::npos)
			                           ? ("MESH_STREAM_ABORTED(" + bind.remote_node_id + "): " + msg)
			                           : msg;
			RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", peer_out, gs.t0_ms, gs.t_first_ms,
			                 NowEpochMs(), gs.total_rows, gs.total_bytes, err_out, gs.attempt, 0);
			{
				std::lock_guard<std::mutex> guard(state.mu);
				state.last_query_info = {gs.qid, bind.remote_node_id, gs.route, gs.attempt, gs.total_rows,
				                         gs.total_bytes, NowEpochMs() - gs.t0_ms, err_out};
			}
			if (gs.total_rows > 0 && msg.find("MESH_STREAM_ABORTED") == string::npos) {
				throw InvalidInputException("%s", err_out);
			}
			throw;
		}
	}

	if (!gs.current_chunk || gs.current_chunk->size() == 0) {
		gs.closed = true;
		output.SetCardinalityUnsafe(0);
		if (!gs.trace_recorded) {
			gs.trace_recorded = true;
			const int64_t t_end = NowEpochMs();
			RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", peer_out, gs.t0_ms, gs.t_first_ms, t_end,
			                 gs.total_rows, gs.total_bytes, "", gs.attempt, 0);
			std::lock_guard<std::mutex> guard(state.mu);
			state.last_query_info = {gs.qid, bind.remote_node_id, gs.route, gs.attempt, gs.total_rows,
			                         gs.total_bytes, t_end - gs.t0_ms, ""};
		}
		return;
	}

	const idx_t count = gs.current_chunk->size();
	gs.total_rows += static_cast<int64_t>(count);
	gs.total_bytes += static_cast<int64_t>(gs.current_chunk->GetAllocationSize());
	const idx_t ncols = std::min<idx_t>(output.ColumnCount(), gs.current_chunk->ColumnCount());
	for (idx_t c = 0; c < ncols; ++c) {
		auto &src = gs.current_chunk->data[c];
		auto &dst = output.data[c];
		if (src.GetType() == dst.GetType()) {
			dst.Reference(src);
		} else {
			VectorOperations::Cast(context, src, dst, count);
		}
	}
	output.SetCardinalityUnsafe(count);
}

string BuildSemiJoinWherePredicate(const MeshSemiJoinState &sj, const string &probe_col_sql) {
	auto enforce_bloom_limit = [&](const string &bloom_pred) -> string {
		if (sj.mesh_inline_limit > 0 && bloom_pred.size() > sj.mesh_inline_limit) {
			return "TRUE";
		}
		return bloom_pred;
	};
	static const char kHex[] = "0123456789abcdef";
	auto to_hex = [&](const vector<uint8_t> &bytes) -> string {
		string hex;
		hex.reserve(bytes.size() * 2);
		for (uint8_t b : bytes) {
			hex.push_back(kHex[(b >> 4) & 0x0F]);
			hex.push_back(kHex[b & 0x0F]);
		}
		return hex;
	};

	if (sj.is_integral) {
		if (sj.int_keys.empty()) {
			return "FALSE";
		}
		if (sj.int_keys.size() <= sj.mesh_in_list_max) {
			string pred = probe_col_sql + " IN (";
			bool first = true;
			bool over_limit = false;
			for (int64_t k : sj.int_keys) {
				if (!first) {
					pred += ", ";
				}
				first = false;
				pred += std::to_string(k);
				if (sj.mesh_inline_limit > 0 && pred.size() + 1 > sj.mesh_inline_limit) {
					over_limit = true;
					break;
				}
			}
			if (!over_limit) {
				pred += ")";
				return pred;
			}
		}
		quack_mesh::BloomFilter bf(sj.int_keys.size(), quack_mesh::kDefaultBloomTargetFpr);
		for (int64_t k : sj.int_keys) {
			bf.AddInt64(k);
		}
		return enforce_bloom_limit("mesh_bloom_contains(from_hex('" + to_hex(bf.Serialize()) + "'), " + probe_col_sql +
		                           ")");
	}

	if (sj.str_keys.empty()) {
		return "FALSE";
	}
	if (sj.str_keys.size() <= sj.mesh_in_list_max) {
		string pred = probe_col_sql + " IN (";
		bool first = true;
		bool over_limit = false;
		for (const auto &k : sj.str_keys) {
			if (!first) {
				pred += ", ";
			}
			first = false;
			pred += SqlQuote(k);
			if (sj.mesh_inline_limit > 0 && pred.size() + 1 > sj.mesh_inline_limit) {
				over_limit = true;
				break;
			}
		}
		if (!over_limit) {
			pred += ")";
			return pred;
		}
	}
	quack_mesh::BloomFilter bf(sj.str_keys.size(), quack_mesh::kDefaultBloomTargetFpr);
	for (const auto &k : sj.str_keys) {
		bf.Add(k);
	}
	return enforce_bloom_limit("mesh_bloom_contains(from_hex('" + to_hex(bf.Serialize()) + "'), " + probe_col_sql +
	                           ")");
}

unique_ptr<GlobalTableFunctionState> MeshFragmentScanInitGlobal(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<MeshFragmentScanBindData>();
	auto gs = make_uniq<MeshScanGlobalState>();
	gs->expected_types = bind.column_types;

	string sql = bind.sql;
	if (bind.semi_join_state && !bind.semi_join_probe_col_sql.empty()) {
		std::lock_guard<std::mutex> sj_lock(bind.semi_join_state->mu);
		const string pred = BuildSemiJoinWherePredicate(*bind.semi_join_state, bind.semi_join_probe_col_sql);
		sql = "SELECT * FROM (" + sql + ") AS __mesh_sj WHERE " + pred;
	}

	auto &state = GetMeshState(context);
	ScopedMeshPrincipalToken principal_scope(GetMeshConfigString(context, "mesh_principal_token", ""));
	gs->inflight_guard =
	    std::make_unique<MeshInflightGuard>(state, GetMeshConfigUInt64(context, "mesh_max_inflight", 16));
	gs->qid = GenerateQid();
	gs->t0_ms = NowEpochMs();

	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.revocations.find(bind.remote_node_id) != state.revocations.end()) {
			throw InvalidInputException("MESH_REVOKED: node '%s' has been revoked", bind.remote_node_id);
		}
	}

	vector<string> primary_route = FindRouteToNode(state, bind.remote_node_id);
	if (primary_route.empty()) {
		throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): no route to node '%s'", bind.remote_node_id,
		                            bind.remote_node_id);
	}

	auto try_route = [&](const vector<string> &route_to_try, int32_t attempt_no) -> string {
		try {
			auto pair = SubmitMeshEnvelopeForRoute(*context.db, state, route_to_try, quack_mesh::EnvelopeKind::QUERY,
			                                       sql, bind.schema_hash_spec, gs->qid);
			gs->conn = std::move(pair.first);
			gs->stream = make_uniq<QueryResultStream<ChunkFormat>>(std::move(pair.second));
			gs->prefetched_first_chunk = gs->stream->Fetch();
			gs->t_first_ms = NowEpochMs();
			gs->route = route_to_try;
			gs->attempt = attempt_no;
			return "";
		} catch (std::exception &ex) {
			gs->stream.reset();
			gs->conn.reset();
			return ex.what();
		}
	};

	string err_msg = try_route(primary_route, 1);
	if (!err_msg.empty()) {
		if (err_msg.find("MESH_SCHEMA_CHANGED") != string::npos) {
			InvalidatePeerCatalogCache(*context.db, bind.remote_node_id);
			throw InvalidInputException("%s", err_msg);
		}
		if (err_msg.find("MESH_STREAM_ABORTED") != string::npos ||
		    err_msg.find("Transferred a partial file") != string::npos) {
			throw InvalidInputException("MESH_STREAM_ABORTED(%s): %s", bind.remote_node_id, err_msg);
		}
		if (err_msg.find("MESH_REVOKED") != string::npos || err_msg.find("MESH_AUTHZ_DENIED") != string::npos ||
		    err_msg.find("MESH_AUTHN_FAILED") != string::npos || err_msg.find("MESH_BAD_SIGNATURE") != string::npos) {
			throw InvalidInputException("%s", err_msg);
		}
		const string peer_out = primary_route.size() > 1 ? primary_route[1] : "";
		RecordTraceLocal(*context.db, state, gs->qid, "coordinator", "", peer_out, gs->t0_ms, 0, NowEpochMs(), 0, 0,
		                 err_msg, 1, 0);
		vector<string> alt_route;
		if (primary_route.size() >= 2) {
			MarkLinkSuspect(*context.db, state, primary_route[1]);
			alt_route = FindAlternativeRoute(state, bind.remote_node_id, primary_route);
		}
		if (alt_route.empty()) {
			std::lock_guard<std::mutex> guard(state.mu);
			state.last_query_info = {gs->qid, bind.remote_node_id, primary_route, 1, 0, 0, NowEpochMs() - gs->t0_ms, err_msg};
			throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): %s", bind.remote_node_id, err_msg);
		}
		string alt_err = try_route(alt_route, 2);
		if (!alt_err.empty()) {
			if (alt_err.find("MESH_SCHEMA_CHANGED") != string::npos) {
				InvalidatePeerCatalogCache(*context.db, bind.remote_node_id);
				throw InvalidInputException("%s", alt_err);
			}
			const string alt_out = alt_route.size() > 1 ? alt_route[1] : "";
			RecordTraceLocal(*context.db, state, gs->qid, "coordinator", "", alt_out, gs->t0_ms, 0, NowEpochMs(), 0, 0,
			                 alt_err, 2, 0);
			std::lock_guard<std::mutex> guard(state.mu);
			state.last_query_info = {gs->qid, bind.remote_node_id, alt_route, 2, 0, 0, NowEpochMs() - gs->t0_ms, alt_err};
			throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): %s", bind.remote_node_id, alt_err);
		}
	}
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.last_query_info = {gs->qid, bind.remote_node_id, gs->route, gs->attempt, 0, 0, NowEpochMs() - gs->t0_ms, ""};
	}
	return std::move(gs);
}

void MeshFragmentScanExecute(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	const auto &bind = data.bind_data->Cast<MeshFragmentScanBindData>();
	auto &gs = data.global_state->Cast<MeshScanGlobalState>();
	auto &state = GetMeshState(context);
	if (gs.closed || !gs.stream) {
		output.SetCardinalityUnsafe(0);
		return;
	}
	const string peer_out = gs.route.size() > 1 ? gs.route[1] : "";
	if (!gs.first_chunk_consumed) {
		gs.first_chunk_consumed = true;
		gs.current_chunk = std::move(gs.prefetched_first_chunk);
	} else {
		try {
			gs.current_chunk = gs.stream->Fetch();
		} catch (std::exception &ex) {
			const string msg = ex.what();
			if (msg.find("MESH_SCHEMA_CHANGED") != string::npos) {
				InvalidatePeerCatalogCache(*context.db, bind.remote_node_id);
				throw;
			}
			const string err_out = (gs.total_rows > 0 && msg.find("MESH_STREAM_ABORTED") == string::npos)
			                           ? ("MESH_STREAM_ABORTED(" + bind.remote_node_id + "): " + msg)
			                           : msg;
			RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", peer_out, gs.t0_ms, gs.t_first_ms,
			                 NowEpochMs(), gs.total_rows, gs.total_bytes, err_out, gs.attempt, 0);
			{
				std::lock_guard<std::mutex> guard(state.mu);
				state.last_query_info = {gs.qid, bind.remote_node_id, gs.route, gs.attempt, gs.total_rows,
				                         gs.total_bytes, NowEpochMs() - gs.t0_ms, err_out};
			}
			if (gs.total_rows > 0 && msg.find("MESH_STREAM_ABORTED") == string::npos) {
				throw InvalidInputException("%s", err_out);
			}
			throw;
		}
	}
	if (!gs.current_chunk || gs.current_chunk->size() == 0) {
		gs.closed = true;
		gs.inflight_guard.reset();
		output.SetCardinalityUnsafe(0);
		if (!gs.trace_recorded) {
			gs.trace_recorded = true;
			const int64_t t_end = NowEpochMs();
			RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", peer_out, gs.t0_ms, gs.t_first_ms, t_end,
			                 gs.total_rows, gs.total_bytes, "", gs.attempt, 0);
			std::lock_guard<std::mutex> guard(state.mu);
			state.last_query_info = {gs.qid, bind.remote_node_id, gs.route, gs.attempt, gs.total_rows,
			                         gs.total_bytes, t_end - gs.t0_ms, ""};
		}
		return;
	}
	const idx_t count = gs.current_chunk->size();
	gs.total_rows += static_cast<int64_t>(count);
	gs.total_bytes += static_cast<int64_t>(gs.current_chunk->GetAllocationSize());
	const idx_t ncols = std::min<idx_t>(output.ColumnCount(), gs.current_chunk->ColumnCount());
	for (idx_t c = 0; c < ncols; ++c) {
		auto &src = gs.current_chunk->data[c];
		auto &dst = output.data[c];
		if (src.GetType() == dst.GetType()) {
			dst.Reference(src);
		} else {
			VectorOperations::Cast(context, src, dst, count);
		}
	}
	output.SetCardinalityUnsafe(count);
}

InsertionOrderPreservingMap<string> MeshFragmentScanToString(TableFunctionToStringInput &input) {
	InsertionOrderPreservingMap<string> result;
	if (!input.bind_data) {
		return result;
	}
	const auto &bind = input.bind_data->Cast<MeshFragmentScanBindData>();
	result["MeshFragmentScan"] = bind.remote_node_id;
	result["owner"] = bind.remote_node_id;
	result["strategy"] = quack_mesh::FragmentExecStrategyToString(bind.strategy);
	result["est_rows"] = std::to_string(bind.est_rows);
	result["est_bytes"] = std::to_string(bind.est_bytes);
	string shown_sql = bind.sql;
	if (bind.semi_join_state && !bind.semi_join_probe_col_sql.empty()) {
		if (bind.semi_join_state->planned_strategy == quack_mesh::JoinStrategy::BLOOM_SEMI_JOIN) {
			shown_sql += " [semi_join: mesh_bloom_contains(<bloom>, " + bind.semi_join_probe_col_sql + ")]";
		} else {
			shown_sql += " [semi_join: " + bind.semi_join_probe_col_sql + " IN (<keys>)]";
		}
	}
	result["sql"] = shown_sql;
	return result;
}

TableFunction CreateMeshFragmentScanFunction() {
	TableFunction fn("mesh_fragment_scan", {}, MeshScanExecute, nullptr, MeshScanInitGlobal);
	fn.projection_pushdown = true;
	fn.filter_pushdown = false;
	fn.pushdown_complex_filter = MeshScanPushdownComplexFilter;
	fn.get_table_entry = [](optional_ptr<const FunctionData> bind_data_p) -> optional_ptr<TableCatalogEntry> {
		if (!bind_data_p) {
			return nullptr;
		}
		return bind_data_p->Cast<MeshScanBindData>().table_entry;
	};
	return fn;
}

// ---------------------------------------------------------------------------
// PhysicalMeshWrite (Single-owner INSERT / UPDATE / DELETE / CTAS + Staging)
// ---------------------------------------------------------------------------

enum class MeshWriteOpKind { INSERT, UPDATE, DELETE, CTAS };

struct MeshWriteGlobalState : public GlobalSinkState {
	explicit MeshWriteGlobalState(ClientContext &context, const vector<LogicalType> &input_types)
	    : collection(context, input_types) {
	}
	mutex lock;
	ColumnDataCollection collection;
	idx_t total_rows = 0;
};

struct MeshWriteSourceState : public GlobalSourceState {
	bool returned = false;
};

string MakeSchemaHashJson(const string &schema_name, const string &table_name, const string &schema_hash) {
	if (schema_hash.empty()) {
		return "";
	}
	Json j = Json::object();
	j[schema_name + "." + table_name] = schema_hash;
	return j.dump();
}

void ExecuteOrQueueMeshWrites(ClientContext &context, MeshCatalog &catalog, vector<PendingMeshWrite> &writes) {
	if (writes.empty()) {
		return;
	}
	if (!context.transaction.IsAutoCommit()) {
		auto &tx = Transaction::Get(context, catalog).Cast<MeshTransaction>();
		for (auto &w : writes) {
			tx.pending_writes.push_back(std::move(w));
		}
		return;
	}
	auto &state = GetMeshState(context);
	ScopedMeshPrincipalToken principal_scope(GetMeshConfigString(context, "mesh_principal_token", ""));
	for (const auto &w : writes) {
		try {
			ExecuteMeshEnvelope(*context.db, state, w.target_node, w.kind, w.sql, w.schema_hash, w.qid, w.batch);
		} catch (std::exception &ex) {
			if (string(ex.what()).find("MESH_SCHEMA_CHANGED") != string::npos) {
				InvalidatePeerCatalogCache(*context.db, w.target_node);
			}
			throw;
		}
	}
}

class PhysicalMeshWrite : public PhysicalOperator {
public:
	static constexpr const PhysicalOperatorType TYPE = PhysicalOperatorType::EXTENSION;

	PhysicalMeshWrite(PhysicalPlan &physical_plan, MeshWriteOpKind op_kind_p, MeshCatalog &catalog_p,
	                  string schema_name_p, string table_name_p, string schema_hash_p,
	                  vector<string> target_col_names_p, vector<LogicalType> target_col_types_p,
	                  vector<LogicalType> input_types_p, string create_ddl_p, idx_t rowid_col_idx_p,
	                  vector<unique_ptr<Expression>> update_exprs_p, vector<unique_ptr<Expression>> bound_defaults_p,
	                  vector<PhysicalIndex> update_cols_p, idx_t estimated_cardinality_p)
	    : PhysicalOperator(physical_plan, PhysicalOperatorType::EXTENSION, {LogicalType::BIGINT},
	                       estimated_cardinality_p),
	      op_kind(op_kind_p), catalog(catalog_p), schema_name(std::move(schema_name_p)),
	      table_name(std::move(table_name_p)), schema_hash(std::move(schema_hash_p)),
	      target_col_names(std::move(target_col_names_p)), target_col_types(std::move(target_col_types_p)),
	      input_types(std::move(input_types_p)), create_ddl(std::move(create_ddl_p)), rowid_col_idx(rowid_col_idx_p),
	      update_exprs(std::move(update_exprs_p)), bound_defaults(std::move(bound_defaults_p)),
	      update_cols(std::move(update_cols_p)) {
	}

	MeshWriteOpKind op_kind;
	MeshCatalog &catalog;
	string schema_name;
	string table_name;
	string schema_hash;
	vector<string> target_col_names;
	vector<LogicalType> target_col_types;
	vector<LogicalType> input_types;
	string create_ddl;
	idx_t rowid_col_idx = 0;
	vector<unique_ptr<Expression>> update_exprs;
	vector<unique_ptr<Expression>> bound_defaults;
	vector<PhysicalIndex> update_cols;

	string GetName() const override {
		return "MESH_WRITE";
	}

	bool IsSink() const override {
		return true;
	}
	bool ParallelSink() const override {
		return false;
	}
	bool IsSource() const override {
		return true;
	}

	unique_ptr<GlobalSinkState> GetGlobalSinkState(ClientContext &context) const override {
		return make_uniq<MeshWriteGlobalState>(context, input_types);
	}

	SinkResultType Sink(ExecutionContext &context, DataChunk &chunk, OperatorSinkInput &input) const override {
		if (chunk.size() == 0) {
			return SinkResultType::NEED_MORE_INPUT;
		}
		auto &gs = input.global_state.Cast<MeshWriteGlobalState>();
		chunk.Flatten();
		if (op_kind == MeshWriteOpKind::UPDATE) {
			// Evaluate update expressions + append rowid at end into gs.collection
			vector<LogicalType> update_row_types;
			for (const auto &col : update_cols) {
				update_row_types.push_back(target_col_types[col.index]);
			}
			update_row_types.push_back(LogicalType::BIGINT);

			DataChunk normalized;
			normalized.Initialize(Allocator::Get(context.client), update_row_types, chunk.size());
			for (idx_t i = 0; i < update_exprs.size(); ++i) {
				if (update_exprs[i]->GetExpressionType() == ExpressionType::VALUE_DEFAULT) {
					const idx_t col_idx = update_cols[i].index;
					if (col_idx >= bound_defaults.size() || !bound_defaults[col_idx]) {
						throw InternalException("PhysicalMeshWrite: missing bound default for column %llu",
						                        static_cast<unsigned long long>(col_idx));
					}
					ExpressionExecutor def_exec(context.client, *bound_defaults[col_idx]);
					def_exec.SetChunk(chunk);
					def_exec.ExecuteExpression(0, normalized.data[i]);
				} else {
					auto &ref = update_exprs[i]->Cast<BoundReferenceExpression>();
					normalized.data[i].Reference(chunk.data[ref.Index()]);
				}
			}
			normalized.data[update_cols.size()].Reference(chunk.data[chunk.ColumnCount() - 1]);
			normalized.SetCardinalityUnsafe(chunk.size());
			normalized.Flatten();

			std::lock_guard<std::mutex> guard(gs.lock);
			gs.collection.Append(normalized);
			gs.total_rows += chunk.size();
			return SinkResultType::NEED_MORE_INPUT;
		}

		std::lock_guard<std::mutex> guard(gs.lock);
		gs.collection.Append(chunk);
		gs.total_rows += chunk.size();
		return SinkResultType::NEED_MORE_INPUT;
	}

	SinkFinalizeType Finalize(Pipeline &, Event &, ClientContext &context,
	                          OperatorSinkFinalizeInput &input) const override {
		auto &gs = input.global_state.Cast<MeshWriteGlobalState>();
		vector<PendingMeshWrite> writes;
		const string qid = GenerateQid();
		const string target_qual = QuoteMeshSqlIdentifier(schema_name) + "." + QuoteMeshSqlIdentifier(table_name);
		const string sh_json = MakeSchemaHashJson(schema_name, table_name, schema_hash);

		if (op_kind == MeshWriteOpKind::CTAS && !create_ddl.empty()) {
			PendingMeshWrite ddl_write;
			ddl_write.target_node = catalog.remote_node_id;
			ddl_write.kind = quack_mesh::EnvelopeKind::WRITE;
			ddl_write.sql = create_ddl;
			ddl_write.qid = qid + ":ddl";
			ddl_write.batch = 0;
			writes.push_back(std::move(ddl_write));
		}

		if (gs.total_rows == 0) {
			ExecuteOrQueueMeshWrites(context, catalog, writes);
			return SinkFinalizeType::READY;
		}

		// Serialize collected rows into <= 4 MB SQL row-value batches
		vector<string> batches;
		string current_batch;

		auto build_tuples = [&](const std::function<string(DataChunk &, idx_t)> &row_formatter) {
			DataChunk scan_chunk;
			gs.collection.InitializeScanChunk(scan_chunk);
			ColumnDataScanState scan_state;
			gs.collection.InitializeScan(scan_state);
			while (gs.collection.Scan(scan_state, scan_chunk)) {
				for (idx_t r = 0; r < scan_chunk.size(); ++r) {
					const string row_sql = row_formatter(scan_chunk, r);
					if (!current_batch.empty() && current_batch.size() + row_sql.size() + 2 > kMaxWriteStageBatchBytes) {
						batches.push_back(std::move(current_batch));
						current_batch.clear();
					}
					if (!current_batch.empty()) {
						current_batch += ", ";
					}
					current_batch += row_sql;
				}
			}
			if (!current_batch.empty()) {
				batches.push_back(std::move(current_batch));
			}
		};

		if (op_kind == MeshWriteOpKind::INSERT || op_kind == MeshWriteOpKind::CTAS) {
			string col_list;
			string stage_col_defs;
			for (size_t i = 0; i < target_col_names.size(); ++i) {
				if (i > 0) {
					col_list += ", ";
					stage_col_defs += ", ";
				}
				col_list += QuoteMeshSqlIdentifier(target_col_names[i]);
				stage_col_defs += QuoteMeshSqlIdentifier(target_col_names[i]) + " " + target_col_types[i].ToString();
			}

			build_tuples([&](DataChunk &c, idx_t r) {
				string tup = "(";
				for (size_t col_i = 0; col_i < target_col_names.size(); ++col_i) {
					if (col_i > 0) {
						tup += ", ";
					}
					tup += FormatMeshSqlLiteral(c.GetValue(col_i, r), target_col_types[col_i]);
				}
				tup.push_back(')');
				return tup;
			});

			if (batches.size() == 1) {
				PendingMeshWrite pw;
				pw.target_node = catalog.remote_node_id;
				pw.kind = quack_mesh::EnvelopeKind::WRITE;
				pw.sql = "INSERT INTO " + target_qual + " (" + col_list + ") VALUES " + batches[0];
				pw.schema_hash = sh_json;
				pw.qid = qid;
				pw.batch = 0;
				writes.push_back(std::move(pw));
			} else {
				const string stage_tbl = "mesh_tmp." + QuoteMeshSqlIdentifier("q_" + SanitizeIdentifierSuffix(qid));
				for (size_t bi = 0; bi < batches.size(); ++bi) {
					PendingMeshWrite st;
					st.target_node = catalog.remote_node_id;
					st.kind = quack_mesh::EnvelopeKind::WRITE_STAGE;
					st.qid = qid;
					st.batch = static_cast<int64_t>(bi + 1);
					string ssql;
					if (bi == 0) {
						ssql = "CREATE TABLE IF NOT EXISTS " + stage_tbl + " (" + stage_col_defs + "); ";
					}
					ssql += "INSERT INTO " + stage_tbl + " VALUES " + batches[bi];
					st.sql = std::move(ssql);
					writes.push_back(std::move(st));
				}
				PendingMeshWrite cm;
				cm.target_node = catalog.remote_node_id;
				cm.kind = quack_mesh::EnvelopeKind::WRITE_COMMIT;
				cm.qid = qid;
				cm.batch = -1;
				cm.schema_hash = sh_json;
				cm.sql = "INSERT INTO " + target_qual + " (" + col_list + ") SELECT " + col_list + " FROM " + stage_tbl;
				writes.push_back(std::move(cm));
			}
		} else if (op_kind == MeshWriteOpKind::DELETE) {
			build_tuples([&](DataChunk &c, idx_t r) {
				return std::to_string(c.GetValue(rowid_col_idx, r).GetValue<int64_t>());
			});
			if (batches.size() == 1) {
				PendingMeshWrite pw;
				pw.target_node = catalog.remote_node_id;
				pw.kind = quack_mesh::EnvelopeKind::WRITE;
				pw.qid = qid;
				pw.batch = 0;
				pw.schema_hash = sh_json;
				pw.sql = "DELETE FROM " + target_qual + " WHERE rowid IN (" + batches[0] + ")";
				writes.push_back(std::move(pw));
			} else {
				const string stage_tbl = "mesh_tmp." + QuoteMeshSqlIdentifier("q_" + SanitizeIdentifierSuffix(qid));
				for (size_t bi = 0; bi < batches.size(); ++bi) {
					PendingMeshWrite st;
					st.target_node = catalog.remote_node_id;
					st.kind = quack_mesh::EnvelopeKind::WRITE_STAGE;
					st.qid = qid;
					st.batch = static_cast<int64_t>(bi + 1);
					// batches[bi] is comma-separated ints; wrap each in () via simple split or stage rowid VALUES
					string rowid_vals;
					size_t start = 0;
					while (start < batches[bi].size()) {
						auto comma = batches[bi].find(',', start);
						string tok = (comma == string::npos) ? batches[bi].substr(start) : batches[bi].substr(start, comma - start);
						StringUtil::Trim(tok);
						if (!rowid_vals.empty()) {
							rowid_vals += ", ";
						}
						rowid_vals += "(" + tok + ")";
						if (comma == string::npos) {
							break;
						}
						start = comma + 1;
					}
					string ssql;
					if (bi == 0) {
						ssql = "CREATE TABLE IF NOT EXISTS " + stage_tbl + " (rid BIGINT); ";
					}
					ssql += "INSERT INTO " + stage_tbl + " VALUES " + rowid_vals;
					st.sql = std::move(ssql);
					writes.push_back(std::move(st));
				}
				PendingMeshWrite cm;
				cm.target_node = catalog.remote_node_id;
				cm.kind = quack_mesh::EnvelopeKind::WRITE_COMMIT;
				cm.qid = qid;
				cm.batch = -1;
				cm.schema_hash = sh_json;
				cm.sql = "DELETE FROM " + target_qual + " WHERE rowid IN (SELECT rid FROM " + stage_tbl + ")";
				writes.push_back(std::move(cm));
			}
		} else if (op_kind == MeshWriteOpKind::UPDATE) {
			string set_clause;
			string val_col_list = "_rid";
			string stage_col_defs = "_rid BIGINT";
			for (size_t i = 0; i < update_cols.size(); ++i) {
				const auto phys_idx = update_cols[i].index;
				const string vcol = "_c" + std::to_string(i);
				if (i > 0) {
					set_clause += ", ";
				}
				set_clause += QuoteMeshSqlIdentifier(target_col_names[phys_idx]) + " = _v." + vcol;
				val_col_list += ", " + vcol;
				stage_col_defs += ", " + vcol + " " + target_col_types[phys_idx].ToString();
			}

			build_tuples([&](DataChunk &c, idx_t r) {
				string tup = "(" + std::to_string(c.GetValue(update_cols.size(), r).GetValue<int64_t>());
				for (size_t i = 0; i < update_cols.size(); ++i) {
					const auto phys_idx = update_cols[i].index;
					tup += ", " + FormatMeshSqlLiteral(c.GetValue(i, r), target_col_types[phys_idx]);
				}
				tup.push_back(')');
				return tup;
			});

			if (batches.size() == 1) {
				PendingMeshWrite pw;
				pw.target_node = catalog.remote_node_id;
				pw.kind = quack_mesh::EnvelopeKind::WRITE;
				pw.qid = qid;
				pw.batch = 0;
				pw.schema_hash = sh_json;
				pw.sql = "UPDATE " + target_qual + " AS _t SET " + set_clause + " FROM (VALUES " + batches[0] +
				         ") AS _v(" + val_col_list + ") WHERE _t.rowid = _v._rid";
				writes.push_back(std::move(pw));
			} else {
				const string stage_tbl = "mesh_tmp." + QuoteMeshSqlIdentifier("q_" + SanitizeIdentifierSuffix(qid));
				for (size_t bi = 0; bi < batches.size(); ++bi) {
					PendingMeshWrite st;
					st.target_node = catalog.remote_node_id;
					st.kind = quack_mesh::EnvelopeKind::WRITE_STAGE;
					st.qid = qid;
					st.batch = static_cast<int64_t>(bi + 1);
					string ssql;
					if (bi == 0) {
						ssql = "CREATE TABLE IF NOT EXISTS " + stage_tbl + " (" + stage_col_defs + "); ";
					}
					ssql += "INSERT INTO " + stage_tbl + " VALUES " + batches[bi];
					st.sql = std::move(ssql);
					writes.push_back(std::move(st));
				}
				PendingMeshWrite cm;
				cm.target_node = catalog.remote_node_id;
				cm.kind = quack_mesh::EnvelopeKind::WRITE_COMMIT;
				cm.qid = qid;
				cm.batch = -1;
				cm.schema_hash = sh_json;
				cm.sql = "UPDATE " + target_qual + " AS _t SET " + set_clause + " FROM " + stage_tbl +
				         " AS _v WHERE _t.rowid = _v._rid";
				writes.push_back(std::move(cm));
			}
		}

		ExecuteOrQueueMeshWrites(context, catalog, writes);
		return SinkFinalizeType::READY;
	}

	unique_ptr<GlobalSourceState> GetGlobalSourceState(ClientContext &) const override {
		return make_uniq<MeshWriteSourceState>();
	}

	SourceResultType GetDataInternal(ExecutionContext &, DataChunk &chunk, OperatorSourceInput &input) const override {
		auto &s = input.global_state.Cast<MeshWriteSourceState>();
		if (s.returned) {
			chunk.SetCardinalityUnsafe(0);
			return SourceResultType::FINISHED;
		}
		s.returned = true;
		const auto &gs = sink_state->Cast<MeshWriteGlobalState>();
		chunk.data[0].SetValue(0, Value::BIGINT(NumericCast<int64_t>(gs.total_rows)));
		chunk.SetCardinalityUnsafe(1);
		return SourceResultType::FINISHED;
	}
};

// ---------------------------------------------------------------------------
// Multi-Node Write Rejection (OptimizerExtension + Plan Check)
// ---------------------------------------------------------------------------

void CheckSingleNodeWriteTarget(ClientContext &context, AttachedDatabase &target_db) {
	auto &state = GetMeshState(context);
	if (state.auth_mode != "quack_oauth" && !GetMeshConfigBool(context, "mesh_allow_writes", true)) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: writes are disabled (mesh_allow_writes = false)");
	}
	auto &meta = MetaTransaction::Get(context);
	auto modified = meta.ModifiedDatabase();
	if (modified && modified.get() != &target_db) {
		if (modified->GetCatalog().GetCatalogType() == "mesh" || target_db.GetCatalog().GetCatalogType() == "mesh") {
			throw InvalidInputException(
			    "MESH_MULTI_NODE_WRITE: transaction already modified '%s', cannot also write to '%s'",
			    modified->GetName(), target_db.GetName());
		}
	}
}

void CheckPlanMultiNodeWrites(ClientContext &context, const LogicalOperator &op) {
	switch (op.type) {
	case LogicalOperatorType::LOGICAL_INSERT: {
		auto &ins = op.Cast<LogicalInsert>();
		CheckSingleNodeWriteTarget(context, ins.table.catalog.GetAttached());
		break;
	}
	case LogicalOperatorType::LOGICAL_DELETE: {
		auto &del = op.Cast<LogicalDelete>();
		CheckSingleNodeWriteTarget(context, del.table.catalog.GetAttached());
		break;
	}
	case LogicalOperatorType::LOGICAL_UPDATE: {
		auto &upd = op.Cast<LogicalUpdate>();
		CheckSingleNodeWriteTarget(context, upd.table.catalog.GetAttached());
		break;
	}
	case LogicalOperatorType::LOGICAL_MERGE_INTO: {
		auto &mrg = op.Cast<LogicalMergeInto>();
		CheckSingleNodeWriteTarget(context, mrg.table.catalog.GetAttached());
		break;
	}
	case LogicalOperatorType::LOGICAL_CREATE_TABLE: {
		auto &ct = op.Cast<LogicalCreateTable>();
		if (ct.info) {
			CheckSingleNodeWriteTarget(context, ct.info->schema.catalog.GetAttached());
		}
		break;
	}
	default:
		break;
	}
	for (const auto &child : op.children) {
		if (child) {
			CheckPlanMultiNodeWrites(context, *child);
		}
	}
}

void MeshPreOptimizeCheck(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan) {
	if (plan) {
		CheckPlanMultiNodeWrites(input.context, *plan);
	}
}

// ---------------------------------------------------------------------------
// StorageExtension Entry Point
// ---------------------------------------------------------------------------

unique_ptr<Catalog> MeshAttach(optional_ptr<StorageExtensionInfo>, ClientContext &context, AttachedDatabase &db,
                               const string &name, AttachInfo &info, AttachOptions &) {
	string target_node = info.path;
	if (StringUtil::StartsWith(target_node, "mesh:")) {
		target_node = target_node.substr(5);
	}
	if (target_node.empty()) {
		target_node = name;
	}
	if (target_node.empty()) {
		throw InvalidInputException("MESH_MALFORMED: ATTACH TYPE mesh requires a target node id (mesh:<node_id>)");
	}
	(void)context;
	return make_uniq<MeshCatalog>(db, std::move(target_node));
}

unique_ptr<TransactionManager> MeshCreateTransactionManager(optional_ptr<StorageExtensionInfo>, AttachedDatabase &db,
                                                            Catalog &) {
	return make_uniq<MeshTransactionManager>(db);
}

} // namespace

// ---------------------------------------------------------------------------
// MeshTransaction & MeshTransactionManager
// ---------------------------------------------------------------------------

MeshTransaction::MeshTransaction(TransactionManager &manager, ClientContext &context)
    : Transaction(manager, context) {
}

MeshTransaction::~MeshTransaction() = default;

MeshTransactionManager::MeshTransactionManager(AttachedDatabase &db) : TransactionManager(db) {
}

MeshTransactionManager::~MeshTransactionManager() = default;

Transaction &MeshTransactionManager::StartTransaction(ClientContext &context) {
	auto tx = make_uniq<MeshTransaction>(*this, context);
	auto &ref = *tx;
	lock_guard<mutex> guard(lock);
	transactions[ref] = std::move(tx);
	return ref;
}

ErrorData MeshTransactionManager::CommitTransaction(ClientContext &context, Transaction &transaction) {
	unique_ptr<MeshTransaction> owned;
	{
		lock_guard<mutex> guard(lock);
		auto it = transactions.find(transaction);
		if (it != transactions.end()) {
			owned = std::move(it->second);
			transactions.erase(it);
		}
	}
	if (owned && !owned->pending_writes.empty()) {
		try {
			auto &state = GetMeshState(context);
			if (state.auth_mode != "quack_oauth" && !GetMeshConfigBool(context, "mesh_allow_writes", true)) {
				return ErrorData(ExceptionType::INVALID_INPUT,
				                 "MESH_AUTHZ_DENIED: writes are disabled (mesh_allow_writes = false)");
			}
			ScopedMeshPrincipalToken principal_scope(GetMeshConfigString(context, "mesh_principal_token", ""));
			for (const auto &w : owned->pending_writes) {
				ExecuteMeshEnvelope(*context.db, state, w.target_node, w.kind, w.sql, w.schema_hash, w.qid, w.batch);
			}
		} catch (std::exception &ex) {
			return ErrorData(ex);
		}
	}
	return ErrorData();
}

void MeshTransactionManager::RollbackTransaction(Transaction &transaction) {
	lock_guard<mutex> guard(lock);
	transactions.erase(transaction);
}

void MeshTransactionManager::Checkpoint(ClientContext &, bool) {
}

// ---------------------------------------------------------------------------
// MeshTableEntry
// ---------------------------------------------------------------------------

MeshTableEntry::MeshTableEntry(Catalog &catalog, SchemaCatalogEntry &schema, CreateTableInfo &info,
                               string schema_hash_p, string table_type_p)
    : TableCatalogEntry(catalog, schema, info), schema_hash(std::move(schema_hash_p)),
      remote_table_type(std::move(table_type_p)) {
	// Store columns by moving from info? Note: TableCatalogEntry doesn't own columns, so attach a copy.
	// Wait: info.columns is still intact because TableCatalogEntry only moves constraints!
	for (auto &col : info.columns.Logical()) {
		columns.AddColumn(col.Copy());
	}
}

const ColumnList &MeshTableEntry::GetColumns() const {
	return columns;
}

unique_ptr<BaseStatistics> MeshTableEntry::GetStatistics(ClientContext &, column_t) {
	return nullptr;
}

TableFunction MeshTableEntry::GetScanFunction(ClientContext &, unique_ptr<FunctionData> &bind_data) {
	auto &mcat = catalog.Cast<MeshCatalog>();
	auto scan_bind = make_uniq<MeshScanBindData>();
	scan_bind->table_entry = this;
	scan_bind->remote_node_id = mcat.remote_node_id;
	scan_bind->schema_name = schema.name.GetIdentifierName();
	scan_bind->table_name = name.GetIdentifierName();
	scan_bind->schema_hash = schema_hash;
	for (const auto &col : columns.Physical()) {
		scan_bind->column_names.push_back(col.Name().GetIdentifierName());
		scan_bind->column_types.push_back(col.Type());
	}
	bind_data = std::move(scan_bind);
	return CreateMeshFragmentScanFunction();
}

TableStorageInfo MeshTableEntry::GetStorageInfo(ClientContext &) {
	return TableStorageInfo();
}

// ---------------------------------------------------------------------------
// MeshSchemaEntry
// ---------------------------------------------------------------------------

MeshSchemaEntry::MeshSchemaEntry(Catalog &catalog, CreateSchemaInfo &info) : SchemaCatalogEntry(catalog, info) {
}

void MeshSchemaEntry::ClearTables() {
	std::lock_guard<std::mutex> guard(tables_mu);
	tables.clear();
}

void MeshSchemaEntry::AddOrReplaceTable(unique_ptr<MeshTableEntry> entry) {
	std::lock_guard<std::mutex> guard(tables_mu);
	const string key = entry->name.GetIdentifierName();
	tables[key] = std::move(entry);
}

void MeshSchemaEntry::Scan(ClientContext &, CatalogType type, const std::function<void(CatalogEntry &)> &callback) {
	Scan(type, callback);
}

void MeshSchemaEntry::Scan(CatalogType type, const std::function<void(CatalogEntry &)> &callback) {
	if (type != CatalogType::TABLE_ENTRY) {
		return;
	}
	std::lock_guard<std::mutex> guard(tables_mu);
	for (auto &kv : tables) {
		callback(*kv.second);
	}
}

optional_ptr<CatalogEntry> MeshSchemaEntry::CreateIndex(CatalogTransaction, CreateIndexInfo &, TableCatalogEntry &) {
	throw NotImplementedException("CREATE INDEX is not supported on remote mesh catalogs");
}
optional_ptr<CatalogEntry> MeshSchemaEntry::CreateFunction(CatalogTransaction, CreateFunctionInfo &) {
	throw NotImplementedException("CREATE FUNCTION is not supported on remote mesh catalogs");
}
optional_ptr<CatalogEntry> MeshSchemaEntry::CreateTable(CatalogTransaction, BoundCreateTableInfo &) {
	throw NotImplementedException("CREATE TABLE is not supported directly in remote mesh schema");
}
optional_ptr<CatalogEntry> MeshSchemaEntry::CreateView(CatalogTransaction, CreateViewInfo &) {
	throw NotImplementedException("CREATE VIEW is not supported on remote mesh catalogs");
}
optional_ptr<CatalogEntry> MeshSchemaEntry::CreateSequence(CatalogTransaction, CreateSequenceInfo &) {
	throw NotImplementedException("CREATE SEQUENCE is not supported on remote mesh catalogs");
}
optional_ptr<CatalogEntry> MeshSchemaEntry::CreateType(CatalogTransaction, CreateTypeInfo &) {
	throw NotImplementedException("CREATE TYPE is not supported on remote mesh catalogs");
}

optional_ptr<CatalogEntry> MeshSchemaEntry::LookupEntry(CatalogTransaction transaction,
                                                        const EntryLookupInfo &lookup_info) {
	if (lookup_info.GetCatalogType() != CatalogType::TABLE_ENTRY) {
		return nullptr;
	}
	{
		std::lock_guard<std::mutex> guard(tables_mu);
		auto it = tables.find(lookup_info.GetEntryName());
		if (it != tables.end()) {
			return it->second.get();
		}
	}
	if (transaction.HasContext()) {
		catalog.Cast<MeshCatalog>().EnsureCatalogLoaded(transaction.GetContext(), name.GetIdentifierName(),
		                                                lookup_info.GetEntryName());
		std::lock_guard<std::mutex> guard(tables_mu);
		auto it = tables.find(lookup_info.GetEntryName());
		if (it != tables.end()) {
			return it->second.get();
		}
	}
	return nullptr;
}

void MeshSchemaEntry::DropEntry(ClientContext &, DropInfo &) {
	throw NotImplementedException("DROP is not supported on remote mesh catalogs");
}
void MeshSchemaEntry::Alter(CatalogTransaction, AlterInfo &) {
	throw NotImplementedException("ALTER is not supported on remote mesh catalogs");
}

// ---------------------------------------------------------------------------
// MeshCatalog
// ---------------------------------------------------------------------------

MeshCatalog::MeshCatalog(AttachedDatabase &db, string remote_node_id_p)
    : Catalog(db), remote_node_id(std::move(remote_node_id_p)) {
}

MeshCatalog::~MeshCatalog() = default;

void MeshCatalog::Initialize(bool) {
}

namespace {

thread_local std::unordered_set<const MeshCatalog *> g_tls_refreshing_catalogs;

} // namespace

void MeshCatalog::InvalidateCache() {
	std::lock_guard<std::mutex> guard(cache_mu);
	has_catalog = false;
	cached_catalog_digest.clear();
	has_stats = false;
	cached_stats_digest.clear();
	table_stats.clear();
	col_ndv.clear();
}

void MeshCatalog::RefreshStatsLocked(ClientContext &context) {
	auto &state = GetMeshState(context);
	ScopedMeshPrincipalToken principal_scope(GetMeshConfigString(context, "mesh_principal_token", ""));
	auto res = ExecuteMeshEnvelope(*context.db, state, remote_node_id, quack_mesh::EnvelopeKind::STATS, "");
	auto chunk = res->Fetch();
	if (!chunk || chunk->size() == 0) {
		return;
	}
	const string st_json_str = chunk->GetValue(0, 0).ToString();
	Json root = Json::parse(st_json_str, nullptr, false);
	if (root.is_discarded() || !root.is_object() || !root.contains("schemas") || !root["schemas"].is_object()) {
		return;
	}
	cached_stats_digest = root.value("stats_digest", string());
	table_stats.clear();
	col_ndv.clear();
	const auto &schemas_json = root["schemas"];
	for (auto sit = schemas_json.begin(); sit != schemas_json.end(); ++sit) {
		const string sname = sit.key();
		if (!sit.value().is_object()) {
			continue;
		}
		for (auto tit = sit.value().begin(); tit != sit.value().end(); ++tit) {
			const string tname = tit.key();
			const auto &tmeta = tit.value();
			const string key = StringUtil::Lower(sname + "." + tname);
			quack_mesh::TableStats ts;
			ts.row_count = tmeta.value("row_count", uint64_t(0));
			ts.bytes = tmeta.value("approx_bytes", uint64_t(0));
			ts.ndv = ts.row_count;
			ts.stats_known = true;
			table_stats[key] = ts;
			if (tmeta.contains("columns") && tmeta["columns"].is_object()) {
				auto &cmap = col_ndv[key];
				for (auto cit = tmeta["columns"].begin(); cit != tmeta["columns"].end(); ++cit) {
					cmap[StringUtil::Lower(cit.key())] = cit.value().value("ndv", ts.row_count);
				}
			}
		}
	}
	has_stats = true;
}

bool MeshCatalog::GetTableStats(ClientContext &context, const string &schema, const string &table,
                                quack_mesh::TableStats &out, const string &column_name) {
	if (g_tls_refreshing_catalogs.count(this) > 0) {
		return false;
	}
	std::lock_guard<std::mutex> guard(cache_mu);
	if (!has_stats) {
		g_tls_refreshing_catalogs.insert(this);
		try {
			RefreshStatsLocked(context);
		} catch (...) {
			g_tls_refreshing_catalogs.erase(this);
			return false;
		}
		g_tls_refreshing_catalogs.erase(this);
	}
	const string key = StringUtil::Lower(schema + "." + table);
	auto it = table_stats.find(key);
	if (it == table_stats.end()) {
		return false;
	}
	out = it->second;
	if (!column_name.empty()) {
		auto cit = col_ndv.find(key);
		if (cit != col_ndv.end()) {
			auto ncol = cit->second.find(StringUtil::Lower(column_name));
			if (ncol != cit->second.end()) {
				out.ndv = ncol->second;
			}
		}
	}
	return true;
}

void MeshCatalog::RefreshCatalogLocked(ClientContext &context) {
	auto &state = GetMeshState(context);
	ScopedMeshPrincipalToken principal_scope(GetMeshConfigString(context, "mesh_principal_token", ""));
	auto res = ExecuteMeshEnvelope(*context.db, state, remote_node_id, quack_mesh::EnvelopeKind::CATALOG, "");
	auto chunk = res->Fetch();
	if (!chunk || chunk->size() == 0) {
		throw InvalidInputException("MESH_QUERY_ERROR: empty CATALOG reply from '%s'", remote_node_id);
	}
	const string cat_json_str = chunk->GetValue(0, 0).ToString();
	Json root = Json::parse(cat_json_str, nullptr, false);
	if (root.is_discarded() || !root.is_object() || !root.contains("schemas") || !root["schemas"].is_object()) {
		throw InvalidInputException("MESH_MALFORMED: invalid CATALOG JSON from '%s'", remote_node_id);
	}

	cached_catalog_digest = root.value("catalog_digest", string());
	// Update existing MeshSchemaEntry objects in place so callers holding a SchemaCatalogEntry& stay valid.
	for (auto &sp : schemas) {
		sp.second->ClearTables();
	}

	const auto &schemas_json = root["schemas"];
	for (auto sit = schemas_json.begin(); sit != schemas_json.end(); ++sit) {
		const string sname = sit.key();
		auto existing_schema = schemas.find(sname);
		if (existing_schema == schemas.end()) {
			CreateSchemaInfo sinfo;
			sinfo.SetSchema(Identifier(sname));
			auto s_entry = make_uniq<MeshSchemaEntry>(*this, sinfo);
			existing_schema = schemas.emplace(sname, std::move(s_entry)).first;
		}
		auto &schema_entry = *existing_schema->second;
		const auto &tables_json = sit.value();
		if (!tables_json.is_object()) {
			continue;
		}
		for (auto tit = tables_json.begin(); tit != tables_json.end(); ++tit) {
			const string tname = tit.key();
			const auto &tmeta = tit.value();
			const string shash = tmeta.value("schema_hash", string());
			const string ttype = tmeta.value("table_type", string("BASE TABLE"));
			CreateTableInfo tinfo(schema_entry, Identifier(tname));
			if (tmeta.contains("columns") && tmeta["columns"].is_array()) {
				for (const auto &cjson : tmeta["columns"]) {
					const string cname = cjson.value("name", string());
					const string ctype_str = cjson.value("type", string("VARCHAR"));
					LogicalType ltype = TransformStringToLogicalType(ctype_str, context);
					tinfo.columns.AddColumn(ColumnDefinition(Identifier(cname), std::move(ltype)));
				}
			}
			auto tbl_entry = make_uniq<MeshTableEntry>(*this, schema_entry, tinfo, shash, ttype);
			schema_entry.AddOrReplaceTable(std::move(tbl_entry));
		}
	}
	has_catalog = true;
}

void MeshCatalog::EnsureCatalogLoaded(ClientContext &context, const string &requested_schema,
                                      const string &requested_table) {
	if (g_tls_refreshing_catalogs.count(this) > 0) {
		return;
	}
	std::lock_guard<std::mutex> guard(cache_mu);
	auto &state = GetMeshState(context);
	string lsdb_digest;
	{
		std::lock_guard<std::mutex> sguard(state.mu);
		auto it = state.lsdb.find(remote_node_id);
		if (it != state.lsdb.end()) {
			lsdb_digest = it->second.catalog_digest;
		}
	}

	bool need_refresh = !has_catalog;
	if (!need_refresh && !lsdb_digest.empty() && lsdb_digest != cached_catalog_digest) {
		need_refresh = true;
	}
	if (!need_refresh && !requested_schema.empty()) {
		auto sit = schemas.find(requested_schema);
		if (sit == schemas.end()) {
			need_refresh = true;
		} else if (!requested_table.empty()) {
			bool found = false;
			sit->second->Scan(CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
				if (StringUtil::CIEquals(entry.name.GetIdentifierName(), requested_table)) {
					found = true;
				}
			});
			if (!found) {
				need_refresh = true;
			}
		}
	}
	if (need_refresh) {
		struct TlsGuard {
			const MeshCatalog *self;
			~TlsGuard() {
				g_tls_refreshing_catalogs.erase(self);
			}
		} tls_guard{this};
		g_tls_refreshing_catalogs.insert(this);
		RefreshCatalogLocked(context);
	}
}

optional_ptr<CatalogEntry> MeshCatalog::CreateSchema(CatalogTransaction, CreateSchemaInfo &) {
	throw NotImplementedException("CREATE SCHEMA is not supported directly on remote mesh catalogs");
}

optional_ptr<SchemaCatalogEntry> MeshCatalog::LookupSchema(CatalogTransaction transaction,
                                                           const EntryLookupInfo &schema_lookup,
                                                           OnEntryNotFound if_not_found) {
	const string sname = schema_lookup.GetEntryName();
	if (StringUtil::CIEquals(sname, "_quack_mesh") || StringUtil::CIEquals(sname, "mesh_tmp")) {
		if (if_not_found == OnEntryNotFound::THROW_EXCEPTION) {
			throw CatalogException("Schema '%s' does not exist in remote mesh catalog '%s'", sname, remote_node_id);
		}
		return nullptr;
	}
	if (transaction.HasContext()) {
		auto &state = GetMeshState(transaction.GetContext());
		{
			std::lock_guard<std::mutex> sguard(state.mu);
			if (state.revocations.find(remote_node_id) != state.revocations.end()) {
				throw InvalidInputException("MESH_REVOKED: node '%s' has been revoked", remote_node_id);
			}
		}
		EnsureCatalogLoaded(transaction.GetContext(), sname);
	}
	std::lock_guard<std::mutex> guard(cache_mu);
	auto it = schemas.find(sname);
	if (it != schemas.end()) {
		return it->second.get();
	}
	if (if_not_found == OnEntryNotFound::THROW_EXCEPTION) {
		throw CatalogException("Schema with name %s does not exist on mesh node %s", sname, remote_node_id);
	}
	return nullptr;
}

void MeshCatalog::ScanSchemas(ClientContext &context, std::function<void(SchemaCatalogEntry &)> callback) {
	if (g_tls_refreshing_catalogs.count(this) > 0) {
		return;
	}
	try {
		EnsureCatalogLoaded(context);
	} catch (...) {
		// Unreachable remote peers should not break local information_schema / duckdb_tables() introspection.
	}
	if (g_tls_refreshing_catalogs.count(this) > 0) {
		return;
	}
	std::lock_guard<std::mutex> guard(cache_mu);
	for (auto &kv : schemas) {
		callback(*kv.second);
	}
}

void MeshCatalog::DropSchema(ClientContext &, DropInfo &) {
	throw NotImplementedException("DROP SCHEMA is not supported directly on remote mesh catalogs");
}

PhysicalOperator &MeshCatalog::PlanCreateTableAs(ClientContext &context, PhysicalPlanGenerator &planner,
                                                 LogicalCreateTable &op, PhysicalOperator &plan) {
	CheckSingleNodeWriteTarget(context, GetAttached());
	const auto &create_info = op.info->base->Cast<CreateTableInfo>();
	vector<string> col_names;
	vector<LogicalType> col_types;
	string col_defs;
	for (const auto &col : create_info.columns.Physical()) {
		if (!col_defs.empty()) {
			col_defs += ", ";
		}
		const string cname = col.Name().GetIdentifierName();
		col_defs += QuoteMeshSqlIdentifier(cname) + " " + col.Type().ToString();
		col_names.push_back(cname);
		col_types.push_back(col.Type());
	}
	const string ct_schema = create_info.GetQualifiedName().Schema().GetIdentifierName();
	const string ct_table = create_info.GetTableName().GetIdentifierName();
	string ddl = "CREATE ";
	if (create_info.on_conflict == OnCreateConflict::REPLACE_ON_CONFLICT) {
		ddl += "OR REPLACE ";
	}
	ddl += "TABLE ";
	if (create_info.on_conflict == OnCreateConflict::IGNORE_ON_CONFLICT) {
		ddl += "IF NOT EXISTS ";
	}
	ddl += QuoteMeshSqlIdentifier(ct_schema) + "." + QuoteMeshSqlIdentifier(ct_table) + " (" + col_defs + ")";

	auto &w = planner.Make<PhysicalMeshWrite>(MeshWriteOpKind::CTAS, *this, ct_schema, ct_table, "",
	                                          std::move(col_names), std::move(col_types), plan.GetTypes(),
	                                          std::move(ddl), 0, vector<unique_ptr<Expression>>(),
	                                          vector<unique_ptr<Expression>>(), vector<PhysicalIndex>(),
	                                          op.estimated_cardinality);
	w.children.push_back(plan);
	return w;
}

PhysicalOperator &MeshCatalog::PlanInsert(ClientContext &context, PhysicalPlanGenerator &planner, LogicalInsert &op,
                                          optional_ptr<PhysicalOperator> plan) {
	D_ASSERT(plan);
	CheckSingleNodeWriteTarget(context, GetAttached());
	if (!op.column_index_map.empty()) {
		plan = planner.ResolveDefaultsProjection(op, *plan);
	}
	auto &mtable = op.table.Cast<MeshTableEntry>();
	vector<string> col_names;
	vector<LogicalType> col_types;
	for (const auto &col : mtable.GetColumns().Physical()) {
		col_names.push_back(col.Name().GetIdentifierName());
		col_types.push_back(col.Type());
	}
	auto &w = planner.Make<PhysicalMeshWrite>(
	    MeshWriteOpKind::INSERT, *this, mtable.schema.name.GetIdentifierName(), mtable.name.GetIdentifierName(),
	    mtable.schema_hash, std::move(col_names), std::move(col_types), plan->GetTypes(), "", 0,
	    vector<unique_ptr<Expression>>(), vector<unique_ptr<Expression>>(), vector<PhysicalIndex>(),
	    op.estimated_cardinality);
	w.children.push_back(*plan);
	return w;
}

PhysicalOperator &MeshCatalog::PlanDelete(ClientContext &context, PhysicalPlanGenerator &planner, LogicalDelete &op,
                                          PhysicalOperator &plan) {
	CheckSingleNodeWriteTarget(context, GetAttached());
	auto &mtable = op.table.Cast<MeshTableEntry>();
	auto &bound_ref = op.expressions[0]->Cast<BoundReferenceExpression>();
	auto &w = planner.Make<PhysicalMeshWrite>(
	    MeshWriteOpKind::DELETE, *this, mtable.schema.name.GetIdentifierName(), mtable.name.GetIdentifierName(),
	    mtable.schema_hash, vector<string>(), vector<LogicalType>(), plan.GetTypes(), "", bound_ref.Index(),
	    vector<unique_ptr<Expression>>(), vector<unique_ptr<Expression>>(), vector<PhysicalIndex>(),
	    op.estimated_cardinality);
	w.children.push_back(plan);
	return w;
}

PhysicalOperator &MeshCatalog::PlanUpdate(ClientContext &context, PhysicalPlanGenerator &planner, LogicalUpdate &op,
                                          PhysicalOperator &plan) {
	CheckSingleNodeWriteTarget(context, GetAttached());
	auto &mtable = op.table.Cast<MeshTableEntry>();
	vector<string> col_names;
	vector<LogicalType> col_types;
	for (const auto &col : mtable.GetColumns().Physical()) {
		col_names.push_back(col.Name().GetIdentifierName());
		col_types.push_back(col.Type());
	}
	auto &w = planner.Make<PhysicalMeshWrite>(
	    MeshWriteOpKind::UPDATE, *this, mtable.schema.name.GetIdentifierName(), mtable.name.GetIdentifierName(),
	    mtable.schema_hash, std::move(col_names), std::move(col_types), plan.GetTypes(), "", 0,
	    std::move(op.expressions), std::move(op.bound_defaults), op.columns, op.estimated_cardinality);
	w.children.push_back(plan);
	return w;
}

DatabaseSize MeshCatalog::GetDatabaseSize(ClientContext &) {
	return DatabaseSize();
}

// ---------------------------------------------------------------------------
// Extension Registration & Auto-Attach Helpers
// ---------------------------------------------------------------------------

void RegisterMeshStorage(ExtensionLoader &loader) {
	auto &db = loader.GetDatabaseInstance();
	auto &config = DBConfig::GetConfig(db);

	auto ext = make_shared_ptr<StorageExtension>();
	ext->attach = MeshAttach;
	ext->create_transaction_manager = MeshCreateTransactionManager;
	StorageExtension::Register(config, "mesh", std::move(ext));

	OptimizerExtension opt;
	opt.pre_optimize_function = MeshPreOptimizeCheck;
	OptimizerExtension::Register(config, std::move(opt));
}

void SyncAttachedPeerCatalogs(DatabaseInstance &db, MeshInstanceState &state) {
	if (!state.initialized) {
		return;
	}
	vector<string> peers_to_attach;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		std::unordered_set<string> seen;
		auto add_candidate = [&](const string &pid) {
			if (!pid.empty() && pid != state.node_id && state.revocations.find(pid) == state.revocations.end() &&
			    seen.insert(pid).second) {
				peers_to_attach.push_back(pid);
			}
		};
		for (const auto &kv : state.links) {
			add_candidate(kv.first);
		}
		for (const auto &kv : state.lsdb) {
			add_candidate(kv.first);
			Json edges = Json::parse(kv.second.links_json, nullptr, false);
			if (edges.is_array()) {
				for (const auto &e : edges) {
					if (e.is_object() && e.contains("peer_id") && e["peer_id"].is_string()) {
						add_candidate(e["peer_id"].get<string>());
					}
				}
			}
		}
	}

	auto &db_mgr = DatabaseManager::Get(db);
	for (const auto &peer : peers_to_attach) {
		if (db_mgr.GetDatabase(Identifier(peer))) {
			continue;
		}
		Connection conn(db);
		const string sql = StringUtil::Format("ATTACH IF NOT EXISTS %s AS %s (TYPE mesh)",
		                                      SqlQuote("mesh:" + peer), QuoteMeshSqlIdentifier(peer));
		conn.Query(sql);
	}
}

TableFunction MakeMeshFragmentScanFunction() {
	TableFunction fn("MeshFragmentScan", {}, MeshFragmentScanExecute, nullptr, MeshFragmentScanInitGlobal);
	fn.projection_pushdown = false;
	fn.filter_pushdown = false;
	fn.to_string = MeshFragmentScanToString;
	return fn;
}

void InvalidatePeerCatalogCache(DatabaseInstance &db, const string &remote_node_id) {
	auto &db_mgr = DatabaseManager::Get(db);
	for (const auto &attached : db_mgr.GetDatabases()) {
		if (attached && attached->GetCatalog().GetCatalogType() == "mesh") {
			auto &mcat = attached->GetCatalog().Cast<MeshCatalog>();
			if (mcat.remote_node_id == remote_node_id) {
				mcat.InvalidateCache();
			}
		}
	}
}

} // namespace duckdb
