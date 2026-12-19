#include "quack_mesh/mesh_optimizer.hpp"
#include "quack_mesh/cost_model.hpp"
#include "quack_mesh/fragment_planner.hpp"
#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh/mesh_storage.hpp"
#include "quack_mesh/router.hpp"
#include "quack_mesh/sql_deparser.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/aggregate_function_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/scalar_function_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/common/enums/expression_type.hpp"
#include "duckdb/common/enums/logical_operator_type.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/aggregate_function.hpp"
#include "duckdb/function/function_binder.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/optimizer/column_binding_replacer.hpp"
#include "duckdb/optimizer/optimizer.hpp"
#include "duckdb/optimizer/optimizer_extension.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/expression/bound_aggregate_expression.hpp"
#include "duckdb/planner/expression/bound_between_expression.hpp"
#include "duckdb/planner/expression/bound_cast_expression.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression/bound_comparison_expression.hpp"
#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "duckdb/planner/expression/bound_operator_expression.hpp"
#include "duckdb/planner/expression/bound_reference_expression.hpp"
#include "duckdb/planner/filter/expression_filter.hpp"
#include "duckdb/planner/operator/logical_aggregate.hpp"
#include "duckdb/planner/operator/logical_comparison_join.hpp"
#include "duckdb/planner/operator/logical_filter.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/operator/logical_limit.hpp"
#include "duckdb/planner/operator/logical_order.hpp"
#include "duckdb/planner/operator/logical_projection.hpp"
#include "duckdb/planner/operator/logical_set_operation.hpp"
#include "duckdb/storage/data_table.hpp"
#include "duckdb/storage/statistics/base_statistics.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <unordered_map>

namespace duckdb {

namespace {

using Json = nlohmann::json;

// ---------------------------------------------------------------------------
// Semi-join build-side key collector scalar function
// ---------------------------------------------------------------------------

struct SemiJoinCollectBindData : public FunctionData {
	explicit SemiJoinCollectBindData(std::shared_ptr<MeshSemiJoinState> state_p) : sj_state(std::move(state_p)) {
	}
	std::shared_ptr<MeshSemiJoinState> sj_state;

	unique_ptr<FunctionData> Copy() const override {
		return make_uniq<SemiJoinCollectBindData>(sj_state);
	}
	bool Equals(const FunctionData &other_p) const override {
		const auto &other = other_p.Cast<SemiJoinCollectBindData>();
		return sj_state.get() == other.sj_state.get();
	}
};

void MeshSemiJoinCollectFun(DataChunk &args, ExpressionState &state, Vector &result) {
	const auto &func_expr = state.expr.Cast<BoundFunctionExpression>();
	if (func_expr.BindInfo()) {
		auto &bind = func_expr.BindInfo()->Cast<SemiJoinCollectBindData>();
		auto &sj = *bind.sj_state;
		const idx_t count = args.size();
		auto &key_vec = args.data[0];
		UnifiedVectorFormat vdata;
		key_vec.ToUnifiedFormat(count, vdata);

		std::lock_guard<std::mutex> lock(sj.mu);
		if (sj.is_integral) {
			switch (key_vec.GetType().InternalType()) {
			case PhysicalType::INT64: {
				auto *ptr = UnifiedVectorFormat::GetData<int64_t>(vdata);
				for (idx_t i = 0; i < count; ++i) {
					const auto idx = vdata.sel->get_index(i);
					if (vdata.validity.RowIsValid(idx)) {
						sj.int_keys.insert(ptr[idx]);
					}
				}
				break;
			}
			case PhysicalType::INT32: {
				auto *ptr = UnifiedVectorFormat::GetData<int32_t>(vdata);
				for (idx_t i = 0; i < count; ++i) {
					const auto idx = vdata.sel->get_index(i);
					if (vdata.validity.RowIsValid(idx)) {
						sj.int_keys.insert(static_cast<int64_t>(ptr[idx]));
					}
				}
				break;
			}
			default: {
				for (idx_t i = 0; i < count; ++i) {
					Value v = key_vec.GetValue(i);
					if (!v.IsNull()) {
						sj.int_keys.insert(v.GetValue<int64_t>());
					}
				}
				break;
			}
			}
		} else if (key_vec.GetType().InternalType() == PhysicalType::VARCHAR) {
			auto *ptr = UnifiedVectorFormat::GetData<string_t>(vdata);
			for (idx_t i = 0; i < count; ++i) {
				const auto idx = vdata.sel->get_index(i);
				if (vdata.validity.RowIsValid(idx)) {
					const auto &s = ptr[idx];
					sj.str_keys.emplace(s.GetData(), s.GetSize());
				}
			}
		} else {
			for (idx_t i = 0; i < count; ++i) {
				Value v = key_vec.GetValue(i);
				if (!v.IsNull()) {
					sj.str_keys.insert(v.ToString());
				}
			}
		}
	}
	result.SetVectorType(VectorType::CONSTANT_VECTOR);
	ConstantVector::GetData<bool>(result)[0] = true;
}

// ---------------------------------------------------------------------------
// Bound Expression -> SQL Deparser (using ColumnBinding -> SQL name map)
// ---------------------------------------------------------------------------

struct BindingSqlInfo {
	string sql_name;
	LogicalType type;
};

using BindingMap = column_binding_map_t<BindingSqlInfo>;

bool TryDeparseBoundExpr(const Expression &expr, const BindingMap &bindings, string &sql_out) {
	switch (expr.GetExpressionClass()) {
	case ExpressionClass::BOUND_COLUMN_REF: {
		const auto &ref = expr.Cast<BoundColumnRefExpression>();
		auto it = bindings.find(ref.Binding());
		if (it == bindings.end()) {
			return false;
		}
		sql_out = it->second.sql_name;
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
		const string op = (expr.GetExpressionType() == ExpressionType::CONJUNCTION_AND) ? " AND " : " OR ";
		string out = "(";
		for (size_t i = 0; i < children.size(); ++i) {
			string part;
			if (!TryDeparseBoundExpr(*children[i], bindings, part)) {
				return false;
			}
			if (i > 0) {
				out += op;
			}
			out += part;
		}
		out += ")";
		sql_out = std::move(out);
		return true;
	}
	case ExpressionClass::BOUND_OPERATOR: {
		const auto &op = expr.Cast<BoundOperatorExpression>();
		const auto &children = op.GetChildren();
		const auto etype = expr.GetExpressionType();
		if (etype == ExpressionType::OPERATOR_IS_NULL && children.size() == 1) {
			string child_sql;
			if (!TryDeparseBoundExpr(*children[0], bindings, child_sql)) {
				return false;
			}
			sql_out = "(" + child_sql + " IS NULL)";
			return true;
		}
		if (etype == ExpressionType::OPERATOR_IS_NOT_NULL && children.size() == 1) {
			string child_sql;
			if (!TryDeparseBoundExpr(*children[0], bindings, child_sql)) {
				return false;
			}
			sql_out = "(" + child_sql + " IS NOT NULL)";
			return true;
		}
		if (etype == ExpressionType::OPERATOR_NOT && children.size() == 1) {
			string child_sql;
			if (!TryDeparseBoundExpr(*children[0], bindings, child_sql)) {
				return false;
			}
			sql_out = "(NOT " + child_sql + ")";
			return true;
		}
		if ((etype == ExpressionType::COMPARE_IN || etype == ExpressionType::COMPARE_NOT_IN) &&
		    children.size() >= 2) {
			string lhs;
			if (!TryDeparseBoundExpr(*children[0], bindings, lhs)) {
				return false;
			}
			string out = "(" + lhs + (etype == ExpressionType::COMPARE_NOT_IN ? " NOT IN (" : " IN (");
			for (size_t i = 1; i < children.size(); ++i) {
				string item;
				if (!TryDeparseBoundExpr(*children[i], bindings, item)) {
					return false;
				}
				if (i > 1) {
					out += ", ";
				}
				out += item;
			}
			out += "))";
			sql_out = std::move(out);
			return true;
		}
		return false;
	}
	case ExpressionClass::BOUND_FUNCTION: {
		const auto &fn = expr.Cast<BoundFunctionExpression>();
		if (BoundComparisonExpression::IsComparison(expr)) {
			string lhs, rhs;
			if (!TryDeparseBoundExpr(BoundComparisonExpression::Left(fn), bindings, lhs) ||
			    !TryDeparseBoundExpr(BoundComparisonExpression::Right(fn), bindings, rhs)) {
				return false;
			}
			string cmp;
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
			string child_sql;
			if (!TryDeparseBoundExpr(BoundCastExpression::Child(fn), bindings, child_sql)) {
				return false;
			}
			if (BoundCastExpression::IsTryCast(fn)) {
				sql_out = "TRY_CAST(" + child_sql + " AS " + BoundCastExpression::TargetType(fn).ToString() + ")";
			} else {
				sql_out = "CAST(" + child_sql + " AS " + BoundCastExpression::TargetType(fn).ToString() + ")";
			}
			return true;
		}
		if (expr.GetExpressionType() == ExpressionType::COMPARE_BETWEEN ||
		    expr.GetExpressionType() == ExpressionType::COMPARE_NOT_BETWEEN) {
			string input_sql, lo_sql, hi_sql;
			if (!TryDeparseBoundExpr(BoundBetweenExpression::Input(fn), bindings, input_sql) ||
			    !TryDeparseBoundExpr(BoundBetweenExpression::LowerBound(fn), bindings, lo_sql) ||
			    !TryDeparseBoundExpr(BoundBetweenExpression::UpperBound(fn), bindings, hi_sql)) {
				return false;
			}
			string op_low = BoundBetweenExpression::LowerInclusive(fn) ? " >= " : " > ";
			string op_high = BoundBetweenExpression::UpperInclusive(fn) ? " <= " : " < ";
			string between_sql =
			    "((" + input_sql + op_low + lo_sql + ") AND (" + input_sql + op_high + hi_sql + "))";
			if (expr.GetExpressionType() == ExpressionType::COMPARE_NOT_BETWEEN) {
				between_sql = "(NOT " + between_sql + ")";
			}
			sql_out = std::move(between_sql);
			return true;
		}

		const string fname = StringUtil::Lower(fn.Function().GetName().GetIdentifierName());
		const auto &children = fn.GetChildren();
		if ((fname == "+" || fname == "-" || fname == "*" || fname == "/" || fname == "||") &&
		    children.size() == 2) {
			string lhs, rhs;
			if (!TryDeparseBoundExpr(*children[0], bindings, lhs) ||
			    !TryDeparseBoundExpr(*children[1], bindings, rhs)) {
				return false;
			}
			sql_out = "(" + lhs + " " + fname + " " + rhs + ")";
			return true;
		}
		if (fname == "-" && children.size() == 1) {
			string child_sql;
			if (!TryDeparseBoundExpr(*children[0], bindings, child_sql)) {
				return false;
			}
			sql_out = "(-" + child_sql + ")";
			return true;
		}
		if (fname == "~~" && children.size() == 2) {
			string lhs, rhs;
			if (!TryDeparseBoundExpr(*children[0], bindings, lhs) ||
			    !TryDeparseBoundExpr(*children[1], bindings, rhs)) {
				return false;
			}
			sql_out = "(" + lhs + " LIKE " + rhs + ")";
			return true;
		}
		if (fname == "!~~" && children.size() == 2) {
			string lhs, rhs;
			if (!TryDeparseBoundExpr(*children[0], bindings, lhs) ||
			    !TryDeparseBoundExpr(*children[1], bindings, rhs)) {
				return false;
			}
			sql_out = "(" + lhs + " NOT LIKE " + rhs + ")";
			return true;
		}
		if (fname == "mesh_semi_join_collect") {
			return false;
		}
		string out = fn.Function().GetName().GetIdentifierName() + "(";
		for (size_t i = 0; i < children.size(); ++i) {
			string arg;
			if (!TryDeparseBoundExpr(*children[i], bindings, arg)) {
				return false;
			}
			if (i > 0) {
				out += ", ";
			}
			out += arg;
		}
		out += ")";
		sql_out = std::move(out);
		return true;
	}
	case ExpressionClass::BOUND_AGGREGATE: {
		const auto &agg = expr.Cast<BoundAggregateExpression>();
		if (agg.GetFilter()) {
			return false;
		}
		const string fname = StringUtil::Lower(agg.Function().GetName().GetIdentifierName());
		const auto &children = agg.GetChildren();
		if (fname == "count_star" && children.empty()) {
			sql_out = "COUNT(*)";
			return true;
		}
		if (children.size() != 1) {
			return false;
		}
		string arg;
		if (!TryDeparseBoundExpr(*children[0], bindings, arg)) {
			return false;
		}
		const string dist = agg.IsDistinct() ? "DISTINCT " : "";
		sql_out = StringUtil::Upper(agg.Function().GetName().GetIdentifierName()) + "(" + dist + arg + ")";
		return true;
	}
	default:
		return false;
	}
}

BindingMap BuildBindingMapForFragment(LogicalGet &get, const MeshFragmentScanBindData &bind) {
	BindingMap bm;
	const auto bindings = get.GetColumnBindings();
	for (size_t i = 0; i < bindings.size() && i < bind.column_names.size(); ++i) {
		bm[bindings[i]] = {QuoteMeshSqlIdentifier(bind.column_names[i]), bind.column_types[i]};
	}
	return bm;
}

bool IsMeshFragmentGet(const LogicalOperator &op) {
	if (op.type != LogicalOperatorType::LOGICAL_GET) {
		return false;
	}
	const auto &get = op.Cast<LogicalGet>();
	return get.function.GetName().GetIdentifierName() == "MeshFragmentScan" && get.bind_data;
}

bool IsRawMeshScanGet(const LogicalOperator &op) {
	if (op.type != LogicalOperatorType::LOGICAL_GET) {
		return false;
	}
	const auto &get = op.Cast<LogicalGet>();
	return get.function.GetName().GetIdentifierName() == "mesh_fragment_scan" && get.bind_data;
}

// ---------------------------------------------------------------------------
// Stats Estimation Helpers
// ---------------------------------------------------------------------------

void EstimateSubtreeStats(ClientContext &context, LogicalOperator &op, quack_mesh::TableStats &out,
                          string &node_id_out, const string &join_col_name = "") {
	if (IsMeshFragmentGet(op)) {
		const auto &get = op.Cast<LogicalGet>();
		const auto &bind = get.bind_data->Cast<MeshFragmentScanBindData>();
		node_id_out = bind.remote_node_id;
		out.row_count = bind.est_rows;
		out.bytes = bind.est_bytes;
		out.ndv = bind.est_rows;
		out.stats_known = (bind.est_rows > 0 || bind.est_bytes > 0);
		return;
	}
	if (op.type == LogicalOperatorType::LOGICAL_GET) {
		const auto &get = op.Cast<LogicalGet>();
		auto &state = GetMeshState(context);
		node_id_out = state.node_id.empty() ? "coordinator" : state.node_id;
		auto tbl = get.GetTable();
		if (tbl && tbl->IsDuckTable()) {
			idx_t rows = tbl->GetStorage().GetTotalRows();
			if (get.table_filters.HasFilters() && rows > 10) {
				rows = std::max<idx_t>(rows / 10, 1);
			}
			out.row_count = rows;
			out.bytes = rows * 32;
			out.ndv = rows;
			if (!join_col_name.empty()) {
				for (const auto &col : tbl->GetColumns().Physical()) {
					if (StringUtil::CIEquals(col.Name().GetIdentifierName(), join_col_name)) {
						auto st = tbl->GetStatistics(context, col.Oid());
						if (st && st->GetDistinctCount() > 0) {
							out.ndv = std::min<uint64_t>(st->GetDistinctCount(), rows);
						}
						break;
					}
				}
			}
			out.stats_known = true;
			return;
		}
		out.row_count = 1000;
		out.bytes = 32000;
		out.ndv = 1000;
		out.stats_known = false;
		return;
	}
	if (!op.children.empty()) {
		EstimateSubtreeStats(context, *op.children[0], out, node_id_out, join_col_name);
		if (op.type == LogicalOperatorType::LOGICAL_FILTER && out.row_count > 10) {
			out.row_count = std::max<uint64_t>(out.row_count / 5, 1);
			out.bytes = std::max<uint64_t>(out.bytes / 5, 32);
			out.ndv = std::min<uint64_t>(out.ndv, out.row_count);
		}
	}
}

void QueryRemoteTableStats(ClientContext &context, const string &remote_node_id, const string &schema_name,
                           const string &table_name, quack_mesh::TableStats &out) {
	auto &db_mgr = DatabaseManager::Get(*context.db);
	for (const auto &attached : db_mgr.GetDatabases()) {
		if (attached && attached->GetCatalog().GetCatalogType() == "mesh") {
			auto &mcat = attached->GetCatalog().Cast<MeshCatalog>();
			if (mcat.remote_node_id == remote_node_id) {
				if (mcat.GetTableStats(context, schema_name, table_name, out)) {
					return;
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Step 1: Collapse Single-Owner Subtrees into MeshFragmentScan
// ---------------------------------------------------------------------------

unique_ptr<LogicalGet> MakeFragmentGet(Optimizer &optimizer, unique_ptr<MeshFragmentScanBindData> bind,
                                       const vector<ColumnBinding> &old_bindings, LogicalOperator &root_op) {
	auto new_idx = optimizer.binder.GenerateTableIndex();
	vector<LogicalType> ret_types = bind->column_types;
	vector<Identifier> ret_names;
	ret_names.reserve(bind->column_names.size());
	for (const auto &cn : bind->column_names) {
		ret_names.emplace_back(cn);
	}
	auto new_get = make_uniq<LogicalGet>(new_idx, BoundTableFunction(MakeMeshFragmentScanFunction()), std::move(bind),
	                                     std::move(ret_types), std::move(ret_names));
	for (idx_t i = 0; i < new_get->returned_types.size(); ++i) {
		new_get->AddColumnId(i);
	}
	new_get->ResolveOperatorTypes();
	const auto new_bindings = new_get->GetColumnBindings();
	ColumnBindingReplacer replacer;
	for (size_t i = 0; i < old_bindings.size() && i < new_bindings.size(); ++i) {
		replacer.replacement_bindings.emplace_back(old_bindings[i], new_bindings[i]);
	}
	replacer.VisitOperator(root_op);
	return new_get;
}

void CollapseSingleOwnerRecursive(ClientContext &context, Optimizer &optimizer, unique_ptr<LogicalOperator> &op,
                                  LogicalOperator &root_op) {
	for (auto &child : op->children) {
		CollapseSingleOwnerRecursive(context, optimizer, child, root_op);
	}

	// 1. Leaf raw mesh_scan -> MeshFragmentScan
	if (IsRawMeshScanGet(*op)) {
		auto &get = op->Cast<LogicalGet>();
		const auto &old_bind = get.bind_data->Cast<MeshScanBindData>();
		auto bind = make_uniq<MeshFragmentScanBindData>();
		bind->remote_node_id = old_bind.remote_node_id;
		bind->strategy = quack_mesh::FragmentExecStrategy::REMOTE_PUSHDOWN;

		Json sh = Json::object();
		sh[old_bind.schema_name + "." + old_bind.table_name] = old_bind.schema_hash;
		bind->schema_hash_spec = sh.dump();

		const auto &col_ids = get.GetColumnIds();
		const auto &proj_ids = get.projection_ids;
		vector<column_t> projected;
		if (!proj_ids.empty()) {
			for (idx_t p : proj_ids) {
				projected.push_back(col_ids[p].GetPrimaryIndex());
			}
		} else {
			for (const auto &cid : col_ids) {
				projected.push_back(cid.GetPrimaryIndex());
			}
		}

		string select_list;
		if (projected.empty()) {
			select_list = "TRUE AS \"__empty\"";
			bind->column_names.push_back("__empty");
			bind->column_types.push_back(LogicalType::BOOLEAN);
		} else {
			for (size_t i = 0; i < projected.size(); ++i) {
				if (i > 0) {
					select_list += ", ";
				}
				const auto cid = projected[i];
				if (cid == COLUMN_IDENTIFIER_EMPTY) {
					select_list += "TRUE AS \"__empty_" + std::to_string(i) + "\"";
					bind->column_names.push_back("__empty_" + std::to_string(i));
					bind->column_types.push_back(LogicalType::BOOLEAN);
				} else if (cid == COLUMN_IDENTIFIER_ROW_ID) {
					select_list += "rowid::BIGINT AS \"rowid\"";
					bind->column_names.push_back("rowid");
					bind->column_types.push_back(LogicalType::ROW_TYPE);
				} else if (cid < old_bind.column_names.size()) {
					const string &cname = old_bind.column_names[cid];
					select_list += QuoteMeshSqlIdentifier(cname);
					bind->column_names.push_back(cname);
					bind->column_types.push_back(old_bind.column_types[cid]);
				}
			}
		}

		vector<string> where_clauses = old_bind.pushed_where_clauses;
		if (get.table_filters.HasFilters()) {
			BindingMap bm;
			for (size_t i = 0; i < col_ids.size(); ++i) {
				const auto cid = col_ids[i].GetPrimaryIndex();
				if (cid < old_bind.column_names.size()) {
					bm[ColumnBinding(get.table_index, ProjectionIndex(i))] = {
					    QuoteMeshSqlIdentifier(old_bind.column_names[cid]), old_bind.column_types[cid]};
				}
			}
			for (size_t i = 0; i < col_ids.size(); ++i) {
				auto tf = get.table_filters.TryGetFilterByColumnIndex(ProjectionIndex(i));
				if (!tf) {
					continue;
				}
				const auto primary = col_ids[i].GetPrimaryIndex();
				if (primary >= old_bind.column_names.size()) {
					continue;
				}
				auto col_expr = make_uniq<BoundColumnRefExpression>(
				    old_bind.column_types[primary], ColumnBinding(get.table_index, ProjectionIndex(i)));
				auto bound_filter = tf->ToExpression(*col_expr);
				string clause;
				if (bound_filter && TryDeparseBoundExpr(*bound_filter, bm, clause)) {
					where_clauses.push_back(std::move(clause));
				}
			}
		}

		string sql = "SELECT " + select_list + " FROM " + QuoteMeshSqlIdentifier(old_bind.schema_name) + "." +
		             QuoteMeshSqlIdentifier(old_bind.table_name);
		if (!where_clauses.empty()) {
			sql += " WHERE ";
			for (size_t i = 0; i < where_clauses.size(); ++i) {
				if (i > 0) {
					sql += " AND ";
				}
				sql += where_clauses[i];
			}
		}
		bind->sql = std::move(sql);

		quack_mesh::TableStats ts;
		QueryRemoteTableStats(context, old_bind.remote_node_id, old_bind.schema_name, old_bind.table_name, ts);
		bind->est_rows = ts.stats_known ? ts.row_count : 1000;
		bind->est_bytes = ts.stats_known ? ts.bytes : 32000;
		if (!where_clauses.empty() && bind->est_rows > 10) {
			bind->est_rows = std::max<uint64_t>(bind->est_rows / 5, 1);
			bind->est_bytes = std::max<uint64_t>(bind->est_bytes / 5, 32);
		}

		const auto old_bindings = get.GetColumnBindings();
		op = MakeFragmentGet(optimizer, std::move(bind), old_bindings, root_op);
		return;
	}

	// 2. LOGICAL_FILTER above MeshFragmentScan
	if (op->type == LogicalOperatorType::LOGICAL_FILTER && op->children.size() == 1 &&
	    IsMeshFragmentGet(*op->children[0])) {
		auto &filter = op->Cast<LogicalFilter>();
		auto &child_get = op->children[0]->Cast<LogicalGet>();
		auto &child_bind = child_get.bind_data->Cast<MeshFragmentScanBindData>();
		const BindingMap bm = BuildBindingMapForFragment(child_get, child_bind);

		vector<string> clauses;
		vector<unique_ptr<Expression>> remaining;
		for (auto &expr : filter.expressions) {
			string clause;
			if (expr && TryDeparseBoundExpr(*expr, bm, clause)) {
				clauses.push_back(std::move(clause));
			} else {
				remaining.push_back(std::move(expr));
			}
		}
		if (!clauses.empty()) {
			string where_sql;
			for (size_t i = 0; i < clauses.size(); ++i) {
				if (i > 0) {
					where_sql += " AND ";
				}
				where_sql += clauses[i];
			}
			child_bind.sql = "SELECT * FROM (" + child_bind.sql + ") AS __f WHERE " + where_sql;
			if (child_bind.est_rows > 10) {
				child_bind.est_rows = std::max<uint64_t>(child_bind.est_rows / 5, 1);
				child_bind.est_bytes = std::max<uint64_t>(child_bind.est_bytes / 5, 32);
			}
			if (remaining.empty()) {
				op = std::move(op->children[0]);
			} else {
				filter.expressions = std::move(remaining);
			}
		}
		return;
	}

	// 3. LOGICAL_PROJECTION above MeshFragmentScan
	if (op->type == LogicalOperatorType::LOGICAL_PROJECTION && op->children.size() == 1 &&
	    IsMeshFragmentGet(*op->children[0])) {
		auto &proj = op->Cast<LogicalProjection>();
		auto &child_get = op->children[0]->Cast<LogicalGet>();
		const auto &child_bind = child_get.bind_data->Cast<MeshFragmentScanBindData>();
		const BindingMap bm = BuildBindingMapForFragment(child_get, child_bind);

		vector<string> proj_sqls;
		vector<string> out_names;
		vector<LogicalType> out_types;
		for (size_t i = 0; i < proj.expressions.size(); ++i) {
			string expr_sql;
			if (!TryDeparseBoundExpr(*proj.expressions[i], bm, expr_sql)) {
				return;
			}
			const string out_col = "__p" + std::to_string(i);
			proj_sqls.push_back(expr_sql + " AS " + QuoteMeshSqlIdentifier(out_col));
			out_names.push_back(out_col);
			out_types.push_back(proj.expressions[i]->GetReturnType());
		}
		auto new_bind = make_uniq<MeshFragmentScanBindData>(child_bind);
		new_bind->column_names = std::move(out_names);
		new_bind->column_types = std::move(out_types);
		string sel;
		for (size_t i = 0; i < proj_sqls.size(); ++i) {
			if (i > 0) {
				sel += ", ";
			}
			sel += proj_sqls[i];
		}
		new_bind->sql = "SELECT " + sel + " FROM (" + child_bind.sql + ") AS __proj";
		const auto old_bindings = proj.GetColumnBindings();
		op = MakeFragmentGet(optimizer, std::move(new_bind), old_bindings, root_op);
		return;
	}

	// 4. LOGICAL_AGGREGATE_AND_GROUP_BY above MeshFragmentScan
	if (op->type == LogicalOperatorType::LOGICAL_AGGREGATE_AND_GROUP_BY && op->children.size() == 1 &&
	    IsMeshFragmentGet(*op->children[0])) {
		auto &agg = op->Cast<LogicalAggregate>();
		if (agg.grouping_sets.size() > 1 || !agg.grouping_functions.empty()) {
			return;
		}
		auto &child_get = op->children[0]->Cast<LogicalGet>();
		const auto &child_bind = child_get.bind_data->Cast<MeshFragmentScanBindData>();
		const BindingMap bm = BuildBindingMapForFragment(child_get, child_bind);

		vector<string> group_sqls;
		vector<string> select_items;
		vector<string> out_names;
		vector<LogicalType> out_types;

		for (size_t i = 0; i < agg.groups.size(); ++i) {
			string gsql;
			if (!TryDeparseBoundExpr(*agg.groups[i], bm, gsql)) {
				return;
			}
			const string col = "__g" + std::to_string(i);
			group_sqls.push_back(gsql);
			select_items.push_back(gsql + " AS " + QuoteMeshSqlIdentifier(col));
			out_names.push_back(col);
			out_types.push_back(agg.groups[i]->GetReturnType());
		}
		for (size_t i = 0; i < agg.expressions.size(); ++i) {
			string asql;
			if (!TryDeparseBoundExpr(*agg.expressions[i], bm, asql)) {
				return;
			}
			const string col = "__a" + std::to_string(i);
			select_items.push_back(asql + " AS " + QuoteMeshSqlIdentifier(col));
			out_names.push_back(col);
			out_types.push_back(agg.expressions[i]->GetReturnType());
		}
		if (select_items.empty()) {
			return;
		}

		auto new_bind = make_uniq<MeshFragmentScanBindData>(child_bind);
		new_bind->column_names = std::move(out_names);
		new_bind->column_types = std::move(out_types);
		string sql = "SELECT ";
		for (size_t i = 0; i < select_items.size(); ++i) {
			if (i > 0) {
				sql += ", ";
			}
			sql += select_items[i];
		}
		sql += " FROM (" + child_bind.sql + ") AS __agg";
		if (!group_sqls.empty()) {
			sql += " GROUP BY ";
			for (size_t i = 0; i < group_sqls.size(); ++i) {
				if (i > 0) {
					sql += ", ";
				}
				sql += group_sqls[i];
			}
		}
		new_bind->sql = std::move(sql);
		new_bind->est_rows = group_sqls.empty() ? 1 : std::min<uint64_t>(child_bind.est_rows, 1000);
		new_bind->est_bytes = new_bind->est_rows * 32;
		const auto old_bindings = agg.GetColumnBindings();
		op = MakeFragmentGet(optimizer, std::move(new_bind), old_bindings, root_op);
		return;
	}

	// 5. Co-located LOGICAL_COMPARISON_JOIN (same remote_node_id)
	if (op->type == LogicalOperatorType::LOGICAL_COMPARISON_JOIN && op->children.size() == 2 &&
	    IsMeshFragmentGet(*op->children[0]) && IsMeshFragmentGet(*op->children[1])) {
		auto &join = op->Cast<LogicalComparisonJoin>();
		if (join.join_type != JoinType::INNER && join.join_type != JoinType::LEFT &&
		    join.join_type != JoinType::SEMI) {
			return;
		}
		auto &lget = op->children[0]->Cast<LogicalGet>();
		auto &rget = op->children[1]->Cast<LogicalGet>();
		const auto &lbind = lget.bind_data->Cast<MeshFragmentScanBindData>();
		const auto &rbind = rget.bind_data->Cast<MeshFragmentScanBindData>();
		if (lbind.remote_node_id != rbind.remote_node_id) {
			return;
		}

		BindingMap both_bm;
		const auto lbindings = lget.GetColumnBindings();
		const auto rbindings = rget.GetColumnBindings();
		vector<string> select_items;
		vector<string> out_names;
		vector<LogicalType> out_types;

		for (size_t i = 0; i < lbindings.size() && i < lbind.column_names.size(); ++i) {
			const string qname = "__jl." + QuoteMeshSqlIdentifier(lbind.column_names[i]);
			both_bm[lbindings[i]] = {qname, lbind.column_types[i]};
			const string out_col = "__j" + std::to_string(out_names.size());
			select_items.push_back(qname + " AS " + QuoteMeshSqlIdentifier(out_col));
			out_names.push_back(out_col);
			out_types.push_back(lbind.column_types[i]);
		}
		for (size_t i = 0; i < rbindings.size() && i < rbind.column_names.size(); ++i) {
			const string qname = "__jr." + QuoteMeshSqlIdentifier(rbind.column_names[i]);
			both_bm[rbindings[i]] = {qname, rbind.column_types[i]};
			if (join.join_type != JoinType::SEMI) {
				const string out_col = "__j" + std::to_string(out_names.size());
				select_items.push_back(qname + " AS " + QuoteMeshSqlIdentifier(out_col));
				out_names.push_back(out_col);
				out_types.push_back(rbind.column_types[i]);
			}
		}

		vector<string> on_clauses;
		for (const auto &cond : join.conditions) {
			if (!cond.IsComparison()) {
				return;
			}
			string ls, rs;
			if (!TryDeparseBoundExpr(cond.GetLHS(), both_bm, ls) ||
			    !TryDeparseBoundExpr(cond.GetRHS(), both_bm, rs)) {
				return;
			}
			string cmp_op;
			switch (cond.GetComparisonType()) {
			case ExpressionType::COMPARE_EQUAL:
				cmp_op = " = ";
				break;
			case ExpressionType::COMPARE_NOTEQUAL:
				cmp_op = " <> ";
				break;
			case ExpressionType::COMPARE_LESSTHAN:
				cmp_op = " < ";
				break;
			case ExpressionType::COMPARE_LESSTHANOREQUALTO:
				cmp_op = " <= ";
				break;
			case ExpressionType::COMPARE_GREATERTHAN:
				cmp_op = " > ";
				break;
			case ExpressionType::COMPARE_GREATERTHANOREQUALTO:
				cmp_op = " >= ";
				break;
			default:
				return;
			}
			on_clauses.push_back("(" + ls + cmp_op + rs + ")");
		}
		if (on_clauses.empty()) {
			return;
		}
		string on_sql;
		for (size_t i = 0; i < on_clauses.size(); ++i) {
			if (i > 0) {
				on_sql += " AND ";
			}
			on_sql += on_clauses[i];
		}

		const string jkw = (join.join_type == JoinType::LEFT)   ? " LEFT JOIN "
		                   : (join.join_type == JoinType::SEMI) ? " SEMI JOIN "
		                                                        : " INNER JOIN ";
		string sel;
		for (size_t i = 0; i < select_items.size(); ++i) {
			if (i > 0) {
				sel += ", ";
			}
			sel += select_items[i];
		}
		auto new_bind = make_uniq<MeshFragmentScanBindData>();
		new_bind->remote_node_id = lbind.remote_node_id;
		new_bind->strategy = quack_mesh::FragmentExecStrategy::REMOTE_PUSHDOWN;
		new_bind->column_names = std::move(out_names);
		new_bind->column_types = std::move(out_types);
		new_bind->sql = "SELECT " + sel + " FROM (" + lbind.sql + ") AS __jl" + jkw + "(" + rbind.sql +
		                ") AS __jr ON " + on_sql;

		Json lsh = Json::parse(lbind.schema_hash_spec, nullptr, false);
		Json rsh = Json::parse(rbind.schema_hash_spec, nullptr, false);
		Json merged = Json::object();
		if (lsh.is_object()) {
			for (auto it = lsh.begin(); it != lsh.end(); ++it) {
				merged[it.key()] = it.value();
			}
		}
		if (rsh.is_object()) {
			for (auto it = rsh.begin(); it != rsh.end(); ++it) {
				merged[it.key()] = it.value();
			}
		}
		new_bind->schema_hash_spec = merged.dump();
		new_bind->est_rows = std::max<uint64_t>(std::min(lbind.est_rows, rbind.est_rows), 1);
		new_bind->est_bytes = new_bind->est_rows * 32;

		const auto old_bindings = join.GetColumnBindings();
		op = MakeFragmentGet(optimizer, std::move(new_bind), old_bindings, root_op);
		return;
	}

	// 6. LOGICAL_ORDER_BY above MeshFragmentScan
	if (op->type == LogicalOperatorType::LOGICAL_ORDER_BY && op->children.size() == 1 &&
	    IsMeshFragmentGet(*op->children[0])) {
		auto &ord = op->Cast<LogicalOrder>();
		auto &child_get = op->children[0]->Cast<LogicalGet>();
		auto &child_bind = child_get.bind_data->Cast<MeshFragmentScanBindData>();
		const BindingMap bm = BuildBindingMapForFragment(child_get, child_bind);

		vector<string> ord_items;
		for (const auto &o : ord.orders) {
			string expr_sql;
			if (!TryDeparseBoundExpr(*o.expression, bm, expr_sql)) {
				return;
			}
			string item = expr_sql + (o.type == OrderType::ASCENDING ? " ASC" : " DESC");
			if (o.null_order == OrderByNullType::NULLS_FIRST) {
				item += " NULLS FIRST";
			} else if (o.null_order == OrderByNullType::NULLS_LAST) {
				item += " NULLS LAST";
			}
			ord_items.push_back(std::move(item));
		}
		if (!ord_items.empty()) {
			string ord_sql;
			for (size_t i = 0; i < ord_items.size(); ++i) {
				if (i > 0) {
					ord_sql += ", ";
				}
				ord_sql += ord_items[i];
			}
			child_bind.sql = "SELECT * FROM (" + child_bind.sql + ") AS __ord ORDER BY " + ord_sql;
			op = std::move(op->children[0]);
		}
		return;
	}

	// 7. LOGICAL_LIMIT above MeshFragmentScan
	if (op->type == LogicalOperatorType::LOGICAL_LIMIT && op->children.size() == 1 &&
	    IsMeshFragmentGet(*op->children[0])) {
		auto &lim = op->Cast<LogicalLimit>();
		if (lim.limit_val.Type() != LimitNodeType::CONSTANT_VALUE) {
			return;
		}
		if (lim.offset_val.Type() != LimitNodeType::UNSET &&
		    lim.offset_val.Type() != LimitNodeType::CONSTANT_VALUE) {
			return;
		}
		auto &child_get = op->children[0]->Cast<LogicalGet>();
		auto &child_bind = child_get.bind_data->Cast<MeshFragmentScanBindData>();
		string lim_sql = " LIMIT " + std::to_string(lim.limit_val.GetConstantValue());
		if (lim.offset_val.Type() == LimitNodeType::CONSTANT_VALUE) {
			lim_sql += " OFFSET " + std::to_string(lim.offset_val.GetConstantValue());
		}
		child_bind.sql = "SELECT * FROM (" + child_bind.sql + ") AS __lim" + lim_sql;
		child_bind.est_rows = std::min<uint64_t>(child_bind.est_rows, lim.limit_val.GetConstantValue());
		op = std::move(op->children[0]);
		return;
	}
}

// ---------------------------------------------------------------------------
// Step 2: Push Partial Aggregates Below Cross-Node UNION ALL (UC3)
// ---------------------------------------------------------------------------

struct PartialAggSpec {
	enum Kind { COUNT_STAR, COUNT_COL, SUM_COL, MIN_COL, MAX_COL, AVG_COL };
	Kind kind = COUNT_STAR;
	idx_t union_col_idx = 0;
	LogicalType orig_return_type;
};

struct ScopedBindingReplacer : public ColumnBindingReplacer {
	const LogicalOperator *stop_at = nullptr;
	void VisitOperator(LogicalOperator &op) override {
		if (&op == stop_at) {
			return;
		}
		ColumnBindingReplacer::VisitOperator(op);
	}
};

bool TryPushUnionAllPartialAggregates(ClientContext &context, Optimizer &optimizer, unique_ptr<LogicalOperator> &op,
                                      LogicalOperator &root_op) {
	if (op->type != LogicalOperatorType::LOGICAL_AGGREGATE_AND_GROUP_BY || op->children.size() != 1) {
		return false;
	}
	auto &agg = op->Cast<LogicalAggregate>();
	if (agg.grouping_sets.size() > 1 || !agg.grouping_functions.empty()) {
		return false;
	}

	// Unwrap optional LOGICAL_PROJECTION between Aggregate and UNION ALL
	LogicalOperator *union_cand = op->children[0].get();
	LogicalProjection *mid_proj = nullptr;
	if (union_cand->type == LogicalOperatorType::LOGICAL_PROJECTION && union_cand->children.size() == 1) {
		mid_proj = &union_cand->Cast<LogicalProjection>();
		union_cand = mid_proj->children[0].get();
	}
	if (union_cand->type != LogicalOperatorType::LOGICAL_UNION) {
		return false;
	}
	auto &setop = union_cand->Cast<LogicalSetOperation>();
	if (!setop.setop_all || setop.children.size() < 2) {
		return false;
	}

	// Every branch must be a MeshFragmentScan so we can push partial aggregates uniformly
	for (const auto &ch : setop.children) {
		if (!IsMeshFragmentGet(*ch)) {
			return false;
		}
	}

	const auto union_bindings = setop.GetColumnBindings();
	auto resolve_to_union_col = [&](const Expression &expr, idx_t &col_idx_out) -> bool {
		if (expr.GetExpressionClass() != ExpressionClass::BOUND_COLUMN_REF) {
			return false;
		}
		auto binding = expr.Cast<BoundColumnRefExpression>().Binding();
		if (mid_proj) {
			const auto proj_bindings = mid_proj->GetColumnBindings();
			for (size_t i = 0; i < proj_bindings.size(); ++i) {
				if (proj_bindings[i] == binding) {
					if (mid_proj->expressions[i]->GetExpressionClass() != ExpressionClass::BOUND_COLUMN_REF) {
						return false;
					}
					binding = mid_proj->expressions[i]->Cast<BoundColumnRefExpression>().Binding();
					break;
				}
			}
		}
		for (size_t i = 0; i < union_bindings.size(); ++i) {
			if (union_bindings[i] == binding) {
				col_idx_out = i;
				return true;
			}
		}
		return false;
	};

	vector<idx_t> group_union_cols;
	for (const auto &g : agg.groups) {
		idx_t ucol = 0;
		if (!resolve_to_union_col(*g, ucol)) {
			return false;
		}
		group_union_cols.push_back(ucol);
	}

	vector<PartialAggSpec> agg_specs;
	for (const auto &a : agg.expressions) {
		if (a->GetExpressionClass() != ExpressionClass::BOUND_AGGREGATE) {
			return false;
		}
		const auto &ba = a->Cast<BoundAggregateExpression>();
		if (ba.IsDistinct() || ba.GetFilter()) {
			return false;
		}
		const string fname = StringUtil::Lower(ba.Function().GetName().GetIdentifierName());
		const auto &ba_children = ba.GetChildren();
		PartialAggSpec spec;
		spec.orig_return_type = ba.GetReturnType();
		if (fname == "count_star" && ba_children.empty()) {
			spec.kind = PartialAggSpec::COUNT_STAR;
		} else if (ba_children.size() == 1 && resolve_to_union_col(*ba_children[0], spec.union_col_idx)) {
			if (fname == "count") {
				spec.kind = PartialAggSpec::COUNT_COL;
			} else if (fname == "sum") {
				spec.kind = PartialAggSpec::SUM_COL;
			} else if (fname == "min") {
				spec.kind = PartialAggSpec::MIN_COL;
			} else if (fname == "max") {
				spec.kind = PartialAggSpec::MAX_COL;
			} else if (fname == "avg") {
				spec.kind = PartialAggSpec::AVG_COL;
			} else {
				return false;
			}
		} else {
			return false;
		}
		agg_specs.push_back(spec);
	}

	// Build partial schema types from first branch's bind data (LogicalOperator::types may be empty pre-ResolveOperatorTypes)
	const auto &first_branch_bind = setop.children[0]->Cast<LogicalGet>().bind_data->Cast<MeshFragmentScanBindData>();
	vector<LogicalType> partial_types;
	vector<string> partial_names;
	for (size_t i = 0; i < group_union_cols.size(); ++i) {
		partial_names.push_back("__ug" + std::to_string(i));
		partial_types.push_back(first_branch_bind.column_types[group_union_cols[i]]);
	}
	for (size_t i = 0; i < agg_specs.size(); ++i) {
		const auto &sp = agg_specs[i];
		if (sp.kind == PartialAggSpec::COUNT_STAR || sp.kind == PartialAggSpec::COUNT_COL) {
			partial_names.push_back("__ua" + std::to_string(i));
			partial_types.push_back(LogicalType::BIGINT);
		} else if (sp.kind == PartialAggSpec::AVG_COL) {
			partial_names.push_back("__ua" + std::to_string(i) + "_sum");
			partial_types.push_back(sp.orig_return_type);
			partial_names.push_back("__ua" + std::to_string(i) + "_cnt");
			partial_types.push_back(LogicalType::BIGINT);
		} else {
			partial_names.push_back("__ua" + std::to_string(i));
			partial_types.push_back(sp.orig_return_type);
		}
	}

	// Rewrite every MeshFragmentScan branch of the UNION ALL
	for (auto &ch : setop.children) {
		auto &bget = ch->Cast<LogicalGet>();
		auto &bbind = bget.bind_data->Cast<MeshFragmentScanBindData>();

		vector<string> sel_parts;
		vector<string> grp_parts;
		for (size_t i = 0; i < group_union_cols.size(); ++i) {
			const string src_col = QuoteMeshSqlIdentifier(bbind.column_names[group_union_cols[i]]);
			grp_parts.push_back(src_col);
			sel_parts.push_back(src_col + " AS " + QuoteMeshSqlIdentifier(partial_names[i]));
		}
		size_t pname_idx = group_union_cols.size();
		for (size_t i = 0; i < agg_specs.size(); ++i) {
			const auto &sp = agg_specs[i];
			const string src_col = (sp.kind == PartialAggSpec::COUNT_STAR)
			                           ? "*"
			                           : QuoteMeshSqlIdentifier(bbind.column_names[sp.union_col_idx]);
			switch (sp.kind) {
			case PartialAggSpec::COUNT_STAR:
				sel_parts.push_back("COUNT(*) AS " + QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::COUNT_COL:
				sel_parts.push_back("COUNT(" + src_col + ") AS " + QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::SUM_COL:
				sel_parts.push_back("SUM(" + src_col + ") AS " + QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::MIN_COL:
				sel_parts.push_back("MIN(" + src_col + ") AS " + QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::MAX_COL:
				sel_parts.push_back("MAX(" + src_col + ") AS " + QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::AVG_COL:
				sel_parts.push_back("SUM(" + src_col + ") AS " + QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				sel_parts.push_back("COUNT(" + src_col + ") AS " + QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			}
		}

		auto new_bind = make_uniq<MeshFragmentScanBindData>(bbind);
		new_bind->strategy = quack_mesh::FragmentExecStrategy::PARTIAL_AGG_PUSHDOWN;
		new_bind->column_names = partial_names;
		new_bind->column_types = partial_types;
		string sql = "SELECT ";
		for (size_t i = 0; i < sel_parts.size(); ++i) {
			if (i > 0) {
				sql += ", ";
			}
			sql += sel_parts[i];
		}
		sql += " FROM (" + bbind.sql + ") AS __pagg";
		if (!grp_parts.empty()) {
			sql += " GROUP BY ";
			for (size_t i = 0; i < grp_parts.size(); ++i) {
				if (i > 0) {
					sql += ", ";
				}
				sql += grp_parts[i];
			}
		}
		new_bind->sql = std::move(sql);
		new_bind->est_rows = grp_parts.empty() ? 1 : std::min<uint64_t>(bbind.est_rows, 1000);
		new_bind->est_bytes = new_bind->est_rows * 32;

		const auto old_b = bget.GetColumnBindings();
		ch = MakeFragmentGet(optimizer, std::move(new_bind), old_b, root_op);
	}

	// Update LogicalSetOperation output schema
	setop.column_count = partial_types.size();
	setop.types = partial_types;
	setop.ResolveOperatorTypes();
	const auto new_union_bindings = setop.GetColumnBindings();

	// Drop intermediate projection if present, and rebind top LogicalAggregate
	if (mid_proj) {
		op->children[0] = std::move(mid_proj->children[0]);
	}

	FunctionBinder fn_binder(context);
	agg.groups.clear();
	for (size_t i = 0; i < group_union_cols.size(); ++i) {
		agg.groups.push_back(make_uniq<BoundColumnRefExpression>(partial_types[i], new_union_bindings[i]));
	}

	vector<unique_ptr<Expression>> new_agg_exprs;
	vector<unique_ptr<Expression>> post_proj_exprs;
	bool need_post_proj = false;

	for (size_t i = 0; i < group_union_cols.size(); ++i) {
		post_proj_exprs.push_back(make_uniq<BoundColumnRefExpression>(
		    partial_types[i], ColumnBinding(agg.group_index, ProjectionIndex(i))));
	}

	auto bind_agg_fn = [&](const string &name, unique_ptr<Expression> arg) -> unique_ptr<BoundAggregateExpression> {
		auto &entry = Catalog::GetEntry<AggregateFunctionCatalogEntry>(
		    context, QualifiedName(SYSTEM_CATALOG, DEFAULT_SCHEMA, Identifier(name)), QueryErrorContext());
		vector<unique_ptr<Expression>> args;
		args.push_back(std::move(arg));
		const LogicalType arg_type = args[0]->GetReturnType();
		auto afn = entry.functions.GetFunctionByArguments(context, {arg_type});
		auto bound = fn_binder.BindAggregateFunction(afn, std::move(args), nullptr, AggregateType::NON_DISTINCT);
		return bound;
	};

	size_t p_idx = group_union_cols.size();
	for (size_t i = 0; i < agg_specs.size(); ++i) {
		const auto &sp = agg_specs[i];
		const auto agg_out_binding = ColumnBinding(agg.aggregate_index, ProjectionIndex(new_agg_exprs.size()));
		if (sp.kind == PartialAggSpec::COUNT_STAR || sp.kind == PartialAggSpec::COUNT_COL) {
			auto col_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], new_union_bindings[p_idx]);
			p_idx++;
			auto sum_agg = bind_agg_fn("sum", std::move(col_ref));
			auto sum_type = sum_agg->GetReturnType();
			new_agg_exprs.push_back(std::move(sum_agg));
			auto ref = make_uniq<BoundColumnRefExpression>(sum_type, agg_out_binding);
			post_proj_exprs.push_back(BoundCastExpression::AddCastToType(context, std::move(ref), sp.orig_return_type));
			need_post_proj = true;
		} else if (sp.kind == PartialAggSpec::SUM_COL) {
			auto col_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], new_union_bindings[p_idx]);
			p_idx++;
			auto sum_agg = bind_agg_fn("sum", std::move(col_ref));
			auto sum_type = sum_agg->GetReturnType();
			new_agg_exprs.push_back(std::move(sum_agg));
			auto ref = make_uniq<BoundColumnRefExpression>(sum_type, agg_out_binding);
			if (sum_type != sp.orig_return_type) {
				post_proj_exprs.push_back(
				    BoundCastExpression::AddCastToType(context, std::move(ref), sp.orig_return_type));
				need_post_proj = true;
			} else {
				post_proj_exprs.push_back(std::move(ref));
			}
		} else if (sp.kind == PartialAggSpec::MIN_COL) {
			auto col_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], new_union_bindings[p_idx]);
			p_idx++;
			auto min_agg = bind_agg_fn("min", std::move(col_ref));
			new_agg_exprs.push_back(std::move(min_agg));
			post_proj_exprs.push_back(make_uniq<BoundColumnRefExpression>(sp.orig_return_type, agg_out_binding));
		} else if (sp.kind == PartialAggSpec::MAX_COL) {
			auto col_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], new_union_bindings[p_idx]);
			p_idx++;
			auto max_agg = bind_agg_fn("max", std::move(col_ref));
			new_agg_exprs.push_back(std::move(max_agg));
			post_proj_exprs.push_back(make_uniq<BoundColumnRefExpression>(sp.orig_return_type, agg_out_binding));
		} else if (sp.kind == PartialAggSpec::AVG_COL) {
			auto sum_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], new_union_bindings[p_idx]);
			p_idx++;
			auto cnt_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], new_union_bindings[p_idx]);
			p_idx++;

			const auto sum_b = ColumnBinding(agg.aggregate_index, ProjectionIndex(new_agg_exprs.size()));
			auto sum_agg = bind_agg_fn("sum", std::move(sum_ref));
			auto sum_t = sum_agg->GetReturnType();
			new_agg_exprs.push_back(std::move(sum_agg));

			const auto cnt_b = ColumnBinding(agg.aggregate_index, ProjectionIndex(new_agg_exprs.size()));
			auto cnt_agg = bind_agg_fn("sum", std::move(cnt_ref));
			auto cnt_t = cnt_agg->GetReturnType();
			new_agg_exprs.push_back(std::move(cnt_agg));

			auto s_cast = BoundCastExpression::AddCastToType(
			    context, make_uniq<BoundColumnRefExpression>(sum_t, sum_b), LogicalType::DOUBLE);
			auto c_cast = BoundCastExpression::AddCastToType(
			    context, make_uniq<BoundColumnRefExpression>(cnt_t, cnt_b), LogicalType::DOUBLE);

			auto &div_entry = Catalog::GetEntry<ScalarFunctionCatalogEntry>(
			    context, QualifiedName(SYSTEM_CATALOG, DEFAULT_SCHEMA, "/"), QueryErrorContext());
			vector<unique_ptr<Expression>> div_args;
			div_args.push_back(std::move(s_cast));
			div_args.push_back(std::move(c_cast));
			ErrorData err;
			auto div_expr = fn_binder.BindScalarFunction(div_entry, std::move(div_args), err);
			post_proj_exprs.push_back(
			    BoundCastExpression::AddCastToType(context, std::move(div_expr), sp.orig_return_type));
			need_post_proj = true;
		}
	}

	const auto old_agg_bindings = agg.GetColumnBindings();
	agg.expressions = std::move(new_agg_exprs);
	agg.ResolveOperatorTypes();

	if (need_post_proj) {
		auto proj_idx = optimizer.binder.GenerateTableIndex();
		auto post_proj = make_uniq<LogicalProjection>(proj_idx, std::move(post_proj_exprs));
		post_proj->children.push_back(std::move(op));
		post_proj->ResolveOperatorTypes();
		const auto new_proj_bindings = post_proj->GetColumnBindings();
		op = std::move(post_proj);
		ScopedBindingReplacer replacer;
		replacer.stop_at = op.get();
		for (size_t i = 0; i < old_agg_bindings.size() && i < new_proj_bindings.size(); ++i) {
			replacer.replacement_bindings.emplace_back(old_agg_bindings[i], new_proj_bindings[i]);
		}
		replacer.VisitOperator(root_op);
	}
	return true;
}

void PushUnionAllRecursive(ClientContext &context, Optimizer &optimizer, unique_ptr<LogicalOperator> &op,
                           LogicalOperator &root_op) {
	for (auto &child : op->children) {
		PushUnionAllRecursive(context, optimizer, child, root_op);
	}
	TryPushUnionAllPartialAggregates(context, optimizer, op, root_op);
}

// ---------------------------------------------------------------------------
// Step 3: Cross-Node Join Costing & Semi-Join Reduction (UC2, UC4, QM-12/13)
// ---------------------------------------------------------------------------

LogicalGet *FindSingleMeshFragmentUnder(LogicalOperator &op, ColumnBinding binding, string &col_sql_out) {
	if (IsMeshFragmentGet(op)) {
		auto &get = op.Cast<LogicalGet>();
		const auto &bind = get.bind_data->Cast<MeshFragmentScanBindData>();
		const auto bindings = get.GetColumnBindings();
		for (size_t i = 0; i < bindings.size() && i < bind.column_names.size(); ++i) {
			if (bindings[i] == binding) {
				col_sql_out = QuoteMeshSqlIdentifier(bind.column_names[i]);
				return &get;
			}
		}
		return nullptr;
	}
	if ((op.type == LogicalOperatorType::LOGICAL_PROJECTION || op.type == LogicalOperatorType::LOGICAL_FILTER) &&
	    op.children.size() == 1) {
		if (op.type == LogicalOperatorType::LOGICAL_PROJECTION) {
			auto &proj = op.Cast<LogicalProjection>();
			const auto pbindings = proj.GetColumnBindings();
			for (size_t i = 0; i < pbindings.size(); ++i) {
				if (pbindings[i] == binding &&
				    proj.expressions[i]->GetExpressionClass() == ExpressionClass::BOUND_COLUMN_REF) {
					return FindSingleMeshFragmentUnder(
					    *op.children[0], proj.expressions[i]->Cast<BoundColumnRefExpression>().Binding(),
					    col_sql_out);
				}
			}
			return nullptr;
		}
		return FindSingleMeshFragmentUnder(*op.children[0], binding, col_sql_out);
	}
	return nullptr;
}

void PlanCrossNodeJoinsRecursive(ClientContext &context, unique_ptr<LogicalOperator> &op) {
	for (auto &child : op->children) {
		PlanCrossNodeJoinsRecursive(context, child);
	}
	if (op->type != LogicalOperatorType::LOGICAL_COMPARISON_JOIN || op->children.size() != 2) {
		return;
	}
	auto &join = op->Cast<LogicalComparisonJoin>();
	if (join.join_type != JoinType::INNER && join.join_type != JoinType::SEMI) {
		return;
	}

	auto unwrap_col_ref = [](const Expression &e) -> const BoundColumnRefExpression * {
		const Expression *cur = &e;
		while (BoundCastExpression::IsCast(*cur)) {
			cur = &BoundCastExpression::Child(cur->Cast<BoundFunctionExpression>());
		}
		if (cur->GetExpressionClass() == ExpressionClass::BOUND_COLUMN_REF) {
			return &cur->Cast<BoundColumnRefExpression>();
		}
		return nullptr;
	};

	// Find an equality join condition
	const JoinCondition *eq_cond = nullptr;
	const BoundColumnRefExpression *left_ref = nullptr;
	const BoundColumnRefExpression *right_ref = nullptr;
	for (const auto &cond : join.conditions) {
		if (cond.IsComparison() && cond.GetComparisonType() == ExpressionType::COMPARE_EQUAL) {
			const auto *lr = unwrap_col_ref(cond.GetLHS());
			const auto *rr = unwrap_col_ref(cond.GetRHS());
			if (lr && rr) {
				eq_cond = &cond;
				left_ref = lr;
				right_ref = rr;
				break;
			}
		}
	}
	if (!eq_cond) {
		return;
	}

	const auto left_binding = left_ref->Binding();
	const auto right_binding = right_ref->Binding();

	string left_probe_col, right_probe_col;
	LogicalGet *left_frag = FindSingleMeshFragmentUnder(*join.children[0], left_binding, left_probe_col);
	LogicalGet *right_frag = FindSingleMeshFragmentUnder(*join.children[1], right_binding, right_probe_col);
	if (!left_frag && !right_frag) {
		return;
	}

	quack_mesh::JoinInput left_in, right_in;
	EstimateSubtreeStats(context, *join.children[0], left_in.stats, left_in.node_id);
	EstimateSubtreeStats(context, *join.children[1], right_in.stats, right_in.node_id);
	if (left_frag && right_frag && left_in.node_id == right_in.node_id) {
		return;
	}

	auto &state = GetMeshState(context);
	quack_mesh::JoinCostConfig cfg;
	cfg.mesh_in_list_max = GetMeshConfigUInt64(context, "mesh_in_list_max", quack_mesh::kDefaultMeshInListMax);
	cfg.mesh_inline_limit = GetMeshConfigUInt64(context, "mesh_inline_limit", quack_mesh::kDefaultMeshInlineLimitBytes);

	quack_mesh::RoutingTable routes_copy;
	string self_id;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		routes_copy = state.routing_table;
		self_id = state.node_id.empty() ? "coordinator" : state.node_id;
	}

	auto route_cost = [&](const string &from, const string &to, bool from_is_remote) -> double {
		if (!from_is_remote && from == to) {
			return 0.0;
		}
		double c = 1.0;
		if (quack_mesh::ComputeRouteCostMultiplier(routes_copy, from, to, c)) {
			return std::max(c, from_is_remote ? 1.0 : 0.0);
		}
		return 1.0;
	};
	const double c_l2c = route_cost(left_in.node_id, self_id, left_frag != nullptr);
	const double c_c2l = route_cost(self_id, left_in.node_id, left_frag != nullptr);
	const double c_r2c = route_cost(right_in.node_id, self_id, right_frag != nullptr);
	const double c_c2r = route_cost(self_id, right_in.node_id, right_frag != nullptr);
	const auto decision =
	    quack_mesh::ChooseJoinStrategyWithCosts(left_in, right_in, c_l2c, c_c2l, c_r2c, c_c2r, cfg);
	if (!decision.ok || decision.strategy == quack_mesh::JoinStrategy::PULL_BOTH) {
		return;
	}

	// Ensure build side is children[1] and probe side is children[0] (a MeshFragmentScan)
	bool build_is_left = (decision.build_side == quack_mesh::JoinSideRole::LEFT);
	if (build_is_left && !right_frag) {
		build_is_left = false;
	} else if (!build_is_left && !left_frag) {
		build_is_left = true;
	}

	if (build_is_left) {
		if (join.join_type != JoinType::INNER) {
			return;
		}
		std::swap(join.children[0], join.children[1]);
		std::swap(join.left_projection_map, join.right_projection_map);
		for (auto &cond : join.conditions) {
			if (cond.IsComparison()) {
				cond = JoinCondition(cond.GetRHS().Copy(), cond.GetLHS().Copy(),
				                     FlipComparisonExpression(cond.GetComparisonType()));
			}
		}
		std::swap(left_frag, right_frag);
		std::swap(left_probe_col, right_probe_col);
	}

	if (!left_frag) {
		return;
	}
	auto &probe_bind = left_frag->bind_data->Cast<MeshFragmentScanBindData>();
	if (probe_bind.semi_join_state) {
		return;
	}

	const auto &build_key_expr = join.conditions[0].GetRHS();
	auto sj_state = std::make_shared<MeshSemiJoinState>();
	sj_state->planned_strategy = decision.strategy;
	sj_state->mesh_in_list_max = cfg.mesh_in_list_max;
	sj_state->mesh_inline_limit = cfg.mesh_inline_limit;
	sj_state->key_type = build_key_expr.GetReturnType();
	sj_state->is_integral = build_key_expr.GetReturnType().IsIntegral();

	probe_bind.semi_join_state = sj_state;
	probe_bind.semi_join_probe_col_sql = left_probe_col;
	probe_bind.strategy = (decision.strategy == quack_mesh::JoinStrategy::BLOOM_SEMI_JOIN)
	                          ? quack_mesh::FragmentExecStrategy::BLOOM_SEMI_JOIN
	                      : (decision.strategy == quack_mesh::JoinStrategy::SHIP_SMALL_TO_LARGE)
	                          ? quack_mesh::FragmentExecStrategy::SHIP_SMALL_TO_LARGE
	                          : quack_mesh::FragmentExecStrategy::RUNTIME_IN_FILTER;

	// Attach mesh_semi_join_collect(build_key) filter on children[1] (build pipeline)
	ScalarFunction collect_fn("mesh_semi_join_collect", {build_key_expr.GetReturnType()}, LogicalType::BOOLEAN,
	                          MeshSemiJoinCollectFun);
	collect_fn.SetVolatile();
	collect_fn.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);

	vector<unique_ptr<Expression>> fn_args;
	fn_args.push_back(build_key_expr.Copy());
	auto collect_expr = make_uniq<BoundFunctionExpression>(BoundScalarFunction(collect_fn), std::move(fn_args),
	                                                       make_uniq<SemiJoinCollectBindData>(sj_state));

	auto collect_filter = make_uniq<LogicalFilter>(std::move(collect_expr));
	collect_filter->children.push_back(std::move(join.children[1]));
	collect_filter->ResolveOperatorTypes();
	join.children[1] = std::move(collect_filter);
}

void MeshOptimizerFun(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan) {
	if (!plan) {
		return;
	}
	CollapseSingleOwnerRecursive(input.context, input.optimizer, plan, *plan);
	PushUnionAllRecursive(input.context, input.optimizer, plan, *plan);
	PlanCrossNodeJoinsRecursive(input.context, plan);
}

} // namespace

void RegisterMeshOptimizer(ExtensionLoader &loader) {
	auto &db = loader.GetDatabaseInstance();
	OptimizerExtension ext;
	ext.optimize_function = MeshOptimizerFun;
	OptimizerExtension::Register(DBConfig::GetConfig(db), std::move(ext));
}

} // namespace duckdb
