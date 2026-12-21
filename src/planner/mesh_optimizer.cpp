#include "quack_mesh/mesh_optimizer.hpp"
#include "quack_mesh/cost_model.hpp"
#include "quack_mesh/expr_serializer.hpp"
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
#include "duckdb/planner/expression/bound_case_expression.hpp"
#include "duckdb/planner/expression/bound_cast_expression.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression/bound_comparison_expression.hpp"
#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "duckdb/planner/expression/bound_operator_expression.hpp"
#include "duckdb/planner/expression/bound_reference_expression.hpp"
#include "duckdb/planner/expression_iterator.hpp"
#include "duckdb/planner/filter/expression_filter.hpp"
#include "duckdb/planner/operator/logical_aggregate.hpp"
#include "duckdb/planner/operator/logical_comparison_join.hpp"
#include "duckdb/planner/operator/logical_cteref.hpp"
#include "duckdb/planner/operator/logical_empty_result.hpp"
#include "duckdb/planner/operator/logical_filter.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/operator/logical_limit.hpp"
#include "duckdb/planner/operator/logical_materialized_cte.hpp"
#include "duckdb/planner/operator/logical_order.hpp"
#include "duckdb/planner/operator/logical_projection.hpp"
#include "duckdb/planner/operator/logical_set_operation.hpp"
#include "duckdb/planner/operator/logical_top_n.hpp"
#include "duckdb/storage/data_table.hpp"
#include "duckdb/storage/statistics/base_statistics.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <unordered_map>

namespace duckdb {

namespace {

using Json = nlohmann::json;

inline constexpr idx_t kMaxTopNPushdownLimit = 100000;
inline constexpr idx_t kMaxTopNPushdownOffset = 100000;

bool IsSignedInt64CompatibleType(const LogicalType &type) {
	switch (type.id()) {
	case LogicalTypeId::TINYINT:
	case LogicalTypeId::SMALLINT:
	case LogicalTypeId::INTEGER:
	case LogicalTypeId::BIGINT:
	case LogicalTypeId::UTINYINT:
	case LogicalTypeId::USMALLINT:
	case LogicalTypeId::UINTEGER:
		return true;
	default:
		return false;
	}
}

bool IsBareIntegerLiteral(const string &sql) {
	if (sql.empty()) {
		return false;
	}
	for (char c : sql) {
		if (!std::isdigit(static_cast<unsigned char>(c))) {
			return false;
		}
	}
	return true;
}

string SafeGroupBySql(const string &expr_sql) {
	if (IsBareIntegerLiteral(expr_sql)) {
		return expr_sql.size() <= 18 ? ("CAST(" + expr_sql + " AS BIGINT)")
		                             : ("CAST(" + expr_sql + " AS HUGEINT)");
	}
	return expr_sql;
}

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

BindingMap BuildBindingMapForFragment(LogicalGet &get, const MeshFragmentScanBindData &bind) {
	BindingMap bm;
	const auto bindings = get.GetColumnBindings();
	for (size_t i = 0; i < bindings.size() && i < bind.column_names.size(); ++i) {
		bm[bindings[i]] = {QuoteMeshSqlIdentifier(bind.column_names[i]), bind.column_types[i]};
	}
	return bm;
}

void ApplyProjectionChain(BindingMap &bm, const vector<LogicalProjection *> &projs_top_down) {
	for (auto it = projs_top_down.rbegin(); it != projs_top_down.rend(); ++it) {
		LogicalProjection *proj = *it;
		const BindingMap prev_bm = bm;
		const auto proj_bindings = proj->GetColumnBindings();
		for (size_t i = 0; i < proj_bindings.size() && i < proj->expressions.size(); ++i) {
			if (!proj->expressions[i] || IsVolatileExpression(*proj->expressions[i])) {
				continue;
			}
			string expr_sql;
			if (TryDeparseBoundExpr(*proj->expressions[i], prev_bm, expr_sql)) {
				bm[proj_bindings[i]] = {expr_sql, proj->expressions[i]->GetReturnType()};
			}
		}
	}
}

BindingMap BuildUnionBranchBindingMap(const vector<ColumnBinding> &union_bindings,
                                      const vector<LogicalProjection *> &projs_top_down,
                                      const MeshFragmentScanBindData &bbind) {
	BindingMap bm;
	for (size_t i = 0; i < union_bindings.size() && i < bbind.column_names.size(); ++i) {
		bm[union_bindings[i]] = {QuoteMeshSqlIdentifier(bbind.column_names[i]), bbind.column_types[i]};
	}
	ApplyProjectionChain(bm, projs_top_down);
	return bm;
}

unique_ptr<Expression> SubstituteProjectionExpr(const Expression &expr,
                                                const vector<LogicalProjection *> &projs_top_down) {
	auto cur_expr = expr.Copy();
	for (LogicalProjection *mid_proj : projs_top_down) {
		const auto proj_bindings = mid_proj->GetColumnBindings();
		auto replace = [&](auto &self, unique_ptr<Expression> &cur) -> void {
			if (!cur) {
				return;
			}
			if (cur->GetExpressionClass() == ExpressionClass::BOUND_COLUMN_REF) {
				const auto b = cur->Cast<BoundColumnRefExpression>().Binding();
				for (size_t i = 0; i < proj_bindings.size() && i < mid_proj->expressions.size(); ++i) {
					if (proj_bindings[i] == b) {
						cur = mid_proj->expressions[i]->Copy();
						return;
					}
				}
				return;
			}
			ExpressionIterator::EnumerateChildren(*cur, [&](unique_ptr<Expression> &child) { self(self, child); });
		};
		replace(replace, cur_expr);
	}
	return cur_expr;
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

struct ScopedBindingReplacer : public ColumnBindingReplacer {
	const LogicalOperator *stop_at = nullptr;
	void VisitOperator(LogicalOperator &op) override {
		if (&op == stop_at) {
			return;
		}
		ColumnBindingReplacer::VisitOperator(op);
	}
};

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
	if (op.type == LogicalOperatorType::LOGICAL_UNION && !op.children.empty()) {
		quack_mesh::TableStats agg_stats;
		agg_stats.stats_known = false;
		string first_node;
		for (auto &ch : op.children) {
			quack_mesh::TableStats cs;
			string cn;
			EstimateSubtreeStats(context, *ch, cs, cn, join_col_name);
			if (first_node.empty()) {
				first_node = cn;
			}
			agg_stats.row_count += cs.row_count;
			agg_stats.bytes += cs.bytes;
			agg_stats.ndv = std::max(agg_stats.ndv, cs.ndv);
			agg_stats.stats_known = agg_stats.stats_known || cs.stats_known;
		}
		out = agg_stats;
		node_id_out = first_node;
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

bool QueryRemoteTableStats(ClientContext &context, const string &remote_node_id, const string &schema_name,
                           const string &table_name, quack_mesh::TableStats &out, const string &column_name = "") {
	auto &db_mgr = DatabaseManager::Get(*context.db);
	for (const auto &attached : db_mgr.GetDatabases()) {
		if (attached && attached->GetCatalog().GetCatalogType() == "mesh") {
			auto &mcat = attached->GetCatalog().Cast<MeshCatalog>();
			if (mcat.remote_node_id == remote_node_id) {
				if (mcat.GetTableStats(context, schema_name, table_name, out, column_name)) {
					return true;
				}
			}
		}
	}
	return false;
}

// ---------------------------------------------------------------------------
// Step 0: Prune LOGICAL_EMPTY_RESULT Branches from LOGICAL_UNION (OPT-7)
// ---------------------------------------------------------------------------

void PruneEmptyUnionBranches(unique_ptr<LogicalOperator> &op, LogicalOperator &root_op) {
	if (!op) {
		return;
	}
	for (auto &child : op->children) {
		PruneEmptyUnionBranches(child, root_op);
	}

	// Propagate LOGICAL_EMPTY_RESULT through LOGICAL_FILTER and LOGICAL_PROJECTION
	if ((op->type == LogicalOperatorType::LOGICAL_FILTER || op->type == LogicalOperatorType::LOGICAL_PROJECTION) &&
	    op->children.size() == 1 && op->children[0]->type == LogicalOperatorType::LOGICAL_EMPTY_RESULT) {
		op->ResolveOperatorTypes();
		auto empty = make_uniq<LogicalEmptyResult>(op->types, op->GetColumnBindings());
		empty->ResolveOperatorTypes();
		op = std::move(empty);
		return;
	}

	// Strip LOGICAL_EMPTY_RESULT children from LOGICAL_UNION (setop_all == true)
	if (op->type == LogicalOperatorType::LOGICAL_UNION) {
		auto &setop = op->Cast<LogicalSetOperation>();
		if (!setop.setop_all) {
			return;
		}
		if (setop.types.empty() && !setop.children.empty()) {
			setop.ResolveOperatorTypes();
		}
		const auto setop_types = setop.types;
		const auto old_bindings = setop.GetColumnBindings();

		vector<unique_ptr<LogicalOperator>> surviving;
		surviving.reserve(setop.children.size());
		for (auto &ch : setop.children) {
			if (ch && ch->type != LogicalOperatorType::LOGICAL_EMPTY_RESULT) {
				surviving.push_back(std::move(ch));
			}
		}

		if (surviving.empty()) {
			auto empty = make_uniq<LogicalEmptyResult>(setop_types, old_bindings);
			empty->ResolveOperatorTypes();
			op = std::move(empty);
			return;
		}
		if (surviving.size() == 1) {
			auto survivor = std::move(surviving[0]);
			survivor->ResolveOperatorTypes();
			const auto new_bindings = survivor->GetColumnBindings();
			if (old_bindings.size() == new_bindings.size()) {
				const bool is_root = (op.get() == &root_op);
				op = std::move(survivor);
				if (!is_root) {
					ScopedBindingReplacer replacer;
					replacer.stop_at = op.get();
					for (size_t i = 0; i < old_bindings.size(); ++i) {
						replacer.replacement_bindings.emplace_back(old_bindings[i], new_bindings[i]);
					}
					replacer.VisitOperator(root_op);
				}
			} else {
				setop.children.clear();
				setop.children.push_back(std::move(survivor));
				setop.ResolveOperatorTypes();
			}
			return;
		}
		const bool pruned_any = (surviving.size() < setop.children.size());
		setop.children = std::move(surviving);
		if (pruned_any) {
			setop.ResolveOperatorTypes();
		}
	}
}

// ---------------------------------------------------------------------------
// Step 1: Collapse Single-Owner Subtrees into MeshFragmentScan (incl. OPT-4 Top-N)
// ---------------------------------------------------------------------------

unique_ptr<LogicalGet> MakeFragmentGetNoRemap(Optimizer &optimizer, unique_ptr<MeshFragmentScanBindData> bind) {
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
	return new_get;
}

unique_ptr<LogicalGet> MakeFragmentGet(Optimizer &optimizer, unique_ptr<MeshFragmentScanBindData> bind,
                                       const vector<ColumnBinding> &old_bindings, LogicalOperator &root_op) {
	auto new_get = MakeFragmentGetNoRemap(optimizer, std::move(bind));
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
				if (bound_filter && !IsVolatileExpression(*bound_filter) &&
				    TryDeparseBoundExpr(*bound_filter, bm, clause)) {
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

	// 2. LOGICAL_FILTER above MeshFragmentScan (including projection_map collapse!)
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
			if (expr && !IsVolatileExpression(*expr) && TryDeparseBoundExpr(*expr, bm, clause)) {
				clauses.push_back(std::move(clause));
			} else {
				remaining.push_back(std::move(expr));
			}
		}
		if (clauses.empty() && !remaining.empty()) {
			filter.expressions = std::move(remaining);
			return;
		}
		string where_sql;
		for (size_t i = 0; i < clauses.size(); ++i) {
			if (i > 0) {
				where_sql += " AND ";
			}
			where_sql += clauses[i];
		}

		if (remaining.empty() && filter.HasProjectionMap()) {
			// Collapse projection_map directly into MeshFragmentScan so upper PROJECTION/AGG/TOP_N can collapse!
			vector<string> out_names;
			vector<LogicalType> out_types;
			std::unordered_set<string> used_names;
			string select_list;
			bool map_ok = true;
			for (size_t i = 0; i < filter.projection_map.size(); ++i) {
				const idx_t col_idx = filter.projection_map[i];
				if (col_idx >= child_bind.column_names.size() || col_idx >= child_bind.column_types.size()) {
					map_ok = false;
					break;
				}
				if (i > 0) {
					select_list += ", ";
				}
				const string &src_name = child_bind.column_names[col_idx];
				string out_col = src_name;
				if (!used_names.insert(out_col).second) {
					out_col = "__fp" + std::to_string(i);
					used_names.insert(out_col);
				}
				select_list += QuoteMeshSqlIdentifier(src_name) + " AS " + QuoteMeshSqlIdentifier(out_col);
				out_names.push_back(std::move(out_col));
				out_types.push_back(child_bind.column_types[col_idx]);
			}
			if (map_ok && !out_names.empty()) {
				auto new_bind = make_uniq<MeshFragmentScanBindData>(child_bind);
				new_bind->column_names = std::move(out_names);
				new_bind->column_types = std::move(out_types);
				new_bind->sql = "SELECT " + select_list + " FROM (" + child_bind.sql + ") AS __f" +
				                (where_sql.empty() ? "" : (" WHERE " + where_sql));
				if (!clauses.empty() && new_bind->est_rows > 10) {
					new_bind->est_rows = std::max<uint64_t>(new_bind->est_rows / 5, 1);
					new_bind->est_bytes = std::max<uint64_t>(new_bind->est_bytes / 5, 32);
				}
				const auto old_bindings = filter.GetColumnBindings();
				op = MakeFragmentGet(optimizer, std::move(new_bind), old_bindings, root_op);
				return;
			}
		}

		if (!clauses.empty()) {
			child_bind.sql = "SELECT * FROM (" + child_bind.sql + ") AS __f WHERE " + where_sql;
			if (child_bind.est_rows > 10) {
				child_bind.est_rows = std::max<uint64_t>(child_bind.est_rows / 5, 1);
				child_bind.est_bytes = std::max<uint64_t>(child_bind.est_bytes / 5, 32);
			}
			if (remaining.empty() && !filter.HasProjectionMap()) {
				op = std::move(op->children[0]);
			} else {
				filter.expressions = std::move(remaining);
			}
		} else {
			filter.expressions = std::move(remaining);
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
			if (!proj.expressions[i] || IsVolatileExpression(*proj.expressions[i]) ||
			    !TryDeparseBoundExpr(*proj.expressions[i], bm, expr_sql)) {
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
			if (!agg.groups[i] || IsVolatileExpression(*agg.groups[i]) ||
			    !TryDeparseBoundExpr(*agg.groups[i], bm, gsql)) {
				return;
			}
			const string col = "__g" + std::to_string(i);
			group_sqls.push_back(SafeGroupBySql(gsql));
			select_items.push_back(gsql + " AS " + QuoteMeshSqlIdentifier(col));
			out_names.push_back(col);
			out_types.push_back(agg.groups[i]->GetReturnType());
		}
		for (size_t i = 0; i < agg.expressions.size(); ++i) {
			string asql;
			if (!agg.expressions[i] || IsVolatileExpression(*agg.expressions[i]) ||
			    !TryDeparseBoundExpr(*agg.expressions[i], bm, asql)) {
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
			if (!o.expression || IsVolatileExpression(*o.expression) ||
			    !TryDeparseBoundExpr(*o.expression, bm, expr_sql)) {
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

	// 8. LOGICAL_TOP_N above MeshFragmentScan (OPT-4 single-owner)
	if (op->type == LogicalOperatorType::LOGICAL_TOP_N && op->children.size() == 1 &&
	    IsMeshFragmentGet(*op->children[0])) {
		auto &topn = op->Cast<LogicalTopN>();
		if (topn.orders.empty()) {
			return;
		}
		auto &child_get = op->children[0]->Cast<LogicalGet>();
		auto &child_bind = child_get.bind_data->Cast<MeshFragmentScanBindData>();
		const BindingMap bm = BuildBindingMapForFragment(child_get, child_bind);

		vector<string> ord_items;
		ord_items.reserve(topn.orders.size());
		for (const auto &o : topn.orders) {
			string expr_sql;
			if (!o.expression || IsVolatileExpression(*o.expression) ||
			    !TryDeparseBoundExpr(*o.expression, bm, expr_sql)) {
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

		string ord_sql;
		for (size_t i = 0; i < ord_items.size(); ++i) {
			if (i > 0) {
				ord_sql += ", ";
			}
			ord_sql += ord_items[i];
		}
		string sql = "SELECT * FROM (" + child_bind.sql + ") AS __topn ORDER BY " + ord_sql + " LIMIT " +
		             std::to_string(topn.limit);
		if (topn.offset > 0) {
			sql += " OFFSET " + std::to_string(topn.offset);
		}
		child_bind.sql = std::move(sql);
		child_bind.est_rows = std::min<uint64_t>(child_bind.est_rows, topn.limit);
		child_bind.est_bytes = std::min<uint64_t>(child_bind.est_bytes, child_bind.est_rows * 64);
		op = std::move(op->children[0]);
		return;
	}
}

// ---------------------------------------------------------------------------
// Step 2: Push Remaining LOGICAL_FILTER Below LOGICAL_UNION (OPT-7)
// ---------------------------------------------------------------------------

void PushFilterBelowUnionAllRecursive(Optimizer &optimizer, unique_ptr<LogicalOperator> &op, LogicalOperator &root_op) {
	if (!op) {
		return;
	}
	for (auto &child : op->children) {
		PushFilterBelowUnionAllRecursive(optimizer, child, root_op);
	}
	if (op->type != LogicalOperatorType::LOGICAL_FILTER || op->children.size() != 1 ||
	    op->children[0]->type != LogicalOperatorType::LOGICAL_UNION) {
		return;
	}
	auto &filter = op->Cast<LogicalFilter>();
	auto &setop = op->children[0]->Cast<LogicalSetOperation>();
	if (!setop.setop_all || setop.children.size() < 2) {
		return;
	}
	for (const auto &ch : setop.children) {
		if (!IsMeshFragmentGet(*ch)) {
			return;
		}
	}

	const auto union_bindings = setop.GetColumnBindings();
	vector<BindingMap> branch_bms;
	branch_bms.reserve(setop.children.size());
	for (const auto &ch : setop.children) {
		const auto &bbind = ch->Cast<LogicalGet>().bind_data->Cast<MeshFragmentScanBindData>();
		branch_bms.push_back(BuildUnionBranchBindingMap(union_bindings, {}, bbind));
	}

	vector<vector<string>> branch_clauses(setop.children.size());
	vector<unique_ptr<Expression>> remaining;
	bool pushed_any = false;

	for (auto &expr : filter.expressions) {
		if (!expr || IsVolatileExpression(*expr)) {
			remaining.push_back(std::move(expr));
			continue;
		}
		vector<string> per_branch(setop.children.size());
		bool all_ok = true;
		for (size_t b = 0; b < setop.children.size(); ++b) {
			if (!TryDeparseBoundExpr(*expr, branch_bms[b], per_branch[b])) {
				all_ok = false;
				break;
			}
		}
		if (all_ok) {
			pushed_any = true;
			for (size_t b = 0; b < setop.children.size(); ++b) {
				branch_clauses[b].push_back(std::move(per_branch[b]));
			}
		} else {
			remaining.push_back(std::move(expr));
		}
	}

	if (!pushed_any && !remaining.empty()) {
		filter.expressions = std::move(remaining);
		return;
	}
	if (pushed_any) {
		for (size_t b = 0; b < setop.children.size(); ++b) {
			auto &bbind = setop.children[b]->Cast<LogicalGet>().bind_data->Cast<MeshFragmentScanBindData>();
			string where_sql;
			for (size_t i = 0; i < branch_clauses[b].size(); ++i) {
				if (i > 0) {
					where_sql += " AND ";
				}
				where_sql += branch_clauses[b][i];
			}
			bbind.sql = "SELECT * FROM (" + bbind.sql + ") AS __f WHERE " + where_sql;
			if (bbind.est_rows > 10) {
				bbind.est_rows = std::max<uint64_t>(bbind.est_rows / 5, 1);
				bbind.est_bytes = std::max<uint64_t>(bbind.est_bytes / 5, 32);
			}
		}
	}

	if (remaining.empty() && !filter.HasProjectionMap()) {
		op = std::move(op->children[0]);
	} else if (remaining.empty() && filter.HasProjectionMap()) {
		// Convert 0-predicate projection-map LogicalFilter into LogicalProjection so upper UNION pushes unwrap it cleanly
		if (setop.types.empty()) {
			setop.ResolveOperatorTypes();
		}
		const auto old_bindings = filter.GetColumnBindings();
		vector<unique_ptr<Expression>> proj_exprs;
		proj_exprs.reserve(filter.projection_map.size());
		bool map_ok = true;
		for (auto idx : filter.projection_map) {
			if (idx >= union_bindings.size() || idx >= setop.types.size()) {
				map_ok = false;
				break;
			}
			proj_exprs.push_back(make_uniq<BoundColumnRefExpression>(setop.types[idx], union_bindings[idx]));
		}
		if (map_ok && !proj_exprs.empty()) {
			const bool is_root = (op.get() == &root_op);
			auto proj_idx = optimizer.binder.GenerateTableIndex();
			auto new_proj = make_uniq<LogicalProjection>(proj_idx, std::move(proj_exprs));
			new_proj->children.push_back(std::move(op->children[0]));
			new_proj->ResolveOperatorTypes();
			const auto new_bindings = new_proj->GetColumnBindings();
			op = std::move(new_proj);
			if (!is_root) {
				ScopedBindingReplacer replacer;
				replacer.stop_at = op.get();
				for (size_t i = 0; i < old_bindings.size() && i < new_bindings.size(); ++i) {
					replacer.replacement_bindings.emplace_back(old_bindings[i], new_bindings[i]);
				}
				replacer.VisitOperator(root_op);
			}
		} else {
			filter.expressions = std::move(remaining);
		}
	} else {
		filter.expressions = std::move(remaining);
	}
}

// ---------------------------------------------------------------------------
// Shared Partial-Aggregate Specification & Coordinator Combiner (OPT-5 & OPT-6)
// ---------------------------------------------------------------------------

struct PartialAggSpec {
	enum Kind { COUNT_STAR, COUNT_COL, SUM_COL, MIN_COL, MAX_COL, AVG_COL, COUNT_DISTINCT };
	Kind kind = COUNT_STAR;
	LogicalType orig_return_type;
	LogicalType arg_type;
	LogicalType partial_sum_type; // Exact DuckDB SUM(arg_type) return type for AVG_COL
	bool has_filter = false;
};

unique_ptr<BoundAggregateExpression> BindAggregateByName(ClientContext &context, FunctionBinder &fn_binder,
                                                         const string &name, unique_ptr<Expression> arg,
                                                         AggregateType aggr_type = AggregateType::NON_DISTINCT) {
	auto &entry = Catalog::GetEntry<AggregateFunctionCatalogEntry>(
	    context, QualifiedName(SYSTEM_CATALOG, DEFAULT_SCHEMA, Identifier(name)), QueryErrorContext());
	vector<unique_ptr<Expression>> args;
	args.push_back(std::move(arg));
	const LogicalType arg_type = args[0]->GetReturnType();
	auto afn = entry.functions.GetFunctionByArguments(context, {arg_type});
	return fn_binder.BindAggregateFunction(afn, std::move(args), nullptr, aggr_type);
}

LogicalType ResolveDuckDBSumReturnType(ClientContext &context, FunctionBinder &fn_binder, const LogicalType &arg_type) {
	auto dummy = make_uniq<BoundConstantExpression>(Value(arg_type));
	auto bound_sum = BindAggregateByName(context, fn_binder, "sum", std::move(dummy));
	return bound_sum->GetReturnType();
}

void BuildCoordinatorPartialCombiners(ClientContext &context, Optimizer &optimizer, LogicalAggregate &agg,
                                      unique_ptr<LogicalOperator> &op, LogicalOperator &root_op,
                                      const vector<PartialAggSpec> &agg_specs,
                                      const vector<ColumnBinding> &partial_bindings,
                                      const vector<LogicalType> &partial_types, size_t first_partial_idx,
                                      const vector<ColumnBinding> &old_agg_bindings) {
	FunctionBinder fn_binder(context);
	vector<unique_ptr<Expression>> new_agg_exprs;
	vector<unique_ptr<Expression>> post_proj_exprs;
	bool need_post_proj = false;
	const bool ungrouped = agg.groups.empty();

	for (size_t i = 0; i < agg.groups.size(); ++i) {
		post_proj_exprs.push_back(make_uniq<BoundColumnRefExpression>(
		    agg.groups[i]->GetReturnType(), ColumnBinding(agg.group_index, ProjectionIndex(i))));
	}

	size_t p_idx = first_partial_idx;
	for (size_t i = 0; i < agg_specs.size(); ++i) {
		const auto &sp = agg_specs[i];
		const auto agg_out_binding = ColumnBinding(agg.aggregate_index, ProjectionIndex(new_agg_exprs.size()));
		if (sp.kind == PartialAggSpec::COUNT_STAR || sp.kind == PartialAggSpec::COUNT_COL) {
			auto col_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], partial_bindings[p_idx]);
			p_idx++;
			auto sum_agg = BindAggregateByName(context, fn_binder, "sum", std::move(col_ref));
			auto sum_type = sum_agg->GetReturnType();
			new_agg_exprs.push_back(std::move(sum_agg));
			auto ref = make_uniq<BoundColumnRefExpression>(sum_type, agg_out_binding);
			auto cast_ref = BoundCastExpression::AddCastToType(context, std::move(ref), sp.orig_return_type);
			if (ungrouped) {
				// ALG-1: ungrouped COUNT(*)/COUNT(col) on 0 rows must return 0, never NULL
				auto coalesce = make_uniq<BoundOperatorExpression>(ExpressionType::OPERATOR_COALESCE,
				                                                   sp.orig_return_type);
				coalesce->GetChildrenMutable().push_back(std::move(cast_ref));
				coalesce->GetChildrenMutable().push_back(
				    make_uniq<BoundConstantExpression>(Value::Numeric(sp.orig_return_type, 0)));
				post_proj_exprs.push_back(std::move(coalesce));
			} else {
				post_proj_exprs.push_back(std::move(cast_ref));
			}
			need_post_proj = true;
		} else if (sp.kind == PartialAggSpec::COUNT_DISTINCT) {
			auto col_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], partial_bindings[p_idx]);
			p_idx++;
			auto cnt_dist =
			    BindAggregateByName(context, fn_binder, "count", std::move(col_ref), AggregateType::DISTINCT);
			auto cnt_type = cnt_dist->GetReturnType();
			new_agg_exprs.push_back(std::move(cnt_dist));
			auto ref = make_uniq<BoundColumnRefExpression>(cnt_type, agg_out_binding);
			if (cnt_type != sp.orig_return_type) {
				post_proj_exprs.push_back(
				    BoundCastExpression::AddCastToType(context, std::move(ref), sp.orig_return_type));
				need_post_proj = true;
			} else {
				post_proj_exprs.push_back(std::move(ref));
			}
		} else if (sp.kind == PartialAggSpec::SUM_COL) {
			auto col_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], partial_bindings[p_idx]);
			p_idx++;
			auto sum_agg = BindAggregateByName(context, fn_binder, "sum", std::move(col_ref));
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
			auto col_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], partial_bindings[p_idx]);
			p_idx++;
			auto min_agg = BindAggregateByName(context, fn_binder, "min", std::move(col_ref));
			auto min_type = min_agg->GetReturnType();
			new_agg_exprs.push_back(std::move(min_agg));
			auto ref = make_uniq<BoundColumnRefExpression>(min_type, agg_out_binding);
			if (min_type != sp.orig_return_type) {
				post_proj_exprs.push_back(
				    BoundCastExpression::AddCastToType(context, std::move(ref), sp.orig_return_type));
				need_post_proj = true;
			} else {
				post_proj_exprs.push_back(std::move(ref));
			}
		} else if (sp.kind == PartialAggSpec::MAX_COL) {
			auto col_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], partial_bindings[p_idx]);
			p_idx++;
			auto max_agg = BindAggregateByName(context, fn_binder, "max", std::move(col_ref));
			auto max_type = max_agg->GetReturnType();
			new_agg_exprs.push_back(std::move(max_agg));
			auto ref = make_uniq<BoundColumnRefExpression>(max_type, agg_out_binding);
			if (max_type != sp.orig_return_type) {
				post_proj_exprs.push_back(
				    BoundCastExpression::AddCastToType(context, std::move(ref), sp.orig_return_type));
				need_post_proj = true;
			} else {
				post_proj_exprs.push_back(std::move(ref));
			}
		} else if (sp.kind == PartialAggSpec::AVG_COL) {
			auto sum_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], partial_bindings[p_idx]);
			p_idx++;
			auto cnt_ref = make_uniq<BoundColumnRefExpression>(partial_types[p_idx], partial_bindings[p_idx]);
			p_idx++;

			const auto sum_b = ColumnBinding(agg.aggregate_index, ProjectionIndex(new_agg_exprs.size()));
			auto sum_agg = BindAggregateByName(context, fn_binder, "sum", std::move(sum_ref));
			auto sum_t = sum_agg->GetReturnType();
			new_agg_exprs.push_back(std::move(sum_agg));

			const auto cnt_b = ColumnBinding(agg.aggregate_index, ProjectionIndex(new_agg_exprs.size()));
			auto cnt_agg = BindAggregateByName(context, fn_binder, "sum", std::move(cnt_ref));
			auto cnt_t = cnt_agg->GetReturnType();
			new_agg_exprs.push_back(std::move(cnt_agg));

			auto s_cast = BoundCastExpression::AddCastToType(
			    context, make_uniq<BoundColumnRefExpression>(sum_t, sum_b), LogicalType::DOUBLE);
			auto c_cast = BoundCastExpression::AddCastToType(
			    context, make_uniq<BoundColumnRefExpression>(cnt_t, cnt_b), LogicalType::DOUBLE);

			// ALG-2: NULLIF(c_cast, 0.0) via CASE WHEN c_cast = 0.0 THEN NULL::DOUBLE ELSE c_cast END
			auto is_zero = BoundComparisonExpression::Bind(
			    context, ExpressionType::COMPARE_EQUAL, c_cast->Copy(),
			    make_uniq<BoundConstantExpression>(Value::DOUBLE(0.0)));
			auto safe_denom = make_uniq<BoundCaseExpression>(
			    std::move(is_zero), make_uniq<BoundConstantExpression>(Value(LogicalType::DOUBLE)), std::move(c_cast));

			auto &div_entry = Catalog::GetEntry<ScalarFunctionCatalogEntry>(
			    context, QualifiedName(SYSTEM_CATALOG, DEFAULT_SCHEMA, "/"), QueryErrorContext());
			vector<unique_ptr<Expression>> div_args;
			div_args.push_back(std::move(s_cast));
			div_args.push_back(std::move(safe_denom));
			ErrorData err;
			auto div_expr = fn_binder.BindScalarFunction(div_entry, std::move(div_args), err);
			post_proj_exprs.push_back(
			    BoundCastExpression::AddCastToType(context, std::move(div_expr), sp.orig_return_type));
			need_post_proj = true;
		}
	}

	agg.expressions = std::move(new_agg_exprs);
	agg.ResolveOperatorTypes();

	if (need_post_proj) {
		const bool is_root = (op.get() == &root_op);
		auto proj_idx = optimizer.binder.GenerateTableIndex();
		auto post_proj = make_uniq<LogicalProjection>(proj_idx, std::move(post_proj_exprs));
		post_proj->children.push_back(std::move(op));
		post_proj->ResolveOperatorTypes();
		const auto new_proj_bindings = post_proj->GetColumnBindings();
		op = std::move(post_proj);
		if (!is_root) {
			ScopedBindingReplacer replacer;
			replacer.stop_at = op.get();
			for (size_t i = 0; i < old_agg_bindings.size() && i < new_proj_bindings.size(); ++i) {
				replacer.replacement_bindings.emplace_back(old_agg_bindings[i], new_proj_bindings[i]);
			}
			replacer.VisitOperator(root_op);
		}
	}
}

// ---------------------------------------------------------------------------
// Step 3: Push Partial Aggregates Below Cross-Node UNION ALL (OPT-5 / Q2, Q7)
// ---------------------------------------------------------------------------

bool ShouldSkipDistinctPushdownByNdv(ClientContext &context, LogicalSetOperation &setop,
                                      const vector<LogicalProjection *> &projs_top_down,
                                      const Expression &distinct_arg) {
	// Resolve distinct_arg to a union column index if it is a simple column ref (directly or via projs_top_down)
	const auto union_bindings = setop.GetColumnBindings();
	auto resolved = SubstituteProjectionExpr(distinct_arg, projs_top_down);
	if (!resolved || resolved->GetExpressionClass() != ExpressionClass::BOUND_COLUMN_REF) {
		return false;
	}
	ColumnBinding binding = resolved->Cast<BoundColumnRefExpression>().Binding();
	idx_t union_col_idx = DConstants::INVALID_INDEX;
	for (size_t i = 0; i < union_bindings.size(); ++i) {
		if (union_bindings[i] == binding) {
			union_col_idx = i;
			break;
		}
	}
	if (union_col_idx == DConstants::INVALID_INDEX) {
		return false;
	}

	for (const auto &ch : setop.children) {
		const auto &bbind = ch->Cast<LogicalGet>().bind_data->Cast<MeshFragmentScanBindData>();
		if (union_col_idx >= bbind.column_names.size()) {
			continue;
		}
		const string &col_name = bbind.column_names[union_col_idx];
		Json sh = Json::parse(bbind.schema_hash_spec, nullptr, false);
		if (!sh.is_object() || sh.size() != 1) {
			continue;
		}
		const string full_name = sh.begin().key();
		const auto dot = full_name.find('.');
		if (dot == string::npos) {
			continue;
		}
		const string schema_name = full_name.substr(0, dot);
		const string table_name = full_name.substr(dot + 1);
		quack_mesh::TableStats ts;
		if (QueryRemoteTableStats(context, bbind.remote_node_id, schema_name, table_name, ts, col_name)) {
			if (ts.stats_known && ts.row_count > 0 && ts.ndv > 0 &&
			    static_cast<double>(ts.ndv) > 0.25 * static_cast<double>(ts.row_count) && ts.ndv > 100000) {
				return true;
			}
		}
	}
	return false;
}

bool TryPushUnionAllPartialAggregates(ClientContext &context, Optimizer &optimizer, unique_ptr<LogicalOperator> &op,
                                      LogicalOperator &root_op) {
	if (op->type != LogicalOperatorType::LOGICAL_AGGREGATE_AND_GROUP_BY || op->children.size() != 1) {
		return false;
	}
	auto &agg = op->Cast<LogicalAggregate>();
	if (agg.grouping_sets.size() > 1 || !agg.grouping_functions.empty()) {
		return false;
	}

	// Unwrap optional chain of LOGICAL_PROJECTIONs between Aggregate and UNION ALL
	LogicalOperator *union_cand = op->children[0].get();
	vector<LogicalProjection *> mid_projs;
	while (union_cand->type == LogicalOperatorType::LOGICAL_PROJECTION && union_cand->children.size() == 1) {
		mid_projs.push_back(&union_cand->Cast<LogicalProjection>());
		union_cand = union_cand->children[0].get();
	}
	if (union_cand->type != LogicalOperatorType::LOGICAL_UNION) {
		return false;
	}
	auto &setop = union_cand->Cast<LogicalSetOperation>();
	if (!setop.setop_all || setop.children.size() < 2) {
		return false;
	}
	for (const auto &ch : setop.children) {
		if (!IsMeshFragmentGet(*ch)) {
			return false;
		}
	}

	const auto union_bindings = setop.GetColumnBindings();
	vector<BindingMap> branch_bms;
	branch_bms.reserve(setop.children.size());
	for (const auto &ch : setop.children) {
		const auto &bbind = ch->Cast<LogicalGet>().bind_data->Cast<MeshFragmentScanBindData>();
		branch_bms.push_back(BuildUnionBranchBindingMap(union_bindings, mid_projs, bbind));
	}

	// Validate & deparse all group expressions across every branch
	const size_t num_branches = setop.children.size();
	vector<vector<string>> branch_group_sqls(num_branches);
	for (const auto &g : agg.groups) {
		if (!g || IsVolatileExpression(*g)) {
			return false;
		}
		for (size_t b = 0; b < num_branches; ++b) {
			string gsql;
			if (!TryDeparseBoundExpr(*g, branch_bms[b], gsql)) {
				return false;
			}
			branch_group_sqls[b].push_back(std::move(gsql));
		}
	}

	// Validate & classify all aggregates
	FunctionBinder fn_binder(context);
	vector<PartialAggSpec> agg_specs;
	agg_specs.reserve(agg.expressions.size());
	vector<vector<string>> branch_arg_sqls(num_branches, vector<string>(agg.expressions.size()));
	vector<vector<string>> branch_filter_sqls(num_branches, vector<string>(agg.expressions.size()));
	size_t distinct_count = 0;

	for (size_t i = 0; i < agg.expressions.size(); ++i) {
		const auto &a = agg.expressions[i];
		if (!a || a->GetExpressionClass() != ExpressionClass::BOUND_AGGREGATE) {
			return false;
		}
		const auto &ba = a->Cast<BoundAggregateExpression>();
		if (ba.GetOrderBys() || ba.IsVolatile()) {
			return false;
		}
		const string fname = StringUtil::Lower(ba.Function().GetName().GetIdentifierName());
		const auto &ba_children = ba.GetChildren();

		PartialAggSpec spec;
		spec.orig_return_type = ba.GetReturnType();
		spec.has_filter = (ba.GetFilter() != nullptr);

		if (ba.GetFilter()) {
			if (IsVolatileExpression(*ba.GetFilter())) {
				return false;
			}
			for (size_t b = 0; b < num_branches; ++b) {
				if (!TryDeparseBoundExpr(*ba.GetFilter(), branch_bms[b], branch_filter_sqls[b][i])) {
					return false;
				}
			}
		}

		if (ba.IsDistinct()) {
			if (fname != "count" || ba_children.size() != 1 || distinct_count >= 1) {
				return false;
			}
			if (!ba_children[0] || IsVolatileExpression(*ba_children[0])) {
				return false;
			}
			if (ShouldSkipDistinctPushdownByNdv(context, setop, mid_projs, *ba_children[0])) {
				return false;
			}
			spec.kind = PartialAggSpec::COUNT_DISTINCT;
			spec.arg_type = ba_children[0]->GetReturnType();
			for (size_t b = 0; b < num_branches; ++b) {
				if (!TryDeparseBoundExpr(*ba_children[0], branch_bms[b], branch_arg_sqls[b][i])) {
					return false;
				}
			}
			distinct_count++;
		} else if (fname == "count_star" && ba_children.empty()) {
			spec.kind = PartialAggSpec::COUNT_STAR;
		} else if (ba_children.size() == 1 && ba_children[0] && !IsVolatileExpression(*ba_children[0])) {
			spec.arg_type = ba_children[0]->GetReturnType();
			if (fname == "count") {
				spec.kind = PartialAggSpec::COUNT_COL;
			} else if (fname == "sum" || fname == "sum_no_overflow") {
				spec.kind = PartialAggSpec::SUM_COL;
			} else if (fname == "min") {
				spec.kind = PartialAggSpec::MIN_COL;
			} else if (fname == "max") {
				spec.kind = PartialAggSpec::MAX_COL;
			} else if (fname == "avg" && spec.arg_type.IsNumeric()) {
				spec.kind = PartialAggSpec::AVG_COL;
				spec.partial_sum_type = ResolveDuckDBSumReturnType(context, fn_binder, spec.arg_type);
			} else {
				return false;
			}
			for (size_t b = 0; b < num_branches; ++b) {
				if (!TryDeparseBoundExpr(*ba_children[0], branch_bms[b], branch_arg_sqls[b][i])) {
					return false;
				}
			}
		} else {
			return false;
		}
		agg_specs.push_back(std::move(spec));
	}

	if (agg.groups.empty() && agg_specs.empty()) {
		return false;
	}

	// Build partial schema
	vector<LogicalType> partial_types;
	vector<string> partial_names;
	for (size_t i = 0; i < agg.groups.size(); ++i) {
		partial_names.push_back("__ug" + std::to_string(i));
		partial_types.push_back(agg.groups[i]->GetReturnType());
	}
	size_t distinct_alias_idx = 0;
	for (size_t i = 0; i < agg_specs.size(); ++i) {
		const auto &sp = agg_specs[i];
		if (sp.kind == PartialAggSpec::COUNT_STAR || sp.kind == PartialAggSpec::COUNT_COL) {
			partial_names.push_back("__ua" + std::to_string(i));
			partial_types.push_back(LogicalType::BIGINT);
		} else if (sp.kind == PartialAggSpec::COUNT_DISTINCT) {
			partial_names.push_back("__ud" + std::to_string(distinct_alias_idx++));
			partial_types.push_back(sp.arg_type);
		} else if (sp.kind == PartialAggSpec::AVG_COL) {
			partial_names.push_back("__ua" + std::to_string(i) + "_sum");
			partial_types.push_back(sp.partial_sum_type);
			partial_names.push_back("__ua" + std::to_string(i) + "_cnt");
			partial_types.push_back(LogicalType::BIGINT);
		} else {
			partial_names.push_back("__ua" + std::to_string(i));
			partial_types.push_back(sp.orig_return_type);
		}
	}

	// Rewrite every MeshFragmentScan branch of the UNION ALL
	for (size_t b = 0; b < num_branches; ++b) {
		auto &ch = setop.children[b];
		auto &bget = ch->Cast<LogicalGet>();
		auto &bbind = bget.bind_data->Cast<MeshFragmentScanBindData>();

		vector<string> sel_parts;
		vector<string> grp_parts;
		for (size_t i = 0; i < agg.groups.size(); ++i) {
			const string &gsql = branch_group_sqls[b][i];
			grp_parts.push_back(SafeGroupBySql(gsql));
			sel_parts.push_back(gsql + " AS " + QuoteMeshSqlIdentifier(partial_names[i]));
		}
		size_t pname_idx = agg.groups.size();
		for (size_t i = 0; i < agg_specs.size(); ++i) {
			const auto &sp = agg_specs[i];
			const string filter_clause =
			    sp.has_filter ? (" FILTER (WHERE " + branch_filter_sqls[b][i] + ")") : "";
			switch (sp.kind) {
			case PartialAggSpec::COUNT_STAR:
				sel_parts.push_back("COUNT(*)" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::COUNT_COL:
				sel_parts.push_back("COUNT(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::COUNT_DISTINCT: {
				string dist_expr_sql = branch_arg_sqls[b][i];
				if (sp.has_filter) {
					dist_expr_sql = "(CASE WHEN (" + branch_filter_sqls[b][i] + ") THEN (" + dist_expr_sql +
					                ") ELSE CAST(NULL AS " + sp.arg_type.ToString() + ") END)";
				}
				grp_parts.push_back(SafeGroupBySql(dist_expr_sql));
				sel_parts.push_back(dist_expr_sql + " AS " + QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			}
			case PartialAggSpec::SUM_COL:
				sel_parts.push_back("SUM(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::MIN_COL:
				sel_parts.push_back("MIN(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::MAX_COL:
				sel_parts.push_back("MAX(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::AVG_COL:
				sel_parts.push_back("SUM(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				sel_parts.push_back("COUNT(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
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

		ch = MakeFragmentGetNoRemap(optimizer, std::move(new_bind));
	}

	// Update LogicalSetOperation output schema
	setop.column_count = partial_types.size();
	setop.types = partial_types;
	setop.ResolveOperatorTypes();
	const auto new_union_bindings = setop.GetColumnBindings();

	// Capture old agg bindings BEFORE modifying agg
	const auto old_agg_bindings = agg.GetColumnBindings();

	// Drop intermediate projection chain if present
	if (!mid_projs.empty()) {
		op->children[0] = std::move(mid_projs.back()->children[0]);
	}

	const size_t group_count = agg.groups.size();
	agg.groups.clear();
	for (size_t i = 0; i < group_count; ++i) {
		agg.groups.push_back(make_uniq<BoundColumnRefExpression>(partial_types[i], new_union_bindings[i]));
	}

	BuildCoordinatorPartialCombiners(context, optimizer, agg, op, root_op, agg_specs, new_union_bindings,
	                                 partial_types, group_count, old_agg_bindings);
	return true;
}

// ---------------------------------------------------------------------------
// Step 3b: Push Partial Aggregates into DuckDB 2.0.1 __aggregate_cte_ (Q7!)
// ---------------------------------------------------------------------------
// DuckDB 2.0.1's mandatory MultiStageAggregateRewriter lowers queries mixing
// COUNT(DISTINCT d) with regular/filtered aggregates into a LogicalMaterializedCTE
// whose body is (optional Projection) -> LogicalUnion and whose consumer scans the
// CTE twice: once for distinct dedup (GROUP BY G..., d) and once for regular aggs
// (GROUP BY G..., aggs). Pushing GROUP BY G..., d + partial regular aggs into the
// CTE's UNION ALL shard branches cuts wire traffic by ~1,700x with 100% exactness
// (including NULLs in d and empty shards).

bool TryPushMaterializedCtePartialAgg(ClientContext &context, Optimizer &optimizer, unique_ptr<LogicalOperator> &op,
                                      LogicalOperator &root_op) {
	if (!op || op->type != LogicalOperatorType::LOGICAL_MATERIALIZED_CTE || op->children.size() != 2) {
		return false;
	}
	auto &cte = op->Cast<LogicalMaterializedCTE>();

	// Match CTE body: (optional chain of LogicalProjections) -> LogicalUnion of MeshFragmentScans
	LogicalOperator *union_cand = cte.children[0].get();
	vector<LogicalProjection *> cte_projs;
	while (union_cand->type == LogicalOperatorType::LOGICAL_PROJECTION && union_cand->children.size() == 1) {
		cte_projs.push_back(&union_cand->Cast<LogicalProjection>());
		union_cand = union_cand->children[0].get();
	}
	if (union_cand->type != LogicalOperatorType::LOGICAL_UNION) {
		return false;
	}
	auto &setop = union_cand->Cast<LogicalSetOperation>();
	if (!setop.setop_all || setop.children.size() < 2) {
		return false;
	}
	for (const auto &ch : setop.children) {
		if (!IsMeshFragmentGet(*ch)) {
			return false;
		}
	}

	// Find all LogicalCTERefs in cte.children[1] referencing cte.table_index
	size_t total_cte_refs = 0;
	struct CteAggConsumer {
		unique_ptr<LogicalOperator> *agg_slot = nullptr;
		vector<LogicalProjection *> mid_projs;
		LogicalCTERef *cte_ref = nullptr;
	};
	vector<CteAggConsumer> consumers;

	auto count_refs = [&](auto &self, LogicalOperator &cur) -> void {
		if (cur.type == LogicalOperatorType::LOGICAL_CTE_REF) {
			if (cur.Cast<LogicalCTERef>().cte_index == cte.table_index) {
				total_cte_refs++;
			}
			return;
		}
		for (auto &ch : cur.children) {
			if (ch) {
				self(self, *ch);
			}
		}
	};
	count_refs(count_refs, *cte.children[1]);
	if (total_cte_refs != 2) {
		return false;
	}

	auto find_consumers = [&](auto &self, unique_ptr<LogicalOperator> &cur) -> void {
		if (!cur) {
			return;
		}
		if (cur->type == LogicalOperatorType::LOGICAL_AGGREGATE_AND_GROUP_BY && cur->children.size() == 1) {
			LogicalOperator *child = cur->children[0].get();
			vector<LogicalProjection *> mps;
			while (child->type == LogicalOperatorType::LOGICAL_PROJECTION && child->children.size() == 1) {
				mps.push_back(&child->Cast<LogicalProjection>());
				child = child->children[0].get();
			}
			if (child->type == LogicalOperatorType::LOGICAL_CTE_REF &&
			    child->Cast<LogicalCTERef>().cte_index == cte.table_index) {
				consumers.push_back({&cur, std::move(mps), &child->Cast<LogicalCTERef>()});
				return;
			}
		}
		for (auto &ch : cur->children) {
			self(self, ch);
		}
	};
	find_consumers(find_consumers, cte.children[1]);
	if (consumers.size() != 2) {
		return false;
	}

	// Identify distinct-dedup consumer (expressions.empty() && !groups.empty()) vs regular agg consumer
	CteAggConsumer *dist_cons = nullptr;
	CteAggConsumer *reg_cons = nullptr;
	for (auto &c : consumers) {
		auto &a = (*c.agg_slot)->Cast<LogicalAggregate>();
		if (a.grouping_sets.size() > 1 || !a.grouping_functions.empty()) {
			return false;
		}
		if (a.expressions.empty() && !a.groups.empty() && !dist_cons) {
			dist_cons = &c;
		} else if (!a.expressions.empty() && !reg_cons) {
			reg_cons = &c;
		} else {
			return false;
		}
	}
	if (!dist_cons || !reg_cons) {
		return false;
	}

	auto &agg_dist = (*dist_cons->agg_slot)->Cast<LogicalAggregate>();
	auto &agg_reg = (*reg_cons->agg_slot)->Cast<LogicalAggregate>();

	// Build per-branch SQL strings for each CTE output column
	const auto union_bindings = setop.GetColumnBindings();
	const auto cte_body_bindings = cte.children[0]->GetColumnBindings();
	const size_t num_branches = setop.children.size();
	const size_t num_cte_cols = cte_body_bindings.size();

	vector<vector<BindingSqlInfo>> branch_cte_cols(num_branches, vector<BindingSqlInfo>(num_cte_cols));
	for (size_t b = 0; b < num_branches; ++b) {
		const auto &bbind = setop.children[b]->Cast<LogicalGet>().bind_data->Cast<MeshFragmentScanBindData>();
		const BindingMap base_bm = BuildUnionBranchBindingMap(union_bindings, cte_projs, bbind);
		for (size_t c = 0; c < num_cte_cols; ++c) {
			auto it = base_bm.find(cte_body_bindings[c]);
			if (it != base_bm.end()) {
				branch_cte_cols[b][c] = it->second;
			}
		}
	}

	auto build_consumer_bms = [&](const CteAggConsumer &cons) -> vector<BindingMap> {
		vector<BindingMap> bms(num_branches);
		const auto ref_bindings = cons.cte_ref->GetColumnBindings();
		for (size_t b = 0; b < num_branches; ++b) {
			BindingMap bm;
			for (size_t c = 0; c < ref_bindings.size() && c < num_cte_cols; ++c) {
				if (!branch_cte_cols[b][c].sql_name.empty()) {
					bm[ref_bindings[c]] = branch_cte_cols[b][c];
				}
			}
			ApplyProjectionChain(bm, cons.mid_projs);
			bms[b] = std::move(bm);
		}
		return bms;
	};

	const auto dist_bms = build_consumer_bms(*dist_cons);
	const auto reg_bms = build_consumer_bms(*reg_cons);

	// Deparse distinct-dedup groups across every branch
	const size_t num_dist_groups = agg_dist.groups.size();
	vector<vector<string>> branch_dist_group_sqls(num_branches, vector<string>(num_dist_groups));
	for (size_t k = 0; k < num_dist_groups; ++k) {
		if (!agg_dist.groups[k] || IsVolatileExpression(*agg_dist.groups[k])) {
			return false;
		}
		for (size_t b = 0; b < num_branches; ++b) {
			if (!TryDeparseBoundExpr(*agg_dist.groups[k], dist_bms[b], branch_dist_group_sqls[b][k])) {
				return false;
			}
		}
	}

	// Deparse regular groups & map each regular group to a matching distinct-dedup group column
	vector<size_t> reg_group_to_cte_col(agg_reg.groups.size());
	vector<bool> dist_group_is_reg_group(num_dist_groups, false);
	for (size_t g = 0; g < agg_reg.groups.size(); ++g) {
		if (!agg_reg.groups[g] || IsVolatileExpression(*agg_reg.groups[g])) {
			return false;
		}
		vector<string> reg_gsql(num_branches);
		for (size_t b = 0; b < num_branches; ++b) {
			if (!TryDeparseBoundExpr(*agg_reg.groups[g], reg_bms[b], reg_gsql[b])) {
				return false;
			}
		}
		bool matched = false;
		for (size_t k = 0; k < num_dist_groups; ++k) {
			if (agg_dist.groups[k]->GetReturnType() != agg_reg.groups[g]->GetReturnType()) {
				continue;
			}
			bool all_eq = true;
			for (size_t b = 0; b < num_branches; ++b) {
				if (branch_dist_group_sqls[b][k] != reg_gsql[b]) {
					all_eq = false;
					break;
				}
			}
			if (all_eq) {
				reg_group_to_cte_col[g] = k;
				dist_group_is_reg_group[k] = true;
				matched = true;
				break;
			}
		}
		if (!matched) {
			return false;
		}
	}

	// NDV cardinality guard on extra distinct-only group column(s)
	const auto dist_ref_bindings = dist_cons->cte_ref->GetColumnBindings();
	for (size_t k = 0; k < num_dist_groups; ++k) {
		if (dist_group_is_reg_group[k]) {
			continue;
		}
		auto subst = SubstituteProjectionExpr(*agg_dist.groups[k], dist_cons->mid_projs);
		if (subst && subst->GetExpressionClass() == ExpressionClass::BOUND_COLUMN_REF) {
			const auto bnd = subst->Cast<BoundColumnRefExpression>().Binding();
			for (size_t c = 0; c < dist_ref_bindings.size() && c < cte_body_bindings.size(); ++c) {
				if (dist_ref_bindings[c] == bnd) {
					auto cte_col_expr =
					    make_uniq<BoundColumnRefExpression>(subst->GetReturnType(), cte_body_bindings[c]);
					if (ShouldSkipDistinctPushdownByNdv(context, setop, cte_projs, *cte_col_expr)) {
						return false;
					}
					break;
				}
			}
		}
	}

	// Validate & classify all regular aggregates in agg_reg
	FunctionBinder fn_binder(context);
	vector<PartialAggSpec> agg_specs;
	agg_specs.reserve(agg_reg.expressions.size());
	vector<vector<string>> branch_arg_sqls(num_branches, vector<string>(agg_reg.expressions.size()));
	vector<vector<string>> branch_filter_sqls(num_branches, vector<string>(agg_reg.expressions.size()));

	for (size_t i = 0; i < agg_reg.expressions.size(); ++i) {
		const auto &a = agg_reg.expressions[i];
		if (!a || a->GetExpressionClass() != ExpressionClass::BOUND_AGGREGATE) {
			return false;
		}
		const auto &ba = a->Cast<BoundAggregateExpression>();
		if (ba.IsDistinct() || ba.GetOrderBys() || ba.IsVolatile()) {
			return false;
		}
		const string fname = StringUtil::Lower(ba.Function().GetName().GetIdentifierName());
		const auto &ba_children = ba.GetChildren();

		PartialAggSpec spec;
		spec.orig_return_type = ba.GetReturnType();
		spec.has_filter = (ba.GetFilter() != nullptr);

		if (ba.GetFilter()) {
			if (IsVolatileExpression(*ba.GetFilter())) {
				return false;
			}
			for (size_t b = 0; b < num_branches; ++b) {
				if (!TryDeparseBoundExpr(*ba.GetFilter(), reg_bms[b], branch_filter_sqls[b][i])) {
					return false;
				}
			}
		}

		if (fname == "count_star" && ba_children.empty()) {
			spec.kind = PartialAggSpec::COUNT_STAR;
		} else if (ba_children.size() == 1 && ba_children[0] && !IsVolatileExpression(*ba_children[0])) {
			spec.arg_type = ba_children[0]->GetReturnType();
			if (fname == "count") {
				spec.kind = PartialAggSpec::COUNT_COL;
			} else if (fname == "sum" || fname == "sum_no_overflow") {
				spec.kind = PartialAggSpec::SUM_COL;
			} else if (fname == "min") {
				spec.kind = PartialAggSpec::MIN_COL;
			} else if (fname == "max") {
				spec.kind = PartialAggSpec::MAX_COL;
			} else if (fname == "avg" && spec.arg_type.IsNumeric()) {
				spec.kind = PartialAggSpec::AVG_COL;
				spec.partial_sum_type = ResolveDuckDBSumReturnType(context, fn_binder, spec.arg_type);
			} else {
				return false;
			}
			for (size_t b = 0; b < num_branches; ++b) {
				if (!TryDeparseBoundExpr(*ba_children[0], reg_bms[b], branch_arg_sqls[b][i])) {
					return false;
				}
			}
		} else {
			return false;
		}
		agg_specs.push_back(std::move(spec));
	}

	// Build new CTE partial schema: [__ug0..D-1, __ua0..]
	vector<string> partial_names;
	vector<LogicalType> partial_types;
	for (size_t k = 0; k < num_dist_groups; ++k) {
		partial_names.push_back(dist_group_is_reg_group[k] ? ("__ug" + std::to_string(k))
		                                                   : ("__ud" + std::to_string(k)));
		partial_types.push_back(agg_dist.groups[k]->GetReturnType());
	}
	for (size_t i = 0; i < agg_specs.size(); ++i) {
		const auto &sp = agg_specs[i];
		if (sp.kind == PartialAggSpec::COUNT_STAR || sp.kind == PartialAggSpec::COUNT_COL) {
			partial_names.push_back("__ua" + std::to_string(i));
			partial_types.push_back(LogicalType::BIGINT);
		} else if (sp.kind == PartialAggSpec::AVG_COL) {
			partial_names.push_back("__ua" + std::to_string(i) + "_sum");
			partial_types.push_back(sp.partial_sum_type);
			partial_names.push_back("__ua" + std::to_string(i) + "_cnt");
			partial_types.push_back(LogicalType::BIGINT);
		} else {
			partial_names.push_back("__ua" + std::to_string(i));
			partial_types.push_back(sp.orig_return_type);
		}
	}

	// Rewrite every MeshFragmentScan branch in setop
	for (size_t b = 0; b < num_branches; ++b) {
		auto &ch = setop.children[b];
		const auto &bbind = ch->Cast<LogicalGet>().bind_data->Cast<MeshFragmentScanBindData>();

		vector<string> sel_parts;
		vector<string> grp_parts;
		for (size_t k = 0; k < num_dist_groups; ++k) {
			const string &gsql = branch_dist_group_sqls[b][k];
			grp_parts.push_back(SafeGroupBySql(gsql));
			sel_parts.push_back(gsql + " AS " + QuoteMeshSqlIdentifier(partial_names[k]));
		}
		size_t pname_idx = num_dist_groups;
		for (size_t i = 0; i < agg_specs.size(); ++i) {
			const auto &sp = agg_specs[i];
			const string filter_clause =
			    sp.has_filter ? (" FILTER (WHERE " + branch_filter_sqls[b][i] + ")") : "";
			switch (sp.kind) {
			case PartialAggSpec::COUNT_STAR:
				sel_parts.push_back("COUNT(*)" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::COUNT_COL:
				sel_parts.push_back("COUNT(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::SUM_COL:
				sel_parts.push_back("SUM(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::MIN_COL:
				sel_parts.push_back("MIN(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::MAX_COL:
				sel_parts.push_back("MAX(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			case PartialAggSpec::AVG_COL:
				sel_parts.push_back("SUM(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				sel_parts.push_back("COUNT(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[pname_idx++]));
				break;
			default:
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
		sql += " FROM (" + bbind.sql + ") AS __pagg GROUP BY ";
		for (size_t i = 0; i < grp_parts.size(); ++i) {
			if (i > 0) {
				sql += ", ";
			}
			sql += grp_parts[i];
		}
		new_bind->sql = std::move(sql);
		new_bind->est_rows = std::min<uint64_t>(bbind.est_rows, 1000);
		new_bind->est_bytes = new_bind->est_rows * 32;
		ch = MakeFragmentGetNoRemap(optimizer, std::move(new_bind));
	}

	// Update setop & CTE body schema
	setop.column_count = partial_types.size();
	setop.types = partial_types;
	setop.ResolveOperatorTypes();
	if (!cte_projs.empty()) {
		cte.children[0] = std::move(cte_projs.back()->children[0]);
	}
	cte.column_count = partial_types.size();
	cte.filter_dependency.reset();

	vector<Identifier> partial_idents;
	partial_idents.reserve(partial_names.size());
	for (const auto &n : partial_names) {
		partial_idents.emplace_back(n);
	}

	// Update distinct-dedup consumer
	dist_cons->cte_ref->chunk_types = partial_types;
	dist_cons->cte_ref->bound_columns = partial_idents;
	dist_cons->cte_ref->ResolveOperatorTypes();
	const auto new_dist_ref_bindings = dist_cons->cte_ref->GetColumnBindings();
	if (!dist_cons->mid_projs.empty()) {
		(*dist_cons->agg_slot)->children[0] = std::move(dist_cons->mid_projs.back()->children[0]);
	}
	agg_dist.groups.clear();
	for (size_t k = 0; k < num_dist_groups; ++k) {
		agg_dist.groups.push_back(make_uniq<BoundColumnRefExpression>(partial_types[k], new_dist_ref_bindings[k]));
	}
	agg_dist.ResolveOperatorTypes();

	// Update regular aggregate consumer
	const auto old_reg_agg_bindings = agg_reg.GetColumnBindings();
	reg_cons->cte_ref->chunk_types = partial_types;
	reg_cons->cte_ref->bound_columns = partial_idents;
	reg_cons->cte_ref->ResolveOperatorTypes();
	const auto new_reg_ref_bindings = reg_cons->cte_ref->GetColumnBindings();
	if (!reg_cons->mid_projs.empty()) {
		(*reg_cons->agg_slot)->children[0] = std::move(reg_cons->mid_projs.back()->children[0]);
	}
	agg_reg.groups.clear();
	for (size_t g = 0; g < reg_group_to_cte_col.size(); ++g) {
		const size_t cte_col = reg_group_to_cte_col[g];
		agg_reg.groups.push_back(
		    make_uniq<BoundColumnRefExpression>(partial_types[cte_col], new_reg_ref_bindings[cte_col]));
	}
	BuildCoordinatorPartialCombiners(context, optimizer, agg_reg, *reg_cons->agg_slot, root_op, agg_specs,
	                                 new_reg_ref_bindings, partial_types, num_dist_groups, old_reg_agg_bindings);

	cte.ResolveOperatorTypes();
	return true;
}

void PushUnionAllRecursive(ClientContext &context, Optimizer &optimizer, unique_ptr<LogicalOperator> &op,
                           LogicalOperator &root_op) {
	for (auto &child : op->children) {
		PushUnionAllRecursive(context, optimizer, child, root_op);
	}
	if (!TryPushUnionAllPartialAggregates(context, optimizer, op, root_op)) {
		TryPushMaterializedCtePartialAgg(context, optimizer, op, root_op);
	}
}

// ---------------------------------------------------------------------------
// Step 4: Push Top-N Below UNION ALL (OPT-4 / Q4, Q8)
// ---------------------------------------------------------------------------

bool TryPushUnionAllTopN(unique_ptr<LogicalOperator> &op) {
	if (!op || op->type != LogicalOperatorType::LOGICAL_TOP_N || op->children.size() != 1) {
		return false;
	}
	auto &topn = op->Cast<LogicalTopN>();
	if (topn.orders.empty() || topn.limit > kMaxTopNPushdownLimit || topn.offset > kMaxTopNPushdownOffset) {
		return false;
	}
	const uint64_t branch_limit = topn.limit + topn.offset;

	LogicalOperator *union_cand = op->children[0].get();
	vector<LogicalProjection *> mid_projs;
	while (union_cand->type == LogicalOperatorType::LOGICAL_PROJECTION && union_cand->children.size() == 1) {
		mid_projs.push_back(&union_cand->Cast<LogicalProjection>());
		union_cand = union_cand->children[0].get();
	}
	if (union_cand->type != LogicalOperatorType::LOGICAL_UNION) {
		return false;
	}
	auto &setop = union_cand->Cast<LogicalSetOperation>();
	if (!setop.setop_all || setop.children.size() < 2) {
		return false;
	}
	for (const auto &ch : setop.children) {
		if (!IsMeshFragmentGet(*ch)) {
			return false;
		}
	}

	const auto union_bindings = setop.GetColumnBindings();
	const size_t num_branches = setop.children.size();
	vector<string> branch_ord_sqls(num_branches);

	for (size_t b = 0; b < num_branches; ++b) {
		const auto &bbind = setop.children[b]->Cast<LogicalGet>().bind_data->Cast<MeshFragmentScanBindData>();
		const BindingMap bm = BuildUnionBranchBindingMap(union_bindings, mid_projs, bbind);
		string ord_sql;
		for (size_t i = 0; i < topn.orders.size(); ++i) {
			const auto &o = topn.orders[i];
			string expr_sql;
			if (!o.expression || IsVolatileExpression(*o.expression) ||
			    !TryDeparseBoundExpr(*o.expression, bm, expr_sql)) {
				return false;
			}
			if (i > 0) {
				ord_sql += ", ";
			}
			ord_sql += expr_sql + (o.type == OrderType::ASCENDING ? " ASC" : " DESC");
			if (o.null_order == OrderByNullType::NULLS_FIRST) {
				ord_sql += " NULLS FIRST";
			} else if (o.null_order == OrderByNullType::NULLS_LAST) {
				ord_sql += " NULLS LAST";
			}
		}
		branch_ord_sqls[b] = std::move(ord_sql);
	}

	// Push ORDER BY ... LIMIT (limit + offset) (NO OFFSET!) into every shard branch; keep coordinator TopN
	for (size_t b = 0; b < num_branches; ++b) {
		auto &bbind = setop.children[b]->Cast<LogicalGet>().bind_data->Cast<MeshFragmentScanBindData>();
		bbind.sql = "SELECT * FROM (" + bbind.sql + ") AS __topn ORDER BY " + branch_ord_sqls[b] + " LIMIT " +
		            std::to_string(branch_limit);
		bbind.est_rows = std::min<uint64_t>(bbind.est_rows, branch_limit);
		bbind.est_bytes = std::min<uint64_t>(bbind.est_bytes, bbind.est_rows * 64);
	}
	return true;
}

void PushUnionAllTopNRecursive(unique_ptr<LogicalOperator> &op) {
	if (!op) {
		return;
	}
	for (auto &child : op->children) {
		PushUnionAllTopNRecursive(child);
	}
	TryPushUnionAllTopN(op);
}

// ---------------------------------------------------------------------------
// Step 5: Eager Partial-Agg Pushdown Below INNER/LEFT Join (OPT-6 / Q5, Q6)
// ---------------------------------------------------------------------------

bool IsFactJoinSideCandidate(const LogicalOperator &op, bool &is_union_out) {
	if (IsMeshFragmentGet(op)) {
		is_union_out = false;
		return true;
	}
	if (op.type == LogicalOperatorType::LOGICAL_UNION) {
		const auto &setop = op.Cast<LogicalSetOperation>();
		if (!setop.setop_all || setop.children.size() < 2) {
			return false;
		}
		for (const auto &ch : setop.children) {
			if (!IsMeshFragmentGet(*ch)) {
				return false;
			}
		}
		is_union_out = true;
		return true;
	}
	return false;
}

bool TryPushPartialAggBelowJoin(ClientContext &context, Optimizer &optimizer, unique_ptr<LogicalOperator> &op,
                                LogicalOperator &root_op) {
	if (!op || op->type != LogicalOperatorType::LOGICAL_AGGREGATE_AND_GROUP_BY || op->children.size() != 1) {
		return false;
	}
	auto &agg = op->Cast<LogicalAggregate>();
	if (agg.grouping_sets.size() > 1 || !agg.grouping_functions.empty()) {
		return false;
	}

	// Match LOGICAL_AGGREGATE -> (optional chain of LOGICAL_PROJECTIONs) -> LOGICAL_COMPARISON_JOIN
	LogicalOperator *join_cand = op->children[0].get();
	vector<LogicalProjection *> mid_projs;
	while (join_cand->type == LogicalOperatorType::LOGICAL_PROJECTION && join_cand->children.size() == 1) {
		mid_projs.push_back(&join_cand->Cast<LogicalProjection>());
		join_cand = join_cand->children[0].get();
	}
	if (join_cand->type != LogicalOperatorType::LOGICAL_COMPARISON_JOIN || join_cand->children.size() != 2) {
		return false;
	}
	auto &join = join_cand->Cast<LogicalComparisonJoin>();
	if (join.join_type != JoinType::INNER && join.join_type != JoinType::LEFT && join.join_type != JoinType::RIGHT) {
		return false;
	}
	if (join.conditions.empty()) {
		return false;
	}
	for (const auto &cond : join.conditions) {
		if (!cond.IsComparison() || cond.GetComparisonType() != ExpressionType::COMPARE_EQUAL) {
			return false;
		}
	}

	// Pick fact side (LEFT requires preserved left side fact_idx==0; RIGHT requires preserved right side fact_idx==1)
	bool left_is_union = false, right_is_union = false;
	const bool left_cand = (join.join_type == JoinType::INNER || join.join_type == JoinType::LEFT) &&
	                       IsFactJoinSideCandidate(*join.children[0], left_is_union);
	const bool right_cand = (join.join_type == JoinType::INNER || join.join_type == JoinType::RIGHT) &&
	                        IsFactJoinSideCandidate(*join.children[1], right_is_union);
	if (!left_cand && !right_cand) {
		return false;
	}

	size_t fact_idx = 0;
	bool fact_is_union = false;
	if (left_cand && right_cand) {
		if (right_is_union && !left_is_union) {
			fact_idx = 1;
			fact_is_union = true;
		} else if (left_is_union && !right_is_union) {
			fact_idx = 0;
			fact_is_union = true;
		} else {
			quack_mesh::TableStats ls, rs;
			string ln, rn;
			EstimateSubtreeStats(context, *join.children[0], ls, ln);
			EstimateSubtreeStats(context, *join.children[1], rs, rn);
			fact_idx = (rs.row_count > ls.row_count) ? 1 : 0;
			fact_is_union = (fact_idx == 0) ? left_is_union : right_is_union;
		}
	} else if (left_cand) {
		fact_idx = 0;
		fact_is_union = left_is_union;
	} else {
		fact_idx = 1;
		fact_is_union = right_is_union;
	}
	const size_t dim_idx = 1 - fact_idx;

	// Collect table indices for fact and dim sides
	unordered_set<TableIndex> fact_tables, dim_tables;
	LogicalJoin::GetTableReferences(*join.children[fact_idx], fact_tables);
	LogicalJoin::GetTableReferences(*join.children[dim_idx], dim_tables);

	auto expr_uses_only = [](const Expression &e, const unordered_set<TableIndex> &allowed) -> bool {
		unordered_set<TableIndex> refs;
		LogicalJoin::GetExpressionBindings(e, refs);
		for (auto t : refs) {
			if (allowed.find(t) == allowed.end()) {
				return false;
			}
		}
		return true;
	};
	auto expr_uses_any = [](const Expression &e, const unordered_set<TableIndex> &target) -> bool {
		unordered_set<TableIndex> refs;
		LogicalJoin::GetExpressionBindings(e, refs);
		for (auto t : refs) {
			if (target.find(t) != target.end()) {
				return true;
			}
		}
		return false;
	};

	// Verify join keys cleanly separate fact vs dim sides
	vector<const Expression *> fact_join_keys;
	fact_join_keys.reserve(join.conditions.size());
	for (const auto &cond : join.conditions) {
		const Expression &fk = (fact_idx == 0) ? cond.GetLHS() : cond.GetRHS();
		const Expression &dk = (fact_idx == 0) ? cond.GetRHS() : cond.GetLHS();
		if (IsVolatileExpression(fk) || !expr_uses_only(fk, fact_tables) || !expr_uses_only(dk, dim_tables)) {
			return false;
		}
		fact_join_keys.push_back(&fk);
	}

	// Build per-branch BindingMaps for the fact side
	vector<LogicalGet *> fact_branches;
	vector<BindingMap> branch_bms;
	const auto fact_raw_bindings = join.children[fact_idx]->GetColumnBindings();
	if (fact_is_union) {
		auto &setop = join.children[fact_idx]->Cast<LogicalSetOperation>();
		fact_branches.reserve(setop.children.size());
		branch_bms.reserve(setop.children.size());
		for (auto &ch : setop.children) {
			auto &bget = ch->Cast<LogicalGet>();
			const auto &bbind = bget.bind_data->Cast<MeshFragmentScanBindData>();
			fact_branches.push_back(&bget);
			branch_bms.push_back(BuildUnionBranchBindingMap(fact_raw_bindings, {}, bbind));
		}
	} else {
		auto &fget = join.children[fact_idx]->Cast<LogicalGet>();
		const auto &fbind = fget.bind_data->Cast<MeshFragmentScanBindData>();
		fact_branches.push_back(&fget);
		branch_bms.push_back(BuildBindingMapForFragment(fget, fbind));
	}
	const size_t num_branches = fact_branches.size();

	// Deparse fact join keys on every branch
	vector<vector<string>> branch_jk_sqls(num_branches, vector<string>(fact_join_keys.size()));
	for (size_t k = 0; k < fact_join_keys.size(); ++k) {
		for (size_t b = 0; b < num_branches; ++b) {
			if (!TryDeparseBoundExpr(*fact_join_keys[k], branch_bms[b], branch_jk_sqls[b][k])) {
				return false;
			}
		}
	}

	// Substitute mid_proj into agg.groups and partition into dim-only vs fact-only groups
	vector<unique_ptr<Expression>> subst_groups;
	subst_groups.reserve(agg.groups.size());
	vector<bool> group_is_fact(agg.groups.size(), false);
	vector<size_t> fact_group_indices;
	vector<vector<string>> branch_fg_sqls(num_branches);

	for (size_t i = 0; i < agg.groups.size(); ++i) {
		if (!agg.groups[i]) {
			return false;
		}
		auto sg = SubstituteProjectionExpr(*agg.groups[i], mid_projs);
		const bool uses_fact = expr_uses_any(*sg, fact_tables);
		const bool uses_dim = expr_uses_any(*sg, dim_tables);
		if (uses_fact && uses_dim) {
			return false;
		}
		if (uses_fact) {
			if (IsVolatileExpression(*sg) || !expr_uses_only(*sg, fact_tables)) {
				return false;
			}
			for (size_t b = 0; b < num_branches; ++b) {
				string gsql;
				if (!TryDeparseBoundExpr(*sg, branch_bms[b], gsql)) {
					return false;
				}
				branch_fg_sqls[b].push_back(std::move(gsql));
			}
			group_is_fact[i] = true;
			fact_group_indices.push_back(i);
		} else if (!expr_uses_only(*sg, dim_tables)) {
			return false;
		}
		subst_groups.push_back(std::move(sg));
	}

	// Validate & classify all aggregates (must be decomposable, non-DISTINCT, referencing ONLY fact_tables)
	FunctionBinder fn_binder(context);
	vector<PartialAggSpec> agg_specs;
	agg_specs.reserve(agg.expressions.size());
	vector<vector<string>> branch_arg_sqls(num_branches, vector<string>(agg.expressions.size()));
	vector<vector<string>> branch_filter_sqls(num_branches, vector<string>(agg.expressions.size()));

	for (size_t i = 0; i < agg.expressions.size(); ++i) {
		const auto &a = agg.expressions[i];
		if (!a || a->GetExpressionClass() != ExpressionClass::BOUND_AGGREGATE) {
			return false;
		}
		const auto &ba = a->Cast<BoundAggregateExpression>();
		if (ba.IsDistinct() || ba.GetOrderBys() || ba.IsVolatile()) {
			return false;
		}
		const string fname = StringUtil::Lower(ba.Function().GetName().GetIdentifierName());
		const auto &ba_children = ba.GetChildren();

		PartialAggSpec spec;
		spec.orig_return_type = ba.GetReturnType();
		spec.has_filter = (ba.GetFilter() != nullptr);

		if (ba.GetFilter()) {
			auto sf = SubstituteProjectionExpr(*ba.GetFilter(), mid_projs);
			if (IsVolatileExpression(*sf) || !expr_uses_only(*sf, fact_tables)) {
				return false;
			}
			for (size_t b = 0; b < num_branches; ++b) {
				if (!TryDeparseBoundExpr(*sf, branch_bms[b], branch_filter_sqls[b][i])) {
					return false;
				}
			}
		}

		if (fname == "count_star" && ba_children.empty()) {
			spec.kind = PartialAggSpec::COUNT_STAR;
		} else if (ba_children.size() == 1 && ba_children[0]) {
			auto sa = SubstituteProjectionExpr(*ba_children[0], mid_projs);
			if (IsVolatileExpression(*sa) || !expr_uses_only(*sa, fact_tables)) {
				return false;
			}
			spec.arg_type = sa->GetReturnType();
			if (fname == "count") {
				spec.kind = PartialAggSpec::COUNT_COL;
			} else if (fname == "sum" || fname == "sum_no_overflow") {
				spec.kind = PartialAggSpec::SUM_COL;
			} else if (fname == "min") {
				spec.kind = PartialAggSpec::MIN_COL;
			} else if (fname == "max") {
				spec.kind = PartialAggSpec::MAX_COL;
			} else if (fname == "avg" && spec.arg_type.IsNumeric()) {
				spec.kind = PartialAggSpec::AVG_COL;
				spec.partial_sum_type = ResolveDuckDBSumReturnType(context, fn_binder, spec.arg_type);
			} else {
				return false;
			}
			for (size_t b = 0; b < num_branches; ++b) {
				if (!TryDeparseBoundExpr(*sa, branch_bms[b], branch_arg_sqls[b][i])) {
					return false;
				}
			}
		} else {
			return false;
		}
		agg_specs.push_back(std::move(spec));
	}

	// Build shard output schema: [__jk0..k-1, __jg0..fg-1, __ja0..a-1]
	vector<string> partial_names;
	vector<LogicalType> partial_types;
	for (size_t k = 0; k < fact_join_keys.size(); ++k) {
		partial_names.push_back("__jk" + std::to_string(k));
		partial_types.push_back(fact_join_keys[k]->GetReturnType());
	}
	for (size_t fg = 0; fg < fact_group_indices.size(); ++fg) {
		partial_names.push_back("__jg" + std::to_string(fg));
		partial_types.push_back(subst_groups[fact_group_indices[fg]]->GetReturnType());
	}
	const size_t first_partial_agg_col = partial_names.size();
	for (size_t i = 0; i < agg_specs.size(); ++i) {
		const auto &sp = agg_specs[i];
		if (sp.kind == PartialAggSpec::COUNT_STAR || sp.kind == PartialAggSpec::COUNT_COL) {
			partial_names.push_back("__ja" + std::to_string(i));
			partial_types.push_back(LogicalType::BIGINT);
		} else if (sp.kind == PartialAggSpec::AVG_COL) {
			partial_names.push_back("__ja" + std::to_string(i) + "_sum");
			partial_types.push_back(sp.partial_sum_type);
			partial_names.push_back("__ja" + std::to_string(i) + "_cnt");
			partial_types.push_back(LogicalType::BIGINT);
		} else {
			partial_names.push_back("__ja" + std::to_string(i));
			partial_types.push_back(sp.orig_return_type);
		}
	}

	// Rewrite each fact MeshFragmentScan branch
	auto make_rewritten_branch = [&](size_t b, const MeshFragmentScanBindData &bbind) {
		vector<string> sel_parts;
		vector<string> grp_parts;
		size_t col_idx = 0;
		for (size_t k = 0; k < fact_join_keys.size(); ++k) {
			const string &ksql = branch_jk_sqls[b][k];
			grp_parts.push_back(SafeGroupBySql(ksql));
			sel_parts.push_back(ksql + " AS " + QuoteMeshSqlIdentifier(partial_names[col_idx++]));
		}
		for (size_t fg = 0; fg < fact_group_indices.size(); ++fg) {
			const string &gsql = branch_fg_sqls[b][fg];
			grp_parts.push_back(SafeGroupBySql(gsql));
			sel_parts.push_back(gsql + " AS " + QuoteMeshSqlIdentifier(partial_names[col_idx++]));
		}
		for (size_t i = 0; i < agg_specs.size(); ++i) {
			const auto &sp = agg_specs[i];
			const string filter_clause =
			    sp.has_filter ? (" FILTER (WHERE " + branch_filter_sqls[b][i] + ")") : "";
			switch (sp.kind) {
			case PartialAggSpec::COUNT_STAR:
				sel_parts.push_back("COUNT(*)" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[col_idx++]));
				break;
			case PartialAggSpec::COUNT_COL:
				sel_parts.push_back("COUNT(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[col_idx++]));
				break;
			case PartialAggSpec::SUM_COL:
				sel_parts.push_back("SUM(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[col_idx++]));
				break;
			case PartialAggSpec::MIN_COL:
				sel_parts.push_back("MIN(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[col_idx++]));
				break;
			case PartialAggSpec::MAX_COL:
				sel_parts.push_back("MAX(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[col_idx++]));
				break;
			case PartialAggSpec::AVG_COL:
				sel_parts.push_back("SUM(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[col_idx++]));
				sel_parts.push_back("COUNT(" + branch_arg_sqls[b][i] + ")" + filter_clause + " AS " +
				                    QuoteMeshSqlIdentifier(partial_names[col_idx++]));
				break;
			default:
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
		sql += " FROM (" + bbind.sql + ") AS __jagg GROUP BY ";
		for (size_t i = 0; i < grp_parts.size(); ++i) {
			if (i > 0) {
				sql += ", ";
			}
			sql += grp_parts[i];
		}
		new_bind->sql = std::move(sql);
		new_bind->est_rows = std::min<uint64_t>(bbind.est_rows, 1000);
		new_bind->est_bytes = new_bind->est_rows * 32;
		return MakeFragmentGetNoRemap(optimizer, std::move(new_bind));
	};

	if (fact_is_union) {
		auto &setop = join.children[fact_idx]->Cast<LogicalSetOperation>();
		for (size_t b = 0; b < num_branches; ++b) {
			const auto &bbind = setop.children[b]->Cast<LogicalGet>().bind_data->Cast<MeshFragmentScanBindData>();
			setop.children[b] = make_rewritten_branch(b, bbind);
		}
		setop.column_count = partial_types.size();
		setop.types = partial_types;
		setop.ResolveOperatorTypes();
	} else {
		const auto &fbind = join.children[fact_idx]->Cast<LogicalGet>().bind_data->Cast<MeshFragmentScanBindData>();
		join.children[fact_idx] = make_rewritten_branch(0, fbind);
	}

	const auto new_fact_bindings = join.children[fact_idx]->GetColumnBindings();

	// Update join projection map (clear fact side so all partial columns flow out) and join conditions
	if (fact_idx == 0) {
		join.left_projection_map.clear();
	} else {
		join.right_projection_map.clear();
	}
	join.filter_pushdown.reset();
	for (size_t k = 0; k < join.conditions.size(); ++k) {
		auto new_fk = make_uniq<BoundColumnRefExpression>(partial_types[k], new_fact_bindings[k]);
		if (fact_idx == 0) {
			join.conditions[k] = JoinCondition(std::move(new_fk), join.conditions[k].GetRHS().Copy(),
			                                   join.conditions[k].GetComparisonType());
		} else {
			join.conditions[k] = JoinCondition(join.conditions[k].GetLHS().Copy(), std::move(new_fk),
			                                   join.conditions[k].GetComparisonType());
		}
	}
	join.ResolveOperatorTypes();

	// Capture old agg bindings BEFORE modifying agg
	const auto old_agg_bindings = agg.GetColumnBindings();

	// Drop mid_projs chain if present (dim expressions now point straight at join's unchanged dim bindings)
	if (!mid_projs.empty()) {
		op->children[0] = std::move(mid_projs.back()->children[0]);
	}

	// Rebind agg.groups
	agg.groups.clear();
	size_t fg_cursor = 0;
	for (size_t i = 0; i < subst_groups.size(); ++i) {
		if (group_is_fact[i]) {
			const size_t col_pos = fact_join_keys.size() + fg_cursor++;
			agg.groups.push_back(
			    make_uniq<BoundColumnRefExpression>(partial_types[col_pos], new_fact_bindings[col_pos]));
		} else {
			agg.groups.push_back(std::move(subst_groups[i]));
		}
	}

	BuildCoordinatorPartialCombiners(context, optimizer, agg, op, root_op, agg_specs, new_fact_bindings,
	                                 partial_types, first_partial_agg_col, old_agg_bindings);
	return true;
}

void PushPartialAggBelowJoinRecursive(ClientContext &context, Optimizer &optimizer, unique_ptr<LogicalOperator> &op,
                                      LogicalOperator &root_op) {
	if (!op) {
		return;
	}
	for (auto &child : op->children) {
		PushPartialAggBelowJoinRecursive(context, optimizer, child, root_op);
	}
	TryPushPartialAggBelowJoin(context, optimizer, op, root_op);
}

// ---------------------------------------------------------------------------
// Step 6: Cross-Node Join Costing & Multi-Branch Semi-Join Reduction (OPT-6)
// ---------------------------------------------------------------------------

struct MeshFragmentTarget {
	LogicalGet *get = nullptr;
	string probe_col_sql;
};

bool CollectMeshFragmentsUnder(LogicalOperator &op, ColumnBinding binding, vector<MeshFragmentTarget> &out) {
	if (IsMeshFragmentGet(op)) {
		auto &get = op.Cast<LogicalGet>();
		const auto &bind = get.bind_data->Cast<MeshFragmentScanBindData>();
		const auto bindings = get.GetColumnBindings();
		for (size_t i = 0; i < bindings.size() && i < bind.column_names.size(); ++i) {
			if (bindings[i] == binding) {
				out.push_back({&get, QuoteMeshSqlIdentifier(bind.column_names[i])});
				return true;
			}
		}
		return false;
	}
	if (op.type == LogicalOperatorType::LOGICAL_PROJECTION && op.children.size() == 1) {
		auto &proj = op.Cast<LogicalProjection>();
		const auto pbindings = proj.GetColumnBindings();
		for (size_t i = 0; i < pbindings.size() && i < proj.expressions.size(); ++i) {
			if (pbindings[i] == binding &&
			    proj.expressions[i]->GetExpressionClass() == ExpressionClass::BOUND_COLUMN_REF) {
				return CollectMeshFragmentsUnder(
				    *op.children[0], proj.expressions[i]->Cast<BoundColumnRefExpression>().Binding(), out);
			}
		}
		return false;
	}
	if (op.type == LogicalOperatorType::LOGICAL_FILTER && op.children.size() == 1) {
		return CollectMeshFragmentsUnder(*op.children[0], binding, out);
	}
	if (op.type == LogicalOperatorType::LOGICAL_UNION) {
		auto &setop = op.Cast<LogicalSetOperation>();
		if (!setop.setop_all || setop.children.empty()) {
			return false;
		}
		const auto union_bindings = setop.GetColumnBindings();
		idx_t col_idx = DConstants::INVALID_INDEX;
		for (size_t i = 0; i < union_bindings.size(); ++i) {
			if (union_bindings[i] == binding) {
				col_idx = i;
				break;
			}
		}
		if (col_idx == DConstants::INVALID_INDEX) {
			return false;
		}
		const size_t before = out.size();
		for (auto &ch : setop.children) {
			const auto ch_bindings = ch->GetColumnBindings();
			if (col_idx >= ch_bindings.size() || !CollectMeshFragmentsUnder(*ch, ch_bindings[col_idx], out)) {
				out.resize(before);
				return false;
			}
		}
		return out.size() > before;
	}
	return false;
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
			const auto &cast_fn = cur->Cast<BoundFunctionExpression>();
			const auto &child = BoundCastExpression::Child(cast_fn);
			if (!(child.GetReturnType().IsIntegral() && cur->GetReturnType().IsIntegral())) {
				return nullptr;
			}
			cur = &child;
		}
		if (cur->GetExpressionClass() == ExpressionClass::BOUND_COLUMN_REF) {
			return &cur->Cast<BoundColumnRefExpression>();
		}
		return nullptr;
	};

	// Find an equality join condition and record its index (CRIT-01)
	const JoinCondition *eq_cond = nullptr;
	size_t eq_cond_idx = 0;
	const BoundColumnRefExpression *left_ref = nullptr;
	const BoundColumnRefExpression *right_ref = nullptr;
	for (size_t i = 0; i < join.conditions.size(); ++i) {
		const auto &cond = join.conditions[i];
		if (cond.IsComparison() && cond.GetComparisonType() == ExpressionType::COMPARE_EQUAL) {
			const auto *lr = unwrap_col_ref(cond.GetLHS());
			const auto *rr = unwrap_col_ref(cond.GetRHS());
			if (lr && rr) {
				eq_cond = &cond;
				eq_cond_idx = i;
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

	vector<MeshFragmentTarget> left_targets, right_targets;
	CollectMeshFragmentsUnder(*join.children[0], left_binding, left_targets);
	CollectMeshFragmentsUnder(*join.children[1], right_binding, right_targets);
	if (left_targets.empty() && right_targets.empty()) {
		return;
	}

	quack_mesh::JoinInput left_in, right_in;
	EstimateSubtreeStats(context, *join.children[0], left_in.stats, left_in.node_id);
	EstimateSubtreeStats(context, *join.children[1], right_in.stats, right_in.node_id);
	if (left_targets.size() == 1 && right_targets.size() == 1 && left_in.node_id == right_in.node_id) {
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
	const double c_l2c = route_cost(left_in.node_id, self_id, !left_targets.empty());
	const double c_c2l = route_cost(self_id, left_in.node_id, !left_targets.empty());
	const double c_r2c = route_cost(right_in.node_id, self_id, !right_targets.empty());
	const double c_c2r = route_cost(self_id, right_in.node_id, !right_targets.empty());
	const auto decision =
	    quack_mesh::ChooseJoinStrategyWithCosts(left_in, right_in, c_l2c, c_c2l, c_r2c, c_c2r, cfg);
	if (!decision.ok || decision.strategy == quack_mesh::JoinStrategy::PULL_BOTH) {
		return;
	}

	// Ensure build side is children[1] and probe side is children[0] (MeshFragmentScan(s))
	bool build_is_left = (decision.build_side == quack_mesh::JoinSideRole::LEFT);
	if (build_is_left && right_targets.empty()) {
		build_is_left = false;
	} else if (!build_is_left && left_targets.empty()) {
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
		std::swap(left_targets, right_targets);
	}

	if (left_targets.empty()) {
		return;
	}
	for (const auto &target : left_targets) {
		if (target.get->bind_data->Cast<MeshFragmentScanBindData>().semi_join_state) {
			return;
		}
	}

	// Re-align planned_strategy with the actual build side (e.g., if build_is_left was flipped because the other side
	// had no remote fragments, or if eager partial-agg lowered probe est_rows below a large local build table).
	const auto &actual_build_stats = build_is_left ? left_in.stats : right_in.stats;
	const uint64_t actual_build_ndv =
	    (actual_build_stats.ndv > 0) ? actual_build_stats.ndv : actual_build_stats.row_count;
	auto planned_strategy = decision.strategy;
	if (actual_build_stats.stats_known && actual_build_ndv > cfg.mesh_in_list_max) {
		planned_strategy = quack_mesh::JoinStrategy::BLOOM_SEMI_JOIN;
	} else if (build_is_left != (decision.build_side == quack_mesh::JoinSideRole::LEFT)) {
		planned_strategy = quack_mesh::JoinStrategy::RUNTIME_IN_FILTER;
	}

	const auto &build_key_expr = join.conditions[eq_cond_idx].GetRHS();
	auto sj_state = std::make_shared<MeshSemiJoinState>();
	sj_state->planned_strategy = planned_strategy;
	sj_state->mesh_in_list_max = cfg.mesh_in_list_max;
	sj_state->mesh_inline_limit = cfg.mesh_inline_limit;
	sj_state->key_type = build_key_expr.GetReturnType();
	// ALG-3: restrict int64 fast-path to types that fit losslessly in int64_t (avoid UBIGINT/HUGEINT overflow)
	sj_state->is_integral = IsSignedInt64CompatibleType(build_key_expr.GetReturnType());

	const auto frag_strategy = (planned_strategy == quack_mesh::JoinStrategy::BLOOM_SEMI_JOIN)
	                               ? quack_mesh::FragmentExecStrategy::BLOOM_SEMI_JOIN
	                           : (planned_strategy == quack_mesh::JoinStrategy::SHIP_SMALL_TO_LARGE)
	                               ? quack_mesh::FragmentExecStrategy::SHIP_SMALL_TO_LARGE
	                               : quack_mesh::FragmentExecStrategy::RUNTIME_IN_FILTER;

	for (const auto &target : left_targets) {
		auto &probe_bind = target.get->bind_data->Cast<MeshFragmentScanBindData>();
		probe_bind.semi_join_state = sj_state;
		probe_bind.semi_join_probe_col_sql = target.probe_col_sql;
		probe_bind.strategy = frag_strategy;
	}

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
	PruneEmptyUnionBranches(plan, *plan);
	CollapseSingleOwnerRecursive(input.context, input.optimizer, plan, *plan);
	PushFilterBelowUnionAllRecursive(input.optimizer, plan, *plan);
	PushUnionAllRecursive(input.context, input.optimizer, plan, *plan);
	PushUnionAllTopNRecursive(plan);
	PushPartialAggBelowJoinRecursive(input.context, input.optimizer, plan, *plan);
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
