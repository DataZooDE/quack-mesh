#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh/mesh_storage.hpp"
#include "quack_mesh/quack_transport.hpp"
#include "quack_mesh/transport_pool.hpp"
#include "quack_mesh/auth_bridge_core.hpp"
#include "quack_mesh/bloom.hpp"
#include "quack_mesh/cost_model.hpp"
#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/dns_naming.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/mdns_sd.hpp"
#include "quack_mesh/mesh_auth_bridge.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/tunnel_bridge.hpp"
#include "quack_mesh/tunnel_spec.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_macro_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/view_catalog_entry.hpp"
#include "duckdb/common/constants.hpp"
#include "duckdb/common/enums/database_modification_type.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/type_visitor.hpp"
#include "duckdb/common/types/column/column_data_collection.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/common/vector_operations/binary_executor.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/function/table_macro_function.hpp"
#include "duckdb/main/appender.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/prepared_statement.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/main/settings.hpp"
#include "duckdb/storage/data_table.hpp"
#include "duckdb/storage/statistics/base_statistics.hpp"
#include "duckdb/parser/common_table_expression_info.hpp"
#include "duckdb/parser/constraints/check_constraint.hpp"
#include "duckdb/parser/constraints/not_null_constraint.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/expression/subquery_expression.hpp"
#include "duckdb/parser/expression/window_expression.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/parser/parsed_data/drop_info.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/transaction/meta_transaction.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node/delete_query_node.hpp"
#include "duckdb/parser/query_node/insert_query_node.hpp"
#include "duckdb/parser/query_node/recursive_cte_node.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/query_node/set_operation_node.hpp"
#include "duckdb/parser/query_node/update_query_node.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/delete_statement.hpp"
#include "duckdb/parser/statement/insert_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/statement/update_statement.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"
#include "duckdb/parser/tableref/expressionlistref.hpp"
#include "duckdb/parser/tableref/joinref.hpp"
#include "duckdb/parser/tableref/subqueryref.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"
#include "duckdb/planner/binder.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <limits>
#include <map>
#include <memory>

namespace duckdb {

namespace {

using Json = nlohmann::json;

// ---------------------------------------------------------------------------
// Remote SQL Guard
// ---------------------------------------------------------------------------

/// Fail-closed check of remote SQL, run on the connection that will execute it. Only the constructs named here pass.
/// Every table name must resolve to a CTE in scope or to a user table or view of this node: the binder would try an
/// unresolved name as a file path or URL (replacement scan).
struct RemoteSqlGuard {
	MeshInstanceState &state;
	Connection &conn;
	const quack_mesh::EnvelopeKind kind;
	const string state_catalog;
	/// The mesh_tmp table of this write: the only target of WRITE_STAGE, readable by WRITE_COMMIT.
	const string stage_table;
	int depth = 0;
	vector<CatalogSearchEntry> active_search_path;
	string search_path_key;
	std::unordered_set<string> verified_safe_functions;
	std::unordered_set<string> verified_safe_tables;
	std::unordered_set<string> active_views;
	std::unordered_set<string> active_pack_macros;

	struct ScopedSearchPath {
		RemoteSqlGuard &guard;
		vector<CatalogSearchEntry> prev_path;
		string prev_key;
		ScopedSearchPath(RemoteSqlGuard &g, vector<CatalogSearchEntry> new_path, string new_key)
		    : guard(g), prev_path(std::move(g.active_search_path)), prev_key(std::move(g.search_path_key)) {
			guard.active_search_path = std::move(new_path);
			guard.search_path_key = std::move(new_key);
		}
		~ScopedSearchPath() {
			guard.active_search_path = std::move(prev_path);
			guard.search_path_key = std::move(prev_key);
		}
	};

	[[noreturn]] static void Deny(const string &what) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: %s is forbidden via remote mesh_exec", what);
	}

	/// One level of the recursion below. The parser accepts 50000 joins in one FROM, which would overflow the stack;
	/// the binder stops at 1000 levels too (max_expression_depth).
	struct Nesting {
		int &depth;
		explicit Nesting(int &depth_p) : depth(depth_p) {
			if (++depth > 1000) {
				Deny("a statement with more than 1000 nested parts");
			}
		}
		~Nesting() {
			--depth;
		}
	};

	/// Other attached databases are private to the owner.
	bool IsServedCatalog(const Identifier &catalog) {
		return catalog == Identifier(state_catalog) || catalog == DatabaseManager::GetDefaultDatabase(*conn.context);
	}

	void CheckFunctionMacroShadow(const string &schema, const string &name, CatalogType macro_type) {
		bool is_user_macro = false;
		conn.context->RunFunctionInTransaction([&]() {
			CatalogEntryRetriever retriever(*conn.context);
			const string target_schema = schema.empty() ? "main" : schema;
			const Identifier default_db = DatabaseManager::GetDefaultDatabase(*conn.context);
			const CatalogType fn_type =
			    (macro_type == CatalogType::TABLE_MACRO_ENTRY) ? CatalogType::TABLE_FUNCTION_ENTRY
			                                                   : CatalogType::SCALAR_FUNCTION_ENTRY;
			auto is_forbidden_entry = [](CatalogEntry &entry) -> bool {
				const string res_cat = StringUtil::Lower(entry.ParentCatalog().GetName().GetIdentifierName());
				const bool is_macro =
				    entry.type == CatalogType::MACRO_ENTRY || entry.type == CatalogType::TABLE_MACRO_ENTRY;
				return res_cat != "system" || (is_macro && !entry.internal);
			};
			// Probe temp.main, default_database, and state_catalog (DuckDB resolves TEMP MACRO and
			// default_database macros ahead of system built-ins).
			auto probe_macro = [&](const Identifier &cat_id, const Identifier &schema_id) -> bool {
				EntryLookupInfo lookup(macro_type, QualifiedName(cat_id, schema_id, Identifier(name)));
				auto entry = retriever.GetEntry(lookup, OnEntryNotFound::RETURN_NULL);
				return entry && !entry->internal;
			};
			if (probe_macro(Identifier(TEMP_CATALOG), Identifier(DEFAULT_SCHEMA)) ||
			    probe_macro(default_db, Identifier(target_schema)) ||
			    (!state_catalog.empty() && Identifier(state_catalog) != default_db &&
			     probe_macro(Identifier(state_catalog), Identifier(target_schema)))) {
				is_user_macro = true;
				return;
			}
			// When recursing into a view body, follow the view's own search path first so schema-local macros
			// (e.g. s.abs inside s.v) are caught identically to DuckDB's view binder.
			if (!active_search_path.empty()) {
				retriever.SetSearchPath(active_search_path);
				if (schema.empty()) {
					for (const auto &sp : active_search_path) {
						if (sp.GetSchema() == INVALID_SCHEMA) {
							continue;
						}
						EntryLookupInfo m_lookup(macro_type,
						                         QualifiedName(sp.GetCatalog(), sp.GetSchema(), Identifier(name)));
						auto m_entry = retriever.GetEntry(m_lookup, OnEntryNotFound::RETURN_NULL);
						if (m_entry && is_forbidden_entry(*m_entry)) {
							is_user_macro = true;
							return;
						}
						EntryLookupInfo f_lookup(fn_type,
						                         QualifiedName(sp.GetCatalog(), sp.GetSchema(), Identifier(name)));
						auto f_entry = retriever.GetEntry(f_lookup, OnEntryNotFound::RETURN_NULL);
						if (f_entry) {
							if (is_forbidden_entry(*f_entry)) {
								is_user_macro = true;
							}
							return;
						}
					}
				}
			}
			// Also follow DuckDB's real lookup path for scalar/table function entries, allowing
			// DuckDB's own built-in internal macros in system.main (nullif, if, split_part, list_sum, etc.).
			EntryLookupInfo fn_lookup(fn_type, QualifiedName(Identifier(), Identifier(schema), Identifier(name)));
			auto resolved = retriever.GetEntry(fn_lookup, OnEntryNotFound::RETURN_NULL);
			if (resolved && is_forbidden_entry(*resolved)) {
				is_user_macro = true;
			}
		});
		if (is_user_macro) {
			Deny("unapproved macro '" + name + "'");
		}
	}

	void CheckFunctionNameAndMacroShadow(const QualifiedName &qn, CatalogType macro_type, bool is_table_fn) {
		const string &name = qn.Name().GetIdentifierName();
		const string &cat = qn.Catalog().GetIdentifierName();
		const string &schema = qn.Schema().GetIdentifierName();
		const string lower_cat = StringUtil::Lower(cat);
		const string lower_schema = StringUtil::Lower(schema);
		if ((!lower_cat.empty() && lower_cat != "system") || (!lower_schema.empty() && lower_schema != "main")) {
			Deny((is_table_fn ? "table function '" : "function '") + qn.ToString() + "'");
		}
		const string lower_name = StringUtil::Lower(name);
		const bool allowed = is_table_fn ? quack_mesh::IsAllowedRemoteMeshTableFunction(lower_name)
		                                 : quack_mesh::IsAllowedRemoteMeshFunction(lower_name);
		if (!allowed) {
			Deny((is_table_fn ? "table function '" : "function '") + name + "'");
		}
		if (lower_cat != "system") {
			const string fn_key = search_path_key + "|" + (is_table_fn ? "T:" : "S:") + lower_schema + "." + lower_name;
			if (verified_safe_functions.find(fn_key) == verified_safe_functions.end()) {
				CheckFunctionMacroShadow(schema, name, macro_type);
				verified_safe_functions.insert(fn_key);
			}
		}
	}

	void CheckExpression(const ParsedExpression &expr, const identifier_set_t &ctes) {
		const auto expr_class = expr.GetExpressionClass();
		if (expr_class == ExpressionClass::CONSTANT || expr_class == ExpressionClass::COLUMN_REF ||
		    expr_class == ExpressionClass::PARAMETER) {
			return;
		}
		Nesting nesting(depth);
		if (expr_class == ExpressionClass::FUNCTION) {
			CheckFunctionNameAndMacroShadow(expr.Cast<FunctionExpression>().GetQualifiedName(),
			                                CatalogType::MACRO_ENTRY, false);
		} else if (expr_class == ExpressionClass::WINDOW) {
			// BaseSelectBinder::BindWindowExpression resolves WINDOW names via SCALAR_FUNCTION_ENTRY and expands
			// MACRO_ENTRY bodies into FunctionExpressions, so validate WINDOW names identically to FUNCTION.
			CheckFunctionNameAndMacroShadow(expr.Cast<WindowExpression>().GetQualifiedName(),
			                                CatalogType::MACRO_ENTRY, false);
		} else if (expr_class == ExpressionClass::SUBQUERY) {
			CheckQuery(*expr.Cast<SubqueryExpression>().Subquery()->node, ctes);
		}
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { CheckExpression(child, ctes); });
	}

	void CheckExpression(const unique_ptr<ParsedExpression> &expr, const identifier_set_t &ctes) {
		if (expr) {
			CheckExpression(*expr, ctes);
		}
	}

	void CheckExpressions(const vector<unique_ptr<ParsedExpression>> &exprs, const identifier_set_t &ctes) {
		for (const auto &expr : exprs) {
			CheckExpression(expr, ctes);
		}
	}

	void CheckTableName(const QualifiedName &name, const identifier_set_t &ctes) {
		if (name.Schema().empty() && name.Catalog().empty() && ctes.count(name.Name()) > 0) {
			return;
		}
		const string qkey = search_path_key + "|" + StringUtil::Lower(name.ToString());
		if (verified_safe_tables.count(qkey) > 0) {
			return;
		}
		bool allowed = false;
		unique_ptr<QueryNode> view_query_copy;
		string view_key;
		vector<CatalogSearchEntry> view_search_path;
		conn.context->RunFunctionInTransaction([&]() {
			CatalogEntryRetriever retriever(*conn.context);
			if (!active_search_path.empty()) {
				retriever.SetSearchPath(active_search_path);
			}
			EntryLookupInfo lookup(CatalogType::TABLE_ENTRY, Binder::BindTableName(retriever, name));
			auto entry = retriever.GetEntry(lookup, OnEntryNotFound::RETURN_NULL);
			if (!entry || entry->internal || !IsServedCatalog(entry->ParentCatalog().GetName())) {
				return;
			}
			const string schema = StringUtil::Lower(entry->ParentSchema().name.GetIdentifierName());
			const string table = StringUtil::Lower(entry->name.GetIdentifierName());
			if (schema == "mesh_tmp") {
				allowed = kind == quack_mesh::EnvelopeKind::WRITE_COMMIT &&
				          (table == stage_table || StringUtil::StartsWith(table, stage_table + "_"));
				return;
			}
			if (schema == "_quack_mesh") {
				return;
			}
			if (entry->type == CatalogType::TABLE_ENTRY) {
				allowed = true;
			} else if (entry->type == CatalogType::VIEW_ENTRY) {
				auto &view = entry->Cast<ViewCatalogEntry>();
				if (view.query && view.query->node) {
					view_key = StringUtil::Lower(entry->ParentSchema().GetQualifiedName(entry->name).ToString());
					// Mirror Binder::GetSearchPath(view.ParentCatalog(), view.ParentSchema().GetSchemaPath(), true)
					// exactly, including the INVALID_SCHEMA sentinel for schema-qualified catalog lookups.
					const auto &vcat_name = view.ParentCatalog().GetName();
					const auto vschema_path = view.ParentSchema().GetSchemaPath();
					if (!vschema_path.empty()) {
						view_search_path.push_back(CatalogSearchEntry::FromSchemaPath(vcat_name, vschema_path));
					}
					auto vdef = view.ParentCatalog().GetDefaultSchema();
					if (vdef && vschema_path.empty() && !vdef->empty()) {
						view_search_path.emplace_back(vcat_name, *vdef);
					}
					view_search_path.emplace_back(vcat_name, INVALID_SCHEMA, true);
					view_query_copy = view.query->node->Copy();
					allowed = true;
				}
			}
		});
		if (!allowed) {
			throw InvalidInputException("MESH_AUTHZ_DENIED: table '%s' does not exist or is not served to the mesh",
			                            name.ToString());
		}
		if (view_query_copy) {
			if (!active_views.insert(view_key).second) {
				Deny("recursive view '" + name.ToString() + "'");
			}
			try {
				ScopedSearchPath scoped_sp(*this, std::move(view_search_path), view_key);
				CheckQuery(*view_query_copy, {});
			} catch (...) {
				active_views.erase(view_key);
				throw;
			}
			active_views.erase(view_key);
		}
		verified_safe_tables.insert(qkey);
	}

	/// Checks the target of INSERT and CREATE TABLE, which need not exist yet.
	void CheckWriteTarget(const QualifiedName &name) {
		bool allowed = false;
		conn.context->RunFunctionInTransaction([&]() {
			CatalogEntryRetriever retriever(*conn.context);
			const auto target = Binder::BindTableName(retriever, name);
			const string schema = StringUtil::Lower(target.Schema().GetIdentifierName());
			const string table = StringUtil::Lower(target.Name().GetIdentifierName());
			if (!target.Catalog().empty() && !IsServedCatalog(target.Catalog())) {
				return;
			}
			if (kind == quack_mesh::EnvelopeKind::WRITE_STAGE) {
				allowed = schema == "mesh_tmp" && table == stage_table;
			} else {
				allowed = !IsInternalMeshSchema(schema) && !StringUtil::StartsWith(table, "_quack_mesh");
			}
		});
		if (!allowed) {
			throw InvalidInputException("MESH_AUTHZ_DENIED: remote write to table '%s' is forbidden", name.ToString());
		}
	}

	bool TryCheckApprovedPackTableMacro(const QualifiedName &qn) {
		if (kind != quack_mesh::EnvelopeKind::QUERY) {
			return false;
		}
		const string &name = qn.Name().GetIdentifierName();
		const string &schema = qn.Schema().GetIdentifierName();
		const string &cat = qn.Catalog().GetIdentifierName();
		if (schema.empty()) {
			return false;
		}
		const string lower_cat = StringUtil::Lower(cat);
		const string lower_schema = StringUtil::Lower(schema);
		if (lower_cat == "temp" || lower_cat == "system") {
			return false;
		}
		if (!lower_cat.empty() && !IsServedCatalog(qn.Catalog())) {
			return false;
		}

		if (!HasMeshPackMacroChecker(state)) {
			return false;
		}

		bool shadowed = false;
		bool resolved = false;
		string resolved_cat;
		string resolved_schema;
		string resolved_name;
		vector<unique_ptr<QueryNode>> body_copies;
		vector<unique_ptr<ParsedExpression>> default_param_copies;

		conn.context->RunFunctionInTransaction([&]() {
			CatalogEntryRetriever retriever(*conn.context);
			if (!active_search_path.empty()) {
				retriever.SetSearchPath(active_search_path);
			}
			// Block TEMP macro shadowing (both temp.main.<name> and temp.<schema>.<name>).
			auto probe_temp = [&](const Identifier &temp_schema) -> bool {
				EntryLookupInfo t_lookup(CatalogType::TABLE_MACRO_ENTRY,
				                         QualifiedName(Identifier(TEMP_CATALOG), temp_schema, Identifier(name)));
				auto t_entry = retriever.GetEntry(t_lookup, OnEntryNotFound::RETURN_NULL);
				return t_entry && !t_entry->internal;
			};
			if (probe_temp(Identifier(DEFAULT_SCHEMA)) || probe_temp(Identifier(schema))) {
				shadowed = true;
				return;
			}
			EntryLookupInfo lookup(CatalogType::TABLE_MACRO_ENTRY, qn);
			auto entry = retriever.GetEntry(lookup, OnEntryNotFound::RETURN_NULL);
			if (!entry || entry->type != CatalogType::TABLE_MACRO_ENTRY || entry->internal) {
				return;
			}
			const string e_cat = entry->ParentCatalog().GetName().GetIdentifierName();
			if (StringUtil::Lower(e_cat) == "temp" || !IsServedCatalog(entry->ParentCatalog().GetName())) {
				return;
			}
			resolved_cat = e_cat;
			resolved_schema = entry->ParentSchema().name.GetIdentifierName();
			resolved_name = entry->name.GetIdentifierName();
			auto &macro_entry = entry->Cast<TableMacroCatalogEntry>();
			if (macro_entry.macros.empty()) {
				return;
			}
			for (const auto &mf : macro_entry.macros) {
				if (!mf || mf->type != MacroType::TABLE_MACRO) {
					return;
				}
				auto &tmf = mf->Cast<TableMacroFunction>();
				if (!tmf.query_node) {
					return;
				}
				body_copies.push_back(tmf.query_node->Copy());
				for (const auto &dp : mf->default_parameters) {
					if (dp.second) {
						default_param_copies.push_back(dp.second->Copy());
					}
				}
			}
			resolved = true;
		});

		if (shadowed) {
			Deny("shadowed table macro '" + qn.ToString() + "'");
		}
		if (!resolved) {
			return false;
		}
		bool has_checker = false;
		if (!InvokeMeshPackMacroChecker(state, resolved_cat, resolved_schema, resolved_name, has_checker) ||
		    !has_checker) {
			return false;
		}
		const string macro_key = StringUtil::Lower(resolved_cat + "." + resolved_schema + "." + resolved_name);
		if (!active_pack_macros.insert(macro_key).second) {
			Deny("recursive table macro '" + qn.ToString() + "'");
		}
		try {
			// Mirror DuckDB's table-macro binder (bind_table_function.cpp:432-447): inherit the
			// caller's active search path rather than switching to the macro's schema.
			for (auto &dp_expr : default_param_copies) {
				CheckExpression(*dp_expr, {});
			}
			for (auto &body : body_copies) {
				if (TryApprovePackTrampolineBody(*body, resolved_cat, resolved_schema, resolved_name)) {
					continue;
				}
				CheckQuery(*body, {});
			}
		} catch (...) {
			active_pack_macros.erase(macro_key);
			throw;
		}
		active_pack_macros.erase(macro_key);
		return true;
	}

	bool TryApprovePackTrampolineBody(QueryNode &body, const string &resolved_cat, const string &resolved_schema,
	                                  const string &resolved_name) {
		if (!HasMeshPackMacroTrampolineChecker(state)) {
			return false;
		}
		if (body.type != QueryNodeType::SELECT_NODE || !body.cte_map.map.empty() || !body.modifiers.empty()) {
			return false;
		}
		auto &select = body.Cast<SelectNode>();
		if (select.where_clause || !select.groups.group_expressions.empty() || select.having || select.qualify ||
		    select.sample) {
			return false;
		}
		if (select.select_list.size() != 1 || !select.select_list[0] ||
		    select.select_list[0]->GetExpressionClass() != ExpressionClass::STAR) {
			return false;
		}
		if (!select.from_table || select.from_table->type != TableReferenceType::TABLE_FUNCTION) {
			return false;
		}
		const auto &tf_ref = select.from_table->Cast<TableFunctionRef>();
		if (tf_ref.subquery || !tf_ref.function ||
		    tf_ref.function->GetExpressionClass() != ExpressionClass::FUNCTION) {
			return false;
		}
		const auto &fn_expr = tf_ref.function->Cast<FunctionExpression>();
		const auto &fn_qn = fn_expr.GetQualifiedName();
		if (!fn_qn.Catalog().empty() || !fn_qn.Schema().empty()) {
			return false;
		}
		const string &fn_name = fn_qn.Name().GetIdentifierName();
		vector<const ParsedExpression *> args;
		for (const auto &c : fn_expr.Children()) {
			args.push_back(&c);
		}
		if (args.size() != 2 && args.size() != 3) {
			return false;
		}
		if (args[0]->GetExpressionClass() != ExpressionClass::CONSTANT ||
		    args[1]->GetExpressionClass() != ExpressionClass::CONSTANT) {
			return false;
		}
		const Value v0 = args[0]->Cast<ConstantExpression>().GetLiteral().ToValue();
		const Value v1 = args[1]->Cast<ConstantExpression>().GetLiteral().ToValue();
		if (v0.IsNull() || v1.IsNull() || v0.type().id() != LogicalTypeId::VARCHAR ||
		    v1.type().id() != LogicalTypeId::VARCHAR) {
			return false;
		}
		const string arg0 = v0.ToString();
		const string arg1 = v1.ToString();
		bool has_checker = false;
		if (!InvokeMeshPackMacroTrampolineChecker(state, resolved_cat, resolved_schema, resolved_name, fn_name, arg0,
		                                          arg1, has_checker) ||
		    !has_checker) {
			return false;
		}
		// Reject TEMP or user-defined table-macro / function shadowing of the trampoline function itself,
		// following both fixed high-priority schemas and the active search path, and require the resolved
		// TABLE_FUNCTION_ENTRY to be an internal system entry.
		bool shadowed = false;
		conn.context->RunFunctionInTransaction([&]() {
			CatalogEntryRetriever retriever(*conn.context);
			const Identifier default_db = DatabaseManager::GetDefaultDatabase(*conn.context);
			auto is_forbidden_entry = [](CatalogEntry &entry) -> bool {
				const string res_cat = StringUtil::Lower(entry.ParentCatalog().GetName().GetIdentifierName());
				const bool is_macro =
				    entry.type == CatalogType::MACRO_ENTRY || entry.type == CatalogType::TABLE_MACRO_ENTRY;
				return res_cat != "system" || !entry.internal || is_macro;
			};
			auto probe = [&](const Identifier &cat_id, const Identifier &schema_id) -> bool {
				EntryLookupInfo lookup(CatalogType::TABLE_MACRO_ENTRY,
				                       QualifiedName(cat_id, schema_id, Identifier(fn_name)));
				auto entry = retriever.GetEntry(lookup, OnEntryNotFound::RETURN_NULL);
				return entry && !entry->internal;
			};
			if (probe(Identifier(TEMP_CATALOG), Identifier(DEFAULT_SCHEMA)) ||
			    probe(Identifier(TEMP_CATALOG), Identifier(resolved_schema)) ||
			    probe(default_db, Identifier(DEFAULT_SCHEMA)) ||
			    probe(default_db, Identifier(resolved_schema)) ||
			    (!state_catalog.empty() && Identifier(state_catalog) != default_db &&
			     (probe(Identifier(state_catalog), Identifier(DEFAULT_SCHEMA)) ||
			      probe(Identifier(state_catalog), Identifier(resolved_schema))))) {
				shadowed = true;
				return;
			}
			if (!active_search_path.empty()) {
				retriever.SetSearchPath(active_search_path);
				for (const auto &sp : active_search_path) {
					if (sp.GetSchema() == INVALID_SCHEMA) {
						continue;
					}
					EntryLookupInfo m_lookup(CatalogType::TABLE_MACRO_ENTRY,
					                         QualifiedName(sp.GetCatalog(), sp.GetSchema(), Identifier(fn_name)));
					auto m_entry = retriever.GetEntry(m_lookup, OnEntryNotFound::RETURN_NULL);
					if (m_entry && is_forbidden_entry(*m_entry)) {
						shadowed = true;
						return;
					}
					EntryLookupInfo f_lookup(CatalogType::TABLE_FUNCTION_ENTRY,
					                         QualifiedName(sp.GetCatalog(), sp.GetSchema(), Identifier(fn_name)));
					auto f_entry = retriever.GetEntry(f_lookup, OnEntryNotFound::RETURN_NULL);
					if (f_entry && is_forbidden_entry(*f_entry)) {
						shadowed = true;
						return;
					}
				}
			}
			EntryLookupInfo sp_macro_lookup(CatalogType::TABLE_MACRO_ENTRY,
			                                QualifiedName(Identifier(), Identifier(), Identifier(fn_name)));
			auto sp_macro = retriever.GetEntry(sp_macro_lookup, OnEntryNotFound::RETURN_NULL);
			if (sp_macro && is_forbidden_entry(*sp_macro)) {
				shadowed = true;
				return;
			}
			EntryLookupInfo fn_lookup(CatalogType::TABLE_FUNCTION_ENTRY,
			                          QualifiedName(Identifier(), Identifier(), Identifier(fn_name)));
			auto fn_entry = retriever.GetEntry(fn_lookup, OnEntryNotFound::RETURN_NULL);
			if (!fn_entry || fn_entry->type != CatalogType::TABLE_FUNCTION_ENTRY || is_forbidden_entry(*fn_entry)) {
				shadowed = true;
			}
		});
		if (shadowed) {
			Deny("shadowed trampoline table function '" + fn_name + "'");
		}
		CheckExpression(*select.select_list[0], {});
		if (args.size() == 3) {
			CheckExpression(*args[2], {});
		}
		return true;
	}

	void CheckTableRef(TableRef &ref, const identifier_set_t &ctes) {
		Nesting nesting(depth);
		switch (ref.type) {
		case TableReferenceType::BASE_TABLE: {
			auto &table = ref.Cast<BaseTableRef>();
			CheckTableName(table.GetQualifiedName(), ctes);
			if (table.at_clause) {
				CheckExpression(table.at_clause->ExpressionMutable(), ctes);
			}
			break;
		}
		case TableReferenceType::SUBQUERY:
			CheckQuery(*ref.Cast<SubqueryRef>().subquery->node, ctes);
			break;
		case TableReferenceType::JOIN: {
			auto &join = ref.Cast<JoinRef>();
			switch (join.ref_type) {
			case JoinRefType::REGULAR:
			case JoinRefType::NATURAL:
			case JoinRefType::CROSS:
			case JoinRefType::POSITIONAL:
			case JoinRefType::ASOF:
			case JoinRefType::DEPENDENT:
			case JoinRefType::NEAREST:
				break;
			default:
				Deny("join type in FROM clause");
			}
			CheckTableRef(*join.left, ctes);
			CheckTableRef(*join.right, ctes);
			CheckExpression(join.condition, ctes);
			CheckExpression(join.ranking_expression, ctes);
			CheckExpressions(join.duplicate_eliminated_columns, ctes);
			break;
		}
		case TableReferenceType::TABLE_FUNCTION: {
			const auto &tf_ref = ref.Cast<TableFunctionRef>();
			if (tf_ref.subquery) {
				Deny("table function subquery");
			}
			const auto &function = *tf_ref.function;
			const auto &fn_expr = function.Cast<FunctionExpression>();
			const auto &qn = fn_expr.GetQualifiedName();
			const string lower_cat = StringUtil::Lower(qn.Catalog().GetIdentifierName());
			const string lower_schema = StringUtil::Lower(qn.Schema().GetIdentifierName());
			const bool is_qualified_pack_candidate =
			    (!lower_cat.empty() && lower_cat != "system") || (!lower_schema.empty() && lower_schema != "main");
			if (!(is_qualified_pack_candidate && TryCheckApprovedPackTableMacro(qn))) {
				CheckFunctionNameAndMacroShadow(qn, CatalogType::TABLE_MACRO_ENTRY, true);
			}
			// Enumerate only the table function's argument expressions (do not re-check the table function name
			// against the scalar allowlist, which previously rejected json_each/json_tree).
			ParsedExpressionIterator::EnumerateChildren(
			    function, [&](const ParsedExpression &child) { CheckExpression(child, ctes); });
			break;
		}
		case TableReferenceType::EXPRESSION_LIST:
			for (const auto &row : ref.Cast<ExpressionListRef>().values) {
				CheckExpressions(row, ctes);
			}
			break;
		case TableReferenceType::EMPTY_FROM:
			break;
		default:
			Deny("FROM clause '" + ref.ToString() + "'");
		}
	}

	/// Checks the CTEs of `node` and returns the names that are in scope for the node itself. A CTE sees only the ones
	/// before it, so `WITH "x.csv" AS (FROM "x.csv") ...` still reads (and is refused as) a file.
	identifier_set_t CheckCtes(QueryNode &node, identifier_set_t ctes) {
		for (auto &cte : node.cte_map.map) {
			CheckExpressions(cte.second->key_targets, ctes);
			CheckExpressions(cte.second->payload_aggregates, ctes);
			CheckQuery(*cte.second->query_node, ctes);
			ctes.insert(cte.first);
		}
		return ctes;
	}

	/// Accepts reads only: a CTE body can also be an INSERT, UPDATE, DELETE, MERGE or COPY node.
	void CheckQuery(QueryNode &node, const identifier_set_t &outer_ctes) {
		Nesting nesting(depth);
		auto ctes = CheckCtes(node, outer_ctes);
		switch (node.type) {
		case QueryNodeType::SELECT_NODE: {
			auto &select = node.Cast<SelectNode>();
			CheckExpressions(select.select_list, ctes);
			if (select.from_table) {
				CheckTableRef(*select.from_table, ctes);
			}
			CheckExpression(select.where_clause, ctes);
			CheckExpressions(select.groups.group_expressions, ctes);
			CheckExpression(select.having, ctes);
			CheckExpression(select.qualify, ctes);
			break;
		}
		case QueryNodeType::SET_OPERATION_NODE:
			for (auto &child : node.Cast<SetOperationNode>().children) {
				CheckQuery(*child, ctes);
			}
			break;
		case QueryNodeType::RECURSIVE_CTE_NODE: {
			auto &recursive = node.Cast<RecursiveCTENode>();
			CheckQuery(*recursive.left, ctes);
			ctes.insert(recursive.ctename);
			CheckQuery(*recursive.right, ctes);
			CheckExpressions(recursive.key_targets, ctes);
			break;
		}
		default:
			Deny("a statement other than SELECT inside a query");
		}
		ParsedExpressionIterator::EnumerateQueryNodeModifiers(
		    node, [&](unique_ptr<ParsedExpression> &expr) { CheckExpression(expr, ctes); });
	}

	void CheckSetInfo(const unique_ptr<UpdateSetInfo> &set_info, const identifier_set_t &ctes) {
		if (set_info) {
			CheckExpressions(set_info->expressions, ctes);
			CheckExpression(set_info->condition, ctes);
		}
	}

	void CheckInsert(InsertQueryNode &node) {
		CheckWriteTarget(node.qualified_name);
		const auto ctes = CheckCtes(node, {});
		if (node.select_statement) {
			CheckQuery(*node.select_statement->node, ctes);
		}
		CheckExpressions(node.returning_list, ctes);
		if (node.on_conflict_info) {
			CheckSetInfo(node.on_conflict_info->set_info, ctes);
			CheckExpression(node.on_conflict_info->condition, ctes);
		}
	}

	void CheckUpdate(UpdateQueryNode &node) {
		const auto ctes = CheckCtes(node, {});
		CheckTableRef(*node.table, {});
		if (node.from_table) {
			CheckTableRef(*node.from_table, ctes);
		}
		CheckSetInfo(node.set_info, ctes);
		CheckExpressions(node.returning_list, ctes);
	}

	void CheckDelete(DeleteQueryNode &node) {
		const auto ctes = CheckCtes(node, {});
		CheckTableRef(*node.table, {});
		for (auto &ref : node.using_clauses) {
			CheckTableRef(*ref, ctes);
		}
		CheckExpression(node.condition, ctes);
		CheckExpressions(node.returning_list, ctes);
	}

	void CheckCreateTable(CreateTableInfo &info) {
		CheckWriteTarget(info.GetQualifiedName());
		if (info.query) {
			CheckQuery(*info.query->node, {});
		}
		for (const auto &column : info.columns.Logical()) {
			if (column.Generated()) {
				CheckExpression(column.GeneratedExpression(), {});
			} else if (column.HasDefaultValue()) {
				CheckExpression(column.DefaultValue(), {});
			}
		}
		for (const auto &constraint : info.constraints) {
			if (constraint->type == ConstraintType::CHECK) {
				CheckExpression(constraint->Cast<CheckConstraint>().expression, {});
			}
		}
		CheckExpressions(info.partition_keys, {});
		CheckExpressions(info.sort_keys, {});
		for (const auto &opt : info.options) {
			CheckExpression(opt.second, {});
		}
	}

	void CheckStatements(const vector<unique_ptr<SQLStatement>> &statements) {
		const bool is_query = kind == quack_mesh::EnvelopeKind::QUERY;
		const bool is_stage = kind == quack_mesh::EnvelopeKind::WRITE_STAGE;
		if (statements.empty() || (is_query && statements.size() != 1)) {
			throw InvalidInputException("MESH_AUTHZ_DENIED: remote QUERY only permits a single SELECT statement and "
			                            "remote writes require at least one statement");
		}
		for (const auto &stmt : statements) {
			if (is_query && stmt->type == StatementType::SELECT_STATEMENT) {
				CheckQuery(*stmt->Cast<SelectStatement>().node, {});
			} else if (!is_query && stmt->type == StatementType::INSERT_STATEMENT) {
				CheckInsert(*stmt->Cast<InsertStatement>().node);
			} else if (!is_query && stmt->type == StatementType::CREATE_STATEMENT &&
			           stmt->Cast<CreateStatement>().info->type == CatalogType::TABLE_ENTRY) {
				CheckCreateTable(stmt->Cast<CreateStatement>().info->Cast<CreateTableInfo>());
			} else if (!is_query && !is_stage && stmt->type == StatementType::UPDATE_STATEMENT) {
				CheckUpdate(*stmt->Cast<UpdateStatement>().node);
			} else if (!is_query && !is_stage && stmt->type == StatementType::DELETE_STATEMENT) {
				CheckDelete(*stmt->Cast<DeleteStatement>().node);
			} else {
				throw InvalidInputException("MESH_AUTHZ_DENIED: statement type not permitted via remote mesh_exec");
			}
		}
	}

	void Check(const string &sql) {
		Parser parser(Parser::GetBuiltinParser());
		parser.ParseQuery(sql);
		CheckStatements(parser.statements);
	}
};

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
	const bool peer_disable_ssl = EffectiveLinkDisableSsl(state, peer);
	string q = BuildQuackQueryCall(peer.uri, inner, peer_disable_ssl, peer.outbound_token);

	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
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
// Structured Error Preservation for Multi-Hop Relays (BUG-12 F8)
// ---------------------------------------------------------------------------

bool IsStructuredMeshError(const string &msg) {
	return msg.find("MESH_WRITE_DENIED") != string::npos || msg.find("MESH_WRITE_ERROR") != string::npos ||
	       msg.find("MESH_AUTHZ_DENIED") != string::npos || msg.find("MESH_AUTHN_FAILED") != string::npos ||
	       msg.find("MESH_REVOKED") != string::npos || msg.find("MESH_SCHEMA_CHANGED") != string::npos ||
	       msg.find("MESH_QUERY_ERROR") != string::npos || msg.find("MESH_DEADLINE") != string::npos ||
	       msg.find("MESH_STREAM_ABORTED") != string::npos || msg.find("MESH_BAD_SIGNATURE") != string::npos ||
	       msg.find("MESH_MALFORMED") != string::npos || msg.find("MESH_MISROUTED") != string::npos ||
	       msg.find("MESH_LOOP") != string::npos || msg.find("MESH_TTL_EXCEEDED") != string::npos ||
	       msg.find("MESH_OVERLOADED") != string::npos || msg.find("MESH_NOT_READY") != string::npos ||
	       msg.find("MESH_TX_NOT_FOUND") != string::npos || msg.find("MESH_TX_EXPIRED") != string::npos ||
	       msg.find("MESH_TX_ABORTED") != string::npos || msg.find("MESH_TX_MANIFEST_MISMATCH") != string::npos ||
	       msg.find("MESH_TX_BUSY") != string::npos ||
	       msg.find("MESH_COMMIT_UNKNOWN") != string::npos || msg.find("MESH_MULTI_NODE_WRITE") != string::npos;
}

string ExtractCleanMeshError(const string &raw) {
	string out = SanitizeMeshError(raw);
	const auto line_pos = out.find("\n\nLINE ");
	if (line_pos != string::npos) {
		const string tail = out.substr(line_pos);
		if (tail.find("mesh_exec(") != string::npos || tail.find("quack_query(") != string::npos) {
			out.resize(line_pos);
		}
	}
	static constexpr const char *kInvalidPrefix = "Invalid Input Error: ";
	const size_t prefix_len = std::strlen(kInvalidPrefix);
	while (out.size() > prefix_len && out.compare(0, prefix_len, kInvalidPrefix) == 0) {
		out.erase(0, prefix_len);
	}
	return out;
}

[[noreturn]] void ThrowRelayDownstreamError(const MeshInstanceState &state, const string &next_hop_id, size_t hop,
                                            int64_t total_rows, const string &err_msg) {
	if (IsStructuredMeshError(err_msg)) {
		throw InvalidInputException("%s", ExtractCleanMeshError(err_msg));
	}
	if (total_rows > 0 || err_msg.find("Transferred a partial file") != string::npos) {
		throw InvalidInputException("MESH_STREAM_ABORTED(%s, hop=%llu): %s", next_hop_id,
		                            static_cast<unsigned long long>(hop), ExtractCleanMeshError(err_msg));
	}
	throw InvalidInputException("MESH_LINK_DOWN(%s->%s): %s", state.node_id, next_hop_id,
	                            ExtractCleanMeshError(err_msg));
}

bool TryPopulateStaticEnvelopeSchema(quack_mesh::EnvelopeKind kind, vector<LogicalType> &return_types,
                                     vector<Identifier> &names) {
	switch (kind) {
	case quack_mesh::EnvelopeKind::PAIR_HELLO:
	case quack_mesh::EnvelopeKind::PAIR_STATUS:
		return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
		                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
		names = {"status", "inviter_id", "inviter_pubkey", "peer_link_token", "initial_lsdb", "message"};
		return true;
	case quack_mesh::EnvelopeKind::PING:
		return_types = {LogicalType::VARCHAR, LogicalType::BIGINT, LogicalType::BIGINT};
		names = {"responder", "hop", "ts_ms"};
		return true;
	case quack_mesh::EnvelopeKind::LSDB_DELTA:
		return_types = {LogicalType::VARCHAR};
		names = {"lsdb_sync_json"};
		return true;
	case quack_mesh::EnvelopeKind::TRACE:
		return_types = {LogicalType::VARCHAR, LogicalType::INTEGER, LogicalType::INTEGER, LogicalType::VARCHAR,
		                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BIGINT,
		                LogicalType::BIGINT,  LogicalType::BIGINT,  LogicalType::BIGINT,  LogicalType::BIGINT,
		                LogicalType::VARCHAR};
		names = {"qid", "attempt", "hop",   "node", "role",  "peer_in", "peer_out",
		         "t0",  "t_first", "t_end", "rows", "bytes", "error"};
		return true;
	case quack_mesh::EnvelopeKind::CATALOG:
		return_types = {LogicalType::VARCHAR};
		names = {"catalog_json"};
		return true;
	case quack_mesh::EnvelopeKind::STATS:
		return_types = {LogicalType::VARCHAR};
		names = {"stats_json"};
		return true;
	case quack_mesh::EnvelopeKind::WRITE:
	case quack_mesh::EnvelopeKind::WRITE_STAGE:
	case quack_mesh::EnvelopeKind::WRITE_COMMIT:
		return_types = {LogicalType::BIGINT};
		names = {"rows"};
		return true;
	case quack_mesh::EnvelopeKind::TX_BEGIN:
	case quack_mesh::EnvelopeKind::TX_COMMIT:
	case quack_mesh::EnvelopeKind::TX_ROLLBACK:
		return_types = {LogicalType::VARCHAR};
		names = {"status"};
		return true;
	case quack_mesh::EnvelopeKind::QUERY:
		return false;
	}
	return false;
}

// ---------------------------------------------------------------------------
// Owner-Side Leased Multi-Statement Transaction Manager (Wave 3 Feature C)
// ---------------------------------------------------------------------------

string HexEncodeTxSha256(const std::array<uint8_t, quack_mesh::kSha256DigestBytes> &digest) {
	static constexpr char kHex[] = "0123456789abcdef";
	string out;
	out.reserve(digest.size() * 2);
	for (uint8_t b : digest) {
		out.push_back(kHex[(b >> 4) & 0x0F]);
		out.push_back(kHex[b & 0x0F]);
	}
	return out;
}

string ComputeTxPrincipalKey(const MeshInstanceState &state, const quack_mesh::Envelope &env,
                             const MeshAuthResult &auth) {
	if (state.auth_mode != "quack_oauth") {
		return "";
	}
	if (!auth.principal.empty()) {
		return "sub:" + auth.principal;
	}
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> digest{};
	quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(env.principal.data()), env.principal.size(), digest);
	return "tok:" + HexEncodeTxSha256(digest);
}

constexpr int64_t kOwnerTxOutcomeRetentionMs = 60000;
constexpr size_t kMaxOwnerTxOutcomeEntries = 4096;
constexpr size_t kMaxRolledBackTxTombstonesPerOrigin = 256;
constexpr size_t kMaxRolledBackTxTombstoneOrigins = 4096;
constexpr size_t kMaxTxStreamSpoolBytes = 64ULL * 1024ULL * 1024ULL;
constexpr int64_t kMaxOwnerDeadlineMs = 600000;

void InvokeTxTestHook(MeshInstanceState &state, const string &stage, const string &tx_id) {
	std::function<void(const string &, const string &)> hook;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		hook = state.test_tx_hook;
	}
	if (hook) {
		hook(stage, tx_id);
	}
}

int64_t ComputeEffectiveOwnerDeadlineMs(ClientContext &context, int64_t env_deadline_ms,
                                        const MeshOwnerTxSession *sess = nullptr) {
	// M7: Clamp incoming owner envelope deadlines to a bounded horizon and (for in-tx ops)
	// never allow an operation deadline to outlive the transaction's max_lifetime_ms cap.
	const int64_t now_ms = NowEpochMs();
	const int64_t max_horizon_ms = std::max<int64_t>(GetMeshQueryTimeoutMs(context), kMaxOwnerDeadlineMs);
	int64_t eff = now_ms + max_horizon_ms;
	if (env_deadline_ms > 0) {
		eff = std::min(eff, env_deadline_ms);
	}
	if (sess && sess->created_ms > 0 && sess->max_lifetime_ms > 0) {
		eff = std::min(eff, sess->created_ms + sess->max_lifetime_ms);
	}
	return eff;
}

string MakeTxWriteLogKey(const string &origin, const string &principal_key, const string &tx_id) {
	// L9: Length-prefixed key binding durable write_log(-99) records strictly to (origin, principal_key, tx_id).
	return "tx:" + std::to_string(origin.size()) + ":" + origin + ":" + std::to_string(principal_key.size()) + ":" +
	       principal_key + ":" + tx_id;
}

bool AppendWriteLogRowInActiveTx(Connection &conn, const string &state_catalog, const string &qid, int32_t batch,
                                 int64_t applied_at_ms, int64_t rows, string &err_out) {
	// B5 + M8: Append internal write_log row directly inside the active transaction via DuckDB's
	// InternalAppender without running SQL through user binder/optimizer hooks and without marking
	// the user connection with HostConnectionMarker.
	try {
		auto &ctx = *conn.context;
		ctx.RunFunctionInTransaction([&]() {
			auto &cat = Catalog::GetCatalog(ctx, Identifier(state_catalog));
			MetaTransaction::Get(ctx).ModifyDatabase(cat.GetAttached(), DatabaseModificationType::INSERT_DATA);
			auto &tbl = cat.GetEntry<TableCatalogEntry>(
			    ctx, QualifiedName(Identifier(state_catalog), Identifier("_quack_mesh"), Identifier("write_log")));
			DataChunk row_chunk;
			row_chunk.Initialize(Allocator::Get(ctx), tbl.GetTypes(), 1);
			row_chunk.data[0].SetValue(0, Value(qid));
			row_chunk.data[1].SetValue(0, Value::INTEGER(batch));
			row_chunk.data[2].SetValue(0, Value::TIMESTAMP(Timestamp::FromEpochMs(applied_at_ms)));
			row_chunk.data[3].SetValue(0, Value::BIGINT(rows));
			row_chunk.SetCardinalityUnsafe(1);
			InternalAppender appender(ctx, tbl);
			appender.AppendDataChunk(row_chunk);
			appender.Close();
		});
		return true;
	} catch (std::exception &ex) {
		err_out = ex.what();
		return false;
	}
}

void DropMeshTmpTableInActiveTx(Connection &conn, const string &state_catalog, const string &table_name) {
	// M8: Drop internal mesh_tmp staging table directly via Catalog::DropEntry inside the active
	// transaction so strict host SQL binders denying internal schemas do not break TX_COMMIT/WRITE_COMMIT.
	try {
		auto &ctx = *conn.context;
		ctx.RunFunctionInTransaction([&]() {
			auto &cat = Catalog::GetCatalog(ctx, Identifier(state_catalog));
			MetaTransaction::Get(ctx).ModifyDatabase(cat.GetAttached(), DatabaseModificationType::DROP_CATALOG_ENTRY);
			DropInfo info;
			info.type = CatalogType::TABLE_ENTRY;
			info.if_not_found = OnEntryNotFound::RETURN_NULL;
			info.SetQualifiedName(Identifier(state_catalog), Identifier("mesh_tmp"), Identifier(table_name));
			cat.DropEntry(ctx, info);
		});
	} catch (...) {
	}
}

void CloseAndResetStreamNoThrow(unique_ptr<QueryResult> &stream) {
	if (stream) {
		try {
			stream->Close();
		} catch (...) {
		}
		stream.reset();
	}
}

void CloseAndResetStreamNoThrow(unique_ptr<QueryResultStream<ChunkFormat>> &stream) {
	if (stream) {
		try {
			stream->Close();
		} catch (...) {
		}
		stream.reset();
	}
}

/// B1 + B2 + M6: Thread-agnostic, deadline-aware, cooperatively preempting transaction gate.
/// Never holds an OS mutex across blocking operations or streaming Fetch() chunks.
/// If a 2nd op arrives while an in-tx streaming SELECT is open, it waits only for !chunk_fetching,
/// drains remaining chunks into ctrl->spooled up to kMaxTxStreamSpoolBytes (64 MiB), cleanly closes
/// the read-only stream (preserving tx_conn's DuckDB transaction), detaches active_stream, and proceeds.
class ScopedTxOpGate {
public:
	ScopedTxOpGate() = default;
	~ScopedTxOpGate() {
		Release();
	}
	ScopedTxOpGate(const ScopedTxOpGate &) = delete;
	ScopedTxOpGate &operator=(const ScopedTxOpGate &) = delete;

	void Acquire(MeshInstanceState &state, const std::shared_ptr<MeshOwnerTxSession> &sess, int64_t deadline_ms,
	             bool allow_committing = false) {
		D_ASSERT(!sess_);
		std::unique_lock<std::mutex> lk(sess->gate_mu);
		while (sess->op_busy) {
			if (!allow_committing && sess->closing.load(std::memory_order_acquire)) {
				throw InvalidInputException("MESH_TX_ABORTED: transaction '%s' is closing on '%s'", sess->tx_id,
				                            state.node_id);
			}
			if (deadline_ms > 0) {
				const int64_t rem = deadline_ms - NowEpochMs();
				if (rem <= 0) {
					throw InvalidInputException("MESH_DEADLINE: timed out waiting for transaction gate");
				}
				sess->gate_cv.wait_for(lk, std::chrono::milliseconds(std::min<int64_t>(rem, 25)));
			} else {
				sess->gate_cv.wait_for(lk, std::chrono::milliseconds(25));
			}
		}
		if (!allow_committing && sess->closing.load(std::memory_order_acquire)) {
			throw InvalidInputException("MESH_TX_ABORTED: transaction '%s' is closing on '%s'", sess->tx_id,
			                            state.node_id);
		}
		sess->op_busy = true;
		sess_ = sess;

		while (sess->active_stream) {
			auto ctrl = sess->active_stream;
			while (ctrl->chunk_fetching) {
				if (!allow_committing && sess->closing.load(std::memory_order_acquire)) {
					lk.unlock();
					Release();
					throw InvalidInputException("MESH_TX_ABORTED: transaction '%s' is closing on '%s'", sess->tx_id,
					                            state.node_id);
				}
				if (deadline_ms > 0) {
					const int64_t rem = deadline_ms - NowEpochMs();
					if (rem <= 0) {
						lk.unlock();
						Release();
						throw InvalidInputException("MESH_DEADLINE: timed out waiting for active stream chunk");
					}
					ctrl->fetch_cv.wait_for(lk, std::chrono::milliseconds(std::min<int64_t>(rem, 25)));
				} else {
					ctrl->fetch_cv.wait_for(lk, std::chrono::milliseconds(25));
				}
			}
			if (sess->active_stream != ctrl) {
				continue;
			}
			if (!ctrl->stream || ctrl->stream_closed || ctrl->revoked) {
				sess->active_stream.reset();
				ctrl->fetch_cv.notify_all();
				sess->gate_cv.notify_all();
				break;
			}

			// Exclusively drain ctrl->stream outside gate_mu so Interrupt()/closing are never blocked.
			ctrl->chunk_fetching = true;
			lk.unlock();

			bool drained_ok = false;
			bool hit_cap = false;
			bool hit_closing = false;
			bool hit_deadline = false;
			string drain_err;
			unique_ptr<ColumnDataCollection> spooled;
			size_t spooled_bytes = 0;

			Connection *raw_conn = nullptr;
			{
				std::lock_guard<std::mutex> cguard(sess->conn_mu);
				raw_conn = sess->tx_conn.get();
			}
			ScopedDeadlineWatchdog drain_wd;
			if (raw_conn && deadline_ms > 0) {
				drain_wd.Arm(state, raw_conn, deadline_ms);
			}
			try {
				spooled = make_uniq<ColumnDataCollection>(Allocator::DefaultAllocator(), ctrl->stream->GetTypes());
				while (true) {
					if (!allow_committing && sess->closing.load(std::memory_order_acquire)) {
						hit_closing = true;
						break;
					}
					if (drain_wd.Triggered() || (deadline_ms > 0 && NowEpochMs() >= deadline_ms)) {
						hit_deadline = true;
						break;
					}
					auto chunk = ctrl->stream->Fetch();
					if (drain_wd.Triggered() || (deadline_ms > 0 && NowEpochMs() >= deadline_ms)) {
						hit_deadline = true;
						break;
					}
					if (ctrl->stream->HasError()) {
						drain_err = ctrl->stream->GetError();
						break;
					}
					if (!chunk || chunk->size() == 0) {
						drained_ok = true;
						break;
					}
					spooled_bytes += chunk->GetAllocationSize();
					if (spooled_bytes > kMaxTxStreamSpoolBytes || spooled->SizeInBytes() > kMaxTxStreamSpoolBytes) {
						hit_cap = true;
						break;
					}
					spooled->Append(*chunk);
					if (spooled->SizeInBytes() > kMaxTxStreamSpoolBytes) {
						hit_cap = true;
						break;
					}
				}
			} catch (std::exception &ex) {
				if (drain_wd.Triggered() || (deadline_ms > 0 && NowEpochMs() >= deadline_ms)) {
					hit_deadline = true;
				} else {
					drain_err = ex.what();
				}
			}
			drain_wd.Reset();
			// Close read-only SELECT stream WITHOUT calling tx_conn->Interrupt() so explicit DuckDB
			// transaction on tx_conn remains 100% valid even when hitting the 64 MiB spool cap!
			CloseAndResetStreamNoThrow(ctrl->stream);

			lk.lock();
			ctrl->stream_closed = true;
			ctrl->chunk_fetching = false;
			if (sess->active_stream == ctrl) {
				sess->active_stream.reset();
			}
			if (drained_ok) {
				ctrl->spooled = std::move(spooled);
				ctrl->spooled_offset = 0;
				ctrl->spooled_complete = true;
			} else if (hit_closing) {
				ctrl->revoked = true;
				if (ctrl->revoke_error.empty()) {
					ctrl->revoke_error = "MESH_TX_ABORTED: transaction aborted";
				}
			} else if (hit_cap) {
				ctrl->revoked = true;
				ctrl->revoke_error =
				    "MESH_TX_BUSY: active transaction stream exceeded 64 MiB spool limit while preempted";
			} else if (hit_deadline) {
				ctrl->revoked = true;
				ctrl->revoke_error = "MESH_TX_BUSY: preempting active transaction stream exceeded deadline";
			} else {
				ctrl->revoked = true;
				ctrl->revoke_error = drain_err.empty() ? "MESH_QUERY_ERROR: stream failed during preemption"
				                                       : ("MESH_QUERY_ERROR: " + drain_err);
			}
			ctrl->fetch_cv.notify_all();
			sess->gate_cv.notify_all();

			if (hit_closing) {
				lk.unlock();
				Release();
				throw InvalidInputException("MESH_TX_ABORTED: transaction '%s' is closing on '%s'", sess->tx_id,
				                            state.node_id);
			}
			if (hit_deadline) {
				lk.unlock();
				Release();
				throw InvalidInputException("MESH_DEADLINE: query deadline exceeded while preempting stream");
			}
			break;
		}
	}

	void Release() {
		if (!sess_) {
			return;
		}
		{
			std::lock_guard<std::mutex> lk(sess_->gate_mu);
			sess_->op_busy = false;
		}
		sess_->gate_cv.notify_all();
		sess_.reset();
	}

private:
	std::shared_ptr<MeshOwnerTxSession> sess_;
};

void InterruptAndRollbackTxSession(const std::shared_ptr<MeshOwnerTxSession> &session,
                                   const string &abort_reason = "MESH_TX_ABORTED: transaction aborted",
                                   bool force_committing = false) {
	if (!session) {
		return;
	}
	// B4: Never interrupt a COMMITTING session during teardown/reaping; wait for it to finish cleanly!
	if (!force_committing) {
		std::unique_lock<std::mutex> slk(session->state_mu);
		if (session->tx_state == MeshTxSessionState::COMMITTING) {
			session->state_cv.wait(slk, [&]() { return session->tx_state != MeshTxSessionState::COMMITTING; });
			return;
		}
		if (session->tx_state == MeshTxSessionState::COMMITTED) {
			return;
		}
	}

	session->closing.store(true, std::memory_order_release);
	auto interrupt_conn = [&]() {
		std::lock_guard<std::mutex> conn_guard(session->conn_mu);
		if (session->tx_conn) {
			try {
				session->tx_conn->Interrupt();
			} catch (...) {
			}
		}
	};

	std::shared_ptr<MeshTxStreamController> stream_to_close;
	{
		std::unique_lock<std::mutex> glk(session->gate_mu);
		if (session->active_stream) {
			session->active_stream->revoked = true;
			if (session->active_stream->revoke_error.empty()) {
				session->active_stream->revoke_error = abort_reason;
			}
		}
		while (session->op_busy || (session->active_stream && session->active_stream->chunk_fetching)) {
			glk.unlock();
			// B2 + M10: Re-interrupt periodically while waiting so an interrupt arriving right before
			// Query()/Fetch() starts is never lost, and never wait for a paused client!
			interrupt_conn();
			glk.lock();
			if (!session->op_busy && (!session->active_stream || !session->active_stream->chunk_fetching)) {
				break;
			}
			if (session->active_stream && session->active_stream->chunk_fetching) {
				auto ctrl = session->active_stream;
				ctrl->fetch_cv.wait_for(glk, std::chrono::milliseconds(15));
			} else {
				session->gate_cv.wait_for(glk, std::chrono::milliseconds(15));
			}
		}
		if (!force_committing) {
			std::lock_guard<std::mutex> slk(session->state_mu);
			if (session->tx_state == MeshTxSessionState::COMMITTED) {
				return;
			}
		}
		session->op_busy = true;
		if (session->active_stream) {
			stream_to_close = std::move(session->active_stream);
			stream_to_close->revoked = true;
			if (stream_to_close->revoke_error.empty()) {
				stream_to_close->revoke_error = abort_reason;
			}
			stream_to_close->stream_closed = true;
		}
	}

	if (stream_to_close) {
		CloseAndResetStreamNoThrow(stream_to_close->stream);
		stream_to_close->fetch_cv.notify_all();
	}
	{
		unique_ptr<Connection> conn_to_drop;
		{
			std::lock_guard<std::mutex> conn_guard(session->conn_mu);
			if (!session->closed && session->tx_conn) {
				session->closed = true;
				conn_to_drop = std::move(session->tx_conn);
			}
		}
		if (conn_to_drop) {
			try {
				conn_to_drop->Query("ROLLBACK");
			} catch (...) {
			}
			conn_to_drop.reset();
		}
	}
	{
		std::lock_guard<std::mutex> state_guard(session->state_mu);
		if (session->tx_state == MeshTxSessionState::ACTIVE ||
		    session->tx_state == MeshTxSessionState::COMMITTING) {
			session->tx_state = MeshTxSessionState::ABORTED;
			if (session->commit_error.empty()) {
				session->commit_error = abort_reason;
			}
			session->finished_ms = NowEpochMs();
		}
		session->state_cv.notify_all();
	}
	{
		std::lock_guard<std::mutex> glk(session->gate_mu);
		session->op_busy = false;
	}
	session->gate_cv.notify_all();
}

void RecordFinishedTxOutcomeLocked(MeshInstanceState &state, const string &tx_id) {
	// L9: Enforce bounded FIFO retention of COMMITTED/ABORTED outcome entries in active_txs.
	state.finished_tx_order.push_back(tx_id);
	while (state.finished_tx_order.size() > kMaxOwnerTxOutcomeEntries) {
		const string oldest_id = std::move(state.finished_tx_order.front());
		state.finished_tx_order.pop_front();
		auto it = state.active_txs.find(oldest_id);
		if (it != state.active_txs.end() && it->second) {
			MeshTxSessionState st;
			{
				std::lock_guard<std::mutex> sguard(it->second->state_mu);
				st = it->second->tx_state;
			}
			if (st == MeshTxSessionState::COMMITTED || st == MeshTxSessionState::ABORTED) {
				state.active_txs.erase(it);
			}
		}
	}
}

void PruneOriginTombstonesLocked(MeshOriginTxTombstones &bucket, int64_t now_ms) {
	while (!bucket.fifo.empty()) {
		const auto &front = bucket.fifo.front();
		auto mit = bucket.by_tx_id.find(front.first);
		if (mit == bucket.by_tx_id.end() || mit->second != front.second) {
			bucket.fifo.pop_front();
			continue;
		}
		if ((now_ms - front.second) >= kOwnerTxOutcomeRetentionMs) {
			bucket.by_tx_id.erase(mit);
			bucket.fifo.pop_front();
		} else {
			break;
		}
	}
}

bool HasRolledBackTxTombstoneLocked(MeshInstanceState &state, const string &origin, const string &tx_id,
                                    int64_t now_ms) {
	auto oit = state.rolled_back_tx_tombstones.find(origin);
	if (oit == state.rolled_back_tx_tombstones.end()) {
		return false;
	}
	PruneOriginTombstonesLocked(oit->second, now_ms);
	if (oit->second.by_tx_id.empty()) {
		state.rolled_back_tx_tombstones.erase(oit);
		return false;
	}
	return oit->second.by_tx_id.count(tx_id) > 0;
}

void RecordRolledBackTxTombstoneLocked(MeshInstanceState &state, const string &origin, const string &tx_id,
                                       int64_t now_ms) {
	// L9: Per-origin FIFO tombstone buckets so one origin cannot evict another origin's tombstones.
	if (state.rolled_back_tx_tombstones.find(origin) == state.rolled_back_tx_tombstones.end() &&
	    state.rolled_back_tx_tombstones.size() >= kMaxRolledBackTxTombstoneOrigins) {
		for (auto it = state.rolled_back_tx_tombstones.begin(); it != state.rolled_back_tx_tombstones.end();) {
			PruneOriginTombstonesLocked(it->second, now_ms);
			if (it->second.by_tx_id.empty()) {
				it = state.rolled_back_tx_tombstones.erase(it);
			} else {
				++it;
			}
		}
		if (state.rolled_back_tx_tombstones.size() >= kMaxRolledBackTxTombstoneOrigins) {
			// Evict the origin whose newest tombstone is oldest.
			auto oldest_it = state.rolled_back_tx_tombstones.begin();
			int64_t oldest_ts = std::numeric_limits<int64_t>::max();
			for (auto it = state.rolled_back_tx_tombstones.begin(); it != state.rolled_back_tx_tombstones.end(); ++it) {
				const int64_t ts = it->second.fifo.empty() ? 0 : it->second.fifo.back().second;
				if (ts < oldest_ts) {
					oldest_ts = ts;
					oldest_it = it;
				}
			}
			state.rolled_back_tx_tombstones.erase(oldest_it);
		}
	}
	auto &bucket = state.rolled_back_tx_tombstones[origin];
	PruneOriginTombstonesLocked(bucket, now_ms);
	while (bucket.by_tx_id.size() >= kMaxRolledBackTxTombstonesPerOrigin && !bucket.fifo.empty()) {
		const auto front = bucket.fifo.front();
		bucket.fifo.pop_front();
		auto mit = bucket.by_tx_id.find(front.first);
		if (mit != bucket.by_tx_id.end() && mit->second == front.second) {
			bucket.by_tx_id.erase(mit);
		}
	}
	bucket.by_tx_id[tx_id] = now_ms;
	bucket.fifo.emplace_back(tx_id, now_ms);
}

class ScopedTxInFlightGuard {
public:
	ScopedTxInFlightGuard() = default;
	ScopedTxInFlightGuard(MeshInstanceState *state, std::shared_ptr<MeshOwnerTxSession> sess)
	    : state_(state), sess_(std::move(sess)) {
	}
	~ScopedTxInFlightGuard() {
		Reset();
	}
	ScopedTxInFlightGuard(const ScopedTxInFlightGuard &) = delete;
	ScopedTxInFlightGuard &operator=(const ScopedTxInFlightGuard &) = delete;
	ScopedTxInFlightGuard(ScopedTxInFlightGuard &&other) noexcept
	    : state_(other.state_), sess_(std::move(other.sess_)) {
		other.state_ = nullptr;
	}
	ScopedTxInFlightGuard &operator=(ScopedTxInFlightGuard &&other) noexcept {
		if (this != &other) {
			Reset();
			state_ = other.state_;
			sess_ = std::move(other.sess_);
			other.state_ = nullptr;
		}
		return *this;
	}

	void Reset() {
		if (state_ && sess_) {
			const int64_t now_ms = NowEpochMs();
			std::lock_guard<std::mutex> guard(state_->active_txs_mu);
			if (sess_->in_flight > 0) {
				sess_->in_flight--;
			}
			sess_->last_activity_ms = now_ms;
		}
		state_ = nullptr;
		sess_.reset();
	}

private:
	MeshInstanceState *state_ = nullptr;
	std::shared_ptr<MeshOwnerTxSession> sess_;
};

void ReapExpiredOwnerTxs(MeshInstanceState &state) {
	const int64_t now_ms = NowEpochMs();
	vector<std::pair<std::shared_ptr<MeshOwnerTxSession>, string>> expired;
	{
		std::lock_guard<std::mutex> guard(state.active_txs_mu);
		for (auto it = state.active_txs.begin(); it != state.active_txs.end();) {
			auto &sess = it->second;
			if (!sess) {
				it = state.active_txs.erase(it);
				continue;
			}
			MeshTxSessionState st;
			int64_t finished_ms = 0;
			{
				std::lock_guard<std::mutex> sguard(sess->state_mu);
				st = sess->tx_state;
				finished_ms = sess->finished_ms;
			}
			if (st == MeshTxSessionState::COMMITTING) {
				++it;
				continue;
			}
			if (st == MeshTxSessionState::COMMITTED || st == MeshTxSessionState::ABORTED) {
				if ((now_ms - finished_ms) >= kOwnerTxOutcomeRetentionMs) {
					it = state.active_txs.erase(it);
				} else {
					++it;
				}
				continue;
			}
			// M7: max_lifetime_ms ALWAYS applies even when in_flight > 0!
			// H7: in_flight > 0 exempts ONLY from idle lease_timeout_ms!
			const bool lifetime_expired = (now_ms - sess->created_ms) >= sess->max_lifetime_ms;
			const bool idle_expired =
			    (sess->in_flight == 0) && ((now_ms - sess->last_activity_ms) >= sess->lease_timeout_ms);
			if (lifetime_expired || idle_expired) {
				expired.emplace_back(std::move(sess),
				                     lifetime_expired ? "MESH_TX_EXPIRED: transaction exceeded maximum lifetime"
				                                      : "MESH_TX_EXPIRED: transaction lease expired");
				it = state.active_txs.erase(it);
			} else {
				++it;
			}
		}
		while (!state.finished_tx_order.empty() &&
		       state.active_txs.find(state.finished_tx_order.front()) == state.active_txs.end()) {
			state.finished_tx_order.pop_front();
		}
		for (auto it = state.rolled_back_tx_tombstones.begin(); it != state.rolled_back_tx_tombstones.end();) {
			PruneOriginTombstonesLocked(it->second, now_ms);
			if (it->second.by_tx_id.empty()) {
				it = state.rolled_back_tx_tombstones.erase(it);
			} else {
				++it;
			}
		}
	}
	for (auto &entry : expired) {
		InterruptAndRollbackTxSession(entry.first, entry.second);
	}
}

void TxReaperLoop(std::shared_ptr<MeshTxReaperShared> self) {
	while (true) {
		if (self->stop.load(std::memory_order_acquire)) {
			break;
		}
		uint64_t seen_epoch = 0;
		{
			std::lock_guard<std::mutex> lock(self->mu);
			if (self->stop.load(std::memory_order_acquire)) {
				break;
			}
			seen_epoch = self->wake_epoch;
		}

		auto db_pin = self->db_weak.lock();
		if (!db_pin) {
			break;
		}

		int64_t wait_ms = -1;
		{
			auto &state = GetMeshState(*db_pin);
			bool should_reap = false;
			bool has_entries = false;
			int64_t earliest_expiry = std::numeric_limits<int64_t>::max();
			const int64_t now_ms = NowEpochMs();
			{
				std::lock_guard<std::mutex> tx_lock(state.active_txs_mu);
				has_entries = !state.active_txs.empty() || !state.rolled_back_tx_tombstones.empty();
				for (const auto &kv : state.active_txs) {
					const auto &sess = kv.second;
					if (!sess) {
						should_reap = true;
						break;
					}
					MeshTxSessionState st;
					int64_t finished_ms = 0;
					{
						std::lock_guard<std::mutex> sguard(sess->state_mu);
						st = sess->tx_state;
						finished_ms = sess->finished_ms;
					}
					if (st == MeshTxSessionState::ACTIVE) {
						const int64_t life_exp = sess->created_ms + sess->max_lifetime_ms;
						if (life_exp <= now_ms) {
							should_reap = true;
							break;
						}
						if (sess->in_flight > 0) {
							earliest_expiry = std::min(earliest_expiry, std::min(life_exp, now_ms + 200));
							continue;
						}
						const int64_t idle_exp = sess->last_activity_ms + sess->lease_timeout_ms;
						const int64_t exp = std::min(idle_exp, life_exp);
						if (exp <= now_ms) {
							should_reap = true;
							break;
						}
						earliest_expiry = std::min(earliest_expiry, exp);
					} else if (st == MeshTxSessionState::COMMITTING) {
						earliest_expiry = std::min(earliest_expiry, now_ms + 200);
					} else {
						const int64_t evict_at = finished_ms + kOwnerTxOutcomeRetentionMs;
						if (evict_at <= now_ms) {
							should_reap = true;
							break;
						}
						earliest_expiry = std::min(earliest_expiry, evict_at);
					}
				}
				if (!should_reap) {
					for (const auto &kv : state.rolled_back_tx_tombstones) {
						if (!kv.second.fifo.empty()) {
							const int64_t evict_at = kv.second.fifo.front().second + kOwnerTxOutcomeRetentionMs;
							if (evict_at <= now_ms) {
								should_reap = true;
								break;
							}
							earliest_expiry = std::min(earliest_expiry, evict_at);
						}
					}
				}
			}
			if (should_reap) {
				ReapExpiredOwnerTxs(state);
				wait_ms = 0;
			} else if (has_entries && earliest_expiry < std::numeric_limits<int64_t>::max()) {
				wait_ms = std::clamp<int64_t>(earliest_expiry - now_ms, 10, 200);
			}
		}

		// C1: Drop db_pin BEFORE sleeping. If reaping closed the last tx_conn keeping
		// DatabaseInstance alive, db_pin.reset() triggers ~DatabaseInstance() -> ~MeshTxReaper(),
		// which detaches this thread cleanly and sets self->stop = true.
		db_pin.reset();
		if (self->stop.load(std::memory_order_acquire)) {
			break;
		}
		if (wait_ms == 0) {
			continue;
		}

		std::unique_lock<std::mutex> lock(self->mu);
		if (self->stop.load(std::memory_order_acquire)) {
			break;
		}
		if (self->wake_epoch != seen_epoch) {
			continue;
		}
		if (wait_ms < 0) {
			self->cv.wait(lock, [&]() {
				return self->stop.load(std::memory_order_acquire) || self->wake_epoch != seen_epoch;
			});
		} else {
			self->cv.wait_for(lock, std::chrono::milliseconds(wait_ms), [&]() {
				return self->stop.load(std::memory_order_acquire) || self->wake_epoch != seen_epoch;
			});
		}
	}
}

void EnsureTxReaperStarted(DatabaseInstance &db, MeshInstanceState &state) {
	auto self = state.tx_reaper.shared;
	if (!self) {
		return;
	}
	{
		std::lock_guard<std::mutex> lock(self->mu);
		if (self->stop.load(std::memory_order_acquire)) {
			return;
		}
		if (self->db_weak.expired()) {
			self->db_weak = db.shared_from_this();
		}
		if (!self->started) {
			self->worker = std::thread(TxReaperLoop, self);
			self->started = true;
		}
		self->wake_epoch++;
	}
	self->cv.notify_one();
}

void StopTxReaper(MeshInstanceState &state) {
	auto self = state.tx_reaper.shared;
	if (!self) {
		return;
	}
	std::thread to_join;
	{
		std::lock_guard<std::mutex> lock(self->mu);
		self->stop.store(true, std::memory_order_release);
		self->started = false;
		if (self->worker.joinable()) {
			to_join = std::move(self->worker);
		}
	}
	self->cv.notify_all();
	if (to_join.joinable()) {
		if (to_join.get_id() == std::this_thread::get_id()) {
			to_join.detach();
		} else {
			to_join.join();
		}
	}
}

std::shared_ptr<MeshOwnerTxSession> LookupAndAcquireOwnerTxSession(MeshInstanceState &state, const string &tx_id,
                                                                   const string &origin, const string &principal_key,
                                                                   ScopedTxInFlightGuard &guard_out) {
	ReapExpiredOwnerTxs(state);
	const int64_t now_ms = NowEpochMs();
	std::shared_ptr<MeshOwnerTxSession> sess;
	std::shared_ptr<MeshOwnerTxSession> expired_sess;
	string err_msg;
	{
		std::lock_guard<std::mutex> guard(state.active_txs_mu);
		auto it = state.active_txs.find(tx_id);
		if (it == state.active_txs.end() || !it->second) {
			if (HasRolledBackTxTombstoneLocked(state, origin, tx_id, now_ms)) {
				err_msg = StringUtil::Format("MESH_TX_ABORTED: transaction '%s' was rolled back on '%s'", tx_id,
				                             state.node_id);
			} else {
				err_msg = StringUtil::Format("MESH_TX_NOT_FOUND: transaction '%s' not found or expired on '%s'", tx_id,
				                             state.node_id);
			}
		} else {
			auto candidate = it->second;
			if (candidate->origin != origin || candidate->principal_key != principal_key) {
				err_msg = StringUtil::Format("MESH_AUTHZ_DENIED: transaction '%s' does not belong to caller '%s'",
				                             tx_id, origin);
			} else {
				MeshTxSessionState st;
				string commit_err;
				{
					std::lock_guard<std::mutex> sguard(candidate->state_mu);
					st = candidate->tx_state;
					commit_err = candidate->commit_error;
				}
				if (st == MeshTxSessionState::ABORTED || candidate->closing.load(std::memory_order_acquire)) {
					err_msg = commit_err.empty()
					              ? StringUtil::Format("MESH_TX_ABORTED: transaction '%s' was aborted on '%s'", tx_id,
					                                   state.node_id)
					              : commit_err;
				} else if (st != MeshTxSessionState::ACTIVE) {
					err_msg = StringUtil::Format("MESH_TX_NOT_FOUND: transaction '%s' is no longer active on '%s'",
					                             tx_id, state.node_id);
				} else if ((now_ms - candidate->created_ms) >= candidate->max_lifetime_ms) {
					// M7: Reap unconditionally on max_lifetime_ms expiry even if in_flight > 0.
					expired_sess = std::move(candidate);
					state.active_txs.erase(it);
					err_msg = StringUtil::Format("MESH_TX_EXPIRED: transaction '%s' exceeded maximum lifetime on '%s'",
					                             tx_id, state.node_id);
				} else if (candidate->in_flight == 0 &&
				           (now_ms - candidate->last_activity_ms) >= candidate->lease_timeout_ms) {
					expired_sess = std::move(candidate);
					state.active_txs.erase(it);
					err_msg = StringUtil::Format("MESH_TX_NOT_FOUND: transaction '%s' expired on '%s'", tx_id,
					                             state.node_id);
				} else {
					candidate->in_flight++;
					candidate->last_activity_ms = now_ms;
					sess = std::move(candidate);
				}
			}
		}
	}
	if (expired_sess) {
		InterruptAndRollbackTxSession(expired_sess, "MESH_TX_EXPIRED: transaction expired");
	}
	if (!err_msg.empty()) {
		throw InvalidInputException("%s", err_msg);
	}
	guard_out = ScopedTxInFlightGuard(&state, sess);
	return sess;
}

// ---------------------------------------------------------------------------
// mesh_exec TableFunction (Streaming Relay + Owner Execution)
// ---------------------------------------------------------------------------

struct PendingRelayStream {
	std::mutex mu;
	unique_ptr<Connection> conn;
	unique_ptr<QueryResult> res;
	std::shared_ptr<void> pool_lease;
	int64_t t0_ms = 0;

	~PendingRelayStream() {
		if (conn) {
			try {
				conn->Interrupt();
			} catch (...) {
			}
		}
		res.reset();
		conn.reset();
		pool_lease.reset();
	}
};

struct MeshExecBindData : public TableFunctionData {
	quack_mesh::Envelope env;
	bool is_relay = false;
	string next_hop_id;
	string next_hop_uri;
	string next_hop_token;
	bool next_hop_disable_ssl = true;
	uint64_t pool_size = 4;
	string downstream_inner_sql;
	string downstream_sql;
	MeshAuthResult auth_result;
	bool has_auth_result = false;
	std::shared_ptr<PendingRelayStream> pending_relay;
	std::shared_ptr<MeshOwnerTxSession> tx_session;
};

struct MeshExecGlobalState : public GlobalTableFunctionState {
	~MeshExecGlobalState() override {
		ReleaseExecutionResources(true);
	}

	void ReleaseExecutionResources(bool interrupt_conn) {
		deadline_watchdog.Reset();
		if (stream) {
			try {
				stream->Close();
			} catch (...) {
			}
		}
		if (interrupt_conn && !tx_session && stream_conn) {
			try {
				stream_conn->Interrupt();
			} catch (...) {
			}
		}
		stream.reset();
		stream_conn.reset();
		pool_lease.reset();

		// B1 + B2 + M6: Thread-agnostic release of in-tx stream controller without holding any OS mutex
		// across Fetch() calls and without interrupting tx_conn on normal early close.
		if (tx_stream_ctrl && tx_session) {
			auto sess = tx_session;
			auto ctrl = tx_stream_ctrl;
			bool need_close_stream = false;
			{
				std::unique_lock<std::mutex> glk(sess->gate_mu);
				while (sess->active_stream == ctrl && sess->op_busy) {
					sess->gate_cv.wait_for(glk, std::chrono::milliseconds(15));
				}
				if (sess->active_stream == ctrl) {
					sess->op_busy = true;
					sess->active_stream.reset();
					ctrl->stream_closed = true;
					need_close_stream = true;
				}
			}
			if (need_close_stream) {
				CloseAndResetStreamNoThrow(ctrl->stream);
				{
					std::lock_guard<std::mutex> glk(sess->gate_mu);
					sess->op_busy = false;
				}
				sess->gate_cv.notify_all();
			}
		}
		tx_stream_ctrl.reset();
		tx_in_flight_guard.Reset();
		tx_session.reset();
	}

	unique_ptr<Connection> stream_conn;
	unique_ptr<QueryResultStream<ChunkFormat>> stream;
	unique_ptr<DataChunk> current_chunk;
	std::shared_ptr<void> pool_lease;
	ScopedDeadlineWatchdog deadline_watchdog;

	// B1 + B2 + M6 + M14: Streaming owner-side in-tx QUERY holds revocable controller (no held OS mutex).
	std::shared_ptr<MeshOwnerTxSession> tx_session;
	ScopedTxInFlightGuard tx_in_flight_guard;
	std::shared_ptr<MeshTxStreamController> tx_stream_ctrl;
	DataChunk spooled_chunk;
	bool spooled_chunk_initialized = false;
	int64_t tx_effective_deadline_ms = 0;

	vector<vector<Value>> static_rows;
	idx_t static_offset = 0;

	int64_t t0_ms = 0;
	int64_t t_first_ms = 0;
	int64_t total_rows = 0;
	int64_t total_bytes = 0;
	bool trace_recorded = false;
};

string HexEncodeDigest(const std::array<uint8_t, quack_mesh::kSha256DigestBytes> &digest) {
	static constexpr char kHex[] = "0123456789abcdef";
	string out;
	out.reserve(digest.size() * 2);
	for (uint8_t b : digest) {
		out.push_back(kHex[(b >> 4) & 0x0F]);
		out.push_back(kHex[b & 0x0F]);
	}
	return out;
}

string FilterMetadataJsonForCaller(MeshInstanceState &state, const MeshAuthResult &auth, const string &raw_json,
                                   const char *digest_key, bool is_self_origin) {
	Json root = Json::parse(raw_json, nullptr, false);
	if (root.is_discarded() || !root.is_object() || !root.contains("schemas") || !root["schemas"].is_object()) {
		// Fail closed: never return unfiltered metadata on parse failure or unexpected shape.
		Json empty_root = Json::object();
		empty_root["schemas"] = Json::object();
		const string canonical = "{}";
		std::array<uint8_t, quack_mesh::kSha256DigestBytes> digest{};
		quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(canonical.data()), canonical.size(), digest);
		empty_root[digest_key] = HexEncodeDigest(digest);
		return empty_root.dump();
	}
	bool has_filter = false;
	// Probe once whether a metadata filter is installed.
	(void)InvokeMeshMetadataFilter(state, auth, "", "", has_filter);
	if (!has_filter && is_self_origin) {
		return raw_json;
	}
	Json filtered_schemas = Json::object();
	if (has_filter) {
		for (auto sit = root["schemas"].begin(); sit != root["schemas"].end(); ++sit) {
			if (!sit.value().is_object()) {
				continue;
			}
			const string &sname = sit.key();
			Json filtered_tables = Json::object();
			for (auto tit = sit.value().begin(); tit != sit.value().end(); ++tit) {
				bool probe_has_filter = false;
				if (InvokeMeshMetadataFilter(state, auth, sname, tit.key(), probe_has_filter)) {
					filtered_tables[tit.key()] = tit.value();
				}
			}
			if (!filtered_tables.empty()) {
				filtered_schemas[sname] = std::move(filtered_tables);
			}
		}
	}
	root["schemas"] = std::move(filtered_schemas);
	const string canonical = root["schemas"].dump();
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> digest{};
	quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(canonical.data()), canonical.size(), digest);
	root[digest_key] = HexEncodeDigest(digest);
	return root.dump();
}

void PinFlatDnsOriginLink(DatabaseInstance &db, MeshInstanceState &state, const string &origin,
                          const string &pubkey_b64, const string &source, const string &fqdn_hint,
                          string &effective_pinned_pub_out) {
	effective_pinned_pub_out.clear();
	if (source == "oauth") {
		throw InvalidInputException("MESH_BAD_SIGNATURE: dynamic pinning is disabled under dns_trust='oauth'");
	}
	MeshPeerLink to_persist;
	bool should_persist = false;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.dns_trust == "oauth") {
			throw InvalidInputException("MESH_BAD_SIGNATURE: dynamic pinning is disabled under dns_trust='oauth'");
		}
		auto it = state.links.find(origin);
		if (it != state.links.end() && !it->second.pubkey.empty()) {
			effective_pinned_pub_out = it->second.pubkey;
			return;
		}
		if (it != state.links.end()) {
			it->second.pubkey = pubkey_b64;
			if (!fqdn_hint.empty() && it->second.uri.empty()) {
				it->second.uri = quack_mesh::BuildDnsPeerUri(fqdn_hint, state.dns_port);
			}
			it->second.state = "UP";
			it->second.last_ok_ms = NowEpochMs();
			to_persist = it->second;
			should_persist = true;
		} else {
			size_t dynamic_count = 0;
			for (const auto &kv : state.links) {
				if (kv.second.source != "paired") {
					++dynamic_count;
				}
			}
			if (dynamic_count >= state.max_dynamic_links) {
				throw InvalidInputException("MESH_OVERLOADED: dynamic peer link limit (%llu) reached",
				                            static_cast<unsigned long long>(state.max_dynamic_links));
			}
			MeshPeerLink link;
			link.peer_id = origin;
			link.uri = fqdn_hint.empty() ? "" : quack_mesh::BuildDnsPeerUri(fqdn_hint, state.dns_port);
			link.pubkey = pubkey_b64;
			link.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(origin);
			link.state = "UP";
			link.source = source;
			link.outbound_token = state.cluster_token;
			link.last_ok_ms = NowEpochMs();
			to_persist = link;
			state.links[origin] = std::move(link);
			should_persist = true;
		}
		effective_pinned_pub_out = pubkey_b64;
		RecomputeRoutingTableLocked(state);
	}
	if (should_persist) {
		try {
			PersistLinkRow(db, state, to_persist);
		} catch (...) {
			// Best-effort persistence must not mask verified query execution.
		}
	}
}

void VerifyDnsTxtOrigin(MeshInstanceState &state, const quack_mesh::Envelope &env, const string &dns_domain,
                        std::shared_ptr<quack_mesh::MdnsService> mdns_svc) {
	if (!quack_mesh::IsValidDnsLabel(env.origin)) {
		throw InvalidInputException("MESH_BAD_SIGNATURE: origin '%s' is not a valid DNS label for dns_txt",
		                            env.origin);
	}
	bool checked_any_source = false;
	bool any_valid = false;
	bool matched = false;
	string txt_source_desc;

	if (!dns_domain.empty()) {
		string node_fqdn;
		string name_err;
		if (!quack_mesh::BuildDnsFqdnForNode(env.origin, dns_domain, node_fqdn, name_err)) {
			throw InvalidInputException("MESH_BAD_SIGNATURE: invalid origin FQDN for '%s': %s", env.origin, name_err);
		}
		const string txt_fqdn = "_quack-mesh." + node_fqdn;
		txt_source_desc = txt_fqdn;
		auto resolver = GetOrCreateDnsResolver(state);
		const auto txt_res = resolver->ResolveTxt(txt_fqdn);
		if (txt_res.found && !txt_res.records.empty()) {
			checked_any_source = true;
			for (const auto &rec : txt_res.records) {
				string txt_pub;
				string parse_err;
				if (!quack_mesh::ParseDnsTxtPubkeyRecord(rec, txt_pub, parse_err)) {
					continue;
				}
				any_valid = true;
				{
					std::lock_guard<std::mutex> guard(state.mu);
					if (state.revoked_pubkeys.find(txt_pub) != state.revoked_pubkeys.end()) {
						throw InvalidInputException("MESH_REVOKED: origin public key is revoked");
					}
				}
				if (quack_mesh::VerifyEnvelopeSignature(env, txt_pub)) {
					matched = true;
					break;
				}
			}
		}
	}

	if (!checked_any_source && mdns_svc) {
		txt_source_desc = env.origin + "._quack-mesh._tcp.local";
		quack_mesh::MdnsPeerRecord peer_rec;
		if (mdns_svc->ResolvePeer(env.origin, peer_rec, 600) && !peer_rec.pubkey.empty()) {
			checked_any_source = true;
			any_valid = true;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				if (state.revoked_pubkeys.find(peer_rec.pubkey) != state.revoked_pubkeys.end()) {
					throw InvalidInputException("MESH_REVOKED: origin public key is revoked");
				}
			}
			if (quack_mesh::VerifyEnvelopeSignature(env, peer_rec.pubkey)) {
				matched = true;
			}
		}
	}

	if (!checked_any_source) {
		throw InvalidInputException("MESH_BAD_SIGNATURE: missing DNS/mDNS TXT pubkey record '%s' for origin '%s'",
		                            txt_source_desc, env.origin);
	}
	if (!any_valid) {
		throw InvalidInputException("MESH_BAD_SIGNATURE: malformed DNS TXT pubkey record '%s' for origin '%s'",
		                            txt_source_desc, env.origin);
	}
	if (!matched) {
		throw InvalidInputException("MESH_BAD_SIGNATURE: invalid Ed25519 signature from '%s' (DNS/mDNS TXT mismatch)",
		                            env.origin);
	}
}

bool VerifyOriginForMeshExec(DatabaseInstance &db, MeshInstanceState &state, const quack_mesh::Envelope &env) {
	string dns_domain;
	string dns_trust;
	string tunnel_secret;
	bool mdns_enabled = false;
	std::shared_ptr<quack_mesh::MdnsService> mdns_svc;
	string self_id;
	bool is_paired_link = false;
	bool has_pinned_link_pub = false;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.revocations.find(env.origin) != state.revocations.end()) {
			throw InvalidInputException("MESH_REVOKED: origin '%s' has been revoked", env.origin);
		}
		dns_domain = state.dns_domain;
		dns_trust = state.dns_trust;
		tunnel_secret = state.tunnel_secret;
		mdns_enabled = state.mdns_enabled;
		mdns_svc = state.mdns_service;
		self_id = state.node_id;
		auto lit = state.links.find(env.origin);
		if (lit != state.links.end()) {
			is_paired_link = (lit->second.source == "paired");
			has_pinned_link_pub = !lit->second.pubkey.empty();
		}
	}

	const bool flat_discovery_active = !dns_domain.empty() || !tunnel_secret.empty() || mdns_enabled;
	const bool is_direct_1hop =
	    (env.hop == 1 && env.route.size() == 2 && env.route[0] == env.origin && env.route[1] == self_id);

	// In dns_txt mode, always verify non-paired 1-hop origins against live cached DNS or mDNS TXT records.
	if (flat_discovery_active && dns_trust == "dns_txt" && !is_paired_link && is_direct_1hop) {
		VerifyDnsTxtOrigin(state, env, dns_domain, mdns_svc);
		return true;
	}

	string pubkey_b64;
	string prev_pubkey_b64;
	if (!LookupNodePubkeys(state, env.origin, pubkey_b64, prev_pubkey_b64) && env.hop > 0 &&
	    (!flat_discovery_active || !is_direct_1hop)) {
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

	// Flat-mesh first contact for unknown/unpinned 1-hop origins (dns_domain / tunnel_secret / mdns).
	if (pubkey_b64.empty() && !has_pinned_link_pub && flat_discovery_active && is_direct_1hop) {
		string origin_fqdn;
		if (!dns_domain.empty()) {
			if (!quack_mesh::IsValidDnsLabel(env.origin)) {
				throw InvalidInputException("MESH_BAD_SIGNATURE: unknown origin '%s' (invalid DNS label)", env.origin);
			}
			string name_err;
			if (!quack_mesh::BuildDnsFqdnForNode(env.origin, dns_domain, origin_fqdn, name_err)) {
				throw InvalidInputException("MESH_BAD_SIGNATURE: invalid origin FQDN for '%s': %s", env.origin,
				                            name_err);
			}
		}
		if (env.origin_pubkey.empty()) {
			throw InvalidInputException("MESH_BAD_SIGNATURE: unknown origin '%s' missing origin_pubkey", env.origin);
		}
		{
			std::lock_guard<std::mutex> guard(state.mu);
			if (state.revoked_pubkeys.find(env.origin_pubkey) != state.revoked_pubkeys.end()) {
				throw InvalidInputException("MESH_REVOKED: origin public key is revoked");
			}
		}
		if (dns_trust == "tofu" || dns_trust == "network") {
			if (!dns_domain.empty()) {
				auto resolver = GetOrCreateDnsResolver(state);
				const auto host_res = resolver->ResolveHost(origin_fqdn);
				if (!host_res.found) {
					throw InvalidInputException("MESH_BAD_SIGNATURE: origin '%s' did not resolve in dns_domain '%s'",
					                            origin_fqdn, dns_domain);
				}
			}
			if (!quack_mesh::VerifyEnvelopeSignature(env, env.origin_pubkey)) {
				throw InvalidInputException("MESH_BAD_SIGNATURE: invalid Ed25519 signature from '%s'", env.origin);
			}
			string effective_pub;
			const string src = !dns_domain.empty() ? "dns" : (!tunnel_secret.empty() ? "tunnel" : "mdns");
			PinFlatDnsOriginLink(db, state, env.origin, env.origin_pubkey, src, origin_fqdn, effective_pub);
			if (effective_pub != env.origin_pubkey && !quack_mesh::VerifyEnvelopeSignature(env, effective_pub)) {
				throw InvalidInputException("MESH_BAD_SIGNATURE: invalid Ed25519 signature from '%s' (pinned mismatch)",
				                            env.origin);
			}
			return true;
		}
		if (dns_trust == "oauth") {
			// Under dns_trust='oauth', unpinned 1-hop origins fail closed unless a host peer-identity
			// verifier explicitly binds (origin, origin_pubkey) to transport or enrollment provenance.
			// Never auto-pin into state.links / _quack_mesh.links.
			bool has_verifier = false;
			const bool verified = InvokeMeshPeerIdentityVerifier(state, env, has_verifier);
			if (!has_verifier) {
				throw InvalidInputException(
				    "MESH_BAD_SIGNATURE: unpinned origin '%s' rejected under dns_trust='oauth'", env.origin);
			}
			if (!quack_mesh::VerifyEnvelopeSignature(env, env.origin_pubkey)) {
				throw InvalidInputException("MESH_BAD_SIGNATURE: invalid Ed25519 signature from '%s'", env.origin);
			}
			if (!verified) {
				throw InvalidInputException(
				    "MESH_BAD_SIGNATURE: peer identity verifier rejected origin '%s'", env.origin);
			}
			return true;
		}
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
		int64_t rotated_at = 0;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			if (env.origin == state.node_id) {
				rotated_at = state.key_rotated_at_ms;
			} else if (auto lit = state.links.find(env.origin); lit != state.links.end()) {
				rotated_at = lit->second.rotated_at_ms;
			}
		}
		if (rotated_at > 0 && (NowEpochMs() - rotated_at) <= kKeyRotationGraceMs) {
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
		const bool is_control_or_pair =
		    env.kind == quack_mesh::EnvelopeKind::PING || env.kind == quack_mesh::EnvelopeKind::LSDB_DELTA ||
		    env.kind == quack_mesh::EnvelopeKind::TRACE || env.kind == quack_mesh::EnvelopeKind::CATALOG ||
		    env.kind == quack_mesh::EnvelopeKind::STATS || env.kind == quack_mesh::EnvelopeKind::PAIR_HELLO ||
		    env.kind == quack_mesh::EnvelopeKind::PAIR_STATUS;
		if (is_control_or_pair && IsMeshControlRpcsDisabled(*context.db)) {
			InvokeMeshControlAuditCallback(state, "mesh.control_denied", env, {}, false, "control_rpcs_disabled");
			throw InvalidInputException("MESH_AUTHZ_DENIED: control RPC is disabled on this instance");
		}
		// Relay path: verify non-pairing envelopes and forward with hop + 1.
		try {
			VerifyOriginForMeshExec(*context.db, state, env);
		} catch (const std::exception &ex) {
			InvokeMeshControlAuditCallback(state, "mesh.control_denied", env, {}, false, ex.what());
			throw;
		}

		bind_data->next_hop_id = env.route[env.hop + 1];
		MeshPeerLink next_link;
		bool flat_discovery = false;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			flat_discovery = !state.dns_domain.empty() || !state.tunnel_secret.empty() || state.mdns_enabled;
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
		const bool link_disable_ssl = EffectiveLinkDisableSsl(state, next_link);
		const string effective_token =
		    !next_link.outbound_token.empty() ? next_link.outbound_token : (flat_discovery ? "dns-mesh" : "");
		bind_data->next_hop_uri = next_link.uri;
		bind_data->next_hop_token = effective_token;
		bind_data->next_hop_disable_ssl = link_disable_ssl;
		bind_data->pool_size = GetMeshConfigUInt64(context, "mesh_pool_size_per_peer", 4);
		bind_data->downstream_inner_sql = inner;
		bind_data->downstream_sql = BuildQuackQueryCall(next_link.uri, inner, link_disable_ssl, effective_token);

		// BUG-8: Fixed-schema envelope kinds never need a downstream probe RPC during relay bind.
		if (TryPopulateStaticEnvelopeSchema(env.kind, return_types, names)) {
			return std::move(bind_data);
		}

		// BUG-8: For relayed QUERY envelopes, submit the downstream stream ONCE during Bind and
		// hand off the live (Connection, QueryResult, pool_lease) to MeshExecInitGlobal, eliminating
		// 2^(hops-1) execution amplification across multi-hop relay chains.
		const int64_t relay_t0_ms = NowEpochMs();
		if (env.deadline_ms > 0 && relay_t0_ms >= env.deadline_ms) {
			RecordTraceLocal(*context.db, state, env.qid, "relay", env.hop > 0 ? env.route[env.hop - 1] : "",
			                 bind_data->next_hop_id, relay_t0_ms, 0, relay_t0_ms, 0, 0, "MESH_DEADLINE", 1,
			                 static_cast<int32_t>(env.hop));
			throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
		}
		const int64_t remaining_ms =
		    env.deadline_ms > 0 ? std::max<int64_t>(50, env.deadline_ms - relay_t0_ms) : 60000;

		unique_ptr<Connection> relay_conn;
		unique_ptr<QueryResult> relay_res;
		std::shared_ptr<void> relay_lease;
		bool hit_deadline = false;
		string err_msg;

		PooledTransportResult pooled_relay;
		string pool_err;
		if (TrySubmitPooledQuackQuery(*context.db, state, bind_data->next_hop_id, bind_data->next_hop_uri,
		                              bind_data->next_hop_disable_ssl, bind_data->next_hop_token,
		                              bind_data->downstream_inner_sql, remaining_ms, bind_data->pool_size,
		                              pooled_relay, pool_err)) {
			relay_conn = std::move(pooled_relay.conn);
			relay_res = std::move(pooled_relay.res);
			relay_lease = std::move(pooled_relay.lease);
		} else if (!pool_err.empty()) {
			err_msg = std::move(pool_err);
			hit_deadline = (err_msg.find("MESH_DEADLINE") != string::npos);
		} else {
			relay_conn = make_uniq<Connection>(*context.db);
			InvokeMeshHostConnectionMarker(state, *relay_conn);
			ApplyPerConnectionHttpSettings(*relay_conn, remaining_ms);
			ScopedDeadlineWatchdog bind_wd(state, relay_conn.get(), env.deadline_ms);
			relay_res = relay_conn->Submit(bind_data->downstream_sql);
			hit_deadline = bind_wd.Triggered() || (env.deadline_ms > 0 && NowEpochMs() >= env.deadline_ms);
			bind_wd.Reset();
			if (hit_deadline) {
				err_msg = "MESH_DEADLINE: query deadline exceeded";
			} else if (relay_res->HasError()) {
				err_msg = relay_res->GetError();
			}
		}

		if (!err_msg.empty() || !relay_res || relay_res->HasError() || hit_deadline) {
			if (err_msg.empty()) {
				err_msg = hit_deadline ? "MESH_DEADLINE: query deadline exceeded"
				                       : (relay_res ? relay_res->GetError() : "relay submit failed");
			}
			if (relay_lease &&
			    (hit_deadline ||
			     (IsRetryableMeshTransportError(err_msg) && !quack_mesh::IsSlotPreservingRemoteMeshError(err_msg)))) {
				MarkPooledLeaseUnhealthy(relay_lease);
			}
			relay_res.reset();
			relay_conn.reset();
			relay_lease.reset();
			RecordTraceLocal(*context.db, state, env.qid, "relay", env.hop > 0 ? env.route[env.hop - 1] : "",
			                 bind_data->next_hop_id, relay_t0_ms, 0, NowEpochMs(), 0, 0, ExtractCleanMeshError(err_msg),
			                 1, static_cast<int32_t>(env.hop));
			if (hit_deadline) {
				throw InvalidInputException("%s", err_msg);
			}
			ThrowRelayDownstreamError(state, bind_data->next_hop_id, env.hop, 0, err_msg);
		}
		return_types = relay_res->GetTypes();
		names = relay_res->GetNames();
		auto pending = std::make_shared<PendingRelayStream>();
		pending->conn = std::move(relay_conn);
		pending->res = std::move(relay_res);
		pending->pool_lease = std::move(relay_lease);
		pending->t0_ms = relay_t0_ms;
		bind_data->pending_relay = std::move(pending);
		return std::move(bind_data);
	}

	// Owner path
	if (env.kind == quack_mesh::EnvelopeKind::PAIR_HELLO) {
		if (IsMeshControlRpcsDisabled(*context.db)) {
			InvokeMeshControlAuditCallback(state, "mesh.control_denied", env, {}, false, "control_rpcs_disabled");
			throw InvalidInputException("MESH_AUTHZ_DENIED: pairing RPC is disabled on this channel");
		}
		auto fail_ph = [&](const string &msg) -> void {
			InvokeMeshControlAuditCallback(state, "mesh.pair_hello", env, {}, false, msg);
			throw InvalidInputException("%s", msg);
		};
		Json payload = Json::parse(env.sql, nullptr, false);
		if (payload.is_discarded() || !payload.is_object() || !payload.contains("node_id") ||
		    !payload["node_id"].is_string() || !payload.contains("pubkey") || !payload["pubkey"].is_string() ||
		    !payload.contains("advertise_uri") || !payload["advertise_uri"].is_string() ||
		    !payload.contains("token_id") || !payload["token_id"].is_string() || !payload.contains("secret_nonce") ||
		    !payload["secret_nonce"].is_string() ||
		    (payload.contains("reverse_link_token") && !payload["reverse_link_token"].is_string())) {
			fail_ph("MESH_MALFORMED: invalid PAIR_HELLO payload");
		}
		const string joiner_id = payload["node_id"].get<string>();
		const string joiner_pub = payload["pubkey"].get<string>();
		const string adv_uri = payload["advertise_uri"].get<string>();
		if (joiner_id == state.node_id) {
			fail_ph("MESH_PAIR_CONFLICT: joiner_id '" + joiner_id + "' cannot match inviter node_id");
		}
		const bool valid_scheme = (adv_uri.rfind("quack:", 0) == 0 || adv_uri.rfind("quacks:", 0) == 0);
		if (!valid_scheme || adv_uri.find(' ') != string::npos || adv_uri.find('\'') != string::npos) {
			fail_ph("MESH_MALFORMED: invalid PAIR_HELLO advertise_uri");
		}
		if (joiner_id != env.origin || joiner_pub.empty()) {
			fail_ph("MESH_BAD_SIGNATURE: PAIR_HELLO node_id/pubkey mismatch");
		}
		if (!quack_mesh::VerifyEnvelopeSignature(env, joiner_pub)) {
			fail_ph("MESH_BAD_SIGNATURE: invalid PAIR_HELLO signature");
		}
		return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
		                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
		names = {"status", "inviter_id", "inviter_pubkey", "peer_link_token", "initial_lsdb", "message"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::PAIR_STATUS) {
		if (IsMeshControlRpcsDisabled(*context.db)) {
			InvokeMeshControlAuditCallback(state, "mesh.control_denied", env, {}, false, "control_rpcs_disabled");
			throw InvalidInputException("MESH_AUTHZ_DENIED: pairing RPC is disabled on this channel");
		}
		auto fail_ps = [&](const string &msg) -> void {
			InvokeMeshControlAuditCallback(state, "mesh.pair_status", env, {}, false, msg);
			throw InvalidInputException("%s", msg);
		};
		Json payload = Json::parse(env.sql, nullptr, false);
		if (payload.is_discarded() || !payload.is_object() || !payload.contains("node_id") ||
		    !payload["node_id"].is_string() || !payload.contains("token_id") || !payload["token_id"].is_string() ||
		    !payload.contains("secret_nonce") || !payload["secret_nonce"].is_string()) {
			fail_ps("MESH_MALFORMED: invalid PAIR_STATUS payload");
		}
		const string joiner_id = payload["node_id"].get<string>();
		if (joiner_id != env.origin) {
			fail_ps("MESH_BAD_SIGNATURE: PAIR_STATUS node_id mismatch");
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
			fail_ps("MESH_BAD_SIGNATURE: invalid PAIR_STATUS signature");
		}
		return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
		                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
		names = {"status", "inviter_id", "inviter_pubkey", "peer_link_token", "initial_lsdb", "message"};
		return std::move(bind_data);
	}

	try {
		VerifyOriginForMeshExec(*context.db, state, env);
	} catch (const std::exception &ex) {
		InvokeMeshControlAuditCallback(state, "mesh.control_denied", env, {}, false, ex.what());
		throw;
	}

	auto authorize_control_rpc = [&](const char *kind_label) {
		if (IsMeshControlRpcsDisabled(*context.db)) {
			InvokeMeshControlAuditCallback(state, "mesh.control_denied", env, {}, false, "control_rpcs_disabled");
			throw InvalidInputException("MESH_AUTHZ_DENIED: %s RPC is disabled on this channel", kind_label);
		}
		bool is_paired_origin = false;
		bool is_self_origin = false;
		string auth_mode_snap;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			auth_mode_snap = state.auth_mode;
			is_self_origin = (env.origin == state.node_id);
			auto lit = state.links.find(env.origin);
			is_paired_origin = (lit != state.links.end() && lit->second.source == "paired");
		}
		// Signed peer PING and LSDB_DELTA use an explicit peer authorization path without
		// requiring a user JWT: paired/self peers are allowed by default (unless denied by the
		// control policy checker), and other verified-origin peers are allowed only when a host
		// control policy checker explicitly approves them.
		const bool is_peer_control_kind =
		    env.kind == quack_mesh::EnvelopeKind::PING || env.kind == quack_mesh::EnvelopeKind::LSDB_DELTA;
		const bool peer_no_jwt_mode =
		    is_peer_control_kind && auth_mode_snap == "quack_oauth" && env.principal.empty();
		MeshAuthResult auth_res;
		bool has_checker = false;
		bool checker_ok = false;
		if (peer_no_jwt_mode) {
			auth_res.principal =
			    (is_paired_origin || is_self_origin) ? ("peer:" + env.origin) : ("unpaired:" + env.origin);
			checker_ok = InvokeMeshControlPolicyChecker(state, env, auth_res, has_checker);
			if (has_checker) {
				if (!checker_ok) {
					InvokeMeshControlAuditCallback(state, "mesh.control_denied", env, auth_res, false,
					                               "control_policy_denied");
					throw InvalidInputException("MESH_AUTHZ_DENIED: %s RPC denied by host control policy",
					                            kind_label);
				}
			} else if (!is_paired_origin && !is_self_origin) {
				InvokeMeshControlAuditCallback(state, "mesh.control_denied", env, auth_res, false,
				                               "unpinned_peer_without_control_policy");
				throw InvalidInputException(
				    "MESH_AUTHZ_DENIED: %s RPC requires a paired peer or host control policy", kind_label);
			}
		} else {
			if (auth_mode_snap == "quack_oauth") {
				try {
					auth_res = VerifyAndAuthorizeOAuthEnvelope(*context.db, state, env, false);
				} catch (const std::exception &ex) {
					InvokeMeshControlAuditCallback(state, "mesh.control_denied", env, {}, false, ex.what());
					throw;
				}
			}
			checker_ok = InvokeMeshControlPolicyChecker(state, env, auth_res, has_checker);
			if (has_checker) {
				if (!checker_ok) {
					InvokeMeshControlAuditCallback(state, "mesh.control_denied", env, auth_res, false,
					                               "control_policy_denied");
					throw InvalidInputException("MESH_AUTHZ_DENIED: %s RPC denied by host control policy",
					                            kind_label);
				}
			} else if (auth_mode_snap == "quack_oauth" && !is_paired_origin && !is_self_origin) {
				InvokeMeshControlAuditCallback(state, "mesh.control_denied", env, auth_res, false,
				                               "unpinned_peer_without_control_policy");
				throw InvalidInputException(
				    "MESH_AUTHZ_DENIED: %s RPC requires a paired peer or host control policy", kind_label);
			}
		}
		bind_data->auth_result = std::move(auth_res);
		bind_data->has_auth_result = (auth_mode_snap == "quack_oauth" && !peer_no_jwt_mode);
		InvokeMeshControlAuditCallback(state, "mesh.control_ok", env, bind_data->auth_result, true,
		                               peer_no_jwt_mode ? "peer" : "ok");
	};

	if (env.kind == quack_mesh::EnvelopeKind::PING) {
		authorize_control_rpc("PING");
		return_types = {LogicalType::VARCHAR, LogicalType::BIGINT, LogicalType::BIGINT};
		names = {"responder", "hop", "ts_ms"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::LSDB_DELTA) {
		authorize_control_rpc("LSDB_DELTA");
		return_types = {LogicalType::VARCHAR};
		names = {"lsdb_sync_json"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::TRACE) {
		if (env.sql.empty()) {
			throw InvalidInputException("MESH_MALFORMED: TRACE envelope missing qid");
		}
		authorize_control_rpc("TRACE");
		return_types = {LogicalType::VARCHAR, LogicalType::INTEGER, LogicalType::INTEGER, LogicalType::VARCHAR,
		                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BIGINT,
		                LogicalType::BIGINT,  LogicalType::BIGINT,  LogicalType::BIGINT,  LogicalType::BIGINT,
		                LogicalType::VARCHAR};
		names = {"qid", "attempt", "hop",   "node", "role",  "peer_in", "peer_out",
		         "t0",  "t_first", "t_end", "rows", "bytes", "error"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::CATALOG) {
		authorize_control_rpc("CATALOG");
		if (!env.tx_id.empty()) {
			const string pkey = ComputeTxPrincipalKey(state, env, bind_data->auth_result);
			ScopedTxInFlightGuard bind_guard;
			bind_data->tx_session = LookupAndAcquireOwnerTxSession(state, env.tx_id, env.origin, pkey, bind_guard);
		}
		return_types = {LogicalType::VARCHAR};
		names = {"catalog_json"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::STATS) {
		authorize_control_rpc("STATS");
		return_types = {LogicalType::VARCHAR};
		names = {"stats_json"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::TX_BEGIN || env.kind == quack_mesh::EnvelopeKind::TX_COMMIT ||
	    env.kind == quack_mesh::EnvelopeKind::TX_ROLLBACK) {
		if (env.tx_id.empty()) {
			throw InvalidInputException("MESH_MALFORMED: %s envelope missing tx_id",
			                            quack_mesh::EnvelopeKindToString(env.kind));
		}
		if (env.kind == quack_mesh::EnvelopeKind::TX_ROLLBACK && IsMeshRemoteWritesDisabled(*context.db)) {
			InvokeMeshControlAuditCallback(state, "mesh.tx_denied", env, {}, false, "remote_writes_disabled");
			throw InvalidInputException("MESH_WRITE_DENIED(%s): remote writes are disabled by host policy",
			                            state.node_id);
		}
		if (env.kind != quack_mesh::EnvelopeKind::TX_ROLLBACK) {
			if (IsMeshRemoteWritesDisabled(*context.db)) {
				throw InvalidInputException("MESH_WRITE_DENIED(%s): remote writes are disabled by host policy",
				                            state.node_id);
			}
			if (state.auth_mode == "quack_oauth") {
				if (env.kind == quack_mesh::EnvelopeKind::TX_BEGIN) {
					// M9 + M13: Enforce write-capability SQL policy on TX_BEGIN using the caller's actual
					// target write operation/table intent (validated as a single remote write statement) so
					// table-scoped & UPDATE/DELETE-only writers succeed while read-only principals are denied.
					quack_mesh::Envelope write_probe = env;
					string intent_sql;
					if (!env.sql.empty()) {
						Json opts = Json::parse(env.sql, nullptr, false);
						if (opts.is_object()) {
							if (opts.contains("write_intent_sql") && opts["write_intent_sql"].is_string()) {
								intent_sql = opts["write_intent_sql"].get<string>();
							}
						} else {
							intent_sql = env.sql;
						}
					}
					if (!intent_sql.empty()) {
						Connection intent_conn(*context.db);
						CheckRemoteSql(state, intent_conn, quack_mesh::EnvelopeKind::WRITE, env.qid, intent_sql);
						write_probe.sql = intent_sql;
					} else {
						write_probe.sql = "INSERT INTO main._quack_mesh_tx_begin_authz VALUES (1)";
					}
					bind_data->auth_result = VerifyAndAuthorizeOAuthEnvelope(*context.db, state, write_probe, true);
				} else {
					bind_data->auth_result = VerifyAndAuthorizeOAuthEnvelope(*context.db, state, env, false);
				}
				bind_data->has_auth_result = true;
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
		}
		// L4: TX_ROLLBACK intentionally skips OAuth JWT expiry validation (Ed25519 origin signature
		// was already verified by VerifyOriginForMeshExec above) so expired JWTs can still roll back cleanly.
		return_types = {LogicalType::VARCHAR};
		names = {"status"};
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::QUERY) {
		if (state.auth_mode == "quack_oauth") {
			bind_data->auth_result = VerifyAndAuthorizeOAuthEnvelope(*context.db, state, env, true);
			bind_data->has_auth_result = true;
		}

		// Wave 3 Feature C: Execute QUERY inside the owner's leased explicit DuckDB transaction
		// session (bypassing bind_schema_cache so uncommitted DDL/DML in the tx is immediately visible).
		if (!env.tx_id.empty()) {
			const string pkey = ComputeTxPrincipalKey(state, env, bind_data->auth_result);
			ScopedTxInFlightGuard bind_guard;
			auto sess = LookupAndAcquireOwnerTxSession(state, env.tx_id, env.origin, pkey, bind_guard);
			const int64_t eff_deadline = ComputeEffectiveOwnerDeadlineMs(context, env.deadline_ms, sess.get());
			if (eff_deadline > 0 && NowEpochMs() >= eff_deadline) {
				throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
			}
			{
				ScopedTxOpGate op_gate;
				op_gate.Acquire(state, sess, eff_deadline, false);
				if (sess->closed || !sess->tx_conn || sess->closing.load(std::memory_order_acquire)) {
					throw InvalidInputException("MESH_TX_NOT_FOUND: transaction '%s' is closed on '%s'", env.tx_id,
					                            state.node_id);
				}
				if (!env.schema_hash.empty()) {
					VerifySchemaHash(*sess->tx_conn, state, env.schema_hash);
				}
				ApplyPerConnectionTimeZone(*sess->tx_conn, env.tz);
				InvokeMeshExecutionBinder(state, *sess->tx_conn, env, bind_data->auth_result);
				ScopedDeadlineWatchdog prep_wd(state, sess->tx_conn.get(), eff_deadline);
				auto prep = sess->tx_conn->Prepare(env.sql);
				const bool hit_deadline =
				    prep_wd.Triggered() || (eff_deadline > 0 && NowEpochMs() >= eff_deadline);
				prep_wd.Reset();
				if (prep->HasError() || hit_deadline) {
					if (hit_deadline) {
						throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
					}
					throw InvalidInputException("MESH_QUERY_ERROR: %s", prep->GetError());
				}
				return_types = prep->GetTypes();
				const auto &prep_names = prep->GetNames();
				names.clear();
				names.reserve(prep_names.size());
				for (const auto &col_name : prep_names) {
					names.emplace_back(col_name);
				}
			}
			bind_data->downstream_sql = env.sql;
			bind_data->tx_session = std::move(sess);
			return std::move(bind_data);
		}

		// W3: Resolve current local catalog version + digest in O(1) without spawning a Connection.
		string catalog_key;
		bool cacheable_catalog = false;
		bool has_host_binder = false;
		{
			string state_catalog;
			string self_cat_digest;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				state_catalog = state.state_catalog;
				has_host_binder = static_cast<bool>(state.host_execution_binder);
				auto lsit = state.lsdb.find(state.node_id);
				if (lsit != state.lsdb.end()) {
					self_cat_digest = lsit->second.catalog_digest;
				}
			}
			if (!state_catalog.empty()) {
				auto local_cat = Catalog::GetCatalogEntry(context, Identifier(state_catalog));
				if (local_cat) {
					auto cat_ver = local_cat->GetCatalogVersion(context);
					if (cat_ver.IsValid() && cat_ver.GetIndex() < TRANSACTION_ID_START) {
						catalog_key = self_cat_digest + "@v" + std::to_string(cat_ver.GetIndex());
						cacheable_catalog = true;
					}
				}
			}
		}

		if (!env.schema_hash.empty()) {
			bool schema_already_verified = false;
			if (cacheable_catalog) {
				std::lock_guard<std::mutex> guard(state.bind_schema_mu);
				if (state.bind_schema_catalog_key != catalog_key) {
					state.bind_schema_catalog_key = catalog_key;
					state.bind_schema_cache.clear();
					state.bind_schema_lru.clear();
					state.verified_schema_hashes.clear();
				}
				schema_already_verified = state.verified_schema_hashes.count(env.schema_hash) > 0;
			}
			if (!schema_already_verified) {
				VerifySchemaHashOnOwner(*context.db, state, env.schema_hash);
				if (cacheable_catalog) {
					std::lock_guard<std::mutex> guard(state.bind_schema_mu);
					if (state.bind_schema_catalog_key == catalog_key) {
						if (state.verified_schema_hashes.size() >= kMaxBindSchemaCacheEntries) {
							state.verified_schema_hashes.clear();
						}
						state.verified_schema_hashes.insert(env.schema_hash);
					}
				}
			}
		}

		bind_data->downstream_sql = env.sql;
		const bool use_bind_cache = cacheable_catalog && !has_host_binder;
		string cache_key;
		if (use_bind_cache) {
			cache_key = std::to_string(catalog_key.size()) + ":" + catalog_key + ":" +
			            std::to_string(env.schema_hash.size()) + ":" + env.schema_hash + ":" +
			            std::to_string(env.tz.size()) + ":" + env.tz + ":" +
			            std::to_string(env.sql.size()) + ":" + env.sql;
			std::lock_guard<std::mutex> guard(state.bind_schema_mu);
			if (state.bind_schema_catalog_key != catalog_key) {
				state.bind_schema_catalog_key = catalog_key;
				state.bind_schema_cache.clear();
				state.bind_schema_lru.clear();
				state.verified_schema_hashes.clear();
			} else {
				auto it = state.bind_schema_cache.find(cache_key);
				if (it != state.bind_schema_cache.end()) {
					state.bind_schema_lru.splice(state.bind_schema_lru.begin(), state.bind_schema_lru, it->second);
					return_types = it->second->return_types;
					names.clear();
					names.reserve(it->second->names.size());
					for (const auto &col_name : it->second->names) {
						names.emplace_back(col_name);
					}
					state.bind_schema_cache_hits.fetch_add(1, std::memory_order_relaxed);
					return std::move(bind_data);
				}
			}
		}

		Connection prep_conn(*context.db);
		ApplyPerConnectionTimeZone(prep_conn, env.tz);
		InvokeMeshExecutionBinder(state, prep_conn, env, bind_data->auth_result);
		auto prep = prep_conn.Prepare(bind_data->downstream_sql);
		if (prep->HasError()) {
			throw InvalidInputException("MESH_QUERY_ERROR: %s", prep->GetError());
		}
		return_types = prep->GetTypes();
		const auto &prep_names = prep->GetNames();
		names.clear();
		names.reserve(prep_names.size());
		vector<string> cached_names;
		cached_names.reserve(prep_names.size());
		for (const auto &col_name : prep_names) {
			names.emplace_back(col_name);
			cached_names.push_back(col_name.GetIdentifierName());
		}
		if (use_bind_cache) {
			state.bind_schema_cache_misses.fetch_add(1, std::memory_order_relaxed);
			std::lock_guard<std::mutex> guard(state.bind_schema_mu);
			if (state.bind_schema_catalog_key == catalog_key) {
				auto existing = state.bind_schema_cache.find(cache_key);
				if (existing != state.bind_schema_cache.end()) {
					existing->second->return_types = return_types;
					existing->second->names = std::move(cached_names);
					state.bind_schema_lru.splice(state.bind_schema_lru.begin(), state.bind_schema_lru,
					                             existing->second);
				} else {
					MeshBindSchemaCacheEntry entry;
					entry.key = cache_key;
					entry.return_types = return_types;
					entry.names = std::move(cached_names);
					state.bind_schema_lru.push_front(std::move(entry));
					state.bind_schema_cache[cache_key] = state.bind_schema_lru.begin();
					while (state.bind_schema_lru.size() > kMaxBindSchemaCacheEntries) {
						const string &evict_key = state.bind_schema_lru.back().key;
						state.bind_schema_cache.erase(evict_key);
						state.bind_schema_lru.pop_back();
					}
				}
			}
		}
		return std::move(bind_data);
	}

	if (env.kind == quack_mesh::EnvelopeKind::WRITE || env.kind == quack_mesh::EnvelopeKind::WRITE_STAGE ||
	    env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) {
		if (IsMeshRemoteWritesDisabled(*context.db)) {
			throw InvalidInputException("MESH_WRITE_DENIED(%s): remote writes are disabled by host policy",
			                            state.node_id);
		}
		if (env.qid.empty()) {
			throw InvalidInputException("MESH_MALFORMED: write envelope missing qid");
		}
		if (state.auth_mode == "quack_oauth") {
			bind_data->auth_result = VerifyAndAuthorizeOAuthEnvelope(*context.db, state, env, true);
			bind_data->has_auth_result = true;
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
		if (!env.tx_id.empty()) {
			const string pkey = ComputeTxPrincipalKey(state, env, bind_data->auth_result);
			ScopedTxInFlightGuard bind_guard;
			auto sess = LookupAndAcquireOwnerTxSession(state, env.tx_id, env.origin, pkey, bind_guard);
			if ((env.kind == quack_mesh::EnvelopeKind::WRITE || env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) &&
			    !env.schema_hash.empty()) {
				const int64_t eff_deadline = ComputeEffectiveOwnerDeadlineMs(context, env.deadline_ms, sess.get());
				ScopedTxOpGate op_gate;
				op_gate.Acquire(state, sess, eff_deadline, false);
				if (sess->closed || !sess->tx_conn || sess->closing.load(std::memory_order_acquire)) {
					throw InvalidInputException("MESH_TX_NOT_FOUND: transaction '%s' is closed on '%s'", env.tx_id,
					                            state.node_id);
				}
				VerifySchemaHash(*sess->tx_conn, state, env.schema_hash);
			}
			bind_data->tx_session = std::move(sess);
		} else if ((env.kind == quack_mesh::EnvelopeKind::WRITE || env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) &&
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
		// A node that others vouch for keeps its key too, until its LSA is past its lifetime.
		auto known = state.lsdb.find(joiner_id);
		if (known != state.lsdb.end() && known->second.pubkey != joiner_pub &&
		    now_ms - known->second.received_at_ms <= quack_mesh::kDefaultLsaTtlMs) {
			throw InvalidInputException("MESH_PAIR_CONFLICT: node '%s' is already known in the mesh with a different pubkey",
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
				throw InvalidInputException("MESH_PAIR_CONFLICT: peer '%s' already retrieved its pairing token",
				                            joiner_id);
			}
			throw InvalidInputException("MESH_PAIR_UNKNOWN: no pending request for '%s'", joiner_id);
		} else if (pit->second.status == "APPROVED") {
			if (pit->second.peer_link_token.empty()) {
				throw InvalidInputException("MESH_PAIR_CONFLICT: peer '%s' already retrieved its pairing token",
				                            joiner_id);
			}
			const string tok = pit->second.peer_link_token;
			pit->second.peer_link_token.clear();
			gs.static_rows.push_back({Value("APPROVED"), Value(state.node_id), Value(state.identity_pubkey_b64),
			                          Value(tok), Value(""), Value("approved")});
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
			try {
				HandlePairHello(context, state, bind.env, *gs);
				const string outcome =
				    gs->static_rows.empty() ? "UNKNOWN" : gs->static_rows[0][0].ToString();
				InvokeMeshControlAuditCallback(state, "mesh.pair_hello", bind.env, {}, true, outcome);
			} catch (const std::exception &ex) {
				InvokeMeshControlAuditCallback(state, "mesh.pair_hello", bind.env, {}, false, ex.what());
				throw;
			}
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::PAIR_STATUS) {
			try {
				HandlePairStatus(state, bind.env, *gs);
				const string outcome =
				    gs->static_rows.empty() ? "UNKNOWN" : gs->static_rows[0][0].ToString();
				InvokeMeshControlAuditCallback(state, "mesh.pair_status", bind.env, {}, true, outcome);
			} catch (const std::exception &ex) {
				InvokeMeshControlAuditCallback(state, "mesh.pair_status", bind.env, {}, false, ex.what());
				throw;
			}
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
			auto traces = SnapshotTraceLocal(state, bind.env.sql);
			std::sort(traces.begin(), traces.end(), [](const MeshTraceRecord &a, const MeshTraceRecord &b) {
				if (a.attempt != b.attempt) {
					return a.attempt < b.attempt;
				}
				if (a.hop != b.hop) {
					return a.hop < b.hop;
				}
				return a.t0 < b.t0;
			});
			for (const auto &rec : traces) {
				gs->static_rows.push_back({Value(rec.qid), Value::INTEGER(rec.attempt), Value::INTEGER(rec.hop),
				                           Value(rec.node_id), Value(rec.role), Value(rec.peer_in),
				                           Value(rec.peer_out), Value::BIGINT(rec.t0),
				                           Value::BIGINT(rec.t_first > 0 ? rec.t_first : 0),
				                           Value::BIGINT(rec.t_end > 0 ? rec.t_end : 0), Value::BIGINT(rec.rows),
				                           Value::BIGINT(rec.bytes), Value(rec.error)});
			}
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::CATALOG) {
			bool is_oauth = false;
			bool is_self = false;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				is_oauth = (state.auth_mode == "quack_oauth");
				is_self = (bind.env.origin == state.node_id);
			}
			if (!bind.env.tx_id.empty()) {
				const string pkey = ComputeTxPrincipalKey(state, bind.env, bind.auth_result);
				ScopedTxInFlightGuard in_flight_guard;
				auto sess =
				    LookupAndAcquireOwnerTxSession(state, bind.env.tx_id, bind.env.origin, pkey, in_flight_guard);
				const int64_t eff_deadline = ComputeEffectiveOwnerDeadlineMs(context, bind.env.deadline_ms, sess.get());
				string cat_json;
				{
					ScopedTxOpGate op_gate;
					op_gate.Acquire(state, sess, eff_deadline, false);
					if (sess->closed || !sess->tx_conn || sess->closing.load(std::memory_order_acquire)) {
						throw InvalidInputException("MESH_TX_NOT_FOUND: transaction '%s' is closed on '%s'",
						                            bind.env.tx_id, state.node_id);
					}
					cat_json = ComputeCatalogJson(*sess->tx_conn, state);
				}
				if (is_oauth) {
					cat_json = FilterMetadataJsonForCaller(state, bind.auth_result, cat_json, "catalog_digest", is_self);
				}
				gs->static_rows.push_back({Value(std::move(cat_json))});
				return std::move(gs);
			}
			string cat_json = ComputeCatalogJsonAndDigest(*context.db, state);
			if (is_oauth) {
				cat_json = FilterMetadataJsonForCaller(state, bind.auth_result, cat_json, "catalog_digest", is_self);
			}
			gs->static_rows.push_back({Value(std::move(cat_json))});
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::STATS) {
			bool is_oauth = false;
			bool is_self = false;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				is_oauth = (state.auth_mode == "quack_oauth");
				is_self = (bind.env.origin == state.node_id);
			}
			string stats_json = ComputeStatsJsonAndDigest(*context.db, state);
			if (is_oauth) {
				stats_json = FilterMetadataJsonForCaller(state, bind.auth_result, stats_json, "stats_digest", is_self);
			}
			gs->static_rows.push_back({Value(std::move(stats_json))});
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::TX_BEGIN) {
			if (bind.env.deadline_ms > 0 && NowEpochMs() >= bind.env.deadline_ms) {
				throw InvalidInputException("MESH_DEADLINE: TX_BEGIN deadline exceeded");
			}
			ReapExpiredOwnerTxs(state);
			const uint64_t max_active = std::max<uint64_t>(1, GetMeshConfigUInt64(context, "mesh_max_active_txs", 32));
			const uint64_t per_caller_cap =
			    (max_active <= 2) ? max_active : std::max<uint64_t>(2, max_active / 2);
			int64_t lease_timeout_ms =
			    std::clamp<int64_t>(GetMeshConfigInt64(context, "mesh_tx_timeout_ms", 60000), 1000, 600000);
			int64_t max_lifetime_ms = std::min<int64_t>(3600000, std::max<int64_t>(lease_timeout_ms * 10, 5000));
			if (!bind.env.sql.empty()) {
				Json opts = Json::parse(bind.env.sql, nullptr, false);
				if (opts.is_object()) {
					if (opts.contains("lease_timeout_ms") && opts["lease_timeout_ms"].is_number_integer()) {
						const int64_t req_ms =
						    std::clamp<int64_t>(opts["lease_timeout_ms"].get<int64_t>(), 1000, 600000);
						lease_timeout_ms = std::min(lease_timeout_ms, req_ms);
						max_lifetime_ms = std::min<int64_t>(3600000, std::max<int64_t>(lease_timeout_ms * 10, 5000));
					}
					if (opts.contains("max_lifetime_ms") && opts["max_lifetime_ms"].is_number_integer()) {
						const int64_t req_life =
						    std::clamp<int64_t>(opts["max_lifetime_ms"].get<int64_t>(), 1000, max_lifetime_ms);
						max_lifetime_ms = std::min(max_lifetime_ms, req_life);
					}
				}
			}
			const string pkey = ComputeTxPrincipalKey(state, bind.env, bind.auth_result);
			const int64_t now_ms = NowEpochMs();

			auto count_active_locked = [&]() -> std::pair<uint64_t, uint64_t> {
				uint64_t total_active = 0;
				uint64_t caller_active = 0;
				for (const auto &kv : state.active_txs) {
					const auto &s = kv.second;
					if (!s) {
						continue;
					}
					MeshTxSessionState st;
					{
						std::lock_guard<std::mutex> sguard(s->state_mu);
						st = s->tx_state;
					}
					if (st == MeshTxSessionState::ACTIVE) {
						total_active++;
						if (s->origin == bind.env.origin && s->principal_key == pkey) {
							caller_active++;
						}
					}
				}
				return {total_active, caller_active};
			};

			std::shared_ptr<MeshOwnerTxSession> expired_existing;
			string precheck_err;
			bool already_active = false;
			{
				std::lock_guard<std::mutex> guard(state.active_txs_mu);
				if (!state.tx_accepting) {
					precheck_err = StringUtil::Format("MESH_NOT_READY: node '%s' is shutting down transactions",
					                                  state.node_id);
				} else if (HasRolledBackTxTombstoneLocked(state, bind.env.origin, bind.env.tx_id, now_ms)) {
					precheck_err = StringUtil::Format("MESH_TX_ABORTED: transaction '%s' was rolled back on '%s'",
					                                  bind.env.tx_id, state.node_id);
				} else {
					auto existing = state.active_txs.find(bind.env.tx_id);
					if (existing != state.active_txs.end() && existing->second) {
						auto &ex = existing->second;
						if (ex->origin != bind.env.origin || ex->principal_key != pkey) {
							precheck_err = StringUtil::Format(
							    "MESH_AUTHZ_DENIED: transaction '%s' already owned by another caller", bind.env.tx_id);
						} else {
							MeshTxSessionState st;
							{
								std::lock_guard<std::mutex> sguard(ex->state_mu);
								st = ex->tx_state;
							}
							if (st != MeshTxSessionState::ACTIVE || ex->closing.load(std::memory_order_acquire)) {
								precheck_err = StringUtil::Format(
								    "MESH_TX_ABORTED: transaction '%s' is no longer open on '%s'", bind.env.tx_id,
								    state.node_id);
							} else if ((now_ms - ex->created_ms) >= ex->max_lifetime_ms) {
								// M7: max_lifetime_ms expires unconditionally even if in_flight > 0.
								expired_existing = std::move(ex);
								state.active_txs.erase(existing);
								precheck_err = StringUtil::Format(
								    "MESH_TX_EXPIRED: transaction '%s' exceeded maximum lifetime on '%s'",
								    bind.env.tx_id, state.node_id);
							} else {
								ex->last_activity_ms = now_ms;
								already_active = true;
							}
						}
					} else {
						const auto [total_active, caller_active] = count_active_locked();
						if (total_active >= max_active) {
							precheck_err = StringUtil::Format(
							    "MESH_OVERLOADED: maximum active transactions (%llu) reached on '%s'",
							    static_cast<unsigned long long>(max_active), state.node_id);
						} else if (caller_active >= per_caller_cap) {
							precheck_err = StringUtil::Format(
							    "MESH_OVERLOADED: caller '%s' reached per-caller active transaction cap (%llu) on '%s'",
							    bind.env.origin, static_cast<unsigned long long>(per_caller_cap), state.node_id);
						}
					}
				}
			}
			if (expired_existing) {
				InterruptAndRollbackTxSession(expired_existing, "MESH_TX_EXPIRED: max lifetime exceeded");
			}
			if (!precheck_err.empty()) {
				throw InvalidInputException("%s", precheck_err);
			}
			if (already_active) {
				gs->static_rows.push_back({Value("OK")});
				return std::move(gs);
			}

			// Ensure mesh_tmp schema exists before tx_conn starts its MVCC snapshot so >4 MiB staged writes
			// inside the transaction can create and drop mesh_tmp.q_* tables cleanly within tx_conn.
			{
				string state_catalog;
				{
					std::lock_guard<std::mutex> sguard(state.mu);
					state_catalog = state.state_catalog;
				}
				if (!state_catalog.empty()) {
					std::lock_guard<std::mutex> write_guard(state.remote_write_mu);
					Connection tmp_conn(*context.db);
					InvokeMeshHostConnectionMarker(state, tmp_conn);
					tmp_conn.Query("CREATE SCHEMA IF NOT EXISTS " + QuoteMeshSqlIdentifier(state_catalog) +
					               ".mesh_tmp");
				}
			}

			auto sess = std::make_shared<MeshOwnerTxSession>();
			sess->tx_id = bind.env.tx_id;
			sess->origin = bind.env.origin;
			sess->principal_key = pkey;
			sess->created_ms = NowEpochMs();
			sess->last_activity_ms = sess->created_ms;
			sess->lease_timeout_ms = lease_timeout_ms;
			sess->max_lifetime_ms = max_lifetime_ms;
			sess->tx_conn = make_uniq<Connection>(*context.db);
			// M16: tx_conn runs remote user SQL and MUST NOT receive HostConnectionMarker (internal bypass);
			// instead bind execution context via MeshExecutionBinder.
			ApplyPerConnectionTimeZone(*sess->tx_conn, bind.env.tz);
			InvokeMeshExecutionBinder(state, *sess->tx_conn, bind.env, bind.auth_result);
			auto beg = sess->tx_conn->Query("BEGIN TRANSACTION");
			if (beg->HasError()) {
				throw InvalidInputException("MESH_WRITE_ERROR: TX_BEGIN failed: %s", beg->GetError());
			}

			bool inserted = false;
			string insert_err;
			{
				std::lock_guard<std::mutex> guard(state.active_txs_mu);
				const int64_t ins_now_ms = NowEpochMs();
				// M12: Recheck shutdown, deadline, and rollback tombstones right before publishing session.
				if (!state.tx_accepting) {
					insert_err = StringUtil::Format("MESH_NOT_READY: node '%s' is shutting down transactions",
					                                state.node_id);
				} else if (bind.env.deadline_ms > 0 && ins_now_ms >= bind.env.deadline_ms) {
					insert_err = "MESH_DEADLINE: TX_BEGIN deadline exceeded";
				} else if (HasRolledBackTxTombstoneLocked(state, bind.env.origin, bind.env.tx_id, ins_now_ms)) {
					insert_err = StringUtil::Format("MESH_TX_ABORTED: transaction '%s' was rolled back on '%s'",
					                                bind.env.tx_id, state.node_id);
				} else {
					auto existing = state.active_txs.find(bind.env.tx_id);
					if (existing != state.active_txs.end() && existing->second) {
						auto &ex = existing->second;
						if (ex->origin != bind.env.origin || ex->principal_key != pkey) {
							insert_err = StringUtil::Format(
							    "MESH_AUTHZ_DENIED: transaction '%s' already owned by another caller", bind.env.tx_id);
						} else {
							MeshTxSessionState st;
							{
								std::lock_guard<std::mutex> sguard(ex->state_mu);
								st = ex->tx_state;
							}
							if (st != MeshTxSessionState::ACTIVE || ex->closing.load(std::memory_order_acquire)) {
								insert_err = StringUtil::Format(
								    "MESH_TX_ABORTED: transaction '%s' is no longer open on '%s'", bind.env.tx_id,
								    state.node_id);
							} else if ((ins_now_ms - ex->created_ms) >= ex->max_lifetime_ms) {
								insert_err = StringUtil::Format(
								    "MESH_TX_EXPIRED: transaction '%s' exceeded maximum lifetime on '%s'",
								    bind.env.tx_id, state.node_id);
							} else {
								ex->last_activity_ms = ins_now_ms;
							}
						}
					} else {
						const auto [total_active, caller_active] = count_active_locked();
						if (total_active >= max_active) {
							insert_err = StringUtil::Format(
							    "MESH_OVERLOADED: maximum active transactions (%llu) reached on '%s'",
							    static_cast<unsigned long long>(max_active), state.node_id);
						} else if (caller_active >= per_caller_cap) {
							insert_err = StringUtil::Format(
							    "MESH_OVERLOADED: caller '%s' reached per-caller active transaction cap (%llu) on '%s'",
							    bind.env.origin, static_cast<unsigned long long>(per_caller_cap), state.node_id);
						} else {
							state.active_txs.emplace(bind.env.tx_id, sess);
							inserted = true;
						}
					}
				}
			}
			if (!insert_err.empty()) {
				InterruptAndRollbackTxSession(sess, insert_err);
				throw InvalidInputException("%s", insert_err);
			}
			if (!inserted) {
				InterruptAndRollbackTxSession(sess, "duplicate TX_BEGIN");
			} else {
				EnsureTxReaperStarted(*context.db, state);
			}
			RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
			                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, NowEpochMs(),
			                 NowEpochMs(), 1, 0, "");
			gs->static_rows.push_back({Value("OK")});
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::TX_COMMIT) {
			const int64_t commit_eff_deadline = ComputeEffectiveOwnerDeadlineMs(context, bind.env.deadline_ms);
			if (commit_eff_deadline > 0 && NowEpochMs() >= commit_eff_deadline) {
				throw InvalidInputException("MESH_DEADLINE: TX_COMMIT deadline exceeded");
			}
			ReapExpiredOwnerTxs(state);
			const string pkey = ComputeTxPrincipalKey(state, bind.env, bind.auth_result);
			const int64_t lookup_now_ms = NowEpochMs();
			std::shared_ptr<MeshOwnerTxSession> sess;
			bool wait_for_committing = false;
			bool already_committed = false;
			bool found_tombstone = false;
			string prior_abort_err;
			{
				std::lock_guard<std::mutex> guard(state.active_txs_mu);
				auto it = state.active_txs.find(bind.env.tx_id);
				if (it != state.active_txs.end() && it->second) {
					auto candidate = it->second;
					if (candidate->origin != bind.env.origin || candidate->principal_key != pkey) {
						throw InvalidInputException("MESH_AUTHZ_DENIED: transaction '%s' does not belong to caller '%s'",
						                            bind.env.tx_id, bind.env.origin);
					}
					std::lock_guard<std::mutex> sguard(candidate->state_mu);
					if (candidate->tx_state == MeshTxSessionState::COMMITTED) {
						already_committed = true;
					} else if (candidate->tx_state == MeshTxSessionState::ABORTED) {
						prior_abort_err = candidate->commit_error.empty()
						                      ? StringUtil::Format("MESH_TX_ABORTED: transaction '%s' was aborted on '%s'",
						                                           bind.env.tx_id, state.node_id)
						                      : candidate->commit_error;
					} else if (candidate->tx_state == MeshTxSessionState::COMMITTING) {
						sess = std::move(candidate);
						wait_for_committing = true;
					} else {
						// M4: Keep sess in active_txs in COMMITTING state until durable outcome is recorded.
						if (candidate->closing.load(std::memory_order_acquire)) {
							prior_abort_err = StringUtil::Format("MESH_TX_ABORTED: transaction '%s' is closing on '%s'",
							                                     bind.env.tx_id, state.node_id);
						} else {
							candidate->tx_state = MeshTxSessionState::COMMITTING;
							sess = std::move(candidate);
						}
					}
				} else if (HasRolledBackTxTombstoneLocked(state, bind.env.origin, bind.env.tx_id, lookup_now_ms)) {
					found_tombstone = true;
				}
			}
			if (already_committed) {
				RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
				                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, NowEpochMs(),
				                 NowEpochMs(), 1, 0, "idempotent_replay");
				gs->static_rows.push_back({Value("OK")});
				return std::move(gs);
			}
			if (!prior_abort_err.empty()) {
				throw InvalidInputException("%s", prior_abort_err);
			}
			if (wait_for_committing && sess) {
				std::unique_lock<std::mutex> sguard(sess->state_mu);
				while (sess->tx_state == MeshTxSessionState::COMMITTING) {
					if (commit_eff_deadline > 0) {
						const int64_t rem = commit_eff_deadline - NowEpochMs();
						if (rem <= 0) {
							throw InvalidInputException("MESH_DEADLINE: timed out waiting for in-flight TX_COMMIT");
						}
						sess->state_cv.wait_for(sguard, std::chrono::milliseconds(std::min<int64_t>(rem, 100)));
					} else {
						sess->state_cv.wait_for(sguard, std::chrono::milliseconds(100));
					}
				}
				if (sess->tx_state == MeshTxSessionState::COMMITTED) {
					RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
					                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms,
					                 NowEpochMs(), NowEpochMs(), 1, 0, "idempotent_replay");
					gs->static_rows.push_back({Value("OK")});
					return std::move(gs);
				}
				throw InvalidInputException(
				    "%s", sess->commit_error.empty()
				              ? StringUtil::Format("MESH_TX_ABORTED: transaction '%s' failed to commit", bind.env.tx_id)
				              : sess->commit_error);
			}

			enum class DurableCommitProbe : uint8_t { COMMITTED, NOT_COMMITTED, UNKNOWN };
			const string wl_tbl = QuoteMeshSqlIdentifier(state.state_catalog) + "._quack_mesh.write_log";
			const string wl_tx_key = MakeTxWriteLogKey(bind.env.origin, pkey, bind.env.tx_id);
			auto probe_durable_tx_committed = [&]() -> DurableCommitProbe {
				// R3-2: 3-way durable commit probe — distinguish confirmed NOT_COMMITTED from
				// probe query failure/invalidated DB (UNKNOWN) so a durable COMMIT whose
				// autocheckpoint failed is never reported/cached as a definite abort!
				try {
					InvokeTxTestHook(state, "tx_commit_durable_probe", bind.env.tx_id);
					std::lock_guard<std::mutex> write_guard(state.remote_write_mu);
					Connection check_conn(*context.db);
					InvokeMeshHostConnectionMarker(state, check_conn);
					auto dup_res = check_conn.Query(StringUtil::Format(
					    "SELECT 1 FROM %s WHERE qid = %s AND batch = -99 LIMIT 1", wl_tbl, SqlQuote(wl_tx_key)));
					if (!dup_res || dup_res->HasError()) {
						return DurableCommitProbe::UNKNOWN;
					}
					if (auto dchunk = dup_res->Fetch(); dchunk && dchunk->size() > 0) {
						return DurableCommitProbe::COMMITTED;
					}
					if (dup_res->HasError()) {
						return DurableCommitProbe::UNKNOWN;
					}
					return DurableCommitProbe::NOT_COMMITTED;
				} catch (...) {
					return DurableCommitProbe::UNKNOWN;
				}
			};

			if (!sess) {
				// Idempotent replay fallback after outcome-cache eviction: check durable write_log(-99)
				// strictly scoped to (origin, principal_key, tx_id) (L9 + R3-2).
				const auto probe = probe_durable_tx_committed();
				if (probe == DurableCommitProbe::COMMITTED) {
					RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
					                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms,
					                 NowEpochMs(), NowEpochMs(), 1, 0, "idempotent_replay");
					gs->static_rows.push_back({Value("OK")});
					return std::move(gs);
				}
				if (probe == DurableCommitProbe::UNKNOWN) {
					throw InvalidInputException(
					    "MESH_COMMIT_UNKNOWN(tx_id=%s): unable to verify durable commit status on '%s'",
					    bind.env.tx_id, state.node_id);
				}
				if (found_tombstone) {
					throw InvalidInputException("MESH_TX_ABORTED: transaction '%s' was rolled back on '%s'",
					                            bind.env.tx_id, state.node_id);
				}
				throw InvalidInputException("MESH_TX_NOT_FOUND: transaction '%s' not found or expired on '%s'",
				                            bind.env.tx_id, state.node_id);
			}

			// B3 + R3-5: Immediately arm RAII scope guard after entering COMMITTING so ANY thrown exception
			// (e.g. throwing MeshExecutionBinder or gate deadline) rolls back tx_conn, resets tx_conn,
			// transitions tx_state = ABORTED with the captured real abort_reason, and wakes all waiters!
			struct TxCommitCleanupGuard {
				MeshInstanceState *state_ptr = nullptr;
				std::shared_ptr<MeshOwnerTxSession> sess_ptr;
				string abort_reason;
				bool dismissed = false;

				void Dismiss() {
					dismissed = true;
				}

				~TxCommitCleanupGuard() {
					if (dismissed || !sess_ptr) {
						return;
					}
					string reason =
					    abort_reason.empty() ? "MESH_TX_ABORTED: TX_COMMIT aborted by exception" : abort_reason;
					if (!IsStructuredMeshError(reason)) {
						reason = "MESH_TX_ABORTED: " + reason;
					}
					InterruptAndRollbackTxSession(sess_ptr, reason, /*force_committing=*/true);
					if (state_ptr) {
						std::lock_guard<std::mutex> guard(state_ptr->active_txs_mu);
						RecordFinishedTxOutcomeLocked(*state_ptr, sess_ptr->tx_id);
					}
				}
			} commit_guard{&state, sess, "", false};

			const int64_t eff_deadline = ComputeEffectiveOwnerDeadlineMs(context, bind.env.deadline_ms, sess.get());
			string commit_err;
			bool committed = false;
			bool commit_unknown = false;
			try {
				// op_gate is declared INSIDE commit_guard's scope so on exception op_gate releases op_busy
				// FIRST, and then commit_guard safely rolls back & frees tx_conn!
				ScopedTxOpGate op_gate;
				op_gate.Acquire(state, sess, eff_deadline, /*allow_committing=*/true);
				if (sess->closed || !sess->tx_conn) {
					std::lock_guard<std::mutex> sguard(sess->state_mu);
					if (!sess->commit_error.empty()) {
						commit_err = sess->commit_error;
					} else if (sess->closing.load(std::memory_order_acquire)) {
						commit_err = StringUtil::Format("MESH_TX_ABORTED: transaction '%s' was aborted on '%s'",
						                                bind.env.tx_id, state.node_id);
					} else {
						commit_err = StringUtil::Format("MESH_TX_NOT_FOUND: transaction '%s' is closed on '%s'",
						                                bind.env.tx_id, state.node_id);
					}
				} else {
					InvokeMeshExecutionBinder(state, *sess->tx_conn, bind.env, bind.auth_result);
					// M11 + L7: Require non-empty signed write-set manifest and verify exact match!
					const string expected_manifest = ComputeTxWriteSetManifest(sess->applied_write_order);
					if (bind.env.sql.empty() || bind.env.sql != expected_manifest) {
						commit_err = StringUtil::Format(
						    "MESH_TX_MANIFEST_MISMATCH: expected '%s', got '%s' for transaction '%s'",
						    expected_manifest, bind.env.sql, bind.env.tx_id);
						try {
							sess->tx_conn->Query("ROLLBACK");
						} catch (...) {
						}
					}
					if (commit_err.empty()) {
						// B4: Enforce deadline BEFORE bookkeeping & COMMIT, arming commit_wd ONLY for
						// bookkeeping and DISARMING commit_wd right before running COMMIT!
						if (eff_deadline > 0 && NowEpochMs() >= eff_deadline) {
							commit_err = "MESH_DEADLINE: TX_COMMIT deadline exceeded";
							try {
								sess->tx_conn->Query("ROLLBACK");
							} catch (...) {
							}
						} else {
							ScopedDeadlineWatchdog commit_wd(state, sess->tx_conn.get(), eff_deadline);
							for (const auto &stbl : sess->stage_tables) {
								DropMeshTmpTableInActiveTx(*sess->tx_conn, state.state_catalog, stbl);
							}
							string wl_err;
							const bool wl_ok = AppendWriteLogRowInActiveTx(*sess->tx_conn, state.state_catalog,
							                                               wl_tx_key, -99, NowEpochMs(), 0, wl_err);
							const bool pre_commit_dl =
							    commit_wd.Triggered() || (eff_deadline > 0 && NowEpochMs() >= eff_deadline);
							commit_wd.Reset();

							if (pre_commit_dl) {
								commit_err = "MESH_DEADLINE: TX_COMMIT deadline exceeded";
								try {
									sess->tx_conn->Query("ROLLBACK");
								} catch (...) {
								}
							} else if (!wl_ok) {
								commit_err = "MESH_WRITE_ERROR: write_log insert failed: " + wl_err;
								try {
									sess->tx_conn->Query("ROLLBACK");
								} catch (...) {
								}
							} else {
								// B4 + R3-2: commit_wd is DISARMED. Run COMMIT and determine outcome strictly
								// from com->HasError() (using 3-way durable write_log(-99) probe on error!).
								InvokeTxTestHook(state, "tx_commit_after_disarm", bind.env.tx_id);
								auto com = sess->tx_conn->Query("COMMIT");
								if (!com->HasError()) {
									committed = true;
								} else {
									const string raw_com_err = com->GetError();
									try {
										sess->tx_conn->Query("ROLLBACK");
									} catch (...) {
									}
									const auto probe = probe_durable_tx_committed();
									if (probe == DurableCommitProbe::COMMITTED) {
										committed = true;
									} else if (probe == DurableCommitProbe::UNKNOWN) {
										commit_unknown = true;
										commit_err = StringUtil::Format(
										    "MESH_COMMIT_UNKNOWN(tx_id=%s): COMMIT errored and durable status could "
										    "not be verified on '%s': %s",
										    bind.env.tx_id, state.node_id, raw_com_err);
									} else {
										commit_err = "MESH_WRITE_ERROR: COMMIT failed: " + raw_com_err;
									}
								}
								InvokeTxTestHook(state, "tx_commit_after_commit", bind.env.tx_id);
							}
						}
					}
					{
						std::lock_guard<std::mutex> conn_guard(sess->conn_mu);
						sess->closed = true;
						sess->tx_conn.reset();
					}
				}
				// B4 + L6 + R3-2: Update state BEFORE releasing op_gate.
				// If outcome is UNKNOWN, remove from active_txs instead of caching a false ABORTED
				// while waking any in-flight waiters with MESH_COMMIT_UNKNOWN!
				if (commit_unknown) {
					std::lock_guard<std::mutex> guard(state.active_txs_mu);
					state.active_txs.erase(bind.env.tx_id);
					std::lock_guard<std::mutex> sguard(sess->state_mu);
					sess->tx_state = MeshTxSessionState::ABORTED;
					sess->commit_error = commit_err;
					sess->finished_ms = NowEpochMs();
					sess->state_cv.notify_all();
				} else {
					std::lock_guard<std::mutex> sguard(sess->state_mu);
					if (committed) {
						sess->tx_state = MeshTxSessionState::COMMITTED;
						sess->commit_error.clear();
					} else {
						sess->tx_state = MeshTxSessionState::ABORTED;
						sess->commit_error = commit_err;
					}
					sess->finished_ms = NowEpochMs();
					sess->state_cv.notify_all();
				}
				commit_guard.Dismiss();
			} catch (const std::exception &ex) {
				// R3-5: Capture real exception text before stack unwinding runs ~TxCommitCleanupGuard.
				commit_guard.abort_reason = ex.what();
				throw;
			}
			if (!commit_unknown) {
				std::lock_guard<std::mutex> guard(state.active_txs_mu);
				RecordFinishedTxOutcomeLocked(state, bind.env.tx_id);
			}
			if (!committed) {
				RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
				                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, 0,
				                 NowEpochMs(), 0, 0, commit_err);
				throw InvalidInputException("%s", commit_err);
			}
			// B4: Always run bind schema cache invalidation and LSA publication whenever committed!
			InvalidateBindSchemaCache(state);
			try {
				PublishSelfLsa(*context.db, state);
			} catch (...) {
			}
			RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
			                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, NowEpochMs(),
			                 NowEpochMs(), 1, 0, "");
			gs->static_rows.push_back({Value("OK")});
			return std::move(gs);
		}
		if (bind.env.kind == quack_mesh::EnvelopeKind::TX_ROLLBACK) {
			const int64_t rb_eff_deadline = ComputeEffectiveOwnerDeadlineMs(context, bind.env.deadline_ms);
			ReapExpiredOwnerTxs(state);
			std::shared_ptr<MeshOwnerTxSession> sess;
			std::shared_ptr<MeshOwnerTxSession> committing_sess;
			bool already_committed = false;
			{
				std::lock_guard<std::mutex> guard(state.active_txs_mu);
				const int64_t rb_now_ms = NowEpochMs();
				auto it = state.active_txs.find(bind.env.tx_id);
				if (it != state.active_txs.end() && it->second) {
					// L4: Verify origin ownership (Ed25519 verified); do not require OAuth JWT principal match
					// so expired JWTs can still roll back cleanly.
					if (it->second->origin != bind.env.origin) {
						InvokeMeshControlAuditCallback(state, "mesh.tx_denied", bind.env, {}, false,
						                               "origin_mismatch");
						throw InvalidInputException("MESH_AUTHZ_DENIED: transaction '%s' does not belong to caller '%s'",
						                            bind.env.tx_id, bind.env.origin);
					}
					MeshTxSessionState st;
					{
						std::lock_guard<std::mutex> sguard(it->second->state_mu);
						st = it->second->tx_state;
					}
					if (st == MeshTxSessionState::COMMITTED) {
						already_committed = true;
					} else if (st == MeshTxSessionState::COMMITTING) {
						// B3: Wait for COMMITTING session to finish instead of returning OK no-op!
						committing_sess = it->second;
					} else {
						sess = std::move(it->second);
						state.active_txs.erase(it);
						RecordRolledBackTxTombstoneLocked(state, bind.env.origin, bind.env.tx_id, rb_now_ms);
					}
				} else {
					// M12 + L9: Record per-origin FIFO tombstone even when tx_id is not yet present.
					RecordRolledBackTxTombstoneLocked(state, bind.env.origin, bind.env.tx_id, rb_now_ms);
				}
			}
			if (committing_sess) {
				bool record_tombstone = false;
				string unknown_commit_err;
				{
					std::unique_lock<std::mutex> sguard(committing_sess->state_mu);
					while (committing_sess->tx_state == MeshTxSessionState::COMMITTING) {
						if (rb_eff_deadline > 0) {
							const int64_t rem = rb_eff_deadline - NowEpochMs();
							if (rem <= 0) {
								throw InvalidInputException(
								    "MESH_DEADLINE: timed out waiting for in-flight TX_COMMIT during TX_ROLLBACK");
							}
							committing_sess->state_cv.wait_for(
							    sguard, std::chrono::milliseconds(std::min<int64_t>(rem, 100)));
						} else {
							committing_sess->state_cv.wait_for(sguard, std::chrono::milliseconds(100));
						}
					}
					if (committing_sess->tx_state == MeshTxSessionState::COMMITTED) {
						already_committed = true;
					} else if (committing_sess->commit_error.find("MESH_COMMIT_UNKNOWN") != string::npos) {
						unknown_commit_err = committing_sess->commit_error;
					} else {
						record_tombstone = true;
					}
				}
				// R3-1: Release committing_sess->state_mu BEFORE locking state.active_txs_mu
				// to preserve strict global lock order (active_txs_mu -> state_mu)!
				if (!unknown_commit_err.empty()) {
					throw InvalidInputException("%s", unknown_commit_err);
				}
				if (record_tombstone) {
					std::lock_guard<std::mutex> guard(state.active_txs_mu);
					RecordRolledBackTxTombstoneLocked(state, bind.env.origin, bind.env.tx_id, NowEpochMs());
				}
			}
			if (already_committed) {
				InvokeMeshControlAuditCallback(state, "mesh.tx_denied", bind.env, {}, false, "already_committed");
				throw InvalidInputException("MESH_WRITE_ERROR: transaction '%s' already committed on '%s'",
				                            bind.env.tx_id, state.node_id);
			}
			InvokeMeshControlAuditCallback(state, "mesh.tx_rollback", bind.env, {}, true, "ok");
			if (sess) {
				InterruptAndRollbackTxSession(sess, "MESH_TX_ABORTED: transaction rolled back");
			}
			EnsureTxReaperStarted(*context.db, state);
			RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
			                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, NowEpochMs(),
			                 NowEpochMs(), 1, 0, sess ? "" : "idempotent_noop");
			gs->static_rows.push_back({Value("OK")});
			return std::move(gs);
		}
		// OPT-3: Schema hash for QUERY was already verified in MeshExecBind; avoid duplicate catalog scan/SHA-256 here.
		if (bind.env.kind == quack_mesh::EnvelopeKind::WRITE ||
		    bind.env.kind == quack_mesh::EnvelopeKind::WRITE_STAGE ||
		    bind.env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) {
			const int64_t top_eff_deadline = ComputeEffectiveOwnerDeadlineMs(context, bind.env.deadline_ms);
			if (top_eff_deadline > 0 && NowEpochMs() >= top_eff_deadline) {
				throw InvalidInputException("MESH_DEADLINE: write deadline exceeded");
			}
			if (!bind.env.tx_id.empty()) {
				const string pkey = ComputeTxPrincipalKey(state, bind.env, bind.auth_result);
				ScopedTxInFlightGuard in_flight_guard;
				auto sess =
				    LookupAndAcquireOwnerTxSession(state, bind.env.tx_id, bind.env.origin, pkey, in_flight_guard);
				const int64_t eff_deadline = ComputeEffectiveOwnerDeadlineMs(context, bind.env.deadline_ms, sess.get());
				int64_t affected_rows = 0;
				bool was_replay = false;
				bool hit_deadline = false;
				bool hit_closing = false;
				string write_err;
				{
					ScopedTxOpGate op_gate;
					op_gate.Acquire(state, sess, eff_deadline, false);
					if (sess->closed || !sess->tx_conn || sess->closing.load(std::memory_order_acquire)) {
						throw InvalidInputException("MESH_TX_ABORTED: transaction '%s' is closed on '%s'",
						                            bind.env.tx_id, state.node_id);
					}
					const string write_key = bind.env.qid + ":" + std::to_string(bind.env.batch);
					auto rit = sess->applied_write_rows.find(write_key);
					if (rit != sess->applied_write_rows.end()) {
						affected_rows = rit->second;
						was_replay = true;
					} else {
						if ((bind.env.kind == quack_mesh::EnvelopeKind::WRITE ||
						     bind.env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) &&
						    !bind.env.schema_hash.empty()) {
							VerifySchemaHash(*sess->tx_conn, state, bind.env.schema_hash);
						}
						ApplyPerConnectionTimeZone(*sess->tx_conn, bind.env.tz);
						InvokeMeshExecutionBinder(state, *sess->tx_conn, bind.env, bind.auth_result);
						if (bind.env.kind == quack_mesh::EnvelopeKind::WRITE_STAGE) {
							const string stage_base = "q_" + SanitizeIdentifierSuffix(bind.env.qid);
							if (std::find(sess->stage_tables.begin(), sess->stage_tables.end(), stage_base) ==
							    sess->stage_tables.end()) {
								sess->stage_tables.push_back(stage_base);
							}
						}
						if (sess->closing.load(std::memory_order_acquire)) {
							hit_closing = true;
							write_err = StringUtil::Format("MESH_TX_ABORTED: transaction '%s' is closing on '%s'",
							                               bind.env.tx_id, state.node_id);
						} else {
							InvokeTxTestHook(state, "tx_write_before_query", bind.env.tx_id);
							// M10: Enforce deadline watchdog on in-tx writes AND re-interrupt on closing.
							// Note: InterruptAndRollbackTxSession also polls & re-interrupts every 15ms while
							// waiting on op_busy, so an interrupt landing right before Query() is never lost.
							ScopedDeadlineWatchdog write_wd(state, sess->tx_conn.get(), eff_deadline);
							auto exec_res = sess->tx_conn->Query(bind.env.sql);
							hit_closing = sess->closing.load(std::memory_order_acquire);
							hit_deadline =
							    !hit_closing && (write_wd.Triggered() ||
							                     (eff_deadline > 0 && NowEpochMs() >= eff_deadline));
							write_wd.Reset();
							if (hit_closing) {
								write_err = StringUtil::Format("MESH_TX_ABORTED: transaction '%s' was aborted on '%s'",
								                               bind.env.tx_id, state.node_id);
							} else if (hit_deadline) {
								write_err = "MESH_DEADLINE: write deadline exceeded";
								// L8 + R3-4: Roll back, close, and reset tx_conn INSIDE op_gate before releasing
								// op_busy so a queued TX_COMMIT waiting on op_gate cannot win the gate and
								// commit an applied-but-unrecorded write!
								sess->closing.store(true, std::memory_order_release);
								unique_ptr<Connection> conn_to_drop;
								{
									std::lock_guard<std::mutex> conn_guard(sess->conn_mu);
									if (!sess->closed && sess->tx_conn) {
										sess->closed = true;
										conn_to_drop = std::move(sess->tx_conn);
									}
								}
								if (conn_to_drop) {
									try {
										conn_to_drop->Query("ROLLBACK");
									} catch (...) {
									}
									conn_to_drop.reset();
								}
								{
									std::lock_guard<std::mutex> sguard(sess->state_mu);
									if (sess->commit_error.empty()) {
										sess->commit_error =
										    "MESH_TX_ABORTED: in-tx write exceeded deadline; transaction aborted";
									}
									if (sess->tx_state == MeshTxSessionState::ACTIVE) {
										sess->tx_state = MeshTxSessionState::ABORTED;
										sess->finished_ms = NowEpochMs();
									}
									sess->state_cv.notify_all();
								}
							} else if (exec_res->HasError()) {
								write_err = exec_res->GetError();
							} else {
								if (auto res_chunk = exec_res->Fetch();
								    res_chunk && res_chunk->size() > 0 && res_chunk->ColumnCount() > 0 &&
								    res_chunk->data[0].GetType().IsIntegral()) {
									affected_rows = res_chunk->GetValue(0, 0).GetValue<int64_t>();
								}
								sess->applied_write_rows[write_key] = affected_rows;
								sess->applied_write_order.push_back(write_key);
								if (bind.env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) {
									const string stage_base = "q_" + SanitizeIdentifierSuffix(bind.env.qid);
									DropMeshTmpTableInActiveTx(*sess->tx_conn, state.state_catalog, stage_base);
								}
							}
						}
					}
				}
				if (hit_deadline) {
					in_flight_guard.Reset();
					{
						std::lock_guard<std::mutex> guard(state.active_txs_mu);
						RecordFinishedTxOutcomeLocked(state, bind.env.tx_id);
					}
				}
				if (!write_err.empty()) {
					RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
					                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, 0,
					                 NowEpochMs(), 0, 0, write_err);
					if (hit_closing || hit_deadline || IsStructuredMeshError(write_err)) {
						throw InvalidInputException("%s", write_err);
					}
					throw InvalidInputException("MESH_WRITE_ERROR: %s", write_err);
				}
				RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
				                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, NowEpochMs(),
				                 NowEpochMs(), affected_rows, 0, was_replay ? "idempotent_replay" : "");
				gs->static_rows.push_back({Value::BIGINT(affected_rows)});
				return std::move(gs);
			}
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
				std::lock_guard<std::mutex> write_guard(state.remote_write_mu);
				const string wl_tbl = QuoteMeshSqlIdentifier(state.state_catalog) + "._quack_mesh.write_log";
				const int32_t batch_i32 = static_cast<int32_t>(bind.env.batch);

				// B5: Separate internal host-marked connection for _quack_mesh.write_log lookup & mesh_tmp prep/cleanup.
				Connection internal_conn(*context.db);
				InvokeMeshHostConnectionMarker(state, internal_conn);
				auto dup_res = internal_conn.Query(StringUtil::Format(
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
						auto mk_schema = internal_conn.Query(
						    "CREATE SCHEMA IF NOT EXISTS " + QuoteMeshSqlIdentifier(state.state_catalog) + ".mesh_tmp");
						if (mk_schema->HasError()) {
							throw InvalidInputException("MESH_WRITE_ERROR: failed to create mesh_tmp schema: %s",
							                            mk_schema->GetError());
						}
					}

					auto drop_stage_tables = [&]() {
						const string stage_base = "q_" + SanitizeIdentifierSuffix(bind.env.qid);
						const string stage_base_lower = StringUtil::Lower(stage_base);
						internal_conn.Query("DROP TABLE IF EXISTS " + QualifiedMeshTmpTable(state, stage_base));
						auto list_res = internal_conn.Query(StringUtil::Format(
						    "SELECT table_name FROM information_schema.tables "
						    "WHERE table_catalog = %s AND table_schema = 'mesh_tmp' "
						    "  AND starts_with(lower(table_name), %s)",
						    SqlQuote(state.state_catalog), SqlQuote(stage_base_lower + "_")));
						if (list_res && !list_res->HasError()) {
							vector<string> extra_tables;
							while (auto lchunk = list_res->Fetch()) {
								for (idx_t r = 0; r < lchunk->size(); ++r) {
									extra_tables.push_back(lchunk->GetValue(0, r).ToString());
								}
							}
							for (const auto &tname : extra_tables) {
								internal_conn.Query("DROP TABLE IF EXISTS " + QualifiedMeshTmpTable(state, tname));
							}
						}
					};

					// B5 + M8: Execute remote user SQL on an UNMARKED connection bound via
					// InvokeMeshExecutionBinder (NEVER carrying HostConnectionMarker bypass state!),
					// and record write_log atomically inside user_conn's tx via InternalAppender.
					Connection user_conn(*context.db);
					ApplyPerConnectionTimeZone(user_conn, bind.env.tz);
					InvokeMeshExecutionBinder(state, user_conn, bind.env, bind.auth_result);

					auto beg = user_conn.Query("BEGIN TRANSACTION");
					if (beg->HasError()) {
						throw InvalidInputException("MESH_WRITE_ERROR: BEGIN failed: %s", beg->GetError());
					}
					ScopedDeadlineWatchdog write_wd(state, &user_conn, top_eff_deadline);
					auto exec_res = user_conn.Query(bind.env.sql);
					const bool hit_deadline =
					    write_wd.Triggered() || (top_eff_deadline > 0 && NowEpochMs() >= top_eff_deadline);
					write_wd.Reset();
					if (hit_deadline) {
						user_conn.Query("ROLLBACK");
						if (bind.env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) {
							drop_stage_tables();
						}
						write_err = "MESH_DEADLINE: write deadline exceeded";
					} else if (exec_res->HasError()) {
						user_conn.Query("ROLLBACK");
						if (bind.env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) {
							drop_stage_tables();
						}
						write_err = exec_res->GetError();
					} else {
						if (auto res_chunk = exec_res->Fetch();
						    res_chunk && res_chunk->size() > 0 && res_chunk->ColumnCount() > 0 &&
						    res_chunk->data[0].GetType().IsIntegral()) {
							affected_rows = res_chunk->GetValue(0, 0).GetValue<int64_t>();
						}
						string wl_err;
						if (!AppendWriteLogRowInActiveTx(user_conn, state.state_catalog, bind.env.qid, batch_i32,
						                                 NowEpochMs(), affected_rows, wl_err)) {
							user_conn.Query("ROLLBACK");
							throw InvalidInputException("MESH_WRITE_ERROR: write_log insert failed: %s", wl_err);
						}
						InvokeTxTestHook(state, "autocommit_before_commit", bind.env.qid);
						auto com = user_conn.Query("COMMIT");
						if (com->HasError()) {
							const string raw_com_err = com->GetError();
							try {
								user_conn.Query("ROLLBACK");
							} catch (...) {
							}
							// R3-2: Verify durable write_log on internal_conn before declaring COMMIT failed!
							bool confirmed_committed = false;
							bool confirmed_not_committed = false;
							try {
								InvokeTxTestHook(state, "autocommit_durable_probe", bind.env.qid);
								auto verify_res = internal_conn.Query(StringUtil::Format(
								    "SELECT rows FROM %s WHERE qid = %s AND batch = %d LIMIT 1", wl_tbl,
								    SqlQuote(bind.env.qid), batch_i32));
								if (verify_res && !verify_res->HasError()) {
									if (auto vchunk = verify_res->Fetch(); vchunk && vchunk->size() > 0) {
										affected_rows = vchunk->GetValue(0, 0).GetValue<int64_t>();
										confirmed_committed = true;
									} else if (!verify_res->HasError()) {
										confirmed_not_committed = true;
									}
								}
							} catch (...) {
							}
							if (confirmed_committed) {
								// Durable COMMIT actually succeeded; proceed cleanly.
							} else if (confirmed_not_committed) {
								throw InvalidInputException("MESH_WRITE_ERROR: COMMIT failed: %s", raw_com_err);
							} else {
								throw InvalidInputException(
								    "MESH_COMMIT_UNKNOWN(qid=%s): COMMIT errored and durable status could not be "
								    "verified on '%s': %s",
								    bind.env.qid, state.node_id, raw_com_err);
							}
						}
						// Drop stage tables on internal_conn AFTER user_conn committed cleanly.
						if (bind.env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) {
							drop_stage_tables();
						}
					}
				}
			}

			if (!write_err.empty()) {
				RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
				                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, 0,
				                 NowEpochMs(), 0, 0, write_err);
				if (write_err.find("MESH_DEADLINE") != string::npos) {
					throw InvalidInputException("%s", write_err);
				}
				throw InvalidInputException("MESH_WRITE_ERROR: %s", write_err);
			}
			if (!was_replay && (bind.env.kind == quack_mesh::EnvelopeKind::WRITE ||
			                    bind.env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT)) {
				// W3: Invalidate owner bind schema LRU cache on remote write commit.
				InvalidateBindSchemaCache(state);
				// OPT-7: Bump self LSA stats_digest/catalog_digest so peers detect write changes automatically.
				try {
					PublishSelfLsa(*context.db, state);
				} catch (...) {
				}
			}
			RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
			                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, NowEpochMs(),
			                 NowEpochMs(), affected_rows, 0, was_replay ? "idempotent_replay" : "");
			gs->static_rows.push_back({Value::BIGINT(affected_rows)});
			return std::move(gs);
		}
	}

	// Streaming path (relay OR owner QUERY)
	if (bind.is_relay && bind.pending_relay) {
		unique_ptr<Connection> handed_conn;
		unique_ptr<QueryResult> handed_res;
		std::shared_ptr<void> handed_lease;
		int64_t handed_t0 = 0;
		{
			std::lock_guard<std::mutex> guard(bind.pending_relay->mu);
			if (bind.pending_relay->conn && bind.pending_relay->res) {
				handed_conn = std::move(bind.pending_relay->conn);
				handed_res = std::move(bind.pending_relay->res);
				handed_lease = std::move(bind.pending_relay->pool_lease);
				handed_t0 = bind.pending_relay->t0_ms;
			}
		}
		if (handed_conn && handed_res) {
			if (handed_t0 > 0) {
				gs->t0_ms = handed_t0;
			}
			gs->stream_conn = std::move(handed_conn);
			gs->pool_lease = std::move(handed_lease);
			gs->deadline_watchdog.Arm(state, gs->stream_conn.get(), bind.env.deadline_ms);
			gs->stream = make_uniq<QueryResultStream<ChunkFormat>>(std::move(handed_res));
			return std::move(gs);
		}
	}

	if (bind.env.deadline_ms > 0 && NowEpochMs() >= bind.env.deadline_ms) {
		RecordTraceLocal(*context.db, state, bind.env.qid, bind.is_relay ? "relay" : "owner",
		                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", bind.next_hop_id, gs->t0_ms, 0,
		                 NowEpochMs(), 0, 0, "MESH_DEADLINE", 1, static_cast<int32_t>(bind.env.hop));
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
	}

	// Wave 3 Feature C + B1 + B2 + M6 + M7 + M14: Stream owner-side QUERY inside an active leased
	// transaction session using Connection::Submit() + revocable MeshTxStreamController (O(chunk) memory
	// for normal scans, zero held OS mutex between Fetch() chunks, cooperative spooling on same-tx
	// preemption up to 64 MiB, immediate revocation on TX_ROLLBACK / mesh_down / max_lifetime_ms).
	if (!bind.is_relay && !bind.env.tx_id.empty()) {
		const string pkey = ComputeTxPrincipalKey(state, bind.env, bind.auth_result);
		ScopedTxInFlightGuard in_flight_guard;
		auto sess = LookupAndAcquireOwnerTxSession(state, bind.env.tx_id, bind.env.origin, pkey, in_flight_guard);
		const int64_t eff_deadline = ComputeEffectiveOwnerDeadlineMs(context, bind.env.deadline_ms, sess.get());
		if (eff_deadline > 0 && NowEpochMs() >= eff_deadline) {
			throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
		}
		ScopedTxOpGate op_gate;
		op_gate.Acquire(state, sess, eff_deadline, false);
		if (sess->closed || !sess->tx_conn || sess->closing.load(std::memory_order_acquire)) {
			throw InvalidInputException("MESH_TX_ABORTED: transaction '%s' is closed on '%s'", bind.env.tx_id,
			                            state.node_id);
		}
		ApplyPerConnectionTimeZone(*sess->tx_conn, bind.env.tz);
		InvokeMeshExecutionBinder(state, *sess->tx_conn, bind.env, bind.auth_result);

		ScopedDeadlineWatchdog submit_wd(state, sess->tx_conn.get(), eff_deadline);
		auto res = sess->tx_conn->Submit(bind.downstream_sql);
		const bool hit_deadline = submit_wd.Triggered() || (eff_deadline > 0 && NowEpochMs() >= eff_deadline);
		submit_wd.Reset();
		if (res->HasError() || hit_deadline) {
			const string err_msg = hit_deadline ? "MESH_DEADLINE: query deadline exceeded" : res->GetError();
			CloseAndResetStreamNoThrow(res);
			op_gate.Release();
			in_flight_guard.Reset();
			RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
			                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs->t0_ms, 0, NowEpochMs(),
			                 0, 0, ExtractCleanMeshError(err_msg), 1, static_cast<int32_t>(bind.env.hop));
			if (hit_deadline) {
				throw InvalidInputException("%s", err_msg);
			}
			throw InvalidInputException("MESH_QUERY_ERROR: %s", err_msg);
		}
		auto ctrl = std::make_shared<MeshTxStreamController>();
		ctrl->stream = make_uniq<QueryResultStream<ChunkFormat>>(std::move(res));
		{
			std::lock_guard<std::mutex> glk(sess->gate_mu);
			D_ASSERT(!sess->active_stream);
			sess->active_stream = ctrl;
		}
		gs->tx_session = std::move(sess);
		gs->tx_in_flight_guard = std::move(in_flight_guard);
		gs->tx_stream_ctrl = std::move(ctrl);
		gs->tx_effective_deadline_ms = eff_deadline;
		op_gate.Release();
		return std::move(gs);
	}

	if (bind.is_relay) {
		const int64_t remaining_ms =
		    bind.env.deadline_ms > 0 ? std::max<int64_t>(50, bind.env.deadline_ms - NowEpochMs()) : 60000;
		PooledTransportResult pooled_relay;
		string pool_err;
		if (TrySubmitPooledQuackQuery(*context.db, state, bind.next_hop_id, bind.next_hop_uri, bind.next_hop_disable_ssl,
		                              bind.next_hop_token, bind.downstream_inner_sql, remaining_ms, bind.pool_size,
		                              pooled_relay, pool_err)) {
			gs->pool_lease = std::move(pooled_relay.lease);
			gs->stream_conn = std::move(pooled_relay.conn);
			gs->deadline_watchdog.Arm(state, gs->stream_conn.get(), bind.env.deadline_ms);
			gs->stream = make_uniq<QueryResultStream<ChunkFormat>>(std::move(pooled_relay.res));
			return std::move(gs);
		}
		if (!pool_err.empty()) {
			const bool hit_deadline = (pool_err.find("MESH_DEADLINE") != string::npos);
			RecordTraceLocal(*context.db, state, bind.env.qid, "relay",
			                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", bind.next_hop_id, gs->t0_ms, 0,
			                 NowEpochMs(), 0, 0, ExtractCleanMeshError(pool_err), 1,
			                 static_cast<int32_t>(bind.env.hop));
			if (hit_deadline) {
				throw InvalidInputException("%s", pool_err);
			}
			ThrowRelayDownstreamError(state, bind.next_hop_id, bind.env.hop, 0, pool_err);
		}
	}

	gs->stream_conn = make_uniq<Connection>(*context.db);
	int64_t stream_deadline_ms = bind.env.deadline_ms;
	if (bind.is_relay) {
		InvokeMeshHostConnectionMarker(state, *gs->stream_conn);
		const int64_t remaining_ms =
		    bind.env.deadline_ms > 0 ? std::max<int64_t>(50, bind.env.deadline_ms - NowEpochMs()) : 60000;
		ApplyPerConnectionHttpSettings(*gs->stream_conn, remaining_ms);
	} else {
		stream_deadline_ms = ComputeEffectiveOwnerDeadlineMs(context, bind.env.deadline_ms);
		ApplyPerConnectionTimeZone(*gs->stream_conn, bind.env.tz);
		InvokeMeshExecutionBinder(state, *gs->stream_conn, bind.env, bind.auth_result);
	}
	gs->deadline_watchdog.Arm(state, gs->stream_conn.get(), stream_deadline_ms);
	auto res = gs->stream_conn->Submit(bind.downstream_sql);
	if (res->HasError()) {
		const bool hit_deadline =
		    gs->deadline_watchdog.Triggered() || (stream_deadline_ms > 0 && NowEpochMs() >= stream_deadline_ms);
		gs->deadline_watchdog.Reset();
		const string err_msg = hit_deadline ? "MESH_DEADLINE: query deadline exceeded" : res->GetError();
		RecordTraceLocal(*context.db, state, bind.env.qid, bind.is_relay ? "relay" : "owner",
		                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", bind.next_hop_id, gs->t0_ms, 0,
		                 NowEpochMs(), 0, 0, ExtractCleanMeshError(err_msg), 1, static_cast<int32_t>(bind.env.hop));
		if (hit_deadline) {
			throw InvalidInputException("%s", err_msg);
		}
		if (bind.is_relay) {
			ThrowRelayDownstreamError(state, bind.next_hop_id, bind.env.hop, 0, err_msg);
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

	// B1 + B2 + M6 + M7: Revocable / cooperatively spoolable owner in-tx streaming QUERY path.
	if (gs.tx_stream_ctrl && gs.tx_session) {
		auto sess = gs.tx_session;
		auto ctrl = gs.tx_stream_ctrl;
		const int64_t eff_deadline = gs.tx_effective_deadline_ms;

		auto fail_tx_stream = [&](const string &err_msg) {
			gs.ReleaseExecutionResources(false);
			if (!gs.trace_recorded) {
				gs.trace_recorded = true;
				RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
				                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs.t0_ms, gs.t_first_ms,
				                 NowEpochMs(), gs.total_rows, gs.total_bytes, ExtractCleanMeshError(err_msg), 1,
				                 static_cast<int32_t>(bind.env.hop));
			}
			if (IsStructuredMeshError(err_msg)) {
				throw InvalidInputException("%s", ExtractCleanMeshError(err_msg));
			}
			throw InvalidInputException("MESH_QUERY_ERROR: %s", err_msg);
		};

		if (eff_deadline > 0 && NowEpochMs() >= eff_deadline) {
			fail_tx_stream("MESH_DEADLINE: query deadline exceeded during stream");
		}

		bool fetch_live = false;
		bool read_spooled = false;
		{
			std::unique_lock<std::mutex> glk(sess->gate_mu);
			while (true) {
				if (ctrl->revoked) {
					const string rev_err = ctrl->revoke_error.empty()
					                           ? "MESH_TX_ABORTED: transaction stream revoked"
					                           : ctrl->revoke_error;
					glk.unlock();
					fail_tx_stream(rev_err);
				}
				if (sess->closing.load(std::memory_order_acquire)) {
					glk.unlock();
					fail_tx_stream("MESH_TX_ABORTED: transaction aborted");
				}
				if (ctrl->spooled_complete) {
					read_spooled = true;
					break;
				}
				if (ctrl->stream_closed || !ctrl->stream) {
					break;
				}
				if (!sess->op_busy && sess->active_stream == ctrl) {
					ctrl->chunk_fetching = true;
					fetch_live = true;
					break;
				}
				if (eff_deadline > 0) {
					const int64_t rem = eff_deadline - NowEpochMs();
					if (rem <= 0) {
						glk.unlock();
						fail_tx_stream("MESH_DEADLINE: query deadline exceeded during stream");
					}
					sess->gate_cv.wait_for(glk, std::chrono::milliseconds(std::min<int64_t>(rem, 25)));
				} else {
					sess->gate_cv.wait_for(glk, std::chrono::milliseconds(25));
				}
			}
		}

		if (read_spooled) {
			if (!ctrl->spooled || ctrl->spooled_offset >= ctrl->spooled->ChunkCount()) {
				gs.ReleaseExecutionResources(false);
				output.SetCardinalityUnsafe(0);
				if (!gs.trace_recorded) {
					gs.trace_recorded = true;
					RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
					                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs.t0_ms,
					                 gs.t_first_ms, NowEpochMs(), gs.total_rows, gs.total_bytes, "", 1,
					                 static_cast<int32_t>(bind.env.hop));
				}
				return;
			}
			if (!gs.spooled_chunk_initialized) {
				ctrl->spooled->InitializeScanChunk(gs.spooled_chunk);
				gs.spooled_chunk_initialized = true;
			}
			gs.spooled_chunk.Reset();
			ctrl->spooled->FetchChunk(ctrl->spooled_offset++, gs.spooled_chunk);
			if (gs.t_first_ms == 0) {
				gs.t_first_ms = NowEpochMs();
			}
			gs.total_rows += static_cast<int64_t>(gs.spooled_chunk.size());
			gs.total_bytes += static_cast<int64_t>(gs.spooled_chunk.GetAllocationSize());
			output.Reference(gs.spooled_chunk);
			return;
		}

		if (!fetch_live) {
			gs.ReleaseExecutionResources(false);
			output.SetCardinalityUnsafe(0);
			if (!gs.trace_recorded) {
				gs.trace_recorded = true;
				RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
				                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs.t0_ms, gs.t_first_ms,
				                 NowEpochMs(), gs.total_rows, gs.total_bytes, "", 1,
				                 static_cast<int32_t>(bind.env.hop));
			}
			return;
		}

		Connection *raw_conn = nullptr;
		{
			std::lock_guard<std::mutex> cguard(sess->conn_mu);
			raw_conn = sess->tx_conn.get();
		}
		// Arm deadline watchdog ONLY during active Fetch() while ctrl->chunk_fetching == true
		// (tx_conn is guaranteed alive until chunk_fetching becomes false!).
		ScopedDeadlineWatchdog fetch_wd;
		if (raw_conn && eff_deadline > 0) {
			fetch_wd.Arm(state, raw_conn, eff_deadline);
		}
		unique_ptr<DataChunk> chunk;
		string fetch_err;
		try {
			chunk = ctrl->stream->Fetch();
			if (ctrl->stream->HasError()) {
				fetch_err = ctrl->stream->GetError();
			}
		} catch (std::exception &ex) {
			fetch_err = ex.what();
		}
		const bool hit_deadline = fetch_wd.Triggered() || (eff_deadline > 0 && NowEpochMs() >= eff_deadline);
		fetch_wd.Reset();

		const bool is_eof_or_err = hit_deadline || !fetch_err.empty() || !chunk || chunk->size() == 0;
		if (is_eof_or_err) {
			CloseAndResetStreamNoThrow(ctrl->stream);
		}
		bool was_revoked = false;
		string rev_err;
		{
			std::lock_guard<std::mutex> glk(sess->gate_mu);
			if (is_eof_or_err) {
				ctrl->stream_closed = true;
				if (sess->active_stream == ctrl) {
					sess->active_stream.reset();
				}
			}
			was_revoked = ctrl->revoked;
			rev_err = ctrl->revoke_error;
			ctrl->chunk_fetching = false;
		}
		ctrl->fetch_cv.notify_all();
		sess->gate_cv.notify_all();

		if (was_revoked) {
			fail_tx_stream(rev_err.empty() ? "MESH_TX_ABORTED: transaction aborted" : rev_err);
		}
		if (hit_deadline) {
			fail_tx_stream("MESH_DEADLINE: query deadline exceeded during stream");
		}
		if (!fetch_err.empty()) {
			if (sess->closing.load(std::memory_order_acquire)) {
				fail_tx_stream("MESH_TX_ABORTED: transaction aborted");
			}
			fail_tx_stream(fetch_err);
		}
		if (!chunk || chunk->size() == 0) {
			gs.ReleaseExecutionResources(false);
			output.SetCardinalityUnsafe(0);
			if (!gs.trace_recorded) {
				gs.trace_recorded = true;
				RecordTraceLocal(*context.db, state, bind.env.qid, "owner",
				                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", "", gs.t0_ms, gs.t_first_ms,
				                 NowEpochMs(), gs.total_rows, gs.total_bytes, "", 1,
				                 static_cast<int32_t>(bind.env.hop));
			}
			return;
		}

		gs.current_chunk = std::move(chunk);
		if (gs.t_first_ms == 0) {
			gs.t_first_ms = NowEpochMs();
		}
		gs.total_rows += static_cast<int64_t>(gs.current_chunk->size());
		gs.total_bytes += static_cast<int64_t>(gs.current_chunk->GetAllocationSize());
		output.Reference(*gs.current_chunk);
		return;
	}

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

	auto abort_on_deadline = [&]() {
		MarkPooledLeaseUnhealthy(gs.pool_lease);
		gs.ReleaseExecutionResources(true);
		if (!gs.trace_recorded) {
			gs.trace_recorded = true;
			RecordTraceLocal(*context.db, state, bind.env.qid, bind.is_relay ? "relay" : "owner",
			                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", bind.next_hop_id, gs.t0_ms,
			                 gs.t_first_ms, NowEpochMs(), gs.total_rows, gs.total_bytes, "MESH_DEADLINE", 1,
			                 static_cast<int32_t>(bind.env.hop));
		}
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded during stream");
	};

	if (gs.deadline_watchdog.Triggered() || (bind.env.deadline_ms > 0 && NowEpochMs() >= bind.env.deadline_ms)) {
		abort_on_deadline();
	}

	try {
		gs.current_chunk = gs.stream->Fetch();
		if (gs.stream->HasError()) {
			gs.stream->GetErrorObject().Throw();
		}
	} catch (std::exception &ex) {
		if (gs.deadline_watchdog.Triggered() || (bind.env.deadline_ms > 0 && NowEpochMs() >= bind.env.deadline_ms)) {
			abort_on_deadline();
		}
		const string msg = ex.what();
		if (gs.pool_lease && !quack_mesh::IsSlotPreservingRemoteMeshError(msg) &&
		    (IsRetryableMeshTransportError(msg) || msg.find("Transferred a partial file") != string::npos ||
		     msg.find("IO Error") != string::npos)) {
			MarkPooledLeaseUnhealthy(gs.pool_lease);
		}
		gs.ReleaseExecutionResources(false);
		if (!gs.trace_recorded) {
			gs.trace_recorded = true;
			RecordTraceLocal(*context.db, state, bind.env.qid, bind.is_relay ? "relay" : "owner",
			                 bind.env.hop > 0 ? bind.env.route[bind.env.hop - 1] : "", bind.next_hop_id, gs.t0_ms,
			                 gs.t_first_ms, NowEpochMs(), gs.total_rows, gs.total_bytes, ExtractCleanMeshError(msg), 1,
			                 static_cast<int32_t>(bind.env.hop));
		}
		if (bind.is_relay) {
			ThrowRelayDownstreamError(state, bind.next_hop_id, bind.env.hop, gs.total_rows, msg);
		}
		if (IsStructuredMeshError(msg)) {
			throw InvalidInputException("%s", ExtractCleanMeshError(msg));
		}
		throw InvalidInputException("MESH_QUERY_ERROR: %s", msg);
	}

	if (gs.deadline_watchdog.Triggered() || (bind.env.deadline_ms > 0 && NowEpochMs() >= bind.env.deadline_ms)) {
		abort_on_deadline();
	}

	if (!gs.current_chunk || gs.current_chunk->size() == 0) {
		gs.ReleaseExecutionResources(false);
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
		throw InvalidInputException("MESH_NOT_READY: mesh_ping: node is not initialized");
	}
	if (input.inputs.empty() || input.inputs[0].IsNull()) {
		throw InvalidInputException("mesh_ping: destination node_id cannot be NULL");
	}
	auto bd = make_uniq<MeshPingBindData>();
	bd->dest_node = input.inputs[0].ToString();
	if (input.inputs.size() >= 2 && !input.inputs[1].IsNull()) {
		bd->count = input.inputs[1].GetValue<int32_t>();
	} else {
		auto cnt_it = input.named_parameters.find(Identifier("count"));
		if (cnt_it != input.named_parameters.end() && !cnt_it->second.IsNull()) {
			bd->count = cnt_it->second.GetValue<int32_t>();
		}
	}
	if (bd->count <= 0 || bd->count > 100) {
		throw InvalidInputException("mesh_ping: count must be between 1 and 100");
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
				if (kv.second.state != "DOWN" && kv.second.source == "paired") {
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
		string target;
		string err;
		if (!ResolveAndRegisterDnsPeer(state, dest_node, target, err) &&
		    !ResolveAndRegisterTunnelPeer(*context.db, state, dest_node, target, err)) {
			ResolveAndRegisterMdnsPeer(state, dest_node, target, err);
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
	InvokeMeshHostConnectionMarker(state, conn);
	for (int32_t i = 0; i < count; ++i) {
		quack_mesh::Envelope env;
		env.v = quack_mesh::kEnvelopeVersion;
		env.qid = GenerateQid();
		env.kind = quack_mesh::EnvelopeKind::PING;
		env.origin = state.node_id;
		env.route = route;
		env.hop = 1;
		env.deadline_ms = NowEpochMs() + 10000;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			if (!state.dns_domain.empty() || !state.tunnel_secret.empty() || state.mdns_enabled) {
				env.origin_pubkey = state.identity_pubkey_b64;
			}
		}

		string err;
		auto keys = SnapshotIdentityKeys(state);
		if (!keys || !quack_mesh::SignEnvelope(env, keys->private_key, err)) {
			throw InternalException("mesh_ping: failed to sign PING envelope: %s", err);
		}
		const string wire = quack_mesh::EncodeEnvelopeWire(env);
		const string inner = "FROM mesh_exec(" + SqlQuote(wire) + ")";
		const bool flat_discovery = !state.dns_domain.empty() || !state.tunnel_secret.empty() || state.mdns_enabled;
		const string effective_token =
		    !first_hop.outbound_token.empty() ? first_hop.outbound_token : (flat_discovery ? "dns-mesh" : "");
		string q = BuildQuackQueryCall(first_hop.uri, inner, EffectiveLinkDisableSsl(state, first_hop),
		                               effective_token);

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

void CheckRemoteSqlStatements(MeshInstanceState &state, Connection &conn, quack_mesh::EnvelopeKind kind,
                              const string &qid, const vector<unique_ptr<SQLStatement>> &statements) {
	conn.context->config.use_replacement_scans = false;
	conn.context->config.user_settings.SetUserSetting(EnableExternalAccessSetting::SettingIndex, Value::BOOLEAN(false));
	string state_catalog;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state_catalog = state.state_catalog;
	}
	RemoteSqlGuard {state, conn, kind, state_catalog, StringUtil::Lower("q_" + SanitizeIdentifierSuffix(qid))}
	    .CheckStatements(statements);
}

void CheckRemoteSql(MeshInstanceState &state, Connection &conn, quack_mesh::EnvelopeKind kind, const string &qid,
                    const string &sql) {
	Parser parser(Parser::GetBuiltinParser());
	parser.ParseQuery(sql);
	CheckRemoteSqlStatements(state, conn, kind, qid, parser.statements);
}

MeshTxStreamController::~MeshTxStreamController() {
	CloseAndResetStreamNoThrow(stream);
	spooled.reset();
}

MeshOwnerTxSession::~MeshOwnerTxSession() {
	closing.store(true, std::memory_order_release);
	std::shared_ptr<MeshTxStreamController> stream_to_close;
	{
		std::lock_guard<std::mutex> glk(gate_mu);
		stream_to_close = std::move(active_stream);
	}
	if (stream_to_close) {
		CloseAndResetStreamNoThrow(stream_to_close->stream);
	}
	unique_ptr<Connection> conn_to_drop;
	{
		std::lock_guard<std::mutex> conn_guard(conn_mu);
		if (!closed && tx_conn) {
			closed = true;
			conn_to_drop = std::move(tx_conn);
		}
	}
	if (conn_to_drop) {
		try {
			conn_to_drop->Query("ROLLBACK");
		} catch (...) {
		}
		conn_to_drop.reset();
	}
}

MeshTxReaper::~MeshTxReaper() {
	if (!shared) {
		return;
	}
	std::thread to_join;
	{
		std::lock_guard<std::mutex> lock(shared->mu);
		shared->stop.store(true, std::memory_order_release);
		shared->started = false;
		if (shared->worker.joinable()) {
			to_join = std::move(shared->worker);
		}
	}
	shared->cv.notify_all();
	if (to_join.joinable()) {
		// C1: If reaping the last tx_conn dropped the last DatabaseInstance reference on the
		// reaper thread itself, detach cleanly instead of self-joining (which triggers std::terminate).
		if (to_join.get_id() == std::this_thread::get_id()) {
			to_join.detach();
		} else {
			to_join.join();
		}
	}
}

void CloseAllOwnerTxs(MeshInstanceState &state) {
	vector<std::shared_ptr<MeshOwnerTxSession>> to_close;
	{
		std::lock_guard<std::mutex> guard(state.active_txs_mu);
		state.tx_accepting = false;
		to_close.reserve(state.active_txs.size());
		for (auto &kv : state.active_txs) {
			if (kv.second) {
				to_close.push_back(std::move(kv.second));
			}
		}
		state.active_txs.clear();
		state.finished_tx_order.clear();
		state.rolled_back_tx_tombstones.clear();
	}
	for (auto &sess : to_close) {
		InterruptAndRollbackTxSession(sess, "MESH_NOT_READY: node shutting down");
	}
	StopTxReaper(state);
}

void ResetOwnerTxManager(MeshInstanceState &state) {
	{
		std::lock_guard<std::mutex> guard(state.active_txs_mu);
		state.tx_accepting = true;
	}
	if (auto self = state.tx_reaper.shared) {
		std::lock_guard<std::mutex> lock(self->mu);
		if (!self->started) {
			self->stop.store(false, std::memory_order_release);
		}
	}
}

string ComputeTxWriteSetManifest(const vector<string> &ordered_write_keys) {
	string canonical;
	for (const auto &k : ordered_write_keys) {
		canonical += k;
		canonical.push_back('\n');
	}
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> digest{};
	quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(canonical.data()), canonical.size(), digest);
	return "manifest_sha256=" + HexEncodeTxSha256(digest) + ";count=" + std::to_string(ordered_write_keys.size());
}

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

bool HasMeshSqlLiteral(const LogicalType &type) {
	return !TypeVisitor::Contains(type, LogicalTypeId::UNION) && !TypeVisitor::Contains(type, LogicalTypeId::VARIANT);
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
		const string ls = StringUtil::Lower(s);
		if (ls == "nan" || ls == "-nan" || ls == "+nan" || ls == "inf" || ls == "+inf" || ls == "-inf" ||
		    ls == "infinity" || ls == "+infinity" || ls == "-infinity") {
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
		if (!HasMeshSqlLiteral(type)) {
			throw NotImplementedException("MESH_UNSUPPORTED_TYPE: a %s value cannot be sent to a remote node",
			                              type.ToString());
		}
		return "CAST(" + SqlQuote(val.ToString()) + " AS " + type.ToString() + ")";
	}
}

void RunWriteTmpTtlGc(DatabaseInstance &db, MeshInstanceState &state, int64_t ttl_ms) {
	if (ttl_ms <= 0) {
		return;
	}
	const int64_t cutoff_ms = NowEpochMs() - ttl_ms;
	std::lock_guard<std::mutex> write_guard(state.remote_write_mu);
	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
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
thread_local string g_tls_session_tz;
thread_local string g_tls_tx_id;
thread_local bool g_tls_has_pool_size = false;
thread_local uint64_t g_tls_pool_size = 4;

uint64_t GetEffectivePoolSize(DatabaseInstance &db) {
	if (g_tls_has_pool_size) {
		return g_tls_pool_size;
	}
	auto &cfg = DBConfig::GetConfig(db);
	ExtensionOption ext_opt;
	if (cfg.TryGetExtensionOption(Identifier("mesh_pool_size_per_peer"), ext_opt) &&
	    ext_opt.setting_index.IsValid()) {
		Value val;
		if (cfg.user_settings.TryGetSetting(ext_opt.setting_index.GetIndex(), val) && !val.IsNull()) {
			try {
				return val.GetValue<uint64_t>();
			} catch (...) {
			}
		}
		if (!ext_opt.default_value.IsNull()) {
			try {
				return ext_opt.default_value.GetValue<uint64_t>();
			} catch (...) {
			}
		}
	}
	return 4;
}

struct RouteDispatchInfo {
	bool is_self = false;
	string first_hop_id;
	string next_uri;
	string effective_token;
	bool link_disable_ssl = true;
	string inner_sql;
	string ephemeral_sql;
};

RouteDispatchInfo BuildRouteDispatchInfoForPath(MeshInstanceState &state, const vector<string> &route,
                                                quack_mesh::EnvelopeKind kind, const string &sql,
                                                const string &schema_hash, const string &qid, int64_t batch,
                                                int64_t timeout_ms) {
	bool disable_ssl = true;
	bool flat_discovery = false;
	string origin_pubkey_for_dns;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		disable_ssl = state.disable_ssl;
		flat_discovery = !state.dns_domain.empty() || !state.tunnel_secret.empty() || state.mdns_enabled;
		if (flat_discovery) {
			origin_pubkey_for_dns = state.identity_pubkey_b64;
		}
	}
	quack_mesh::Envelope env;
	env.v = quack_mesh::kEnvelopeVersion;
	env.qid = qid.empty() ? GenerateQid() : qid;
	env.kind = kind;
	env.origin = state.node_id;
	env.origin_pubkey = std::move(origin_pubkey_for_dns);
	env.route = route;
	env.hop = 0;
	const int64_t clamped_timeout = std::clamp<int64_t>(timeout_ms, 50, 86400000);
	env.deadline_ms = NowEpochMs() + clamped_timeout;
	env.sql = sql;
	env.schema_hash = schema_hash;
	env.batch = batch;
	env.principal = g_tls_principal_token;
	if (!g_tls_session_tz.empty() &&
	    (kind == quack_mesh::EnvelopeKind::QUERY || kind == quack_mesh::EnvelopeKind::WRITE ||
	     kind == quack_mesh::EnvelopeKind::WRITE_STAGE || kind == quack_mesh::EnvelopeKind::WRITE_COMMIT ||
	     kind == quack_mesh::EnvelopeKind::TX_BEGIN)) {
		env.tz = g_tls_session_tz;
	}
	if (!g_tls_tx_id.empty() &&
	    (kind == quack_mesh::EnvelopeKind::QUERY || kind == quack_mesh::EnvelopeKind::WRITE ||
	     kind == quack_mesh::EnvelopeKind::WRITE_STAGE || kind == quack_mesh::EnvelopeKind::WRITE_COMMIT ||
	     kind == quack_mesh::EnvelopeKind::TX_BEGIN || kind == quack_mesh::EnvelopeKind::TX_COMMIT ||
	     kind == quack_mesh::EnvelopeKind::TX_ROLLBACK || kind == quack_mesh::EnvelopeKind::CATALOG)) {
		env.tx_id = g_tls_tx_id;
	}

	string err;
	auto keys = SnapshotIdentityKeys(state);
	if (!keys || !quack_mesh::SignEnvelope(env, keys->private_key, err)) {
		throw InternalException("BuildRouteDispatchSql: signing failed: %s", err);
	}

	RouteDispatchInfo info;
	if (route.size() == 1 && route[0] == state.node_id) {
		const string wire = quack_mesh::EncodeEnvelopeWire(env);
		info.is_self = true;
		info.inner_sql = "FROM mesh_exec(" + SqlQuote(wire) + ")";
		info.ephemeral_sql = info.inner_sql;
		return info;
	}

	if (!quack_mesh::ForwardEnvelope(env, err)) {
		throw InvalidInputException("MESH_MISROUTED: %s", err);
	}
	const string &next_hop = route[1];
	string next_uri;
	string next_token;
	bool link_disable_ssl = disable_ssl;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto it = state.links.find(next_hop);
		if (it == state.links.end() || it->second.state == "DOWN") {
			throw InvalidInputException("MESH_OWNER_UNREACHABLE: next hop '%s' is unavailable", next_hop);
		}
		next_uri = it->second.uri;
		next_token = it->second.outbound_token;
		link_disable_ssl = EffectiveLinkDisableSsl(state, it->second);
	}
	const string wire = quack_mesh::EncodeEnvelopeWire(env);
	const string inner = "FROM mesh_exec(" + SqlQuote(wire) + ")";
	// quack_query requires a non-empty token parameter; in flat-discovery modes without a shared cluster_token
	// ('oauth', 'dns_txt', 'network'), send a sentinel token and let envelope-level auth verify the caller.
	const string effective_token = !next_token.empty() ? next_token : (flat_discovery ? "dns-mesh" : "");
	info.is_self = false;
	info.first_hop_id = next_hop;
	info.next_uri = std::move(next_uri);
	info.effective_token = effective_token;
	info.link_disable_ssl = link_disable_ssl;
	info.inner_sql = inner;
	info.ephemeral_sql = BuildQuackQueryCall(info.next_uri, inner, link_disable_ssl, effective_token);
	return info;
}

unique_ptr<QueryResult> ExecuteDispatchInfoMaterialized(DatabaseInstance &db, MeshInstanceState &state,
                                                        const RouteDispatchInfo &info, int64_t timeout_ms) {
	// M7: Compute a single deadline budget at entry and enforce it across pooled + ephemeral fallback.
	const int64_t effective_timeout_ms = std::clamp<int64_t>(timeout_ms, 50, 86400000);
	const int64_t deadline_ms = NowEpochMs() + effective_timeout_ms;
	if (!info.is_self) {
		const uint64_t pool_size = GetEffectivePoolSize(db);
		const int64_t pooled_budget_ms = std::max<int64_t>(50, deadline_ms - NowEpochMs());
		PooledTransportResult pooled_out;
		string pool_err;
		if (TrySubmitPooledQuackQuery(db, state, info.first_hop_id, info.next_uri, info.link_disable_ssl,
		                              info.effective_token, info.inner_sql, pooled_budget_ms, pool_size, pooled_out,
		                              pool_err)) {
			ScopedDeadlineWatchdog wd(state, pooled_out.conn.get(), deadline_ms);
			auto types = pooled_out.res->GetTypes();
			auto names = pooled_out.res->GetNames();
			auto stmt_type = pooled_out.res->GetStatementType();
			auto stmt_props = pooled_out.res->GetStatementProperties();
			auto client_props = pooled_out.res->client_properties;
			// L5: Clear raw ClientContext pointer before destroying pooled Connection.
			client_props.client_context = nullptr;
			auto col = make_uniq<ColumnDataCollection>(Allocator::DefaultAllocator(), types);
			string fetch_err;
			try {
				while (auto chunk = pooled_out.res->Fetch()) {
					if (chunk->size() > 0) {
						col->Append(*chunk);
					}
					if (wd.Triggered() || NowEpochMs() >= deadline_ms) {
						fetch_err = "MESH_DEADLINE: query deadline exceeded";
						break;
					}
				}
				if (fetch_err.empty() && pooled_out.res->HasError()) {
					fetch_err = pooled_out.res->GetError();
				}
			} catch (std::exception &ex) {
				fetch_err = ex.what();
			}
			const bool hit_deadline = wd.Triggered() || (fetch_err.find("MESH_DEADLINE") != string::npos);
			wd.Reset();
			if (!fetch_err.empty() || hit_deadline) {
				if (hit_deadline || (!quack_mesh::IsSlotPreservingRemoteMeshError(fetch_err) &&
				                     (IsRetryableMeshTransportError(fetch_err) ||
				                      fetch_err.find("Transferred a partial file") != string::npos ||
				                      fetch_err.find("IO Error") != string::npos))) {
					MarkPooledLeaseUnhealthy(pooled_out.lease);
				}
				pooled_out.Reset();
				throw InvalidInputException("%s", hit_deadline ? "MESH_DEADLINE: query deadline exceeded" : fetch_err);
			}
			// Strictly destroy res -> conn -> lease BEFORE returning detached QueryResult!
			pooled_out.Reset();
			return make_uniq<QueryResult>(stmt_type, stmt_props, std::move(names), std::move(col),
			                              std::move(client_props));
		}
		if (!pool_err.empty()) {
			throw InvalidInputException("%s", pool_err);
		}
	}

	const int64_t remaining_ms = deadline_ms - NowEpochMs();
	if (remaining_ms <= 0) {
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
	}
	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
	if (!info.is_self) {
		ApplyPerConnectionHttpSettings(conn, std::max<int64_t>(50, remaining_ms));
	}
	ScopedDeadlineWatchdog wd(state, &conn, deadline_ms);
	auto res = conn.Query(info.ephemeral_sql);
	const bool hit_deadline = wd.Triggered() || (NowEpochMs() >= deadline_ms && res->HasError());
	wd.Reset();
	if (hit_deadline) {
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
	}
	if (res->HasError()) {
		throw InvalidInputException("%s", res->GetError());
	}
	res->client_properties.client_context = nullptr;
	return res;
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
				if (kv.second.state != "DOWN" && kv.second.source == "paired") {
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
		string target;
		string err;
		if (!ResolveAndRegisterDnsPeer(state, dest_node, target, err) &&
		    !ResolveAndRegisterTunnelPeer(db, state, dest_node, target, err)) {
			ResolveAndRegisterMdnsPeer(state, dest_node, target, err);
		}
		route = FindRouteToNode(state, dest_node);
	}
	if (route.empty()) {
		throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): no route to node '%s'", dest_node, dest_node);
	}
	// Open uninitialized persisted via_tunnel import tunnel lazily (avoid nested Connection(db)
	// queries against duckdb_functions()/tunnels() on every STATS/QUERY call while the tunnel is already live).
	if (route.size() >= 2) {
		string next_hop = route[1];
		string via_tunnel;
		string remote_uri;
		int64_t existing_tid = -1;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			auto it = state.links.find(next_hop);
			if (it != state.links.end() && !it->second.via_tunnel.empty() && !it->second.remote_uri.empty()) {
				via_tunnel = it->second.via_tunnel;
				remote_uri = it->second.remote_uri;
				existing_tid = it->second.tunnel_id;
			}
		}
		if (!via_tunnel.empty() && existing_tid < 0) {
			string rhost;
			uint16_t rport = 0;
			string perr;
			if (quack_mesh::ParseQuackHostPort(remote_uri, rhost, rport, perr)) {
				auto imp = EnsureImportTunnel(db, state, next_hop, via_tunnel, rhost, rport);
				std::lock_guard<std::mutex> guard(state.mu);
				auto it = state.links.find(next_hop);
				if (it != state.links.end()) {
					it->second.uri = imp.local_uri;
					it->second.tunnel_id = imp.tunnel_id;
					it->second.disable_ssl = true;
					it->second.has_disable_ssl_override = true;
				}
			}
		}
	}
	return route;
}

} // namespace

void MarkLinkSuspect(MeshInstanceState &state, const string &peer_id) {
	std::lock_guard<std::mutex> guard(state.mu);
	auto it = state.links.find(peer_id);
	if (it != state.links.end()) {
		it->second.suspect_until_ms = NowEpochMs() + 15000;
		++it->second.failures;
	}
	RecomputeRoutingTableLocked(state);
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

void InvalidateBindSchemaCache(MeshInstanceState &state) {
	std::lock_guard<std::mutex> guard(state.bind_schema_mu);
	state.bind_schema_catalog_key.clear();
	state.bind_schema_cache.clear();
	state.bind_schema_lru.clear();
	state.verified_schema_hashes.clear();
}

void ApplyPerConnectionHttpSettings(Connection &conn, int64_t timeout_ms) {
	if (!conn.context) {
		return;
	}
	auto &db_config = DBConfig::GetConfig(*conn.context);
	const uint64_t http_timeout_s =
	    std::max<uint64_t>(2, static_cast<uint64_t>((std::max<int64_t>(1000, timeout_ms) + 999) / 1000) + 1);
	auto set_local = [&](const char *opt_name, const Value &raw_val) {
		Identifier id(opt_name);
		ExtensionOption ext_opt;
		if (db_config.TryGetExtensionOption(id, ext_opt) && ext_opt.setting_index.IsValid()) {
			Value v = raw_val.DefaultCastAs(ext_opt.type);
			conn.context->config.user_settings.SetUserSetting(ext_opt.setting_index.GetIndex(), std::move(v));
			return;
		}
		optional_ptr<const ConfigurationOption> cfg_opt;
		auto idx = db_config.TryGetSettingIndex(id, cfg_opt);
		if (idx.IsValid() && cfg_opt) {
			Value v = raw_val.DefaultCastAs(DBConfig::ParseLogicalType(cfg_opt->parameter_type));
			conn.context->config.user_settings.SetUserSetting(idx.GetIndex(), std::move(v));
		}
	};
	set_local("http_retries", Value::UBIGINT(0));
	set_local("http_timeout", Value::UBIGINT(http_timeout_s));
	set_local("http_keep_alive", Value::BOOLEAN(true));

	// Wave 3: Set per-connection quack_fetch_read_ahead = 2 when quack is loaded,
	// lock_configuration is false, mesh_tune_quack_streaming is enabled, and current value is 0.
	if (conn.context->db && !Settings::Get<LockConfigurationSetting>(*conn.context->db) &&
	    GetMeshConfigBool(*conn.context, "mesh_tune_quack_streaming", true)) {
		try {
			ExtensionOption ra_opt;
			if (db_config.TryGetExtensionOption(Identifier("quack_fetch_read_ahead"), ra_opt) &&
			    ra_opt.setting_index.IsValid()) {
				Value cur_val;
				int64_t cur_ra = 0;
				if (conn.context->TryGetCurrentSetting(Identifier("quack_fetch_read_ahead"), cur_val) &&
				    !cur_val.IsNull()) {
					cur_ra = cur_val.GetValue<int64_t>();
				}
				if (cur_ra == 0) {
					Value v = Value::BIGINT(2).DefaultCastAs(ra_opt.type);
					if (ra_opt.set_function) {
						ra_opt.set_function(*conn.context, SetScope::LOCAL, v);
					}
					conn.context->config.user_settings.SetUserSetting(ra_opt.setting_index.GetIndex(), std::move(v));
				}
			}
		} catch (...) {
			// Best-effort tuning must never fail query execution.
		}
	}
}

void ApplyPerConnectionTimeZone(Connection &conn, const string &tz) {
	if (tz.empty() || !conn.context) {
		return;
	}
	auto &db_config = DBConfig::GetConfig(*conn.context);
	ExtensionOption ext_opt;
	if (db_config.TryGetExtensionOption(Identifier("TimeZone"), ext_opt) && ext_opt.setting_index.IsValid()) {
		Value v(tz);
		if (ext_opt.set_function) {
			ext_opt.set_function(*conn.context, SetScope::LOCAL, v);
		}
		conn.context->config.user_settings.SetUserSetting(ext_opt.setting_index.GetIndex(), std::move(v));
	}
}

PooledTransportResult SubmitMeshEnvelopeForRoute(DatabaseInstance &db, MeshInstanceState &state,
                                                 const vector<string> &route, quack_mesh::EnvelopeKind kind,
                                                 const string &sql, const string &schema_hash, const string &qid,
                                                 int64_t batch, int64_t timeout_ms) {
	const int64_t effective_timeout_ms = std::clamp<int64_t>(timeout_ms, 50, 86400000);
	const int64_t submit_deadline_ms = NowEpochMs() + effective_timeout_ms;
	const auto info =
	    BuildRouteDispatchInfoForPath(state, route, kind, sql, schema_hash, qid, batch, effective_timeout_ms);

	if (!info.is_self) {
		const uint64_t pool_size = GetEffectivePoolSize(db);
		PooledTransportResult pooled_out;
		string pool_err;
		if (TrySubmitPooledQuackQuery(db, state, info.first_hop_id, info.next_uri, info.link_disable_ssl,
		                              info.effective_token, info.inner_sql, effective_timeout_ms, pool_size, pooled_out,
		                              pool_err)) {
			return pooled_out;
		}
		if (!pool_err.empty()) {
			throw InvalidInputException("%s", pool_err);
		}
	}

	auto conn = make_uniq<Connection>(db);
	InvokeMeshHostConnectionMarker(state, *conn);
	ApplyPerConnectionHttpSettings(*conn, effective_timeout_ms);
	ScopedDeadlineWatchdog submit_wd(state, conn.get(), submit_deadline_ms);
	auto res = conn->Submit(info.ephemeral_sql);
	const bool hit_deadline = submit_wd.Triggered() || NowEpochMs() >= submit_deadline_ms;
	submit_wd.Reset();
	if (res->HasError()) {
		if (hit_deadline) {
			throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
		}
		throw InvalidInputException("%s", res->GetError());
	}
	if (hit_deadline) {
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
	}
	PooledTransportResult out;
	out.conn = std::move(conn);
	out.res = std::move(res);
	return out;
}

PooledTransportResult SubmitMeshEnvelope(DatabaseInstance &db, MeshInstanceState &state, const string &dest_node,
                                         quack_mesh::EnvelopeKind kind, const string &sql, const string &schema_hash,
                                         const string &qid, int64_t batch, int64_t timeout_ms) {
	const vector<string> route = ResolveRouteWithPull(db, state, dest_node);
	return SubmitMeshEnvelopeForRoute(db, state, route, kind, sql, schema_hash, qid, batch, timeout_ms);
}

unique_ptr<QueryResult> ExecuteMeshEnvelope(DatabaseInstance &db, MeshInstanceState &state, const string &dest_node,
                                            quack_mesh::EnvelopeKind kind, const string &sql,
                                            const string &schema_hash, const string &qid, int64_t batch,
                                            int64_t timeout_ms) {
	// L10: Compute a single absolute deadline budget across primary + tunnel heal + failover retries.
	const int64_t total_timeout_ms = std::clamp<int64_t>(timeout_ms, 50, 86400000);
	const int64_t overall_deadline_ms = NowEpochMs() + total_timeout_ms;
	const bool is_tx_commit = (kind == quack_mesh::EnvelopeKind::TX_COMMIT);
	auto remaining_budget_ms = [&](bool had_ambiguous_commit) -> int64_t {
		const int64_t rem = overall_deadline_ms - NowEpochMs();
		if (rem <= 0) {
			if (had_ambiguous_commit) {
				throw InvalidInputException("MESH_COMMIT_UNKNOWN(%s): TX_COMMIT deadline exceeded after ambiguous attempt",
				                            dest_node);
			}
			throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
		}
		return rem;
	};
	// R3-3: Explicit owner outcomes proving a retried TX_COMMIT deterministically did NOT commit
	// (excludes MESH_NOT_READY / MESH_AUTHN_FAILED / MESH_REVOKED / MESH_TX_NOT_FOUND, which say
	// nothing about whether the initial ambiguous TX_COMMIT attempt succeeded!).
	auto is_explicit_owner_abort_outcome = [](const string &err) -> bool {
		if (err.find("MESH_COMMIT_UNKNOWN") != string::npos) {
			return false;
		}
		return err.find("MESH_TX_ABORTED") != string::npos ||
		       err.find("MESH_TX_MANIFEST_MISMATCH") != string::npos ||
		       err.find("MESH_TX_EXPIRED") != string::npos;
	};

	const string effective_qid = qid.empty() ? GenerateQid() : qid;
	const vector<string> route = ResolveRouteWithPull(db, state, dest_node);
	try {
		const int64_t bud = remaining_budget_ms(false);
		const auto info =
		    BuildRouteDispatchInfoForPath(state, route, kind, sql, schema_hash, effective_qid, batch, bud);
		return ExecuteDispatchInfoMaterialized(db, state, info, bud);
	} catch (std::exception &ex) {
		const string msg = ex.what();
		const bool retryable_or_dl =
		    (msg.find("MESH_DEADLINE") != string::npos) || IsRetryableMeshTransportError(msg);
		const bool had_ambiguous_commit = is_tx_commit && retryable_or_dl;
		if (msg.find("MESH_DEADLINE") != string::npos || !IsRetryableMeshTransportError(msg) || route.size() < 2) {
			if (had_ambiguous_commit) {
				throw InvalidInputException("MESH_COMMIT_UNKNOWN(%s): %s", dest_node, msg);
			}
			throw;
		}
		if (NowEpochMs() >= overall_deadline_ms) {
			if (had_ambiguous_commit) {
				throw InvalidInputException("MESH_COMMIT_UNKNOWN(%s): %s", dest_node, msg);
			}
			throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
		}
		// Auto-heal a dropped managed via_tunnel import tunnel once before failing over.
		{
			string next_hop = route[1];
			string via_tunnel;
			string remote_uri;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				auto it = state.links.find(next_hop);
				if (it != state.links.end() && !it->second.via_tunnel.empty() && !it->second.remote_uri.empty()) {
					via_tunnel = it->second.via_tunnel;
					remote_uri = it->second.remote_uri;
				}
			}
			if (!via_tunnel.empty()) {
				string rhost;
				uint16_t rport = 0;
				string perr;
				if (quack_mesh::ParseQuackHostPort(remote_uri, rhost, rport, perr)) {
					try {
						auto imp = EnsureImportTunnel(db, state, next_hop, via_tunnel, rhost, rport);
						{
							std::lock_guard<std::mutex> guard(state.mu);
							auto it = state.links.find(next_hop);
							if (it != state.links.end()) {
								it->second.uri = imp.local_uri;
								it->second.tunnel_id = imp.tunnel_id;
								it->second.disable_ssl = true;
								it->second.has_disable_ssl_override = true;
							}
						}
						EvictTransportPoolPeer(state, next_hop);
						const int64_t heal_bud = remaining_budget_ms(had_ambiguous_commit);
						const auto healed_info = BuildRouteDispatchInfoForPath(state, route, kind, sql, schema_hash,
						                                                       effective_qid, batch, heal_bud);
						return ExecuteDispatchInfoMaterialized(db, state, healed_info, heal_bud);
					} catch (std::exception &heal_ex) {
						const string heal_msg = heal_ex.what();
						if (had_ambiguous_commit && is_explicit_owner_abort_outcome(heal_msg)) {
							throw;
						}
						if (heal_msg.find("MESH_DEADLINE") != string::npos || NowEpochMs() >= overall_deadline_ms) {
							if (had_ambiguous_commit) {
								throw InvalidInputException(
								    "MESH_COMMIT_UNKNOWN(%s): initial TX_COMMIT ambiguous (%s); heal retry failed (%s)",
								    dest_node, msg, heal_msg);
							}
							throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
						}
						// Fall through to standard failover path.
					} catch (...) {
						// Fall through to standard failover path.
					}
				}
			}
		}
		MarkLinkSuspect(state, route[1]);
		const vector<string> alt = FindAlternativeRoute(state, dest_node, route);
		if (alt.empty()) {
			if (had_ambiguous_commit) {
				throw InvalidInputException("MESH_COMMIT_UNKNOWN(%s): %s", dest_node, msg);
			}
			throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): %s", dest_node, msg);
		}
		try {
			const int64_t alt_bud = remaining_budget_ms(had_ambiguous_commit);
			const auto alt_info =
			    BuildRouteDispatchInfoForPath(state, alt, kind, sql, schema_hash, effective_qid, batch, alt_bud);
			return ExecuteDispatchInfoMaterialized(db, state, alt_info, alt_bud);
		} catch (std::exception &alt_ex) {
			const string alt_msg = alt_ex.what();
			if (had_ambiguous_commit) {
				if (is_explicit_owner_abort_outcome(alt_msg)) {
					throw;
				}
				throw InvalidInputException(
				    "MESH_COMMIT_UNKNOWN(%s): initial TX_COMMIT ambiguous (%s); alternate-route retry failed (%s)",
				    dest_node, msg, alt_msg);
			}
			if (alt_msg.find("MESH_DEADLINE") != string::npos) {
				throw InvalidInputException("%s", alt_msg);
			}
			throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): %s", dest_node, alt_msg);
		}
	}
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

int64_t GetMeshConfigInt64(ClientContext &context, const string &name, int64_t default_val) {
	Value val;
	if (context.TryGetCurrentSetting(Identifier(name), val) && !val.IsNull()) {
		try {
			return val.GetValue<int64_t>();
		} catch (...) {
			return default_val;
		}
	}
	return default_val;
}

int64_t GetMeshQueryTimeoutMs(ClientContext &context) {
	const uint64_t raw = GetMeshConfigUInt64(context, "mesh_query_timeout", 60000);
	const uint64_t clamped = std::min<uint64_t>(std::max<uint64_t>(raw, 50ULL), 86400000ULL);
	return static_cast<int64_t>(clamped);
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

ScopedMeshSessionTimeZone::ScopedMeshSessionTimeZone(const string &tz) : prev_(g_tls_session_tz) {
	g_tls_session_tz = tz;
}

ScopedMeshSessionTimeZone::~ScopedMeshSessionTimeZone() {
	g_tls_session_tz = prev_;
}

ScopedMeshTxId::ScopedMeshTxId(const string &tx_id) : prev_(g_tls_tx_id) {
	g_tls_tx_id = tx_id;
}

ScopedMeshTxId::~ScopedMeshTxId() {
	g_tls_tx_id = prev_;
}

ScopedMeshPoolSize::ScopedMeshPoolSize(uint64_t pool_size)
    : prev_has_(g_tls_has_pool_size), prev_val_(g_tls_pool_size) {
	g_tls_has_pool_size = true;
	g_tls_pool_size = pool_size;
}

ScopedMeshPoolSize::~ScopedMeshPoolSize() {
	g_tls_has_pool_size = prev_has_;
	g_tls_pool_size = prev_val_;
}

MeshInflightGuard::MeshInflightGuard(MeshInstanceState &state, uint64_t max_inflight, ClientContext *context,
                                     int64_t deadline_ms) {
	const uint64_t cap = std::max<uint64_t>(max_inflight, 1);
	std::unique_lock<std::mutex> lock(state.inflight_mu);
	while (state.inflight_count >= cap) {
		if (context && context->IsInterrupted()) {
			throw InterruptException();
		}
		if (deadline_ms > 0 && NowEpochMs() >= deadline_ms) {
			throw InvalidInputException("MESH_OVERLOADED: timed out waiting for inflight slot (mesh_max_inflight=%llu)",
			                            static_cast<unsigned long long>(cap));
		}
		state.inflight_cv.wait_for(lock, std::chrono::milliseconds(50));
	}
	state.inflight_count++;
	state_ = &state;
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
	               LogicalType::UBIGINT, Value::UBIGINT(256));
	add_global_opt("mesh_auth_mode", "Mesh authentication mode ('mesh_key' or 'quack_oauth')",
	               LogicalType::VARCHAR, Value("mesh_key"));
	add_global_opt("mesh_principal_token", "Caller bearer JWT forwarded in quack_oauth mode",
	               LogicalType::VARCHAR, Value(""), SetScope::SESSION, reject_global_scope);
	add_global_opt("mesh_query_timeout", "Default remote query deadline in milliseconds (default 60000, clamped [50, 86400000])",
	               LogicalType::UBIGINT, Value::UBIGINT(60000), SetScope::AUTOMATIC);
	add_global_opt("mesh_stats_ttl_ms",
	               "TTL in milliseconds for cached remote zone-map statistics (default 1500; negative disables TTL refresh)",
	               LogicalType::BIGINT, Value::BIGINT(1500), SetScope::AUTOMATIC);
	add_global_opt("mesh_allow_writes", "Allow remote writes in mesh_key mode (default false)",
	               LogicalType::BOOLEAN, Value::BOOLEAN(false));
	add_global_opt("mesh_parallel_union",
	               "Execute multi-shard UNION ALL scans in parallel via MeshParallelUnionScan (default true)",
	               LogicalType::BOOLEAN, Value::BOOLEAN(true));
	add_global_opt("mesh_parallel_union_max_concurrency",
	               "Maximum concurrent shard worker threads in MeshParallelUnionScan (default 8)",
	               LogicalType::UBIGINT, Value::UBIGINT(8), SetScope::AUTOMATIC);
	add_global_opt("mesh_pool_size_per_peer",
	               "Maximum pooled outbound transport connections per peer (default 4)",
	               LogicalType::UBIGINT, Value::UBIGINT(4), SetScope::AUTOMATIC);
	add_global_opt("mesh_tune_quack_streaming",
	               "Auto-tune Quack transport streaming parameters such as quack_fetch_read_ahead (default true)",
	               LogicalType::BOOLEAN, Value::BOOLEAN(true), SetScope::AUTOMATIC);
	add_global_opt("mesh_tx_timeout_ms",
	               "Idle lease timeout in milliseconds for owner-side explicit transactions (default 60000, clamped [1000, 600000])",
	               LogicalType::BIGINT, Value::BIGINT(60000), SetScope::AUTOMATIC);
	add_global_opt("mesh_max_active_txs",
	               "Maximum concurrent owner-side active explicit transactions (default 32)",
	               LogicalType::UBIGINT, Value::UBIGINT(32), SetScope::GLOBAL);
	add_global_opt("mesh_partial_results",
	               "Opt-in degraded mode: skip unreachable shards in MeshParallelUnionScan instead of aborting (default false)",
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
		auto active_tx_count_fn = [](DataChunk &args, ExpressionState &expr_state, Vector &result) {
			auto &mesh_state = GetMeshState(expr_state.GetContext());
			int64_t count = 0;
			{
				std::lock_guard<std::mutex> guard(mesh_state.active_txs_mu);
				for (const auto &kv : mesh_state.active_txs) {
					if (!kv.second) {
						continue;
					}
					std::lock_guard<std::mutex> sguard(kv.second->state_mu);
					if (kv.second->tx_state == MeshTxSessionState::ACTIVE) {
						count++;
					}
				}
			}
			result.SetVectorType(VectorType::CONSTANT_VECTOR);
			ConstantVector::GetData<int64_t>(result)[0] = count;
		};
		ScalarFunction fn("mesh_active_tx_count", {}, LogicalType::BIGINT, active_tx_count_fn);
		fn.SetVolatile();
		loader.RegisterFunction(fn);
	}
	{
		TableFunction fn("mesh_exec", {LogicalType::VARCHAR}, MeshExecScan, MeshExecBind, MeshExecInitGlobal);
		loader.RegisterFunction(fn);
	}
	{
		TableFunctionSet ping_set("mesh_ping");
		{
			FunctionSignature sig;
			sig.AddParameter(LogicalType::VARCHAR);
			sig.AddKeywordOnly(Identifier("count"), LogicalType::INTEGER, Value::INTEGER(1));
			ping_set.AddFunction(
			    TableFunction("mesh_ping", std::move(sig), MeshPingScan, MeshPingBind, MeshPingInitGlobal));
		}
		{
			ping_set.AddFunction(TableFunction("mesh_ping", {LogicalType::VARCHAR, LogicalType::INTEGER}, MeshPingScan,
			                                   MeshPingBind, MeshPingInitGlobal));
		}
		loader.RegisterFunction(ping_set);
	}
	{
		struct CacheStatsState : public GlobalTableFunctionState {
			bool done = false;
		};
		auto bind_fn = [](ClientContext &, TableFunctionBindInput &, vector<LogicalType> &types,
		                  vector<Identifier> &names) -> unique_ptr<FunctionData> {
			types = {LogicalType::BIGINT, LogicalType::BIGINT, LogicalType::BIGINT, LogicalType::BIGINT};
			names = {"hits", "misses", "size", "capacity"};
			return nullptr;
		};
		auto init_fn = [](ClientContext &, TableFunctionInitInput &) -> unique_ptr<GlobalTableFunctionState> {
			return make_uniq<CacheStatsState>();
		};
		auto scan_fn = [](ClientContext &context, TableFunctionInput &data, DataChunk &output) {
			auto &gs = data.global_state->Cast<CacheStatsState>();
			if (gs.done) {
				output.SetCardinalityUnsafe(0);
				return;
			}
			gs.done = true;
			auto &state = GetMeshState(context);
			const int64_t hits = static_cast<int64_t>(state.bind_schema_cache_hits.load(std::memory_order_relaxed));
			const int64_t misses = static_cast<int64_t>(state.bind_schema_cache_misses.load(std::memory_order_relaxed));
			int64_t sz = 0;
			{
				std::lock_guard<std::mutex> guard(state.bind_schema_mu);
				sz = static_cast<int64_t>(state.bind_schema_cache.size());
			}
			output.data[0].SetValue(0, Value::BIGINT(hits));
			output.data[1].SetValue(0, Value::BIGINT(misses));
			output.data[2].SetValue(0, Value::BIGINT(sz));
			output.data[3].SetValue(0, Value::BIGINT(static_cast<int64_t>(kMaxBindSchemaCacheEntries)));
			output.SetCardinalityUnsafe(1);
		};
		TableFunction fn("mesh_exec_cache_stats", {}, scan_fn, bind_fn, init_fn);
		loader.RegisterFunction(fn);
	}
}

MeshHostStream::MeshHostStream(MeshInstanceState &state, unique_ptr<Connection> conn, unique_ptr<QueryResult> res,
                               int64_t deadline_ms)
    : state_(&state), conn_(std::move(conn)), deadline_ms_(deadline_ms) {
	if (res) {
		types_ = res->GetTypes();
		const auto &rnames = res->GetNames();
		names_.reserve(rnames.size());
		for (const auto &n : rnames) {
			names_.emplace_back(n);
		}
		stream_ = make_uniq<QueryResultStream<ChunkFormat>>(std::move(res));
	}
	if (conn_ && deadline_ms_ > 0) {
		watchdog_.Arm(state, conn_.get(), deadline_ms_);
	}
}

MeshHostStream::~MeshHostStream() {
	// Strict destruction order: disarm watchdog and drop stream before destroying conn_.
	watchdog_.Reset();
	if (stream_) {
		try {
			stream_->Close();
		} catch (...) {
		}
		stream_.reset();
	}
	conn_.reset();
}

void MeshHostStream::Cancel() {
	cancelled_.store(true, std::memory_order_release);
	if (conn_) {
		conn_->Interrupt();
	}
}

unique_ptr<DataChunk> MeshHostStream::NextChunk() {
	if (finished_ || !stream_) {
		return nullptr;
	}
	if (cancelled_.load(std::memory_order_acquire)) {
		finished_ = true;
		throw InvalidInputException("MESH_STREAM_ABORTED: query cancelled");
	}
	if (watchdog_.Triggered() || (deadline_ms_ > 0 && NowEpochMs() >= deadline_ms_)) {
		finished_ = true;
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
	}
	auto chunk = stream_->Fetch();
	// Recheck terminal cancellation and deadline after Fetch() before interpreting error, chunk, or EOF.
	if (cancelled_.load(std::memory_order_acquire)) {
		finished_ = true;
		throw InvalidInputException("MESH_STREAM_ABORTED: query cancelled");
	}
	if (watchdog_.Triggered() || (deadline_ms_ > 0 && NowEpochMs() >= deadline_ms_)) {
		finished_ = true;
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
	}
	if (stream_->HasError()) {
		finished_ = true;
		throw InvalidInputException("MESH_QUERY_ERROR: %s", stream_->GetError());
	}
	if (!chunk || chunk->size() == 0) {
		finished_ = true;
		return nullptr;
	}
	return chunk;
}

unique_ptr<MeshHostStream> ExecuteHostAuthenticatedQuery(DatabaseInstance &db, const quack_mesh::Envelope &env,
                                                         const MeshAuthResult &verified_principal) {
	if (env.kind != quack_mesh::EnvelopeKind::QUERY) {
		throw InvalidInputException("MESH_UNSUPPORTED_KIND: ExecuteHostAuthenticatedQuery accepts QUERY only");
	}
	if (verified_principal.principal.empty()) {
		throw InvalidInputException("MESH_AUTHN_FAILED: verified_principal must not be empty");
	}
	if (env.sql.empty()) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: empty SQL statement");
	}
	const int64_t now_ms = NowEpochMs();
	if (env.deadline_ms > 0 && now_ms >= env.deadline_ms) {
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
	}

	auto &state = GetMeshState(db);
	auto conn = make_uniq<Connection>(db);
	const int64_t eff_deadline_ms =
	    (env.deadline_ms > 0) ? env.deadline_ms
	                          : (now_ms + std::max<int64_t>(50, GetMeshQueryTimeoutMs(*conn->context)));
	ApplyPerConnectionTimeZone(*conn, env.tz);

	// Arm watchdog BEFORE CheckRemoteSql, host binder, Submit, and schema verification so every phase is bounded.
	ScopedDeadlineWatchdog submit_wd(state, conn.get(), eff_deadline_ms);
	// Single-pass: InvokeMeshExecutionBinder locks down conn, runs CheckRemoteSql ONCE,
	// and invokes the host MeshExecutionBinder ONCE with verified_principal.
	InvokeMeshExecutionBinder(state, *conn, env, verified_principal);
	if (submit_wd.Triggered() || NowEpochMs() >= eff_deadline_ms) {
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
	}

	// Execute ONCE on this single connection (zero separate Prepare / second bind).
	auto res = conn->Submit(env.sql);
	const bool hit_deadline = submit_wd.Triggered() || NowEpochMs() >= eff_deadline_ms;
	submit_wd.Reset();
	if (hit_deadline) {
		throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
	}
	if (!res || res->HasError()) {
		// If Submit() failed with a schema_hash present (e.g. dropped/renamed column), check
		// schema_hash first so callers receive MESH_SCHEMA_CHANGED to invalidate cached schemas.
		if (!env.schema_hash.empty()) {
			VerifySchemaHashNoPrepare(*conn, state, env.schema_hash);
		}
		throw InvalidInputException("MESH_QUERY_ERROR: %s", res ? res->GetError() : "submit failed");
	}
	if (!env.schema_hash.empty()) {
		// Validate schema_hash AFTER Submit() using refreshed catalog metadata (no extra Prepare()).
		VerifySchemaHashNoPrepare(*conn, state, env.schema_hash);
		if (NowEpochMs() >= eff_deadline_ms) {
			throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
		}
	}
	return make_uniq<MeshHostStream>(state, std::move(conn), std::move(res), eff_deadline_ms);
}

} // namespace duckdb
