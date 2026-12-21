#include "quack_mesh/mesh_pre_bind.hpp"
#include "quack_mesh/dns_naming.hpp"
#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/mesh_state.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/parser/expression/subquery_expression.hpp"
#include "duckdb/parser/parsed_data/copy_info.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/parser/parsed_data/create_view_info.hpp"
#include "duckdb/parser/parsed_expression.hpp"
#include "duckdb/parser/query_node.hpp"
#include "duckdb/parser/query_node/copy_query_node.hpp"
#include "duckdb/parser/query_node/cte_node.hpp"
#include "duckdb/parser/query_node/delete_query_node.hpp"
#include "duckdb/parser/query_node/insert_query_node.hpp"
#include "duckdb/parser/query_node/merge_query_node.hpp"
#include "duckdb/parser/query_node/recursive_cte_node.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/query_node/set_operation_node.hpp"
#include "duckdb/parser/query_node/update_query_node.hpp"
#include "duckdb/parser/result_modifier.hpp"
#include "duckdb/parser/sql_statement.hpp"
#include "duckdb/parser/statement/copy_statement.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/delete_statement.hpp"
#include "duckdb/parser/statement/explain_statement.hpp"
#include "duckdb/parser/statement/insert_statement.hpp"
#include "duckdb/parser/statement/merge_into_statement.hpp"
#include "duckdb/parser/statement/prepare_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/statement/update_statement.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"
#include "duckdb/parser/tableref/expressionlistref.hpp"
#include "duckdb/parser/tableref/joinref.hpp"
#include "duckdb/parser/tableref/pivotref.hpp"
#include "duckdb/parser/tableref/showref.hpp"
#include "duckdb/parser/tableref/subqueryref.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"
#include "duckdb/planner/planner_extension.hpp"

#include <unordered_set>

namespace duckdb {

namespace {

thread_local bool g_in_mesh_pre_bind = false;

struct PreBindReentrancyGuard {
	bool active = false;
	PreBindReentrancyGuard() {
		if (!g_in_mesh_pre_bind) {
			g_in_mesh_pre_bind = true;
			active = true;
		}
	}
	~PreBindReentrancyGuard() {
		if (active) {
			g_in_mesh_pre_bind = false;
		}
	}
};

struct CatalogCollector {
	std::vector<std::string> catalogs;
	std::unordered_set<std::string> seen_lower;

	void Add(const std::string &name) {
		if (name.empty()) {
			return;
		}
		std::string key = StringUtil::Lower(name);
		if (seen_lower.insert(std::move(key)).second) {
			catalogs.push_back(name);
		}
	}

	void VisitExpr(const ParsedExpression *expr) {
		if (!expr) {
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::SUBQUERY) {
			const auto &sq = expr->Cast<SubqueryExpression>();
			if (sq.Subquery() && sq.Subquery()->node) {
				VisitQueryNode(sq.Subquery()->node.get());
			}
			if (sq.GetChild()) {
				VisitExpr(sq.GetChild().get());
			}
		}
		for (const auto &child : expr->Children()) {
			VisitExpr(&child);
		}
	}

	void VisitTableRef(const TableRef *ref) {
		if (!ref) {
			return;
		}
		switch (ref->type) {
		case TableReferenceType::BASE_TABLE: {
			const auto &bt = ref->Cast<BaseTableRef>();
			const auto &cat = bt.GetQualifiedName().Catalog();
			if (!cat.empty()) {
				Add(cat.GetIdentifierName());
			}
			break;
		}
		case TableReferenceType::JOIN: {
			const auto &j = ref->Cast<JoinRef>();
			VisitTableRef(j.left.get());
			VisitTableRef(j.right.get());
			VisitExpr(j.condition.get());
			break;
		}
		case TableReferenceType::SUBQUERY: {
			const auto &sq = ref->Cast<SubqueryRef>();
			if (sq.subquery && sq.subquery->node) {
				VisitQueryNode(sq.subquery->node.get());
			}
			break;
		}
		case TableReferenceType::PIVOT: {
			const auto &p = ref->Cast<PivotRef>();
			VisitTableRef(p.source.get());
			for (const auto &aggr : p.aggregates) {
				VisitExpr(aggr.get());
			}
			break;
		}
		case TableReferenceType::TABLE_FUNCTION: {
			const auto &tf = ref->Cast<TableFunctionRef>();
			VisitExpr(tf.function.get());
			break;
		}
		case TableReferenceType::EXPRESSION_LIST: {
			const auto &el = ref->Cast<ExpressionListRef>();
			for (const auto &row : el.values) {
				for (const auto &val : row) {
					VisitExpr(val.get());
				}
			}
			break;
		}
		case TableReferenceType::SHOW_REF: {
			const auto &sr = ref->Cast<ShowRef>();
			VisitQueryNode(sr.query.get());
			break;
		}
		default:
			break;
		}
	}

	void VisitUpdateSetInfo(const UpdateSetInfo *info) {
		if (!info) {
			return;
		}
		for (const auto &expr : info->expressions) {
			VisitExpr(expr.get());
		}
		VisitExpr(info->condition.get());
	}

	void VisitModifiers(const QueryNode &node) {
		for (const auto &mod : node.modifiers) {
			if (!mod) {
				continue;
			}
			switch (mod->type) {
			case ResultModifierType::LIMIT_MODIFIER: {
				const auto &lm = mod->Cast<LimitModifier>();
				VisitExpr(lm.limit.get());
				VisitExpr(lm.offset.get());
				break;
			}
			case ResultModifierType::ORDER_MODIFIER: {
				const auto &om = mod->Cast<OrderModifier>();
				for (const auto &ord : om.orders) {
					VisitExpr(ord.expression.get());
				}
				break;
			}
			case ResultModifierType::DISTINCT_MODIFIER: {
				const auto &dm = mod->Cast<DistinctModifier>();
				for (const auto &t : dm.distinct_on_targets) {
					VisitExpr(t.get());
				}
				break;
			}
			default:
				break;
			}
		}
	}

	void VisitQueryNode(const QueryNode *node) {
		if (!node) {
			return;
		}
		switch (node->type) {
		case QueryNodeType::SELECT_NODE: {
			const auto &sel = node->Cast<SelectNode>();
			for (const auto &expr : sel.select_list) {
				VisitExpr(expr.get());
			}
			for (const auto &expr : sel.groups.group_expressions) {
				VisitExpr(expr.get());
			}
			VisitExpr(sel.where_clause.get());
			VisitExpr(sel.having.get());
			VisitExpr(sel.qualify.get());
			VisitTableRef(sel.from_table.get());
			break;
		}
		case QueryNodeType::SET_OPERATION_NODE: {
			const auto &so = node->Cast<SetOperationNode>();
			for (const auto &child : so.children) {
				VisitQueryNode(child.get());
			}
			break;
		}
		case QueryNodeType::RECURSIVE_CTE_NODE: {
			const auto &r = node->Cast<RecursiveCTENode>();
			VisitQueryNode(r.left.get());
			VisitQueryNode(r.right.get());
			break;
		}
		case QueryNodeType::CTE_NODE: {
			const auto &c = node->Cast<CTENode>();
			VisitQueryNode(c.query.get());
			VisitQueryNode(c.child.get());
			break;
		}
		case QueryNodeType::INSERT_QUERY_NODE: {
			const auto &ins = node->Cast<InsertQueryNode>();
			if (!ins.qualified_name.Catalog().empty()) {
				Add(ins.qualified_name.Catalog().GetIdentifierName());
			}
			if (ins.select_statement) {
				VisitQueryNode(ins.select_statement->node.get());
			}
			VisitTableRef(ins.table_ref.get());
			for (const auto &expr : ins.returning_list) {
				VisitExpr(expr.get());
			}
			if (ins.on_conflict_info) {
				VisitUpdateSetInfo(ins.on_conflict_info->set_info.get());
				VisitExpr(ins.on_conflict_info->condition.get());
			}
			break;
		}
		case QueryNodeType::UPDATE_QUERY_NODE: {
			const auto &upd = node->Cast<UpdateQueryNode>();
			VisitTableRef(upd.table.get());
			VisitTableRef(upd.from_table.get());
			VisitUpdateSetInfo(upd.set_info.get());
			for (const auto &expr : upd.returning_list) {
				VisitExpr(expr.get());
			}
			break;
		}
		case QueryNodeType::DELETE_QUERY_NODE: {
			const auto &del = node->Cast<DeleteQueryNode>();
			VisitTableRef(del.table.get());
			for (const auto &u : del.using_clauses) {
				VisitTableRef(u.get());
			}
			VisitExpr(del.condition.get());
			for (const auto &expr : del.returning_list) {
				VisitExpr(expr.get());
			}
			break;
		}
		case QueryNodeType::MERGE_QUERY_NODE: {
			const auto &m = node->Cast<MergeQueryNode>();
			VisitTableRef(m.target.get());
			VisitTableRef(m.source.get());
			VisitExpr(m.join_condition.get());
			for (const auto &entry : m.actions) {
				for (const auto &action : entry.second) {
					if (!action) {
						continue;
					}
					VisitExpr(action->condition.get());
					VisitUpdateSetInfo(action->update_info.get());
					for (const auto &expr : action->expressions) {
						VisitExpr(expr.get());
					}
				}
			}
			for (const auto &expr : m.returning_list) {
				VisitExpr(expr.get());
			}
			break;
		}
		case QueryNodeType::COPY_QUERY_NODE: {
			const auto &cp = node->Cast<CopyQueryNode>();
			if (cp.info) {
				VisitQueryNode(cp.info->select_statement.get());
				const auto &cat = cp.info->GetQualifiedName().Catalog();
				if (!cat.empty()) {
					Add(cat.GetIdentifierName());
				}
			}
			break;
		}
		default:
			break;
		}

		VisitModifiers(*node);
		for (const auto &kv : node->cte_map.map) {
			if (kv.second && kv.second->query_node) {
				VisitQueryNode(kv.second->query_node.get());
			}
		}
	}

	void VisitStatement(const SQLStatement &stmt) {
		switch (stmt.type) {
		case StatementType::SELECT_STATEMENT: {
			const auto &s = stmt.Cast<SelectStatement>();
			VisitQueryNode(s.node.get());
			break;
		}
		case StatementType::INSERT_STATEMENT: {
			const auto &s = stmt.Cast<InsertStatement>();
			VisitQueryNode(s.node.get());
			break;
		}
		case StatementType::UPDATE_STATEMENT: {
			const auto &s = stmt.Cast<UpdateStatement>();
			VisitQueryNode(s.node.get());
			break;
		}
		case StatementType::DELETE_STATEMENT: {
			const auto &s = stmt.Cast<DeleteStatement>();
			VisitQueryNode(s.node.get());
			break;
		}
		case StatementType::MERGE_INTO_STATEMENT: {
			const auto &s = stmt.Cast<MergeIntoStatement>();
			VisitQueryNode(s.node.get());
			break;
		}
		case StatementType::CREATE_STATEMENT: {
			const auto &s = stmt.Cast<CreateStatement>();
			if (!s.info) {
				break;
			}
			if (s.info->type == CatalogType::TABLE_ENTRY || s.info->type == CatalogType::VIEW_ENTRY) {
				const auto &target_cat = s.info->GetQualifiedName().Catalog();
				if (!target_cat.empty()) {
					Add(target_cat.GetIdentifierName());
				}
			}
			if (s.info->type == CatalogType::TABLE_ENTRY) {
				const auto &cti = s.info->Cast<CreateTableInfo>();
				if (cti.query) {
					VisitStatement(*cti.query);
				}
			} else if (s.info->type == CatalogType::VIEW_ENTRY) {
				const auto &cvi = s.info->Cast<CreateViewInfo>();
				if (cvi.query) {
					VisitStatement(*cvi.query);
				}
			}
			break;
		}
		case StatementType::EXPLAIN_STATEMENT: {
			const auto &s = stmt.Cast<ExplainStatement>();
			if (s.stmt) {
				VisitStatement(*s.stmt);
			}
			break;
		}
		case StatementType::COPY_STATEMENT: {
			const auto &s = stmt.Cast<CopyStatement>();
			if (s.info) {
				VisitQueryNode(s.info->select_statement.get());
				const auto &cat = s.info->GetQualifiedName().Catalog();
				if (!cat.empty()) {
					Add(cat.GetIdentifierName());
				}
			}
			break;
		}
		case StatementType::PREPARE_STATEMENT: {
			const auto &s = stmt.Cast<PrepareStatement>();
			if (s.statement) {
				VisitStatement(*s.statement);
			}
			break;
		}
		default:
			break;
		}
	}
};

bool IsBuiltinOrSelfCatalog(const std::string &self_node_id, const std::string &state_catalog,
                            const std::string &name) {
	const std::string low = StringUtil::Lower(name);
	if (low == "main" || low == "memory" || low == "system" || low == "temp") {
		return true;
	}
	if (!self_node_id.empty() && low == StringUtil::Lower(self_node_id)) {
		return true;
	}
	if (!state_catalog.empty() && low == StringUtil::Lower(state_catalog)) {
		return true;
	}
	return false;
}

bool HasInvalidControlChars(const std::string &name) {
	for (unsigned char c : name) {
		if (c == '\0' || c < 0x20 || c == 0x7f) {
			return true;
		}
	}
	return false;
}

void MeshPreBindFun(PlannerExtensionInput &input, SQLStatement &statement) {
	PreBindReentrancyGuard guard;
	if (!guard.active) {
		return;
	}

	auto &context = input.context;
	if (!context.db) {
		return;
	}

	auto &state = GetMeshState(context);
	// Lock-free O(1) fast path: zero mutex contention on uninitialized, paired-only, or internal queries.
	if (!state.has_lazy_discovery.load(std::memory_order_acquire)) {
		return;
	}
	bool initialized = false;
	string self_node_id;
	string state_catalog;
	string dns_domain;
	string tunnel_secret;
	bool mdns_enabled = false;
	{
		std::lock_guard<std::mutex> state_guard(state.mu);
		initialized = state.initialized;
		self_node_id = state.node_id;
		state_catalog = state.state_catalog;
		dns_domain = state.dns_domain;
		tunnel_secret = state.tunnel_secret;
		mdns_enabled = state.mdns_enabled;
	}
	if (!initialized || (dns_domain.empty() && tunnel_secret.empty() && !mdns_enabled)) {
		return;
	}

	const auto candidates = CollectReferencedCatalogNames(statement);
	if (candidates.empty()) {
		return;
	}

	auto &db_mgr = DatabaseManager::Get(*context.db);
	for (const auto &name : candidates) {
		if (HasInvalidControlChars(name) || IsBuiltinOrSelfCatalog(self_node_id, state_catalog, name)) {
			continue;
		}
		if (db_mgr.GetDatabase(Identifier(name))) {
			continue;
		}
		bool resolved = false;
		string target;
		string err;
		// Priority: dns_domain -> erpl_tunnel (Tailscale tag filter) -> local mDNS/DNS-SD.
		if (!dns_domain.empty() && quack_mesh::IsValidDnsLabel(name)) {
			resolved = ResolveAndRegisterDnsPeer(state, name, target, err);
		}
		if (!resolved && !tunnel_secret.empty()) {
			resolved = ResolveAndRegisterTunnelPeer(*context.db, state, name, target, err);
		}
		if (!resolved && mdns_enabled && quack_mesh::IsValidDnsLabel(name)) {
			resolved = ResolveAndRegisterMdnsPeer(state, name, target, err);
		}
		if (!resolved) {
			continue;
		}
		Connection conn(*context.db);
		InvokeMeshHostConnectionMarker(state, conn);
		const string sql = StringUtil::Format("ATTACH IF NOT EXISTS %s AS %s (TYPE mesh)",
		                                      SqlQuote("mesh:" + name), QuoteMeshSqlIdentifier(name));
		conn.Query(sql);
	}
}

} // namespace

std::vector<std::string> CollectReferencedCatalogNames(const SQLStatement &statement) {
	CatalogCollector collector;
	collector.VisitStatement(statement);
	return std::move(collector.catalogs);
}

void RegisterMeshPreBind(ExtensionLoader &loader) {
	auto &db = loader.GetDatabaseInstance();
	auto &config = DBConfig::GetConfig(db);

	PlannerExtension ext;
	ext.pre_bind_function = MeshPreBindFun;
	PlannerExtension::Register(config, std::move(ext));
}

} // namespace duckdb
