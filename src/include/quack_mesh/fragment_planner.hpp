#pragma once

#include "quack_mesh/cost_model.hpp"
#include "quack_mesh/router.hpp"
#include "quack_mesh/sql_deparser.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace quack_mesh {

enum class FragmentExecStrategy {
	LOCAL,
	REMOTE_PUSHDOWN,
	PARTIAL_AGG_PUSHDOWN,
	RUNTIME_IN_FILTER,
	BLOOM_SEMI_JOIN,
	SHIP_SMALL_TO_LARGE
};

std::string FragmentExecStrategyToString(FragmentExecStrategy strategy);

struct PlannedFragment {
	std::string fragment_id;
	std::string owner_node;
	std::vector<std::string> route;
	std::vector<std::string> alt_route;
	std::string sql;
	FragmentExecStrategy strategy = FragmentExecStrategy::REMOTE_PUSHDOWN;
	uint64_t est_rows = 0;
	uint64_t est_bytes = 0;
	bool stats_known = false;
	std::vector<PartialAggregateMapping> partial_mappings;
};

struct PlannedJoinStep {
	std::string step_id;
	std::string left_ref;
	std::string right_ref;
	JoinStrategy strategy = JoinStrategy::PULL_BOTH;
	JoinSideRole build_side = JoinSideRole::LEFT;
	std::string execution_node;
	double estimated_cost = 0.0;
	uint64_t estimated_bytes_moved = 0;
	bool stats_conservative_fallback = false;
	std::string reason;
};

struct QueryPlan {
	bool ok = false;
	std::string error;
	std::string coordinator_id;
	std::vector<PlannedFragment> fragments;
	std::vector<PlannedJoinStep> join_steps;
	std::vector<PartialAggregateMapping> union_partial_mappings;
	uint64_t total_est_bytes = 0;
	bool has_coordinator_fallback = false;
};

struct PlannerContext {
	std::string coordinator_id;
	const RoutingTable *routes = nullptr;
	/// Table statistics keyed by `MakeTableStatsKey(node_id, schema, table)`.
	std::map<std::string, TableStats> table_stats;
	/// Optional per-IR-node cardinality/size overrides (e.g. post-filter estimates).
	std::map<const FragmentNode *, TableStats> node_stats_overrides;
	JoinCostConfig join_config;
	DeparseOptions deparse_options;
};

std::string MakeTableStatsKey(const std::string &node_id, const std::string &schema, const std::string &table);

/// Colours leaf ownership, collapses maximal single-owner deparsable subtrees into fragments,
/// pushes partial aggregates below cross-node UNION ALL (UC3), and plans cross-node / multi-way
/// joins greedily using the cost model (UC2, UC4, BRD R4).
QueryPlan PlanQueryFragments(const FragmentNodePtr &root, const PlannerContext &ctx);

/// Renders a human-readable EXPLAIN summary showing fragments, owners, routes, strategies,
/// estimated rows/bytes, join steps, and generated SQL (HLD §8.4 step 6).
std::string FormatExplainSummary(const QueryPlan &plan);

} // namespace quack_mesh
