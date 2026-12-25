#pragma once

#include "quack_mesh/router.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace quack_mesh {

inline constexpr uint64_t kDefaultMeshInListMax = 50000;
inline constexpr uint64_t kDefaultMeshInlineLimitBytes = 4ULL * 1024ULL * 1024ULL; // 4 MiB per M0b R7
inline constexpr double kDefaultBloomFpr = 0.01;

enum class JoinStrategy {
	PULL_BOTH,           // (a) Pull both sides to coordinator
	RUNTIME_IN_FILTER,   // (c1) Push dynamic IN-list filter into probe fragment
	BLOOM_SEMI_JOIN,     // (c2) Push serialized Bloom filter into probe fragment
	SHIP_SMALL_TO_LARGE  // (b) Inline VALUES of small side to large side's owner
};

/// How a remote fragment is executed (shown by EXPLAIN).
enum class FragmentExecStrategy {
	REMOTE_PUSHDOWN,
	PARTIAL_AGG_PUSHDOWN,
	RUNTIME_IN_FILTER,
	BLOOM_SEMI_JOIN,
	SHIP_SMALL_TO_LARGE
};

std::string FragmentExecStrategyToString(FragmentExecStrategy strategy);

enum class JoinSideRole {
	LEFT,
	RIGHT
};

struct TableStats {
	uint64_t row_count = 0;
	uint64_t bytes = 0;
	uint64_t ndv = 0;
	bool stats_known = false;
	double avg_key_bytes = 16.0;
};

struct JoinInput {
	std::string node_id;
	TableStats stats;
};

struct JoinCostConfig {
	uint64_t mesh_in_list_max = kDefaultMeshInListMax;
	uint64_t mesh_inline_limit = kDefaultMeshInlineLimitBytes;
	double bloom_target_fpr = kDefaultBloomFpr;
	/// Extra reduction applied at the owner when shipping small-to-large
	/// (e.g. < 1.0 when an aggregate is pushed down with the join, >= 1.0 for plain join).
	double post_join_reduction_factor = 1.0;
	/// Optional explicit estimate of final output bytes if known by planner (0 = derive from join selectivity).
	uint64_t estimated_output_bytes = 0;
	/// Control/RTT overhead penalty for multi-round semi-join / ship strategies (in cost-weighted byte units).
	double round_trip_overhead_bytes = 4096.0;
};

struct StrategyEvaluation {
	JoinStrategy strategy = JoinStrategy::PULL_BOTH;
	JoinSideRole build_side = JoinSideRole::LEFT;
	bool eligible = false;
	double estimated_cost = 0.0;
	uint64_t estimated_bytes_moved = 0;
	std::string reason;
};

struct JoinPlanDecision {
	bool ok = false;
	std::string error;

	JoinStrategy strategy = JoinStrategy::PULL_BOTH;
	JoinSideRole build_side = JoinSideRole::LEFT;
	double estimated_cost = 0.0;
	uint64_t estimated_bytes_moved = 0;
	bool stats_conservative_fallback = false;
	std::string reason;
	std::vector<StrategyEvaluation> candidates;
};

/// Computes route transfer cost multiplier c(x -> y) from a RoutingTable.
/// Returns 0.0 if `from == to`, and false if `to` is unreachable from `from`.
bool ComputeRouteCostMultiplier(const RoutingTable &routes, const std::string &from, const std::string &to,
                                double &cost_out);
double RouteCostMultiplier(const RouteEntry &route, const std::string &from, const std::string &to);

/// Estimates Bloom filter serialized size in bytes for `ndv` keys at `target_fpr`.
uint64_t EstimateBloomBytes(uint64_t ndv, double target_fpr = kDefaultBloomFpr);

/// Evaluates HLD §8.4 join strategies (a), (c1), (c2), (b) and selects the minimum-cost eligible plan.
/// Enforces BRD R4: when stats are unknown (`!left.stats.stats_known || !right.stats.stats_known`),
/// conservatively prefers semi-join `(c1)`/`(c2)` to bound worst-case data movement.
JoinPlanDecision ChooseJoinStrategy(const JoinInput &left, const JoinInput &right,
                                    const std::string &coordinator_id, const RoutingTable &routes,
                                    const JoinCostConfig &config = {});

/// Overload accepting explicit directional route cost multipliers.
JoinPlanDecision ChooseJoinStrategyWithCosts(const JoinInput &left, const JoinInput &right,
                                             double cost_left_to_coord, double cost_coord_to_left,
                                             double cost_right_to_coord, double cost_coord_to_right,
                                             const JoinCostConfig &config = {});

} // namespace quack_mesh
