#include "quack_mesh/cost_model.hpp"
#include "quack_mesh/bloom.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <tuple>

namespace quack_mesh {

namespace {

constexpr double kLn2 = 0.69314718055994530942;

struct SideEvalInfo {
	JoinSideRole role;
	const JoinInput *input;
	double to_coord;
	double from_coord;
};

int StrategyTieOrder(JoinStrategy s) {
	switch (s) {
	case JoinStrategy::PULL_BOTH:
		return 0;
	case JoinStrategy::RUNTIME_IN_FILTER:
		return 1;
	case JoinStrategy::BLOOM_SEMI_JOIN:
		return 2;
	case JoinStrategy::SHIP_SMALL_TO_LARGE:
		return 3;
	}
	return 4;
}

bool IsBetterEval(const StrategyEvaluation &a, const StrategyEvaluation &b) {
	if (a.estimated_cost != b.estimated_cost) {
		return a.estimated_cost < b.estimated_cost;
	}
	if (a.estimated_bytes_moved != b.estimated_bytes_moved) {
		return a.estimated_bytes_moved < b.estimated_bytes_moved;
	}
	if (StrategyTieOrder(a.strategy) != StrategyTieOrder(b.strategy)) {
		return StrategyTieOrder(a.strategy) < StrategyTieOrder(b.strategy);
	}
	return a.build_side == JoinSideRole::LEFT && b.build_side == JoinSideRole::RIGHT;
}

uint64_t EffectiveNdv(const TableStats &stats) {
	if (stats.ndv > 0) {
		return (stats.row_count > 0) ? std::min(stats.ndv, stats.row_count) : stats.ndv;
	}
	return stats.row_count;
}

StrategyEvaluation EvaluateConservativeSemiJoin(const SideEvalInfo &build, const SideEvalInfo &probe,
                                                const JoinCostConfig &config) {
	StrategyEvaluation eval;
	eval.build_side = build.role;
	eval.eligible = true;

	const uint64_t build_ndv = EffectiveNdv(build.input->stats);
	const uint64_t keys_bytes =
	    static_cast<uint64_t>(std::ceil(static_cast<double>(build_ndv) * std::max(1.0, build.input->stats.avg_key_bytes)));
	const uint64_t bloom_bytes = EstimateBloomBytes(std::max<uint64_t>(build_ndv, 1), config.bloom_target_fpr);

	if (build.input->stats.stats_known) {
		if (build_ndv <= config.mesh_in_list_max && keys_bytes <= config.mesh_inline_limit) {
			eval.strategy = JoinStrategy::RUNTIME_IN_FILTER;
			eval.estimated_bytes_moved = build.input->stats.bytes + keys_bytes;
			eval.estimated_cost = static_cast<double>(build.input->stats.bytes) * build.to_coord +
			                      static_cast<double>(keys_bytes) * probe.from_coord +
			                      config.round_trip_overhead_bytes * probe.from_coord;
			eval.reason = "BRD R4 conservative semi-join (c1): known build side within IN-list limit";
			return eval;
		}
		if (bloom_bytes <= config.mesh_inline_limit) {
			eval.strategy = JoinStrategy::BLOOM_SEMI_JOIN;
			eval.estimated_bytes_moved = build.input->stats.bytes + bloom_bytes;
			eval.estimated_cost = static_cast<double>(build.input->stats.bytes) * build.to_coord +
			                      static_cast<double>(bloom_bytes) * probe.from_coord +
			                      config.round_trip_overhead_bytes * probe.from_coord;
			eval.reason = "BRD R4 conservative semi-join (c2): known build side exceeds IN-list limit";
			return eval;
		}
	}

	// Both sides lack reliable stats (or NDV hint exceeds IN-list limit).
	if (build.input->stats.ndv > config.mesh_in_list_max && bloom_bytes <= config.mesh_inline_limit) {
		eval.strategy = JoinStrategy::BLOOM_SEMI_JOIN;
		eval.estimated_bytes_moved = bloom_bytes;
		eval.estimated_cost = static_cast<double>(bloom_bytes) * probe.from_coord +
		                      config.round_trip_overhead_bytes * probe.from_coord;
		eval.reason = "BRD R4 conservative semi-join (c2): stats unknown";
	} else {
		eval.strategy = JoinStrategy::RUNTIME_IN_FILTER;
		eval.estimated_bytes_moved = keys_bytes;
		eval.estimated_cost = static_cast<double>(keys_bytes) * probe.from_coord +
		                      config.round_trip_overhead_bytes * probe.from_coord;
		eval.reason = "BRD R4 conservative semi-join (c1): stats unknown";
	}
	return eval;
}

void EvaluateDirectionalStrategies(const SideEvalInfo &build, const SideEvalInfo &probe, const JoinCostConfig &config,
                                   std::vector<StrategyEvaluation> &out) {
	const uint64_t ndv_b = EffectiveNdv(build.input->stats);
	const uint64_t ndv_p = EffectiveNdv(probe.input->stats);
	const double sel_p =
	    (build.input->stats.row_count == 0 || probe.input->stats.row_count == 0)
	        ? 0.0
	        : std::min(1.0, static_cast<double>(ndv_b) / std::max(1.0, static_cast<double>(ndv_p)));
	const uint64_t probe_semi_bytes =
	    static_cast<uint64_t>(std::ceil(static_cast<double>(probe.input->stats.bytes) * sel_p));

	const uint64_t keys_bytes = static_cast<uint64_t>(
	    std::ceil(static_cast<double>(ndv_b) * std::max(1.0, build.input->stats.avg_key_bytes)));
	const bool fits_in_list = (ndv_b <= config.mesh_in_list_max && keys_bytes <= config.mesh_inline_limit);

	// (c1) RUNTIME_IN_FILTER
	{
		StrategyEvaluation c1;
		c1.strategy = JoinStrategy::RUNTIME_IN_FILTER;
		c1.build_side = build.role;
		if (ndv_b > config.mesh_in_list_max) {
			c1.eligible = false;
			c1.reason = "ndv exceeds mesh_in_list_max";
		} else if (keys_bytes > config.mesh_inline_limit) {
			c1.eligible = false;
			c1.reason = "IN-list bytes exceed mesh_inline_limit";
		} else {
			c1.eligible = true;
			c1.estimated_bytes_moved = build.input->stats.bytes + keys_bytes + probe_semi_bytes;
			c1.estimated_cost = static_cast<double>(build.input->stats.bytes) * build.to_coord +
			                    static_cast<double>(keys_bytes) * probe.from_coord +
			                    static_cast<double>(probe_semi_bytes) * probe.to_coord +
			                    config.round_trip_overhead_bytes * probe.from_coord;
			c1.reason = "push runtime IN-list filter into probe fragment";
		}
		out.push_back(std::move(c1));
	}

	// (c2) BLOOM_SEMI_JOIN (used when build side exceeds IN-list limits per HLD §8.4 & ADR-06)
	{
		StrategyEvaluation c2;
		c2.strategy = JoinStrategy::BLOOM_SEMI_JOIN;
		c2.build_side = build.role;
		const uint64_t bloom_bytes = EstimateBloomBytes(std::max<uint64_t>(ndv_b, 1), config.bloom_target_fpr);
		if (fits_in_list) {
			c2.eligible = false;
			c2.reason = "within mesh_in_list_max; exact runtime IN-filter (c1) preferred (ADR-06)";
		} else if (bloom_bytes > config.mesh_inline_limit) {
			c2.eligible = false;
			c2.reason = "Bloom blob exceeds mesh_inline_limit";
		} else {
			c2.eligible = true;
			const uint64_t probe_bloom_bytes = std::min(
			    probe.input->stats.bytes,
			    static_cast<uint64_t>(std::ceil(static_cast<double>(probe_semi_bytes) * (1.0 + config.bloom_target_fpr))));
			c2.estimated_bytes_moved = build.input->stats.bytes + bloom_bytes + probe_bloom_bytes;
			c2.estimated_cost = static_cast<double>(build.input->stats.bytes) * build.to_coord +
			                    static_cast<double>(bloom_bytes) * probe.from_coord +
			                    static_cast<double>(probe_bloom_bytes) * probe.to_coord +
			                    config.round_trip_overhead_bytes * probe.from_coord;
			c2.reason = "push Bloom filter into probe fragment";
		}
		out.push_back(std::move(c2));
	}

	// (b) SHIP_SMALL_TO_LARGE
	{
		StrategyEvaluation b;
		b.strategy = JoinStrategy::SHIP_SMALL_TO_LARGE;
		b.build_side = build.role;
		if (probe.from_coord <= 0.0) {
			b.eligible = false;
			b.reason = "probe side is already on coordinator";
		} else if (build.input->stats.bytes > config.mesh_inline_limit) {
			b.eligible = false;
			b.reason = "small side exceeds mesh_inline_limit (4 MB)";
		} else {
			b.eligible = true;
			const uint64_t result_bytes =
			    (config.estimated_output_bytes > 0)
			        ? config.estimated_output_bytes
			        : static_cast<uint64_t>(
			              std::ceil(static_cast<double>(probe_semi_bytes) * std::max(0.0, config.post_join_reduction_factor)));
			const uint64_t ship_legs = (build.to_coord > 0.0) ? 2ULL : 1ULL;
			b.estimated_bytes_moved = build.input->stats.bytes * ship_legs + result_bytes;
			b.estimated_cost = static_cast<double>(build.input->stats.bytes) * (build.to_coord + probe.from_coord) +
			                   static_cast<double>(result_bytes) * probe.to_coord +
			                   config.round_trip_overhead_bytes * probe.from_coord;
			b.reason = "inline small side VALUES to probe owner";
		}
		out.push_back(std::move(b));
	}
}

} // namespace

std::string FragmentExecStrategyToString(FragmentExecStrategy strategy) {
	switch (strategy) {
	case FragmentExecStrategy::REMOTE_PUSHDOWN:
		return "REMOTE_PUSHDOWN";
	case FragmentExecStrategy::PARTIAL_AGG_PUSHDOWN:
		return "PARTIAL_AGG_PUSHDOWN";
	case FragmentExecStrategy::RUNTIME_IN_FILTER:
		return "RUNTIME_IN_FILTER";
	case FragmentExecStrategy::BLOOM_SEMI_JOIN:
		return "BLOOM_SEMI_JOIN";
	case FragmentExecStrategy::SHIP_SMALL_TO_LARGE:
		return "SHIP_SMALL_TO_LARGE";
	}
	return "REMOTE_PUSHDOWN";
}

double RouteCostMultiplier(const RouteEntry &route, const std::string &from, const std::string &to) {
	if (from == to) {
		return 0.0;
	}
	if (!route.reachable) {
		return std::numeric_limits<double>::infinity();
	}
	const double eff_mbps = (route.bottleneck_mbps > 0.0) ? std::max(route.bottleneck_mbps, 0.1) : kDefaultFallbackMbps;
	const double latency_factor = 1.0 + std::max(0.0, route.total_rtt_ms) / 50.0;
	const double bandwidth_factor = 100.0 / eff_mbps;
	return latency_factor * bandwidth_factor;
}

bool ComputeRouteCostMultiplier(const RoutingTable &routes, const std::string &from, const std::string &to,
                                double &cost_out) {
	if (from == to) {
		cost_out = 0.0;
		return true;
	}
	auto route = routes.GetRoute(to);
	if (!route.has_value() || !route->reachable) {
		cost_out = std::numeric_limits<double>::infinity();
		return false;
	}
	cost_out = RouteCostMultiplier(*route, from, to);
	return true;
}

uint64_t EstimateBloomBytes(uint64_t ndv, double target_fpr) {
	const double clamped_fpr = std::isfinite(target_fpr) ? std::clamp(target_fpr, 1e-6, 0.5) : kDefaultBloomFpr;
	const double n = static_cast<double>(std::max<uint64_t>(ndv, 1));
	const double bits = std::ceil((-n * std::log(clamped_fpr)) / (kLn2 * kLn2));
	const uint64_t rounded_bits = ((static_cast<uint64_t>(std::max(bits, 64.0)) + 63ULL) / 64ULL) * 64ULL;
	return kBloomHeaderBytes + (rounded_bits / 8ULL);
}

JoinPlanDecision ChooseJoinStrategy(const JoinInput &left, const JoinInput &right, const std::string &coordinator_id,
                                    const RoutingTable &routes, const JoinCostConfig &config) {
	JoinPlanDecision fail;
	double cost_l = 0.0;
	if (!ComputeRouteCostMultiplier(routes, coordinator_id, left.node_id, cost_l)) {
		fail.ok = false;
		fail.error = "MESH_OWNER_UNREACHABLE: " + left.node_id;
		return fail;
	}
	double cost_r = 0.0;
	if (!ComputeRouteCostMultiplier(routes, coordinator_id, right.node_id, cost_r)) {
		fail.ok = false;
		fail.error = "MESH_OWNER_UNREACHABLE: " + right.node_id;
		return fail;
	}

	return ChooseJoinStrategyWithCosts(left, right, cost_l, cost_l, cost_r, cost_r, config);
}

JoinPlanDecision ChooseJoinStrategyWithCosts(const JoinInput &left, const JoinInput &right, double cost_left_to_coord,
                                             double cost_coord_to_left, double cost_right_to_coord,
                                             double cost_coord_to_right, const JoinCostConfig &config) {
	JoinPlanDecision decision;
	if (!std::isfinite(cost_left_to_coord) || !std::isfinite(cost_coord_to_left) ||
	    !std::isfinite(cost_right_to_coord) || !std::isfinite(cost_coord_to_right) || cost_left_to_coord < 0.0 ||
	    cost_coord_to_left < 0.0 || cost_right_to_coord < 0.0 || cost_coord_to_right < 0.0) {
		decision.ok = false;
		decision.error = "MESH_OWNER_UNREACHABLE: invalid or infinite route cost";
		return decision;
	}

	const SideEvalInfo left_info{JoinSideRole::LEFT, &left, cost_left_to_coord, cost_coord_to_left};
	const SideEvalInfo right_info{JoinSideRole::RIGHT, &right, cost_right_to_coord, cost_coord_to_right};

	// BRD R4: when stats are unknown on one or both sides, conservatively prefer semi-join (c1)/(c2).
	if (!left.stats.stats_known || !right.stats.stats_known) {
		decision.ok = true;
		decision.stats_conservative_fallback = true;

		const SideEvalInfo *build = &left_info;
		const SideEvalInfo *probe = &right_info;
		if (!left.stats.stats_known && right.stats.stats_known) {
			build = &right_info;
			probe = &left_info;
		} else if (!left.stats.stats_known && !right.stats.stats_known && right_info.to_coord < left_info.to_coord) {
			build = &right_info;
			probe = &left_info;
		}

		StrategyEvaluation pull_rejected;
		pull_rejected.strategy = JoinStrategy::PULL_BOTH;
		pull_rejected.eligible = false;
		pull_rejected.reason = "rejected: stats unknown (BRD R4 conservative semi-join fallback)";
		decision.candidates.push_back(std::move(pull_rejected));

		StrategyEvaluation ship_rejected;
		ship_rejected.strategy = JoinStrategy::SHIP_SMALL_TO_LARGE;
		ship_rejected.build_side = build->role;
		ship_rejected.eligible = false;
		ship_rejected.reason = "rejected: stats unknown (BRD R4 conservative semi-join fallback)";
		decision.candidates.push_back(std::move(ship_rejected));

		StrategyEvaluation chosen = EvaluateConservativeSemiJoin(*build, *probe, config);
		decision.strategy = chosen.strategy;
		decision.build_side = chosen.build_side;
		decision.estimated_cost = chosen.estimated_cost;
		decision.estimated_bytes_moved = chosen.estimated_bytes_moved;
		decision.reason = chosen.reason;
		decision.candidates.push_back(std::move(chosen));
		return decision;
	}

	// (a) PULL_BOTH
	StrategyEvaluation pull_both;
	pull_both.strategy = JoinStrategy::PULL_BOTH;
	pull_both.build_side = (left.stats.bytes <= right.stats.bytes) ? JoinSideRole::LEFT : JoinSideRole::RIGHT;
	pull_both.eligible = true;
	pull_both.estimated_bytes_moved = left.stats.bytes + right.stats.bytes;
	pull_both.estimated_cost = static_cast<double>(left.stats.bytes) * cost_left_to_coord +
	                           static_cast<double>(right.stats.bytes) * cost_right_to_coord;
	pull_both.reason = "pull both sides to coordinator";
	decision.candidates.push_back(pull_both);

	// Evaluate (c1), (c2), (b) in both build/probe orientations.
	EvaluateDirectionalStrategies(left_info, right_info, config, decision.candidates);
	EvaluateDirectionalStrategies(right_info, left_info, config, decision.candidates);

	const StrategyEvaluation *best = nullptr;
	for (const auto &cand : decision.candidates) {
		if (!cand.eligible) {
			continue;
		}
		if (best == nullptr || IsBetterEval(cand, *best)) {
			best = &cand;
		}
	}

	decision.ok = true;
	decision.stats_conservative_fallback = false;
	decision.strategy = best->strategy;
	decision.build_side = best->build_side;
	decision.estimated_cost = best->estimated_cost;
	decision.estimated_bytes_moved = best->estimated_bytes_moved;
	decision.reason = best->reason;
	return decision;
}

} // namespace quack_mesh
