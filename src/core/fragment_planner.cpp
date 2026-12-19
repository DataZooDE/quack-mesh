#include "quack_mesh/fragment_planner.hpp"

#include <algorithm>
#include <cmath>
#include <sstream>
#include <utility>

namespace quack_mesh {

namespace {

TableStats LookupTableStats(const FragmentNode *node, const PlannerContext &ctx) {
	if (auto it = ctx.node_stats_overrides.find(node); it != ctx.node_stats_overrides.end()) {
		return it->second;
	}
	if (node->kind == FragmentKind::TABLE_SCAN) {
		const std::string key = MakeTableStatsKey(node->node_id, node->schema, node->table);
		if (auto it = ctx.table_stats.find(key); it != ctx.table_stats.end()) {
			return it->second;
		}
		return TableStats{};
	}
	if (node->kind == FragmentKind::INLINE_VALUES) {
		TableStats s;
		s.row_count = node->inline_values.rows.size();
		s.bytes = std::max<uint64_t>(64, node->inline_values.rows.size() * node->inline_values.column_names.size() * 16ULL);
		s.ndv = s.row_count;
		s.stats_known = true;
		return s;
	}
	return TableStats{};
}

TableStats EstimateSubtreeStats(const FragmentNodePtr &node, const PlannerContext &ctx) {
	if (!node) {
		return TableStats{};
	}
	if (auto it = ctx.node_stats_overrides.find(node.get()); it != ctx.node_stats_overrides.end()) {
		return it->second;
	}
	switch (node->kind) {
	case FragmentKind::TABLE_SCAN:
	case FragmentKind::INLINE_VALUES:
		return LookupTableStats(node.get(), ctx);
	case FragmentKind::FILTER:
	case FragmentKind::PROJECTION:
	case FragmentKind::ORDER_BY:
		return EstimateSubtreeStats(node->input, ctx);
	case FragmentKind::LIMIT: {
		TableStats s = EstimateSubtreeStats(node->input, ctx);
		if (s.stats_known && node->limit.has_value() && s.row_count > *node->limit && s.row_count > 0) {
			double ratio = static_cast<double>(*node->limit) / static_cast<double>(s.row_count);
			s.row_count = *node->limit;
			s.bytes = static_cast<uint64_t>(std::ceil(static_cast<double>(s.bytes) * ratio));
			s.ndv = std::min(s.ndv, s.row_count);
		}
		return s;
	}
	case FragmentKind::AGGREGATE: {
		TableStats s = EstimateSubtreeStats(node->input, ctx);
		if (node->group_by.empty()) {
			s.row_count = 1;
			s.bytes = 64;
			s.ndv = 1;
			s.stats_known = true;
		} else if (s.stats_known && s.ndv > 0 && s.ndv < s.row_count) {
			double ratio = static_cast<double>(s.ndv) / static_cast<double>(std::max<uint64_t>(s.row_count, 1));
			s.row_count = s.ndv;
			s.bytes = std::max<uint64_t>(64, static_cast<uint64_t>(std::ceil(static_cast<double>(s.bytes) * ratio)));
		}
		return s;
	}
	case FragmentKind::JOIN: {
		TableStats l = EstimateSubtreeStats(node->left, ctx);
		TableStats r = EstimateSubtreeStats(node->right, ctx);
		TableStats out;
		out.stats_known = l.stats_known && r.stats_known;
		if (out.stats_known) {
			if (node->join_type == JoinType::SEMI) {
				out = l;
			} else {
				uint64_t max_rows = std::max(l.row_count, r.row_count);
				out.row_count = max_rows;
				out.bytes = l.bytes + r.bytes;
				out.ndv = std::min(l.ndv > 0 ? l.ndv : l.row_count, r.ndv > 0 ? r.ndv : r.row_count);
			}
		}
		return out;
	}
	case FragmentKind::UNION_ALL: {
		TableStats out;
		out.stats_known = !node->branches.empty();
		for (const auto &b : node->branches) {
			TableStats bs = EstimateSubtreeStats(b, ctx);
			out.stats_known = out.stats_known && bs.stats_known;
			out.row_count += bs.row_count;
			out.bytes += bs.bytes;
			out.ndv = std::max(out.ndv, bs.ndv);
		}
		return out;
	}
	case FragmentKind::UNSUPPORTED:
		return TableStats{};
	}
	return TableStats{};
}

bool CollectSingleOwner(const FragmentNodePtr &node, std::string &owner_out) {
	if (!node) {
		return false;
	}
	switch (node->kind) {
	case FragmentKind::TABLE_SCAN:
		if (node->node_id.empty()) {
			return false;
		}
		if (owner_out.empty()) {
			owner_out = node->node_id;
		} else if (owner_out != node->node_id) {
			return false;
		}
		return true;
	case FragmentKind::INLINE_VALUES:
		return true;
	case FragmentKind::FILTER:
	case FragmentKind::PROJECTION:
	case FragmentKind::AGGREGATE:
	case FragmentKind::ORDER_BY:
	case FragmentKind::LIMIT:
		return CollectSingleOwner(node->input, owner_out);
	case FragmentKind::JOIN:
		return CollectSingleOwner(node->left, owner_out) && CollectSingleOwner(node->right, owner_out);
	case FragmentKind::UNION_ALL:
		for (const auto &b : node->branches) {
			if (!CollectSingleOwner(b, owner_out)) {
				return false;
			}
		}
		return !node->branches.empty();
	case FragmentKind::UNSUPPORTED:
		return false;
	}
	return false;
}

bool ResolveRouteForOwner(const std::string &owner_node, const PlannerContext &ctx, std::vector<std::string> &route_out,
                          std::vector<std::string> &alt_route_out, std::string &err_out) {
	route_out.clear();
	alt_route_out.clear();
	if (owner_node == ctx.coordinator_id) {
		route_out = {ctx.coordinator_id};
		return true;
	}
	if (ctx.routes == nullptr) {
		err_out = "planner requires RoutingTable for remote owner: " + owner_node;
		return false;
	}
	auto route = ctx.routes->GetRoute(owner_node);
	if (!route.has_value() || !route->reachable) {
		err_out = "MESH_OWNER_UNREACHABLE: " + owner_node;
		return false;
	}
	route_out = route->path;
	alt_route_out = route->alt_path;
	return true;
}

bool EmitSingleOwnerFragment(const FragmentNodePtr &node, const std::string &owner_node, FragmentExecStrategy strategy,
                             const PlannerContext &ctx, QueryPlan &plan, size_t &next_frag_id,
                             size_t *frag_index_out = nullptr) {
	DeparseOptions opts = ctx.deparse_options;
	opts.target_node_id = owner_node;
	DeparseResult deparsed = DeparseFragment(node, opts);
	if (!deparsed.ok) {
		plan.error = deparsed.error;
		return false;
	}

	PlannedFragment frag;
	frag.fragment_id = "F" + std::to_string(next_frag_id++);
	frag.owner_node = owner_node;
	if (!ResolveRouteForOwner(owner_node, ctx, frag.route, frag.alt_route, plan.error)) {
		return false;
	}
	frag.sql = std::move(deparsed.sql);
	frag.strategy = (owner_node == ctx.coordinator_id && strategy == FragmentExecStrategy::REMOTE_PUSHDOWN)
	                    ? FragmentExecStrategy::LOCAL
	                    : strategy;
	TableStats stats = EstimateSubtreeStats(node, ctx);
	frag.est_rows = stats.row_count;
	frag.est_bytes = stats.bytes;
	frag.stats_known = stats.stats_known;
	frag.partial_mappings = std::move(deparsed.partial_mappings);

	plan.total_est_bytes += frag.est_bytes;
	if (frag_index_out != nullptr) {
		*frag_index_out = plan.fragments.size();
	}
	plan.fragments.push_back(std::move(frag));
	return true;
}

FragmentExecStrategy JoinToFragmentStrategy(JoinStrategy s) {
	switch (s) {
	case JoinStrategy::PULL_BOTH:
		return FragmentExecStrategy::REMOTE_PUSHDOWN;
	case JoinStrategy::RUNTIME_IN_FILTER:
		return FragmentExecStrategy::RUNTIME_IN_FILTER;
	case JoinStrategy::BLOOM_SEMI_JOIN:
		return FragmentExecStrategy::BLOOM_SEMI_JOIN;
	case JoinStrategy::SHIP_SMALL_TO_LARGE:
		return FragmentExecStrategy::SHIP_SMALL_TO_LARGE;
	}
	return FragmentExecStrategy::REMOTE_PUSHDOWN;
}

struct JoinOperandState {
	std::string ref_id;
	std::string owner_node;
	TableStats stats;
	bool has_fragment_idx = false;
	size_t fragment_idx = 0;
};

struct JoinEdge {
	size_t left_op = 0;
	size_t right_op = 0;
};

bool PlanSubtree(const FragmentNodePtr &node, const PlannerContext &ctx, QueryPlan &plan, size_t &next_frag_id,
                 size_t &next_step_id);

bool CollectJoinOperands(const FragmentNodePtr &node, const PlannerContext &ctx, QueryPlan &plan, size_t &next_frag_id,
                         size_t &next_step_id, std::vector<JoinOperandState> &operands, std::vector<JoinEdge> &edges,
                         size_t &rep_operand_out) {
	std::string single_owner;
	if (CollectSingleOwner(node, single_owner)) {
		if (single_owner.empty()) {
			single_owner = ctx.coordinator_id;
		}
		if (CanDeparse(node, nullptr, single_owner)) {
			size_t frag_idx = 0;
			if (!EmitSingleOwnerFragment(node, single_owner, FragmentExecStrategy::REMOTE_PUSHDOWN, ctx, plan,
			                             next_frag_id, &frag_idx)) {
				return false;
			}
			JoinOperandState op;
			op.ref_id = plan.fragments[frag_idx].fragment_id;
			op.owner_node = single_owner;
			op.stats = EstimateSubtreeStats(node, ctx);
			op.has_fragment_idx = true;
			op.fragment_idx = frag_idx;
			rep_operand_out = operands.size();
			operands.push_back(std::move(op));
			return true;
		}
	}

	if (node->kind == FragmentKind::JOIN) {
		size_t left_rep = 0;
		size_t right_rep = 0;
		if (!CollectJoinOperands(node->left, ctx, plan, next_frag_id, next_step_id, operands, edges, left_rep) ||
		    !CollectJoinOperands(node->right, ctx, plan, next_frag_id, next_step_id, operands, edges, right_rep)) {
			return false;
		}
		edges.push_back(JoinEdge{left_rep, right_rep});
		rep_operand_out = left_rep;
		return true;
	}

	// Non-join multi-node subtree below a join: plan recursively as a local coordinator result.
	if (!PlanSubtree(node, ctx, plan, next_frag_id, next_step_id)) {
		return false;
	}
	JoinOperandState op;
	op.ref_id = "subplan_" + std::to_string(plan.fragments.size());
	op.owner_node = ctx.coordinator_id;
	op.stats = EstimateSubtreeStats(node, ctx);
	op.has_fragment_idx = false;
	rep_operand_out = operands.size();
	operands.push_back(std::move(op));
	return true;
}

bool TryPlanPartialUnionAggregate(const FragmentNodePtr &agg_node, const PlannerContext &ctx, QueryPlan &plan,
                                  size_t &next_frag_id) {
	if (!agg_node || agg_node->kind != FragmentKind::AGGREGATE || !agg_node->input ||
	    agg_node->input->kind != FragmentKind::UNION_ALL) {
		return false;
	}
	for (const auto &agg : agg_node->aggregates) {
		if (!agg.expr || agg.expr->kind != ExprKind::AGGREGATE || agg.expr->agg_distinct || agg.alias.empty()) {
			return false;
		}
	}

	const auto &branches = agg_node->input->branches;
	if (branches.empty()) {
		return false;
	}

	std::vector<std::pair<FragmentNodePtr, std::string>> pushed_branches;
	pushed_branches.reserve(branches.size());
	for (const auto &branch : branches) {
		std::string branch_owner;
		if (!CollectSingleOwner(branch, branch_owner) || branch_owner.empty()) {
			return false;
		}
		auto pushed =
		    FragmentNode::Aggregate(branch, agg_node->group_by, agg_node->aggregates, /*partial_aggregate=*/true);
		if (!CanDeparse(pushed, nullptr, branch_owner)) {
			return false;
		}
		pushed_branches.emplace_back(std::move(pushed), std::move(branch_owner));
	}

	for (size_t i = 0; i < pushed_branches.size(); ++i) {
		size_t frag_idx = 0;
		if (!EmitSingleOwnerFragment(pushed_branches[i].first, pushed_branches[i].second,
		                             FragmentExecStrategy::PARTIAL_AGG_PUSHDOWN, ctx, plan, next_frag_id, &frag_idx)) {
			return false;
		}
		if (i == 0) {
			plan.union_partial_mappings = plan.fragments[frag_idx].partial_mappings;
		}
	}
	return true;
}

bool PlanSubtree(const FragmentNodePtr &node, const PlannerContext &ctx, QueryPlan &plan, size_t &next_frag_id,
                 size_t &next_step_id) {
	if (!node) {
		plan.error = "cannot plan null fragment node";
		return false;
	}

	// 1. Maximal single-owner subtree collapsing.
	std::string single_owner;
	if (CollectSingleOwner(node, single_owner)) {
		if (single_owner.empty()) {
			single_owner = ctx.coordinator_id;
		}
		if (CanDeparse(node, nullptr, single_owner)) {
			return EmitSingleOwnerFragment(node, single_owner, FragmentExecStrategy::REMOTE_PUSHDOWN, ctx, plan,
			                               next_frag_id);
		}
	}

	// 2. UNION ALL partial-aggregate pushdown (UC3).
	if (node->kind == FragmentKind::AGGREGATE && node->input && node->input->kind == FragmentKind::UNION_ALL) {
		if (TryPlanPartialUnionAggregate(node, ctx, plan, next_frag_id)) {
			return true;
		}
	}

	// 3. Cross-node join + greedy multi-way join reduction.
	if (node->kind == FragmentKind::JOIN) {
		std::vector<JoinOperandState> operands;
		std::vector<JoinEdge> edges;
		size_t rep = 0;
		if (!CollectJoinOperands(node, ctx, plan, next_frag_id, next_step_id, operands, edges, rep)) {
			return false;
		}

		if (ctx.routes == nullptr) {
			plan.error = "planner requires RoutingTable for cross-node join costing";
			return false;
		}

		std::vector<bool> alive(operands.size(), true);
		std::vector<size_t> dsu(operands.size());
		for (size_t i = 0; i < operands.size(); ++i) {
			dsu[i] = i;
		}
		auto find_rep = [&](size_t x) {
			while (dsu[x] != x) {
				dsu[x] = dsu[dsu[x]];
				x = dsu[x];
			}
			return x;
		};

		while (!edges.empty()) {
			bool found_best = false;
			size_t best_edge_idx = 0;
			double best_saved = -1e30;
			JoinPlanDecision best_decision;

			for (size_t e_idx = 0; e_idx < edges.size(); ++e_idx) {
				size_t u = find_rep(edges[e_idx].left_op);
				size_t v = find_rep(edges[e_idx].right_op);
				if (u == v || !alive[u] || !alive[v]) {
					continue;
				}
				JoinInput jl{operands[u].owner_node, operands[u].stats};
				JoinInput jr{operands[v].owner_node, operands[v].stats};
				JoinPlanDecision dec =
				    ChooseJoinStrategy(jl, jr, ctx.coordinator_id, *ctx.routes, ctx.join_config);
				if (!dec.ok) {
					plan.error = dec.error;
					return false;
				}

				const double input_bytes =
				    static_cast<double>(operands[u].stats.bytes + operands[v].stats.bytes);
				const double saved = input_bytes - static_cast<double>(dec.estimated_bytes_moved);
				if (!found_best || saved > best_saved ||
				    (saved == best_saved && dec.estimated_cost < best_decision.estimated_cost)) {
					found_best = true;
					best_edge_idx = e_idx;
					best_saved = saved;
					best_decision = std::move(dec);
				}
			}

			if (!found_best) {
				break;
			}

			const size_t u = find_rep(edges[best_edge_idx].left_op);
			const size_t v = find_rep(edges[best_edge_idx].right_op);
			edges.erase(edges.begin() + static_cast<std::ptrdiff_t>(best_edge_idx));

			const auto &op_l = operands[u];
			const auto &op_r = operands[v];
			const JoinOperandState &probe =
			    (best_decision.build_side == JoinSideRole::LEFT) ? op_r : op_l;

			const std::string exec_node =
			    (best_decision.strategy == JoinStrategy::SHIP_SMALL_TO_LARGE) ? probe.owner_node : ctx.coordinator_id;

			if (probe.has_fragment_idx && best_decision.strategy != JoinStrategy::PULL_BOTH) {
				plan.fragments[probe.fragment_idx].strategy = JoinToFragmentStrategy(best_decision.strategy);
			}

			PlannedJoinStep step;
			step.step_id = "J" + std::to_string(next_step_id++);
			step.left_ref = op_l.ref_id;
			step.right_ref = op_r.ref_id;
			step.strategy = best_decision.strategy;
			step.build_side = best_decision.build_side;
			step.execution_node = exec_node;
			step.estimated_cost = best_decision.estimated_cost;
			step.estimated_bytes_moved = best_decision.estimated_bytes_moved;
			step.stats_conservative_fallback = best_decision.stats_conservative_fallback;
			step.reason = best_decision.reason;
			plan.join_steps.push_back(step);

			JoinOperandState merged;
			merged.ref_id = step.step_id;
			merged.owner_node = exec_node;
			merged.has_fragment_idx = false;
			merged.stats.stats_known = op_l.stats.stats_known && op_r.stats.stats_known;
			if (merged.stats.stats_known) {
				merged.stats.bytes = std::max<uint64_t>(64, best_decision.estimated_bytes_moved);
				merged.stats.row_count = std::max<uint64_t>(
				    1, std::min(op_l.stats.row_count, op_r.stats.row_count));
				merged.stats.ndv = std::min(op_l.stats.ndv > 0 ? op_l.stats.ndv : op_l.stats.row_count,
				                            op_r.stats.ndv > 0 ? op_r.stats.ndv : op_r.stats.row_count);
			}

			const size_t merged_idx = operands.size();
			operands.push_back(std::move(merged));
			dsu.push_back(merged_idx);
			alive.push_back(true);
			alive[u] = false;
			alive[v] = false;
			dsu[u] = merged_idx;
			dsu[v] = merged_idx;
		}
		return true;
	}

	// 4. Multi-node or non-deparsable outer operator: keep outer operator local on coordinator,
	//    recursively collapsing child fragments.
	plan.has_coordinator_fallback = true;
	switch (node->kind) {
	case FragmentKind::FILTER:
	case FragmentKind::PROJECTION:
	case FragmentKind::AGGREGATE:
	case FragmentKind::ORDER_BY:
	case FragmentKind::LIMIT:
		return PlanSubtree(node->input, ctx, plan, next_frag_id, next_step_id);
	case FragmentKind::UNION_ALL:
		for (const auto &branch : node->branches) {
			if (!PlanSubtree(branch, ctx, plan, next_frag_id, next_step_id)) {
				return false;
			}
		}
		return !node->branches.empty();
	case FragmentKind::TABLE_SCAN:
	case FragmentKind::INLINE_VALUES:
	case FragmentKind::JOIN:
	case FragmentKind::UNSUPPORTED:
		if (node->input) {
			return PlanSubtree(node->input, ctx, plan, next_frag_id, next_step_id);
		}
		plan.error = node->unsupported_reason.empty() ? "unsupported leaf operator cannot be planned"
		                                              : node->unsupported_reason;
		return false;
	}
	return false;
}

std::string JoinRouteText(const std::vector<std::string> &route) {
	std::string out;
	for (size_t i = 0; i < route.size(); ++i) {
		if (i > 0) {
			out += " -> ";
		}
		out += route[i];
	}
	return out;
}

} // namespace

std::string FragmentExecStrategyToString(FragmentExecStrategy strategy) {
	switch (strategy) {
	case FragmentExecStrategy::LOCAL:
		return "LOCAL";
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

std::string MakeTableStatsKey(const std::string &node_id, const std::string &schema, const std::string &table) {
	return node_id + "." + schema + "." + table;
}

QueryPlan PlanQueryFragments(const FragmentNodePtr &root, const PlannerContext &ctx) {
	QueryPlan plan;
	plan.coordinator_id = ctx.coordinator_id;
	if (ctx.coordinator_id.empty()) {
		plan.error = "coordinator_id cannot be empty";
		return plan;
	}
	if (!root) {
		plan.error = "cannot plan null query tree";
		return plan;
	}

	size_t next_frag_id = 1;
	size_t next_step_id = 1;
	if (!PlanSubtree(root, ctx, plan, next_frag_id, next_step_id)) {
		plan.ok = false;
		return plan;
	}

	plan.ok = true;
	return plan;
}

std::string FormatExplainSummary(const QueryPlan &plan) {
	std::ostringstream oss;
	oss << "QuackMesh Plan (coordinator=" << plan.coordinator_id << ", fragments=" << plan.fragments.size()
	    << ", total_est_bytes=" << plan.total_est_bytes;
	if (plan.has_coordinator_fallback) {
		oss << ", coordinator_fallback=true";
	}
	oss << ")\n";

	for (const auto &frag : plan.fragments) {
		oss << "  Fragment " << frag.fragment_id << ": owner=" << frag.owner_node
		    << " strategy=" << FragmentExecStrategyToString(frag.strategy)
		    << " route=[" << JoinRouteText(frag.route) << "]";
		if (!frag.alt_route.empty()) {
			oss << " alt_route=[" << JoinRouteText(frag.alt_route) << "]";
		}
		oss << " est_rows=" << frag.est_rows << " est_bytes=" << frag.est_bytes
		    << " stats_known=" << (frag.stats_known ? "true" : "false") << "\n";
		oss << "    SQL: " << frag.sql << "\n";
	}

	if (!plan.join_steps.empty()) {
		oss << "  Join Steps:\n";
		for (const auto &step : plan.join_steps) {
			oss << "    " << step.step_id << ": " << step.left_ref << " JOIN " << step.right_ref
			    << " strategy=" << JoinStrategyToString(step.strategy)
			    << " build=" << (step.build_side == JoinSideRole::LEFT ? "LEFT" : "RIGHT")
			    << " exec_node=" << step.execution_node
			    << " est_bytes=" << step.estimated_bytes_moved
			    << " reason=\"" << step.reason << "\"\n";
		}
	}

	if (!plan.union_partial_mappings.empty()) {
		oss << "  Partial Aggregate Combiners:\n";
		for (const auto &m : plan.union_partial_mappings) {
			oss << "    " << m.output_alias << " <- " << m.coordinator_expr_sql << "\n";
		}
	}

	return oss.str();
}

} // namespace quack_mesh
