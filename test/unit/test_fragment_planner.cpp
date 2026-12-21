#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/fragment_planner.hpp"

#include <string>
#include <vector>

using namespace quack_mesh;

namespace {

RoutingTable BuildPlannerRoutes() {
	Lsdb lsdb;

	Lsa hub;
	hub.node_id = "hub";
	hub.epoch = 1;
	hub.seq = 1;
	hub.pubkey = "pk_hub";
	hub.links.push_back(LsaLink{"region_south", "quack:rs:9494", LinkState::UP, 10.0, 100.0});
	hub.links.push_back(LsaLink{"region_west", "quack:rw:9494", LinkState::UP, 80.0, 100.0});

	Lsa rs;
	rs.node_id = "region_south";
	rs.epoch = 1;
	rs.seq = 1;
	rs.pubkey = "pk_rs";
	rs.links.push_back(LsaLink{"plant_17", "quack:p17:9494", LinkState::UP, 10.0, 100.0});

	Lsa rw;
	rw.node_id = "region_west";
	rw.epoch = 1;
	rw.seq = 1;
	rw.pubkey = "pk_rw";
	rw.links.push_back(LsaLink{"plant_17", "quack:p17:9494", LinkState::UP, 15.0, 100.0});
	rw.links.push_back(LsaLink{"plant_03", "quack:p03:9494", LinkState::UP, 15.0, 100.0});

	Lsa p17{"plant_17", 1, 1, {}, {}, "", "", "pk_p17", "", 0, 0};
	Lsa p03{"plant_03", 1, 1, {}, {}, "", "", "pk_p03", "", 0, 0};
	Lsa p05{"plant_05", 1, 1, {}, {}, "", "", "pk_p05", "", 0, 0};
	Lsa pa{"plant_a", 1, 1, {}, {}, "", "", "pk_pa", "", 0, 0};
	Lsa pb{"plant_b", 1, 1, {}, {}, "", "", "pk_pb", "", 0, 0};

	hub.links.push_back(LsaLink{"plant_05", "quack:p05:9494", LinkState::UP, 20.0, 50.0});
	hub.links.push_back(LsaLink{"plant_a", "quack:pa:9494", LinkState::UP, 30.0, 40.0});
	hub.links.push_back(LsaLink{"plant_b", "quack:pb:9494", LinkState::UP, 35.0, 40.0});
	hub.seq = 2;

	lsdb.MergeLsa(hub, 1000);
	lsdb.MergeLsa(rs, 1000);
	lsdb.MergeLsa(rw, 1000);
	lsdb.MergeLsa(p17, 1000);
	lsdb.MergeLsa(p03, 1000);
	lsdb.MergeLsa(p05, 1000);
	lsdb.MergeLsa(pa, 1000);
	lsdb.MergeLsa(pb, 1000);

	return ComputeRoutes(lsdb, "hub", 8);
}

} // namespace

TEST_CASE("FragmentPlanner collapses maximal single-owner subtree into 1 fragment with route & alt_route",
          "[fragment_planner][collapse]") {
	auto rt = BuildPlannerRoutes();
	PlannerContext ctx;
	ctx.coordinator_id = "hub";
	ctx.routes = &rt;
	ctx.table_stats[MakeTableStatsKey("plant_17", "mes", "orders")] = TableStats{100000, 10000000, 50000, true, 16.0};
	ctx.table_stats[MakeTableStatsKey("plant_17", "mes", "order_lines")] =
	    TableStats{200000, 20000000, 100000, true, 16.0};

	// Co-located 2-table join + filter + aggregate on plant_17 -> collapses to 1 fragment
	auto orders = FragmentNode::Scan("plant_17", "mes", "orders", "o");
	auto lines = FragmentNode::Scan("plant_17", "mes", "order_lines", "l");
	auto filtered_orders = FragmentNode::Filter(
	    orders, SqlExpr::Binary(BinaryOp::GE, SqlExpr::Column("day", "o"), SqlExpr::Literal(SqlValue::Date("2026-12-01"))));
	auto joined = FragmentNode::Join(
	    JoinType::INNER, filtered_orders, lines,
	    SqlExpr::Binary(BinaryOp::EQ, SqlExpr::Column("id", "o"), SqlExpr::Column("order_id", "l")));
	auto agg = FragmentNode::Aggregate(
	    joined, {SqlExpr::Column("matnr", "o")},
	    {{SqlExpr::Aggregate(AggFunc::SUM, SqlExpr::Column("qty", "l")), "total_qty"}});

	auto plan = PlanQueryFragments(agg, ctx);
	REQUIRE(plan.ok);
	REQUIRE_FALSE(plan.has_coordinator_fallback);
	REQUIRE(plan.fragments.size() == 1);
	REQUIRE(plan.join_steps.empty());

	const auto &frag = plan.fragments[0];
	REQUIRE(frag.owner_node == "plant_17");
	REQUIRE(frag.route == std::vector<std::string>{"hub", "region_south", "plant_17"});
	REQUIRE(frag.alt_route == std::vector<std::string>{"hub", "region_west", "plant_17"});
	REQUIRE(frag.strategy == FragmentExecStrategy::REMOTE_PUSHDOWN);
	REQUIRE(frag.sql.find("GROUP BY") != std::string::npos);
	REQUIRE(frag.sql.find("INNER JOIN") != std::string::npos);
	REQUIRE(frag.sql.find("plant_17") == std::string::npos); // owner-local SQL

	const std::string explain = FormatExplainSummary(plan);
	REQUIRE(explain.find("plant_17") != std::string::npos);
	REQUIRE(explain.find("hub -> region_south -> plant_17") != std::string::npos);
	REQUIRE(explain.find("REMOTE_PUSHDOWN") != std::string::npos);
}

TEST_CASE("FragmentPlanner pushes partial aggregates below cross-node UNION ALL (UC3)", "[fragment_planner][uc3]") {
	auto rt = BuildPlannerRoutes();
	PlannerContext ctx;
	ctx.coordinator_id = "hub";
	ctx.routes = &rt;

	const std::vector<std::string> plants = {"plant_17", "plant_03", "plant_05"};
	std::vector<FragmentNodePtr> branches;
	for (const auto &p : plants) {
		ctx.table_stats[MakeTableStatsKey(p, "quality", "measurements")] = TableStats{100000, 8000000, 1000, true, 16.0};
		branches.push_back(FragmentNode::Scan(p, "quality", "measurements"));
	}

	auto u = FragmentNode::UnionAll(std::move(branches));
	auto agg = FragmentNode::Aggregate(
	    u, {SqlExpr::Column("line_id")},
	    {{SqlExpr::Aggregate(AggFunc::COUNT_STAR), "cnt"},
	     {SqlExpr::Aggregate(AggFunc::SUM, SqlExpr::Column("val")), "val_sum"},
	     {SqlExpr::Aggregate(AggFunc::MIN, SqlExpr::Column("val")), "val_min"},
	     {SqlExpr::Aggregate(AggFunc::MAX, SqlExpr::Column("val")), "val_max"},
	     {SqlExpr::Aggregate(AggFunc::AVG, SqlExpr::Column("val")), "val_avg"}});

	auto plan = PlanQueryFragments(agg, ctx);
	REQUIRE(plan.ok);
	REQUIRE(plan.fragments.size() == 3);
	for (size_t i = 0; i < plants.size(); ++i) {
		REQUIRE(plan.fragments[i].owner_node == plants[i]);
		REQUIRE(plan.fragments[i].strategy == FragmentExecStrategy::PARTIAL_AGG_PUSHDOWN);
		REQUIRE(plan.fragments[i].sql.find("GROUP BY") != std::string::npos);
		REQUIRE(plan.fragments[i].sql.find("__partial_avg_sum_") != std::string::npos);
		REQUIRE(plan.fragments[i].sql.find("__partial_avg_cnt_") != std::string::npos);
	}
	REQUIRE(plan.union_partial_mappings.size() == 5);
	REQUIRE(plan.union_partial_mappings[4].coordinator_expr_sql.find("NULLIF") != std::string::npos);
}

TEST_CASE("FragmentPlanner selects cross-node join strategies (UC2 c1/c2, b, UC4, unknown stats)",
          "[fragment_planner][joins]") {
	auto rt = BuildPlannerRoutes();

	SECTION("UC2: 200-key RUNTIME_IN_FILTER") {
		PlannerContext ctx;
		ctx.coordinator_id = "hub";
		ctx.routes = &rt;
		ctx.table_stats[MakeTableStatsKey("hub", "sap", "mara")] = TableStats{200, 20 * 1024, 200, true, 16.0};
		ctx.table_stats[MakeTableStatsKey("plant_17", "mes", "orders")] =
		    TableStats{1000000, 100ULL * 1024 * 1024, 50000, true, 16.0};

		auto mara = FragmentNode::Scan("hub", "sap", "mara", "m");
		auto orders = FragmentNode::Scan("plant_17", "mes", "orders", "o");
		auto j = FragmentNode::Join(
		    JoinType::INNER, mara, orders,
		    SqlExpr::Binary(BinaryOp::EQ, SqlExpr::Column("matnr", "m"), SqlExpr::Column("matnr", "o")));

		auto plan = PlanQueryFragments(j, ctx);
		REQUIRE(plan.ok);
		REQUIRE(plan.fragments.size() == 2);
		REQUIRE(plan.join_steps.size() == 1);
		REQUIRE(plan.join_steps[0].strategy == JoinStrategy::RUNTIME_IN_FILTER);
		REQUIRE(plan.join_steps[0].build_side == JoinSideRole::LEFT);
		REQUIRE(plan.fragments[1].strategy == FragmentExecStrategy::RUNTIME_IN_FILTER);
	}

	SECTION("80k selective build keys -> BLOOM_SEMI_JOIN") {
		PlannerContext ctx;
		ctx.coordinator_id = "hub";
		ctx.routes = &rt;
		ctx.table_stats[MakeTableStatsKey("hub", "sap", "mara")] =
		    TableStats{80000, 6ULL * 1024 * 1024, 80000, true, 16.0};
		ctx.table_stats[MakeTableStatsKey("plant_17", "mes", "orders")] =
		    TableStats{10000000, 1024ULL * 1024 * 1024, 10000000, true, 16.0};

		auto mara = FragmentNode::Scan("hub", "sap", "mara", "m");
		auto orders = FragmentNode::Scan("plant_17", "mes", "orders", "o");
		auto j = FragmentNode::Join(
		    JoinType::INNER, mara, orders,
		    SqlExpr::Binary(BinaryOp::EQ, SqlExpr::Column("matnr", "m"), SqlExpr::Column("matnr", "o")));

		auto plan = PlanQueryFragments(j, ctx);
		REQUIRE(plan.ok);
		REQUIRE(plan.join_steps.size() == 1);
		REQUIRE(plan.join_steps[0].strategy == JoinStrategy::BLOOM_SEMI_JOIN);
		REQUIRE(plan.fragments[1].strategy == FragmentExecStrategy::BLOOM_SEMI_JOIN);
	}

	SECTION("Tiny left + strong reduction -> SHIP_SMALL_TO_LARGE respecting 4 MiB limit") {
		PlannerContext ctx;
		ctx.coordinator_id = "hub";
		ctx.routes = &rt;
		ctx.join_config.post_join_reduction_factor = 0.001;
		ctx.table_stats[MakeTableStatsKey("hub", "sap", "mara")] = TableStats{500, 8192, 500, true, 16.0};
		ctx.table_stats[MakeTableStatsKey("plant_17", "mes", "orders")] =
		    TableStats{5000000, 500ULL * 1024 * 1024, 500000, true, 16.0};

		auto mara = FragmentNode::Scan("hub", "sap", "mara", "m");
		auto orders = FragmentNode::Scan("plant_17", "mes", "orders", "o");
		auto j = FragmentNode::Join(
		    JoinType::INNER, mara, orders,
		    SqlExpr::Binary(BinaryOp::EQ, SqlExpr::Column("matnr", "m"), SqlExpr::Column("matnr", "o")));

		auto plan = PlanQueryFragments(j, ctx);
		REQUIRE(plan.ok);
		REQUIRE(plan.join_steps[0].strategy == JoinStrategy::SHIP_SMALL_TO_LARGE);
		REQUIRE(plan.join_steps[0].execution_node == "plant_17");
		REQUIRE(plan.fragments[1].strategy == FragmentExecStrategy::SHIP_SMALL_TO_LARGE);
	}

	SECTION("UC4: edge-to-edge join (plant_a JOIN plant_b) executes at coordinator hub") {
		PlannerContext ctx;
		ctx.coordinator_id = "hub";
		ctx.routes = &rt;
		ctx.table_stats[MakeTableStatsKey("plant_a", "mes", "batches")] = TableStats{1000, 50000, 1000, true, 16.0};
		ctx.table_stats[MakeTableStatsKey("plant_b", "lims", "results")] = TableStats{100000, 20000000, 100000, true, 16.0};

		auto batches = FragmentNode::Scan("plant_a", "mes", "batches", "b");
		auto results = FragmentNode::Scan("plant_b", "lims", "results", "r");
		auto j = FragmentNode::Join(
		    JoinType::INNER, batches, results,
		    SqlExpr::Binary(BinaryOp::EQ, SqlExpr::Column("batch_id", "b"), SqlExpr::Column("batch_id", "r")));

		auto plan = PlanQueryFragments(j, ctx);
		REQUIRE(plan.ok);
		REQUIRE(plan.fragments.size() == 2);
		REQUIRE(plan.fragments[0].owner_node == "plant_a");
		REQUIRE(plan.fragments[1].owner_node == "plant_b");
		REQUIRE(plan.join_steps.size() == 1);
		REQUIRE(plan.join_steps[0].execution_node == "hub");
		REQUIRE(plan.join_steps[0].strategy == JoinStrategy::RUNTIME_IN_FILTER);
	}

	SECTION("Unknown stats -> conservative semi-join fallback (BRD R4)") {
		PlannerContext ctx;
		ctx.coordinator_id = "hub";
		ctx.routes = &rt;
		// No stats registered -> stats_known == false
		auto mara = FragmentNode::Scan("hub", "sap", "mara", "m");
		auto orders = FragmentNode::Scan("plant_17", "mes", "orders", "o");
		auto j = FragmentNode::Join(
		    JoinType::INNER, mara, orders,
		    SqlExpr::Binary(BinaryOp::EQ, SqlExpr::Column("matnr", "m"), SqlExpr::Column("matnr", "o")));

		auto plan = PlanQueryFragments(j, ctx);
		REQUIRE(plan.ok);
		REQUIRE(plan.join_steps.size() == 1);
		REQUIRE(plan.join_steps[0].stats_conservative_fallback);
		REQUIRE((plan.join_steps[0].strategy == JoinStrategy::RUNTIME_IN_FILTER ||
		         plan.join_steps[0].strategy == JoinStrategy::BLOOM_SEMI_JOIN));
	}
}

TEST_CASE("FragmentPlanner greedy multi-way join reduction and safe fallback on unsupported operators",
          "[fragment_planner][multiway]") {
	auto rt = BuildPlannerRoutes();
	PlannerContext ctx;
	ctx.coordinator_id = "hub";
	ctx.routes = &rt;

	ctx.table_stats[MakeTableStatsKey("hub", "sap", "mara")] = TableStats{100, 10000, 100, true, 16.0};
	ctx.table_stats[MakeTableStatsKey("plant_a", "mes", "batches")] = TableStats{50000, 5000000, 50000, true, 16.0};
	ctx.table_stats[MakeTableStatsKey("plant_b", "lims", "results")] =
	    TableStats{1000000, 100000000, 1000000, true, 16.0};

	auto mara = FragmentNode::Scan("hub", "sap", "mara", "m");
	auto batches = FragmentNode::Scan("plant_a", "mes", "batches", "b");
	auto results = FragmentNode::Scan("plant_b", "lims", "results", "r");

	// Naive tree: (plant_a JOIN plant_b) JOIN hub.mara -> greedy picks highest-bytes-saved reduction first!
	auto j1 = FragmentNode::Join(
	    JoinType::INNER, batches, results,
	    SqlExpr::Binary(BinaryOp::EQ, SqlExpr::Column("batch_id", "b"), SqlExpr::Column("batch_id", "r")));
	auto j2 = FragmentNode::Join(
	    JoinType::INNER, j1, mara,
	    SqlExpr::Binary(BinaryOp::EQ, SqlExpr::Column("matnr", "b"), SqlExpr::Column("matnr", "m")));

	auto plan = PlanQueryFragments(j2, ctx);
	REQUIRE(plan.ok);
	REQUIRE(plan.fragments.size() == 3);
	REQUIRE(plan.join_steps.size() == 2);

	const std::string explain = FormatExplainSummary(plan);
	REQUIRE(explain.find("Join Steps") != std::string::npos);

	// Unsupported outer operator stays local while remote leaf scan still collapses cleanly
	auto unsupported = FragmentNode::Filter(FragmentNode::Scan("plant_17", "mes", "orders"),
	                                        SqlExpr::Unsupported("LAMBDA"));
	auto fallback_plan = PlanQueryFragments(unsupported, ctx);
	REQUIRE(fallback_plan.ok);
	REQUIRE(fallback_plan.has_coordinator_fallback);
	REQUIRE(fallback_plan.fragments.size() == 1);
	REQUIRE(fallback_plan.fragments[0].owner_node == "plant_17");
}

TEST_CASE("FragmentPlanner collapses single-owner Top-N with updated row estimate", "[fragment_planner][topn]") {
	auto rt = BuildPlannerRoutes();
	PlannerContext ctx;
	ctx.coordinator_id = "hub";
	ctx.routes = &rt;
	ctx.table_stats[MakeTableStatsKey("plant_17", "mes", "orders")] = TableStats{1000000, 100000000, 500000, true, 16.0};

	auto scan = FragmentNode::Scan("plant_17", "mes", "orders");
	auto ordered = FragmentNode::OrderBy(scan, {{SqlExpr::Column("qty"), false, NullsOrder::NULLS_LAST}});
	auto topn = FragmentNode::Limit(ordered, 20, 10);

	auto plan = PlanQueryFragments(topn, ctx);
	REQUIRE(plan.ok);
	REQUIRE_FALSE(plan.has_coordinator_fallback);
	REQUIRE(plan.fragments.size() == 1);
	REQUIRE(plan.fragments[0].est_rows == 20);
	REQUIRE(plan.fragments[0].sql.find("ORDER BY \"qty\" DESC NULLS LAST LIMIT 20 OFFSET 10") != std::string::npos);
}
