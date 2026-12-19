#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/cost_model.hpp"

#include <string>

using namespace quack_mesh;

namespace {

RoutingTable BuildStarRoutes() {
	Lsdb lsdb;
	Lsa hub;
	hub.node_id = "hub";
	hub.epoch = 1;
	hub.seq = 1;
	hub.pubkey = "pk_hub";
	hub.links.push_back(LsaLink{"plant_17", "quack:p17:9494", LinkState::UP, 40.0, 20.0});
	hub.links.push_back(LsaLink{"plant_03", "quack:p03:9494", LinkState::UP, 45.0, 20.0});

	Lsa p17;
	p17.node_id = "plant_17";
	p17.epoch = 1;
	p17.seq = 1;
	p17.pubkey = "pk_p17";

	Lsa p03;
	p03.node_id = "plant_03";
	p03.epoch = 1;
	p03.seq = 1;
	p03.pubkey = "pk_p03";

	lsdb.MergeLsa(hub, 1000);
	lsdb.MergeLsa(p17, 1000);
	lsdb.MergeLsa(p03, 1000);
	return ComputeRoutes(lsdb, "hub", 8);
}

} // namespace

TEST_CASE("JoinCostModel chooses PULL_BOTH when both sides are small", "[cost_model][pull]") {
	auto rt = BuildStarRoutes();

	JoinInput left{"plant_03", TableStats{100, 4096, 100, true, 16.0}};
	JoinInput right{"plant_17", TableStats{150, 6144, 150, true, 16.0}};

	auto plan = ChooseJoinStrategy(left, right, "hub", rt);
	REQUIRE(plan.ok);
	REQUIRE_FALSE(plan.stats_conservative_fallback);
	REQUIRE(plan.strategy == JoinStrategy::PULL_BOTH);
	REQUIRE(plan.estimated_bytes_moved == 4096 + 6144);
}

TEST_CASE("JoinCostModel chooses RUNTIME_IN_FILTER (c1) for selective join within mesh_in_list_max",
          "[cost_model][c1]") {
	auto rt = BuildStarRoutes();

	// UC2: hub.sap.mara (200 rows) JOIN plant_17.mes.orders (1M rows, 100 MB, 50k NDV)
	JoinInput left{"hub", TableStats{200, 20 * 1024, 200, true, 16.0}};
	JoinInput right{"plant_17", TableStats{1000000, 100ULL * 1024 * 1024, 50000, true, 16.0}};

	auto plan = ChooseJoinStrategy(left, right, "hub", rt);
	REQUIRE(plan.ok);
	REQUIRE_FALSE(plan.stats_conservative_fallback);
	REQUIRE(plan.strategy == JoinStrategy::RUNTIME_IN_FILTER);
	REQUIRE(plan.build_side == JoinSideRole::LEFT);
	// Reduced bytes ~ 200/50000 * 100MB = 400 KB << 100 MB
	REQUIRE(plan.estimated_bytes_moved < 1024 * 1024);
}

TEST_CASE("JoinCostModel chooses BLOOM_SEMI_JOIN (c2) when selective build keys exceed mesh_in_list_max",
          "[cost_model][c2]") {
	auto rt = BuildStarRoutes();

	// 80k distinct keys > mesh_in_list_max (50k), and 6 MB > mesh_inline_limit (4 MB)
	JoinInput left{"hub", TableStats{80000, 6ULL * 1024 * 1024, 80000, true, 16.0}};
	JoinInput right{"plant_17", TableStats{10000000, 1024ULL * 1024 * 1024, 10000000, true, 16.0}};

	auto plan = ChooseJoinStrategy(left, right, "hub", rt);
	REQUIRE(plan.ok);
	REQUIRE_FALSE(plan.stats_conservative_fallback);
	REQUIRE(plan.strategy == JoinStrategy::BLOOM_SEMI_JOIN);
	REQUIRE(plan.build_side == JoinSideRole::LEFT);
}

TEST_CASE("JoinCostModel chooses SHIP_SMALL_TO_LARGE (b) when tiny side fits inline limit and aggregate shrinks output",
          "[cost_model][b]") {
	auto rt = BuildStarRoutes();

	JoinInput left{"hub", TableStats{500, 8192, 500, true, 16.0}};
	JoinInput right{"plant_17", TableStats{5000000, 500ULL * 1024 * 1024, 500000, true, 16.0}};

	JoinCostConfig cfg;
	cfg.post_join_reduction_factor = 0.001; // aggregate pushed down at plant_17 reduces output dramatically

	auto plan = ChooseJoinStrategy(left, right, "hub", rt, cfg);
	REQUIRE(plan.ok);
	REQUIRE(plan.strategy == JoinStrategy::SHIP_SMALL_TO_LARGE);
	REQUIRE(plan.build_side == JoinSideRole::LEFT);

	// Respects M0b R7 mesh_inline_limit (4 MB): if small side exceeds 4 MB, (b) is rejected and falls back to (c2)/(c1)
	JoinInput oversized_left{"hub", TableStats{60000, 5ULL * 1024 * 1024, 60000, true, 16.0}};
	auto fallback_plan = ChooseJoinStrategy(oversized_left, right, "hub", rt, cfg);
	REQUIRE(fallback_plan.ok);
	REQUIRE(fallback_plan.strategy != JoinStrategy::SHIP_SMALL_TO_LARGE);
	REQUIRE(fallback_plan.strategy == JoinStrategy::BLOOM_SEMI_JOIN);
}

TEST_CASE("JoinCostModel enforces BRD R4 conservative semi-join fallback when stats are unknown",
          "[cost_model][brd-r4]") {
	auto rt = BuildStarRoutes();

	SECTION("both sides unknown -> conservative semi-join (c1 or c2)") {
		JoinInput left{"hub", TableStats{0, 0, 0, false, 16.0}};
		JoinInput right{"plant_17", TableStats{0, 0, 0, false, 16.0}};

		auto plan = ChooseJoinStrategy(left, right, "hub", rt);
		REQUIRE(plan.ok);
		REQUIRE(plan.stats_conservative_fallback);
		REQUIRE((plan.strategy == JoinStrategy::RUNTIME_IN_FILTER || plan.strategy == JoinStrategy::BLOOM_SEMI_JOIN));
		REQUIRE(plan.build_side == JoinSideRole::LEFT);
	}

	SECTION("one side known (small NDV) and other unknown -> c1 with known side as build") {
		JoinInput left{"plant_03", TableStats{0, 0, 0, false, 16.0}};
		JoinInput right{"hub", TableStats{500, 32768, 500, true, 16.0}};

		auto plan = ChooseJoinStrategy(left, right, "hub", rt);
		REQUIRE(plan.ok);
		REQUIRE(plan.stats_conservative_fallback);
		REQUIRE(plan.strategy == JoinStrategy::RUNTIME_IN_FILTER);
		REQUIRE(plan.build_side == JoinSideRole::RIGHT);
	}

	SECTION("one side known (large NDV > 50k) and other unknown -> c2 Bloom semi-join") {
		JoinInput left{"hub", TableStats{100000, 8ULL * 1024 * 1024, 100000, true, 16.0}};
		JoinInput right{"plant_17", TableStats{0, 0, 0, false, 16.0}};

		auto plan = ChooseJoinStrategy(left, right, "hub", rt);
		REQUIRE(plan.ok);
		REQUIRE(plan.stats_conservative_fallback);
		REQUIRE(plan.strategy == JoinStrategy::BLOOM_SEMI_JOIN);
		REQUIRE(plan.build_side == JoinSideRole::LEFT);
	}
}

TEST_CASE("JoinCostModel reports unreachable nodes and incorporates route cost c(x->y)", "[cost_model][routes]") {
	auto rt = BuildStarRoutes();

	JoinInput local{"hub", TableStats{100, 1000, 100, true, 16.0}};
	JoinInput unreachable{"missing_node", TableStats{100, 1000, 100, true, 16.0}};

	auto fail_plan = ChooseJoinStrategy(local, unreachable, "hub", rt);
	REQUIRE_FALSE(fail_plan.ok);
	REQUIRE_FALSE(fail_plan.error.empty());

	// Asymmetric link costs: same 1 MB table size, slow WAN node should be probe side while fast/local node is build side
	JoinInput fast_node{"hub", TableStats{10000, 1000000, 1000, true, 16.0}};
	JoinInput slow_node{"plant_17", TableStats{100000, 1000000, 100000, true, 16.0}};
	auto asym_plan = ChooseJoinStrategyWithCosts(fast_node, slow_node, 0.0, 0.0, 50.0, 50.0);
	REQUIRE(asym_plan.ok);
	REQUIRE(asym_plan.build_side == JoinSideRole::LEFT);
	REQUIRE(asym_plan.strategy == JoinStrategy::RUNTIME_IN_FILTER);

	// Flip sides & costs: slow WAN node on left, fast/local node on right -> build side flips to RIGHT
	auto flipped_plan = ChooseJoinStrategyWithCosts(slow_node, fast_node, 50.0, 50.0, 0.0, 0.0);
	REQUIRE(flipped_plan.ok);
	REQUIRE(flipped_plan.build_side == JoinSideRole::RIGHT);
	REQUIRE(flipped_plan.strategy == JoinStrategy::RUNTIME_IN_FILTER);
}
