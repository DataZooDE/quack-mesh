#include <catch2/catch_approx.hpp>
#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/router.hpp"

#include <string>
#include <vector>

using namespace quack_mesh;

namespace {

Lsa MakeRouterLsa(const std::string &node_id, std::vector<LsaLink> links) {
	Lsa lsa;
	lsa.node_id = node_id;
	lsa.epoch = 1;
	lsa.seq = 1;
	lsa.pubkey = "pk_" + node_id;
	lsa.links = std::move(links);
	return lsa;
}

} // namespace

TEST_CASE("EWMA link metrics smoothing and link cost calculation", "[router][ewma]") {
	LinkMetrics m;
	REQUIRE_FALSE(m.initialized);

	// First sample seeds directly
	UpdateLinkMetricsEwma(m, 20.0, 100.0, 0.3);
	REQUIRE(m.initialized);
	REQUIRE(m.rtt_ms == Catch::Approx(20.0));
	REQUIRE(m.mbps == Catch::Approx(100.0));

	// Second sample applies alpha = 0.3
	UpdateLinkMetricsEwma(m, 40.0, 50.0, 0.3);
	REQUIRE(m.rtt_ms == Catch::Approx(0.3 * 40.0 + 0.7 * 20.0));
	REQUIRE(m.mbps == Catch::Approx(0.3 * 50.0 + 0.7 * 100.0));

	// Lower RTT and higher Mbps produce strictly lower link cost
	LsaLink fast{"p1", "", LinkState::UP, 10.0, 1000.0};
	LsaLink slow_rtt{"p1", "", LinkState::UP, 80.0, 1000.0};
	LsaLink slow_bw{"p1", "", LinkState::UP, 10.0, 10.0};
	REQUIRE(ComputeLinkCost(fast) < ComputeLinkCost(slow_rtt));
	REQUIRE(ComputeLinkCost(fast) < ComputeLinkCost(slow_bw));
}

TEST_CASE("Router computes shortest directed path and precomputed backup paths on diamond topology",
          "[router][dijkstra]") {
	// Diamond topology (HLD §6.2):
	// hub -> region_south (10ms, 100mbps) -> plant_17 (10ms, 100mbps)
	// hub -> region_west  (80ms, 100mbps) -> plant_17 (15ms, 100mbps)
	Lsdb lsdb;
	lsdb.MergeLsa(MakeRouterLsa("hub",
	                            {{"region_south", "", LinkState::UP, 10.0, 100.0},
	                             {"region_west", "", LinkState::UP, 80.0, 100.0}}),
	              1000);
	lsdb.MergeLsa(MakeRouterLsa("region_south", {{"plant_17", "", LinkState::UP, 10.0, 100.0}}), 1000);
	lsdb.MergeLsa(MakeRouterLsa("region_west", {{"plant_17", "", LinkState::UP, 15.0, 100.0}}), 1000);
	lsdb.MergeLsa(MakeRouterLsa("plant_17", {}), 1000);

	auto rt = ComputeRoutes(lsdb, "hub", 8);

	// Self route
	auto self_route = rt.GetRoute("hub");
	REQUIRE(self_route.has_value());
	REQUIRE(self_route->reachable);
	REQUIRE(self_route->path == std::vector<std::string>{"hub"});
	REQUIRE(self_route->cost == Catch::Approx(0.0));

	// Primary path to plant_17 goes via region_south
	auto p17 = rt.GetRoute("plant_17");
	REQUIRE(p17.has_value());
	REQUIRE(p17->reachable);
	REQUIRE(p17->path == std::vector<std::string>{"hub", "region_south", "plant_17"});
	REQUIRE(p17->total_rtt_ms == Catch::Approx(20.0));
	REQUIRE(p17->bottleneck_mbps == Catch::Approx(100.0));
	REQUIRE(p17->alt_path == std::vector<std::string>{"hub", "region_west", "plant_17"});

	// Backup avoiding region_south -> plant_17
	auto alt1 = rt.ComputeAlternativePath("plant_17", "region_south", "plant_17");
	REQUIRE(alt1.has_value());
	REQUIRE(alt1->reachable);
	REQUIRE(alt1->path == std::vector<std::string>{"hub", "region_west", "plant_17"});

	// Backup avoiding hub -> region_south
	auto alt2 = rt.ComputeAlternativePath("plant_17", "hub", "region_south");
	REQUIRE(alt2.has_value());
	REQUIRE(alt2->reachable);
	REQUIRE(alt2->path == std::vector<std::string>{"hub", "region_west", "plant_17"});

	// Backup avoiding relay node region_south
	auto alt3 = rt.ComputeAlternativePathAvoidingNode("plant_17", "region_south");
	REQUIRE(alt3.has_value());
	REQUIRE(alt3->path == std::vector<std::string>{"hub", "region_west", "plant_17"});

	// Excluding both primary and backup fails cleanly
	auto none = rt.ComputeAlternativePathExcluding("plant_17",
	                                               {{"region_south", "plant_17"}, {"region_west", "plant_17"}}, {});
	REQUIRE_FALSE(none.has_value());
}

TEST_CASE("Router handles directed asymmetry, DEAD links, unreachable nodes, and max_hops", "[router][constraints]") {
	// Directed links only: a -> b exists, b -> a does NOT exist.
	// Also a -> dead_peer is DEAD.
	// Chain: hub -> r1 -> r2 -> r3 -> target (4 hops), plus isolated node.
	Lsdb lsdb;
	lsdb.MergeLsa(MakeRouterLsa("hub",
	                            {{"r1", "", LinkState::UP, 5.0, 100.0},
	                             {"dead_peer", "", LinkState::DEAD, 1.0, 1000.0}}),
	              1000);
	lsdb.MergeLsa(MakeRouterLsa("r1", {{"r2", "", LinkState::UP, 5.0, 100.0}}), 1000);
	lsdb.MergeLsa(MakeRouterLsa("r2", {{"r3", "", LinkState::UP, 5.0, 100.0}}), 1000);
	lsdb.MergeLsa(MakeRouterLsa("r3", {{"target", "", LinkState::UP, 5.0, 100.0}}), 1000);
	lsdb.MergeLsa(MakeRouterLsa("target", {}), 1000);
	lsdb.MergeLsa(MakeRouterLsa("dead_peer", {}), 1000);
	lsdb.MergeLsa(MakeRouterLsa("isolated", {{"hub", "", LinkState::UP, 1.0, 1000.0}}), 1000);

	// max_hops = 3 -> target (4 hops) is unreachable, r3 (3 hops) is reachable
	auto rt3 = ComputeRoutes(lsdb, "hub", 3);
	REQUIRE(rt3.GetRoute("r3")->reachable);
	REQUIRE_FALSE(rt3.GetRoute("target")->reachable);
	REQUIRE_FALSE(rt3.GetRoute("dead_peer")->reachable);
	// isolated has inbound link to hub, NOT outbound from hub -> unreachable from hub
	REQUIRE_FALSE(rt3.GetRoute("isolated")->reachable);
	REQUIRE_FALSE(rt3.GetRoute("unknown_node").has_value());

	// max_hops = 4 -> target is reachable
	auto rt4 = ComputeRoutes(lsdb, "hub", 4);
	REQUIRE(rt4.GetRoute("target")->reachable);
	REQUIRE(rt4.GetRoute("target")->path == std::vector<std::string>{"hub", "r1", "r2", "r3", "target"});

	// Single path -> no alternative path when any link on chain fails
	REQUIRE_FALSE(rt4.ComputeAlternativePath("target", "r1", "r2").has_value());
}

TEST_CASE("Router guarantees loop freedom on cycles and deterministic lexicographical tie-breaking",
          "[router][determinism]") {
	// Cycle + symmetric equal-cost paths:
	// hub -> relay_b -> dest (10ms, 100mbps each)
	// hub -> relay_a -> dest (10ms, 100mbps each)
	// Plus cycles: relay_a -> hub, relay_b -> relay_a, dest -> hub
	Lsdb lsdb;
	lsdb.MergeLsa(MakeRouterLsa("hub",
	                            {{"relay_b", "", LinkState::UP, 10.0, 100.0},
	                             {"relay_a", "", LinkState::UP, 10.0, 100.0}}),
	              1000);
	lsdb.MergeLsa(MakeRouterLsa("relay_b",
	                            {{"dest", "", LinkState::UP, 10.0, 100.0},
	                             {"relay_a", "", LinkState::UP, 0.0, 1000.0}}),
	              1000);
	lsdb.MergeLsa(MakeRouterLsa("relay_a",
	                            {{"dest", "", LinkState::UP, 10.0, 100.0},
	                             {"hub", "", LinkState::UP, 1.0, 1000.0}}),
	              1000);
	lsdb.MergeLsa(MakeRouterLsa("dest", {{"hub", "", LinkState::UP, 1.0, 1000.0}}), 1000);

	auto rt = ComputeRoutes(lsdb, "hub", 8);
	auto dest_route = rt.GetRoute("dest");
	REQUIRE(dest_route.has_value());
	REQUIRE(dest_route->reachable);
	// Lexicographical tie-breaker picks relay_a over relay_b
	REQUIRE(dest_route->path == std::vector<std::string>{"hub", "relay_a", "dest"});
	REQUIRE(dest_route->alt_path == std::vector<std::string>{"hub", "relay_b", "dest"});

	// Verify hop-constrained shortest path when cheap long path exceeds max_hops:
	// hub -> x1 -> x2 -> x3 -> z (total cost ~4 * 2 = 8, 4 hops)
	// hub -> y1 -> z (total cost ~2 * 10 = 20, 2 hops)
	// And x3 -> w (1 hop from x3, 5 hops total) vs y1 -> z -> w (3 hops total)
	Lsdb lsdb_hop;
	lsdb_hop.MergeLsa(MakeRouterLsa("hub",
	                                {{"x1", "", LinkState::UP, 1.0, 1000.0},
	                                 {"y1", "", LinkState::UP, 10.0, 1000.0}}),
	                  1000);
	lsdb_hop.MergeLsa(MakeRouterLsa("x1", {{"x2", "", LinkState::UP, 1.0, 1000.0}}), 1000);
	lsdb_hop.MergeLsa(MakeRouterLsa("x2", {{"x3", "", LinkState::UP, 1.0, 1000.0}}), 1000);
	lsdb_hop.MergeLsa(MakeRouterLsa("x3", {{"w", "", LinkState::UP, 1.0, 1000.0}}), 1000);
	lsdb_hop.MergeLsa(MakeRouterLsa("y1", {{"w", "", LinkState::UP, 10.0, 1000.0}}), 1000);
	lsdb_hop.MergeLsa(MakeRouterLsa("w", {}), 1000);

	auto rt_hop2 = ComputeRoutes(lsdb_hop, "hub", 2);
	auto w_route = rt_hop2.GetRoute("w");
	REQUIRE(w_route.has_value());
	REQUIRE(w_route->reachable);
	REQUIRE(w_route->path == std::vector<std::string>{"hub", "y1", "w"});
}
