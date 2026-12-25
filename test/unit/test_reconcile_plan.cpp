#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/reconcile_plan.hpp"

#include <algorithm>
#include <string>
#include <vector>

using namespace quack_mesh;

namespace {

ReconcileStateSnapshot ApplyNonConflictActions(ReconcileStateSnapshot snap,
                                               const std::vector<ReconcileAction> &plan) {
	for (const auto &act : plan) {
		switch (act.op) {
		case ReconcileOp::REVOKE:
			snap.revoked_nodes.insert(act.target);
			snap.links.erase(std::remove_if(snap.links.begin(), snap.links.end(),
			                                [&](const CurrentPeerLink &l) { return l.peer_id == act.target; }),
			                 snap.links.end());
			snap.pending.erase(std::remove_if(snap.pending.begin(), snap.pending.end(),
			                                  [&](const CurrentPendingPeer &p) { return p.node_id == act.target; }),
			                   snap.pending.end());
			break;
		case ReconcileOp::REJECT:
			snap.pending.erase(std::remove_if(snap.pending.begin(), snap.pending.end(),
			                                  [&](const CurrentPendingPeer &p) { return p.node_id == act.target; }),
			                   snap.pending.end());
			break;
		case ReconcileOp::APPROVE: {
			snap.pending.erase(std::remove_if(snap.pending.begin(), snap.pending.end(),
			                                  [&](const CurrentPendingPeer &p) { return p.node_id == act.target; }),
			                   snap.pending.end());
			auto it = std::find_if(snap.links.begin(), snap.links.end(),
			                       [&](const CurrentPeerLink &l) { return l.peer_id == act.target; });
			if (it == snap.links.end()) {
				snap.links.push_back(
				    CurrentPeerLink{act.target, act.uri, act.pubkey, act.via_tunnel, "paired", "UP"});
			} else {
				it->state = "UP";
			}
			break;
		}
		case ReconcileOp::LINK_DROP:
			snap.links.erase(std::remove_if(snap.links.begin(), snap.links.end(),
			                                [&](const CurrentPeerLink &l) { return l.peer_id == act.target; }),
			                 snap.links.end());
			break;
		case ReconcileOp::LINK_ADD: {
			auto it = std::find_if(snap.links.begin(), snap.links.end(),
			                       [&](const CurrentPeerLink &l) { return l.peer_id == act.target; });
			if (it == snap.links.end()) {
				snap.links.push_back(
				    CurrentPeerLink{act.target, act.uri, act.pubkey, act.via_tunnel, "paired", "UP"});
			} else {
				it->uri = act.uri;
				if (!act.pubkey.empty()) {
					it->pubkey = act.pubkey;
				}
				it->via_tunnel = act.via_tunnel;
				it->state = "UP";
			}
			break;
		}
		case ReconcileOp::NOOP:
		case ReconcileOp::CONFLICT:
			break;
		}
	}
	return snap;
}

} // namespace

TEST_CASE("ReconcileOpToString maps all enum values deterministically", "[reconcile]") {
	REQUIRE(ReconcileOpToString(ReconcileOp::APPROVE) == "APPROVE");
	REQUIRE(ReconcileOpToString(ReconcileOp::REJECT) == "REJECT");
	REQUIRE(ReconcileOpToString(ReconcileOp::REVOKE) == "REVOKE");
	REQUIRE(ReconcileOpToString(ReconcileOp::LINK_ADD) == "LINK_ADD");
	REQUIRE(ReconcileOpToString(ReconcileOp::LINK_DROP) == "LINK_DROP");
	REQUIRE(ReconcileOpToString(ReconcileOp::NOOP) == "NOOP");
	REQUIRE(ReconcileOpToString(ReconcileOp::CONFLICT) == "CONFLICT");
}

TEST_CASE("ComputeReconcilePlan orders actions deterministically and is idempotent on re-run", "[reconcile]") {
	ReconcileStateSnapshot snap;
	snap.self_node_id = "hub";
	snap.links = {
	    {"old-plant", "quack:10.0.0.99:9494", "pk-old", "", "paired", "UP"},
	    {"plant-03", "quack:10.0.0.3:9494", "pk-03", "", "paired", "UP"},
	    {"plant-active", "quack:10.0.0.10:9494", "pk-act", "", "paired", "UP"},
	    {"rogue-node", "quack:10.0.0.66:9494", "pk-rogue", "", "paired", "UP"},
	};
	snap.pending = {
	    {"plant-17", "pk-17", "quack:10.0.0.17:9494"},
	    {"plant-05", "pk-05", "quack:10.0.0.5:9494"},
	    {"spam-node", "pk-spam", "quack:10.0.0.90:9494"},
	};
	snap.revoked_nodes = {"already-revoked"};

	std::vector<DesiredDecision> decisions = {
	    {"  plant-17 ", " APPROVE ", "onboarded", "alice"},
	    {"plant-05", "approve", "onboarded", "alice"},
	    {"spam-node", "Reject", "unknown origin", "bob"},
	    {"rogue-node", "REVOKE", "key leaked", "secops"},
	    {"already-revoked", "revoke", "duplicate", "secops"},
	    {"plant-active", "approve", "already active", "alice"},
	    {"ghost-pending", "reject", "gone", "bob"},
	};

	std::vector<DesiredLinkSpec> links = {
	    {"old-plant", "", "", "", true},
	    {"missing-plant", "", "", "", true},
	    {"plant-03", "quack:10.0.0.3:9494", "pk-03", "", false}, // identical -> NOOP
	    {"plant-20", "quack:10.0.0.20:9501", "pk-20", "bastion", false},
	    {"plant-19", "quack:[::1]:9494", "pk-19", "", false},
	};

	auto plan = ComputeReconcilePlan(snap, links, decisions);
	REQUIRE(plan.size() == 12);

	// Exact order: REVOKE -> REJECT -> APPROVE -> LINK_DROP -> LINK_ADD -> NOOP -> CONFLICT
	REQUIRE(plan[0].op == ReconcileOp::REVOKE);
	REQUIRE(plan[0].target == "rogue-node");
	REQUIRE(plan[0].stamped_by == "secops");

	REQUIRE(plan[1].op == ReconcileOp::REJECT);
	REQUIRE(plan[1].target == "spam-node");

	REQUIRE(plan[2].op == ReconcileOp::APPROVE);
	REQUIRE(plan[2].target == "plant-05");
	REQUIRE(plan[3].op == ReconcileOp::APPROVE);
	REQUIRE(plan[3].target == "plant-17");

	REQUIRE(plan[4].op == ReconcileOp::LINK_DROP);
	REQUIRE(plan[4].target == "old-plant");

	REQUIRE(plan[5].op == ReconcileOp::LINK_ADD);
	REQUIRE(plan[5].target == "plant-19");
	REQUIRE(plan[6].op == ReconcileOp::LINK_ADD);
	REQUIRE(plan[6].target == "plant-20");
	REQUIRE(plan[6].via_tunnel == "bastion");

	// Remaining 5 are NOOPs sorted by target
	for (size_t i = 7; i < 12; ++i) {
		REQUIRE(plan[i].op == ReconcileOp::NOOP);
	}
	REQUIRE(plan[7].target == "already-revoked");
	REQUIRE(plan[8].target == "ghost-pending");
	REQUIRE(plan[9].target == "missing-plant");
	REQUIRE(plan[10].target == "plant-03");
	REQUIRE(plan[11].target == "plant-active");

	// Idempotency invariant: apply actions and re-run -> 100% NOOPs!
	auto converged = ApplyNonConflictActions(snap, plan);
	auto plan2 = ComputeReconcilePlan(converged, links, decisions);
	REQUIRE_FALSE(plan2.empty());
	for (const auto &act : plan2) {
		REQUIRE(act.op == ReconcileOp::NOOP);
	}
}

TEST_CASE("ComputeReconcilePlan enforces self-protection, revocation, conflict, and URI safety invariants",
          "[reconcile]") {
	ReconcileStateSnapshot snap;
	snap.self_node_id = "hub";
	snap.pending = {
	    {"bad-pk-node", "revoked-key-123", "quack:10.0.0.7:9494"},
	    {"rev-node", "pk-rev", "quack:10.0.0.8:9494"},
	};
	snap.revoked_nodes = {"rev-node"};
	snap.revoked_pubkeys = {"revoked-key-123"};

	SECTION("cannot target self_node_id") {
		auto p = ComputeReconcilePlan(snap,
		                              {{"hub", "quack:127.0.0.1:9494", "", "", false},
		                               {"hub", "", "", "", true}},
		                              {{"hub", "revoke", "oops", "admin"}});
		REQUIRE_FALSE(p.empty());
		for (const auto &a : p) {
			REQUIRE(a.op == ReconcileOp::CONFLICT);
			REQUIRE(a.target == "hub");
		}
	}

	SECTION("conflicting decisions for the same node yield CONFLICT") {
		auto p = ComputeReconcilePlan(snap, {},
		                              {{"plant-17", "approve", "yes", "alice"},
		                               {"plant-17", "revoke", "no", "bob"}});
		REQUIRE(p.size() == 1);
		REQUIRE(p[0].op == ReconcileOp::CONFLICT);
		REQUIRE(p[0].target == "plant-17");

		auto p2 = ComputeReconcilePlan(snap, {},
		                               {{"plant-17", "approve", "yes", "alice"},
		                                {"plant-17", "reject", "no", "bob"}});
		REQUIRE(p2.size() == 1);
		REQUIRE(p2[0].op == ReconcileOp::CONFLICT);
	}

	SECTION("a node with conflicting decisions gets no link action") {
		auto p = ComputeReconcilePlan(snap, {{"n9", "quack:10.0.0.9:9494", "pk9", "", false}},
		                              {{"n9", "revoke", "stolen", "alice"}, {"n9", "approve", "ok", "bob"}});
		REQUIRE(p.size() == 1);
		REQUIRE(p[0].op == ReconcileOp::CONFLICT);
		REQUIRE(p[0].target == "n9");
	}

	SECTION("duplicate identical decisions collapse cleanly") {
		snap.pending.push_back({"plant-dup", "pk-dup", "quack:10.0.0.12:9494"});
		auto p = ComputeReconcilePlan(snap, {},
		                              {{"plant-dup", "approve", "r1", "alice"},
		                               {"plant-dup", "APPROVE", "r2", "bob"}});
		REQUIRE(p.size() == 1);
		REQUIRE(p[0].op == ReconcileOp::APPROVE);
		REQUIRE(p[0].target == "plant-dup");
	}

	SECTION("unknown decision action yields CONFLICT") {
		auto p = ComputeReconcilePlan(snap, {}, {{"plant-17", "nuke", "bad", "alice"}});
		REQUIRE(p.size() == 1);
		REQUIRE(p[0].op == ReconcileOp::CONFLICT);
	}

	SECTION("cannot approve or link revoked node or revoked pubkey") {
		auto p = ComputeReconcilePlan(snap,
		                              {{"rev-node", "quack:10.0.0.8:9494", "pk-new", "", false},
		                               {"fresh-node", "quack:10.0.0.9:9494", "revoked-key-123", "", false}},
		                              {{"bad-pk-node", "approve", "", "alice"},
		                               {"rev-node", "approve", "", "alice"}});
		REQUIRE(p.size() == 4);
		for (const auto &a : p) {
			REQUIRE(a.op == ReconcileOp::CONFLICT);
		}
	}

	SECTION("contradictory desired_links and cross-decision conflicts yield CONFLICT") {
		auto p = ComputeReconcilePlan(
		    snap,
		    {{"n1", "quack:10.0.0.1:9494", "", "", false},
		     {"n1", "", "", "", true},
		     {"n2", "quack:10.0.0.2:9494", "pk-a", "", false},
		     {"n2", "quack:10.0.0.2:9495", "pk-a", "", false},
		     {"n3", "quack:10.0.0.3:9494", "", "", false}},
		    {{"n3", "revoke", "bad", "secops"}});
		REQUIRE(p.size() == 3);
		for (const auto &a : p) {
			REQUIRE(a.op == ReconcileOp::CONFLICT);
		}
	}

	SECTION("invalid link URI, empty peer_id, and control chars yield CONFLICT") {
		auto p = ComputeReconcilePlan(snap,
		                              {{"", "quack:10.0.0.1:9494", "", "", false},
		                               {"bad uri", "quack:10.0.0.1:9494", "", "", false},
		                               {"bad-port", "quack:10.0.0.1:99999", "", "", false},
		                               {"http-peer", "http://10.0.0.1:9494", "", "", false},
		                               {"bad-tun", "quack:10.0.0.1:9494", "", "bad tunnel", false}},
		                              {});
		REQUIRE(p.size() == 5);
		for (const auto &a : p) {
			REQUIRE(a.op == ReconcileOp::CONFLICT);
		}
	}

	SECTION("LINK_ADD updates existing link when uri/via_tunnel/pubkey changed") {
		snap.links = {{"plant-17", "quack:10.0.0.17:9494", "pk-17", "", "paired", "UP"}};
		auto p = ComputeReconcilePlan(snap, {{"plant-17", "quack:10.0.0.17:9501", "pk-17", "bastion", false}}, {});
		REQUIRE(p.size() == 1);
		REQUIRE(p[0].op == ReconcileOp::LINK_ADD);
		REQUIRE(p[0].target == "plant-17");
		REQUIRE(p[0].uri == "quack:10.0.0.17:9501");
		REQUIRE(p[0].via_tunnel == "bastion");
	}
}
