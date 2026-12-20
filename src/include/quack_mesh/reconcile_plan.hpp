#pragma once

#include <string>
#include <unordered_set>
#include <vector>

namespace quack_mesh {

struct CurrentPeerLink {
	std::string peer_id;
	std::string uri;
	std::string pubkey;
	std::string via_tunnel;
	std::string source;
	std::string state;
};

struct CurrentPendingPeer {
	std::string node_id;
	std::string pubkey;
	std::string advertise_uri;
};

struct DesiredLinkSpec {
	std::string peer_id;
	std::string uri;
	std::string pubkey;
	std::string via_tunnel;
	bool remove = false;
};

struct DesiredDecision {
	std::string node_id;
	std::string action; // "approve", "reject", "revoke" (case-insensitive, trimmed)
	std::string reason;
	std::string stamped_by;
};

struct ReconcileStateSnapshot {
	std::string self_node_id;
	std::vector<CurrentPeerLink> links;
	std::vector<CurrentPendingPeer> pending;
	std::unordered_set<std::string> revoked_nodes;
	std::unordered_set<std::string> revoked_pubkeys;
};

enum class ReconcileOp {
	APPROVE,
	REJECT,
	REVOKE,
	LINK_ADD,
	LINK_DROP,
	NOOP,
	CONFLICT
};

std::string ReconcileOpToString(ReconcileOp op);

struct ReconcileAction {
	ReconcileOp op = ReconcileOp::NOOP;
	std::string target;
	std::string uri;
	std::string pubkey;
	std::string via_tunnel;
	std::string detail;
	std::string stamped_by;
};

/// Computes a deterministic, idempotent reconciliation plan ordered:
///   REVOKE -> REJECT -> APPROVE -> LINK_DROP -> LINK_ADD -> NOOP -> CONFLICT
/// (sorted by `target` within each group).
/// Never silently resolves contradictory decisions, never targets `self_node_id`,
/// never approves or links revoked nodes/pubkeys, and validates link URIs strictly.
std::vector<ReconcileAction> ComputeReconcilePlan(const ReconcileStateSnapshot &snapshot,
                                                  const std::vector<DesiredLinkSpec> &desired_links,
                                                  const std::vector<DesiredDecision> &decisions);

} // namespace quack_mesh
