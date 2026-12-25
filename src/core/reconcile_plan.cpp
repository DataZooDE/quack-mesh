#include "quack_mesh/reconcile_plan.hpp"
#include "quack_mesh/tunnel_spec.hpp"

#include <algorithm>
#include <cctype>
#include <map>
#include <set>
#include <unordered_map>

namespace quack_mesh {

namespace {

char ToLowerAscii(char c) {
	if (c >= 'A' && c <= 'Z') {
		return static_cast<char>(c - 'A' + 'a');
	}
	return c;
}

std::string TrimAscii(const std::string &s) {
	size_t b = 0;
	while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) {
		++b;
	}
	size_t e = s.size();
	while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) {
		--e;
	}
	return s.substr(b, e - b);
}

std::string ToLowerCopy(const std::string &s) {
	std::string out;
	out.reserve(s.size());
	for (char c : s) {
		out.push_back(ToLowerAscii(c));
	}
	return out;
}

bool HasWhitespaceOrControl(const std::string &s) {
	return std::any_of(s.begin(), s.end(), [](char c) {
		const unsigned char u = static_cast<unsigned char>(c);
		return u <= 0x20 || u == 0x7F;
	});
}

int OpRank(ReconcileOp op) {
	switch (op) {
	case ReconcileOp::REVOKE:
		return 0;
	case ReconcileOp::REJECT:
		return 1;
	case ReconcileOp::APPROVE:
		return 2;
	case ReconcileOp::LINK_DROP:
		return 3;
	case ReconcileOp::LINK_ADD:
		return 4;
	case ReconcileOp::NOOP:
		return 5;
	case ReconcileOp::CONFLICT:
		return 6;
	}
	return 6;
}

} // namespace

std::string ReconcileOpToString(ReconcileOp op) {
	switch (op) {
	case ReconcileOp::APPROVE:
		return "APPROVE";
	case ReconcileOp::REJECT:
		return "REJECT";
	case ReconcileOp::REVOKE:
		return "REVOKE";
	case ReconcileOp::LINK_ADD:
		return "LINK_ADD";
	case ReconcileOp::LINK_DROP:
		return "LINK_DROP";
	case ReconcileOp::NOOP:
		return "NOOP";
	case ReconcileOp::CONFLICT:
		return "CONFLICT";
	}
	return "CONFLICT";
}

std::vector<ReconcileAction> ComputeReconcilePlan(const ReconcileStateSnapshot &snapshot,
                                                  const std::vector<DesiredLinkSpec> &desired_links,
                                                  const std::vector<DesiredDecision> &decisions) {
	std::unordered_map<std::string, const CurrentPeerLink *> link_by_id;
	for (const auto &l : snapshot.links) {
		link_by_id[l.peer_id] = &l;
	}
	std::unordered_map<std::string, const CurrentPendingPeer *> pending_by_id;
	for (const auto &p : snapshot.pending) {
		pending_by_id[p.node_id] = &p;
	}

	std::vector<ReconcileAction> actions;

	struct NormDecision {
		std::string action;
		std::string reason;
		std::string stamped_by;
	};
	std::map<std::string, NormDecision> decision_by_node;
	std::set<std::string> decision_conflicts;

	for (const auto &raw_d : decisions) {
		const std::string node_id = TrimAscii(raw_d.node_id);
		const std::string act = ToLowerCopy(TrimAscii(raw_d.action));
		const std::string reason = TrimAscii(raw_d.reason);
		const std::string stamped_by = TrimAscii(raw_d.stamped_by);

		if (node_id.empty() || HasWhitespaceOrControl(node_id)) {
			actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, node_id, "", "", "",
			                                  "invalid decision node_id (empty or whitespace/control chars)",
			                                  stamped_by});
			continue;
		}
		if (!snapshot.self_node_id.empty() && node_id == snapshot.self_node_id) {
			actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, node_id, "", "", "",
			                                  "cannot apply decision '" + act + "' to self node", stamped_by});
			decision_conflicts.insert(node_id);
			decision_by_node.erase(node_id);
			continue;
		}
		if (act != "approve" && act != "reject" && act != "revoke") {
			actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, node_id, "", "", "",
			                                  "unknown decision action '" + act + "'", stamped_by});
			decision_conflicts.insert(node_id);
			decision_by_node.erase(node_id);
			continue;
		}
		if (decision_conflicts.count(node_id) > 0) {
			continue;
		}

		auto it = decision_by_node.find(node_id);
		if (it == decision_by_node.end()) {
			decision_by_node[node_id] = NormDecision{act, reason, stamped_by};
		} else if (it->second.action != act) {
			actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, node_id, "", "", "",
			                                  "conflicting decisions '" + it->second.action + "' and '" + act + "'",
			                                  stamped_by});
			decision_conflicts.insert(node_id);
			decision_by_node.erase(it);
		}
		// Identical duplicate decision collapses cleanly (idempotent).
	}

	struct NormLink {
		DesiredLinkSpec spec;
	};
	std::map<std::string, NormLink> link_spec_by_node;
	std::set<std::string> link_conflicts;

	for (const auto &raw_l : desired_links) {
		DesiredLinkSpec l;
		l.peer_id = TrimAscii(raw_l.peer_id);
		l.uri = TrimAscii(raw_l.uri);
		l.pubkey = TrimAscii(raw_l.pubkey);
		l.via_tunnel = TrimAscii(raw_l.via_tunnel);
		l.remove = raw_l.remove;

		if (l.peer_id.empty() || HasWhitespaceOrControl(l.peer_id)) {
			actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, l.peer_id, l.uri, l.pubkey, l.via_tunnel,
			                                  "invalid peer_id (empty or whitespace/control chars)", ""});
			continue;
		}
		if (!snapshot.self_node_id.empty() && l.peer_id == snapshot.self_node_id) {
			actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, l.peer_id, l.uri, l.pubkey, l.via_tunnel,
			                                  l.remove ? "cannot drop link to self node" : "cannot add link to self node",
			                                  ""});
			link_conflicts.insert(l.peer_id);
			link_spec_by_node.erase(l.peer_id);
			continue;
		}
		if (!l.remove) {
			std::string host;
			uint16_t port = 0;
			std::string uerr;
			if (!ParseQuackHostPort(l.uri, host, port, uerr)) {
				actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, l.peer_id, l.uri, l.pubkey, l.via_tunnel,
				                                  "invalid link URI: " + uerr, ""});
				link_conflicts.insert(l.peer_id);
				link_spec_by_node.erase(l.peer_id);
				continue;
			}
			if (HasWhitespaceOrControl(l.via_tunnel) || HasWhitespaceOrControl(l.pubkey)) {
				actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, l.peer_id, l.uri, l.pubkey, l.via_tunnel,
				                                  "invalid whitespace/control chars in via_tunnel or pubkey", ""});
				link_conflicts.insert(l.peer_id);
				link_spec_by_node.erase(l.peer_id);
				continue;
			}
		}
		if (link_conflicts.count(l.peer_id) > 0) {
			continue;
		}

		auto it = link_spec_by_node.find(l.peer_id);
		if (it == link_spec_by_node.end()) {
			const std::string peer_id_key = l.peer_id;
			link_spec_by_node[peer_id_key] = NormLink{std::move(l)};
		} else {
			const auto &prev = it->second.spec;
			const bool same = (prev.remove == l.remove) &&
			                  (l.remove || (prev.uri == l.uri && prev.pubkey == l.pubkey &&
			                                prev.via_tunnel == l.via_tunnel));
			if (!same) {
				actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, l.peer_id, l.uri, l.pubkey, l.via_tunnel,
				                                  "conflicting desired_links specs for peer", ""});
				link_conflicts.insert(l.peer_id);
				link_spec_by_node.erase(it);
			}
		}
	}

	// Detect cross-table contradictions between decisions and desired_links.
	std::set<std::string> cross_conflicts;
	for (const auto &dkv : decision_by_node) {
		const std::string &node = dkv.first;
		auto lit = link_spec_by_node.find(node);
		if (lit == link_spec_by_node.end()) {
			continue;
		}
		const std::string &act = dkv.second.action;
		const bool is_remove = lit->second.spec.remove;
		if ((act == "revoke" && !is_remove) || (act == "reject" && !is_remove) ||
		    (act == "approve" && is_remove)) {
			actions.push_back(ReconcileAction{
			    ReconcileOp::CONFLICT, node, lit->second.spec.uri, lit->second.spec.pubkey, lit->second.spec.via_tunnel,
			    "contradictory decision '" + act + "' and desired_link " + (is_remove ? "remove" : "add"),
			    dkv.second.stamped_by});
			cross_conflicts.insert(node);
		}
	}
	// A node with contradictory decisions gets no link action either.
	cross_conflicts.insert(decision_conflicts.begin(), decision_conflicts.end());

	// Emit decision actions.
	for (const auto &kv : decision_by_node) {
		const std::string &node = kv.first;
		if (cross_conflicts.count(node) > 0) {
			continue;
		}
		const auto &d = kv.second;
		if (d.action == "revoke") {
			if (snapshot.revoked_nodes.count(node) > 0) {
				actions.push_back(ReconcileAction{ReconcileOp::NOOP, node, "", "", "", "already revoked", d.stamped_by});
			} else {
				actions.push_back(ReconcileAction{ReconcileOp::REVOKE, node, "", "", "",
				                                  d.reason.empty() ? "desired revoke" : d.reason, d.stamped_by});
			}
		} else if (d.action == "reject") {
			if (pending_by_id.count(node) == 0) {
				actions.push_back(ReconcileAction{ReconcileOp::NOOP, node, "", "", "", "not pending", d.stamped_by});
			} else {
				actions.push_back(ReconcileAction{ReconcileOp::REJECT, node, "", "", "",
				                                  d.reason.empty() ? "desired reject" : d.reason, d.stamped_by});
			}
		} else if (d.action == "approve") {
			if (snapshot.revoked_nodes.count(node) > 0) {
				actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, node, "", "", "",
				                                  "cannot approve revoked node", d.stamped_by});
				continue;
			}
			auto pit = pending_by_id.find(node);
			if (pit != pending_by_id.end()) {
				const auto *pend = pit->second;
				if (!pend->pubkey.empty() && snapshot.revoked_pubkeys.count(pend->pubkey) > 0) {
					actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, node, pend->advertise_uri, pend->pubkey,
					                                  "", "cannot approve node with revoked pubkey", d.stamped_by});
				} else {
					actions.push_back(ReconcileAction{ReconcileOp::APPROVE, node, pend->advertise_uri, pend->pubkey, "",
					                                  d.reason.empty() ? "desired approve" : d.reason, d.stamped_by});
				}
			} else {
				auto lit = link_by_id.find(node);
				if (lit != link_by_id.end() && lit->second->state == "UP") {
					actions.push_back(
					    ReconcileAction{ReconcileOp::NOOP, node, "", "", "", "already approved", d.stamped_by});
				} else {
					actions.push_back(ReconcileAction{ReconcileOp::NOOP, node, "", "", "", "not pending", d.stamped_by});
				}
			}
		}
	}

	// Emit desired_link actions.
	for (const auto &kv : link_spec_by_node) {
		const std::string &peer = kv.first;
		if (cross_conflicts.count(peer) > 0) {
			continue;
		}
		const auto &l = kv.second.spec;
		auto lit = link_by_id.find(peer);
		if (l.remove) {
			if (lit == link_by_id.end()) {
				actions.push_back(ReconcileAction{ReconcileOp::NOOP, peer, "", "", "", "link not present", ""});
			} else {
				actions.push_back(ReconcileAction{ReconcileOp::LINK_DROP, peer, "", "", "", "desired link removal", ""});
			}
		} else {
			if (snapshot.revoked_nodes.count(peer) > 0) {
				actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, peer, l.uri, l.pubkey, l.via_tunnel,
				                                  "cannot add link to revoked node", ""});
				continue;
			}
			if (!l.pubkey.empty() && snapshot.revoked_pubkeys.count(l.pubkey) > 0) {
				actions.push_back(ReconcileAction{ReconcileOp::CONFLICT, peer, l.uri, l.pubkey, l.via_tunnel,
				                                  "cannot add link with revoked pubkey", ""});
				continue;
			}
			if (lit != link_by_id.end()) {
				const auto *cur = lit->second;
				const bool pk_matches = l.pubkey.empty() || cur->pubkey == l.pubkey;
				if (cur->state == "UP" && cur->uri == l.uri && cur->via_tunnel == l.via_tunnel && pk_matches) {
					actions.push_back(ReconcileAction{ReconcileOp::NOOP, peer, l.uri, l.pubkey, l.via_tunnel,
					                                  "identical active link already exists", ""});
					continue;
				}
			}
			actions.push_back(ReconcileAction{ReconcileOp::LINK_ADD, peer, l.uri, l.pubkey, l.via_tunnel,
			                                  lit == link_by_id.end() ? "desired link add" : "desired link update", ""});
		}
	}

	std::sort(actions.begin(), actions.end(), [](const ReconcileAction &a, const ReconcileAction &b) {
		const int ra = OpRank(a.op);
		const int rb = OpRank(b.op);
		if (ra != rb) {
			return ra < rb;
		}
		if (a.target != b.target) {
			return a.target < b.target;
		}
		return a.detail < b.detail;
	});

	return actions;
}

} // namespace quack_mesh
