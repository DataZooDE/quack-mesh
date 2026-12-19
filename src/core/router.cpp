#include "quack_mesh/router.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <queue>
#include <tuple>

namespace quack_mesh {

namespace {

struct DijkstraState {
	double cost = 0.0;
	size_t hops = 0;
	double total_rtt_ms = 0.0;
	double bottleneck_mbps = 0.0;
	std::vector<std::string> path;
};

struct StateGreater {
	bool operator()(const DijkstraState &a, const DijkstraState &b) const {
		if (a.cost != b.cost) {
			return a.cost > b.cost;
		}
		if (a.hops != b.hops) {
			return a.hops > b.hops;
		}
		return a.path > b.path;
	}
};

struct BestKeyState {
	double cost = std::numeric_limits<double>::infinity();
	std::vector<std::string> path;
};

bool IsBetterRoute(const RouteEntry &candidate, const RouteEntry &incumbent) {
	if (candidate.cost != incumbent.cost) {
		return candidate.cost < incumbent.cost;
	}
	if (candidate.path.size() != incumbent.path.size()) {
		return candidate.path.size() < incumbent.path.size();
	}
	return candidate.path < incumbent.path;
}

} // namespace

double EwmaUpdate(double prev, double sample, double alpha, bool initialized) {
	if (!std::isfinite(sample)) {
		return prev;
	}
	if (!initialized || !std::isfinite(prev)) {
		return sample;
	}
	double clamped_alpha = std::clamp(alpha, 0.0, 1.0);
	return clamped_alpha * sample + (1.0 - clamped_alpha) * prev;
}

void UpdateLinkMetricsEwma(LinkMetrics &metrics, double sample_rtt_ms, double sample_mbps, double alpha) {
	double safe_rtt = (std::isfinite(sample_rtt_ms) && sample_rtt_ms >= 0.0) ? sample_rtt_ms : metrics.rtt_ms;
	double safe_mbps = (std::isfinite(sample_mbps) && sample_mbps >= 0.0) ? sample_mbps : metrics.mbps;
	metrics.rtt_ms = EwmaUpdate(metrics.rtt_ms, safe_rtt, alpha, metrics.initialized);
	metrics.mbps = EwmaUpdate(metrics.mbps, safe_mbps, alpha, metrics.initialized);
	metrics.initialized = true;
}

double ComputeLinkCost(const LsaLink &link, const LinkCostParams &params) {
	double rtt = (std::isfinite(link.rtt_ms) && link.rtt_ms > 0.0) ? link.rtt_ms : 0.0;
	double raw_mbps = (std::isfinite(link.mbps) && link.mbps > 0.0) ? link.mbps : params.fallback_mbps;
	double eff_mbps = std::max(raw_mbps, std::max(params.min_mbps, 1e-6));
	double transfer_ms = (std::max(0.0, params.reference_bytes) * 8.0) / (eff_mbps * 1000.0);
	return rtt + transfer_ms + std::max(0.0, params.hop_penalty_ms);
}

std::optional<RouteEntry> RoutingTable::GetRoute(const std::string &dest) const {
	auto it = primary_routes_.find(dest);
	if (it == primary_routes_.end()) {
		return std::nullopt;
	}
	return it->second;
}

std::vector<RouteEntry> RoutingTable::AllRoutes() const {
	std::vector<RouteEntry> out;
	out.reserve(primary_routes_.size());
	for (const auto &kv : primary_routes_) {
		out.push_back(kv.second);
	}
	return out;
}

std::optional<RouteEntry> RoutingTable::ComputeAlternativePath(const std::string &dest, const std::string &failed_from,
                                                               const std::string &failed_to) const {
	if (failed_to.empty() || failed_from == failed_to) {
		return ComputeAlternativePathAvoidingNode(dest, failed_from);
	}
	if (dest == self_id_) {
		return primary_routes_.count(self_id_) ? std::optional<RouteEntry>(primary_routes_.at(self_id_)) : std::nullopt;
	}
	if (known_nodes_.find(dest) == known_nodes_.end()) {
		return std::nullopt;
	}

	if (auto dest_it = link_backups_.find(dest); dest_it != link_backups_.end()) {
		auto link_it = dest_it->second.find({failed_from, failed_to});
		if (link_it != dest_it->second.end()) {
			return link_it->second.reachable ? std::optional<RouteEntry>(link_it->second) : std::nullopt;
		}
	}

	return RunDijkstra(dest, {{failed_from, failed_to}}, {});
}

std::optional<RouteEntry> RoutingTable::ComputeAlternativePathAvoidingNode(const std::string &dest,
                                                                           const std::string &failed_relay) const {
	if (failed_relay == self_id_ || failed_relay == dest) {
		return std::nullopt;
	}
	if (dest == self_id_) {
		return primary_routes_.count(self_id_) ? std::optional<RouteEntry>(primary_routes_.at(self_id_)) : std::nullopt;
	}
	if (known_nodes_.find(dest) == known_nodes_.end()) {
		return std::nullopt;
	}

	if (auto dest_it = relay_backups_.find(dest); dest_it != relay_backups_.end()) {
		auto relay_it = dest_it->second.find(failed_relay);
		if (relay_it != dest_it->second.end()) {
			return relay_it->second.reachable ? std::optional<RouteEntry>(relay_it->second) : std::nullopt;
		}
	}

	return RunDijkstra(dest, {}, {failed_relay});
}

std::optional<RouteEntry> RoutingTable::ComputeAlternativePathExcluding(
    const std::string &dest, const std::set<std::pair<std::string, std::string>> &excluded_links,
    const std::set<std::string> &excluded_nodes) const {
	if (self_id_.empty() || known_nodes_.find(dest) == known_nodes_.end()) {
		return std::nullopt;
	}
	if (excluded_nodes.count(self_id_) > 0 || excluded_nodes.count(dest) > 0) {
		return std::nullopt;
	}
	if (dest == self_id_) {
		return primary_routes_.count(self_id_) ? std::optional<RouteEntry>(primary_routes_.at(self_id_)) : std::nullopt;
	}
	return RunDijkstra(dest, excluded_links, excluded_nodes);
}

std::optional<RouteEntry> RoutingTable::RunDijkstra(const std::string &dest,
                                                    const std::set<std::pair<std::string, std::string>> &excluded_links,
                                                    const std::set<std::string> &excluded_nodes) const {
	if (self_id_.empty() || dest.empty() || excluded_nodes.count(self_id_) > 0 || excluded_nodes.count(dest) > 0) {
		return std::nullopt;
	}
	if (dest == self_id_) {
		RouteEntry self_entry;
		self_entry.dest = self_id_;
		self_entry.path = {self_id_};
		self_entry.reachable = true;
		return self_entry;
	}

	std::priority_queue<DijkstraState, std::vector<DijkstraState>, StateGreater> pq;
	std::map<std::pair<std::string, size_t>, BestKeyState> best;

	DijkstraState init;
	init.cost = 0.0;
	init.hops = 0;
	init.total_rtt_ms = 0.0;
	init.bottleneck_mbps = std::numeric_limits<double>::infinity();
	init.path = {self_id_};
	pq.push(init);
	best[{self_id_, 0}] = BestKeyState{0.0, init.path};

	while (!pq.empty()) {
		DijkstraState cur = pq.top();
		pq.pop();

		const std::string &u = cur.path.back();
		if (u == dest) {
			RouteEntry entry;
			entry.dest = dest;
			entry.path = std::move(cur.path);
			entry.cost = cur.cost;
			entry.total_rtt_ms = cur.total_rtt_ms;
			entry.bottleneck_mbps = std::isfinite(cur.bottleneck_mbps) ? cur.bottleneck_mbps : 0.0;
			entry.reachable = true;
			return entry;
		}

		if (cur.hops >= max_hops_) {
			continue;
		}

		const auto best_it = best.find({u, cur.hops});
		if (best_it != best.end() &&
		    (cur.cost > best_it->second.cost || (cur.cost == best_it->second.cost && cur.path > best_it->second.path))) {
			continue;
		}

		auto adj_it = adjacency_.find(u);
		if (adj_it == adjacency_.end()) {
			continue;
		}

		for (const auto &edge : adj_it->second) {
			if (excluded_nodes.count(edge.to) > 0) {
				continue;
			}
			if (excluded_links.count({u, edge.to}) > 0) {
				continue;
			}
			if (std::find(cur.path.begin(), cur.path.end(), edge.to) != cur.path.end()) {
				continue;
			}

			DijkstraState next;
			next.cost = cur.cost + edge.cost;
			next.hops = cur.hops + 1;
			next.total_rtt_ms = cur.total_rtt_ms + edge.rtt_ms;
			next.bottleneck_mbps = (edge.mbps > 0.0) ? std::min(cur.bottleneck_mbps, edge.mbps) : cur.bottleneck_mbps;
			next.path = cur.path;
			next.path.push_back(edge.to);

			auto &slot = best[{edge.to, next.hops}];
			if (next.cost < slot.cost || (next.cost == slot.cost && next.path < slot.path)) {
				slot.cost = next.cost;
				slot.path = next.path;
				pq.push(std::move(next));
			}
		}
	}

	return std::nullopt;
}

RoutingTable ComputeRoutes(const Lsdb &lsdb, const std::string &self_id, size_t max_hops, const LinkCostParams &params) {
	RoutingTable table;
	table.self_id_ = self_id;
	table.max_hops_ = max_hops;

	if (!self_id.empty()) {
		table.known_nodes_.insert(self_id);
	}

	const auto lsas = lsdb.GetAllLsas();
	for (const auto &lsa : lsas) {
		if (lsdb.IsRevoked(lsa.node_id, lsa.pubkey)) {
			continue;
		}
		table.known_nodes_.insert(lsa.node_id);

		auto &edges = table.adjacency_[lsa.node_id];
		for (const auto &link : lsa.links) {
			if (!link.IsUsable() || link.peer_id.empty() || link.peer_id == lsa.node_id) {
				continue;
			}
			if (lsdb.IsRevoked(link.peer_id)) {
				continue;
			}
			table.known_nodes_.insert(link.peer_id);

			DirectedEdge edge;
			edge.from = lsa.node_id;
			edge.to = link.peer_id;
			edge.rtt_ms = (std::isfinite(link.rtt_ms) && link.rtt_ms > 0.0) ? link.rtt_ms : 0.0;
			edge.mbps = (std::isfinite(link.mbps) && link.mbps > 0.0) ? link.mbps : params.fallback_mbps;
			edge.cost = ComputeLinkCost(link, params);
			edges.push_back(std::move(edge));
		}

		std::sort(edges.begin(), edges.end(), [](const DirectedEdge &a, const DirectedEdge &b) {
			if (a.to != b.to) {
				return a.to < b.to;
			}
			return a.cost < b.cost;
		});
	}

	for (const auto &dest : table.known_nodes_) {
		if (dest == self_id) {
			RouteEntry self_entry;
			self_entry.dest = self_id;
			self_entry.path = {self_id};
			self_entry.reachable = true;
			table.primary_routes_[dest] = std::move(self_entry);
			continue;
		}

		auto primary = table.RunDijkstra(dest, {}, {});
		if (!primary.has_value()) {
			RouteEntry unreachable;
			unreachable.dest = dest;
			unreachable.reachable = false;
			table.primary_routes_[dest] = std::move(unreachable);
			continue;
		}

		RouteEntry best_alt;
		bool has_best_alt = false;

		// Precompute backups avoiding each link on the primary path.
		for (size_t i = 0; i + 1 < primary->path.size(); ++i) {
			const auto &u = primary->path[i];
			const auto &v = primary->path[i + 1];
			auto alt = table.RunDijkstra(dest, {{u, v}}, {});
			if (alt.has_value()) {
				table.link_backups_[dest][{u, v}] = *alt;
				if (!has_best_alt || IsBetterRoute(*alt, best_alt)) {
					best_alt = *alt;
					has_best_alt = true;
				}
			} else {
				RouteEntry none;
				none.dest = dest;
				none.reachable = false;
				table.link_backups_[dest][{u, v}] = std::move(none);
			}
		}

		// Precompute backups avoiding each intermediate relay node on the primary path.
		for (size_t i = 1; i + 1 < primary->path.size(); ++i) {
			const auto &relay = primary->path[i];
			auto alt = table.RunDijkstra(dest, {}, {relay});
			if (alt.has_value()) {
				table.relay_backups_[dest][relay] = *alt;
			} else {
				RouteEntry none;
				none.dest = dest;
				none.reachable = false;
				table.relay_backups_[dest][relay] = std::move(none);
			}
		}

		if (has_best_alt) {
			primary->alt_path = std::move(best_alt.path);
		}
		table.primary_routes_[dest] = std::move(*primary);
	}

	return table;
}

} // namespace quack_mesh
