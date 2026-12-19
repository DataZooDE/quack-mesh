#pragma once

#include "quack_mesh/envelope.hpp"
#include "quack_mesh/lsdb.hpp"

#include <cstddef>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace quack_mesh {

inline constexpr double kDefaultEwmaAlpha = 0.3;
inline constexpr double kDefaultFallbackMbps = 100.0;
inline constexpr double kDefaultReferencePayloadBytes = 125000.0; // 1 Mbit -> 1000/mbps ms
inline constexpr double kDefaultHopPenaltyMs = 1.0;

struct LinkMetrics {
	double rtt_ms = 0.0;
	double mbps = 0.0;
	bool initialized = false;
};

/// Exponentially weighted moving average update.
/// When `initialized` is false, seeds directly with `sample`.
double EwmaUpdate(double prev, double sample, double alpha = kDefaultEwmaAlpha, bool initialized = true);

/// Updates `rtt_ms` and `mbps` in `metrics` using EWMA smoothing.
void UpdateLinkMetricsEwma(LinkMetrics &metrics, double sample_rtt_ms, double sample_mbps,
                           double alpha = kDefaultEwmaAlpha);

struct LinkCostParams {
	double reference_bytes = kDefaultReferencePayloadBytes;
	double fallback_mbps = kDefaultFallbackMbps;
	double min_mbps = 0.1;
	double hop_penalty_ms = kDefaultHopPenaltyMs;
};

/// Computes directed link traversal cost from RTT, throughput (Mbps), and hop penalty.
double ComputeLinkCost(const LsaLink &link, const LinkCostParams &params = {});

struct DirectedEdge {
	std::string from;
	std::string to;
	double cost = 0.0;
	double rtt_ms = 0.0;
	double mbps = 0.0;
};

struct RouteEntry {
	std::string dest;
	std::vector<std::string> path; // [self, ..., dest]
	double cost = 0.0;
	double total_rtt_ms = 0.0;
	double bottleneck_mbps = 0.0;
	bool reachable = false;

	/// Best backup path avoiding a primary-path link failure (for mesh_routes() display).
	std::vector<std::string> alt_path;
};

class RoutingTable {
public:
	const std::string &SelfId() const {
		return self_id_;
	}
	size_t MaxHops() const {
		return max_hops_;
	}

	/// Returns route entry for `dest` (includes unreachable entries for known LSDB nodes,
	/// or nullopt if `dest` is unknown).
	std::optional<RouteEntry> GetRoute(const std::string &dest) const;

	/// Returns all route entries sorted by `dest`.
	std::vector<RouteEntry> AllRoutes() const;

	/// Returns a precomputed (or snapshot-computed) alternative route to `dest` avoiding
	/// the directed link `failed_from -> failed_to`.
	/// If `failed_to` is empty or `failed_from == failed_to`, avoids node `failed_from` altogether.
	std::optional<RouteEntry> ComputeAlternativePath(const std::string &dest, const std::string &failed_from,
	                                                 const std::string &failed_to) const;

	/// Returns an alternative route to `dest` avoiding relay node `failed_relay` entirely.
	std::optional<RouteEntry> ComputeAlternativePathAvoidingNode(const std::string &dest,
	                                                             const std::string &failed_relay) const;

	/// General exclusion query avoiding multiple failed links and/or nodes.
	std::optional<RouteEntry> ComputeAlternativePathExcluding(
	    const std::string &dest, const std::set<std::pair<std::string, std::string>> &excluded_links,
	    const std::set<std::string> &excluded_nodes) const;

private:
	friend RoutingTable ComputeRoutes(const Lsdb &lsdb, const std::string &self_id, size_t max_hops,
	                                  const LinkCostParams &params);

	std::optional<RouteEntry> RunDijkstra(const std::string &dest,
	                                      const std::set<std::pair<std::string, std::string>> &excluded_links,
	                                      const std::set<std::string> &excluded_nodes) const;

	std::string self_id_;
	size_t max_hops_ = kDefaultMaxHops;
	std::set<std::string> known_nodes_;
	std::map<std::string, std::vector<DirectedEdge>> adjacency_;
	std::map<std::string, RouteEntry> primary_routes_;
	std::map<std::string, std::map<std::pair<std::string, std::string>, RouteEntry>> link_backups_;
	std::map<std::string, std::map<std::string, RouteEntry>> relay_backups_;
};

/// Computes shortest paths from `self_id` to all nodes in `lsdb` within `max_hops`,
/// plus precomputed backup paths avoiding every link and intermediate relay on each primary path.
RoutingTable ComputeRoutes(const Lsdb &lsdb, const std::string &self_id, size_t max_hops = kDefaultMaxHops,
                           const LinkCostParams &params = {});

} // namespace quack_mesh
