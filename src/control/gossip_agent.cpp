#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/mesh_storage.hpp"
#include "quack_mesh/quack_transport.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/lsdb.hpp"
#include "quack_mesh/router.hpp"

#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/database_manager.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <random>
#include <vector>

namespace duckdb {

namespace {

using Json = nlohmann::json;

bool CheckLocalDigestsChanged(DatabaseInstance &db, MeshInstanceState &state) {
	string last_cat;
	string last_stats;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (!state.initialized || state.stop_gossip.load()) {
			return false;
		}
		auto it = state.lsdb.find(state.node_id);
		if (it == state.lsdb.end()) {
			return true;
		}
		last_cat = it->second.catalog_digest;
		last_stats = it->second.stats_digest;
	}
	string cur_cat;
	string cur_stats;
	try {
		cur_cat = ComputeLocalCatalogDigest(db, state);
		cur_stats = ComputeLocalStatsDigest(db, state);
	} catch (...) {
		return false;
	}
	return cur_cat != last_cat || cur_stats != last_stats;
}

void GossipTick(DatabaseInstance &db, MeshInstanceState &state) {
	struct LinkSnapshot {
		string peer_id;
		string uri;
		string outbound_token;
		bool disable_ssl = true;
		uint64_t rx_cursor = 0;
		string prev_state;
	};

	vector<LinkSnapshot> links_snap;
	string self_id;
	std::shared_ptr<const quack_mesh::Ed25519KeyPair> keys_copy;
	vector<std::shared_ptr<const quack_mesh::Ed25519KeyPair>> prev_keys_snap;
	int64_t last_originated = 0;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (!state.initialized || state.stop_gossip.load()) {
			return;
		}
		self_id = state.node_id;
		keys_copy = state.identity_keys;
		prev_keys_snap = state.prev_identity_keys_history;
		last_originated = state.last_lsa_originated_ms;
		for (const auto &kv : state.links) {
			if (kv.second.uri.empty() || state.revocations.find(kv.first) != state.revocations.end()) {
				continue;
			}
			links_snap.push_back({kv.first, kv.second.uri, kv.second.outbound_token,
			                      EffectiveLinkDisableSsl(state, kv.second), kv.second.peer_rx_cursor,
			                      kv.second.state});
		}
	}

	bool lsa_dirty = false;
	for (const auto &ls : links_snap) {
		if (state.stop_gossip.load()) {
			return;
		}

		auto attempt_pull = [&](const quack_mesh::Ed25519KeyPair &sign_keys, string &sync_json_out) -> bool {
			quack_mesh::Envelope env;
			env.v = quack_mesh::kEnvelopeVersion;
			env.qid = GenerateQid();
			env.kind = quack_mesh::EnvelopeKind::LSDB_DELTA;
			env.origin = self_id;
			env.route = {self_id, ls.peer_id};
			env.hop = 1;
			env.deadline_ms = NowEpochMs() + 4000;
			env.sql = std::to_string(ls.rx_cursor);

			string err;
			if (!quack_mesh::SignEnvelope(env, sign_keys.private_key, err)) {
				return false;
			}
			const string wire = quack_mesh::EncodeEnvelopeWire(env);
			const string inner = "FROM mesh_exec(" + SqlQuote(wire) + ")";
			const string q = BuildQuackQueryCall(ls.uri, inner, ls.disable_ssl, ls.outbound_token);

			try {
				Connection conn(db);
				InvokeMeshHostConnectionMarker(state, conn);
				auto res = conn.Query(q);
				if (!res->HasError()) {
					if (auto chunk = res->Fetch(); chunk && chunk->size() > 0) {
						sync_json_out = chunk->GetValue(0, 0).ToString();
						return true;
					}
				}
			} catch (...) {
			}
			return false;
		};

		if (!keys_copy) {
			continue;
		}
		const auto t0 = std::chrono::steady_clock::now();
		string sync_json;
		bool ok = attempt_pull(*keys_copy, sync_json);
		// BUG-9: If peer hasn't learned our newly rotated key yet (simultaneous or back-to-back
		// rotation), retry LSDB_DELTA signed with recent previous identity keys (newest -> oldest)
		// so gossip NEVER deadlocks across key rotations!
		if (!ok && !prev_keys_snap.empty()) {
			for (auto it = prev_keys_snap.rbegin(); it != prev_keys_snap.rend(); ++it) {
				if (state.stop_gossip.load()) {
					return;
				}
				if (*it && attempt_pull(**it, sync_json)) {
					ok = true;
					break;
				}
			}
		}
		const double rtt_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
		const int64_t now_ms = NowEpochMs();

		MeshPeerLink updated_link;
		bool have_link = false;
		if (ok) {
			uint64_t remote_head = ls.rx_cursor;
			Json parsed = Json::parse(sync_json, nullptr, false);
			if (parsed.is_object() && parsed.contains("head_rx_seq") && parsed["head_rx_seq"].is_number_unsigned()) {
				remote_head = parsed["head_rx_seq"].get<uint64_t>();
			}

			{
				std::lock_guard<std::mutex> guard(state.mu);
				auto it = state.links.find(ls.peer_id);
				if (it != state.links.end()) {
					quack_mesh::LinkMetrics lm{it->second.rtt_ms, it->second.mbps, it->second.metrics_initialized};
					quack_mesh::UpdateLinkMetricsEwma(lm, rtt_ms, it->second.mbps);
					it->second.rtt_ms = lm.rtt_ms;
					it->second.mbps = lm.mbps;
					it->second.metrics_initialized = true;
					it->second.failures = 0;
					if (it->second.state != "UP") {
						it->second.state = "UP";
						lsa_dirty = true;
					}
					it->second.suspect_until_ms = 0;
					it->second.last_ok_ms = now_ms;
					if (remote_head < it->second.peer_rx_cursor) {
						// Peer restarted with a lower rx_seq; reset cursor so subsequent pulls don't miss LSAs.
						it->second.peer_rx_cursor = 0;
					} else {
						it->second.peer_rx_cursor = remote_head;
					}
					updated_link = it->second;
					have_link = true;
				}
			}
			MergeLsdbSyncJson(db, state, sync_json);
			SyncAttachedPeerCatalogs(db, state);
		} else {
			std::lock_guard<std::mutex> guard(state.mu);
			auto it = state.links.find(ls.peer_id);
			if (it != state.links.end()) {
				++it->second.failures;
				if (it->second.failures >= 3 && it->second.state != "DOWN") {
					it->second.state = "DOWN";
					lsa_dirty = true;
				}
				updated_link = it->second;
				have_link = true;
			}
		}

		if (have_link) {
			try {
				UpdateLinkMetricsRow(db, state, updated_link);
			} catch (...) {
			}
		}
	}

	// Prune expired remote LSAs (> 120s)
	vector<string> expired;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		const int64_t now_ms = NowEpochMs();
		for (auto it = state.lsdb.begin(); it != state.lsdb.end();) {
			if (it->first != state.node_id && it->second.received_at_ms > 0 &&
			    now_ms - it->second.received_at_ms > quack_mesh::kDefaultLsaTtlMs) {
				expired.push_back(it->first);
				it = state.lsdb.erase(it);
				lsa_dirty = true;
			} else {
				++it;
			}
		}
		RecomputeRoutingTableLocked(state);
	}
	for (const auto &node_id : expired) {
		try {
			DeleteLsaRow(db, state, node_id);
		} catch (...) {
		}
	}

	const int64_t now_ms = NowEpochMs();
	// BUG-5: Detect local stats/catalog changes immediately on every tick instead of waiting 30s,
	// while emitting zero extra LSAs when idle (periodic 30s heartbeat preserved).
	if (!lsa_dirty && (now_ms - last_originated < 30000)) {
		if (CheckLocalDigestsChanged(db, state)) {
			lsa_dirty = true;
		}
	}
	if (lsa_dirty || (now_ms - last_originated >= 30000)) {
		try {
			PublishSelfLsa(db, state);
		} catch (...) {
		}
	}
}

} // namespace

void StartBackgroundGossipAgent(DatabaseInstance &db, MeshInstanceState &state) {
	std::lock_guard<std::mutex> lifecycle_guard(state.lifecycle_mu);
	state.stop_gossip.store(true);
	state.gossip_cv.notify_all();
	if (state.gossip_thread.joinable()) {
		state.gossip_thread.join();
	}
	if (state.listen.empty() || state.pull_interval_ms <= 0) {
		// Disabled idle gossip (pull_interval_ms == 0) in pure flat-DNS mode -> 0 bytes/sec idle traffic.
		return;
	}
	state.owner_db = &db;
	state.stop_gossip.store(false);
	state.gossip_thread = std::thread([&db, &state]() {
		std::random_device rd;
		uint64_t seed = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());
		{
			std::lock_guard<std::mutex> guard(state.mu);
			seed ^= std::hash<string>{}(state.node_id);
		}
		std::mt19937_64 rng(seed);
		// Short initial delay so newly joined nodes discover multi-hop topology quickly.
		{
			const uint64_t init_wake = state.gossip_wake_epoch.load(std::memory_order_acquire);
			std::unique_lock<std::mutex> lk(state.gossip_cv_mu);
			state.gossip_cv.wait_for(lk, std::chrono::milliseconds(400), [&]() {
				return state.stop_gossip.load() ||
				       state.gossip_wake_epoch.load(std::memory_order_acquire) != init_wake;
			});
		}
		while (!state.stop_gossip.load()) {
			const uint64_t seen_wake = state.gossip_wake_epoch.load(std::memory_order_acquire);
			try {
				GossipTick(db, state);
			} catch (...) {
			}
			int64_t interval_ms = 5000;
			{
				std::lock_guard<std::mutex> guard(state.mu);
				interval_ms = std::max<int64_t>(200, state.pull_interval_ms);
			}
			// +/- 15% per-node decorrelated jitter to prevent 20-node gossip herd synchronization
			const int64_t jitter_span = std::max<int64_t>(interval_ms / 7, 1);
			std::uniform_int_distribution<int64_t> dist(-jitter_span, jitter_span);
			int64_t remaining_ms = std::max<int64_t>(200, interval_ms + dist(rng));
			while (remaining_ms > 0 && !state.stop_gossip.load() &&
			       state.gossip_wake_epoch.load(std::memory_order_acquire) == seen_wake) {
				const int64_t slice_ms = std::min<int64_t>(remaining_ms, 1000);
				{
					std::unique_lock<std::mutex> lk(state.gossip_cv_mu);
					state.gossip_cv.wait_for(lk, std::chrono::milliseconds(slice_ms), [&]() {
						return state.stop_gossip.load() ||
						       state.gossip_wake_epoch.load(std::memory_order_acquire) != seen_wake;
					});
				}
				remaining_ms -= slice_ms;
				if (remaining_ms > 0 && !state.stop_gossip.load() &&
				    state.gossip_wake_epoch.load(std::memory_order_acquire) == seen_wake) {
					// Fast <= 1s local stats/catalog change detection even when pull_interval > 1s.
					if (CheckLocalDigestsChanged(db, state)) {
						try {
							PublishSelfLsa(db, state);
						} catch (...) {
						}
					}
				}
			}
		}
	});
}

void StopBackgroundGossipAgent(MeshInstanceState &state) {
	std::lock_guard<std::mutex> lifecycle_guard(state.lifecycle_mu);
	state.stop_gossip.store(true);
	state.gossip_cv.notify_all();
	if (state.gossip_thread.joinable()) {
		state.gossip_thread.join();
	}
}

void WakeBackgroundGossipAgent(MeshInstanceState &state) {
	state.gossip_wake_epoch.fetch_add(1, std::memory_order_release);
	state.gossip_cv.notify_all();
}

} // namespace duckdb
