#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace quack_mesh {

struct QuackStreamingSettingSpec {
	const char *name;
	uint64_t factory_default;
	uint64_t tuned_value;
};

/// Factory-default -> wide-row-streaming tuned `quack` settings applied in `mesh_up`
/// ONLY when the current value still equals `factory_default` and configuration is unlocked.
inline constexpr std::array<QuackStreamingSettingSpec, 4> kQuackStreamingTuningSpecs = {{
    {"quack_prepare_inline_rows", 24576ULL, 1024ULL},
    {"quack_target_batch_bytes", 33554432ULL, 4194304ULL},
    {"quack_server_stream_buffer_bytes", 268435456ULL, 33554432ULL},
    {"quack_fetch_read_ahead", 0ULL, 2ULL},
}};

/// Collapses runs of ASCII whitespace to single spaces, trims ends, and strips optional
/// spaces immediately inside '(' and ')'. Rejects embedded NUL by returning empty string.
inline std::string NormalizeSqlWhitespace(const std::string &sql) {
	if (sql.empty() || sql.find('\0') != std::string::npos) {
		return {};
	}
	std::string collapsed;
	collapsed.reserve(sql.size());
	bool in_ws = true;
	for (unsigned char ch : sql) {
		const bool is_ws = (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f');
		if (is_ws) {
			if (!in_ws) {
				collapsed.push_back(' ');
				in_ws = true;
			}
		} else {
			collapsed.push_back(static_cast<char>(ch));
			in_ws = false;
		}
	}
	while (!collapsed.empty() && collapsed.back() == ' ') {
		collapsed.pop_back();
	}
	std::string out;
	out.reserve(collapsed.size());
	for (size_t i = 0; i < collapsed.size(); ++i) {
		const char c = collapsed[i];
		if (c == ' ') {
			if (!out.empty() && out.back() == '(') {
				continue;
			}
			if (i + 1 < collapsed.size() && collapsed[i + 1] == ')') {
				continue;
			}
		}
		out.push_back(c);
	}
	return out;
}

/// Exact-match (whitespace-normalized) allowlist for the 2 read-only catalog-introspection
/// queries issued by `ATTACH ... (TYPE quack)`. Rejects all other SQL, semicolons, comments,
/// extra clauses, and NUL bytes.
inline bool IsAllowedQuackAttachIntrospectionQuery(const std::string &sql) {
	static const std::string kSchemaTreeQuery =
	    "WITH RECURSIVE schema_tree AS ("
	    "SELECT oid, database_name, [schema_name] AS schema_path "
	    "FROM duckdb_schemas() "
	    "WHERE parent_schema_oid IS NULL "
	    "UNION ALL "
	    "SELECT nested.oid, nested.database_name, list_append(parent.schema_path, nested.schema_name) "
	    "FROM duckdb_schemas() nested "
	    "JOIN schema_tree parent ON nested.parent_schema_oid = parent.oid"
	    ") "
	    "SELECT oid, database_name, schema_path, current_database() "
	    "FROM schema_tree "
	    "WHERE database_name NOT IN ('system', 'temp') "
	    "ORDER BY (database_name = current_database()) DESC, database_name, length(schema_path), schema_path";

	static const std::string kTablesViewsQuery =
	    "SELECT schema_oid, sql, 'table' "
	    "FROM duckdb_tables() "
	    "UNION ALL "
	    "SELECT schema_oid, view_name, 'view' "
	    "FROM duckdb_views()";

	const std::string norm = NormalizeSqlWhitespace(sql);
	if (norm.empty()) {
		return false;
	}
	return norm == kSchemaTreeQuery || norm == kTablesViewsQuery;
}

// ---------------------------------------------------------------------------
// Pooled Quack Error Classification (H3 + M3)
// ---------------------------------------------------------------------------

enum class PooledQuackErrorKind {
	Deterministic,
	StaleSession,
	Transport
};

/// Returns true iff `err` contains a recognized deterministic remote `MESH_*` / SQL constraint tag
/// that must NOT trigger route failover or ephemeral retry.
inline bool HasRecognizedDeterministicMeshTag(const std::string &err) {
	static constexpr const char *kDeterministicTags[] = {
	    "MESH_QUERY_ERROR",
	    "MESH_WRITE_ERROR",
	    "MESH_AUTHZ_DENIED",
	    "MESH_AUTHN_FAILED",
	    "MESH_REVOKED",
	    "MESH_WRITE_DENIED",
	    "MESH_MULTI_NODE_WRITE",
	    "MESH_SCHEMA_CHANGED",
	    "MESH_TX_NOT_FOUND",
	    "MESH_TX_BUSY",
	    "MESH_TX_ABORTED",
	    "MESH_TX_EXPIRED",
	    "MESH_TX_MANIFEST_MISMATCH",
	    "MESH_COMMIT_UNKNOWN",
	    "MESH_OVERLOADED",
	    "MESH_NOT_READY",
	    "MESH_BAD_SIGNATURE",
	    "MESH_MALFORMED",
	    "MESH_MISROUTED",
	    "MESH_LOOP",
	    "MESH_TTL_EXCEEDED",
	    "MESH_STREAM_ABORTED",
	    "MESH_PAYLOAD_TOO_LARGE",
	    "MESH_UNSUPPORTED_KIND",
	    "MESH_PAIR_INVALID",
	    "MESH_PAIR_EXPIRED",
	    "MESH_PAIR_EXHAUSTED",
	    "MESH_PAIR_CONFLICT",
	    "MESH_PAIR_REJECTED",
	    "MESH_PAIR_UNKNOWN",
	    "MESH_UNSUPPORTED_RETURNING",
	    "MESH_UNSUPPORTED_MERGE",
	    "MESH_TLS_CONFIG_MISSING",
	    "MESH_DNS_AUTH_REQUIRED",
	    "MESH_TUNNEL_EXTENSION_MISSING",
	    "MESH_VIZ_EXTENSION_MISSING",
	    "MESH_UNKNOWN_NODE",
	    "Transferred a partial file",
	    "Constraint Error",
	};
	for (const char *tag : kDeterministicTags) {
		if (err.find(tag) != std::string::npos) {
			return true;
		}
	}
	return false;
}

/// Returns true iff `err` is a recognized remote mesh error where the direct pooled session to the
/// immediate next hop is still healthy and should NOT be detached/recycled (includes
/// `MESH_OWNER_UNREACHABLE`, `MESH_LINK_DOWN`, and `MESH_NO_LINK`, where a relay reported an
/// unreachable downstream hop while the direct relay link stays healthy, yet outer route failover
/// may still try an alternate route). Excludes bare truncated transfers (`Transferred a partial file`)
/// unaccompanied by a structured `MESH_*` tag so the broken pooled connection is recycled (F2).
inline bool IsSlotPreservingRemoteMeshError(const std::string &err) {
	if (err.find("MESH_OWNER_UNREACHABLE") != std::string::npos || err.find("MESH_LINK_DOWN") != std::string::npos ||
	    err.find("MESH_NO_LINK") != std::string::npos) {
		return true;
	}
	if (err.find("Transferred a partial file") != std::string::npos && err.find("MESH_") == std::string::npos) {
		return false;
	}
	return HasRecognizedDeterministicMeshTag(err);
}

/// Pure retryable transport-error text matcher shared by `ClassifyPooledQuackError` and `IsRetryableMeshTransportError`.
inline bool IsRetryableTransportErrorText(const std::string &err) {
	if (HasRecognizedDeterministicMeshTag(err)) {
		return false;
	}
	static constexpr const char *kTransportMarkers[] = {
	    "MESH_OWNER_UNREACHABLE",
	    "MESH_LINK_DOWN",
	    "MESH_NO_LINK",
	    "MESH_DEADLINE",
	    "IO Error",
	    "Could not connect",
	    "Connection refused",
	    "Connection reset",
	    "Broken pipe",
	    "Empty reply",
	    "Invalid connection id",
	    "DETACH and ATTACH again",
	    "invalidated its database",
	    "Connection heartbeat lease expired",
	    "superseded by a new query",
	    "timed out",
	    "Timeout",
	};
	for (const char *marker : kTransportMarkers) {
		if (err.find(marker) != std::string::npos) {
			return true;
		}
	}
	return false;
}

/// Classifies an error returned by `quack_query_by_name` on a pooled slot:
/// 1. Recognized deterministic `MESH_*` tags and `MESH_OWNER_UNREACHABLE` ALWAYS return `Deterministic`
///    first (never confused with bare `"does not exist"` on a missing-table `MESH_QUERY_ERROR`, and
///    never needlessly recycling a healthy relay slot on downstream `MESH_OWNER_UNREACHABLE`).
/// 2. Session-fatal `quack` errors (`Invalid connection id`, `DETACH and ATTACH again`,
///    `invalidated its database`, `Connection heartbeat lease expired`, reused-slot `Authorization failed`,
///    or `"does not exist"` accompanied by `slot_catalog_alias`) return `StaleSession`.
/// 3. Retryable link/network/timeout errors return `Transport`.
/// 4. Untagged unknown errors return `Deterministic` (callers check `IsSlotPreservingRemoteMeshError`
///    and defensively mark the slot unhealthy while surfacing `err_out` without blind duplicate execution).
inline PooledQuackErrorKind ClassifyPooledQuackError(const std::string &err, const std::string &slot_catalog_alias,
                                                     bool reused_existing_slot = true) {
	if (IsSlotPreservingRemoteMeshError(err)) {
		return PooledQuackErrorKind::Deterministic;
	}
	if (err.find("Invalid connection id") != std::string::npos ||
	    err.find("DETACH and ATTACH again") != std::string::npos ||
	    err.find("invalidated its database") != std::string::npos ||
	    err.find("Connection heartbeat lease expired") != std::string::npos ||
	    (reused_existing_slot && err.find("Authorization failed") != std::string::npos) ||
	    (!slot_catalog_alias.empty() && err.find(slot_catalog_alias) != std::string::npos &&
	     err.find("does not exist") != std::string::npos)) {
		return PooledQuackErrorKind::StaleSession;
	}
	if (IsRetryableTransportErrorText(err)) {
		return PooledQuackErrorKind::Transport;
	}
	return PooledQuackErrorKind::Deterministic;
}

// ---------------------------------------------------------------------------
// Exponential Negative Backoff Cache for Failed ATTACH (M5)
// ---------------------------------------------------------------------------

inline uint64_t HashTokenFnv1a64(const std::string &token) {
	uint64_t h = 14695981039346656037ULL;
	for (unsigned char c : token) {
		h ^= static_cast<uint64_t>(c);
		h *= 1099511628211ULL;
	}
	return h;
}

struct AttachBackoffKey {
	std::string peer_id;
	std::string uri;
	bool disable_ssl = true;
	uint64_t token_hash = 0;

	bool operator==(const AttachBackoffKey &o) const {
		return peer_id == o.peer_id && uri == o.uri && disable_ssl == o.disable_ssl && token_hash == o.token_hash;
	}
};

struct AttachBackoffKeyHash {
	size_t operator()(const AttachBackoffKey &k) const {
		size_t h = std::hash<std::string>{}(k.peer_id);
		h ^= std::hash<std::string>{}(k.uri) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
		h ^= std::hash<bool>{}(k.disable_ssl) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
		h ^= std::hash<uint64_t>{}(k.token_hash) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
		return h;
	}
};

class AttachFailureBackoffCache {
public:
	static constexpr int64_t kInitialBackoffMs = 2000;
	static constexpr int64_t kMaxBackoffMs = 30000;
	static constexpr size_t kMaxEntries = 1024;

	bool IsBlocked(const AttachBackoffKey &key, int64_t now_ms) const {
		std::lock_guard<std::mutex> guard(mu_);
		auto it = entries_.find(key);
		if (it == entries_.end()) {
			return false;
		}
		return now_ms < it->second.blocked_until_ms;
	}

	int64_t RecordFailure(const AttachBackoffKey &key, int64_t now_ms) {
		std::lock_guard<std::mutex> guard(mu_);
		auto it = entries_.find(key);
		if (it == entries_.end()) {
			if (entries_.size() >= kMaxEntries) {
				EvictLocked(now_ms);
			}
			Entry e;
			e.failures = 1;
			e.blocked_until_ms = now_ms + kInitialBackoffMs;
			entries_.emplace(key, e);
			return kInitialBackoffMs;
		}
		it->second.failures = std::min<uint32_t>(it->second.failures + 1, 16);
		const uint32_t shift = std::min<uint32_t>(it->second.failures - 1, 4);
		const int64_t backoff_ms = std::min<int64_t>(kMaxBackoffMs, kInitialBackoffMs << shift);
		it->second.blocked_until_ms = now_ms + backoff_ms;
		return backoff_ms;
	}

	void RecordSuccess(const AttachBackoffKey &key) {
		std::lock_guard<std::mutex> guard(mu_);
		entries_.erase(key);
	}

	void ClearPeer(const std::string &peer_id) {
		std::lock_guard<std::mutex> guard(mu_);
		for (auto it = entries_.begin(); it != entries_.end();) {
			if (it->first.peer_id == peer_id) {
				it = entries_.erase(it);
			} else {
				++it;
			}
		}
	}

	void ClearAll() {
		std::lock_guard<std::mutex> guard(mu_);
		entries_.clear();
	}

	size_t Size() const {
		std::lock_guard<std::mutex> guard(mu_);
		return entries_.size();
	}

private:
	struct Entry {
		uint32_t failures = 0;
		int64_t blocked_until_ms = 0;
	};

	void EvictLocked(int64_t now_ms) {
		for (auto it = entries_.begin(); it != entries_.end();) {
			if (now_ms >= it->second.blocked_until_ms) {
				it = entries_.erase(it);
			} else {
				++it;
			}
		}
		if (entries_.size() >= kMaxEntries && !entries_.empty()) {
			auto oldest = entries_.begin();
			for (auto it = entries_.begin(); it != entries_.end(); ++it) {
				if (it->second.blocked_until_ms < oldest->second.blocked_until_ms) {
					oldest = it;
				}
			}
			entries_.erase(oldest);
		}
	}

	mutable std::mutex mu_;
	std::unordered_map<AttachBackoffKey, Entry, AttachBackoffKeyHash> entries_;
};

// ---------------------------------------------------------------------------
// Per-Peer Slot Lease Tracker (H4 per-slot ddl_mu + L3 peer generations)
// ---------------------------------------------------------------------------

struct PoolSlotRecord {
	uint64_t slot_id = 0;
	std::string peer_id;
	std::string catalog_name;
	std::string secret_name;
	std::string uri;
	bool disable_ssl = true;
	std::string token;
	bool attached = false;
	/// R3-8: Track incomplete DETACH/DROP SECRET cleanup separately from `attached` so a
	/// timed-out retired slot still queues background cleanup on release instead of leaking.
	bool needs_cleanup = false;
	bool in_use = false;
	bool unhealthy = false;
	bool retired = false;
	/// Per-slot DDL mutex (H4): isolates remote ATTACH/DETACH I/O to this single slot so
	/// a hung/blackholed peer never blocks cold slots, eviction, or shutdown for other peers.
	std::mutex ddl_mu;
};

struct AcquiredSlot {
	std::shared_ptr<PoolSlotRecord> slot;
	bool needs_detach_before_attach = false;
	bool needs_attach = false;
};

class PeerSlotTable {
public:
	static constexpr size_t kMaxSlotsPerPeer = 64;

	uint64_t PeerGeneration(const std::string &peer_id) const {
		std::lock_guard<std::mutex> guard(mu_);
		auto it = peer_generations_.find(peer_id);
		return it == peer_generations_.end() ? 0 : it->second;
	}

	bool Acquire(const std::string &peer_id, const std::string &uri, bool disable_ssl, const std::string &token,
	             uint64_t pool_size, AcquiredSlot &out) {
		return AcquireInternal(peer_id, uri, disable_ssl, token, pool_size, /*check_gen=*/false, 0, out);
	}

	/// L3: Generation-checked acquire so a caller racing with `EvictPeer(peer_id)` cannot recreate
	/// a slot with pre-eviction `(uri, token)`.
	bool AcquireWithGeneration(const std::string &peer_id, const std::string &uri, bool disable_ssl,
	                           const std::string &token, uint64_t pool_size, uint64_t expected_generation,
	                           AcquiredSlot &out) {
		return AcquireInternal(peer_id, uri, disable_ssl, token, pool_size, /*check_gen=*/true, expected_generation,
		                       out);
	}

	void MarkAttached(const std::shared_ptr<PoolSlotRecord> &slot, const std::string &uri, bool disable_ssl,
	                  const std::string &token) {
		if (!slot) {
			return;
		}
		std::lock_guard<std::mutex> guard(mu_);
		slot->uri = uri;
		slot->disable_ssl = disable_ssl;
		slot->token = token;
		slot->attached = true;
		slot->needs_cleanup = true;
		slot->unhealthy = false;
	}

	void MarkDetached(const std::shared_ptr<PoolSlotRecord> &slot, bool cleanup_completed = true) {
		if (!slot) {
			return;
		}
		std::lock_guard<std::mutex> guard(mu_);
		slot->attached = false;
		slot->needs_cleanup = !cleanup_completed;
	}

	/// Two-phase release: keeps `slot->in_use = true` while caller detaches an unhealthy/retired catalog
	/// so no other thread can race onto the same catalog during `DETACH`.
	bool PrepareRelease(const std::shared_ptr<PoolSlotRecord> &slot, bool mark_unhealthy,
	                    bool *is_retired_out = nullptr) {
		if (!slot) {
			if (is_retired_out) {
				*is_retired_out = false;
			}
			return false;
		}
		std::lock_guard<std::mutex> guard(mu_);
		if (mark_unhealthy) {
			slot->unhealthy = true;
		}
		if (is_retired_out) {
			*is_retired_out = slot->retired;
		}
		return (slot->unhealthy || slot->retired) && (slot->attached || slot->needs_cleanup);
	}

	/// Completes release of `slot`. Returns true if `EvictPeer`/`Shutdown` concurrently retired the
	/// slot while it was still attached or dirty between `PrepareRelease` and `CompleteRelease` (F3),
	/// transferring final cleanup ownership to the caller.
	bool CompleteRelease(const std::shared_ptr<PoolSlotRecord> &slot, bool detached, bool cleanup_completed = true) {
		if (!slot) {
			return false;
		}
		std::lock_guard<std::mutex> guard(mu_);
		if (detached) {
			slot->attached = false;
			slot->needs_cleanup = !cleanup_completed;
		}
		bool late_retired_detach = false;
		if (slot->retired && (slot->attached || slot->needs_cleanup)) {
			slot->attached = false;
			slot->needs_cleanup = false;
			late_retired_detach = true;
		}
		if (slot->in_use) {
			slot->in_use = false;
			if (active_leases_ > 0) {
				--active_leases_;
			}
		}
		return late_retired_detach;
	}

	/// Retires all slots for `peer_id` and bumps its monotonic generation counter (L3).
	/// Returns idle attached/dirty slots to detach immediately; in-use slots stay marked `retired`
	/// and detach themselves in `PrepareRelease`.
	std::vector<std::shared_ptr<PoolSlotRecord>> EvictPeer(const std::string &peer_id) {
		std::vector<std::shared_ptr<PoolSlotRecord>> to_detach;
		std::lock_guard<std::mutex> guard(mu_);
		++peer_generations_[peer_id];
		auto it = peers_.find(peer_id);
		if (it == peers_.end()) {
			return to_detach;
		}
		for (auto &s : it->second) {
			s->retired = true;
			if (!s->in_use && (s->attached || s->needs_cleanup)) {
				to_detach.push_back(s);
			}
		}
		peers_.erase(it);
		return to_detach;
	}

	/// Retires all slots across all peers and refuses future acquires. Returns idle attached/dirty slots to detach.
	std::vector<std::shared_ptr<PoolSlotRecord>> Shutdown() {
		std::vector<std::shared_ptr<PoolSlotRecord>> to_detach;
		std::lock_guard<std::mutex> guard(mu_);
		shutdown_ = true;
		for (auto &kv : peers_) {
			++peer_generations_[kv.first];
			for (auto &s : kv.second) {
				s->retired = true;
				if (!s->in_use && (s->attached || s->needs_cleanup)) {
					to_detach.push_back(s);
				}
			}
		}
		peers_.clear();
		return to_detach;
	}

	size_t ActiveLeaseCount() const {
		std::lock_guard<std::mutex> guard(mu_);
		return active_leases_;
	}

	size_t AttachedSlotCount(const std::string &peer_id) const {
		std::lock_guard<std::mutex> guard(mu_);
		auto it = peers_.find(peer_id);
		if (it == peers_.end()) {
			return 0;
		}
		size_t cnt = 0;
		for (const auto &s : it->second) {
			if (s->attached && !s->retired) {
				++cnt;
			}
		}
		return cnt;
	}

private:
	bool AcquireInternal(const std::string &peer_id, const std::string &uri, bool disable_ssl, const std::string &token,
	                     uint64_t pool_size, bool check_gen, uint64_t expected_gen, AcquiredSlot &out) {
		out = AcquiredSlot{};
		if (pool_size == 0 || peer_id.empty() || uri.empty()) {
			return false;
		}
		const size_t cap = std::min<size_t>(static_cast<size_t>(pool_size), kMaxSlotsPerPeer);
		std::lock_guard<std::mutex> guard(mu_);
		if (shutdown_) {
			return false;
		}
		if (check_gen) {
			auto git = peer_generations_.find(peer_id);
			const uint64_t cur_gen = git == peer_generations_.end() ? 0 : git->second;
			if (cur_gen != expected_gen) {
				return false;
			}
		}
		auto &slots = peers_[peer_id];
		size_t active_for_peer = 0;
		for (const auto &s : slots) {
			if (s->in_use && !s->retired) {
				++active_for_peer;
			}
		}
		if (active_for_peer >= cap) {
			return false;
		}

		// Pass 1: prefer an already-attached, healthy idle slot matching (uri, disable_ssl, token).
		for (auto &s : slots) {
			if (!s->in_use && !s->retired && s->attached && !s->unhealthy && s->uri == uri &&
			    s->disable_ssl == disable_ssl && s->token == token) {
				s->in_use = true;
				++active_leases_;
				out.slot = s;
				out.needs_detach_before_attach = false;
				out.needs_attach = false;
				return true;
			}
		}

		// Pass 2: reuse any other idle slot (unattached, unhealthy, or stale endpoint/token).
		for (auto &s : slots) {
			if (!s->in_use && !s->retired) {
				s->in_use = true;
				s->unhealthy = false;
				++active_leases_;
				out.slot = s;
				out.needs_detach_before_attach = s->attached || s->needs_cleanup;
				out.needs_attach = true;
				return true;
			}
		}

		// Pass 3: lazily allocate a new slot up to `cap`.
		if (slots.size() >= cap) {
			return false;
		}
		auto rec = std::make_shared<PoolSlotRecord>();
		rec->slot_id = next_slot_id_++;
		rec->peer_id = peer_id;
		rec->catalog_name = "__qm_p_" + std::to_string(rec->slot_id);
		rec->secret_name = "__qm_s_" + std::to_string(rec->slot_id);
		rec->in_use = true;
		slots.push_back(rec);
		++active_leases_;
		out.slot = std::move(rec);
		out.needs_detach_before_attach = false;
		out.needs_attach = true;
		return true;
	}

	mutable std::mutex mu_;
	uint64_t next_slot_id_ = 1;
	size_t active_leases_ = 0;
	bool shutdown_ = false;
	std::unordered_map<std::string, uint64_t> peer_generations_;
	std::unordered_map<std::string, std::vector<std::shared_ptr<PoolSlotRecord>>> peers_;
};

} // namespace quack_mesh

#if __has_include("duckdb/main/connection.hpp")

#include "duckdb/common/string.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/query_result.hpp"

namespace duckdb {

class DatabaseInstance;
struct MeshInstanceState;

/// Holds a live pooled query execution on a hidden `ATTACH ... (TYPE quack)` catalog.
/// Destruction order is strictly `res` -> `conn` -> `lease` so the slot is never returned
/// to the pool (and the hidden `DuckDB` instance is never destroyed) while `res` or `conn` is live.
/// Callers that unpack `conn`, `res`, `lease` into their own state struct MUST destroy `res` and `conn`
/// BEFORE dropping `lease`.
struct PooledTransportResult {
	unique_ptr<Connection> conn;
	unique_ptr<QueryResult> res;
	std::shared_ptr<void> lease;

	PooledTransportResult() = default;
	PooledTransportResult(PooledTransportResult &&) noexcept = default;
	PooledTransportResult &operator=(PooledTransportResult &&other) noexcept {
		if (this != &other) {
			Reset();
			conn = std::move(other.conn);
			res = std::move(other.res);
			lease = std::move(other.lease);
		}
		return *this;
	}
	PooledTransportResult(const PooledTransportResult &) = delete;
	PooledTransportResult &operator=(const PooledTransportResult &) = delete;

	void Reset() noexcept {
		res.reset();
		conn.reset();
		lease.reset();
	}

	~PooledTransportResult() {
		Reset();
	}
};

/// Explicit `owner_db` overload (H2): attempts to submit `inner_sql` over a pooled persistent TCP
/// keep-alive `quack` catalog for `peer_id`, respecting `owner_db`'s `enable_external_access`,
/// TLS/proxy/secret policies, and streaming settings.
///
/// 3-way contract:
/// - Returns `true` (`out.conn != nullptr && out.res != nullptr`, `err_out.empty()`):
///   Query submitted cleanly via pooled slot; stream from `out.res` and keep `out.lease` alive until done.
///   On subsequent streaming transport errors, call `MarkPooledLeaseUnhealthy(out.lease)`.
/// - Returns `false` with `err_out.empty()`:
///   Pool declined (disabled, uninitialized, `quack_oauth`, `host_connection_marker`, custom TLS/CA/proxy/secret,
///   all `pool_size` slots currently leased, negative ATTACH backoff active, hidden `quack` unavailable, or `ATTACH` failed).
///   Caller MUST fall back seamlessly to ephemeral `quack_query(...)`.
/// - Returns `false` with `!err_out.empty()`:
///   Query executed on the remote peer (or hit `MESH_DEADLINE`) and failed with `err_out`;
///   caller MUST surface `err_out` rather than silently re-executing via `quack_query(...)`.
bool TrySubmitPooledQuackQuery(DatabaseInstance &owner_db, MeshInstanceState &state, const string &peer_id,
                               const string &uri, bool disable_ssl, const string &token, const string &inner_sql,
                               int64_t timeout_ms, uint64_t pool_size, PooledTransportResult &out, string &err_out);

/// Convenience overload delegating to `TrySubmitPooledQuackQuery(*state.owner_db, ...)` when `state.owner_db != nullptr`
/// (returns `false` with empty `err_out` if `state.owner_db == nullptr`).
bool TrySubmitPooledQuackQuery(MeshInstanceState &state, const string &peer_id, const string &uri, bool disable_ssl,
                               const string &token, const string &inner_sql, int64_t timeout_ms, uint64_t pool_size,
                               PooledTransportResult &out, string &err_out);

/// Marks the pooled slot associated with `lease` unhealthy so it will be detached & recreated on release.
void MarkPooledLeaseUnhealthy(const std::shared_ptr<void> &lease);

/// Evicts all pooled catalogs & negative ATTACH cache entries for `peer_id` on `state`
/// (called on `mesh_link_drop` / `mesh_revoke` / `mesh_link_add` / gossiped revocations).
void EvictTransportPoolPeer(const MeshInstanceState &state, const string &peer_id);

/// Shuts down and removes the transport pool associated with `state` (called on `mesh_down` / destructor).
void ShutdownTransportPool(const MeshInstanceState &state);

/// Diagnostic helper (primarily for tests): returns true iff a transport pool entry currently exists for `state`.
bool HasActiveTransportPool(const MeshInstanceState &state);

/// Diagnostic helper (primarily for tests): returns attached slot count for `peer_id` on `state`.
size_t GetTransportPoolAttachedSlotCount(const MeshInstanceState &state, const string &peer_id);

} // namespace duckdb

#endif // __has_include("duckdb/main/connection.hpp")
