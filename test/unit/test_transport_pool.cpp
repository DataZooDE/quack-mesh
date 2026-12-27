#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/transport_pool.hpp"

#include <atomic>
#include <chrono>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace quack_mesh;

TEST_CASE("IsAllowedQuackAttachIntrospectionQuery accepts exact ATTACH introspection queries and rejects all others",
          "[transport_pool][authz]") {
	// Verbatim Query 1 emitted by quack ATTACH (TYPE quack)
	const std::string q1_verbatim =
	    "\nWITH RECURSIVE schema_tree AS (\n"
	    "\tSELECT oid, database_name, [schema_name] AS schema_path\n"
	    "\tFROM duckdb_schemas()\n"
	    "\tWHERE parent_schema_oid IS NULL\n"
	    "\tUNION ALL\n"
	    "\tSELECT nested.oid, nested.database_name, list_append(parent.schema_path, nested.schema_name)\n"
	    "\tFROM duckdb_schemas() nested\n"
	    "\tJOIN schema_tree parent ON nested.parent_schema_oid = parent.oid\n"
	    ")\n"
	    "SELECT oid, database_name, schema_path, current_database()\n"
	    "FROM schema_tree\n"
	    "WHERE database_name NOT IN ('system', 'temp')\n"
	    "ORDER BY (database_name = current_database()) DESC, database_name, length(schema_path), schema_path\n\t";

	// Compact single-line whitespace variant of Query 1
	const std::string q1_compact =
	    "WITH RECURSIVE schema_tree AS (SELECT oid, database_name, [schema_name] AS schema_path "
	    "FROM duckdb_schemas() WHERE parent_schema_oid IS NULL UNION ALL "
	    "SELECT nested.oid, nested.database_name, list_append(parent.schema_path, nested.schema_name) "
	    "FROM duckdb_schemas() nested JOIN schema_tree parent ON nested.parent_schema_oid = parent.oid) "
	    "SELECT oid, database_name, schema_path, current_database() FROM schema_tree "
	    "WHERE database_name NOT IN ('system', 'temp') "
	    "ORDER BY (database_name = current_database()) DESC, database_name, length(schema_path), schema_path";

	// Verbatim Query 2 emitted by quack ATTACH (TYPE quack)
	const std::string q2_verbatim =
	    "\nSELECT schema_oid, sql, 'table'\n"
	    "FROM duckdb_tables()\n"
	    "UNION ALL\n"
	    "SELECT schema_oid, view_name, 'view'\n"
	    "FROM duckdb_views()\n\t";

	const std::string q2_compact =
	    "SELECT schema_oid, sql, 'table' FROM duckdb_tables() UNION ALL SELECT schema_oid, view_name, 'view' FROM duckdb_views()";

	REQUIRE(IsAllowedQuackAttachIntrospectionQuery(q1_verbatim));
	REQUIRE(IsAllowedQuackAttachIntrospectionQuery(q1_compact));
	REQUIRE(IsAllowedQuackAttachIntrospectionQuery(q2_verbatim));
	REQUIRE(IsAllowedQuackAttachIntrospectionQuery(q2_compact));

	// Arbitrary SQL and injection attempts MUST be rejected
	const std::vector<std::string> rejected = {
	    "",
	    "   \t\n  ",
	    "SELECT 1",
	    "SELECT * FROM main.t",
	    "SELECT * FROM duckdb_tables()",
	    "SELECT * FROM duckdb_schemas()",
	    "SELECT * FROM duckdb_views()",
	    "SELECT * FROM duckdb_secrets()",
	    "SELECT schema_oid, sql, 'table' FROM duckdb_tables()",
	    q2_compact + ";",
	    q2_compact + "; SELECT 1",
	    q2_compact + " UNION ALL SELECT 1, secret, 'x' FROM duckdb_secrets()",
	    "SELECT schema_oid, sql, 'table' FROM duckdb_tables() WHERE 1=1 UNION ALL SELECT schema_oid, view_name, 'view' FROM duckdb_views()",
	    "/* comment */ " + q2_compact,
	    q2_compact + " -- trailing comment",
	    q1_compact + ";",
	    q1_compact + " LIMIT 10",
	    "WITH RECURSIVE schema_tree AS (SELECT oid, database_name, [schema_name] AS schema_path FROM duckdb_schemas()) SELECT * FROM schema_tree",
	    "SELECT * FROM mesh_exec('abc')",
	};
	for (const auto &sql : rejected) {
		INFO("Expected rejection for SQL: " << sql);
		REQUIRE_FALSE(IsAllowedQuackAttachIntrospectionQuery(sql));
	}

	// Embedded NUL byte MUST be rejected
	std::string with_nul = q2_compact;
	with_nul.push_back('\0');
	REQUIRE_FALSE(IsAllowedQuackAttachIntrospectionQuery(with_nul));
}

TEST_CASE("ClassifyPooledQuackError separates deterministic MESH_* errors, session-fatal quack errors, and transport errors (H3 + M3)",
          "[transport_pool][errors]") {
	// M3: MESH_QUERY_ERROR containing "does not exist" MUST classify as Deterministic (never StaleSession/Transport!)
	const std::string missing_tbl = "Invalid Input Error: MESH_QUERY_ERROR: Catalog Error: Table with name t does not exist!";
	REQUIRE(HasRecognizedDeterministicMeshTag(missing_tbl));
	REQUIRE(ClassifyPooledQuackError(missing_tbl, "__qm_p_3", true) == PooledQuackErrorKind::Deterministic);
	REQUIRE(ClassifyPooledQuackError(missing_tbl, "__qm_p_3", false) == PooledQuackErrorKind::Deterministic);

	// All recognized deterministic MESH_* tags always classify as Deterministic even if they contain transport words
	const std::vector<std::string> deterministic_msgs = {
	    "MESH_QUERY_ERROR: Table foo does not exist (IO Error)",
	    "MESH_WRITE_ERROR: Table foo does not exist",
	    "MESH_AUTHZ_DENIED: Authorization failed for table",
	    "MESH_AUTHN_FAILED: token invalid",
	    "MESH_REVOKED: peer revoked",
	    "MESH_WRITE_DENIED: writes disabled",
	    "MESH_MULTI_NODE_WRITE: second remote node",
	    "MESH_SCHEMA_CHANGED: schema mismatch",
	    "MESH_TX_NOT_FOUND: transaction does not exist",
	    "MESH_TX_BUSY: stream revoked by concurrent tx op",
	    "MESH_TX_ABORTED: aborted",
	    "MESH_TX_EXPIRED: lease expired",
	    "MESH_TX_MANIFEST_MISMATCH: hash mismatch",
	    "MESH_COMMIT_UNKNOWN: commit outcome uncertain",
	    "MESH_OVERLOADED: max active txs reached",
	    "MESH_NOT_READY: node not initialized",
	    "MESH_BAD_SIGNATURE: invalid ed25519 signature",
	    "MESH_MALFORMED: bad envelope",
	    "MESH_MISROUTED: wrong hop",
	    "MESH_LOOP: routing loop",
	    "MESH_TTL_EXCEEDED: max hops exceeded",
	    "MESH_STREAM_ABORTED: mid-stream IO Error",
	    "MESH_PAYLOAD_TOO_LARGE: envelope exceeded limit",
	    "MESH_UNSUPPORTED_KIND: unsupported rpc",
	    "MESH_PAIR_INVALID: invalid invite",
	    "MESH_PAIR_EXPIRED: invite expired",
	    "MESH_PAIR_EXHAUSTED: invite exhausted",
	    "MESH_PAIR_CONFLICT: invite conflict",
	    "MESH_PAIR_REJECTED: pairing rejected",
	    "MESH_PAIR_UNKNOWN: unknown pending peer",
	    "MESH_UNSUPPORTED_RETURNING: returning not supported",
	    "MESH_UNSUPPORTED_MERGE: merge not supported",
	    "MESH_TLS_CONFIG_MISSING: missing cert",
	    "MESH_DNS_AUTH_REQUIRED: missing trust config",
	    "MESH_TUNNEL_EXTENSION_MISSING: extension not loaded",
	    "MESH_VIZ_EXTENSION_MISSING: extension not loaded",
	    "MESH_UNKNOWN_NODE: peer not found",
	    "Constraint Error: Duplicate key",
	};
	for (const auto &msg : deterministic_msgs) {
		INFO("Checking deterministic error: " << msg);
		REQUIRE(HasRecognizedDeterministicMeshTag(msg));
		REQUIRE(IsSlotPreservingRemoteMeshError(msg));
		REQUIRE(ClassifyPooledQuackError(msg, "__qm_p_3", true) == PooledQuackErrorKind::Deterministic);
		REQUIRE_FALSE(IsRetryableTransportErrorText(msg));
	}

	// L2 (F6): MESH_OWNER_UNREACHABLE from a relay keeps the healthy relay slot (Deterministic +
	// IsSlotPreservingRemoteMeshError) while still allowing outer route failover (IsRetryableTransportErrorText).
	const std::string relay_unreachable = "MESH_OWNER_UNREACHABLE(plant_17): IO Error: Could not connect";
	REQUIRE_FALSE(HasRecognizedDeterministicMeshTag(relay_unreachable));
	REQUIRE(IsSlotPreservingRemoteMeshError(relay_unreachable));
	REQUIRE(ClassifyPooledQuackError(relay_unreachable, "__qm_p_3", true) == PooledQuackErrorKind::Deterministic);
	REQUIRE(IsRetryableTransportErrorText(relay_unreachable));
	REQUIRE(IsRetryableTransportErrorText("MESH_OWNER_UNREACHABLE: no route to dest"));

	// R3-6: Relay MESH_LINK_DOWN / MESH_NO_LINK also preserve the healthy relay slot while remaining
	// retryable for outer route failover.
	const std::string relay_link_down = "MESH_LINK_DOWN(relay->owner): IO Error: Connection refused";
	REQUIRE_FALSE(HasRecognizedDeterministicMeshTag(relay_link_down));
	REQUIRE(IsSlotPreservingRemoteMeshError(relay_link_down));
	REQUIRE(ClassifyPooledQuackError(relay_link_down, "__qm_p_3", true) == PooledQuackErrorKind::Deterministic);
	REQUIRE(IsRetryableTransportErrorText(relay_link_down));

	const std::string relay_no_link = "MESH_NO_LINK: no active link from 'relay' to 'owner'";
	REQUIRE_FALSE(HasRecognizedDeterministicMeshTag(relay_no_link));
	REQUIRE(IsSlotPreservingRemoteMeshError(relay_no_link));
	REQUIRE(ClassifyPooledQuackError(relay_no_link, "__qm_p_3", true) == PooledQuackErrorKind::Deterministic);
	REQUIRE(IsRetryableTransportErrorText(relay_no_link));

	// F2: Bare truncated HTTP transfer ("Transferred a partial file") is deterministic (never blindly retried),
	// but MUST NOT be treated as slot-preserving so the broken pooled connection is recycled.
	const std::string partial_file = "IO Error: Transferred a partial file";
	REQUIRE(HasRecognizedDeterministicMeshTag(partial_file));
	REQUIRE_FALSE(IsSlotPreservingRemoteMeshError(partial_file));
	REQUIRE(ClassifyPooledQuackError(partial_file, "__qm_p_3", true) == PooledQuackErrorKind::Deterministic);
	REQUIRE_FALSE(IsRetryableTransportErrorText(partial_file));

	// H3: Session-fatal quack errors classify as StaleSession
	const std::string invalidated_db =
	    "IO Error: Remote server invalidated its database, so this attached database is gone with it. Please DETACH and ATTACH again.";
	REQUIRE(ClassifyPooledQuackError(invalidated_db, "__qm_p_3", true) == PooledQuackErrorKind::StaleSession);
	REQUIRE(ClassifyPooledQuackError(invalidated_db, "__qm_p_3", false) == PooledQuackErrorKind::StaleSession);

	const std::string hb_expired = "Connection heartbeat lease expired; please reconnect";
	REQUIRE(ClassifyPooledQuackError(hb_expired, "__qm_p_3", true) == PooledQuackErrorKind::StaleSession);

	const std::string invalid_conn = "Invalid Input Error: Invalid connection id 'abc'";
	REQUIRE(ClassifyPooledQuackError(invalid_conn, "__qm_p_3", true) == PooledQuackErrorKind::StaleSession);

	// M3: "does not exist" classifies as StaleSession ONLY when accompanied by this slot's catalog alias
	REQUIRE(ClassifyPooledQuackError("Catalog \"__qm_p_3\" does not exist!", "__qm_p_3", true) ==
	        PooledQuackErrorKind::StaleSession);
	REQUIRE(ClassifyPooledQuackError("Catalog \"__qm_p_9\" does not exist!", "__qm_p_3", true) ==
	        PooledQuackErrorKind::Deterministic);
	REQUIRE(ClassifyPooledQuackError("Table with name foo does not exist!", "__qm_p_3", true) ==
	        PooledQuackErrorKind::Deterministic);

	// Reused-slot "Authorization failed" -> StaleSession; fresh-slot -> Deterministic (surface, don't retry loop)
	REQUIRE(ClassifyPooledQuackError("Invalid Input Error: Authorization failed", "__qm_p_3", true) ==
	        PooledQuackErrorKind::StaleSession);
	REQUIRE(ClassifyPooledQuackError("Invalid Input Error: Authorization failed", "__qm_p_3", false) ==
	        PooledQuackErrorKind::Deterministic);

	// Transport errors
	REQUIRE(ClassifyPooledQuackError("IO Error: Could not connect to server", "__qm_p_3", true) ==
	        PooledQuackErrorKind::Transport);
	REQUIRE(ClassifyPooledQuackError("Connection reset by peer", "__qm_p_3", true) ==
	        PooledQuackErrorKind::Transport);
	REQUIRE(ClassifyPooledQuackError("Query was superseded by a new query", "__qm_p_3", true) ==
	        PooledQuackErrorKind::Transport);

	// H3 default guard: untagged unknown error -> Deterministic with HasRecognizedDeterministicMeshTag == false
	// (signals TrySubmit to mark slot unhealthy defensively while surfacing err_out without duplicate execution)
	const std::string unknown_untagged = "Quack internal protocol state corrupted";
	REQUIRE_FALSE(HasRecognizedDeterministicMeshTag(unknown_untagged));
	REQUIRE(ClassifyPooledQuackError(unknown_untagged, "__qm_p_3", true) == PooledQuackErrorKind::Deterministic);
}

TEST_CASE("AttachFailureBackoffCache applies exponential backoff, caps at 30s, and clears on success/evict (M5)",
          "[transport_pool][backoff]") {
	AttachFailureBackoffCache cache;
	const AttachBackoffKey k1{"peer_a", "quack:127.0.0.1:9494", true, HashTokenFnv1a64("tok1")};
	const AttachBackoffKey k2{"peer_a", "quack:127.0.0.1:9494", true, HashTokenFnv1a64("tok2")};
	const AttachBackoffKey k_other{"peer_b", "quack:127.0.0.1:9495", true, HashTokenFnv1a64("tok1")};

	int64_t now = 100000;
	REQUIRE_FALSE(cache.IsBlocked(k1, now));

	// Simulate 10 rapid queries against a peer rejecting ATTACH: only 1 ATTACH occurs, next 9 are blocked!
	int attach_attempts = 0;
	for (int i = 0; i < 10; ++i) {
		if (!cache.IsBlocked(k1, now + i * 50)) {
			++attach_attempts;
			REQUIRE(cache.RecordFailure(k1, now + i * 50) == 2000);
		}
	}
	REQUIRE(attach_attempts == 1);
	// Different token or different peer is NOT blocked
	REQUIRE_FALSE(cache.IsBlocked(k2, now));
	REQUIRE_FALSE(cache.IsBlocked(k_other, now));

	// Exponential growth: 2s -> 4s -> 8s -> 16s -> 30s -> 30s
	now += 2000;
	REQUIRE_FALSE(cache.IsBlocked(k1, now));
	REQUIRE(cache.RecordFailure(k1, now) == 4000);
	REQUIRE(cache.IsBlocked(k1, now + 3999));
	now += 4000;
	REQUIRE(cache.RecordFailure(k1, now) == 8000);
	now += 8000;
	REQUIRE(cache.RecordFailure(k1, now) == 16000);
	now += 16000;
	REQUIRE(cache.RecordFailure(k1, now) == 30000);
	now += 30000;
	REQUIRE(cache.RecordFailure(k1, now) == 30000);

	// ClearPeer clears all keys for peer_a while leaving peer_b intact
	cache.RecordFailure(k_other, now);
	cache.ClearPeer("peer_a");
	REQUIRE_FALSE(cache.IsBlocked(k1, now));
	REQUIRE(cache.IsBlocked(k_other, now));

	// RecordSuccess clears key
	cache.RecordSuccess(k_other);
	REQUIRE_FALSE(cache.IsBlocked(k_other, now));
	REQUIRE(cache.Size() == 0);

	// Bounded size enforcement
	for (size_t i = 0; i < AttachFailureBackoffCache::kMaxEntries + 50; ++i) {
		AttachBackoffKey ki{"p_" + std::to_string(i), "quack:127.0.0.1:9000", true, i};
		cache.RecordFailure(ki, now + static_cast<int64_t>(i));
	}
	REQUIRE(cache.Size() <= AttachFailureBackoffCache::kMaxEntries);
	cache.ClearAll();
	REQUIRE(cache.Size() == 0);
}

TEST_CASE("PeerSlotTable enforces sequential reuse, capacity fallback, generation fencing, live-lease shutdown, and unhealthy eviction",
          "[transport_pool][slots]") {
	PeerSlotTable table;

	// pool_size == 0 disables pooling
	AcquiredSlot disabled;
	REQUIRE_FALSE(table.Acquire("p1", "quack:127.0.0.1:9001", true, "tok1", 0, disabled));

	// First acquire creates slot needing attach
	AcquiredSlot a1;
	REQUIRE(table.Acquire("p1", "quack:127.0.0.1:9001", true, "tok1", 2, a1));
	REQUIRE(a1.slot != nullptr);
	REQUIRE(a1.needs_attach);
	REQUIRE_FALSE(a1.needs_detach_before_attach);
	const std::string cat1 = a1.slot->catalog_name;
	REQUIRE(cat1.rfind("__qm_p_", 0) == 0);
	table.MarkAttached(a1.slot, "quack:127.0.0.1:9001", true, "tok1");

	// Second concurrent acquire allocates a distinct slot up to pool_size=2
	AcquiredSlot a2;
	REQUIRE(table.Acquire("p1", "quack:127.0.0.1:9001", true, "tok1", 2, a2));
	REQUIRE(a2.slot != nullptr);
	REQUIRE(a2.slot->catalog_name != cat1);
	table.MarkAttached(a2.slot, "quack:127.0.0.1:9001", true, "tok1");
	REQUIRE(table.ActiveLeaseCount() == 2);

	// Third concurrent acquire returns false (caller falls back to ephemeral quack_query)
	AcquiredSlot a3;
	REQUIRE_FALSE(table.Acquire("p1", "quack:127.0.0.1:9001", true, "tok1", 2, a3));

	// Healthy release returns slot without detach and subsequent acquire reuses it without re-attach
	REQUIRE_FALSE(table.PrepareRelease(a1.slot, /*mark_unhealthy=*/false));
	table.CompleteRelease(a1.slot, /*detached=*/false);
	REQUIRE(table.ActiveLeaseCount() == 1);

	AcquiredSlot reuse;
	REQUIRE(table.Acquire("p1", "quack:127.0.0.1:9001", true, "tok1", 2, reuse));
	REQUIRE(reuse.slot->catalog_name == cat1);
	REQUIRE_FALSE(reuse.needs_attach);
	REQUIRE_FALSE(reuse.needs_detach_before_attach);

	// Unhealthy release requests detach and next acquire must re-attach
	REQUIRE(table.PrepareRelease(reuse.slot, /*mark_unhealthy=*/true));
	table.MarkDetached(reuse.slot);
	table.CompleteRelease(reuse.slot, /*detached=*/true);

	AcquiredSlot after_unhealthy;
	REQUIRE(table.Acquire("p1", "quack:127.0.0.1:9001", true, "tok1", 2, after_unhealthy));
	REQUIRE(after_unhealthy.needs_attach);
	REQUIRE_FALSE(after_unhealthy.needs_detach_before_attach);
	table.MarkAttached(after_unhealthy.slot, "quack:127.0.0.1:9001", true, "tok1");
	REQUIRE_FALSE(table.PrepareRelease(after_unhealthy.slot, false));
	table.CompleteRelease(after_unhealthy.slot, false);

	// Token or URI change invalidates existing attached slot (requests detach + re-attach)
	AcquiredSlot changed;
	REQUIRE(table.Acquire("p1", "quack:127.0.0.1:9001", true, "tok2_rotated", 2, changed));
	REQUIRE(changed.needs_attach);
	REQUIRE(changed.needs_detach_before_attach);
	table.MarkDetached(changed.slot);
	table.MarkAttached(changed.slot, "quack:127.0.0.1:9001", true, "tok2_rotated");
	REQUIRE_FALSE(table.PrepareRelease(changed.slot, false));
	table.CompleteRelease(changed.slot, false);

	// L3: EvictPeer bumps generation so a caller that snapshotted old generation declines in AcquireWithGeneration
	const uint64_t old_gen = table.PeerGeneration("p1");
	auto idle_to_detach = table.EvictPeer("p1");
	REQUIRE(table.PeerGeneration("p1") == old_gen + 1);
	REQUIRE(idle_to_detach.size() == 1);
	REQUIRE(idle_to_detach[0]->catalog_name == cat1);

	AcquiredSlot raced;
	REQUIRE_FALSE(table.AcquireWithGeneration("p1", "quack:127.0.0.1:9001", true, "tok2_rotated", 2, old_gen, raced));
	// New generation acquires cleanly
	AcquiredSlot fresh_gen;
	REQUIRE(table.AcquireWithGeneration("p1", "quack:127.0.0.1:9001", true, "tok3", 2, old_gen + 1, fresh_gen));
	table.MarkAttached(fresh_gen.slot, "quack:127.0.0.1:9001", true, "tok3");

	// a2 is still in_use; releasing it must report detach required because peer was evicted
	REQUIRE(table.PrepareRelease(a2.slot, /*mark_unhealthy=*/false));
	table.MarkDetached(a2.slot);
	table.CompleteRelease(a2.slot, /*detached=*/true);

	// L6: Shutdown while `fresh_gen` lease is still live: does not detach live slot early, refuses new acquires,
	// and live lease detaches cleanly on release.
	REQUIRE(table.ActiveLeaseCount() == 1);
	auto shutdown_detach = table.Shutdown();
	REQUIRE(shutdown_detach.empty()); // fresh_gen is still in_use
	AcquiredSlot post_sd;
	REQUIRE_FALSE(table.Acquire("p1", "quack:127.0.0.1:9001", true, "tok3", 2, post_sd));
	REQUIRE(table.PrepareRelease(fresh_gen.slot, /*mark_unhealthy=*/false));
	table.MarkDetached(fresh_gen.slot);
	table.CompleteRelease(fresh_gen.slot, /*detached=*/true);
	REQUIRE(table.ActiveLeaseCount() == 0);
}

TEST_CASE("PeerSlotTable retains needs_cleanup across bounded detach timeouts and retired releases (R3-8)",
          "[transport_pool][slots][r3]") {
	PeerSlotTable table;

	// 1. Timed-out detach while in_use followed by EvictPeer: PrepareRelease MUST still request cleanup
	//    and report is_retired == true so ReleaseLease queues background cleanup instead of leaking.
	AcquiredSlot a1;
	REQUIRE(table.Acquire("p1", "quack:127.0.0.1:9001", true, "tok1", 2, a1));
	table.MarkAttached(a1.slot, "quack:127.0.0.1:9001", true, "tok1");
	REQUIRE(a1.slot->needs_cleanup);

	// Simulate bounded DetachSlot timing out before DETACH / DROP SECRET completed.
	table.MarkDetached(a1.slot, /*cleanup_completed=*/false);
	REQUIRE_FALSE(a1.slot->attached);
	REQUIRE(a1.slot->needs_cleanup);

	// Concurrent EvictPeer retires the in-use slot without detaching it yet.
	auto evicted_while_in_use = table.EvictPeer("p1");
	REQUIRE(evicted_while_in_use.empty());

	bool is_retired = false;
	REQUIRE(table.PrepareRelease(a1.slot, /*mark_unhealthy=*/false, &is_retired));
	REQUIRE(is_retired);
	table.CompleteRelease(a1.slot, /*detached=*/true, /*cleanup_completed=*/true);
	REQUIRE_FALSE(a1.slot->needs_cleanup);
	REQUIRE(table.ActiveLeaseCount() == 0);

	// 2. Non-retired slot whose unhealthy release detach did not finish retains needs_cleanup:
	//    next Acquire sees needs_detach_before_attach == true, and EvictPeer/Shutdown collect it when idle.
	AcquiredSlot a2;
	REQUIRE(table.Acquire("p2", "quack:127.0.0.1:9002", true, "tok2", 2, a2));
	table.MarkAttached(a2.slot, "quack:127.0.0.1:9002", true, "tok2");
	REQUIRE(table.PrepareRelease(a2.slot, /*mark_unhealthy=*/true, &is_retired));
	REQUIRE_FALSE(is_retired);
	table.MarkDetached(a2.slot, /*cleanup_completed=*/false);
	table.CompleteRelease(a2.slot, /*detached=*/true, /*cleanup_completed=*/false);
	REQUIRE_FALSE(a2.slot->attached);
	REQUIRE(a2.slot->needs_cleanup);

	AcquiredSlot reuse_dirty;
	REQUIRE(table.Acquire("p2", "quack:127.0.0.1:9002", true, "tok2", 2, reuse_dirty));
	REQUIRE(reuse_dirty.needs_detach_before_attach);
	REQUIRE(reuse_dirty.needs_attach);
	table.CompleteRelease(reuse_dirty.slot, /*detached=*/false);
	REQUIRE(reuse_dirty.slot->needs_cleanup);

	auto evicted_dirty = table.EvictPeer("p2");
	REQUIRE(evicted_dirty.size() == 1);
	REQUIRE(evicted_dirty[0]->catalog_name == reuse_dirty.slot->catalog_name);

	// 3. Shutdown also collects idle unattached slots with needs_cleanup == true.
	AcquiredSlot a3;
	REQUIRE(table.Acquire("p3", "quack:127.0.0.1:9003", true, "tok3", 2, a3));
	table.MarkAttached(a3.slot, "quack:127.0.0.1:9003", true, "tok3");
	table.MarkDetached(a3.slot, /*cleanup_completed=*/false);
	table.CompleteRelease(a3.slot, /*detached=*/true, /*cleanup_completed=*/false);
	auto shutdown_dirty = table.Shutdown();
	REQUIRE(shutdown_dirty.size() == 1);
	REQUIRE(shutdown_dirty[0]->catalog_name == a3.slot->catalog_name);

	// 4. F3: EvictPeer racing between PrepareRelease returning false and CompleteRelease:
	//    CompleteRelease returns true so ReleaseLease queues background detach instead of leaking until mesh_down.
	PeerSlotTable f3_table;
	AcquiredSlot f3_acq;
	REQUIRE(f3_table.Acquire("p_race", "quack:127.0.0.1:9004", true, "tok4", 2, f3_acq));
	f3_table.MarkAttached(f3_acq.slot, "quack:127.0.0.1:9004", true, "tok4");
	REQUIRE_FALSE(f3_table.PrepareRelease(f3_acq.slot, /*mark_unhealthy=*/false, &is_retired));
	REQUIRE_FALSE(is_retired);
	// EvictPeer runs BEFORE CompleteRelease clears in_use -> returns empty list, sets retired = true.
	REQUIRE(f3_table.EvictPeer("p_race").empty());
	REQUIRE(f3_table.CompleteRelease(f3_acq.slot, /*detached=*/false));
	REQUIRE_FALSE(f3_acq.slot->attached);
	REQUIRE_FALSE(f3_acq.slot->needs_cleanup);
	REQUIRE(f3_table.ActiveLeaseCount() == 0);
}

TEST_CASE("PeerSlotTable guarantees exclusive slot ownership under 8-thread contention (zero superseded races)",
          "[transport_pool][concurrency]") {
	PeerSlotTable table;
	constexpr uint64_t kPoolSize = 4;
	constexpr int kThreads = 8;
	constexpr int kIters = 250;

	std::mutex active_mu;
	std::map<std::string, int> active_per_catalog;
	std::atomic<int> double_lease_violations{0};
	std::atomic<int> pooled_hits{0};
	std::atomic<int> fallbacks{0};

	std::vector<std::thread> threads;
	threads.reserve(kThreads);
	for (int t = 0; t < kThreads; ++t) {
		threads.emplace_back([&, t]() {
			for (int i = 0; i < kIters; ++i) {
				AcquiredSlot acq;
				if (!table.Acquire("peerA", "quack:127.0.0.1:9494", true, "tok", kPoolSize, acq)) {
					fallbacks.fetch_add(1, std::memory_order_relaxed);
					std::this_thread::yield();
					continue;
				}
				pooled_hits.fetch_add(1, std::memory_order_relaxed);
				if (acq.needs_detach_before_attach) {
					table.MarkDetached(acq.slot);
				}
				if (acq.needs_attach) {
					table.MarkAttached(acq.slot, "quack:127.0.0.1:9494", true, "tok");
				}
				{
					std::lock_guard<std::mutex> guard(active_mu);
					const int cnt = ++active_per_catalog[acq.slot->catalog_name];
					if (cnt != 1) {
						double_lease_violations.fetch_add(1, std::memory_order_relaxed);
					}
				}
				// Simulate short query execution while holding the slot exclusively
				std::this_thread::sleep_for(std::chrono::microseconds(50));
				{
					std::lock_guard<std::mutex> guard(active_mu);
					--active_per_catalog[acq.slot->catalog_name];
				}
				const bool inject_unhealthy = ((t + i) % 37 == 0);
				const bool must_detach = table.PrepareRelease(acq.slot, inject_unhealthy);
				if (must_detach) {
					table.MarkDetached(acq.slot);
				}
				table.CompleteRelease(acq.slot, must_detach);
			}
		});
	}
	for (auto &th : threads) {
		th.join();
	}

	REQUIRE(double_lease_violations.load() == 0);
	REQUIRE(pooled_hits.load() > 0);
	REQUIRE(table.ActiveLeaseCount() == 0);
	REQUIRE(active_per_catalog.size() <= kPoolSize);
	for (const auto &kv : active_per_catalog) {
		REQUIRE(kv.second == 0);
	}
}

TEST_CASE("Quack streaming auto-tuning defaults match Feature A specification", "[transport_pool][streaming]") {
	REQUIRE(kQuackStreamingTuningSpecs.size() == 4);
	REQUIRE(std::string(kQuackStreamingTuningSpecs[0].name) == "quack_prepare_inline_rows");
	REQUIRE(kQuackStreamingTuningSpecs[0].factory_default == 24576ULL);
	REQUIRE(kQuackStreamingTuningSpecs[0].tuned_value == 1024ULL);

	REQUIRE(std::string(kQuackStreamingTuningSpecs[1].name) == "quack_target_batch_bytes");
	REQUIRE(kQuackStreamingTuningSpecs[1].factory_default == 33554432ULL);
	REQUIRE(kQuackStreamingTuningSpecs[1].tuned_value == 4194304ULL);

	REQUIRE(std::string(kQuackStreamingTuningSpecs[2].name) == "quack_server_stream_buffer_bytes");
	REQUIRE(kQuackStreamingTuningSpecs[2].factory_default == 268435456ULL);
	REQUIRE(kQuackStreamingTuningSpecs[2].tuned_value == 33554432ULL);

	REQUIRE(std::string(kQuackStreamingTuningSpecs[3].name) == "quack_fetch_read_ahead");
	REQUIRE(kQuackStreamingTuningSpecs[3].factory_default == 0ULL);
	REQUIRE(kQuackStreamingTuningSpecs[3].tuned_value == 2ULL);
}

#if defined(QUACK_MESH_WITH_DUCKDB_POOL_TESTS)

#include "core_functions_extension.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh_extension.hpp"

#include <nlohmann/json.hpp>

namespace {

bool FetchSingleBool(duckdb::unique_ptr<duckdb::QueryResult> res) {
	REQUIRE(res != nullptr);
	REQUIRE_FALSE(res->HasError());
	auto chunk = res->Fetch();
	REQUIRE(chunk != nullptr);
	REQUIRE(chunk->size() == 1);
	return chunk->GetValue(0, 0).GetValue<bool>();
}

duckdb::unique_ptr<duckdb::BaseSecret> CreateTestQuackSecret(duckdb::ClientContext &,
                                                             duckdb::CreateSecretInput &input) {
	auto sec = duckdb::make_uniq<duckdb::KeyValueSecret>(input.scope, input.type, input.provider, input.name);
	for (const auto &kv : input.options) {
		sec->secret_map[duckdb::Identifier(kv.first)] = kv.second;
	}
	return std::move(sec);
}

void RegisterSyntheticQuackSecretType(duckdb::DatabaseInstance &db) {
	auto &sm = duckdb::SecretManager::Get(db);
	duckdb::SecretType st;
	st.name = "quack";
	st.deserializer = duckdb::KeyValueSecret::Deserialize<duckdb::KeyValueSecret>;
	st.default_provider = "config";
	try {
		sm.RegisterSecretType(st);
	} catch (...) {
	}
	duckdb::CreateSecretFunction fn;
	fn.secret_type = "quack";
	fn.provider = "config";
	fn.function = CreateTestQuackSecret;
	fn.named_parameters["token"] = duckdb::LogicalType::VARCHAR;
	fn.named_parameters["ssl_fingerprint"] = duckdb::LogicalType::VARCHAR;
	fn.named_parameters["extra_http_headers"] = duckdb::LogicalType::VARCHAR;
	try {
		sm.RegisterSecretFunction(std::move(fn), duckdb::OnCreateConflict::IGNORE_ON_CONFLICT);
	} catch (...) {
	}
}

void LoadMeshExtensionForTest(duckdb::DuckDB &db) {
	db.LoadStaticExtension<duckdb::CoreFunctionsExtension>();
	db.LoadStaticExtension<duckdb::QuackMeshExtension>();
}

} // namespace

TEST_CASE("TransportPool policy & lifecycle invariants (M1, H2, M2, M3, H1, M6)", "[transport_pool][duckdb]") {
	duckdb::DBConfig cfg;
	cfg.SetOptionByName("allow_persistent_secrets", duckdb::Value::BOOLEAN(false));
	duckdb::DuckDB db(nullptr, &cfg);
	LoadMeshExtensionForTest(db);
	RegisterSyntheticQuackSecretType(*db.instance);

	duckdb::Connection conn(db);
	REQUIRE_FALSE(conn.Query("CALL mesh_up(node_id := 'pool_policy_node', listen := '', "
	                         "advertise := 'quack:127.0.0.1:19601', pull_interval := INTERVAL 0 SECOND)")
	                  ->HasError());
	REQUIRE_FALSE(conn.Query("CALL mesh_link_add('peer_x', 'quack:127.0.0.1:19602', "
	                         "'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', "
	                         "inbound_token := 'in_x', outbound_token := 'out_x_v1')")
	                  ->HasError());

	auto &state = duckdb::GetMeshState(*db.instance);
	REQUIRE_FALSE(duckdb::HasActiveTransportPool(state));

	// M1: Runtime-committed scoped `quack` secret with `ssl_fingerprint` MUST be visible to
	// OwnerHasCustomTlsOrSecretPolicy even while another connection holds an open transaction
	// on the system catalog, declining pooling before creating a pool entry.
	{
		duckdb::Connection blocker(db);
		REQUIRE_FALSE(blocker.Query("BEGIN")->HasError());
		REQUIRE_FALSE(blocker.Query("SELECT count(*) FROM duckdb_secrets()")->HasError());

		REQUIRE_FALSE(conn.Query("CREATE SECRET custom_fp (TYPE quack, TOKEN 'out_x_v1', "
		                         "SSL_FINGERPRINT 'sha256:deadbeef', SCOPE 'quack:127.0.0.1:19602')")
		                  ->HasError());

		duckdb::PooledTransportResult out;
		std::string err;
		const bool ok = duckdb::TrySubmitPooledQuackQuery(*db.instance, state, "peer_x", "quack:127.0.0.1:19602", true,
		                                                  "out_x_v1", "SELECT 1", 500, 4, out, err);
		REQUIRE_FALSE(ok);
		REQUIRE(err.empty());
		REQUIRE_FALSE(duckdb::HasActiveTransportPool(state));

		REQUIRE_FALSE(conn.Query("DROP SECRET custom_fp")->HasError());

		// Also verify `extra_http_headers` triggers decline while blocker txn is still open.
		REQUIRE_FALSE(conn.Query("CREATE SECRET custom_hdr (TYPE quack, TOKEN 'out_x_v1', "
		                         "EXTRA_HTTP_HEADERS 'X-Tenant: alpha', SCOPE 'quack:127.0.0.1:19602')")
		                  ->HasError());
		const bool ok_hdr = duckdb::TrySubmitPooledQuackQuery(*db.instance, state, "peer_x", "quack:127.0.0.1:19602",
		                                                      true, "out_x_v1", "SELECT 1", 500, 4, out, err);
		REQUIRE_FALSE(ok_hdr);
		REQUIRE(err.empty());
		REQUIRE_FALSE(duckdb::HasActiveTransportPool(state));

		REQUIRE_FALSE(conn.Query("DROP SECRET custom_hdr")->HasError());
		REQUIRE_FALSE(blocker.Query("ROLLBACK")->HasError());
	}

	// M3: Dropped or rotated link credentials MUST decline pooling before creating any pool entry or slot.
	quack_mesh::Ed25519KeyPair peer_x_keys;
	{
		duckdb::PooledTransportResult out;
		std::string err;
		// Wrong/rotated token declined
		REQUIRE_FALSE(duckdb::TrySubmitPooledQuackQuery(*db.instance, state, "peer_x", "quack:127.0.0.1:19602", true,
		                                                "out_x_STALE", "SELECT 1", 500, 4, out, err));
		REQUIRE(err.empty());
		REQUIRE_FALSE(duckdb::HasActiveTransportPool(state));
		REQUIRE(duckdb::GetTransportPoolAttachedSlotCount(state, "peer_x") == 0);

		// Wrong URI declined
		REQUIRE_FALSE(duckdb::TrySubmitPooledQuackQuery(*db.instance, state, "peer_x", "quack:127.0.0.1:19999", true,
		                                                "out_x_v1", "SELECT 1", 500, 4, out, err));
		REQUIRE(err.empty());
		REQUIRE_FALSE(duckdb::HasActiveTransportPool(state));

		// Dropped link declined
		REQUIRE_FALSE(conn.Query("CALL mesh_link_drop('peer_x')")->HasError());
		REQUIRE_FALSE(duckdb::TrySubmitPooledQuackQuery(*db.instance, state, "peer_x", "quack:127.0.0.1:19602", true,
		                                                "out_x_v1", "SELECT 1", 500, 4, out, err));
		REQUIRE(err.empty());
		REQUIRE_FALSE(duckdb::HasActiveTransportPool(state));
		REQUIRE(duckdb::GetTransportPoolAttachedSlotCount(state, "peer_x") == 0);

		// Re-add peer_x with a real Ed25519 keypair so M6 can test real gossiped self-revocation.
		std::string peer_x_kerr;
		REQUIRE(quack_mesh::GenerateEd25519KeyPair(peer_x_keys, peer_x_kerr));
		const std::string peer_x_pub_b64 =
		    quack_mesh::Base64UrlEncode(peer_x_keys.public_key.data(), peer_x_keys.public_key.size());
		REQUIRE_FALSE(conn.Query("CALL mesh_link_add('peer_x', 'quack:127.0.0.1:19602', '" + peer_x_pub_b64 +
		                         "', inbound_token := 'in_x', outbound_token := 'out_x_v2')")
		                  ->HasError());
	}

	// H1: host_execution_binder MUST block ATTACH catalog-introspection even for authenticated LINK sessions.
	{
		REQUIRE(FetchSingleBool(conn.Query("SELECT quack_mesh_check_token('sid_host_bind', 'in_x', '')")));

		const std::string q_intro =
		    "SELECT quack_mesh_check_authorization('sid_host_bind', "
		    "'SELECT schema_oid, sql, ''table'' FROM duckdb_tables() UNION ALL "
		    "SELECT schema_oid, view_name, ''view'' FROM duckdb_views()')";

		// Allowed without binder
		REQUIRE(FetchSingleBool(conn.Query(q_intro)));

		// Blocked with host_execution_binder installed
		duckdb::SetMeshExecutionBinder(*db.instance,
		                               [](duckdb::Connection &, const quack_mesh::Envelope &,
		                                  const duckdb::MeshAuthResult &) {});
		REQUIRE_FALSE(FetchSingleBool(conn.Query(q_intro)));

		// Restored when binder is cleared
		duckdb::SetMeshExecutionBinder(*db.instance, nullptr);
		REQUIRE(FetchSingleBool(conn.Query(q_intro)));
	}

	// M6: Gossiped revocation authority rejects cross-node revocation and accepts real self-revocation.
	{
		quack_mesh::Ed25519KeyPair peer_keys;
		std::string kerr;
		REQUIRE(quack_mesh::GenerateEd25519KeyPair(peer_keys, kerr));
		const std::string issuer_pub_b64 =
		    quack_mesh::Base64UrlEncode(peer_keys.public_key.data(), peer_keys.public_key.size());
		REQUIRE_FALSE(conn.Query("CALL mesh_link_add('peer_issuer', 'quack:127.0.0.1:19603', '" + issuer_pub_b64 +
		                         "', inbound_token := 'in_i', outbound_token := 'out_i')")
		                  ->HasError());

		auto to_sync_json = [](const quack_mesh::RevocationRecord &r) {
			nlohmann::json sync = nlohmann::json::object();
			sync["lsas"] = nlohmann::json::array();
			sync["revocations"] = nlohmann::json::array({nlohmann::json{
			    {"revoked_node_id", r.revoked_node_id},
			    {"revoked_pubkey", r.revoked_pubkey},
			    {"revoked_at_ms", r.revoked_at_ms},
			    {"reason", r.reason},
			    {"issuer_id", r.issuer_id},
			    {"issuer_sig", r.issuer_sig},
			}});
			return sync.dump();
		};

		// Cross-node revocation by unrelated peer_issuer must be rejected.
		quack_mesh::RevocationRecord forged;
		forged.revoked_node_id = "peer_x";
		forged.revoked_pubkey = state.links.at("peer_x").pubkey;
		forged.revoked_at_ms = 1700000000000LL;
		forged.reason = "unauthorized cross-node revocation";
		forged.issuer_id = "peer_issuer";
		REQUIRE(quack_mesh::SignRevocation(forged, peer_keys.private_key, kerr));
		duckdb::MergeLsdbSyncJson(*db.instance, state, to_sync_json(forged));
		REQUIRE(state.revocations.count("peer_x") == 0);
		REQUIRE(state.links.count("peer_x") == 1);

		// Real gossiped self-revocation signed by peer_x itself IS accepted and evicts peer_x from pool.
		quack_mesh::RevocationRecord rev;
		rev.revoked_node_id = "peer_x";
		rev.revoked_pubkey = state.links.at("peer_x").pubkey;
		rev.revoked_at_ms = 1700000000001LL;
		rev.reason = "gossiped test self-revocation";
		rev.issuer_id = "peer_x";
		REQUIRE(quack_mesh::SignRevocation(rev, peer_x_keys.private_key, kerr));
		duckdb::MergeLsdbSyncJson(*db.instance, state, to_sync_json(rev));
		REQUIRE(state.revocations.count("peer_x") == 1);
		REQUIRE(state.links.count("peer_x") == 0);

		// After gossiped revocation, peer_x is rejected before touching pool registry.
		duckdb::PooledTransportResult out;
		std::string err;
		REQUIRE_FALSE(duckdb::TrySubmitPooledQuackQuery(*db.instance, state, "peer_x", "quack:127.0.0.1:19602", true,
		                                                "out_x_v2", "SELECT 1", 500, 4, out, err));
		REQUIRE(err.empty());
		REQUIRE(duckdb::GetTransportPoolAttachedSlotCount(state, "peer_x") == 0);
	}

	// M2 + R3-9: Run BEFORE disabling enable_external_access so post-mesh_down rejection is strictly
	// exercised by mesh_down() itself (non-vacuous!). First prove valid live submit creates the pool
	// entry (`HasActiveTransportPool == true`), then verify `mesh_down()` tears it down and subsequent
	// submits with `enable_external_access = true` never recreate it.
	{
		REQUIRE_FALSE(duckdb::HasActiveTransportPool(state));
		duckdb::PooledTransportResult out;
		std::string err;
		// Valid live link credentials pass all guards and register the pool entry before offline EnsurePoolDb/ATTACH.
		(void)duckdb::TrySubmitPooledQuackQuery(*db.instance, state, "peer_issuer", "quack:127.0.0.1:19603", true,
		                                        "out_i", "SELECT 1", 500, 4, out, err);
		REQUIRE(duckdb::HasActiveTransportPool(state));

		REQUIRE_FALSE(conn.Query("CALL mesh_down()")->HasError());
		REQUIRE_FALSE(duckdb::HasActiveTransportPool(state));

		err.clear();
		REQUIRE_FALSE(duckdb::TrySubmitPooledQuackQuery(*db.instance, state, "peer_issuer", "quack:127.0.0.1:19603",
		                                                true, "out_i", "SELECT 1", 500, 4, out, err));
		REQUIRE(err.empty());
		REQUIRE_FALSE(duckdb::HasActiveTransportPool(state));
	}

	// H2: enable_external_access = false declines pooling before creating any pool entry (independent DB instance).
	{
		duckdb::DBConfig h2_cfg;
		h2_cfg.SetOptionByName("allow_persistent_secrets", duckdb::Value::BOOLEAN(false));
		duckdb::DuckDB h2_db(nullptr, &h2_cfg);
		LoadMeshExtensionForTest(h2_db);
		duckdb::Connection h2_conn(h2_db);
		REQUIRE_FALSE(h2_conn.Query("CALL mesh_up(node_id := 'pool_h2_node', listen := '', "
		                            "advertise := 'quack:127.0.0.1:19611', pull_interval := INTERVAL 0 SECOND)")
		                  ->HasError());
		REQUIRE_FALSE(h2_conn.Query("CALL mesh_link_add('peer_h2', 'quack:127.0.0.1:19612', "
		                            "'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', "
		                            "inbound_token := 'in_h2', outbound_token := 'out_h2')")
		                  ->HasError());
		auto &h2_state = duckdb::GetMeshState(*h2_db.instance);
		REQUIRE_FALSE(duckdb::HasActiveTransportPool(h2_state));

		REQUIRE_FALSE(h2_conn.Query("SET enable_external_access = false")->HasError());
		duckdb::PooledTransportResult out;
		std::string err;
		REQUIRE_FALSE(duckdb::TrySubmitPooledQuackQuery(*h2_db.instance, h2_state, "peer_h2", "quack:127.0.0.1:19612",
		                                                true, "out_h2", "SELECT 1", 500, 4, out, err));
		REQUIRE(err.empty());
		REQUIRE_FALSE(duckdb::HasActiveTransportPool(h2_state));
		REQUIRE_FALSE(h2_conn.Query("CALL mesh_down()")->HasError());
	}
}

#endif // defined(QUACK_MESH_WITH_DUCKDB_POOL_TESTS)
