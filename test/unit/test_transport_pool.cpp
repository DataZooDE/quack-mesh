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

TEST_CASE("PeerSlotTable enforces sequential reuse, capacity fallback, config invalidation, and unhealthy eviction",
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

	// EvictPeer returns idle attached slots immediately and marks in-use slots retired (detached on release)
	auto idle_to_detach = table.EvictPeer("p1");
	REQUIRE(idle_to_detach.size() == 1);
	REQUIRE(idle_to_detach[0]->catalog_name == cat1);
	// a2 is still in_use; releasing it must report detach required because peer was evicted
	REQUIRE(table.PrepareRelease(a2.slot, /*mark_unhealthy=*/false));
	table.MarkDetached(a2.slot);
	table.CompleteRelease(a2.slot, /*detached=*/true);
	REQUIRE(table.ActiveLeaseCount() == 0);

	// Shutdown prevents future acquires
	auto shutdown_detach = table.Shutdown();
	REQUIRE(shutdown_detach.empty());
	AcquiredSlot post_sd;
	REQUIRE_FALSE(table.Acquire("p1", "quack:127.0.0.1:9001", true, "tok2_rotated", 2, post_sd));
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
