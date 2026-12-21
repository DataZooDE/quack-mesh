"""Fast local multi-process E2E regression tests for sharded planner & concurrency opts (OPT-1..OPT-7).

Spawns 4 local DuckDB + quack_mesh shard processes + 1 query_peer on 127.0.0.1
(zero Docker, zero network/Parquet download required) and verifies:
  - OPT-1: 16-thread concurrent storm (0 deadlocks, 0 EMFILE, bounded FDs)
  - OPT-2: mesh_query_timeout = 1000ms triggers MESH_DEADLINE in < 2.5s, 0 leaked slots
  - OPT-3: _quack_mesh.trace_local view backed by bounded in-memory ring buffer
  - OPT-4: LOGICAL_TOP_N pushdown below UNION ALL (Q4 & Q8 wire-row collapse)
  - OPT-5: Generalized partial-agg pushdown (Q2 expr GROUP BY/agg, Q7 COUNT(DISTINCT)+FILTER, ALG-1)
  - OPT-6: Eager partial-agg + semi-join pushdown below INNER/LEFT JOIN (Q5 & Q6)
  - OPT-7: Zone-map min/max pruning (Q3 -> 1/4 shards contacted) & remote INSERT invalidation
  - Failover: mid-load shard SIGKILL crisp failure + clean restart recovery
"""

from __future__ import annotations

import math
import os
import re
import signal
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import duckdb
import pytest

E2E_DIR = Path(__file__).resolve().parent
REPO_ROOT = E2E_DIR.parent.parent
BENCH_DIR = REPO_ROOT / "benchmarks" / "nyc_taxi"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

from cluster import NodeHandle, collect_proc_telemetry, find_free_port_block, resolve_extension_path


def _values_close(a: Any, b: Any, tol: float = 1e-5) -> bool:
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool):
        return math.isclose(float(a), float(b), rel_tol=tol, abs_tol=tol)
    return str(a) == str(b)


def _assert_rows_equal(expected: list[list[Any]], actual: list[list[Any]], *, sort_rows: bool = True) -> None:
    assert len(expected) == len(actual), f"Row count mismatch: expected={len(expected)} actual={len(actual)}"
    if sort_rows:
        key_fn = lambda row: tuple((1, "") if c is None else (0, str(c)) for c in row)
        expected = sorted(expected, key=key_fn)
        actual = sorted(actual, key=key_fn)
    for idx, (er, ar) in enumerate(zip(expected, actual)):
        assert len(er) == len(ar), f"Col count mismatch at row {idx}: {er} vs {ar}"
        for cidx, (ev, av) in enumerate(zip(er, ar)):
            assert _values_close(ev, av), f"Mismatch at row {idx} col {cidx}: expected={ev!r} actual={av!r}"


class LocalShardedTestCluster:
    """4-shard synthetic taxi-schema local DuckDB mesh + single-node oracle."""

    SHARD_MONTHS = (
        ("shard_01", "2024-01-01", 10_000, 0),
        ("shard_02", "2024-02-01", 10_000, 10_000),
        ("shard_03", "2024-03-01", 10_000, 20_000),
        ("shard_04", "2024-04-01", 10_000, 30_000),
    )

    def __init__(self) -> None:
        self.ext_path = resolve_extension_path()
        self.run_dir = Path(tempfile.mkdtemp(prefix="qmesh_e2e_sharded_"))
        self.base_port = find_free_port_block(5, preferred_start=21500)
        self.query_peer = NodeHandle(
            node_id="query_peer",
            port=self.base_port,
            run_dir=self.run_dir,
            ext_path=self.ext_path,
            threads=4,
        )
        self.shards: dict[str, NodeHandle] = {}
        for idx, (name, _, _, _) in enumerate(self.SHARD_MONTHS):
            self.shards[name] = NodeHandle(
                node_id=name,
                port=self.base_port + 1 + idx,
                run_dir=self.run_dir,
                ext_path=self.ext_path,
                threads=2,
            )
        self.oracle = duckdb.connect(":memory:")

    @staticmethod
    def _shard_seed_sql(start_date: str, n_rows: int, id_offset: int) -> str:
        # 28-day month window per shard; includes NULL PULocationID on 1% of rows and JFK (132) high-fare trips
        return f"""
        SELECT
            ((i % 2) + 1)::INTEGER AS VendorID,
            TIMESTAMP '{start_date} 00:00:00' + INTERVAL ((i * 241) % (28 * 86400)) SECOND AS tpep_pickup_datetime,
            TIMESTAMP '{start_date} 00:15:00' + INTERVAL ((i * 241) % (28 * 86400)) SECOND AS tpep_dropoff_datetime,
            ((i % 4) + 1)::BIGINT AS passenger_count,
            round(0.5 + ((i * 17) % 200) * 0.1, 2)::DOUBLE AS trip_distance,
            CASE
                WHEN i % 100 = 0 THEN NULL::INTEGER
                WHEN i % 25 = 0 THEN 132::INTEGER
                ELSE (((i * 7) % 60) + 1)::INTEGER
            END AS PULocationID,
            (((i * 11) % 60) + 1)::INTEGER AS DOLocationID,
            ((i % 4) + 1)::BIGINT AS payment_type,
            round(5.0 + ((i * 13) % 120) * 1.25, 2)::DOUBLE AS fare_amount,
            round(CASE WHEN i % 5 = 0 THEN 12.5 + (i % 10) ELSE (i % 8) * 0.75 END, 2)::DOUBLE AS tip_amount,
            round(
                CASE WHEN i % 25 = 0 AND i % 10 = 0
                     THEN 160.0 + ((i + {id_offset}) % 500) * 0.5
                     ELSE 8.0 + ((i * 13) % 120) * 1.25 + (i % 9) * 0.5
                END,
                2
            )::DOUBLE AS total_amount
        FROM range({n_rows}) t(i)
        """

    @staticmethod
    def _zones_seed_sql() -> str:
        # Zones 1..50 mapped to Boroughs (1..15 Queens, 16..35 Manhattan, 36..50 Brooklyn) + JFK=132 (Queens).
        # Zones 51..60 intentionally absent to exercise unmatched LEFT JOIN NULLs!
        return """
        SELECT id::BIGINT AS LocationID,
               CASE
                   WHEN id <= 15 THEN 'Queens'
                   WHEN id <= 35 THEN 'Manhattan'
                   ELSE 'Brooklyn'
               END AS Borough,
               'Zone-' || id::VARCHAR AS Zone
        FROM range(1, 51) t(id)
        UNION ALL
        SELECT 132::BIGINT AS LocationID, 'Queens' AS Borough, 'JFK Airport' AS Zone
        """

    def start(self) -> None:
        self.query_peer.start()
        for s in self.shards.values():
            s.start()

        # Seed oracle
        self.oracle.execute(f"CREATE TABLE main.taxi_zones AS {self._zones_seed_sql()}")
        union_parts = [
            f"SELECT * FROM ({self._shard_seed_sql(dt, n, off)})"
            for _, dt, n, off in self.SHARD_MONTHS
        ]
        self.oracle.execute("CREATE TABLE main.all_trips AS " + " UNION ALL ".join(union_parts))

        # Seed query_peer & shards
        self.query_peer.sql(f"CREATE TABLE main.taxi_zones AS {self._zones_seed_sql()}")
        for name, dt, n, off in self.SHARD_MONTHS:
            shard = self.shards[name]
            shard.sql(f"CREATE TABLE main.trips AS {self._shard_seed_sql(dt, n, off)}", mode="exec_only")
            shard.sql("SET mesh_allow_writes = true", use_root_conn=True)

        # Pair mesh
        self.query_peer.sql(
            f"CALL mesh_up(node_id := 'query_peer', listen := '{self.query_peer.endpoint}', "
            f"advertise := '{self.query_peer.endpoint}')"
        )
        invite = self.query_peer.sql(
            "SELECT token FROM mesh_invite(ttl := INTERVAL 30 MINUTE, reusable := true, auto_approve := true)"
        )["rows"][0][0]

        for name, _, _, _ in self.SHARD_MONTHS:
            shard = self.shards[name]
            shard.sql(
                f"CALL mesh_up(node_id := '{name}', listen := '{shard.endpoint}', "
                f"advertise := '{shard.endpoint}', join := '{invite}')"
            )

        self.wait_reachable(list(self.shards.keys()))
        branches = [f"SELECT * FROM {name}.main.trips" for name in self.shards]
        self.query_peer.sql("CREATE OR REPLACE VIEW main.all_trips AS " + " UNION ALL ".join(branches))

    def wait_reachable(self, names: list[str], timeout_s: float = 20.0) -> None:
        wanted = set(names)
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            res = self.query_peer.sql("SELECT node FROM mesh_nodes() WHERE reachable", check=False)
            if res.get("ok"):
                seen = {r[0] for r in res.get("rows", [])}
                if wanted.issubset(seen):
                    return
            time.sleep(0.15)
        raise TimeoutError(f"Timed out waiting for {wanted} on query_peer")

    def trace_watermark(self) -> int:
        res = self.query_peer.sql("SELECT COALESCE(MAX(rowid), -1)::BIGINT FROM _quack_mesh.trace_local")
        return int(res["rows"][0][0])

    def trace_since(self, wm: int) -> dict[str, Any]:
        rows = self.query_peer.sql(
            f"SELECT peer_out, rows, bytes, coalesce(error, '') FROM _quack_mesh.trace_local "
            f"WHERE rowid > {wm} AND role = 'coordinator'"
        )["rows"]
        return {
            "fragments": len(rows),
            "shards": sorted({str(r[0]) for r in rows if r[0]}),
            "wire_rows": sum(int(r[1] or 0) for r in rows),
            "wire_bytes": sum(int(r[2] or 0) for r in rows),
            "errors": [str(r[3]) for r in rows if r[3]],
        }

    def explain(self, sql: str) -> str:
        res = self.query_peer.sql(f"EXPLAIN {sql}")
        return "\n".join(str(r[-1]) for r in res["rows"])

    def oracle_rows(self, sql: str) -> list[list[Any]]:
        raw = self.oracle.execute(sql).fetchall()
        return [[v if v is None or isinstance(v, (bool, int, float, str)) else str(v) for v in r] for r in raw]

    def stop(self) -> None:
        self.oracle.close()
        self.query_peer.stop()
        for s in self.shards.values():
            s.stop()
        import shutil

        shutil.rmtree(self.run_dir, ignore_errors=True)


@pytest.fixture(scope="module")
def sharded_cluster() -> LocalShardedTestCluster:
    cluster = LocalShardedTestCluster()
    cluster.start()
    try:
        yield cluster
    finally:
        cluster.stop()


def test_01_q2_expr_group_by_and_arithmetic_partial_agg(sharded_cluster: LocalShardedTestCluster) -> None:
    """OPT-5 (Q2): date_trunc GROUP BY + SUM(fare + tip) pushes partial aggregates into all 4 shards."""
    sql = (
        "SELECT date_trunc('day', tpep_pickup_datetime) AS d, COUNT(*), "
        "SUM(fare_amount + tip_amount), AVG(tip_amount) "
        "FROM all_trips GROUP BY 1 ORDER BY 1"
    )
    exp = sharded_cluster.explain(sql)
    assert "PARTIAL_AGG_PUSHDOWN" in exp, f"Expected PARTIAL_AGG_PUSHDOWN in Q2 EXPLAIN:\n{exp}"

    wm = sharded_cluster.trace_watermark()
    res = sharded_cluster.query_peer.sql(sql)
    tr = sharded_cluster.trace_since(wm)

    _assert_rows_equal(sharded_cluster.oracle_rows(sql), res["rows"], sort_rows=False)
    assert tr["wire_rows"] <= 200, f"Expected <=200 partial-agg wire rows, got {tr}"


def test_02_q3_zone_map_pruning_single_shard(sharded_cluster: LocalShardedTestCluster) -> None:
    """OPT-7 (Q3): Time-window filter prunes 3/4 shards -> contacts ONLY shard_03."""
    sql = (
        "SELECT payment_type, COUNT(*), AVG(tip_amount) FROM all_trips "
        "WHERE tpep_pickup_datetime >= TIMESTAMP '2024-03-01 00:00:00' "
        "AND tpep_pickup_datetime < TIMESTAMP '2024-03-15 00:00:00' "
        "AND trip_distance > 5.0 GROUP BY payment_type"
    )
    exp = sharded_cluster.explain(sql)
    scans = re.findall(r"MeshFragmentScan:\s*(\S+)", exp)
    assert scans == ["shard_03"], f"Expected only shard_03 in EXPLAIN, got {scans}:\n{exp}"

    wm = sharded_cluster.trace_watermark()
    res = sharded_cluster.query_peer.sql(sql)
    tr = sharded_cluster.trace_since(wm)

    _assert_rows_equal(sharded_cluster.oracle_rows(sql), res["rows"])
    assert tr["shards"] == ["shard_03"], f"Expected ONLY shard_03 contacted, got {tr}"
    assert tr["wire_rows"] <= 10


def test_03_q4_and_q8_top_n_pushdown_below_union_all(sharded_cluster: LocalShardedTestCluster) -> None:
    """OPT-4 (Q4 & Q8): LOGICAL_TOP_N pushes ORDER BY ... LIMIT into every shard branch."""
    q4 = (
        "SELECT tpep_pickup_datetime, PULocationID, DOLocationID, trip_distance, total_amount "
        "FROM all_trips ORDER BY total_amount DESC LIMIT 20"
    )
    exp4 = sharded_cluster.explain(q4)
    assert "ORDER BY" in exp4.upper() and "LIMIT 20" in exp4.upper(), f"Expected Top-N pushdown in Q4:\n{exp4}"

    wm = sharded_cluster.trace_watermark()
    res4 = sharded_cluster.query_peer.sql(q4)
    tr4 = sharded_cluster.trace_since(wm)
    assert tr4["wire_rows"] <= 80, f"Expected <=80 wire rows (4x20) for Q4, got {tr4}"
    exp_rows4 = sharded_cluster.oracle_rows(q4)
    assert len(res4["rows"]) == 20
    # Compare ordered total_amount keys
    for er, ar in zip(exp_rows4, res4["rows"]):
        assert _values_close(er[4], ar[4]), f"Q4 sort key mismatch: {er} vs {ar}"

    q8 = (
        "SELECT * FROM all_trips WHERE PULocationID = 132 AND total_amount > 150 "
        "ORDER BY tpep_pickup_datetime DESC LIMIT 10"
    )
    exp8 = sharded_cluster.explain(q8)
    assert "ORDER BY" in exp8.upper() and "LIMIT 10" in exp8.upper(), f"Expected Top-N pushdown in Q8:\n{exp8}"

    wm = sharded_cluster.trace_watermark()
    res8 = sharded_cluster.query_peer.sql(q8)
    tr8 = sharded_cluster.trace_since(wm)
    assert tr8["wire_rows"] <= 40, f"Expected <=40 wire rows (4x10) for Q8, got {tr8}"
    exp_rows8 = sharded_cluster.oracle_rows(q8)
    assert len(res8["rows"]) == len(exp_rows8) == 10
    for er, ar in zip(exp_rows8, res8["rows"]):
        assert _values_close(er[1], ar[1]), f"Q8 sort key mismatch: {er} vs {ar}"


def test_04_q5_and_q6_eager_partial_agg_and_semi_join(sharded_cluster: LocalShardedTestCluster) -> None:
    """OPT-6 (Q5 & Q6): Eager partial-agg + semi-join pushdown below INNER and LEFT JOIN."""
    q5 = (
        "SELECT z.Borough, COUNT(*), SUM(t.total_amount) "
        "FROM all_trips t JOIN main.taxi_zones z ON t.PULocationID = z.LocationID "
        "WHERE z.Borough = 'Queens' GROUP BY z.Borough"
    )
    exp5 = sharded_cluster.explain(q5)
    assert "GROUP BY" in exp5.upper(), f"Expected eager partial-agg GROUP BY in Q5 EXPLAIN:\n{exp5}"
    wm = sharded_cluster.trace_watermark()
    res5 = sharded_cluster.query_peer.sql(q5)
    tr5 = sharded_cluster.trace_since(wm)
    _assert_rows_equal(sharded_cluster.oracle_rows(q5), res5["rows"])
    assert tr5["wire_rows"] <= 300, f"Expected <=300 wire rows for Q5 (was 40k), got {tr5}"

    q6 = (
        "SELECT z.Borough, COUNT(*), AVG(t.fare_amount) "
        "FROM all_trips t LEFT JOIN main.taxi_zones z ON t.PULocationID = z.LocationID "
        "GROUP BY z.Borough"
    )
    exp6 = sharded_cluster.explain(q6)
    assert "GROUP BY" in exp6.upper(), f"Expected eager partial-agg GROUP BY in Q6 EXPLAIN:\n{exp6}"
    wm = sharded_cluster.trace_watermark()
    res6 = sharded_cluster.query_peer.sql(q6)
    tr6 = sharded_cluster.trace_since(wm)
    _assert_rows_equal(sharded_cluster.oracle_rows(q6), res6["rows"])
    # Must include NULL Borough group for unmatched zones 51..60 + NULL PULocationID
    boroughs = {r[0] for r in res6["rows"]}
    assert None in boroughs and "Queens" in boroughs, f"Missing NULL/Queens in Q6: {res6['rows']}"
    assert tr6["wire_rows"] <= 400, f"Expected <=400 wire rows for Q6 (was 40k), got {tr6}"


def test_05_q7_count_distinct_and_filter_pushdown(sharded_cluster: LocalShardedTestCluster) -> None:
    """OPT-5 (Q7): 2-stage COUNT(DISTINCT) + FILTER(WHERE ...) pushes partial aggs into all shards."""
    q7 = (
        "SELECT payment_type, COUNT(DISTINCT PULocationID), "
        "COUNT(*) FILTER (WHERE tip_amount > 10) "
        "FROM all_trips GROUP BY payment_type"
    )
    exp7 = sharded_cluster.explain(q7)
    assert "GROUP BY" in exp7.upper(), f"Expected pushed GROUP BY in Q7 EXPLAIN:\n{exp7}"
    wm = sharded_cluster.trace_watermark()
    res7 = sharded_cluster.query_peer.sql(q7)
    tr7 = sharded_cluster.trace_since(wm)
    _assert_rows_equal(sharded_cluster.oracle_rows(q7), res7["rows"])
    assert tr7["wire_rows"] <= 2000, f"Expected <=2000 wire rows for Q7 (was 40k), got {tr7}"


def test_06_concurrent_16_thread_storm_no_deadlock_bounded_fds(sharded_cluster: LocalShardedTestCluster) -> None:
    """OPT-1 & OPT-3: 16 concurrent threads × 10 queries = 160 queries with 0 deadlocks and bounded FDs."""
    queries = [
        "SELECT VendorID, COUNT(*), SUM(total_amount) FROM all_trips GROUP BY VendorID",
        "SELECT payment_type, COUNT(*), AVG(tip_amount) FROM all_trips WHERE tpep_pickup_datetime >= TIMESTAMP '2024-03-01 00:00:00' AND tpep_pickup_datetime < TIMESTAMP '2024-03-15 00:00:00' GROUP BY payment_type",
        "SELECT tpep_pickup_datetime, total_amount FROM all_trips ORDER BY total_amount DESC LIMIT 10",
        "SELECT z.Borough, COUNT(*) FROM all_trips t JOIN main.taxi_zones z ON t.PULocationID = z.LocationID WHERE z.Borough = 'Queens' GROUP BY z.Borough",
    ]
    tel_before = collect_proc_telemetry(sharded_cluster.query_peer.pid)
    errors: list[str] = []
    lock = threading.Lock()

    def _worker(tid: int) -> None:
        for step in range(10):
            sql = queries[(tid + step) % len(queries)]
            res = sharded_cluster.query_peer.sql(sql, mode="exec_only", timeout_s=20.0, check=False)
            if not res.get("ok"):
                with lock:
                    errors.append(f"t{tid}[{step}]: {res.get('error')}")

    with ThreadPoolExecutor(max_workers=16) as pool:
        futs = [pool.submit(_worker, tid) for tid in range(16)]
        for f in futs:
            f.result(timeout=60.0)

    tel_after = collect_proc_telemetry(sharded_cluster.query_peer.pid)
    assert not errors, f"Concurrent 16-thread storm had errors: {errors[:5]}"
    assert tel_after["fds"] <= tel_before["fds"] + 32, (
        f"FD leak detected on query_peer: before={tel_before['fds']} after={tel_after['fds']}"
    )
    # Verify _quack_mesh.trace_local ring buffer stays bounded (<= 4096)
    tr_cnt = int(sharded_cluster.query_peer.sql("SELECT COUNT(*)::BIGINT FROM _quack_mesh.trace_local")["rows"][0][0])
    assert 0 < tr_cnt <= 4096, f"Expected bounded trace_local ring (<=4096), got {tr_cnt}"


def test_07_deadline_1000ms_and_zero_inflight_leak(sharded_cluster: LocalShardedTestCluster) -> None:
    """OPT-2: mesh_query_timeout = 1000ms aborts slow shard query with MESH_DEADLINE in <2.5s & 0 leaked slots."""
    sharded_cluster.query_peer.sql("SET GLOBAL mesh_query_timeout = 1000", use_root_conn=True)
    heavy_sql = (
        "SELECT COUNT(*)::BIGINT FROM shard_01.main.trips a, range(2500) r "
        "WHERE length(md5(a.total_amount::VARCHAR || ':' || r.range::VARCHAR)) > 0"
    )
    try:
        for i in range(3):
            t0 = time.perf_counter()
            res = sharded_cluster.query_peer.sql(heavy_sql, mode="exec_only", timeout_s=15.0, check=False)
            dt = time.perf_counter() - t0
            assert not res.get("ok"), f"Iter {i}: expected MESH_DEADLINE failure, got ok"
            assert "MESH_DEADLINE" in str(res.get("error", "")).upper(), (
                f"Iter {i}: expected MESH_DEADLINE, got: {res.get('error')}"
            )
            assert dt < 2.5, f"Iter {i}: deadline took {dt:.2f}s (expected <2.5s)"
    finally:
        sharded_cluster.query_peer.sql("SET GLOBAL mesh_query_timeout = 60000", use_root_conn=True)

    # Verify post-deadline all-shards query succeeds cleanly
    ok_res = sharded_cluster.query_peer.sql("SELECT COUNT(*)::BIGINT FROM all_trips", timeout_s=15.0)
    assert int(ok_res["rows"][0][0]) == 40_000


def test_08_sigkill_recovery_and_zone_map_insert_invalidation(sharded_cluster: LocalShardedTestCluster) -> None:
    """Failover + OPT-7 invalidation: SIGKILL shard_03 recovers cleanly; remote INSERT invalidates zone map."""
    # 1) SIGKILL shard_03 -> crisp error, healthy shards still work, restart recovers
    sharded_cluster.shards["shard_03"].kill(signal.SIGKILL)
    fail_res = sharded_cluster.query_peer.sql("SELECT COUNT(*) FROM all_trips", timeout_s=15.0, check=False)
    assert not fail_res.get("ok") and not fail_res.get("timed_out"), f"Expected crisp failure, got: {fail_res}"
    assert "MESH_OWNER_UNREACHABLE" in str(fail_res.get("error", "")).upper()

    # Coordinator + healthy shard still alive
    assert int(sharded_cluster.query_peer.sql("SELECT COUNT(*) FROM main.taxi_zones")["rows"][0][0]) == 51
    assert int(sharded_cluster.query_peer.sql("SELECT COUNT(*) FROM shard_01.main.trips")["rows"][0][0]) == 10_000

    # Restart shard_03 and recover
    sharded_cluster.shards["shard_03"].start()
    sharded_cluster.shards["shard_03"].sql("SET mesh_allow_writes = true", use_root_conn=True)
    sharded_cluster.shards["shard_03"].sql("CALL mesh_up()")
    sharded_cluster.wait_reachable(["shard_03"], timeout_s=20.0)
    assert int(sharded_cluster.query_peer.sql("SELECT COUNT(*) FROM all_trips")["rows"][0][0]) == 40_000

    # 2) Zone-map pruning for out-of-range June timestamp -> 0 RPCs & ALG-1 COUNT(*) == 0
    june_sql = "SELECT COUNT(*)::BIGINT FROM all_trips WHERE tpep_pickup_datetime >= TIMESTAMP '2024-06-01 00:00:00'"
    wm = sharded_cluster.trace_watermark()
    before_cnt = int(sharded_cluster.query_peer.sql(june_sql)["rows"][0][0])
    tr_before = sharded_cluster.trace_since(wm)
    assert before_cnt == 0, f"Expected 0 (not NULL) when all shards pruned, got {before_cnt}"
    assert tr_before["fragments"] == 0, f"Expected 0 RPCs when all shards pruned, got {tr_before}"

    # Remote INSERT via query_peer must invalidate shard_04 cached zone map immediately
    sharded_cluster.query_peer.sql(
        "INSERT INTO shard_04.main.trips VALUES "
        "(1, TIMESTAMP '2024-06-15 12:00:00', TIMESTAMP '2024-06-15 12:20:00', 1, 8.5, 132, 10, 1, 40.0, 12.0, 52.0)"
    )
    after_cnt = int(sharded_cluster.query_peer.sql(june_sql)["rows"][0][0])
    assert after_cnt == 1, f"Zone map was stale after remote INSERT: expected 1, got {after_cnt}"


def test_09_wave2_w1_parallel_union_scan_and_limit_short_circuit(sharded_cluster: LocalShardedTestCluster) -> None:
    """W1: Raw streaming UNION ALL and unordered LIMIT K rewrite to MeshParallelUnionScan under default settings."""
    # Raw streaming SELECT (Q9 shape) with default preserve_insertion_order=true
    q9 = "SELECT tpep_pickup_datetime, PULocationID, total_amount FROM all_trips WHERE trip_distance > 12.0"
    exp9 = sharded_cluster.explain(q9)
    assert "MeshParallelUnionScan" in exp9 and "4 branches" in exp9, (
        f"Expected MeshParallelUnionScan(4 branches) for Q9:\n{exp9}"
    )
    res9 = sharded_cluster.query_peer.sql(q9)
    # Compare count against oracle (+1 if June row from test_08 had distance > 12? No, 8.5 <= 12)
    exp_rows9 = sharded_cluster.oracle_rows(q9)
    assert len(res9["rows"]) == len(exp_rows9), f"Q9 row count mismatch: {len(res9['rows'])} vs {len(exp_rows9)}"

    # Unordered LIMIT K forwards limit into MeshParallelUnionScan
    lim_sql = "SELECT DOLocationID, total_amount FROM all_trips LIMIT 5"
    exp_lim = sharded_cluster.explain(lim_sql)
    assert "MeshParallelUnionScan" in exp_lim and "limit" in exp_lim.lower(), (
        f"Expected MeshParallelUnionScan with limit in EXPLAIN:\n{exp_lim}"
    )
    res_lim = sharded_cluster.query_peer.sql(lim_sql)
    assert len(res_lim["rows"]) == 5


def test_10_wave2_w2_q7_parallel_preagg_and_w4_string_pruning_mixed_distinct_having(
    sharded_cluster: LocalShardedTestCluster,
) -> None:
    """W2 + W4: Q7 parallel CTE pre-agg, VARCHAR StringStats zone-map pruning, mixed local+remote, DISTINCT, HAVING."""
    # W2: Q7 EXPLAIN has CTE -> Group By -> Union (no serial PhysicalCTE union)
    q7 = (
        "SELECT payment_type, COUNT(DISTINCT PULocationID), COUNT(*) FILTER (WHERE tip_amount > 10) "
        "FROM all_trips GROUP BY payment_type"
    )
    exp7 = sharded_cluster.explain(q7)
    assert re.search(r"(?s)CTE.*Group By.*Union.*PARTIAL_AGG_PUSHDOWN", exp7), (
        f"Expected W2 parallel pre-agg CTE plan for Q7:\n{exp7}"
    )

    # W4: VARCHAR StringStats zone-map pruning across disjoint string-partitioned shards
    region_map = {
        "shard_01": ("APAC", 100),
        "shard_02": ("EMEA", 200),
        "shard_03": ("LATAM", 300),
        "shard_04": ("US", 400),
    }
    for name, (region, base_id) in region_map.items():
        sharded_cluster.shards[name].sql(
            f"CREATE OR REPLACE TABLE main.regional_orders AS "
            f"SELECT ({base_id} + i)::INTEGER AS id, '{region}'::VARCHAR AS region, (10.0 + i)::DOUBLE AS amt "
            f"FROM range(50) t(i)",
            mode="exec_only",
        )
    sharded_cluster.query_peer.sql(
        "CREATE OR REPLACE VIEW main.all_regional_orders AS "
        + " UNION ALL ".join(f"SELECT * FROM {n}.main.regional_orders" for n in region_map)
    )

    emea_sql = "SELECT COUNT(*)::BIGINT, SUM(amt) FROM main.all_regional_orders WHERE region = 'EMEA'"
    exp_emea = sharded_cluster.explain(emea_sql)
    scans = re.findall(r"MeshFragmentScan:\s*(\S+)", exp_emea)
    assert scans == ["shard_02"], f"Expected VARCHAR StringStats to prune 3/4 shards -> only shard_02, got {scans}:\n{exp_emea}"

    wm = sharded_cluster.trace_watermark()
    res_emea = sharded_cluster.query_peer.sql(emea_sql)
    tr_emea = sharded_cluster.trace_since(wm)
    assert int(res_emea["rows"][0][0]) == 50
    assert tr_emea["shards"] == ["shard_02"], f"Expected 0 RPCs to non-EMEA shards, got {tr_emea}"

    # W4: Mixed local + remote UNION ALL partial-agg pushdown + HAVING
    sharded_cluster.query_peer.sql(
        "CREATE OR REPLACE TABLE main.local_orders AS "
        "SELECT (900 + i)::INTEGER AS id, 'LOCAL'::VARCHAR AS region, (50.0 + i)::DOUBLE AS amt FROM range(20) t(i)"
    )
    sharded_cluster.query_peer.sql(
        "CREATE OR REPLACE VIEW main.mixed_orders AS "
        "SELECT * FROM main.local_orders UNION ALL "
        "SELECT * FROM shard_01.main.regional_orders UNION ALL "
        "SELECT * FROM shard_02.main.regional_orders"
    )
    mixed_sql = (
        "SELECT region, COUNT(*)::BIGINT, SUM(amt) FROM main.mixed_orders "
        "GROUP BY region HAVING COUNT(*) >= 20 ORDER BY region"
    )
    exp_mixed = sharded_cluster.explain(mixed_sql)
    assert "PARTIAL_AGG_PUSHDOWN" in exp_mixed and "Filter" in exp_mixed, (
        f"Expected PARTIAL_AGG_PUSHDOWN + HAVING Filter on mixed local+remote UNION ALL:\n{exp_mixed}"
    )
    res_mixed = sharded_cluster.query_peer.sql(mixed_sql)
    assert [(r[0], int(r[1])) for r in res_mixed["rows"]] == [("APAC", 50), ("EMEA", 50), ("LOCAL", 20)]

    # W4: SELECT DISTINCT pushdown below UNION ALL
    dist_sql = "SELECT DISTINCT region FROM main.all_regional_orders ORDER BY region"
    exp_dist = sharded_cluster.explain(dist_sql)
    assert exp_dist.count("SELECT DISTINCT") >= 4, f"Expected SELECT DISTINCT pushed into all 4 shards:\n{exp_dist}"
    wm = sharded_cluster.trace_watermark()
    res_dist = sharded_cluster.query_peer.sql(dist_sql)
    tr_dist = sharded_cluster.trace_since(wm)
    assert [r[0] for r in res_dist["rows"]] == ["APAC", "EMEA", "LATAM", "US"]
    assert tr_dist["wire_rows"] == 4, f"Expected only 4 unique wire rows (1 per shard), got {tr_dist}"


def test_11_wave2_w5_mesh_partial_results_degraded_mode(sharded_cluster: LocalShardedTestCluster) -> None:
    """W5: SET mesh_partial_results = true skips a killed shard gracefully; default false fails with MESH_OWNER_UNREACHABLE."""
    sharded_cluster.shards["shard_02"].kill(signal.SIGKILL)
    try:
        # Default mesh_partial_results = false MUST fail crisply
        sharded_cluster.query_peer.sql("SET mesh_partial_results = false", use_root_conn=True)
        fail_res = sharded_cluster.query_peer.sql(
            "SELECT COUNT(*)::BIGINT FROM main.all_regional_orders", timeout_s=15.0, check=False
        )
        assert not fail_res.get("ok")
        assert "MESH_OWNER_UNREACHABLE" in str(fail_res.get("error", "")).upper()

        # Opt-in mesh_partial_results = true skips killed shard_02, returns healthy 3 shards (150 rows), logs trace error
        sharded_cluster.query_peer.sql("SET mesh_partial_results = true", use_root_conn=True)
        wm = sharded_cluster.trace_watermark()
        ok_res = sharded_cluster.query_peer.sql(
            "SELECT COUNT(*)::BIGINT FROM main.all_regional_orders", timeout_s=15.0
        )
        tr = sharded_cluster.trace_since(wm)
        assert int(ok_res["rows"][0][0]) == 150, f"Expected 150 rows from 3 healthy shards, got {ok_res['rows']}"
        assert any(tr["errors"]), f"Expected skipped shard error logged in trace_local, got {tr}"
    finally:
        sharded_cluster.query_peer.sql("SET mesh_partial_results = false", use_root_conn=True)
        sharded_cluster.shards["shard_02"].start()
        sharded_cluster.shards["shard_02"].sql("SET mesh_allow_writes = true", use_root_conn=True)
        sharded_cluster.shards["shard_02"].sql("CALL mesh_up()")
        sharded_cluster.wait_reachable(["shard_02"], timeout_s=20.0)
        assert int(sharded_cluster.query_peer.sql("SELECT COUNT(*)::BIGINT FROM main.all_regional_orders")["rows"][0][0]) == 200
