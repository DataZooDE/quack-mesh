"""Wave 3 Multi-Process E2E DoD Suite:
  - Test 1: Persistent TCP Keep-Alive MeshTransportPool (<=4 TIME_WAIT vs ephemeral, 0 superseded,
            0 __qm_p_*/__qm_s_* pollution, SIGKILL+restart recovery, quack_oauth ATTACH rejection)
  - Test 2: Wide-Row Streaming Auto-Tuning (1024 / 4 MiB / 32 MiB / 2, user override preserved,
            400 MiB wide-row MeshParallelUnionScan with exact 100,000 rows, fast t_first, bounded HWM,
            mesh_parallel_union_max_concurrency cap)
  - Test 3: True RYOW Explicit Multi-Statement Transactions over 1-hop AND 2-hop Relay (hub -> relay -> owner):
            INSERT outside zone-map bounds -> SELECT -> double UPDATE n = n + 1 -> DELETE -> COMMIT,
            concurrent reader isolation, >4 MiB staged INSERT + RYOW + ROLLBACK, uncommitted CTAS + SELECT + ROLLBACK,
            MESH_MULTI_NODE_WRITE rejection + clean rollback, idle lease expiry (mesh_tx_timeout_ms = 1000)
"""

from __future__ import annotations

import shutil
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

from cluster import (
    NodeHandle,
    collect_proc_telemetry,
    count_loopback_time_wait,
    find_free_port_block,
    resolve_extension_path,
)


def _wait_reachable(node: NodeHandle, wanted: list[str], timeout_s: float = 20.0) -> None:
    target_set = set(wanted)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = node.sql("SELECT node FROM mesh_nodes() WHERE reachable", check=False)
        if res.get("ok"):
            seen = {r[0] for r in res.get("rows", [])}
            if target_set.issubset(seen):
                return
        time.sleep(0.15)
    raise TimeoutError(f"Timed out waiting for {wanted} on {node.node_id}")


def _snapshot_port_time_wait(ports: set[int]) -> set[tuple[str, str]]:
    """Return the set of distinct loopback TCP TIME_WAIT (state 06) 4-tuples involving `ports`."""
    lines = Path("/proc/net/tcp").read_text(encoding="utf-8").splitlines()[1:]
    tuples: set[tuple[str, str]] = set()
    for line in lines:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "06":
            continue
        local_ip, local_port_hex = parts[1].split(":")
        rem_ip, rem_port_hex = parts[2].split(":")
        if local_ip != "0100007F" and rem_ip != "0100007F":
            continue
        lp = int(local_port_hex, 16)
        rp = int(rem_port_hex, 16)
        if lp in ports or rp in ports:
            tuples.add((parts[1], parts[2]))
    return tuples


# ===========================================================================
# Test 1: TCP Keep-Alive Pool & Zero TIME_WAIT + Recovery + quack_oauth guard
# ===========================================================================


def test_w3_transport_pool_zero_time_wait_and_recovery() -> None:
    ext_path = resolve_extension_path()
    run_dir = Path(tempfile.mkdtemp(prefix="qmesh_e2e_w3_pool_"))
    base_port = find_free_port_block(6, preferred_start=23100)

    query_peer = NodeHandle(node_id="query_peer", port=base_port, run_dir=run_dir, ext_path=ext_path, threads=8)
    shards = [
        NodeHandle(node_id=f"shard_{i}", port=base_port + i, run_dir=run_dir, ext_path=ext_path, threads=2)
        for i in range(1, 5)
    ]
    oauth_node = NodeHandle(node_id="oauth_srv", port=base_port + 5, run_dir=run_dir, ext_path=ext_path, threads=2)
    all_nodes = [query_peer, *shards, oauth_node]

    try:
        for n in all_nodes:
            n.start()

        for idx, s in enumerate(shards, start=1):
            s.sql(
                f"CREATE TABLE main.events AS SELECT (({idx} - 1) * 1000 + i)::BIGINT AS id, "
                f"({idx} * 10 + (i % 7))::BIGINT AS val FROM range(1000) t(i)",
                mode="exec_only",
            )

        query_peer.sql(
            f"CALL mesh_up(node_id := 'query_peer', listen := '{query_peer.endpoint}', "
            f"advertise := '{query_peer.endpoint}')"
        )
        invite = query_peer.sql(
            "SELECT token FROM mesh_invite(ttl := INTERVAL 30 MINUTE, reusable := true, auto_approve := true)"
        )["rows"][0][0]

        for s in shards:
            s.sql(
                f"CALL mesh_up(node_id := '{s.node_id}', listen := '{s.endpoint}', "
                f"advertise := '{s.endpoint}', join := '{invite}')"
            )

        _wait_reachable(query_peer, [s.node_id for s in shards])
        query_peer.sql(
            "CREATE OR REPLACE VIEW main.all_events AS "
            + " UNION ALL ".join(f"SELECT * FROM {s.node_id}.main.events" for s in shards)
        )

        # Warm up catalog + pool slots (pool_size_per_peer = 8)
        query_peer.sql("SET GLOBAL mesh_pool_size_per_peer = 8", use_root_conn=True)
        warm = query_peer.sql("SELECT count(*)::BIGINT, sum(val)::BIGINT FROM main.all_events")["rows"][0]
        assert warm[0] == 4000
        # Prime up to 8 concurrent pooled slots per shard
        with ThreadPoolExecutor(max_workers=8) as ex:
            futs = [
                ex.submit(query_peer.sql, "SELECT count(*)::BIGINT FROM main.all_events")
                for _ in range(16)
            ]
            for f in futs:
                assert f.result()["rows"][0][0] == 4000

        shard_ports = {s.port for s in shards}
        tw_before = _snapshot_port_time_wait(shard_ports)

        # 100 sequential queries against pooled keep-alive slots
        for _ in range(100):
            r = query_peer.sql("SELECT count(*)::BIGINT FROM main.all_events")
            assert r["rows"][0][0] == 4000

        # 8-thread 200-query storm against pooled keep-alive slots
        errors: list[str] = []

        def _storm_worker(idx: int) -> None:
            res = query_peer.sql(
                f"SELECT count(*)::BIGINT FROM main.all_events WHERE (id % 10) = {idx % 10}",
                check=False,
            )
            if not res.get("ok"):
                errors.append(str(res.get("error")))
            elif res["rows"][0][0] != 400:
                errors.append(f"unexpected count {res['rows'][0][0]}")

        with ThreadPoolExecutor(max_workers=8) as ex:
            futs = [ex.submit(_storm_worker, i) for i in range(200)]
            for f in futs:
                f.result()

        assert not errors, f"Storm errors (expected 0, no superseded): {errors[:5]}"
        tw_after = _snapshot_port_time_wait(shard_ports)
        new_tw_sockets = tw_after - tw_before
        assert len(new_tw_sockets) <= 4, (
            f"Expected <= 4 new pooled TIME_WAIT sockets across 300 queries (1200 shard RPCs), got {len(new_tw_sockets)}"
        )

        # Verify 0 __qm_p_* / __qm_s_* pollution in user-visible DBs, tables, and secrets
        dbs = [str(r[0]) for r in query_peer.sql("SHOW DATABASES")["rows"]]
        assert not any(d.startswith("__qm_p_") for d in dbs), f"Pool catalog leaked into SHOW DATABASES: {dbs}"

        all_tables = [str(r[0]) + "." + str(r[2]) for r in query_peer.sql("SHOW ALL TABLES")["rows"]]
        assert not any("__qm_p_" in t for t in all_tables), f"Pool catalog leaked into SHOW ALL TABLES: {all_tables}"

        secrets = [str(r[0]) for r in query_peer.sql("SELECT name FROM duckdb_secrets()")["rows"]]
        assert not any(s.startswith("__qm_s_") for s in secrets), f"Pool secret leaked into duckdb_secrets(): {secrets}"

        # Compare ephemeral mode (mesh_pool_size_per_peer = 0): creates many new TIME_WAIT sockets
        query_peer.sql("SET GLOBAL mesh_pool_size_per_peer = 0", use_root_conn=True)
        tw_eph_before = _snapshot_port_time_wait(shard_ports)
        for _ in range(30):
            r = query_peer.sql("SELECT count(*)::BIGINT FROM main.all_events")
            assert r["rows"][0][0] == 4000
        tw_eph_after = _snapshot_port_time_wait(shard_ports)
        new_eph_tw = tw_eph_after - tw_eph_before
        assert len(new_eph_tw) >= 20, (
            f"Expected ephemeral mode (pool=0) to create >=20 new TIME_WAIT sockets, got {len(new_eph_tw)}"
        )

        # Re-enable pool and test shard SIGKILL + clean restart recovery on pooled queries
        query_peer.sql("SET GLOBAL mesh_pool_size_per_peer = 8", use_root_conn=True)
        assert query_peer.sql("SELECT count(*)::BIGINT FROM shard_2.main.events")["rows"][0][0] == 1000

        shards[1].kill(signal.SIGKILL)
        dead_res = query_peer.sql("SELECT count(*)::BIGINT FROM shard_2.main.events", check=False)
        assert not dead_res.get("ok"), "Expected query against SIGKILL'd shard_2 to fail"

        # Restart shard_2 with zero-arg CALL mesh_up()
        shards[1].start()
        shards[1].sql("CALL mesh_up()")
        _wait_reachable(query_peer, ["shard_2"])

        # Pooled query must automatically detach stale keep-alive slot, re-attach, and succeed cleanly
        recovered = query_peer.sql("SELECT count(*)::BIGINT FROM shard_2.main.events")["rows"][0][0]
        assert recovered == 1000
        assert query_peer.sql("SELECT count(*)::BIGINT FROM main.all_events")["rows"][0][0] == 4000

        # quack_oauth server must strictly reject ATTACH ... (TYPE quack)
        oauth_node.sql(
            f"CALL mesh_up(node_id := 'oauth_srv', listen := '{oauth_node.endpoint}', "
            f"advertise := '{oauth_node.endpoint}', auth_mode := 'quack_oauth', "
            f"dns_trust := 'network', pull_interval := INTERVAL 60 SECOND)"
        )
        oauth_node.sql(
            "CALL mesh_link_add('client_x', 'quack:127.0.0.1:29999', "
            "'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', inbound_token := 'oauth-link-tok', outbound_token := 'out')"
        )
        con = duckdb.connect(":memory:")
        try:
            con.execute("LOAD quack")
            con.execute(
                f"CREATE SECRET oauth_att_sec (TYPE quack, TOKEN 'oauth-link-tok', SCOPE '{oauth_node.endpoint}')"
            )
            with pytest.raises(Exception, match=r"(?i)(auth|denied|forbid|oauth|permission|unauthorized|401|403|not allowed|reject)"):
                con.execute(
                    f"ATTACH '{oauth_node.endpoint}' AS oauth_att (TYPE quack, SECRET oauth_att_sec, DISABLE_SSL true)"
                )
        finally:
            con.close()
    finally:
        for n in all_nodes:
            n.stop()
        shutil.rmtree(run_dir, ignore_errors=True)


# ===========================================================================
# Test 2: Wide-Row Streaming Auto-Tuning & Concurrency Cap (400 MiB raw)
# ===========================================================================


def test_w3_wide_row_streaming_autotune_and_concurrency_cap() -> None:
    ext_path = resolve_extension_path()
    run_dir = Path(tempfile.mkdtemp(prefix="qmesh_e2e_w3_stream_"))
    base_port = find_free_port_block(6, preferred_start=23200)

    query_peer = NodeHandle(node_id="query_peer", port=base_port, run_dir=run_dir, ext_path=ext_path, threads=8)
    shards = [
        NodeHandle(node_id=f"wshard_{i}", port=base_port + i, run_dir=run_dir, ext_path=ext_path, threads=2)
        for i in range(1, 5)
    ]
    override_node = NodeHandle(node_id="override_n", port=base_port + 5, run_dir=run_dir, ext_path=ext_path, threads=2)
    all_nodes = [query_peer, *shards, override_node]

    try:
        for n in all_nodes:
            n.start()

        # Verify explicit user override is preserved by ApplyQuackStreamingTuning
        override_node.sql("LOAD quack", use_root_conn=True)
        override_node.sql("SET GLOBAL quack_prepare_inline_rows = 4096", use_root_conn=True)
        override_node.sql(
            f"CALL mesh_up(node_id := 'override_n', listen := '{override_node.endpoint}', "
            f"advertise := '{override_node.endpoint}', pull_interval := INTERVAL 60 SECOND)"
        )
        ov_vals = override_node.sql(
            "SELECT "
            "current_setting('quack_prepare_inline_rows')::BIGINT, "
            "current_setting('quack_target_batch_bytes')::BIGINT, "
            "current_setting('quack_server_stream_buffer_bytes')::BIGINT, "
            "current_setting('quack_fetch_read_ahead')::BIGINT"
        )["rows"][0]
        assert ov_vals == [4096, 4194304, 33554432, 2], f"User override not preserved / defaults not tuned: {ov_vals}"

        # Seed 4 shards x 25,000 x 4 KiB wide rows (~400 MiB raw across 100,000 rows)
        for idx, s in enumerate(shards, start=1):
            s.sql(
                f"CREATE TABLE main.wide_rows AS "
                f"SELECT (({idx} - 1) * 25000 + i)::BIGINT AS id, "
                f"repeat(chr(65 + ({idx} % 26)), 4096) AS payload "
                f"FROM range(25000) t(i)",
                mode="exec_only",
            )

        query_peer.sql(
            f"CALL mesh_up(node_id := 'query_peer', listen := '{query_peer.endpoint}', "
            f"advertise := '{query_peer.endpoint}')"
        )
        # Assert factory-default quack streaming settings were auto-tuned on query_peer
        tuned_vals = query_peer.sql(
            "SELECT "
            "current_setting('quack_prepare_inline_rows')::BIGINT, "
            "current_setting('quack_target_batch_bytes')::BIGINT, "
            "current_setting('quack_server_stream_buffer_bytes')::BIGINT, "
            "current_setting('quack_fetch_read_ahead')::BIGINT"
        )["rows"][0]
        assert tuned_vals == [1024, 4194304, 33554432, 2], f"Expected tuned quack defaults, got {tuned_vals}"

        invite = query_peer.sql(
            "SELECT token FROM mesh_invite(ttl := INTERVAL 30 MINUTE, reusable := true, auto_approve := true)"
        )["rows"][0][0]

        for s in shards:
            s.sql(
                f"CALL mesh_up(node_id := '{s.node_id}', listen := '{s.endpoint}', "
                f"advertise := '{s.endpoint}', join := '{invite}')"
            )
            s_vals = s.sql(
                "SELECT "
                "current_setting('quack_prepare_inline_rows')::BIGINT, "
                "current_setting('quack_target_batch_bytes')::BIGINT, "
                "current_setting('quack_server_stream_buffer_bytes')::BIGINT, "
                "current_setting('quack_fetch_read_ahead')::BIGINT"
            )["rows"][0]
            assert s_vals == [1024, 4194304, 33554432, 2], f"Expected tuned defaults on {s.node_id}, got {s_vals}"

        _wait_reachable(query_peer, [s.node_id for s in shards])
        query_peer.sql(
            "CREATE OR REPLACE VIEW main.all_wide AS "
            + " UNION ALL ".join(f"SELECT * FROM {s.node_id}.main.wide_rows" for s in shards)
        )

        # Confirm MeshParallelUnionScan plan streaming raw (id, payload) over TCP
        stream_sql = "SELECT id, payload FROM main.all_wide"
        explain_rows = query_peer.sql(f"EXPLAIN {stream_sql}")["rows"]
        explain_text = "\n".join(str(r[-1]) for r in explain_rows)
        assert "MeshParallelUnionScan" in explain_text, f"Expected MeshParallelUnionScan in EXPLAIN:\n{explain_text}"

        # Stream all 100,000 x 4 KiB rows (~400 MiB raw) across all 4 shards through query_peer in O(1) sink memory
        copy_sql = f"COPY ({stream_sql}) TO '/dev/null' (FORMAT CSV, HEADER false)"
        wm = int(query_peer.sql("SELECT COALESCE(MAX(rowid), -1)::BIGINT FROM _quack_mesh.trace_local")["rows"][0][0])
        res = query_peer.sql(copy_sql, timeout_s=120.0)
        assert int(res["rows"][0][0]) == 100_000, f"Expected 100,000 wide rows streamed, got {res['rows']}"

        # Verify fast t_first across all 4 shard streams, full 400 MiB wire transfer, and bounded HWM
        traces = query_peer.sql(
            f"SELECT peer_out, t0, t_first, t_end, rows, bytes FROM _quack_mesh.trace_local "
            f"WHERE rowid > {wm} AND role = 'coordinator'"
        )["rows"]
        assert len(traces) == 4, f"Expected 4 shard traces, got {traces}"
        total_wire_bytes = 0
        for peer_out, t0, t_first, t_end, rows, nbytes in traces:
            assert rows == 25_000, f"Shard {peer_out} returned {rows} rows"
            total_wire_bytes += int(nbytes)
            ttfb_ms = int(t_first) - int(t0)
            assert ttfb_ms < 10_000, f"Slow t_first on {peer_out}: {ttfb_ms} ms"
        assert total_wire_bytes >= 350_000_000, f"Expected >=350 MB streamed over wire, got {total_wire_bytes}"

        telem = collect_proc_telemetry(query_peer.pid)
        assert telem["hwm_mb"] < 1900.0, f"Unbounded query_peer HWM during 400 MiB stream: {telem}"
        for s in shards:
            st = collect_proc_telemetry(s.pid)
            assert st["hwm_mb"] < 750.0, f"Unbounded shard {s.node_id} HWM during wide-row stream: {st}"

        # Verify mesh_parallel_union_max_concurrency cap (2) also streams exact 100,000 rows
        query_peer.sql("SET GLOBAL mesh_parallel_union_max_concurrency = 2", use_root_conn=True)
        res_cap = query_peer.sql(copy_sql, timeout_s=120.0)
        assert int(res_cap["rows"][0][0]) == 100_000
    finally:
        for n in all_nodes:
            n.stop()
        shutil.rmtree(run_dir, ignore_errors=True)


# ===========================================================================
# Test 3: True RYOW Explicit Transactions — 1-Hop & 2-Hop Relay
# ===========================================================================


def test_w3_ryow_transactions_1hop_and_2hop_relay() -> None:
    ext_path = resolve_extension_path()
    run_dir = Path(tempfile.mkdtemp(prefix="qmesh_e2e_w3_ryow_"))
    base_port = find_free_port_block(4, preferred_start=23300)

    hub = NodeHandle(node_id="hub", port=base_port, run_dir=run_dir, ext_path=ext_path, threads=4)
    relay = NodeHandle(node_id="relay", port=base_port + 1, run_dir=run_dir, ext_path=ext_path, threads=4)
    owner = NodeHandle(node_id="owner", port=base_port + 2, run_dir=run_dir, ext_path=ext_path, threads=4)
    owner2 = NodeHandle(node_id="owner2", port=base_port + 3, run_dir=run_dir, ext_path=ext_path, threads=4)
    all_nodes = [hub, relay, owner, owner2]

    try:
        for n in all_nodes:
            n.start()

        # Enable remote writes on both owners
        for o in (owner, owner2):
            o.sql("SET GLOBAL mesh_allow_writes = true", use_root_conn=True)
            o.sql("CREATE TABLE main.accounts (id INTEGER PRIMARY KEY, n BIGINT, tag VARCHAR)")
            o.sql("INSERT INTO main.accounts VALUES (1, 10, 'init_a'), (2, 20, 'init_b')")
            o.sql("CREATE TABLE main.big_stage (id INTEGER, payload VARCHAR)")

        # Topology:
        #   hub <-> relay <-> owner   (2-hop relay chain, NO direct link hub <-> owner!)
        #   hub <-> owner2            (1-hop direct link)
        hub.sql(
            f"CALL mesh_up(node_id := 'hub', listen := '{hub.endpoint}', "
            f"advertise := '{hub.endpoint}', pull_interval := INTERVAL 2 SECOND)"
        )
        hub_invite = hub.sql(
            "SELECT token FROM mesh_invite(ttl := INTERVAL 30 MINUTE, reusable := true, auto_approve := true)"
        )["rows"][0][0]

        relay.sql(
            f"CALL mesh_up(node_id := 'relay', listen := '{relay.endpoint}', "
            f"advertise := '{relay.endpoint}', join := '{hub_invite}', pull_interval := INTERVAL 2 SECOND)"
        )
        relay_invite = relay.sql(
            "SELECT token FROM mesh_invite(ttl := INTERVAL 30 MINUTE, reusable := true, auto_approve := true)"
        )["rows"][0][0]

        owner.sql(
            f"CALL mesh_up(node_id := 'owner', listen := '{owner.endpoint}', "
            f"advertise := '{owner.endpoint}', join := '{relay_invite}', pull_interval := INTERVAL 2 SECOND)"
        )
        owner2.sql(
            f"CALL mesh_up(node_id := 'owner2', listen := '{owner2.endpoint}', "
            f"advertise := '{owner2.endpoint}', join := '{hub_invite}', pull_interval := INTERVAL 2 SECOND)"
        )

        _wait_reachable(hub, ["relay", "owner", "owner2"], timeout_s=25.0)

        # Confirm owner is strictly 2 hops via relay
        route_rows = hub.sql("SELECT hops, path FROM mesh_routes() WHERE dest = 'owner'")["rows"]
        assert route_rows and int(route_rows[0][0]) == 2, f"Expected 2-hop route to owner, got {route_rows}"

        # ---- (a) Full RYOW lifecycle on BOTH 1-hop (owner2) and 2-hop (owner) ----
        for target_name, target_node in [("owner2", owner2), ("owner", owner)]:
            # Prime zone-map stats cache ([1, 2], ['init_a', 'init_b'])
            assert hub.sql(f"SELECT count(*)::BIGINT FROM {target_name}.main.accounts")["rows"][0][0] == 2

            hub.sql("BEGIN", use_root_conn=True)
            # Insert key far outside prior zone-map min/max!
            hub.sql(
                f"INSERT INTO {target_name}.main.accounts VALUES (9999, 1, 'zzz_uncommitted')",
                use_root_conn=True,
            )

            # RYOW SELECT sees uncommitted row (zone-map pruning bypassed!)
            row = hub.sql(
                f"SELECT id, n, tag FROM {target_name}.main.accounts WHERE id = 9999",
                use_root_conn=True,
            )["rows"]
            assert row == [[9999, 1, "zzz_uncommitted"]], f"RYOW failed on {target_name}: {row}"

            # Concurrent reader isolation: separate cursor on hub AND direct query on owner cannot see row 9999!
            iso_hub = hub.sql(
                f"SELECT count(*)::BIGINT FROM {target_name}.main.accounts WHERE id = 9999",
                use_root_conn=False,
            )["rows"][0][0]
            assert iso_hub == 0, f"Isolation broken on hub separate cursor for {target_name}: {iso_hub}"
            iso_owner = target_node.sql("SELECT count(*)::BIGINT FROM main.accounts WHERE id = 9999")["rows"][0][0]
            assert iso_owner == 0, f"Isolation broken on {target_name} direct query: {iso_owner}"

            # Double UPDATE n = n + 1 on uncommitted row -> yields 1 + 1 + 1 = 3 (no lost update!)
            hub.sql(f"UPDATE {target_name}.main.accounts SET n = n + 1 WHERE id = 9999", use_root_conn=True)
            hub.sql(f"UPDATE {target_name}.main.accounts SET n = n + 1 WHERE id = 9999", use_root_conn=True)
            n_val = hub.sql(
                f"SELECT n FROM {target_name}.main.accounts WHERE id = 9999",
                use_root_conn=True,
            )["rows"][0][0]
            assert n_val == 3, f"Expected n=3 (+2) on {target_name}, got {n_val}"

            # DELETE existing row 2 inside the same tx
            hub.sql(f"DELETE FROM {target_name}.main.accounts WHERE id = 2", use_root_conn=True)
            in_tx_rows = hub.sql(
                f"SELECT id, n FROM {target_name}.main.accounts ORDER BY id",
                use_root_conn=True,
            )["rows"]
            assert in_tx_rows == [[1, 10], [9999, 3]], f"Unexpected in-tx state on {target_name}: {in_tx_rows}"

            hub.sql("COMMIT", use_root_conn=True)

            # Verify committed state directly on target owner
            committed = target_node.sql("SELECT id, n FROM main.accounts ORDER BY id")["rows"]
            assert committed == [[1, 10], [9999, 3]], f"Committed mismatch on {target_name}: {committed}"

        # ---- (b) >4 MiB staged INSERT inside BEGIN + RYOW + ROLLBACK (2-hop!) ----
        hub.sql("BEGIN", use_root_conn=True)
        hub.sql(
            "INSERT INTO owner.main.big_stage SELECT i::INTEGER, repeat('Q', 1024) FROM range(4600) t(i)",
            use_root_conn=True,
        )
        assert hub.sql("SELECT count(*)::BIGINT FROM owner.main.big_stage", use_root_conn=True)["rows"][0][0] == 4600
        # Separate reader sees 0
        assert owner.sql("SELECT count(*)::BIGINT FROM main.big_stage")["rows"][0][0] == 0
        hub.sql("ROLLBACK", use_root_conn=True)

        assert owner.sql("SELECT count(*)::BIGINT FROM main.big_stage")["rows"][0][0] == 0
        assert (
            owner.sql("SELECT count(*)::BIGINT FROM information_schema.tables WHERE table_schema = 'mesh_tmp'")[
                "rows"
            ][0][0]
            == 0
        )

        # ---- (c) Uncommitted CTAS + SELECT + ROLLBACK (2-hop!) ----
        hub.sql("BEGIN", use_root_conn=True)
        hub.sql(
            "CREATE TABLE owner.main.t_new AS SELECT i::INTEGER AS k, (i * 10)::BIGINT AS v FROM range(4) t(i)",
            use_root_conn=True,
        )
        ctas_res = hub.sql(
            "SELECT count(*)::BIGINT, sum(v)::BIGINT FROM owner.main.t_new",
            use_root_conn=True,
        )["rows"][0]
        assert ctas_res == [4, 60], f"Uncommitted CTAS RYOW failed: {ctas_res}"
        hub.sql("ROLLBACK", use_root_conn=True)
        assert (
            owner.sql(
                "SELECT count(*)::BIGINT FROM information_schema.tables "
                "WHERE table_schema = 'main' AND table_name = 't_new'"
            )["rows"][0][0]
            == 0
        )

        # ---- (d) MESH_MULTI_NODE_WRITE rejected on 2nd remote node + rolls back 1st node cleanly ----
        hub.sql("BEGIN", use_root_conn=True)
        hub.sql("INSERT INTO owner.main.accounts VALUES (700, 70, 'multi_abort')", use_root_conn=True)
        assert hub.sql("SELECT count(*)::BIGINT FROM owner.main.accounts WHERE id = 700", use_root_conn=True)["rows"][0][0] == 1
        multi_res = hub.sql(
            "INSERT INTO owner2.main.accounts VALUES (701, 71, 'second_node')",
            use_root_conn=True,
            check=False,
        )
        assert not multi_res.get("ok") and "MESH_MULTI_NODE_WRITE" in str(multi_res.get("error")), (
            f"Expected MESH_MULTI_NODE_WRITE, got {multi_res}"
        )
        hub.sql("ROLLBACK", use_root_conn=True)
        assert owner.sql("SELECT count(*)::BIGINT FROM main.accounts WHERE id = 700")["rows"][0][0] == 0
        assert owner2.sql("SELECT count(*)::BIGINT FROM main.accounts WHERE id = 701")["rows"][0][0] == 0

        # ---- (e) Idle lease timeout (mesh_tx_timeout_ms = 1000) auto-rolls back without leaking active_txs ----
        owner.sql("SET GLOBAL mesh_max_active_txs = 1", use_root_conn=True)
        hub.sql("SET mesh_tx_timeout_ms = 1000", use_root_conn=True)
        hub.sql("BEGIN", use_root_conn=True)
        hub.sql("INSERT INTO owner.main.accounts VALUES (7777, 77, 'lease_abandoned')", use_root_conn=True)
        assert owner.sql("SELECT mesh_active_tx_count()")["rows"][0][0] == 1
        assert hub.sql("SELECT count(*)::BIGINT FROM owner.main.accounts WHERE id = 7777", use_root_conn=True)["rows"][0][0] == 1

        time.sleep(1.4)

        # M15: Verify background reaper itself cleared active_txs on owner BEFORE any mesh RPC arrives!
        assert owner.sql("SELECT mesh_active_tx_count()")["rows"][0][0] == 0, (
            "Expected background reaper to clear expired tx before next mesh RPC"
        )

        exp_res = hub.sql(
            "SELECT count(*)::BIGINT FROM owner.main.accounts WHERE id = 7777",
            use_root_conn=True,
            check=False,
        )
        assert not exp_res.get("ok") and "MESH_TX_NOT_FOUND" in str(exp_res.get("error")), (
            f"Expected MESH_TX_NOT_FOUND after idle lease expiry, got {exp_res}"
        )
        hub.sql("ROLLBACK", use_root_conn=True)
        assert owner.sql("SELECT count(*)::BIGINT FROM main.accounts WHERE id = 7777")["rows"][0][0] == 0

        # Verify active_txs slot (max=1) was freed cleanly by opening & committing a new tx!
        hub.sql("SET mesh_tx_timeout_ms = 60000", use_root_conn=True)
        hub.sql("BEGIN", use_root_conn=True)
        hub.sql("INSERT INTO owner.main.accounts VALUES (8888, 88, 'after_reap_ok')", use_root_conn=True)
        hub.sql("COMMIT", use_root_conn=True)
        assert owner.sql("SELECT count(*)::BIGINT FROM main.accounts WHERE id = 8888")["rows"][0][0] == 1

        # ---- (f) M14 + B1 + M5: Streaming wide-row SELECT, early-closed scan->write (LIMIT 10),
        #          POSITIONAL JOIN, 1-thread UNION ALL, and EXPLAIN inside explicit tx (2-hop!) ----
        # M5: EXPLAIN UPDATE inside BEGIN must NOT open a remote tx on owner
        hub.sql("BEGIN", use_root_conn=True)
        hub.sql("EXPLAIN UPDATE owner.main.accounts SET n = n + 1 WHERE id = 1", use_root_conn=True)
        assert owner.sql("SELECT mesh_active_tx_count()")["rows"][0][0] == 0, (
            "M5 regression: EXPLAIN UPDATE opened a live remote transaction on owner"
        )
        hub.sql("ROLLBACK", use_root_conn=True)

        # B1 + M14: Streaming wide-row SELECT + early-closed scan feeding write + POSITIONAL JOIN + 1-thread UNION ALL
        hub.sql("CREATE TABLE main.local_b1_ids AS SELECT i::INTEGER AS id FROM range(2500) t(i)")
        owner.sql("CREATE TABLE main.b1_target (id INTEGER, payload VARCHAR)")
        hub.sql("SET threads = 1", use_root_conn=True)
        hub.sql("BEGIN", use_root_conn=True)
        hub.sql(
            "INSERT INTO owner.main.big_stage SELECT i::INTEGER, repeat('S', 2048) || i::VARCHAR FROM range(2500) t(i)",
            use_root_conn=True,
        )
        stream_in_tx = hub.sql(
            "COPY (SELECT id, payload FROM owner.main.big_stage) TO '/dev/null' (FORMAT CSV, HEADER false)",
            use_root_conn=True,
            timeout_s=60.0,
        )
        assert int(stream_in_tx["rows"][0][0]) == 2500

        # Early-closed scan (LIMIT 10 over join with local table) feeding INSERT into same owner tx!
        hub.sql(
            "INSERT INTO owner.main.b1_target "
            "SELECT b.id, b.payload FROM owner.main.big_stage b JOIN main.local_b1_ids l USING(id) LIMIT 10",
            use_root_conn=True,
            timeout_s=20.0,
        )
        assert hub.sql("SELECT count(*)::BIGINT FROM owner.main.b1_target", use_root_conn=True)["rows"][0][0] == 10

        # POSITIONAL JOIN across two streams on same owner tx_id
        pj_cnt = hub.sql(
            "SELECT count(*)::BIGINT FROM ("
            "  SELECT a.id AS aid, b.id AS bid "
            "  FROM (SELECT id, payload FROM owner.main.big_stage LIMIT 500) a "
            "  POSITIONAL JOIN (SELECT id, payload FROM owner.main.big_stage LIMIT 500) b"
            ") t",
            use_root_conn=True,
            timeout_s=20.0,
        )["rows"][0][0]
        assert pj_cnt == 500

        # 1-thread UNION ALL across two streams on same owner tx_id
        ua_cnt = hub.sql(
            "SELECT count(*)::BIGINT FROM ("
            "  SELECT id, payload FROM owner.main.big_stage WHERE id < 1000 "
            "  UNION ALL "
            "  SELECT id, payload FROM owner.main.big_stage WHERE id >= 1000 AND id < 2000"
            ") u",
            use_root_conn=True,
            timeout_s=20.0,
        )["rows"][0][0]
        assert ua_cnt == 2000

        hub.sql("ROLLBACK", use_root_conn=True)
        hub.sql("RESET threads", use_root_conn=True)
        assert owner.sql("SELECT count(*)::BIGINT FROM main.big_stage")["rows"][0][0] == 0
        assert owner.sql("SELECT count(*)::BIGINT FROM main.b1_target")["rows"][0][0] == 0

        # ---- (g) M4/M15/L13: Mid-tx owner SIGKILL MUST surface MESH_COMMIT_UNKNOWN & cleanly recover ----
        hub.sql("BEGIN", use_root_conn=True)
        hub.sql("INSERT INTO owner2.main.accounts VALUES (6666, 66, 'crash_mid_tx')", use_root_conn=True)
        assert hub.sql("SELECT count(*)::BIGINT FROM owner2.main.accounts WHERE id = 6666", use_root_conn=True)["rows"][0][0] == 1
        owner2.kill(signal.SIGKILL)
        commit_res = hub.sql("COMMIT", use_root_conn=True, check=False)
        assert not commit_res.get("ok"), f"Expected COMMIT against killed owner2 to fail, got {commit_res}"
        assert "MESH_COMMIT_UNKNOWN" in str(commit_res.get("error")), (
            f"Expected MESH_COMMIT_UNKNOWN after owner SIGKILL, got {commit_res}"
        )
        owner2.start()
        owner2.sql("CALL mesh_up()")
        owner2.sql("SET GLOBAL mesh_allow_writes = true", use_root_conn=True)
        _wait_reachable(hub, ["owner2"], timeout_s=20.0)
        assert owner2.sql("SELECT count(*)::BIGINT FROM main.accounts WHERE id = 6666")["rows"][0][0] == 0
        hub.sql("BEGIN", use_root_conn=True)
        hub.sql("INSERT INTO owner2.main.accounts VALUES (6667, 67, 'post_crash_ok')", use_root_conn=True)
        hub.sql("COMMIT", use_root_conn=True)
        assert owner2.sql("SELECT count(*)::BIGINT FROM main.accounts WHERE id = 6667")["rows"][0][0] == 1
    finally:
        for n in all_nodes:
            n.stop()
        shutil.rmtree(run_dir, ignore_errors=True)
