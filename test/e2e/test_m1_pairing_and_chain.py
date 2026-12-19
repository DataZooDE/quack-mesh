"""M1 RED E2E tests: Tailscale-style pairing, SQL-first persistence, 2-hop relay reads & idempotent writes.

Follows IMPLEMENTATION-PLAN.md (P5, §2.1-§2.2, QM-2-QM-5) and HLD.md (§6.4, §8.2, §8.5-§8.6)
over the isolated 3-container Docker Compose chain (node_c <-> node_b <-> node_a).
"""

from __future__ import annotations

import subprocess
import threading
import time

import pytest
from conftest import Chain3Cluster


def test_01_network_isolation_no_direct_c_to_a(mesh_cluster: Chain3Cluster) -> None:
    """Baseline topology check: node_c has zero L3 reachability to node_a."""
    ips_a = mesh_cluster.get_ips("node_a")
    ips_c = mesh_cluster.get_ips("node_c")
    ip_a = next(iter(ips_a.values()))

    probe = f"""
import socket, subprocess
try:
    socket.gethostbyname("node_a")
    raise AssertionError("node_c resolved node_a")
except socket.gaierror:
    pass
ping = subprocess.run(["ping", "-c", "1", "-W", "1", "{ip_a}"], capture_output=True, text=True)
assert ping.returncode != 0
try:
    with socket.create_connection(("{ip_a}", 9501), timeout=1.5):
        raise AssertionError("node_c reached node_a:9501 directly")
except OSError:
    pass
print("ISOLATION_OK")
"""
    res = mesh_cluster.exec_python("node_c", probe)
    assert "ISOLATION_OK" in res.stdout


def test_02_tailscale_style_pairing(mesh_cluster: Chain3Cluster) -> None:
    """(a) Tailscale-style pairing: pending approval flow (node_a) and auto-approve reusable key (node_c)."""
    # 1) Bootstrap hub/relay node_b
    mesh_cluster.node_sql(
        "node_b",
        "CALL mesh_up(node_id := 'node_b', listen := 'quack:0.0.0.0:9502', advertise := 'quack:node_b:9502')",
    )

    # 2) Mint one-time manual-approval token on node_b for node_a
    inv_a = mesh_cluster.node_sql(
        "node_b",
        """
        SELECT token, expires_at
        FROM mesh_invite(
            ttl          := INTERVAL 15 MINUTE,
            reusable     := false,
            ephemeral    := false,
            auto_approve := false,
            tags         := ['plant']
        )
        """,
    )
    tok_a = inv_a["rows"][0][0]
    assert tok_a.startswith("qmesh-join-v1-"), f"Unexpected token format: {tok_a}"

    # 3) node_a calls mesh_up(..., join := tok_a) concurrently (polls PAIR_STATUS until approved)
    join_errors: list[Exception] = []

    def _join_a() -> None:
        try:
            mesh_cluster.node_sql(
                "node_a",
                f"CALL mesh_up(node_id := 'node_a', listen := 'quack:0.0.0.0:9501', advertise := 'quack:node_a:9501', join := '{tok_a}')",
            )
        except Exception as exc:
            join_errors.append(exc)

    t_join = threading.Thread(target=_join_a, daemon=True)
    t_join.start()

    # Wait until node_a shows up in mesh_pending() on node_b, then approve it
    deadline = time.monotonic() + 15.0
    approved = False
    while time.monotonic() < deadline:
        if join_errors:
            raise join_errors[0]
        pend = mesh_cluster.node_sql("node_b", "SELECT node_id FROM mesh_pending()")
        if any(r[0] == "node_a" for r in pend["rows"]):
            mesh_cluster.node_sql("node_b", "CALL mesh_approve('node_a')")
            approved = True
            break
        time.sleep(0.2)

    t_join.join(timeout=15.0)
    if join_errors:
        raise join_errors[0]
    assert approved, "node_a did not appear in mesh_pending() on node_b"

    # 4) Mint reusable auto-approve token on node_b for node_c
    inv_c = mesh_cluster.node_sql(
        "node_b",
        """
        SELECT token, expires_at
        FROM mesh_invite(
            ttl          := INTERVAL 15 MINUTE,
            reusable     := true,
            ephemeral    := false,
            auto_approve := true,
            tags         := ['client']
        )
        """,
    )
    tok_c = inv_c["rows"][0][0]
    assert tok_c.startswith("qmesh-join-v1-")

    mesh_cluster.node_sql(
        "node_c",
        f"CALL mesh_up(node_id := 'node_c', listen := 'quack:0.0.0.0:9503', advertise := 'quack:node_c:9503', join := '{tok_c}')",
    )

    status_b = mesh_cluster.node_sql("node_b", "FROM mesh_status()")
    assert status_b["rows"], "mesh_status() returned no rows"
    doc_b = mesh_cluster.node_sql("node_b", "FROM mesh_doctor()")
    assert doc_b["rows"], "mesh_doctor() returned no rows"


def test_03_sql_first_state_and_secrets(mesh_cluster: Chain3Cluster) -> None:
    """(b) SQL-first state in _quack_mesh.*, redacted identity secret, and remote _quack_mesh.* isolation."""
    cfg_b = mesh_cluster.node_sql(
        "node_b",
        "SELECT node_id, listen, advertise, epoch, pubkey FROM _quack_mesh.config",
    )
    assert len(cfg_b["rows"]) == 1 and cfg_b["rows"][0][0] == "node_b", cfg_b

    links_b = mesh_cluster.node_sql(
        "node_b",
        "SELECT peer_id, uri, pubkey, secret_name, state FROM _quack_mesh.links ORDER BY peer_id",
    )
    peers = {r[0] for r in links_b["rows"]}
    assert {"node_a", "node_c"}.issubset(peers), f"Missing peers in _quack_mesh.links: {links_b}"

    secrets_b = mesh_cluster.node_sql(
        "node_b",
        "SELECT name, type, secret_string FROM duckdb_secrets() WHERE type = 'quack_mesh_identity'",
    )
    assert len(secrets_b["rows"]) == 1, f"Expected quack_mesh_identity secret: {secrets_b}"
    secret_str = str(secrets_b["rows"][0][2])
    assert "private" not in secret_str.lower() or "redacted" in secret_str.lower() or "***" in secret_str, (
        f"Secret string appears unredacted: {secret_str}"
    )

    # Remote mesh_exec / node-qualified query from node_c must NOT be able to read _quack_mesh.* on node_b or node_a
    for target_sql in (
        "SELECT * FROM node_b._quack_mesh.config",
        "SELECT * FROM node_a._quack_mesh.links",
    ):
        res = mesh_cluster.node_sql("node_c", target_sql, check=False)
        assert not res["ok"], f"Remote read of internal _quack_mesh table unexpectedly succeeded: {target_sql}"


def test_04_container_restart_persistence(mesh_cluster: Chain3Cluster) -> None:
    """(c) Restart node_b container, reopen persisted .duckdb, CALL mesh_up() zero-arg, resume 2-hop queries."""
    before_pub = mesh_cluster.node_sql("node_b", "SELECT pubkey FROM _quack_mesh.config")["rows"][0][0]

    # Real container restart (node_b_data:/data preserves /data/node_b.duckdb)
    mesh_cluster.restart("node_b")

    # Zero-arg restart call restores identity, secrets, and links from _quack_mesh.* + DuckDB SecretManager
    mesh_cluster.node_sql("node_b", "CALL mesh_up()")

    after_pub = mesh_cluster.node_sql("node_b", "SELECT pubkey FROM _quack_mesh.config")["rows"][0][0]
    assert after_pub == before_pub, "Node identity pubkey changed across restart"

    links = mesh_cluster.node_sql("node_b", "SELECT peer_id FROM _quack_mesh.links")
    assert {"node_a", "node_c"}.issubset({r[0] for r in links["rows"]})

    # Verify 2-hop query from node_c to node_a works after node_b restart
    deadline = time.monotonic() + 20.0
    last_err = ""
    while time.monotonic() < deadline:
        res = mesh_cluster.node_sql(
            "node_c",
            "SELECT count(*)::BIGINT FROM node_a.main.orders WHERE matnr = 'MAT-000007'",
            check=False,
        )
        if res["ok"] and res["rows"] == [[20]]:
            return
        last_err = str(res.get("error", res.get("rows")))
        time.sleep(0.5)
    raise AssertionError(f"2-hop query failed after node_b restart: {last_err}")


def test_05_two_hop_ping_qualified_reads_and_schema_drift(mesh_cluster: Chain3Cluster) -> None:
    """(d) 2-hop mesh_ping, node-qualified reads (incl. 100k rows), and MESH_SCHEMA_CHANGED on drift."""
    pings = mesh_cluster.node_sql("node_c", "FROM mesh_ping('node_a', count := 3)")
    assert len(pings["rows"]) == 3, f"Expected 3 ping replies, got {pings}"

    expected = mesh_cluster.node_sql(
        "node_a",
        "SELECT count(*)::BIGINT, round(sum(qty), 2) FROM main.orders WHERE matnr = 'MAT-000007'",
    )["rows"][0]
    actual = mesh_cluster.node_sql(
        "node_c",
        "SELECT count(*)::BIGINT, round(sum(qty), 2) FROM node_a.main.orders WHERE matnr = 'MAT-000007'",
    )["rows"][0]
    assert actual == expected == [20, actual[1]], f"Mismatch: actual={actual}, expected={expected}"

    # 100k-row streaming 2-hop read
    cnt_100k = mesh_cluster.node_sql(
        "node_c",
        "SELECT count(*)::BIGINT FROM (SELECT order_id, qty FROM node_a.main.orders WHERE order_id < 100000) t",
    )["rows"][0][0]
    assert cnt_100k == 100000, f"Expected 100000 rows, got {cnt_100k}"

    # Schema drift detection (QM-4): alter column type on node_a after node_c caches schema
    mesh_cluster.node_sql("node_a", "DROP TABLE IF EXISTS main.drift_tbl")
    mesh_cluster.node_sql("node_a", "CREATE TABLE main.drift_tbl (id INTEGER, val VARCHAR)")
    mesh_cluster.node_sql("node_a", "INSERT INTO main.drift_tbl VALUES (1, '42')")

    # Wait briefly for catalog visibility if needed, then bind/query on node_c
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        r = mesh_cluster.node_sql("node_c", "SELECT id, val FROM node_a.main.drift_tbl", check=False)
        if r["ok"]:
            break
        time.sleep(0.5)
    else:
        raise AssertionError("node_c never saw node_a.main.drift_tbl")

    # Mutate schema on node_a immediately before LSA/catalog digest refresh, then re-query on node_c
    mesh_cluster.node_sql("node_a", "ALTER TABLE main.drift_tbl ALTER COLUMN val TYPE BIGINT USING val::BIGINT")
    drift_res = mesh_cluster.node_sql("node_c", "SELECT id, val FROM node_a.main.drift_tbl", check=False)
    assert not drift_res["ok"] and "MESH_SCHEMA_CHANGED" in drift_res["error"], (
        f"Expected MESH_SCHEMA_CHANGED, got: {drift_res}"
    )


def test_06_two_hop_idempotent_writes_and_replay_dedupe(mesh_cluster: Chain3Cluster) -> None:
    """(e) 2-hop single-owner write, cross-node INSERT...SELECT, MESH_MULTI_NODE_WRITE, and qid replay dedupe."""
    mesh_cluster.node_sql("node_a", "SET GLOBAL mesh_allow_writes = true")
    mesh_cluster.node_sql("node_a", "DELETE FROM main.work_instructions WHERE wi_id < 0")

    # 1) 2-hop routed single-owner INSERT
    mesh_cluster.node_sql(
        "node_c",
        """
        INSERT INTO node_a.main.work_instructions
        VALUES (-1001, 'MAT-000001', 'P10', 10, 'm1-2hop-write', TIMESTAMP '2026-01-01 00:00:00')
        """,
    )
    cnt1 = mesh_cluster.node_sql("node_a", "SELECT count(*)::BIGINT FROM main.work_instructions WHERE wi_id = -1001")[
        "rows"
    ][0][0]
    assert cnt1 == 1, f"Expected exact 1 row on node_a, got {cnt1}"

    # 2) Cross-node INSERT INTO node_a ... SELECT FROM node_b
    mesh_cluster.node_sql(
        "node_c",
        """
        INSERT INTO node_a.main.work_instructions
        SELECT -2000 - row_number() OVER (), matnr, 'P10', 10, maktx, TIMESTAMP '2026-01-01 00:00:00'
        FROM node_b.main.mara
        WHERE mtart = 'ROH'
        ORDER BY matnr
        LIMIT 5
        """,
    )
    cnt5 = mesh_cluster.node_sql(
        "node_a",
        "SELECT count(*)::BIGINT FROM main.work_instructions WHERE wi_id BETWEEN -2005 AND -2001",
    )["rows"][0][0]
    assert cnt5 == 5, f"Expected 5 cross-node inserted rows, got {cnt5}"

    # 3) Multi-node write transaction rejected with MESH_MULTI_NODE_WRITE
    multi_res = mesh_cluster.node_sql(
        "node_c",
        """
        BEGIN;
        INSERT INTO node_a.main.work_instructions VALUES (-3001, 'MAT-000001', 'P10', 10, 'bad', TIMESTAMP '2026-01-01 00:00:00');
        INSERT INTO node_b.main.mara VALUES ('MAT-BAD', 'bad', 'ROH', 1.0);
        COMMIT;
        """,
        check=False,
    )
    if multi_res["ok"]:
        pytest.fail("Multi-node write transaction unexpectedly committed")
    assert "MESH_MULTI_NODE_WRITE" in multi_res["error"], f"Expected MESH_MULTI_NODE_WRITE, got: {multi_res}"
    mesh_cluster.node_sql("node_c", "ROLLBACK", check=False)

    # 4) Replay same signed WRITE envelope (same qid) twice via mesh_exec -> idempotent 1x row count on node_a
    iface_c = mesh_cluster.iface_for_network("node_c", "net_cb")
    sniffer_code = f"""
import base64, json, re, socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.bind(("{iface_c}", 0))
s.settimeout(0.2)
print("SNIFF_READY", flush=True)
deadline = time.monotonic() + 20.0
pat = re.compile(rb"mesh_exec\\('([A-Za-z0-9_=-]{{20,}})'\\)")
buf = b""
while time.monotonic() < deadline:
    try:
        pkt = s.recv(65535)
    except TimeoutError:
        continue
    buf = (buf + pkt)[-32768:]
    for m in pat.finditer(buf):
        raw_b64 = m.group(1).decode("ascii")
        padded = raw_b64 + "=" * (-len(raw_b64) % 4)
        try:
            env = json.loads(base64.urlsafe_b64decode(padded))
            if env.get("kind") == "WRITE":
                print("CAPTURED:" + raw_b64, flush=True)
                sys.exit(0)
        except Exception:
            continue
sys.exit(1)
"""
    cid_c = mesh_cluster.container_id("node_c")
    sniffer = subprocess.Popen(
        ["docker", "exec", "-i", cid_c, "python3", "-u", "-c", sniffer_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = sniffer.stdout.readline().strip()
        assert ready == "SNIFF_READY", f"Sniffer failed to start: {ready} / {sniffer.stderr.read()}"

        mesh_cluster.node_sql(
            "node_c",
            """
            INSERT INTO node_a.main.work_instructions
            VALUES (-4001, 'MAT-000001', 'P10', 10, 'idempotent-write', TIMESTAMP '2026-01-01 00:00:00')
            """,
        )
        out, err = sniffer.communicate(timeout=15)
        assert sniffer.returncode == 0, f"Failed to capture mesh_exec WRITE envelope: {out} / {err}"
        captured_line = [ln for ln in out.splitlines() if ln.startswith("CAPTURED:")][0]
        envelope_b64 = captured_line.split(":", 1)[1].strip()
    finally:
        if sniffer.poll() is None:
            sniffer.kill()
            sniffer.wait(timeout=5)

    wlog = mesh_cluster.node_sql(
        "node_a",
        "SELECT qid, batch, rows FROM _quack_mesh.write_log ORDER BY applied_at DESC LIMIT 1",
    )
    assert len(wlog["rows"]) == 1, f"Expected write_log entry on node_a: {wlog}"

    # Replay the exact same signed WRITE envelope (same qid) over the 2-hop Quack link via mesh_exec
    replay_res = mesh_cluster.node_sql(
        "node_c",
        f"FROM quack_query('quack:node_b:9502', 'FROM mesh_exec(''{envelope_b64}'')', disable_ssl=true)",
    )
    assert replay_res["ok"], f"Replay of duplicate qid WRITE envelope failed: {replay_res}"

    cnt_4001 = mesh_cluster.node_sql(
        "node_a",
        "SELECT count(*)::BIGINT FROM main.work_instructions WHERE wi_id = -4001",
    )["rows"][0][0]
    assert cnt_4001 == 1, f"Expected exact 1x row count for -4001 after replay, got {cnt_4001}"
