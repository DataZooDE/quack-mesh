"""M0 Quack 2.0.1 contract, network isolation, R1 multi-chunk, and R7 payload E2E tests."""

from __future__ import annotations

import json
import subprocess

import pytest
from conftest import Chain3Cluster


def test_network_isolation_no_direct_c_to_a(chain_cluster: Chain3Cluster) -> None:
    """node_c is only on net_cb and has zero L3 IP reachability to node_a (only on net_ba)."""
    ips_a = chain_cluster.get_ips("node_a")
    ips_b = chain_cluster.get_ips("node_b")
    ips_c = chain_cluster.get_ips("node_c")

    assert len(ips_a) == 1 and any(k.endswith("net_ba") for k in ips_a), f"Unexpected node_a nets: {ips_a}"
    assert len(ips_c) == 1 and any(k.endswith("net_cb") for k in ips_c), f"Unexpected node_c nets: {ips_c}"
    assert any(k.endswith("net_ba") for k in ips_b) and any(k.endswith("net_cb") for k in ips_b), (
        f"Unexpected node_b nets: {ips_b}"
    )

    ip_a = next(iter(ips_a.values()))

    probe = f"""
import socket, subprocess

try:
    resolved = socket.gethostbyname("node_a")
    raise AssertionError(f"node_c unexpectedly resolved node_a to {{resolved}}")
except socket.gaierror:
    pass

ping = subprocess.run(["ping", "-c", "1", "-W", "1", "{ip_a}"], capture_output=True, text=True)
assert ping.returncode != 0, f"node_c unexpectedly pinged node_a ({ip_a}): {{ping.stdout}}"

try:
    with socket.create_connection(("{ip_a}", 9501), timeout=1.5):
        raise AssertionError("node_c unexpectedly connected to node_a:9501 over TCP")
except OSError:
    pass

with socket.create_connection(("node_b", 9502), timeout=2.0):
    pass
print("ISOLATION_OK")
"""
    res = chain_cluster.exec_python("node_c", probe)
    assert "ISOLATION_OK" in res.stdout


def test_tc_netem_helper_works(chain_cluster: Chain3Cluster) -> None:
    """Verify tc netem adds real RTT delay on net_cb and clears cleanly."""
    iface_c = chain_cluster.iface_for_network("node_c", "net_cb")
    try:
        try:
            chain_cluster.tc_netem("node_c", iface_c, "delay 25ms")
        except RuntimeError as exc:
            if "Specified qdisc kind is unknown" in str(exc):
                pytest.skip("sch_netem qdisc unavailable in running host kernel")
            raise
        ping = chain_cluster.exec_sh("node_c", "ping -c 3 -i 0.1 node_b")
        rtt_line = [ln for ln in ping.stdout.splitlines() if "min/avg/max" in ln][0]
        avg_ms = float(rtt_line.split("=")[1].strip().split("/")[1])
        assert avg_ms >= 20.0, f"Expected >=20ms avg RTT with 25ms netem, got {avg_ms}ms ({rtt_line})"
    finally:
        chain_cluster.tc_clear("node_c", iface_c)


def test_f1_to_f7_quack_contract_over_docker_network(chain_cluster: Chain3Cluster) -> None:
    """Verify FINDINGS F1-F7 over isolated Docker networks with realistic manufacturing data."""
    script_c = """
import duckdb

c = duckdb.connect(":memory:")
c.sql("LOAD httpfs; LOAD quack")
c.sql("ATTACH 'quack:node_b:9502' AS nb (TOKEN 'tok_b_1234', DISABLE_SSL true)")

# F1/F2: 1-hop C->B query over mara (50,000 rows)
mara_cnt = c.sql("SELECT count(*) FROM nb.mara").fetchall()[0][0]
assert mara_cnt == 50000, f"Expected 50000 mara rows, got {mara_cnt}"

# F2: 2-hop relay C->B->A via nb.query(...) over orders (1,000,000 rows, 20 per matnr)
f2_cnt = c.sql("FROM nb.query('SELECT count(*) FROM na.orders WHERE matnr = ''MAT-000007''')").fetchall()[0][0]
assert f2_cnt == 20, f"Expected 20 rows for MAT-000007, got {f2_cnt}"

# F2: 2-hop nested quack_query
f2_nested = c.sql(
    "FROM quack_query('quack:node_b:9502', "
    "'SELECT count(*) FROM quack_query(''quack:node_a:9501'', ''SELECT count(*) FROM orders'', disable_ssl=true, token=''tok_a_1234'')', "
    "disable_ssl=true, token='tok_b_1234')"
).fetchall()[0][0]
assert f2_nested == 1, f"Unexpected nested quack_query result: {f2_nested}"

# F3: Join on relay B between A.orders and B.mara
f3 = c.sql(
    "FROM nb.query('SELECT m.mtart, count(*)::BIGINT AS cnt, round(sum(o.amount_eur), 2) AS total "
    "FROM na.orders o JOIN mara m USING (matnr) WHERE m.matnr = ''MAT-000007'' GROUP BY 1')"
).fetchall()
assert len(f3) == 1 and f3[0][1] == 20, f"Unexpected F3 join result: {f3}"

# F4: Transitive catalog visible, but 4-part name nb.na.main.orders must fail in SQL
dbs = [r[0] for r in c.sql("SELECT database_name FROM duckdb_databases()").fetchall()]
assert "nb" in dbs, f"nb missing from databases: {dbs}"
try:
    c.sql("SELECT count(*) FROM nb.na.main.orders").fetchall()
    raise AssertionError("4-part name unexpectedly succeeded")
except Exception:
    pass

# F7 (2-hop): nb.query() is a TableFunction whose Bind + Execute both run the query,
# so INSERT ... RETURNING executes 2x in stock Quack 2.0.1 (motivating mesh_write_log dedupe).
c.sql("FROM nb.query('DELETE FROM na.work_instructions WHERE wi_id < 0')").fetchall()
ret = c.sql(
    "FROM nb.query('INSERT INTO na.work_instructions VALUES "
    "(-9001, ''MAT-000001'', ''P10'', 10, ''docker-e2e-write'', TIMESTAMP ''2026-01-01 00:00:00'') RETURNING wi_id')"
).fetchall()
assert ret == [(-9001,)], f"Unexpected F7 RETURNING: {ret}"

verify = c.sql("FROM nb.query('SELECT instruction FROM na.work_instructions WHERE wi_id = -9001')").fetchall()
assert verify == [("docker-e2e-write",), ("docker-e2e-write",)], f"Unexpected 2-hop write visibility: {verify}"

c.sql("FROM nb.query('DELETE FROM na.work_instructions WHERE wi_id < 0')").fetchall()
print("F1_F7_C_OK")
"""
    res_c = chain_cluster.exec_python("node_c", script_c)
    assert "F1_F7_C_OK" in res_c.stdout

    # F5 / F6 EXPLAIN + F7 1-hop direct ATTACH INSERT (executes 1x) on node_b -> node_a
    script_b = """
import duckdb

b = duckdb.connect(":memory:")
b.sql("LOAD httpfs; LOAD quack")
b.sql("CREATE TABLE mara AS SELECT 'MAT-' || lpad((i + 1)::VARCHAR, 6, '0') AS matnr, 'M' || i AS maktx FROM range(50000) t(i)")
b.sql("ATTACH 'quack:node_a:9501' AS na (TOKEN 'tok_a_1234', DISABLE_SSL true)")

# F5 / F6: EXPLAIN shows remote Quack scan with no semi-join pushdown on local join
p1 = b.sql("EXPLAIN SELECT qty FROM na.orders WHERE plant = 'P10'").fetchall()[0][1]
p2 = b.sql("EXPLAIN SELECT m.maktx, sum(o.qty) FROM na.orders o JOIN mara m USING (matnr) WHERE m.matnr = 'MAT-000007' GROUP BY 1").fetchall()[0][1]
assert "Quack" in p1, p1
assert "Quack" in p2, p2

# F7 (1-hop ATTACH INSERT): executes exactly 1x
b.sql("DELETE FROM na.work_instructions WHERE wi_id = -9002").fetchall()
b.sql(
    "INSERT INTO na.work_instructions VALUES "
    "(-9002, 'MAT-000001', 'P10', 10, 'attach-1hop-write', TIMESTAMP '2026-01-01 00:00:00')"
).fetchall()
cnt_b = b.sql("SELECT count(*) FROM na.work_instructions WHERE wi_id = -9002").fetchall()[0][0]
assert cnt_b == 1, f"Expected 1x row for 1-hop ATTACH INSERT, got {cnt_b}"
b.sql("DELETE FROM na.work_instructions WHERE wi_id = -9002").fetchall()
print("F1_F7_B_OK")
"""
    res_b = chain_cluster.exec_python("node_b", script_b)
    assert "F1_F7_B_OK" in res_b.stdout


def test_r1_multichunk_1m_10x(chain_cluster: Chain3Cluster) -> None:
    """R1 multi-chunk: 1M-row scan 10 consecutive times (1-hop B->A & 2-hop C->B->A, Python & CLI)."""
    # 1-hop Python (B -> A)
    one_hop_py = """
import duckdb, time

c = duckdb.connect(":memory:")
c.sql("LOAD httpfs; LOAD quack")
c.sql("ATTACH 'quack:node_a:9501' AS na (TOKEN 'tok_a_1234', DISABLE_SSL true)")
c.sql("CREATE TABLE plants AS SELECT 'P' || (i + 10)::VARCHAR AS plant FROM range(5) t(i)")

for i in range(10):
    t0 = time.monotonic()
    cnt = c.sql("SELECT count(*) FROM na.orders o JOIN plants p USING (plant)").fetchall()[0][0]
    assert cnt == 1000000, f"1hop py run {i}: got {cnt}"
    print(f"py 1hop {i}: OK ({time.monotonic() - t0:.3f}s)", flush=True)
"""
    res_1py = chain_cluster.exec_python("node_b", one_hop_py, timeout=180)
    assert "py 1hop 9: OK" in res_1py.stdout

    # 2-hop Python (C -> B -> A via nb.query and quack_query)
    two_hop_py = """
import duckdb, time

c = duckdb.connect(":memory:")
c.sql("LOAD httpfs; LOAD quack")
c.sql("ATTACH 'quack:node_b:9502' AS nb (TOKEN 'tok_b_1234', DISABLE_SSL true)")
c.sql("CREATE TABLE plants AS SELECT 'P' || (i + 10)::VARCHAR AS plant FROM range(5) t(i)")

for i in range(10):
    t0 = time.monotonic()
    cnt_a = c.sql("SELECT count(*) FROM nb.query('FROM na.orders') o JOIN plants p USING (plant)").fetchall()[0][0]
    assert cnt_a == 1000000, f"2hop attach run {i}: got {cnt_a}"
    cnt_q = c.sql(
        "SELECT count(*) FROM quack_query('quack:node_b:9502', 'FROM na.orders', disable_ssl=true, token='tok_b_1234') o JOIN plants p USING (plant)"
    ).fetchall()[0][0]
    assert cnt_q == 1000000, f"2hop quack_query run {i}: got {cnt_q}"
    print(f"py 2hop {i}: OK ({time.monotonic() - t0:.3f}s)", flush=True)
"""
    res_2py = chain_cluster.exec_python("node_c", two_hop_py, timeout=180)
    assert "py 2hop 9: OK" in res_2py.stdout

    # 2-hop DuckDB 2.0.1 CLI (C -> B -> A, 10 consecutive queries)
    cli_stmts = [
        "LOAD httpfs;",
        "LOAD quack;",
        "ATTACH 'quack:node_b:9502' AS nb (TOKEN 'tok_b_1234', DISABLE_SSL true);",
        "CREATE TABLE plants AS SELECT 'P' || (i + 10)::VARCHAR AS plant FROM range(5) t(i);",
    ]
    for _ in range(10):
        cli_stmts.append("SELECT count(*) AS cnt FROM nb.query('FROM na.orders') o JOIN plants p USING (plant);")
    res_cli = chain_cluster.exec_duckdb_cli("node_c", "\n".join(cli_stmts), timeout=180)
    rows = [json.loads(line)[0] for line in res_cli.stdout.strip().splitlines()]
    assert len(rows) == 10 and all(r["cnt"] == 1000000 for r in rows), f"Unexpected CLI rows: {rows[:3]}"


def test_r1_stale_attach_invalid_connection_id_repro(chain_cluster: Chain3Cluster) -> None:
    """Reproduce exact R1 error ('Invalid Input Error: Invalid connection id') on stale ATTACH after server restart,
    and verify stateless quack_query recovers cleanly without client re-ATTACH.
    """
    start_aux = """
import os, signal, subprocess, sys, time

srv_code = '''
import duckdb, os, signal, threading, time
con = duckdb.connect(":memory:")
con.sql("LOAD httpfs; LOAD quack")
con.sql("CREATE TABLE items AS SELECT i AS id, i % 10 AS k FROM range(100000) t(i)")
con.sql("CALL quack_serve('quack:0.0.0.0:9511', disable_ssl=true, allow_other_hostname=true, token='tok_aux_1')")
print("READY", flush=True)
ev = threading.Event()
signal.signal(signal.SIGTERM, lambda *_: ev.set())
ev.wait()
os._exit(0)
'''

p = subprocess.Popen(["python3", "-u", "-c", srv_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
line = p.stdout.readline().strip()
assert line == "READY", f"Aux server failed to start: {line} / {p.stderr.read()}"
with open("/tmp/aux9511.pid", "w", encoding="utf-8") as f:
    f.write(str(p.pid))
"""
    stop_aux = "if [ -f /tmp/aux9511.pid ]; then kill $(cat /tmp/aux9511.pid) 2>/dev/null || true; rm -f /tmp/aux9511.pid; fi"

    cid_b = chain_cluster.container_id("node_b")
    cid_a = chain_cluster.container_id("node_a")

    chain_cluster.exec_python("node_a", start_aux)
    try:
        b_script = """
import duckdb, sys
b = duckdb.connect(":memory:")
b.sql("LOAD httpfs; LOAD quack")
b.sql("ATTACH 'quack:node_a:9511' AS aux (TOKEN 'tok_aux_1', DISABLE_SSL true)")
b.sql("CREATE TABLE keys AS SELECT i AS k FROM range(10) t(i)")
assert b.sql("SELECT count(*) FROM aux.items i JOIN keys k USING (k)").fetchall()[0][0] == 100000
print("ATTACHED", flush=True)
sys.stdin.readline()
try:
    b.sql("SELECT count(*) FROM aux.items i JOIN keys k USING (k)").fetchall()
    raise AssertionError("Stale ATTACH unexpectedly succeeded after server restart")
except Exception as exc:
    assert "Invalid connection id" in str(exc), f"Expected Invalid connection id, got: {exc}"
    print("GOT_INVALID_CONN_ID", flush=True)

cnt = b.sql(
    "SELECT count(*) FROM quack_query('quack:node_a:9511', 'FROM items', disable_ssl=true, token='tok_aux_1') i JOIN keys k USING (k)"
).fetchall()[0][0]
assert cnt == 100000, f"quack_query failed after restart: {cnt}"
print("QUACK_QUERY_RECOVERED", flush=True)
"""
        proc = subprocess.Popen(
            ["docker", "exec", "-i", cid_b, "python3", "-u", "-c", b_script],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            first = proc.stdout.readline().strip()
            assert first == "ATTACHED", f"Unexpected output: {first} / {proc.stderr.read()}"
            # Restart aux server on node_a:9511 while node_b holds ATTACH
            subprocess.run(["docker", "exec", cid_a, "sh", "-lc", stop_aux], check=True)
            chain_cluster.exec_python("node_a", start_aux)
            proc.stdin.write("GO\n")
            proc.stdin.flush()
            out, err = proc.communicate(timeout=30)
            assert proc.returncode == 0, f"Repro failed (rc={proc.returncode}):\nOUT:{out}\nERR:{err}"
            assert "GOT_INVALID_CONN_ID" in out and "QUACK_QUERY_RECOVERED" in out, out
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    finally:
        chain_cluster.exec_sh("node_a", stop_aux, check=False)


def test_r7_payload_limit_probe(chain_cluster: Chain3Cluster) -> None:
    """R7 probe: measure SQL payload sizes (1MB, 4MB, 8MB, 16MB inline VALUES) over 1-hop & 2-hop Quack."""
    script = """
import json, time
import duckdb

c = duckdb.connect(":memory:")
c.sql("LOAD httpfs; LOAD quack")
c.sql("ATTACH 'quack:node_b:9502' AS nb (TOKEN 'tok_b_1234', DISABLE_SSL true)")

results = {}
for mb in (1, 4, 8, 16):
    n_bytes = mb * 1024 * 1024
    row_str = "X" * 1000
    n_rows = n_bytes // 1010
    values_sql = ",".join(f"({i}, '{row_str}')" for i in range(n_rows))
    inner_sql = f"SELECT count(*)::BIGINT AS cnt, sum(length(v))::BIGINT AS bytes FROM (VALUES {values_sql}) t(k, v)"
    escaped_once = inner_sql.replace("'", "''")
    na_wrapped = f"SELECT * FROM na.query('{escaped_once}')"
    escaped_twice = na_wrapped.replace("'", "''")

    entry = {}
    for hop, q in [
        ("1hop_cb", f"SELECT * FROM quack_query('quack:node_b:9502', '{escaped_once}', disable_ssl=true, token='tok_b_1234')"),
        ("2hop_cba", f"SELECT * FROM nb.query('{escaped_twice}')"),
    ]:
        t0 = time.monotonic()
        try:
            res = c.sql(q).fetchall()
            expected = [n_rows, n_rows * 1000]
            assert list(res[0]) == expected, f"{mb}MB {hop} result mismatch: {res[0]} != {expected}"
            entry[hop] = {
                "ok": True,
                "sql_bytes": len(inner_sql),
                "elapsed_s": round(time.monotonic() - t0, 3),
                "result": res[0],
            }
        except Exception as exc:
            entry[hop] = {
                "ok": False,
                "sql_bytes": len(inner_sql),
                "elapsed_s": round(time.monotonic() - t0, 3),
                "error": str(exc)[:200],
            }
    results[f"{mb}MB"] = entry

print("R7_RESULTS=" + json.dumps(results))
for mb in (1, 4, 8, 16):
    key = f"{mb}MB"
    assert results[key]["1hop_cb"]["ok"], f"{key} 1-hop failed: {results[key]}"
    assert results[key]["2hop_cba"]["ok"], f"{key} 2-hop failed: {results[key]}"
"""
    res = chain_cluster.exec_python("node_c", script, timeout=240)
    print(res.stdout)
    assert "R7_RESULTS=" in res.stdout
