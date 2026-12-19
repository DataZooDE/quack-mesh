"""M3 RED E2E tests: UC2 IN-filter/Bloom bounded-bytes joins, UC3 5-plant UNION ALL pushdown, UC4 edge-to-edge join.

Follows IMPLEMENTATION-PLAN.md (QM-11-QM-13) and HLD.md (§8.4, §10 QS3)
over the isolated 6-container star topology (hub + 5 plants with zero plant-to-plant L3 reachability).
"""

from __future__ import annotations

import time

from conftest import Chain3Cluster


def test_01_network_isolation_and_wan_shaping_star6(star_cluster: Chain3Cluster) -> None:
    """Verify plants have zero L3 reachability to each other and WAN shaping (40ms, 20Mbps) works."""
    ips_pa = star_cluster.get_ips("plant_a")
    ips_pb = star_cluster.get_ips("plant_b")
    ips_p17 = star_cluster.get_ips("plant_17")
    assert len(ips_pa) == 1 and len(ips_pb) == 1 and len(ips_p17) == 1

    ip_pb = next(iter(ips_pb.values()))
    ip_p17 = next(iter(ips_p17.values()))

    iso_pa = f"""
import socket, subprocess
for host in ("plant_b", "plant_17"):
    try:
        socket.gethostbyname(host)
        raise AssertionError(f"plant_a resolved {{host}}")
    except socket.gaierror:
        pass
for ip in ("{ip_pb}", "{ip_p17}"):
    assert subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True).returncode != 0
    try:
        with socket.create_connection((ip, 9501), timeout=1.0):
            raise AssertionError(f"plant_a connected to {{ip}}")
    except OSError:
        pass
print("PLANTS_ISOLATED")
"""
    assert "PLANTS_ISOLATED" in star_cluster.exec_python("plant_a", iso_pa).stdout

    # Verify WAN shaping helper (tc netem or tcp_shaper fallback: 40ms, 20Mbps) on hub <-> plant_17
    import subprocess

    bulk_srv = """
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 19711))
s.listen(16)
while True:
    c, _ = s.accept()
    try:
        req = c.recv(16)
        if req:
            c.sendall(b"X" * (512 * 1024))
    except OSError:
        pass
    finally:
        c.close()
"""
    try:
        subprocess.run(
            ["docker", "exec", "-d", star_cluster.container_id("plant_17"), "python3", "-c", bulk_srv],
            check=True,
        )
        time.sleep(0.25)
        ep = star_cluster.shape_link(
            "hub", "plant_17", 19711, net_suffix="net_hub_p17", proxy_port=19701, delay_ms=40.0, rate_mbps=20.0
        )
        measure = f"""
import socket, time
h, p = "{ep}".split(":")
t0 = time.monotonic()
total = 0
with socket.create_connection((h, int(p)), timeout=10.0) as c:
    c.sendall(b"go")
    while True:
        buf = c.recv(65536)
        if not buf:
            break
        total += len(buf)
dt = time.monotonic() - t0
assert total == 512 * 1024
# 40ms delay + 512KB at 20Mbps (~205ms) => >= 150ms
assert dt >= 0.15, f"WAN shaping too fast: {{dt:.3f}}s"
print(f"WAN_SHAPED {{dt:.3f}}s")
"""
        res = star_cluster.exec_python("hub", measure)
        assert "WAN_SHAPED" in res.stdout
    finally:
        star_cluster.clear_shapers("hub")
        star_cluster.exec_sh("plant_17", "pkill -f 19711 2>/dev/null || true", check=False)


def test_02_pair_star_topology(star_cluster: Chain3Cluster) -> None:
    """Pair hub with all 5 isolated plants (with plant_17 WAN-shaped to 40ms, 20Mbit/s)."""
    p17_listen_port = star_cluster.shape_service_port(
        "plant_17", 9501, 9511, net_suffix="net_hub_p17", delay_ms=40.0, rate_mbps=20.0
    )

    star_cluster.node_sql(
        "hub",
        "CALL mesh_up(node_id := 'hub', listen := 'quack:0.0.0.0:9500', advertise := 'quack:hub:9500')",
    )
    inv = star_cluster.node_sql(
        "hub",
        "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true)",
    )["rows"][0][0]

    plants = [
        ("plant_17", p17_listen_port, 9501),
        ("plant_03", 9503, 9503),
        ("plant_05", 9505, 9505),
        ("plant_a", 9506, 9506),
        ("plant_b", 9507, 9507),
    ]
    for name, listen_p, adv_p in plants:
        star_cluster.node_sql(
            name,
            f"CALL mesh_up(node_id := '{name}', listen := 'quack:0.0.0.0:{listen_p}', advertise := 'quack:{name}:{adv_p}', join := '{inv}')",
        )

    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        nodes = {r[0] for r in star_cluster.node_sql("hub", "SELECT node FROM mesh_nodes() WHERE reachable")["rows"]}
        if {"plant_17", "plant_03", "plant_05", "plant_a", "plant_b"}.issubset(nodes):
            break
        time.sleep(0.5)
    else:
        raise AssertionError("Not all 5 plants discovered at hub within 15s")


def test_03_uc2_in_filter_bounded_bytes_and_80k_bloom(star_cluster: Chain3Cluster) -> None:
    """UC2: 200-key IN-filter pushdown moves <=1.2x matching bytes (BRD M2); 80k keys trigger Bloom semi-join."""
    # Case 1: 200 selective keys from hub.sap.mara joined with plant_17.mes.orders (1M rows)
    join_200 = """
    SELECT m.matnr, count(*)::BIGINT AS cnt, round(sum(o.amount_eur), 2) AS total_eur
    FROM plant_17.mes.orders o
    JOIN hub.sap.mara m USING (matnr)
    WHERE m.mtart = 'FERT' AND m.matnr <= 'MAT-000800'
    GROUP BY m.matnr
    ORDER BY m.matnr
    """
    res = star_cluster.node_sql("hub", join_200)
    assert len(res["rows"]) == 200, f"Expected 200 matched materials, got {len(res['rows'])}"
    total_matched_orders = sum(r[1] for r in res["rows"])
    assert total_matched_orders == 4000, f"Expected 4000 matching orders (20 each), got {total_matched_orders}"

    lqi = star_cluster.node_sql("hub", "FROM mesh_last_query_info()")["rows"]
    qid = lqi[0][0]
    trace_rows = star_cluster.node_sql(
        "hub",
        f"SELECT node, role, rows, bytes FROM mesh_trace('{qid}') WHERE node = 'plant_17'",
    )["rows"]
    assert trace_rows, f"Missing plant_17 trace rows for {qid}"
    p17_rows = max(r[2] for r in trace_rows)
    p17_bytes = max(r[3] for r in trace_rows)

    # Full 1M scan would transfer 1,000,000 rows (~tens of MB); bounded IN-filter transfers ~4000 rows only.
    assert p17_rows <= total_matched_orders * 1.2, (
        f"UC2 pushed too many rows from plant_17: {p17_rows} vs {total_matched_orders}"
    )
    # Estimate serialized row budget conservatively: ~64 bytes/row * matched rows * 1.2x
    assert p17_bytes <= max(total_matched_orders * 64 * 1.2, 1), (
        f"UC2 transferred too many bytes from plant_17: {p17_bytes}"
    )

    # Case 2: 80,000 selective build keys (> mesh_in_list_max=50000) -> triggers Bloom semi-join
    star_cluster.node_sql("hub", "DROP TABLE IF EXISTS main.build_80k")
    star_cluster.node_sql(
        "hub",
        "CREATE TABLE main.build_80k AS SELECT 'MAT-' || lpad((i * 2 + 1)::VARCHAR, 6, '0') AS matnr FROM range(80000) t(i)",
    )
    bloom_sql = """
    SELECT count(*)::BIGINT, round(sum(o.qty), 2)
    FROM plant_17.mes.orders o
    JOIN main.build_80k b USING (matnr)
    """
    exp = star_cluster.node_sql("hub", f"EXPLAIN {bloom_sql}")["rows"][0][1]
    assert "bloom" in exp.lower() or "mesh_bloom_contains" in exp.lower(), (
        f"Expected Bloom semi-join in EXPLAIN for 80k keys, got:\n{exp}"
    )
    bloom_res = star_cluster.node_sql("hub", bloom_sql)["rows"][0]
    assert bloom_res[0] == 500_000


def test_04_uc3_union_all_partial_aggregate_pushdown(star_cluster: Chain3Cluster) -> None:
    """UC3: UNION ALL across 5 plants pushes partial GROUP BY aggregates into every plant fragment."""
    uc3_sql = """
    SELECT plant, count(*)::BIGINT AS cnt, round(sum(amount_eur), 2) AS total_eur
    FROM (
        SELECT plant, amount_eur FROM plant_17.mes.orders
        UNION ALL
        SELECT plant, amount_eur FROM plant_03.mes.orders
        UNION ALL
        SELECT plant, amount_eur FROM plant_05.mes.orders
        UNION ALL
        SELECT plant, amount_eur FROM plant_a.mes.orders
        UNION ALL
        SELECT plant, amount_eur FROM plant_b.mes.orders
    ) all_orders
    GROUP BY plant
    ORDER BY plant
    """
    exp = star_cluster.node_sql("hub", f"EXPLAIN {uc3_sql}")["rows"][0][1]
    assert exp.count("MeshFragmentScan") >= 5 and "GROUP BY" in exp, (
        f"Expected 5 pushed partial-aggregate fragments in EXPLAIN:\n{exp}"
    )

    rows = star_cluster.node_sql("hub", uc3_sql)["rows"]
    counts = {r[0]: r[1] for r in rows}
    assert counts == {
        "P03": 100_000,
        "P05": 100_000,
        "P17": 1_000_000,
        "PA": 100_000,
        "PB": 100_000,
    }, f"Unexpected UC3 counts: {counts}"


def test_05_uc4_edge_to_edge_join_via_hub(star_cluster: Chain3Cluster) -> None:
    """UC4: join plant_a.mes.batches with plant_b.lims.results via hub (zero direct L3 route between plants)."""
    uc4_sql = """
    SELECT b.batch_id, b.matnr, r.assay_pct, r.passed
    FROM plant_a.mes.batches b
    JOIN plant_b.lims.results r USING (batch_id)
    WHERE r.passed = false
    ORDER BY b.batch_id
    LIMIT 50
    """
    rows = star_cluster.node_sql("hub", uc4_sql)["rows"]
    assert len(rows) == 50, f"Expected 50 failed batches, got {len(rows)}"
    assert rows[0][0] == "BATCH-000000" and rows[0][3] is False, f"Unexpected first row: {rows[0]}"
