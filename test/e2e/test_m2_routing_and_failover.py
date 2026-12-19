"""M2 RED E2E tests: LSDB gossip discovery, Dijkstra lowest-RTT routing, QS1/QS2/QS7 failover, revocation & key rotation.

Follows IMPLEMENTATION-PLAN.md (QM-7-QM-9) and HLD.md (§6.2-§6.3, §8.6, §8.9, §10)
over the isolated 4-container diamond topology (hub <-> {region_south, region_west} <-> plant_17).
"""

from __future__ import annotations

import threading
import time

import pytest
from conftest import Chain3Cluster


def test_01_network_isolation_and_shaping_diamond(diamond_cluster: Chain3Cluster) -> None:
    """Verify hub cannot reach plant_17 directly, relays cannot cross-talk, and TCP/netem shaping works."""
    ips_hub = diamond_cluster.get_ips("hub")
    ips_rs = diamond_cluster.get_ips("region_south")
    ips_rw = diamond_cluster.get_ips("region_west")
    ips_p17 = diamond_cluster.get_ips("plant_17")

    assert any(k.endswith("net_hub_rs") for k in ips_hub) and any(k.endswith("net_hub_rw") for k in ips_hub)
    assert not any(k.endswith("p17") for k in ips_hub), ips_hub
    assert any(k.endswith("net_rs_p17") for k in ips_p17) and any(k.endswith("net_rw_p17") for k in ips_p17)
    assert not any(k.endswith("hub_rs") or k.endswith("hub_rw") for k in ips_p17), ips_p17

    ip_p17 = next(iter(ips_p17.values()))
    ip_rw = next(iter(ips_rw.values()))

    iso_hub = f"""
import socket, subprocess
try:
    socket.gethostbyname("plant_17")
    raise AssertionError("hub resolved plant_17")
except socket.gaierror:
    pass
assert subprocess.run(["ping", "-c", "1", "-W", "1", "{ip_p17}"], capture_output=True).returncode != 0
try:
    with socket.create_connection(("{ip_p17}", 9501), timeout=1.0):
        raise AssertionError("hub connected to plant_17 TCP")
except OSError:
    pass
print("HUB_ISOLATED")
"""
    assert "HUB_ISOLATED" in diamond_cluster.exec_python("hub", iso_hub).stdout

    iso_rs = f"""
import socket, subprocess
assert subprocess.run(["ping", "-c", "1", "-W", "1", "{ip_rw}"], capture_output=True).returncode != 0
print("RELAYS_ISOLATED")
"""
    assert "RELAYS_ISOLATED" in diamond_cluster.exec_python("region_south", iso_rs).stdout

    # Verify real TCP shaper (or tc netem) enforces ~10ms vs ~80ms RTT between hub and relays
    import subprocess

    echo_srv = """
import socket, sys
port = int(sys.argv[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.listen(16)
while True:
    c, _ = s.accept()
    try:
        data = c.recv(64)
        if data:
            c.sendall(data)
    finally:
        c.close()
"""
    try:
        subprocess.run(
            ["docker", "exec", "-d", diamond_cluster.container_id("region_south"), "python3", "-c", echo_srv, "19612"],
            check=True,
        )
        subprocess.run(
            ["docker", "exec", "-d", diamond_cluster.container_id("region_west"), "python3", "-c", echo_srv, "19613"],
            check=True,
        )
        time.sleep(0.3)
        ep_rs = diamond_cluster.shape_link(
            "hub", "region_south", 19612, net_suffix="net_hub_rs", proxy_port=19602, delay_ms=10.0
        )
        ep_rw = diamond_cluster.shape_link(
            "hub", "region_west", 19613, net_suffix="net_hub_rw", proxy_port=19603, delay_ms=80.0
        )

        rtt_probe = f"""
import socket, time
def measure(host_port):
    h, p = host_port.split(":")
    t0 = time.monotonic()
    with socket.create_connection((h, int(p)), timeout=5.0) as c:
        c.sendall(b"ping")
        assert c.recv(64) == b"ping"
    return (time.monotonic() - t0) * 1000.0
r_rs = measure("{ep_rs}")
r_rw = measure("{ep_rw}")
print(f"RTT rs={{r_rs:.1f}}ms rw={{r_rw:.1f}}ms")
assert r_rs >= 8.0, f"Expected >=8ms on rs, got {{r_rs}}"
assert r_rw >= 65.0, f"Expected >=65ms on rw, got {{r_rw}}"
assert r_rw > r_rs + 40.0
"""
        res = diamond_cluster.exec_python("hub", rtt_probe)
        assert "RTT rs=" in res.stdout
    finally:
        diamond_cluster.clear_shapers("hub")
        diamond_cluster.exec_sh("region_south", "pkill -f 19612 2>/dev/null || true", check=False)
        diamond_cluster.exec_sh("region_west", "pkill -f 19613 2>/dev/null || true", check=False)


def test_02_auto_discovery_and_lowest_rtt_route(diamond_cluster: Chain3Cluster) -> None:
    """Pair adjacent links only; assert <=15s LSDB discovery of plant_17 and selection of 10ms region_south path."""
    rs_listen_port = diamond_cluster.shape_service_port(
        "region_south", 9502, 9512, net_suffix="net_hub_rs", delay_ms=10.0
    )
    rw_listen_port = diamond_cluster.shape_service_port(
        "region_west", 9503, 9513, net_suffix="net_hub_rw", delay_ms=80.0
    )

    diamond_cluster.node_sql(
        "hub",
        "CALL mesh_up(node_id := 'hub', listen := 'quack:0.0.0.0:9500', advertise := 'quack:hub:9500')",
    )
    diamond_cluster.node_sql(
        "region_south",
        f"CALL mesh_up(node_id := 'region_south', listen := 'quack:0.0.0.0:{rs_listen_port}', advertise := 'quack:region_south:9502')",
    )
    diamond_cluster.node_sql(
        "region_west",
        f"CALL mesh_up(node_id := 'region_west', listen := 'quack:0.0.0.0:{rw_listen_port}', advertise := 'quack:region_west:9503')",
    )
    diamond_cluster.node_sql(
        "plant_17",
        "CALL mesh_up(node_id := 'plant_17', listen := 'quack:0.0.0.0:9501', advertise := 'quack:plant_17:9501')",
    )

    # Pair hub <-> region_south and hub <-> region_west
    inv_hub = diamond_cluster.node_sql(
        "hub",
        "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true)",
    )["rows"][0][0]
    diamond_cluster.node_sql("region_south", f"CALL mesh_join('{inv_hub}')")
    diamond_cluster.node_sql("region_west", f"CALL mesh_join('{inv_hub}')")

    # Pair region_south <-> plant_17 and region_west <-> plant_17
    inv_rs = diamond_cluster.node_sql(
        "region_south",
        "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := false, auto_approve := true)",
    )["rows"][0][0]
    inv_rw = diamond_cluster.node_sql(
        "region_west",
        "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := false, auto_approve := true)",
    )["rows"][0][0]
    diamond_cluster.node_sql("plant_17", f"CALL mesh_join('{inv_rs}')")
    diamond_cluster.node_sql("plant_17", f"CALL mesh_join('{inv_rw}')")

    # Wait <= 15s for 5s pull gossip to converge at hub
    deadline = time.monotonic() + 15.0
    discovered = False
    while time.monotonic() < deadline:
        nodes = diamond_cluster.node_sql("hub", "SELECT node, reachable FROM mesh_nodes()")["rows"]
        if any(r[0] == "plant_17" and r[1] for r in nodes):
            discovered = True
            break
        time.sleep(0.5)
    assert discovered, "hub failed to discover plant_17 via LSDB gossip within 15s"

    # Verify auto-attached node-qualified read works without manual ATTACH
    cnt = diamond_cluster.node_sql(
        "hub", "SELECT count(*)::BIGINT FROM plant_17.mes.orders WHERE matnr = 'MAT-000007'"
    )["rows"][0][0]
    assert cnt == 20, f"Expected 20 matching orders, got {cnt}"

    # Verify Dijkstra selects lowest-RTT path via region_south and keeps region_west as alt_path
    routes = diamond_cluster.node_sql(
        "hub", "SELECT dest, path, alt_path FROM mesh_routes() WHERE dest = 'plant_17'"
    )["rows"]
    assert len(routes) == 1, f"Missing route to plant_17: {routes}"
    path_str = str(routes[0][1])
    alt_str = str(routes[0][2])
    assert "region_south" in path_str, f"Expected primary path via region_south (10ms), got {routes[0]}"
    assert "region_west" in alt_str, f"Expected backup path via region_west (80ms), got {routes[0]}"


def test_03_qs1_pre_chunk_reroute_on_relay_kill(diamond_cluster: Chain3Cluster) -> None:
    """QS1: kill region_south before first chunk arrives -> transparent reroute via region_west + 2 trace attempts."""
    # Add pre-chunk delay on region_south -> plant_17 so kill lands cleanly before first chunk returns
    diamond_cluster.shape_service_port("region_south", 9502, 9512, net_suffix="net_rs_p17", delay_ms=600.0)

    q_err: list[Exception] = []
    q_res: list[list] = []

    def _run_query() -> None:
        try:
            r = diamond_cluster.node_sql(
                "hub",
                "SELECT count(*)::BIGINT FROM plant_17.mes.orders WHERE matnr = 'MAT-000007'",
            )
            q_res.append(r["rows"])
        except Exception as exc:
            q_err.append(exc)

    t = threading.Thread(target=_run_query, daemon=True)
    t.start()
    time.sleep(0.15)
    diamond_cluster.kill("region_south")
    t.join(timeout=30.0)

    assert not q_err, f"QS1 pre-chunk reroute failed instead of succeeding via region_west: {q_err[0]}"
    assert q_res == [[[20]]], f"Unexpected QS1 result: {q_res}"

    info = diamond_cluster.node_sql("hub", "FROM mesh_last_query_info()")["rows"]
    assert info, "mesh_last_query_info() returned empty"
    qid = info[0][0]
    trace = diamond_cluster.node_sql("hub", f"FROM mesh_trace('{qid}')")["rows"]
    assert len(trace) >= 2, f"Expected >=2 attempts/hops in mesh_trace after reroute, got {trace}"


def test_04_qs2_mid_stream_relay_kill_fails_fast(diamond_cluster: Chain3Cluster) -> None:
    """QS2: kill active relay mid-stream after chunks started -> MESH_STREAM_ABORTED within deadline."""
    # Cap bandwidth on region_west so 1M-row streaming takes >2s, letting us kill mid-stream
    diamond_cluster.shape_service_port(
        "region_west", 9503, 9513, net_suffix="net_rw_p17", delay_ms=10.0, rate_mbps=2.0
    )

    res_box: list[dict] = []

    def _stream_1m() -> None:
        r = diamond_cluster.node_sql(
            "hub",
            "SELECT sum(length(o.matnr) + o.order_id::BIGINT + v.x)::BIGINT FROM plant_17.mes.orders o CROSS JOIN (VALUES (1)) v(x)",
            check=False,
        )
        res_box.append(r)

    t = threading.Thread(target=_stream_1m, daemon=True)
    t.start()
    time.sleep(0.8)
    diamond_cluster.kill("region_west")
    t.join(timeout=20.0)

    assert res_box and not res_box[0]["ok"], f"Mid-stream relay kill should fail fast, got {res_box}"
    assert "MESH_STREAM_ABORTED" in res_box[0]["error"], f"Expected MESH_STREAM_ABORTED, got {res_box[0]}"


def test_05_qs7_all_relays_down_and_nfr6_local_unaffected(diamond_cluster: Chain3Cluster) -> None:
    """QS7 & NFR-6: with both relays down, hub gets MESH_OWNER_UNREACHABLE while plant_17 local queries stay green."""
    deadline = time.monotonic() + 20.0
    res = {}
    while time.monotonic() < deadline:
        res = diamond_cluster.node_sql(
            "hub",
            "SELECT count(*)::BIGINT FROM plant_17.mes.orders WHERE matnr = 'MAT-000007'",
            check=False,
        )
        if not res["ok"] and "MESH_OWNER_UNREACHABLE" in res["error"]:
            break
        time.sleep(0.5)
    assert not res.get("ok") and "MESH_OWNER_UNREACHABLE" in res.get("error", ""), (
        f"Expected MESH_OWNER_UNREACHABLE(plant_17), got {res}"
    )

    local_cnt = diamond_cluster.node_sql("plant_17", "SELECT count(*)::BIGINT FROM mes.orders")["rows"][0][0]
    assert local_cnt == 1_000_000, f"plant_17 local query affected while uplinks down: {local_cnt}"


def test_06_revocation_last_query_info_and_key_rotation(diamond_cluster: Chain3Cluster) -> None:
    """Verify mesh_last_query_info(), mesh_rotate_key(), and mesh_revoke('plant_17') propagation <=20s."""
    diamond_cluster.start_service("region_south")
    diamond_cluster.shape_service_port("region_south", 9502, 9512, net_suffix="net_hub_rs", delay_ms=10.0)
    diamond_cluster.node_sql("region_south", "CALL mesh_up()")

    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        r = diamond_cluster.node_sql(
            "hub",
            "SELECT count(*)::BIGINT FROM plant_17.mes.orders WHERE matnr = 'MAT-000007'",
            check=False,
        )
        if r["ok"] and r["rows"] == [[20]]:
            break
        time.sleep(0.5)
    else:
        raise AssertionError("Route to plant_17 did not recover after restoring region_south")

    lqi = diamond_cluster.node_sql("hub", "FROM mesh_last_query_info()")["rows"]
    assert lqi, "mesh_last_query_info() empty"

    # Key rotation keeps queries green
    diamond_cluster.node_sql("plant_17", "CALL mesh_rotate_key()")
    after_rot = diamond_cluster.node_sql(
        "hub", "SELECT count(*)::BIGINT FROM plant_17.mes.orders WHERE matnr = 'MAT-000007'"
    )["rows"][0][0]
    assert after_rot == 20

    # Revocation propagates within <= 20s and rejects plant_17
    diamond_cluster.node_sql("hub", "CALL mesh_revoke('plant_17')")
    rev_deadline = time.monotonic() + 20.0
    revoked = False
    while time.monotonic() < rev_deadline:
        r = diamond_cluster.node_sql(
            "hub",
            "SELECT count(*)::BIGINT FROM plant_17.mes.orders WHERE matnr = 'MAT-000007'",
            check=False,
        )
        if not r["ok"] and ("MESH_REVOKED" in r["error"] or "MESH_OWNER_UNREACHABLE" in r["error"]):
            revoked = True
            break
        time.sleep(0.5)
    assert revoked, "mesh_revoke('plant_17') did not block plant_17 within 20s"
