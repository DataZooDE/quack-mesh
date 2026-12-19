#!/usr/bin/env python3
"""Example 01: 3-node quickstart mesh (hub <-> region <-> plant_17)."""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _mesh_harness import MeshProcessCluster, format_box_table, free_port


def main() -> None:
    p_hub, p_reg, p_p17 = free_port(), free_port(), free_port()

    with MeshProcessCluster() as mesh:
        for name in ("hub", "region", "plant_17"):
            mesh.start_node(name)

        # Seed realistic manufacturing data on hub (sap.mara) and plant_17 (mes.orders)
        mesh.sql(
            "hub",
            """
            CREATE SCHEMA sap;
            CREATE TABLE sap.mara AS
            SELECT 'MAT-' || lpad(i::VARCHAR, 6, '0') AS matnr,
                   'Bearing Assembly #' || i::VARCHAR AS maktx
            FROM range(1, 201) t(i);
            """,
        )
        mesh.sql(
            "plant_17",
            """
            CREATE SCHEMA mes;
            CREATE TABLE mes.orders AS
            SELECT i::BIGINT AS order_id,
                   'MAT-' || lpad((((i - 1) % 200) + 1)::VARCHAR, 6, '0') AS matnr,
                   'P17' AS plant,
                   ((i % 10) + 1)::INTEGER AS qty
            FROM range(1, 1001) t(i);
            """,
        )

        # Start all 3 nodes with 2s pull gossip for snappy local convergence
        mesh.sql(
            "hub",
            f"CALL mesh_up(node_id := 'hub', listen := 'quack:127.0.0.1:{p_hub}', "
            f"advertise := 'quack:127.0.0.1:{p_hub}', pull_interval := INTERVAL 2 SECOND);",
        )
        mesh.sql(
            "region",
            f"CALL mesh_up(node_id := 'region', listen := 'quack:127.0.0.1:{p_reg}', "
            f"advertise := 'quack:127.0.0.1:{p_reg}', pull_interval := INTERVAL 2 SECOND);",
        )
        mesh.sql(
            "plant_17",
            f"CALL mesh_up(node_id := 'plant_17', listen := 'quack:127.0.0.1:{p_p17}', "
            f"advertise := 'quack:127.0.0.1:{p_p17}', pull_interval := INTERVAL 2 SECOND);",
        )

        # 1) Interactive pairing: hub <-> region (auto_approve := false)
        inv_hub = mesh.sql(
            "hub",
            "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := false, auto_approve := false);",
        )["rows"][0][0]
        assert inv_hub.startswith("qmesh-join-v1-")

        join_err: list[Exception] = []

        def _join_region() -> None:
            try:
                mesh.sql("region", f"CALL mesh_join('{inv_hub}');")
            except Exception as exc:
                join_err.append(exc)

        t = threading.Thread(target=_join_region, daemon=True)
        t.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            pend = mesh.sql("hub", "SELECT node_id FROM mesh_pending();")["rows"]
            if any(r[0] == "region" for r in pend):
                mesh.sql("hub", "CALL mesh_approve('region');")
                break
            time.sleep(0.1)
        t.join(timeout=10.0)
        assert not join_err, f"region join failed: {join_err[0]}"

        # 2) Auto-approved reusable invite: region <-> plant_17
        inv_reg = mesh.sql(
            "region",
            "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true);",
        )["rows"][0][0]
        mesh.sql("plant_17", f"CALL mesh_join('{inv_reg}');")

        # Wait for hub to discover plant_17 over 2-hop LSDB gossip
        mesh.wait_reachable("hub", "plant_17", timeout_s=15.0)

        # 3) 2-hop ping, status, routes, and federated join
        ping_res = mesh.sql("hub", "SELECT responder, hop, round(rtt_ms, 2) AS rtt_ms FROM mesh_ping('plant_17', count := 2);")
        print(format_box_table(ping_res["columns"], ping_res["rows"], "mesh_ping('plant_17')"))
        assert len(ping_res["rows"]) == 2
        assert all(r[0] == "plant_17" and r[1] == 2 for r in ping_res["rows"])

        routes_res = mesh.sql("hub", "SELECT dest, hops, path FROM mesh_routes() ORDER BY dest;")
        print(format_box_table(routes_res["columns"], routes_res["rows"], "hub mesh_routes()"))
        assert any(r[0] == "plant_17" and r[1] == 2 for r in routes_res["rows"])

        status_res = mesh.sql("hub", "SELECT node_id, state, auth_mode, link_count, pending_count FROM mesh_status();")
        print(format_box_table(status_res["columns"], status_res["rows"], "hub mesh_status()"))
        assert status_res["rows"][0][1] == "UP"

        join_res = mesh.sql(
            "hub",
            """
            SELECT m.matnr, m.maktx, count(*)::BIGINT AS orders, sum(o.qty)::BIGINT AS total_qty
            FROM plant_17.mes.orders o
            JOIN sap.mara m USING (matnr)
            WHERE m.matnr IN ('MAT-000001', 'MAT-000002', 'MAT-000003')
            GROUP BY ALL
            ORDER BY m.matnr;
            """,
        )
        print(format_box_table(join_res["columns"], join_res["rows"], "2-hop Federated Join"))
        assert len(join_res["rows"]) == 3
        assert sum(r[2] for r in join_res["rows"]) == 15
        assert sum(r[3] for r in join_res["rows"]) == 45

        print("PASS: 01_quickstart_3node_mesh")


if __name__ == "__main__":
    main()
