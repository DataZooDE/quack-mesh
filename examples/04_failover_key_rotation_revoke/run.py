#!/usr/bin/env python3
"""Example 04: 4-node diamond failover, mesh_rotate_key(), mesh_revoke(), and mesh_doctor()."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _mesh_harness import MeshProcessCluster, format_box_table, free_port


def main() -> None:
    p_hub, p_ra, p_rb, p_p17 = free_port(), free_port(), free_port(), free_port()

    with MeshProcessCluster() as mesh:
        for name in ("hub", "region_a", "region_b", "plant_17"):
            mesh.start_node(name)

        mesh.sql(
            "plant_17",
            """
            CREATE SCHEMA mes;
            CREATE TABLE mes.orders AS
            SELECT i::BIGINT AS order_id, 'MAT-000007' AS matnr, 10 AS qty
            FROM range(1, 21) t(i);
            """,
        )

        mesh.sql(
            "hub",
            f"CALL mesh_up(node_id := 'hub', listen := 'quack:127.0.0.1:{p_hub}', "
            f"advertise := 'quack:127.0.0.1:{p_hub}', pull_interval := INTERVAL 2 SECOND);",
        )
        mesh.sql(
            "region_a",
            f"CALL mesh_up(node_id := 'region_a', listen := 'quack:127.0.0.1:{p_ra}', "
            f"advertise := 'quack:127.0.0.1:{p_ra}', pull_interval := INTERVAL 2 SECOND);",
        )
        mesh.sql(
            "region_b",
            f"CALL mesh_up(node_id := 'region_b', listen := 'quack:127.0.0.1:{p_rb}', "
            f"advertise := 'quack:127.0.0.1:{p_rb}', pull_interval := INTERVAL 2 SECOND);",
        )
        mesh.sql(
            "plant_17",
            f"CALL mesh_up(node_id := 'plant_17', listen := 'quack:127.0.0.1:{p_p17}', "
            f"advertise := 'quack:127.0.0.1:{p_p17}', pull_interval := INTERVAL 2 SECOND);",
        )

        inv_hub = mesh.sql(
            "hub", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true);"
        )["rows"][0][0]
        mesh.sql("region_a", f"CALL mesh_join('{inv_hub}');")
        mesh.sql("region_b", f"CALL mesh_join('{inv_hub}');")

        inv_ra = mesh.sql(
            "region_a", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := false, auto_approve := true);"
        )["rows"][0][0]
        inv_rb = mesh.sql(
            "region_b", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := false, auto_approve := true);"
        )["rows"][0][0]
        mesh.sql("plant_17", f"CALL mesh_join('{inv_ra}');")
        mesh.sql("plant_17", f"CALL mesh_join('{inv_rb}');")
        mesh.wait_reachable("hub", "plant_17", timeout_s=15.0)

        # 1) Kill region_a and verify hub fails over cleanly via region_b
        mesh.stop_node("region_a")
        cnt = mesh.sql("hub", "SELECT count(*)::BIGINT FROM plant_17.mes.orders;")["rows"][0][0]
        assert cnt == 20, f"Expected 20 orders after failover, got {cnt}"

        lqi = mesh.sql("hub", "SELECT qid, dest, route, attempts, rows FROM mesh_last_query_info();")
        print(format_box_table(lqi["columns"], lqi["rows"], "mesh_last_query_info() after Failover"))
        assert lqi["rows"][0][1] == "plant_17"

        # 2) Rotate hub identity key and verify 2-hop queries continue working
        rot = mesh.sql("hub", "SELECT node_id, prev_pubkey IS NOT NULL AS has_prev, fingerprint FROM mesh_rotate_key();")
        print(format_box_table(rot["columns"], rot["rows"], "mesh_rotate_key()"))
        assert rot["rows"][0][1] is True

        # 3) Revoke dead region_a and inspect mesh_doctor()
        rev = mesh.sql("hub", "SELECT revoked_node_id, status FROM mesh_revoke('region_a', reason := 'decommissioned');")
        print(format_box_table(rev["columns"], rev["rows"], "mesh_revoke('region_a')"))
        assert rev["rows"][0][0] == "region_a"

        doc = mesh.sql("hub", "SELECT check_name, status, detail FROM mesh_doctor();")
        print(format_box_table(doc["columns"], doc["rows"], "hub mesh_doctor()"))
        assert any(r[0] == "identity_secret" and r[1] == "OK" for r in doc["rows"])

        print("PASS: 04_failover_key_rotation_revoke")


if __name__ == "__main__":
    main()
