#!/usr/bin/env python3
"""Example 03: Deny-by-default writes, 2-hop DML, MESH_MULTI_NODE_WRITE, and zero-arg restart."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _mesh_harness import MeshProcessCluster, format_box_table, free_port


def main() -> None:
    p_hub, p_reg, p_p17 = free_port(), free_port(), free_port()

    with MeshProcessCluster() as mesh:
        for name in ("hub", "region", "plant_17"):
            mesh.start_node(name, persistent=True)

        mesh.sql(
            "hub",
            """
            CREATE SCHEMA sap;
            CREATE TABLE sap.mara AS
            SELECT 'MAT-000001' AS matnr, 'Valve Body' AS maktx;
            """,
        )
        mesh.sql(
            "plant_17",
            """
            CREATE SCHEMA mes;
            CREATE TABLE mes.work_instructions (
                wi_id BIGINT PRIMARY KEY,
                matnr VARCHAR,
                status VARCHAR
            );
            """,
        )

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

        inv_hub = mesh.sql(
            "hub", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true);"
        )["rows"][0][0]
        mesh.sql("region", f"CALL mesh_join('{inv_hub}');")
        inv_reg = mesh.sql(
            "region", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true);"
        )["rows"][0][0]
        mesh.sql("plant_17", f"CALL mesh_join('{inv_reg}');")
        mesh.wait_reachable("hub", "plant_17", timeout_s=15.0)

        # 1) Default deny-by-default on owner
        denied = mesh.sql(
            "hub",
            "INSERT INTO plant_17.mes.work_instructions VALUES (1, 'MAT-000001', 'DRAFT');",
            check=False,
        )
        assert not denied["ok"] and "MESH_WRITE_DENIED" in denied["error"], denied

        # 2) Opt in on owner and run 2-hop INSERT / UPDATE / DELETE + cross-node INSERT ... SELECT
        mesh.sql("plant_17", "SET GLOBAL mesh_allow_writes = true;")
        mesh.sql("hub", "INSERT INTO plant_17.mes.work_instructions VALUES (1, 'MAT-000001', 'DRAFT');")
        mesh.sql(
            "hub",
            "INSERT INTO plant_17.mes.work_instructions SELECT 2, matnr, 'RELEASED' FROM sap.mara;",
        )
        mesh.sql("hub", "UPDATE plant_17.mes.work_instructions SET status = 'ACTIVE' WHERE wi_id = 1;")
        mesh.sql("hub", "DELETE FROM plant_17.mes.work_instructions WHERE wi_id = 2;")

        rows_res = mesh.sql("plant_17", "SELECT wi_id, matnr, status FROM mes.work_instructions ORDER BY wi_id;")
        print(format_box_table(rows_res["columns"], rows_res["rows"], "plant_17.mes.work_instructions"))
        assert rows_res["rows"] == [[1, "MAT-000001", "ACTIVE"]]

        # 3) Multi-node write in one transaction must fail with MESH_MULTI_NODE_WRITE
        multi = mesh.sql(
            "hub",
            """
            BEGIN;
            INSERT INTO sap.mara VALUES ('MAT-000002', 'Gasket');
            INSERT INTO plant_17.mes.work_instructions VALUES (3, 'MAT-000002', 'DRAFT');
            COMMIT;
            """,
            check=False,
        )
        assert not multi["ok"] and "MESH_MULTI_NODE_WRITE" in multi["error"], multi
        mesh.sql("hub", "ROLLBACK;", check=False)

        # 4) Restart region relay process and recover via zero-arg CALL mesh_up()
        mesh.restart_node("region")
        mesh.sql("region", "CALL mesh_up();")
        resumed = mesh.sql("hub", "SELECT wi_id, status FROM plant_17.mes.work_instructions ORDER BY wi_id;")
        print(format_box_table(resumed["columns"], resumed["rows"], "After Zero-Arg Relay Restart"))
        assert resumed["rows"] == [[1, "ACTIVE"]]

        print("PASS: 03_routed_writes_and_restart")


if __name__ == "__main__":
    main()
