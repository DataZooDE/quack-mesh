#!/usr/bin/env python3
"""Example 06: Python duckdb client querying a 2-hop mesh into Python records."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _mesh_harness import MeshProcessCluster, format_box_table, free_port


def main() -> None:
    p_hub, p_reg, p_p17 = free_port(), free_port(), free_port()

    with MeshProcessCluster() as mesh:
        for name in ("hub", "region", "plant_17"):
            mesh.start_node(name)

        mesh.sql(
            "hub",
            """
            CREATE SCHEMA lims;
            CREATE TABLE lims.results AS
            SELECT 'BATCH-' || lpad(i::VARCHAR, 4, '0') AS batch_id,
                   round(96.0 + (i % 4) * 0.8, 2) AS assay_pct
            FROM range(1, 6) t(i);
            """,
        )
        mesh.sql(
            "plant_17",
            """
            CREATE SCHEMA mes;
            CREATE TABLE mes.batches AS
            SELECT 'BATCH-' || lpad(i::VARCHAR, 4, '0') AS batch_id,
                   CASE WHEN i = 3 THEN 'HOLD' ELSE 'RELEASED' END AS qc_status
            FROM range(1, 6) t(i);
            """,
        )

        for name, port in (("hub", p_hub), ("region", p_reg), ("plant_17", p_p17)):
            mesh.sql(
                name,
                f"CALL mesh_up(node_id := '{name}', listen := 'quack:127.0.0.1:{port}', "
                f"advertise := 'quack:127.0.0.1:{port}', pull_interval := INTERVAL 2 SECOND);",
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

        res = mesh.sql(
            "hub",
            """
            SELECT b.batch_id, b.qc_status, l.assay_pct
            FROM plant_17.mes.batches b
            JOIN lims.results l USING (batch_id)
            ORDER BY b.batch_id;
            """,
        )
        records = [dict(zip(res["columns"], row)) for row in res["rows"]]
        print(format_box_table(res["columns"], res["rows"], "Python Client Records"))
        assert len(records) == 5
        assert records[2]["qc_status"] == "HOLD"

        status = mesh.sql("hub", "SELECT node_id, state, link_count, pending_count FROM mesh_status();")
        trace = mesh.sql("hub", "SELECT attempt, hop, node, role, rows FROM mesh_trace() ORDER BY attempt, hop;")
        print(format_box_table(status["columns"], status["rows"], "mesh_status()"))
        print(format_box_table(trace["columns"], trace["rows"], "mesh_trace()"))
        assert status["rows"][0][1] == "UP"
        assert len(trace["rows"]) >= 1

        print("PASS: 06_python_client")


if __name__ == "__main__":
    main()
