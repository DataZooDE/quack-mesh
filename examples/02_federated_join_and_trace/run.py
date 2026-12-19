#!/usr/bin/env python3
"""Example 02: Selective 50-key federated join, 2-plant UNION ALL, EXPLAIN, and mesh_trace()."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _mesh_harness import MeshProcessCluster, format_box_table, free_port


def main() -> None:
    p_hub, p_reg, p_p17, p_p03 = free_port(), free_port(), free_port(), free_port()

    with MeshProcessCluster() as mesh:
        for name in ("hub", "region", "plant_17", "plant_03"):
            mesh.start_node(name)

        mesh.sql(
            "hub",
            """
            CREATE SCHEMA sap;
            CREATE TABLE sap.mara AS
            SELECT 'MAT-' || lpad(i::VARCHAR, 6, '0') AS matnr,
                   'Grade-' || chr((65 + (i % 6))::INTEGER) AS grade
            FROM range(1, 5001) t(i);
            """,
        )
        mesh.sql(
            "plant_17",
            """
            CREATE SCHEMA mes;
            CREATE TABLE mes.orders AS
            SELECT i::BIGINT AS order_id,
                   'MAT-' || lpad((((i - 1) % 5000) + 1)::VARCHAR, 6, '0') AS matnr,
                   ((i % 5) + 1)::INTEGER AS qty
            FROM range(1, 200001) t(i);
            """,
        )
        mesh.sql(
            "plant_03",
            """
            CREATE SCHEMA mes;
            CREATE TABLE mes.orders AS
            SELECT i::BIGINT AS order_id,
                   'MAT-' || lpad((((i - 1) % 5000) + 1)::VARCHAR, 6, '0') AS matnr,
                   2::INTEGER AS qty
            FROM range(1, 50001) t(i);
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
        mesh.sql(
            "plant_03",
            f"CALL mesh_up(node_id := 'plant_03', listen := 'quack:127.0.0.1:{p_p03}', "
            f"advertise := 'quack:127.0.0.1:{p_p03}', pull_interval := INTERVAL 2 SECOND);",
        )

        inv_hub = mesh.sql(
            "hub", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true);"
        )["rows"][0][0]
        mesh.sql("region", f"CALL mesh_join('{inv_hub}');")
        inv_reg = mesh.sql(
            "region", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true);"
        )["rows"][0][0]
        mesh.sql("plant_17", f"CALL mesh_join('{inv_reg}');")
        mesh.sql("plant_03", f"CALL mesh_join('{inv_reg}');")

        mesh.wait_reachable("hub", "plant_17", timeout_s=15.0)
        mesh.wait_reachable("hub", "plant_03", timeout_s=15.0)

        join_sql = """
            SELECT m.grade, count(*)::BIGINT AS matching_orders, sum(o.qty)::BIGINT AS total_qty
            FROM plant_17.mes.orders o
            JOIN (SELECT matnr, grade FROM sap.mara WHERE matnr <= 'MAT-000050') m USING (matnr)
            GROUP BY m.grade
            ORDER BY m.grade
        """
        explain_res = mesh.sql("hub", f"EXPLAIN {join_sql};")
        explain_text = "\n".join(str(r[1]) for r in explain_res["rows"])
        assert "Mesh" in explain_text, f"Expected Mesh operator in EXPLAIN, got:\n{explain_text}"
        print("\n── EXPLAIN (excerpt) ──")
        for line in explain_text.splitlines():
            if any(k in line for k in ("MESH", "Mesh", "IN (", "PLANT_17", "plant_17")):
                print(line[:110])

        res = mesh.sql("hub", join_sql + ";")
        print(format_box_table(res["columns"], res["rows"], "Selective 50-Key Federated Join"))
        total_orders = sum(r[1] for r in res["rows"])
        assert total_orders == 2000, f"Expected 2000 matching orders (50 * 40), got {total_orders}"

        trace_res = mesh.sql(
            "hub",
            "SELECT attempt, hop, node, role, rows, bytes FROM mesh_trace() ORDER BY attempt, hop;",
        )
        print(format_box_table(trace_res["columns"], trace_res["rows"], "mesh_trace()"))
        assert trace_res["rows"], "Expected non-empty mesh_trace()"
        assert all(r[4] <= 2500 for r in trace_res["rows"]), f"Expected bounded rows, got {trace_res['rows']}"

        union_res = mesh.sql(
            "hub",
            """
            SELECT plant, count(*)::BIGINT AS n, sum(qty)::BIGINT AS sum_qty
            FROM (
                SELECT 'plant_17' AS plant, qty FROM plant_17.mes.orders
                UNION ALL
                SELECT 'plant_03' AS plant, qty FROM plant_03.mes.orders
            ) u
            GROUP BY plant
            ORDER BY plant;
            """,
        )
        print(format_box_table(union_res["columns"], union_res["rows"], "2-Plant UNION ALL Aggregate"))
        assert union_res["rows"] == [["plant_03", 50000, 100000], ["plant_17", 200000, 600000]]

        print("PASS: 02_federated_join_and_trace")


if __name__ == "__main__":
    main()
