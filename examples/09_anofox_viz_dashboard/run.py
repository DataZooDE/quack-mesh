#!/usr/bin/env python3
"""Example 09: Visualize a real 3-node mesh + 25-node snapshot via anofox-visualization."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _mesh_harness import MeshProcessCluster, free_port

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def find_dashboard_bin() -> Path | None:
    env_bin = os.environ.get("DASHBOARD_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    found = shutil.which("dashboard")
    if found:
        return Path(found)
    local_bin = Path("/home/jr/Projects/datazoo/anofox-visualization/target/release/dashboard")
    if local_bin.is_file():
        return local_bin
    return None


def main() -> None:
    p_hub, p_reg, p_p17 = free_port(), free_port(), free_port()

    with tempfile.TemporaryDirectory(prefix="qm_ex09_") as tmp:
        tmp_path = Path(tmp)
        snap_db = tmp_path / "mesh_snapshot.duckdb"
        snap_25_db = tmp_path / "mesh_25node.duckdb"

        with MeshProcessCluster() as mesh:
            for name in ("hub", "region", "plant_17"):
                mesh.start_node(name)

            mesh.sql(
                "hub",
                "CREATE SCHEMA sap; CREATE TABLE sap.mara AS "
                "SELECT 'MAT-' || lpad(i::VARCHAR, 4, '0') AS matnr FROM range(1, 51) t(i);",
            )
            mesh.sql(
                "plant_17",
                "CREATE SCHEMA mes; CREATE TABLE mes.orders AS "
                "SELECT i::BIGINT AS order_id, 'MAT-' || lpad((((i - 1) % 50) + 1)::VARCHAR, 4, '0') AS matnr, "
                "i::INTEGER AS qty FROM range(1, 201) t(i);",
            )

            for name, port in (("hub", p_hub), ("region", p_reg), ("plant_17", p_p17)):
                mesh.sql(
                    name,
                    f"CALL mesh_up(node_id := '{name}', listen := 'quack:127.0.0.1:{port}', "
                    f"advertise := 'quack:127.0.0.1:{port}', pull_interval := INTERVAL 2 SECOND);",
                )

            inv_hub = mesh.sql("hub", "SELECT token FROM mesh_invite(ttl := INTERVAL 10 MINUTE, auto_approve := true);")["rows"][0][0]
            mesh.sql("region", f"CALL mesh_join('{inv_hub}');")

            inv_reg = mesh.sql("region", "SELECT token FROM mesh_invite(ttl := INTERVAL 10 MINUTE, auto_approve := true);")["rows"][0][0]
            mesh.sql("plant_17", f"CALL mesh_join('{inv_reg}');")

            # Wait briefly for 2-hop LSDB gossip convergence
            for _ in range(20):
                rows = mesh.sql("hub", "SELECT count(*) FROM mesh_routes() WHERE dest = 'plant_17' AND reachable = true;")["rows"]
                if rows and rows[0][0] == 1:
                    break
                time.sleep(0.5)

            # Execute a real 2-hop join so mesh_trace() has live flow rows
            joined = mesh.sql(
                "hub",
                "SELECT count(*)::BIGINT, sum(o.qty)::BIGINT FROM plant_17.mes.orders o JOIN sap.mara m USING (matnr);",
            )["rows"]
            assert joined[0][0] == 200, f"unexpected join count: {joined}"

            # Exercise declarative mesh_reconcile() (dry_run := true/false + idempotent NOOP)
            mesh.sql(
                "hub",
                "CREATE TABLE desired_links (peer_id VARCHAR, uri VARCHAR, pubkey VARCHAR, via_tunnel VARCHAR);"
                "INSERT INTO desired_links VALUES ('plant_18', 'quack:127.0.0.1:19518', 'pk_plant18', '');",
            )
            plan = mesh.sql("hub", "SELECT action, target, status FROM mesh_reconcile(desired_links := 'desired_links', dry_run := true);")["rows"]
            assert [tuple(r) for r in plan] == [("LINK_ADD", "plant_18", "PLANNED")], f"unexpected plan: {plan}"
            applied = mesh.sql("hub", "SELECT action, target, status FROM mesh_reconcile(desired_links := 'desired_links', dry_run := false);")["rows"]
            assert [tuple(r) for r in applied] == [("LINK_ADD", "plant_18", "APPLIED")], f"unexpected applied: {applied}"
            noop = mesh.sql("hub", "SELECT action, target, status FROM mesh_reconcile(desired_links := 'desired_links', dry_run := true);")["rows"]
            assert [tuple(r) for r in noop] == [("NOOP", "plant_18", "NOOP")], f"expected idempotent NOOP: {noop}"

            nodes = mesh.sql("hub", "SELECT id, lane, status, hops FROM mesh_topology_nodes() ORDER BY id;")["rows"]
            edges = mesh.sql("hub", "SELECT source, target, style FROM mesh_topology_edges(include_trace := true);")["rows"]
            print(f"Live topology: {len(nodes)} nodes, {len(edges)} edges (incl. trace flow)")
            assert len(nodes) >= 4
            assert any(e[2] == "flow" for e in edges), f"expected flow edge in {edges}"

            # Export version-agnostic Parquet snapshots (readable by both DuckDB 1.5.6 and 2.0.1)
            snap_dir = tmp_path / "snap_parquet"
            snap_dir.mkdir(exist_ok=True)
            exports = {
                "mesh_topology_nodes": "SELECT * FROM mesh_topology_nodes()",
                "mesh_topology_edges": "SELECT * FROM mesh_topology_edges(include_trace := true)",
                "mesh_routes": "SELECT * FROM mesh_routes()",
                "mesh_trace": "SELECT * FROM mesh_trace()",
                "mesh_last_query_info": "SELECT * FROM mesh_last_query_info()",
                "mesh_pending": "SELECT * FROM mesh_pending()",
                "mesh_doctor": "SELECT * FROM mesh_doctor()",
            }
            copy_sql = "\n".join(
                f"COPY ({q}) TO '{snap_dir / (t + '.parquet')}' (FORMAT PARQUET);" for t, q in exports.items()
            )
            mesh.sql("hub", copy_sql)
            snap_views = tmp_path / "snapshot_views.sql"
            snap_views.write_text(
                "\n".join(
                    f"CREATE OR REPLACE VIEW {t} AS SELECT * FROM read_parquet('{snap_dir / (t + '.parquet')}');"
                    for t in exports
                )
                + "\n"
            )

        # Build a 25-node same-host snapshot (127.0.0.1:19501..19525) with isolated secret_directory
        duckdb_bin = REPO_ROOT / "build" / "release" / "duckdb"
        ext_path = os.environ.get(
            "QUACK_MESH_EXT_PATH",
            str(REPO_ROOT / "build" / "release" / "extension" / "quack_mesh" / "quack_mesh.duckdb_extension"),
        )
        secrets_25 = tmp_path / "secrets_25"
        secrets_25.mkdir(exist_ok=True)
        snap25_dir = tmp_path / "snap25_parquet"
        snap25_dir.mkdir(exist_ok=True)
        exports_25 = {
            "mesh_topology_nodes": "SELECT * FROM mesh_topology_nodes()",
            "mesh_topology_edges": "SELECT * FROM mesh_topology_edges(include_trace := false)",
            "mesh_routes": "SELECT * FROM mesh_routes()",
            "mesh_trace": "SELECT * FROM mesh_trace()",
            "mesh_last_query_info": "SELECT * FROM mesh_last_query_info()",
            "mesh_pending": "SELECT * FROM mesh_pending()",
            "mesh_doctor": "SELECT * FROM mesh_doctor()",
        }
        copy_25_sql = "\n".join(
            f"COPY ({q}) TO '{snap25_dir / (t + '.parquet')}' (FORMAT PARQUET);" for t, q in exports_25.items()
        )
        seed_25_sql = f"""
        SET secret_directory = '{secrets_25}';
        LOAD '{ext_path}';
        CALL mesh_up(node_id := 'hub00', listen := '', advertise := 'quack:127.0.0.1:19500');
        INSERT INTO _quack_mesh.links (peer_id, uri, pubkey, secret_name, state, rtt_ms, mbps, failures, source, via_tunnel, remote_uri, disable_ssl, has_disable_ssl_override)
        SELECT printf('node_%02d', i), printf('quack:127.0.0.1:%d', 19500 + i), printf('pk_%02d', i),
               printf('quack_mesh_link_node_%02d', i), 'UP', 1.0 + i * 0.5, 100.0, 0, 'paired', '', '', false, false
        FROM range(1, 26) t(i);
        CALL mesh_up();
        {copy_25_sql}
        """
        live_25 = tmp_path / "live_25.duckdb"
        subprocess.run([str(duckdb_bin), "-unsigned", str(live_25)], input=seed_25_sql, text=True, check=True)
        snap25_views = tmp_path / "snapshot25_views.sql"
        snap25_views.write_text(
            "\n".join(
                f"CREATE OR REPLACE VIEW {t} AS SELECT * FROM read_parquet('{snap25_dir / (t + '.parquet')}');"
                for t in exports_25
            )
            + "\n"
        )

        dash_bin = find_dashboard_bin()
        if dash_bin is not None:
            print(f"Checking dashboards via {dash_bin} ...")
            plain_dash = REPO_ROOT / "dashboards" / "mesh_console.sql"
            combined_plain = tmp_path / "combined_mesh_console.sql"
            combined_plain.write_text(snap_views.read_text() + "\n" + plain_dash.read_text())

            chk = subprocess.run(
                [str(dash_bin), "--check", str(combined_plain)],
                capture_output=True,
                text=True,
                check=True,
            )
            combined_chk = (chk.stdout or "") + (chk.stderr or "")
            assert "Catalog Error" not in combined_chk and "duckdb error" not in combined_chk, combined_chk

            out_html = tmp_path / "mesh_console.html"
            rnd = subprocess.run(
                [str(dash_bin), str(combined_plain), str(out_html)],
                capture_output=True,
                text=True,
                check=True,
            )
            combined_rnd = (rnd.stdout or "") + (rnd.stderr or "")
            assert "Catalog Error" not in combined_rnd and "duckdb error" not in combined_rnd, combined_rnd
            assert out_html.is_file() and out_html.stat().st_size > 10_000, f"unexpected HTML output: {out_html}"

            plugin_wasm = (
                REPO_ROOT / "plugins" / "anofox-viz-mesh" / "target" / "wasm32-unknown-unknown" / "release" / "quack_mesh_plugin.wasm"
            )
            if plugin_wasm.is_file():
                plugin_dash = REPO_ROOT / "dashboards" / "mesh_console_plugin.sql"
                combined_plugin = tmp_path / "combined_mesh_console_plugin.sql"
                combined_plugin.write_text(snap25_views.read_text() + "\n" + plugin_dash.read_text())
                pchk = subprocess.run(
                    [str(dash_bin), "--check", "--plugin", str(plugin_wasm), str(combined_plugin)],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                combined_pchk = (pchk.stdout or "") + (pchk.stderr or "")
                assert "Catalog Error" not in combined_pchk and "duckdb error" not in combined_pchk, combined_pchk
            print(f"Dashboard lint & HTML export passed cleanly ({out_html.stat().st_size} bytes).")
        else:
            print("dashboard CLI not installed; skipped CLI lint (snapshot + reconcile checks passed).")

    print("PASS: 09_anofox_viz_dashboard verified live 3-node mesh, mesh_reconcile idempotency, and 25-node snapshot")


if __name__ == "__main__":
    main()
