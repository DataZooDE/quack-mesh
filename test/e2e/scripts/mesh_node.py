#!/usr/bin/env python3
"""Persistent DuckDB + quack_mesh node runner for M1+ Docker E2E tests.

Opens a persistent database at /data/<node_id>.duckdb (surviving container
restarts), loads httpfs + quack + quack_mesh, optionally seeds realistic
manufacturing tables once, and serves a local-only UNIX socket (/tmp/node.sock)
so pytest can drive SQL calls on the live node instance.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import traceback
from pathlib import Path

import duckdb

SOCK_PATH = os.environ.get("NODE_SOCK_PATH", "/tmp/node.sock")
READY_FILE = os.environ.get("READY_FILE", "/tmp/ready")


def _create_orders_table(con: duckdb.DuckDBPyConnection, schema: str, n_rows: int, plant_expr: str) -> None:
    if schema != "main":
        con.sql(f"CREATE SCHEMA IF NOT EXISTS {schema}")
    con.sql(
        f"""
        CREATE TABLE {schema}.orders AS
        SELECT
            i::BIGINT AS order_id,
            'MAT-' || lpad(((i % 50000) + 1)::VARCHAR, 6, '0') AS matnr,
            {plant_expr} AS plant,
            ((i % 97) + 1)::DOUBLE AS qty,
            round((((i % 97) + 1) * (10.0 + (i % 500) * 0.25)), 2) AS amount_eur,
            DATE '2026-01-01' + ((i % 365)::INTEGER) AS order_day,
            CASE i % 4
                WHEN 0 THEN 'OPEN'
                WHEN 1 THEN 'REL'
                WHEN 2 THEN 'CNF'
                ELSE 'TECO'
            END AS status
        FROM range({n_rows}) t(i)
        """
    )


def _create_mara_table(con: duckdb.DuckDBPyConnection, schema: str) -> None:
    if schema != "main":
        con.sql(f"CREATE SCHEMA IF NOT EXISTS {schema}")
    con.sql(
        f"""
        CREATE TABLE {schema}.mara AS
        SELECT
            'MAT-' || lpad((i + 1)::VARCHAR, 6, '0') AS matnr,
            'Industrial Component #' || (i + 1)::VARCHAR || ' Grade ' || chr((65 + (i % 6))::INTEGER) AS maktx,
            CASE i % 4
                WHEN 0 THEN 'ROH'
                WHEN 1 THEN 'HALB'
                WHEN 2 THEN 'FERT'
                ELSE 'HIBE'
            END AS mtart,
            round(0.25 + (i % 400) * 0.15, 3) AS weight_kg
        FROM range(50000) t(i)
        """
    )


def seed_initial_data(con: duckdb.DuckDBPyConnection, role: str) -> None:
    if role == "node_a":
        exists = con.sql(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'main' AND table_name = 'orders'"
        ).fetchall()[0][0]
        if exists:
            return
        _create_orders_table(con, "main", 1_000_000, "'P' || ((i % 5) + 10)::VARCHAR")
        con.sql(
            """
            CREATE TABLE work_instructions AS
            SELECT
                i::BIGINT AS wi_id,
                'MAT-' || lpad(((i % 50000) + 1)::VARCHAR, 6, '0') AS matnr,
                'P' || ((i % 5) + 10)::VARCHAR AS plant,
                ((i % 5) + 1) * 10 AS step_no,
                'Assemble unit ' || (i % 200)::VARCHAR || ' spec DIN-' || (1000 + (i % 50))::VARCHAR AS instruction,
                TIMESTAMP '2026-01-01 00:00:00' + INTERVAL (i % 8640) HOUR AS updated_at
            FROM range(10000) t(i)
            """
        )
    elif role == "node_b":
        exists = con.sql(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'main' AND table_name = 'mara'"
        ).fetchall()[0][0]
        if exists:
            return
        _create_mara_table(con, "main")
    elif role == "hub":
        exists = con.sql(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'sap' AND table_name = 'mara'"
        ).fetchall()[0][0]
        if exists:
            return
        _create_mara_table(con, "sap")
        con.sql("CREATE VIEW IF NOT EXISTS main.mara AS FROM sap.mara")
    elif role == "plant_17":
        exists = con.sql(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'mes' AND table_name = 'orders'"
        ).fetchall()[0][0]
        if exists:
            return
        _create_orders_table(con, "mes", 1_000_000, "'P17'")
        con.sql("CREATE VIEW IF NOT EXISTS main.orders AS FROM mes.orders")
        con.sql("CREATE SCHEMA IF NOT EXISTS hr")
        con.sql(
            """
            CREATE TABLE hr.salaries AS
            SELECT
                i::BIGINT AS emp_id,
                'P17' AS plant,
                round(42000.0 + (i % 60) * 1250.0, 2) AS salary_eur,
                'E' || ((i % 5) + 1)::VARCHAR AS band
            FROM range(5000) t(i)
            """
        )
    elif role in ("plant_03", "plant_05"):
        exists = con.sql(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'mes' AND table_name = 'orders'"
        ).fetchall()[0][0]
        if exists:
            return
        pcode = "P03" if role == "plant_03" else "P05"
        _create_orders_table(con, "mes", 100_000, f"'{pcode}'")
    elif role == "plant_a":
        exists = con.sql(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'mes' AND table_name = 'batches'"
        ).fetchall()[0][0]
        if exists:
            return
        _create_orders_table(con, "mes", 100_000, "'PA'")
        con.sql(
            """
            CREATE TABLE mes.batches AS
            SELECT
                'BATCH-' || lpad(i::VARCHAR, 6, '0') AS batch_id,
                'MAT-' || lpad(((i % 50000) + 1)::VARCHAR, 6, '0') AS matnr,
                'PA' AS plant,
                TIMESTAMP '2026-01-01 00:00:00' + INTERVAL (i % 2000) HOUR AS produced_at,
                CASE WHEN i % 20 = 0 THEN 'HOLD' ELSE 'RELEASED' END AS qc_status
            FROM range(10000) t(i)
            """
        )
    elif role == "plant_b":
        exists = con.sql(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'lims' AND table_name = 'results'"
        ).fetchall()[0][0]
        if exists:
            return
        _create_orders_table(con, "mes", 100_000, "'PB'")
        con.sql("CREATE SCHEMA IF NOT EXISTS lims")
        con.sql(
            """
            CREATE TABLE lims.results AS
            SELECT
                'BATCH-' || lpad(i::VARCHAR, 6, '0') AS batch_id,
                round(95.0 + (i % 50) * 0.1, 2) AS assay_pct,
                (i % 25 != 0) AS passed,
                TIMESTAMP '2026-01-01 01:00:00' + INTERVAL (i % 2000) HOUR AS tested_at
            FROM range(10000) t(i)
            """
        )


def json_safe(val):
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    if isinstance(val, (list, tuple)):
        return [json_safe(v) for v in val]
    if isinstance(val, dict):
        return {str(k): json_safe(v) for k, v in val.items()}
    return str(val)


def handle_client(conn: socket.socket, db: duckdb.DuckDBPyConnection) -> None:
    try:
        chunks = []
        while True:
            data = conn.recv(65536)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
        raw = b"".join(chunks).decode("utf-8").strip()
        if not raw:
            return
        req = json.loads(raw)
        sql = req["sql"]
        cur = db.cursor()
        try:
            rel = cur.sql(sql)
            if rel is None:
                resp = {"ok": True, "columns": [], "rows": []}
            else:
                cols = [c[0] for c in rel.description] if rel.description else []
                rows = json_safe(rel.fetchall())
                resp = {"ok": True, "columns": cols, "rows": rows}
        finally:
            cur.close()
    except Exception as exc:
        resp = {"ok": False, "error": str(exc), "traceback": traceback.format_exc()}
    payload = (json.dumps(resp) + "\n").encode("utf-8")
    conn.sendall(payload)
    conn.close()


def main() -> None:
    role = os.environ["NODE_ROLE"]
    db_path = os.environ.get("DB_PATH", f"/data/{role}.duckdb")
    ext_file = os.environ.get("QUACK_MESH_EXT_FILE", "").strip()
    tunnel_ext_file = (
        os.environ.get("QUACK_TUNNEL_EXT_FILE", "").strip()
        or os.environ.get("ERPL_TUNNEL_EXT_FILE", "").strip()
    )
    oauth_ext_file = os.environ.get("QUACK_OAUTH_EXT_FILE", "").strip()

    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    secret_dir = Path(db_path).parent / "secrets"
    secret_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(secret_dir, 0o700)
    if os.path.exists(READY_FILE):
        os.remove(READY_FILE)
    if os.path.exists(SOCK_PATH):
        os.remove(SOCK_PATH)

    if os.environ.get("TRUST_TEST_CA", "").strip() == "1" and os.path.isfile("/certs/ca.crt"):
        ca_dst = "/usr/local/share/ca-certificates/quack-mesh-test-ca.crt"
        shutil.copyfile("/certs/ca.crt", ca_dst)
        subprocess.run(["update-ca-certificates"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    init_error: str | None = None
    con = duckdb.connect(db_path, config={"allow_unsigned_extensions": "true"})
    escaped_sec_dir = str(secret_dir).replace("'", "''")
    con.sql(f"SET secret_directory = '{escaped_sec_dir}'")
    con.sql("LOAD httpfs")
    con.sql("LOAD quack")
    if os.environ.get("LOAD_QUACK_OAUTH", "").strip() == "1":
        if oauth_ext_file and os.path.isfile(f"/opt/quack_oauth/{oauth_ext_file}"):
            con.sql(f"LOAD '/opt/quack_oauth/{oauth_ext_file}'")
        else:
            con.sql("LOAD quack_oauth")
    if tunnel_ext_file:
        opt_dir = "/opt/quack_tunnel" if os.path.isfile(f"/opt/quack_tunnel/{tunnel_ext_file}") else "/opt/erpl_tunnel"
        tunnel_ext_path = f"{opt_dir}/{tunnel_ext_file}"
        con.sql(f"LOAD '{tunnel_ext_path}'")
    seed_initial_data(con, role)

    if ext_file:
        ext_path = f"/opt/quack_mesh/{ext_file}"
        try:
            con.sql(f"LOAD '{ext_path}'")
        except Exception as exc:
            init_error = f"LOAD '{ext_path}' failed: {exc}"
    else:
        try:
            con.sql("LOAD quack_mesh")
        except Exception as exc:
            init_error = f"LOAD quack_mesh failed: {exc}"

    if init_error:
        print(f"[{role}] init note (RED expected if extension not built yet): {init_error}", flush=True)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCK_PATH)
    srv.listen(32)
    srv.settimeout(0.5)

    with open(READY_FILE, "w", encoding="utf-8") as f:
        f.write("ready\n")

    stop_event = threading.Event()

    def _stop(_sig, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    while not stop_event.is_set():
        try:
            client, _ = srv.accept()
        except TimeoutError:
            continue
        t = threading.Thread(target=handle_client, args=(client, con), daemon=True)
        t.start()

    srv.close()
    try:
        con.close()
    except Exception:
        pass
    os._exit(0)


if __name__ == "__main__":
    main()
