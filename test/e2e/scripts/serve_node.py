#!/usr/bin/env python3
"""E2E Quack node server for chain-3 topology and R1/R7 contract tests."""

import json
import os
import signal
import socket
import sys
import threading
import time

import duckdb


def wait_tcp(host: str, port: int, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.2)
    raise TimeoutError(f"Timed out waiting for {host}:{port}")


def apply_settings(con: duckdb.DuckDBPyConnection, raw_json: str) -> None:
    if not raw_json:
        return
    settings = json.loads(raw_json)
    for key, val in settings.items():
        if isinstance(val, bool):
            sql_val = "true" if val else "false"
        elif isinstance(val, (int, float)):
            sql_val = str(val)
        else:
            escaped = str(val).replace("'", "''")
            sql_val = f"'{escaped}'"
        con.sql(f"SET {key} = {sql_val}")


def create_node_a_data(con: duckdb.DuckDBPyConnection) -> None:
    con.sql(
        """
        CREATE TABLE orders AS
        SELECT
            i::BIGINT AS order_id,
            'MAT-' || lpad(((i % 50000) + 1)::VARCHAR, 6, '0') AS matnr,
            'P' || ((i % 5) + 10)::VARCHAR AS plant,
            ((i % 97) + 1)::DOUBLE AS qty,
            round((((i % 97) + 1) * (10.0 + (i % 500) * 0.25)), 2) AS amount_eur,
            DATE '2026-01-01' + ((i % 365)::INTEGER) AS order_day,
            CASE i % 4
                WHEN 0 THEN 'OPEN'
                WHEN 1 THEN 'REL'
                WHEN 2 THEN 'CNF'
                ELSE 'TECO'
            END AS status
        FROM range(1000000) t(i)
        """
    )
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


def create_node_b_data(con: duckdb.DuckDBPyConnection) -> None:
    con.sql(
        """
        CREATE TABLE mara AS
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


def main() -> None:
    role = os.environ["NODE_ROLE"]
    listen_uri = os.environ["LISTEN_URI"]
    token = os.environ["QUACK_TOKEN"]
    settings_json = os.environ.get("DUCKDB_SETTINGS_JSON", "")
    ready_file = os.environ.get("READY_FILE", "/tmp/ready")

    if os.path.exists(ready_file):
        os.remove(ready_file)

    con = duckdb.connect(":memory:")
    con.sql("LOAD httpfs")
    con.sql("LOAD quack")
    apply_settings(con, settings_json)

    if role == "node_a":
        create_node_a_data(con)
    elif role == "node_b":
        create_node_b_data(con)
        upstream_host = os.environ.get("UPSTREAM_HOST", "node_a")
        upstream_port = int(os.environ.get("UPSTREAM_PORT", "9501"))
        upstream_uri = os.environ.get("UPSTREAM_URI", f"quack:{upstream_host}:{upstream_port}")
        upstream_token = os.environ.get("UPSTREAM_TOKEN", "tok_a_1234")
        wait_tcp(upstream_host, upstream_port, timeout=30.0)
        con.sql(f"ATTACH '{upstream_uri}' AS na (TOKEN '{upstream_token}', DISABLE_SSL true)")
    else:
        raise ValueError(f"Unknown NODE_ROLE: {role}")

    res = con.sql(
        f"CALL quack_serve('{listen_uri}', disable_ssl=true, allow_other_hostname=true, token='{token}')"
    ).fetchall()
    print(f"[{role}] serving: {res}", flush=True)

    with open(ready_file, "w", encoding="utf-8") as f:
        f.write("ready\n")

    stop_event = threading.Event()

    def _handle_sig(_signum, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    stop_event.wait()
    os._exit(0)


if __name__ == "__main__":
    main()
