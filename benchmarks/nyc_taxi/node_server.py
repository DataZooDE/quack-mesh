#!/usr/bin/env python3
"""Persistent local DuckDB + quack_mesh server process driven over a UNIX socket.

Used by cluster.py to host each local shard (shard_01..shard_N), optional relay,
and query_peer as independent OS processes with per-process /proc/<pid> RSS/FD
isolation and multi-threaded cursor execution.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any

import duckdb


def _json_safe(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    if isinstance(val, (list, tuple)):
        return [_json_safe(v) for v in val]
    if isinstance(val, dict):
        return {str(k): _json_safe(v) for k, v in val.items()}
    return str(val)


def _summarize_temp_table(
    cur: duckdb.DuckDBPyConnection, table_name: str
) -> tuple[list[str], int, dict[str, Any]]:
    """Compute exact column parity statistics inside DuckDB C++ over a materialized sink table."""
    desc_rows = cur.execute(f"DESCRIBE {table_name}").fetchall()
    cols = [str(r[0]) for r in desc_rows]
    col_types = [str(r[1]).upper() for r in desc_rows]

    numeric_prefixes = ("TINYINT", "SMALLINT", "INTEGER", "BIGINT", "HUGEINT", "UTINYINT", "USMALLINT",
                        "UINTEGER", "UBIGINT", "FLOAT", "DOUBLE", "DECIMAL")
    exprs: list[str] = ["COUNT(*)::BIGINT"]
    is_num: list[bool] = []
    for col, ctype in zip(cols, col_types):
        qcol = '"' + col.replace('"', '""') + '"'
        num = any(ctype.startswith(p) for p in numeric_prefixes)
        is_num.append(num)
        exprs.append(f"COUNT({qcol})::BIGINT")
        exprs.append(f"MIN({qcol})")
        exprs.append(f"MAX({qcol})")
        if num:
            exprs.append(f"SUM({qcol})::DOUBLE")

    row = cur.execute(f"SELECT {', '.join(exprs)} FROM {table_name}").fetchone()
    total_rows = int(row[0])
    summary: dict[str, Any] = {}
    pos = 1
    for col, num in zip(cols, is_num):
        non_null = int(row[pos])
        mn = _json_safe(row[pos + 1])
        mx = _json_safe(row[pos + 2])
        pos += 3
        entry: dict[str, Any] = {"non_null": non_null, "min": mn, "max": mx}
        if num:
            sm = row[pos]
            pos += 1
            if non_null > 0 and sm is not None:
                entry["sum"] = float(sm)
        summary[col] = entry
    return cols, total_rows, summary


def _handle_client(conn: socket.socket, db: duckdb.DuckDBPyConnection) -> None:
    resp: dict[str, Any]
    try:
        chunks: list[bytes] = []
        while True:
            data = conn.recv(65536)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
        raw = b"".join(chunks).decode("utf-8").strip()
        if not raw:
            conn.close()
            return

        req = json.loads(raw)
        sql = req["sql"]
        mode = req.get("mode", "rows")
        timeout_s = float(req.get("timeout_s", 0.0) or 0.0)
        use_root_conn = bool(req.get("use_root_conn", False))

        cur = db if use_root_conn else db.cursor()
        timed_out = threading.Event()
        timer: threading.Timer | None = None
        if timeout_s > 0:

            def _cancel() -> None:
                timed_out.set()
                try:
                    cur.interrupt()
                except Exception:
                    pass

            timer = threading.Timer(timeout_s, _cancel)
            timer.daemon = True
            timer.start()

        t_start = time.perf_counter()
        try:
            if mode == "stream_summary":
                sink_name = f"__qmesh_sink_{threading.get_ident()}"
                cur.execute(f"CREATE OR REPLACE TEMP TABLE {sink_name} AS ({sql})")
                t_exec = time.perf_counter()
                exec_ms = (t_exec - t_start) * 1000.0
                try:
                    cols, row_count, summary = _summarize_temp_table(cur, sink_name)
                finally:
                    try:
                        cur.execute(f"DROP TABLE IF EXISTS {sink_name}")
                    except Exception:
                        pass
                resp = {
                    "ok": True,
                    "columns": cols,
                    "row_count": row_count,
                    "summary": summary,
                    "exec_ms": exec_ms,
                    "total_ms": (time.perf_counter() - t_start) * 1000.0,
                }
            elif mode == "exec_only":
                cur.execute(sql)
                desc = cur.description
                cols = [c[0] for c in desc] if desc else []
                row_count = 0
                if desc:
                    while True:
                        batch = cur.fetchmany(50_000)
                        if not batch:
                            break
                        row_count += len(batch)
                exec_ms = (time.perf_counter() - t_start) * 1000.0
                resp = {
                    "ok": True,
                    "columns": cols,
                    "row_count": row_count,
                    "exec_ms": exec_ms,
                    "total_ms": exec_ms,
                }
            else:
                cur.execute(sql)
                desc = cur.description
                cols = [c[0] for c in desc] if desc else []
                rows = _json_safe(cur.fetchall()) if desc else []
                exec_ms = (time.perf_counter() - t_start) * 1000.0
                resp = {
                    "ok": True,
                    "columns": cols,
                    "rows": rows,
                    "row_count": len(rows),
                    "exec_ms": exec_ms,
                    "total_ms": exec_ms,
                }
        finally:
            if timer is not None:
                timer.cancel()
            if not use_root_conn:
                cur.close()
    except Exception as exc:
        err_msg = str(exc)
        if "timed_out" in locals() and timed_out.is_set():
            err_msg = f"TIMEOUT({timeout_s}s): {err_msg}"
        resp = {
            "ok": False,
            "error": err_msg,
            "timed_out": bool("timed_out" in locals() and timed_out.is_set()),
            "traceback": traceback.format_exc(),
        }

    try:
        payload = (json.dumps(resp) + "\n").encode("utf-8")
        conn.sendall(payload)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local DuckDB + quack_mesh node server")
    parser.add_argument("--node-id", required=True)
    parser.add_argument("--db-path", required=True)
    parser.add_argument("--sock-path", required=True)
    parser.add_argument("--ready-file", required=True)
    parser.add_argument("--ext-path", required=True)
    parser.add_argument("--secret-dir", required=True)
    parser.add_argument("--threads", type=int, default=0)
    parser.add_argument("--memory-limit", default="")
    args = parser.parse_args(argv)

    Path(args.db_path).parent.mkdir(parents=True, exist_ok=True)
    secret_dir = Path(args.secret_dir)
    secret_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(secret_dir, 0o700)

    for p in (args.ready_file, args.sock_path):
        if os.path.exists(p):
            os.unlink(p)

    config: dict[str, str] = {"allow_unsigned_extensions": "true"}
    if args.threads > 0:
        config["threads"] = str(args.threads)
    if args.memory_limit:
        config["memory_limit"] = args.memory_limit

    con = duckdb.connect(args.db_path, config=config)
    escaped_sec = str(secret_dir).replace("'", "''")
    escaped_ext = str(args.ext_path).replace("'", "''")
    con.execute(f"SET secret_directory = '{escaped_sec}'")
    con.execute("LOAD httpfs")
    con.execute("LOAD quack")
    con.execute(f"LOAD '{escaped_ext}'")

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(args.sock_path)
    srv.listen(128)
    srv.settimeout(0.25)

    with open(args.ready_file, "w", encoding="utf-8") as f:
        f.write(f"{os.getpid()}\n")

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    while not stop_event.is_set():
        try:
            client, _ = srv.accept()
        except TimeoutError:
            continue
        except OSError:
            if stop_event.is_set():
                break
            raise
        t = threading.Thread(target=_handle_client, args=(client, con), daemon=True)
        t.start()

    try:
        srv.close()
    except OSError:
        pass
    try:
        con.close()
    except Exception:
        pass
    for p in (args.ready_file, args.sock_path):
        try:
            if os.path.exists(p):
                os.unlink(p)
        except OSError:
            pass
    os._exit(0)


if __name__ == "__main__":
    raise SystemExit(main())
