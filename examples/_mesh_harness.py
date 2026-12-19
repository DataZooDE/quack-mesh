#!/usr/bin/env python3
"""Shared local multi-process DuckDB 2.0.1 harness for quack-mesh examples.

Spawns real separate OS processes (one DuckDB instance + secret_directory +
Quack HTTP/HTTPS listener per node) over loopback ports and tears them down
cleanly on exit.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent


def resolve_ext_path() -> str:
    env = os.environ.get("QUACK_MESH_EXT_PATH", "").strip()
    if env:
        return env
    candidates = [
        REPO_ROOT / "build" / "release" / "extension" / "quack_mesh" / "quack_mesh.duckdb_extension",
        Path("/home/jr/.cache/quack-mesh-root/build/release/extension/quack_mesh/quack_mesh.duckdb_extension"),
    ]
    for p in candidates:
        if p.exists():
            return str(p)
    return str(candidates[0])


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def format_box_table(columns: list[str], rows: list[list[Any]], title: str | None = None) -> str:
    str_rows = [[("NULL" if v is None else str(v)) for v in r] for r in rows]
    widths = [len(c) for c in columns]
    for r in str_rows:
        for i, cell in enumerate(r):
            if i < len(widths):
                widths[i] = max(widths[i], len(cell))

    def _rule(left: str, mid: str, right: str) -> str:
        return left + mid.join("─" * (w + 2) for w in widths) + right

    def _row(vals: list[str]) -> str:
        return "│" + "│".join(f" {vals[i]:<{widths[i]}} " for i in range(len(widths))) + "│"

    lines: list[str] = []
    if title:
        lines.append(f"\n── {title} ──")
    lines.append(_rule("┌", "┬", "┐"))
    lines.append(_row(columns))
    lines.append(_rule("├", "┼", "┤"))
    for r in str_rows:
        lines.append(_row(r))
    lines.append(_rule("└", "┴", "┘"))
    return "\n".join(lines)


_NODE_DAEMON_SCRIPT = r"""
import datetime, decimal, duckdb, json, os, signal, socket, sys, threading

db_path, secret_dir, sock_path, ext_path = sys.argv[1:5]
os.makedirs(secret_dir, exist_ok=True)
if os.path.exists(sock_path):
    os.unlink(sock_path)

con = duckdb.connect(db_path, config={"allow_unsigned_extensions": "true"})
con.sql(f"SET secret_directory = '{secret_dir.replace(chr(39), chr(39)*2)}'")
con.sql("LOAD httpfs; LOAD quack")
con.sql(f"LOAD '{ext_path.replace(chr(39), chr(39)*2)}'")

def _json_safe(v):
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (bytes, bytearray)):
        return v.hex()
    if isinstance(v, (datetime.date, datetime.datetime, decimal.Decimal)):
        return str(v)
    if isinstance(v, (list, tuple)):
        return [_json_safe(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _json_safe(val) for k, val in v.items()}
    return str(v)

stop_ev = threading.Event()
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(64)
srv.settimeout(0.25)

def _handle(conn):
    try:
        chunks = []
        while True:
            b = conn.recv(65536)
            if not b:
                break
            chunks.append(b)
            if b"\n" in b:
                break
        if not chunks:
            return
        req = json.loads(b"".join(chunks).decode("utf-8"))
        cur = con.cursor()
        try:
            rel = cur.sql(req["sql"])
            if rel is None:
                resp = {"ok": True, "columns": [], "rows": []}
            else:
                rows = [[_json_safe(c) for c in r] for r in rel.fetchall()]
                resp = {"ok": True, "columns": list(rel.columns), "rows": rows}
        except Exception as exc:
            resp = {"ok": False, "error": str(exc)}
        finally:
            cur.close()
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    finally:
        conn.close()

signal.signal(signal.SIGTERM, lambda *_: stop_ev.set())
signal.signal(signal.SIGINT, lambda *_: stop_ev.set())

while not stop_ev.is_set():
    try:
        c, _ = srv.accept()
        threading.Thread(target=_handle, args=(c,), daemon=True).start()
    except TimeoutError:
        continue
    except OSError:
        break

srv.close()
try:
    con.close()
except Exception:
    pass
"""


class MeshProcessCluster:
    """Manages local multi-process DuckDB nodes with clean teardown."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="quack-mesh-ex-")
        self.root = Path(self._tmp.name)
        self.ext_path = resolve_ext_path()
        self.nodes: dict[str, dict[str, Any]] = {}

    def __enter__(self) -> "MeshProcessCluster":
        return self

    def __exit__(self, *_: Any) -> None:
        for name in list(self.nodes):
            self.stop_node(name)
        self._tmp.cleanup()

    def start_node(
        self, name: str, *, persistent: bool = True, env: dict[str, str] | None = None
    ) -> dict[str, Any]:
        node_dir = self.root / name
        node_dir.mkdir(parents=True, exist_ok=True)
        db_path = str(node_dir / f"{name}.duckdb") if persistent else ":memory:"
        secret_dir = str(node_dir / "secrets")
        sock_path = str(node_dir / "node.sock")
        proc_env = os.environ.copy()
        if env:
            proc_env.update(env)
        proc = subprocess.Popen(
            [sys.executable, "-u", "-c", _NODE_DAEMON_SCRIPT, db_path, secret_dir, sock_path, self.ext_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=proc_env,
        )
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2)
                raise RuntimeError(f"Node '{name}' exited early ({proc.returncode}): {out}\n{err}")
            if os.path.exists(sock_path):
                break
            time.sleep(0.05)
        else:
            proc.kill()
            raise RuntimeError(f"Timed out waiting for node '{name}' socket")
        info = {"proc": proc, "sock": sock_path, "db_path": db_path, "secret_dir": secret_dir, "env": env}
        self.nodes[name] = info
        return info

    def stop_node(self, name: str) -> None:
        info = self.nodes.pop(name, None)
        if not info:
            return
        proc: subprocess.Popen[str] = info["proc"]
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        sock_path = info.get("sock", "")
        if sock_path and os.path.exists(sock_path):
            os.unlink(sock_path)

    def restart_node(self, name: str) -> None:
        info = self.nodes.get(name)
        if not info:
            raise KeyError(f"Unknown node: {name}")
        env = info["env"]
        self.stop_node(name)
        self.start_node(name, persistent=True, env=env)

    def sql(self, name: str, query: str, *, check: bool = True) -> dict[str, Any]:
        sock_path = self.nodes[name]["sock"]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(30.0)
            s.connect(sock_path)
            s.sendall((json.dumps({"sql": query}) + "\n").encode("utf-8"))
            chunks: list[bytes] = []
            while True:
                b = s.recv(65536)
                if not b:
                    break
                chunks.append(b)
                if b"\n" in b:
                    break
        resp = json.loads(b"".join(chunks).decode("utf-8"))
        if check and not resp["ok"]:
            raise RuntimeError(f"[{name}] SQL failed: {resp['error']}\nSQL: {query}")
        return resp

    def wait_reachable(self, observer: str, target: str, timeout_s: float = 15.0) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            r = self.sql(observer, f"SELECT reachable FROM mesh_nodes() WHERE node = '{target}'", check=False)
            if r["ok"] and r["rows"] and r["rows"][0][0] is True:
                return
            time.sleep(0.25)
        raise TimeoutError(f"[{observer}] did not discover '{target}' within {timeout_s}s")
