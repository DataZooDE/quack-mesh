"""Local multi-process DuckDB + quack-mesh cluster orchestrator for NYC Taxi benchmarks."""

from __future__ import annotations

import atexit
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from dataset import DatasetSources, parquet_read_sql, shard_predicate_sql, zones_read_sql

THIS_DIR = Path(__file__).resolve().parent
REPO_ROOT = THIS_DIR.parent.parent
NODE_SERVER_SCRIPT = THIS_DIR / "node_server.py"
DEFAULT_EXT_PATH = REPO_ROOT / "build" / "release" / "extension" / "quack_mesh" / "quack_mesh.duckdb_extension"


def resolve_extension_path(explicit: str | Path | None = None) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser().resolve())
    env_val = os.environ.get("QUACK_MESH_EXT_PATH", "").strip()
    if env_val:
        candidates.append(Path(env_val).expanduser().resolve())
    candidates.append(DEFAULT_EXT_PATH.resolve())
    for p in candidates:
        if p.is_file():
            return p
    searched = ", ".join(str(c) for c in candidates)
    raise FileNotFoundError(
        f"quack_mesh.duckdb_extension not found (searched: {searched}). "
        "Run `make release` in the repository root first or pass --ext-path."
    )


def _port_is_free(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def find_free_port_block(count: int, preferred_start: int = 19500) -> int:
    """Find a contiguous block of `count` free TCP ports on 127.0.0.1."""
    for base in range(preferred_start, preferred_start + 5000, max(count, 1)):
        if all(_port_is_free(base + i) for i in range(count)):
            return base
    raise RuntimeError(f"Could not find {count} contiguous free TCP ports starting near {preferred_start}")


def collect_proc_telemetry(pid: int | None) -> dict[str, Any]:
    """Read /proc/<pid>/status and /proc/<pid>/fd for RSS, VmHWM, threads, and open FDs."""
    if not pid or pid <= 0:
        return {"pid": pid, "alive": False, "rss_mb": 0.0, "hwm_mb": 0.0, "fds": 0, "threads": 0}
    proc_dir = Path(f"/proc/{pid}")
    if not proc_dir.is_dir():
        return {"pid": pid, "alive": False, "rss_mb": 0.0, "hwm_mb": 0.0, "fds": 0, "threads": 0}

    rss_kb = 0
    hwm_kb = 0
    threads = 0
    try:
        for line in (proc_dir / "status").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                rss_kb = int(line.split()[1])
            elif line.startswith("VmHWM:"):
                hwm_kb = int(line.split()[1])
            elif line.startswith("Threads:"):
                threads = int(line.split()[1])
    except OSError:
        return {"pid": pid, "alive": False, "rss_mb": 0.0, "hwm_mb": 0.0, "fds": 0, "threads": 0}

    try:
        fds = len(os.listdir(proc_dir / "fd"))
    except OSError:
        fds = -1

    return {
        "pid": pid,
        "alive": True,
        "rss_mb": round(rss_kb / 1024.0, 2),
        "hwm_mb": round(hwm_kb / 1024.0, 2),
        "fds": fds,
        "threads": threads,
    }


def count_loopback_time_wait() -> int:
    """Count loopback (127.0.0.1) TCP sockets in TIME_WAIT state via /proc/net/tcp."""
    try:
        lines = Path("/proc/net/tcp").read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
    except OSError:
        return -1
    cnt = 0
    for line in lines:
        parts = line.split()
        if len(parts) >= 4 and parts[3] == "06" and parts[1].startswith("0100007F:"):
            cnt += 1
    return cnt


class NodeHandle:
    """Manages one local DuckDB + quack_mesh server subprocess."""

    def __init__(
        self,
        *,
        node_id: str,
        port: int,
        run_dir: Path,
        ext_path: Path,
        threads: int = 0,
        memory_limit: str = "",
    ) -> None:
        self.node_id = node_id
        self.port = port
        self.run_dir = run_dir
        self.ext_path = ext_path
        self.threads = threads
        self.memory_limit = memory_limit

        self.db_path = run_dir / f"{node_id}.duckdb"
        self.sock_path = run_dir / f"{node_id}.sock"
        self.ready_file = run_dir / f"{node_id}.ready"
        self.secret_dir = run_dir / f"{node_id}_secrets"
        self.log_path = run_dir / f"{node_id}.log"
        self.proc: subprocess.Popen[str] | None = None
        self._log_fp: Any = None

    @property
    def pid(self) -> int | None:
        return self.proc.pid if self.proc is not None else None

    @property
    def endpoint(self) -> str:
        return f"quack:127.0.0.1:{self.port}"

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self, ready_timeout_s: float = 30.0) -> None:
        if self.is_alive():
            return
        for p in (self.ready_file, self.sock_path):
            if p.exists():
                p.unlink()
        self._log_fp = open(self.log_path, "a", encoding="utf-8")
        cmd = [
            sys.executable,
            str(NODE_SERVER_SCRIPT),
            "--node-id",
            self.node_id,
            "--db-path",
            str(self.db_path),
            "--sock-path",
            str(self.sock_path),
            "--ready-file",
            str(self.ready_file),
            "--ext-path",
            str(self.ext_path),
            "--secret-dir",
            str(self.secret_dir),
            "--threads",
            str(self.threads),
        ]
        if self.memory_limit:
            cmd.extend(["--memory-limit", self.memory_limit])

        self.proc = subprocess.Popen(
            cmd,
            stdout=self._log_fp,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )

        deadline = time.monotonic() + ready_timeout_s
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                log_tail = self.read_log_tail()
                raise RuntimeError(
                    f"Node {self.node_id} exited prematurely (rc={self.proc.returncode}):\n{log_tail}"
                )
            if self.ready_file.is_file() and self.sock_path.exists():
                return
            time.sleep(0.05)

        log_tail = self.read_log_tail()
        self.stop()
        raise TimeoutError(f"Timed out waiting for node {self.node_id} to become ready:\n{log_tail}")

    def read_log_tail(self, max_chars: int = 4000) -> str:
        try:
            text = self.log_path.read_text(encoding="utf-8", errors="ignore")
            return text[-max_chars:]
        except OSError:
            return ""

    def sql(
        self,
        query: str,
        *,
        mode: str = "rows",
        timeout_s: float = 120.0,
        check: bool = True,
        use_root_conn: bool = False,
    ) -> dict[str, Any]:
        payload = (
            json.dumps(
                {
                    "sql": query,
                    "mode": mode,
                    "timeout_s": timeout_s,
                    "use_root_conn": use_root_conn,
                }
            )
            + "\n"
        ).encode("utf-8")
        sock_timeout = (timeout_s + 20.0) if timeout_s > 0 else None
        t0 = time.perf_counter()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                if sock_timeout is not None:
                    s.settimeout(sock_timeout)
                s.connect(str(self.sock_path))
                s.sendall(payload)
                chunks: list[bytes] = []
                while True:
                    data = s.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
                    if b"\n" in data:
                        break
        except Exception as exc:
            resp = {
                "ok": False,
                "error": f"SOCKET_ERROR({self.node_id}): {exc}",
                "timed_out": isinstance(exc, TimeoutError),
                "client_ms": (time.perf_counter() - t0) * 1000.0,
            }
            if check:
                raise RuntimeError(f"Transport error on {self.node_id}: {exc}\nSQL: {query}") from exc
            return resp

        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            resp = {
                "ok": False,
                "error": f"EMPTY_RESPONSE({self.node_id})",
                "timed_out": False,
                "client_ms": (time.perf_counter() - t0) * 1000.0,
            }
            if check:
                raise RuntimeError(f"Empty response from {self.node_id}\nSQL: {query}")
            return resp

        resp = json.loads(raw)
        resp["client_ms"] = (time.perf_counter() - t0) * 1000.0
        if check and not resp.get("ok"):
            raise RuntimeError(f"SQL failed on {self.node_id}: {resp.get('error')}\nSQL: {query}")
        return resp

    def kill(self, sig: int = signal.SIGKILL) -> None:
        if self.proc is not None and self.proc.poll() is None:
            try:
                os.kill(self.proc.pid, sig)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                try:
                    os.kill(self.proc.pid, signal.SIGKILL)
                    self.proc.wait(timeout=5.0)
                except Exception:
                    pass
        if self._log_fp is not None:
            try:
                self._log_fp.close()
            except Exception:
                pass
            self._log_fp = None

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3.0)
            except Exception:
                self.kill(signal.SIGKILL)
        self.proc = None
        if self._log_fp is not None:
            try:
                self._log_fp.close()
            except Exception:
                pass
            self._log_fp = None


class LocalMeshCluster:
    """Spawns N local DuckDB shards + optional relay + query_peer over 127.0.0.1."""

    def __init__(
        self,
        dataset: DatasetSources,
        *,
        num_shards: int = 12,
        layout: str = "time",
        ext_path: str | Path | None = None,
        base_port: int = 19500,
        shard_threads: int = 4,
        coordinator_threads: int = 0,
        shard_memory_limit: str = "4GB",
        run_dir: Path | None = None,
        keep_run_dir: bool = False,
        verbose: bool = True,
    ) -> None:
        if layout not in ("time", "hash", "relay"):
            raise ValueError(f"Unsupported layout {layout!r}; expected 'time', 'hash', or 'relay'")
        if num_shards < 1:
            raise ValueError("num_shards must be >= 1")

        self.dataset = dataset
        self.num_shards = num_shards
        self.layout = layout
        self.data_layout = "hash" if layout == "hash" else "time"
        self.use_relay = layout == "relay"
        self.ext_path = resolve_extension_path(ext_path)
        self.shard_threads = shard_threads
        self.coordinator_threads = coordinator_threads
        self.shard_memory_limit = shard_memory_limit
        self.keep_run_dir = keep_run_dir
        self.verbose = verbose

        self._owns_run_dir = run_dir is None
        if run_dir is not None:
            self.run_dir = Path(run_dir).expanduser().resolve()
            self.run_dir.mkdir(parents=True, exist_ok=True)
        else:
            self.run_dir = Path(tempfile.mkdtemp(prefix=f"qmesh_taxi_{layout}_{num_shards}s_"))

        total_ports = num_shards + (2 if self.use_relay else 1)
        self.base_port = find_free_port_block(total_ports, preferred_start=base_port)

        self.query_peer = NodeHandle(
            node_id="query_peer",
            port=self.base_port,
            run_dir=self.run_dir,
            ext_path=self.ext_path,
            threads=self.coordinator_threads,
        )
        next_port = self.base_port + 1
        self.relay: NodeHandle | None = None
        if self.use_relay:
            self.relay = NodeHandle(
                node_id="relay",
                port=next_port,
                run_dir=self.run_dir,
                ext_path=self.ext_path,
                threads=self.shard_threads,
            )
            next_port += 1

        self.shards: dict[str, NodeHandle] = {}
        self.shard_names: list[str] = []
        for idx in range(num_shards):
            name = f"shard_{idx + 1:02d}"
            self.shard_names.append(name)
            self.shards[name] = NodeHandle(
                node_id=name,
                port=next_port + idx,
                run_dir=self.run_dir,
                ext_path=self.ext_path,
                threads=self.shard_threads,
                memory_limit=self.shard_memory_limit,
            )

        self.shard_stats: dict[str, dict[str, Any]] = {}
        self.startup_s: float = 0.0
        self.load_s: float = 0.0
        self.mesh_ready_s: float = 0.0
        self.total_rows: int = 0
        self._started = False

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(f"[cluster:{self.layout}:{self.num_shards}s] {msg}", file=sys.stderr, flush=True)

    def __enter__(self) -> "LocalMeshCluster":
        self.start()
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.stop()

    def start(self) -> None:
        t_start = time.perf_counter()
        atexit.register(self.stop)
        try:
            self._log(
                f"Starting query_peer (:{self.query_peer.port}) + {self.num_shards} shards "
                f"(layout={self.layout}, data={self.data_layout}, dir={self.run_dir})"
            )
            nodes = [self.query_peer]
            if self.relay is not None:
                nodes.append(self.relay)
            nodes.extend(self.shards[n] for n in self.shard_names)
            for node in nodes:
                node.start()

            # Load local taxi_zones on query_peer
            zones_expr = zones_read_sql(self.dataset.zones_source)
            self.query_peer.sql(f"CREATE TABLE main.taxi_zones AS SELECT * FROM {zones_expr}")

            # Load sharded trips across shards with bounded parallelism (avoid 12x simultaneous Parquet spikes)
            t_load = time.perf_counter()
            pq_expr = parquet_read_sql(self.dataset.parquet_sources)
            max_load_workers = min(4, self.num_shards)

            def _load_one(idx: int, shard_name: str) -> tuple[str, dict[str, Any]]:
                shard = self.shards[shard_name]
                pred = shard_predicate_sql(self.data_layout, idx, self.num_shards, self.dataset.months)
                shard.sql(
                    f"CREATE TABLE main.trips AS SELECT * FROM {pq_expr} WHERE {pred}",
                    mode="exec_only",
                    timeout_s=600.0,
                )
                stat_res = shard.sql(
                    "SELECT COUNT(*)::BIGINT, MIN(tpep_pickup_datetime), MAX(tpep_pickup_datetime) "
                    "FROM main.trips",
                    timeout_s=120.0,
                )
                cnt, min_ts, max_ts = stat_res["rows"][0]
                return shard_name, {
                    "rows": int(cnt),
                    "min_pickup": min_ts,
                    "max_pickup": max_ts,
                    "predicate": pred,
                    "port": shard.port,
                }

            with ThreadPoolExecutor(max_workers=max_load_workers) as pool:
                futs = [pool.submit(_load_one, i, name) for i, name in enumerate(self.shard_names)]
                for fut in as_completed(futs):
                    name, info = fut.result()
                    self.shard_stats[name] = info

            self.load_s = time.perf_counter() - t_load
            self.total_rows = sum(s["rows"] for s in self.shard_stats.values())
            self._log(
                f"Loaded {self.total_rows:,} total rows across {self.num_shards} shards in {self.load_s:.2f}s"
            )

            # Pair & mesh nodes
            t_mesh = time.perf_counter()
            if self.use_relay and self.relay is not None:
                self.relay.sql(
                    f"CALL mesh_up(node_id := 'relay', listen := '{self.relay.endpoint}', "
                    f"advertise := '{self.relay.endpoint}')"
                )
                invite = self.relay.sql(
                    "SELECT token FROM mesh_invite(ttl := INTERVAL 30 MINUTE, reusable := true, auto_approve := true)"
                )["rows"][0][0]
                self.query_peer.sql(
                    f"CALL mesh_up(node_id := 'query_peer', listen := '{self.query_peer.endpoint}', "
                    f"advertise := '{self.query_peer.endpoint}', join := '{invite}')"
                )
            else:
                self.query_peer.sql(
                    f"CALL mesh_up(node_id := 'query_peer', listen := '{self.query_peer.endpoint}', "
                    f"advertise := '{self.query_peer.endpoint}')"
                )
                invite = self.query_peer.sql(
                    "SELECT token FROM mesh_invite(ttl := INTERVAL 30 MINUTE, reusable := true, auto_approve := true)"
                )["rows"][0][0]

            def _join_shard(shard_name: str) -> None:
                shard = self.shards[shard_name]
                shard.sql(
                    f"CALL mesh_up(node_id := '{shard_name}', listen := '{shard.endpoint}', "
                    f"advertise := '{shard.endpoint}', join := '{invite}')"
                )

            with ThreadPoolExecutor(max_workers=min(6, self.num_shards)) as pool:
                for fut in [pool.submit(_join_shard, n) for n in self.shard_names]:
                    fut.result()

            self.wait_all_shards_reachable(timeout_s=45.0)
            self.mesh_ready_s = time.perf_counter() - t_mesh

            # Create all_trips UNION ALL view on query_peer
            branches = [f"SELECT * FROM {name}.main.trips" for name in self.shard_names]
            view_sql = "CREATE OR REPLACE VIEW main.all_trips AS " + " UNION ALL ".join(branches)
            self.query_peer.sql(view_sql)

            self.startup_s = time.perf_counter() - t_start
            self._started = True
            self._log(
                f"Mesh ready in {self.mesh_ready_s:.2f}s (total startup {self.startup_s:.2f}s); "
                f"all_trips view active across {self.num_shards} shards."
            )
        except Exception:
            self.stop()
            raise

    def wait_all_shards_reachable(
        self, expected_shards: list[str] | None = None, *, timeout_s: float = 45.0
    ) -> None:
        wanted = set(expected_shards or self.shard_names)
        deadline = time.monotonic() + timeout_s
        last_seen: set[str] = set()
        while time.monotonic() < deadline:
            res = self.query_peer.sql("SELECT node FROM mesh_nodes() WHERE reachable", check=False)
            if res.get("ok"):
                last_seen = {r[0] for r in res.get("rows", [])}
                if wanted.issubset(last_seen):
                    return
            time.sleep(0.25)
        missing = sorted(wanted - last_seen)
        raise TimeoutError(
            f"Timed out waiting for shards to become reachable on query_peer; missing={missing}, seen={sorted(last_seen)}"
        )

    def kill_shard(self, shard_name: str, sig: int = signal.SIGKILL) -> None:
        self.shards[shard_name].kill(sig)

    def restart_shard(self, shard_name: str, *, wait_reachable_s: float = 35.0) -> float:
        t0 = time.perf_counter()
        shard = self.shards[shard_name]
        shard.start()
        shard.sql("CALL mesh_up()", timeout_s=30.0)
        self.wait_all_shards_reachable([shard_name], timeout_s=wait_reachable_s)
        return time.perf_counter() - t0

    def trace_watermark(self) -> int:
        res = self.query_peer.sql(
            "SELECT COALESCE(MAX(rowid), -1)::BIGINT FROM _quack_mesh.trace_local",
            check=False,
        )
        if not res.get("ok") or not res.get("rows"):
            return -1
        return int(res["rows"][0][0])

    def trace_since(self, watermark: int) -> dict[str, Any]:
        """Collect all coordinator trace entries written to _quack_mesh.trace_local since watermark."""
        res = self.query_peer.sql(
            f"SELECT rowid, qid, attempt, hop, node_id, role, coalesce(peer_in, ''), "
            f"coalesce(peer_out, ''), t0, coalesce(t_first, 0), coalesce(t_end, 0), "
            f"rows, bytes, coalesce(error, '') "
            f"FROM _quack_mesh.trace_local WHERE rowid > {int(watermark)} ORDER BY rowid",
            check=False,
        )
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error")}

        rows = res.get("rows", [])
        coord_rows = [r for r in rows if r[5] == "coordinator"]
        wire_rows = sum(int(r[11] or 0) for r in coord_rows)
        wire_bytes = sum(int(r[12] or 0) for r in coord_rows)
        shards_set: set[str] = set()
        per_shard: dict[str, dict[str, Any]] = {}
        errors: list[str] = []
        max_first_ms = 0
        max_elapsed_ms = 0
        last_qid = ""

        for r in coord_rows:
            qid = str(r[1])
            peer_out = str(r[7])
            t0_ms = int(r[8] or 0)
            t_first_ms = int(r[9] or 0)
            t_end_ms = int(r[10] or 0)
            r_cnt = int(r[11] or 0)
            b_cnt = int(r[12] or 0)
            err = str(r[13] or "")
            last_qid = qid
            if peer_out:
                shards_set.add(peer_out)
            if err:
                errors.append(f"{peer_out or qid}: {err}")
            first_dt = (t_first_ms - t0_ms) if (t_first_ms > 0 and t0_ms > 0) else 0
            end_dt = (t_end_ms - t0_ms) if (t_end_ms > 0 and t0_ms > 0) else 0
            max_first_ms = max(max_first_ms, first_dt)
            max_elapsed_ms = max(max_elapsed_ms, end_dt)

            bucket = per_shard.setdefault(
                peer_out or "unknown",
                {"fragments": 0, "rows": 0, "bytes": 0, "max_elapsed_ms": 0},
            )
            bucket["fragments"] += 1
            bucket["rows"] += r_cnt
            bucket["bytes"] += b_cnt
            bucket["max_elapsed_ms"] = max(bucket["max_elapsed_ms"], end_dt)

        return {
            "ok": True,
            "fragments_executed": len(coord_rows),
            "shards_contacted": len(shards_set),
            "shards_list": sorted(shards_set),
            "wire_rows": wire_rows,
            "wire_bytes": wire_bytes,
            "max_first_chunk_ms": max_first_ms,
            "max_fragment_elapsed_ms": max_elapsed_ms,
            "errors": errors,
            "per_shard": per_shard,
            "last_qid": last_qid,
        }

    def snapshot_telemetry(self) -> dict[str, Any]:
        qp = collect_proc_telemetry(self.query_peer.pid)
        relay_t = collect_proc_telemetry(self.relay.pid) if self.relay is not None else None
        shard_t = {name: collect_proc_telemetry(node.pid) for name, node in self.shards.items()}
        alive_shards = [v for v in shard_t.values() if v["alive"]]

        trace_cnt = -1
        if self.query_peer.is_alive():
            res = self.query_peer.sql(
                "SELECT COUNT(*)::BIGINT FROM _quack_mesh.trace_local",
                check=False,
                timeout_s=10.0,
            )
            if res.get("ok") and res.get("rows"):
                trace_cnt = int(res["rows"][0][0])

        total_rss = qp["rss_mb"] + (relay_t["rss_mb"] if relay_t else 0.0) + sum(
            v["rss_mb"] for v in shard_t.values()
        )
        return {
            "query_peer": qp,
            "relay": relay_t,
            "shards_alive": len(alive_shards),
            "shard_rss_mb_max": round(max((v["rss_mb"] for v in alive_shards), default=0.0), 2),
            "shard_hwm_mb_max": round(max((v["hwm_mb"] for v in alive_shards), default=0.0), 2),
            "shard_fds_max": max((v["fds"] for v in alive_shards), default=0),
            "total_cluster_rss_mb": round(total_rss, 2),
            "loopback_time_wait": count_loopback_time_wait(),
            "trace_local_rows": trace_cnt,
            "shards": shard_t,
        }

    def stop(self) -> None:
        try:
            atexit.unregister(self.stop)
        except Exception:
            pass
        nodes: list[NodeHandle] = [self.query_peer]
        if self.relay is not None:
            nodes.append(self.relay)
        nodes.extend(self.shards.values())
        for node in nodes:
            try:
                node.stop()
            except Exception:
                pass
        if self._owns_run_dir and not self.keep_run_dir and self.run_dir.exists():
            shutil.rmtree(self.run_dir, ignore_errors=True)
