#!/usr/bin/env python3
"""Stability, concurrency, failover, deadline, and scaling stress suite (S1-S5) for quack-mesh.

Scenarios:
  S1 - Concurrent Client Storm (4, 8, 16 parallel client threads running mixed Q1-Q8)
  S2 - Endurance & Resource Leak Check (200 mixed queries across 12 shards; RSS/FD/socket/trace_local)
  S3 - Mid-Load Shard SIGKILL & Recovery (SIGKILL shard_07 mid-query; verify crisp errors + recovery)
  S4 - Deadline & Cancellation (tight mesh_query_timeout=1000ms; verify MESH_DEADLINE + 0 inflight leaks)
  S5 - Shard Scaling Sweep (Q1-Q5 across 1 -> 4 -> 6 -> 12 shards on the same dataset)
"""

from __future__ import annotations

import argparse
import json
import signal
import socket
import statistics
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import duckdb

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from cluster import LocalMeshCluster, resolve_extension_path
from dataset import DEFAULT_MONTHS, DatasetSources, resolve_dataset
from queries import QUERIES_BY_ID
from run_loadtest import percentile


def _classify_error(err: str) -> str:
    up = (err or "").upper()
    for code in (
        "MESH_OVERLOADED",
        "MESH_DEADLINE",
        "MESH_OWNER_UNREACHABLE",
        "MESH_STREAM_ABORTED",
        "MESH_NO_ROUTE",
        "MESH_SCHEMA_MISMATCH",
        "TIMEOUT(",
    ):
        if code in up:
            return code.rstrip("(")
    if "CONNECTION" in up or "BROKEN PIPE" in up or "SOCKET_ERROR" in up or "EOF" in up:
        return "TRANSPORT_ERROR"
    return "OTHER"


def run_s1_concurrent_storm(
    cluster: LocalMeshCluster,
    *,
    concurrency_levels: list[int],
    duration_s: float,
    query_timeout_s: float,
    verbose: bool,
) -> dict[str, Any]:
    """S1: Run 4, 8, 16 concurrent client threads issuing mixed Q1-Q8 for duration_s."""
    mix_ids = ["Q1", "Q3", "Q5", "Q7", "Q8", "Q2", "Q6", "Q4"]
    levels_report: list[dict[str, Any]] = []

    for n_threads in concurrency_levels:
        if verbose:
            print(f"[S1] Running {n_threads} concurrent clients for {duration_s:.0f}s...", file=sys.stderr, flush=True)
        tel_before = cluster.snapshot_telemetry()
        stop_at = time.monotonic() + duration_s
        lock = threading.Lock()
        latencies_ok: list[float] = []
        latencies_all: list[float] = []
        err_counts: Counter[str] = Counter()
        sample_errors: dict[str, str] = {}
        ok_count = 0
        fail_count = 0

        def _worker(tid: int) -> None:
            nonlocal ok_count, fail_count
            idx = tid
            while time.monotonic() < stop_at:
                qid = mix_ids[idx % len(mix_ids)]
                idx += 1
                q = QUERIES_BY_ID[qid]
                remaining = max(2.0, min(query_timeout_s, stop_at - time.monotonic() + 2.0))
                t0 = time.perf_counter()
                res = cluster.query_peer.sql(q.sql, mode="exec_only", timeout_s=remaining, check=False)
                dt_ms = (time.perf_counter() - t0) * 1000.0
                with lock:
                    latencies_all.append(dt_ms)
                    if res.get("ok"):
                        ok_count += 1
                        latencies_ok.append(float(res.get("exec_ms", dt_ms)))
                    else:
                        fail_count += 1
                        err_str = str(res.get("error", "unknown"))
                        cls = _classify_error(err_str)
                        err_counts[cls] += 1
                        sample_errors.setdefault(cls, err_str[:220])

        t_start = time.monotonic()
        threads = [threading.Thread(target=_worker, args=(i,), daemon=True) for i in range(n_threads)]
        for t in threads:
            t.start()
        join_deadline = time.monotonic() + duration_s + query_timeout_s + 25.0
        hung_threads = 0
        for t in threads:
            rem = max(0.1, join_deadline - time.monotonic())
            t.join(timeout=rem)
            if t.is_alive():
                hung_threads += 1
        elapsed_s = max(time.monotonic() - t_start, 1e-6)
        tel_after = cluster.snapshot_telemetry()

        # Probe whether query_peer is still responsive after this concurrency level
        probe = cluster.query_peer.sql(
            QUERIES_BY_ID["Q1"].sql, mode="exec_only", timeout_s=10.0, check=False
        )
        post_level_healthy = bool(probe.get("ok"))

        total = ok_count + fail_count
        levels_report.append(
            {
                "threads": n_threads,
                "duration_s": round(elapsed_s, 2),
                "total_queries": total,
                "succeeded": ok_count,
                "failed": fail_count,
                "hung_threads": hung_threads,
                "post_level_healthy": post_level_healthy,
                "qps_total": round(total / elapsed_s, 2),
                "qps_ok": round(ok_count / elapsed_s, 2),
                "p50_ok_ms": round(statistics.median(latencies_ok), 2) if latencies_ok else None,
                "p95_ok_ms": round(percentile(latencies_ok, 95.0), 2) if latencies_ok else None,
                "p99_ok_ms": round(percentile(latencies_ok, 99.0), 2) if latencies_ok else None,
                "error_counts": dict(err_counts),
                "sample_errors": sample_errors,
                "qp_rss_before_mb": tel_before["query_peer"]["rss_mb"],
                "qp_rss_after_mb": tel_after["query_peer"]["rss_mb"],
                "qp_fds_after": tel_after["query_peer"]["fds"],
                "time_wait_after": tel_after["loopback_time_wait"],
            }
        )
        if not post_level_healthy:
            if verbose:
                print(
                    f"[S1] query_peer unresponsive after {n_threads} threads "
                    f"(likely inflight deadlock); stopping further S1 levels on this cluster.",
                    file=sys.stderr,
                    flush=True,
                )
            break
    return {"levels": levels_report}


def run_s2_endurance(
    cluster: LocalMeshCluster,
    *,
    num_queries: int,
    query_timeout_s: float,
    verbose: bool,
) -> dict[str, Any]:
    """S2: 200 mixed queries across 12 shards checking RSS, FD, socket, and trace_local growth."""
    if verbose:
        print(f"[S2] Running {num_queries} mixed endurance queries...", file=sys.stderr, flush=True)
    mix_ids = ["Q1", "Q3", "Q5", "Q7", "Q8"]
    samples: list[dict[str, Any]] = []
    latencies_ms: list[float] = []
    err_counts: Counter[str] = Counter()
    succeeded = 0
    failed = 0

    def _snap(step: int) -> dict[str, Any]:
        t = cluster.snapshot_telemetry()
        return {
            "query_idx": step,
            "qp_rss_mb": t["query_peer"]["rss_mb"],
            "qp_hwm_mb": t["query_peer"]["hwm_mb"],
            "qp_fds": t["query_peer"]["fds"],
            "shard_rss_mb_max": t["shard_rss_mb_max"],
            "shard_fds_max": t["shard_fds_max"],
            "total_cluster_rss_mb": t["total_cluster_rss_mb"],
            "loopback_time_wait": t["loopback_time_wait"],
            "trace_local_rows": t["trace_local_rows"],
        }

    samples.append(_snap(0))
    t0 = time.monotonic()
    for i in range(1, num_queries + 1):
        qid = mix_ids[(i - 1) % len(mix_ids)]
        q = QUERIES_BY_ID[qid]
        res = cluster.query_peer.sql(q.sql, mode="exec_only", timeout_s=query_timeout_s, check=False)
        if res.get("ok"):
            succeeded += 1
            latencies_ms.append(float(res.get("exec_ms", 0.0)))
        else:
            failed += 1
            err_counts[_classify_error(str(res.get("error", "")))] += 1
        if i % 25 == 0 or i == num_queries:
            samples.append(_snap(i))

    elapsed_s = time.monotonic() - t0
    first, last = samples[0], samples[-1]
    return {
        "total_queries": num_queries,
        "succeeded": succeeded,
        "failed": failed,
        "elapsed_s": round(elapsed_s, 2),
        "p50_ms": round(statistics.median(latencies_ms), 2) if latencies_ms else None,
        "p95_ms": round(percentile(latencies_ms, 95.0), 2) if latencies_ms else None,
        "error_counts": dict(err_counts),
        "qp_rss_delta_mb": round(last["qp_rss_mb"] - first["qp_rss_mb"], 2),
        "qp_fds_delta": last["qp_fds"] - first["qp_fds"],
        "shard_rss_max_delta_mb": round(last["shard_rss_mb_max"] - first["shard_rss_mb_max"], 2),
        "shard_fds_max_delta": last["shard_fds_max"] - first["shard_fds_max"],
        "trace_local_delta_rows": last["trace_local_rows"] - first["trace_local_rows"],
        "time_wait_end": last["loopback_time_wait"],
        "samples": samples,
    }


def run_s3_sigkill_recovery(
    cluster: LocalMeshCluster,
    *,
    verbose: bool,
) -> dict[str, Any]:
    """S3: SIGKILL shard_07 mid-load, verify crisp errors + coordinator health + clean recovery."""
    target = "shard_07" if "shard_07" in cluster.shards else cluster.shard_names[len(cluster.shard_names) // 2]
    healthy = "shard_01" if target != "shard_01" else cluster.shard_names[-1]
    if verbose:
        print(f"[S3] Running mid-load SIGKILL & recovery on {target}...", file=sys.stderr, flush=True)

    # Baseline count before kill
    pre_res = cluster.query_peer.sql("SELECT COUNT(*)::BIGINT FROM all_trips", timeout_s=60.0)
    expected_total = int(pre_res["rows"][0][0])

    # Fire 4 concurrent queries touching all_trips, then SIGKILL target mid-flight
    inflight_results: list[dict[str, Any]] = []
    inflight_lock = threading.Lock()

    def _run_inflight(idx: int) -> None:
        sql = QUERIES_BY_ID["Q2"].sql if idx % 2 == 0 else QUERIES_BY_ID["Q1"].sql
        t0 = time.perf_counter()
        res = cluster.query_peer.sql(sql, mode="exec_only", timeout_s=30.0, check=False)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        with inflight_lock:
            inflight_results.append(
                {
                    "worker": idx,
                    "ok": bool(res.get("ok")),
                    "elapsed_ms": round(dt_ms, 2),
                    "error_class": None if res.get("ok") else _classify_error(str(res.get("error", ""))),
                    "error": None if res.get("ok") else str(res.get("error", ""))[:240],
                }
            )

    threads = [threading.Thread(target=_run_inflight, args=(i,), daemon=True) for i in range(4)]
    for t in threads:
        t.start()
    time.sleep(0.15)
    cluster.kill_shard(target, signal.SIGKILL)
    for t in threads:
        t.join(timeout=40.0)

    # Query after kill must fail crisply without hanging query_peer
    t_post = time.perf_counter()
    post_kill_res = cluster.query_peer.sql(QUERIES_BY_ID["Q1"].sql, mode="exec_only", timeout_s=30.0, check=False)
    post_kill_ms = (time.perf_counter() - t_post) * 1000.0

    # Verify coordinator is still alive and can query local table + healthy shard
    qp_alive = cluster.query_peer.is_alive()
    local_ok = False
    healthy_ok = False
    if qp_alive:
        loc = cluster.query_peer.sql("SELECT COUNT(*)::BIGINT FROM main.taxi_zones", timeout_s=10.0, check=False)
        local_ok = bool(loc.get("ok") and loc.get("rows") and int(loc["rows"][0][0]) == 265)
        hlth = cluster.query_peer.sql(
            f"SELECT COUNT(*)::BIGINT FROM {healthy}.main.trips", timeout_s=15.0, check=False
        )
        healthy_ok = bool(hlth.get("ok") and hlth.get("rows") and int(hlth["rows"][0][0]) > 0)

    # Restart killed shard and verify recovery + exact row count
    recovery_s: float | None = None
    recovered_exact = False
    recovery_error: str | None = None
    try:
        recovery_s = round(cluster.restart_shard(target, wait_reachable_s=35.0), 3)
        after_res = cluster.query_peer.sql("SELECT COUNT(*)::BIGINT FROM all_trips", timeout_s=60.0, check=False)
        if after_res.get("ok") and after_res.get("rows"):
            recovered_exact = int(after_res["rows"][0][0]) == expected_total
        else:
            recovery_error = str(after_res.get("error"))
    except Exception as exc:
        recovery_error = str(exc)

    return {
        "target_shard": target,
        "expected_total_rows": expected_total,
        "inflight_results": inflight_results,
        "post_kill_failed_crisply": (not post_kill_res.get("ok")) and (not post_kill_res.get("timed_out")),
        "post_kill_elapsed_ms": round(post_kill_ms, 2),
        "post_kill_error_class": (
            None if post_kill_res.get("ok") else _classify_error(str(post_kill_res.get("error", "")))
        ),
        "post_kill_error": None if post_kill_res.get("ok") else str(post_kill_res.get("error", ""))[:240],
        "query_peer_alive": qp_alive,
        "local_query_ok_while_shard_dead": local_ok,
        "healthy_shard_ok_while_shard_dead": healthy_ok,
        "recovery_s": recovery_s,
        "recovered_exact_total_rows": recovered_exact,
        "recovery_error": recovery_error,
    }


def run_s4_deadline_and_inflight(
    cluster: LocalMeshCluster,
    *,
    verbose: bool,
) -> dict[str, Any]:
    """S4: Enforce tight mesh_query_timeout=1000ms against a heavy shard query; check 0 leaked inflight slots."""
    if verbose:
        print("[S4] Running deadline timeout & inflight-slot leak check...", file=sys.stderr, flush=True)

    # Set tight 1000ms deadline globally on query_peer
    cluster.query_peer.sql("SET mesh_query_timeout = 1000", use_root_conn=True)

    # Heavy remote query that takes >4s on shard_01 (guaranteed to exceed 1000ms deadline)
    heavy_sql = (
        "SELECT COUNT(*)::BIGINT FROM shard_01.main.trips a, range(60) r "
        "WHERE length(md5(a.total_amount::VARCHAR || ':' || r.range::VARCHAR)) > 0"
    )
    deadline_runs: list[dict[str, Any]] = []
    # Run 5 times: with default mesh_max_inflight=16, if slots leaked on deadline abort,
    # 5 leaks would leave only 11 slots and break a subsequent 12-shard Q1!
    for idx in range(5):
        t0 = time.perf_counter()
        res = cluster.query_peer.sql(heavy_sql, mode="exec_only", timeout_s=20.0, check=False)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        err = str(res.get("error", "")) if not res.get("ok") else ""
        deadline_runs.append(
            {
                "iter": idx + 1,
                "ok": bool(res.get("ok")),
                "elapsed_ms": round(dt_ms, 2),
                "error_class": None if res.get("ok") else _classify_error(err),
                "error": None if res.get("ok") else err[:220],
            }
        )

    # Restore generous timeout and verify 12-shard Q1 succeeds cleanly (proves no leaked inflight slots)
    cluster.query_peer.sql("SET mesh_query_timeout = 60000", use_root_conn=True)
    post_checks: list[dict[str, Any]] = []
    for idx in range(3):
        t0 = time.perf_counter()
        res = cluster.query_peer.sql(QUERIES_BY_ID["Q1"].sql, mode="rows", timeout_s=30.0, check=False)
        post_checks.append(
            {
                "iter": idx + 1,
                "ok": bool(res.get("ok")),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "error": None if res.get("ok") else str(res.get("error", ""))[:220],
            }
        )

    deadline_aborted = sum(1 for r in deadline_runs if not r["ok"] and r["error_class"] == "MESH_DEADLINE")
    return {
        "mesh_query_timeout_ms": 1000,
        "deadline_attempts": len(deadline_runs),
        "deadline_aborted_count": deadline_aborted,
        "deadline_runs": deadline_runs,
        "post_deadline_all_shards_ok": all(c["ok"] for c in post_checks),
        "post_checks": post_checks,
    }


def run_s5_scaling_sweep(
    dataset: DatasetSources,
    *,
    shard_counts: list[int],
    ext_path: Path,
    shard_threads: int,
    timeout_s: float,
    verbose: bool,
) -> dict[str, Any]:
    """S5: Run Q1-Q5 across 1 -> 4 -> 6 -> 12 shards on the same dataset."""
    qids = ["Q1", "Q2", "Q3", "Q4", "Q5"]
    sweep: list[dict[str, Any]] = []
    for n in shard_counts:
        if verbose:
            print(f"[S5] Scaling sweep: {n} shard(s)...", file=sys.stderr, flush=True)
        with LocalMeshCluster(
            dataset,
            num_shards=n,
            layout="time",
            ext_path=ext_path,
            shard_threads=shard_threads,
            verbose=verbose,
        ) as cluster:
            cluster.query_peer.sql(
                f"SET mesh_query_timeout = {max(60_000, int(timeout_s * 1000))}",
                use_root_conn=True,
            )
            q_out: dict[str, Any] = {}
            for qid in qids:
                q = QUERIES_BY_ID[qid]
                runs_ms: list[float] = []
                last_tr: dict[str, Any] = {}
                err: str | None = None
                timed_out = False
                # 1 warmup + 2 measured runs
                for step in range(3):
                    wm = cluster.trace_watermark()
                    res = cluster.query_peer.sql(q.sql, mode="rows", timeout_s=timeout_s, check=False)
                    tr = cluster.trace_since(wm)
                    if not res.get("ok"):
                        err = str(res.get("error", ""))[:220]
                        timed_out = bool(res.get("timed_out", False))
                        last_tr = tr
                        break
                    if step > 0:
                        runs_ms.append(round(float(res["exec_ms"]), 2))
                    last_tr = tr
                q_out[qid] = {
                    "ok": err is None,
                    "timed_out": timed_out,
                    "error": err,
                    "p50_ms": round(statistics.median(runs_ms), 2) if runs_ms else None,
                    "runs_ms": runs_ms,
                    "wire_rows": last_tr.get("wire_rows"),
                    "wire_bytes": last_tr.get("wire_bytes"),
                    "shards_contacted": last_tr.get("shards_contacted"),
                }
            sweep.append(
                {
                    "shards": n,
                    "startup_s": round(cluster.startup_s, 3),
                    "load_s": round(cluster.load_s, 3),
                    "total_rows": cluster.total_rows,
                    "queries": q_out,
                }
            )
    return {"sweep": sweep}


def render_stress_markdown(report: dict[str, Any]) -> str:
    meta = report["meta"]
    sc = report["scenarios"]
    lines: list[str] = [
        "# NYC Yellow Taxi Stress & Stability Report (`quack-mesh`)",
        "",
        f"- **Generated (UTC):** `{meta['timestamp_utc']}`",
        f"- **Host / DuckDB:** `{meta['hostname']}` / DuckDB `{meta['duckdb_version']}`",
        f"- **Dataset:** `{', '.join(meta['months'])}` (`--source {meta['source']}`)",
        f"- **Default Cluster Shards:** `{meta['num_shards']}`",
        "",
    ]

    if "S1" in sc:
        lines.extend(
            [
                "## S1 — Concurrent Client Storm",
                "",
                "| Threads | Duration (s) | Total | Succeeded | Failed | Hung | Healthy | OK QPS | p50 OK (ms) | p95 OK (ms) | Error Breakdown | QP RSS (MiB) | QP FDs |",
                "|---:|---:|---:|---:|---:|---:|:---:|---:|---:|---:|---|---:|---:|",
            ]
        )
        for lvl in sc["S1"]["levels"]:
            errs = ", ".join(f"{k}:{v}" for k, v in lvl["error_counts"].items()) or "none"
            p50 = f"{lvl['p50_ok_ms']:.1f}" if lvl["p50_ok_ms"] is not None else "—"
            p95 = f"{lvl['p95_ok_ms']:.1f}" if lvl["p95_ok_ms"] is not None else "—"
            lines.append(
                f"| {lvl['threads']} | {lvl['duration_s']} | {lvl['total_queries']} | "
                f"{lvl['succeeded']} | {lvl['failed']} | {lvl.get('hung_threads', 0)} | "
                f"{'yes' if lvl.get('post_level_healthy', True) else 'NO (DEADLOCK)'} | "
                f"{lvl['qps_ok']} | {p50} | {p95} | "
                f"`{errs}` | {lvl['qp_rss_before_mb']:.1f} -> {lvl['qp_rss_after_mb']:.1f} | {lvl['qp_fds_after']} |"
            )
        lines.append("")

    if "S2" in sc:
        s2 = sc["S2"]
        lines.extend(
            [
                "## S2 — Endurance & Resource Leak Check",
                "",
                f"- **Queries:** `{s2['succeeded']}/{s2['total_queries']}` succeeded in `{s2['elapsed_s']}s` (p50=`{s2['p50_ms']}ms`, p95=`{s2['p95_ms']}ms`, errors=`{s2['error_counts']}`)",
                f"- **Query Peer Deltas:** RSS `{s2['qp_rss_delta_mb']:+.2f} MiB`, FDs `{s2['qp_fds_delta']:+d}`, `trace_local` `{s2['trace_local_delta_rows']:+d}` rows, `TIME_WAIT`={s2['time_wait_end']}",
                f"- **Max Shard Deltas:** RSS `{s2['shard_rss_max_delta_mb']:+.2f} MiB`, FDs `{s2['shard_fds_max_delta']:+d}`",
                "",
            ]
        )

    if "S3" in sc:
        s3 = sc["S3"]
        lines.extend(
            [
                "## S3 — Mid-Load Shard SIGKILL & Recovery",
                "",
                f"- **Killed Shard:** `{s3['target_shard']}`",
                f"- **Post-Kill Crisp Failure:** `{s3['post_kill_failed_crisply']}` in `{s3['post_kill_elapsed_ms']}ms` (`{s3['post_kill_error_class']}`: `{s3['post_kill_error']}`)",
                f"- **Coordinator Healthy While Shard Dead:** alive=`{s3['query_peer_alive']}`, local_table_ok=`{s3['local_query_ok_while_shard_dead']}`, healthy_shard_ok=`{s3['healthy_shard_ok_while_shard_dead']}`",
                f"- **Recovery:** `{s3['recovery_s']}s`, exact total rows restored=`{s3['recovered_exact_total_rows']}` (err=`{s3['recovery_error']}`)",
                "",
            ]
        )

    if "S4" in sc:
        s4 = sc["S4"]
        lines.extend(
            [
                "## S4 — Deadline & Inflight Slot Cleanup",
                "",
                f"- **Tight Timeout:** `{s4['mesh_query_timeout_ms']}ms`",
                f"- **MESH_DEADLINE Aborts:** `{s4['deadline_aborted_count']}/{s4['deadline_attempts']}`",
                f"- **Post-Deadline 12-Shard Queries OK (0 leaked inflight slots):** `{s4['post_deadline_all_shards_ok']}`",
                "",
            ]
        )

    if "S5" in sc:
        lines.extend(
            [
                "## S5 — Shard Scaling Sweep (p50 ms)",
                "",
                "| Shards | Startup (s) | Q1 (ms) | Q2 (ms) | Q3 (ms) | Q4 (ms) | Q5 (ms) |",
                "|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for row in sc["S5"]["sweep"]:
            vals = []
            for qid in ("Q1", "Q2", "Q3", "Q4", "Q5"):
                qd = row["queries"][qid]
                if not qd["ok"]:
                    vals.append("TIMEOUT" if qd["timed_out"] else "ERR")
                else:
                    vals.append(f"{qd['p50_ms']:.1f}")
            lines.append(f"| {row['shards']} | {row['startup_s']:.2f} | " + " | ".join(vals) + " |")
        lines.append("")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stress & stability suite (S1-S5) for quack-mesh")
    parser.add_argument("--shards", type=int, default=12, help="Shards for S1-S4 (default: 12)")
    parser.add_argument("--months", default=",".join(DEFAULT_MONTHS), help="Comma-separated YYYY-MM months")
    parser.add_argument("--source", choices=["https-cache", "https-direct"], default="https-cache")
    parser.add_argument("--cache-dir", default=None)
    parser.add_argument("--scenarios", default="S1,S2,S3,S4,S5", help="Comma-separated scenarios to run")
    parser.add_argument("--s1-duration", type=float, default=60.0, help="Seconds per concurrency level in S1 (default: 60)")
    parser.add_argument("--s1-threads", default="4,8,16", help="Comma-separated thread counts for S1")
    parser.add_argument("--s2-queries", type=int, default=200, help="Query count for S2 endurance (default: 200)")
    parser.add_argument("--s5-shards", default="1,4,6,12", help="Comma-separated shard counts for S5 sweep")
    parser.add_argument("--timeout", type=float, default=120.0, help="Per-query timeout in seconds (default: 120)")
    parser.add_argument("--shard-threads", type=int, default=4)
    parser.add_argument("--ext-path", default=None)
    parser.add_argument("--out", default=None, help="Path to write JSON report (also writes sibling .md)")
    parser.add_argument("--out-md", default=None)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    verbose = not args.quiet
    ext_path = resolve_extension_path(args.ext_path)
    dataset = resolve_dataset(args.months, source=args.source, cache_dir=args.cache_dir, verbose=verbose)
    scenarios = [s.strip().upper() for s in args.scenarios.split(",") if s.strip()]
    s1_threads = [int(x.strip()) for x in args.s1_threads.split(",") if x.strip()]
    s5_shards = [int(x.strip()) for x in args.s5_shards.split(",") if x.strip()]

    results: dict[str, Any] = {}
    need_s2_s4_cluster = any(s in scenarios for s in ("S2", "S3", "S4"))
    if need_s2_s4_cluster:
        with LocalMeshCluster(
            dataset,
            num_shards=args.shards,
            layout="time",
            ext_path=ext_path,
            shard_threads=args.shard_threads,
            verbose=verbose,
        ) as cluster:
            if "S2" in scenarios:
                results["S2"] = run_s2_endurance(
                    cluster,
                    num_queries=args.s2_queries,
                    query_timeout_s=args.timeout,
                    verbose=verbose,
                )
            if "S3" in scenarios:
                results["S3"] = run_s3_sigkill_recovery(cluster, verbose=verbose)
            if "S4" in scenarios:
                results["S4"] = run_s4_deadline_and_inflight(cluster, verbose=verbose)

    # Isolate S1 in its own cluster so a concurrency deadlock on unmodified main cannot poison S2-S4
    if "S1" in scenarios:
        with LocalMeshCluster(
            dataset,
            num_shards=args.shards,
            layout="time",
            ext_path=ext_path,
            shard_threads=args.shard_threads,
            verbose=verbose,
        ) as s1_cluster:
            results["S1"] = run_s1_concurrent_storm(
                s1_cluster,
                concurrency_levels=s1_threads,
                duration_s=args.s1_duration,
                query_timeout_s=min(20.0, args.timeout),
                verbose=verbose,
            )

    if "S5" in scenarios:
        results["S5"] = run_s5_scaling_sweep(
            dataset,
            shard_counts=s5_shards,
            ext_path=ext_path,
            shard_threads=args.shard_threads,
            timeout_s=args.timeout,
            verbose=verbose,
        )

    report = {
        "meta": {
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "hostname": socket.gethostname(),
            "duckdb_version": duckdb.__version__,
            "extension_path": str(ext_path),
            "num_shards": args.shards,
            "months": dataset.months,
            "source": dataset.source_mode,
            "scenarios": scenarios,
            "s1_duration": args.s1_duration,
            "s1_threads": s1_threads,
            "s2_queries": args.s2_queries,
            "s5_shards": s5_shards,
        },
        "scenarios": results,
    }

    md_text = render_stress_markdown(report)
    if args.out:
        out_json = Path(args.out).expanduser().resolve()
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        out_md = Path(args.out_md).expanduser().resolve() if args.out_md else out_json.with_suffix(".md")
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md_text + "\n", encoding="utf-8")
        if verbose:
            print(f"[stress] Wrote {out_json} and {out_md}", file=sys.stderr, flush=True)
    elif args.out_md:
        out_md = Path(args.out_md).expanduser().resolve()
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md_text + "\n", encoding="utf-8")

    print(md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
