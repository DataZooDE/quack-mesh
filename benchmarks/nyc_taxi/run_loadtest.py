#!/usr/bin/env python3
"""12-shard NYC Yellow Taxi load-test runner (single-node oracle vs Layout A / B / C).

Executes Q1-Q9 against:
  1. Single-node DuckDB baseline oracle (all rows materialized in main.all_trips)
  2. Sharded quack-mesh Layout A (time-sharded) and/or Layout B (hash/zone-sharded)
     and/or Layout C (2-hop relay)

Records p50/p95 wall time, exact parity pass/fail, EXPLAIN fragment plans,
wire rows/bytes & shards contacted from _quack_mesh.trace_local + mesh_trace(),
and per-process RSS/FD/socket telemetry into JSON and Markdown reports.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import duckdb

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from cluster import LocalMeshCluster, collect_proc_telemetry, resolve_extension_path
from dataset import DEFAULT_MONTHS, DatasetSources, parquet_read_sql, resolve_dataset, zones_read_sql
from node_server import _json_safe, _summarize_temp_table
from queries import BenchmarkQuery, compare_query_results, select_queries


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    if f == c:
        return ordered[f]
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


def summarize_explain(explain_text: str) -> dict[str, Any]:
    """Extract concise planner diagnostics from DuckDB EXPLAIN output."""
    mesh_scans = len(re.findall(r"MeshFragmentScan:\s*\S+", explain_text))
    for m in re.findall(r"MeshParallelUnionScan:\s*(\d+)\s+branches", explain_text):
        mesh_scans += int(m)
    empty_results = len(re.findall(r"EMPTY_RESULT|Empty Result", explain_text))
    strategies = sorted(set(m.strip() for m in re.findall(r"strategy:\s*([^\u2502\n]+)", explain_text)))

    # Extract SQL snippets printed inside MeshFragmentScan and MeshParallelUnionScan boxes
    frag_matches: list[str] = []
    for line in explain_text.splitlines():
        for cell in line.split("\u2502"):
            stripped = cell.strip()
            if stripped.startswith("SELECT ") and len(stripped) > 15:
                frag_matches.append(stripped)
            elif stripped.startswith("[") and "] SELECT " in stripped:
                for part in stripped.split(" | "):
                    idx = part.find("] SELECT ")
                    if idx != -1:
                        frag_matches.append(part[idx + 2 :].strip())

    upper = explain_text.upper()
    frags_upper = " ".join(frag_matches).upper()
    has_partial_agg = "PARTIAL_AGG_PUSHDOWN" in upper or (
        "GROUP BY" in frags_upper and mesh_scans > 0
    )
    has_top_n_in_frag = any(
        ("ORDER BY" in f.upper() and "LIMIT" in f.upper()) for f in frag_matches
    )
    has_filter_in_frag = any("WHERE" in f.upper() for f in frag_matches)
    has_in_list_pushdown = any(" IN (" in f.upper() for f in frag_matches) or "SEMI_JOIN" in upper
    has_bloom_pushdown = "MESH_BLOOM_CONTAINS" in upper or "BLOOM" in upper
    sample_frags = frag_matches[:2]
    return {
        "mesh_fragment_scans": mesh_scans,
        "empty_result_nodes": empty_results,
        "strategies": strategies,
        "has_partial_agg_pushdown": has_partial_agg,
        "has_top_n_in_fragment": has_top_n_in_frag,
        "has_filter_in_fragment": has_filter_in_frag,
        "has_in_list_pushdown": has_in_list_pushdown,
        "has_bloom_pushdown": has_bloom_pushdown,
        "fragment_sql_count": len(frag_matches),
        "sample_fragment_sql": sample_frags,
    }


def run_single_node_oracle(
    dataset: DatasetSources,
    queries: list[BenchmarkQuery],
    *,
    runs: int = 3,
    verbose: bool = True,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Run all queries against a single local DuckDB instance as exactness + speed oracle."""
    if verbose:
        print(f"[oracle] Loading single-node DuckDB baseline ({len(dataset.months)} months)...", file=sys.stderr, flush=True)

    with tempfile.TemporaryDirectory(prefix="qmesh_taxi_oracle_") as tmpdir:
        db_path = Path(tmpdir) / "oracle.duckdb"
        con = duckdb.connect(str(db_path))
        con.execute("LOAD httpfs")
        t0 = time.perf_counter()
        con.execute(f"CREATE TABLE main.taxi_zones AS SELECT * FROM {zones_read_sql(dataset.zones_source)}")
        con.execute(f"CREATE TABLE main.all_trips AS SELECT * FROM {parquet_read_sql(dataset.parquet_sources)}")
        load_s = time.perf_counter() - t0
        total_rows = int(con.execute("SELECT COUNT(*)::BIGINT FROM main.all_trips").fetchone()[0])
        if verbose:
            print(f"[oracle] Loaded {total_rows:,} rows in {load_s:.2f}s", file=sys.stderr, flush=True)

        query_reports: dict[str, Any] = {}
        oracle_results: dict[str, dict[str, Any]] = {}

        for q in queries:
            if verbose:
                print(f"[oracle] Running {q.qid} ({q.name})...", file=sys.stderr, flush=True)
            runs_ms: list[float] = []
            captured: dict[str, Any] | None = None
            err_msg: str | None = None

            # 1 warmup + `runs` measured executions
            for step in range(runs + 1):
                cur = con.cursor()
                try:
                    if q.result_mode == "stream_summary":
                        sink = "__qmesh_oracle_sink"
                        ts = time.perf_counter()
                        cur.execute(f"CREATE OR REPLACE TEMP TABLE {sink} AS ({q.sql})")
                        exec_ms = (time.perf_counter() - ts) * 1000.0
                        if step == 0:
                            cols, rc, summary = _summarize_temp_table(cur, sink)
                            captured = {
                                "ok": True,
                                "columns": cols,
                                "row_count": rc,
                                "summary": summary,
                            }
                        else:
                            runs_ms.append(round(exec_ms, 2))
                        cur.execute(f"DROP TABLE IF EXISTS {sink}")
                    else:
                        ts = time.perf_counter()
                        cur.execute(q.sql)
                        desc = cur.description
                        cols = [c[0] for c in desc] if desc else []
                        raw_rows = cur.fetchall() if desc else []
                        exec_ms = (time.perf_counter() - ts) * 1000.0
                        if step == 0:
                            rows = _json_safe(raw_rows)
                            captured = {
                                "ok": True,
                                "columns": cols,
                                "rows": rows,
                                "row_count": len(rows),
                            }
                        else:
                            runs_ms.append(round(exec_ms, 2))
                except Exception as exc:
                    err_msg = str(exc)
                    captured = {"ok": False, "error": err_msg}
                    break
                finally:
                    cur.close()

            oracle_results[q.qid] = captured or {"ok": False, "error": err_msg or "no result"}
            query_reports[q.qid] = {
                "ok": err_msg is None,
                "error": err_msg,
                "row_count": (captured or {}).get("row_count", 0),
                "p50_ms": round(statistics.median(runs_ms), 2) if runs_ms else None,
                "p95_ms": round(percentile(runs_ms, 95.0), 2) if runs_ms else None,
                "min_ms": round(min(runs_ms), 2) if runs_ms else None,
                "runs_ms": runs_ms,
            }

        proc_stats = collect_proc_telemetry(os.getpid())
        con.close()

    return (
        {
            "total_rows": total_rows,
            "load_s": round(load_s, 3),
            "driver_rss_mb": proc_stats["rss_mb"],
            "queries": query_reports,
        },
        oracle_results,
    )


def run_mesh_layout(
    dataset: DatasetSources,
    queries: list[BenchmarkQuery],
    oracle_results: dict[str, dict[str, Any]],
    oracle_total_rows: int,
    *,
    num_shards: int,
    layout: str,
    runs: int,
    timeout_s: float,
    keep_default_mesh_timeout: bool,
    ext_path: str | Path | None,
    shard_threads: int,
    verbose: bool,
) -> dict[str, Any]:
    """Boot a sharded LocalMeshCluster for `layout`, run Q1-Q9, and collect full telemetry."""
    with LocalMeshCluster(
        dataset,
        num_shards=num_shards,
        layout=layout,
        ext_path=ext_path,
        shard_threads=shard_threads,
        verbose=verbose,
    ) as cluster:
        if not keep_default_mesh_timeout:
            mesh_timeout_ms = max(60_000, int(timeout_s * 1000))
            cluster.query_peer.sql(f"SET mesh_query_timeout = {mesh_timeout_ms}", use_root_conn=True)

        row_count_matches_oracle = cluster.total_rows == oracle_total_rows
        telemetry_before = cluster.snapshot_telemetry()
        query_reports: dict[str, Any] = {}

        for q in queries:
            if verbose:
                print(f"[{layout}] Running {q.qid} ({q.name})...", file=sys.stderr, flush=True)

            # Capture EXPLAIN plan before timing
            exp_res = cluster.query_peer.sql(f"EXPLAIN {q.sql}", timeout_s=min(timeout_s, 60.0), check=False)
            if exp_res.get("ok") and exp_res.get("rows"):
                explain_text = "\n".join(str(r[-1]) for r in exp_res["rows"])
                explain_summary = summarize_explain(explain_text)
            else:
                explain_text = f"EXPLAIN_ERROR: {exp_res.get('error')}"
                explain_summary = {"error": exp_res.get("error")}

            runs_ms: list[float] = []
            parity_ok = False
            parity_note = ""
            last_trace: dict[str, Any] = {}
            mesh_trace_sample_rows = 0
            err_msg: str | None = None
            timed_out = False
            row_count = 0

            for step in range(runs + 1):
                wm = cluster.trace_watermark()
                res = cluster.query_peer.sql(
                    q.sql,
                    mode=q.result_mode,
                    timeout_s=timeout_s,
                    check=False,
                )
                tr = cluster.trace_since(wm)

                if not res.get("ok"):
                    err_msg = str(res.get("error", "unknown error"))
                    timed_out = bool(res.get("timed_out", False))
                    last_trace = tr
                    parity_ok = False
                    parity_note = f"execution failed: {err_msg}"
                    break

                row_count = int(res.get("row_count", 0))
                if step == 0:
                    parity_ok, parity_note = compare_query_results(q, oracle_results[q.qid], res)
                    last_trace = tr
                    mt = cluster.query_peer.sql("SELECT COUNT(*)::BIGINT FROM mesh_trace()", check=False, timeout_s=15.0)
                    if mt.get("ok") and mt.get("rows"):
                        mesh_trace_sample_rows = int(mt["rows"][0][0])
                else:
                    runs_ms.append(round(float(res["exec_ms"]), 2))
                    last_trace = tr

            query_reports[q.qid] = {
                "ok": err_msg is None,
                "timed_out": timed_out,
                "error": err_msg,
                "row_count": row_count,
                "exact_match": parity_ok,
                "parity_note": parity_note,
                "p50_ms": round(statistics.median(runs_ms), 2) if runs_ms else None,
                "p95_ms": round(percentile(runs_ms, 95.0), 2) if runs_ms else None,
                "min_ms": round(min(runs_ms), 2) if runs_ms else None,
                "runs_ms": runs_ms,
                "wire_rows": last_trace.get("wire_rows"),
                "wire_bytes": last_trace.get("wire_bytes"),
                "shards_contacted": last_trace.get("shards_contacted"),
                "fragments_executed": last_trace.get("fragments_executed"),
                "max_first_chunk_ms": last_trace.get("max_first_chunk_ms"),
                "max_fragment_elapsed_ms": last_trace.get("max_fragment_elapsed_ms"),
                "trace_errors": last_trace.get("errors", []),
                "mesh_trace_sample_rows": mesh_trace_sample_rows,
                "explain_summary": explain_summary,
                "explain_text": explain_text,
            }

        telemetry_after = cluster.snapshot_telemetry()
        return {
            "layout": layout,
            "data_layout": cluster.data_layout,
            "use_relay": cluster.use_relay,
            "num_shards": num_shards,
            "total_rows": cluster.total_rows,
            "row_count_matches_oracle": row_count_matches_oracle,
            "startup_s": round(cluster.startup_s, 3),
            "load_s": round(cluster.load_s, 3),
            "mesh_ready_s": round(cluster.mesh_ready_s, 3),
            "shard_stats": cluster.shard_stats,
            "telemetry_before": telemetry_before,
            "telemetry_after": telemetry_after,
            "queries": query_reports,
        }


def _fmt_ms(val: float | None, ok: bool = True, timed_out: bool = False) -> str:
    if not ok:
        return "TIMEOUT" if timed_out else "ERR"
    if val is None:
        return "—"
    return f"{val:,.1f}"


def _fmt_mb(byte_val: int | None) -> str:
    if byte_val is None:
        return "—"
    return f"{byte_val / (1024 * 1024):.2f}"


def render_markdown_report(report: dict[str, Any]) -> str:
    meta = report["meta"]
    oracle = report["oracle"]
    layouts: dict[str, Any] = report["layouts"]
    qids = meta["queries"]

    lines: list[str] = [
        "# NYC Yellow Taxi Sharded Load-Test Report (`quack-mesh`)",
        "",
        f"- **Generated (UTC):** `{meta['timestamp_utc']}`",
        f"- **Host / DuckDB:** `{meta['hostname']}` / DuckDB `{meta['duckdb_version']}`",
        f"- **Extension:** `{meta['extension_path']}`",
        f"- **Dataset:** `{', '.join(meta['months'])}` (`--source {meta['source']}`), **{oracle['total_rows']:,}** total rows",
        f"- **Shards / Layouts:** `{meta['num_shards']}` shards × `{', '.join(layouts.keys())}` (`runs={meta['runs']}`, `timeout={meta['timeout_s']}s`)",
        "",
        "## Latency & Wire Summary (p50 ms)",
        "",
    ]

    layout_names = list(layouts.keys())
    header = ["Query", "Oracle p50 (ms)"]
    sep = ["---", "---:"]
    for lname in layout_names:
        header.extend(
            [
                f"{lname} p50 (ms)",
                f"{lname} ratio",
                f"{lname} wire rows",
                f"{lname} wire MiB",
                f"{lname} shards",
                f"{lname} exact",
            ]
        )
        sep.extend(["---:", "---:", "---:", "---:", "---:", ":---:"])
    lines.append("| " + " | ".join(header) + " |")
    lines.append("| " + " | ".join(sep) + " |")

    for qid in qids:
        oq = oracle["queries"][qid]
        oms = oq.get("p50_ms")
        row = [f"**{qid}**", _fmt_ms(oms, oq.get("ok", False))]
        for lname in layout_names:
            lq = layouts[lname]["queries"][qid]
            lms = lq.get("p50_ms")
            ratio = (f"{lms / oms:.1f}x" if (lms and oms and oms > 0) else "—")
            exact = "PASS" if lq.get("exact_match") else ("TIMEOUT" if lq.get("timed_out") else "FAIL")
            w_rows = f"{lq['wire_rows']:,}" if lq.get("wire_rows") is not None else "—"
            shards_c = str(lq["shards_contacted"]) if lq.get("shards_contacted") is not None else "—"
            row.extend(
                [
                    _fmt_ms(lms, lq.get("ok", False), lq.get("timed_out", False)),
                    ratio,
                    w_rows,
                    _fmt_mb(lq.get("wire_bytes")),
                    shards_c,
                    exact,
                ]
            )
        lines.append("| " + " | ".join(row) + " |")

    lines.extend(["", "## Planner (`EXPLAIN`) Highlights", ""])
    for lname in layout_names:
        lines.append(f"### Layout: `{lname}` ({layouts[lname]['num_shards']} shards)")
        lines.append("")
        lines.append(
            "| Query | Frag Scans | Empty Pruned | Partial Agg | Top-N in Frag | Filter in Frag | IN / Bloom | Sample Fragment SQL |"
        )
        lines.append("|---|---:|---:|:---:|:---:|:---:|:---:|---|")
        for qid in qids:
            lq = layouts[lname]["queries"][qid]
            es = lq.get("explain_summary") or {}
            sample = ""
            if es.get("sample_fragment_sql"):
                s0 = es["sample_fragment_sql"][0].replace("|", "\\|").strip()
                sample = f"`{s0[:110]}{'…' if len(s0) > 110 else ''}`"
            elif lq.get("error"):
                sample = f"`ERR: {str(lq['error'])[:90]}`"
            in_bloom = (
                "BLOOM"
                if es.get("has_bloom_pushdown")
                else ("IN" if es.get("has_in_list_pushdown") else "no")
            )
            lines.append(
                f"| **{qid}** | {es.get('mesh_fragment_scans', '—')} | {es.get('empty_result_nodes', '—')} | "
                f"{'yes' if es.get('has_partial_agg_pushdown') else 'no'} | "
                f"{'yes' if es.get('has_top_n_in_fragment') else 'no'} | "
                f"{'yes' if es.get('has_filter_in_fragment') else 'no'} | "
                f"{in_bloom} | {sample} |"
            )
        lines.append("")

    lines.extend(["## Cluster Telemetry (RSS / FDs / Sockets)", ""])
    lines.append(
        "| Layout | Startup (s) | Load (s) | Query Peer RSS/HWM (MiB) | Max Shard RSS/HWM (MiB) | Total Cluster RSS (MiB) | QP FDs | TIME_WAIT | trace_local rows |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for lname in layout_names:
        ld = layouts[lname]
        ta = ld["telemetry_after"]
        qp = ta["query_peer"]
        lines.append(
            f"| `{lname}` | {ld['startup_s']:.2f} | {ld['load_s']:.2f} | "
            f"{qp['rss_mb']:.1f} / {qp['hwm_mb']:.1f} | "
            f"{ta['shard_rss_mb_max']:.1f} / {ta['shard_hwm_mb_max']:.1f} | "
            f"{ta['total_cluster_rss_mb']:.1f} | {qp['fds']} | "
            f"{ta['loopback_time_wait']} | {ta['trace_local_rows']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="12-shard NYC Yellow Taxi load-test runner for quack-mesh")
    parser.add_argument("--shards", type=int, default=12, help="Number of local shard instances (default: 12)")
    parser.add_argument(
        "--months",
        default=",".join(DEFAULT_MONTHS),
        help="Comma-separated YYYY-MM months (default: 2024-01..2024-06)",
    )
    parser.add_argument(
        "--layout",
        choices=["time", "hash", "both", "relay"],
        default="both",
        help="Sharding layout(s) to benchmark (default: both)",
    )
    parser.add_argument(
        "--source",
        choices=["https-cache", "https-direct"],
        default="https-cache",
        help="Dataset source mode (default: https-cache)",
    )
    parser.add_argument("--cache-dir", default=None, help="Cache directory for https-cache mode")
    parser.add_argument("--queries", default=None, help="Comma-separated query IDs (e.g. Q1,Q3,Q4; default: all Q1-Q9)")
    parser.add_argument("--runs", type=int, default=3, help="Measured runs per query after 1 warmup (default: 3)")
    parser.add_argument("--timeout", type=float, default=120.0, help="Per-query timeout in seconds (default: 120)")
    parser.add_argument(
        "--keep-default-mesh-timeout",
        action="store_true",
        help="Keep quack-mesh default mesh_query_timeout (60000ms) instead of aligning with --timeout",
    )
    parser.add_argument("--shard-threads", type=int, default=4, help="DuckDB threads per shard process (default: 4)")
    parser.add_argument("--ext-path", default=None, help="Explicit path to quack_mesh.duckdb_extension")
    parser.add_argument("--out", default=None, help="Path to write JSON report (also writes sibling .md)")
    parser.add_argument("--out-md", default=None, help="Optional explicit path for Markdown report")
    parser.add_argument("--quiet", action="store_true", help="Suppress progress logs on stderr")
    args = parser.parse_args(argv)

    verbose = not args.quiet
    ext_path = resolve_extension_path(args.ext_path)
    dataset = resolve_dataset(args.months, source=args.source, cache_dir=args.cache_dir, verbose=verbose)
    queries = select_queries(args.queries)

    oracle_report, oracle_results = run_single_node_oracle(
        dataset, queries, runs=args.runs, verbose=verbose
    )

    layout_list = ["time", "hash"] if args.layout == "both" else [args.layout]
    layouts_report: dict[str, Any] = {}
    for layout in layout_list:
        layouts_report[layout] = run_mesh_layout(
            dataset,
            queries,
            oracle_results,
            oracle_report["total_rows"],
            num_shards=args.shards,
            layout=layout,
            runs=args.runs,
            timeout_s=args.timeout,
            keep_default_mesh_timeout=args.keep_default_mesh_timeout,
            ext_path=ext_path,
            shard_threads=args.shard_threads,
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
            "cache_dir": str(dataset.cache_dir) if dataset.cache_dir else None,
            "queries": [q.qid for q in queries],
            "runs": args.runs,
            "timeout_s": args.timeout,
            "shard_threads": args.shard_threads,
        },
        "oracle": oracle_report,
        "layouts": layouts_report,
    }

    md_text = render_markdown_report(report)
    if args.out:
        out_json = Path(args.out).expanduser().resolve()
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        out_md = Path(args.out_md).expanduser().resolve() if args.out_md else out_json.with_suffix(".md")
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md_text + "\n", encoding="utf-8")
        if verbose:
            print(f"[loadtest] Wrote {out_json} and {out_md}", file=sys.stderr, flush=True)
    elif args.out_md:
        out_md = Path(args.out_md).expanduser().resolve()
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md_text + "\n", encoding="utf-8")

    print(md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
