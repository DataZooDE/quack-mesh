#!/usr/bin/env python3
"""HTTPS-native NYC Yellow Taxi dataset manager and shard partitioning helpers.

Uses official public NYC TLC CloudFront HTTPS URLs with zero machine-local paths:
  - https://d37ci6vzurychx.cloudfront.net/trip-data/yellow_tripdata_YYYY-MM.parquet
  - https://d37ci6vzurychx.cloudfront.net/misc/taxi_zone_lookup.csv

Supports two source modes:
  - https-cache (default): downloads missing files over HTTPS with atomic .part
    rename and Content-Length verification into --cache-dir
    (defaults to ${XDG_CACHE_HOME:-~/.cache}/quack-mesh-nyc-taxi).
  - https-direct: passes the HTTPS URLs directly to DuckDB read_parquet/read_csv
    via httpfs (zero local Parquet cache required).
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

TLC_TRIP_URL_TEMPLATE = "https://d37ci6vzurychx.cloudfront.net/trip-data/yellow_tripdata_{month}.parquet"
TLC_ZONES_URL = "https://d37ci6vzurychx.cloudfront.net/misc/taxi_zone_lookup.csv"
DEFAULT_MONTHS: tuple[str, ...] = (
    "2024-01",
    "2024-02",
    "2024-03",
    "2024-04",
    "2024-05",
    "2024-06",
)
MONTH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
USER_AGENT = "quack-mesh-nyc-taxi-bench/1.0"


@dataclass(frozen=True)
class DatasetSources:
    """Resolved Parquet and zone-lookup sources ready for DuckDB queries."""

    parquet_sources: list[str]
    zones_source: str
    source_mode: str
    months: list[str]
    cache_dir: Path | None = None


def default_cache_dir() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".cache")
    return base / "quack-mesh-nyc-taxi"


def parse_months(months_arg: str | Iterable[str]) -> list[str]:
    if isinstance(months_arg, str):
        raw = [m.strip() for m in months_arg.split(",") if m.strip()]
    else:
        raw = [str(m).strip() for m in months_arg if str(m).strip()]
    if not raw:
        raise ValueError("At least one YYYY-MM month must be specified")
    for m in raw:
        if not MONTH_RE.match(m):
            raise ValueError(f"Invalid month format {m!r}; expected YYYY-MM (e.g. 2024-01)")
    # Preserve sorted unique order for deterministic time-sharding windows
    return sorted(set(raw))


def trip_parquet_url(month: str) -> str:
    if not MONTH_RE.match(month):
        raise ValueError(f"Invalid month format {month!r}; expected YYYY-MM")
    return TLC_TRIP_URL_TEMPLATE.format(month=month)


def download_file_atomic(url: str, dest: Path, *, timeout: float = 180.0, verbose: bool = True) -> Path:
    """Download url to dest atomically if missing, verifying Content-Length when provided."""
    if dest.is_file() and dest.stat().st_size > 0:
        return dest

    dest.parent.mkdir(parents=True, exist_ok=True)
    part_path = dest.with_name(f"{dest.name}.part.{os.getpid()}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if verbose:
        print(f"[dataset] Fetching {url} -> {dest}", file=sys.stderr, flush=True)

    bytes_written = 0
    expected_len: int | None = None
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            cl = resp.headers.get("Content-Length")
            if cl and cl.isdigit():
                expected_len = int(cl)
            with open(part_path, "wb") as out:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
                    bytes_written += len(chunk)
                out.flush()
                os.fsync(out.fileno())
        if bytes_written == 0:
            raise RuntimeError(f"Downloaded 0 bytes from {url}")
        if expected_len is not None and bytes_written != expected_len:
            raise RuntimeError(
                f"Incomplete download for {url}: got {bytes_written} bytes, expected {expected_len}"
            )
        os.replace(part_path, dest)
        if verbose:
            mb = bytes_written / (1024 * 1024)
            print(f"[dataset] Cached {dest.name} ({mb:.1f} MiB)", file=sys.stderr, flush=True)
        return dest
    except Exception:
        if part_path.exists():
            try:
                part_path.unlink()
            except OSError:
                pass
        raise


def resolve_dataset(
    months: str | Iterable[str] = DEFAULT_MONTHS,
    *,
    source: str = "https-cache",
    cache_dir: str | Path | None = None,
    verbose: bool = True,
) -> DatasetSources:
    """Resolve Parquet and zone-lookup sources for either https-cache or https-direct mode."""
    norm_months = parse_months(months)
    if source not in ("https-cache", "https-direct"):
        raise ValueError(f"Unsupported --source {source!r}; expected 'https-cache' or 'https-direct'")

    if source == "https-direct":
        return DatasetSources(
            parquet_sources=[trip_parquet_url(m) for m in norm_months],
            zones_source=TLC_ZONES_URL,
            source_mode=source,
            months=norm_months,
            cache_dir=None,
        )

    cdir = Path(cache_dir).expanduser().resolve() if cache_dir else default_cache_dir().resolve()
    cdir.mkdir(parents=True, exist_ok=True)
    parquet_paths: list[str] = []
    for m in norm_months:
        dest = cdir / f"yellow_tripdata_{m}.parquet"
        download_file_atomic(trip_parquet_url(m), dest, verbose=verbose)
        parquet_paths.append(str(dest))

    zones_dest = cdir / "taxi_zone_lookup.csv"
    download_file_atomic(TLC_ZONES_URL, zones_dest, verbose=verbose)
    return DatasetSources(
        parquet_sources=parquet_paths,
        zones_source=str(zones_dest),
        source_mode=source,
        months=norm_months,
        cache_dir=cdir,
    )


def sql_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def parquet_read_sql(sources: list[str]) -> str:
    quoted = ", ".join(sql_quote(p) for p in sources)
    return f"read_parquet([{quoted}], union_by_name=true)"


def zones_read_sql(source: str) -> str:
    return f"read_csv({sql_quote(source)}, header=true, auto_detect=true)"


def _month_start(ym: str) -> datetime:
    y, m = ym.split("-")
    return datetime(int(y), int(m), 1)


def _next_month_start(dt: datetime) -> datetime:
    if dt.month == 12:
        return datetime(dt.year + 1, 1, 1)
    return datetime(dt.year, dt.month + 1, 1)


def compute_time_boundaries(months: list[str], num_shards: int) -> list[str]:
    """Compute (num_shards - 1) sorted timestamp split boundaries for Layout A (Time-Sharded).

    - When num_shards == 2 * len(months): uses exact half-month boundaries (1st and 16th of each month).
      For 2024-01..2024-06 with 12 shards, shard_05 holds [2024-03-01, 2024-03-16), aligning with Q3.
    - When num_shards == len(months): uses exact 1st-of-month boundaries.
    - Otherwise: evenly splits [first_month_start, last_month_end) into num_shards intervals.
    """
    if num_shards <= 1:
        return []
    norm = parse_months(months)
    if num_shards == len(norm) * 2:
        cuts: list[datetime] = []
        for idx, ym in enumerate(norm):
            start = _month_start(ym)
            if idx > 0:
                cuts.append(start)
            cuts.append(start.replace(day=16))
        return [c.strftime("%Y-%m-%d %H:%M:%S") for c in cuts]

    if num_shards == len(norm):
        cuts = [_month_start(ym) for ym in norm[1:]]
        return [c.strftime("%Y-%m-%d %H:%M:%S") for c in cuts]

    first_start = _month_start(norm[0])
    last_end = _next_month_start(_month_start(norm[-1]))
    total_secs = (last_end - first_start).total_seconds()
    cuts = [
        first_start + timedelta(seconds=int(round(total_secs * i / num_shards)))
        for i in range(1, num_shards)
    ]
    return [c.strftime("%Y-%m-%d %H:%M:%S") for c in cuts]


def shard_predicate_sql(data_layout: str, shard_idx: int, num_shards: int, months: list[str]) -> str:
    """Return a disjoint, complete SQL WHERE predicate assigning every row to exactly one shard.

    Out-of-range timestamps and NULL pickup timestamps in Layout A are pinned to shard 0 / last shard
    so SUM(shard_rows) == single_node_rows exactly.
    """
    if shard_idx < 0 or shard_idx >= num_shards:
        raise ValueError(f"shard_idx {shard_idx} out of range for num_shards={num_shards}")
    if num_shards == 1:
        return "TRUE"

    if data_layout == "time":
        cuts = compute_time_boundaries(months, num_shards)
        if shard_idx == 0:
            return f"(tpep_pickup_datetime < TIMESTAMP '{cuts[0]}' OR tpep_pickup_datetime IS NULL)"
        if shard_idx == num_shards - 1:
            return f"(tpep_pickup_datetime >= TIMESTAMP '{cuts[-1]}')"
        return (
            f"(tpep_pickup_datetime >= TIMESTAMP '{cuts[shard_idx - 1]}' "
            f"AND tpep_pickup_datetime < TIMESTAMP '{cuts[shard_idx]}')"
        )

    if data_layout == "hash":
        return f"(hash(PULocationID) % {num_shards} = {shard_idx})"

    raise ValueError(f"Unsupported data_layout {data_layout!r}; expected 'time' or 'hash'")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Resolve/download NYC TLC Yellow Taxi Parquet dataset.")
    parser.add_argument("--months", default=",".join(DEFAULT_MONTHS), help="Comma-separated YYYY-MM months")
    parser.add_argument("--source", choices=["https-cache", "https-direct"], default="https-cache")
    parser.add_argument("--cache-dir", default=None, help="Cache directory for https-cache mode")
    parser.add_argument("--shards", type=int, default=12, help="Show partition boundaries for N shards")
    args = parser.parse_args(argv)

    ds = resolve_dataset(args.months, source=args.source, cache_dir=args.cache_dir)
    print(f"Source mode: {ds.source_mode}")
    print(f"Zones:       {ds.zones_source}")
    print(f"Parquet ({len(ds.parquet_sources)}):")
    for p in ds.parquet_sources:
        print(f"  - {p}")
    print(f"Time-sharded predicates ({args.shards} shards):")
    for i in range(args.shards):
        print(f"  shard_{i + 1:02d}: {shard_predicate_sql('time', i, args.shards, ds.months)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
