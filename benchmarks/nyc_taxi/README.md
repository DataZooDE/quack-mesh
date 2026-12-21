# NYC Yellow Taxi 12-Shard Local Load-Test & Stress Suite

Reproducible multi-instance local benchmark and stability harness for `quack-mesh` using official public NYC TLC Yellow Taxi Parquet files (H1 2024: `2024-01`..`2024-06`, ~20.3M trips, ~342 MiB compressed) plus the TLC zone lookup table (265 zones).

Zero machine-local paths are hardcoded: all data is fetched directly from official NYC TLC CloudFront HTTPS URLs:
- `https://d37ci6vzurychx.cloudfront.net/trip-data/yellow_tripdata_2024-{01..06}.parquet`
- `https://d37ci6vzurychx.cloudfront.net/misc/taxi_zone_lookup.csv`

## Prerequisites

1. Build the release `quack_mesh` extension:
   ```bash
   make release
   ```
2. Python 3.10+ with `duckdb>=2.0.1` (`httpfs` and `quack` DuckDB extensions available).

## Usage

### 1. Full 12-Shard Load Test (HTTPS-Cached, Layout A + Layout B vs. Single-Node Oracle)

Downloads missing months atomically into `${XDG_CACHE_HOME:-~/.cache}/quack-mesh-nyc-taxi` (or `--cache-dir`) and benchmarks `Q1`–`Q9` on single-node DuckDB, 12-shard Time-Sharded (`time`), and 12-shard Hash/Zone-Sharded (`hash`):

```bash
python3 benchmarks/nyc_taxi/run_loadtest.py \
  --shards 12 \
  --months 2024-01,2024-02,2024-03,2024-04,2024-05,2024-06 \
  --layout both \
  --source https-cache \
  --out /tmp/nyc_taxi_loadtest.json
```

### 2. Direct HTTPS Streaming Mode (Zero Local Parquet Cache)

Passes the NYC TLC HTTPS URLs directly to DuckDB `read_parquet(...)` / `read_csv(...)` via `httpfs`:

```bash
python3 benchmarks/nyc_taxi/run_loadtest.py \
  --shards 4 \
  --months 2024-01 \
  --layout time \
  --source https-direct \
  --queries Q1,Q3,Q4
```

### 3. 2-Hop Relay Topology (Layout C)

Routes all shard traffic through a local `relay` peer (`query_peer <-> relay <-> shard_01..shard_N`):

```bash
python3 benchmarks/nyc_taxi/run_loadtest.py \
  --shards 12 \
  --layout relay \
  --source https-cache
```

### 4. Stability, Concurrency & Scaling Stress Suite (`S1`–`S5`)

```bash
python3 benchmarks/nyc_taxi/run_stress.py \
  --shards 12 \
  --months 2024-01,2024-02,2024-03,2024-04,2024-05,2024-06 \
  --source https-cache \
  --out /tmp/nyc_taxi_stress.json
```

## Sharding Layouts

- **`time` (Layout A — Time-Sharded):** Disjoint time windows spanning the selected months (exact half-months when `shards == 2 * len(months)`), pinning out-of-range and `NULL` pickup timestamps to `shard_01` / `shard_NN` so `SUM(shard_rows) == single_node_rows` exactly.
- **`hash` (Layout B — Hash/Zone-Sharded):** `hash(PULocationID) % N = shard_idx`.
- **`relay` (Layout C — 2-Hop Relay):** Time-sharded data with all shards reachable only via a 2-hop `relay` peer.

## Query Catalog (`Q1`–`Q9`)

| ID | Description | Target Planner / Execution Path |
|---|---|---|
| **Q1** | `GROUP BY VendorID` (`COUNT`, `SUM`, `AVG`) | Baseline `UNION ALL` partial-aggregate pushdown |
| **Q2** | `GROUP BY date_trunc('day', tpep_pickup_datetime)` + `SUM(fare_amount + tip_amount)` | Expression `GROUP BY` & arithmetic inside aggregates |
| **Q3** | `WHERE tpep_pickup_datetime IN [2024-03-01, 2024-03-15) AND trip_distance > 5.0` | Filter pushdown + shard min/max zone-map pruning (1/12 shards in Layout A) |
| **Q4** | Global `ORDER BY total_amount DESC LIMIT 20` | `LOGICAL_TOP_N` pushdown below `UNION ALL` (240 wire rows vs. 20.3M) |
| **Q5** | `INNER JOIN main.taxi_zones` (`WHERE Borough = 'Queens'`) | Semi-join `IN`-list pushdown into `UNION ALL` branches |
| **Q6** | `LEFT JOIN main.taxi_zones` grouped by `Borough` | `LEFT JOIN` over sharded `UNION ALL` + partial-agg-before-join |
| **Q7** | `COUNT(DISTINCT PULocationID)` + `COUNT(*) FILTER (WHERE tip_amount > 10)` | `DISTINCT` & `FILTER` partial-aggregate pushdown |
| **Q8** | `WHERE PULocationID = 132 AND total_amount > 150 ORDER BY tpep_pickup_datetime DESC LIMIT 50` | Selective scan + Top-N pushdown |
| **Q9** | `SELECT ... WHERE trip_distance > 12` | High-volume multi-shard raw streaming throughput & peak RSS |

## Stress Scenarios (`S1`–`S5`)

- **S1:** Concurrent client storm (`4`, `8`, `16` parallel threads × 60s mixed `Q1`–`Q8`).
- **S2:** 200-query endurance & leak check (`VmRSS`, `VmHWM`, open FDs, loopback `TIME_WAIT`, `_quack_mesh.trace_local` growth).
- **S3:** Mid-load `SIGKILL` of `shard_07`, crisp failure verification, coordinator health check, and clean restart/recovery.
- **S4:** Tight `mesh_query_timeout = 1000ms` deadline enforcement (`MESH_DEADLINE`) + zero leaked `inflight` slots check.
- **S5:** Shard scaling sweep (`1 → 4 → 6 → 12` shards on `Q1`–`Q5`).

## Interpreting Reports

Each runner writes both `.json` (machine-readable full metrics + full `EXPLAIN` plans) and `.md` (human-readable comparison tables). Key metrics to track before/after optimizations:
- **Exactness (`PASS`):** Every query must match the single-node DuckDB oracle numerically (`1e-6` float tolerance, tie-tolerant Top-N cutoff check, and exact stream checksum for `Q9`).
- **Wire Rows / Wire MiB:** Summed across all coordinator fragment rows in `_quack_mesh.trace_local` for the query.
- **Shards Contacted:** Distinct remote peers queried (e.g., `12` → `1` for `Q3` in Layout A once zone-map pruning lands).
- **S1 Error Breakdown:** Exposes concurrency limits (such as `MESH_OVERLOADED` under default `mesh_max_inflight = 16`).

## Reference Results (12 Shards, H1 2024 — 20,332,093 Rows, Layout A Time-Sharded)

Measured on a single host (`bigfox`, DuckDB `2.0.1`, 12 local shards + `query_peer`, `9/9` exact numerical parity, default `preserve_insertion_order = true`):

| Query | Single-Node Oracle | Baseline (Pre-PR #6) | PR #6 | Wave 2 | Wave 2 vs. Baseline | Wire Rows (Baseline → Wave 2) | Shards (Baseline → Wave 2) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Q1** | 8.8 ms | 172.1 ms | 21.3 ms | **20.0 ms** | **8.6×** | 32 → 32 | 12 → 12 |
| **Q2** | 21.9 ms | 3,461.9 ms | 34.5 ms | **34.5 ms** | **100.3×** | 20,332,093 → **188** | 12 → 12 |
| **Q3** | 2.7 ms | 117.9 ms | 15.3 ms | **14.5 ms** | **8.1×** | 5 → 5 | 12 → **1** |
| **Q4** | 6.2 ms | 3,309.3 ms | 19.9 ms | **20.2 ms** | **163.8×** | 20,332,093 → **240** | 12 → 12 |
| **Q5** | 10.5 ms | 3,153.9 ms | 28.2 ms | **26.5 ms** | **119.0×** | 20,332,093 → **823** | 12 → 12 |
| **Q6** | 35.9 ms | 3,625.4 ms | 22.9 ms | **22.2 ms** | **163.3×** | 20,332,093 → **3,053** | 12 → 12 |
| **Q7** | 17.0 ms | 2,841.5 ms | 141.4 ms | **26.1 ms** | **108.9×** (**5.4×** vs PR #6) | 20,332,093 → **12,674** | 12 → 12 |
| **Q8** | 4.2 ms | 249.2 ms | 22.2 ms | **19.6 ms** | **12.7×** | 14,547 → **600** | 12 → 12 |
| **Q9** | 21.9 ms | 292.8 ms | 211.7 ms | **58.7 ms** | **5.0×** (**3.6×** vs PR #6) | 1,144,698 → 1,144,698 | 12 → 12 |

Stress highlights (`S1`–`S5`, Wave 2 vs. PR #6):
- **S1 (Concurrent client storm, 0 errors across 14,049 total queries):**
  - `4` clients: `62.1 → 75.2 QPS` (`p95`: `245.1 → 76.5 ms`, `4,518/4,518` OK)
  - `8` clients: `70.4 → 80.2 QPS` (`p95`: `397.2 → 142.1 ms`, `4,816/4,816` OK)
  - `16` clients: `75.0 → 78.4 QPS` (`p95`: `720.0 → 438.0 ms`, `4,715/4,715` OK, `7` FDs, `0` deadlocks)
- **S2 (200-query endurance):** `239.9s` (baseline) → `9.27s` (PR #6) → **`4.43s`** (**2.1×** faster vs PR #6; `p95`: `141.7 → 26.9 ms`, `0` FD growth).
- **S3 (Mid-load `SIGKILL` of `shard_07`):** Crisp `MESH_OWNER_UNREACHABLE` in `19.9 ms`, clean recovery in `0.20s` with exact row restoration.
- **S4 (`mesh_query_timeout = 1000ms`):** `5/5 MESH_DEADLINE`, `0` leaked inflight slots.
- **S5 (`1 → 12` shard scaling):** `Q1` `50.6 → 21.1 ms` (`2.4×`), `Q2` `90.0 → 34.1 ms` (`2.6×`), `Q5` `85.5 → 37.5 ms` (`2.3×`), `Q3` `11.3 → 14.4 ms`.

## Dense Single-Host Tuning Guide

When co-locating 12–32 DuckDB shard processes on a single host (for benchmarking, CI, or dense edge deployments):

- **`SET threads = 4`** on each shard (`--shard-threads 4`) and `SET threads = 8` (or host core count) on the coordinator: avoids `N_shards × host_cores` thread oversubscription while keeping per-shard scans and parallel `MeshParallelUnionScan` saturated.
- **`SET memory_limit = '2GB'`** per shard (sized to `0.7 × host_RAM / (N_shards + 1)`): keeps total cluster RSS predictable under concurrent load.
- **`SET mesh_max_inflight = 256`** (default): bounds concurrent outbound shard RPCs on the coordinator without deadlocking multi-shard queries under high client concurrency; raise to `512` on 24–32 shard clusters with `32+` concurrent clients.
- **`SET mesh_parallel_union = true`** (default): automatically rewrites order-dependent remote `UNION ALL` scans (raw streaming `SELECT`, unordered `LIMIT`, `CTAS`, `CTE`) into multi-threaded `MeshParallelUnionScan` without requiring `preserve_insertion_order = false`. Set to `false` only if deterministic branch emission order is explicitly required.
- **`SET mesh_partial_results = false`** (default, fail-closed): set to `true` on opt-in fleet/edge queries where offline/unreachable shards should be skipped gracefully (logging errors in `_quack_mesh.trace_local`) instead of aborting the query. Security, auth, revocation, schema-change, and deadline errors (`MESH_AUTHZ_DENIED`, `MESH_REVOKED`, `MESH_DEADLINE`, `MESH_SCHEMA_CHANGED`) are never skipped.

