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

Measured on a single host (`bigfox`, DuckDB `2.0.1`, 12 local shards + `query_peer`, `9/9` exact numerical parity):

| Query | Single-Node Oracle | Baseline (Before) | Optimized (After) | Speedup | Wire Rows (Before → After) | Shards (Before → After) |
|---|---:|---:|---:|---:|---:|---:|
| **Q1** | 8.4 ms | 172.1 ms | **21.3 ms** | **8.1×** | 32 → 32 | 12 → 12 |
| **Q2** | 20.9 ms | 3,461.9 ms | **34.5 ms** | **100.3×** | 20,332,093 → **188** | 12 → 12 |
| **Q3** | 2.4 ms | 117.9 ms | **15.3 ms** | **7.7×** | 5 → 5 | 12 → **1** |
| **Q4** | 3.7 ms | 3,309.3 ms | **19.9 ms** | **166.3×** | 20,332,093 → **240** | 12 → 12 |
| **Q5** | 10.0 ms | 3,153.9 ms | **28.2 ms** | **111.8×** | 20,332,093 → **823** | 12 → 12 |
| **Q6** | 36.1 ms | 3,625.4 ms | **22.9 ms** | **158.3×** | 20,332,093 → **3,053** | 12 → 12 |
| **Q7** | 16.5 ms | 2,841.5 ms | **141.4 ms** | **20.1×** | 20,332,093 → **12,674** | 12 → 12 |
| **Q8** | 4.1 ms | 249.2 ms | **22.2 ms** | **11.2×** | 14,547 → **600** | 12 → 12 |
| **Q9** | 22.1 ms | 292.8 ms | **211.7 ms** (`59.6 ms` w/ `preserve_insertion_order=false`) | **1.4×** (**4.9×**) | 1,144,698 → 1,144,698 | 12 → 12 |

Stress highlights (`S1`–`S5`):
- **S1 (16 concurrent clients × 60s):** Deadlock (`0.15 QPS`, `944` FDs `EMFILE`) → **`75.0 QPS`** (**`4,515/4,515` OK, `0` errors**, `7` FDs, `0` deadlocks); 8 clients **`70.4 QPS`** (`4,237/4,237` OK).
- **S2 (200-query endurance):** `239.9s` (`+3.06 GiB` RSS) → **`9.27s`** (`-77 MiB` RSS delta, `0` FD growth).
- **S4 (`mesh_query_timeout = 1000ms`):** `0/5` aborts (20s hangs) → **`5/5 MESH_DEADLINE`** in `1.00–1.03s`, `0` leaked inflight slots.
- **S5 (`1 → 12` shard scaling):** `Q1` `52.0 → 21.2 ms` (`2.5×` parallel speedup), `Q2` `91.3 → 34.5 ms` (`2.6×`), `Q5` `84.1 → 28.8 ms` (`2.9×`), `Q3` flat `14.5 → 15.8 ms`.

