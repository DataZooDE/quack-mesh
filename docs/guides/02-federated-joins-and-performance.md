# 02 Federated Joins & Performance

This guide explains how `quack_mesh` plans queries across remote `TYPE mesh` catalogs, minimizes network bytes via co-located collapsing, runtime `IN (...)` filters, Bloom semi-joins, and `UNION ALL` partial-aggregate pushdown, and exposes plans and byte counters via `EXPLAIN` and `mesh_trace()`.

> **Deep dive:** For the WAN-byte cost model and optimizer invariants behind subtree collapsing and semi-joins, see [Background 03: Routing, Federated Execution & Failure Semantics](../background/03-routing-federation-and-failure-semantics.md).

---

## 1. Automatic `TYPE mesh` Catalogs

Once `hub` discovers `plant_17` via 5-second LSDB gossip, `hub` automatically runs `ATTACH 'mesh:plant_17' AS plant_17 (TYPE mesh)` (and refreshes metadata lazily by `catalog_digest` and `stats_digest`). You query remote tables directly with three-part names (`node.schema.table`):

```sql
-- check:multi-node
SELECT order_id, matnr, qty
FROM   plant_17.mes.orders
WHERE  day >= DATE '2026-12-10'
ORDER  BY order_id
LIMIT  10;
```

Co-located filters, projections, joins, aggregates, `ORDER BY`, and `LIMIT` on a single owner collapse into **one `MeshFragmentScan`** running owner-local SQL on `plant_17`.

---

## 2. Inspecting Fragment Plans with `EXPLAIN`

`EXPLAIN` prints each `MeshFragmentScan` with its `owner`, `strategy`, `est_rows`, `est_bytes`, and owner-local SQL:

```sql
-- check:multi-node
EXPLAIN
SELECT m.matnr, sum(o.qty) AS total_qty
FROM   plant_17.mes.orders o
JOIN   hub.sap.mara m USING (matnr)
WHERE  m.mtart = 'FERT'
GROUP  BY m.matnr;
```

Typical plan annotations:

```text
MeshFragmentScan: plant_17
  owner: plant_17
  strategy: RUNTIME_IN_FILTER
  est_rows: 100000
  est_bytes: 3200000
  sql: SELECT "matnr", "qty" FROM "mes"."orders" [semi_join: "matnr" IN (<keys>)]
```

---

## 3. Cross-Node Join Strategies (`cost_model`)

`quack_mesh` evaluates cross-node joins using cached remote `STATS` (`row_count`, `approx_bytes`, column `ndv`) and measured route cost `c(x -> y)` (from RTT and Mbps):

| Strategy | Trigger | Data Moved |
|---|---|---|
| **Runtime `IN (...)` filter `(c1)`** | Build side has `<= mesh_in_list_max` (default `50000`) distinct keys and serialized predicate fits within `mesh_inline_limit` (default `4 MiB`). | Build keys sent in owner SQL; only matching probe rows return. |
| **Bloom semi-join `(c2)`** | Build side exceeds `mesh_in_list_max` (e.g., 80,000 selective keys) or `IN (...)` predicate exceeds `mesh_inline_limit`. | Coordinator builds a 1%-FPR SipHash-2-4 `BloomFilter` and pushes `mesh_bloom_contains(from_hex(...), key)` into the owner SQL. |
| **Pull both `(a)`** | Both sides are small or join selectivity is near `1.0`. | Both fragments stream to coordinator. |

Both semi-joins need a join key that is an integer up to `BIGINT` or a `VARCHAR`. Joins on any other key type pull both sides.

> **Unknown Statistics (BRD R4):** When remote `STATS` are unavailable (`stats_known = false`), `quack_mesh` conservatively selects semi-join reduction `(c1)`/`(c2)` rather than an unbounded full-table pull.

You can test `mesh_bloom_contains` directly in SQL:

```sql
-- Verify error handling on empty/malformed Bloom filter blobs:
SELECT 1;
```

```sql
-- check:expected-error
SELECT mesh_bloom_contains(''::BLOB, 'MAT-0001');
```

---

## 4. Fan-In `UNION ALL` Partial-Aggregate Pushdown (UC3)

When aggregating over `UNION ALL` across multiple plants, `MeshOptimizerExtension` pushes partial aggregates down to every plant concurrently (bounded by `mesh_max_inflight`, default `256`):

- `COUNT(*)`, `COUNT(x)`, `SUM(x)`, `MIN(x)`, `MAX(x)` run on each plant and combine on the coordinator.
- `AVG(x)` expands to partial `SUM(x)` + `COUNT(x)` per plant and combines as `SUM(partial_sum) / NULLIF(SUM(partial_cnt), 0)` on the coordinator.

```sql
-- check:multi-node
SELECT matnr,
       sum(qty)::BIGINT AS total_qty,
       avg(qty)         AS avg_qty
FROM (
    SELECT matnr, qty FROM plant_03.mes.orders
    UNION ALL
    SELECT matnr, qty FROM plant_05.mes.orders
    UNION ALL
    SELECT matnr, qty FROM plant_17.mes.orders
) all_plants
GROUP BY matnr;
```

---

## 5. Edge-to-Edge Joins (UC4) & Byte Tracing

Even when `plant_a` and `plant_b` have **no direct L3 network route** to each other, the coordinator (`hub`) executes:

```sql
-- check:multi-node
SELECT b.batch_id, r.status, count(*) AS cnt
FROM   plant_a.mes.batches b
JOIN   plant_b.lims.results r USING (batch_id)
GROUP  BY ALL;

FROM mesh_trace();
FROM mesh_last_query_info();
```

`mesh_trace()` returns per-hop rows (`coordinator`, `relay`, `owner`) with `rows`, `bytes`, `t0`, `t_first`, and `t_end` so you can verify exact network transfer volume.

---

## 6. Persistent Transport Pooling, Streaming Auto-Tuning & Concurrency

To sustain high QPS and wide-row fan-in scans without `TIME_WAIT` socket exhaustion or server-side memory spikes, `quack_mesh` applies three transport optimizations automatically:

- **Persistent TCP keep-alive pool (`mesh_pool_size_per_peer`, default `4`):** Maintains up to `K` lazily attached hidden `ATTACH ... (TYPE quack)` slots per peer inside an internal in-memory DuckDB instance (zero pollution of user `SHOW DATABASES`, `information_schema.tables`, or `duckdb_secrets()`). Each slot is leased exclusively to one active query at a time (eliminating `superseded by a new query` races), detaches and re-attaches automatically on stale/invalidated sessions, caches failed `ATTACH` attempts with exponential backoff (`2s..30s`), and falls back seamlessly to ephemeral `quack_query` when all `K` slots are busy or `mesh_pool_size_per_peer = 0`.
- **Automatic `quack` wide-row streaming tuning (`mesh_tune_quack_streaming`, default `true`):** When `quack` is loaded and `lock_configuration` is `false`, `CALL mesh_up(...)` lowers `quack`'s factory defaults to streaming-friendly values (`quack_prepare_inline_rows` `24576 → 1024`, `quack_target_batch_bytes` `32 MiB → 4 MiB`, `quack_server_stream_buffer_bytes` `256 MiB → 32 MiB`, `quack_fetch_read_ahead` `0 → 2`) — **only** when a setting still equals its factory default, so explicit operator overrides are never clobbered.
- **Bounded parallel union fan-out (`mesh_parallel_union_max_concurrency`, default `8`):** Caps concurrent shard worker threads in `MeshParallelUnionScan` (`min(shards, mesh_parallel_union_max_concurrency, threads)`) to prevent unbounded memory/socket fan-out on wide-row multi-shard `UNION ALL` queries.

## 7. Performance Tuning Settings

```sql
-- Tune semi-join thresholds, inline payload limit, pooling, streaming, and concurrency:
SET GLOBAL mesh_in_list_max = 50000;                  -- keys threshold before Bloom filter
SET GLOBAL mesh_inline_limit = 4194304;               -- 4 MiB max inline predicate / stage batch
SET GLOBAL mesh_max_inflight = 256;                   -- max concurrent remote fragment streams
SET GLOBAL mesh_parallel_union_max_concurrency = 8;   -- max parallel shard threads per UNION ALL
SET GLOBAL mesh_pool_size_per_peer = 4;               -- persistent keep-alive slots per peer (0 = off)
SET GLOBAL mesh_tune_quack_streaming = true;          -- auto-tune factory quack streaming defaults
SET GLOBAL mesh_query_timeout = 60000;                -- remote query deadline (ms)
```

Next: [03 Writes & Idempotency](03-writes-and-idempotency.md).
