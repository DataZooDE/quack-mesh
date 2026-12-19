---
name: quack-mesh-federated-joins
description: >
  Write, tune, and inspect multi-hop federated SQL queries and cross-node joins across node-qualified
  tables in quack-mesh, including IN-list pushdown, Bloom filter semi-joins, UNION ALL partial-aggregate
  pushdown, EXPLAIN plans, and mesh_trace byte accounting. Use when the user wants to query remote
  node.schema.table relations, optimize cross-node joins, inspect MeshFragmentScan plans, or tune
  mesh_in_list_max, mesh_inline_limit, mesh_max_inflight, and mesh_query_timeout.
---

# Federated Queries & Cross-Node Joins (`quack_mesh`)

## Node-qualified addressing

Every discovered node in the LSDB is automatically attached as `<node_id>` (`TYPE mesh`). Query remote tables directly using standard three-part SQL names (`<node>.<schema>.<table>`):

```sql
-- check:multi-node
SELECT m.matnr, count(*)::BIGINT AS order_cnt, round(sum(o.amount_eur), 2) AS total_eur
FROM plant_17.mes.orders o
JOIN hub.sap.mara m USING (matnr)
WHERE m.mtart = 'FERT'
GROUP BY m.matnr
ORDER BY total_eur DESC
LIMIT 20;
```

Single-owner subtrees (scans, filters, projections, co-located joins, aggregates, `ORDER BY`, `LIMIT`) are collapsed by the optimizer into a single `MeshFragmentScan` sent over `mesh_exec` to the owner.

## Join strategies & tuning settings

| Setting | Default | Purpose |
|---|---|---|
| `mesh_in_list_max` | `50000` | Max distinct build keys pushed as runtime `IN (...)` filter before switching to Bloom semi-join |
| `mesh_inline_limit` | `4194304` (4 MiB) | Max bytes for ship-small-to-large inline `VALUES` joins (validated safe under Quack 2.0.1 R7) |
| `mesh_max_inflight` | `16` | Max concurrent remote fragment executions (e.g. parallel `UNION ALL` branches) |
| `mesh_query_timeout` | `60000` (ms) | Default remote fragment deadline propagated end-to-end across hops |

Inspect active settings directly in DuckDB:

```sql
SELECT name, value, scope FROM duckdb_settings() WHERE name LIKE 'mesh_%' ORDER BY name;
```

### Strategy selection

1. **Runtime IN-list semi-join (`<= mesh_in_list_max`):** Pushes selective build keys into the remote owner SQL so only matching probe rows cross the network.
2. **Bloom semi-join (`> mesh_in_list_max`):** Serializes a compact (~1% FPR) Bloom filter and evaluates `mesh_bloom_contains(blob, key)` on the owner:

```sql
SELECT mesh_bloom_contains(
    from_hex('514D4231010100000800000000000000000000000000000000'),
    'MAT-000007'
) AS probe_empty_bloom;
```

3. **Ship-small-to-large (`<= mesh_inline_limit`):** Inlines a tiny build side as `VALUES` when joining and aggregating against a huge remote table.
4. **`UNION ALL` partial-aggregate pushdown:** Pushes partial `COUNT`/`SUM`/`MIN`/`MAX`/`AVG` into each plant fragment concurrently:

```sql
-- check:multi-node
EXPLAIN
SELECT plant, count(*)::BIGINT AS cnt, round(sum(amount_eur), 2) AS total_eur
FROM (
    SELECT plant, amount_eur FROM plant_17.mes.orders
    UNION ALL
    SELECT plant, amount_eur FROM plant_03.mes.orders
) all_orders
GROUP BY plant;
```

## Verifying bytes moved & schema consistency

- Check `FROM mesh_last_query_info();` and `FROM mesh_trace();` after a query to inspect per-hop `rows`, `bytes`, `t0`, `t_first`, and `t_end`.
- Each fragment envelope carries `schema_hash`; if the remote table schema changes between bind and execute, the owner rejects the query with `MESH_SCHEMA_CHANGED` rather than returning misaligned columns.
