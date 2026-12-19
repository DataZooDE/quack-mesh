# 02 — Federated Join & Trace

Demonstrates selective federated join optimization and multi-plant `UNION ALL`
partial-aggregate pushdown:

1. Joins a selective 50-key local `hub.sap.mara` slice against a 200,000-row
   `plant_17.mes.orders` table over a 2-hop relay (`hub` <-> `region` <->
   `plant_17`), inspecting `EXPLAIN` (`MeshFragmentScan`) and `FROM mesh_trace()`
   to verify bounded rows/bytes transferred.
2. Runs a 2-plant `UNION ALL` aggregate across `plant_17` and `plant_03`,
   verifying exact totals.

Run standalone:

```bash
python3 examples/02_federated_join_and_trace/run.py
```

See [Guide 02: Federated Joins & Performance](../../docs/guides/02-federated-joins-and-performance.md).
