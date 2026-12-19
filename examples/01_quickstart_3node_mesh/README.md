# 01 — Quickstart 3-Node Mesh

Starts three real DuckDB 2.0.1 processes (`hub` <-> `region` <-> `plant_17`, with
no direct `hub` <-> `plant_17` link), pairs `region` via interactive
`mesh_invite` / `mesh_pending` / `mesh_approve` and `plant_17` via an
auto-approved reusable invite, verifies 2-hop `mesh_ping('plant_17')`, runs a
2-hop federated join (`plant_17.mes.orders JOIN sap.mara`), and prints
`mesh_status()` and `mesh_routes()`.

Run standalone:

```bash
python3 examples/01_quickstart_3node_mesh/run.py
```

See [Guide 01: Getting Started](../../docs/guides/01-getting-started.md).
