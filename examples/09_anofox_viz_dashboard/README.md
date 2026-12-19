# Example 09 — Visualizing a Multi-Node Mesh with `anofox-visualization`

Starts a real 3-node loopback mesh (`hub` ↔ `region` ↔ `plant_17`), executes a 2-hop join so `mesh_trace()` records live flow edges, exercises declarative `CALL mesh_reconcile(dry_run := true/false)` idempotency, exports both the live snapshot and a 25-node same-host snapshot (`127.0.0.1:19501..19525`), and — when `anofox-visualization`'s `dashboard` CLI is installed — runs `dashboard --check` and exports HTML.

## Run

```bash
python3 examples/09_anofox_viz_dashboard/run.py
```

Environment variables:
- `DASHBOARD_BIN`: explicit path to the `dashboard` CLI (optional; auto-detected from `$PATH` or `/home/jr/Projects/datazoo/anofox-visualization/target/release/dashboard`).
- `QUACK_MESH_EXT_PATH`: path to `quack_mesh.duckdb_extension` (optional; set automatically by `scripts/run_examples.sh`).
