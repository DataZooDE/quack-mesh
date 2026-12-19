# 03 — Routed Writes & Zero-Arg Restart

Demonstrates:

1. Deny-by-default remote writes (`MESH_WRITE_DENIED`) when `mesh_allow_writes`
   is `false`.
2. Opting in on the owner (`SET GLOBAL mesh_allow_writes = true`) and running
   2-hop `INSERT`, `UPDATE`, `DELETE`, plus cross-node `INSERT ... SELECT`
   from `hub.sap.mara` into `plant_17.mes.work_instructions`.
3. Rejecting multi-node writes in a single transaction (`MESH_MULTI_NODE_WRITE`).
4. Stopping and restarting the relay process (`region`) from its persisted
   `.duckdb` + `secret_directory` via zero-arg `CALL mesh_up();` and resuming
   2-hop queries.

Run standalone:

```bash
python3 examples/03_routed_writes_and_restart/run.py
```

See [Guide 03: Writes & Idempotency](../../docs/guides/03-writes-and-idempotency.md).
