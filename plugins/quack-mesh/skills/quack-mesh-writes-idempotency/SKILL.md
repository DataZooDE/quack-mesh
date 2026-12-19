---
name: quack-mesh-writes-idempotency
description: >
  Execute routed single-owner writes (INSERT, UPDATE, DELETE, CTAS) and cross-node INSERT...SELECT
  in quack-mesh with deny-by-default mesh_allow_writes, 4 MiB mesh_tmp staging, MESH_MULTI_NODE_WRITE
  enforcement, and exactly-once _quack_mesh.write_log deduplication. Use when the user wants to write
  to a remote node table, enable writes on an owner, debug MESH_WRITE_DENIED or MESH_MULTI_NODE_WRITE,
  or understand supported vs unsupported DML statements.
---

# Routed Writes & Idempotency (`quack_mesh`)

## Deny-by-default write policy (`mesh_allow_writes`)

In `mesh_key` mode, `mesh_allow_writes` defaults to **`false`** on every node. Remote writes fail with `MESH_WRITE_DENIED` unless explicitly enabled on the target owner:

```sql
SELECT name, value FROM duckdb_settings() WHERE name = 'mesh_allow_writes';
```

To allow routed writes on an owner node (remembering `SET GLOBAL` applies across incoming sessions):

```sql
-- check:multi-node
SET GLOBAL mesh_allow_writes = true;
```

## Single-owner DML & cross-node `INSERT ... SELECT`

1. **Direct single-owner DML (`INSERT`, `UPDATE`, `DELETE`, `CREATE TABLE AS`):**

```sql
-- check:multi-node
INSERT INTO plant_17.mes.work_instructions
VALUES (10001, 'MAT-000001', 'P17', 10, 'Torque bolts to 45 Nm', TIMESTAMP '2026-01-01 00:00:00');
```

2. **Cross-node `INSERT ... SELECT` (`WRITE_STAGE` + `WRITE_COMMIT`):**
   Rows read from `hub.sap.mara` are staged in `<= 4 MiB` batches into `mesh_tmp.q_<qid>` on `plant_17` and committed atomically into the target table:

```sql
-- check:multi-node
INSERT INTO plant_17.mes.work_instructions
SELECT 20000 + row_number() OVER (), matnr, 'P17', 10, maktx, TIMESTAMP '2026-01-01 00:00:00'
FROM hub.sap.mara
WHERE mtart = 'ROH'
ORDER BY matnr
LIMIT 5;
```

## Exactly-once deduplication (`_quack_mesh.write_log`)

Every write batch records `(qid, batch, applied_at, rows)` in `_quack_mesh.write_log` inside the same owner transaction as the DML. Replaying the exact same signed `WRITE` envelope with a duplicate `qid` returns the stored row count cleanly without duplicating rows.

## Multi-node & unsupported statements

- **Multi-node writes rejected:** A transaction or statement modifying tables on more than one owner node fails with `MESH_MULTI_NODE_WRITE` (never partially committed across nodes).
- **`RETURNING` and `MERGE`:** Rejected explicitly with `MESH_UNSUPPORTED_RETURNING` and `MESH_UNSUPPORTED_MERGE` (run a follow-up `SELECT` instead of `INSERT ... RETURNING` or `MERGE INTO`).
- **Remote DDL:** `ALTER TABLE` / `DROP TABLE` over remote catalogs is not supported; execute DDL locally on the owner.
