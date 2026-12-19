# 03 Writes & Idempotency

`quack_mesh` routes DML and `CTAS` on `node.schema.table` to the table owner, enforces **deny-by-default** write protection, rejects cross-node distributed transactions, stages large cross-node uploads in `<= 4 MiB` batches, and guarantees **exactly-once** execution via `_quack_mesh.write_log`.

> **Deep dive:** For why `quack_mesh` avoids distributed 2PC in favor of single-owner idempotent writes, see [Background 03: Routing, Federated Execution & Failure Semantics](../background/03-routing-federation-and-failure-semantics.md); for deny-by-default write containment, see [Background 02: Security & Trust Principles](../background/02-security-and-trust-principles.md).

---

## 1. Deny-by-Default Write Protection (`mesh_allow_writes`)

In `mesh_key` mode, `mesh_allow_writes` defaults to **`false`** (per HLD §8.7). Any remote write attempt against an owner that has not opted in fails with `MESH_WRITE_DENIED`:

```sql
-- Standalone reproduction of default MESH_WRITE_DENIED in mesh_key mode:
CALL mesh_up(node_id := 'owner_demo', listen := '', advertise := 'quack:127.0.0.1:19991');
CREATE TABLE main.work_instructions (id INTEGER PRIMARY KEY, note VARCHAR);
ATTACH 'mesh:owner_demo' AS owner_remote (TYPE mesh);
```

```sql
-- check:expected-error
INSERT INTO owner_remote.main.work_instructions VALUES (1, 'blocked_by_default');
```

Enable remote writes explicitly on the **owner** node (or configure `quack_oauth` policies in `quack_oauth` mode — see [05 Security, TLS & quack-oauth](05-security-tls-and-quack-oauth.md)):

```sql
-- Enable remote writes on the owner:
SET GLOBAL mesh_allow_writes = true;

-- Clean up demo state if continuing in same session:
CALL mesh_down();
```

---

## 2. Single-Owner DML & `CTAS`

Once enabled on the owner, `INSERT`, `UPDATE`, `DELETE`, and `CREATE TABLE ... AS SELECT` (`CTAS`) route through relays to the owner:

```sql
-- check:multi-node
-- From hub (2 hops to plant_17):
INSERT INTO plant_17.mes.work_instructions VALUES (1001, 'Check spindle vibration');

UPDATE plant_17.mes.work_instructions
SET    note = 'Spindle verified OK'
WHERE  id = 1001;

DELETE FROM plant_17.mes.work_instructions
WHERE  id = 1001;

-- Cross-node source -> single remote target:
INSERT INTO plant_17.mes.work_instructions
SELECT matnr_id, 'From SAP: ' || maktx
FROM   hub.sap.mara
WHERE  mtart = 'FERT';
```

---

## 3. Large Cross-Node Writes (`> 4 MiB` Staging via `mesh_tmp`)

When a cross-node `INSERT ... SELECT` (or `UPDATE`/`CTAS`) exceeds `mesh_inline_limit` (`4194304` bytes by default):

1. The coordinator streams rows in `<= 4 MiB` `WRITE_STAGE` batches into `mesh_tmp.q_<qid>` on the owner (each batch deduplicated on `(qid, batch)`).
2. A final atomic `WRITE_COMMIT` (`batch = -1`) runs `BEGIN; INSERT INTO _quack_mesh.write_log ...; INSERT INTO target SELECT * FROM mesh_tmp.q_<qid>; COMMIT;` and drops the staging table.
3. Orphaned staging tables from crashed coordinators are garbage-collected by TTL.

---

## 4. Multi-Node Write Rejection (`MESH_MULTI_NODE_WRITE`)

Per BRD D3 and FR-16, `quack_mesh` performs no distributed 2PC. Attempting to write to two different owner nodes in one transaction fails immediately with `MESH_MULTI_NODE_WRITE`:

```sql
-- check:multi-node
BEGIN;
INSERT INTO plant_03.mes.work_instructions VALUES (1, 'ok');
INSERT INTO plant_17.mes.work_instructions VALUES (2, 'rejected');
-- Throws: MESH_MULTI_NODE_WRITE: transaction already modified 'plant_03', cannot also write to 'plant_17'
ROLLBACK;
```

---

## 5. Exactly-Once Deduplication (`_quack_mesh.write_log`)

Every write envelope carries a coordinator-generated `qid` and `batch`. Before applying DML, the owner checks `_quack_mesh.write_log(qid, batch)`:

- First execution records `(qid, batch, applied_at, rows)` atomically inside the same local transaction as the DML.
- Replaying the identical signed `WRITE` envelope (e.g., after a lost acknowledgement or retry) detects the existing `(qid, batch)` primary key and returns the previously stored `rows` count **without duplicating rows**.

---

## 6. Unsupported Write Clauses & Remote DDL

| Construct | Behavior |
|---|---|
| `INSERT / UPDATE / DELETE ... RETURNING` | Fails with `MESH_UNSUPPORTED_RETURNING` (prevents silent data mismatch). |
| `MERGE INTO remote_node.schema.table` | Fails with `MESH_UNSUPPORTED_MERGE`. |
| Remote DDL (`CREATE TABLE`, `ALTER TABLE`, `DROP TABLE`, `CREATE/DROP SCHEMA`) | Rejected; execute schema migrations directly on the owner node. |

Next: [04 Operations, Routing & Failover](04-operations-routing-and-failover.md).
