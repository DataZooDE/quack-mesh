# quack-mesh

A DuckDB extension that connects DuckDB instances into a multi-hop peer-to-peer
mesh over the [Quack](https://github.com/duckdb/duckdb-quack) protocol, with
federated joins, Tailscale-style pairing and control, and delegated
authentication/authorization via
[`quack-oauth`](https://github.com/DataZooDE/quack-oauth).

## Highlights

- **Tailscale-style onboarding & control:** Start a node with `mesh_up(...)`,
  mint one-time or reusable pre-auth invite tokens with `mesh_invite(...)`,
  join in one call with `mesh_join('qmesh-join-...')`, optionally require
  explicit approval (`mesh_pending` / `mesh_approve` / `mesh_reject` / `mesh_revoke`),
  and inspect health with `mesh_status()`, `mesh_ping()`, `mesh_doctor()`, and `mesh_trace()`.
- **Multi-hop routing without a central daemon:** Jittered link-state pull gossip over
  Quack + coordinator source routing (loop-free, fail-fast with one automatic
  reroute before the first result chunk).
- **Federated joins with bounded data movement:** Node-qualified names
  (`node.schema.table`), single-owner subtree collapsing (`MeshFragmentScan`),
  `UNION ALL` partial-aggregate pushdown, runtime IN-list and 1%-FPR Bloom
  semi-join reduction (`mesh_bloom_contains`), and cost-based planning.
- **Single-owner idempotent writes:** `INSERT`, `UPDATE`, `DELETE`, and `CTAS`
  routed atomically to the table owner with query-ID deduplication (`> 4 MiB` staged
  via `mesh_tmp`).
- **Composable security:** Node identity & envelope signing via Ed25519, link
  TLS (`ssl_cert_file`, `ssl_key_file`, `ssl_ca_file`), and user OIDC/JWT
  authentication & SQL policy authorization delegated to `quack-oauth`.

## Quick Example

```sql
-- 1. On hub (use a persistent DuckDB file + secret_directory for restarts)
LOAD httpfs;
LOAD quack;
LOAD quack_mesh;

CALL mesh_up(
    node_id := 'hub',
    listen := 'quack:0.0.0.0:9494',
    advertise := 'quack:hub.internal:9494'
);

-- Mint an auto-approved invite (or omit auto_approve and use mesh_pending/mesh_approve)
SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, auto_approve := true);

-- 2. On plant_17 (in another DuckDB instance; can be behind a relay)
LOAD httpfs;
LOAD quack;
LOAD quack_mesh;

CALL mesh_up(
    node_id := 'plant_17',
    listen := 'quack:0.0.0.0:9494',
    advertise := 'quack:plant_17.internal:9494',
    join := 'qmesh-join-v1-...'
);

-- Interactive approval alternative (if auto_approve := false):
-- FROM mesh_pending();
-- CALL mesh_approve('plant_17');

-- 3. Federated query from hub (paired peers auto-attach as TYPE mesh catalogs)
SELECT m.matnr, m.maktx, sum(o.qty) AS qty
FROM   plant_17.mes.orders o
JOIN   hub.sap.mara       m USING (matnr)
WHERE  m.mtart = 'FERT'
GROUP  BY ALL;

-- 4. Diagnostics & zero-argument restart
FROM mesh_status();
FROM mesh_nodes();
FROM mesh_links();
FROM mesh_routes();
FROM mesh_doctor();
FROM mesh_ping('plant_17');
```

Restarting a persistent node later only requires:

```sql
CALL mesh_up();
```

> **Persistence & Backups:** Node state lives in `_quack_mesh.*` tables inside
> `state_catalog` (default: active catalog; pass `state_catalog := '...'` if
> using `:memory:` with an attached persistent database), while Ed25519 private
> keys and link tokens are stored in DuckDB's `SecretManager` (`secret_directory`).
> Back up both the database file and `secret_directory` together.

## SQL Reference

### Control & Diagnostics Functions

| Function | Description |
|---|---|
| `mesh_up(node_id, listen, advertise, join, state_catalog, auth_mode, disable_ssl, ssl_cert_file, ssl_key_file, ssl_ca_file, pull_interval)` | Bootstrap or zero-arg restart (`CALL mesh_up()`). |
| `mesh_down()` | Stop background gossip and Quack listener. |
| `mesh_invite(ttl, reusable, ephemeral, auto_approve, tags, max_uses)` | Mint signed `qmesh-join-v1-...` invite token. |
| `mesh_join(token)` | Pair with an inviter using an invite token. |
| `mesh_pending()` | List peers awaiting approval. |
| `mesh_approve(node_id)` / `mesh_reject(node_id)` | Approve or reject a pending peer. |
| `mesh_revoke(node_id, reason, force)` | Publish signed revocation for a peer (`force := true` for unknown nodes). |
| `mesh_rotate_key()` | Rotate local Ed25519 identity keypair (24h grace window for `prev_pubkey`). |
| `mesh_link_add(peer_id, uri, pubkey, token)` / `mesh_link_drop(peer_id)` | Manually manage a direct peer link. |
| `mesh_status()` / `mesh_doctor()` | Inspect node health and run readiness diagnostics. |
| `mesh_nodes()` / `mesh_links()` / `mesh_routes()` | Inspect discovered mesh nodes, direct links, and Dijkstra routes. |
| `mesh_ping(node_id, count)` | Measure round-trip latency to a node. |
| `mesh_last_query_info()` / `mesh_trace([qid])` | Inspect last federated query metrics and per-hop traces. |
| `mesh_bloom_contains(blob, key)` | Scalar Bloom filter membership predicate (`quack_mesh::BloomFilter`). |
| `quack_mesh_version()` | Return extension version string. |

### Configuration Settings

| Setting | Default | Description |
|---|---|---|
| `mesh_inline_limit` | `4194304` (4 MiB) | Max bytes for inline `VALUES` / semi-join predicates. |
| `mesh_in_list_max` | `50000` | Distinct key threshold before switching from `IN (...)` to Bloom semi-join. |
| `mesh_max_inflight` | `16` | Max concurrent remote fragment scans. |
| `mesh_auth_mode` | `'mesh_key'` | Default auth mode (`'mesh_key'` or `'quack_oauth'`). |
| `mesh_principal_token` | `''` | Session-scoped caller OIDC/JWT bearer token forwarded in `quack_oauth` mode. |
| `mesh_query_timeout` | `60000` | Default remote query deadline in milliseconds. |
| `mesh_allow_writes` | `false` | Allow remote writes in `mesh_key` mode (deny-by-default; opt in on owner via `SET GLOBAL mesh_allow_writes = true`). |

### Supported Statements on Remote `TYPE mesh` Catalogs

| Statement | Status | Notes |
|---|---|---|
| `SELECT`, `WHERE`, `JOIN`, `GROUP BY`, `UNION ALL`, `ORDER BY`, `LIMIT`, `EXPLAIN` | Supported | Co-located & cross-node pushdown, IN/Bloom semi-join. |
| `INSERT`, `UPDATE`, `DELETE`, `CREATE TABLE ... AS SELECT` (`CTAS`) | Supported (Single-Owner) | Requires owner `SET GLOBAL mesh_allow_writes = true` in `mesh_key` mode (or OAuth write policy). Multi-node writes in one TX are rejected. |
| `RETURNING`, `MERGE INTO` | Unsupported | Rejected with `MESH_UNSUPPORTED_RETURNING` / `MESH_UNSUPPORTED_MERGE`. |
| Remote DDL (`CREATE TABLE`, `ALTER`, `DROP`, `CREATE/DROP SCHEMA`) | Unsupported | Execute DDL directly on the owner node. |

## Building & Testing

Requires DuckDB 2.0.1 submodules (`git submodule update --init --recursive`),
CMake, Ninja, vcpkg, and Docker Compose (for network E2E tests).

```bash
make release          # build loadable extension + unit tests
make unit_test        # run fast Catch2 pure-logic unit tests
make test             # run DuckDB sqllogictests
make e2e              # run real multi-container Docker + tc netem E2E suite
```

## License

Licensed under the [Business Source License 1.1](LICENSE) (Licensor: DataZoo
GmbH; Change License: MPL 2.0).
