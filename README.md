# quack-mesh

A DuckDB extension that connects DuckDB instances into a multi-hop peer-to-peer
mesh over the [Quack](https://github.com/duckdb/duckdb-quack) protocol, with
federated joins, Tailscale-style pairing and control, and delegated
authentication/authorization via
[`quack-oauth`](https://github.com/DataZooDE/quack-oauth).

> **Status:** Early development (scaffold).

## Highlights

- **Tailscale-style onboarding & control:** Start a node with `mesh_up(...)`,
  mint one-time or reusable pre-auth invite tokens with `mesh_invite(...)`,
  join in one call with `mesh_join('qmesh-join-...')`, optionally require
  explicit approval (`mesh_approve` / `mesh_revoke`), and inspect health with
  `mesh_status()`, `mesh_ping()`, and `mesh_doctor()`.
- **Multi-hop routing without a central daemon:** Link-state pull gossip over
  Quack + coordinator source routing (loop-free, fail-fast with one automatic
  reroute before the first result chunk).
- **Federated joins with bounded data movement:** Node-qualified names
  (`node.schema.table`), fragment collapsing, DuckDB runtime join-filter
  pushdown (IN-lists), Bloom semi-join reduction, and inline small-side
  shipping.
- **Single-owner idempotent writes:** DML/DDL routed to the table owner with
  query-ID deduplication.
- **Composable security:** Node identity & envelope signing via Ed25519; user
  authentication (OIDC/JWT) and SQL authorization factored out to `quack-oauth`.

## Quick example (target UX)

```sql
-- On hub
LOAD quack_mesh;
CALL mesh_up(node_id := 'hub', listen := 'quack:0.0.0.0:9494');
SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE);
-- -> qmesh-join-v1-...

-- On plant_17 (even behind a relay)
LOAD quack_mesh;
CALL mesh_up(node_id := 'plant_17', listen := 'quack:0.0.0.0:9494',
             join := 'qmesh-join-v1-...');

-- From any node in the mesh
SELECT m.matnr, m.maktx, sum(o.qty) AS qty
FROM   plant_17.mes.orders o
JOIN   hub.sap.mara       m USING (matnr)
WHERE  m.mtart = 'FERT'
GROUP  BY ALL;

-- Diagnostics
FROM mesh_status();
FROM mesh_routes();
FROM mesh_ping('plant_17');
```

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
