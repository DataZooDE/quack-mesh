---
name: quack-mesh-ops-failover
description: >
  Operate, diagnose, and troubleshoot a live quack-mesh topology: inspect mesh_status, mesh_doctor,
  mesh_nodes, mesh_links, mesh_routes, mesh_ping, mesh_last_query_info, and mesh_trace; handle
  pre-chunk reroute vs MESH_STREAM_ABORTED, rotate keys with mesh_rotate_key, revoke compromised
  nodes with mesh_revoke, and back up persisted node state. Use when operating Day-2 mesh health,
  failover, key rotation, revocation, or tracing.
---

# Operations, Routing, Failover & Key Lifecycle (`quack_mesh`)

## Day-2 diagnostic views

| Function | Returns |
|---|---|
| `mesh_status()` | Local `node_id`, `state`, `pubkey`, `fingerprint`, `listen`, `advertise`, `epoch`, `link_count`, `pending_count`, `auth_mode`, `dns_domain`, `dns_port`, `dns_trust`, `tunnel_secret`, `mdns` |
| `mesh_doctor()` | Health checks (`node_initialized`, `identity_secret`, `quack_extension`, `quack_listener`, links, TLS, `auth_mode`, plus `dns_resolver`, `tunnel_export`, `tunnel_links`, `mdns_sd` when active) |
| `mesh_discover()` | Unified zero-gossip discovery across DNS `SRV` (`srv`), `quack_tunnel` Tailscale tags (`tunnel`), and local mDNS (`mdns`) (`node_id`, `fqdn`, `port`, `source`, `status`) |
| `mesh_nodes()` | Known LSDB nodes (`node`, `epoch`, `last_seq`, `age_ms`, `reachable`) |
| `mesh_links()` | Direct peer links (`peer_id`, `uri`, `state`, `rtt_ms`, `mbps`, `failures`, `last_ok`) |
| `mesh_routes()` | Shortest Dijkstra `path`, `cost`, `hops`, and disjoint backup `alt_path` per `dest` |
| `mesh_ping(dest, count := 1)` | Real multi-hop `PING` probe (`responder`, `hop`, `rtt_ms`, `ts_ms`, `1 <= count <= 100`) |
| `mesh_last_query_info()` | Last remote query summary (`qid`, `dest`, `route`, `attempts`, `rows`, `bytes`, `elapsed_ms`, `error`) |
| `mesh_trace([qid])` | Per-hop distributed trace (`qid`, `attempt`, `hop`, `node`, `role`, `peer_in`, `peer_out`, `t0`, `t_first`, `t_end`, `rows`, `bytes`, `error`) |
| `mesh_topology_nodes()` / `mesh_topology_edges(include_trace := false)` | Graph-contract views for `anofox-visualization` (with `host:port` disambiguation & optional `'flow'` trace edges) |
| `mesh_visualize(...)` / `mesh_reconcile(...)` | One-command `anofox-visualization` launcher (`port := 0` auto-port for multi-instance hosts) and dry-run-first declarative reconciliation |

Quick local diagnostics check:

```sql
CALL mesh_up(node_id := 'ops_demo', listen := '', advertise := '');
SELECT node_id, state, epoch FROM mesh_status();
SELECT check_name, status FROM mesh_doctor() ORDER BY check_name;
SELECT node, reachable FROM mesh_nodes();
SELECT peer_id, state FROM mesh_links();
SELECT dest, reachable FROM mesh_routes();
SELECT count(*) AS trace_rows FROM mesh_trace();
SELECT count(*) AS lqi_rows FROM mesh_last_query_info();
CALL mesh_down();
```

## Routing & failover semantics

- **5 s pull gossip (`LSDB_DELTA`):** Every 5 s each node pulls LSA deltas from peers, updates EWMA `rtt_ms`, and recomputes hop-constrained Dijkstra shortest paths plus disjoint backup `alt_path`s. LSAs not refreshed within 120 s age out.
- **Pre-chunk reroute-once (`QS1`):** If a link or relay fails *before* the first result chunk reaches the coordinator (`MESH_LINK_DOWN` / `MESH_NO_LINK`), the coordinator transparently retries once on `alt_path` with the same `qid` (`mesh_trace` shows `attempt = 1` and `attempt = 2`).
- **Mid-stream fail-fast (`QS2`):** If a relay fails *after* chunks have begun streaming, the coordinator aborts immediately with `MESH_STREAM_ABORTED` (never returning partial results).
- **Local autonomy (`NFR-6`):** If all uplinks fail, remote queries return `MESH_OWNER_UNREACHABLE` while local queries on the isolated node continue unaffected.

## Key rotation, revocation & backup

```sql
-- check:multi-node
-- Rotate Ed25519 keypair with signed dual-key rotation proof in LSA:
FROM mesh_rotate_key();

-- Revoke a compromised or decommissioned peer (propagates via LSDB; use force := true for unknown nodes):
CALL mesh_revoke('plant_17', reason := 'decommissioned');
```

- Calling `mesh_revoke` on an unknown node fails with `MESH_UNKNOWN_NODE` unless `force := true` is passed.
- **Backup:** Back up *both* the node's `.duckdb` database file (holding `_quack_mesh.*` tables) and DuckDB's `secret_directory` (holding `quack_mesh_identity` and link secrets). Restoring only the `.duckdb` file without `secret_directory` causes `mesh_up()` to fail because the private key secret is missing.
