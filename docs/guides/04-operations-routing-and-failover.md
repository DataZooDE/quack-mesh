# 04 Operations, Routing & Failover

This guide covers day-2 mesh operations: link-state pull gossip, Dijkstra routing, pre-chunk failover (`QS1`), mid-stream abort (`QS2`), local plant autonomy (`NFR-6`), observability views, key rotation, peer revocation, and backups.

> **Deep dive:** For the EWMA cost model, why relays pipe chunks without buffering (`QS1` vs `QS2`), and SQL-first state recovery, see [Background 03: Routing, Federated Execution & Failure Semantics](../background/03-routing-federation-and-failure-semantics.md) and [Background 01: Mesh Modes & Discovery Principles](../background/01-mesh-modes-and-discovery.md).

---

## 1. Pull Gossip, EWMA Metrics & Dijkstra Routing

Each active node runs a background `gossip_agent` thread (joined cleanly on `mesh_down()` or database close):

1. Every `pull_interval` (default `5 s`, ±15% jitter via `mt19937_64`), the node pulls `LSDB_DELTA` updates (`since: peer_rx_cursor`) from each direct peer.
2. Each successful pull updates EWMA-smoothed `rtt_ms` and `mbps` for that link. After **3 consecutive missed pulls**, the link is marked `DOWN`.
3. Every `30 s` (or immediately on link/key/revocation change), each node originates an Ed25519-signed LSA (`epoch`, `seq+1`). LSAs not refreshed within **120 s** age out, marking the node unreachable without detaching live catalogs. The LSDB holds at most 1024 nodes: LSAs of further unknown nodes are ignored, except those of direct peers.
4. On any LSDB update, the node recomputes directed **Dijkstra** shortest paths (`max_hops = 8`) plus **precomputed link-disjoint and relay-disjoint backup paths** (`alt_path`).

---

## 2. Failover Semantics: `QS1` Reroute-Once vs `QS2` Mid-Stream Abort

`quack_mesh` uses coordinator source routing (HLD §8.6):

| Failure Moment | Behavior | Error / Result |
|---|---|---|
| **Before first result chunk (`QS1`)** | Relay returns `MESH_LINK_DOWN` or `MESH_NO_LINK`. Coordinator marks the failed link suspect and **retries once** on `ComputeAlternativePath` using the **same `qid`**. | Query succeeds transparently if a backup path exists; `mesh_trace()` shows `attempt = 1` and `attempt = 2`. |
| **After streaming started (`QS2`)** | Never emits partial results. Releases memory and inflight guards immediately. | Fails fast with `MESH_STREAM_ABORTED(<node>, ...)`. |
| **All paths down (`QS7`)** | No route exists to owner. | Fails with `MESH_OWNER_UNREACHABLE(<node>; ...)`. |
| **Edge autonomy (`NFR-6`)** | All uplinks down on `plant_17`. | Local queries on `plant_17` remain 100% unaffected. |

---

## 3. Day-2 Observability Views

Inspect topology, link health, routes, pings, last query summary, and per-hop traces directly in SQL:

```sql
-- Single-node diagnostic sanity check:
CALL mesh_up(node_id := 'ops_demo', listen := '', advertise := 'quack:127.0.0.1:19992');

SELECT node_id, state, link_count, auth_mode FROM mesh_status();
SELECT check_name, status, detail FROM mesh_doctor();
SELECT node, epoch, last_seq, reachable FROM mesh_nodes();
SELECT peer_id, uri, state, rtt_ms, mbps, failures FROM mesh_links();
SELECT dest, path, cost, hops, alt_path, reachable FROM mesh_routes();
SELECT responder, hop, rtt_ms FROM mesh_ping('ops_demo', count := 2);
SELECT * FROM mesh_last_query_info();
SELECT * FROM mesh_trace();

CALL mesh_down();
```

`mesh_doctor()` flags real operational problems:
- `identity_secret` = `FAIL` if `quack_mesh_identity` is missing from `SecretManager`.
- `peer_links` = `FAIL` if all configured links are `DOWN`, `WARN` if `0` links or partial `DOWN`, `OK` otherwise.
- `tls_transport` = `WARN` when `disable_ssl = true` (plaintext), `OK` when TLS is enabled.

---

## 4. Key Rotation (`mesh_rotate_key`)

Rotate a node's Ed25519 keypair online without dropping peers:

```sql
-- check:multi-node
SELECT node_id, pubkey, prev_pubkey, fingerprint FROM mesh_rotate_key();
```

`mesh_rotate_key()` signs a `key_rotation_sig` proof (`"rotate|<node_id>|<new_pubkey>"`) using the **old** private key, updates `quack_mesh_identity` + `_quack_mesh.config`, keeps `prev_pubkey` valid for a **24-hour overlap window**, and propagates the signed LSA across the mesh. Peers verify `key_rotation_sig` against the pinned old key before accepting the rotated key.

---

## 5. Revoking a Compromised or Retired Node (`mesh_revoke`)

Revoke a node locally on each node where it must be blocked (e.g., on `hub` and its relays):

```sql
-- check:multi-node
CALL mesh_revoke('plant_17', reason := 'decommissioned');
```

- Revoking an unknown node fails with `MESH_UNKNOWN_NODE` unless `force := true` is passed (`CALL mesh_revoke('plant_17', force := true)`).
- Because there is no separate revocation-authority role in the current schema, `mesh_revoke` is signed by the local node and **enforced locally** — remote peers reject cross-node revocations from unrelated peers. Run `mesh_revoke` on each node that needs to enforce the administrative revocation.
- Gossiped revocations are accepted only for **self-revocations** (`issuer_id == revoked_node_id` with non-empty matching `revoked_pubkey`, verified against an already-known issuer key in `links` or `lsdb`) and replays of the local node's own revocations. Pinned self-revocations ban both `node_id` and `pubkey` durably in `_quack_mesh.revocations`; unpinned (LSDB-only) self-revocations blacklist only the compromised key durably in `_quack_mesh.revoked_pubkeys`.
- A revocation is permanent; there is no function to undo it.
- On every node enforcing the revocation, links, LSAs, and active `auth_sessions` are purged and future envelopes or LSAs using that `node_id` or `pubkey` are rejected with `MESH_REVOKED`.

---

## 6. Backup & Recovery

Back up **both** files together:
1. The DuckDB database file containing `_quack_mesh.*` (or `state_catalog` DB).
2. DuckDB's `secret_directory` containing `quack_mesh_identity` and `quack_mesh_peer` / `quack` persistent secrets.

Restoring the database without `secret_directory` loses the node's Ed25519 private key and link tokens.

Next: [05 Security, TLS & quack-oauth](05-security-tls-and-quack-oauth.md).
