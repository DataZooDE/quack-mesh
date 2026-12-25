# 06 Errors & Troubleshooting

Complete reference for `quack_mesh` typed error codes (`MESH_*`), diagnostic workflows, and known upstream Quack `2.0.1` behaviors.

> **Deep dive:** For the underlying guarantees behind `MESH_BAD_SIGNATURE`, `MESH_DNS_AUTH_REQUIRED`, `MESH_STREAM_ABORTED`, and `MESH_MULTI_NODE_WRITE`, see [Background 02: Security & Trust Principles](../background/02-security-and-trust-principles.md) and [Background 03: Routing, Federated Execution & Failure Semantics](../background/03-routing-federation-and-failure-semantics.md).

---

## 1. Error Code Catalog

### Routing, Transport & Availability

| Code | Meaning | Action / Fix |
|---|---|---|
| `MESH_OWNER_UNREACHABLE` | No live route from coordinator to target owner (or pre-chunk reroute also failed). | Run `FROM mesh_routes()`, `FROM mesh_links()`, and `FROM mesh_doctor()` on coordinator and relays; verify gossip ports and firewall reachability. |
| `MESH_LINK_DOWN` | Hop failed to dial or receive first chunk from next hop. | Triggers one automatic pre-chunk reroute (`QS1`) if `alt_path` exists; check `mesh_links()` and peer listener status. |
| `MESH_NO_LINK` | Relay has no configured/active link to `route[hop+1]` (e.g., during topology convergence). | Triggers reroute; wait one `pull_interval` (5 s) or inspect `mesh_links()` on the relay. |
| `MESH_STREAM_ABORTED` | Upstream link/relay failed **after** result chunks had already begun streaming (`QS2`). | Query fails fast with no partial results; retry the query once the relay recovers. |
| `MESH_DEADLINE` | Envelope `deadline_ms` expired before execution or during streaming. | Increase `SET GLOBAL mesh_query_timeout = 120000;` or reduce query cost/payload. |
| `MESH_MISROUTED` | Receiver `node_id` does not match `route[hop]`. | Check for duplicate `node_id` across processes or stale DNS/NAT port mappings. |
| `MESH_LOOP` | Receiver `node_id` already appeared in `route[0..hop-1]`. | Source route is corrupted; verify `mesh_routes()` and LSDB state. |
| `MESH_TTL_EXCEEDED` | Route length exceeds `max_hops` (default 8). | Shorten topology diameter or check relay connectivity. |
| `MESH_NOT_READY` | `mesh_exec` or mesh operation invoked before `CALL mesh_up(...)`. | Call `CALL mesh_up(...)` first. |

### Security, Pairing & Revocation

| Code | Meaning | Action / Fix |
|---|---|---|
| `MESH_BAD_SIGNATURE` | Ed25519 signature check failed or origin `pubkey` unknown. | Ensure peers have exchanged LSAs/links; never manually overwrite keys without `mesh_rotate_key()`. |
| `MESH_REVOKED` | Origin, relay, or target node/pubkey is in `_quack_mesh.revocations`. | Node was revoked via `mesh_revoke()`. Re-provision with a fresh `node_id` and keypair if intentional. |
| `MESH_AUTHN_FAILED` | Missing, expired, or invalid OIDC/JWT bearer token in `quack_oauth` mode. | Set a fresh JWT via `SET mesh_principal_token = '<jwt>';` and check `quack_oauth_server` JWKS/issuer/audience settings. |
| `MESH_AUTHZ_DENIED` | Authorized user denied by `quack_oauth_policies`, or remote SQL violated the remote SQL guard (`_quack_mesh.*`, admin/file/setting functions). | Grant appropriate `quack_oauth_policies` rule on owner, or remove forbidden schema/function references. |
| `MESH_WRITE_DENIED` | Remote write attempted against an owner in `mesh_key` mode with `mesh_allow_writes = false`. | On the **owner**, run `SET GLOBAL mesh_allow_writes = true;` (or switch to `quack_oauth` policy authz). |
| `MESH_TLS_CONFIG_MISSING` | `disable_ssl := false` with non-empty `listen` missing `ssl_cert_file` or `ssl_key_file`. | Supply valid PEM paths for `ssl_cert_file` and `ssl_key_file` (or `disable_ssl := true` for local dev). |
| `MESH_DNS_AUTH_REQUIRED` | `dns_domain`, `tunnel_secret`, or `mdns := true` set without `auth_mode := 'quack_oauth'`, `cluster_token`, `dns_trust := 'dns_txt'`, or explicit `dns_trust := 'network'`. | Configure one of the 4 trust modes (see [07 Flat-Mesh DNS Mode](07-dns-flat-mesh-tailscale-k8s.md) / [08 `quack-tunnel` & mDNS](08-quack-tunnel-and-mdns.md)). |
| `MESH_TUNNEL_EXTENSION_MISSING` | `tunnel_secret` or `via_tunnel` used without the optional `quack_tunnel` *(formerly `erpl_tunnel`)* extension loaded. | Run `LOAD quack_tunnel;` before calling `mesh_up`, `mesh_link_add`, or `mesh_join`. |
| `MESH_PAIR_INVALID` / `MESH_PAIR_EXPIRED` / `MESH_PAIR_EXHAUSTED` | Invite `token_id`/`secret_nonce` invalid, expired, or already used. | Mint a new invite on the inviter via `mesh_invite(...)`. |
| `MESH_PAIR_CONFLICT` / `MESH_PAIR_REJECTED` / `MESH_PAIR_UNKNOWN` | Joiner `node_id` conflicts with self/existing pubkey (a direct link, or a node known through gossip), token already retrieved, peer was rejected, or pending entry missing. | Use a unique `node_id` per process and mint a fresh invite if rejected/consumed. For a node rebuilt with a new key, run `mesh_link_drop` on its peers and wait until its old LSA has aged out (120 s). |
| `MESH_UNKNOWN_NODE` | `mesh_revoke(node_id)` called for an unknown node without `force := true`. | Check spelling via `FROM mesh_nodes()`, or pass `force := true`. |

### Query, Schema & Write Semantics

| Code | Meaning | Action / Fix |
|---|---|---|
| `MESH_SCHEMA_CHANGED` | Owner table schema changed between coordinator bind and execution (`schema_hash` mismatch). | Re-run the query so `MeshCatalog` refreshes metadata by `catalog_digest`. |
| `MESH_MULTI_NODE_WRITE` | Single statement or explicit transaction attempted to write to more than one owner node. | Split writes into separate single-owner transactions (`COMMIT` after each owner). |
| `MESH_TX_NOT_FOUND` | Referenced `tx_id` is unknown on the owner (already committed, rolled back, or reaped). | Start a fresh `BEGIN` transaction and retry the unit of work. |
| `MESH_TX_EXPIRED` | Owner-side explicit transaction exceeded its idle lease (`mesh_tx_timeout_ms`) or absolute lifetime and was rolled back. | Keep transactions short or raise `mesh_tx_timeout_ms` (clamped `[1000, 600000]`), then retry in a new `BEGIN`. |
| `MESH_TX_MANIFEST_MISMATCH` | Signed `TX_COMMIT` write-set manifest did not match the writes applied on the owner (owner rolled back automatically). | Inspect relay/link health and retry the transaction from `BEGIN`. |
| `MESH_TX_BUSY` | An open in-transaction streaming `SELECT` exceeded the 64 MiB cooperative spool limit (or preemption deadline) when another statement arrived on the same `tx_id`. | Materialize/limit large intermediate scans before running concurrent statements on the same explicit transaction, or split reads/writes across separate statements. |
| `MESH_COMMIT_UNKNOWN` | Transport/timeout occurred while awaiting `TX_COMMIT` outcome, so commit durability could not be confirmed immediately. | Reconcile application state against the owner before blindly retrying non-idempotent side effects. |
| `MESH_OVERLOADED` | In-flight fragment limit (`mesh_max_inflight`) or owner active transaction capacity/per-caller quota (`mesh_max_active_txs`) was exhausted. | Wait for concurrent queries/transactions to finish, close idle transactions promptly, or raise `mesh_max_active_txs` / `mesh_max_inflight`. |
| `MESH_UNSUPPORTED_RETURNING` / `MESH_UNSUPPORTED_MERGE` | Remote write used `RETURNING` or `MERGE INTO`. | Remove `RETURNING` or rewrite `MERGE INTO` as single-owner `INSERT`/`UPDATE`/`DELETE`. |
| `MESH_UNSUPPORTED_ROWID` | Remote `UPDATE`/`DELETE` on a table that has a column named `rowid`. | Rename the column, or run the statement on the owner. |
| `MESH_UNSUPPORTED_TYPE` | Remote write of a `UNION` or `VARIANT` value (also nested). Its text does not name the member type. | Write the row on the owner. |
| `MESH_UNSUPPORTED_DEFAULT` | Remote write used an explicit `DEFAULT` for a column whose default is not a constant. | Omit the column (the owner applies its default) or pass a value. |
| `MESH_QUERY_ERROR` / `MESH_WRITE_ERROR` | Owner SQL execution error (syntax, constraint, PK violation). | Fix the SQL/constraint error reported by the owner; link health is not penalized. |
| `MESH_MALFORMED` / `MESH_PAYLOAD_TOO_LARGE` / `MESH_UNSUPPORTED_KIND` | Invalid envelope JSON, payload exceeds 16 MiB cap, or unknown `EnvelopeKind`. | Keep `mesh_inline_limit` at `<= 4 MiB` so inline predicates/batches stay well under the 16 MiB wire cap. |
| `MESH_VIZ_EXTENSION_MISSING` | `CALL mesh_visualize*()` called without `anofox_visualization` (serving build) loaded. | Run `LOAD anofox_visualization;` (full toolkit release with serving enabled) before calling `mesh_visualize()`. |

---

## 2. Diagnostic Checklist

When a multi-hop query or join fails:

```sql
-- check:synopsis
FROM mesh_doctor();          -- check identity_secret, quack_extension, peer_links, tls_transport
FROM mesh_status();          -- verify state='UP', advertise URI, auth_mode
FROM mesh_links();           -- check rtt_ms, failures, state ('UP' vs 'DOWN')
FROM mesh_routes();          -- confirm reachable=true and expected path
FROM mesh_last_query_info(); -- inspect last qid, route, attempts, error
FROM mesh_trace();           -- inspect per-hop t0, t_first, t_end, rows, bytes, error
```

---

## 3. Known Upstream Quack `2.0.1` Notes & Pitfalls

- **Offline / Docker containers need `LOAD httpfs`:** Ensure `httpfs` is installed/loaded alongside `quack` before calling `mesh_up(...)` with a non-empty `listen` URI.
- **Keep `quack_server_max_connections >= 1024` (default):** Lowering it (e.g., to `64`) can cause `Server returned nothing (no headers, no data)` on 1M+ row multi-chunk scans.
- **Blackholed TCP sockets (`http_timeout`):** Upstream Quack `2.0.1` can ignore `http_timeout` if a container network interface vanishes mid-stream without sending a TCP RST. When a relay/owner process crashes normally and the kernel sends TCP RST, `quack_mesh` surfaces `MESH_STREAM_ABORTED` immediately.
- **Loopback / NAT `advertise` URI:** Binding `listen := 'quack:0.0.0.0:9494'` without setting `advertise` embeds `0.0.0.0` into invites and LSAs, making peers fail to dial back. Always pass a routable `advertise` address.
