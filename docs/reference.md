# SQL & Schema Reference

Complete, source-verified reference for every SQL function, return column, setting, `_quack_mesh.*` table, `SecretManager` secret type, and supported statement in `quack_mesh`.

In DuckDB, inspect the live catalog at any time:

```sql
-- check:synopsis
LOAD quack_mesh;

SELECT function_name, function_type, parameters, parameter_types
FROM   duckdb_functions()
WHERE  function_name LIKE 'mesh_%' OR function_name LIKE 'quack_mesh_%'
ORDER  BY function_name;

SELECT name, value, input_type, scope, description
FROM   duckdb_settings()
WHERE  name LIKE 'mesh_%'
ORDER  BY name;
```

---

## 1. Control & Onboarding Functions

All control functions execute mutations inside `InitGlobal` (never during `Bind`) so Quack `Bind` + `Execute` calls never double-execute.

### `mesh_up(...)`

Bootstraps a new node, updates an existing node's configuration, or performs zero-argument restart recovery (`CALL mesh_up();`) from persisted `_quack_mesh.config` and `SecretManager` secrets.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `node_id` | `VARCHAR` | `NULL` | Unique node identifier. Omit (`CALL mesh_up();`) to recover an already-initialized node from `state_catalog`. |
| `listen` | `VARCHAR` | `NULL` | Local Quack listen URI (e.g., `'quack:0.0.0.0:9494'` or `''` for client-only outbound mode). |
| `advertise` | `VARCHAR` | `listen` | Reachable URI advertised to peers in invites and LSAs. Always set a routable hostname/IP when `listen` uses `0.0.0.0`. |
| `join` | `VARCHAR` | `NULL` | Signed `qmesh-join-v1-...` invite token to pair immediately on startup. |
| `state_catalog` | `VARCHAR` | active default DB | Attached DuckDB catalog holding `_quack_mesh.*` tables (use for `:memory:` sessions backed by an attached file DB). |
| `auth_mode` | `VARCHAR` | `mesh_auth_mode` setting (`'mesh_key'`) | `'mesh_key'` or `'quack_oauth'`. On same-node restart without `auth_mode`, preserves persisted `_quack_mesh.config.auth_mode`. |
| `disable_ssl` | `BOOLEAN` | `true` unless `ssl_cert_file` & `ssl_key_file` set | Disable TLS on links/listener. Persisted in `_quack_mesh.config` so zero-arg restarts never silently downgrade TLS. |
| `ssl_cert_file` | `VARCHAR` | `NULL` | Server/node TLS certificate PEM path. Required when `disable_ssl := false` with non-empty `listen`. |
| `ssl_key_file` | `VARCHAR` | `NULL` | Server/node TLS private key PEM path. |
| `ssl_ca_file` | `VARCHAR` | `NULL` | CA bundle PEM path for verifying peer TLS certificates (`enable_server_cert_verification = true`). Applied even when `listen = ''`. |
| `pull_interval` | `INTERVAL` | `INTERVAL 5 SECOND` (or `0` in pure flat-DNS mode) | Background LSDB pull gossip interval (`>= 200 ms`, or `0` to disable idle gossip; persisted in `_quack_mesh.config`). Defaults to `0` when `dns_domain` is set without paired links or explicit `pull_interval`. |
| `dns_domain` | `VARCHAR` | `''` | Flat-mesh DNS suffix (e.g., `'tail12345.ts.net'` or `'quack-mesh.prod.svc.cluster.local'`). Enables lazy pre-bind resolution of `<node_id>.<dns_domain>` (exact RFC 1123 match; quote hyphenated identifiers like `"plant-17".mes.orders`). |
| `dns_port` | `INTEGER` | `9494` (or inferred from `listen`) | Default Quack TCP port (`1..65535`) used for DNS-discovered peers. |
| `dns_trust` | `VARCHAR` | `'auto'` | Flat-DNS trust mode: `'auto'` (selects `'oauth'` for `quack_oauth`, `'tofu'` for `cluster_token`, else throws `MESH_DNS_AUTH_REQUIRED`), `'oauth'`, `'tofu'`, `'dns_txt'`, or explicit opt-in `'network'`. |
| `dns_srv` | `BOOLEAN` | `false` | Run best-effort DNS `SRV` peer discovery on startup when `dns_domain` is set. |
| `dns_srv_name` | `VARCHAR` | `''` | Override `SRV` query name (default tries `_quack-mesh._tcp.<dns_domain>`, then `<dns_domain>` for Kubernetes headless Services). |
| `cluster_token` | `VARCHAR` | `''` | Shared cluster bearer token for `dns_trust := 'tofu'` flat-DNS / tunnel / mDNS link authentication (constant-time comparison; persisted redacted in `SecretManager` as `quack_mesh_cluster_token`). |
| `tunnel_secret` | `VARCHAR` | `''` | Name of an `quack_tunnel` secret (`TYPE tunnel` or `TYPE ssh_tunnel`). Auto-exports local `quack_serve` port via `PRAGMA tunnel_export`, derives `advertise` from `tunnel_self()` (mesh), and enables tag discovery on Tailscale (`0 B/s` gossip default). Requires `LOAD quack_tunnel;`. |
| `tunnel_tag` | `VARCHAR` | `'tag:quack-tunnel'` | Tailscale tag filter passed to `tunnel_peers(secret := ..., tag := ..., online_only := true)` (normalized to `tag:...`; pass `''` to disable tag filtering; automatically omitted for NetBird). |
| `tunnel_port` | `INTEGER` | `9494` (or inferred from `listen`) | Target peer port used when discovering Tailscale peers via `tunnel_secret`. |
| `tunnel_remote_port` | `INTEGER` | `NULL` (`tunnel_port`) | Optional export port override for `PRAGMA tunnel_export` (`0` allowed for SSH server-allocated ports). |
| `mdns` | `BOOLEAN` | `false` | Enable built-in pure POSIX RFC 6762/6763 mDNS/DNS-SD responder & browser (`_quack-mesh._tcp.local`, UDP `224.0.0.251:5353`, `0 B/s` gossip default, emits `TTL=0` goodbye on `mesh_down()`). |

**Returns:** `node_id VARCHAR, status VARCHAR, pubkey VARCHAR, fingerprint VARCHAR, listen VARCHAR, advertise VARCHAR`

---

### `mesh_discover()`

Unified proactive discovery across all configured flat/standard providers in one call:
- `dns_domain`: DNS `SRV` (`_quack-mesh._tcp.<dns_domain>`, falling back to `<dns_domain>` for Kubernetes headless Services; `source = 'srv'`).
- `tunnel_secret` (`tailscale`/`netbird`): `tunnel_peers(secret := ..., tag := ..., online_only := true)` (tag filter omitted for NetBird; `source = 'tunnel'`, opens/reuses managed `tunnel_import(..., local_port=0)` forwards and checks `tunnels().healthy`).
- `mdns := true`: active mDNS `_quack-mesh._tcp.local` `PTR`+`SRV`+`TXT`+`A` browse (`source = 'mdns'`).

Never overwrites an explicitly paired link (`source = 'paired'`).

**Returns:** `node_id VARCHAR, fqdn VARCHAR, port INTEGER, source VARCHAR, status VARCHAR`

---

### `mesh_topology_nodes()` & `mesh_topology_edges(include_trace := false)`

Graph-contract table functions compatible with `anofox-visualization` (`::DIAGRAM`, `::EDGES`, `anofox_plot_diagram`, and `anofox_plot_mesh`). Sorted deterministically by `(lane, id)` and `(source, target, style)` with `host:port` included in `story`/`tip`. Every active node is represented as an equal peer grouped by its network/host zone in `lane` (`Host <host>`, `Local LAN (mDNS)`, `WireGuard / Tunnel`, `SSH Tunnel`, `DNS · <domain>`, `Paired Mesh`, `Pending`, `Revoked`) — `self` is marked only by `source = 'self'` / `"group" = 'self'`, never a hierarchy tier.

- **`mesh_topology_nodes()`** returns: `id VARCHAR, title VARCHAR, mainstat VARCHAR, status VARCHAR, "group" VARCHAR, lane VARCHAR, story VARCHAR, rtt_ms DOUBLE, hops INTEGER, source VARCHAR, endpoint VARCHAR, fingerprint VARCHAR, auth_mode VARCHAR, tls BOOLEAN, writes_allowed BOOLEAN, available_data VARCHAR` (`available_data` is a JSON array `[{"schema":...,"table":...,"columns":[...]}]` — live local user catalog scan for `self`, read-only cached `MeshCatalog` tables for remote peers, zero network RPCs).
- **`mesh_topology_edges(include_trace := BOOLEAN)`** (default `false`) returns: `source VARCHAR, target VARCHAR, value DOUBLE, label VARCHAR, style VARCHAR, status VARCHAR, tip VARCHAR, endpoint VARCHAR, rtt_ms DOUBLE, mbps DOUBLE, discovery VARCHAR, tunnel_name VARCHAR, tunnel_backend VARCHAR, tunnel_remote_uri VARCHAR, transport_security VARCHAR, authentication VARCHAR, "authorization" VARCHAR` (overlays active `mesh_trace()` edges with `style = 'flow'` when `include_trace := true`).

---

### `mesh_visualize(...)`, `mesh_visualize_refresh(...)`, `mesh_visualize_stop(...)`

Zero-coupling SQL launcher delegating to `anofox-visualization` (`anofox_serve_dashboards` / `anofox_serve` / `anofox_serve_refresh` / `anofox_serve_stop`). Throws `MESH_VIZ_EXTENSION_MISSING` when `anofox_visualization` is not loaded.

| Parameter (`mesh_visualize`) | Type | Default | Description |
|---|---|---|---|
| `port` | `INTEGER` | `8095` | `0` auto-picks a free loopback port; omitted default `8095` falls back automatically if already bound by another local instance. |
| `mode` | `VARCHAR` | `'dashboard'` | `'dashboard'` (locked 4-tab console) or `'builder'` (authoring UI). |
| `plugin_path` | `VARCHAR` | `''` | Optional path to `quack_mesh_plugin.wasm` (enables `plugins` + `plugin_assets: true` and uses `mesh_console_plugin.sql`). |
| `open_browser` | `BOOLEAN` | `true` | Non-blocking OS browser launch (`xdg-open`/`open`, zero shell invocation). |
| `refresh_s` | `INTEGER` | `5` | Background snapshot refresh interval in seconds (`>= 0`). |
| `dashboard_dir` | `VARCHAR` | `''` | Custom dashboard directory (when empty, creates managed `/tmp/quack_mesh_viz_<node_id>_<pid>_<port>`). |
| `writeback` | `VARCHAR` | `''` | Optional JSON object passed to `options.writeback`. |

**Returns:**
- `mesh_visualize(...)`: `url VARCHAR, mode VARCHAR, dashboard_dir VARCHAR, plugin VARCHAR, status VARCHAR`
- `mesh_visualize_refresh(port := 8095)`: `port INTEGER, status VARCHAR`
- `mesh_visualize_stop(port := 8095)`: `port INTEGER, status VARCHAR` (removes managed temp dir)

---

### `mesh_reconcile(desired_links := '', decisions := '', dry_run := true)`

Declaratively reconciles live mesh state against desired-link and decision SQL tables (or `.json`/`.jsonl` writeback files) via `ComputeReconcilePlan`. Deterministic order: `REVOKE` → `REJECT` → `APPROVE` → `LINK_DROP` → `LINK_ADD` → `NOOP` → `CONFLICT`. Contradictory, self-targeted, or revoked-key entries emit `CONFLICT` and are never executed.

**Returns:** `action VARCHAR, target VARCHAR, detail VARCHAR, status VARCHAR` (`PLANNED` / `APPLIED` / `NOOP` / `CONFLICT` / `FAILED`)

---

### `mesh_down()`

Marks the node `DOWN`, stops the local Quack listener, rolls back and closes any active owner-side transactions, stops the background gossip agent thread (`std::thread::join`) and mDNS responder, shuts down the persistent transport pool, and closes managed tunnels.

> **File-backed databases:** Always call `CALL mesh_down();` before closing and immediately reopening a file-backed DuckDB database that hosted active owner transactions so transaction handles and storage locks release synchronously before file reopen.

**Returns:** `node_id VARCHAR, status VARCHAR` (`'DOWN'`)

---

### `mesh_invite(...)`

Mints an Ed25519-signed `qmesh-join-v1-<base64url(JSON)>` invite token.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `ttl` | `INTERVAL` | `INTERVAL 15 MINUTE` | Token lifetime (must be positive). |
| `reusable` | `BOOLEAN` | `false` | Allow multiple peers to use the token (unless bounded by `max_uses`). |
| `ephemeral` | `BOOLEAN` | `false` | Marks joining peers as ephemeral in invite metadata. |
| `auto_approve` | `BOOLEAN` | `false` | `true` immediately provisions link tokens on `PAIR_HELLO`; `false` queues in `mesh_pending()`. |
| `tags` | `VARCHAR[]` | `[]` | Optional descriptive tags carried in the signed invite. |
| `max_uses` | `INTEGER` | `1` (if `!reusable`) / `-1` (if `reusable`) | Positive maximum number of uses when supplied. |

**Returns:** `token VARCHAR, expires_at TIMESTAMP, token_id VARCHAR`

---

### `mesh_join(token, timeout_ms := 30000, via_tunnel := '')`

Pairs an already-initialized node with an inviter using a `qmesh-join-v1-...` token. Polls `PAIR_STATUS` with backoff up to `timeout_ms` when `auto_approve = false`.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `col0` (positional) | `VARCHAR` | required | Signed `qmesh-join-v1-...` invite token. |
| `timeout_ms` | `BIGINT` | `30000` | Maximum wait for interactive approval in milliseconds. |
| `via_tunnel` | `VARCHAR` | `''` | Optional `quack_tunnel` secret name; opens a managed `tunnel_import` forward to the inviter URI and forces per-link `disable_ssl = true`. |

**Returns:** `node_id VARCHAR, status VARCHAR` (`'APPROVED'`)

---

### `mesh_pending()`

Lists peers with `status = 'PENDING'` awaiting approval on this node.

**Returns:** `node_id VARCHAR, pubkey VARCHAR, advertise_uri VARCHAR, requested_at TIMESTAMP, status VARCHAR`

---

### `mesh_approve(node_id)` / `mesh_reject(node_id)`

Approves or rejects a pending peer (`status = 'PENDING'`). Approval mints the per-link `peer_link_token`, creates the link, persists secrets/rows, originates a new LSA, and starts gossip. Rejection marks the peer `REJECTED` (sticky against `PAIR_HELLO` retries).

**Returns:** `node_id VARCHAR, status VARCHAR` (`'APPROVED'` or `'REJECTED'`)

---

### `mesh_link_add(peer_id, uri, pubkey, ...)` / `mesh_link_drop(peer_id)`

Manually configures or removes a directed peer link.

| Function / Parameter | Type | Default | Description |
|---|---|---|---|
| `mesh_link_add` arg 0 (`peer_id`) | `VARCHAR` | required | Remote peer `node_id`. |
| `mesh_link_add` arg 1 (`uri`) | `VARCHAR` | required | Dialable Quack URI (e.g., `'quack:region:9494'`). |
| `mesh_link_add` arg 2 (`pubkey`) | `VARCHAR` | required | Peer's base64url Ed25519 public key. |
| `token` | `VARCHAR` | random 24B token | Shared token used for both `inbound_token` and `outbound_token` if not split. |
| `inbound_token` | `VARCHAR` | `token` | Token accepted from this peer. |
| `outbound_token` | `VARCHAR` | `token` | Token sent when dialing this peer. |
| `via_tunnel` | `VARCHAR` | `''` | Optional `quack_tunnel` secret name (`TYPE ssh_tunnel` or `TYPE tunnel`); opens a managed `tunnel_import` forward on a free `127.0.0.1` port and forces per-link `disable_ssl = true`. |
| `mesh_link_drop` arg 0 (`peer_id`) | `VARCHAR` | required | Peer to drop (evicts `auth_sessions`, closes any managed tunnel, deletes link secrets/rows, publishes new LSA). |

**Returns:** `mesh_link_add` → `peer_id VARCHAR, state VARCHAR`; `mesh_link_drop` → `peer_id VARCHAR, status VARCHAR` (`'DROPPED'`)

---

### `mesh_revoke(node_id, reason := 'revoked', force := false)`

Signs a `RevocationRecord` with the local node's identity key and purges the peer's link/LSA/sessions locally. Because no separate revocation-authority role exists in the current schema, remote peers reject cross-node revocations; operators must run `mesh_revoke` on each node enforcing the revocation. Gossiped revocations are accepted only for valid self-revocations (`issuer_id == revoked_node_id` with non-empty matching `revoked_pubkey`; LSDB-only self-revocations blacklist the key without banning the unpinned `node_id`) and replays signed by the local node.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `col0` (positional) | `VARCHAR` | required | Target `node_id` to revoke. |
| `reason` | `VARCHAR` | `'revoked'` | Human-readable revocation reason recorded in `_quack_mesh.revocations`. |
| `force` | `BOOLEAN` | `false` | Required (`force := true`) to revoke a `node_id` not currently known in `links` or `lsdb` (otherwise throws `MESH_UNKNOWN_NODE`). |

**Returns:** `revoked_node_id VARCHAR, status VARCHAR` (`'REVOKED'`)

---

### `mesh_rotate_key()`

Generates a new Ed25519 identity keypair, signs a dual-key rotation proof (`key_rotation_sig`) with the previous private key over `"rotate|<node_id>|<new_pubkey>"`, updates `SecretManager` + `_quack_mesh.config`, retains `prev_pubkey` for a 24-hour overlap window, and publishes a new signed LSA.

**Returns:** `node_id VARCHAR, pubkey VARCHAR, prev_pubkey VARCHAR, fingerprint VARCHAR`

---

## 2. Observability & Diagnostics Functions

### `mesh_status()`

Returns local node identity, listener/advertise endpoints, epoch, link count, pending count, effective `auth_mode`, flat-DNS configuration, `tunnel_secret`, and `mdns` state.

**Returns:** `node_id VARCHAR, state VARCHAR, pubkey VARCHAR, fingerprint VARCHAR, listen VARCHAR, advertise VARCHAR, epoch BIGINT, link_count BIGINT, pending_count BIGINT, auth_mode VARCHAR, dns_domain VARCHAR, dns_port INTEGER, dns_trust VARCHAR, tunnel_secret VARCHAR, mdns BOOLEAN`

---

### `mesh_doctor()`

Runs 7 base health checks (plus conditional flat-DNS, tunnel, and mDNS checks) and reports `OK`, `WARN`, `FAIL`, or `SKIP` per check:

- Base: `node_initialized`, `identity_secret`, `quack_extension`, `quack_listener`, `peer_links` (`FAIL` if all configured links are `DOWN`, `WARN` if `0` or partial `DOWN`), `tls_transport` (`WARN` when `disable_ssl=true`), `auth_mode`.
- Conditional: `dns_resolver` (when `dns_domain` set), `tunnel_export` (when `tunnel_secret` set), `tunnel_links` (when managed `via_tunnel` links exist), `mdns_sd` (when `mdns := true`).

**Returns:** `check_name VARCHAR, status VARCHAR, detail VARCHAR`

---

### `mesh_nodes()`

Lists all active nodes present in the local LSDB along with reachability and LSA age.

**Returns:** `node VARCHAR, epoch BIGINT, last_seq BIGINT, age_ms BIGINT, reachable BOOLEAN`

---

### `mesh_links()`

Lists configured direct peer links and their EWMA-smoothed link metrics.

**Returns:** `peer_id VARCHAR, uri VARCHAR, state VARCHAR, rtt_ms DOUBLE, mbps DOUBLE, failures INTEGER, last_ok TIMESTAMP`

---

### `mesh_routes()`

Lists Dijkstra shortest paths and precomputed link-disjoint backup paths (`alt_path`) from the local node to every known mesh node.

**Returns:** `dest VARCHAR, path VARCHAR[], cost DOUBLE, hops INTEGER, alt_path VARCHAR[], reachable BOOLEAN`

---

### `mesh_ping(dest_node, count := 1)`

Measures end-to-end round-trip latency across the active multi-hop route using signed `PING` envelopes (`count` bounded `1..100`).

**Returns:** `responder VARCHAR, hop BIGINT, rtt_ms DOUBLE, ts_ms BIGINT`

---

### `mesh_last_query_info()`

Returns summary metadata for the most recent federated query executed on this node.

**Returns:** `qid VARCHAR, dest VARCHAR, route VARCHAR[], attempts INTEGER, rows BIGINT, bytes BIGINT, elapsed_ms BIGINT, error VARCHAR`

---

### `mesh_trace([qid])`

Gathers per-hop trace records from local `_quack_mesh.trace_local` and fans out `TRACE` requests to reachable peers, sorted by `(attempt, hop, t0)`. When `qid` is omitted (`FROM mesh_trace()`), traces the `qid` from `mesh_last_query_info()`.

**Returns:** `qid VARCHAR, attempt INTEGER, hop INTEGER, node VARCHAR, role VARCHAR, peer_in VARCHAR, peer_out VARCHAR, t0 BIGINT, t_first BIGINT, t_end BIGINT, rows BIGINT, bytes BIGINT, error VARCHAR`

---

## 3. Data-Plane & Internal Callback Functions

| Function | Signature | Purpose |
|---|---|---|
| `mesh_exec(envelope)` | `(VARCHAR) -> TABLE(...)` | Server-side relay & owner endpoint for signed base64url JSON envelopes (`QUERY`, `WRITE`, `WRITE_STAGE`, `WRITE_COMMIT`, `TX_BEGIN`, `TX_COMMIT`, `TX_ROLLBACK`, `CATALOG`, `STATS`, `LSDB_DELTA`, `TRACE`, `PING`, `PAIR_HELLO`, `PAIR_STATUS`). |
| `mesh_bloom_contains(blob, key)` | `(BLOB, ANY \| TINYINT \| SMALLINT \| INTEGER \| BIGINT \| VARCHAR) -> BOOLEAN` | Portable SipHash-2-4 Bloom filter probe evaluated at the owner during `(c2)` Bloom semi-joins. |
| `quack_mesh_version()` | `() -> VARCHAR` | Extension version string. |
| `quack_mesh_check_token(session_id, auth_string, token)` | `(VARCHAR, VARCHAR, VARCHAR) -> BOOLEAN` | Quack server authentication callback validating per-link tokens and active invite nonces. |
| `quack_mesh_check_authorization(session_id, query_string)` | `(VARCHAR, VARCHAR) -> BOOLEAN` | Quack server authorization callback enforcing `FROM mesh_exec('<literal>')` only, `route[hop-1] == session.id`, and `PAIR_HELLO`/`PAIR_STATUS` restriction for invite sessions — plus a narrow exact-match read-only allowlist for the two `ATTACH ... (TYPE quack)` catalog-introspection queries strictly for authenticated non-OAuth `LINK` sessions or `cluster_token`-verified `CLUSTER` sessions (`dns_trust = 'tofu'` with no active revocations) when no `host_execution_binder` is installed. |

---

## 4. Configuration Settings

| Setting | Type | Default | Scope | Description |
|---|---|---|---|---|
| `mesh_allow_writes` | `BOOLEAN` | `false` | `GLOBAL` | Allow remote writes on this owner in `mesh_key` mode. Deny-by-default per HLD §8.7. |
| `mesh_auth_mode` | `VARCHAR` | `'mesh_key'` | `GLOBAL` | Default authentication mode (`'mesh_key'` or `'quack_oauth'`). |
| `mesh_in_list_max` | `UBIGINT` | `50000` | `GLOBAL` | Maximum distinct build keys for `(c1)` runtime `IN (...)` filter before switching to `(c2)` Bloom semi-join. |
| `mesh_inline_limit` | `UBIGINT` | `4194304` (4 MiB) | `GLOBAL` | Maximum serialized bytes for inline semi-join predicates and `WRITE_STAGE` batches. |
| `mesh_max_active_txs` | `UBIGINT` | `32` | `GLOBAL` | Maximum concurrent owner-side active explicit transactions (per-caller quota also bounds any single `(origin, principal)`). |
| `mesh_max_inflight` | `UBIGINT` | `256` | `GLOBAL` | Maximum concurrent remote `MeshFragmentScan` streams on a coordinator. |
| `mesh_parallel_union` | `BOOLEAN` | `true` | `GLOBAL` | Execute multi-shard `UNION ALL` scans in parallel via `MeshParallelUnionScan`. |
| `mesh_parallel_union_max_concurrency` | `UBIGINT` | `8` | `AUTOMATIC` | Maximum concurrent shard worker threads in `MeshParallelUnionScan` (`>= 1`, bounded by shard count and DuckDB `threads`). |
| `mesh_partial_results` | `BOOLEAN` | `false` | `GLOBAL` | Opt-in degraded mode: skip unreachable shards in `MeshParallelUnionScan` instead of aborting. |
| `mesh_pool_size_per_peer` | `UBIGINT` | `4` | `AUTOMATIC` | Maximum persistent keep-alive `ATTACH (TYPE quack)` transport slots per peer (`0` disables pooling; capped at `64`; falls back seamlessly to ephemeral `quack_query`). |
| `mesh_principal_token` | `VARCHAR` | `''` | `SESSION` | Caller bearer JWT forwarded in signed envelopes when `auth_mode = 'quack_oauth'`. (Set per session via `SET mesh_principal_token = '...'`; global assignment is rejected to prevent cross-session JWT leakage.) |
| `mesh_query_timeout` | `UBIGINT` | `60000` | `AUTOMATIC` | Default remote query deadline in milliseconds (clamped `[50, 86400000]`). |
| `mesh_stats_ttl_ms` | `BIGINT` | `1500` | `AUTOMATIC` | TTL in milliseconds for cached remote zone-map statistics (negative disables TTL refresh). The coordinator prunes with statistics up to this old, so a filter can miss rows that another client wrote within the window. |
| `mesh_tune_quack_streaming` | `BOOLEAN` | `true` | `AUTOMATIC` | Auto-tune `quack` wide-row streaming defaults on `mesh_up` (`quack_prepare_inline_rows` `24576→1024`, `quack_target_batch_bytes` `32 MiB→4 MiB`, `quack_server_stream_buffer_bytes` `256 MiB→32 MiB`, `quack_fetch_read_ahead` `0→2`), only when still at factory default and `!lock_configuration`. |
| `mesh_tx_timeout_ms` | `BIGINT` | `60000` | `AUTOMATIC` | Idle lease timeout in milliseconds for owner-side explicit transactions (clamped `[1000, 600000]`). |

---

## 5. SQL-First State Schema (`_quack_mesh.*` & `mesh_tmp`)

All tables live under `<state_catalog>._quack_mesh` (remote `mesh_exec` queries are blocked from accessing `_quack_mesh.*`).

| Table / Schema | Primary Key | Columns |
|---|---|---|
| `_quack_mesh.config` | `node_id` | `node_id`, `listen`, `advertise`, `epoch`, `pubkey`, `prev_pubkey`, `auth_mode`, `created_at`, `disable_ssl`, `ssl_cert_file`, `ssl_key_file`, `ssl_ca_file`, `pull_interval_ms`, `key_rotated_at_ms`, `key_rotation_sig`, `dns_domain`, `dns_port`, `dns_trust`, `dns_srv`, `dns_srv_name`, `tunnel_secret`, `tunnel_tag`, `tunnel_port`, `tunnel_remote_port`, `mdns_enabled` |
| `_quack_mesh.links` | `peer_id` | `peer_id`, `uri`, `pubkey`, `secret_name`, `state`, `rtt_ms`, `mbps`, `failures`, `last_ok`, `source` (`'paired'`, `'dns'`, `'srv'`, `'tunnel'`, `'mdns'`), `via_tunnel`, `remote_uri`, `disable_ssl` |
| `_quack_mesh.invites` | `token_id` | `token_id`, `expires_at`, `reusable`, `remaining_uses`, `ephemeral`, `auto_approve`, `tags` |
| `_quack_mesh.pending_peers` | `node_id` | `node_id`, `pubkey`, `advertise_uri`, `requested_at`, `status` |
| `_quack_mesh.revocations` | `revoked_node_id` | `revoked_node_id`, `revoked_pubkey`, `revoked_at`, `reason`, `issuer_id`, `issuer_sig` |
| `_quack_mesh.revoked_pubkeys` | `pubkey` | `pubkey`, `revoked_node_id`, `revoked_at`, `reason`, `issuer_id`, `issuer_sig` |
| `_quack_mesh.lsa` | `node_id` | `node_id`, `epoch`, `seq`, `links_json`, `catalog_digest`, `stats_digest`, `pubkey`, `prev_pubkey`, `sig`, `rotation_sig`, `received_at`, `rx_seq` |
| `_quack_mesh.write_log` | `(qid, batch)` | `qid`, `batch` (`0` single-batch or `-1` `WRITE_COMMIT` or `>0` `WRITE_STAGE`), `applied_at`, `rows` |
| `_quack_mesh.trace_local` | — | `qid`, `attempt`, `hop`, `node_id`, `role`, `peer_in`, `peer_out`, `t0`, `t_first`, `t_end`, `rows`, `bytes`, `snapshot`, `error` |
| `mesh_tmp` (schema) | — | Owner-side staging schema (`mesh_tmp.q_<qid>`) for multi-batch `WRITE_STAGE` uploads (`> 4 MiB`), GC'd after TTL. |

---

## 6. `SecretManager` Secret Types

| Secret Type | Secret Name Pattern | Redacted Fields | Purpose |
|---|---|---|---|
| `quack_mesh_identity` | `quack_mesh_identity` | `private_key` | Local node's Ed25519 keypair. Stored `PERSISTENT` for file DBs, `TEMPORARY` for `:memory:`. |
| `quack_mesh_peer` | Per-peer link / invite / pending / `quack_mesh_cluster_token` secret (`TYPE quack_mesh_peer`) | `inbound_token`, `outbound_token`, `secret_nonce`, `reverse_link_token`, `peer_link_token`, `cluster_token` | Inbound/outbound link credentials, invite/pending nonces, and shared flat-DNS `cluster_token`. |
| `quack` | Per-peer outbound Quack link secret (`TYPE quack`) | `token` (by Quack) | Scoped outbound Quack link credential for dialing `peer.uri`. |

---

## 7. Supported Statements on Remote `TYPE mesh` Catalogs

| Statement | Supported | Behavior |
|---|---|---|
| `SELECT`, `WHERE`, `JOIN`, `GROUP BY`, `UNION ALL`, `ORDER BY`, `LIMIT`, `EXPLAIN` | Yes | Single-owner subtree pushdown (`MeshFragmentScan`), partial-aggregate pushdown under `UNION ALL`, runtime `IN (...)` & Bloom semi-joins. |
| `INSERT`, `UPDATE`, `DELETE`, `CREATE TABLE ... AS SELECT` (`CTAS`) | Yes (Single-Owner) | Requires `mesh_allow_writes = true` in `mesh_key` mode (or `quack_oauth` write policy). Cross-node `INSERT ... SELECT` stages via `mesh_tmp`. Multi-node writes in one TX throw `MESH_MULTI_NODE_WRITE`. |
| `RETURNING` clause | No | Throws `MESH_UNSUPPORTED_RETURNING`. |
| `UPDATE` / `DELETE` on a table with a column named `rowid` | No | Throws `MESH_UNSUPPORTED_ROWID`. |
| Writing a `UNION` or `VARIANT` value | No | Throws `MESH_UNSUPPORTED_TYPE`. |
| Explicit `DEFAULT` of a non-constant column default | No | Throws `MESH_UNSUPPORTED_DEFAULT`; omit the column instead. |
| `MERGE INTO` | No | Throws `MESH_UNSUPPORTED_MERGE`. |
| Remote DDL (`CREATE TABLE`, `ALTER`, `DROP`, `CREATE/DROP SCHEMA`) | No | Rejected (`NotImplementedException`); run DDL locally on the owner. |
