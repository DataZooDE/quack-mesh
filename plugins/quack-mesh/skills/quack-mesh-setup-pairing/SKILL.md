---
name: quack-mesh-setup-pairing
description: >
  Bootstrap, pair, persist, and restart a peer-to-peer DuckDB 2.0.1 quack-mesh cluster over Quack using
  Tailscale-style invite tokens, SQL-first _quack_mesh.* state tables, and DuckDB SecretManager secrets.
  Use when the user wants to start a mesh node with mesh_up, generate or join qmesh-join-v1 invite
  tokens, approve or reject pending peers, configure state_catalog for :memory: sessions, or persist
  node identity across container restarts.
---

# Setup & Tailscale-Style Pairing (`quack_mesh`)

## Loading the extension

Start DuckDB 2.0.1 with `-unsigned` (Python: `duckdb.connect(db_path, config={"allow_unsigned_extensions": "true"})`) and load `httpfs`, `quack`, and `quack_mesh`:

```sql
SELECT quack_mesh_version() AS version;
```

## Bootstrap a hub / first node (`mesh_up`)

`mesh_up` stores node identity and configuration in `_quack_mesh.config`, generates an Ed25519 keypair stored in DuckDB's `SecretManager` (`quack_mesh_identity` secret type, redacted in `duckdb_secrets()`), starts the Quack listener, and starts the 5 s pull-gossip agent:

```sql
-- check:multi-node
CALL mesh_up(
    node_id   := 'hub',
    listen    := 'quack:0.0.0.0:9500',
    advertise := 'quack:hub:9500'
);
```

- For `:memory:` sessions, attach a persistent database first and pass `state_catalog := '<catalog_name>'`.
- On restart of a persisted `.duckdb` database (with `secret_directory` preserved), reopen the DB and run zero-argument recovery:

```sql
-- check:multi-node
CALL mesh_up();
```

## Invite & join peers (`mesh_invite`, `mesh_join`, `mesh_pending`, `mesh_approve`, `mesh_reject`)

1. **Interactive approval (`auto_approve := false`):**

```sql
-- check:multi-node
-- On inviter (hub):
SELECT token, expires_at
FROM mesh_invite(
    ttl          := INTERVAL 15 MINUTE,
    reusable     := false,
    ephemeral    := false,
    auto_approve := false,
    tags         := ['plant']
);

-- On joiner (plant_17): polls PAIR_STATUS until approved
CALL mesh_up(
    node_id   := 'plant_17',
    listen    := 'quack:0.0.0.0:9501',
    advertise := 'quack:plant_17:9501',
    join      := 'qmesh-join-v1-...'
);

-- Back on inviter:
FROM mesh_pending();
CALL mesh_approve('plant_17');  -- or CALL mesh_reject('plant_17')
```

2. **Pre-authorized / headless fleet join (`auto_approve := true`, `reusable := true`):**

```sql
-- check:multi-node
SELECT token
FROM mesh_invite(
    ttl          := INTERVAL 15 MINUTE,
    reusable     := true,
    auto_approve := true,
    max_uses     := 10,
    tags         := ['client']
);
```

An already-running node can add another upstream link later with `CALL mesh_join('<token>', timeout_ms := 30000);` or configure a static link with `CALL mesh_link_add(...)` / drop it with `CALL mesh_link_drop(...)`.

## Flat-mesh DNS mode (Tailscale MagicDNS & Kubernetes CoreDNS)

When all peers share a flat L3 DNS domain (Tailscale, NetBird, WireGuard, Kubernetes headless Service), pass `dns_domain` to skip invites and idle gossip (`pull_interval` defaults to `0` when no paired links exist):

```sql
-- check:multi-node
CALL mesh_up(
    node_id       := 'hub',
    listen        := 'quack:0.0.0.0:9494',
    advertise     := 'quack:hub:9494',
    dns_domain    := 'tail12345.ts.net',
    dns_port      := 9494,
    dns_srv       := false,          -- set true for K8s SRV discovery on startup
    cluster_token := '<shared-token>'
);

-- Exact RFC 1123 match only (quote hyphenated hostnames):
SELECT count(*) FROM "plant-17".mes.orders;

-- Proactive SRV discovery (falls back to dns_domain for K8s headless Services):
FROM mesh_discover();
```

`dns_domain` fails closed with `MESH_DNS_AUTH_REQUIRED` unless one of the 4 trust modes is configured:

| `dns_trust` | Requirement | Verification |
|---|---|---|
| `'oauth'` | `auth_mode := 'quack_oauth'` | Every envelope (incl. `PING`/`LSDB_DELTA`/`TRACE`) requires a valid OIDC JWT |
| `'tofu'` | `cluster_token := '...'` | Constant-time shared token + receiver-side Ed25519 TOFU key pinning |
| `'dns_txt'` | `_quack-mesh.<node>.<domain> TXT "v=1;pk=..."` | Receiver verifies Ed25519 sig against DNS `TXT` record |
| `'network'` | Explicit opt-in only | Trusts Tailscale/WireGuard ACLs or K8s NetworkPolicy + TOFU pinning |

## `quack-tunnel` (Tailscale/Headscale, NetBird, SSH) & local mDNS (`mdns := true`)

Both modes run with `pull_interval = 0` (`0 B/s` idle gossip) and enforce the same fail-closed `MESH_DNS_AUTH_REQUIRED` check:

```sql
-- check:multi-node
-- Tailscale / Headscale (zero OS tailscaled, tag-based discovery; requires LOAD quack_tunnel;):
CALL mesh_up(
    node_id       := 'hub',
    listen        := 'quack:127.0.0.1:9494',
    tunnel_secret := 'ts',
    tunnel_tag    := 'tag:quack-tunnel',  -- default; pass '' to disable tag filter
    tunnel_port   := 9494,
    cluster_token := '<shared-token>'
);

-- SSH bastion / NetBird per-link forward (forces per-link disable_ssl = true):
CALL mesh_link_add('plant-17', 'quack:10.239.53.17:9494', '<pubkey>',
                   token := '<shared-token>', via_tunnel := 'bastion');

-- Local LAN / Dev mDNS (pure POSIX _quack-mesh._tcp.local, UDP 224.0.0.251:5353):
CALL mesh_up(
    node_id       := 'laptop-a',
    listen        := 'quack:0.0.0.0:9494',
    mdns          := true,
    cluster_token := '<dev-token>'
);
FROM mesh_discover();
```

- Missing `quack_tunnel` raises `MESH_TUNNEL_EXTENSION_MISSING` (`LOAD quack_tunnel;`).
- Headscale tags come from the preauth key (`--tags tag:quack-tunnel`); untagged nodes are ignored.
- On SSH-linked hubs, pass `pull_interval := INTERVAL 0 SECOND` and avoid chaining `ssh -L` into `ssh -R`.

## Standalone local lifecycle check

```sql
CALL mesh_up(node_id := 'local_demo', listen := '', advertise := '');
SELECT node_id, state, auth_mode, dns_domain, dns_port, dns_trust, tunnel_secret, mdns FROM mesh_status();
SELECT check_name, status FROM mesh_doctor() ORDER BY check_name;
SELECT node_id, epoch, pubkey FROM _quack_mesh.config;
CALL mesh_down();
```

## SQL-first persistence & secrets

| Object | Purpose |
|---|---|
| `_quack_mesh.config` | Local `node_id`, `listen`, `advertise`, `epoch`, `pubkey`, `prev_pubkey`, `auth_mode`, TLS & flat-DNS fields |
| `_quack_mesh.links` | Configured peer links (`peer_id`, `uri`, `pubkey`, `secret_name`, `state`, `rtt_ms`, `mbps`, `failures`, `last_ok`, `source`) |
| `_quack_mesh.invites` | Active join tokens (`token_id`, `expires_at`, `reusable`, `remaining_uses`, `auto_approve`, `tags`) |
| `_quack_mesh.pending_peers` | Pending join requests awaiting `mesh_approve` / `mesh_reject` |
| `quack_mesh_identity` secret | Ed25519 private key in DuckDB `SecretManager` (redacted in `duckdb_secrets()`) |
| `quack_mesh_peer` / `quack` secrets | Scoped inbound/outbound peer link tokens and `quack_mesh_cluster_token` in DuckDB `SecretManager` |
