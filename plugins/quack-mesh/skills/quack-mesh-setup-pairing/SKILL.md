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

## Standalone local lifecycle check

```sql
CALL mesh_up(node_id := 'local_demo', listen := '', advertise := '');
SELECT node_id, state, auth_mode FROM mesh_status();
SELECT check_name, status FROM mesh_doctor() ORDER BY check_name;
SELECT node_id, epoch, pubkey FROM _quack_mesh.config;
CALL mesh_down();
```

## SQL-first persistence & secrets

| Object | Purpose |
|---|---|
| `_quack_mesh.config` | Local `node_id`, `listen`, `advertise`, `epoch`, `pubkey`, `prev_pubkey`, `auth_mode`, TLS paths |
| `_quack_mesh.links` | Configured peer links (`peer_id`, `uri`, `pubkey`, `secret_name`, `state`, `rtt_ms`, `mbps`, `failures`, `last_ok`) |
| `_quack_mesh.invites` | Active join tokens (`token_id`, `expires_at`, `reusable`, `remaining_uses`, `auto_approve`, `tags`) |
| `_quack_mesh.pending_peers` | Pending join requests awaiting `mesh_approve` / `mesh_reject` |
| `quack_mesh_identity` secret | Ed25519 private key in DuckDB `SecretManager` (redacted in `duckdb_secrets()`) |
| `quack_mesh_peer` / `quack` secrets | Scoped inbound and outbound peer link tokens in DuckDB `SecretManager` |
