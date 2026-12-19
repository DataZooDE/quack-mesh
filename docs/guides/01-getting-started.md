# 01 Getting Started: Bootstrapping & Pairing a Mesh

This guide walks through starting a `quack_mesh` node, onboarding peers with Tailscale-style `mesh_invite` tokens (both pre-authorized and interactive approval), verifying SQL-first persistence, and recovering on restart with a single `CALL mesh_up();`.

> **Deep dive:** For how paired relay onboarding compares to flat DNS, `quack-tunnel`, and LAN mDNS — and why gossip runs here — see [Background 01: Mesh Modes & Discovery Principles](../background/01-mesh-modes-and-discovery.md).

---

## 1. Prerequisites

Each node is a DuckDB `v2.0.1` process with `quack_mesh`, `quack`, and `httpfs` loaded. For persistent nodes across restarts, configure a persistent database file and `secret_directory`:

```sql
-- check:synopsis
SET secret_directory = '/var/lib/quack_mesh/secrets';
LOAD quack_mesh;
LOAD quack;
LOAD httpfs;
```

> **Always set `advertise` when binding `0.0.0.0`:** `listen := 'quack:0.0.0.0:9494'` binds the local socket; `advertise := 'quack:hub.corp:9494'` is the URI embedded into signed invites and LSAs so peers know how to dial this node.

---

## 2. Bootstrap the First Node (`hub`)

```sql
-- check:multi-node
-- Run on hub (duckdb hub.duckdb -unsigned):
SET secret_directory = './secrets_hub';
LOAD quack_mesh;

CALL mesh_up(
    node_id   := 'hub',
    listen    := 'quack:0.0.0.0:19501',
    advertise := 'quack:127.0.0.1:19501'
);

FROM mesh_status();
```

`mesh_up` generates an Ed25519 keypair, stores the private key inside DuckDB's `SecretManager` (`quack_mesh_identity`, redacted in `duckdb_secrets()`), creates `_quack_mesh.*` tables in the active catalog, and starts the Quack listener and background gossip thread.

---

## 3. Minting Invites (`auto_approve` vs Interactive)

### Option A: Pre-authorized invite (`auto_approve := true`)

Ideal for automated Docker, edge plant fleets, or relay hierarchies:

```sql
-- check:multi-node
-- On hub:
SELECT token, expires_at, token_id
FROM   mesh_invite(
    ttl          := INTERVAL 15 MINUTE,
    reusable     := true,
    auto_approve := true,
    tags         := ['relay']
);
-- Returns: qmesh-join-v1-...
```

Join from `region`:

```sql
-- check:multi-node
-- On region (duckdb region.duckdb -unsigned):
SET secret_directory = './secrets_region';
LOAD quack_mesh;

CALL mesh_up(
    node_id   := 'region',
    listen    := 'quack:0.0.0.0:19502',
    advertise := 'quack:127.0.0.1:19502',
    join      := 'qmesh-join-v1-...'
);
```

When `region` presents a valid `advertise` URI, `hub` automatically records the link as bidirectional with zero manual `mesh_link_add` calls.

### Option B: Interactive approval (`auto_approve := false`, default)

By default, `mesh_invite()` creates a single-use token requiring explicit operator approval (`max_uses := 1` when `reusable = false`):

```sql
-- check:multi-node
-- On region:
SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE);

-- On plant_17 (polls PAIR_STATUS until approved, up to 30s):
CALL mesh_up(
    node_id   := 'plant_17',
    listen    := 'quack:0.0.0.0:19503',
    advertise := 'quack:127.0.0.1:19503',
    join      := 'qmesh-join-v1-...'
);

-- On region (another session):
FROM mesh_pending();
CALL mesh_approve('plant_17');   -- or CALL mesh_reject('plant_17')
```

If an already-initialized node needs to join a new peer without recreating its node config, call `mesh_join('qmesh-join-v1-...', timeout_ms := 60000)`.

---

## 4. SQL-First Persistence & Zero-Arg Restart

All mesh metadata is stored in SQL tables under `_quack_mesh.*` (`config`, `links`, `invites`, `pending_peers`, `revocations`, `lsa`, `write_log`, `trace_local`), while credentials stay in DuckDB's `SecretManager`:

```sql
-- Standalone single-process check of SQL-first state & zero-arg restart:
CREATE TEMP TABLE _demo_init AS
SELECT * FROM mesh_up(node_id := 'local_demo', listen := '', advertise := 'quack:127.0.0.1:19999');

SELECT node_id, state, auth_mode FROM mesh_status();
SELECT node_id, listen, advertise, epoch FROM _quack_mesh.config;
SELECT count(*) >= 1 AS has_identity_secret
FROM   duckdb_secrets()
WHERE  type = 'quack_mesh_identity';

CALL mesh_down();
CALL mesh_up();
SELECT node_id, state FROM mesh_status();
CALL mesh_down();
```

### Using `:memory:` with `state_catalog`

For ephemeral `:memory:` client sessions backed by a persisted config file:

```sql
-- check:multi-node
ATTACH 'plant_17_state.duckdb' AS cfg_db;
CALL mesh_up(state_catalog := 'cfg_db');
```

---

## 5. Manual Links & Clean Shutdown

To wire a peer manually without an invite (or drop a link):

```sql
-- check:multi-node
CALL mesh_link_add('peer_b', 'quack:127.0.0.1:19505', '<base64url_pubkey>', token := 'shared_secret_token');
CALL mesh_link_drop('peer_b');
CALL mesh_down();
```

Next: [02 Federated Joins & Performance](02-federated-joins-and-performance.md).
