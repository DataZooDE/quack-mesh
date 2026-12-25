---
name: quack-mesh-security-oauth
description: >
  Configure transport TLS, Ed25519 envelope verification, link-caller binding, hardened remote SQL
  guards, and quack-oauth OIDC/JWT AuthN/AuthZ delegation for quack-mesh. Use when setting up TLS
  certificates between nodes, integrating Keycloak or an OIDC IdP via quack-oauth policy_table,
  forwarding mesh_principal_token, or diagnosing MESH_AUTHN_FAILED, MESH_AUTHZ_DENIED, MESH_BAD_SIGNATURE,
  and MESH_REVOKED errors.
---

# Security, Link TLS & `quack-oauth` Delegation (`quack_mesh`)

## Defense-in-depth layers

1. **Node identity & envelope integrity (`mesh_key` & `quack_oauth`):**
   Every `mesh_exec` envelope is signed by the origin's Ed25519 key (`sig` over canonical JSON excluding `hop` and `sig`). Relays check `route[hop] == self`, loop freedom, `max_hops`, `deadline_ms`, `route[0] == origin`, non-revocation, and origin signature (`MESH_BAD_SIGNATURE`, `MESH_REVOKED`, `MESH_MISROUTED`, `MESH_LOOP`).
2. **Link-caller binding & ad-hoc SQL lockout:**
   Inbound Quack peer credentials are authenticated with `quack_mesh_check_token` and authorized with `quack_mesh_check_authorization`. Peer sessions may ONLY call `FROM mesh_exec('<envelope>')` where `route[hop - 1]` matches the authenticated link peer — direct ad-hoc SQL over peer link credentials is denied.
3. **Hardened remote SQL guard:**
   Remote SQL may only use tables, views and known functions of the served database. Everything else is refused: files and URLs, other attached databases, `_quack_mesh.*`, `PIVOT`, `SHOW`, `DESCRIBE` and admin statements. To offer such data, create a view on the owner.

## Per-link TLS (`ssl_cert_file`, `ssl_key_file`, `ssl_ca_file`)

For production links across untrusted networks, configure TLS certificates on `mesh_up`:

```sql
-- check:multi-node
CALL mesh_up(
    node_id       := 'plant_17',
    listen        := 'quack:0.0.0.0:9521',
    advertise     := 'quack:plant_17:9521',
    disable_ssl   := false,
    ssl_cert_file := '/certs/plant_17.crt',
    ssl_key_file  := '/certs/plant_17.key',
    ssl_ca_file   := '/certs/ca.crt'
);
```

Omitting `ssl_cert_file` / `ssl_key_file` when `disable_ssl := false` raises `MESH_TLS_CONFIG_MISSING`.

## End-to-end OIDC / JWT delegation with `quack-oauth`

1. On the owner (`plant_17`), define `quack_oauth_policies`, create a `quack_oauth_server` secret (note `quack_oauth` requires `https://` for non-localhost `jwks_uri`), and start the node with `auth_mode := 'quack_oauth'`:

```sql
-- check:multi-node
LOAD quack_oauth;

CREATE TABLE main.quack_oauth_policies (
    priority INTEGER NOT NULL,
    subject VARCHAR,
    any_scope VARCHAR[],
    actions VARCHAR[],
    object_pattern VARCHAR,
    allow BOOLEAN NOT NULL
);

INSERT INTO main.quack_oauth_policies VALUES
    (1, NULL, ['email'], ['Scan', 'Update', 'Delete', 'Insert'], 'hr.salaries', false),
    (5, NULL, ['email'], ['Scan'], 'mes.orders', true);

CREATE OR REPLACE SECRET rs (
    TYPE quack_oauth_server,
    issuer 'https://keycloak:8443/realms/quack-test',
    jwks_uri 'https://keycloak:8443/realms/quack-test/protocol/openid-connect/certs',
    policy_table 'main.quack_oauth_policies'
);
SET quack_oauth_server_secret_name = 'rs';

CALL mesh_up(
    node_id   := 'plant_17',
    listen    := 'quack:0.0.0.0:9501',
    advertise := 'quack:plant_17:9501',
    auth_mode := 'quack_oauth'
);
```

   `quack-oauth` refuses every token (`MESH_AUTHN_FAILED: … bound to a non-loopback host`) while the node listens beyond loopback, as here. Protect the link with TLS (above) or `quack-tunnel` first, then confirm it once per process with `SET GLOBAL quack_oauth_trust_plaintext = true;`.

2. On the coordinator (`hub`), set the caller's bearer JWT in `mesh_principal_token` before running queries:

```sql
-- check:multi-node
SET mesh_principal_token = '<oidc_jwt>';
SELECT count(*) FROM plant_17.mes.orders;    -- allowed by policy_table
SELECT count(*) FROM plant_17.hr.salaries;   -- rejected with MESH_AUTHZ_DENIED
```

## Expected-error sanity check (invalid `auth_mode`)

```sql
-- check:expected-error
CALL mesh_up(
    node_id   := 'bad_auth',
    listen    := '',
    advertise := '',
    auth_mode := 'invalid_mode'
);
```
