# 05 Security, TLS & `quack-oauth` Delegation

`quack_mesh` separates **node-to-node link trust** (Ed25519 keys, signed envelopes/LSAs, link TLS) from **end-user authentication & table authorization** (delegated to [`quack-oauth`](https://github.com/DataZooDE/quack-oauth)).

> **Deep dive:** For the first-principles walkthrough of all five defense-in-depth layers, TOFU, link-caller binding, and the confused-deputy problem, see [Background 02: Security & Trust Principles](../background/02-security-and-trust-principles.md) and [`quack-oauth`'s Security Principles](https://github.com/DataZooDE/quack-oauth/blob/main/docs/background/01-oauth-security-principles.md).

---

## 1. Defense-in-Depth Architecture

| Layer | Mechanism | Guarantees |
|---|---|---|
| **Transport** | Link TLS (`ssl_cert_file`, `ssl_key_file`, `ssl_ca_file`, `disable_ssl := false`) or `quack-tunnel` | Encrypts hop-to-hop traffic and rejects untrusted/rogue server CAs. |
| **Link Admission** | Per-peer `quack` token (`quack_mesh_check_token`) + AST callback (`quack_mesh_check_authorization`) | Peer credentials may call `FROM mesh_exec('<literal>')` **only** (never ad-hoc SQL) and must satisfy `route[hop-1] == session.id`. |
| **Envelope & LSDB Integrity** | Ed25519 signatures on envelopes (excluding `hop`/`sig`), LSAs, `key_rotation_sig`, and `RevocationRecord` | Relays cannot tamper with SQL, routes, or `principal`; unsigned/unknown-issuer revocations fail closed. |
| **Remote SQL Guard** | `CheckRemoteSql` (syntax-tree allowlist on the owner) | Remote SQL may only read or write user tables and views of the default database or `state_catalog`. Files, URLs, internal schemas, other attached databases, unlisted table functions, and control or environment functions are refused with `MESH_AUTHZ_DENIED`. |
| **User AuthN / AuthZ** | `quack-oauth` (`auth_mode := 'quack_oauth'`) | Delegates to `quack_oauth_authorize_sql(token, sql)` for stateless JWT verification, SQL AST AuthZ, `quack_oauth_policies` evaluation, and unified `quack-oauth` audit sink emission (`audit_table` + DuckDB logger) on every `QUERY`, `WRITE`, `CATALOG`, and `STATS` request. |

---

## 2. Enabling Link TLS (`disable_ssl := false`)

Pass `ssl_cert_file`, `ssl_key_file`, and `ssl_ca_file` to `mesh_up(...)`:

```sql
-- check:multi-node
-- On hub:
CALL mesh_up(
    node_id       := 'hub',
    listen        := 'quack:0.0.0.0:19520',
    advertise     := 'quack:hub.internal:19520',
    disable_ssl   := false,
    ssl_cert_file := '/etc/quack_mesh/certs/hub.crt',
    ssl_key_file  := '/etc/quack_mesh/certs/hub.key',
    ssl_ca_file   := '/etc/quack_mesh/certs/ca.crt'
);
```

- Setting `disable_ssl := false` with a non-empty `listen` requires both `ssl_cert_file` and `ssl_key_file` (otherwise `MESH_TLS_CONFIG_MISSING`).
- `ssl_ca_file` configures Quack's `ca_cert_file` and `enable_server_cert_verification = true` (even on client-only nodes with `listen := ''`), rejecting rogue or untrusted certificates.
- TLS flags and file paths are persisted in `_quack_mesh.config`, so zero-arg `CALL mesh_up();` restarts **never** downgrade TLS to plaintext.

---

## 3. End-to-End OIDC / JWT Delegation with `quack-oauth`

### Step 1: Configure `quack_oauth_server` & policies on the owner (`plant_17`)

```sql
-- check:multi-node
LOAD quack_oauth;
LOAD quack_mesh;

CREATE TABLE IF NOT EXISTS main.quack_oauth_policies (
    priority       INTEGER NOT NULL,
    subject        VARCHAR,
    any_scope      VARCHAR[],
    actions        VARCHAR[],
    object_pattern VARCHAR,
    allow          BOOLEAN NOT NULL
);

-- Allow alice to read mes.*, deny hr.salaries (lowest priority number wins first):
INSERT INTO main.quack_oauth_policies VALUES
    (1, 'alice', [], ['Scan', 'Update', 'Delete', 'Insert'], 'hr.salaries', false),
    (5, 'alice', [], ['Scan'], 'mes.*', true);

CREATE PERSISTENT SECRET oauth_srv (
    TYPE                 quack_oauth_server,
    ISSUER               'https://keycloak.internal/realms/quack-test',
    AUDIENCE             'quack-mesh',
    JWKS_URI             'https://keycloak.internal/realms/quack-test/protocol/openid-connect/certs',
    POLICY_TABLE         'main.quack_oauth_policies'
);
SET GLOBAL quack_oauth_server_secret_name = 'oauth_srv';

CALL mesh_up(
    node_id   := 'plant_17',
    listen    := 'quack:0.0.0.0:19503',
    advertise := 'quack:plant17.internal:19503',
    auth_mode := 'quack_oauth'
);
```

> **Listeners beyond loopback:** `quack-oauth` refuses to validate tokens (`MESH_AUTHN_FAILED: … bound to a non-loopback host`) while a `quack` listener is bound to anything but loopback, as in the example above. Tokens travel inside the envelope, which is signed but not encrypted, so first protect the link with TLS (section 2) or `quack-tunnel`. Then confirm it once per owner process with `SET GLOBAL quack_oauth_trust_plaintext = true;`. The mesh never sets this for you, because it applies to every `quack-oauth` user in the process.

### Step 2: Forward the caller's session JWT on the coordinator (`hub`)

```sql
-- check:multi-node
-- Session-scoped (cannot be set globally to prevent cross-session leakage):
SET mesh_principal_token = 'eyJhbGciOiJSUzI1NiIs...';

-- Authorized (200 OK):
SELECT count(*) FROM plant_17.mes.orders;

-- Denied by owner policy -> MESH_AUTHZ_DENIED:
SELECT count(*) FROM plant_17.hr.salaries;
```

- Missing, expired, or tampered JWTs fail closed on `QUERY`, `WRITE`, `CATALOG`, and `STATS` with `MESH_AUTHN_FAILED` (and never poison healthy relay links).
- Every remote decision is evaluated via `quack_oauth_authorize_sql(token, sql_or_null)`, which reuses `quack-oauth`'s decision cache and emits official `authz_allow`, `authz_deny`, `token_verified`, and `token_rejected` events into DuckDB's logger and the configured `audit_table` (on the `quack_oauth_server` secret) without mutating `session_principals`.
- `mesh_principal_token` is **session-scoped** (`SET mesh_principal_token = '...'`); `SET GLOBAL mesh_principal_token = '...'` is rejected.

---

## 4. `mesh_key` Fallback Mode (IdP-less Dev/Internal Meshes)

When `auth_mode = 'mesh_key'` (default), the owner trusts the verified Ed25519 envelope origin and enforces:
- Reads allowed on non-internal tables.
- Remote writes **denied by default** (`mesh_allow_writes = false` → `MESH_WRITE_DENIED`) unless explicitly enabled on the owner with `SET GLOBAL mesh_allow_writes = true`.

Next: [06 Errors & Troubleshooting](06-errors-and-troubleshooting.md).
