# Security & Trust Principles

> **What this essay covers:** When a DuckDB instance executes SQL arriving over a network from a peer two hops away, *what actually stops an attacker from reading the bytes, impersonating `hub`, sneaking past a relay, hijacking a first-contact node, abusing a relay's privileges, or running `read_csv('/etc/passwd')`?* This guide builds the `quack-mesh` security model from first principles as **five orthogonal layers**, explaining why each layer exists, what it stops, what it deliberately does *not* stop, and when to tighten it.

If you are looking for step-by-step configuration commands, pair this essay with [Security, TLS & `quack-oauth`](../guides/05-security-tls-and-quack-oauth.md), [Flat-Mesh DNS (Tailscale & K8s)](../guides/07-dns-flat-mesh-tailscale-k8s.md), [`quack-tunnel` & mDNS](../guides/08-quack-tunnel-and-mdns.md), and the [Errors & Troubleshooting](../guides/06-errors-and-troubleshooting.md) catalog. For how peers find each other and route queries across hops, read [Mesh Modes & Discovery Principles](./01-mesh-modes-and-discovery.md) and [Routing, Federated Execution & Failure Semantics](./03-routing-federation-and-failure-semantics.md).

---

## 1. Start From Concrete Threats, Not Checklists

Security designs go wrong when they bolt on a single mechanism ("put a token on the socket" or "turn on TLS") and assume the job is done. In a multi-hop peer-to-peer SQL mesh, **five distinct failure modes** exist, and no single primitive stops all five:

1. **Eavesdropping and active MITM on the wire:** Someone sniffing a WAN link or terminating TCP with a forged certificate reads query results and steals bearer tokens.
2. **Peer impersonation inside the mesh:** A compromised or misconfigured peer sends a query claiming `origin = 'hub'`, or a relay mutates SQL or swaps the source route in transit.
3. **First-contact spoofing:** When two nodes meet *without* a manual pairing ceremony (flat DNS, Tailscale tag discovery, or LAN mDNS), an attacker races to claim the name `plant-17` first.
4. **The confused-deputy problem:** `hub` is trusted as a *node* to reach `plant_17`, so an unprivileged analyst running SQL on `hub` could read sensitive tables on `plant_17` unless *user* identity and authorization survive every hop.
5. **Blast-radius expansion on a compromised request:** Even a legitimately authenticated peer should never be able to call `duckdb_secrets()`, read local files via `read_csv()`, inspect `_quack_mesh.*`, mutate data uninvited, or execute arbitrary multi-statement SQL.

`quack-mesh` addresses these with **five orthogonal layers**. Each layer assumes the one above or below it might be weakened or misconfigured:

```mermaid
flowchart TB
    Req["Inbound remote query<br/>(from peer or relay)"] --> L1
    subgraph Defense["5 Orthogonal Defense-in-Depth Layers"]
        L1["Layer 1: Transport Confidentiality<br/>Link TLS + CA verification (ssl_ca_file)<br/>or WireGuard / SSH tunnel (127.0.0.1 loopback)"]
        L2["Layer 2: Cryptographic Node Identity<br/>Ed25519 envelope signature + canonical bytes<br/>Constant-time token check + route[hop-1] == session.id<br/>Dual-key rotation & signed revocations"]
        L3["Layer 3: Trust Bootstrapping<br/>Paired invites · tofu · dns_txt · oauth · network<br/>Fail-closed MESH_DNS_AUTH_REQUIRED"]
        L4["Layer 4: End-to-End User AuthN & SQL AuthZ<br/>Caller JWT propagated untouched across relays<br/>quack-oauth JWKS check + quack_oauth_policies"]
        L5["Layer 5: Blast-Radius Containment<br/>FROM mesh_exec('&lt;literal&gt;') only · Remote SQL guard<br/>mesh_allow_writes = false · SecretManager redaction"]
    end
    L1 --> L2 --> L3 --> L4 --> L5 --> Exec["Local DuckDB execution<br/>(owner tables only)"]
```

### Threat-to-layer matrix

| Threat | Layer(s) that stop it | Error / signal on rejection | What it does *not* stop |
|---|---|---|---|
| Passive sniffing / rogue TLS cert on WAN | **Layer 1** (Link TLS + `ssl_ca_file`) | TLS handshake failure | A legitimate peer lying about `origin` or running unauthorized SQL |
| Shared-token holder spoofing `origin = 'hub'` | **Layer 2** (Ed25519 envelope + `route[hop-1]`) | `MESH_BAD_SIGNATURE` / authz `false` | First-contact impersonation of an unknown peer in `tofu` mode |
| Relay mutating `sql`, `route`, `principal`, or `deadline_ms` | **Layer 2** (canonical Ed25519 sig excludes only `hop` & `sig`) | `MESH_BAD_SIGNATURE` | A relay dropping chunks or observing plaintext columns in transit |
| Stolen key or decommissioned plant node | **Layer 2** (`mesh_revoke()` / `mesh_rotate_key()`) | `MESH_REVOKED` / `MESH_BAD_SIGNATURE` | Past reads before revocation took effect |
| Attacker answering first on DNS/mDNS/cluster token | **Layer 3** (`dns_txt` or paired invites; `tofu` pins after 1st contact) | `MESH_BAD_SIGNATURE` / `MESH_DNS_AUTH_REQUIRED` | Compromised authoritative DNS zone (if using `dns_txt` without DNSSEC) |
| Low-privilege analyst abusing a trusted relay | **Layer 4** (`quack-oauth` JWT + `quack_oauth_policies`) | `MESH_AUTHN_FAILED` / `MESH_AUTHZ_DENIED` | Overly permissive policy rows granted by the owner admin |
| Prompt-injected / malicious remote SQL reading local files or `_quack_mesh.*` | **Layer 5** (SQL parser guard + `mesh_exec` literal lock) | `MESH_AUTHZ_DENIED` / `MESH_WRITE_DENIED` | Access to normal user tables permitted by the active auth mode |

---

## 2. Layer 1: Transport Confidentiality (Link TLS, WireGuard & SSH)

### The problem it solves

Quack runs over HTTP/TCP. Without an encrypted channel, every query string, streamed result chunk, `quack_oauth` bearer JWT, and link token crosses the network in cleartext. An active man-in-the-middle (MITM) can intercept traffic, inject rows, or replay session tokens.

### How it works in `quack-mesh`

There are two valid ways to encrypt a link in `quack-mesh`, and both enforce **server identity verification** on the transport rather than blindly trusting whoever answers on TCP port `19495`:

1. **Direct Link TLS (for WAN / routed LAN links):** Configured via `ssl_cert_file`, `ssl_key_file`, and `ssl_ca_file` on `CALL mesh_up(...)` with `disable_ssl := false`. When `ssl_ca_file` is set, `quack-mesh` executes `SET GLOBAL ca_cert_file = '<path>'; SET GLOBAL enable_server_cert_verification = true;` and exports `SSL_CERT_FILE` / `CURL_CA_BUNDLE` in-process. A peer presenting a certificate signed by a rogue or unknown CA fails the TLS handshake before a single envelope byte is parsed.
2. **Overlay Tunnel Transport (WireGuard / SSH via `quack-tunnel`):** When a link traverses a managed tunnel (`via_tunnel`), the remote peer's listener is bound to an encrypted overlay (`tsnet` WireGuard, NetBird, or OpenSSH `-L`/`-R`), and the local DuckDB client connects strictly to a **loopback forward** on `127.0.0.1:<ephemeral_port>`.

### Why per-link `disable_ssl` is safe for tunnels — and dangerous otherwise

A common mistake in distributed systems is treating TLS as a single global boolean: if one peer lives behind an SSH bastion forward, operators turn off TLS *globally*, exposing every direct WAN link in the process.

`quack-mesh` avoids that trap with `EffectiveLinkDisableSsl(state, link)` in `src/include/quack_mesh/mesh_state.hpp`:

- If `!link.via_tunnel.empty()`, `EffectiveLinkDisableSsl` **forces `disable_ssl = true` for that link only**, because the Quack hop terminates on `127.0.0.1` inside the same host and the network hop is already encrypted and authenticated by WireGuard or SSH.
- Otherwise, it honors `link.has_disable_ssl_override ? link.disable_ssl : state.disable_ssl`.

> **Invariant — Never weaken direct WAN links to accommodate a tunneled peer.** A global `disable_ssl := false` with `ssl_ca_file` stays strictly enforced on every non-tunneled link, while tunneled `127.0.0.1` forwards skip redundant double-TLS without opening a cleartext socket on any external interface.

### Why not rely on TLS alone?

Transport encryption ends at every **TCP hop**. In a 2-hop chain (`hub` → `region` → `plant_17`), TLS authenticates `hub` to `region` and `region` to `plant_17`. It tells `plant_17` **nothing** about whether `hub` actually sent the query, whether `region` rewrote the `WHERE` clause, or whether the end user on `hub` is allowed to read `mes.orders`. That requires Layers 2 and 4.

---

## 3. Layer 2: Cryptographic Node Identity (Ed25519 Envelopes, Link-Caller Binding & Rotation)

### Why a shared token alone fails

Suppose every node in a plant shares a single secret token (or even per-link bearer tokens). A peer that holds a valid token can open a Quack session and send a query claiming:

```text
origin = "hub", sql = "SELECT * FROM payroll"
```

If the receiver checks only the bearer token, any compromised peer — or any intermediate relay — can impersonate `hub` or silently alter the SQL statement in transit. Bearer tokens prove *possession of a link secret on one TCP connection*; they do **not** prove *who authored the query* or *that it arrived unmodified*.

### Canonical signed envelopes

Every mesh RPC (`QUERY`, `WRITE`, `WRITE_STAGE`, `WRITE_COMMIT`, `TX_BEGIN`, `TX_COMMIT`, `TX_ROLLBACK`, `CATALOG`, `STATS`, `LSDB_DELTA`, `TRACE`, `PING`, `PAIR_HELLO`, `PAIR_STATUS`) travels inside a versioned, base64url-encoded JSON envelope (`src/core/envelope.cpp`).

Every field **except `hop` and `sig`** participates in the canonical Ed25519 signing payload (serialized with alphabetically sorted keys by `nlohmann::json`):

```text
Canonical signed bytes (all fields except hop & sig):
  { "batch": ..., "deadline_ms": ..., "kind": ..., "origin": "...",
    ["origin_pubkey": "...",]   // included only when non-empty (flat-mesh first contact)
    "principal": "...", "qid": "...", "route": ["hub", "region", "plant_17"],
    "schema_hash": "...", "sql": "...",
    ["tx_id": "...",]           // included when non-empty (explicit RYOW transactions)
    ["tz": "...",]              // included when non-empty (session timezone)
    "v": 1 }

Appended outside signature (mutated/checked per hop):
  "hop": 1,                     // incremented at each relay hop
  "sig": "<ed25519-base64url>"  // detached signature by origin's private key
```

Look closely at what that design buys you:

- **End-to-end integrity across relays:** `region` *must* increment `hop` from `1` to `2` when forwarding from `hub` to `plant_17`. Because `hop` is excluded from the signature, `region` can forward the envelope **without possessing `hub`'s private key**. Because `sql`, `route`, `origin`, `principal`, `deadline_ms`, `schema_hash`, `qid`, `kind`, `origin_pubkey`, `tx_id`, and `tz` *are* signed, `region` cannot alter a single character of any of them without breaking `sig` (`MESH_BAD_SIGNATURE`). For explicit transactions, `TX_COMMIT` additionally signs the canonical SHA-256 write-set manifest in `sql`, preventing a relay from dropping a write and forging a partial commit (`MESH_TX_MANIFEST_MISMATCH`), and the owner binds every `tx_id` to its originating node (and OAuth principal when active).
- **Loop and misrouting bounds:** Every receiver verifies `route[hop] == self_id` (else `MESH_MISROUTED`), checks that `self_id` did not appear in `route[0..hop-1]` (else `MESH_LOOP`), enforces `max_hops` (default `8`, else `MESH_TTL_EXCEEDED`), and checks `deadline_ms` (else `MESH_DEADLINE`).

### Link-caller binding (`route[hop - 1] == session.id`)

Signing alone still leaves a subtle question: *what if a compromised node `mallory` copies a valid signed envelope originally sent by `hub` and injects it over `mallory`'s own link?*

`quack-mesh` closes that gap in two hooks executed before `mesh_exec` ever binds:

1. **Authentication (`CheckTokenScalarFun`):** Compares the incoming Quack bearer token using **constant-time comparison** (`quack_mesh::ConstantTimeEquals`) to defeat timing side-channels against:
   - active non-revoked peer links (`link.inbound_token` → session kind `LINK`, `session.id = link.peer_id`),
   - active non-expired invite nonces (`inv.secret_nonce` → session kind `INVITE`, restricted strictly to `PAIR_HELLO` / `PAIR_STATUS`), or
   - flat-discovery admission (`cluster_token` → session kind `CLUSTER`, `session.id = "__cluster_tok__"`; tokenless `oauth`/`dns_txt`/`network` → session kind `CLUSTER`, `session.id = "__cluster_open__"`).
2. **Authorization (`CheckAuthorizationScalarFun`):** Parses the SQL strictly as `SELECT ... FROM mesh_exec('<literal>')`, decodes the envelope, and enforces:
   - **`LINK` sessions:** `env.hop >= 1 && env.hop < env.route.size() && env.route[env.hop - 1] == session.id`. The **authenticated previous hop** on the wire *must* match the previous hop declared in the origin-signed `route`. `mallory` cannot replay `hub`'s envelope unless `hub` genuinely routed it through `mallory`.
   - **`CLUSTER` sessions:** Strictly confined to **direct 1-hop calls**: `env.hop == 1 && env.route.size() == 2 && env.route[0] == env.origin && env.route[1] == self_id`. A flat-mesh peer can never use a `CLUSTER` admission to relay through you to a third node. Pooled `ATTACH (TYPE quack)` catalog-introspection is permitted for `CLUSTER` sessions only when the session authenticated with `cluster_token` (`"__cluster_tok__"`), `dns_trust = 'tofu'`, no `host_execution_binder` is installed, and `revocations` is empty; changing `cluster_token` or `dns_trust` invalidates cached `CLUSTER` sessions. **Operational note:** Because `cluster_token` is a shared secret rather than a per-node identity, revoking a flat-mesh node that used a shared `cluster_token` also requires rotating `cluster_token` on the remaining nodes (envelope-level `MESH_REVOKED` blocks all `mesh_exec` RPCs immediately, and pooled `CLUSTER` introspection automatically closes as soon as any revocation exists).
   - **`INVITE` sessions:** Strictly limited to `PAIR_HELLO` and `PAIR_STATUS`. An invite nonce can never execute `QUERY`, `CATALOG`, or `WRITE`.

> **Invariant — Identity is bound to both the message and the wire.** Even with a valid Ed25519 signature, an envelope is rejected unless the authenticated caller on the TCP socket is the exact previous hop listed inside that signed `route`.

### Zero-downtime key rotation (`mesh_rotate_key()`)

If operators had to wipe and re-pair every peer whenever rotating keys, nobody would rotate keys. `CALL mesh_rotate_key()` generates a fresh Ed25519 keypair and signs a **dual-key rotation proof** using the *old* private key over the canonical payload:

```text
"rotate|<node_id>|<new_pubkey_b64>"
```

That proof (`key_rotation_sig`) is stored in `_quack_mesh.config`, persisted alongside the new private key in `quack_mesh_identity`, and gossiped via the node's signed LSA. Peers accept both the new key and `prev_pubkey_b64` during a **24-hour grace window** (`kKeyRotationGraceMs = 24 * 60 * 60 * 1000`), avoiding mid-flight drops while keys roll out.

### Fail-closed signed revocations (`mesh_revoke()`)

`CALL mesh_revoke('<node_id>', ...)` is enforced **locally** on the node where it runs (recording the peer and its public key in `_quack_mesh.revocations`, `state.revocations`, and `state.revoked_pubkeys`, and purging its link/LSA/sessions). Because no separate revocation-authority role exists in the current schema, operators must run `mesh_revoke` on each node that needs to enforce an administrative revocation.

When receiving gossiped `RevocationRecord` entries, a receiver verifies the issuer's Ed25519 signature against the known issuer public key and enforces strict revocation authority: only **local administrative revocations** (`issuer_id == local node_id`) and **self-revocations** (`issuer_id == revoked_node_id`, with non-empty `revoked_pubkey == issuer_pub`) are accepted. Cross-node revocations by unrelated peers are rejected fail-closed. For unpinned (LSDB-only) self-revocations, only the compromised `revoked_pubkey` is blacklisted (not the unpinned `node_id`), preventing fake-vouch permanent `node_id` bans.

Similarly, `MergeLsdbSyncJson` admits LSAs for unknown nodes only when transitively vouched for (within `kDefaultMaxHops` from pinned direct links) by trusted peers' signed link adjacencies. If any trusted voucher specifies a non-empty `pubkey`, empty vouches cannot bypass it and conflicting pubkeys fail closed; key continuity, no rotation from/to revoked keys, and the bounded `kMaxLsdbEntries` cap for unknown/gossiped admissions (pinned direct links are never crowded out) are strictly enforced. Arbitrary unlinked self-signed LSAs and disconnected fake cycles are dropped.

Revocation checks fail closed on **every path**:
- `CheckTokenScalarFun` refuses inbound tokens belonging to a revoked `peer_id` or `pubkey`.
- `CheckAuthorizationScalarFun` invalidates any cached `LINK` session immediately upon revocation.
- `VerifyOriginForMeshExec` and `VerifyDnsTxtOrigin` reject both `env.origin` and `env.origin_pubkey` with `MESH_REVOKED` — even if DNS/mDNS still serves the old key.
- Forwarding refuses to send to a revoked next hop with `MESH_REVOKED`, and route search skips nodes whose `node_id` or `pubkey` is revoked.

### Why not mutual TLS (mTLS) instead of Ed25519 envelopes?

mTLS authenticates *adjacent sockets*, not *end-to-end origins across 3 hops*. Running Ed25519 envelopes inside Quack lets `quack-mesh` reuse unmodified DuckDB `2.0.1` + `quack` TLS sockets, run cleanly behind WireGuard/SSH tunnels (`disable_ssl = true` on `127.0.0.1`), and preserve cryptographic origin integrity across arbitrary relay chains without requiring every plant engineer to run an X.509 CA just to sign a query envelope.

---

## 4. Layer 3: Trust Bootstrapping — Paired Invites vs. `tofu` vs. `dns_txt` vs. `oauth` vs. `network`

### The hardest moment in any distributed system

Once node A already knows node B's Ed25519 public key, Layer 2 makes impersonation cryptographically infeasible. The hard question is **minute zero**:

> *How does node A know that the public key arriving from `plant-17` on the very first packet actually belongs to `plant-17` — and not to someone else on the same DNS domain, WireGuard net, or Wi-Fi LAN?*

There is no single answer for every network, so `quack-mesh` makes the trust model **explicit** and **fails closed** when you forget to pick one.

### Fail-closed by default: `MESH_DNS_AUTH_REQUIRED`

Whenever any flat-discovery mode is enabled (`dns_domain`, `tunnel_secret`, or `mdns := true`), `ValidateFlatDnsTrust()` (`src/control/control_functions.cpp`) evaluates `dns_trust`:

- If `dns_trust` is omitted (or `'auto'`):
  - `auth_mode := 'quack_oauth'` selects **`'oauth'`**.
  - A non-empty `cluster_token` selects **`'tofu'`**.
  - Otherwise, `CALL mesh_up(...)` **refuses to start** with:
    `MESH_DNS_AUTH_REQUIRED: <mode> requires auth_mode := 'quack_oauth', cluster_token := '...', dns_trust := 'dns_txt', or explicit dns_trust := 'network'`.
- Explicit `dns_trust := 'tofu'` without `cluster_token` fails with `MESH_DNS_AUTH_REQUIRED`.
- Explicit `dns_trust := 'oauth'` without `auth_mode := 'quack_oauth'` fails with `MESH_DNS_AUTH_REQUIRED`.

You can never accidentally stand up an unauthenticated flat mesh.

---

### Deep Dive: What Is TOFU ("Trust On First Use") — and Why Does It Exist?

**TOFU** stands for **Trust On First Use**. If you have ever run `ssh user@new-server` and seen:

```text
The authenticity of host 'new-server' can't be established.
ED25519 key fingerprint is SHA256:...
Are you sure you want to continue connecting?
```

— you have already used TOFU. SSH stores that server's public key in `~/.ssh/known_hosts` the *first* time you connect. From the second connection onward, if a different key claims to be `new-server`, SSH aborts loudly with `REMOTE HOST IDENTIFICATION HAS CHANGED`.

#### Why does TOFU exist?

The alternative to TOFU is **pre-distributing every node's public key out-of-band** before nodes can talk: running a PKI, manually pairing every pair of nodes with `mesh_invite`/`mesh_join`, or managing `_quack-mesh.<node>` DNS TXT records for every ephemeral pod. On a small private Tailscale network, a lab LAN, or a team cluster with a shared `cluster_token`, requiring full out-of-band key provisioning kills zero-config usability — so operators either give up or turn off verification altogether.

TOFU is the pragmatic middle ground between "zero key verification" and "full PKI / manual pairing":

1. **Before first contact (admission gate):** In `quack-mesh`, `dns_trust := 'tofu'` **requires `cluster_token`**. An arbitrary stranger who cannot present the shared `cluster_token` (checked in constant time by `CheckTokenScalarFun`) cannot even trigger key pinning.
2. **On first contact (pinning):** When an unknown 1-hop peer `plant-17` connects with a valid `cluster_token`, its envelope carries `env.origin_pubkey` inside the signed canonical bytes. The receiver (`VerifyOriginForMeshExec`):
   - checks `env.origin` is not revoked and `env.origin_pubkey` is not in `state.revoked_pubkeys`,
   - if `dns_domain` is set, verifies that `env.origin` is a valid RFC 1123 label and actually resolves via DNS `A`/`AAAA` in `dns_domain`,
   - verifies the Ed25519 envelope signature against `env.origin_pubkey`, and
   - calls `PinFlatDnsOriginLink(...)` to **pin** `(origin, origin_pubkey)` into `state.links` and the persistent `_quack_mesh.links` table (the SQL equivalent of `~/.ssh/known_hosts`).
3. **On every subsequent contact:** The receiver looks up `plant-17`'s **pinned** key from `_quack_mesh.links` (not the `origin_pubkey` claimed on the wire!). If an attacker — even one who later steals `cluster_token` — sends a packet claiming `origin = 'plant-17'` signed with a different key, signature verification fails immediately with **`MESH_BAD_SIGNATURE`**.

```mermaid
sequenceDiagram
    participant P as plant-17 (new peer)
    participant H as hub (_quack_mesh.links)

    Note over P,H: First contact (TOFU window)
    P->>H: cluster_token + signed envelope<br/>(origin='plant-17', origin_pubkey=K_real)
    H->>H: ConstantTimeEquals(cluster_token)<br/>Check DNS resolution (if dns_domain)<br/>Verify Ed25519 sig with K_real
    H->>H: Pin ('plant-17' -> K_real) in _quack_mesh.links

    Note over P,H: Subsequent contact (attacker has cluster_token!)
    actor M as Attacker (K_evil)
    M->>H: cluster_token + signed envelope<br/>(origin='plant-17', origin_pubkey=K_evil)
    H->>H: Ignores K_evil; checks pinned K_real
    H--xM: MESH_BAD_SIGNATURE (rejected!)
```

#### What TOFU does *not* stop (explicit trade-offs)

1. **The first-contact window:** If an active attacker *already* holds `cluster_token` **and** races the real `plant-17` to send the very first packet to `hub`, `hub` will pin the attacker's key instead. (This is the exact same trade-off as SSH's first `ssh` connection.)
2. **Legitimate key wipes / rebuilds:** If `plant-17` is destroyed and re-created with a fresh database and new Ed25519 keypair *without* calling `mesh_rotate_key()`, `hub` still holds the old pin and **refuses** the rebuilt node with `MESH_BAD_SIGNATURE`. That is intentional — a silent key change looks identical to an impersonation attack. To accept the rebuilt node, an operator must explicitly drop the old pin on `hub` (`CALL mesh_link_drop('plant-17')`) or rotate properly via `CALL mesh_rotate_key()` when preserving the old identity.
3. **Name collisions in `quack_mesh_peer` secrets:** To prevent a node named `plant-17` from colliding with `plant_17` inside DuckDB `SecretManager` names, `SanitizeIdentifierSuffix()` appends `_h<8-hex-sha256>` whenever the raw ID contains characters outside `[a-z0-9_]`.

#### When to upgrade beyond TOFU

Use **`dns_trust := 'tofu'`** when you have a trusted private network (Tailscale, office LAN, Kubernetes namespace) plus a shared `cluster_token`, and want zero-ceremony onboarding with strong post-first-contact pinning. Upgrade to:

- **`dns_trust := 'dns_txt'`** when you want **zero TOFU window** and can publish node public keys in DNS TXT (or rely on LAN mDNS TXT announcements).
- **Paired invites (`mesh_invite` / `mesh_join`)** when crossing untrusted/firewalled networks or needing explicit human approval (`mesh_pending()` → `CALL mesh_approve(...)`) and multi-hop relays.
- **`auth_mode := 'quack_oauth'`** whenever multiple human users or services share nodes and need per-user JWT identity + table/column SQL policies (Layer 4).

---

### Comparing all five trust modes

| Trust mode | Requires | First-contact key source | Eliminates TOFU window? | Multi-hop relays? | Typical environment |
|---|---|---|---|---|---|
| **Paired invites** (`mesh_invite`/`mesh_join`) | Ed25519 signed `qmesh-join-v1-...` token (+ optional `mesh_approve`) | Signed invite + handshake (`PAIR_HELLO`/`PAIR_STATUS`) | **Yes** | **Yes** (5 s LSDB gossip) | Firewalled OT/IT chains (`hub` → `region` → `plant_17`) |
| **`tofu`** | `cluster_token := '...'` | `env.origin_pubkey` pinned into `_quack_mesh.links` on first verified contact | No (requires `cluster_token` on 1st contact) | 1-hop `CLUSTER` | Small private Tailscale/LAN/K8s teams |
| **`dns_txt`** | Authoritative DNS TXT or LAN mDNS TXT record | Live cached `_quack-mesh.<node>.<domain> TXT "v=1;pk=<43-char-b64url>"` (or mDNS `TXT` record) | **Yes** | 1-hop `CLUSTER` | Automated K8s / CoreDNS / Tailscale with published keys |
| **`oauth`** | `auth_mode := 'quack_oauth'` + valid OIDC JWT | Verified *after* JWT AuthN succeeds (`maybe_pin_after_oauth`) | Mitigated (unauthenticated callers cannot pin keys) | 1-hop `CLUSTER` (or paired relays with JWT) | Multi-user enterprise analytics with Keycloak/Entra/Okta |
| **`network`** | Explicit opt-in `dns_trust := 'network'` | `env.origin_pubkey` pinned on first contact (no `cluster_token`) | No — delegates admission to WireGuard ACL / private VLAN | 1-hop `CLUSTER` | Air-gapped VLANs or strict WireGuard ACLs where operators explicitly own admission |

#### How `dns_txt` and mDNS TXT verification work

In `dns_trust := 'dns_txt'`, `VerifyDnsTxtOrigin()` (`src/exec/mesh_exec.cpp`) never trusts `env.origin_pubkey` from the incoming packet:

1. **DNS TXT lookup (when `dns_domain` is set):** Queries `_quack-mesh.<origin>.<dns_domain>` and parses each record strictly against `v=1;pk=<43-char-canonical-unpadded-base64url>` (`ParseDnsTxtPubkeyRecord()` in `src/core/dns_naming.cpp`). Wrong length, padding characters, or non-canonical encodings are rejected.
2. **mDNS TXT fallback (when no DNS record was checked and `mdns := true`):** Calls `mdns_svc->ResolvePeer(env.origin, peer_rec, 600)` and verifies `env` against the peer's announced `rec.pubkey` in `_quack-mesh._tcp.local` TXT records.
3. **Revocation + Ed25519 check:** Checks `state.revoked_pubkeys` (throwing `MESH_REVOKED` if revoked), then verifies the envelope signature against the TXT-sourced public key. Missing, malformed, or mismatched TXT records fail closed with `MESH_BAD_SIGNATURE`.

Note the honest boundary of mDNS TXT: on an open local L2 network, anyone on the same Wi-Fi/VLAN can multicast a spoofed `_quack-mesh._tcp.local` TXT announcement. That is why `mdns := true` still requires `cluster_token` (`tofu`), `quack_oauth`, or explicit `dns_trust := 'network'` — DNS TXT over a *controlled authoritative DNS server* eliminates the TOFU window, whereas mDNS TXT alone is only as trustworthy as the L2 segment.

#### Why `network` requires explicit opt-in

Saying `dns_trust := 'network'` means: *"I acknowledge that no `cluster_token` and no OIDC token gates socket admission; my WireGuard ACL, Kubernetes NetworkPolicy, or physically isolated VLAN decides who can reach port `19495`."* Making it an explicit opt-in guarantees nobody gets `network` trust by omission.

---

## 5. Layer 4: End-to-End User AuthN & SQL AuthZ via `quack-oauth`

### The confused-deputy problem in multi-hop meshes

Layers 1–3 authenticate **machines** (`hub`, `region`, `plant_17`). They say nothing about the **human or service** sitting at the keyboard on `hub`.

Without Layer 4, a multi-hop mesh becomes a textbook **confused deputy**:

- `alice` (intern, allowed to read aggregated KPIs only) connects to `hub`.
- `hub` (trusted *node*) forwards `alice`'s query through `region` to `plant_17`.
- `plant_17` sees a valid TLS socket, valid link token, and valid Ed25519 signature from `hub` — so it executes `SELECT * FROM hr.salaries` on `alice`'s behalf.

`plant_17` checked *which machine asked*, not *which user asked*.

```mermaid
sequenceDiagram
    actor A as Alice (OIDC JWT)
    participant H as hub (coordinator)
    participant R as region (relay)
    participant P as plant_17 (owner)

    A->>H: SET mesh_principal_token = '<JWT>';<br/>SELECT ... FROM plant_17.mes.orders
    H->>R: Signed envelope<br/>(origin='hub', principal='<JWT>', route=[hub,region,plant_17], hop=1)
    Note over R: Relay cannot tamper with<br/>principal or sql (signed by hub).<br/>Increments hop=2 only.
    R->>P: Signed envelope<br/>(origin='hub', principal='<JWT>', route=[hub,region,plant_17], hop=2)
    P->>P: 1. Verify hub Ed25519 sig & route[1]=='region'<br/>2. quack_oauth_authorize_sql(principal, sql)<br/>   [JWKS, exp, iss, aud, AST AuthZ, audit log]<br/>3. Only now run query (or pin key in oauth flat-DNS!)
```

### How `quack-mesh` propagates and enforces user identity

1. **Session-scoped caller token:** The caller sets `SET mesh_principal_token = '<jwt>';` on their DuckDB session. `quack-mesh` explicitly registers `reject_global_scope` (`src/exec/mesh_exec.cpp`) so `SET GLOBAL mesh_principal_token` is **refused** — one user's bearer JWT can never leak into another user's session.
2. **Signed end-to-end propagation:** An RAII `ScopedMeshPrincipalToken` places the caller's JWT into the envelope's `principal` field. Because `principal` is inside the canonical Ed25519 signed payload, no relay can strip, swap, or forge it in transit. It is signed, not encrypted: every relay and the owner on the route see the bearer token.
3. **Fail-closed verification on the owner (`src/auth/mesh_auth_bridge.cpp`):**
   - **Data & write envelopes (`QUERY`, `WRITE`, `WRITE_STAGE`, `WRITE_COMMIT`):** Whenever `auth_mode == 'quack_oauth'`, the owner delegates directly to `quack_oauth_authorize_sql(principal, sql)` — statelessly validating the JWT (`authn:*` → `MESH_AUTHN_FAILED`), inspecting the SQL AST, evaluating `main.quack_oauth_policies` (or the configured policy table / default scope policy; `authz:*` → `MESH_AUTHZ_DENIED`), and emitting the official `authz_allow` / `authz_deny` / `token_rejected` event into DuckDB's logger and the configured `audit_table` without mutating `session_principals`.
   - **Catalog & metadata envelopes (`CATALOG`, `STATS`):** Whenever `auth_mode == 'quack_oauth'`, `quack_oauth_authorize_sql(principal, NULL)` enforces stateless JWT authentication fail-closed before returning schema or row-count metadata. No table policy applies here, so in this mode `STATS` leaves out column values (min/max, string bounds) and the coordinator does not prune shards by them.
   - **Control envelopes (`PING`, `LSDB_DELTA`, `TRACE`):** On flat-discovery nodes using `dns_trust := 'oauth'` (for non-paired peers), `require_oauth_for_control` ensures even control probes must present a valid JWT — closing the unauthenticated-probe gap.
   - **Pinning *after* JWT verification:** In `dns_trust := 'oauth'`, `maybe_pin_after_oauth()` defers TOFU pinning of an unknown 1-hop peer's public key until **after** `VerifyAndAuthorizeOAuthEnvelope` succeeds. An unauthenticated scanner can never pollute `_quack_mesh.links`.

> **Deep dive into JWT verification & policy design:** `quack-mesh` intentionally delegates cryptography, JWKS caching, algorithm-confusion defense (`alg: none`, `HS*` vs. `RS*`), RSA/EC/Ed25519 key gating, and SQL policy evaluation to [`quack-oauth`](https://github.com/DataZooDE/quack-oauth). Read **`quack-oauth`'s [Security Principles background guide](https://github.com/DataZooDE/quack-oauth/blob/main/docs/background/01-oauth-security-principles.md)** (in `DataZooDE/quack-oauth`, `docs/background/01-oauth-security-principles.md`) for how those guarantees are implemented.

---

## 6. Layer 5: Blast-Radius Containment

Even if an attacker somehow clears Layers 1–4 — or a well-meaning user submits a buggy query — the receiving DuckDB instance aggressively constrains what remote SQL can touch.

### Strict inbound query shape (`ExtractMeshExecWireArg`)

An authenticated peer session (`LINK`, `INVITE`, or `CLUSTER`) **cannot** run arbitrary SQL on your Quack listener. `CheckAuthorizationScalarFun` parses the incoming statement and accepts **only** a single, plain:

```sql
-- check:synopsis
SELECT * FROM mesh_exec('<base64url-envelope>');
```

CTEs, `WHERE`, `HAVING`, `QUALIFY`, `SAMPLE`, `GROUP BY`, `ORDER BY`/`LIMIT` modifiers, expressions in the select list, multi-statement batches, and non-literal arguments are all **rejected before binding**.

**Narrow `ATTACH (TYPE quack)` catalog-introspection boundary & automatic pool opt-out:** To support persistent TCP keep-alive pooling without changing upstream `quack`, `CheckAuthorizationImpl` allows **only** the two exact whitespace-normalized read-only catalog-introspection queries issued by `ATTACH ... (TYPE quack)` (`duckdb_schemas()` tree and `duckdb_tables() UNION ALL duckdb_views()`), and **strictly excludes** `auth_mode = 'quack_oauth'` (zero pre-JWT schema leakage), `INVITE` sessions, listeners with an installed `host_execution_binder`, and any `CLUSTER` session that is not `cluster_token`-verified under `dns_trust = 'tofu'` with an empty revocation list (so `dns_txt`, `network`, tokenless `CLUSTER` sessions, and clusters with revocations fall back automatically to ephemeral `quack_query`). On the outbound side, `MeshTransportPool` automatically declines pooling and falls back to ephemeral `quack_query` whenever `auth_mode = 'quack_oauth'`, `enable_external_access = false`, `host_connection_marker` is installed, `ssl_ca_file` / `ca_cert_file` / `http_proxy` / non-default `enable_server_cert_verification` is configured, or an operator `TYPE quack` secret sets `ssl_fingerprint`, `extra_http_headers`, or custom TLS fields.

### Remote SQL guard (`CheckRemoteSql`)

The owner parses the SQL inside a decoded envelope and checks the syntax tree on the connection that then executes it (`src/exec/mesh_exec.cpp`). The check is an allowlist, so a construct it does not know is refused with `MESH_AUTHZ_DENIED`:

- **Statements:** `QUERY` is a single `SELECT`, and every CTE and subquery in it must be a `SELECT` too (DuckDB also accepts `INSERT`, `UPDATE` and `DELETE` as a CTE body). `WRITE` and `WRITE_COMMIT` are `INSERT`, `UPDATE`, `DELETE` or `CREATE TABLE`; `WRITE_STAGE` may only create and fill its own `mesh_tmp.q_<sanitized_qid>` table. A statement with more than 1000 nested levels is refused.
- **Tables:** each name must resolve to a CTE in scope or to a user table or view in the default database or `state_catalog`. Internal schemas and views (`_quack_mesh`, `mesh_tmp`, `information_schema`, `pg_catalog`, `duckdb_*`, …), other attached databases, and names that match nothing are refused. The last rule is what stops `FROM '/etc/passwd.csv'` and `FROM 'http://…'`. Internal schemas also look missing to the `schema_hash` check, which runs before the SQL. To serve a file or another database, create a view over it on the owner.
- **`FROM` clause:** tables, joins, subqueries, `VALUES`, and the table functions `range`, `generate_series`, `unnest`, `json_each` and `json_tree`. All other table functions, `PIVOT`, `SHOW`, `DESCRIBE` and `SUMMARIZE` are refused.
- **Scalar functions:** `mesh_*` (except `mesh_bloom_contains`, needed for Bloom semi-joins), `quack_*`, `tunnel_*`, `http_*`, `getenv`, `current_setting`, `nextval`, `setval`, `write_log` and `json_serialize_plan` are refused. This is the one denylist: an extension or macro on the owner that adds a scalar function with side effects makes it callable by peers.

### Deny-by-default remote writes (`mesh_allow_writes = false`)

In `mesh_key` mode (when `quack-oauth` policies are not active), remote writes are **disabled by default**. Any remote `INSERT`, `UPDATE`, `DELETE`, or `CTAS` fails with:

`MESH_WRITE_DENIED(<node>): remote writes are disabled by default in mesh_key mode; run SET GLOBAL mesh_allow_writes = true on owner '<node>' to enable`

Notice this flag lives on the **owner** node — a coordinator cannot remotely grant itself write permission.

### `SecretManager` redaction

Private keys and tokens are **never** stored in `_quack_mesh.*` SQL tables. `src/control/sql_state_store.cpp` keeps them in DuckDB's `SecretManager` with explicit `redact_keys` so `FROM duckdb_secrets()` never prints raw secrets:

| Secret type / name | Redacted keys |
|---|---|
| `quack_mesh_identity` | `private_key` |
| `quack_mesh_peer` (`quack_mesh_in_<suffix>`) | `inbound_token`, `outbound_token` |
| `quack_mesh_peer` (`quack_mesh_invite_<suffix>`) | `secret_nonce` |
| `quack_mesh_peer` (`quack_mesh_pending_<suffix>`) | `reverse_link_token`, `peer_link_token` |
| `quack_mesh_peer` (`quack_mesh_cluster_token`) | `cluster_token` |

*(Outbound Quack client credentials live in a separate `TYPE quack` secret `quack_mesh_link_<suffix>`. Back up **both** the database file and `secret_directory` together — losing `quack_mesh_identity` prevents the node from proving its persisted `node_id` on restart.)*

---

## 7. Security Trade-Offs at a Glance: "Why Not Just X?"

- **"Why not run a single global admin password?"** One leaked credential gives any caller full impersonation of every node and write access everywhere. Layer 2 binds identity to per-node Ed25519 keys; Layer 4 scopes every query to a short-lived user JWT.
- **"Why not use `disable_ssl := false` on tunneled `127.0.0.1` forwards too?"** Double-TLS inside WireGuard/SSH forces you to distribute and rotate X.509 certs for ephemeral loopback ports without improving wire security. `EffectiveLinkDisableSsl` keeps TLS strict on direct WAN links while safely skipping it on `127.0.0.1` tunnel endpoints.
- **"Why not silently accept a peer's new key when it reconnects after a wipe?"** Because on the wire, a wiped node presenting a new key is *indistinguishable* from an attacker spoofing that node. Failing closed with `MESH_BAD_SIGNATURE` forces an explicit operator choice (`mesh_rotate_key()` before wipe, or `mesh_link_drop()` after).
- **"Why not run `quack_mesh` control-plane state in a separate hardened daemon?"** A second daemon introduces a second process boundary, a second credential store, a second backup target, and a second attack surface. Keeping non-secret metadata in `_quack_mesh.*` and secrets in DuckDB's `SecretManager` keeps the trust boundary identical to the database itself.

---

## Ready to Configure This?

- **TLS, CA verification & `quack-oauth` walkthrough:** [05 Security, TLS & `quack-oauth`](../guides/05-security-tls-and-quack-oauth.md)
- **Flat-DNS trust modes (`oauth`, `tofu`, `dns_txt`, `network`):** [07 Flat-Mesh DNS Mode (Tailscale & K8s)](../guides/07-dns-flat-mesh-tailscale-k8s.md)
- **Per-link tunnel TLS & mDNS trust:** [08 `quack-tunnel` & Local mDNS Discovery](../guides/08-quack-tunnel-and-mdns.md)
- **Remote write opt-in & single-owner rules:** [03 Writes & Idempotency](../guides/03-writes-and-idempotency.md)
- **Exact `MESH_*` error codes & fixes:** [06 Errors & Troubleshooting](../guides/06-errors-and-troubleshooting.md)
- **Companion background essays:** [01 Mesh Modes & Discovery Principles](./01-mesh-modes-and-discovery.md) · [03 Routing, Federated Execution & Failure Semantics](./03-routing-federation-and-failure-semantics.md)
