# Mesh Modes & Discovery Principles

> **What this essay covers:** Before a DuckDB instance can ship a single SQL fragment to another node, it has to answer a deceptively simple question: *where is that peer, what port is it listening on, and how do I know it is actually the peer I meant?* This guide walks through the four discovery planes supported by `quack_mesh`, why there is no single "one-size-fits-all" discovery mechanism, and why custom gossip is deliberately turned **off** everywhere a better plane already exists.

If you are looking for step-by-step setup recipes, start with the operational guides: [Getting Started](../guides/01-getting-started.md), [Flat-Mesh DNS (Tailscale & Kubernetes)](../guides/07-dns-flat-mesh-tailscale-k8s.md), and [`quack-tunnel` & mDNS](../guides/08-quack-tunnel-and-mdns.md). For cryptographic identity, TOFU, and `quack-oauth`, read [Security & Trust Principles](./02-security-and-trust-principles.md).

---

## 1. The Fundamental Problem

Distributed databases usually solve discovery by introducing a **central control plane**: a coordinator service, Raft cluster, or metadata registry that every worker registers with on startup. That works well inside a single data center. It works poorly when your nodes are:

- DuckDB laptops on a workshop LAN with zero infrastructure,
- plant MES servers behind corporate OT firewalls that cannot talk to each other directly,
- cloud pods cycling through ephemeral IPs inside a Kubernetes StatefulSet, or
- developer and production machines stitched together over Tailscale WireGuard or SSH bastions.

A central registry becomes a single point of failure, another daemon to operate, and another trust root to secure. `quack_mesh` takes the opposite position: **no external daemon is required, and no single topology is forced on every deployment.**

Instead, discovery is decomposed into four distinct planes matched to the **network reality** you already have:

1. **Flat DNS (`dns_domain`)** — when a DNS plane (Tailscale MagicDNS, Kubernetes CoreDNS) already maps names to reachable IPs.
2. **Tunnel Provider (`quack-tunnel`: `tunnel_secret` / `via_tunnel`)** — when an overlay VPN or SSH bastion already solves reachability and encryption.
3. **Local LAN mDNS / DNS-SD (`mdns := true`)** — when peers share a single L2 broadcast domain with no DNS server at all.
4. **Multi-Hop Paired Relays (`mesh_invite` / `mesh_join` + LSDB gossip)** — when firewalled nodes genuinely cannot establish direct L3 connections and must route across intermediate relays.

The core architectural invariant across all four planes is simple:

> **Invariant — Don't duplicate a discovery plane you already run.** Whenever `dns_domain`, `tunnel_secret`, or `mdns := true` is active and no explicit `pull_interval` is requested, `quack_mesh` sets background LSDB gossip to **`0 ms` (`0 B/s` idle control traffic)**. Custom gossip runs *only* when multi-hop paired relay routing actually needs it.

---

## 2. Mode 1: Flat DNS (`dns_domain`)

### The mental model

In environments like Tailscale MagicDNS (`tail12345.ts.net`) or a Kubernetes StatefulSet with a headless Service (`quack-mesh.prod.svc.cluster.local`), **two problems are already solved before DuckDB starts**:

1. Every node has a stable, human-meaningful DNS name that resolves directly to a routable IP (`A`/`AAAA`).
2. Reachability across nodes is flat — any node can open a TCP connection to any other node's Quack port directly in **1 hop**.

Asking an operator to run `mesh_invite` / `mesh_join` for every pair of pods in a 20-replica StatefulSet would be pure ceremony. In `dns_domain` mode, you run one `CALL mesh_up(...)` per node and query peers immediately by name.

### Why lazy `pre_bind` auto-attach matters

In plain DuckDB, running `SELECT * FROM "plant-17".mes.orders` fails during binding if the catalog `"plant-17"` has not been `ATTACH`ed yet. `quack_mesh` avoids manual `ATTACH` boilerplate by registering a DuckDB `PlannerExtension::pre_bind_function` (`MeshPreBindFun`), which runs *immediately before* `binder->Bind(statement)`.

When a query arrives:

1. A lock-free atomic fast path (`has_lazy_discovery`) returns in O(1) if no lazy discovery mode is enabled — zero overhead on paired-only meshes.
2. An AST walker inspects `SELECT`, `JOIN`, CTEs (including recursive CTEs), subqueries, `UNION ALL`, `INSERT` (target and source), `UPDATE`, `DELETE`, `MERGE INTO`, `CREATE TABLE AS` (target and source), `CREATE VIEW`, `COPY`, `EXPLAIN`, and `PREPARE` to collect unattached catalog names.
3. For each candidate name, `quack_mesh` validates it as an exact RFC 1123 DNS label (`IsValidDnsLabel`), builds `<node_id>.<dns_domain>`, resolves `A`/`AAAA` through a thread-safe TTL cache (`CachingDnsResolver`: positive TTL clamped to `[5s, 300s]`, negative `NXDOMAIN` cached for `10s`, transient errors never cached), registers a direct `source = 'dns'` link, and executes `ATTACH IF NOT EXISTS 'mesh:<node>' AS "<node>" (TYPE mesh)` behind a `thread_local` re-entrancy guard.
4. DuckDB's binder immediately sees and binds the newly attached catalog **in the same statement** — even inside an explicit `BEGIN; ...; ROLLBACK;` transaction.

### Why exact-match RFC 1123 naming (no `_` → `-` translation)?

SQL users naturally dislike quoting identifiers, and DNS hostnames cannot contain underscores (`_`), while SQL identifiers commonly do. It is tempting to add automatic translation so `plant_17.mes.orders` quietly resolves `plant-17.mesh.local`.

`quack_mesh` **deliberately forbids `_` → `-` translation**:

- **Collision hazard:** If both `plant_17` and `plant-17` exist in a hybrid mesh (e.g., a paired OT plant plus a Kubernetes pod), silent translation conflates two distinct cryptographic identities into one DNS lookup and one link entry.
- **Ambiguity in logs and revocations:** Operators debugging `MESH_BAD_SIGNATURE` or issuing `mesh_revoke('plant-17')` must never wonder which identifier actually crossed the wire.
- **Internal secret isolation:** Even DuckDB `SecretManager` names are kept collision-free (`SanitizeIdentifierSuffix` appends `_h<8-hex-sha256>` whenever a peer ID contains `-`, uppercase letters, or non-`[a-z0-9_]` characters).

Hyphenated hostnames are simply written with standard SQL double quotes: `"plant-17".mes.orders`. Exact match is slightly less convenient to type once and vastly safer to operate forever.

### Proactive `SRV` discovery (`CALL mesh_discover()`)

Lazy `pre_bind` works when you already know a peer's name. When you want to *enumerate* ready pods in a Kubernetes headless Service (for example, before a `UNION ALL` across every plant), `CALL mesh_discover()` queries DNS `SRV` records at `dns_srv_name` (defaulting to `_quack-mesh._tcp.<dns_domain>`, with fallback to `<dns_domain>` for headless Services), extracts exact single-label node IDs (`DnsNodeIdFromFqdn`), skips self, registers `source = 'srv'` links, and attaches their `TYPE mesh` catalogs.

### Pure POSIX wire client — why not `libresolv`?

To query `SRV` and `TXT` records (POSIX `getaddrinfo` only resolves `A`/`AAAA`), `quack_mesh` includes a compact, bounds-checked RFC 1035 UDP (+ TCP `TC`-bit truncation fallback) wire client over raw POSIX sockets reading `/etc/resolv.conf`. Avoiding `libresolv` keeps `quack_mesh.duckdb_extension` free of extra dynamic library dependencies and gives us complete control over compression-pointer loop guards (`kMaxCompressionJumps = 16`), transaction ID validation, connected-UDP reply filtering, and adversarial packet fuzz testing.

---

## 3. Mode 2: Tunnel-Provider Mode (`quack-tunnel`)

### The mental model

Sometimes you have no OS-level VPN daemon (`tailscaled`), no root privileges, or no direct IP route to a plant behind an SSH bastion. The companion [`quack-tunnel`](https://github.com/DataZooDE/quack-tunnel) DuckDB extension embeds three transports inside DuckDB itself:

- **Tailscale / Headscale (`tsnet`)** — userspace WireGuard with node tags and peer maps.
- **NetBird (`client/embed`)** — userspace WireGuard mesh via setup keys.
- **OpenSSH Bastion (`libssh2`)** — `-R` reverse exports (`tunnel_export`) and `-L` local forwards (`tunnel_import`).

### Why integrate over SQL instead of linking C++ / Go / `libssh2`?

Linking `quack-tunnel` at compile time would pull a Go runtime, `tsnet`, NetBird's embedded client, and `libssh2` into every `quack_mesh` binary — even for users who only run plain Quack or Kubernetes CoreDNS.

Instead, `quack_mesh` talks to `quack_tunnel` **strictly through DuckDB SQL** (`src/control/tunnel_bridge.cpp`):

- `EnsureErplTunnelLoaded` inspects `duckdb_functions()` for `tunnel_import`, `tunnel_export`, and `tunnels`, raising an actionable `MESH_TUNNEL_EXTENSION_MISSING` (`LOAD quack_tunnel;`) if absent.
- `PRAGMA tunnel_export(...)`, `PRAGMA tunnel_import(..., local_port=0)`, `PRAGMA tunnel_close(...)`, `tunnel_self(secret := ...)`, `tunnel_peers(secret := ... [, tag := ...] [, online_only := true])`, and `tunnels()` (`local_port`, `healthy`) are invoked dynamically.
- **Zero shared-library coupling:** `quack_mesh.duckdb_extension` remains pure C++17 linked only against standard OS libraries (`libc`, `libstdc++`, `libm`, `libgcc_s`).
- **Strict ownership:** `quack_mesh` records the exact `tunnel_id`s it creates in `state.managed_tunnels` and closes *only* those IDs on `mesh_link_drop()`, `mesh_revoke()`, and `mesh_down()`. User-created tunnels are never touched.

### How each provider actually discovers peers (honest realities)

| Provider | What `tunnel_peers()` returns today | Discovery pattern | Key operational caveat |
|---|---|---|---|
| **Tailscale / Headscale** | Full peer map (`host_name`, `dns_name`, overlay IP, `tags`, `online`) | Tag-filtered zero-gossip discovery (default `tunnel_tag := 'tag:quack-tunnel'`; pass `''` to disable) | Tags are granted by the **auth key / `tagOwners` ACL**, not by self-assertion. `quack_tunnel` permits one Go mesh per process. |
| **NetBird** | Live peer list from embedded client status (`host_name`, `dns_name`, overlay IP, `online`; `tags = []`) | Zero-gossip discovery via `tunnel_peers(secret := ..., online_only := true)` (tag filter disabled automatically) + `tunnel_self()` | Default-deny ACL policies; kernels without `ip_set_hash_net` may need `NB_FORCE_USERSPACE_FIREWALL=true`. |
| **OpenSSH Bastion** | Not a mesh secret (no directory or tags) | Explicit links: **Pattern 1** (`ssh -R` export on owner via `mesh_up(tunnel_secret := 'bastion')`) or **Pattern 2** (`ssh -L` import on caller via `mesh_link_add(..., via_tunnel := 'bastion')`) | Uses atomic `local_port = 0` allocation and `tunnels().healthy`; thread-safe `libssh2` session supports concurrent multi-query forwarding alongside background gossip. |

### Per-link `disable_ssl`: why global TLS is the wrong abstraction

A local SSH `-L` or WireGuard `tsnet` forward exposes a peer on `127.0.0.1:<ephemeral_port>`. The hop is *already* encrypted end-to-end by SSH or WireGuard, and the certificate on the far side (if any) will not match `127.0.0.1`. If `disable_ssl` were only a node-wide flag, adding a single `via_tunnel` link would either break TLS handshakes on that loopback forward or force you to disable TLS on direct WAN links too.

`quack_mesh` therefore computes `EffectiveLinkDisableSsl(state, link)` **per link**: direct links keep node-level TLS verification, while any link with `!link.via_tunnel.empty()` forces `disable_ssl = true` solely on the already-encrypted `127.0.0.1` tunnel leg.

And on the hot path, `ResolveRouteWithPull` opens a `via_tunnel` import lazily only when `link.tunnel_id < 0`, avoiding nested `Connection(db).Query(...)` calls against `duckdb_functions()` / `tunnels()` during DuckDB's optimizer stats refresh — while `ExecuteMeshEnvelope` still auto-heals a dropped managed tunnel once on retryable transport failure.

---

## 4. Mode 3: Local LAN mDNS / DNS-SD (`mdns := true`)

### The mental model

When two laptops, a dev cluster, or edge sensors sit on the same L2 subnet or Docker bridge with **no DNS server and no VPN**, inventing a proprietary UDP broadcast discovery protocol would be a classic NIH trap. Instead, `quack_mesh` implements standard **RFC 6762 (mDNS) + RFC 6763 (DNS-SD)** over UDP `224.0.0.251:5353` using pure POSIX multicast sockets (no `libavahi`, no Bonjour daemon, reusing the same bounds-checked RFC 1035 name decoder as `dns_resolver.cpp`):

- `PTR`: `_quack-mesh._tcp.local` → `<node_id>._quack-mesh._tcp.local`
- `SRV`: `<node_id>._quack-mesh._tcp.local` → `<node_id>.local:<port>`
- `TXT`: `v=1`, `node=<node_id>`, `pk=<43-char-canonical-base64url>`, `tls=<0|1>` (informational: the link always follows the local node's own `disable_ssl`)
- `A`: `<node_id>.local` → local IPv4 address

Because it speaks standard DNS-SD, standard OS tools (`avahi-browse`, `dns-sd`) see `quack_mesh` nodes natively.

### Subtle engineering realities

- **Air-gapped VLANs / Docker `internal: true` bridges:** Without a default gateway route, Linux `sendto(224.0.0.251:5353)` fails with `ENETUNREACH` if the socket leaves `imr_interface` / `IP_MULTICAST_IF` as `INADDR_ANY`. `MdnsService` therefore resolves the concrete non-loopback local IPv4 (via `getifaddrs`, or explicit `bind_interface`) and binds **both** `IP_ADD_MEMBERSHIP` and `IP_MULTICAST_IF` to it.
- **Deterministic lifecycle:** Calling `Stop()` (via `mesh_down()` or destructor) joins the responder thread and emits an RFC 6762 **goodbye packet (`TTL = 0`)** so neighboring peers evict the node immediately instead of waiting up to 300 seconds for cache expiry.
- **Same fail-closed security:** Local L2 visibility does *not* imply trust. Bare `mdns := true` without `cluster_token`, `auth_mode := 'quack_oauth'`, `dns_trust := 'dns_txt'` (which verifies the peer's mDNS `TXT` `pk=` record), or explicit `dns_trust := 'network'` fails closed with `MESH_DNS_AUTH_REQUIRED`.
- **Single-L2 boundary:** Multicast `224.0.0.251` does not cross L3 routers or NATs. The moment your nodes span subnets or sites, switch to `dns_domain`, `tunnel_secret`, or multi-hop relays.

---

## 5. Mode 4: Multi-Hop Paired Relays & LSDB Gossip

If flat DNS, `quack-tunnel`, and mDNS all run with zero custom gossip, **why does LSDB gossip still exist?**

Consider a classic manufacturing OT/IT topology:

```text
hub (cloud)  <--->  region (DMZ relay)  <--->  plant_17 (shop floor, no inbound/outbound path to hub)
```

No single-hop plane can solve this topology:

- **mDNS** stops at the L2 switch.
- **Flat DNS** only works if `hub` can open a TCP socket directly to `plant_17`.
- **Direct VPN tags** only enumerate peers that share a flat overlay.

For `hub` to learn that `plant_17` exists *two hops away behind `region`*, measure live RTT and throughput on every hop, and compute backup routes that survive a relay crash (`QS1`), nodes must exchange topology state. That is the exact job of the **link-state database (LSDB) + pull-based gossip** (default `5s` with `±15%` jitter; LSAs age out after `120s`; a peer is marked `DOWN` after `3` consecutive failed pulls).

See [Routing, Federated Execution & Failure Semantics](./03-routing-federation-and-failure-semantics.md) for the full mechanics of pull gossip, Dijkstra routing, and streaming relay failover.

---

## 6. Choosing a Mode & Combining Them (Hybrid Meshes)

```mermaid
flowchart TD
    Q1{"Can every node open a direct<br/>TCP socket to every peer?"}
    Q1 -- "No (firewalled OT/IT,<br/>multi-hop relays)" --> M4["Mode 4: Paired Relays + LSDB Gossip<br/>mesh_invite / mesh_join (5s pull gossip)"]
    Q1 -- "Yes" --> Q2{"Is there a DNS plane<br/>(MagicDNS / CoreDNS)?"}
    Q2 -- "Yes" --> M1["Mode 1: Flat DNS<br/>dns_domain := '...' (0 B/s gossip)"]
    Q2 -- "No" --> Q3{"Do you need encrypted overlay<br/>or SSH bastion traversal?"}
    Q3 -- "Yes" --> M2["Mode 2: quack-tunnel<br/>tunnel_secret / via_tunnel (0 B/s gossip)"]
    Q3 -- "No (single L2 / LAN / dev)" --> M3["Mode 3: Local mDNS / DNS-SD<br/>mdns := true (0 B/s gossip)"]
```

### Side-by-side comparison

| Dimension | Flat DNS (`dns_domain`) | Tunnel (`quack-tunnel`) | Local mDNS (`mdns := true`) | Paired Relays (`mesh_invite`/`join`) |
|---|---|---|---|---|
| **Hops** | 1 hop | 1 hop | 1 hop (same L2 subnet) | 1..8 hops (`kDefaultMaxHops = 8`) |
| **External daemon / infra** | OS MagicDNS / CoreDNS | Optional `quack_tunnel` ext | None | None |
| **Custom gossip traffic** | `0 B/s` default | `0 B/s` default | `0 B/s` default | Pull every `5s` (±15% jitter) |
| **Lazy `pre_bind` attach** | Yes (`A`/`AAAA`) | Yes (Tailscale `tunnel_peers`) | Yes (`SRV`+`TXT`+`A`) | No (explicit/LSDB-synced) |
| **`CALL mesh_discover()`** | DNS `SRV` (`source='srv'`) | Tag-filtered peers (`source='tunnel'`) | `_quack-mesh._tcp.local` (`source='mdns'`) | N/A (use `mesh_nodes()`) |
| **Best fit** | Tailscale tailnets, K8s StatefulSets | Serverless Tailscale/Headscale, NetBird, SSH bastions | Dev laptops, edge bench, air-gapped VLANs | Segmented IT/OT hierarchies, redundant WAN meshes |

### Hybrid resolution priority

The four modes are **not mutually exclusive**. A cloud `hub` running in Kubernetes can reach peer pods via `dns_domain`, reach a partner site via `via_tunnel`, and simultaneously reach firewalled shop-floor nodes over paired multi-hop relays. When resolving a target node (`ResolveRouteWithPull` in `src/exec/mesh_exec.cpp`), `quack_mesh` applies a strict, deterministic priority order:

1. **Direct links in `state.links`** (explicit paired links take precedence and are never overwritten by DNS/SRV/tunnel/mDNS discovery).
2. **Multi-hop Dijkstra routes in `state.routing_table`** (pulling LSDB deltas from paired peers on miss).
3. **On-demand lazy discovery** in order: **`dns_domain`** → **`tunnel_secret`** (Tailscale/NetBird only; SSH skipped) → **`mdns`**.

This guarantees that curated cryptographic relationships always beat opportunistic discovery, while still letting a single SQL query join tables across every reachability domain.

---

## Ready to Set This Up?

- **Multi-hop paired mesh:** [Guide 01 — Getting Started](../guides/01-getting-started.md) and [Guide 04 — Operations, Routing & Failover](../guides/04-operations-routing-and-failover.md)
- **Tailscale MagicDNS & Kubernetes CoreDNS:** [Guide 07 — Flat-Mesh DNS](../guides/07-dns-flat-mesh-tailscale-k8s.md)
- **Embedded Tailscale/Headscale, NetBird, SSH Bastion & LAN mDNS:** [Guide 08 — `quack-tunnel` & mDNS](../guides/08-quack-tunnel-and-mdns.md)
- **Next background essay:** [Security & Trust Principles](./02-security-and-trust-principles.md) and [Routing, Federated Execution & Failure Semantics](./03-routing-federation-and-failure-semantics.md)
