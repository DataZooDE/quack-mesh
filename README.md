<a name="top"></a>

<h1 align="center">quack-mesh</h1>
<p align="center"><strong>Multi-hop peer-to-peer DuckDB meshes over Quack, in plain SQL</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-BSL%201.1-blue.svg" alt="License: BSL 1.1"></a>
  <a href="https://duckdb.org"><img src="https://img.shields.io/badge/DuckDB-2.0.1-green.svg" alt="DuckDB 2.0.1"></a>
  <a href="https://github.com/DataZooDE/quack-mesh/actions/workflows/ci.yml"><img src="https://github.com/DataZooDE/quack-mesh/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="#claude-code-plugin"><img src="https://img.shields.io/badge/Claude_Code-skills_plugin-8A2BE2.svg" alt="Claude Code plugin"></a>
</p>

<p align="center"><img src="docs/assets/header.svg" alt="quack_mesh connects 6 DuckDB instances in a peer-to-peer multi-hop mesh over Quack with active routing, failover relays, and streamed semi-join chunks" width="880"></p>

`quack_mesh` turns DuckDB instances speaking [Quack](https://github.com/duckdb/duckdb-quack) into a routed, self-discovering peer-to-peer mesh with federated query optimization and zero external daemons.

- **Onboard like Tailscale — or skip invites on flat DNS:** Bootstrap a node with `CALL mesh_up(...)`, pair via signed `mesh_invite(...)` tokens for firewalled edge hierarchies, *or* set `dns_domain` on Tailscale MagicDNS / Kubernetes CoreDNS for zero-invite, zero-gossip lazy resolution (`"plant-17".mes.orders`) and `CALL mesh_discover()`.
- **Query across hops by name:** Address any reachable node's tables as `node.schema.table` (`plant_17.mes.orders`) without manual `ATTACH` chains or direct L3 connectivity between non-adjacent nodes.
- **Move bytes only when needed:** Collapse co-located filters, joins, and aggregates onto their owner, push partial aggregates below `UNION ALL`, and cut cross-node join traffic with runtime `IN (...)` filters and 1%-FPR Bloom semi-joins.
- **Route around failures cleanly:** Pull-based link-state gossip (5 s), hop-constrained Dijkstra over measured RTT/Mbps, pre-chunk reroute-once (`QS1`), fail-fast mid-stream abort (`QS2`), and idempotent single-owner writes.
- **Delegate security cleanly:** Ed25519 signed envelopes and LSAs, link TLS with CA verification, and end-to-end OIDC/JWT AuthN + SQL AuthZ delegated to [`quack-oauth`](https://github.com/DataZooDE/quack-oauth).

Who it is for: manufacturing and edge data teams connecting plant MES/LIMS DuckDB nodes with regional relays and cloud SAP hubs, data engineers running ad-hoc cross-site joins without ETL pipelines, and platform operators who want topology, routes, and byte traces in SQL.

<a name="claude-code-plugin"></a>
> **Built for AI pair-programming.** `quack-mesh` ships an installable **Claude Code skills plugin** — five source-verified skills covering pairing, federated joins, routed writes, failover ops, and TLS/OAuth security.
>
> Install in Claude Code: `/plugin marketplace add DataZooDE/quack-mesh` → `/plugin install quack-mesh@quack-mesh`.

---

## Install & Load

`quack_mesh` targets unmodified DuckDB `v2.0.1` alongside the `quack` and `httpfs` extensions. Until published on Community Extensions / `get.erpl.io`, build the loadable binary from source (see [Building & Testing](#building--testing)) and start DuckDB with `-unsigned` (`duckdb -unsigned`):

```sql
-- check:synopsis
LOAD 'quack_mesh';
LOAD quack;
LOAD httpfs;

SELECT quack_mesh_version();
```

> **Persistence & Backups:** Control-plane state lives in `_quack_mesh.*` tables inside `state_catalog` (default: active catalog; pass `state_catalog := '<attached_db>'` when running `:memory:`). Private Ed25519 keys and peer link tokens are stored via DuckDB's `SecretManager` inside `secret_directory` (redacted in `duckdb_secrets()`). Back up **both** the database file and `secret_directory` together.

---

## Discovery Modes at a Glance

| Mode | Configuration | Idle Gossip | Network Requirement | Trust Model | Best For |
|---|---|---|---|---|---|
| **Paired Invites & Relays** | `mesh_invite` / `mesh_join` | 5 s (`LSDB` pull) | Routed hop-by-hop TCP/TLS (non-adjacent OK) | Signed invites + Ed25519 envelopes (`mesh_approve`) | Firewalled OT/IT hierarchies (`hub` → `region` → `plant_17`), `QS1` relay failover |
| **Flat DNS** | `dns_domain := '...'` | `0 B/s` | Flat L3 + DNS (`A`/`AAAA`/`SRV`/`TXT`) | `oauth`, `tofu` (`cluster_token`), `dns_txt`, or `network` | Kubernetes CoreDNS, Tailscale MagicDNS, zero-invite peer queries |
| **Tunnel Providers** | `tunnel_secret` / `via_tunnel` | `0 B/s` | Optional [`quack_tunnel`](https://github.com/DataZooDE/quack-tunnel) extension | Same fail-closed trust + SSH/WireGuard encryption | Serverless Tailscale (`tsnet`), NetBird, OpenSSH bastions (`-L` / `-R`) |
| **Local LAN (mDNS)** | `mdns := true` | `0 B/s` | Same L2 subnet (`224.0.0.251:5353`) | Same fail-closed trust (+ mDNS `TXT` pubkey) | Dev laptops, shop-floor benches, single-host sharding, zero-infra demos |

---

## Your First 2-Hop Mesh in 2 Minutes

Consider a 3-node chain where `hub` can reach `region`, `region` can reach `plant_17`, and `hub` has **no direct network route** to `plant_17`:

<p align="center"><img src="docs/assets/two-hop-step1-setting.svg" alt="Step 1 of 3: 3 standalone DuckDB instances across segmented networks where hub reaches region, region reaches plant_17, and there is no direct route between hub and plant_17" width="880"></p>

```sql
-- check:multi-node
-- 1) On hub (duckdb hub.duckdb -unsigned):
LOAD quack_mesh;
CALL mesh_up(
    node_id   := 'hub',
    listen    := 'quack:127.0.0.1:19501',
    advertise := 'quack:hub.internal:19501'
);

-- Mint a pre-authorized reusable invite for region (or omit auto_approve for manual approval):
SELECT token, expires_at
FROM   mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true);
```

```text
┌─────────┬─────────┬────────────────┬──────────────┬───────────────────────┬──────────────────────────┐
│ node_id │ status  │     pubkey     │ fingerprint  │        listen         │        advertise         │
│ varchar │ varchar │    varchar     │   varchar    │        varchar        │         varchar          │
├─────────┼─────────┼────────────────┼──────────────┼───────────────────────┼──────────────────────────┤
│ hub     │ UP      │ N5YsUAJCjl3ii… │ bb00f682577… │ quack:127.0.0.1:19501 │ quack:hub.internal:19501 │
└─────────┴─────────┴────────────────┴──────────────┴───────────────────────┴──────────────────────────┘
```

```sql
-- check:multi-node
-- 2) On region (duckdb region.duckdb -unsigned):
LOAD quack_mesh;
CALL mesh_up(
    node_id   := 'region',
    listen    := 'quack:127.0.0.1:19502',
    advertise := 'quack:region.internal:19502',
    join      := 'qmesh-join-v1-...'
);

-- Mint an interactive invite for plant_17:
SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE);

-- 3) On plant_17 (duckdb plant_17.duckdb -unsigned):
LOAD quack_mesh;
CALL mesh_up(
    node_id   := 'plant_17',
    listen    := 'quack:127.0.0.1:19503',
    advertise := 'quack:plant17.internal:19503',
    join      := 'qmesh-join-v1-...'
);

-- On region (approve interactive join):
FROM mesh_pending();
CALL mesh_approve('plant_17');
```

Within one 5-second gossip cycle, `hub` discovers `plant_17`, computes the 2-hop Dijkstra route, and auto-attaches `plant_17` as a `TYPE mesh` catalog:

<p align="center"><img src="docs/assets/two-hop-step2-paired-gossip.svg" alt="Step 2 of 3: paired Ed25519 links and 5-second LSDB gossip compute the 2-hop Dijkstra route from hub through region to plant_17 and auto-attach plant_17 as a mesh catalog" width="880"></p>

```sql
-- check:multi-node
SELECT dest, path, round(cost, 1) AS cost, hops, reachable
FROM   mesh_routes()
ORDER  BY hops, dest;
```

```text
┌──────────┬─────────────────────────┬────────┬───────┬───────────┐
│   dest   │          path           │  cost  │ hops  │ reachable │
│ varchar  │        varchar[]        │ double │ int32 │  boolean  │
├──────────┼─────────────────────────┼────────┼───────┼───────────┤
│ hub      │ [hub]                   │    0.0 │     0 │ true      │
│ region   │ [hub, region]           │   11.0 │     1 │ true      │
│ plant_17 │ [hub, region, plant_17] │   22.0 │     2 │ true      │
└──────────┴─────────────────────────┴────────┴───────┴───────────┘
```

Now run a federated join from `hub` and inspect the hop-by-hop byte trace:

<p align="center"><img src="docs/assets/two-hop-step3-query-flow.svg" alt="Step 3 of 3: 2-hop federated join execution where hub filters sap.mara, pushes matnr IN keys through region relay to plant_17, pruning 100,000 mes.orders rows down to 4,000 streamed rows (80 KB)" width="880"></p>

```sql
-- check:multi-node
SELECT m.matnr, m.maktx, sum(o.qty)::BIGINT AS qty
FROM   plant_17.mes.orders o
JOIN   hub.sap.mara m USING (matnr)
WHERE  m.mtart = 'FERT'
GROUP  BY ALL
ORDER  BY m.matnr
LIMIT  5;

SELECT attempt, hop, node, role, peer_in, peer_out, rows, bytes
FROM   mesh_trace();
```

```text
┌──────────┬────────────┬───────┐
│  matnr   │   maktx    │  qty  │
│ varchar  │  varchar   │ int64 │
├──────────┼────────────┼───────┤
│ MAT-0001 │ Assembly 1 │   200 │
│ MAT-0002 │ Assembly 2 │   400 │
│ MAT-0003 │ Assembly 3 │   600 │
│ MAT-0004 │ Assembly 4 │   800 │
│ MAT-0005 │ Assembly 5 │  1000 │
└──────────┴────────────┴───────┘

┌─────────┬───────┬──────────┬─────────────┬─────────┬──────────┬───────┬───────┐
│ attempt │  hop  │   node   │    role     │ peer_in │ peer_out │ rows  │ bytes │
│  int32  │ int32 │ varchar  │   varchar   │ varchar │ varchar  │ int64 │ int64 │
├─────────┼───────┼──────────┼─────────────┼─────────┼──────────┼───────┼───────┤
│       1 │     0 │ hub      │ coordinator │         │ region   │  4000 │ 80000 │
│       1 │     1 │ region   │ relay       │ hub     │ plant_17 │  4000 │ 80000 │
│       1 │     2 │ plant_17 │ owner       │ region  │          │  4000 │ 80000 │
└─────────┴───────┴──────────┴─────────────┴─────────┴──────────┴───────┴───────┘
```

Only the **4,000 matching rows (80 KB)** cross the wire out of 100,000 rows in `plant_17.mes.orders`, and the relay streams chunks incrementally without buffering the full result.

To restart any persisted node later, open its database and run:

```sql
-- check:multi-node
CALL mesh_up();
```

---

## Use-Cases

`quack-mesh` has **no central coordinator and no leader election** — every DuckDB instance is an equal peer grouped by its network or host zone, with a `THIS NODE` highlight on the local session. Each diagram below is rendered directly from a peer's view via `CALL mesh_visualize()` ([`anofox-visualization`](https://github.com/DataZooDE/anofox-visualization) + [`quack-mesh` WASM plugin](plugins/anofox-viz-mesh/)) — see [Guide 09](docs/guides/09-visualizing-the-mesh.md) for interactive click-to-inspect node/edge details and dark-mode console views.

### 1. Cloud AI Agents & MCP Servers Reaching On-Prem Data

Cloud AI agents and MCP servers (`flapi`, Claude Code, or `anofox-visualization` agent bundles) query live on-prem SAP ERP (`erpl` / `erpl_odata`) and warehouse DuckDB nodes with zero ETL pipelines and zero open inbound firewall ports. `quack_tunnel` (Tailscale `tsnet` / SSH bastion) bridges the cloud peer onto the private network, `quack_oauth` carries the caller's OIDC JWT end-to-end for per-table/per-row SQL AuthZ, and semi-join pushdown returns only the matching KPI rows.

**Stack:** `quack_mesh` · `quack_tunnel` (Tailscale `tsnet` / SSH) · `quack_oauth` · `erpl` / `erpl_odata` · `flapi` (MCP) · `anofox_visualization`  
**Deep dive:** [Guide 05 (Security & `quack-oauth`)](docs/guides/05-security-tls-and-quack-oauth.md) · [Guide 08 (`quack-tunnel`)](docs/guides/08-quack-tunnel-and-mdns.md)

<p align="center"><img src="docs/assets/usecase-1-mcp-onprem.svg" alt="Use-case 1: Cloud MCP agents and flapi gateway reaching on-prem SAP ERP and warehouse DuckDB nodes over WireGuard/SSH quack_tunnel with quack_oauth JWTs and active semi-join flow" width="880"></p>

### 2. Connected Factories, Edge & IoT Fleet Analytics

Factory floor and IoT DuckDB nodes keep high-volume sensor telemetry, MES orders, and EDI/IDoc feeds (`erpl_idoc`, `erpl_edi`) local while discovering shop-floor peers automatically via zero-gossip mDNS (`_quack-mesh._tcp.local`). Across sites, peers connect over `quack_tunnel` (WireGuard + redundant SSH failover `QS1`) and run cross-site joins or `anofox_forecast` / `anofox_inventory` models directly where the data lives — shipping aggregates instead of raw telemetry.

**Stack:** `quack_mesh` (`mdns` + `quack_tunnel` + `QS1` failover) · `erpl_idoc` · `anofox_forecast` · `anofox_inventory` · `anofox_visualization`  
**Deep dive:** [Guide 04 (Routing & Failover)](docs/guides/04-operations-routing-and-failover.md) · [Guide 08 (`quack-tunnel` & mDNS)](docs/guides/08-quack-tunnel-and-mdns.md)

<p align="center"><img src="docs/assets/usecase-2-factories-iot.svg" alt="Use-case 2: Connected factories and edge IoT DuckDB nodes using local mDNS discovery, WireGuard cross-site links, SSH QS1 failover bastion, pending approval, and active 4,000-row forecast input flow" width="880"></p>

### 3. Federated Multi-Agent & Domain Data Mesh on Flat DNS

Autonomous domain teams and specialized AI agents running on Kubernetes (`svc.cluster.local`) or Tailscale MagicDNS (`*.ts.net`) expose curated DuckDB catalogs (`finance`, `supply-chain`, `forecasting`, `quality`) with zero manual invites and `0 B/s` idle gossip. Any peer resolves any sibling lazily by DNS name (`"supply-chain".erp.stock`), verifies identity fail-closed via `quack_oauth` or `dns_txt` pins, and publishes live dashboards via `anofox_visualization`.

**Stack:** `quack_mesh` (`dns_domain`, `0 B/s` gossip) · `quack_oauth` · `anofox_forecast` · `anofox_visualization`  
**Deep dive:** [Guide 07 (Flat-Mesh DNS Mode)](docs/guides/07-dns-flat-mesh-tailscale-k8s.md) · [Background 01 (Discovery Modes)](docs/background/01-mesh-modes-and-discovery.md)

<p align="center"><img src="docs/assets/usecase-3-federated-agents-dns.svg" alt="Use-case 3: Federated multi-agent and domain DuckDB data mesh across Kubernetes CoreDNS and Tailscale MagicDNS with zero-gossip lazy resolution and active pre-bind join flow" width="880"></p>

### 4. Single-Machine Multi-Instance Sharding & Isolated Workspaces

Because DuckDB allows one writer per database file, multi-tenant or high-throughput ingestion workloads often run 10–30 isolated DuckDB processes on a single workstation or server (for example, per-tenant databases, parallel ingestion shards, or isolated `anofox_tabular` / `anofox_forecast` workers). Meshing them on `Host 127.0.0.1` preserves independent write isolation per shard while letting *any* instance run parallel cross-shard `UNION ALL` partial-aggregate pushdowns (`SUM`/`COUNT`/`AVG` computed inside each shard) with zero central broker.

**Stack:** `quack_mesh` (`mdns` / loopback pairing + `UNION ALL` partial-agg pushdown) · `anofox_tabular` · `anofox_visualization`  
**Deep dive:** [Guide 02 (Federated Joins & `UNION ALL` Pushdown)](docs/guides/02-federated-joins-and-performance.md) · [Guide 09 (Many Instances on One Machine)](docs/guides/09-visualizing-the-mesh.md#running-many-instances-on-one-machine)

<p align="center"><img src="docs/assets/usecase-4-single-host-sharding.svg" alt="Use-case 4: 18 equal isolated-writer DuckDB shard instances meshed on Host 127.0.0.1 ports 9401-9418 with compact multi-column cards and symmetric P2P ring and chord links" width="880"></p>

---

## Quack Ecosystem

| Extension | What it solves | Use standalone when… | Combined in the Quack Suite |
|---|---|---|---|
| [`quack-mesh`](https://github.com/DataZooDE/quack-mesh) | Multi-hop P2P DuckDB meshes, federated semi-joins & `UNION ALL` pushdown | Joining tables across segmented networks or sharded DuckDBs as `node.schema.table` | Orchestrates peer routing & federation; delegates tunnels to `quack-tunnel` and AuthN/AuthZ to `quack-oauth` |
| [`quack-tunnel`](https://github.com/DataZooDE/quack-tunnel) | Zero-daemon TCP tunnels over SSH, Tailscale (`tsnet`), or NetBird | Reaching private SAP/HTTP/Postgres/DuckDB behind NAT/firewalls, or exporting one DuckDB/DuckLake onto a mesh | Provides `via_tunnel` links & `tunnel_peers()` discovery for `quack-mesh` |
| [`quack-oauth`](https://github.com/DataZooDE/quack-oauth) | OAuth 2.1 / OIDC JWT validation + SQL-table RBAC/ABAC & audit trail | Securing a DuckDB `quack` server or embedder with Keycloak, Entra ID, Google, or GitHub | Provides end-to-end caller JWT verification & SQL AST AuthZ (`quack_oauth_authorize_sql`) for `quack-mesh` |

Live mesh dashboards and topology snapshots render via [`anofox-visualization`](https://github.com/DataZooDE/anofox-visualization) (`CALL mesh_visualize()`).

---

## Documentation & Examples

`quack-mesh` documentation splits into two complementary threads: **Setup & Operations Guides** (how to configure and run) and **Background, Principles & Architecture** (why it works that way).

### Setup & Operations Guides

| Guide | Covers |
|---|---|
| [01 Getting Started](docs/guides/01-getting-started.md) | `mesh_up` bootstrapping, pre-auth vs interactive `mesh_invite`/`mesh_approve`, `:memory:` + `state_catalog`, zero-arg restart |
| [02 Federated Joins & Performance](docs/guides/02-federated-joins-and-performance.md) | Node-qualified scans, `EXPLAIN`, runtime `IN (...)` vs 1%-FPR Bloom semi-join, `UNION ALL` partial-agg pushdown, `mesh_trace()`, tuning settings |
| [03 Writes & Idempotency](docs/guides/03-writes-and-idempotency.md) | Deny-by-default `mesh_allow_writes`, single-owner DML/CTAS, >4 MiB `mesh_tmp` staging, `MESH_MULTI_NODE_WRITE`, `_quack_mesh.write_log` |
| [04 Operations, Routing & Failover](docs/guides/04-operations-routing-and-failover.md) | `mesh_status`, `mesh_doctor`, `mesh_nodes`, `mesh_links`, `mesh_routes`, `mesh_ping`, gossip & Dijkstra, `QS1` reroute-once vs `QS2`, `mesh_rotate_key`, `mesh_revoke` |
| [05 Security, TLS & quack-oauth](docs/guides/05-security-tls-and-quack-oauth.md) | Ed25519 envelope & LSA signatures, link-caller binding, remote SQL guard, link TLS + CA verification, `quack-oauth` JWT delegation |
| [06 Errors & Troubleshooting](docs/guides/06-errors-and-troubleshooting.md) | Full `MESH_*` error catalog, root causes, actionable fixes, and Quack `2.0.1` upstream behavior notes |
| [07 Flat-Mesh DNS Mode (Tailscale & K8s)](docs/guides/07-dns-flat-mesh-tailscale-k8s.md) | Zero-invite `dns_domain` mode, exact-match quoted identifiers, `mesh_discover()`, `oauth`/`tofu`/`dns_txt`/`network` trust modes, hybrid relays |
| [08 `quack-tunnel` & Local mDNS Discovery](docs/guides/08-quack-tunnel-and-mdns.md) | Tailscale/Headscale tag discovery, NetBird, OpenSSH bastions (`via_tunnel`), built-in mDNS/DNS-SD (`mdns := true`), `0 B/s` idle gossip |
| [09 Visualizing & Reconciling the Mesh](docs/guides/09-visualizing-the-mesh.md) | `CALL mesh_visualize()`, `mesh_topology_nodes/edges()`, custom WASM plugin (`anofox_plot_mesh`), multi-instance same-host view, `CALL mesh_reconcile()` |
| [SQL Reference](docs/reference.md) | Every SQL function, return column, setting, `_quack_mesh.*` table, `SecretManager` type, and statement rule |

### Background, Principles & Architecture

First-principles essays on how `quack-mesh` is designed — see [`docs/background/README.md`](docs/background/README.md) for the reading order and essay-to-guide map:

| Essay | Covers |
|---|---|
| [01 Mesh Modes & Discovery Principles](docs/background/01-mesh-modes-and-discovery.md) | The 4 discovery planes (`dns_domain`, `quack-tunnel`, `mdns`, paired multi-hop relays), exact-match RFC 1123 naming, hybrid route priority, and why gossip shuts off at `0 B/s` |
| [02 Security & Trust Principles](docs/background/02-security-and-trust-principles.md) | 5 defense-in-depth layers: TLS/WireGuard/SSH, Ed25519 envelopes & link-caller binding, **TOFU** vs. `dns_txt` vs. paired invites vs. `oauth` vs. `network`, `quack-oauth` confused-deputy defense, and blast-radius containment |
| [03 Routing, Federated Execution & Failure Semantics](docs/background/03-routing-federation-and-failure-semantics.md) | WAN-byte cost model, semi-joins (`IN` / Bloom), EWMA Dijkstra, streaming relays (`QS1` vs `QS2`), single-owner idempotent writes without 2PC, and SQL-first state |

### Runnable Multi-Process Examples

See [`examples/README.md`](examples/README.md) or run the entire suite via `make examples`:

| Example | Scenario |
|---|---|
| [`01_quickstart_3node_mesh`](examples/01_quickstart_3node_mesh/) | 3-node chain onboarding, `mesh_ping`, and 2-hop join |
| [`02_federated_join_and_trace`](examples/02_federated_join_and_trace/) | Selective semi-join, `UNION ALL` aggregate pushdown, `EXPLAIN`, `mesh_trace()` |
| [`03_routed_writes_and_restart`](examples/03_routed_writes_and_restart/) | `MESH_WRITE_DENIED`, opt-in 2-hop DML, `MESH_MULTI_NODE_WRITE`, zero-arg restart |
| [`04_failover_key_rotation_revoke`](examples/04_failover_key_rotation_revoke/) | 4-node diamond failover, `mesh_rotate_key()`, `mesh_revoke()`, `mesh_doctor()` |
| [`05_tls_and_quack_oauth`](examples/05_tls_and_quack_oauth/) | Ephemeral test-CA 2-hop TLS, rogue-CA rejection, `quack-oauth` policies |
| [`06_python_client`](examples/06_python_client/) | Python `duckdb` client querying a multi-hop mesh |
| [`07_dns_flat_mesh`](examples/07_dns_flat_mesh/) | Zero-invite, zero-gossip flat-DNS lazy join (`"plant-17".mes.orders`) over offline `*.mesh.localhost` |
| [`08_mdns_local_discovery`](examples/08_mdns_local_discovery/) | Zero-gossip local mDNS / DNS-SD discovery (`mdns := true`, `_quack-mesh._tcp.local`) and `"plant-17"` join |
| [`09_anofox_viz_dashboard`](examples/09_anofox_viz_dashboard/) | 6-node mesh snapshot exported to `anofox-visualization` (`dashboards/mesh_console.sql` & optional WASM plugin) |

---

## Supported Statements on Remote `TYPE mesh` Catalogs

| Statement / Clause | Status | Notes |
|---|---|---|
| `SELECT`, `WHERE`, `JOIN`, `GROUP BY`, `UNION ALL`, `ORDER BY`, `LIMIT`, `EXPLAIN` | Supported | Co-located subtree collapsing, partial-agg pushdown, IN-list & Bloom semi-joins. |
| `INSERT`, `UPDATE`, `DELETE`, `CREATE TABLE ... AS SELECT` (`CTAS`) | Supported (Single-Owner) | Requires owner `SET GLOBAL mesh_allow_writes = true` in `mesh_key` mode (or OAuth write policy). Multi-node write transactions fail with `MESH_MULTI_NODE_WRITE`. |
| `RETURNING`, `MERGE INTO` | Unsupported | Rejected with `MESH_UNSUPPORTED_RETURNING` / `MESH_UNSUPPORTED_MERGE`. |
| Remote DDL (`CREATE TABLE`, `ALTER`, `DROP`, `CREATE/DROP SCHEMA`) | Unsupported | Execute DDL directly on the owner node. |

---

## Building & Testing

Requires DuckDB `v2.0.1` submodules (`git submodule update --init --recursive`), CMake, Ninja, vcpkg, and Docker Compose (for network E2E tests).

```bash
make release      # Build quack_mesh.duckdb_extension + Catch2 unit test binary
make unit_test    # Run fast pure C++17 Catch2 tests (55,561 assertions)
make test         # Run DuckDB sqllogictests
make examples     # Run all 9 multi-process loopback examples
make check_docs   # Validate doc SQL fences, identifiers, links, and plugin manifests
make e2e          # Run Docker Compose + TCP/netem network E2E suites
```

## License

Licensed under the [Business Source License 1.1](LICENSE) (Licensor: DataZoo GmbH; Change License: MPL 2.0).
