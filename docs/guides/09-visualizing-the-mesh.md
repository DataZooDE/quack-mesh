# 09 Visualizing & Reconciling the Mesh (`anofox-visualization`)

`quack_mesh` ships zero-coupling integration with [`anofox-visualization`](https://github.com/DataZooDE/anofox-visualization):

1. **Graph-contract SQL functions:** `mesh_topology_nodes()` and `mesh_topology_edges(include_trace := false)` emit exact column schemas recognized natively by `::DIAGRAM`, `::EDGES`, `anofox_plot_diagram(...)`, and the custom `quack-mesh` WASM plugin (`anofox_plot_mesh(...)`).
2. **One-command live launcher:** `CALL mesh_visualize(...)`, `CALL mesh_visualize_refresh(...)`, and `CALL mesh_visualize_stop(...)` delegate over DuckDB SQL to `anofox_serve_dashboards` / `anofox_serve` with zero compile-time coupling.
3. **Custom Rust → WASM topology plugin (`plugins/anofox-viz-mesh/`):** Zero-import `quack_mesh_plugin.wasm` with DataZoo-styled node icons, `:port` same-host disambiguation, multi-column dense grid wrapping (25–50+ instances on one host), light/dark themes, animated byte-flow edges, and optional pan/zoom minimap assets.
4. **Declarative desired-state reconciliation (`CALL mesh_reconcile(...)`):** Preview (`dry_run := true`) and idempotently converge live mesh state (`approve`, `reject`, `revoke`, `link_add`, `link_drop`) from audited `anofox-visualization` writeback tables or `.jsonl` files.

> **Deep dive:** For how discovery planes, link-state routing, and security layers work underneath the diagram, see [Background 01: Mesh Modes & Discovery Principles](../background/01-mesh-modes-and-discovery.md), [Background 02: Security & Trust Principles](../background/02-security-and-trust-principles.md), and [Background 03: Routing, Federated Execution & Failure Semantics](../background/03-routing-federation-and-failure-semantics.md).

---

## 1. One-Command Live Console (`CALL mesh_visualize`)

When both `quack_mesh` and `anofox_visualization` (full toolkit release with serving enabled) are loaded in the same DuckDB process:

```sql
-- check:synopsis
LOAD quack_mesh;
LOAD anofox_visualization;

-- Zero-plugin 4-tab console (opens http://127.0.0.1:8095/d/mesh_console)
CALL mesh_visualize();

-- With custom WASM plugin & pan/zoom assets (headless: open_browser := false)
CALL mesh_visualize(
    port         := 8095,
    mode         := 'dashboard',
    plugin_path  := 'plugins/anofox-viz-mesh/target/wasm32-unknown-unknown/release/quack_mesh_plugin.wasm',
    open_browser := false,
    refresh_s    := 5
);

-- Force an immediate snapshot refresh or stop and clean up temp dir
CALL mesh_visualize_refresh(port := 8095);
CALL mesh_visualize_stop(port := 8095);
```

If `anofox_visualization` is not loaded, `CALL mesh_visualize(...)` fails cleanly with `MESH_VIZ_EXTENSION_MISSING`.

### Running Many Instances on One Machine

When you run 10–50 meshed DuckDB instances on a single workstation:

- Pass `port := 0` to auto-allocate a free loopback port (`url` returns the actual bound port).
- Even when `port` is omitted (default `8095`), if `8095` is already held by another local instance, `mesh_visualize()` automatically falls back to a free ephemeral port instead of crashing. *(Passing an explicit busy non-zero port surfaces the bind error.)*
- Each instance materializes its own private directory `/tmp/quack_mesh_viz_<node_id>_<pid>_<port>` and sets the app bar title to `quack-mesh · <node_id>:<port>`.
- `mesh_topology_nodes()` and `mesh_topology_edges()` include `host:port` in `story`/`tip` and sort deterministically by `(lane, id)` and `(source, target, style)` so refreshes never jitter.

---

## 2. One-Line Custom Diagrams (`mesh_topology_nodes` / `mesh_topology_edges`)

You can query the graph-contract views directly from SQL or pass them straight to `anofox_plot_diagram(...)`:

```sql
-- check:synopsis
-- Inspect equal peers grouped by network / host zone (e.g. 'Host 127.0.0.1', 'Local LAN (mDNS)', 'WireGuard / Tunnel', 'Pending', 'Revoked')
SELECT id, status, "group", lane, rtt_ms, hops, endpoint, auth_mode, tls, writes_allowed, available_data
FROM mesh_topology_nodes();

-- Inspect edges (pass include_trace := true to overlay active byte-flow edges)
SELECT source, target, value, label, style, status,
       endpoint, rtt_ms, mbps, discovery,
       tunnel_name, tunnel_backend, tunnel_remote_uri,
       transport_security, authentication, "authorization"
FROM mesh_topology_edges(include_trace := true);
```

---

## 3. Building the Custom Rust → WASM Plugin (`plugins/anofox-viz-mesh/`)

The plugin has zero WASM imports and compiles strictly inside `anofox-visualization`'s sandbox:

```bash
cd plugins/anofox-viz-mesh
cargo test
cargo build --release --target wasm32-unknown-unknown
# Output: target/wasm32-unknown-unknown/release/quack_mesh_plugin.wasm
```

With the plugin loaded, `anofox_plot_mesh(...)` automatically:
- displays `:port` on every node card so `127.0.0.1:19501..19525` stay distinguishable,
- wraps lanes with >5 nodes into multi-column grids and switches to compact cards at >12 nodes,
- declutters non-flow/non-bad edge pills at >14 edges (keeping full RTT/Mbps/source in `<title>` tooltips),
- layers edge label pills cleanly above all edge strokes (below node cards),
- supports **interactive click-to-inspect** via `assets/mesh-zoom.{js,css}` (zero `<script>`/`onclick=` inside SVG):
  - clicking a node opens **(1) Node Details** (ID, lane, endpoint, fingerprint, auth mode, TLS, writes allowed, status, RTT, hops) and **(2) Available Data on Node** (live local tables/columns for `self`, read-only cached catalog tables for remote peers),
  - clicking an edge (with a wide transparent hit path for easy clicking) opens **(1) Network Connection** (endpoint, RTT, bandwidth, discovery source, style/status), **(2) Tunnel** (secret name, backend, remote URI when used), and **(3) Authentication & Authorization** (transport security, auth mechanism, authorization scope),
  - clicking empty canvas, pressing `×`, or pressing `Escape` dismisses the inspector panel, and
- supports light & dark themes, `focus` + `hops` ego-graph filtering, and pan/zoom minimap controls.

#### Rendered Output Examples

*Hybrid multi-region P2P mesh grouped by network zone (WireGuard, local mDNS LAN, K8s DNS, SSH bastion, and pending approval — equal peers, zero coordinator):*

<p align="center"><img src="../assets/viz-hybrid-factory-mesh.svg" alt="Decentralized hybrid P2P mesh rendered by anofox-visualization" width="880"></p>

*Interactive click-to-inspect drawers (node click: Node Details + Available Data; edge click: Network Connection + Tunnel + AuthN/AuthZ):*

<p align="center"><img src="../assets/viz-inspector-node.png" alt="Interactive node click inspector showing node details and available tables" width="880"></p>
<p align="center"><img src="../assets/viz-inspector-edge.png" alt="Interactive edge click inspector showing network connection, tunnel, and authentication/authorization" width="880"></p>

*Dense single-host P2P mesh (18 equal DuckDB peers inside `Host 127.0.0.1` with compact cards and `:port` badges):*

<p align="center"><img src="../assets/viz-same-host-cluster.svg" alt="Dense 18-instance single-host P2P mesh rendered by anofox-visualization" width="880"></p>

*Dark-mode Operations Console (KPI cards, topology graph, semi-join byte pruning, and Dijkstra route cost):*

<p align="center"><img src="../assets/viz-console-dark.svg" alt="Dark-mode anofox-visualization operations console for quack-mesh" width="880"></p>

---

## 4. Static Snapshot & Offline Linting (`dashboard --check`)

The dashboards in `dashboards/` query snapshot table/view names (`mesh_topology_nodes`, `mesh_topology_edges`, `mesh_routes`, `mesh_trace`, `mesh_last_query_info`, `mesh_pending`, `mesh_doctor`) so they work identically against offline snapshots *or* via `CALL mesh_visualize()` (which embeds live `FROM mesh_*()` copies).

Because DuckDB's binary `.duckdb` format is one-way across major versions (`2.0.1` vs `1.5.6`), export the 7 views as **Parquet**, write a tiny `snapshot_views.sql` (`CREATE OR REPLACE VIEW ... AS SELECT * FROM read_parquet('...');`), and prepend it to the dashboard SQL when running the standalone `dashboard` CLI:

```bash
# Built-in 4-tab console (zero plugins)
cat snapshot_views.sql dashboards/mesh_console.sql > /tmp/mesh_console_snap.sql
dashboard --check /tmp/mesh_console_snap.sql
dashboard /tmp/mesh_console_snap.sql mesh_console.html

# Plugin-powered console (with custom icons, :port cards & dense grid layout)
cat snapshot_views.sql dashboards/mesh_console_plugin.sql > /tmp/mesh_console_plugin_snap.sql
dashboard --check --plugin plugins/anofox-viz-mesh/target/wasm32-unknown-unknown/release/quack_mesh_plugin.wasm \
  /tmp/mesh_console_plugin_snap.sql
```

---

## 5. Audited Approval & Desired-State Reconciliation (`CALL mesh_reconcile`)

For security, `anofox_serve_dashboards` never executes arbitrary `CALL mesh_approve(...)` SQL from a browser click. Instead, Tab 3 (`::FORM`) and Tab 4 (`'edit'::DIAGRAM_MODE`) save audited rows using [`dashboards/writeback_config.example.json`](../../dashboards/writeback_config.example.json) (OIDC `writers`/`approvers`, `stamp` columns, `approver_only` enforcement on `mesh_desired_decisions`).

You then preview and apply changes explicitly from `quack_mesh`:

```sql
-- check:synopsis
-- 1. Preview plan without mutating live state (default: dry_run := true)
SELECT action, target, detail, status
FROM mesh_reconcile(
    desired_links := 'mesh_desired_links',
    decisions     := 'mesh_desired_decisions',
    dry_run       := true
);

-- 2. Also accepts anofox-visualization writeback .jsonl files directly
SELECT action, target, detail, status
FROM mesh_reconcile(
    decisions := '/var/lib/anofox-viz/writeback.jsonl',
    dry_run   := false
);
```

Safety invariants enforced by `ComputeReconcilePlan` (`src/core/reconcile_plan.cpp`):
- Deterministic order: `REVOKE` → `REJECT` → `APPROVE` → `LINK_DROP` → `LINK_ADD` → `NOOP` → `CONFLICT`.
- Contradictory decisions (e.g. `approve` + `revoke` for the same node) emit `CONFLICT` and are **never** executed.
- Self-targeting and approving/linking revoked nodes or revoked public keys emit `CONFLICT`.
- Re-running `CALL mesh_reconcile(...)` after applying converges cleanly to `100% NOOP`.
