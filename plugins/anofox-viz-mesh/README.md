# anofox-viz-mesh

DataZoo-styled runtime visualization plugin (Rust → WebAssembly) for `quack-mesh` in `anofox-visualization`.

## What it provides

- **Manifest name:** `quack-mesh` (`SELECT 'quack-mesh'::REQUIRES;`)
- **Role:** `::MESH_TOPOLOGY`
- **Contract macro:**
  ```sql
  anofox_plot_mesh(
      nodes,
      edges  := NULL,
      focus  := getvariable('selected'),
      hops   := 2,
      width  := 1200,
      height := 520
  )
  ```
- **Visual design:** Warm cream (`#FFF8E1`) / dark-mode aware canvas, `#1A1A1A` borders, yellow `#FDD835` Coordinator/Owner, teal `#00897B` Relay, amber dashed `#F59E0B` Pending, crimson `#C62828` Revoked/Down ring, burnt-orange `#E65100` active `'flow'` byte-trace edges, distinct vector role icons, transport pills (`SELF`, `PAIR`, `DNS`, `SRV`, `WG`, `SSH`, `mDNS`, `PEND`), hover `<title>` tooltips, and native click-selection (`data-node`).
- **Browser assets:** `mesh-zoom.js` and `mesh-zoom.css` provide drag-to-pan, Ctrl/Cmd + wheel zoom, corner zoom/fit controls, minimap navigation, and semantic zoom hiding `.qm-s` micro-labels when zoomed far out.
- **Security:** Zero WASM imports, zero `<script>` / `on*=` / `<foreignObject>` / XML comments / CDATA / external URLs; all dynamic text is XML-escaped via `anofox_viz_plugin::escape`.

## Build & test

```bash
cargo test --manifest-path plugins/anofox-viz-mesh/Cargo.toml
cargo build --release --target wasm32-unknown-unknown --manifest-path plugins/anofox-viz-mesh/Cargo.toml
```

Output WASM: `plugins/anofox-viz-mesh/target/wasm32-unknown-unknown/release/quack_mesh_plugin.wasm`.

## Use with `dashboard`

```bash
dashboard --check --plugin plugins/anofox-viz-mesh/target/wasm32-unknown-unknown/release/quack_mesh_plugin.wasm dashboards/mesh_console_plugin.sql
dashboard --plugin plugins/anofox-viz-mesh/target/wasm32-unknown-unknown/release/quack_mesh_plugin.wasm dashboards/mesh_console_plugin.sql out.html
```
