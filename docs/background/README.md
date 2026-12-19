# Background, Principles & Architecture

`quack-mesh` documentation is organized into **two complementary threads**:

1. **Setup & Operations (`docs/guides/`):** Task-oriented recipes — exact SQL calls, copy-paste configurations, runnable diagnostics, and troubleshooting tables to get a mesh running and keep it healthy.
2. **Background, Principles & Architecture (`docs/background/`):** First-principles engineering essays — starting from the underlying network, cryptographic, or distributed-systems problem, building the mental model layer by layer, explaining *why* each design choice exists (and what it deliberately trades off), and staying strictly grounded in the `quack-mesh` source code.

---

## Recommended Reading Order

If you want to understand *how `quack-mesh` actually works* from top to bottom:

1. **[01 Mesh Modes & Discovery Principles](./01-mesh-modes-and-discovery.md)** — How peers find each other across flat DNS, `quack-tunnel` overlays, local mDNS/DNS-SD, and multi-hop paired relay chains — and why background gossip turns off (`0 B/s`) whenever a better discovery plane already exists.
2. **[02 Security & Trust Principles](./02-security-and-trust-principles.md)** — The five orthogonal defense-in-depth layers: transport confidentiality (TLS / WireGuard / SSH), Ed25519 envelope identity & link-caller binding, trust bootstrapping (paired invites, TOFU, `dns_txt`, `oauth`, `network`), end-to-end `quack-oauth` user authorization, and blast-radius containment.
3. **[03 Routing, Federated Execution & Failure Semantics](./03-routing-federation-and-failure-semantics.md)** — Why WAN bytes dominate query cost, subtree collapsing & semi-joins (`IN (...)` / Bloom), EWMA Dijkstra routing, streaming relays (`QS1` reroute-once vs. `QS2` mid-stream abort), single-owner idempotent writes without 2PC, and SQL-first state.

*(For the deeper mechanics of JWT/JWKS validation, algorithm-confusion defense, and SQL policy evaluation referenced by Essay 02, see [`quack-oauth`'s Security Principles](https://github.com/DataZooDE/quack-oauth/blob/main/docs/background/01-oauth-security-principles.md).)*

---

## Essay-to-Guide Map

| Background essay (*why* & mental model) | Operational guides (*how* to configure & operate) |
|---|---|
| **[01 Mesh Modes & Discovery Principles](./01-mesh-modes-and-discovery.md)** | [01 Getting Started](../guides/01-getting-started.md) · [07 Flat-Mesh DNS (Tailscale & K8s)](../guides/07-dns-flat-mesh-tailscale-k8s.md) · [08 `quack-tunnel` & Local mDNS](../guides/08-quack-tunnel-and-mdns.md) |
| **[02 Security & Trust Principles](./02-security-and-trust-principles.md)** | [05 Security, TLS & `quack-oauth`](../guides/05-security-tls-and-quack-oauth.md) · [07 Flat-Mesh DNS](../guides/07-dns-flat-mesh-tailscale-k8s.md) · [08 `quack-tunnel` & mDNS](../guides/08-quack-tunnel-and-mdns.md) · [03 Writes & Idempotency](../guides/03-writes-and-idempotency.md) · [06 Errors & Troubleshooting](../guides/06-errors-and-troubleshooting.md) |
| **[03 Routing, Federated Execution & Failure Semantics](./03-routing-federation-and-failure-semantics.md)** | [02 Federated Joins & Performance](../guides/02-federated-joins-and-performance.md) · [03 Writes & Idempotency](../guides/03-writes-and-idempotency.md) · [04 Operations, Routing & Failover](../guides/04-operations-routing-and-failover.md) · [06 Errors & Troubleshooting](../guides/06-errors-and-troubleshooting.md) |

For the complete API catalog of every SQL function, return column, setting, `_quack_mesh.*` table, and secret type, see the **[SQL Reference](../reference.md)**.
