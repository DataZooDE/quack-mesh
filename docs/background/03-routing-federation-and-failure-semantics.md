# Routing, Federated Execution & Failure Semantics

> **What this essay covers:** Once two DuckDB nodes know how to find and trust each other, four engineering problems dominate real-world behavior: *minimizing bytes moved across slow WAN links, computing resilient multi-hop paths without gossip storms, failing cleanly when a relay dies mid-query, and supporting remote writes without distributed 2PC.* This essay explains the algorithms, invariants, and deliberate non-goals inside `quack_mesh`.

For operational recipes and tuning flags, see [Federated Joins & Performance](../guides/02-federated-joins-and-performance.md), [Writes & Idempotency](../guides/03-writes-and-idempotency.md), [Operations, Routing & Failover](../guides/04-operations-routing-and-failover.md), and [Errors & Troubleshooting](../guides/06-errors-and-troubleshooting.md).

---

## 1. Why Bytes Over the WAN Dominate

If you naively `ATTACH` two remote DuckDB instances over Quack and run:

```sql
-- check:multi-node
SELECT m.matnr, sum(o.qty)
FROM   plant_17.mes.orders o
JOIN   hub.sap.mara m USING (matnr)
WHERE  m.mtart = 'FERT'
GROUP  BY 1;
```

a standard remote scan pushes single-table filters if it can, then **ships the entire matching table across the wire** before joining locally. Over a 40 ms / 20 Mbps WAN link, shipping 100,000 rows from `plant_17` just to keep the 4,000 rows matching 20 finished-good materials (`FERT`) wastes 96% of the transfer time and bandwidth.

`quack_mesh` treats **bytes moved across links** as the primary optimization currency. A DuckDB `OptimizerExtension` (`MeshOptimizerFun`) rewrites the logical plan before execution using four escalating techniques:

### 1. Single-owner subtree collapsing

Whenever a filter, projection, join, or aggregate touches tables belonging to the **same** remote node (and deparses cleanly via `expr_serializer.cpp`), the optimizer collapses the entire subtree into a single `MeshFragmentScan`. Instead of pulling raw rows to the coordinator to aggregate them, the owner executes the fragment locally and streams only the reduced result.

### 2. `UNION ALL` partial-aggregate pushdown

A classic multi-plant query aggregates across `plant_01`, `plant_02`, ..., `plant_05`:

```sql
-- check:multi-node
SELECT matnr, sum(qty), avg(price)
FROM (
    SELECT matnr, qty, price FROM plant_03.mes.orders
    UNION ALL
    SELECT matnr, qty, price FROM plant_17.mes.orders
)
GROUP BY 1;
```

Notice `AVG` is not directly associative (`avg(a, b) ≠ avg(avg(a), avg(b))`). The deparser decomposes non-associative aggregates cleanly: `COUNT`/`SUM`/`MIN`/`MAX` push down directly, while `AVG(x)` pushes down as **`SUM(x)` + `COUNT(x)`** per owner and combines on the coordinator as `SUM(partial_sum) / SUM(partial_count)`.

### 3. Semi-join pushdown (`RUNTIME_IN_FILTER` vs. `BLOOM_SEMI_JOIN`)

When joining a small dimension (`hub.sap.mara` filtered to `FERT`) against a large remote fact table (`plant_17.mes.orders`), the cost model (`src/core/cost_model.cpp`) chooses among four strategies:

| Strategy | Mechanism | When chosen | Upper bound / safety |
|---|---|---|---|
| `(a) PULL_BOTH` | Pull both sides to coordinator | Both sides tiny or semi-join cost exceeds raw pull | Fast path when round-trip overhead dominates |
| `(c1) RUNTIME_IN_FILTER` | Collect distinct join keys on coordinator (`MeshSemiJoinCollectFun`), push `WHERE key IN (...)` into remote fragment | Small distinct key set (`ndv <= mesh_in_list_max`, default **`50,000`**) and encoded SQL fits within `mesh_inline_limit` (**`4 MiB`**) | **Exact** (zero false positives); smallest wire overhead for low cardinality |
| `(c2) BLOOM_SEMI_JOIN` | Build portable SipHash-2-4 Bloom filter (default **`1%` target FPR**), push serialized filter using `mesh_bloom_contains(...)` | Key set exceeds `mesh_in_list_max` or `IN (...)` predicate would exceed `mesh_inline_limit` (`4 MiB`), while compact Bloom fits | **Zero false negatives**; bounds worst-case probe traffic (~1.2× matched rows at 1% FPR) |
| `(b) SHIP_SMALL_TO_LARGE` | Inline small side as `VALUES (...)` CTE at large side's owner | Small side fits inside `mesh_inline_limit` (`4 MiB`) and shipping + joining reduces total bytes (e.g., aggregate pushed below join) | Hard-capped at `mesh_inline_limit` (`4 MiB`, `cost_model.cpp`) |

> **Why `mesh_inline_limit = 4 MiB`?** Quack ships SQL strings over HTTP `POST`. Empirical probing (`M0b R7`) showed inline payloads must stay well-bounded to avoid memory spikes and HTTP request blowups; `4 MiB` (`4,194,304` bytes) is enforced as a hard ceiling across `IN (...)`, serialized Bloom filters, and `VALUES` / `WRITE_STAGE` SQL statements.

> **Conservative rule when stats are unknown:** If `stats_known == false` (for instance, a remote `STATS` refresh failed or a view has no row estimate), the cost model refuses to blindly pull an arbitrarily large remote table and conservatively prefers a semi-join (`RUNTIME_IN_FILTER` / `BLOOM_SEMI_JOIN`) to bound worst-case data movement.

### 4. Inspecting reality with `mesh_trace()`

Every remote execution records local row counts, byte counts, hop number, and node ID. Calling `SELECT * FROM mesh_trace()` fans out `EnvelopeKind::TRACE` across hops so you can verify *exact* bytes moved per node — turning join tuning from guesswork into measurement.

---

## 2. Link-State Routing & Pull-Based Gossip

In multi-hop paired relay topologies (see [Mesh Modes & Discovery Principles](./01-mesh-modes-and-discovery.md)), nodes maintain a replicated **link-state database (LSDB)** containing each peer's signed Link-State Advertisement (LSA): `{node_id, epoch, seq, links, catalog_digest, stats_digest, pubkey, prev_pubkey}`. Signed revocations travel next to the LSAs in the same pull.

### Why pull gossip instead of push flooding?

Push flooding reacts immediately to changes, *and* amplifies transient link flaps into broadcast storms (`O(E)` duplicate messages per flap). `quack_mesh` uses **periodic pull gossip with monotonic receive cursors (`rx_seq`)**:

- Each node pulls the LSAs received after `peer_rx_cursor` from its direct paired peers every `pull_interval_ms` (default **`5,000 ms`**).
- Each timer tick applies **`±15%` decorrelated jitter** (`interval_ms / 7` span via `mt19937_64`) to prevent synchronized herd spikes on larger meshes (e.g., 20-node clusters).
- If a peer restarts and reports a lower `remote_head < peer_rx_cursor`, the puller automatically resets `peer_rx_cursor = 0` so no LSAs are silently skipped.
- **Failure detection & ageing:**
  - A peer is marked `DOWN` after **`3` consecutive failed pulls** (`gossip_agent.cpp`), immediately triggering a self-LSA update and route recomputation.
  - Remote LSAs older than **`120 s`** (`kDefaultLsaTtlMs`) are pruned, preventing zombie nodes from lingering indefinitely after an ungraceful disconnect.

### Cost metric & hop-constrained Dijkstra

Each directed edge `(u → v)` is weighted using EWMA-smoothed RTT and throughput (`kDefaultEwmaAlpha = 0.3`):

```text
cost(u -> v) = rtt_ms
             + (reference_bytes * 8) / (max(eff_mbps, min_mbps) * 1000)
             + hop_penalty_ms
```

with defaults `reference_bytes = 125,000` (1 Mbit, so `1000 / mbps` ms), `fallback_mbps = 100.0`, `min_mbps = 0.1`, and `hop_penalty_ms = 1.0`.

Adding `hop_penalty_ms` breaks ties cleanly in favor of fewer hops when latency and bandwidth match. `ComputeRoutes(lsdb, self_id, max_hops = 8)` runs directed Dijkstra to produce:

1. **Primary path** `[self, ..., dest]` (loop-free, strictly bounded to `<= kDefaultMaxHops` = `8` hops; receiver checks enforce `route.size() <= max_hops + 1` → `MESH_TTL_EXCEEDED`).
2. **Precomputed backup path** (`alt_path`) avoiding primary-path link failures (`ComputeAlternativePath`), visible immediately in `mesh_routes()`.

---

## 3. Streaming Relays & Failure Semantics (`QS1` vs. `QS2`)

A naive relay reads a remote table into RAM, then forwards it to the caller. That doubles latency and crashes intermediate edge boxes when a plant streams 10 million rows.

In `quack_mesh`, every relay hop **pipes chunks straight through** (`mesh_exec`) without buffering the full result set. That streaming contract creates a fundamental distinction between **two failure windows**:

```mermaid
sequenceDiagram
    participant C as Coordinator (hub)
    participant R1 as Relay 1 (primary)
    participant R2 as Relay 2 (backup)
    participant O as Owner (plant_17)

    Note over C,O: QS1 — Failure BEFORE first chunk (safe!)
    C->>R1: mesh_exec (attempt 1)
    R1--xC: connection refused / timeout (0 rows emitted)
    C->>R2: reroute once via alt_path
    R2->>O: forward envelope
    O-->>C: stream chunks 1..N (exact result, no duplicates)

    Note over C,O: QS2 — Failure AFTER first chunk (fail fast!)
    C->>R1: mesh_exec
    R1-->>C: chunk 1 delivered (rows > 0)
    R1--xC: network drop mid-stream
    C-->>C: MESH_STREAM_ABORTED (DO NOT retry!)
```

- **`QS1` (pre-chunk reroute-once):** If a transport error occurs *before* the coordinator emits a single row (`total_rows == 0`), retrying once on the precomputed backup path (`alt_path`) is completely indistinguishable from a slightly slower query — zero duplicates, zero missing rows. Non-retryable semantic/security errors (`MESH_SCHEMA_CHANGED`, `MESH_REVOKED`, `MESH_WRITE_DENIED`, `MESH_BAD_SIGNATURE`, `MESH_AUTHN_FAILED`, `MESH_AUTHZ_DENIED`, `MESH_WRITE_ERROR`, `MESH_QUERY_ERROR`) are **never** retried.
- **`QS2` (mid-stream fail-fast):** Once *any* chunk has been yielded to DuckDB's pipeline (`total_rows > 0`), retrying the query from scratch would silently emit duplicate rows (or mix two different snapshot states across chunks). `quack_mesh` therefore **refuses to retry** and raises `MESH_STREAM_ABORTED` immediately.

> **Schema drift protection:** Every remote scan attaches the cached `schema_hash` of the target table. If the owner ran `ALTER TABLE` since the coordinator last refreshed metadata, the owner rejects the query immediately with `MESH_SCHEMA_CHANGED` rather than silently misaligning columns or returning corrupt types.

Concurrency on each node is also explicitly bounded by **`mesh_max_inflight`** (default **`256`**) via the RAII `MeshInflightGuard`, and every envelope carries a hard **`deadline_ms`** derived from **`mesh_query_timeout`** (default **`60,000 ms`**), preventing runaway retries or stalled relays from exhausting worker threads.

---

## 4. Single-Owner Idempotent Writes Without 2PC

Distributed two-phase commit (2PC) turns every transient WAN hiccup into a blocking coordinator outage requiring complex recovery logs and lock holding across factories. `quack_mesh` makes a deliberate, explicit trade-off:

- **One target owner per write transaction:** If a single transaction attempts to modify tables on two different remote nodes, `quack_mesh` rejects it immediately with **`MESH_MULTI_NODE_WRITE`**.
- **Disabled by default in `mesh_key` mode:** `mesh_allow_writes` defaults to **`false`** (`MESH_WRITE_DENIED`) so accidental write exposure on newly paired nodes is impossible.
- **Chunked staging + atomic commit:** Large `INSERT` / CTAS batches exceeding `mesh_inline_limit` (`4 MiB`) are staged via `EnvelopeKind::WRITE_STAGE` into owner-local staging (`mesh_tmp`), then finalized with `EnvelopeKind::WRITE_COMMIT`.
- **Idempotency via `_quack_mesh.write_log`:** Every mutating envelope carries a unique `qid`. Before applying a write, the owner checks `_quack_mesh.write_log`. If a pre-chunk/ambiguous retry arrives for a `qid` that already committed, the owner acknowledges success cleanly without double-inserting rows.

**Why not 2PC?** Because in loosely coupled edge/OT networks, cross-plant atomic transactions are rare and dangerous, while reliable single-plant writes with duplicate-proof retries solve 95% of real operational workloads (audit entries, local status updates, staging drops) with a fraction of the failure modes.

---

## 5. SQL-First State (`_quack_mesh.*` & `SecretManager`)

`quack_mesh` has **zero custom dotfiles, zero YAML/TOML configs, and zero external state daemons**. Every piece of durable node state lives inside standard DuckDB primitives:

- **Topology & control tables (`_quack_mesh.*`):** `config`, `links`, `invites`, `pending_peers`, `revocations`, `lsa`, `write_log`, and `trace_local` live in the active database (or `state_catalog` when running `:memory:`). You can inspect, query, and audit them with plain `SELECT`.
- **Cryptographic secrets (`SecretManager`):** Ed25519 private keys (`quack_mesh_identity`), per-link tokens (`quack_mesh_peer`), and shared flat-mesh tokens (`quack_mesh_cluster_token`) are stored via DuckDB's `SecretManager` inside `secret_directory`, automatically redacted in `duckdb_secrets()`.

**Why this matters operationally:** Backing up a node is simply backing up its DuckDB file plus `secret_directory`. Restarting a node and restoring its entire topology — paired links, `dns_domain`, `tunnel_secret` auto-exports, `via_tunnel` links, `mdns`, pinned keys, and revocations — is literally a single zero-argument `CALL mesh_up();`.

---

## Related Reading

- **Operational guides:** [Federated Joins & Performance](../guides/02-federated-joins-and-performance.md) · [Writes & Idempotency](../guides/03-writes-and-idempotency.md) · [Operations, Routing & Failover](../guides/04-operations-routing-and-failover.md) · [Errors & Troubleshooting](../guides/06-errors-and-troubleshooting.md)
- **Other background essays:** [Mesh Modes & Discovery Principles](./01-mesh-modes-and-discovery.md) · [Security & Trust Principles](./02-security-and-trust-principles.md)
