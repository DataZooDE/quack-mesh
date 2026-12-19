# M0b Empirical Findings: Quack 2.0.1 R1, R7, and Contract Behavior

Environment:
- DuckDB `v2.0.1` (`8d78114e90`) CLI + Python `duckdb==2.0.1`
- Stock signed `quack` extension (`3bc63c01f8`) + `httpfs` (`f71cfdb4bf`)
- Topology: 3-container isolated Docker Compose chain (`node_c` on `net_cb` ↔ `node_b` on `net_cb,net_ba` ↔ `node_a` on `net_ba`), `internal: true` bridge networks.
- Datasets: `node_a.orders` (1,000,000 rows), `node_a.work_instructions` (10,000 rows), `node_b.mara` (50,000 rows).

## R1 Verdict: `Invalid Input Error: Invalid connection id`

1. **Multi-chunk transfer is reliable over healthy Quack 2.0.1 connections (10/10 GREEN):**
   - Tested 10 consecutive runs across both Python `duckdb==2.0.1` and DuckDB `2.0.1` CLI over real isolated Docker networks:
     - 1-hop (`B -> A`) 1M-row full fetchall: **10/10**
     - 1-hop (`B -> A`) 1M-row local join: **10/10**
     - 1-hop (`B -> A`) 10M-row local join: **10/10**
     - 2-hop (`C -> B -> A`) 1M-row full fetchall (`nb.query` and `quack_query`): **10/10**
     - 2-hop (`C -> B -> A`) 1M-row local join (`nb.query` and `quack_query`, Python & CLI): **10/10**
     - 2-hop (`C -> B -> A`) 10M-row local join: **10/10**
   - Client settings matrix (all **10/10** for both `ATTACH` and `quack_query` when server uses defaults):
     - `default_reused`, `default_fresh`, `threads=1`, `httpfs_connection_caching=false`, `quack_enable_reconnects=true` (reused & fresh).
   - Server settings matrix:
     - `threads=1`, `quack_enable_reconnects=true`, `quack_result_ttl=10`: **all pass**.
     - **Pitfall found:** lowering `quack_server_max_connections=64` (from default `1024`) caused `IO Error: Server returned nothing (no headers, no data)` during 1M-row multi-chunk scans. Keep `quack_server_max_connections` at default `1024` (or ≥ default).

2. **Exact root cause of `Invalid Input Error: Invalid connection id`:**
   - Reproduced deterministically in `test_r1_stale_attach_invalid_connection_id_repro`:
     - `ATTACH` caches a server-side `connection_id` (`quack_connection_id(...)`). If the upstream server restarts (or loses its in-memory connection table), subsequent queries on the stale `ATTACH` fail with `Invalid Input Error: Invalid connection id` (or `TransactionContext Error: Failed to commit: Invalid connection id`) without auto-reconnecting.
     - By contrast, stateless `quack_query(uri, sql, ...)` succeeds immediately after upstream restart.
   - **Architectural takeaway for `quack_mesh`:**
     - Using `quack_query(...)` (or re-establishing `ATTACH` / `mesh_exec` links on `Invalid connection id`) cleanly prevents R1 without requiring chunked cursor paging in `MeshFragmentScan` for healthy links (though pre-chunk reroute-once in M2 handles link/server restarts cleanly).
     - Note: in offline Docker containers, `LOAD httpfs` must be pre-installed/loaded alongside `quack` before calling `quack_serve`, otherwise Quack raises a read-only crypto module error.

## F7 Contract Caveat: Double Execution in Stock `quack_query` / `<db>.query()`

- 1-hop `INSERT INTO na.work_instructions ...` via `ATTACH` executes **1×**.
- `FROM nb.query('INSERT ... RETURNING ...')` and `FROM quack_query(..., 'INSERT ... RETURNING ...')` execute the SQL **2×** on the owner (`Bind` + `Execute`), inserting 2 rows while returning 1 row.
- This directly validates the `quack_mesh` M1 design: `mesh_exec` must NOT execute mutating SQL during `Bind` (return static/typed schema or prepare-only), and owner writes must enforce `qid` idempotency via `_quack_mesh.write_log`.

## R7 Empirical SQL Payload Limits & Recommended `mesh_inline_limit`

Measured over Docker `chain-3` (`node_c -> node_b` 1-hop via `quack_query`, `node_c -> node_b -> node_a` 2-hop via `nb.query('SELECT * FROM na.query(...)')`):

| Payload | 1-hop `VALUES` | 2-hop `VALUES` | 1-hop Literal | 2-hop Literal |
|---|---|---|---|---|
| **1 MB** | OK (1038 rows, 0.23s) | OK (1038 rows, 0.35s) | OK (0.12s) | OK (0.16s) |
| **4 MB** | OK (4152 rows, 0.83s) | OK (4152 rows, 1.07s) | OK (0.44s) | OK (0.65s) |
| **8 MB** | OK (8305 rows, 1.68s) | OK (8305 rows, 2.07s) | OK (0.76s) | OK (1.40s) |
| **16 MB** | OK (16611 rows, 2.26s) | OK (16611 rows, 2.64s) | OK (1.52s) | OK (2.55s) |
| **32 MB** | — | — | OK (3.83s) | OK (6.37s) |
| **64 MB** | — | — | OK (7.25s) | OK (12.87s) |

- **Recommended `mesh_inline_limit` default:** **`4 MB` (`4194304` bytes)** (matches HLD/plan 4 MB batch sizing, keeps 2-hop relay parse + transport latency around ~1 s, and retains ≥ 4×–16× headroom under Quack 2.0.1's actual wire limit).

## Environment Note (`tc netem`)

- `tc_netem` / `tc_clear` helpers in `conftest.py` are implemented and ready. On the current host kernel (`7.3.8-arch1-1` with `/lib/modules/7.3.9-arch1-1` updated on disk pre-reboot), `sch_netem` is unavailable (`Error: Specified qdisc kind is unknown.`), so `test_tc_netem_helper_works` skips explicitly until `sch_netem` is present.
