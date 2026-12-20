# Examples

One runnable script per task. Each starts real separate DuckDB 2.0.1 processes on
loopback ports, runs the scenario end-to-end, prints formatted output tables,
and ends with assertions that `make examples` runs (`scripts/run_examples.sh -v`
prints the full output tables too).

Run all examples from a checkout of this repository:

```bash
make examples
# or with full table output:
./scripts/run_examples.sh -v
```

| Example | You want to | Guide |
|---|---|---|
| [01_quickstart_3node_mesh](01_quickstart_3node_mesh/README.md) | pair a 3-node mesh (`hub` <-> `region` <-> `plant_17`), run 2-hop `mesh_ping` and a federated join | [01](../docs/guides/01-getting-started.md) |
| [02_federated_join_and_trace](02_federated_join_and_trace/README.md) | run a selective 50-key join + 2-plant `UNION ALL` aggregate and inspect `EXPLAIN` & `mesh_trace()` | [02](../docs/guides/02-federated-joins-and-performance.md) |
| [03_routed_writes_and_restart](03_routed_writes_and_restart/README.md) | opt in to `mesh_allow_writes`, run 2-hop DML + `MESH_MULTI_NODE_WRITE`, and restart with `CALL mesh_up()` | [03](../docs/guides/03-writes-and-idempotency.md) |
| [04_failover_key_rotation_revoke](04_failover_key_rotation_revoke/README.md) | fail over a 4-node diamond on relay kill, rotate Ed25519 keys, revoke a peer, and run `mesh_doctor()` | [04](../docs/guides/04-operations-routing-and-failover.md) |
| [05_tls_and_quack_oauth](05_tls_and_quack_oauth/README.md) | configure 2-hop TLS with CA verification, verify rogue-CA rejection, and see `quack-oauth` setup | [05](../docs/guides/05-security-tls-and-quack-oauth.md) |
| [06_python_client](06_python_client/README.md) | query a 2-hop mesh from a Python `duckdb` client into records and inspect `mesh_trace()` / `mesh_status()` | [01](../docs/guides/01-getting-started.md) |
| [07_dns_flat_mesh](07_dns_flat_mesh/README.md) | run zero-invite, zero-gossip flat-DNS lazy join (`"plant-17".mes.orders`) over offline `*.mesh.localhost` | [07](../docs/guides/07-dns-flat-mesh-tailscale-k8s.md) |
| [08_mdns_local_discovery](08_mdns_local_discovery/README.md) | discover peers via standard mDNS (`_quack-mesh._tcp.local`, `mdns := true`) with zero gossip and join `"plant-17"` | [08](../docs/guides/08-quack-tunnel-and-mdns.md) |
| [09_anofox_viz_dashboard](09_anofox_viz_dashboard/README.md) | export live 3-node + 25-node same-host snapshots, run `mesh_reconcile()`, and lint `dashboards/mesh_console*.sql` | [09](../docs/guides/09-visualizing-the-mesh.md) |
