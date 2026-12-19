# 04 — Failover, Key Rotation & Revocation

Starts a 4-node diamond topology (`hub` <-> `{region_a, region_b}` <->
`plant_17`), then:

1. Kills `region_a` and verifies `hub` automatically fails over to `region_b`
   for 2-hop queries to `plant_17`.
2. Rotates `hub`'s Ed25519 identity keypair via `mesh_rotate_key()`.
3. Revokes `region_a` via `mesh_revoke('region_a')`.
4. Inspects `mesh_doctor()` and `mesh_last_query_info()`.

Run standalone:

```bash
python3 examples/04_failover_key_rotation_revoke/run.py
```

See [Guide 04: Operations, Routing & Failover](../../docs/guides/04-operations-routing-and-failover.md).
