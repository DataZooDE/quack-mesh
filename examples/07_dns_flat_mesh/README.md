# 07 — Flat-Mesh DNS Mode (Zero-Invite Loopback)

Starts two real DuckDB 2.0.1 processes (`hub` and hyphenated `plant-17`) using
offline RFC 6761 `*.mesh.localhost` DNS resolution — zero Docker, zero root,
zero `mesh_invite`, zero `mesh_join`, and zero idle gossip. Demonstrates:

1. Fail-closed `MESH_DNS_AUTH_REQUIRED` when `dns_domain` lacks auth/trust.
2. Zero-invite lazy auto-attach on quoted hyphenated `"plant-17".mes.orders` joined with local `sap.mara`.
3. Receiver-side TOFU Ed25519 key pinning on `plant-17` (`_quack_mesh.links`).
4. `mesh_status()` DNS columns, `mesh_doctor()` `dns_resolver` check, and `cluster_token` redaction in `duckdb_secrets()`.

Run standalone:

```bash
python3 examples/07_dns_flat_mesh/run.py
```

See [Guide 07: Flat-Mesh DNS Mode](../../docs/guides/07-dns-flat-mesh-tailscale-k8s.md).
