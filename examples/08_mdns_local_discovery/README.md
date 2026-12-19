# 08 — Local mDNS / DNS-SD Discovery (`mdns := true`)

Starts two real DuckDB 2.0.1 processes (`hub` and hyphenated `plant-17`) using
standard RFC 6762 / 6763 mDNS (`_quack-mesh._tcp.local`, UDP `224.0.0.251:5353`)
with zero DNS server, zero invites, and zero idle gossip:

1. Fail-closed `MESH_DNS_AUTH_REQUIRED` when `mdns := true` lacks auth/trust.
2. `CALL mesh_discover()` finds `plant-17` (`source = 'mdns'`).
3. Federated join on quoted hyphenated `"plant-17".mes.orders` joined with local `sap.mara`.
4. `mesh_status()` `mdns = true`, `mesh_doctor()` `mdns_sd = OK`, and clean `mesh_down()` goodbye (`TTL = 0`).

Run standalone:

```bash
python3 examples/08_mdns_local_discovery/run.py
```

See [Guide 08: `quack-tunnel` & Local mDNS Discovery](../../docs/guides/08-quack-tunnel-and-mdns.md).
