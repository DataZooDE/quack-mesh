# 05 — Link TLS & `quack-oauth` Setup

Generates ephemeral localhost test-CA and rogue-CA certificates via `openssl`,
configures a 2-hop TLS mesh (`hub` <-> `region` <-> `plant_17`, `disable_ssl := false`),
verifies:

1. A 2-hop query succeeds over TLS with `ssl_ca_file` verification enabled.
2. Connecting to a peer presenting a rogue-CA certificate is rejected.
3. How to configure `quack_oauth_policies` and session-scoped
   `SET mesh_principal_token = '...'` on `quack_oauth` nodes.

Run standalone:

```bash
python3 examples/05_tls_and_quack_oauth/run.py
```

See [Guide 05: Security, TLS & `quack-oauth`](../../docs/guides/05-security-tls-and-quack-oauth.md).
