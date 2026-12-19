# 07 Flat-Mesh DNS Mode: Tailscale MagicDNS & Kubernetes

When every node can already reach its peers over a flat L3 overlay (**Tailscale**, **NetBird**, **WireGuard**) or inside a **Kubernetes** cluster (**CoreDNS** headless Service), you don't need invite tokens, manual `mesh_link_add`, or background gossip.

Set `dns_domain` in `CALL mesh_up(...)` and `quack_mesh` lazily resolves `<node_id>.<dns_domain>` on first query via DuckDB's pre-bind planner hook, validates the peer according to your chosen `dns_trust` mode, and runs with **0 bytes/sec idle control traffic**.

> **Deep dive:** For why exact-match RFC 1123 naming avoids silent collisions, see [Background 01: Mesh Modes & Discovery Principles](../background/01-mesh-modes-and-discovery.md). For what TOFU is, why `MESH_DNS_AUTH_REQUIRED` fails closed, and when to upgrade to `dns_txt` or `oauth`, see [Background 02: Security & Trust Principles](../background/02-security-and-trust-principles.md).

---

## 1. Exact-Match Naming & Quoted Identifiers

`quack_mesh` uses **exact RFC 1123 hostname matching** — there is no underscore-to-hyphen rewriting (`_` is invalid in DNS labels).

- Unhyphenated hostnames (`hub.tail12345.ts.net`) work unquoted: `hub.sap.mara`.
- Hyphenated hostnames (`plant-17.tail12345.ts.net`) must be **double-quoted** in SQL: `"plant-17".mes.orders`.
- Local database catalogs (`temp`, `memory`, `system`, `main`, etc.) and invalid DNS labels are ignored cleanly by the pre-bind hook.

---

## 2. Trust Modes & Fail-Closed Security

Setting `dns_domain` **fails closed** with `MESH_DNS_AUTH_REQUIRED` unless you explicitly configure authentication/trust:

| `dns_trust` | Required Companion Setting | How Peer Identity Is Verified |
|---|---|---|
| `'oauth'` | `auth_mode := 'quack_oauth'` | Every inbound request envelope (including `PING`, `LSDB_DELTA`, `TRACE`) requires a valid OIDC/JWT bearer token verified by `quack-oauth` (`MESH_AUTHN_FAILED` / `MESH_AUTHZ_DENIED`). |
| `'tofu'` | `cluster_token := '...'` | Constant-time shared cluster token admits link sessions; receivers pin each sender's Ed25519 key on first signed envelope (TOFU) and reject spoofed keys with `MESH_BAD_SIGNATURE`. |
| `'dns_txt'` | DNS `TXT` records | Receivers verify each sender's Ed25519 signature strictly against `_quack-mesh.<node_id>.<dns_domain> TXT "v=1;pk=<43-char-base64url>"` (missing/mismatched TXT → `MESH_BAD_SIGNATURE`). |
| `'network'` | Explicit opt-in only | Trusts WireGuard/Tailscale ACLs or cluster network policy to restrict link access; senders still sign envelopes with Ed25519 and receivers TOFU-pin keys. |

When `dns_trust` is omitted (`'auto'`):
- `auth_mode := 'quack_oauth'` selects `'oauth'`.
- Non-empty `cluster_token` selects `'tofu'`.
- Neither set throws `MESH_DNS_AUTH_REQUIRED`.

> **Tip:** `cluster_token` is persisted in DuckDB's `SecretManager` as secret `quack_mesh_cluster_token` (type `quack_mesh_peer`, redacted in `duckdb_secrets()`).

---

## 3. Tailscale MagicDNS

Every node in your tailnet gets `<hostname>.<tailnet>.ts.net` via MagicDNS. Use the same listen port across nodes (default `9494`), restrict access with a Tailscale ACL tag, and query directly with zero invites:

```json
{
  "acls": [
    {
      "action": "accept",
      "src": ["tag:quack-mesh"],
      "dst": ["tag:quack-mesh:9494"]
    }
  ]
}
```

Start each node with your tailnet domain and either `cluster_token` (recommended), `auth_mode := 'quack_oauth'`, or explicit `dns_trust := 'network'` (when relying solely on Tailscale ACLs):

```sql
-- check:multi-node
-- On plant-17 (MagicDNS: plant-17.tail12345.ts.net):
LOAD quack_mesh;
LOAD quack;
LOAD httpfs;

CALL mesh_up(
    node_id       := 'plant-17',
    listen        := 'quack:0.0.0.0:9494',
    advertise     := 'quack:plant-17:9494',
    dns_domain    := 'tail12345.ts.net',
    dns_port      := 9494,
    cluster_token := '<shared-cluster-token>'
);

-- On hub (MagicDNS: hub.tail12345.ts.net):
CALL mesh_up(
    node_id       := 'hub',
    listen        := 'quack:0.0.0.0:9494',
    advertise     := 'quack:hub:9494',
    dns_domain    := 'tail12345.ts.net',
    dns_port      := 9494,
    cluster_token := '<shared-cluster-token>'
);

-- Zero invite, zero link_add, zero sleep — first query lazily resolves plant-17.tail12345.ts.net:
SELECT m.matnr, count(*)::BIGINT AS cnt, round(sum(o.amount_eur), 2) AS total_eur
FROM   "plant-17".mes.orders o
JOIN   sap.mara m USING (matnr)
WHERE  m.mtart = 'FERT'
GROUP  BY m.matnr
ORDER  BY m.matnr;
```

Inspect active DNS configuration and health at any time:

```sql
-- check:multi-node
SELECT node_id, state, auth_mode, dns_domain, dns_port, dns_trust FROM mesh_status();
FROM mesh_doctor();   -- includes dns_resolver check
```

---

## 4. Kubernetes StatefulSet + Headless Service

With a headless Service (`clusterIP: None`), CoreDNS serves `A` records (`plant-0.quack-mesh.prod.svc.cluster.local`) and `SRV` records (`_quack-mesh._tcp.quack-mesh.prod.svc.cluster.local`). Enable `dns_srv := true` for proactive peer discovery on startup or call `FROM mesh_discover()` on demand.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: quack-mesh
  namespace: prod
spec:
  clusterIP: None
  publishNotReadyAddresses: false
  selector:
    app: quack-mesh
  ports:
    - name: quack-mesh
      port: 9494
      targetPort: 9494
      protocol: TCP
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: plant
  namespace: prod
spec:
  serviceName: quack-mesh
  replicas: 3
  selector:
    matchLabels:
      app: quack-mesh
  template:
    metadata:
      labels:
        app: quack-mesh
    spec:
      containers:
        - name: duckdb
          image: ghcr.io/your-org/duckdb-quack-mesh:2.0.1
          ports:
            - name: quack-mesh
              containerPort: 9494
          env:
            - name: POD_NAME
              valueFrom:
                fieldRef:
                  fieldPath: metadata.name
          volumeMounts:
            - name: data
              mountPath: /data
            - name: tls
              mountPath: /etc/quack-mesh/tls
              readOnly: true
      volumes:
        - name: tls
          secret:
            secretName: mesh-node-tls # e.g. issued by cert-manager
  volumeClaimTemplates:
    - metadata:
        name: data
      spec:
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: 20Gi
```

Inside each pod (with `quack_oauth_server` configured against your OIDC issuer):

```sql
-- check:multi-node
CALL mesh_up(
    node_id       := 'plant-0',
    listen        := 'quack:0.0.0.0:9494',
    advertise     := 'quack:plant-0.quack-mesh.prod.svc.cluster.local:9494',
    dns_domain    := 'quack-mesh.prod.svc.cluster.local',
    dns_port      := 9494,
    dns_srv       := true,
    auth_mode     := 'quack_oauth',
    disable_ssl   := false,
    ssl_cert_file := '/etc/quack-mesh/tls/tls.crt',
    ssl_key_file  := '/etc/quack-mesh/tls/tls.key',
    ssl_ca_file   := '/etc/quack-mesh/tls/ca.crt'
);

-- Refresh SRV peers on demand (falls back to dns_domain for K8s headless Services):
FROM mesh_discover();

-- Cross-pod UNION ALL aggregate pushdown:
SELECT plant, count(*)::BIGINT AS orders
FROM (
    SELECT plant FROM "plant-0".mes.orders
    UNION ALL
    SELECT plant FROM "plant-1".mes.orders
    UNION ALL
    SELECT plant FROM "plant-2".mes.orders
) all_orders
GROUP BY plant
ORDER BY plant;
```

---

## 5. Cryptographic DNS Pinning (`dns_trust := 'dns_txt'`)

When you control the DNS zone (CoreDNS, Route 53, Cloud DNS, PowerDNS) and want receivers to verify sender Ed25519 keys without TOFU, publish each node's base64url public key (`SELECT pubkey FROM _quack_mesh.config`) as a `TXT` record:

```dns
_quack-mesh.hub        IN TXT "v=1;pk=<43-char-base64url-ed25519-pubkey>"
_quack-mesh.plant-17   IN TXT "v=1;pk=<43-char-base64url-ed25519-pubkey>"
```

Start receivers with `dns_trust := 'dns_txt'`:

```sql
-- check:multi-node
CALL mesh_up(
    node_id    := 'plant-17',
    listen     := 'quack:0.0.0.0:9494',
    advertise  := 'quack:plant-17:9494',
    dns_domain := 'mesh.local',
    dns_port   := 9494,
    dns_trust  := 'dns_txt'
);
```

Receivers resolve `_quack-mesh.<origin>.<dns_domain>` (caching positive TTLs clamped to `[5s, 300s]` and negative `NXDOMAIN` for `10s`) and reject missing, malformed, or mismatched signatures with `MESH_BAD_SIGNATURE`.

---

## 6. Hybrid Topologies & Idle Gossip Behavior

You can mix flat-DNS nodes with paired multi-hop relays for firewalled edge sites:

- **Route priority:** `1.` direct `mesh_links()` (`paired` / `dns` / `srv`) → `2.` multi-hop LSDB Dijkstra route → `3.` on-demand `dns_domain` resolution.
- **No clobbering:** DNS `A` lookups and `mesh_discover()` never overwrite an explicitly paired link (`source = 'paired'`).
- **Idle gossip:** When `dns_domain` is set without an explicit `pull_interval` and there are no paired links, `pull_interval_ms` defaults to `0` (gossip thread is not spawned — **0 bytes/sec** idle traffic). Once you pair a relay or pass `pull_interval := INTERVAL 5 SECOND`, LSDB gossip runs normally.

---

## 7. Quick Local Loopback Check

Run the offline 2-process `.localhost` example (requires zero Docker or root):

```bash
python3 examples/07_dns_flat_mesh/run.py
```

And see the full CoreDNS + Keycloak Docker E2E suite in `test/e2e/test_dns_flat_mesh.py`.

Next: [06 Errors & Troubleshooting](06-errors-and-troubleshooting.md).
