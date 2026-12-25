# 08 `quack-tunnel` Integration & Local mDNS Discovery

`quack_mesh` keeps its core pure C++17 with **zero** Go, `libssh2`, or Avahi dependencies, while letting you use two zero-gossip discovery/transport layers:

1. **[`quack-tunnel`](https://github.com/DataZooDE/quack-tunnel)** *(formerly `erpl_tunnel`)* (optional DuckDB extension, called purely via SQL): **Tailscale / Headscale** (`tsnet` + tags), **NetBird**, and **OpenSSH bastions** (`ssh -R` / `ssh -L`).
2. **Standard mDNS / DNS-SD** (built in, pure POSIX sockets): `_quack-mesh._tcp.local` on UDP `224.0.0.251:5353` (RFC 6762 / 6763), interoperable with `avahi-browse` and `dns-sd`.

Both modes run with **0 bytes/sec idle control traffic** (`pull_interval` defaults to `0` when no paired multi-hop links exist) and enforce the same **fail-closed** security model (`MESH_DNS_AUTH_REQUIRED`).

> **Deep dive:** For SQL-level tunnel bridging, `IP_MULTICAST_IF`, and mDNS boundaries, see [Background 01: Mesh Modes & Discovery Principles](../background/01-mesh-modes-and-discovery.md). For why per-link `disable_ssl` is safe on `127.0.0.1` forwards and how mDNS TXT verification relates to TOFU, see [Background 02: Security & Trust Principles](../background/02-security-and-trust-principles.md).

---

## 1. Which Mode Should I Use?

| Environment | Setting | Discovery | Idle Gossip |
|---|---|---|---|
| **Tailscale / Headscale** (no OS `tailscaled`) | `tunnel_secret := 'ts'` | `tunnel_peers(secret, tag, online_only)` filtered by `tunnel_tag` (default `'tag:quack-tunnel'`) | `0 B/s` |
| **Kubernetes / OS MagicDNS** | `dns_domain := '...'` | CoreDNS / MagicDNS `A`/`AAAA`/`SRV`/`TXT` ([Guide 07](07-dns-flat-mesh-tailscale-k8s.md)) | `0 B/s` |
| **Local LAN / Dev / Same-Subnet Containers** | `mdns := true` | Multicast `_quack-mesh._tcp.local` (`PTR` + `SRV` + `TXT` + `A`) | `0 B/s` |
| **NetBird** (`quack_tunnel`) | `tunnel_secret := 'nb'` / `via_tunnel` | `tunnel_peers(secret, online_only := true)` (tag filter disabled automatically) + `tunnel_self()` | `0 B/s` |
| **SSH Bastion** (`quack_tunnel`) | `tunnel_secret` (`ssh -R`) / `via_tunnel` (`ssh -L`) | Explicit links (SSH has no peer directory or tags) | `0 B/s` |
| **Multi-Hop Segmented Relay Hierarchy** (`hub` → `region` → `plant_17`) | `mesh_invite` / `mesh_join` | LSDB pull gossip + hop-constrained Dijkstra failover (`QS1`) | 5 s default |

---

## 2. Tailscale / Headscale via `quack_tunnel` (Zero `tailscaled`, Zero Gossip)

Load `quack_tunnel` before using `tunnel_secret` or `via_tunnel` (otherwise `quack_mesh` throws `MESH_TUNNEL_EXTENSION_MISSING` with an actionable hint).

`quack_tunnel` always advertises `tag:quack-tunnel`, so your Tailscale/Headscale ACL policy needs:

```json
{
  "tagOwners": {
    "tag:quack-tunnel": ["duckdb@"]
  },
  "acls": [
    {
      "action": "accept",
      "src": ["tag:quack-tunnel"],
      "dst": ["tag:quack-tunnel:9494"]
    }
  ]
}
```

> **Headscale note:** Tags are granted by the **preauth key**, not only by client advertisement — mint node keys with `headscale preauthkeys create --user <uid> --reusable --tags tag:quack-tunnel`. Untagged decoy nodes are ignored automatically by the default `tunnel_tag := 'tag:quack-tunnel'` filter.

```sql
-- check:multi-node
LOAD quack_tunnel;
LOAD quack_mesh;
LOAD quack;
LOAD httpfs;

CREATE OR REPLACE SECRET ts (
    TYPE tunnel,
    backend 'tailscale',
    auth_key 'tskey-auth-...',
    -- Omit control_url for Tailscale cloud, or point at Headscale:
    -- control_url 'http://headscale.internal:8080',
    hostname 'hub',
    state_dir '/data/ts_state',
    ephemeral true
);

-- Automatically runs PRAGMA tunnel_export, derives advertise from tunnel_self(),
-- discovers peers tagged 'tag:quack-tunnel', and disables idle gossip (0 B/s):
CALL mesh_up(
    node_id       := 'hub',
    listen        := 'quack:127.0.0.1:9494',
    tunnel_secret := 'ts',
    tunnel_tag    := 'tag:quack-tunnel',  -- default; pass '' to disable tag filter
    tunnel_port   := 9494,
    cluster_token := '<shared-cluster-token>'
);

-- Proactive discovery from Tailscale peer map (zero gossip, no API token):
FROM mesh_discover();

-- Or lazy on first query (opens tunnel_import on a free 127.0.0.1 port automatically):
SELECT m.matnr, count(*)::BIGINT AS cnt
FROM   "plant-17".mes.orders o
JOIN   sap.mara m USING (matnr)
GROUP  BY m.matnr
ORDER  BY m.matnr;
```

Client-only hubs can pass `listen := ''` (no local listener or `tunnel_export`) and still lazily open `tunnel_import` connections on first query. `CALL mesh_down()` closes **only** tunnels owned by `quack_mesh` — unrelated user-managed tunnels stay open.

---

## 3. NetBird via `quack_tunnel`

```sql
-- check:multi-node
LOAD quack_tunnel;
LOAD quack_mesh;

CREATE OR REPLACE SECRET nb (
    TYPE tunnel,
    backend 'netbird',
    setup_key '<netbird-setup-key>',
    hostname 'hub'
);

CALL mesh_up(
    node_id       := 'hub',
    listen        := 'quack:127.0.0.1:9494',
    tunnel_secret := 'nb',
    tunnel_port   := 9494,
    cluster_token := '<shared-cluster-token>'
);
```

- **Automatic peer discovery:** `quack_tunnel` exposes NetBird peers directly through `tunnel_peers()` (managed server-side access groups, empty `tags`), so `quack_mesh` automatically passes no tag filter when `backend = 'netbird'` — `mesh_discover()` and lazy first-query resolution work out of the box alongside explicit `via_tunnel := 'nb'` links.
- On Linux kernels without `ip_set_hash_net`, set `NB_FORCE_USERSPACE_FIREWALL=true` in the container environment.

---

## 4. OpenSSH Bastion via `quack_tunnel`

Both `TYPE ssh_tunnel` and `TYPE tunnel` (which defaults to `backend = 'ssh'` when omitted) work with `quack_mesh`. Always configure `host_key_fingerprint` in production.

Tunneled `127.0.0.1` forwards automatically force **per-link `disable_ssl = true`** (SSH already encrypts the hop) without disabling TLS on your other direct links.

### Pattern 1 — `ssh -R` Export (`plant-17` publishes through bastion)

```sql
-- check:multi-node
-- On plant-17 (no inbound firewall access needed):
LOAD quack_tunnel;
LOAD quack_mesh;

CREATE OR REPLACE SECRET bastion (
    TYPE ssh_tunnel,
    host 'bastion.corp',
    port 22,
    user 'jump',
    private_key_path '/keys/id_ed25519',
    host_key_fingerprint 'SHA256:...'
);

CALL mesh_up(
    node_id            := 'plant-17',
    listen             := 'quack:0.0.0.0:9494',
    advertise          := 'quack:bastion.corp:19494',
    tunnel_secret      := 'bastion',
    tunnel_port        := 9494,
    tunnel_remote_port := 19494,  -- or 0 for server-allocated SSH port
    cluster_token      := '<shared-cluster-token>'
);
```

### Pattern 2 — `ssh -L` Import (`hub` reaches isolated `plant-17` via bastion)

```sql
-- check:multi-node
-- On hub (zero direct L3 route to plant-17):
LOAD quack_tunnel;
LOAD quack_mesh;

CREATE OR REPLACE SECRET bastion (
    TYPE tunnel,  -- defaults to backend = 'ssh'
    host 'bastion.corp',
    port 22,
    user 'jump',
    private_key_path '/keys/id_ed25519',
    host_key_fingerprint 'SHA256:...'
);

CALL mesh_up(
    node_id       := 'hub',
    listen        := 'quack:127.0.0.1:9494',
    advertise     := 'quack:127.0.0.1:9494',
    cluster_token := '<shared-cluster-token>'
);

-- Register peer pubkeys symmetrically and add via_tunnel link:
CALL mesh_link_add(
    'plant-17',
    'quack:10.239.53.17:9494',
    '<plant-17-ed25519-pubkey>',
    token      := '<shared-cluster-token>',
    via_tunnel := 'bastion'
);

SELECT count(*)::BIGINT FROM "plant-17".mes.orders;
FROM mesh_doctor();  -- checks tunnel_export (on plant-17) and tunnel_links (on hub)
```

> **Transport details (`quack_tunnel`):**
> - Managed imports pass `local_port = 0` so the OS allocates an ephemeral loopback port atomically and `quack_mesh` reads back `local_port` and `healthy` from `tunnels()` with zero TOCTOU retries.
> - SSH forwarding is mutex-guarded and thread-safe, so concurrent federated queries and background LSDB gossip safely share a single bastion connection (no `pull_interval := INTERVAL 0 SECOND` workaround required).

---

## 5. Local LAN & Dev mDNS / DNS-SD (`mdns := true`)

On a single L2 subnet (laptops, lab rigs, dev Docker bridge), enable standard RFC 6762 / 6763 mDNS (`_quack-mesh._tcp.local`, UDP `224.0.0.251:5353`) with zero daemons and zero gossip:

```sql
-- check:multi-node
-- On plant-17 (10.239.51.17):
CALL mesh_up(
    node_id       := 'plant-17',
    listen        := 'quack:0.0.0.0:9494',
    advertise     := 'quack:10.239.51.17:9494',
    mdns          := true,
    cluster_token := '<dev-cluster-token>'
);

-- On hub (10.239.51.10):
CALL mesh_up(
    node_id       := 'hub',
    listen        := 'quack:0.0.0.0:9494',
    advertise     := 'quack:10.239.51.10:9494',
    mdns          := true,
    cluster_token := '<dev-cluster-token>'
);

FROM mesh_discover();                    -- PTR + SRV + TXT + A browse (source = 'mdns')
SELECT count(*) FROM "plant-17".mes.orders;  -- lazy mDNS resolve + auto-attach
FROM mesh_doctor();                      -- includes mdns_sd check
CALL mesh_down();                        -- emits mDNS goodbye (TTL=0)
```

- Each node advertises `PTR`, `SRV`, `A`, and `TXT "v=1;node=<node_id>;pk=<ed25519_pub>;tls=<0|1>"` — inspectable externally with `avahi-browse -rt _quack-mesh._tcp` or `dns-sd -B _quack-mesh._tcp`.
- mDNS is unauthenticated, so the announced `tls` flag is informational only: discovered links follow the local node's own `disable_ssl`. All nodes of one LAN mesh therefore need the same TLS setting.
- Setting `mdns := true` without `cluster_token`, `auth_mode := 'quack_oauth'`, `dns_trust := 'dns_txt'`, or explicit `dns_trust := 'network'` fails closed with `MESH_DNS_AUTH_REQUIRED`.
- On air-gapped VLANs or Docker `internal: true` bridges without a default route, `quack_mesh` explicitly sets `IP_MULTICAST_IF` and `IP_ADD_MEMBERSHIP` on the detected local IPv4 interface so multicast works out of the box.

Run the offline 2-process mDNS example locally:

```bash
python3 examples/08_mdns_local_discovery/run.py
```

See also the real Docker E2E suites: `test/e2e/test_mdns_local.py`, `test/e2e/test_tunnel_ssh.py`, and `test/e2e/test_tunnel_headscale.py`.
