"""RED E2E suite for flat-mesh dns_domain mode (Tailscale MagicDNS & Kubernetes CoreDNS).

Covers all 6 scenarios over a real CoreDNS (`coredns/coredns:1.11.3`) + Keycloak HTTPS (`25.0`)
Docker network (`test/e2e/topologies/dns-flat.yml`) with exact RFC 1123 hostname matching
(quoted SQL identifiers for hyphenated hosts like "plant-17".mes.orders):

  0. CoreDNS readiness: A, SRV, and dynamically-reloaded TXT records + Keycloak HTTPS
  1. Zero-invite / zero-gossip first query + fail-closed MESH_DNS_AUTH_REQUIRED
  2. K8s-style SRV discovery (`CALL mesh_discover()`) + 3-plant UNION ALL aggregate pushdown
  3. TOFU key-pinning security: spoofed envelope signed by rogue key -> MESH_BAD_SIGNATURE
  4. `dns_trust := 'dns_txt'`: dynamic TXT pubkey succeeds; mismatched TXT -> MESH_BAD_SIGNATURE
  5. `quack_oauth` + `dns_domain`: real Keycloak JWT + policy_table (`mes.orders` OK, `hr.salaries` denied)
  6. Restart persistence: `docker compose restart hub` + zero-arg `CALL mesh_up();`
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from conftest import Chain3Cluster, E2E_DIR

DNS_FLAT_YML = E2E_DIR / "topologies" / "dns-flat.yml"
BASE_ZONE_FILE = E2E_DIR / "configs" / "coredns" / "mesh.local.zone"
COREDNS_IP = "10.239.42.53"
CLUSTER_TOKEN = "dns-e2e-cluster-secret-01"
BASE_SERIAL = 2026121901


def _write_zone(zone_path: Path, serial: int, txt_records: list[str] | None = None) -> None:
    lines = [
        "$ORIGIN mesh.local.",
        "$TTL 5",
        "@       IN SOA  ns1.mesh.local. admin.mesh.local. (",
        f"                {serial} ; serial",
        "                60         ; refresh",
        "                15         ; retry",
        "                300        ; expire",
        "                5          ; minimum",
        "        )",
        "        IN NS   ns1.mesh.local.",
        "",
        "ns1             IN A    10.239.42.53",
        "hub             IN A    10.239.42.10",
        "plant-17        IN A    10.239.42.17",
        "plant-03        IN A    10.239.42.13",
        "plant-05        IN A    10.239.42.15",
        "keycloak        IN A    10.239.42.20",
        "",
        "_quack-mesh._tcp IN SRV 0 10 9501 hub.mesh.local.",
        "_quack-mesh._tcp IN SRV 0 10 9501 plant-17.mesh.local.",
        "_quack-mesh._tcp IN SRV 0 10 9501 plant-03.mesh.local.",
        "_quack-mesh._tcp IN SRV 0 10 9501 plant-05.mesh.local.",
    ]
    if txt_records:
        lines.append("")
        lines.extend(txt_records)
    zone_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    zone_path.chmod(0o644)


def _dns_query_from_container(cluster: Chain3Cluster, service: str, qname: str, qtype: str) -> list:
    """Send a pure-stdlib RFC 1035 UDP DNS query to CoreDNS from inside a node container."""
    script = f"""
import json, random, socket, struct

TYPE_MAP = {{"A": 1, "TXT": 16, "SRV": 33}}
qname = {qname!r}
qtype = TYPE_MAP[{qtype!r}]

def encode_name(name):
    out = b""
    for label in name.strip(".").split("."):
        b = label.encode("ascii")
        out += bytes([len(b)]) + b
    return out + b"\\x00"

def decode_name(buf, offset):
    labels = []
    jumped = False
    orig_next = offset
    for _ in range(32):
        length = buf[offset]
        if length == 0:
            if not jumped:
                orig_next = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            ptr = ((length & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                orig_next = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        labels.append(buf[offset:offset + length].decode("ascii"))
        offset += length
    return ".".join(labels), orig_next

tid = random.randint(1, 65535)
pkt = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + encode_name(qname) + struct.pack("!HH", qtype, 1)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(2.0)
try:
    sock.sendto(pkt, ("{COREDNS_IP}", 53))
    resp, _ = sock.recvfrom(4096)
finally:
    sock.close()

_, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
off = 12
for _ in range(qdcount):
    _, off = decode_name(resp, off)
    off += 4

results = []
for _ in range(ancount):
    _, off = decode_name(resp, off)
    rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", resp[off:off + 10])
    off += 10
    rdata = resp[off:off + rdlen]
    if rtype == 1 and rdlen == 4:
        results.append(socket.inet_ntoa(rdata))
    elif rtype == 16:
        pos = 0
        chunks = []
        while pos < len(rdata):
            slen = rdata[pos]
            pos += 1
            chunks.append(rdata[pos:pos + slen].decode("utf-8"))
            pos += slen
        results.append("".join(chunks))
    elif rtype == 33:
        prio, weight, port = struct.unpack("!HHH", resp[off:off + 6])
        target, _ = decode_name(resp, off + 6)
        results.append({{"priority": prio, "weight": weight, "port": port, "target": target}})
    off += rdlen

print(json.dumps(results))
"""
    res = cluster.exec_python(service, script, timeout=20)
    return json.loads(res.stdout.strip().splitlines()[-1])


def _wait_for_txt(cluster: Chain3Cluster, service: str, qname: str, expected_substr: str, timeout: float = 8.0) -> list[str]:
    deadline = time.monotonic() + timeout
    last: list[str] = []
    while time.monotonic() < deadline:
        try:
            last = _dns_query_from_container(cluster, service, qname, "TXT")
            if any(expected_substr in rec for rec in last):
                return last
        except Exception:
            pass
        time.sleep(0.3)
    raise AssertionError(f"CoreDNS did not reload TXT {qname} containing {expected_substr!r}; last={last}")


def _acquire_alice_jwt(cluster: Chain3Cluster) -> tuple[str, str, str]:
    script = """
import base64, json, ssl, time, urllib.parse, urllib.request

ctx = ssl.create_default_context(cafile="/certs/ca.crt")
oidc_url = "https://keycloak:8443/realms/quack-test/.well-known/openid-configuration"
deadline = time.monotonic() + 90.0
cfg = None
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(oidc_url, timeout=2.0, context=ctx) as resp:
            cfg = json.loads(resp.read().decode("utf-8"))
            break
    except Exception:
        time.sleep(1.0)
assert cfg is not None, "Keycloak realm quack-test did not become ready within 90s"

data = urllib.parse.urlencode({
    "grant_type": "password",
    "client_id": "quack-client",
    "client_secret": "quack-client-test-secret",
    "username": "alice",
    "password": "secret",
}).encode("utf-8")
req = urllib.request.Request(cfg["token_endpoint"], data=data, method="POST")
with urllib.request.urlopen(req, timeout=5.0, context=ctx) as resp:
    tok_resp = json.loads(resp.read().decode("utf-8"))

jwt = tok_resp["access_token"]
parts = jwt.split(".")
payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload_b64))
assert claims["preferred_username"] == "alice", claims
print(json.dumps({"issuer": cfg["issuer"], "jwks_uri": cfg["jwks_uri"], "jwt": jwt}))
"""
    res = cluster.exec_python("hub", script, timeout=110)
    data = json.loads(res.stdout.strip().splitlines()[-1])
    return data["issuer"], data["jwks_uri"], data["jwt"]


def _generate_rogue_ed25519_and_sign_envelope(cluster: Chain3Cluster, service: str, origin: str, receiver: str, sql: str, kind: str = "QUERY") -> tuple[str, str]:
    """Generate a rogue Ed25519 keypair via openssl CLI inside container and sign a mesh_exec envelope.

    Returns (rogue_pubkey_b64url, envelope_wire_b64url).
    """
    script = f"""
import base64, json, os, subprocess, tempfile, time

def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

with tempfile.TemporaryDirectory() as d:
    priv_pem = os.path.join(d, "rogue.pem")
    pub_der = os.path.join(d, "rogue_pub.der")
    msg_path = os.path.join(d, "msg.bin")
    sig_path = os.path.join(d, "sig.bin")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", priv_pem], check=True)
    subprocess.run(["openssl", "pkey", "-in", priv_pem, "-pubout", "-outform", "DER", "-out", pub_der], check=True)
    raw_pub = open(pub_der, "rb").read()[-32:]
    pub_b64 = b64u(raw_pub)

    canonical = {{
        "batch": 0,
        "deadline_ms": int(time.time() * 1000) + 30000,
        "kind": {kind!r},
        "origin": {origin!r},
        "origin_pubkey": pub_b64,
        "principal": "",
        "qid": "q-rogue-tofu-001",
        "route": [{origin!r}, {receiver!r}],
        "schema_hash": "",
        "sql": {sql!r},
        "v": 1,
    }}
    canonical_bytes = json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode("utf-8")
    open(msg_path, "wb").write(canonical_bytes)
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", priv_pem, "-rawin", "-in", msg_path, "-out", sig_path], check=True)
    sig_b64 = b64u(open(sig_path, "rb").read())

    env = dict(canonical)
    env["hop"] = 1
    env["sig"] = sig_b64
    wire = b64u(json.dumps(env, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    print(json.dumps({{"pub": pub_b64, "wire": wire}}))
"""
    res = cluster.exec_python(service, script, timeout=20)
    data = json.loads(res.stdout.strip().splitlines()[-1])
    return data["pub"], data["wire"]


def _generate_rogue_pubkey_b64(cluster: Chain3Cluster, service: str) -> str:
    pub, _ = _generate_rogue_ed25519_and_sign_envelope(cluster, service, "plant-17", "hub", "SELECT 1")
    return pub


def _reset_nodes_to_cluster_token(cluster: Chain3Cluster) -> None:
    """Ensure all 4 nodes are started in flat-DNS cluster_token mode."""
    for node_id in ("hub", "plant-17", "plant-03", "plant-05"):
        cluster.node_sql(node_id, "CALL mesh_down()", check=False)
        cluster.node_sql(
            node_id,
            f"""
            CALL mesh_up(
                node_id       := '{node_id}',
                listen        := 'quack:0.0.0.0:9501',
                advertise     := 'quack:{node_id}:9501',
                dns_domain    := 'mesh.local',
                dns_port      := 9501,
                cluster_token := '{CLUSTER_TOKEN}'
            )
            """,
        )


@pytest.fixture(scope="module")
def dns_cluster(tmp_path_factory: pytest.TempPathFactory) -> tuple[Chain3Cluster, dict]:
    from scripts.gen_test_certs import generate_ca_and_node_certs

    cert_dir = tmp_path_factory.mktemp("dns_tls_certs")
    generate_ca_and_node_certs(cert_dir, ["hub", "plant-17", "plant-03", "plant-05", "keycloak"])

    zone_dir = tmp_path_factory.mktemp("coredns_zones")
    zone_dir.chmod(0o755)
    zone_path = zone_dir / "mesh.local.zone"
    shutil.copyfile(BASE_ZONE_FILE, zone_path)
    zone_path.chmod(0o644)

    state = {"zone_path": zone_path, "serial": BASE_SERIAL, "cert_dir": cert_dir}

    cluster = Chain3Cluster(
        compose_file=DNS_FLAT_YML,
        project_name="qm_dns_flat_e2e",
        services=("hub", "plant-17", "plant-03", "plant-05"),
    )
    extra_env = {
        "TLS_CERTS_DIR": str(cert_dir),
        "COREDNS_ZONE_DIR": str(zone_dir),
    }
    oauth_ext = os.environ.get("QUACK_OAUTH_EXT_PATH", "").strip()
    if oauth_ext:
        p = Path(oauth_ext).expanduser().resolve()
        if not p.is_file():
            pytest.fail(f"QUACK_OAUTH_EXT_PATH not found: {p}")
        extra_env["QUACK_OAUTH_EXT_DIR"] = str(p.parent)
        extra_env["QUACK_OAUTH_EXT_FILE"] = p.name
    cluster.up(
        mode="mesh",
        extra_env=extra_env,
        build=True,
    )
    try:
        # Wait until CoreDNS answers A query for hub.mesh.local
        deadline = time.monotonic() + 20.0
        last_err: Exception | str | None = None
        while time.monotonic() < deadline:
            try:
                ips = _dns_query_from_container(cluster, "hub", "hub.mesh.local", "A")
                if ips == ["10.239.42.10"]:
                    break
                last_err = f"unexpected answer: {ips}"
            except Exception as exc:
                last_err = exc
            time.sleep(0.3)
        else:
            logs = cluster._compose_cmd("logs", "--no-color", "coredns").stdout
            raise RuntimeError(f"CoreDNS did not become ready within 20s (last_err={last_err}):\n{logs}")
        yield cluster, state
    finally:
        cluster.down()


def test_00_coredns_resolves_a_srv_and_dynamic_txt(dns_cluster: tuple[Chain3Cluster, dict]) -> None:
    """Verify CoreDNS serves A, SRV, and dynamically-reloaded TXT records plus Keycloak HTTPS."""
    cluster, state = dns_cluster
    zone_path: Path = state["zone_path"]

    resolv = cluster.exec_sh("hub", "cat /etc/resolv.conf").stdout
    assert COREDNS_IP in resolv, f"Expected CoreDNS {COREDNS_IP} in /etc/resolv.conf:\n{resolv}"

    expected_a = {
        "hub.mesh.local": ["10.239.42.10"],
        "plant-17.mesh.local": ["10.239.42.17"],
        "plant-03.mesh.local": ["10.239.42.13"],
        "plant-05.mesh.local": ["10.239.42.15"],
    }
    for fqdn, expected_ip in expected_a.items():
        got = _dns_query_from_container(cluster, "hub", fqdn, "A")
        assert got == expected_ip, f"A record mismatch for {fqdn}: {got} != {expected_ip}"

    srv_recs = _dns_query_from_container(cluster, "hub", "_quack-mesh._tcp.mesh.local", "SRV")
    targets = {r["target"].rstrip(".") for r in srv_recs}
    assert targets == {
        "hub.mesh.local",
        "plant-17.mesh.local",
        "plant-03.mesh.local",
        "plant-05.mesh.local",
    }, f"Unexpected SRV records: {srv_recs}"
    assert all(r["port"] == 9501 for r in srv_recs), f"Unexpected SRV ports: {srv_recs}"

    # Verify live TXT reload via SOA serial increment
    probe_txt = "v=1;pk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    try:
        state["serial"] += 1
        _write_zone(zone_path, state["serial"], [f'_quack-mesh.plant-17 IN TXT "{probe_txt}"'])
        got_txt = _wait_for_txt(cluster, "hub", "_quack-mesh.plant-17.mesh.local", probe_txt)
        assert probe_txt in got_txt, got_txt
    finally:
        state["serial"] += 1
        _write_zone(zone_path, state["serial"])

    # Verify Keycloak HTTPS realm readiness over the same flat network
    issuer, jwks_uri, jwt = _acquire_alice_jwt(cluster)
    assert issuer.endswith("/realms/quack-test")
    assert "openid-connect/certs" in jwks_uri
    assert len(jwt.split(".")) == 3


def test_01_zero_invite_zero_gossip_first_query(dns_cluster: tuple[Chain3Cluster, dict]) -> None:
    """RED: Fail-closed MESH_DNS_AUTH_REQUIRED, then zero-invite lazy join on quoted hyphenated "plant-17"."""
    cluster, _state = dns_cluster

    # Fail-closed: dns_domain without quack_oauth, cluster_token, or dns_trust='network' must fail
    fail_closed = cluster.node_sql(
        "hub",
        """
        CALL mesh_up(
            node_id    := 'hub',
            listen     := 'quack:0.0.0.0:9501',
            advertise  := 'quack:hub:9501',
            dns_domain := 'mesh.local',
            dns_port   := 9501
        )
        """,
        check=False,
    )
    assert not fail_closed["ok"] and "MESH_DNS_AUTH_REQUIRED" in fail_closed["error"], (
        f"Expected MESH_DNS_AUTH_REQUIRED, got: {fail_closed}"
    )

    _reset_nodes_to_cluster_token(cluster)

    # Zero invite, zero join, zero link_add, zero sleep — first query lazily resolves plant-17.mesh.local!
    join_sql = """
    SELECT m.matnr, count(*)::BIGINT AS cnt, round(sum(o.amount_eur), 2) AS total_eur
    FROM "plant-17".mes.orders o
    JOIN sap.mara m USING (matnr)
    WHERE m.mtart = 'FERT' AND m.matnr <= 'MAT-000800'
    GROUP BY m.matnr
    ORDER BY m.matnr
    """
    res = cluster.node_sql("hub", join_sql)
    assert len(res["rows"]) == 200, f"Expected 200 materials, got {len(res['rows'])}"
    total_orders = sum(r[1] for r in res["rows"])
    assert total_orders == 4000, f"Expected 4000 matching orders, got {total_orders}"

    # Verify semi-join reduction via mesh_trace()
    lqi = cluster.node_sql("hub", "FROM mesh_last_query_info()")["rows"]
    assert lqi, "mesh_last_query_info() returned empty"
    qid = lqi[0][0]
    trace_p17 = cluster.node_sql(
        "hub",
        f"SELECT node, rows, bytes FROM mesh_trace('{qid}') WHERE node = 'plant-17'",
    )["rows"]
    assert trace_p17, f"Missing plant-17 trace rows for {qid}"
    assert max(r[1] for r in trace_p17) <= int(total_orders * 1.2), f"Expected semi-join pushdown, got {trace_p17}"

    # Verify exact DNS FQDN in mesh_links()
    links = cluster.node_sql("hub", "SELECT peer_id, uri FROM mesh_links() WHERE peer_id = 'plant-17'")["rows"]
    assert len(links) == 1 and "plant-17.mesh.local" in links[0][1], f"Unexpected link entry: {links}"

    # Verify idle gossip disabled (0s default): seq in mesh_nodes() must not advance over 6s
    seq0 = cluster.node_sql("hub", "SELECT last_seq FROM mesh_nodes() WHERE node = 'hub'")["rows"][0][0]
    time.sleep(6.0)
    seq1 = cluster.node_sql("hub", "SELECT last_seq FROM mesh_nodes() WHERE node = 'hub'")["rows"][0][0]
    assert seq1 == seq0, f"Expected 0 idle gossip ticks in pure flat-DNS mode, seq advanced {seq0} -> {seq1}"


def test_02_srv_discovery_and_union_all_pushdown(dns_cluster: tuple[Chain3Cluster, dict]) -> None:
    """RED: K8s-style CALL mesh_discover() discovers all plants via CoreDNS SRV and enables 3-plant UNION ALL."""
    cluster, _state = dns_cluster
    disc = cluster.node_sql("hub", "FROM mesh_discover()")
    discovered_ids = {r[0] for r in disc["rows"]}
    assert {"plant-17", "plant-03", "plant-05"}.issubset(discovered_ids), (
        f"Expected all 3 plants from SRV discovery, got: {disc}"
    )

    uc3_sql = """
    SELECT plant, count(*)::BIGINT AS cnt, round(sum(amount_eur), 2) AS total_eur
    FROM (
        SELECT plant, amount_eur FROM "plant-17".mes.orders
        UNION ALL
        SELECT plant, amount_eur FROM "plant-03".mes.orders
        UNION ALL
        SELECT plant, amount_eur FROM "plant-05".mes.orders
    ) all_orders
    GROUP BY plant
    ORDER BY plant
    """
    exp = cluster.node_sql("hub", f"EXPLAIN {uc3_sql}")["rows"][0][1]
    assert exp.count("MeshFragmentScan") >= 3, f"Expected >=3 pushed fragments in EXPLAIN:\n{exp}"

    rows = cluster.node_sql("hub", uc3_sql)["rows"]
    counts = {r[0]: r[1] for r in rows}
    assert counts == {"P03": 100_000, "P05": 100_000, "P17": 1_000_000}, f"Unexpected UNION ALL counts: {counts}"


def test_03_tofu_key_pinning_rejects_spoofed_key(dns_cluster: tuple[Chain3Cluster, dict]) -> None:
    """RED: After plant-17 TOFU-pins hub's Ed25519 key, a spoofed hub envelope fails MESH_BAD_SIGNATURE."""
    cluster, _state = dns_cluster

    pinned = cluster.node_sql(
        "plant-17",
        "SELECT pubkey FROM _quack_mesh.links WHERE peer_id = 'hub'",
    )["rows"]
    assert pinned and pinned[0][0], f"Expected TOFU-pinned pubkey for hub in plant-17 links: {pinned}"

    _rogue_pub, forged_wire = _generate_rogue_ed25519_and_sign_envelope(
        cluster, "hub", "hub", "plant-17", "SELECT 1"
    )
    spoof_res = cluster.node_sql(
        "hub",
        f"FROM quack_query('quack:plant-17.mesh.local:9501', 'FROM mesh_exec(''{forged_wire}'')', disable_ssl=true, token='{CLUSTER_TOKEN}')",
        check=False,
    )
    assert not spoof_res["ok"] and "MESH_BAD_SIGNATURE" in spoof_res["error"], (
        f"Expected MESH_BAD_SIGNATURE for spoofed TOFU key, got: {spoof_res}"
    )


def test_04_dns_txt_trust_and_mismatch_rejected(dns_cluster: tuple[Chain3Cluster, dict]) -> None:
    """RED: Receiver plant-17 with dns_trust := 'dns_txt' verifies callers against CoreDNS TXT pubkeys."""
    cluster, state = dns_cluster
    zone_path: Path = state["zone_path"]

    hub_pub = cluster.node_sql("hub", "SELECT pubkey FROM _quack_mesh.config")["rows"][0][0]
    rogue_pub = _generate_rogue_pubkey_b64(cluster, "hub")

    try:
        # Publish hub's real pubkey and a mismatched rogue pubkey for plant-03 in CoreDNS TXT records
        state["serial"] += 1
        _write_zone(
            zone_path,
            state["serial"],
            [
                f'_quack-mesh.hub IN TXT "v=1;pk={hub_pub}"',
                f'_quack-mesh.plant-03 IN TXT "v=1;pk={rogue_pub}"',
            ],
        )
        _wait_for_txt(cluster, "plant-17", "_quack-mesh.hub.mesh.local", hub_pub)
        _wait_for_txt(cluster, "plant-17", "_quack-mesh.plant-03.mesh.local", rogue_pub)

        # Configure receiver plant-17 to verify inbound request envelopes via CoreDNS TXT records
        cluster.node_sql("plant-17", "CALL mesh_down()", check=False)
        cluster.node_sql(
            "plant-17",
            f"""
            CALL mesh_up(
                node_id       := 'plant-17',
                listen        := 'quack:0.0.0.0:9501',
                advertise     := 'quack:plant-17:9501',
                dns_domain    := 'mesh.local',
                dns_port      := 9501,
                dns_trust     := 'dns_txt',
                cluster_token := '{CLUSTER_TOKEN}'
            )
            """,
        )

        # 1) Caller hub matches _quack-mesh.hub TXT -> succeeds
        cnt = cluster.node_sql(
            "hub",
            'SELECT count(*)::BIGINT FROM "plant-17".mes.orders WHERE matnr = \'MAT-000007\'',
        )["rows"][0][0]
        assert cnt == 20, f"Expected 20 rows under receiver dns_txt, got {cnt}"

        # 2) Caller plant-03 mismatches _quack-mesh.plant-03 TXT -> plant-17 MUST reject MESH_BAD_SIGNATURE
        bad_res = cluster.node_sql(
            "plant-03",
            'SELECT count(*)::BIGINT FROM "plant-17".mes.orders WHERE matnr = \'MAT-000007\'',
            check=False,
        )
        assert not bad_res["ok"] and "MESH_BAD_SIGNATURE" in bad_res["error"], (
            f"Expected MESH_BAD_SIGNATURE for mismatched caller TXT pubkey, got: {bad_res}"
        )
    finally:
        state["serial"] += 1
        _write_zone(zone_path, state["serial"])
        cluster.node_sql("plant-17", "CALL mesh_down()", check=False)
        cluster.node_sql(
            "plant-17",
            f"""
            CALL mesh_up(
                node_id       := 'plant-17',
                listen        := 'quack:0.0.0.0:9501',
                advertise     := 'quack:plant-17:9501',
                dns_domain    := 'mesh.local',
                dns_port      := 9501,
                auth_mode     := 'mesh_key',
                cluster_token := '{CLUSTER_TOKEN}'
            )
            """,
        )


def test_05_quack_oauth_plus_dns_domain(dns_cluster: tuple[Chain3Cluster, dict]) -> None:
    """RED: Combine flat dns_domain discovery with real Keycloak OIDC JWT + quack_oauth policy_table."""
    cluster, _state = dns_cluster
    issuer, jwks_uri, alice_jwt = _acquire_alice_jwt(cluster)
    hdr_b64, pay_b64, sig_b64 = alice_jwt.split(".")
    mid = len(sig_b64) // 2
    bad_sig_char = "A" if sig_b64[mid] != "A" else "B"
    tampered_jwt = f"{hdr_b64}.{pay_b64}.{sig_b64[:mid]}{bad_sig_char}{sig_b64[mid + 1:]}"

    cluster.node_sql(
        "plant-17",
        f"""
        CREATE TABLE IF NOT EXISTS main.quack_oauth_policies (
            priority INTEGER NOT NULL,
            subject VARCHAR,
            any_scope VARCHAR[],
            actions VARCHAR[],
            object_pattern VARCHAR,
            allow BOOLEAN NOT NULL
        );
        DELETE FROM main.quack_oauth_policies;
        INSERT INTO main.quack_oauth_policies VALUES
            (1, NULL, ['email'], ['Scan','Update','Delete','Insert'], 'hr.salaries', false),
            (5, NULL, ['email'], ['Scan'], 'mes.orders', true);
        CREATE TABLE IF NOT EXISTS main.quack_oauth_audit (
            timestamp_unix_s BIGINT,
            event_type VARCHAR,
            subject VARCHAR,
            issuer VARCHAR,
            kid VARCHAR,
            token_hash VARCHAR,
            action VARCHAR,
            reason VARCHAR
        );
        DELETE FROM main.quack_oauth_audit;
        CREATE OR REPLACE SECRET rs (
            TYPE quack_oauth_server,
            issuer '{issuer}',
            jwks_uri '{jwks_uri}',
            policy_table 'main.quack_oauth_policies',
            audit_table 'main.quack_oauth_audit'
        );
        SET quack_oauth_server_secret_name = 'rs';
        -- Plaintext listener on 0.0.0.0: accepting tokens over it is the operator's explicit choice.
        SET GLOBAL quack_oauth_trust_plaintext = true;
        CALL mesh_down();
        CALL mesh_up(
            node_id    := 'plant-17',
            listen     := 'quack:0.0.0.0:9501',
            advertise  := 'quack:plant-17:9501',
            dns_domain := 'mesh.local',
            dns_port   := 9501,
            auth_mode  := 'quack_oauth'
        );
        """,
    )

    unauth_wires = [
        (kind, _generate_rogue_ed25519_and_sign_envelope(cluster, "hub", "rogue-oauth", "plant-17", sql_field, kind=kind)[1])
        for kind, sql_field in (("LSDB_DELTA", "0"), ("TRACE", "q-unauth"), ("PING", ""))
    ]

    try:
        oauth_script = f"""
import duckdb, os
con = duckdb.connect(":memory:", config={{"allow_unsigned_extensions": "true"}})
oauth_file = os.environ.get("QUACK_OAUTH_EXT_FILE", "").strip()
oauth_load = f"LOAD '/opt/quack_oauth/{{oauth_file}}'" if oauth_file and os.path.isfile(f"/opt/quack_oauth/{{oauth_file}}") else "LOAD quack_oauth"
con.sql(f"LOAD httpfs; LOAD quack; {{oauth_load}}; LOAD '/opt/quack_mesh/quack_mesh.duckdb_extension'")
con.sql(\"\"\"
    CALL mesh_up(
        node_id    := 'analyst-oauth',
        listen     := '',
        advertise  := '',
        dns_domain := 'mesh.local',
        dns_port   := 9501,
        auth_mode  := 'quack_oauth'
    )
\"\"\")
# 1) Allowed table with valid Keycloak JWT
con.sql("SET mesh_principal_token = '{alice_jwt}'")
cnt = con.sql("SELECT count(*)::BIGINT FROM \\"plant-17\\".mes.orders WHERE matnr = 'MAT-000007'").fetchall()[0][0]
assert cnt == 20, f"Expected 20 allowed rows, got {{cnt}}"
# 2) Restricted table denied by quack_oauth policy_table
try:
    con.sql("SELECT count(*) FROM \\"plant-17\\".hr.salaries").fetchall()
    raise AssertionError("Restricted hr.salaries unexpectedly allowed")
except Exception as exc:
    assert "MESH_AUTHZ_DENIED" in str(exc), f"Expected MESH_AUTHZ_DENIED, got: {{exc}}"
# 3) Missing and tampered JWT rejected with MESH_AUTHN_FAILED
for label, tok in (("missing", ""), ("tampered", "{tampered_jwt}")):
    con.sql(f"SET mesh_principal_token = '{{tok}}'")
    try:
        con.sql("SELECT count(*) FROM \\"plant-17\\".mes.orders WHERE matnr = 'MAT-000007'").fetchall()
        raise AssertionError(f"{{label}} JWT unexpectedly accepted")
    except Exception as exc:
        assert "MESH_AUTHN_FAILED" in str(exc), f"Expected MESH_AUTHN_FAILED for {{label}} JWT, got: {{exc}}"
# 4) Unauthenticated self-signed LSDB_DELTA / TRACE / PING rejected with MESH_AUTHN_FAILED on oauth flat-DNS node
for kind, wire in {unauth_wires!r}:
    try:
        con.sql(f"FROM quack_query('quack:plant-17.mesh.local:9501', 'FROM mesh_exec(''{{wire}}'')', disable_ssl=true, token='dns-mesh')").fetchall()
        raise AssertionError(f"Unauthenticated {{kind}} unexpectedly succeeded on oauth flat-DNS node")
    except Exception as exc:
        assert "MESH_AUTHN_FAILED" in str(exc), f"Expected MESH_AUTHN_FAILED for {{kind}}, got: {{exc}}"
print("OAUTH_DNS_OK")
"""
        res = cluster.exec_python("hub", oauth_script)
        assert "OAUTH_DNS_OK" in res.stdout

        audit_counts = dict(
            cluster.node_sql(
                "plant-17",
                "SELECT event_type, count(*)::BIGINT FROM main.quack_oauth_audit GROUP BY event_type",
            )["rows"]
        )
        assert audit_counts.get("authz_allow", 0) >= 1, f"Expected authz_allow in main.quack_oauth_audit, got: {audit_counts}"
        assert audit_counts.get("authz_deny", 0) >= 1, f"Expected authz_deny in main.quack_oauth_audit, got: {audit_counts}"
        assert audit_counts.get("token_rejected", 0) >= 1, f"Expected token_rejected in main.quack_oauth_audit, got: {audit_counts}"
        leaked = cluster.node_sql("plant-17", "SELECT count(*)::BIGINT FROM quack_oauth_current_principal()")["rows"][0][0]
        assert leaked == 0, f"Expected 0 leaked entries in session_principals, got {leaked}"
    finally:
        # Restore plant-17 to cluster_token mode for test_06 restart persistence
        cluster.node_sql("plant-17", "CALL mesh_down()", check=False)
        cluster.node_sql(
            "plant-17",
            f"""
            CALL mesh_up(
                node_id       := 'plant-17',
                listen        := 'quack:0.0.0.0:9501',
                advertise     := 'quack:plant-17:9501',
                dns_domain    := 'mesh.local',
                dns_port      := 9501,
                auth_mode     := 'mesh_key',
                cluster_token := '{CLUSTER_TOKEN}'
            )
            """,
        )


def test_06_restart_persistence_flat_dns(dns_cluster: tuple[Chain3Cluster, dict]) -> None:
    """RED: Restart hub container -> zero-arg CALL mesh_up() restores dns_domain/port/trust/token."""
    cluster, _state = dns_cluster

    cluster.restart("hub")
    cluster.node_sql("hub", "CALL mesh_up()")

    cfg = cluster.node_sql(
        "hub",
        "SELECT dns_domain, dns_port, dns_trust FROM _quack_mesh.config",
    )["rows"]
    assert cfg and cfg[0][0] == "mesh.local" and cfg[0][1] == 9501 and cfg[0][2] == "tofu", (
        f"Unexpected persisted flat-DNS config: {cfg}"
    )

    cnt = cluster.node_sql(
        "hub",
        'SELECT count(*)::BIGINT FROM "plant-17".mes.orders WHERE matnr = \'MAT-000007\'',
    )["rows"][0][0]
    assert cnt == 20, f"Expected 20 rows after hub restart, got {cnt}"
