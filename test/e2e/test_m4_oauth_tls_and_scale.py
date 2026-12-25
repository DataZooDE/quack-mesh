"""M4 RED E2E tests: Keycloak + quack-oauth 2-hop delegation, TLS links, and 20-node scale/convergence.

Follows IMPLEMENTATION-PLAN.md (QM-14-QM-16) and HLD.md (§8.7, §12).
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from conftest import Chain3Cluster, E2E_DIR

sys.path.insert(0, str(E2E_DIR / "topologies"))
import importlib.util

_SCALE_SPEC = importlib.util.spec_from_file_location("scale_gen", E2E_DIR / "topologies" / "scale-gen.py")
assert _SCALE_SPEC and _SCALE_SPEC.loader
scale_gen = importlib.util.module_from_spec(_SCALE_SPEC)
_SCALE_SPEC.loader.exec_module(scale_gen)


def _acquire_alice_jwt(cluster: Chain3Cluster) -> tuple[str, str, str]:
    """Wait for Keycloak realm readiness on hub and acquire an OIDC access token for alice."""
    script = """
import base64, json, ssl, time, urllib.error, urllib.parse, urllib.request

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
assert len(parts) == 3, f"Invalid JWT format: {len(parts)} parts"
payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload_b64))
assert claims["preferred_username"] == "alice", claims
print(json.dumps({"issuer": cfg["issuer"], "jwks_uri": cfg["jwks_uri"], "jwt": jwt}))
"""
    res = cluster.exec_python("hub", script, timeout=110)
    data = json.loads(res.stdout.strip().splitlines()[-1])
    return data["issuer"], data["jwks_uri"], data["jwt"]


def test_01_keycloak_and_isolation_ready(oauth_cluster: tuple[Chain3Cluster, Path]) -> None:
    """Verify real Keycloak OIDC token issuance, test-CA cert chain, and zero hub->plant_17 L3 route."""
    cluster, _cert_dir = oauth_cluster
    ips_p17 = cluster.get_ips("plant_17")
    ip_p17 = next(iter(ips_p17.values()))

    iso_script = f"""
import socket, subprocess
try:
    socket.gethostbyname("plant_17")
    raise AssertionError("hub resolved plant_17")
except socket.gaierror:
    pass
assert subprocess.run(["ping", "-c", "1", "-W", "1", "{ip_p17}"], capture_output=True).returncode != 0
try:
    with socket.create_connection(("{ip_p17}", 9501), timeout=1.0):
        raise AssertionError("hub connected to plant_17 TCP")
except OSError:
    pass
print("OAUTH_ISOLATION_OK")
"""
    assert "OAUTH_ISOLATION_OK" in cluster.exec_python("hub", iso_script).stdout

    # Verify test-CA certs vs untrusted rogue cert
    cert_check = """
import subprocess
for node in ("hub", "relay", "plant_17"):
    subprocess.run(["openssl", "verify", "-CAfile", "/certs/ca.crt", f"/certs/{node}.crt"], check=True)
bad = subprocess.run(["openssl", "verify", "-CAfile", "/certs/ca.crt", "/certs/untrusted.crt"], capture_output=True)
assert bad.returncode != 0, "untrusted.crt unexpectedly verified against ca.crt"
print("CERTS_OK")
"""
    assert "CERTS_OK" in cluster.exec_python("hub", cert_check).stdout

    issuer, jwks_uri, jwt = _acquire_alice_jwt(cluster)
    assert issuer.endswith("/realms/quack-test")
    assert "openid-connect/certs" in jwks_uri
    assert len(jwt.split(".")) == 3


def test_02_quack_oauth_delegated_authn_authz_2hop(oauth_cluster: tuple[Chain3Cluster, Path]) -> None:
    """RED: 2-hop delegated AuthN/AuthZ via Keycloak + quack-oauth policy_table, plus link-only enforcement."""
    cluster, _cert_dir = oauth_cluster
    issuer, jwks_uri, alice_jwt = _acquire_alice_jwt(cluster)

    # Configure quack_oauth policy_table on plant_17: allow mes.*, deny hr.salaries
    cluster.node_sql(
        "plant_17",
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
        """,
    )

    # Start mesh nodes and pair hub <-> relay <-> plant_17 with oauth auth_mode
    cluster.node_sql(
        "hub",
        "CALL mesh_up(node_id := 'hub', listen := 'quack:0.0.0.0:9500', advertise := 'quack:hub:9500', auth_mode := 'quack_oauth')",
    )
    cluster.node_sql(
        "relay",
        "CALL mesh_up(node_id := 'relay', listen := 'quack:0.0.0.0:9502', advertise := 'quack:relay:9502', auth_mode := 'quack_oauth')",
    )
    cluster.node_sql(
        "plant_17",
        "CALL mesh_up(node_id := 'plant_17', listen := 'quack:0.0.0.0:9501', advertise := 'quack:plant_17:9501', auth_mode := 'quack_oauth')",
    )

    inv_hub = cluster.node_sql(
        "hub", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := false, auto_approve := true)"
    )["rows"][0][0]
    cluster.node_sql("relay", f"CALL mesh_join('{inv_hub}')")
    inv_rel = cluster.node_sql(
        "relay", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := false, auto_approve := true)"
    )["rows"][0][0]
    cluster.node_sql("plant_17", f"CALL mesh_join('{inv_rel}')")

    # Wait for hub to discover plant_17
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        nodes = {r[0] for r in cluster.node_sql("hub", "SELECT node FROM mesh_nodes() WHERE reachable")["rows"]}
        if "plant_17" in nodes:
            break
        time.sleep(0.5)
    else:
        raise AssertionError("hub did not discover plant_17")

    # 1) Valid Keycloak JWT allowed on plant_17.mes.orders (same session)
    cnt = cluster.node_sql(
        "hub",
        f"SET mesh_principal_token = '{alice_jwt}';\n"
        "SELECT count(*)::BIGINT FROM plant_17.mes.orders WHERE matnr = 'MAT-000007'",
    )["rows"][0][0]
    assert cnt == 20

    # 2) Restricted plant_17.hr.salaries denied by quack-oauth policy_table
    denied = cluster.node_sql(
        "hub",
        f"SET mesh_principal_token = '{alice_jwt}';\nSELECT count(*) FROM plant_17.hr.salaries",
        check=False,
    )
    assert not denied["ok"] and "MESH_AUTHZ_DENIED" in denied["error"], denied

    # 3) Direct ad-hoc SQL over peer link cred denied (only mesh_exec allowed)
    adhoc = cluster.node_sql(
        "relay",
        "FROM quack_query('quack:plant_17:9501', 'SELECT count(*) FROM mes.orders', disable_ssl=true)",
        check=False,
    )
    assert not adhoc["ok"], f"Direct ad-hoc SQL over peer link unexpectedly succeeded: {adhoc}"

    # 4) Tampered JWT rejected
    parts = alice_jwt.split(".")
    bad_sig = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
    tampered_jwt = f"{parts[0]}.{parts[1]}.{bad_sig}"
    bad_res = cluster.node_sql(
        "hub",
        f"SET mesh_principal_token = '{tampered_jwt}';\n"
        "SELECT count(*) FROM plant_17.mes.orders WHERE matnr = 'MAT-000007'",
        check=False,
    )
    assert not bad_res["ok"] and (
        "MESH_AUTHN_FAILED" in bad_res["error"] or "MESH_AUTHZ_DENIED" in bad_res["error"]
    ), bad_res

    # 5) Official quack_oauth audit_table recorded allow/deny/token_rejected on plant_17, with zero session_principals leak
    audit_counts = dict(
        cluster.node_sql(
            "plant_17",
            "SELECT event_type, count(*)::BIGINT FROM main.quack_oauth_audit GROUP BY event_type",
        )["rows"]
    )
    assert audit_counts.get("authz_allow", 0) >= 1, f"Expected authz_allow in main.quack_oauth_audit, got: {audit_counts}"
    assert audit_counts.get("authz_deny", 0) >= 1, f"Expected authz_deny in main.quack_oauth_audit, got: {audit_counts}"
    assert audit_counts.get("token_rejected", 0) >= 1, f"Expected token_rejected in main.quack_oauth_audit, got: {audit_counts}"
    leaked = cluster.node_sql("plant_17", "SELECT count(*)::BIGINT FROM quack_oauth_current_principal()")["rows"][0][0]
    assert leaked == 0, f"Expected 0 leaked entries in session_principals, got {leaked}"


def test_03_tls_links_and_untrusted_cert_rejected(oauth_cluster: tuple[Chain3Cluster, Path]) -> None:
    """RED: Quack HTTPS links with test-CA certs succeed over 2 hops; untrusted rogue cert is rejected."""
    cluster, _cert_dir = oauth_cluster

    # 1) Start rogue HTTPS server on relay:9523 serving untrusted.crt (SAN DNS:relay,plant_17, rogue CA)
    rogue_code = """
import duckdb, os, signal, threading
con = duckdb.connect(":memory:")
con.sql("LOAD httpfs; LOAD quack")
con.sql("CALL quack_serve('quack:0.0.0.0:9523', disable_ssl=false, ssl_cert_file='/certs/untrusted.crt', ssl_key_file='/certs/untrusted.key', allow_other_hostname=true, token='tok_rogue_1')")
print("ROGUE_READY", flush=True)
ev = threading.Event()
signal.signal(signal.SIGTERM, lambda *_: ev.set())
ev.wait()
os._exit(0)
"""
    import subprocess

    cid_relay = cluster.container_id("relay")
    rogue_proc = subprocess.Popen(
        ["docker", "exec", "-i", cid_relay, "python3", "-u", "-c", rogue_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = rogue_proc.stdout.readline().strip()
        assert ready == "ROGUE_READY", f"Rogue HTTPS server failed: {ready} / {rogue_proc.stderr.read()}"

        # Hub (trusting /certs/ca.crt only) MUST reject rogue CA cert with SSL/certificate error (not Connection refused)
        bad_tls = cluster.node_sql(
            "hub",
            "FROM quack_query('quack:relay:9523', 'SELECT 1', disable_ssl=false, token='tok_rogue_1')",
            check=False,
        )
        assert not bad_tls["ok"], f"Untrusted rogue cert unexpectedly succeeded: {bad_tls}"
        err_l = bad_tls["error"].lower()
        assert "connection refused" not in err_l, f"Got Connection refused instead of TLS failure: {bad_tls}"
        assert any(tok in err_l for tok in ("ssl", "tls", "cert", "verify", "handshake")), (
            f"Expected TLS/cert verification error, got: {bad_tls}"
        )
    finally:
        if rogue_proc.poll() is None:
            rogue_proc.kill()
            rogue_proc.wait(timeout=5)

    # 2) Full 2-hop TLS mesh: hub (9520) <-> relay (9522) <-> plant_17 (9521) with test-CA certs
    cluster.node_sql(
        "hub",
        """
        CALL mesh_up(
            node_id := 'hub',
            listen := 'quack:0.0.0.0:9520',
            advertise := 'quack:hub:9520',
            auth_mode := 'mesh_key',
            ssl_cert_file := '/certs/hub.crt',
            ssl_key_file := '/certs/hub.key',
            ssl_ca_file := '/certs/ca.crt'
        )
        """,
    )
    cluster.node_sql(
        "relay",
        """
        CALL mesh_up(
            node_id := 'relay',
            listen := 'quack:0.0.0.0:9522',
            advertise := 'quack:relay:9522',
            auth_mode := 'mesh_key',
            ssl_cert_file := '/certs/relay.crt',
            ssl_key_file := '/certs/relay.key',
            ssl_ca_file := '/certs/ca.crt'
        )
        """,
    )
    cluster.node_sql(
        "plant_17",
        """
        CALL mesh_up(
            node_id := 'plant_17',
            listen := 'quack:0.0.0.0:9521',
            advertise := 'quack:plant_17:9521',
            auth_mode := 'mesh_key',
            ssl_cert_file := '/certs/plant_17.crt',
            ssl_key_file := '/certs/plant_17.key',
            ssl_ca_file := '/certs/ca.crt'
        )
        """,
    )

    inv_hub = cluster.node_sql(
        "hub", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := false, auto_approve := true)"
    )["rows"][0][0]
    cluster.node_sql("relay", f"CALL mesh_join('{inv_hub}')")
    inv_rel = cluster.node_sql(
        "relay", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := false, auto_approve := true)"
    )["rows"][0][0]
    cluster.node_sql("plant_17", f"CALL mesh_join('{inv_rel}')")

    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        nodes = {r[0] for r in cluster.node_sql("hub", "SELECT node FROM mesh_nodes() WHERE reachable")["rows"]}
        if "plant_17" in nodes:
            break
        time.sleep(0.5)
    else:
        raise AssertionError("hub did not discover plant_17 over TLS links")

    cnt = cluster.node_sql(
        "hub", "SELECT count(*)::BIGINT FROM plant_17.mes.orders WHERE matnr = 'MAT-000007'"
    )["rows"][0][0]
    assert cnt == 20, f"Unexpected 2-hop TLS query result: {cnt}"


def test_04_scale_20node_convergence_and_control_budget(tmp_path: Path) -> None:
    """RED: 20-node generated hierarchy converges <=30s after relay kill and stays <=5 KB/s/link."""
    compose_path = tmp_path / "scale-20.yml"
    manifest_path = tmp_path / "scale-20.manifest.json"
    manifest = scale_gen.generate_scale_topology(
        20,
        compose_path,
        manifest_path,
        scripts_dir=str((E2E_DIR / "scripts").resolve()),
    )
    services = tuple(n["service"] for n in manifest["nodes"])
    cluster = Chain3Cluster(compose_file=compose_path, project_name="qm_m4_scale20", services=services)
    cluster.up(mode="mesh", build=False)
    try:
        # Bootstrap all nodes
        for node in manifest["nodes"]:
            nid = node["node_id"]
            cluster.node_sql(
                nid,
                f"CALL mesh_up(node_id := '{nid}', listen := '{node['listen']}', advertise := '{node['advertise']}')",
            )

        # Pair hierarchy links from manifest
        invites: dict[str, str] = {}
        for link in manifest["links"]:
            src = link["from"]
            dst = link["to"]
            if src not in invites:
                invites[src] = cluster.node_sql(
                    src,
                    "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true)",
                )["rows"][0][0]
            cluster.node_sql(dst, f"CALL mesh_join('{invites[src]}')")

        # Convergence <= 30s (NFR-4)
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            reachable = {
                r[0] for r in cluster.node_sql("hub", "SELECT node FROM mesh_nodes() WHERE reachable")["rows"]
            }
            if len(reachable) == 20:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("20-node topology did not converge within 30s")

        # Steady-state control-plane budget <= 5 KB/s per link (NFR-3)
        rx0 = int(cluster.exec_sh("hub", "cat /sys/class/net/eth0/statistics/rx_bytes").stdout.strip())
        tx0 = int(cluster.exec_sh("hub", "cat /sys/class/net/eth0/statistics/tx_bytes").stdout.strip())
        time.sleep(10.0)
        rx1 = int(cluster.exec_sh("hub", "cat /sys/class/net/eth0/statistics/rx_bytes").stdout.strip())
        tx1 = int(cluster.exec_sh("hub", "cat /sys/class/net/eth0/statistics/tx_bytes").stdout.strip())
        n_hub_links = sum(1 for ln in manifest["links"] if ln["from"] == "hub")
        bytes_per_sec_per_link = ((rx1 - rx0) + (tx1 - tx0)) / 10.0 / max(n_hub_links, 1)
        assert bytes_per_sec_per_link <= 5120.0, (
            f"Control-plane traffic exceeded 5 KB/s/link: {bytes_per_sec_per_link:.1f} B/s"
        )

        # Kill region_0 and assert all 16 plants stay reachable within <= 30s via redundant regions
        cluster.kill("region_0")
        failover_deadline = time.monotonic() + 30.0
        plant_ids = {n["node_id"] for n in manifest["nodes"] if n["node_id"].startswith("plant_")}
        while time.monotonic() < failover_deadline:
            reachable = {
                r[0] for r in cluster.node_sql("hub", "SELECT node FROM mesh_nodes() WHERE reachable")["rows"]
            }
            if plant_ids.issubset(reachable):
                break
            time.sleep(0.5)
        else:
            raise AssertionError("Plants failed to converge via redundant regions within 30s after region_0 kill")
    finally:
        cluster.down()
