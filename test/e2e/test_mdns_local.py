"""Suite A — RED E2E suite for standard mDNS / DNS-SD discovery (`mdns := true`).

Runs 3 DuckDB containers (`hub`, `plant-17`, `plant-03`) on an isolated Docker
bridge network (`10.239.51.0/24`, internal: true) with NO CoreDNS / DNS server
and NO idle LSDB gossip (`pull_interval = 0`).

  0. Multicast L2 sanity check (`224.0.0.251:5353` UDP delivery works on bridge)
  1. Fail-closed `MESH_DNS_AUTH_REQUIRED` + `CALL mesh_discover()` finds `plant-17`
     and `plant-03` via `_quack-mesh._tcp.local` (`source = 'mdns'`), 0 gossip ticks
  2. Lazy `pre_bind` mDNS resolve on fresh `hub` + federated semi-join on `"plant-17"`
  3. Receiver-side TOFU/TXT Ed25519 pubkey verification rejects spoofed envelope
  4. mDNS goodbye (`TTL = 0`) on `plant-03` `CALL mesh_down()` evicts peer cleanly
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from conftest import Chain3Cluster, E2E_DIR

MDNS_LOCAL_YML = E2E_DIR / "topologies" / "mdns-local.yml"
CLUSTER_TOKEN = "mdns-e2e-cluster-secret-01"


def _generate_rogue_ed25519_and_sign_envelope(
    cluster: Chain3Cluster,
    service: str,
    origin: str,
    receiver: str,
    sql: str,
) -> tuple[str, str]:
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
        "kind": "QUERY",
        "origin": {origin!r},
        "origin_pubkey": pub_b64,
        "principal": "",
        "qid": "q-rogue-mdns-001",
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


@pytest.fixture(scope="module")
def mdns_cluster() -> Chain3Cluster:
    cluster = Chain3Cluster(
        compose_file=MDNS_LOCAL_YML,
        project_name="qm_mdns_e2e",
        services=("hub", "plant-17", "plant-03"),
    )
    cluster.up(mode="mesh", build=True)
    try:
        yield cluster
    finally:
        cluster.down()


def test_00_multicast_udp_224_0_0_251_works(mdns_cluster: Chain3Cluster) -> None:
    """Verify Docker bridge delivers UDP multicast on 224.0.0.251:5353 between containers."""
    recv_script = """
import socket, struct
local_ip = socket.gethostbyname(socket.gethostname())
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("", 5353))
mreq = struct.pack("=4s4s", socket.inet_aton("224.0.0.251"), socket.inet_aton(local_ip))
sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
sock.settimeout(5.0)
data = b""
while data != b"MDNS_PROBE_OK":  # other programs on the host send mDNS too
    data, addr = sock.recvfrom(1024)
sock.close()
print(f"RECV_OK:{addr[0]}")
"""
    send_script = """
import socket, time
time.sleep(0.6)
local_ip = socket.gethostbyname(socket.gethostname())
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
sock.sendto(b"MDNS_PROBE_OK", ("224.0.0.251", 5353))
sock.close()
print("SENT_OK")
"""
    import threading

    out: dict[str, str] = {}
    err: list[Exception] = []

    def _run_recv() -> None:
        try:
            out["recv"] = mdns_cluster.exec_python("hub", recv_script, timeout=15).stdout
        except Exception as exc:
            err.append(exc)

    t = threading.Thread(target=_run_recv, daemon=True)
    t.start()
    sent = mdns_cluster.exec_python("plant-17", send_script, timeout=15).stdout
    t.join(timeout=15)
    assert "SENT_OK" in sent
    assert not err, f"Multicast receiver failed: {err[0]}"
    assert "RECV_OK:10.239.51.17" in out["recv"], out


def test_01_mdns_fail_closed_and_discover(mdns_cluster: Chain3Cluster) -> None:
    """RED: Bare mdns := true rejects MESH_DNS_AUTH_REQUIRED; with cluster_token discovers peers with 0 gossip."""
    fail_closed = mdns_cluster.node_sql(
        "hub",
        """
        CALL mesh_up(
            node_id   := 'hub',
            listen    := 'quack:0.0.0.0:9494',
            advertise := 'quack:10.239.51.10:9494',
            mdns      := true
        )
        """,
        check=False,
    )
    assert not fail_closed["ok"] and "MESH_DNS_AUTH_REQUIRED" in fail_closed["error"], (
        f"Expected MESH_DNS_AUTH_REQUIRED, got: {fail_closed}"
    )

    for node_id, ip in (
        ("hub", "10.239.51.10"),
        ("plant-17", "10.239.51.17"),
        ("plant-03", "10.239.51.13"),
    ):
        mdns_cluster.node_sql(
            node_id,
            f"""
            CALL mesh_up(
                node_id       := '{node_id}',
                listen        := 'quack:0.0.0.0:9494',
                advertise     := 'quack:{ip}:9494',
                mdns          := true,
                cluster_token := '{CLUSTER_TOKEN}'
            )
            """,
        )

    time.sleep(1.0)
    disc = mdns_cluster.node_sql("hub", "FROM mesh_discover()")
    by_id = {r[0]: r for r in disc["rows"]}
    assert {"plant-17", "plant-03"}.issubset(by_id.keys()), f"Expected both plants via mDNS, got: {disc}"
    assert by_id["plant-17"][3] == "mdns", by_id["plant-17"]
    assert by_id["plant-03"][3] == "mdns", by_id["plant-03"]

    # Verify idle gossip disabled (0s default)
    seq0 = mdns_cluster.node_sql("hub", "SELECT last_seq FROM mesh_nodes() WHERE node = 'hub'")["rows"][0][0]
    time.sleep(6.0)
    seq1 = mdns_cluster.node_sql("hub", "SELECT last_seq FROM mesh_nodes() WHERE node = 'hub'")["rows"][0][0]
    assert seq1 == seq0, f"Expected 0 idle gossip ticks in mDNS mode, seq advanced {seq0} -> {seq1}"


def test_02_mdns_lazy_pre_bind_and_federated_join(mdns_cluster: Chain3Cluster) -> None:
    """RED: Fresh hub runs lazy mDNS pre_bind + federated join on quoted hyphenated "plant-17"."""
    script = f"""
import duckdb
con = duckdb.connect(":memory:", config={{"allow_unsigned_extensions": "true"}})
con.sql("LOAD httpfs; LOAD quack; LOAD '/opt/quack_mesh/quack_mesh.duckdb_extension'")
con.sql(\"\"\"
    CREATE SCHEMA sap;
    CREATE TABLE sap.mara AS
    SELECT
        'MAT-' || lpad((i + 1)::VARCHAR, 6, '0') AS matnr,
        CASE i % 4 WHEN 2 THEN 'FERT' ELSE 'ROH' END AS mtart
    FROM range(50000) t(i);
    CALL mesh_up(
        node_id       := 'hub-lazy',
        listen        := '',
        advertise     := '',
        mdns          := true,
        cluster_token := '{CLUSTER_TOKEN}'
    );
\"\"\")
rows = con.sql(\"\"\"
    SELECT m.matnr, count(*)::BIGINT AS cnt
    FROM "plant-17".mes.orders o
    JOIN sap.mara m USING (matnr)
    WHERE m.mtart = 'FERT' AND m.matnr <= 'MAT-000800'
    GROUP BY m.matnr
    ORDER BY m.matnr
\"\"\").fetchall()
assert len(rows) == 200, f"Expected 200 materials, got {{len(rows)}}"
assert sum(r[1] for r in rows) == 4000, f"Expected 4000 orders, got {{sum(r[1] for r in rows)}}"
print("MDNS_LAZY_JOIN_OK")
"""
    res = mdns_cluster.exec_python("hub", script, timeout=60)
    assert "MDNS_LAZY_JOIN_OK" in res.stdout


def test_03_mdns_txt_pubkey_and_spoof_rejection(mdns_cluster: Chain3Cluster) -> None:
    """RED: Receiver plant-17 rejects spoofed Ed25519 envelope claiming hub identity (MESH_BAD_SIGNATURE)."""
    # Establish legitimate hub -> plant-17 TOFU pin first
    cnt = mdns_cluster.node_sql(
        "hub",
        'SELECT count(*)::BIGINT FROM "plant-17".mes.orders WHERE matnr = \'MAT-000007\'',
    )["rows"][0][0]
    assert cnt == 20, f"Expected 20 rows from plant-17, got {cnt}"

    pinned = mdns_cluster.node_sql(
        "plant-17",
        "SELECT pubkey FROM _quack_mesh.links WHERE peer_id = 'hub'",
    )["rows"]
    assert pinned and pinned[0][0], f"Expected pinned hub pubkey on plant-17: {pinned}"

    _rogue_pub, forged_wire = _generate_rogue_ed25519_and_sign_envelope(
        mdns_cluster, "hub", "hub", "plant-17", "SELECT 1"
    )
    spoof_res = mdns_cluster.node_sql(
        "hub",
        f"FROM quack_query('quack:10.239.51.17:9494', 'FROM mesh_exec(''{forged_wire}'')', disable_ssl=true, token='{CLUSTER_TOKEN}')",
        check=False,
    )
    assert not spoof_res["ok"] and "MESH_BAD_SIGNATURE" in spoof_res["error"], (
        f"Expected MESH_BAD_SIGNATURE for spoofed mDNS envelope, got: {spoof_res}"
    )


def test_04_mdns_goodbye_on_mesh_down(mdns_cluster: Chain3Cluster) -> None:
    """RED: plant-03 CALL mesh_down() emits mDNS goodbye (TTL=0); hub evicts plant-03 cleanly."""
    mdns_cluster.node_sql("plant-03", "CALL mesh_down()")
    deadline = time.monotonic() + 8.0
    last_ids: set[str] = set()
    while time.monotonic() < deadline:
        disc = mdns_cluster.node_sql("hub", "FROM mesh_discover()")
        last_ids = {r[0] for r in disc["rows"]}
        if "plant-03" not in last_ids:
            break
        time.sleep(0.5)
    assert "plant-03" not in last_ids, f"Expected plant-03 evicted after mDNS goodbye, still saw: {last_ids}"
    assert "plant-17" in last_ids, f"Expected plant-17 to remain discoverable, saw: {last_ids}"
