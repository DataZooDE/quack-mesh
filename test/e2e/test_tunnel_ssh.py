"""Suite B — RED E2E suite for `erpl-tunnel` OpenSSH bastion (`via_tunnel` / `tunnel_secret`).

Runs a real OpenSSH bastion container bridging two isolated internal Docker networks:
  - `hub_net`   (10.239.52.0/24): `hub` (.10) + `bastion` (.2)
  - `plant_net` (10.239.53.0/24): `plant-17` (.17) + `bastion` (.2)

`hub` has ZERO direct L3 IP reachability to `plant-17` (asserted in test_00).

  0. Network isolation + real `erpl_tunnel.duckdb_extension` loaded + SSH bastion reachable
  1. `mesh_up(tunnel_secret := 'bastion')` exports `plant-17` via SSH `-R`, and
     `mesh_link_add(..., via_tunnel := 'bastion')` connects `hub` -> `plant-17`
     with per-link `disable_ssl = true`
  2. 1-hop federated join across the real SSH bastion tunnel + `mesh_doctor()` tunnel health
  3. `mesh_down()` closes managed `erpl_tunnel` tunnels cleanly
"""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

import pytest
from conftest import Chain3Cluster, E2E_DIR

TUNNEL_SSH_YML = E2E_DIR / "topologies" / "tunnel-ssh.yml"
DEFAULT_QUACK_TUNNEL_EXT = Path(
    "/home/jr/.cache/quack-mesh-root/wt-quack-tunnel-cleanup/build/release/extension/quack_tunnel/quack_tunnel.duckdb_extension"
)


def resolve_quack_tunnel_ext() -> Path:
    env = (os.environ.get("QUACK_TUNNEL_EXT_PATH", "") or os.environ.get("ERPL_TUNNEL_EXT_PATH", "")).strip()
    p = Path(env).expanduser().resolve() if env else DEFAULT_QUACK_TUNNEL_EXT
    if not p.is_file():
        pytest.fail(f"QUACK_TUNNEL_EXT_PATH not found: {p}")
    return p


def _wait_ssh_ready(cluster: Chain3Cluster, service: str, host: str, timeout: float = 20.0) -> None:
    script = f"""
import socket, time
deadline = time.monotonic() + {timeout}
while time.monotonic() < deadline:
    try:
        with socket.create_connection(({host!r}, 22), timeout=1.0) as s:
            banner = s.recv(64)
            if banner.startswith(b"SSH-"):
                print("SSH_READY")
                raise SystemExit(0)
    except OSError:
        time.sleep(0.3)
raise RuntimeError("SSH bastion did not respond")
"""
    res = cluster.exec_python(service, script, timeout=int(timeout) + 10)
    assert "SSH_READY" in res.stdout, res.stdout + res.stderr


@pytest.fixture(scope="module")
def ssh_cluster(tmp_path_factory: pytest.TempPathFactory) -> tuple[Chain3Cluster, dict]:
    ext_path = resolve_quack_tunnel_ext()
    keys_dir = tmp_path_factory.mktemp("ssh_keys")
    keys_dir.chmod(0o755)
    key_priv = keys_dir / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_priv)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    key_priv.chmod(0o644)
    (keys_dir / "id_ed25519.pub").chmod(0o644)

    cluster = Chain3Cluster(
        compose_file=TUNNEL_SSH_YML,
        project_name="qm_tunnel_ssh_e2e",
        services=("hub", "plant-17"),
    )
    cluster.up(
        mode="mesh",
        extra_env={
            "QUACK_TUNNEL_EXT_DIR": str(ext_path.parent),
            "QUACK_TUNNEL_EXT_FILE": ext_path.name,
            "SSH_KEYS_DIR": str(keys_dir),
        },
        build=True,
    )
    try:
        _wait_ssh_ready(cluster, "hub", "10.239.52.2")
        _wait_ssh_ready(cluster, "plant-17", "10.239.53.2")
        yield cluster, {"keys_dir": keys_dir}
    finally:
        cluster.down()


def test_00_isolation_and_erpl_tunnel_loaded(ssh_cluster: tuple[Chain3Cluster, dict]) -> None:
    """Verify hub cannot reach plant-17 directly and both extensions load cleanly."""
    cluster, _state = ssh_cluster

    # Direct TCP/ICMP from hub -> plant-17 MUST fail
    probe = cluster.exec_python(
        "hub",
        """
import socket
try:
    with socket.create_connection(("10.239.53.17", 9494), timeout=1.5):
        raise SystemExit(1)
except OSError:
    print("ISOLATED_OK")
""",
        timeout=15,
    )
    assert "ISOLATED_OK" in probe.stdout, probe.stdout + probe.stderr

    # Verify erpl_tunnel SQL functions are present on both nodes
    for svc in ("hub", "plant-17"):
        fns = cluster.node_sql(
            svc,
            "SELECT count(*)::BIGINT FROM duckdb_functions() WHERE function_name IN ('tunnel_import', 'tunnel_export', 'tunnels')",
        )["rows"][0][0]
        assert fns >= 3, f"Expected erpl_tunnel functions loaded on {svc}, got {fns}"

    # Verify both ADR-005 secret forms: TYPE ssh_tunnel on plant-17, TYPE tunnel (default ssh) on hub
    cluster.node_sql(
        "plant-17",
        """
        CREATE OR REPLACE SECRET bastion (
            TYPE ssh_tunnel,
            host '10.239.53.2',
            port 22,
            user 'root',
            private_key_path '/keys/id_ed25519'
        );
        """,
    )
    cluster.node_sql(
        "hub",
        """
        CREATE OR REPLACE SECRET bastion (
            TYPE tunnel,
            host '10.239.52.2',
            port 22,
            user 'root',
            private_key_path '/keys/id_ed25519'
        );
        """,
    )


def test_01_ssh_tunnel_export_and_via_tunnel_link(ssh_cluster: tuple[Chain3Cluster, dict]) -> None:
    """Pattern 1 (ssh -R export): plant-17 exports via SSH -R, hub dials bastion:19494 and runs federated join."""
    cluster, _state = ssh_cluster

    cluster.node_sql(
        "plant-17",
        """
        CALL mesh_up(
            node_id            := 'plant-17',
            listen             := 'quack:0.0.0.0:9494',
            advertise          := 'quack:10.239.52.2:19494',
            tunnel_secret      := 'bastion',
            tunnel_port        := 9494,
            tunnel_remote_port := 19494,
            cluster_token      := 'ssh-e2e-token-01'
        );
        """,
    )
    p17_pub = cluster.node_sql("plant-17", "SELECT pubkey FROM _quack_mesh.config")["rows"][0][0]

    cluster.node_sql(
        "hub",
        """
        CALL mesh_up(
            node_id       := 'hub',
            listen        := 'quack:127.0.0.1:9494',
            advertise     := 'quack:127.0.0.1:9494',
            cluster_token := 'ssh-e2e-token-01'
        );
        """,
    )
    hub_pub = cluster.node_sql("hub", "SELECT pubkey FROM _quack_mesh.config")["rows"][0][0]
    cluster.node_sql(
        "plant-17",
        f"CALL mesh_link_add('hub', 'quack:127.0.0.1:9494', '{hub_pub}', token := 'ssh-e2e-token-01');",
    )
    cluster.node_sql(
        "hub",
        f"CALL mesh_link_add('plant-17', 'quack:10.239.52.2:19494', '{p17_pub}', token := 'ssh-e2e-token-01');",
    )

    p17_tuns = cluster.node_sql("plant-17", "SELECT tunnel_id, status, healthy FROM tunnels()")["rows"]
    assert p17_tuns and any(r[2] is True for r in p17_tuns), (
        f"Expected active healthy SSH export tunnel on plant-17, got: {p17_tuns}"
    )

    rows = cluster.node_sql(
        "hub",
        """
        SELECT m.matnr, count(*)::BIGINT AS cnt
        FROM "plant-17".mes.orders o
        JOIN sap.mara m USING (matnr)
        WHERE m.mtart = 'FERT' AND m.matnr <= 'MAT-000800'
        GROUP BY m.matnr
        ORDER BY m.matnr
        """,
    )["rows"]
    assert len(rows) == 200, f"Expected 200 materials over SSH -R export, got {len(rows)}"
    assert sum(r[1] for r in rows) == 4000, f"Expected 4000 orders over SSH -R export, got {sum(r[1] for r in rows)}"

    doc_p17 = cluster.node_sql("plant-17", "SELECT check_name, status FROM mesh_doctor()")["rows"]
    by_name_p17 = {r[0]: r[1] for r in doc_p17}
    assert by_name_p17.get("tunnel_export") == "OK", f"Expected tunnel_export=OK on plant-17, got: {doc_p17}"


def test_02_ssh_tunnel_federated_join_and_doctor(ssh_cluster: tuple[Chain3Cluster, dict]) -> None:
    """Pattern 2 (ssh -L via_tunnel): hub imports isolated plant-17 via bastion and runs federated join."""
    cluster, _state = ssh_cluster
    p17_pub = cluster.node_sql("plant-17", "SELECT pubkey FROM _quack_mesh.config")["rows"][0][0]

    cluster.node_sql("hub", "CALL mesh_link_drop('plant-17');")
    cluster.node_sql(
        "hub",
        f"""
        CALL mesh_link_add(
            'plant-17',
            'quack:10.239.53.17:9494',
            '{p17_pub}',
            token      := 'ssh-e2e-token-01',
            via_tunnel := 'bastion'
        );
        """,
    )

    tuns = cluster.node_sql("hub", "SELECT tunnel_id, status, healthy FROM tunnels()")["rows"]
    assert tuns and any(r[2] is True for r in tuns), (
        f"Expected active healthy managed tunnel on hub, got: {tuns}"
    )

    # Concurrent federated joins while background LSDB gossip is active over the same SSH tunnel
    from concurrent.futures import ThreadPoolExecutor

    def _run_join(idx: int) -> tuple[int, int]:
        res = cluster.node_sql(
            "hub",
            """
            SELECT m.matnr, count(*)::BIGINT AS cnt
            FROM "plant-17".mes.orders o
            JOIN sap.mara m USING (matnr)
            WHERE m.mtart = 'FERT' AND m.matnr <= 'MAT-000800'
            GROUP BY m.matnr
            ORDER BY m.matnr
            """,
        )["rows"]
        return len(res), sum(r[1] for r in res)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_run_join, range(4)))
    for n_mats, n_orders in results:
        assert n_mats == 200, f"Expected 200 materials over concurrent SSH -L import, got {n_mats}"
        assert n_orders == 4000, f"Expected 4000 orders over concurrent SSH -L import, got {n_orders}"

    doc = cluster.node_sql("hub", "SELECT check_name, status FROM mesh_doctor()")["rows"]
    by_name = {r[0]: r[1] for r in doc}
    assert by_name.get("tunnel_links") == "OK", f"Expected tunnel_links=OK in mesh_doctor(), got: {doc}"


def test_03_mesh_down_closes_managed_tunnels(ssh_cluster: tuple[Chain3Cluster, dict]) -> None:
    """RED: CALL mesh_down() closes managed tunnels while preserving unrelated user tunnels."""
    cluster, _state = ssh_cluster

    hub_before = cluster.node_sql("hub", "SELECT count(*)::BIGINT FROM tunnels()")["rows"][0][0]
    p17_before = cluster.node_sql("plant-17", "SELECT count(*)::BIGINT FROM tunnels()")["rows"][0][0]
    assert hub_before >= 1, f"Expected >=1 active managed hub tunnel before mesh_down(), got {hub_before}"
    assert p17_before >= 1, f"Expected >=1 active managed plant-17 tunnel before mesh_down(), got {p17_before}"

    # Open an unrelated user-managed SSH tunnel on hub
    cluster.node_sql(
        "hub",
        "PRAGMA tunnel_import(secret = 'bastion', remote_host = '127.0.0.1', remote_port = 22, local_port = 18999);",
    )
    user_rows = cluster.node_sql("hub", "SELECT tunnel_id FROM tunnels() WHERE local_port = 18999")["rows"]
    assert user_rows, "Expected user-managed tunnel on local_port 18999"
    user_tid = int(user_rows[0][0])

    try:
        cluster.node_sql("hub", "CALL mesh_down()")
        cluster.node_sql("plant-17", "CALL mesh_down()")
        time.sleep(0.5)

        hub_after = cluster.node_sql("hub", "SELECT tunnel_id, local_port FROM tunnels()")["rows"]
        p17_after = cluster.node_sql("plant-17", "SELECT count(*)::BIGINT FROM tunnels()")["rows"][0][0]
        assert [int(r[0]) for r in hub_after] == [user_tid], (
            f"Expected ONLY user tunnel {user_tid} remaining on hub after mesh_down(), got: {hub_after}"
        )
        assert p17_after == 0, f"Expected 0 plant-17 tunnels after mesh_down(), got {p17_after}"
    finally:
        cluster.node_sql("hub", f"PRAGMA tunnel_close({user_tid});", check=False)
