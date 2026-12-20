"""Suite C — RED E2E suite for `erpl-tunnel` Headscale / Tailscale (`tsnet` + tags).

Runs a hermetic Headscale `0.26.1` control plane on an isolated internal Docker
network (`10.239.54.0/24`):
  - `headscale` (10.239.54.5:8080, embedded DERP, `tagOwners: {"tag:erpl-tunnel": ["duckdb@"]}`)
  - `hub`       (10.239.54.10, `erpl_tunnel` `tsnet` node, tagged `tag:erpl-tunnel`)
  - `plant-17`  (10.239.54.17, `erpl_tunnel` `tsnet` node, tagged `tag:erpl-tunnel`)
  - `decoy`     (10.239.54.99, official `tailscale:stable` node, UNTAGGED — must be ignored!)

  0. Headscale API ready + mints tagged/untagged keys + enrolls `decoy` + verifies `erpl_tunnel` loads
  1. `mesh_up(tunnel_secret := 'ts', cluster_token := '...')` auto-exports `quack_serve`,
     `CALL mesh_discover()` discovers `plant-17` (`source = 'tunnel'`) and ignores untagged `decoy`,
     with 0 idle gossip ticks
  2. Lazy federated join on quoted hyphenated `"plant-17".mes.orders` over WireGuard
  3. `CALL mesh_down()` cleans up managed `erpl_tunnel` tunnels
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest
from conftest import Chain3Cluster, E2E_DIR

TUNNEL_HEADSCALE_YML = E2E_DIR / "topologies" / "tunnel-headscale.yml"
DEFAULT_QUACK_TUNNEL_EXT = Path(
    "/home/jr/.cache/quack-mesh-root/wt-quack-tunnel-cleanup/build/release/extension/quack_tunnel/quack_tunnel.duckdb_extension"
)
CLUSTER_TOKEN = "ts-e2e-cluster-secret-01"


def resolve_quack_tunnel_ext() -> Path:
    env = (os.environ.get("QUACK_TUNNEL_EXT_PATH", "") or os.environ.get("ERPL_TUNNEL_EXT_PATH", "")).strip()
    p = Path(env).expanduser().resolve() if env else DEFAULT_QUACK_TUNNEL_EXT
    if not p.is_file():
        pytest.fail(f"QUACK_TUNNEL_EXT_PATH not found: {p}")
    return p


def _headscale_cmd(cluster: Chain3Cluster, *args: str) -> subprocess.CompletedProcess[str]:
    cid = cluster.container_id("headscale")
    return subprocess.run(
        ["docker", "exec", cid, "headscale", *args],
        text=True,
        capture_output=True,
        check=False,
    )


def _wait_headscale_ready(cluster: Chain3Cluster, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = _headscale_cmd(cluster, "users", "list")
        if res.returncode == 0:
            return
        time.sleep(0.5)
    raise RuntimeError("Headscale API did not become ready within 30s")


@pytest.fixture(scope="module")
def headscale_cluster() -> tuple[Chain3Cluster, dict]:
    ext_path = resolve_quack_tunnel_ext()
    cluster = Chain3Cluster(
        compose_file=TUNNEL_HEADSCALE_YML,
        project_name="qm_tunnel_hs_e2e",
        services=("hub", "hub-lazy", "plant-17"),
    )
    cluster.up(
        mode="mesh",
        extra_env={
            "QUACK_TUNNEL_EXT_DIR": str(ext_path.parent),
            "QUACK_TUNNEL_EXT_FILE": ext_path.name,
        },
        build=True,
    )
    try:
        _wait_headscale_ready(cluster)
        # Create user `duckdb`
        _headscale_cmd(cluster, "users", "create", "duckdb")
        ulist = _headscale_cmd(cluster, "users", "list", "-o", "json")
        users = json.loads(ulist.stdout)
        uid = str(users[0]["id"]) if users else "1"

        # Mint TWO reusable preauth keys: untagged for decoy, tagged for hub/plant-17/hub-lazy
        dres = _headscale_cmd(cluster, "preauthkeys", "create", "--user", uid, "--reusable", "--expiration", "1h")
        assert dres.returncode == 0 and len(dres.stdout.strip()) >= 20, f"decoy preauthkey failed: {dres.stdout} {dres.stderr}"
        decoy_key = dres.stdout.strip()

        kres = _headscale_cmd(
            cluster, "preauthkeys", "create", "--user", uid, "--reusable", "--tags", "tag:quack-tunnel", "--expiration", "1h"
        )
        assert kres.returncode == 0 and len(kres.stdout.strip()) >= 20, f"tagged preauthkey failed: {kres.stdout} {kres.stderr}"
        tagged_key = kres.stdout.strip()

        # Start untagged decoy tailscale node
        decoy_res = cluster._compose_cmd(
            "--profile", "decoy", "up", "-d", "decoy",
            env={"DECOY_AUTHKEY": decoy_key},
        )
        assert decoy_res.returncode == 0, f"decoy start failed: {decoy_res.stdout}\n{decoy_res.stderr}"

        # Wait until decoy enrolls in Headscale
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            nlist = _headscale_cmd(cluster, "nodes", "list", "-o", "json")
            if nlist.returncode == 0 and "decoy" in nlist.stdout:
                break
            time.sleep(1.0)
        else:
            raise RuntimeError(f"decoy node did not register in Headscale: {nlist.stdout} {nlist.stderr}")

        yield cluster, {"auth_key": tagged_key}
    finally:
        cluster._compose_cmd("--profile", "decoy", "down", "-v", "--remove-orphans", "--timeout", "5")
        cluster.down()


def test_00_headscale_ready_and_erpl_tunnel_loaded(headscale_cluster: tuple[Chain3Cluster, dict]) -> None:
    """Verify Headscale registered untagged decoy and erpl_tunnel loaded on hub & plant-17."""
    cluster, state = headscale_cluster
    assert len(state["auth_key"]) >= 20

    nlist = _headscale_cmd(cluster, "nodes", "list", "-o", "json")
    assert nlist.returncode == 0, nlist.stderr
    nodes = json.loads(nlist.stdout)
    decoy_nodes = [n for n in nodes if "decoy" in (n.get("givenName", ""), n.get("name", ""))]
    assert decoy_nodes, f"Expected decoy node registered in Headscale: {nodes}"

    for svc in ("hub", "plant-17"):
        fns = cluster.node_sql(
            svc,
            "SELECT count(*)::BIGINT FROM duckdb_functions() WHERE function_name IN ('tunnel_import', 'tunnel_export', 'tunnel_peers', 'tunnel_self')",
        )["rows"][0][0]
        assert fns >= 4, f"Expected erpl_tunnel mesh functions loaded on {svc}, got {fns}"


def test_01_tailscale_tag_discovery_ignores_decoy(headscale_cluster: tuple[Chain3Cluster, dict]) -> None:
    """RED: mesh_up(tunnel_secret := 'ts') discovers tagged plant-17, ignores untagged decoy, 0 gossip."""
    cluster, state = headscale_cluster
    auth_key = state["auth_key"]

    for svc in ("plant-17", "hub"):
        cluster.node_sql(
            svc,
            f"""
            CREATE OR REPLACE SECRET ts (
                TYPE tunnel,
                backend 'tailscale',
                auth_key '{auth_key}',
                control_url 'http://10.239.54.5:8080',
                hostname '{svc}',
                state_dir '/data/ts_state',
                ephemeral true
            );
            CALL mesh_up(
                node_id       := '{svc}',
                listen        := 'quack:127.0.0.1:9494',
                tunnel_secret := 'ts',
                tunnel_port   := 9494,
                cluster_token := '{CLUSTER_TOKEN}'
            );
            """,
        )

    deadline = time.monotonic() + 45.0
    discovered: dict[str, list] = {}
    while time.monotonic() < deadline:
        disc = cluster.node_sql("hub", "FROM mesh_discover()")
        discovered = {r[0]: r for r in disc["rows"]}
        if "plant-17" in discovered:
            break
        time.sleep(1.0)
    assert "plant-17" in discovered, f"Expected plant-17 via Tailscale tag discovery, got: {discovered}"
    assert discovered["plant-17"][3] == "tunnel", discovered["plant-17"]
    assert "decoy" not in discovered, f"Untagged decoy MUST be ignored by default tag:quack-tunnel: {discovered}"

    # Verify idle gossip disabled (0s default)
    seq0 = cluster.node_sql("hub", "SELECT last_seq FROM mesh_nodes() WHERE node = 'hub'")["rows"][0][0]
    time.sleep(6.0)
    seq1 = cluster.node_sql("hub", "SELECT last_seq FROM mesh_nodes() WHERE node = 'hub'")["rows"][0][0]
    assert seq1 == seq0, f"Expected 0 idle gossip ticks in tunnel_secret mode, seq advanced {seq0} -> {seq1}"


def test_02_tailscale_lazy_federated_join(headscale_cluster: tuple[Chain3Cluster, dict]) -> None:
    """Fresh hub-lazy container resolves quoted hyphenated "plant-17".mes.orders lazily (no mesh_discover())."""
    cluster, state = headscale_cluster
    auth_key = state["auth_key"]

    cluster.node_sql(
        "hub-lazy",
        f"""
        CREATE OR REPLACE SECRET ts (
            TYPE tunnel,
            backend 'tailscale',
            auth_key '{auth_key}',
            control_url 'http://10.239.54.5:8080',
            hostname 'hub-lazy',
            state_dir '/data/ts_state_lazy',
            ephemeral true
        );
        CALL mesh_up(
            node_id       := 'hub-lazy',
            listen        := '',
            tunnel_secret := 'ts',
            tunnel_port   := 9494,
            cluster_token := '{CLUSTER_TOKEN}'
        );
        """,
        timeout=60,
    )
    try:
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            found = cluster.node_sql(
                "hub-lazy",
                "SELECT count(*) FROM tunnel_peers(secret := 'ts', tag := 'tag:quack-tunnel', online_only := true) WHERE host_name = 'plant-17'",
            )["rows"][0][0]
            if found >= 1:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("plant-17 did not appear online in hub-lazy tunnel_peers() within 30s")

        # Wait until plant-17 also sees hub-lazy online (guarantees WG key exchange via Headscale)
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            found = cluster.node_sql(
                "plant-17",
                "SELECT count(*) FROM tunnel_peers(secret := 'ts', tag := 'tag:quack-tunnel', online_only := true) WHERE host_name = 'hub-lazy'",
            )["rows"][0][0]
            if found >= 1:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("hub-lazy did not appear online in plant-17 tunnel_peers() within 30s")

        rows = cluster.node_sql(
            "hub-lazy",
            """
            SELECT m.matnr, count(*)::BIGINT AS cnt
            FROM "plant-17".mes.orders o
            JOIN sap.mara m USING (matnr)
            WHERE m.mtart = 'FERT' AND m.matnr <= 'MAT-000800'
            GROUP BY m.matnr
            ORDER BY m.matnr
            """,
            timeout=60,
        )["rows"]
        assert len(rows) == 200, f"Expected 200 materials, got {len(rows)}"
        assert sum(r[1] for r in rows) == 4000, f"Expected 4000 orders, got {sum(r[1] for r in rows)}"
    finally:
        cluster.node_sql("hub-lazy", "CALL mesh_down()", check=False)


def test_03_tailscale_mesh_down_cleanup(headscale_cluster: tuple[Chain3Cluster, dict]) -> None:
    """RED: CALL mesh_down() closes managed erpl_tunnel export/import tunnels cleanly."""
    cluster, _state = headscale_cluster

    hub_before = cluster.node_sql("hub", "SELECT count(*)::BIGINT FROM tunnels() WHERE healthy")["rows"][0][0]
    p17_before = cluster.node_sql("plant-17", "SELECT count(*)::BIGINT FROM tunnels() WHERE healthy")["rows"][0][0]
    assert hub_before >= 1, f"Expected >=1 active managed hub tunnel before mesh_down(), got {hub_before}"
    assert p17_before >= 1, f"Expected >=1 active managed plant-17 tunnel before mesh_down(), got {p17_before}"

    cluster.node_sql("hub", "CALL mesh_down()")
    cluster.node_sql("plant-17", "CALL mesh_down()")
    time.sleep(0.5)

    hub_tuns = cluster.node_sql("hub", "SELECT count(*)::BIGINT FROM tunnels()")["rows"][0][0]
    p17_tuns = cluster.node_sql("plant-17", "SELECT count(*)::BIGINT FROM tunnels()")["rows"][0][0]
    assert hub_tuns == 0, f"Expected 0 hub tunnels after mesh_down(), got {hub_tuns}"
    assert p17_tuns == 0, f"Expected 0 plant-17 tunnels after mesh_down(), got {p17_tuns}"
