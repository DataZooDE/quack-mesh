"""Docker Compose E2E harness for quack-mesh M0 contract and R1/R7 tests."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

E2E_DIR = Path(__file__).resolve().parent
CHAIN_3_YML = E2E_DIR / "topologies" / "chain-3.yml"


class Chain3Cluster:
    """Manages the 3-node isolated Docker Compose topology (node_c <-> node_b <-> node_a)."""

    def __init__(self, compose_file: Path = CHAIN_3_YML, project_name: str = "qm_m0_e2e") -> None:
        self.compose_file = compose_file
        self.project_name = project_name

    def _compose_cmd(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)
        cmd = [
            "docker",
            "compose",
            "-p",
            self.project_name,
            "-f",
            str(self.compose_file),
            *args,
        ]
        return subprocess.run(cmd, env=merged_env, text=True, capture_output=True, check=False)

    def up(
        self,
        node_a_settings: dict[str, Any] | None = None,
        node_b_settings: dict[str, Any] | None = None,
        build: bool = True,
    ) -> None:
        self.down()
        env = {
            "NODE_A_SETTINGS_JSON": json.dumps(node_a_settings) if node_a_settings else "",
            "NODE_B_SETTINGS_JSON": json.dumps(node_b_settings) if node_b_settings else "",
        }
        args = ["up", "-d", "--wait"]
        if build:
            args.append("--build")
        res = self._compose_cmd(*args, env=env)
        if res.returncode != 0:
            logs = self._compose_cmd("logs", "--no-color").stdout
            self.down()
            raise RuntimeError(
                f"docker compose up failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\nLOGS:\n{logs}"
            )

    def down(self) -> None:
        self._compose_cmd("down", "-v", "--remove-orphans", "--timeout", "5")

    def container_id(self, service: str) -> str:
        res = self._compose_cmd("ps", "-q", service)
        cid = res.stdout.strip()
        if res.returncode != 0 or not cid:
            raise RuntimeError(f"Container for service {service!r} not found: {res.stderr}")
        return cid

    def get_ips(self, service: str) -> dict[str, str]:
        cid = self.container_id(service)
        res = subprocess.run(
            ["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid],
            text=True,
            capture_output=True,
            check=True,
        )
        nets = json.loads(res.stdout)
        return {name: info["IPAddress"] for name, info in nets.items() if info.get("IPAddress")}

    def exec_sh(
        self,
        service: str,
        cmd: str,
        *,
        check: bool = True,
        timeout: int = 120,
    ) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            ["docker", "exec", "-i", self.container_id(service), "sh", "-lc", cmd],
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"exec_sh failed on {service} (rc={proc.returncode}): {cmd}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        return proc

    def exec_python(
        self,
        service: str,
        script: str,
        *,
        args: list[str] | None = None,
        check: bool = True,
        timeout: int = 180,
    ) -> subprocess.CompletedProcess[str]:
        cmd = ["docker", "exec", "-i", self.container_id(service), "python3", "-", *(args or [])]
        proc = subprocess.run(
            cmd,
            input=script,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"exec_python failed on {service} (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        return proc

    def exec_duckdb_cli(
        self,
        service: str,
        sql: str,
        *,
        mode: str = "-json",
        check: bool = True,
        timeout: int = 180,
    ) -> subprocess.CompletedProcess[str]:
        cmd = ["docker", "exec", "-i", self.container_id(service), "duckdb", mode]
        proc = subprocess.run(
            cmd,
            input=sql,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"exec_duckdb_cli failed on {service} (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        return proc

    def iface_for_network(self, service: str, network_suffix: str) -> str:
        ips = self.get_ips(service)
        target_ip = next((ip for net, ip in ips.items() if net.endswith(network_suffix)), None)
        if not target_ip:
            raise RuntimeError(f"Service {service} not attached to *{network_suffix}: {ips}")
        out = self.exec_sh(service, "ip -o -4 addr show").stdout
        for line in out.splitlines():
            parts = line.split()
            # e.g. "2: eth0 inet 172.20.0.2/16 ..."
            if len(parts) >= 4 and parts[3].split("/")[0] == target_ip:
                return parts[1]
        raise RuntimeError(f"No interface found on {service} for IP {target_ip}:\n{out}")

    def tc_netem(self, service: str, iface: str, netem_args: str) -> None:
        self.exec_sh(service, f"tc qdisc replace dev {iface} root netem {netem_args}")

    def tc_clear(self, service: str, iface: str) -> None:
        self.exec_sh(service, f"tc qdisc del dev {iface} root 2>/dev/null || true")

    def logs(self, service: str) -> str:
        return self._compose_cmd("logs", "--no-color", service).stdout


@pytest.fixture(scope="module")
def chain_cluster() -> Chain3Cluster:
    cluster = Chain3Cluster()
    cluster.up(build=True)
    try:
        # Small settle delay to ensure DuckDB quack_serve listeners are ready
        time.sleep(0.2)
        yield cluster
    finally:
        cluster.down()
