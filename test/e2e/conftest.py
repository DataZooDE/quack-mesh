"""Docker Compose E2E harness for quack-mesh M0/M1 contract and pairing/chain tests."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

E2E_DIR = Path(__file__).resolve().parent
REPO_ROOT = E2E_DIR.parent.parent
CHAIN_3_YML = E2E_DIR / "topologies" / "chain-3.yml"
DEFAULT_EXT_CANDIDATES = [
    REPO_ROOT / "build" / "release" / "extension" / "quack_mesh" / "quack_mesh.duckdb_extension",
]


def resolve_quack_mesh_ext(explicit: str | Path | None = None) -> Path | None:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"QUACK_MESH_EXT_PATH not found: {p}")
        return p
    env_val = os.environ.get("QUACK_MESH_EXT_PATH", "").strip()
    if env_val:
        p = Path(env_val).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"QUACK_MESH_EXT_PATH not found: {p}")
        return p
    for cand in DEFAULT_EXT_CANDIDATES:
        if cand.is_file():
            return cand.resolve()
    return None


class Chain3Cluster:
    """Manages the 3-node isolated Docker Compose topology (node_c <-> node_b <-> node_a)."""

    def __init__(self, compose_file: Path = CHAIN_3_YML, project_name: str = "qm_m0_e2e") -> None:
        self.compose_file = compose_file
        self.project_name = project_name
        self._last_env: dict[str, str] = {}

    def _compose_cmd(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        merged_env = os.environ.copy()
        merged_env.update(self._last_env)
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
        *,
        mode: str = "quack",
        quack_mesh_ext: str | Path | None = None,
        build: bool = True,
    ) -> None:
        self.down()
        ext_path = resolve_quack_mesh_ext(quack_mesh_ext) if mode == "mesh" else None
        env = {
            "NODE_A_SETTINGS_JSON": json.dumps(node_a_settings) if node_a_settings else "",
            "NODE_B_SETTINGS_JSON": json.dumps(node_b_settings) if node_b_settings else "",
            "QUACK_MESH_EXT_DIR": str(ext_path.parent) if ext_path else str(E2E_DIR / "topologies"),
            "QUACK_MESH_EXT_FILE": ext_path.name if ext_path else "",
            "NODE_SCRIPT": "/app/scripts/mesh_node.py" if mode == "mesh" else "/app/scripts/serve_node.py",
            "NODE_C_CMD": "python3 /app/scripts/mesh_node.py" if mode == "mesh" else "sleep infinity",
        }
        self._last_env = env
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
        if mode == "mesh":
            for svc in ("node_a", "node_b", "node_c"):
                self.wait_node_ready(svc)

    def down(self) -> None:
        self._compose_cmd("down", "-v", "--remove-orphans", "--timeout", "5")

    def restart(self, service: str, *, wait_mesh_sock: bool = True) -> None:
        res = self._compose_cmd("restart", service)
        if res.returncode != 0:
            raise RuntimeError(f"docker compose restart {service} failed:\n{res.stdout}\n{res.stderr}")
        if wait_mesh_sock:
            self.wait_node_ready(service)

    def wait_node_ready(self, service: str, timeout: float = 30.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            res = self.exec_sh(service, "test -S /tmp/node.sock && test -f /tmp/ready", check=False)
            if res.returncode == 0:
                return
            time.sleep(0.2)
        raise TimeoutError(f"Timed out waiting for {service} /tmp/node.sock")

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

    def node_sql(
        self,
        service: str,
        sql: str,
        *,
        check: bool = True,
        timeout: int = 120,
    ) -> dict[str, Any]:
        """Execute SQL inside a persistent mesh_node.py daemon via /tmp/node.sock."""
        client_script = """
import json, socket, sys
sql = sys.stdin.read()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("/tmp/node.sock")
s.sendall((json.dumps({"sql": sql}) + "\\n").encode("utf-8"))
chunks = []
while True:
    data = s.recv(65536)
    if not data:
        break
    chunks.append(data)
    if b"\\n" in data:
        break
s.close()
print(b"".join(chunks).decode("utf-8").strip())
"""
        proc = subprocess.run(
            ["docker", "exec", "-i", self.container_id(service), "python3", "-c", client_script],
            input=sql,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"node_sql transport failed on {service}: {proc.stderr}")
        resp = json.loads(proc.stdout)
        if check and not resp.get("ok"):
            raise RuntimeError(f"SQL failed on {service}: {resp.get('error')}\nSQL: {sql}")
        return resp

    def iface_for_network(self, service: str, network_suffix: str) -> str:
        ips = self.get_ips(service)
        target_ip = next((ip for net, ip in ips.items() if net.endswith(network_suffix)), None)
        if not target_ip:
            raise RuntimeError(f"Service {service} not attached to *{network_suffix}: {ips}")
        out = self.exec_sh(service, "ip -o -4 addr show").stdout
        for line in out.splitlines():
            parts = line.split()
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
    cluster = Chain3Cluster(project_name="qm_m0_e2e")
    cluster.up(mode="quack", build=True)
    try:
        time.sleep(0.2)
        yield cluster
    finally:
        cluster.down()


@pytest.fixture(scope="module")
def mesh_cluster() -> Chain3Cluster:
    cluster = Chain3Cluster(project_name="qm_m1_e2e")
    cluster.up(mode="mesh", build=True)
    try:
        time.sleep(0.2)
        yield cluster
    finally:
        cluster.down()
