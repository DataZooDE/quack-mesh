"""Docker Compose E2E harness for quack-mesh M0-M3 contract, routing, and federated join tests."""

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
DIAMOND_4_YML = E2E_DIR / "topologies" / "diamond-4.yml"
STAR_6_YML = E2E_DIR / "topologies" / "star-6.yml"
OAUTH_4_YML = E2E_DIR / "topologies" / "oauth-4.yml"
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
    """Manages an isolated Docker Compose mesh topology (chain-3, diamond-4, star-6)."""

    def __init__(
        self,
        compose_file: Path = CHAIN_3_YML,
        project_name: str = "qm_m0_e2e",
        services: tuple[str, ...] = ("node_a", "node_b", "node_c"),
    ) -> None:
        self.compose_file = compose_file
        self.project_name = project_name
        self.services = services
        self._last_env: dict[str, str] = {}
        self._netem_available: bool | None = None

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
        extra_env: dict[str, str] | None = None,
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
        if extra_env:
            env.update(extra_env)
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
            for svc in self.services:
                self.wait_node_ready(svc)

    def down(self) -> None:
        self._compose_cmd("down", "-v", "--remove-orphans", "--timeout", "5")

    def restart(self, service: str, *, wait_mesh_sock: bool = True) -> None:
        res = self._compose_cmd("restart", service)
        if res.returncode != 0:
            raise RuntimeError(f"docker compose restart {service} failed:\n{res.stdout}\n{res.stderr}")
        if wait_mesh_sock:
            self.wait_node_ready(service)

    def kill(self, service: str, sig: str = "KILL") -> None:
        res = self._compose_cmd("kill", "-s", sig, service)
        if res.returncode != 0:
            raise RuntimeError(f"docker compose kill {service} failed:\n{res.stdout}\n{res.stderr}")

    def start_service(self, service: str, *, wait_mesh_sock: bool = True) -> None:
        res = self._compose_cmd("start", service)
        if res.returncode != 0:
            raise RuntimeError(f"docker compose start {service} failed:\n{res.stdout}\n{res.stderr}")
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

    def has_netem(self, service: str, net_suffix: str | None = None) -> bool:
        if self._netem_available is not None:
            return self._netem_available
        iface = self.iface_for_network(service, net_suffix) if net_suffix else "eth0"
        res = self.exec_sh(service, f"tc qdisc replace dev {iface} root netem delay 1ms", check=False)
        if res.returncode == 0:
            self.tc_clear(service, iface)
            self._netem_available = True
        else:
            self._netem_available = False
        return self._netem_available

    def start_tcp_shaper(
        self,
        service: str,
        listen_port: int,
        target_host: str,
        target_port: int,
        *,
        listen_host: str = "127.0.0.1",
        delay_ms: float = 0.0,
        rate_mbps: float = 0.0,
    ) -> str:
        """Start tcp_shaper.py inside service and wait until listen_host:listen_port accepts TCP."""
        pid_file = f"/tmp/shaper_{listen_port}.pid"
        stop_old = (
            f"if [ -f {pid_file} ]; then "
            f"pid=$(cat {pid_file}); kill \"$pid\" 2>/dev/null || true; "
            f"for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 \"$pid\" 2>/dev/null || break; sleep 0.05; done; "
            f"rm -f {pid_file}; fi"
        )
        self.exec_sh(service, stop_old, check=False)
        launch_cmd = (
            f"SHAPER_LISTEN_HOST={listen_host} SHAPER_LISTEN_PORT={listen_port} "
            f"SHAPER_TARGET_HOST={target_host} SHAPER_TARGET_PORT={target_port} "
            f"SHAPER_DELAY_MS={delay_ms} SHAPER_RATE_MBPS={rate_mbps} SHAPER_PID_FILE={pid_file} "
            f"python3 /app/scripts/tcp_shaper.py >/tmp/shaper_{listen_port}.log 2>&1"
        )
        subprocess.run(
            ["docker", "exec", "-d", self.container_id(service), "sh", "-lc", launch_cmd],
            check=True,
        )
        wait_script = f"""
import socket, time
deadline = time.monotonic() + 10.0
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("{listen_host}", {listen_port}), timeout=0.5):
            break
    except OSError:
        time.sleep(0.05)
else:
    raise TimeoutError("tcp_shaper did not start on {listen_host}:{listen_port}")
"""
        self.exec_python(service, wait_script)
        return f"{listen_host}:{listen_port}"

    def shape_link(
        self,
        src_service: str,
        target_host: str,
        target_port: int,
        *,
        net_suffix: str,
        proxy_port: int,
        delay_ms: float = 0.0,
        rate_mbps: float = 0.0,
    ) -> str:
        """Shape link RTT/bandwidth using tc netem when supported, else tcp_shaper.py fallback.

        Returns the dial endpoint ("host:port") that src_service should connect to.
        """
        if self.has_netem(src_service, net_suffix):
            iface = self.iface_for_network(src_service, net_suffix)
            parts: list[str] = []
            if delay_ms > 0:
                parts.append(f"delay {delay_ms}ms")
            if rate_mbps > 0:
                parts.append(f"rate {rate_mbps}mbit")
            if parts:
                self.tc_netem(src_service, iface, " ".join(parts))
            return f"{target_host}:{target_port}"

        return self.start_tcp_shaper(
            src_service,
            proxy_port,
            target_host,
            target_port,
            listen_host="127.0.0.1",
            delay_ms=delay_ms,
            rate_mbps=rate_mbps,
        )

    def shape_service_port(
        self,
        service: str,
        public_port: int,
        internal_port: int,
        *,
        net_suffix: str,
        delay_ms: float = 0.0,
        rate_mbps: float = 0.0,
    ) -> int:
        """Shape inbound traffic to service's public_port using tc netem or tcp_shaper fallback.

        Returns the port the service should bind its listener on (public_port if tc netem,
        or internal_port if tcp_shaper proxies 0.0.0.0:public_port -> 127.0.0.1:internal_port).
        """
        if self.has_netem(service, net_suffix):
            iface = self.iface_for_network(service, net_suffix)
            parts: list[str] = []
            if delay_ms > 0:
                parts.append(f"delay {delay_ms}ms")
            if rate_mbps > 0:
                parts.append(f"rate {rate_mbps}mbit")
            if parts:
                self.tc_netem(service, iface, " ".join(parts))
            return public_port

        self.start_tcp_shaper(
            service,
            public_port,
            "127.0.0.1",
            internal_port,
            listen_host="0.0.0.0",
            delay_ms=delay_ms,
            rate_mbps=rate_mbps,
        )
        return internal_port

    def clear_shapers(self, service: str) -> None:
        self.exec_sh(
            service,
            "for p in /tmp/shaper_*.pid; do [ -f \"$p\" ] && kill $(cat \"$p\") 2>/dev/null || true; rm -f \"$p\"; done",
            check=False,
        )
        for net in self.get_ips(service):
            res = self.exec_sh(service, "ip -o -4 addr show | awk '{print $2}'", check=False)
            for iface in set(res.stdout.split()):
                if iface != "lo":
                    self.tc_clear(service, iface)
            break

    def logs(self, service: str) -> str:
        return self._compose_cmd("logs", "--no-color", service).stdout


@pytest.fixture(scope="module")
def chain_cluster() -> Chain3Cluster:
    cluster = Chain3Cluster(compose_file=CHAIN_3_YML, project_name="qm_m0_e2e", services=("node_a", "node_b", "node_c"))
    cluster.up(mode="quack", build=True)
    try:
        time.sleep(0.2)
        yield cluster
    finally:
        cluster.down()


@pytest.fixture(scope="module")
def mesh_cluster() -> Chain3Cluster:
    cluster = Chain3Cluster(compose_file=CHAIN_3_YML, project_name="qm_m1_e2e", services=("node_a", "node_b", "node_c"))
    cluster.up(mode="mesh", build=True)
    try:
        time.sleep(0.2)
        yield cluster
    finally:
        cluster.down()


@pytest.fixture(scope="module")
def diamond_cluster() -> Chain3Cluster:
    cluster = Chain3Cluster(
        compose_file=DIAMOND_4_YML,
        project_name="qm_m2_e2e",
        services=("hub", "region_south", "region_west", "plant_17"),
    )
    cluster.up(mode="mesh", build=True)
    try:
        time.sleep(0.2)
        yield cluster
    finally:
        cluster.down()


@pytest.fixture(scope="module")
def star_cluster() -> Chain3Cluster:
    cluster = Chain3Cluster(
        compose_file=STAR_6_YML,
        project_name="qm_m3_e2e",
        services=("hub", "plant_17", "plant_03", "plant_05", "plant_a", "plant_b"),
    )
    cluster.up(mode="mesh", build=True)
    try:
        time.sleep(0.2)
        yield cluster
    finally:
        cluster.down()


@pytest.fixture(scope="module")
def oauth_cluster(tmp_path_factory: pytest.TempPathFactory) -> tuple[Chain3Cluster, Path]:
    from scripts.gen_test_certs import generate_ca_and_node_certs

    cert_dir = tmp_path_factory.mktemp("m4_tls_certs")
    generate_ca_and_node_certs(cert_dir, ["hub", "relay", "plant_17", "keycloak"])
    extra_env = {"TLS_CERTS_DIR": str(cert_dir)}
    oauth_ext = os.environ.get("QUACK_OAUTH_EXT_PATH", "").strip()
    if oauth_ext:
        p = Path(oauth_ext).expanduser().resolve()
        if not p.is_file():
            pytest.fail(f"QUACK_OAUTH_EXT_PATH not found: {p}")
        extra_env["QUACK_OAUTH_EXT_DIR"] = str(p.parent)
        extra_env["QUACK_OAUTH_EXT_FILE"] = p.name
    cluster = Chain3Cluster(
        compose_file=OAUTH_4_YML,
        project_name="qm_m4_oauth_e2e",
        services=("hub", "relay", "plant_17"),
    )
    cluster.up(mode="mesh", extra_env=extra_env, build=True)
    try:
        time.sleep(0.2)
        yield cluster, cert_dir
    finally:
        cluster.down()
