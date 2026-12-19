#!/usr/bin/env python3
"""Generate hierarchical Docker Compose topologies for quack-mesh scale & convergence E2E tests.

Profiles:
  - --nodes 20 (default, local fast): 1 hub + 3 fully-meshed regions + 16 dual-homed plants
    across 4 isolated internal:true bridge networks (hub has zero direct L3 route to any plant).
  - --nodes 200 (full scale): 1 hub + 10 regions + 10 rack containers hosting 189 isolated
    Linux network-namespace (ip netns) DuckDB processes (total 200 nodes, diameter <= 4).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def generate_scale_topology(
    nodes: int,
    out_compose: Path,
    out_manifest: Path,
    *,
    scripts_dir: str = "../scripts",
    ext_dir_var: str = "${QUACK_MESH_EXT_DIR:-../topologies}",
) -> dict:
    if nodes < 6:
        raise ValueError("--nodes must be >= 6")

    if nodes <= 30:
        n_regions = 3
        n_plants = nodes - 1 - n_regions
        networks = ["net_core"] + [f"net_r{r}" for r in range(n_regions)]

        services_yaml: list[str] = []
        volumes: list[str] = []
        manifest_nodes: list[dict] = []
        manifest_links: list[dict] = []

        def add_service(name: str, role: str, nets: list[str], port: int) -> None:
            vol = f"{name}_data"
            volumes.append(vol)
            net_lines = "\n".join(f"      - {n}" for n in nets)
            services_yaml.append(
                f"""  {name}:
    image: quack-mesh-node:e2e
    hostname: {name}
    cap_add:
      - NET_ADMIN
    environment:
      NODE_ROLE: {role}
      QUACK_MESH_EXT_FILE: ${{QUACK_MESH_EXT_FILE:-}}
      DB_PATH: /data/{name}.duckdb
    volumes:
      - {scripts_dir}:/app/scripts:ro
      - {ext_dir_var}:/opt/quack_mesh:ro
      - {vol}:/data
    command: ["python3", "/app/scripts/mesh_node.py"]
    healthcheck:
      test: ["CMD", "test", "-S", "/tmp/node.sock"]
      interval: 0.5s
      timeout: 2s
      retries: 60
    networks:
{net_lines}"""
            )
            manifest_nodes.append(
                {
                    "node_id": name,
                    "service": name,
                    "role": role,
                    "listen": f"quack:0.0.0.0:{port}",
                    "advertise": f"quack:{name}:{port}",
                    "networks": nets,
                }
            )

        add_service("hub", "hub", ["net_core"], 9500)
        for r in range(n_regions):
            rname = f"region_{r}"
            add_service(rname, "region_south", ["net_core", f"net_r{r}"], 9510 + r)
            manifest_links.append({"from": "hub", "to": rname})

        # Fully mesh regions on net_core
        for r1 in range(n_regions):
            for r2 in range(r1 + 1, n_regions):
                manifest_links.append({"from": f"region_{r1}", "to": f"region_{r2}"})

        # Dual-home every plant to two regions (never on net_core!)
        for p in range(n_plants):
            pname = f"plant_{p:02d}"
            r_a = p % n_regions
            r_b = (p + 1) % n_regions
            role = "plant_03" if p > 0 else "plant_03"
            add_service(pname, role, [f"net_r{r_a}", f"net_r{r_b}"], 9600 + p)
            manifest_links.append({"from": f"region_{r_a}", "to": pname})
            manifest_links.append({"from": f"region_{r_b}", "to": pname})

        nets_yaml = "\n".join(
            f"""  {n}:
    driver: bridge
    internal: true"""
            for n in networks
        )
        vols_yaml = "\n".join(f"  {v}:" for v in volumes)
        compose_text = (
            "services:\n"
            + "\n\n".join(services_yaml)
            + "\n\nvolumes:\n"
            + vols_yaml
            + "\n\nnetworks:\n"
            + nets_yaml
            + "\n"
        )
        manifest = {
            "profile": f"scale-{nodes}",
            "mode": "one-container-per-node",
            "node_count": nodes,
            "nodes": manifest_nodes,
            "links": manifest_links,
            "networks": networks,
        }
    else:
        # 200-node hierarchical topology: 1 hub + 10 region containers + 10 rack containers hosting netns plants
        n_regions = 10
        n_racks = 10
        n_plants = nodes - 1 - n_regions
        networks = ["net_core"] + [f"net_r{r}" for r in range(n_regions)]
        services_yaml = []
        volumes = ["hub_data"]
        manifest_nodes = [
            {
                "node_id": "hub",
                "service": "hub",
                "role": "hub",
                "listen": "quack:0.0.0.0:9500",
                "advertise": "quack:hub:9500",
                "networks": ["net_core"],
            }
        ]
        manifest_links = []

        services_yaml.append(
            f"""  hub:
    image: quack-mesh-node:e2e
    hostname: hub
    cap_add:
      - NET_ADMIN
    environment:
      NODE_ROLE: hub
      QUACK_MESH_EXT_FILE: ${{QUACK_MESH_EXT_FILE:-}}
      DB_PATH: /data/hub.duckdb
    volumes:
      - {scripts_dir}:/app/scripts:ro
      - {ext_dir_var}:/opt/quack_mesh:ro
      - hub_data:/data
    command: ["python3", "/app/scripts/mesh_node.py"]
    networks:
      - net_core"""
        )

        for r in range(n_regions):
            rname = f"region_{r}"
            volumes.append(f"{rname}_data")
            services_yaml.append(
                f"""  {rname}:
    image: quack-mesh-node:e2e
    hostname: {rname}
    cap_add:
      - NET_ADMIN
    environment:
      NODE_ROLE: region_south
      QUACK_MESH_EXT_FILE: ${{QUACK_MESH_EXT_FILE:-}}
      DB_PATH: /data/{rname}.duckdb
    volumes:
      - {scripts_dir}:/app/scripts:ro
      - {ext_dir_var}:/opt/quack_mesh:ro
      - {rname}_data:/data
    command: ["python3", "/app/scripts/mesh_node.py"]
    networks:
      - net_core
      - net_r{r}"""
            )
            manifest_nodes.append(
                {
                    "node_id": rname,
                    "service": rname,
                    "role": "region_south",
                    "listen": f"quack:0.0.0.0:{9510 + r}",
                    "advertise": f"quack:{rname}:{9510 + r}",
                    "networks": ["net_core", f"net_r{r}"],
                }
            )
            manifest_links.append({"from": "hub", "to": rname})

        for k in range(n_racks):
            rack_name = f"rack_{k}"
            r_a = k % n_regions
            r_b = (k + 1) % n_regions
            volumes.append(f"{rack_name}_data")
            services_yaml.append(
                f"""  {rack_name}:
    image: quack-mesh-node:e2e
    hostname: {rack_name}
    cap_add:
      - NET_ADMIN
    volumes:
      - {scripts_dir}:/app/scripts:ro
      - {ext_dir_var}:/opt/quack_mesh:ro
      - {rack_name}_data:/data
    command: ["sleep", "infinity"]
    networks:
      - net_r{r_a}
      - net_r{r_b}"""
            )

        for p in range(n_plants):
            pname = f"plant_{p:03d}"
            rack_idx = p % n_racks
            r_a = rack_idx % n_regions
            r_b = (rack_idx + 1) % n_regions
            port = 9600 + (p // n_racks)
            manifest_nodes.append(
                {
                    "node_id": pname,
                    "service": f"rack_{rack_idx}",
                    "netns": pname,
                    "role": "plant_03",
                    "listen": f"quack:0.0.0.0:{port}",
                    "advertise": f"quack:{pname}:{port}",
                    "networks": [f"net_r{r_a}", f"net_r{r_b}"],
                }
            )
            manifest_links.append({"from": f"region_{r_a}", "to": pname})
            manifest_links.append({"from": f"region_{r_b}", "to": pname})

        nets_yaml = "\n".join(
            f"""  {n}:
    driver: bridge
    internal: true"""
            for n in networks
        )
        vols_yaml = "\n".join(f"  {v}:" for v in volumes)
        compose_text = (
            "services:\n"
            + "\n\n".join(services_yaml)
            + "\n\nvolumes:\n"
            + vols_yaml
            + "\n\nnetworks:\n"
            + nets_yaml
            + "\n"
        )
        manifest = {
            "profile": f"scale-{nodes}",
            "mode": "hierarchical-netns-racks",
            "node_count": nodes,
            "nodes": manifest_nodes,
            "links": manifest_links,
            "networks": networks,
        }

    out_compose.parent.mkdir(parents=True, exist_ok=True)
    out_compose.write_text(compose_text, encoding="utf-8")
    out_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate quack-mesh hierarchical scale topology")
    parser.add_argument("--nodes", type=int, default=20, help="Total nodes (default: 20; full acceptance: 200)")
    parser.add_argument("--out-compose", type=Path, required=True)
    parser.add_argument("--out-manifest", type=Path, required=True)
    parser.add_argument("--scripts-dir", default="../scripts")
    args = parser.parse_args()
    m = generate_scale_topology(args.nodes, args.out_compose, args.out_manifest, scripts_dir=args.scripts_dir)
    print(f"Generated {m['profile']} ({m['mode']}): {len(m['nodes'])} nodes, {len(m['links'])} links")


if __name__ == "__main__":
    main()
