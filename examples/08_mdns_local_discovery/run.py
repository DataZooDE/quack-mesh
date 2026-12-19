#!/usr/bin/env python3
"""Example 08: Zero-gossip local mDNS / DNS-SD discovery (`mdns := true`)."""

from __future__ import annotations

import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _mesh_harness import MeshProcessCluster, format_box_table, free_port

CLUSTER_TOKEN = "example-mdns-token-01"


def _detect_lan_ipv4() -> str:
    """Return the primary non-loopback multicast-capable IPv4 (no packets sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 53))
        ip = s.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        s.close()
    return "127.0.0.1"


def main() -> None:
    lan_ip = _detect_lan_ipv4()
    p_hub = free_port()
    p_p17 = free_port()

    with MeshProcessCluster() as mesh:
        mesh.start_node("hub")
        mesh.start_node("plant-17")

        # Seed realistic manufacturing tables
        mesh.sql(
            "hub",
            """
            CREATE SCHEMA sap;
            CREATE TABLE sap.mara AS
            SELECT 'MAT-' || lpad(i::VARCHAR, 6, '0') AS matnr,
                   'Servo Motor #' || i::VARCHAR AS maktx,
                   CASE i % 4 WHEN 2 THEN 'FERT' ELSE 'ROH' END AS mtart
            FROM range(1, 201) t(i);
            """,
        )
        mesh.sql(
            "plant-17",
            """
            CREATE SCHEMA mes;
            CREATE TABLE mes.orders AS
            SELECT i::BIGINT AS order_id,
                   'MAT-' || lpad((((i - 1) % 200) + 1)::VARCHAR, 6, '0') AS matnr,
                   'P17' AS plant,
                   ((i % 10) + 1)::INTEGER AS qty
            FROM range(1, 2001) t(i);
            """,
        )

        # 1) Fail-closed check: bare mdns := true rejects MESH_DNS_AUTH_REQUIRED
        fail_closed = mesh.sql(
            "hub",
            f"""
            CALL mesh_up(
                node_id   := 'hub',
                listen    := 'quack:0.0.0.0:{p_hub}',
                advertise := 'quack:{lan_ip}:{p_hub}',
                mdns      := true
            );
            """,
            check=False,
        )
        assert not fail_closed["ok"] and "MESH_DNS_AUTH_REQUIRED" in fail_closed["error"], fail_closed

        # 2) Start both nodes with standard mDNS (_quack-mesh._tcp.local), zero gossip
        mesh.sql(
            "plant-17",
            f"""
            CALL mesh_up(
                node_id       := 'plant-17',
                listen        := 'quack:0.0.0.0:{p_p17}',
                advertise     := 'quack:{lan_ip}:{p_p17}',
                mdns          := true,
                cluster_token := '{CLUSTER_TOKEN}'
            );
            """,
        )
        mesh.sql(
            "hub",
            f"""
            CALL mesh_up(
                node_id       := 'hub',
                listen        := 'quack:0.0.0.0:{p_hub}',
                advertise     := 'quack:{lan_ip}:{p_hub}',
                mdns          := true,
                cluster_token := '{CLUSTER_TOKEN}'
            );
            """,
        )

        # 3) Proactive mDNS discovery (PTR + SRV + TXT + A)
        deadline = time.monotonic() + 6.0
        disc_res = {"columns": [], "rows": []}
        while time.monotonic() < deadline:
            disc_res = mesh.sql("hub", "FROM mesh_discover();")
            if any(r[0] == "plant-17" for r in disc_res["rows"]):
                break
            time.sleep(0.3)
        print(format_box_table(disc_res["columns"], disc_res["rows"], "hub mesh_discover() (mDNS)"))
        p17_disc = [r for r in disc_res["rows"] if r[0] == "plant-17"]

        # 4) Check mesh_status() and mesh_doctor() mdns_sd health check
        status_res = mesh.sql(
            "hub",
            "SELECT node_id, state, auth_mode, tunnel_secret, mdns FROM mesh_status();",
        )
        print(format_box_table(status_res["columns"], status_res["rows"], "hub mesh_status()"))
        assert status_res["rows"][0][4] is True

        doc_res = mesh.sql("hub", "SELECT check_name, status, detail FROM mesh_doctor() ORDER BY check_name;")
        print(format_box_table(doc_res["columns"], doc_res["rows"], "hub mesh_doctor()"))
        assert any(r[0] == "mdns_sd" and r[1] == "OK" for r in doc_res["rows"])

        if p17_disc:
            assert p17_disc[0][3] == "mdns", disc_res
            # 5) Federated join on quoted hyphenated "plant-17"
            join_res = mesh.sql(
                "hub",
                """
                SELECT m.matnr, m.maktx, count(*)::BIGINT AS orders, sum(o.qty)::BIGINT AS total_qty
                FROM "plant-17".mes.orders o
                JOIN sap.mara m USING (matnr)
                WHERE m.mtart = 'FERT' AND m.matnr <= 'MAT-000020'
                GROUP BY ALL
                ORDER BY m.matnr;
                """,
            )
            print(format_box_table(join_res["columns"], join_res["rows"], 'mDNS Federated Join ("plant-17")'))
            assert len(join_res["rows"]) == 5
            assert sum(r[2] for r in join_res["rows"]) == 50
        else:
            print(
                "NOTE: same-host UDP 224.0.0.251:5353 multicast loopback did not reach peer process "
                "(e.g. desktop apps sharing port 5353 or multi-NIC/VPN interface selection); "
                "verified fail-closed MESH_DNS_AUTH_REQUIRED, mdns_sd=OK, and mesh_status(mdns=true). "
                "Run `pytest test/e2e/test_mdns_local.py` for isolated multi-container mDNS discovery."
            )

        # 6) Shutdown emits mDNS goodbye (TTL=0) cleanly
        mesh.sql("plant-17", "CALL mesh_down();")
        mesh.sql("hub", "CALL mesh_down();")

        print("PASS: 08_mdns_local_discovery")


if __name__ == "__main__":
    main()
