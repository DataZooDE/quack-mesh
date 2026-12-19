#!/usr/bin/env python3
"""Example 07: Zero-invite flat-mesh DNS mode over offline RFC 6761 *.mesh.localhost."""

from __future__ import annotations

import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _mesh_harness import MeshProcessCluster, format_box_table, free_port

CLUSTER_TOKEN = "example-flat-dns-token-01"


def main() -> None:
    # Verify offline RFC 6761 *.mesh.localhost resolves locally via OS getaddrinfo
    addrs = socket.getaddrinfo("plant-17.mesh.localhost", None, type=socket.SOCK_STREAM)
    assert addrs, "Expected plant-17.mesh.localhost to resolve locally"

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
                   'Industrial Valve #' || i::VARCHAR AS maktx,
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

        # 1) Fail-closed check: dns_domain without auth/trust must fail MESH_DNS_AUTH_REQUIRED
        fail_closed = mesh.sql(
            "hub",
            f"""
            CALL mesh_up(
                node_id    := 'hub',
                listen     := 'quack:127.0.0.1:{p_hub}',
                advertise  := 'quack:hub.mesh.localhost:{p_hub}',
                dns_domain := 'mesh.localhost',
                dns_port   := {p_p17}
            );
            """,
            check=False,
        )
        assert not fail_closed["ok"] and "MESH_DNS_AUTH_REQUIRED" in fail_closed["error"], fail_closed

        # 2) Start both nodes in flat-DNS mode (no mesh_invite, no mesh_join, no gossip)
        mesh.sql(
            "plant-17",
            f"""
            CALL mesh_up(
                node_id       := 'plant-17',
                listen        := 'quack:127.0.0.1:{p_p17}',
                advertise     := 'quack:plant-17.mesh.localhost:{p_p17}',
                dns_domain    := 'mesh.localhost',
                dns_port      := {p_p17},
                cluster_token := '{CLUSTER_TOKEN}'
            );
            """,
        )
        mesh.sql(
            "hub",
            f"""
            CALL mesh_up(
                node_id       := 'hub',
                listen        := 'quack:127.0.0.1:{p_hub}',
                advertise     := 'quack:hub.mesh.localhost:{p_hub}',
                dns_domain    := 'mesh.localhost',
                dns_port      := {p_p17},
                cluster_token := '{CLUSTER_TOKEN}'
            );
            """,
        )

        # 3) Zero invite, zero join, zero sleep — first query lazily resolves quoted "plant-17"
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
        print(format_box_table(join_res["columns"], join_res["rows"], 'Lazy DNS Join ("plant-17")'))
        assert len(join_res["rows"]) == 5
        assert sum(r[2] for r in join_res["rows"]) == 50

        # 4) Verify receiver-side TOFU key pinning on plant-17
        pinned = mesh.sql(
            "plant-17",
            "SELECT peer_id, length(pubkey) AS pk_len, source FROM _quack_mesh.links WHERE peer_id = 'hub';",
        )
        print(format_box_table(pinned["columns"], pinned["rows"], "plant-17 TOFU-pinned links"))
        assert len(pinned["rows"]) == 1 and pinned["rows"][0][1] == 43

        # 5) Inspect mesh_status(), mesh_doctor(), and secret redaction
        status_res = mesh.sql(
            "hub",
            "SELECT node_id, state, auth_mode, dns_domain, dns_port, dns_trust FROM mesh_status();",
        )
        print(format_box_table(status_res["columns"], status_res["rows"], "hub mesh_status()"))
        assert status_res["rows"][0][3] == "mesh.localhost"
        assert status_res["rows"][0][4] == p_p17
        assert status_res["rows"][0][5] == "tofu"

        doc_res = mesh.sql("hub", "SELECT check_name, status, detail FROM mesh_doctor() ORDER BY check_name;")
        print(format_box_table(doc_res["columns"], doc_res["rows"], "hub mesh_doctor()"))
        assert any(r[0] == "dns_resolver" and r[1] == "OK" for r in doc_res["rows"])

        sec_res = mesh.sql(
            "hub",
            "SELECT secret_string FROM duckdb_secrets() WHERE name = 'quack_mesh_cluster_token';",
        )["rows"]
        assert sec_res and CLUSTER_TOKEN not in str(sec_res[0][0]), "cluster_token leaked in duckdb_secrets()"

        print("PASS: 07_dns_flat_mesh")


if __name__ == "__main__":
    main()
