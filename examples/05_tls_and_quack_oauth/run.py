#!/usr/bin/env python3
"""Example 05: Ephemeral localhost TLS 2-hop mesh, rogue-CA rejection, and quack-oauth policy setup."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _mesh_harness import MeshProcessCluster, format_box_table, free_port


def _gen_ca_and_leaf_certs(cert_dir: Path, ca_name: str, nodes: list[str]) -> Path:
    ca_key = cert_dir / f"{ca_name}.key"
    ca_crt = cert_dir / f"{ca_name}.crt"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-subj", f"/CN={ca_name}", "-keyout", str(ca_key), "-out", str(ca_crt)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    ext_cfg = cert_dir / f"{ca_name}_ext.cnf"
    ext_cfg.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
    for n in nodes:
        key = cert_dir / f"{n}.key"
        csr = cert_dir / f"{n}.csr"
        crt = cert_dir / f"{n}.crt"
        subprocess.run(
            ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
             "-subj", f"/CN={n}", "-keyout", str(key), "-out", str(csr)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
             "-CAcreateserial", "-out", str(crt), "-days", "2", "-extfile", str(ext_cfg)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    return ca_crt


def main() -> None:
    p_hub, p_reg, p_p17, p_rogue = free_port(), free_port(), free_port(), free_port()

    with MeshProcessCluster() as mesh:
        cert_dir = mesh.root / "certs"
        cert_dir.mkdir(parents=True, exist_ok=True)
        ca_crt = _gen_ca_and_leaf_certs(cert_dir, "test_ca", ["hub", "region", "plant_17"])
        _gen_ca_and_leaf_certs(cert_dir, "rogue_ca", ["rogue"])

        tls_env = {"SSL_CERT_FILE": str(ca_crt), "CURL_CA_BUNDLE": str(ca_crt)}
        for name in ("hub", "region", "plant_17", "rogue"):
            mesh.start_node(name, env=tls_env)

        mesh.sql(
            "plant_17",
            """
            CREATE SCHEMA mes;
            CREATE TABLE mes.batches AS
            SELECT 'BATCH-' || lpad(i::VARCHAR, 4, '0') AS batch_id, 'RELEASED' AS status
            FROM range(1, 11) t(i);
            -- Example quack-oauth policy table setup (used when auth_mode := 'quack_oauth')
            CREATE TABLE main.quack_oauth_policies (
                priority INTEGER NOT NULL,
                subject VARCHAR,
                any_scope VARCHAR[],
                actions VARCHAR[],
                object_pattern VARCHAR,
                allow BOOLEAN NOT NULL
            );
            INSERT INTO main.quack_oauth_policies VALUES
                (10, 'alice', ['mesh:read'], ['SELECT'], 'mes.*', true),
                (99, NULL, NULL, ['*'], '*', false);
            """,
        )

        # Start 2-hop TLS mesh (disable_ssl := false)
        for name, port in (("hub", p_hub), ("region", p_reg), ("plant_17", p_p17)):
            mesh.sql(
                name,
                f"CALL mesh_up(node_id := '{name}', listen := 'quack:127.0.0.1:{port}', "
                f"advertise := 'quack:127.0.0.1:{port}', disable_ssl := false, "
                f"ssl_cert_file := '{cert_dir / f'{name}.crt'}', "
                f"ssl_key_file := '{cert_dir / f'{name}.key'}', "
                f"ssl_ca_file := '{ca_crt}', pull_interval := INTERVAL 2 SECOND);",
            )

        inv_hub = mesh.sql(
            "hub", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true);"
        )["rows"][0][0]
        mesh.sql("region", f"CALL mesh_join('{inv_hub}');")
        inv_reg = mesh.sql(
            "region", "SELECT token FROM mesh_invite(ttl := INTERVAL 15 MINUTE, reusable := true, auto_approve := true);"
        )["rows"][0][0]
        mesh.sql("plant_17", f"CALL mesh_join('{inv_reg}');")
        mesh.wait_reachable("hub", "plant_17", timeout_s=15.0)

        res = mesh.sql("hub", "SELECT count(*)::BIGINT AS batches FROM plant_17.mes.batches WHERE status = 'RELEASED';")
        print(format_box_table(res["columns"], res["rows"], "2-Hop TLS Query Result"))
        assert res["rows"] == [[10]]

        # Rogue node serving rogue_ca cert must be rejected by hub's ca_cert_file verification
        mesh.sql(
            "rogue",
            f"CALL quack_serve('quack:127.0.0.1:{p_rogue}', disable_ssl=false, "
            f"ssl_cert_file='{cert_dir / 'rogue.crt'}', ssl_key_file='{cert_dir / 'rogue.key'}', token='tok_r');",
        )
        bad = mesh.sql(
            "hub",
            f"FROM quack_query('quack:127.0.0.1:{p_rogue}', 'SELECT 1', disable_ssl=false, token='tok_r');",
            check=False,
        )
        assert not bad["ok"], f"Expected rogue CA cert to be rejected, got {bad}"

        doc = mesh.sql("hub", "SELECT check_name, status, detail FROM mesh_doctor() WHERE check_name = 'tls_transport';")
        print(format_box_table(doc["columns"], doc["rows"], "hub mesh_doctor() TLS check"))
        assert doc["rows"] and doc["rows"][0][1] == "OK"

        print("PASS: 05_tls_and_quack_oauth")


if __name__ == "__main__":
    main()
