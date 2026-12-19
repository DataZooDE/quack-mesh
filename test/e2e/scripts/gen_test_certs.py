#!/usr/bin/env python3
"""Generate a test CA, signed per-node TLS certs, and an untrusted rogue cert for M4 E2E tests."""

from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path


def _run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def generate_ca_and_node_certs(out_dir: Path, nodes: list[str] | None = None) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    node_names = nodes or ["hub", "relay", "plant_17"]

    ca_key = out_dir / "ca.key"
    ca_crt = out_dir / "ca.crt"
    _run(["openssl", "genrsa", "-out", str(ca_key), "2048"])
    _run(
        [
            "openssl",
            "req",
            "-x509",
            "-new",
            "-nodes",
            "-key",
            str(ca_key),
            "-sha256",
            "-days",
            "30",
            "-subj",
            "/CN=quack-mesh-test-ca",
            "-out",
            str(ca_crt),
        ]
    )

    # Also generate an independent untrusted rogue CA + cert
    rogue_key = out_dir / "rogue_ca.key"
    rogue_crt = out_dir / "rogue_ca.crt"
    _run(["openssl", "genrsa", "-out", str(rogue_key), "2048"])
    _run(
        [
            "openssl",
            "req",
            "-x509",
            "-new",
            "-nodes",
            "-key",
            str(rogue_key),
            "-sha256",
            "-days",
            "30",
            "-subj",
            "/CN=quack-mesh-rogue-ca",
            "-out",
            str(rogue_crt),
        ]
    )

    paths: dict[str, Path] = {"ca_crt": ca_crt, "ca_key": ca_key}

    def _issue(name: str, dns_name: str, signer_crt: Path, signer_key: Path, extra_dns: list[str] | None = None) -> None:
        key = out_dir / f"{name}.key"
        csr = out_dir / f"{name}.csr"
        crt = out_dir / f"{name}.crt"
        ext = out_dir / f"{name}.ext"
        dns_entries = [dns_name, *(extra_dns or []), "localhost"]
        san = ",".join([f"DNS:{d}" for d in dict.fromkeys(dns_entries)] + ["IP:127.0.0.1"])
        ext.write_text(
            f"subjectAltName={san}\n"
            "extendedKeyUsage=serverAuth,clientAuth\n",
            encoding="utf-8",
        )
        _run(["openssl", "genrsa", "-out", str(key), "2048"])
        _run(["openssl", "req", "-new", "-key", str(key), "-subj", f"/CN={dns_name}", "-out", str(csr)])
        _run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                str(csr),
                "-CA",
                str(signer_crt),
                "-CAkey",
                str(signer_key),
                "-CAcreateserial",
                "-out",
                str(crt),
                "-days",
                "30",
                "-sha256",
                "-extfile",
                str(ext),
            ]
        )
        os.chmod(key, 0o644)
        paths[f"{name}_crt"] = crt
        paths[f"{name}_key"] = key

    for node in node_names:
        _issue(node, node, ca_crt, ca_key)
    _issue("untrusted", "relay", rogue_crt, rogue_key, extra_dns=["plant_17"])
    return paths


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate test CA and node TLS certificates")
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--nodes", nargs="+", default=["hub", "relay", "plant_17"])
    args = parser.parse_args()
    generate_ca_and_node_certs(args.out_dir, args.nodes)


if __name__ == "__main__":
    main()
