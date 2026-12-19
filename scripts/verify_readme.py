#!/usr/bin/env python3
"""Extract every ```sql block from README.md and verify syntax/parseability
against DuckDB's real SQL parser (`json_serialize_sql`), plus optional
execution checks when `--execute` is passed against a built extension.

Usage:
  python3 scripts/verify_readme.py [--duckdb PATH] [--ext PATH] [--readme PATH] [--execute]
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys

PROJ = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_README = PROJ / "README.md"
DEFAULT_DUCKDB = PROJ / "build" / "release" / "duckdb"
DEFAULT_EXT = PROJ / "build" / "release" / "extension" / "quack_mesh" / "quack_mesh.duckdb_extension"

EXPECTED_EXEC_ERRORS = (
    "Connection refused",
    "Could not establish connection",
    "Unable to resolve",
    "MESH_OWNER_UNREACHABLE",
    "Table with name",
    "Catalog Error: Table",
    "Catalog Error: Schema",
    "Does not exist",
)

HARD_FAIL_MARKERS = (
    "syntax error",
    "Parser Error",
    "does not exist",
    "Unknown named parameter",
    "Unknown option",
    "Unrecognized configuration",
    "Catalog Error: Setting",
)


def extract_sql_blocks(text: str) -> list[tuple[int, str]]:
    """Return [(1-based start line, sql body), ...] for every ```sql fence."""
    blocks: list[tuple[int, str]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if lines[i].strip() == "```sql":
            start = i + 1
            j = start
            while j < len(lines) and lines[j].strip() != "```":
                j += 1
            blocks.append((start + 1, "\n".join(lines[start:j])))
            i = j + 1
        else:
            i += 1
    return blocks


def split_sql_statements(sql_body: str) -> list[str]:
    """Split SQL text on semicolons outside single/double quotes and line comments."""
    stmts: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(sql_body)
    while i < n:
        c = sql_body[i]
        if not in_sq and not in_dq and c == "-" and i + 1 < n and sql_body[i + 1] == "-":
            while i < n and sql_body[i] != "\n":
                buf.append(sql_body[i])
                i += 1
            continue
        if not in_dq and c == "'":
            buf.append(c)
            if in_sq and i + 1 < n and sql_body[i + 1] == "'":
                buf.append(sql_body[i + 1])
                i += 2
                continue
            in_sq = not in_sq
            i += 1
            continue
        if not in_sq and c == '"':
            buf.append(c)
            if in_dq and i + 1 < n and sql_body[i + 1] == '"':
                buf.append(sql_body[i + 1])
                i += 2
                continue
            in_dq = not in_dq
            i += 1
            continue
        if not in_sq and not in_dq and c == ";":
            stmt = "".join(buf).strip()
            if stmt:
                stmts.append(stmt)
            buf.clear()
            i += 1
            continue
        buf.append(c)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        # Ignore comment-only tails.
        non_comment = [ln for ln in tail.splitlines() if ln.strip() and not ln.strip().startswith("--")]
        if non_comment:
            stmts.append(tail)
    return stmts


def resolve_duckdb_bin(explicit: str | None) -> pathlib.Path | None:
    if explicit:
        p = pathlib.Path(explicit)
        return p if p.exists() else None
    env_bin = os.environ.get("DUCKDB_BIN")
    if env_bin:
        p = pathlib.Path(env_bin)
        if p.exists():
            return p
    if DEFAULT_DUCKDB.exists():
        return DEFAULT_DUCKDB
    cache_bin = pathlib.Path("/home/jr/.cache/quack-mesh-root/build/release/duckdb")
    if cache_bin.exists():
        return cache_bin
    which = shutil.which("duckdb")
    return pathlib.Path(which) if which else None


def check_parseability(duckdb_bin: pathlib.Path, blocks: list[tuple[int, str]]) -> int:
    total_stmts = 0
    failures: list[tuple[int, str, str]] = []

    for line_no, body in blocks:
        stmts = split_sql_statements(body)
        for stmt in stmts:
            total_stmts += 1
            escaped = stmt.replace("'", "''")
            probe_sql = f"SELECT json_serialize_sql('{escaped}') AS res;"
            proc = subprocess.run(
                [str(duckdb_bin), "-json", "-c", probe_sql],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode != 0:
                failures.append((line_no, stmt, proc.stderr.strip() or proc.stdout.strip()))
                continue
            try:
                rows = json.loads(proc.stdout)
                payload = rows[0]["res"]
                if isinstance(payload, str):
                    payload = json.loads(payload)
            except Exception as exc:  # noqa: BLE001
                failures.append((line_no, stmt, f"unexpected json_serialize_sql output: {exc}"))
                continue

            if payload.get("error") and payload.get("error_type") == "parser":
                failures.append((line_no, stmt, f"Parser Error: {payload.get('error_message', 'unknown')}"))

    print(f"Parsed {total_stmts} SQL statement(s) across {len(blocks)} ```sql block(s) via {duckdb_bin}")
    if failures:
        for ln, stmt, msg in failures:
            print(f"FAIL README.md:{ln}: {msg}\n  SQL: {stmt}", file=sys.stderr)
        return 1
    print("OK: all README.md SQL blocks parse cleanly")
    return 0


def check_execute(duckdb_bin: pathlib.Path, ext_path: pathlib.Path, blocks: list[tuple[int, str]]) -> int:
    if not ext_path.exists():
        print(f"FAIL: extension not found for --execute: {ext_path}", file=sys.stderr)
        return 2

    hard: list[tuple[int, str, str]] = []
    for line_no, body in blocks:
        rewritten = "\n".join(
            f"LOAD '{ext_path}';" if ln.strip() == "LOAD quack_mesh;" else ln
            for ln in body.splitlines()
        )
        script = f"LOAD '{ext_path}';\n{rewritten}\n"
        proc = subprocess.run(
            [str(duckdb_bin), "-unsigned", "-c", script],
            capture_output=True,
            text=True,
            timeout=30,
        )
        stderr = proc.stderr.strip()
        if not stderr:
            continue
        if any(m in stderr for m in HARD_FAIL_MARKERS):
            hard.append((line_no, body, stderr.splitlines()[0]))
        elif not any(m in stderr for m in EXPECTED_EXEC_ERRORS):
            hard.append((line_no, body, f"unexpected error: {stderr.splitlines()[0]}"))

    if hard:
        for ln, _body, msg in hard:
            print(f"FAIL (exec) README.md:{ln}: {msg}", file=sys.stderr)
        return 1
    print("OK: all README.md SQL blocks accepted by loaded quack_mesh extension")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify SQL blocks in README.md against DuckDB.")
    parser.add_argument("--duckdb", help="Path to duckdb CLI binary")
    parser.add_argument("--ext", default=str(DEFAULT_EXT), help="Path to quack_mesh.duckdb_extension (for --execute)")
    parser.add_argument("--readme", default=str(DEFAULT_README), help="Path to README.md")
    parser.add_argument("--execute", action="store_true", help="Also execute blocks with --ext loaded")
    args = parser.parse_args()

    readme_path = pathlib.Path(args.readme)
    if not readme_path.exists():
        print(f"FAIL: README not found: {readme_path}", file=sys.stderr)
        return 2

    duckdb_bin = resolve_duckdb_bin(args.duckdb)
    if duckdb_bin is None:
        print("FAIL: duckdb CLI binary not found (pass --duckdb or set DUCKDB_BIN)", file=sys.stderr)
        return 2

    blocks = extract_sql_blocks(readme_path.read_text())
    rc = check_parseability(duckdb_bin, blocks)
    if rc != 0:
        return rc
    if args.execute:
        return check_execute(duckdb_bin, pathlib.Path(args.ext), blocks)
    return 0


if __name__ == "__main__":
    sys.exit(main())
