#!/usr/bin/env python3
"""scripts/check_doc_snippets.py -- Validate docs, plugin skills, links, identifiers, and SQL fences.

Usage:
    python3 scripts/check_doc_snippets.py [--duckdb PATH] [--ext PATH] [--out PATH] [FILE ...]

Scans README.md, docs/**/*.md, examples/**/README.md, and plugins/quack-mesh/**/*.md
(or only the FILE arguments passed on the CLI):
1. Resolves every mesh_* and quack_mesh_* identifier in prose, code spans, and SQL blocks
   against live duckdb_functions() + duckdb_settings() plus scripts/doc_snippets/allowed_names.txt.
2. Checks _quack_mesh.<table> names and quack-mesh-<skill> references.
3. Validates .claude-plugin/marketplace.json, plugins/quack-mesh/.claude-plugin/plugin.json,
   and every skill SKILL.md frontmatter (name == directory, non-empty description with 'Use when').
4. Verifies every relative Markdown link [text](path) resolves to an existing file/directory.
5. Checks every ```sql fence:
   - `-- check:synopsis` / `-- check:skip-network` -> skipped
   - `-- check:multi-node` -> parse-checked via DuckDB json_serialize_sql
   - `-- check:expected-error` -> executed with quack_mesh loaded, must fail
   - Default standalone block -> executed live with quack_mesh loaded, must succeed
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
SUPPORT_DIR = os.path.join(SCRIPT_DIR, "doc_snippets")
PLUGIN_DIR = os.path.join(REPO_ROOT, "plugins", "quack-mesh")

FENCE_RE = re.compile(r"^```[ \t]*([A-Za-z0-9_+-]*)[ \t]*$")
SYNOPSIS_RE = re.compile(r"--\s*check:\s*synopsis\b", re.IGNORECASE)
SKIP_NET_RE = re.compile(r"--\s*check:\s*skip-network\b", re.IGNORECASE)
MULTI_NODE_RE = re.compile(r"--\s*check:\s*multi-node\b", re.IGNORECASE)
EXPECTED_ERR_RE = re.compile(r"--\s*check:\s*expected-error\b", re.IGNORECASE)

URL_RE = re.compile(r"https?://\S+")
IDENT_RE = re.compile(r"(?<![A-Za-z0-9_./-])((?:quack_mesh|mesh)_[a-z0-9_]+)(?![A-Za-z0-9_./-])")
INTERNAL_TBL_RE = re.compile(r"\b_quack_mesh\.([a-z0-9_]+)\b")
SKILL_RE = re.compile(r"(?<![\w/.-])(quack-mesh-[a-z0-9-]*[a-z0-9])\b")
LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")

INTERNAL_TABLES = {
    "config",
    "links",
    "invites",
    "pending_peers",
    "revocations",
    "lsa",
    "write_log",
    "trace_local",
}


def find_duckdb(explicit: str | None) -> str | None:
    candidates = [
        explicit,
        os.environ.get("DUCKDB"),
        os.path.join(REPO_ROOT, "build", "release", "duckdb"),
        "/home/jr/.cache/quack-mesh-root/build/release/duckdb",
        shutil.which("duckdb"),
    ]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def find_extension(explicit: str | None) -> str | None:
    candidates = [
        explicit,
        os.environ.get("QUACK_MESH_EXTENSION"),
        os.path.join(REPO_ROOT, "build", "release", "extension", "quack_mesh", "quack_mesh.duckdb_extension"),
        "/home/jr/.cache/quack-mesh-root/build/release/extension/quack_mesh/quack_mesh.duckdb_extension",
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None


def default_files() -> list[str]:
    files: list[str] = []
    if os.path.isfile(os.path.join(REPO_ROOT, "README.md")):
        files.append("README.md")
    for scan in ("docs", "examples", "plugins"):
        base = os.path.join(REPO_ROOT, scan)
        if not os.path.isdir(base):
            continue
        for root, dirs, names in os.walk(base):
            dirs.sort()
            for n in sorted(names):
                if not n.endswith(".md"):
                    continue
                if scan == "examples" and n != "README.md":
                    continue
                if scan == "plugins" and not os.path.join(root, n).startswith(PLUGIN_DIR + os.sep):
                    continue
                files.append(os.path.relpath(os.path.join(root, n), REPO_ROOT))
    return files


def load_allowed_names() -> set[str]:
    path = os.path.join(SUPPORT_DIR, "allowed_names.txt")
    if not os.path.isfile(path):
        return set()
    allowed: set[str] = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            allowed.add(s.split("\t")[0].strip())
    return allowed


def strip_fenced_blocks(text: str) -> str:
    out: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if FENCE_RE.match(line.strip()):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def sql_blocks(text: str) -> list[tuple[str, int]]:
    lines = text.splitlines()
    out: list[tuple[str, int]] = []
    i = 0
    while i < len(lines):
        m = FENCE_RE.match(lines[i].strip())
        if m and m.group(1).lower() == "sql":
            start = i + 1
            body: list[str] = []
            i += 1
            while i < len(lines) and lines[i].strip() != "```":
                body.append(lines[i])
                i += 1
            out.append(("\n".join(body), start))
        i += 1
    return out


def first_line(block: str) -> str:
    for line in block.splitlines():
        s = line.strip()
        if s and not s.startswith("--"):
            return s
    return block.strip().splitlines()[0] if block.strip() else ""


def split_sql_statements(sql: str) -> list[str]:
    """Quote- and comment-aware SQL statement splitter."""
    stmts: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(sql)
    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = 0

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        if in_line_comment:
            buf.append(ch)
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment > 0:
            buf.append(ch)
            if ch == "/" and nxt == "*":
                buf.append(nxt)
                in_block_comment += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                buf.append(nxt)
                in_block_comment -= 1
                i += 2
                continue
            i += 1
            continue

        if in_single:
            buf.append(ch)
            if ch == "'" and nxt == "'":
                buf.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue

        if in_double:
            buf.append(ch)
            if ch == '"' and nxt == '"':
                buf.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "-" and nxt == "-":
            buf.append("--")
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            buf.append("/*")
            in_block_comment = 1
            i += 2
            continue
        if ch == "'":
            buf.append(ch)
            in_single = True
            i += 1
            continue
        if ch == '"':
            buf.append(ch)
            in_double = True
            i += 1
            continue
        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                stmts.append(stmt)
            buf = []
            i += 1
            continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


def frontmatter(text: str) -> dict[str, str] | None:
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not m:
        return None
    out: dict[str, str] = {}
    key: str | None = None
    for line in m.group(1).splitlines():
        k = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
        if k:
            key = k.group(1)
            out[key] = k.group(2).strip()
        elif key and (line.startswith(" ") or line.startswith("\t")):
            out[key] = (out[key] + " " + line.strip()).strip()
    return out


def check_plugin(add) -> set[str]:
    skills_dir = os.path.join(PLUGIN_DIR, "skills")
    skills: set[str] = set()
    if os.path.isdir(skills_dir):
        skills = {
            n
            for n in os.listdir(skills_dir)
            if os.path.isdir(os.path.join(skills_dir, n))
        }

    market_path = os.path.join(REPO_ROOT, ".claude-plugin", "marketplace.json")
    plugin_path = os.path.join(PLUGIN_DIR, ".claude-plugin", "plugin.json")
    try:
        with open(market_path, encoding="utf-8") as f:
            market = json.load(f)
        with open(plugin_path, encoding="utf-8") as f:
            plugin = json.load(f)
    except (OSError, ValueError) as exc:
        add("FAIL", "plugins/quack-mesh", 0, "manifest", f"unreadable manifest: {exc}")
        return skills

    entries = [p for p in market.get("plugins", []) if p.get("source") == "./plugins/quack-mesh"]
    if not entries or entries[0].get("name") != plugin.get("name"):
        add(
            "FAIL",
            ".claude-plugin/marketplace.json",
            0,
            "manifest",
            "missing entry with source './plugins/quack-mesh' matching plugin.json name",
        )
    if market.get("owner", {}).get("name") != "DataZoo GmbH":
        add("FAIL", ".claude-plugin/marketplace.json", 0, "manifest", "owner.name must be 'DataZoo GmbH'")
    if plugin.get("license") != "BUSL-1.1":
        add("FAIL", "plugins/quack-mesh/.claude-plugin/plugin.json", 0, "manifest", "license must be 'BUSL-1.1'")
    if not re.fullmatch(r"\d{4}\.\d{2}\.\d{2}", str(plugin.get("version", ""))):
        add(
            "FAIL",
            "plugins/quack-mesh/.claude-plugin/plugin.json",
            0,
            "manifest",
            "version must match YYYY.MM.DD",
        )

    for skill_name in sorted(skills):
        skill_md = os.path.join(skills_dir, skill_name, "SKILL.md")
        rel = os.path.relpath(skill_md, REPO_ROOT)
        if not os.path.isfile(skill_md):
            add("FAIL", rel, 0, "frontmatter", "skill directory missing SKILL.md")
            continue
        with open(skill_md, encoding="utf-8") as f:
            fm = frontmatter(f.read())
        if fm is None:
            add("FAIL", rel, 1, "frontmatter", "missing YAML frontmatter")
            continue
        if fm.get("name") != skill_name:
            add("FAIL", rel, 1, "frontmatter", f"name {fm.get('name')!r} != directory {skill_name!r}")
        desc = fm.get("description", "").lstrip("> ").strip()
        if len(desc) < 40:
            add("FAIL", rel, 1, "frontmatter", "skill description too short (< 40 chars)")
        if "Use when" not in desc:
            add("FAIL", rel, 1, "frontmatter", "skill description missing 'Use when' clause")

    return skills


def load_live_duckdb_symbols(duckdb: str, preamble: str) -> tuple[set[str], set[str]]:
    q = (
        preamble
        + "\nSELECT DISTINCT function_name FROM duckdb_functions() "
        "WHERE function_name LIKE 'mesh_%' OR function_name LIKE 'quack_mesh_%';\n"
    )
    r_fn = subprocess.run([duckdb, "-unsigned", "-csv", "-noheader", ":memory:"], input=q, capture_output=True, text=True)
    if r_fn.returncode != 0:
        raise RuntimeError(f"Failed to query duckdb_functions(): {r_fn.stderr}")
    funcs = {line.strip() for line in r_fn.stdout.splitlines() if line.strip()}

    q_set = (
        preamble
        + "\nSELECT name FROM duckdb_settings() "
        "WHERE name LIKE 'mesh_%' OR name LIKE 'quack_mesh_%';\n"
    )
    r_set = subprocess.run(
        [duckdb, "-unsigned", "-csv", "-noheader", ":memory:"], input=q_set, capture_output=True, text=True
    )
    if r_set.returncode != 0:
        raise RuntimeError(f"Failed to query duckdb_settings(): {r_set.stderr}")
    settings = {line.strip() for line in r_set.stdout.splitlines() if line.strip()}
    return funcs, settings


def parse_check_multinode(duckdb: str, preamble: str, block: str, cwd: str) -> tuple[bool, str]:
    stmts = split_sql_statements(block)
    if not stmts:
        return True, ""
    checks = []
    for stmt in stmts:
        escaped = stmt.replace("'", "''")
        checks.append(f"SELECT json_serialize_sql('{escaped}');")
    r = subprocess.run(
        [duckdb, "-unsigned", "-json", ":memory:"],
        input=preamble + "\n" + "\n".join(checks) + "\n",
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip()[:250]
    for line in r.stdout.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            arr = json.loads(s)
            if isinstance(arr, list) and arr:
                val = next(iter(arr[0].values()))
                parsed = json.loads(val) if isinstance(val, str) else val
                if isinstance(parsed, dict) and parsed.get("error") and parsed.get("error_type") == "parser":
                    return False, f"Parser Error: {parsed.get('error_message')}"
        except (ValueError, StopIteration):
            continue
    return True, ""


def run_sql_block(duckdb: str, preamble: str, sql: str, cwd: str) -> tuple[bool, str]:
    r = subprocess.run(
        [duckdb, "-unsigned", "-bail", ":memory:"],
        input=preamble + "\n" + sql + "\n",
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=120,
    )
    err = (r.stderr or "") + ("" if r.returncode == 0 else "\n" + r.stdout[-1500:])
    failed = r.returncode != 0 or bool(re.search(r"^(Error|[A-Za-z ]+ Error):", r.stderr or "", re.M))
    err_lines = [l for l in err.splitlines() if re.search(r"Error|error", l)]
    detail = err_lines[0] if err_lines else (err.strip().splitlines() or [""])[-1]
    return (not failed), detail.strip()


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate quack-mesh docs, plugin skills, links, and SQL snippets.")
    ap.add_argument("files", nargs="*")
    ap.add_argument("--duckdb", default=None, help="Path to DuckDB CLI binary")
    ap.add_argument("--ext", default=None, help="Path to quack_mesh.duckdb_extension")
    ap.add_argument("--out", default=None, help="Output TSV report path")
    args = ap.parse_args()

    duckdb = find_duckdb(args.duckdb)
    ext = find_extension(args.ext)
    if not duckdb or not ext:
        print(f"missing duckdb ({duckdb}) or quack_mesh extension ({ext})", file=sys.stderr)
        return 2

    out_path = args.out
    if not out_path:
        build_dir = os.path.join(REPO_ROOT, "build")
        out_path = (
            os.path.join(build_dir, "doc-snippets.tsv")
            if os.path.isdir(build_dir)
            else os.path.join(tempfile.gettempdir(), "quack-mesh-doc-snippets.tsv")
        )

    preamble = f"LOAD httpfs;\nLOAD quack;\nLOAD '{ext}';"
    funcs, settings = load_live_duckdb_symbols(duckdb, preamble)
    if not funcs:
        print("could not list mesh_*/quack_mesh_* functions from DuckDB", file=sys.stderr)
        return 2

    allowed = load_allowed_names()
    known = funcs | settings | allowed

    rows: list[tuple[str, str, str, str, str]] = []
    counts: dict[str, int] = {}

    def add(status: str, f: str, line: int, key: str, detail: str = "") -> None:
        counts[status] = counts.get(status, 0) + 1
        rows.append((status, f, str(line), key[:120], detail[:300]))

    skills = check_plugin(add)
    files = args.files or default_files()
    work = tempfile.mkdtemp(prefix="qmesh-docs-")

    try:
        for rel_file in files:
            abs_file = os.path.join(REPO_ROOT, rel_file) if not os.path.isabs(rel_file) else rel_file
            rel_norm = os.path.relpath(abs_file, REPO_ROOT)
            with open(abs_file, encoding="utf-8") as fh:
                text = fh.read()

            # 1) Identifier resolution across prose, code spans, and SQL blocks (excluding URLs)
            scrubbed = URL_RE.sub(" ", text)
            for ident in sorted(set(IDENT_RE.findall(scrubbed))):
                if ident not in known:
                    add("FAIL", rel_norm, 0, ident, f"unknown mesh/quack_mesh identifier {ident!r}")

            for tbl in sorted(set(INTERNAL_TBL_RE.findall(scrubbed))):
                if tbl not in INTERNAL_TABLES:
                    add("FAIL", rel_norm, 0, f"_quack_mesh.{tbl}", f"unknown _quack_mesh table {tbl!r}")

            for skill_ref in sorted(set(SKILL_RE.findall(scrubbed))):
                if skill_ref not in skills and skill_ref not in allowed:
                    add("FAIL", rel_norm, 0, skill_ref, f"unknown plugin skill {skill_ref!r}")

            # 2) Relative markdown links (outside code fences)
            non_fenced = strip_fenced_blocks(text)
            file_dir = os.path.dirname(abs_file)
            for m in LINK_RE.finditer(non_fenced):
                target = m.group(1).strip()
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = target.split("#", 1)[0]
                if not target_path:
                    continue
                resolved = (
                    os.path.normpath(os.path.join(REPO_ROOT, target_path.lstrip("/")))
                    if target_path.startswith("/")
                    else os.path.normpath(os.path.join(file_dir, target_path))
                )
                if not os.path.exists(resolved):
                    add("FAIL", rel_norm, 0, target, f"broken relative link target: {resolved}")

            # 3) SQL fence checks
            standalone_acc: list[str] = []
            page_broken = False
            for block, line in sql_blocks(text):
                fl = first_line(block)
                if SYNOPSIS_RE.search(block):
                    add("SYNOPSIS", rel_norm, line, fl)
                elif SKIP_NET_RE.search(block):
                    add("SKIP-NETWORK", rel_norm, line, fl)
                elif MULTI_NODE_RE.search(block):
                    ok, detail = parse_check_multinode(duckdb, preamble, block, work)
                    add("PARSE-OK" if ok else "FAIL", rel_norm, line, fl, detail)
                elif EXPECTED_ERR_RE.search(block):
                    ok, detail = run_sql_block(duckdb, preamble, block, work)
                    add("EXPECTED-ERROR" if not ok else "FAIL", rel_norm, line, fl,
                        detail if not ok else "expected an error but block succeeded")
                else:
                    if page_broken:
                        add("BLOCKED", rel_norm, line, fl, "earlier standalone SQL block on page failed")
                        continue
                    candidate = "\n".join([*standalone_acc, block])
                    ok, detail = run_sql_block(duckdb, preamble, candidate, work)
                    if ok:
                        standalone_acc.append(block)
                        add("PASS", rel_norm, line, fl)
                    else:
                        page_broken = True
                        add("FAIL", rel_norm, line, fl, detail)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as out_f:
        for row in rows:
            out_f.write("\t".join(c.replace("\t", " ").replace("\n", " ") for c in row) + "\n")

    for row in rows:
        if row[0] in ("FAIL", "BLOCKED"):
            print("FAIL\t" + "\t".join(row[1:]))

    order = ["PASS", "PARSE-OK", "EXPECTED-ERROR", "SYNOPSIS", "SKIP-NETWORK", "FAIL", "BLOCKED"]
    print("check_doc_snippets: " + ", ".join(f"{counts.get(s, 0)} {s}" for s in order) + f"  [report: {out_path}]")
    return 1 if counts.get("FAIL") or counts.get("BLOCKED") else 0


if __name__ == "__main__":
    sys.exit(main())
