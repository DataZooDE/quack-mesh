#!/usr/bin/env bash
# Enforce that the loadable quack_mesh.duckdb_extension only dynamically links
# against standard OS / C++ runtime libraries (no libcrypto.so / libssl.so leaks).
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <path-to-.duckdb_extension>" >&2
    exit 2
fi

target="$1"
if [[ ! -f "$target" ]]; then
    echo "FAIL: extension binary not found: $target" >&2
    exit 2
fi

# Standard OS & C++ runtime allowlist ONLY (OpenSSL must be statically linked).
allowlist_pattern='^(linux-vdso|libpthread|libdl|librt|libm|libgcc_s|libstdc\+\+|libc|ld-linux-x86-64|ld-linux-aarch64)\.so'

ldd_out=$(ldd "$target" 2>&1) || {
    echo "FAIL: ldd failed on $target:" >&2
    echo "$ldd_out" >&2
    exit 1
}

if echo "$ldd_out" | grep -q "not found"; then
    echo "FAIL: $target has unresolved shared libraries:" >&2
    echo "$ldd_out" >&2
    exit 1
fi

violations=$(printf '%s\n' "$ldd_out" \
    | awk '{ print $1 }' \
    | awk -F/ '{ print $NF }' \
    | grep -v '^$' \
    | grep -Ev "$allowlist_pattern" \
    || true)

if [[ -n "$violations" ]]; then
    echo "FAIL: $target has disallowed dynamic dependencies:" >&2
    echo "$violations" >&2
    exit 1
fi

echo "OK: $target dynamic deps within standard OS allowlist"
printf '%s\n' "$ldd_out"
