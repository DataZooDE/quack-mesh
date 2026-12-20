#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

VERBOSE=0
if [[ "${1:-}" == "-v" ]]; then
    VERBOSE=1
    shift
fi

if [[ -z "${QUACK_MESH_EXT_PATH:-}" ]]; then
    if [[ -f "$REPO_ROOT/build/release/extension/quack_mesh/quack_mesh.duckdb_extension" ]]; then
        export QUACK_MESH_EXT_PATH="$REPO_ROOT/build/release/extension/quack_mesh/quack_mesh.duckdb_extension"
    elif [[ -f "/home/jr/.cache/quack-mesh-root/build/release/extension/quack_mesh/quack_mesh.duckdb_extension" ]]; then
        export QUACK_MESH_EXT_PATH="/home/jr/.cache/quack-mesh-root/build/release/extension/quack_mesh/quack_mesh.duckdb_extension"
    fi
fi

EXAMPLES=(
    "examples/01_quickstart_3node_mesh/run.py"
    "examples/02_federated_join_and_trace/run.py"
    "examples/03_routed_writes_and_restart/run.py"
    "examples/04_failover_key_rotation_revoke/run.py"
    "examples/05_tls_and_quack_oauth/run.py"
    "examples/06_python_client/client.py"
    "examples/07_dns_flat_mesh/run.py"
    "examples/08_mdns_local_discovery/run.py"
    "examples/09_anofox_viz_dashboard/run.py"
)

passed=0
for script in "${EXAMPLES[@]}"; do
    printf "Running %s ... " "$script"
    out_file="$(mktemp)"
    trap 'rm -f "$out_file"' EXIT
    if python3 "$script" >"$out_file" 2>&1; then
        if ! grep -q '^PASS:' "$out_file"; then
            echo "FAIL (missing PASS line)"
            cat "$out_file"
            rm -f "$out_file"
            exit 1
        fi
        echo "PASS"
        if [[ "$VERBOSE" -eq 1 ]]; then
            cat "$out_file"
            echo ""
        fi
        passed=$((passed + 1))
    else
        echo "FAIL"
        cat "$out_file"
        rm -f "$out_file"
        exit 1
    fi
    rm -f "$out_file"
done

echo "All ${passed}/${#EXAMPLES[@]} examples passed."
