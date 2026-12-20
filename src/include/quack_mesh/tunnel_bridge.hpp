#pragma once

#include "quack_mesh/mesh_state.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace duckdb {

struct TunnelExportResult {
	int64_t tunnel_id = -1;
	uint16_t bound_remote_port = 0;
	string advertise_uri;
	string self_host_name;
	string self_dns_name;
	string self_mesh_ip;
};

struct TunnelImportResult {
	int64_t tunnel_id = -1;
	uint16_t local_port = 0;
	string local_uri;
};

struct TunnelRawPeer {
	string backend;
	string host_name;
	string dns_name;
	string mesh_ip;
	vector<string> tags;
	bool online = false;
};

struct TunnelHealthReport {
	size_t managed_count = 0;
	size_t healthy_count = 0;
	size_t unhealthy_count = 0;
	string detail;
};

/// Verifies `erpl_tunnel` is loaded (`tunnel_import`, `tunnel_export`, `tunnels` exist).
/// Throws MESH_TUNNEL_EXTENSION_MISSING with actionable `LOAD erpl_tunnel;` hint if absent.
void EnsureErplTunnelLoaded(DatabaseInstance &db);

/// Looks up `secret_name` in DuckDB SecretManager and returns `"ssh"`, `"tailscale"`, or `"netbird"`.
/// Throws InvalidInputException if missing or not a tunnel secret.
string GetTunnelSecretBackend(ClientContext &context, const string &secret_name);

/// Runs `PRAGMA tunnel_export(...)` (using `=` syntax!) and, for tailscale/netbird, calls `tunnel_self(secret := ...)`
/// to derive `advertise_uri = quack:<mesh_ip>:<bound_remote_port>`.
/// Records the returned tunnel ID in `state.managed_tunnels`.
TunnelExportResult ExportViaTunnel(DatabaseInstance &db, MeshInstanceState &state, const string &secret_name,
                                   const string &backend, const string &local_host, uint16_t local_port,
                                   int32_t remote_port, const string &remote_host = "");

/// Reuses a healthy managed import tunnel for `peer_id` or opens a new `PRAGMA tunnel_import(...)`
/// on a free `127.0.0.1:<local_port>`. Returns `local_uri = quack:127.0.0.1:<local_port>`.
TunnelImportResult EnsureImportTunnel(DatabaseInstance &db, MeshInstanceState &state, const string &peer_id,
                                      const string &secret_name, const string &remote_host, uint16_t remote_port);

/// Executes `SELECT backend, host_name, dns_name, mesh_ip, tags, online FROM tunnel_peers(secret := ... [, tag := ...] [, online_only := true])`
/// and returns the raw peer rows.
vector<TunnelRawPeer> QueryRawTunnelPeers(DatabaseInstance &db, const string &secret_name, const string &tag = "",
                                          bool online_only = false);

/// Closes a single tunnel ID via `PRAGMA tunnel_close(<id>)` (best-effort, ignores already-closed).
void CloseManagedTunnel(DatabaseInstance &db, MeshInstanceState &state, int64_t tunnel_id);

/// Closes ONLY tunnel IDs recorded in `state.managed_tunnels` (never touches user-created tunnels).
void CloseAllManagedTunnels(DatabaseInstance &db, MeshInstanceState &state);

/// Cross-checks `state.managed_tunnels` against `SELECT tunnel_id, healthy FROM tunnels()`.
TunnelHealthReport CheckManagedTunnelsHealth(DatabaseInstance &db, MeshInstanceState &state);

} // namespace duckdb
