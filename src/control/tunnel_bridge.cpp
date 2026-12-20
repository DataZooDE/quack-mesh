#include "quack_mesh/tunnel_bridge.hpp"
#include "quack_mesh/quack_transport.hpp"
#include "quack_mesh/tunnel_spec.hpp"

#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

#include <unordered_map>
#include <unordered_set>

namespace duckdb {

namespace {

bool IsTunnelStatusHealthy(const string &status) {
	const string low = StringUtil::Lower(status);
	// erpl-tunnel emits "Listening..." for live imports and "Exporting..." for live exports;
	// dead/stopped states include "Closed", "Error", "Tunnel stopped", and "Configuring".
	return StringUtil::StartsWith(low, "listening") || StringUtil::StartsWith(low, "exporting");
}

string GetKvFieldLocal(const KeyValueSecret &kv, const char *key) {
	auto it = kv.secret_map.find(key);
	if (it == kv.secret_map.end() || it->second.IsNull()) {
		return {};
	}
	return StringUtil::Lower(it->second.ToString());
}

std::unordered_map<int64_t, string> QueryLiveTunnelStatuses(DatabaseInstance &db) {
	std::unordered_map<int64_t, string> statuses;
	Connection conn(db);
	auto res = conn.Query("SELECT tunnel_id, status FROM tunnels()");
	if (res->HasError()) {
		return statuses;
	}
	while (auto chunk = res->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); ++r) {
			const int64_t tid = chunk->GetValue(0, r).GetValue<int64_t>();
			const string st = chunk->GetValue(1, r).IsNull() ? "" : chunk->GetValue(1, r).ToString();
			statuses[tid] = st;
		}
	}
	return statuses;
}

} // namespace

void EnsureErplTunnelLoaded(DatabaseInstance &db) {
	Connection conn(db);
	auto res = conn.Query("SELECT DISTINCT function_name FROM duckdb_functions() "
	                      "WHERE function_name IN ('tunnel_import', 'tunnel_export', 'tunnels')");
	if (res->HasError()) {
		throw InvalidInputException("MESH_TUNNEL_EXTENSION_MISSING: failed to inspect loaded functions (%s); "
		                            "run LOAD quack_tunnel; (formerly erpl_tunnel) first",
		                            res->GetError());
	}
	std::unordered_set<string> found;
	while (auto chunk = res->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); ++r) {
			found.insert(StringUtil::Lower(chunk->GetValue(0, r).ToString()));
		}
	}
	if (found.count("tunnel_import") == 0 || found.count("tunnel_export") == 0 || found.count("tunnels") == 0) {
		throw InvalidInputException(
		    "MESH_TUNNEL_EXTENSION_MISSING: quack_tunnel (formerly erpl_tunnel) extension is not loaded; run LOAD "
		    "quack_tunnel; before using tunnel_secret or via_tunnel");
	}
}

string GetTunnelSecretBackend(ClientContext &context, const string &secret_name) {
	if (secret_name.empty()) {
		throw InvalidInputException("quack_mesh: tunnel secret name cannot be empty");
	}
	auto &sm = SecretManager::Get(context);
	auto txn = CatalogTransaction::GetSystemCatalogTransaction(context);
	auto entry = sm.GetSecretByName(txn, secret_name);
	if (!entry) {
		throw InvalidInputException("quack_mesh: tunnel secret '%s' not found in SecretManager", secret_name);
	}
	const auto *kv = dynamic_cast<const KeyValueSecret *>(entry->secret.get());
	if (!kv) {
		throw InvalidInputException("quack_mesh: secret '%s' is not a key-value tunnel secret", secret_name);
	}
	const string stype = StringUtil::Lower(kv->GetType().GetIdentifierName());
	if (stype == "ssh_tunnel") {
		return "ssh";
	}
	if (stype == "tunnel") {
		const string backend = GetKvFieldLocal(*kv, "backend");
		// In erpl-tunnel (ADR-005), TYPE tunnel without explicit backend defaults to 'ssh'.
		if (backend.empty() || backend == "ssh") {
			return "ssh";
		}
		if (backend == "tailscale" || backend == "netbird") {
			return backend;
		}
		throw InvalidInputException(
		    "quack_mesh: secret '%s' has unsupported tunnel backend '%s' (expected 'ssh', 'tailscale', or 'netbird')",
		    secret_name, backend);
	}
	throw InvalidInputException("quack_mesh: secret '%s' has type '%s' (expected 'tunnel' or 'ssh_tunnel')",
	                            secret_name, stype);
}

TunnelExportResult ExportViaTunnel(DatabaseInstance &db, MeshInstanceState &state, const string &secret_name,
                                   const string &backend, const string &local_host, uint16_t local_port,
                                   int32_t remote_port, const string &remote_host) {
	EnsureErplTunnelLoaded(db);
	TunnelExportResult out;
	const string eff_local_host = local_host.empty() ? "127.0.0.1" : local_host;

	// Close any prior managed export tunnel before creating a new export.
	int64_t prev_export_id = -1;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		prev_export_id = state.export_tunnel_id;
	}
	if (prev_export_id >= 0) {
		CloseManagedTunnel(db, state, prev_export_id);
	}

	// Note: PRAGMA named parameters in erpl_tunnel use '=' (NOT ':=').
	string sql = StringUtil::Format("PRAGMA tunnel_export(secret=%s, local_host=%s, local_port=%u",
	                                SqlQuote(secret_name), SqlQuote(eff_local_host),
	                                static_cast<unsigned>(local_port));
	if (backend == "ssh") {
		if (!remote_host.empty()) {
			sql += ", remote_host=" + SqlQuote(remote_host);
		}
		if (remote_port >= 0) {
			sql += StringUtil::Format(", remote_port=%d", remote_port);
		}
	} else {
		// Mesh backends (tailscale/netbird) reject remote_host and remote_port = 0.
		if (remote_port > 0) {
			sql += StringUtil::Format(", remote_port=%d", remote_port);
		}
	}
	sql += ")";

	Connection conn(db);
	auto res = conn.Query(sql);
	if (res->HasError()) {
		throw InvalidInputException("quack_mesh: tunnel_export failed on secret '%s': %s", secret_name,
		                            SanitizeMeshError(res->GetError()));
	}
	auto chunk = res->Fetch();
	if (!chunk || chunk->size() == 0) {
		throw InvalidInputException("quack_mesh: tunnel_export returned no rows for secret '%s'", secret_name);
	}
	out.tunnel_id = chunk->GetValue(0, 0).GetValue<int64_t>();
	const int32_t bound_port = chunk->GetValue(1, 0).GetValue<int32_t>();
	out.bound_remote_port = (bound_port > 0 && bound_port <= 65535) ? static_cast<uint16_t>(bound_port) : local_port;

	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.export_tunnel_id = out.tunnel_id;
		state.managed_tunnels[out.tunnel_id] = "export:" + secret_name;
	}

	if (backend == "tailscale" || backend == "netbird") {
		auto self_res = conn.Query(StringUtil::Format(
		    "SELECT host_name, dns_name, mesh_ip, online FROM tunnel_self(secret := %s)", SqlQuote(secret_name)));
		if (self_res->HasError()) {
			const string err = SanitizeMeshError(self_res->GetError());
			CloseManagedTunnel(db, state, out.tunnel_id);
			throw InvalidInputException("quack_mesh: tunnel_self failed on secret '%s': %s", secret_name, err);
		}
		auto self_chunk = self_res->Fetch();
		if (self_chunk && self_chunk->size() > 0) {
			out.self_host_name = self_chunk->GetValue(0, 0).IsNull() ? "" : self_chunk->GetValue(0, 0).ToString();
			out.self_dns_name = self_chunk->GetValue(1, 0).IsNull() ? "" : self_chunk->GetValue(1, 0).ToString();
			out.self_mesh_ip = self_chunk->GetValue(2, 0).IsNull() ? "" : self_chunk->GetValue(2, 0).ToString();
			if (!out.self_mesh_ip.empty()) {
				const string addr =
				    (out.self_mesh_ip.find(':') != string::npos && out.self_mesh_ip.front() != '[')
				        ? ("[" + out.self_mesh_ip + "]")
				        : out.self_mesh_ip;
				out.advertise_uri =
				    StringUtil::Format("quack:%s:%u", addr, static_cast<unsigned>(out.bound_remote_port));
			}
		}
	}

	return out;
}

TunnelImportResult EnsureImportTunnel(DatabaseInstance &db, MeshInstanceState &state, const string &peer_id,
                                      const string &secret_name, const string &remote_host, uint16_t remote_port) {
	EnsureErplTunnelLoaded(db);
	const string target_host =
	    (remote_host.find(':') != string::npos && remote_host.front() != '[') ? ("[" + remote_host + "]") : remote_host;
	const string expected_remote_uri =
	    StringUtil::Format("quack:%s:%u", target_host, static_cast<unsigned>(remote_port));
	int64_t existing_tid = -1;
	string existing_uri;
	bool target_matches = false;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto it = state.links.find(peer_id);
		if (it != state.links.end() && it->second.tunnel_id >= 0 && !it->second.uri.empty()) {
			existing_tid = it->second.tunnel_id;
			existing_uri = it->second.uri;
			target_matches = (it->second.via_tunnel == secret_name && it->second.remote_uri == expected_remote_uri);
		}
	}

	if (existing_tid >= 0) {
		if (target_matches) {
			const auto statuses = QueryLiveTunnelStatuses(db);
			auto sit = statuses.find(existing_tid);
			if (sit != statuses.end() && IsTunnelStatusHealthy(sit->second)) {
				TunnelImportResult reused;
				reused.tunnel_id = existing_tid;
				reused.local_uri = existing_uri;
				const auto colon = existing_uri.rfind(':');
				if (colon != string::npos) {
					try {
						reused.local_port = static_cast<uint16_t>(std::stoi(existing_uri.substr(colon + 1)));
					} catch (...) {
					}
				}
				return reused;
			}
		}
		CloseManagedTunnel(db, state, existing_tid);
	}

	string last_err;
	for (int attempt = 0; attempt < 3; ++attempt) {
		const uint16_t local_port = quack_mesh::PickEphemeralLoopbackPort();
		if (local_port == 0) {
			throw IOException("quack_mesh: failed to allocate ephemeral loopback port for tunnel_import");
		}
		const string sql = StringUtil::Format(
		    "PRAGMA tunnel_import(secret=%s, remote_host=%s, remote_port=%u, local_port=%u)",
		    SqlQuote(secret_name), SqlQuote(remote_host), static_cast<unsigned>(remote_port),
		    static_cast<unsigned>(local_port));
		Connection conn(db);
		auto res = conn.Query(sql);
		if (!res->HasError()) {
			auto chunk = res->Fetch();
			if (!chunk || chunk->size() == 0) {
				throw InvalidInputException("quack_mesh: tunnel_import returned no rows for peer '%s'", peer_id);
			}
			TunnelImportResult out;
			out.tunnel_id = chunk->GetValue(0, 0).GetValue<int64_t>();
			out.local_port = local_port;
			out.local_uri = StringUtil::Format("quack:127.0.0.1:%u", static_cast<unsigned>(local_port));
			{
				std::lock_guard<std::mutex> guard(state.mu);
				state.managed_tunnels[out.tunnel_id] = "import:" + peer_id;
			}
			return out;
		}
		last_err = SanitizeMeshError(res->GetError());
	}
	throw InvalidInputException("quack_mesh: tunnel_import failed for peer '%s' (%s:%u via '%s'): %s", peer_id,
	                            remote_host, static_cast<unsigned>(remote_port), secret_name, last_err);
}

vector<TunnelRawPeer> QueryRawTunnelPeers(DatabaseInstance &db, const string &secret_name) {
	EnsureErplTunnelLoaded(db);
	vector<TunnelRawPeer> peers;
	Connection conn(db);
	auto res = conn.Query(StringUtil::Format(
	    "SELECT backend, host_name, dns_name, mesh_ip, tags, online FROM tunnel_peers(secret := %s)",
	    SqlQuote(secret_name)));
	if (res->HasError()) {
		throw InvalidInputException("quack_mesh: tunnel_peers failed on secret '%s': %s", secret_name,
		                            SanitizeMeshError(res->GetError()));
	}
	while (auto chunk = res->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); ++r) {
			TunnelRawPeer p;
			p.backend = chunk->GetValue(0, r).IsNull() ? "" : chunk->GetValue(0, r).ToString();
			p.host_name = chunk->GetValue(1, r).IsNull() ? "" : chunk->GetValue(1, r).ToString();
			p.dns_name = chunk->GetValue(2, r).IsNull() ? "" : chunk->GetValue(2, r).ToString();
			p.mesh_ip = chunk->GetValue(3, r).IsNull() ? "" : chunk->GetValue(3, r).ToString();
			const auto tags_val = chunk->GetValue(4, r);
			if (!tags_val.IsNull()) {
				for (const auto &el : ListValue::GetChildren(tags_val)) {
					if (!el.IsNull()) {
						p.tags.push_back(el.ToString());
					}
				}
			}
			p.online = !chunk->GetValue(5, r).IsNull() && chunk->GetValue(5, r).GetValue<bool>();
			peers.push_back(std::move(p));
		}
	}
	return peers;
}

void CloseManagedTunnel(DatabaseInstance &db, MeshInstanceState &state, int64_t tunnel_id) {
	if (tunnel_id < 0) {
		return;
	}
	bool owned = false;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto it = state.managed_tunnels.find(tunnel_id);
		if (it != state.managed_tunnels.end()) {
			state.managed_tunnels.erase(it);
			owned = true;
		}
		if (state.export_tunnel_id == tunnel_id) {
			state.export_tunnel_id = -1;
		}
	}
	if (!owned) {
		return;
	}
	try {
		Connection conn(db);
		conn.Query(StringUtil::Format("PRAGMA tunnel_close(%lld)", static_cast<long long>(tunnel_id)));
	} catch (...) {
		// Best-effort teardown.
	}
}

void CloseAllManagedTunnels(DatabaseInstance &db, MeshInstanceState &state) {
	vector<int64_t> ids;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		ids.reserve(state.managed_tunnels.size());
		for (const auto &kv : state.managed_tunnels) {
			ids.push_back(kv.first);
		}
		state.managed_tunnels.clear();
		state.export_tunnel_id = -1;
		for (auto &kv : state.links) {
			kv.second.tunnel_id = -1;
		}
	}
	if (ids.empty()) {
		return;
	}
	Connection conn(db);
	for (int64_t tid : ids) {
		try {
			conn.Query(StringUtil::Format("PRAGMA tunnel_close(%lld)", static_cast<long long>(tid)));
		} catch (...) {
		}
	}
}

TunnelHealthReport CheckManagedTunnelsHealth(DatabaseInstance &db, MeshInstanceState &state) {
	TunnelHealthReport report;
	vector<std::pair<int64_t, string>> snapshot;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		for (const auto &kv : state.managed_tunnels) {
			snapshot.emplace_back(kv.first, kv.second);
		}
	}
	report.managed_count = snapshot.size();
	if (snapshot.empty()) {
		report.detail = "no managed tunnels";
		return report;
	}
	const auto live = QueryLiveTunnelStatuses(db);
	vector<string> issues;
	for (const auto &item : snapshot) {
		auto it = live.find(item.first);
		if (it != live.end() && IsTunnelStatusHealthy(it->second)) {
			++report.healthy_count;
		} else {
			++report.unhealthy_count;
			const string st = (it == live.end()) ? "MISSING" : it->second;
			issues.push_back(StringUtil::Format("id=%lld(%s):%s", static_cast<long long>(item.first), item.second, st));
		}
	}
	if (issues.empty()) {
		report.detail = StringUtil::Format("%zu/%zu managed tunnels healthy", report.healthy_count,
		                                   report.managed_count);
	} else {
		report.detail = StringUtil::Format("%zu/%zu healthy; unhealthy: %s", report.healthy_count, report.managed_count,
		                                   StringUtil::Join(issues, ", "));
	}
	return report;
}

} // namespace duckdb
