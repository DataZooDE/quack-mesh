#include "quack_mesh/viz_bridge.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "embedded_dashboards.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry.hpp"
#include "duckdb/catalog/catalog_search_path.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/parser/qualified_name.hpp"

#include <nlohmann/json.hpp>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>
#include <process.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sys/stat.h>
#include <unordered_set>

namespace duckdb {

namespace {

using Json = nlohmann::json;

string SqlQuoteViz(const string &s) {
	string out = "'";
	for (char c : s) {
		if (c == '\'') {
			out += "''";
		} else {
			out.push_back(c);
		}
	}
	out.push_back('\'');
	return out;
}

struct VizCallArgs : public TableFunctionData {
	vector<Value> inputs;
	std::unordered_map<string, Value> named;

	static unique_ptr<VizCallArgs> Capture(const TableFunctionBindInput &input) {
		auto data = make_uniq<VizCallArgs>();
		data->inputs = input.inputs;
		for (const auto &kv : input.named_parameters) {
			data->named[StringUtil::Lower(kv.first.GetIdentifierName())] = kv.second;
		}
		return data;
	}
};

struct VizRowsState : public GlobalTableFunctionState {
	vector<vector<Value>> rows;
	idx_t offset = 0;
};

void ScanVizRows(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &gs = data.global_state->Cast<VizRowsState>();
	const idx_t remaining = gs.offset < gs.rows.size() ? gs.rows.size() - gs.offset : 0;
	const idx_t count = std::min<idx_t>(STANDARD_VECTOR_SIZE, remaining);
	for (idx_t r = 0; r < count; ++r) {
		const auto &row = gs.rows[gs.offset + r];
		for (idx_t c = 0; c < output.ColumnCount() && c < row.size(); ++c) {
			output.SetValue(c, r, row[c]);
		}
	}
	gs.offset += count;
	output.SetCardinality(count);
}

string GetVizString(const VizCallArgs &args, const char *name, const string &fallback = "") {
	auto it = args.named.find(name);
	if (it == args.named.end() || it->second.IsNull()) {
		return fallback;
	}
	return it->second.ToString();
}

int32_t GetVizInt(const VizCallArgs &args, const char *name, int32_t fallback) {
	auto it = args.named.find(name);
	if (it == args.named.end() || it->second.IsNull()) {
		return fallback;
	}
	return it->second.GetValue<int32_t>();
}

bool GetVizBool(const VizCallArgs &args, const char *name, bool fallback) {
	auto it = args.named.find(name);
	if (it == args.named.end() || it->second.IsNull()) {
		return fallback;
	}
	return it->second.GetValue<bool>();
}

void EnsureVizFunctionLoaded(ClientContext &context, const string &fn_name) {
	// Look up directly in the catalog (never via a nested Connection::Query("duckdb_functions()"),
	// which can deadlock on DuckDB's shared TaskScheduler/transaction state inside table-function Init).
	const string target = StringUtil::Lower(fn_name);
	const CatalogType types[] = {CatalogType::SCALAR_FUNCTION_ENTRY, CatalogType::TABLE_FUNCTION_ENTRY,
	                             CatalogType::MACRO_ENTRY};
	bool found = false;
	for (CatalogType ctype : types) {
		try {
			EntryLookupInfo info(ctype, Identifier(target));
			if (Catalog::GetEntry(context, info, OnEntryNotFound::RETURN_NULL)) {
				found = true;
				break;
			}
		} catch (...) {
		}
	}
	if (!found) {
		throw InvalidInputException(
		    "MESH_VIZ_EXTENSION_MISSING: function '%s' is not loaded; run LOAD anofox_visualization; "
		    "(requires the full anofox-visualization toolkit release with serving enabled)",
		    fn_name);
	}
}

string SanitizeDirToken(const string &raw) {
	string out;
	out.reserve(raw.size());
	for (unsigned char c : raw) {
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			out.push_back(static_cast<char>(c));
		} else {
			out.push_back('_');
		}
	}
	return out.empty() ? "node" : out;
}

#ifdef _WIN32
void EnsureVizWinsock() {
	static const bool ok = [] {
		WSADATA wsa{};
		return ::WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
	}();
	(void)ok;
}
#endif

int32_t PickEphemeralLoopbackPort() {
#ifdef _WIN32
	EnsureVizWinsock();
	SOCKET fd = ::socket(AF_INET, SOCK_STREAM, 0);
	if (fd == INVALID_SOCKET) {
		throw IOException("mesh_visualize: failed to allocate loopback socket for port := 0");
	}
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	if (::bind(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) != 0) {
		::closesocket(fd);
		throw IOException("mesh_visualize: failed to bind ephemeral loopback port");
	}
	sockaddr_in bound{};
	int len = sizeof(bound);
	if (::getsockname(fd, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
		::closesocket(fd);
		throw IOException("mesh_visualize: failed to inspect ephemeral loopback port");
	}
	const int32_t port = static_cast<int32_t>(ntohs(bound.sin_port));
	::closesocket(fd);
	return port;
#else
	int fd = ::socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		throw IOException("mesh_visualize: failed to allocate loopback socket for port := 0");
	}
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	if (::bind(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) != 0) {
		::close(fd);
		throw IOException("mesh_visualize: failed to bind ephemeral loopback port");
	}
	sockaddr_in bound{};
	socklen_t len = sizeof(bound);
	if (::getsockname(fd, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
		::close(fd);
		throw IOException("mesh_visualize: failed to inspect ephemeral loopback port");
	}
	const int32_t port = static_cast<int32_t>(ntohs(bound.sin_port));
	::close(fd);
	return port;
#endif
}

bool IsLoopbackPortFree(int32_t port) {
#ifdef _WIN32
	EnsureVizWinsock();
	SOCKET fd = ::socket(AF_INET, SOCK_STREAM, 0);
	if (fd == INVALID_SOCKET) {
		return true;
	}
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = htons(static_cast<uint16_t>(port));
	const bool free_ok = (::bind(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) == 0);
	::closesocket(fd);
	return free_ok;
#else
	int fd = ::socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		return true;
	}
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = htons(static_cast<uint16_t>(port));
	const bool free_ok = (::bind(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) == 0);
	::close(fd);
	return free_ok;
#endif
}

string ExtractPortSuffix(const string &uri) {
	const auto colon = uri.rfind(':');
	if (colon == string::npos || colon + 1 >= uri.size()) {
		return "";
	}
	const string tail = uri.substr(colon + 1);
	for (unsigned char c : tail) {
		if (c < '0' || c > '9') {
			return "";
		}
	}
	return ":" + tail;
}

void CopyPluginInspectorAssetsBestEffort(const string &plugin_path, const string &dashboard_dir) {
	if (plugin_path.empty() || dashboard_dir.empty()) {
		return;
	}
	std::error_code ec;
	const std::filesystem::path p(plugin_path);
	const std::filesystem::path base = p.parent_path();
	const std::filesystem::path candidates[] = {
	    base / "assets",
	    base.parent_path() / "assets",
	    base.parent_path().parent_path() / "assets",
	    base.parent_path().parent_path().parent_path() / "assets",
	};
	for (const auto &cand : candidates) {
		const auto js_src = cand / "mesh-zoom.js";
		const auto css_src = cand / "mesh-zoom.css";
		if (std::filesystem::is_regular_file(js_src, ec) && std::filesystem::is_regular_file(css_src, ec)) {
			const std::filesystem::path dst_dir = std::filesystem::path(dashboard_dir) / "assets";
			std::filesystem::create_directories(dst_dir, ec);
			std::filesystem::copy_file(js_src, dst_dir / "mesh-zoom.js",
			                           std::filesystem::copy_options::overwrite_existing, ec);
			std::filesystem::copy_file(css_src, dst_dir / "mesh-zoom.css",
			                           std::filesystem::copy_options::overwrite_existing, ec);
			break;
		}
	}
}

string CreateManagedDashboardDir(const string &node_id, int32_t port, bool use_plugin) {
#ifdef _WIN32
	std::error_code ec;
	const std::filesystem::path tmp_root = std::filesystem::temp_directory_path(ec);
	const string base_name = "quack_mesh_viz_" + SanitizeDirToken(node_id) + "_" +
	                         std::to_string(static_cast<long long>(::_getpid())) + "_" + std::to_string(port);
	std::filesystem::path dir_path = tmp_root / base_name;
	if (!std::filesystem::create_directory(dir_path, ec)) {
		bool created = false;
		for (int i = 1; i <= 1000; ++i) {
			dir_path = tmp_root / (base_name + "_" + std::to_string(i));
			ec.clear();
			if (std::filesystem::create_directory(dir_path, ec)) {
				created = true;
				break;
			}
		}
		if (!created) {
			throw IOException("mesh_visualize: failed to create temporary dashboard directory");
		}
	}
	const string dir_str = dir_path.string();
	const string sql_path = (dir_path / "mesh_console.sql").string();
	std::ofstream ofs(sql_path, std::ios::out | std::ios::trunc | std::ios::binary);
	if (!ofs) {
		std::filesystem::remove_all(dir_path, ec);
		throw IOException("mesh_visualize: failed to write %s", sql_path);
	}
	ofs << (use_plugin ? kEmbeddedMeshConsolePluginSql : kEmbeddedMeshConsoleSql);
	ofs.close();
	return dir_str;
#else
	const string base = "/tmp/quack_mesh_viz_" + SanitizeDirToken(node_id) + "_" +
	                    std::to_string(static_cast<long long>(::getpid())) + "_" + std::to_string(port);
	string dir_str = base;
	if (::mkdir(dir_str.c_str(), 0700) != 0) {
		// Fallback with mkdtemp if directory name already exists on same pid+port restart.
		string tmpl = base + "_XXXXXX";
		char *created = ::mkdtemp(tmpl.data());
		if (!created) {
			throw IOException("mesh_visualize: failed to create temporary dashboard directory");
		}
		dir_str = string(created);
	}
	::chmod(dir_str.c_str(), 0700);
	const string sql_path = dir_str + "/mesh_console.sql";
	std::ofstream ofs(sql_path, std::ios::out | std::ios::trunc | std::ios::binary);
	if (!ofs) {
		std::error_code ec;
		std::filesystem::remove_all(dir_str, ec);
		throw IOException("mesh_visualize: failed to write %s", sql_path);
	}
	ofs << (use_plugin ? kEmbeddedMeshConsolePluginSql : kEmbeddedMeshConsoleSql);
	ofs.close();
	return dir_str;
#endif
}

void RemoveManagedDirBestEffort(const string &dir) {
	if (dir.empty()) {
		return;
	}
	std::error_code ec;
	std::filesystem::remove_all(dir, ec);
}

void OpenBrowserNonBlocking(const string &url) {
#ifdef _WIN32
	::ShellExecuteA(nullptr, "open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
#else
#if defined(__APPLE__)
	const char *opener = "open";
#else
	const char *opener = "xdg-open";
#endif
	// Double-fork so the launcher is reparented to PID 1 (zero zombie processes) and
	// uses execvp directly (zero shell invocation / zero injection risk).
	pid_t pid = ::fork();
	if (pid < 0) {
		return;
	}
	if (pid == 0) {
		::setsid();
		pid_t grandchild = ::fork();
		if (grandchild == 0) {
			int devnull = ::open("/dev/null", O_RDWR);
			if (devnull >= 0) {
				::dup2(devnull, STDIN_FILENO);
				::dup2(devnull, STDOUT_FILENO);
				::dup2(devnull, STDERR_FILENO);
				if (devnull > STDERR_FILENO) {
					::close(devnull);
				}
			}
			char *argv[] = {const_cast<char *>(opener), const_cast<char *>(url.c_str()), nullptr};
			::execvp(opener, argv);
			::_exit(127);
		}
		::_exit(0);
	}
	int status = 0;
	::waitpid(pid, &status, 0);
#endif
}

string ExtractFirstScalarResult(unique_ptr<QueryResult> &res, const string &fallback) {
	if (res->HasError()) {
		throw InvalidInputException("mesh_visualize: %s", res->GetError());
	}
	if (auto chunk = res->Fetch(); chunk && chunk->size() > 0 && !chunk->GetValue(0, 0).IsNull()) {
		return chunk->GetValue(0, 0).ToString();
	}
	return fallback;
}

unique_ptr<FunctionData> MeshVisualizeBind(ClientContext &, TableFunctionBindInput &input,
                                           vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::VARCHAR};
	names = {"url", "mode", "dashboard_dir", "plugin", "status"};
	return VizCallArgs::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshVisualizeInit(ClientContext &context, TableFunctionInitInput &init_input) {
	const auto &args = init_input.bind_data->Cast<VizCallArgs>();
	auto &state = GetMeshState(context);

	const auto port_it = args.named.find("port");
	const bool has_explicit_port = (port_it != args.named.end() && !port_it->second.IsNull());
	int32_t port = GetVizInt(args, "port", 8095);
	const string mode = StringUtil::Lower(GetVizString(args, "mode", "dashboard"));
	const string plugin_path = GetVizString(args, "plugin_path", "");
	const bool open_browser = GetVizBool(args, "open_browser", true);
	const int32_t refresh_s = GetVizInt(args, "refresh_s", 5);
	const string req_dir = GetVizString(args, "dashboard_dir", "");
	const string writeback_raw = GetVizString(args, "writeback", "");

	if (port < 0 || port > 65535) {
		throw InvalidInputException("mesh_visualize: invalid port %d (expected 0..65535; 0 picks a free port)", port);
	}
	if (mode != "dashboard" && mode != "builder") {
		throw InvalidInputException("mesh_visualize: invalid mode '%s' (expected 'dashboard' or 'builder')", mode);
	}
	if (refresh_s < 0) {
		throw InvalidInputException("mesh_visualize: invalid refresh_s %d (expected >= 0)", refresh_s);
	}

	Json writeback_json;
	if (!writeback_raw.empty()) {
		writeback_json = Json::parse(writeback_raw, nullptr, false);
		if (writeback_json.is_discarded() || !writeback_json.is_object()) {
			throw InvalidInputException("mesh_visualize: writeback must be a valid JSON object");
		}
	}

	const string target_fn = (mode == "dashboard") ? "anofox_serve_dashboards" : "anofox_serve";
	EnsureVizFunctionLoaded(context, target_fn);

	// Resolve port: 0 always auto-picks; omitted default 8095 falls back cleanly when another
	// local DuckDB instance already holds it. Explicit non-zero ports propagate bind errors.
	if (port == 0) {
		port = PickEphemeralLoopbackPort();
	} else if (!has_explicit_port && !IsLoopbackPortFree(port)) {
		port = PickEphemeralLoopbackPort();
	}

	string node_label;
	string listen_uri;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		node_label = state.node_id.empty() ? "quack-mesh" : state.node_id;
		listen_uri = state.listen.empty() ? state.advertise : state.listen;
	}

	string dir_to_use = req_dir;
	bool is_managed = false;
	if (mode == "dashboard" && dir_to_use.empty()) {
		dir_to_use = CreateManagedDashboardDir(node_label, port, !plugin_path.empty());
		is_managed = true;
	}
	if (mode == "dashboard" && !plugin_path.empty()) {
		CopyPluginInspectorAssetsBestEffort(plugin_path, dir_to_use);
	}

	const string port_suffix = ExtractPortSuffix(listen_uri);
	const string app_name = "quack-mesh · " + node_label + port_suffix;
	const string app_tagline = listen_uri.empty() ? ("Mesh console for " + node_label)
	                                              : ("Mesh console for " + node_label + " (" + listen_uri + ")");

	Json opts = Json::object();
	opts["app"] = {{"name", app_name}, {"tagline", app_tagline}};
	if (mode == "dashboard") {
		opts["refresh_s"] = refresh_s;
	}
	if (!plugin_path.empty()) {
		opts["plugins"] = Json::array({plugin_path});
		opts["plugin_assets"] = true;
	}
	if (!writeback_raw.empty()) {
		opts["writeback"] = writeback_json;
	}
	const string opts_str = opts.dump();

	Connection conn(*context.db);
	InvokeMeshHostConnectionMarker(state, conn);
	string sql;
	string url;
	if (mode == "dashboard") {
		sql = StringUtil::Format("SELECT anofox_serve_dashboards(%s, %d, %s)", SqlQuoteViz(dir_to_use), port,
		                         SqlQuoteViz(opts_str));
		url = StringUtil::Format("http://127.0.0.1:%d/d/mesh_console", port);
	} else {
		sql = StringUtil::Format("SELECT anofox_serve(%d, %s)", port, SqlQuoteViz(opts_str));
		url = StringUtil::Format("http://127.0.0.1:%d/", port);
	}

	try {
		auto res = conn.Query(sql);
		if (res->HasError()) {
			throw InvalidInputException("mesh_visualize: %s", res->GetError());
		}
	} catch (...) {
		if (is_managed) {
			RemoveManagedDirBestEffort(dir_to_use);
		}
		throw;
	}

	if (is_managed) {
		string old_dir;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			auto it = state.managed_viz_dirs.find(port);
			if (it != state.managed_viz_dirs.end()) {
				old_dir = std::move(it->second);
			}
			state.managed_viz_dirs[port] = dir_to_use;
		}
		if (!old_dir.empty() && old_dir != dir_to_use) {
			RemoveManagedDirBestEffort(old_dir);
		}
	}

	if (open_browser && mode == "dashboard") {
		OpenBrowserNonBlocking(url);
	}

	auto gs = make_uniq<VizRowsState>();
	gs->rows.push_back({Value(url), Value(mode), Value(dir_to_use), Value(plugin_path), Value("STARTED")});
	return std::move(gs);
}

unique_ptr<FunctionData> MeshVisualizePortBind(ClientContext &, TableFunctionBindInput &input,
                                               vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types = {LogicalType::INTEGER, LogicalType::VARCHAR};
	names = {"port", "status"};
	return VizCallArgs::Capture(input);
}

unique_ptr<GlobalTableFunctionState> MeshVisualizeRefreshInit(ClientContext &context,
                                                              TableFunctionInitInput &init_input) {
	const auto &args = init_input.bind_data->Cast<VizCallArgs>();
	const int32_t port = GetVizInt(args, "port", 8095);
	if (port < 1 || port > 65535) {
		throw InvalidInputException("mesh_visualize_refresh: invalid port %d (expected 1..65535)", port);
	}
	EnsureVizFunctionLoaded(context, "anofox_serve_refresh");

	Connection conn(*context.db);
	InvokeMeshHostConnectionMarker(GetMeshState(context), conn);
	auto res = conn.Query(StringUtil::Format("SELECT anofox_serve_refresh(%d)", port));
	const string status = ExtractFirstScalarResult(res, "REFRESHED");

	auto gs = make_uniq<VizRowsState>();
	gs->rows.push_back({Value::INTEGER(port), Value(status)});
	return std::move(gs);
}

unique_ptr<GlobalTableFunctionState> MeshVisualizeStopInit(ClientContext &context,
                                                           TableFunctionInitInput &init_input) {
	const auto &args = init_input.bind_data->Cast<VizCallArgs>();
	auto &state = GetMeshState(context);
	const int32_t port = GetVizInt(args, "port", 8095);
	if (port < 1 || port > 65535) {
		throw InvalidInputException("mesh_visualize_stop: invalid port %d (expected 1..65535)", port);
	}
	EnsureVizFunctionLoaded(context, "anofox_serve_stop");

	Connection conn(*context.db);
	InvokeMeshHostConnectionMarker(state, conn);
	auto res = conn.Query(StringUtil::Format("SELECT anofox_serve_stop(%d)", port));
	const string status = ExtractFirstScalarResult(res, "STOPPED");

	string managed_dir;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		auto it = state.managed_viz_dirs.find(port);
		if (it != state.managed_viz_dirs.end()) {
			managed_dir = std::move(it->second);
			state.managed_viz_dirs.erase(it);
		}
	}
	if (!managed_dir.empty()) {
		RemoveManagedDirBestEffort(managed_dir);
	}

	auto gs = make_uniq<VizRowsState>();
	gs->rows.push_back({Value::INTEGER(port), Value(status)});
	return std::move(gs);
}

} // namespace

void RegisterMeshVizFunctions(ExtensionLoader &loader) {
	// mesh_visualize(...)
	{
		FunctionSignature sig;
		sig.AddKeywordOnly(Identifier("port"), LogicalType::INTEGER, Value::INTEGER(8095));
		sig.AddKeywordOnly(Identifier("mode"), LogicalType::VARCHAR, Value("dashboard"));
		sig.AddKeywordOnly(Identifier("plugin_path"), LogicalType::VARCHAR, Value(""));
		sig.AddKeywordOnly(Identifier("open_browser"), LogicalType::BOOLEAN, Value::BOOLEAN(true));
		sig.AddKeywordOnly(Identifier("refresh_s"), LogicalType::INTEGER, Value::INTEGER(5));
		sig.AddKeywordOnly(Identifier("dashboard_dir"), LogicalType::VARCHAR, Value(""));
		sig.AddKeywordOnly(Identifier("writeback"), LogicalType::VARCHAR, Value(""));
		TableFunction fn("mesh_visualize", std::move(sig), ScanVizRows, MeshVisualizeBind, MeshVisualizeInit);
		loader.RegisterFunction(fn);
	}

	// mesh_visualize_refresh(port := 8095)
	{
		FunctionSignature sig;
		sig.AddKeywordOnly(Identifier("port"), LogicalType::INTEGER, Value::INTEGER(8095));
		TableFunction fn("mesh_visualize_refresh", std::move(sig), ScanVizRows, MeshVisualizePortBind,
		                 MeshVisualizeRefreshInit);
		loader.RegisterFunction(fn);
	}

	// mesh_visualize_stop(port := 8095)
	{
		FunctionSignature sig;
		sig.AddKeywordOnly(Identifier("port"), LogicalType::INTEGER, Value::INTEGER(8095));
		TableFunction fn("mesh_visualize_stop", std::move(sig), ScanVizRows, MeshVisualizePortBind,
		                 MeshVisualizeStopInit);
		loader.RegisterFunction(fn);
	}
}

} // namespace duckdb
