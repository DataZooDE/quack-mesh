#include "quack_mesh/viz_bridge.hpp"
#include "quack_mesh/mesh_state.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/connection.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_set>

namespace duckdb {

namespace {

using Json = nlohmann::json;

// Embedded fallback dashboard materialized by CALL mesh_visualize() when no custom
// dashboard_dir is supplied. Synced with dashboards/mesh_console.sql in Stage 2.
constexpr const char *kEmbeddedMeshConsoleSql = R"SQL(-- quack-mesh Console (anofox-visualization dashboard)
SELECT 'Topology'::TAB;

SELECT
    COUNT(*) FILTER (WHERE status = 'ok')::VARCHAR AS "Reachable Nodes",
    COUNT(*) FILTER (WHERE lane = 'Relay')::VARCHAR AS "Relays",
    COUNT(*) FILTER (WHERE lane = 'Pending')::VARCHAR AS "Pending",
    COUNT(*) FILTER (WHERE status = 'bad')::VARCHAR AS "Revoked / Down"
FROM mesh_topology_nodes()::KPI;

SELECT
    n.id,
    n.title,
    n.mainstat,
    n.status,
    n."group",
    n.lane,
    n.story,
    e.source,
    e.target,
    e.value,
    e.label,
    e.style
FROM mesh_topology_nodes() n
LEFT JOIN mesh_topology_edges() e ON e.source = n.id
::DIAGRAM;
)SQL";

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

void EnsureVizFunctionLoaded(DatabaseInstance &db, const string &fn_name) {
	Connection conn(db);
	auto res = conn.Query(StringUtil::Format(
	    "SELECT count(*) FROM duckdb_functions() WHERE lower(function_name) = %s",
	    SqlQuoteViz(StringUtil::Lower(fn_name))));
	bool found = false;
	if (!res->HasError()) {
		if (auto chunk = res->Fetch(); chunk && chunk->size() > 0) {
			found = chunk->GetValue(0, 0).GetValue<int64_t>() > 0;
		}
	}
	if (!found) {
		throw InvalidInputException(
		    "MESH_VIZ_EXTENSION_MISSING: function '%s' is not loaded; run LOAD anofox_visualization; "
		    "(requires the full anofox-visualization toolkit release with serving enabled)",
		    fn_name);
	}
}

string CreateManagedDashboardDir() {
	char tmpl[] = "/tmp/quack-mesh-viz-XXXXXX";
	char *dir = ::mkdtemp(tmpl);
	if (!dir) {
		throw IOException("mesh_visualize: failed to create temporary dashboard directory");
	}
	::chmod(dir, 0700);
	const string dir_str(dir);
	const string sql_path = dir_str + "/mesh_console.sql";
	std::ofstream ofs(sql_path, std::ios::out | std::ios::trunc | std::ios::binary);
	if (!ofs) {
		std::error_code ec;
		std::filesystem::remove_all(dir_str, ec);
		throw IOException("mesh_visualize: failed to write %s", sql_path);
	}
	ofs << kEmbeddedMeshConsoleSql;
	ofs.close();
	return dir_str;
}

void RemoveManagedDirBestEffort(const string &dir) {
	if (dir.empty()) {
		return;
	}
	std::error_code ec;
	std::filesystem::remove_all(dir, ec);
}

void OpenBrowserNonBlocking(const string &url) {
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

	const int32_t port = GetVizInt(args, "port", 8095);
	const string mode = StringUtil::Lower(GetVizString(args, "mode", "dashboard"));
	const string plugin_path = GetVizString(args, "plugin_path", "");
	const bool open_browser = GetVizBool(args, "open_browser", true);
	const int32_t refresh_s = GetVizInt(args, "refresh_s", 5);
	const string req_dir = GetVizString(args, "dashboard_dir", "");
	const string writeback_raw = GetVizString(args, "writeback", "");

	if (port < 1 || port > 65535) {
		throw InvalidInputException("mesh_visualize: invalid port %d (expected 1..65535)", port);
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
	EnsureVizFunctionLoaded(*context.db, target_fn);

	string dir_to_use = req_dir;
	bool is_managed = false;
	if (mode == "dashboard" && dir_to_use.empty()) {
		dir_to_use = CreateManagedDashboardDir();
		is_managed = true;
	}

	string node_label;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		node_label = state.node_id.empty() ? "quack-mesh" : state.node_id;
	}

	Json opts = Json::object();
	opts["app"] = {{"name", "quack-mesh"}, {"tagline", "Mesh console for " + node_label}};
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
	EnsureVizFunctionLoaded(*context.db, "anofox_serve_refresh");

	Connection conn(*context.db);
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
	EnsureVizFunctionLoaded(*context.db, "anofox_serve_stop");

	Connection conn(*context.db);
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
