#include "quack_mesh/mesh_storage.hpp"
#include "quack_mesh/bloom.hpp"
#include "quack_mesh/expr_serializer.hpp"
#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh/quack_transport.hpp"
#include "quack_mesh/transport_pool.hpp"

#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/common/constants.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/column/column_data_collection.hpp"
#include "duckdb/common/vector_operations/vector_operations.hpp"
#include "duckdb/execution/physical_operator.hpp"
#include "duckdb/execution/physical_plan_generator.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/parallel/meta_pipeline.hpp"
#include "duckdb/parallel/pipeline.hpp"
#include "duckdb/parallel/task_scheduler.hpp"
#include "duckdb/storage/statistics/base_statistics.hpp"
#include "duckdb/storage/statistics/numeric_stats.hpp"
#include "duckdb/storage/statistics/string_stats.hpp"
#include "duckdb/planner/expression_iterator.hpp"
#include "duckdb/planner/extension_callback.hpp"
#include "duckdb/parser/column_definition.hpp"
#include "duckdb/parser/constraints/not_null_constraint.hpp"
#include "duckdb/parser/expression/cast_expression.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/parsed_data/attach_info.hpp"
#include "duckdb/parser/parsed_data/create_schema_info.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/planner/expression/bound_between_expression.hpp"
#include "duckdb/planner/expression/bound_cast_expression.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression/bound_comparison_expression.hpp"
#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "duckdb/planner/expression/bound_operator_expression.hpp"
#include "duckdb/planner/expression/bound_reference_expression.hpp"
#include "duckdb/planner/operator/logical_create_table.hpp"
#include "duckdb/planner/operator/logical_delete.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/operator/logical_insert.hpp"
#include "duckdb/planner/operator/logical_merge_into.hpp"
#include "duckdb/planner/operator/logical_update.hpp"
#include "duckdb/planner/planner_extension.hpp"
#include "duckdb/transaction/meta_transaction.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <unordered_set>

namespace duckdb {

namespace {

using Json = nlohmann::json;

inline constexpr idx_t kMaxWriteStageBatchBytes = 4ULL * 1024ULL * 1024ULL;

bool HexDecodeBytes(const string &hex, string &out) {
	out.clear();
	if ((hex.size() % 2) != 0) {
		return false;
	}
	out.reserve(hex.size() / 2);
	auto nibble = [](char c) -> int {
		if (c >= '0' && c <= '9') {
			return c - '0';
		}
		if (c >= 'a' && c <= 'f') {
			return 10 + (c - 'a');
		}
		if (c >= 'A' && c <= 'F') {
			return 10 + (c - 'A');
		}
		return -1;
	};
	for (size_t i = 0; i < hex.size(); i += 2) {
		int hi = nibble(hex[i]);
		int lo = nibble(hex[i + 1]);
		if (hi < 0 || lo < 0) {
			out.clear();
			return false;
		}
		out.push_back(static_cast<char>((hi << 4) | lo));
	}
	return true;
}

/// W5: Strict classifier for opt-in `mesh_partial_results`.
/// Only retryable pre-first-chunk transport/unreachable errors may be skipped.
/// Authorization, revocation, deadline, schema, and SQL errors MUST NEVER be skipped.
bool IsPartialResultsSkippableError(const string &err_msg) {
	if (err_msg.find("MESH_AUTHZ_DENIED") != string::npos || err_msg.find("MESH_AUTHN_FAILED") != string::npos ||
	    err_msg.find("MESH_REVOKED") != string::npos || err_msg.find("MESH_DEADLINE") != string::npos ||
	    err_msg.find("MESH_OVERLOADED") != string::npos || err_msg.find("MESH_SCHEMA_CHANGED") != string::npos ||
	    err_msg.find("MESH_BAD_SIGNATURE") != string::npos || err_msg.find("MESH_QUERY_ERROR") != string::npos ||
	    err_msg.find("MESH_WRITE_DENIED") != string::npos || err_msg.find("MESH_WRITE_ERROR") != string::npos ||
	    err_msg.find("MESH_MALFORMED") != string::npos || err_msg.find("MESH_MISROUTED") != string::npos ||
	    err_msg.find("MESH_LOOP") != string::npos || err_msg.find("MESH_TTL_EXCEEDED") != string::npos ||
	    err_msg.find("MESH_STREAM_ABORTED") != string::npos || err_msg.find("MESH_TX_NOT_FOUND") != string::npos ||
	    err_msg.find("MESH_TX_EXPIRED") != string::npos || err_msg.find("MESH_TX_ABORTED") != string::npos ||
	    err_msg.find("MESH_TX_MANIFEST_MISMATCH") != string::npos ||
	    err_msg.find("MESH_TX_BUSY") != string::npos ||
	    err_msg.find("MESH_COMMIT_UNKNOWN") != string::npos ||
	    err_msg.find("Transferred a partial file") != string::npos ||
	    err_msg.find("Constraint Error") != string::npos || err_msg.find("Interrupt") != string::npos) {
		return false;
	}
	return err_msg.find("MESH_OWNER_UNREACHABLE") != string::npos || err_msg.find("MESH_LINK_DOWN") != string::npos ||
	       err_msg.find("MESH_NO_LINK") != string::npos || err_msg.find("IO Error") != string::npos ||
	       err_msg.find("Could not connect") != string::npos || err_msg.find("Connection refused") != string::npos ||
	       err_msg.find("timed out") != string::npos || err_msg.find("Timeout") != string::npos;
}

// ---------------------------------------------------------------------------
// M1: Per-connection active-query tracker so MeshCatalog::ScanSchemas never
// calls ClientContext::GetCurrentQuery() when no query is active (e.g.
// Connection::RelationFromQuery).
// ---------------------------------------------------------------------------

struct MeshActiveQueryState : public ClientContextState {
	bool active = false;

	void QueryBegin(ClientContext &) override {
		active = true;
	}
	void QueryEnd() override {
		active = false;
	}
};

class MeshActiveQueryCallback final : public ExtensionCallback {
public:
	void OnConnectionOpened(ClientContext &context) override {
		context.registered_state->GetOrCreate<MeshActiveQueryState>("quack_mesh_active_query");
	}
};

void EnsureActiveQueryStateRegistered(ClientContext &context) {
	context.registered_state->GetOrCreate<MeshActiveQueryState>("quack_mesh_active_query");
}

bool HasActiveClientQuery(ClientContext &context) {
	// L11: Lazily register MeshActiveQueryState on connections opened before LOAD quack_mesh
	// so subsequent queries (including mutual A <-> B ATTACH introspection) track active state safely.
	auto st = context.registered_state->GetOrCreate<MeshActiveQueryState>("quack_mesh_active_query");
	return st && st->active;
}

// ---------------------------------------------------------------------------
// Per-query cleanup state for prepared-statement semi-join reset (ALG-3)
// ---------------------------------------------------------------------------

struct MeshSemiJoinCleanupState : public ClientContextState {
	std::mutex mu;
	vector<std::weak_ptr<MeshSemiJoinState>> states_to_reset;

	void Register(const std::shared_ptr<MeshSemiJoinState> &sj) {
		if (!sj) {
			return;
		}
		std::lock_guard<std::mutex> guard(mu);
		states_to_reset.push_back(sj);
	}

	void ResetAll() {
		vector<std::weak_ptr<MeshSemiJoinState>> copy;
		{
			std::lock_guard<std::mutex> guard(mu);
			copy.swap(states_to_reset);
		}
		for (auto &wp : copy) {
			if (auto sj = wp.lock()) {
				std::lock_guard<std::mutex> sj_lock(sj->mu);
				sj->int_keys.clear();
				sj->str_keys.clear();
				sj->cached_predicate.reset();
				sj->cached_probe_col_sql.clear();
				sj->finalized = false;
			}
		}
	}

	void QueryEnd(ClientContext &) override {
		ResetAll();
	}
	void QueryEnd(ClientContext &, optional_ptr<ErrorData>) override {
		ResetAll();
	}
};

// ---------------------------------------------------------------------------
// MeshFragmentScan TableFunction (OPT-1 Lazy Parallel Dispatch + OPT-2 Deadlines)
// ---------------------------------------------------------------------------

struct MeshScanGlobalState : public GlobalTableFunctionState {
	~MeshScanGlobalState() override {
		deadline_watchdog.Reset();
		if (stream) {
			try {
				stream->Close();
			} catch (...) {
			}
		}
		if (conn) {
			try {
				conn->Interrupt();
			} catch (...) {
			}
		}
		stream.reset();
		conn.reset();
		pool_lease.reset();
		inflight_guard.reset();
		if (started && !trace_recorded && db && mesh_state) {
			trace_recorded = true;
			const string peer_out = route.size() > 1 ? route[1] : "";
			const int64_t t_end = NowEpochMs();
			RecordTraceLocal(*db, *mesh_state, qid, "coordinator", "", peer_out, t0_ms, t_first_ms, t_end, total_rows,
			                 total_bytes, "", attempt, 0);
			try {
				std::lock_guard<std::mutex> guard(mesh_state->mu);
				mesh_state->last_query_info = {qid,       remote_node_id, route, attempt, total_rows, total_bytes,
				                               t_end - t0_ms, ""};
			} catch (...) {
			}
		}
	}

	DatabaseInstance *db = nullptr;
	MeshInstanceState *mesh_state = nullptr;
	string remote_node_id;
	string prepared_sql;
	string schema_hash_spec;
	string principal_token;
	string session_tz;
	string remote_tx_id;
	uint64_t pool_size = 4;
	uint64_t max_inflight = 256;
	int64_t query_timeout_ms = 60000;
	int64_t deadline_ms = 0;

	bool started = false;
	bool closed = false;
	bool first_chunk_consumed = false;
	bool trace_recorded = false;

	// L1: Declare pool_lease before conn/stream so C++ reverse destruction destroys stream -> conn -> pool_lease.
	std::shared_ptr<void> pool_lease;
	unique_ptr<Connection> conn;
	unique_ptr<QueryResultStream<ChunkFormat>> stream;
	unique_ptr<DataChunk> current_chunk;
	unique_ptr<DataChunk> prefetched_first_chunk;
	ScopedDeadlineWatchdog deadline_watchdog;
	std::unique_ptr<MeshInflightGuard> inflight_guard;

	string qid;
	vector<string> route;
	int32_t attempt = 1;
	int64_t t0_ms = 0;
	int64_t t_first_ms = 0;
	int64_t total_rows = 0;
	int64_t total_bytes = 0;
};

string BuildSemiJoinWherePredicate(ClientContext &context, MeshSemiJoinState &sj, const string &probe_col_sql) {
	if (sj.cached_predicate.has_value() && sj.cached_probe_col_sql == probe_col_sql) {
		return *sj.cached_predicate;
	}
	auto cache_and_return = [&](string pred) -> string {
		sj.cached_probe_col_sql = probe_col_sql;
		sj.cached_predicate = pred;
		sj.finalized = true;
		return pred;
	};
	auto enforce_bloom_limit = [&](const string &bloom_pred) -> string {
		if (sj.mesh_inline_limit > 0 && bloom_pred.size() > sj.mesh_inline_limit) {
			return "TRUE";
		}
		return bloom_pred;
	};
	static const char kHex[] = "0123456789abcdef";
	auto to_hex = [&](const vector<uint8_t> &bytes) -> string {
		string hex;
		hex.reserve(bytes.size() * 2);
		for (uint8_t b : bytes) {
			hex.push_back(kHex[(b >> 4) & 0x0F]);
			hex.push_back(kHex[b & 0x0F]);
		}
		return hex;
	};

	if (sj.is_integral && MeshSemiJoinState::IsSignedInt64Compatible(sj.key_type)) {
		if (sj.int_keys.empty()) {
			return cache_and_return("FALSE");
		}
		if (sj.int_keys.size() <= sj.mesh_in_list_max) {
			string pred = probe_col_sql + " IN (";
			bool first = true;
			bool over_limit = false;
			for (int64_t k : sj.int_keys) {
				if (!first) {
					pred += ", ";
				}
				first = false;
				pred += std::to_string(k);
				if (sj.mesh_inline_limit > 0 && pred.size() + 1 > sj.mesh_inline_limit) {
					over_limit = true;
					break;
				}
			}
			if (!over_limit) {
				pred += ")";
				return cache_and_return(std::move(pred));
			}
		}
		quack_mesh::BloomFilter bf(sj.int_keys.size(), quack_mesh::kDefaultBloomTargetFpr);
		for (int64_t k : sj.int_keys) {
			bf.AddInt64(k);
		}
		return cache_and_return(enforce_bloom_limit("mesh_bloom_contains(from_hex('" + to_hex(bf.Serialize()) +
		                                            "'), " + probe_col_sql + ")"));
	}

	// Non-integral or wide (>64-bit / unsigned 64-bit) key path (ALG-3)
	if (sj.is_integral && sj.str_keys.empty() && !sj.int_keys.empty()) {
		// Backward-compatible fallback if an external caller populated int_keys with a wide integral type
		string pred = probe_col_sql + " IN (";
		bool first = true;
		for (int64_t k : sj.int_keys) {
			if (!first) {
				pred += ", ";
			}
			first = false;
			pred += FormatMeshSqlLiteral(Value::BIGINT(k), LogicalType::BIGINT);
		}
		pred += ")";
		return cache_and_return(std::move(pred));
	}

	if (sj.str_keys.empty()) {
		return cache_and_return("FALSE");
	}
	if (sj.str_keys.size() <= sj.mesh_in_list_max) {
		string pred = probe_col_sql + " IN (";
		bool first = true;
		bool over_limit = false;
		for (const auto &k : sj.str_keys) {
			if (!first) {
				pred += ", ";
			}
			first = false;
			if (sj.key_type.id() == LogicalTypeId::VARCHAR) {
				pred += SqlQuote(k);
			} else {
				try {
					Value typed_val = Value(k).CastAs(context, sj.key_type);
					pred += FormatMeshSqlLiteral(typed_val, sj.key_type);
				} catch (...) {
					pred += "CAST(" + SqlQuote(k) + " AS " + sj.key_type.ToString() + ")";
				}
			}
			if (sj.mesh_inline_limit > 0 && pred.size() + 1 > sj.mesh_inline_limit) {
				over_limit = true;
				break;
			}
		}
		if (!over_limit) {
			pred += ")";
			return cache_and_return(std::move(pred));
		}
	}
	quack_mesh::BloomFilter bf(sj.str_keys.size(), quack_mesh::kDefaultBloomTargetFpr);
	for (const auto &k : sj.str_keys) {
		bf.Add(k);
	}
	return cache_and_return(enforce_bloom_limit("mesh_bloom_contains(from_hex('" + to_hex(bf.Serialize()) + "'), " +
	                                            probe_col_sql + ")"));
}

/// Returns the active MeshTransaction for `remote_node_id` in the current explicit transaction
/// when that tx has performed uncommitted DDL and therefore requires a private catalog overlay (H6).
MeshTransaction *TryGetActiveTxWithCatalogOverlay(ClientContext &context, const string &remote_node_id) {
	if (context.transaction.IsAutoCommit() || !context.transaction.HasActiveTransaction() || remote_node_id.empty()) {
		return nullptr;
	}
	auto &meta = MetaTransaction::Get(context);
	auto mod_db = meta.ModifiedDatabase();
	if (mod_db && mod_db->GetCatalog().GetCatalogType() == "mesh") {
		auto tx_opt = meta.TryGetTransaction(*mod_db);
		if (tx_opt) {
			auto &mtx = tx_opt->Cast<MeshTransaction>();
			if (mtx.remote_tx_open && mtx.remote_tx_invalidates_catalog && mtx.remote_tx_node == remote_node_id) {
				return &mtx;
			}
		}
	}
	for (auto &db_ref : meta.OpenedTransactions()) {
		auto &adb = db_ref.get();
		if (adb.GetCatalog().GetCatalogType() == "mesh") {
			auto tx_opt = meta.TryGetTransaction(adb);
			if (tx_opt) {
				auto &mtx = tx_opt->Cast<MeshTransaction>();
				if (mtx.remote_tx_open && mtx.remote_tx_invalidates_catalog && mtx.remote_tx_node == remote_node_id) {
					return &mtx;
				}
			}
		}
	}
	return nullptr;
}

/// Returns the active owner-side explicit transaction ID for `remote_node_id` in the current
/// non-autocommit session, or an empty string if no remote tx is open on that node.
string GetActiveRemoteTxIdForNode(ClientContext &context, const string &remote_node_id) {
	if (context.transaction.IsAutoCommit() || !context.transaction.HasActiveTransaction() || remote_node_id.empty()) {
		return "";
	}
	auto &meta = MetaTransaction::Get(context);
	auto mod_db = meta.ModifiedDatabase();
	if (mod_db && mod_db->GetCatalog().GetCatalogType() == "mesh") {
		auto tx_opt = meta.TryGetTransaction(*mod_db);
		if (tx_opt) {
			auto &mtx = tx_opt->Cast<MeshTransaction>();
			if (mtx.remote_tx_open && mtx.remote_tx_node == remote_node_id) {
				return mtx.remote_tx_id;
			}
		}
	}
	for (auto &db_ref : meta.OpenedTransactions()) {
		auto &adb = db_ref.get();
		if (adb.GetCatalog().GetCatalogType() == "mesh") {
			auto tx_opt = meta.TryGetTransaction(adb);
			if (tx_opt) {
				auto &mtx = tx_opt->Cast<MeshTransaction>();
				if (mtx.remote_tx_open && mtx.remote_tx_node == remote_node_id) {
					return mtx.remote_tx_id;
				}
			}
		}
	}
	return "";
}

void AbortMeshScanOnDeadline(ClientContext &context, MeshScanGlobalState &gs, MeshInstanceState &state) {
	gs.deadline_watchdog.Reset();
	MarkPooledLeaseUnhealthy(gs.pool_lease);
	if (gs.stream) {
		try {
			gs.stream->Close();
		} catch (...) {
		}
	}
	if (gs.conn) {
		try {
			gs.conn->Interrupt();
		} catch (...) {
		}
	}
	gs.stream.reset();
	gs.conn.reset();
	gs.pool_lease.reset();
	gs.closed = true;
	gs.inflight_guard.reset();
	if (!gs.trace_recorded) {
		gs.trace_recorded = true;
		const string peer_out = gs.route.size() > 1 ? gs.route[1] : "";
		const int64_t t_end = NowEpochMs();
		RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", peer_out, gs.t0_ms, gs.t_first_ms, t_end,
		                 gs.total_rows, gs.total_bytes, "MESH_DEADLINE", gs.attempt, 0);
		std::lock_guard<std::mutex> guard(state.mu);
		state.last_query_info = {gs.qid,       gs.remote_node_id, gs.route, gs.attempt, gs.total_rows, gs.total_bytes,
		                         t_end - gs.t0_ms, "MESH_DEADLINE"};
	}
	throw InvalidInputException("MESH_DEADLINE: query deadline exceeded");
}

void EnsureMeshStreamStarted(ClientContext &context, MeshScanGlobalState &gs, const string &base_sql,
                             const string &schema_hash_spec,
                             const std::shared_ptr<MeshSemiJoinState> &semi_join_state,
                             const string &semi_join_probe_col_sql) {
	if (gs.started || gs.closed) {
		return;
	}
	if (context.IsInterrupted()) {
		gs.closed = true;
		throw InterruptException();
	}
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		gs.closed = true;
		throw InvalidInputException("MESH_NOT_READY: local node is not initialized (run CALL mesh_up)");
	}
	if (gs.deadline_ms > 0 && NowEpochMs() >= gs.deadline_ms) {
		AbortMeshScanOnDeadline(context, gs, state);
	}

	string sql = base_sql;
	if (semi_join_state && !semi_join_probe_col_sql.empty()) {
		std::lock_guard<std::mutex> sj_lock(semi_join_state->mu);
		if (semi_join_state->IsEmptyLocked()) {
			// OPT-1: Short-circuit empty build side with 0 RPCs and 0 inflight slots.
			gs.closed = true;
			return;
		}
		const string pred = BuildSemiJoinWherePredicate(context, *semi_join_state, semi_join_probe_col_sql);
		sql = "SELECT * FROM (" + sql + ") AS __mesh_sj WHERE " + pred;
	}

	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.revocations.find(gs.remote_node_id) != state.revocations.end()) {
			gs.closed = true;
			throw InvalidInputException("MESH_REVOKED: node '%s' has been revoked", gs.remote_node_id);
		}
	}

	vector<string> primary_route = FindRouteToNode(state, gs.remote_node_id);
	if (primary_route.empty()) {
		gs.closed = true;
		throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): no route to node '%s'", gs.remote_node_id,
		                            gs.remote_node_id);
	}

	ScopedMeshPrincipalToken principal_scope(gs.principal_token);
	ScopedMeshSessionTimeZone tz_scope(gs.session_tz);
	ScopedMeshTxId tx_scope(gs.remote_tx_id);
	ScopedMeshPoolSize pool_scope(gs.pool_size);
	gs.inflight_guard = std::make_unique<MeshInflightGuard>(state, gs.max_inflight, &context, gs.deadline_ms);

	const int64_t dispatch_ms = NowEpochMs();
	gs.t0_ms = dispatch_ms;
	if (gs.deadline_ms > 0 && dispatch_ms >= gs.deadline_ms) {
		AbortMeshScanOnDeadline(context, gs, state);
	}
	gs.started = true;

	auto try_route = [&](const vector<string> &route_to_try, int32_t attempt_no) -> string {
		const int64_t now_ms = NowEpochMs();
		if (gs.deadline_ms > 0 && now_ms >= gs.deadline_ms) {
			return "MESH_DEADLINE: query deadline exceeded";
		}
		const int64_t rem_timeout_ms =
		    gs.deadline_ms > 0 ? std::max<int64_t>(50, gs.deadline_ms - now_ms) : gs.query_timeout_ms;
		try {
			auto submitted = SubmitMeshEnvelopeForRoute(*context.db, state, route_to_try,
			                                            quack_mesh::EnvelopeKind::QUERY, sql, schema_hash_spec, gs.qid,
			                                            0, rem_timeout_ms);
			// L1: Move pool_lease BEFORE conn and stream so if QueryResultStream ctor throws,
			// gs owns pool_lease and destroys stream -> conn -> pool_lease cleanly.
			gs.pool_lease = std::move(submitted.lease);
			gs.conn = std::move(submitted.conn);
			gs.stream = make_uniq<QueryResultStream<ChunkFormat>>(std::move(submitted.res));
			gs.route = route_to_try;
			gs.attempt = attempt_no;
			gs.deadline_watchdog.Arm(state, gs.conn.get(), gs.deadline_ms);
			gs.prefetched_first_chunk = gs.stream->Fetch();
			if (gs.deadline_watchdog.Triggered() || (gs.deadline_ms > 0 && NowEpochMs() >= gs.deadline_ms)) {
				gs.deadline_watchdog.Reset();
				MarkPooledLeaseUnhealthy(gs.pool_lease);
				gs.stream.reset();
				gs.conn.reset();
				gs.pool_lease.reset();
				return "MESH_DEADLINE: query deadline exceeded";
			}
			if (gs.stream->HasError()) {
				const string stream_err = gs.stream->GetError();
				gs.deadline_watchdog.Reset();
				if (!quack_mesh::IsSlotPreservingRemoteMeshError(stream_err) &&
				    (IsRetryableMeshTransportError(stream_err) ||
				     stream_err.find("Transferred a partial file") != string::npos ||
				     stream_err.find("IO Error") != string::npos)) {
					MarkPooledLeaseUnhealthy(gs.pool_lease);
				}
				gs.stream.reset();
				gs.conn.reset();
				gs.pool_lease.reset();
				return stream_err;
			}
			gs.t_first_ms = NowEpochMs();
			return "";
		} catch (std::exception &ex) {
			const bool hit_deadline =
			    gs.deadline_watchdog.Triggered() || (gs.deadline_ms > 0 && NowEpochMs() >= gs.deadline_ms);
			gs.deadline_watchdog.Reset();
			const string ex_msg = ex.what();
			if (hit_deadline || (!quack_mesh::IsSlotPreservingRemoteMeshError(ex_msg) &&
			                     (IsRetryableMeshTransportError(ex_msg) ||
			                      ex_msg.find("Transferred a partial file") != string::npos ||
			                      ex_msg.find("IO Error") != string::npos))) {
				MarkPooledLeaseUnhealthy(gs.pool_lease);
			}
			gs.stream.reset();
			gs.conn.reset();
			gs.pool_lease.reset();
			if (hit_deadline) {
				return "MESH_DEADLINE: query deadline exceeded";
			}
			return ex_msg;
		}
	};

	string err_msg = try_route(primary_route, 1);
	if (!err_msg.empty()) {
		if (context.IsInterrupted()) {
			gs.closed = true;
			gs.inflight_guard.reset();
			throw InterruptException();
		}
		if (err_msg.find("MESH_DEADLINE") != string::npos ||
		    (gs.deadline_ms > 0 && NowEpochMs() >= gs.deadline_ms)) {
			gs.route = primary_route;
			gs.attempt = 1;
			AbortMeshScanOnDeadline(context, gs, state);
		}
		if (!IsRetryableMeshTransportError(err_msg)) {
			gs.closed = true;
			gs.inflight_guard.reset();
			if (err_msg.find("MESH_SCHEMA_CHANGED") != string::npos) {
				InvalidatePeerCatalogCache(*context.db, gs.remote_node_id);
			}
			const string safe = SanitizeMeshError(err_msg);
			const string final_err = (err_msg.find("Transferred a partial file") != string::npos &&
			                          safe.find("MESH_STREAM_ABORTED") == string::npos)
			                             ? ("MESH_STREAM_ABORTED(" + gs.remote_node_id + "): " + safe)
			                             : safe;
			gs.route = primary_route;
			gs.attempt = 1;
			if (!gs.trace_recorded) {
				gs.trace_recorded = true;
				const string peer_out = primary_route.size() > 1 ? primary_route[1] : "";
				const int64_t t_end = NowEpochMs();
				RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", peer_out, gs.t0_ms, 0, t_end, 0, 0,
				                 final_err, 1, 0);
				std::lock_guard<std::mutex> guard(state.mu);
				state.last_query_info = {gs.qid, gs.remote_node_id, primary_route, 1, 0, 0, t_end - gs.t0_ms,
				                         final_err};
			}
			throw InvalidInputException("%s", final_err);
		}

		const string safe_err = SanitizeMeshError(err_msg);
		const string peer_out = primary_route.size() > 1 ? primary_route[1] : "";
		RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", peer_out, gs.t0_ms, 0, NowEpochMs(), 0, 0,
		                 safe_err, 1, 0);

		vector<string> alt_route;
		if (primary_route.size() >= 2) {
			MarkLinkSuspect(*context.db, state, primary_route[1]);
			alt_route = FindAlternativeRoute(state, gs.remote_node_id, primary_route);
		}
		if (alt_route.empty()) {
			gs.closed = true;
			gs.trace_recorded = true;
			gs.inflight_guard.reset();
			std::lock_guard<std::mutex> guard(state.mu);
			state.last_query_info = {gs.qid, gs.remote_node_id, primary_route, 1, 0, 0, NowEpochMs() - gs.t0_ms,
			                         safe_err};
			throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): %s", gs.remote_node_id, safe_err);
		}

		string alt_err = try_route(alt_route, 2);
		if (!alt_err.empty()) {
			if (context.IsInterrupted()) {
				gs.closed = true;
				gs.inflight_guard.reset();
				throw InterruptException();
			}
			if (alt_err.find("MESH_DEADLINE") != string::npos ||
			    (gs.deadline_ms > 0 && NowEpochMs() >= gs.deadline_ms)) {
				gs.route = alt_route;
				gs.attempt = 2;
				AbortMeshScanOnDeadline(context, gs, state);
			}
			gs.closed = true;
			gs.trace_recorded = true;
			gs.inflight_guard.reset();
			const string safe_alt = SanitizeMeshError(alt_err);
			const string alt_out = alt_route.size() > 1 ? alt_route[1] : "";
			const int64_t t_end = NowEpochMs();
			if (alt_err.find("MESH_SCHEMA_CHANGED") != string::npos) {
				InvalidatePeerCatalogCache(*context.db, gs.remote_node_id);
				RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", alt_out, gs.t0_ms, 0, t_end, 0, 0,
				                 safe_alt, 2, 0);
				{
					std::lock_guard<std::mutex> guard(state.mu);
					state.last_query_info = {gs.qid, gs.remote_node_id, alt_route, 2, 0, 0, t_end - gs.t0_ms, safe_alt};
				}
				throw InvalidInputException("%s", safe_alt);
			}
			if (alt_err.find("Transferred a partial file") != string::npos ||
			    alt_err.find("MESH_STREAM_ABORTED") != string::npos) {
				const string final_alt = (safe_alt.find("MESH_STREAM_ABORTED") == string::npos)
				                             ? ("MESH_STREAM_ABORTED(" + gs.remote_node_id + "): " + safe_alt)
				                             : safe_alt;
				RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", alt_out, gs.t0_ms, 0, t_end, 0, 0,
				                 final_alt, 2, 0);
				{
					std::lock_guard<std::mutex> guard(state.mu);
					state.last_query_info = {gs.qid, gs.remote_node_id, alt_route, 2, 0, 0, t_end - gs.t0_ms,
					                         final_alt};
				}
				throw InvalidInputException("%s", final_alt);
			}
			RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", alt_out, gs.t0_ms, 0, t_end, 0, 0, safe_alt,
			                 2, 0);
			{
				std::lock_guard<std::mutex> guard(state.mu);
				state.last_query_info = {gs.qid, gs.remote_node_id, alt_route, 2, 0, 0, t_end - gs.t0_ms, safe_alt};
			}
			throw InvalidInputException("MESH_OWNER_UNREACHABLE(%s): %s", gs.remote_node_id, safe_alt);
		}
	}

	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.last_query_info = {gs.qid, gs.remote_node_id, gs.route, gs.attempt, 0, 0, NowEpochMs() - gs.t0_ms, ""};
	}
}

void ExecuteMeshStreamChunk(ClientContext &context, MeshScanGlobalState &gs, DataChunk &output) {
	auto &state = GetMeshState(context);
	if (gs.closed || !gs.stream) {
		output.SetCardinalityUnsafe(0);
		return;
	}
	if (context.IsInterrupted()) {
		gs.deadline_watchdog.Reset();
		MarkPooledLeaseUnhealthy(gs.pool_lease);
		if (gs.stream) {
			try {
				gs.stream->Close();
			} catch (...) {
			}
		}
		if (gs.conn) {
			try {
				gs.conn->Interrupt();
			} catch (...) {
			}
		}
		gs.stream.reset();
		gs.conn.reset();
		gs.pool_lease.reset();
		gs.closed = true;
		gs.inflight_guard.reset();
		throw InterruptException();
	}
	if (gs.deadline_watchdog.Triggered() || (gs.deadline_ms > 0 && NowEpochMs() >= gs.deadline_ms)) {
		AbortMeshScanOnDeadline(context, gs, state);
	}

	const string peer_out = gs.route.size() > 1 ? gs.route[1] : "";
	if (!gs.first_chunk_consumed) {
		gs.first_chunk_consumed = true;
		gs.current_chunk = std::move(gs.prefetched_first_chunk);
	} else {
		try {
			gs.current_chunk = gs.stream->Fetch();
			if (gs.stream->HasError()) {
				gs.stream->GetErrorObject().Throw();
			}
		} catch (std::exception &ex) {
			if (gs.deadline_watchdog.Triggered() || (gs.deadline_ms > 0 && NowEpochMs() >= gs.deadline_ms)) {
				AbortMeshScanOnDeadline(context, gs, state);
			}
			gs.deadline_watchdog.Reset();
			const string msg = SanitizeMeshError(ex.what());
			if (!quack_mesh::IsSlotPreservingRemoteMeshError(msg) &&
			    (IsRetryableMeshTransportError(msg) || msg.find("Transferred a partial file") != string::npos ||
			     msg.find("IO Error") != string::npos)) {
				MarkPooledLeaseUnhealthy(gs.pool_lease);
			}
			gs.stream.reset();
			gs.conn.reset();
			gs.pool_lease.reset();
			gs.closed = true;
			gs.inflight_guard.reset();
			if (msg.find("MESH_DEADLINE") != string::npos) {
				AbortMeshScanOnDeadline(context, gs, state);
			}
			if (msg.find("MESH_SCHEMA_CHANGED") != string::npos) {
				InvalidatePeerCatalogCache(*context.db, gs.remote_node_id);
				throw InvalidInputException("%s", msg);
			}
			const bool is_query_err = msg.find("MESH_QUERY_ERROR") != string::npos ||
			                          msg.find("MESH_AUTHZ_DENIED") != string::npos ||
			                          msg.find("MESH_AUTHN_FAILED") != string::npos ||
			                          msg.find("MESH_REVOKED") != string::npos;
			const string err_out = (!is_query_err &&
			                        (gs.total_rows > 0 || msg.find("Transferred a partial file") != string::npos) &&
			                        msg.find("MESH_STREAM_ABORTED") == string::npos)
			                           ? ("MESH_STREAM_ABORTED(" + gs.remote_node_id + "): " + msg)
			                           : msg;
			gs.trace_recorded = true;
			RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", peer_out, gs.t0_ms, gs.t_first_ms,
			                 NowEpochMs(), gs.total_rows, gs.total_bytes, err_out, gs.attempt, 0);
			{
				std::lock_guard<std::mutex> guard(state.mu);
				state.last_query_info = {gs.qid,       gs.remote_node_id, gs.route, gs.attempt, gs.total_rows,
				                         gs.total_bytes, NowEpochMs() - gs.t0_ms, err_out};
			}
			throw InvalidInputException("%s", err_out);
		}
	}

	if (gs.deadline_watchdog.Triggered() || (gs.deadline_ms > 0 && NowEpochMs() >= gs.deadline_ms)) {
		AbortMeshScanOnDeadline(context, gs, state);
	}

	if (!gs.current_chunk || gs.current_chunk->size() == 0) {
		gs.deadline_watchdog.Reset();
		gs.stream.reset();
		gs.conn.reset();
		gs.pool_lease.reset();
		gs.closed = true;
		gs.inflight_guard.reset();
		output.SetCardinalityUnsafe(0);
		if (!gs.trace_recorded) {
			gs.trace_recorded = true;
			const int64_t t_end = NowEpochMs();
			RecordTraceLocal(*context.db, state, gs.qid, "coordinator", "", peer_out, gs.t0_ms, gs.t_first_ms, t_end,
			                 gs.total_rows, gs.total_bytes, "", gs.attempt, 0);
			std::lock_guard<std::mutex> guard(state.mu);
			state.last_query_info = {gs.qid,       gs.remote_node_id, gs.route, gs.attempt, gs.total_rows,
			                         gs.total_bytes, t_end - gs.t0_ms, ""};
		}
		return;
	}

	// The reply comes from another node: fail closed if its shape is not the planned one, because downstream operators
	// would otherwise read vectors that were never written.
	const idx_t count = gs.current_chunk->size();
	if (gs.current_chunk->ColumnCount() != output.ColumnCount() || count > STANDARD_VECTOR_SIZE) {
		throw InvalidInputException("MESH_MALFORMED: '%s' returned a result chunk of %llu columns and %llu rows, "
		                            "expected %llu columns",
		                            gs.remote_node_id, gs.current_chunk->ColumnCount(), count, output.ColumnCount());
	}
	gs.total_rows += static_cast<int64_t>(count);
	gs.total_bytes += static_cast<int64_t>(gs.current_chunk->GetAllocationSize());
	for (idx_t c = 0; c < output.ColumnCount(); ++c) {
		auto &src = gs.current_chunk->data[c];
		auto &dst = output.data[c];
		if (src.GetType() == dst.GetType()) {
			dst.Reference(src);
		} else {
			VectorOperations::Cast(context, src, dst, count);
		}
	}
	output.SetCardinalityUnsafe(count);
}

unique_ptr<GlobalTableFunctionState> MeshScanInitGlobal(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<MeshScanBindData>();
	auto gs = make_uniq<MeshScanGlobalState>();

	vector<column_t> projected;
	if (!input.projection_ids.empty()) {
		projected.reserve(input.projection_ids.size());
		for (idx_t p : input.projection_ids) {
			projected.push_back(input.column_ids[p]);
		}
	} else {
		projected = input.column_ids;
	}

	string select_list;
	if (projected.empty()) {
		select_list = "TRUE";
	} else {
		for (size_t i = 0; i < projected.size(); ++i) {
			if (i > 0) {
				select_list += ", ";
			}
			const auto col_id = projected[i];
			if (col_id == COLUMN_IDENTIFIER_EMPTY) {
				select_list += "TRUE";
			} else if (col_id == COLUMN_IDENTIFIER_ROW_ID) {
				select_list += "rowid::BIGINT AS rowid";
			} else if (col_id < bind.column_names.size()) {
				select_list += QuoteMeshSqlIdentifier(bind.column_names[col_id]);
			} else {
				throw InternalException("MeshScanInitGlobal: column index %llu out of range",
				                        static_cast<unsigned long long>(col_id));
			}
		}
	}

	string sql = "SELECT " + select_list + " FROM " + QuoteMeshSqlIdentifier(bind.schema_name) + "." +
	             QuoteMeshSqlIdentifier(bind.table_name);
	if (!bind.pushed_where_clauses.empty()) {
		sql += " WHERE ";
		for (size_t i = 0; i < bind.pushed_where_clauses.size(); ++i) {
			if (i > 0) {
				sql += " AND ";
			}
			sql += bind.pushed_where_clauses[i];
		}
	}

	Json sh_spec = Json::object();
	sh_spec[bind.schema_name + "." + bind.table_name] = bind.schema_hash;

	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException("MESH_NOT_READY: local node is not initialized (run CALL mesh_up)");
	}
	gs->db = context.db.get();
	gs->mesh_state = &state;
	gs->remote_node_id = bind.remote_node_id;
	gs->prepared_sql = std::move(sql);
	gs->schema_hash_spec = sh_spec.dump();
	gs->principal_token = GetMeshConfigString(context, "mesh_principal_token", "");
	gs->session_tz = GetMeshConfigString(context, "TimeZone", "");
	gs->remote_tx_id = GetActiveRemoteTxIdForNode(context, bind.remote_node_id);
	gs->pool_size = GetMeshConfigUInt64(context, "mesh_pool_size_per_peer", 4);
	gs->max_inflight = GetMeshConfigUInt64(context, "mesh_max_inflight", 256);
	gs->query_timeout_ms = GetMeshQueryTimeoutMs(context);
	gs->qid = GenerateQid();
	gs->t0_ms = NowEpochMs();
	gs->deadline_ms = gs->t0_ms + gs->query_timeout_ms;
	return std::move(gs);
}

void MeshScanExecute(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	auto &gs = data.global_state->Cast<MeshScanGlobalState>();
	if (!gs.started && !gs.closed) {
		EnsureMeshStreamStarted(context, gs, gs.prepared_sql, gs.schema_hash_spec, nullptr, "");
	}
	ExecuteMeshStreamChunk(context, gs, output);
}

unique_ptr<GlobalTableFunctionState> MeshFragmentScanInitGlobal(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<MeshFragmentScanBindData>();
	auto gs = make_uniq<MeshScanGlobalState>();
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException("MESH_NOT_READY: local node is not initialized (run CALL mesh_up)");
	}
	gs->db = context.db.get();
	gs->mesh_state = &state;
	gs->remote_node_id = bind.remote_node_id;
	gs->principal_token = GetMeshConfigString(context, "mesh_principal_token", "");
	gs->session_tz = GetMeshConfigString(context, "TimeZone", "");
	gs->remote_tx_id = GetActiveRemoteTxIdForNode(context, bind.remote_node_id);
	gs->pool_size = GetMeshConfigUInt64(context, "mesh_pool_size_per_peer", 4);
	gs->max_inflight = GetMeshConfigUInt64(context, "mesh_max_inflight", 256);
	gs->query_timeout_ms = GetMeshQueryTimeoutMs(context);
	gs->qid = GenerateQid();
	gs->t0_ms = NowEpochMs();
	gs->deadline_ms = gs->t0_ms + gs->query_timeout_ms;
	if (bind.semi_join_state) {
		auto cleanup = context.registered_state->GetOrCreate<MeshSemiJoinCleanupState>("quack_mesh_sj_cleanup");
		cleanup->Register(bind.semi_join_state);
	}
	return std::move(gs);
}

void MeshFragmentScanExecute(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	const auto &bind = data.bind_data->Cast<MeshFragmentScanBindData>();
	auto &gs = data.global_state->Cast<MeshScanGlobalState>();
	if (!gs.started && !gs.closed) {
		EnsureMeshStreamStarted(context, gs, bind.sql, bind.schema_hash_spec, bind.semi_join_state,
		                        bind.semi_join_probe_col_sql);
	}
	ExecuteMeshStreamChunk(context, gs, output);
}

InsertionOrderPreservingMap<string> MeshFragmentScanToString(TableFunctionToStringInput &input) {
	InsertionOrderPreservingMap<string> result;
	if (!input.bind_data) {
		return result;
	}
	const auto &bind = input.bind_data->Cast<MeshFragmentScanBindData>();
	result["MeshFragmentScan"] = bind.remote_node_id;
	result["owner"] = bind.remote_node_id;
	result["strategy"] = quack_mesh::FragmentExecStrategyToString(bind.strategy);
	result["est_rows"] = std::to_string(bind.est_rows);
	result["est_bytes"] = std::to_string(bind.est_bytes);
	string shown_sql = bind.sql;
	if (bind.semi_join_state && !bind.semi_join_probe_col_sql.empty()) {
		if (bind.semi_join_state->planned_strategy == quack_mesh::JoinStrategy::BLOOM_SEMI_JOIN) {
			shown_sql += " [semi_join: mesh_bloom_contains(<bloom>, " + bind.semi_join_probe_col_sql + ")]";
		} else {
			shown_sql += " [semi_join: " + bind.semi_join_probe_col_sql + " IN (<keys>)]";
		}
	}
	result["sql"] = shown_sql;
	return result;
}

// ---------------------------------------------------------------------------
// W1: MeshParallelUnionScan TableFunction (+ W5 Opt-In mesh_partial_results)
// ---------------------------------------------------------------------------

struct MeshParallelUnionGlobalState : public GlobalTableFunctionState {
	idx_t MaxThreads() const override {
		return max_threads;
	}

	idx_t max_threads = 1;
	DatabaseInstance *db = nullptr;
	MeshInstanceState *mesh_state = nullptr;
	string principal_token;
	string session_tz;
	std::unordered_map<string, string> node_tx_ids;
	uint64_t pool_size = 4;
	uint64_t max_inflight = 256;
	int64_t query_timeout_ms = 60000;
	int64_t deadline_ms = 0;
	bool partial_results = false;
	optional_idx limit;

	std::atomic<idx_t> next_branch{0};
	std::atomic<idx_t> total_emitted_rows{0};
	std::atomic<bool> limit_reached{false};
};

struct MeshParallelUnionLocalState : public LocalTableFunctionState {
	~MeshParallelUnionLocalState() override {
		active_scan.reset();
	}

	unique_ptr<MeshScanGlobalState> active_scan;
};

unique_ptr<GlobalTableFunctionState> MeshParallelUnionScanInitGlobal(ClientContext &context,
                                                                     TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<MeshParallelUnionScanBindData>();
	auto gs = make_uniq<MeshParallelUnionGlobalState>();
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException("MESH_NOT_READY: local node is not initialized (run CALL mesh_up)");
	}
	gs->db = context.db.get();
	gs->mesh_state = &state;
	gs->principal_token = GetMeshConfigString(context, "mesh_principal_token", "");
	gs->session_tz = GetMeshConfigString(context, "TimeZone", "");
	gs->pool_size = GetMeshConfigUInt64(context, "mesh_pool_size_per_peer", 4);
	gs->max_inflight = GetMeshConfigUInt64(context, "mesh_max_inflight", 256);
	gs->query_timeout_ms = GetMeshQueryTimeoutMs(context);
	gs->deadline_ms = NowEpochMs() + gs->query_timeout_ms;
	gs->partial_results = GetMeshConfigBool(context, "mesh_partial_results", false);
	gs->limit = bind.limit;
	if (gs->limit.IsValid() && gs->limit.GetIndex() == 0) {
		gs->limit_reached.store(true, std::memory_order_release);
	}

	const idx_t db_threads = std::max<idx_t>(1, NumericCast<idx_t>(TaskScheduler::GetScheduler(*context.db).NumberOfThreads()));
	const idx_t max_concurrency =
	    std::max<idx_t>(1, NumericCast<idx_t>(GetMeshConfigUInt64(context, "mesh_parallel_union_max_concurrency", 8)));
	gs->max_threads =
	    bind.branches.empty() ? 1 : std::max<idx_t>(1, std::min<idx_t>({bind.branches.size(), max_concurrency, db_threads}));

	// Snapshot active remote tx IDs per branch owner on the main thread before parallel execution.
	for (const auto &br : bind.branches) {
		if (!br.remote_node_id.empty() && gs->node_tx_ids.find(br.remote_node_id) == gs->node_tx_ids.end()) {
			const string tx_id = GetActiveRemoteTxIdForNode(context, br.remote_node_id);
			if (!tx_id.empty()) {
				gs->node_tx_ids[br.remote_node_id] = tx_id;
			}
		}
	}

	std::unordered_set<const MeshSemiJoinState *> registered_sjs;
	for (const auto &br : bind.branches) {
		if (br.semi_join_state && registered_sjs.insert(br.semi_join_state.get()).second) {
			auto cleanup = context.registered_state->GetOrCreate<MeshSemiJoinCleanupState>("quack_mesh_sj_cleanup");
			cleanup->Register(br.semi_join_state);
		}
	}
	return std::move(gs);
}

unique_ptr<LocalTableFunctionState> MeshParallelUnionScanInitLocal(ExecutionContext &, TableFunctionInitInput &,
                                                                   GlobalTableFunctionState *) {
	return make_uniq<MeshParallelUnionLocalState>();
}

void MeshParallelUnionScanExecute(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	const auto &bind = data.bind_data->Cast<MeshParallelUnionScanBindData>();
	auto &gs = data.global_state->Cast<MeshParallelUnionGlobalState>();
	auto &ls = data.local_state->Cast<MeshParallelUnionLocalState>();

	while (true) {
		if (context.IsInterrupted()) {
			ls.active_scan.reset();
			throw InterruptException();
		}
		if (gs.limit.IsValid() && gs.limit_reached.load(std::memory_order_acquire)) {
			ls.active_scan.reset();
			output.SetCardinalityUnsafe(0);
			return;
		}

		if (!ls.active_scan || ls.active_scan->closed) {
			ls.active_scan.reset();
			if (gs.limit.IsValid() && gs.limit_reached.load(std::memory_order_acquire)) {
				output.SetCardinalityUnsafe(0);
				return;
			}
			const idx_t bidx = gs.next_branch.fetch_add(1, std::memory_order_acq_rel);
			if (bidx >= bind.branches.size()) {
				output.SetCardinalityUnsafe(0);
				return;
			}
			const auto &branch = bind.branches[bidx];
			auto scan = make_uniq<MeshScanGlobalState>();
			scan->db = gs.db;
			scan->mesh_state = gs.mesh_state;
			scan->remote_node_id = branch.remote_node_id;
			scan->principal_token = gs.principal_token;
			scan->session_tz = gs.session_tz;
			if (auto tx_it = gs.node_tx_ids.find(branch.remote_node_id); tx_it != gs.node_tx_ids.end()) {
				scan->remote_tx_id = tx_it->second;
			}
			scan->pool_size = gs.pool_size;
			scan->max_inflight = gs.max_inflight;
			scan->query_timeout_ms = gs.query_timeout_ms;
			scan->qid = GenerateQid();
			scan->t0_ms = NowEpochMs();
			scan->deadline_ms = gs.deadline_ms;

			try {
				EnsureMeshStreamStarted(context, *scan, branch.sql, branch.schema_hash_spec, branch.semi_join_state,
				                        branch.semi_join_probe_col_sql);
			} catch (std::exception &ex) {
				if (context.IsInterrupted()) {
					throw InterruptException();
				}
				const string msg = ex.what();
				if (gs.partial_results && IsPartialResultsSkippableError(msg)) {
					if (!scan->trace_recorded && gs.db && gs.mesh_state) {
						scan->trace_recorded = true;
						const string peer_out = scan->route.size() > 1 ? scan->route[1] : branch.remote_node_id;
						RecordTraceLocal(*gs.db, *gs.mesh_state, scan->qid, "coordinator", "", peer_out, scan->t0_ms, 0,
						                 NowEpochMs(), 0, 0, SanitizeMeshError(msg), scan->attempt, 0);
					}
					scan.reset();
					continue;
				}
				throw;
			}

			if (scan->closed) {
				// Empty semi-join build side short-circuited cleanly with 0 RPCs.
				scan.reset();
				continue;
			}
			ls.active_scan = std::move(scan);
		}

		ExecuteMeshStreamChunk(context, *ls.active_scan, output);
		if (output.size() == 0) {
			ls.active_scan.reset();
			continue;
		}

		if (gs.limit.IsValid()) {
			const idx_t lim = gs.limit.GetIndex();
			const idx_t chunk_rows = output.size();
			const idx_t prev = gs.total_emitted_rows.fetch_add(chunk_rows, std::memory_order_acq_rel);
			if (prev >= lim) {
				gs.limit_reached.store(true, std::memory_order_release);
				ls.active_scan.reset();
				output.SetCardinalityUnsafe(0);
				return;
			}
			const idx_t allowed = lim - prev;
			if (chunk_rows > allowed) {
				output.SetCardinalityUnsafe(allowed);
				gs.limit_reached.store(true, std::memory_order_release);
				ls.active_scan.reset();
			} else if (prev + chunk_rows >= lim) {
				gs.limit_reached.store(true, std::memory_order_release);
				ls.active_scan.reset();
			}
		}
		return;
	}
}

InsertionOrderPreservingMap<string> MeshParallelUnionScanToString(TableFunctionToStringInput &input) {
	InsertionOrderPreservingMap<string> result;
	if (!input.bind_data) {
		return result;
	}
	const auto &bind = input.bind_data->Cast<MeshParallelUnionScanBindData>();
	result["MeshParallelUnionScan"] = std::to_string(bind.branches.size()) + " branches";
	result["branches"] = std::to_string(bind.branches.size());
	if (bind.limit.IsValid()) {
		result["limit"] = std::to_string(bind.limit.GetIndex());
	}
	string owners;
	string sqls;
	for (size_t i = 0; i < bind.branches.size(); ++i) {
		if (i > 0) {
			owners += ", ";
			sqls += " | ";
		}
		owners += bind.branches[i].remote_node_id;
		string bsql = bind.branches[i].sql;
		if (bind.branches[i].semi_join_state && !bind.branches[i].semi_join_probe_col_sql.empty()) {
			if (bind.branches[i].semi_join_state->planned_strategy == quack_mesh::JoinStrategy::BLOOM_SEMI_JOIN) {
				bsql += " [semi_join: mesh_bloom_contains(<bloom>, " + bind.branches[i].semi_join_probe_col_sql + ")]";
			} else {
				bsql += " [semi_join: " + bind.branches[i].semi_join_probe_col_sql + " IN (<keys>)]";
			}
		}
		sqls += "[" + bind.branches[i].remote_node_id + "] " + bsql;
	}
	result["owners"] = std::move(owners);
	result["sql"] = std::move(sqls);
	return result;
}

unique_ptr<FunctionData> MeshParallelUnionScanSqlBind(ClientContext &context, TableFunctionBindInput &input,
                                                      vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto &state = GetMeshState(context);
	if (!state.initialized) {
		throw InvalidInputException("MESH_NOT_READY: local node is not initialized (run CALL mesh_up)");
	}
	if (input.inputs.size() < 2 || input.inputs[0].IsNull() || input.inputs[1].IsNull()) {
		throw InvalidInputException("mesh_parallel_union_scan: owners and sqls arrays are required");
	}
	const auto &owners_vals = ListValue::GetChildren(input.inputs[0]);
	const auto &sqls_vals = ListValue::GetChildren(input.inputs[1]);
	if (owners_vals.empty() || owners_vals.size() != sqls_vals.size()) {
		throw InvalidInputException("mesh_parallel_union_scan: owners and sqls must be non-empty arrays of equal length");
	}

	auto bind = make_uniq<MeshParallelUnionScanBindData>();
	auto lim_it = input.named_parameters.find(Identifier("row_limit"));
	if (lim_it != input.named_parameters.end() && !lim_it->second.IsNull()) {
		const int64_t lim = lim_it->second.GetValue<int64_t>();
		if (lim < 0) {
			throw InvalidInputException("mesh_parallel_union_scan: row_limit must be non-negative");
		}
		bind->limit = static_cast<idx_t>(lim);
	}

	string self_id;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		self_id = state.node_id;
	}

	bool schema_bound = false;
	for (size_t i = 0; i < owners_vals.size(); ++i) {
		if (owners_vals[i].IsNull() || sqls_vals[i].IsNull()) {
			throw InvalidInputException("mesh_parallel_union_scan: owners and sqls elements cannot be NULL");
		}
		MeshFragmentScanBindData br;
		br.remote_node_id = owners_vals[i].ToString();
		br.sql = sqls_vals[i].ToString();
		if (!schema_bound && br.remote_node_id == self_id) {
			Connection prep_conn(*context.db);
			InvokeMeshHostConnectionMarker(state, prep_conn);
			auto prep = prep_conn.Prepare(br.sql);
			if (!prep->HasError()) {
				return_types = prep->GetTypes();
				names.clear();
				for (const auto &cn : prep->GetNames()) {
					names.emplace_back(cn);
					bind->column_names.push_back(cn.GetIdentifierName());
				}
				bind->column_types = return_types;
				schema_bound = true;
			}
		}
		bind->branches.push_back(std::move(br));
	}
	if (!schema_bound) {
		// Fall back to preparing the first branch SQL locally to derive output schema.
		Connection prep_conn(*context.db);
		InvokeMeshHostConnectionMarker(state, prep_conn);
		auto prep = prep_conn.Prepare(bind->branches[0].sql);
		if (prep->HasError()) {
			throw InvalidInputException("mesh_parallel_union_scan: failed to infer output schema: %s", prep->GetError());
		}
		return_types = prep->GetTypes();
		names.clear();
		for (const auto &cn : prep->GetNames()) {
			names.emplace_back(cn);
			bind->column_names.push_back(cn.GetIdentifierName());
		}
		bind->column_types = return_types;
	}
	for (auto &br : bind->branches) {
		br.column_names = bind->column_names;
		br.column_types = bind->column_types;
	}
	return std::move(bind);
}

TableFunction CreateMeshFragmentScanFunction() {
	TableFunction fn("mesh_fragment_scan", {}, MeshScanExecute, nullptr, MeshScanInitGlobal);
	fn.projection_pushdown = true;
	fn.filter_pushdown = false;
	// OPT-7: Leave LogicalFilter above LogicalGet during FilterPushdown so StatisticsPropagator
	// can evaluate zone-map min/max pruning via fn.statistics -> MeshTableEntry::GetStatistics
	// before MeshOptimizerFun collapses surviving filters into MeshFragmentScan.
	fn.pushdown_complex_filter = nullptr;
	fn.statistics = [](ClientContext &context, const FunctionData *bind_data_p,
	                   column_t column_index) -> unique_ptr<BaseStatistics> {
		if (!bind_data_p) {
			return nullptr;
		}
		const auto &bind = bind_data_p->Cast<MeshScanBindData>();
		if (!bind.table_entry) {
			return nullptr;
		}
		if (!GetActiveRemoteTxIdForNode(context, bind.remote_node_id).empty()) {
			return nullptr;
		}
		return const_cast<TableCatalogEntry *>(bind.table_entry.get())->GetStatistics(context, column_index);
	};
	fn.cardinality = [](ClientContext &context, const FunctionData *bind_data_p) -> unique_ptr<NodeStatistics> {
		if (!bind_data_p) {
			return nullptr;
		}
		const auto &bind = bind_data_p->Cast<MeshScanBindData>();
		if (!bind.table_entry) {
			return nullptr;
		}
		if (!GetActiveRemoteTxIdForNode(context, bind.remote_node_id).empty()) {
			return nullptr;
		}
		auto &mcat = const_cast<Catalog &>(bind.table_entry->catalog).Cast<MeshCatalog>();
		quack_mesh::TableStats ts;
		if (!mcat.GetTableStats(context, bind.schema_name, bind.table_name, ts) || !ts.stats_known) {
			return nullptr;
		}
		return make_uniq<NodeStatistics>(ts.row_count, ts.row_count);
	};
	fn.get_table_entry = [](optional_ptr<const FunctionData> bind_data_p) -> optional_ptr<TableCatalogEntry> {
		if (!bind_data_p) {
			return nullptr;
		}
		return bind_data_p->Cast<MeshScanBindData>().table_entry;
	};
	return fn;
}

// ---------------------------------------------------------------------------
// PhysicalMeshWrite (Single-owner INSERT / UPDATE / DELETE / CTAS + Staging)
// ---------------------------------------------------------------------------

enum class MeshWriteOpKind { INSERT, UPDATE, DELETE, CTAS };

struct MeshWriteGlobalState : public GlobalSinkState {
	explicit MeshWriteGlobalState(ClientContext &context, const vector<LogicalType> &input_types)
	    : collection(context, input_types) {
	}
	mutex lock;
	ColumnDataCollection collection;
	idx_t total_rows = 0;
};

struct MeshWriteSourceState : public GlobalSourceState {
	bool returned = false;
};

string MakeSchemaHashJson(const string &schema_name, const string &table_name, const string &schema_hash) {
	if (schema_hash.empty()) {
		return "";
	}
	Json j = Json::object();
	j[schema_name + "." + table_name] = schema_hash;
	return j.dump();
}

void ExecuteAtomicMeshWrites(DatabaseInstance &db, MeshInstanceState &state, const vector<PendingMeshWrite> &writes,
                             int64_t timeout_ms = 60000) {
	if (writes.empty()) {
		return;
	}
	const string &target = writes[0].target_node;
	bool single_target = true;
	vector<PendingMeshWrite> stage_writes;
	vector<PendingMeshWrite> commit_writes;
	vector<string> stage_qids;
	std::unordered_set<string> stage_qid_set;
	for (const auto &w : writes) {
		if (w.target_node != target) {
			single_target = false;
			break;
		}
		if (w.kind == quack_mesh::EnvelopeKind::WRITE_STAGE) {
			stage_writes.push_back(w);
			if (stage_qid_set.insert(w.qid).second) {
				stage_qids.push_back(w.qid);
			}
		} else {
			commit_writes.push_back(w);
		}
	}

	if (single_target && !commit_writes.empty()) {
		// BUG-10 F3: When an explicit tx mixes staged writes (WRITE_STAGE/WRITE_COMMIT) with plain WRITEs
		// (or multiple staged writes), stage all batches first and execute ALL final WRITE / WRITE_COMMIT
		// statements in ONE single atomic remote transaction so any failure rolls back the entire tx!
		string commit_qid = stage_qids.empty() ? commit_writes[0].qid : stage_qids[0];
		int64_t commit_batch = stage_qids.empty() ? commit_writes[0].batch : -1;
		quack_mesh::EnvelopeKind commit_kind =
		    stage_qids.empty() ? quack_mesh::EnvelopeKind::WRITE : quack_mesh::EnvelopeKind::WRITE_COMMIT;

		if (stage_qids.size() > 1) {
			// Rewrite secondary stage table names to q_<sanitized(commit_qid)>_s<idx> so a single WRITE_COMMIT
			// envelope is authorized to read and drop all staged tables atomically.
			const string base_sanitized = SanitizeIdentifierSuffix(commit_qid);
			for (size_t idx = 1; idx < stage_qids.size(); ++idx) {
				const string old_qid = stage_qids[idx];
				const string new_stage_qid = commit_qid + "_s" + std::to_string(idx);
				const string old_tbl = "q_" + SanitizeIdentifierSuffix(old_qid);
				const string new_tbl = "q_" + base_sanitized + "_s" + std::to_string(idx);
				for (auto &sw : stage_writes) {
					if (sw.qid == old_qid) {
						sw.qid = new_stage_qid;
						sw.sql = StringUtil::Replace(sw.sql, old_tbl, new_tbl);
					}
				}
				for (auto &cw : commit_writes) {
					if (cw.qid == old_qid) {
						cw.sql = StringUtil::Replace(cw.sql, old_tbl, new_tbl);
					}
				}
			}
		}

		size_t total_commit_bytes = 0;
		for (const auto &cw : commit_writes) {
			total_commit_bytes += cw.sql.size() + 2;
		}
		constexpr size_t kMaxAtomicCommitSqlBytes = 10ULL * 1024ULL * 1024ULL;
		if (commit_writes.size() == 1 || total_commit_bytes <= kMaxAtomicCommitSqlBytes) {
			for (const auto &sw : stage_writes) {
				ExecuteMeshEnvelope(db, state, sw.target_node, sw.kind, sw.sql, sw.schema_hash, sw.qid, sw.batch,
				                    timeout_ms);
			}
			string combined_sql;
			combined_sql.reserve(total_commit_bytes);
			Json merged_sh = Json::object();
			for (size_t i = 0; i < commit_writes.size(); ++i) {
				if (i > 0) {
					combined_sql += "; ";
				}
				combined_sql += commit_writes[i].sql;
				if (!commit_writes[i].schema_hash.empty()) {
					Json j = Json::parse(commit_writes[i].schema_hash, nullptr, false);
					if (j.is_object()) {
						for (auto it = j.begin(); it != j.end(); ++it) {
							merged_sh[it.key()] = it.value();
						}
					}
				}
			}
			const string sh_spec = merged_sh.empty() ? "" : merged_sh.dump();
			ExecuteMeshEnvelope(db, state, target, commit_kind, combined_sql, sh_spec, commit_qid, commit_batch,
			                    timeout_ms);
			return;
		}
	}

	for (const auto &w : writes) {
		ExecuteMeshEnvelope(db, state, w.target_node, w.kind, w.sql, w.schema_hash, w.qid, w.batch, timeout_ms);
	}
}

bool IsDeterministicTxBeginRejection(const string &msg) {
	return msg.find("MESH_WRITE_DENIED") != string::npos || msg.find("MESH_AUTHZ_DENIED") != string::npos ||
	       msg.find("MESH_AUTHN_FAILED") != string::npos || msg.find("MESH_OVERLOADED") != string::npos ||
	       msg.find("MESH_REVOKED") != string::npos || msg.find("MESH_MULTI_NODE_WRITE") != string::npos ||
	       msg.find("MESH_MALFORMED") != string::npos || msg.find("MESH_BAD_SIGNATURE") != string::npos;
}

bool IsAmbiguousCommitError(const string &msg) {
	// R3-3: Explicit MESH_COMMIT_UNKNOWN always takes precedence over any wrapped tags.
	if (msg.find("MESH_COMMIT_UNKNOWN") != string::npos) {
		return true;
	}
	// L10 + F1: Fail closed to MESH_COMMIT_UNKNOWN unless the error is a deterministic,
	// owner-level transaction rejection proving COMMIT did not apply. Excludes MESH_NOT_READY /
	// MESH_REVOKED / MESH_AUTHN_FAILED so a pooled resend or ephemeral fallback after a dropped
	// connection cannot mask ambiguity from attempt 1.
	if (msg.find("MESH_WRITE_ERROR") != string::npos || msg.find("MESH_TX_MANIFEST_MISMATCH") != string::npos ||
	    msg.find("MESH_TX_NOT_FOUND") != string::npos || msg.find("MESH_TX_EXPIRED") != string::npos ||
	    msg.find("MESH_TX_ABORTED") != string::npos || msg.find("MESH_TX_BUSY") != string::npos ||
	    msg.find("MESH_AUTHZ_DENIED") != string::npos || msg.find("MESH_WRITE_DENIED") != string::npos ||
	    msg.find("MESH_SCHEMA_CHANGED") != string::npos || msg.find("MESH_BAD_SIGNATURE") != string::npos ||
	    msg.find("MESH_MALFORMED") != string::npos || msg.find("MESH_MISROUTED") != string::npos ||
	    msg.find("MESH_LOOP") != string::npos || msg.find("MESH_TTL_EXCEEDED") != string::npos ||
	    msg.find("MESH_OVERLOADED") != string::npos || msg.find("MESH_MULTI_NODE_WRITE") != string::npos) {
		return false;
	}
	return true;
}

/// H5 + M5 + M9 + M12: Lazily opens the owner-side leased DuckDB transaction at EXECUTION start
/// (NEVER during EXPLAIN / PREPARE planning!) BEFORE a DML statement's child scan executes so both
/// read and write share one MVCC snapshot, sends the actual target write operation/table intent in
/// TX_BEGIN for OAuth policy checks (M9), and sends best-effort TX_ROLLBACK on ambiguous TX_BEGIN failure.
MeshTransaction *EnsureRemoteTxOpen(ClientContext &context, MeshCatalog &catalog, const string &write_intent_sql = "") {
	if (context.transaction.IsAutoCommit()) {
		return nullptr;
	}
	const string &target_node = catalog.remote_node_id;
	auto &meta = MetaTransaction::Get(context);
	for (auto &db_ref : meta.OpenedTransactions()) {
		auto &adb = db_ref.get();
		if (adb.GetCatalog().GetCatalogType() == "mesh") {
			auto other_opt = meta.TryGetTransaction(adb);
			if (other_opt) {
				auto &other_tx = other_opt->Cast<MeshTransaction>();
				if (other_tx.remote_tx_open && other_tx.remote_tx_node != target_node) {
					throw InvalidInputException(
					    "MESH_MULTI_NODE_WRITE: transaction already opened remote write transaction on '%s', "
					    "cannot also write to '%s'",
					    other_tx.remote_tx_node, target_node);
				}
			}
		}
	}

	auto &tx = Transaction::Get(context, catalog).Cast<MeshTransaction>();
	if (tx.remote_tx_open && tx.remote_tx_node != target_node) {
		throw InvalidInputException(
		    "MESH_MULTI_NODE_WRITE: transaction already opened remote write transaction on '%s', "
		    "cannot also write to '%s'",
		    tx.remote_tx_node, target_node);
	}

	const int64_t timeout_ms = GetMeshQueryTimeoutMs(context);
	const string principal_token = GetMeshConfigString(context, "mesh_principal_token", "");
	const string session_tz = GetMeshConfigString(context, "TimeZone", "");
	tx.db = context.db.get();
	tx.principal_token = principal_token;
	tx.session_tz = session_tz;
	tx.query_timeout_ms = timeout_ms;

	if (tx.remote_tx_open) {
		return &tx;
	}

	auto &state = GetMeshState(context);
	const string new_tx_id = GenerateQid();
	const int64_t tx_timeout_ms =
	    std::clamp<int64_t>(GetMeshConfigInt64(context, "mesh_tx_timeout_ms", 60000), 1000, 600000);
	Json tx_opts = Json::object();
	tx_opts["lease_timeout_ms"] = tx_timeout_ms;
	if (!write_intent_sql.empty()) {
		tx_opts["write_intent_sql"] = write_intent_sql;
	}

	ScopedMeshPrincipalToken principal_scope(principal_token);
	ScopedMeshSessionTimeZone tz_scope(session_tz);
	ScopedMeshPoolSize pool_scope(GetMeshConfigUInt64(context, "mesh_pool_size_per_peer", 4));
	ScopedMeshTxId begin_scope(new_tx_id);
	try {
		ExecuteMeshEnvelope(*context.db, state, target_node, quack_mesh::EnvelopeKind::TX_BEGIN, tx_opts.dump(), "",
		                    GenerateQid(), 0, timeout_ms);
	} catch (std::exception &ex) {
		const string err_msg = ex.what();
		// M12: If TX_BEGIN failed with an ambiguous timeout/transport error, send best-effort
		// TX_ROLLBACK so any late-arriving TX_BEGIN is rolled back or tombstoned on the owner.
		if (!IsDeterministicTxBeginRejection(err_msg)) {
			try {
				ExecuteMeshEnvelope(*context.db, state, target_node, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "",
				                    GenerateQid(), 0, std::min<int64_t>(timeout_ms, 5000));
			} catch (...) {
			}
		}
		throw;
	}
	tx.remote_tx_id = new_tx_id;
	tx.remote_tx_node = target_node;
	tx.remote_tx_open = true;
	return &tx;
}

void ExecuteOrQueueMeshWrites(ClientContext &context, MeshCatalog &catalog, vector<PendingMeshWrite> &writes) {
	if (writes.empty()) {
		return;
	}
	auto &state = GetMeshState(context);
	const int64_t timeout_ms = GetMeshQueryTimeoutMs(context);
	const string principal_token = GetMeshConfigString(context, "mesh_principal_token", "");
	const string session_tz = GetMeshConfigString(context, "TimeZone", "");
	ScopedMeshPrincipalToken principal_scope(principal_token);
	ScopedMeshSessionTimeZone tz_scope(session_tz);
	ScopedMeshPoolSize pool_scope(GetMeshConfigUInt64(context, "mesh_pool_size_per_peer", 4));

	if (!context.transaction.IsAutoCommit()) {
		const string &target_node = writes[0].target_node;
		auto *tx_ptr = EnsureRemoteTxOpen(context, catalog);
		D_ASSERT(tx_ptr);
		auto &tx = *tx_ptr;
		if (tx.remote_tx_node != target_node) {
			throw InvalidInputException(
			    "MESH_MULTI_NODE_WRITE: transaction already opened remote write transaction on '%s', "
			    "cannot also write to '%s'",
			    tx.remote_tx_node, target_node);
		}

		bool invalidate_catalog = false;
		ScopedMeshTxId tx_scope(tx.remote_tx_id);
		try {
			for (const auto &w : writes) {
				if (w.target_node != tx.remote_tx_node) {
					throw InvalidInputException(
					    "MESH_MULTI_NODE_WRITE: transaction already modified '%s', cannot also write to '%s'",
					    tx.remote_tx_node, w.target_node);
				}
				ExecuteMeshEnvelope(*context.db, state, w.target_node, w.kind, w.sql, w.schema_hash, w.qid, w.batch,
				                    timeout_ms);
				// M11: Record ordered applied write key for signed TX_COMMIT manifest verification.
				const string write_key = w.qid + ":" + std::to_string(w.batch);
				if (tx.applied_write_key_set.insert(write_key).second) {
					tx.applied_write_keys.push_back(write_key);
				}
				if (w.invalidates_catalog) {
					invalidate_catalog = true;
					tx.remote_tx_invalidates_catalog = true;
				}
				if (!w.schema_hash.empty()) {
					Json sh = Json::parse(w.schema_hash, nullptr, false);
					if (sh.is_object()) {
						for (auto it = sh.begin(); it != sh.end(); ++it) {
							tx.dirtied_tables.insert(it.key());
						}
					}
				}
			}
			// H6: Invalidate ONLY this transaction's private catalog overlay while uncommitted.
			// Shared MeshCatalog::schemas is never polluted with uncommitted DDL.
			if (invalidate_catalog) {
				tx.tx_catalog_overlays.erase(target_node);
			}
		} catch (std::exception &ex) {
			if (string(ex.what()).find("MESH_SCHEMA_CHANGED") != string::npos) {
				if (tx.remote_tx_invalidates_catalog) {
					tx.tx_catalog_overlays.erase(target_node);
				} else {
					InvalidatePeerCatalogCache(*context.db, target_node);
				}
			}
			throw;
		}
		return;
	}

	bool invalidate_catalog = false;
	for (const auto &w : writes) {
		if (w.invalidates_catalog) {
			invalidate_catalog = true;
			break;
		}
	}
	try {
		ExecuteAtomicMeshWrites(*context.db, state, writes, timeout_ms);
		if (invalidate_catalog) {
			InvalidatePeerCatalogCache(*context.db, writes[0].target_node);
		} else {
			InvalidatePeerStatsCache(*context.db, writes[0].target_node);
		}
	} catch (std::exception &ex) {
		if (string(ex.what()).find("MESH_SCHEMA_CHANGED") != string::npos) {
			InvalidatePeerCatalogCache(*context.db, writes[0].target_node);
		}
		throw;
	}
}

class PhysicalMeshWrite : public PhysicalOperator {
public:
	static constexpr const PhysicalOperatorType TYPE = PhysicalOperatorType::EXTENSION;

	PhysicalMeshWrite(PhysicalPlan &physical_plan, MeshWriteOpKind op_kind_p, MeshCatalog &catalog_p,
	                  string schema_name_p, string table_name_p, string schema_hash_p,
	                  vector<string> target_col_names_p, vector<LogicalType> target_col_types_p,
	                  vector<LogicalType> input_types_p, string create_ddl_p, idx_t rowid_col_idx_p,
	                  vector<unique_ptr<Expression>> update_exprs_p, vector<PhysicalIndex> update_cols_p,
	                  idx_t estimated_cardinality_p, bool skip_noop_p = false)
	    : PhysicalOperator(physical_plan, PhysicalOperatorType::EXTENSION, {LogicalType::BIGINT},
	                       estimated_cardinality_p),
	      op_kind(op_kind_p), catalog(catalog_p), schema_name(std::move(schema_name_p)),
	      table_name(std::move(table_name_p)), schema_hash(std::move(schema_hash_p)),
	      target_col_names(std::move(target_col_names_p)), target_col_types(std::move(target_col_types_p)),
	      input_types(std::move(input_types_p)), create_ddl(std::move(create_ddl_p)), rowid_col_idx(rowid_col_idx_p),
	      update_exprs(std::move(update_exprs_p)), update_cols(std::move(update_cols_p)), skip_noop(skip_noop_p) {
	}

	MeshWriteOpKind op_kind;
	MeshCatalog &catalog;
	string schema_name;
	string table_name;
	string schema_hash;
	vector<string> target_col_names;
	vector<LogicalType> target_col_types;
	vector<LogicalType> input_types;
	string create_ddl;
	idx_t rowid_col_idx = 0;
	vector<unique_ptr<Expression>> update_exprs;
	vector<PhysicalIndex> update_cols;
	bool skip_noop = false;

	string GetName() const override {
		return "MESH_WRITE";
	}

	bool IsSink() const override {
		return true;
	}
	bool ParallelSink() const override {
		return false;
	}
	bool IsSource() const override {
		return true;
	}

	string MakeTxBeginIntentSql() const {
		const string target = QuoteMeshSqlIdentifier(schema_name) + "." + QuoteMeshSqlIdentifier(table_name);
		switch (op_kind) {
		case MeshWriteOpKind::INSERT:
			return "INSERT INTO " + target + " VALUES (NULL)";
		case MeshWriteOpKind::UPDATE: {
			const string col = (!update_cols.empty() && update_cols[0].index < target_col_names.size())
			                       ? QuoteMeshSqlIdentifier(target_col_names[update_cols[0].index])
			                       : (!target_col_names.empty() ? QuoteMeshSqlIdentifier(target_col_names[0]) : "\"_\"");
			return "UPDATE " + target + " SET " + col + " = " + col + " WHERE FALSE";
		}
		case MeshWriteOpKind::DELETE:
			return "DELETE FROM " + target + " WHERE FALSE";
		case MeshWriteOpKind::CTAS:
			return "CREATE TABLE " + target + " (_ INTEGER)";
		}
		return "";
	}

	void BuildPipelines(Pipeline &current, MetaPipeline &meta_pipeline) override {
		// M5 + H5: Open remote tx at EXECUTION start (never during EXPLAIN/PREPARE planning!)
		// BEFORE any child pipelines (even multi-pipeline aggregations/joins) or MeshScanInitGlobal run!
		if (!skip_noop) {
			EnsureRemoteTxOpen(current.GetClientContext(), catalog, MakeTxBeginIntentSql());
		}
		PhysicalOperator::BuildPipelines(current, meta_pipeline);
	}

	unique_ptr<GlobalSinkState> GetGlobalSinkState(ClientContext &context) const override {
		if (!skip_noop) {
			EnsureRemoteTxOpen(context, catalog, MakeTxBeginIntentSql());
		}
		return make_uniq<MeshWriteGlobalState>(context, input_types);
	}

	SinkResultType Sink(ExecutionContext &context, DataChunk &chunk, OperatorSinkInput &input) const override {
		if (skip_noop || chunk.size() == 0) {
			return SinkResultType::NEED_MORE_INPUT;
		}
		auto &gs = input.global_state.Cast<MeshWriteGlobalState>();
		chunk.Flatten();
		if (op_kind == MeshWriteOpKind::UPDATE) {
			// Evaluate update expressions + append rowid at end into gs.collection
			vector<LogicalType> update_row_types;
			for (const auto &col : update_cols) {
				update_row_types.push_back(target_col_types[col.index]);
			}
			update_row_types.push_back(LogicalType::BIGINT);

			DataChunk normalized;
			normalized.Initialize(Allocator::Get(context.client), update_row_types, chunk.size());
			for (idx_t i = 0; i < update_exprs.size(); ++i) {
				auto &ref = update_exprs[i]->Cast<BoundReferenceExpression>();
				normalized.data[i].Reference(chunk.data[ref.Index()]);
			}
			normalized.data[update_cols.size()].Reference(chunk.data[chunk.ColumnCount() - 1]);
			normalized.SetCardinalityUnsafe(chunk.size());
			normalized.Flatten();

			std::lock_guard<std::mutex> guard(gs.lock);
			gs.collection.Append(normalized);
			gs.total_rows += chunk.size();
			return SinkResultType::NEED_MORE_INPUT;
		}

		std::lock_guard<std::mutex> guard(gs.lock);
		gs.collection.Append(chunk);
		gs.total_rows += chunk.size();
		return SinkResultType::NEED_MORE_INPUT;
	}

	SinkFinalizeType Finalize(Pipeline &, Event &, ClientContext &context,
	                          OperatorSinkFinalizeInput &input) const override {
		if (skip_noop) {
			return SinkFinalizeType::READY;
		}
		auto &gs = input.global_state.Cast<MeshWriteGlobalState>();
		vector<PendingMeshWrite> writes;
		const string qid = GenerateQid();
		const string target_qual = QuoteMeshSqlIdentifier(schema_name) + "." + QuoteMeshSqlIdentifier(table_name);
		const string sh_json = MakeSchemaHashJson(schema_name, table_name, schema_hash);

		if (op_kind == MeshWriteOpKind::CTAS && !create_ddl.empty()) {
			PendingMeshWrite ddl_write;
			ddl_write.target_node = catalog.remote_node_id;
			ddl_write.kind = quack_mesh::EnvelopeKind::WRITE;
			ddl_write.sql = create_ddl;
			ddl_write.qid = qid + ":ddl";
			ddl_write.batch = 0;
			ddl_write.invalidates_catalog = true;
			writes.push_back(std::move(ddl_write));
		}

		if (gs.total_rows == 0) {
			ExecuteOrQueueMeshWrites(context, catalog, writes);
			return SinkFinalizeType::READY;
		}

		// Serialize collected rows into <= 4 MB SQL row-value batches
		vector<string> batches;
		string current_batch;

		auto build_tuples = [&](const std::function<string(DataChunk &, idx_t)> &row_formatter) {
			DataChunk scan_chunk;
			gs.collection.InitializeScanChunk(scan_chunk);
			ColumnDataScanState scan_state;
			gs.collection.InitializeScan(scan_state);
			while (gs.collection.Scan(scan_state, scan_chunk)) {
				for (idx_t r = 0; r < scan_chunk.size(); ++r) {
					const string row_sql = row_formatter(scan_chunk, r);
					if (!current_batch.empty() && current_batch.size() + row_sql.size() + 2 > kMaxWriteStageBatchBytes) {
						batches.push_back(std::move(current_batch));
						current_batch.clear();
					}
					if (!current_batch.empty()) {
						current_batch += ", ";
					}
					current_batch += row_sql;
				}
			}
			if (!current_batch.empty()) {
				batches.push_back(std::move(current_batch));
			}
		};

		if (op_kind == MeshWriteOpKind::INSERT || op_kind == MeshWriteOpKind::CTAS) {
			string col_list;
			string stage_col_defs;
			for (size_t i = 0; i < target_col_names.size(); ++i) {
				if (i > 0) {
					col_list += ", ";
					stage_col_defs += ", ";
				}
				col_list += QuoteMeshSqlIdentifier(target_col_names[i]);
				stage_col_defs += QuoteMeshSqlIdentifier(target_col_names[i]) + " " + target_col_types[i].ToString();
			}

			build_tuples([&](DataChunk &c, idx_t r) {
				string tup = "(";
				for (size_t col_i = 0; col_i < target_col_names.size(); ++col_i) {
					if (col_i > 0) {
						tup += ", ";
					}
					tup += FormatMeshSqlLiteral(c.GetValue(col_i, r), target_col_types[col_i]);
				}
				tup.push_back(')');
				return tup;
			});

			if (batches.size() == 1) {
				PendingMeshWrite pw;
				pw.target_node = catalog.remote_node_id;
				pw.kind = quack_mesh::EnvelopeKind::WRITE;
				pw.sql = "INSERT INTO " + target_qual +
				         (col_list.empty() ? " DEFAULT VALUES" : " (" + col_list + ") VALUES " + batches[0]);
				pw.schema_hash = sh_json;
				pw.qid = qid;
				pw.batch = 0;
				writes.push_back(std::move(pw));
			} else {
				const string stage_tbl = "mesh_tmp." + QuoteMeshSqlIdentifier("q_" + SanitizeIdentifierSuffix(qid));
				for (size_t bi = 0; bi < batches.size(); ++bi) {
					PendingMeshWrite st;
					st.target_node = catalog.remote_node_id;
					st.kind = quack_mesh::EnvelopeKind::WRITE_STAGE;
					st.qid = qid;
					st.batch = static_cast<int64_t>(bi + 1);
					string ssql;
					if (bi == 0) {
						ssql = "CREATE TABLE IF NOT EXISTS " + stage_tbl + " (" + stage_col_defs + "); ";
					}
					ssql += "INSERT INTO " + stage_tbl + " VALUES " + batches[bi];
					st.sql = std::move(ssql);
					writes.push_back(std::move(st));
				}
				PendingMeshWrite cm;
				cm.target_node = catalog.remote_node_id;
				cm.kind = quack_mesh::EnvelopeKind::WRITE_COMMIT;
				cm.qid = qid;
				cm.batch = -1;
				cm.schema_hash = sh_json;
				cm.sql = "INSERT INTO " + target_qual + " (" + col_list + ") SELECT " + col_list + " FROM " + stage_tbl;
				writes.push_back(std::move(cm));
			}
		} else if (op_kind == MeshWriteOpKind::DELETE) {
			build_tuples([&](DataChunk &c, idx_t r) {
				return std::to_string(c.GetValue(rowid_col_idx, r).GetValue<int64_t>());
			});
			if (batches.size() == 1) {
				PendingMeshWrite pw;
				pw.target_node = catalog.remote_node_id;
				pw.kind = quack_mesh::EnvelopeKind::WRITE;
				pw.qid = qid;
				pw.batch = 0;
				pw.schema_hash = sh_json;
				pw.sql = "DELETE FROM " + target_qual + " WHERE rowid IN (" + batches[0] + ")";
				writes.push_back(std::move(pw));
			} else {
				const string stage_tbl = "mesh_tmp." + QuoteMeshSqlIdentifier("q_" + SanitizeIdentifierSuffix(qid));
				for (size_t bi = 0; bi < batches.size(); ++bi) {
					PendingMeshWrite st;
					st.target_node = catalog.remote_node_id;
					st.kind = quack_mesh::EnvelopeKind::WRITE_STAGE;
					st.qid = qid;
					st.batch = static_cast<int64_t>(bi + 1);
					// batches[bi] is comma-separated ints; wrap each in () via simple split or stage rowid VALUES
					string rowid_vals;
					size_t start = 0;
					while (start < batches[bi].size()) {
						auto comma = batches[bi].find(',', start);
						string tok = (comma == string::npos) ? batches[bi].substr(start) : batches[bi].substr(start, comma - start);
						StringUtil::Trim(tok);
						if (!rowid_vals.empty()) {
							rowid_vals += ", ";
						}
						rowid_vals += "(" + tok + ")";
						if (comma == string::npos) {
							break;
						}
						start = comma + 1;
					}
					string ssql;
					if (bi == 0) {
						ssql = "CREATE TABLE IF NOT EXISTS " + stage_tbl + " (rid BIGINT); ";
					}
					ssql += "INSERT INTO " + stage_tbl + " VALUES " + rowid_vals;
					st.sql = std::move(ssql);
					writes.push_back(std::move(st));
				}
				PendingMeshWrite cm;
				cm.target_node = catalog.remote_node_id;
				cm.kind = quack_mesh::EnvelopeKind::WRITE_COMMIT;
				cm.qid = qid;
				cm.batch = -1;
				cm.schema_hash = sh_json;
				cm.sql = "DELETE FROM " + target_qual + " WHERE rowid IN (SELECT rid FROM " + stage_tbl + ")";
				writes.push_back(std::move(cm));
			}
		} else if (op_kind == MeshWriteOpKind::UPDATE) {
			string set_clause;
			string val_col_list = "_rid";
			string stage_col_defs = "_rid BIGINT";
			for (size_t i = 0; i < update_cols.size(); ++i) {
				const auto phys_idx = update_cols[i].index;
				const string vcol = "_c" + std::to_string(i);
				if (i > 0) {
					set_clause += ", ";
				}
				set_clause += QuoteMeshSqlIdentifier(target_col_names[phys_idx]) + " = _v." + vcol;
				val_col_list += ", " + vcol;
				stage_col_defs += ", " + vcol + " " + target_col_types[phys_idx].ToString();
			}

			build_tuples([&](DataChunk &c, idx_t r) {
				string tup = "(" + std::to_string(c.GetValue(update_cols.size(), r).GetValue<int64_t>());
				for (size_t i = 0; i < update_cols.size(); ++i) {
					const auto phys_idx = update_cols[i].index;
					tup += ", " + FormatMeshSqlLiteral(c.GetValue(i, r), target_col_types[phys_idx]);
				}
				tup.push_back(')');
				return tup;
			});

			if (batches.size() == 1) {
				PendingMeshWrite pw;
				pw.target_node = catalog.remote_node_id;
				pw.kind = quack_mesh::EnvelopeKind::WRITE;
				pw.qid = qid;
				pw.batch = 0;
				pw.schema_hash = sh_json;
				pw.sql = "UPDATE " + target_qual + " AS _t SET " + set_clause + " FROM (VALUES " + batches[0] +
				         ") AS _v(" + val_col_list + ") WHERE _t.rowid = _v._rid";
				writes.push_back(std::move(pw));
			} else {
				const string stage_tbl = "mesh_tmp." + QuoteMeshSqlIdentifier("q_" + SanitizeIdentifierSuffix(qid));
				for (size_t bi = 0; bi < batches.size(); ++bi) {
					PendingMeshWrite st;
					st.target_node = catalog.remote_node_id;
					st.kind = quack_mesh::EnvelopeKind::WRITE_STAGE;
					st.qid = qid;
					st.batch = static_cast<int64_t>(bi + 1);
					string ssql;
					if (bi == 0) {
						ssql = "CREATE TABLE IF NOT EXISTS " + stage_tbl + " (" + stage_col_defs + "); ";
					}
					ssql += "INSERT INTO " + stage_tbl + " VALUES " + batches[bi];
					st.sql = std::move(ssql);
					writes.push_back(std::move(st));
				}
				PendingMeshWrite cm;
				cm.target_node = catalog.remote_node_id;
				cm.kind = quack_mesh::EnvelopeKind::WRITE_COMMIT;
				cm.qid = qid;
				cm.batch = -1;
				cm.schema_hash = sh_json;
				cm.sql = "UPDATE " + target_qual + " AS _t SET " + set_clause + " FROM " + stage_tbl +
				         " AS _v WHERE _t.rowid = _v._rid";
				writes.push_back(std::move(cm));
			}
		}

		ExecuteOrQueueMeshWrites(context, catalog, writes);
		return SinkFinalizeType::READY;
	}

	unique_ptr<GlobalSourceState> GetGlobalSourceState(ClientContext &) const override {
		return make_uniq<MeshWriteSourceState>();
	}

	SourceResultType GetDataInternal(ExecutionContext &, DataChunk &chunk, OperatorSourceInput &input) const override {
		auto &s = input.global_state.Cast<MeshWriteSourceState>();
		if (s.returned) {
			chunk.SetCardinalityUnsafe(0);
			return SourceResultType::FINISHED;
		}
		s.returned = true;
		const auto &gs = sink_state->Cast<MeshWriteGlobalState>();
		chunk.data[0].SetValue(0, Value::BIGINT(NumericCast<int64_t>(gs.total_rows)));
		chunk.SetCardinalityUnsafe(1);
		return SourceResultType::FINISHED;
	}
};

// ---------------------------------------------------------------------------
// Post-Bind Plan Check: Multi-Node Write Rejection + Owner-Side INSERT Defaults
// ---------------------------------------------------------------------------

void CheckSingleNodeWriteTarget(ClientContext &context, AttachedDatabase &target_db) {
	auto &meta = MetaTransaction::Get(context);
	auto modified = meta.ModifiedDatabase();
	if (modified && modified.get() != &target_db) {
		if (modified->GetCatalog().GetCatalogType() == "mesh" || target_db.GetCatalog().GetCatalogType() == "mesh") {
			throw InvalidInputException(
			    "MESH_MULTI_NODE_WRITE: transaction already modified '%s', cannot also write to '%s'",
			    modified->GetName(), target_db.GetName());
		}
	}
}

/// The binder projects a table's DEFAULT expression for every column the INSERT omits. Drop those again and record
/// column_index_map, so PlanInsert sends only the named columns and the owner applies its own defaults. A supplied
/// value always references the INSERT source; a DEFAULT expression never contains a column reference.
void DropOmittedInsertColumns(LogicalInsert &ins) {
	if (ins.children.empty() || ins.children[0]->type != LogicalOperatorType::LOGICAL_PROJECTION) {
		return;
	}
	vector<unique_ptr<Expression>> supplied;
	for (auto &expr : ins.children[0]->expressions) {
		bool is_supplied = false;
		ExpressionIterator::VisitExpression<BoundColumnRefExpression>(
		    *expr, [&](const BoundColumnRefExpression &) { is_supplied = true; });
		ins.column_index_map.push_back(is_supplied ? supplied.size() : DConstants::INVALID_INDEX);
		if (is_supplied) {
			supplied.push_back(std::move(expr));
		}
	}
	if (supplied.empty()) {
		// INSERT ... DEFAULT VALUES: keep one dummy column so that the source still produces its row.
		supplied.push_back(make_uniq<BoundConstantExpression>(Value::BOOLEAN(true)));
	}
	ins.children[0]->expressions = std::move(supplied);
}

void CheckMeshWritePlan(ClientContext &context, LogicalOperator &op) {
	switch (op.type) {
	case LogicalOperatorType::LOGICAL_INSERT: {
		auto &ins = op.Cast<LogicalInsert>();
		CheckSingleNodeWriteTarget(context, ins.table.catalog.GetAttached());
		if (ins.table.catalog.GetCatalogType() == "mesh") {
			DropOmittedInsertColumns(ins);
		}
		break;
	}
	case LogicalOperatorType::LOGICAL_DELETE: {
		auto &del = op.Cast<LogicalDelete>();
		CheckSingleNodeWriteTarget(context, del.table.catalog.GetAttached());
		break;
	}
	case LogicalOperatorType::LOGICAL_UPDATE: {
		auto &upd = op.Cast<LogicalUpdate>();
		CheckSingleNodeWriteTarget(context, upd.table.catalog.GetAttached());
		break;
	}
	case LogicalOperatorType::LOGICAL_MERGE_INTO: {
		auto &mrg = op.Cast<LogicalMergeInto>();
		CheckSingleNodeWriteTarget(context, mrg.table.catalog.GetAttached());
		break;
	}
	case LogicalOperatorType::LOGICAL_CREATE_TABLE: {
		auto &ct = op.Cast<LogicalCreateTable>();
		if (ct.info) {
			CheckSingleNodeWriteTarget(context, ct.info->schema.catalog.GetAttached());
		}
		break;
	}
	default:
		break;
	}
	for (const auto &child : op.children) {
		if (child) {
			CheckMeshWritePlan(context, *child);
		}
	}
}

void MeshPostBind(PlannerExtensionInput &input, BoundStatement &statement) {
	if (statement.plan) {
		CheckMeshWritePlan(input.context, *statement.plan);
	}
}

// ---------------------------------------------------------------------------
// StorageExtension Entry Point
// ---------------------------------------------------------------------------

unique_ptr<Catalog> MeshAttach(optional_ptr<StorageExtensionInfo>, ClientContext &context, AttachedDatabase &db,
                               const string &name, AttachInfo &info, AttachOptions &) {
	string target_node = info.path;
	if (StringUtil::StartsWith(target_node, "mesh:")) {
		target_node = target_node.substr(5);
	}
	if (target_node.empty()) {
		target_node = name;
	}
	if (target_node.empty()) {
		throw InvalidInputException("MESH_MALFORMED: ATTACH TYPE mesh requires a target node id (mesh:<node_id>)");
	}
	EnsureActiveQueryStateRegistered(context);
	return make_uniq<MeshCatalog>(db, std::move(target_node));
}

unique_ptr<TransactionManager> MeshCreateTransactionManager(optional_ptr<StorageExtensionInfo>, AttachedDatabase &db,
                                                            Catalog &) {
	return make_uniq<MeshTransactionManager>(db);
}

} // namespace

// ---------------------------------------------------------------------------
// MeshTransaction & MeshTransactionManager
// ---------------------------------------------------------------------------

void SendBestEffortRemoteRollback(MeshTransaction &tx) {
	if (!tx.remote_tx_open) {
		return;
	}
	tx.remote_tx_open = false;
	const string tx_id = tx.remote_tx_id;
	const string target_node = tx.remote_tx_node;
	DatabaseInstance *db = tx.db;
	if (!db || tx_id.empty() || target_node.empty()) {
		return;
	}
	try {
		auto &state = GetMeshState(*db);
		if (state.initialized) {
			ScopedMeshPrincipalToken principal_scope(tx.principal_token);
			ScopedMeshSessionTimeZone tz_scope(tx.session_tz);
			ScopedMeshTxId tx_scope(tx_id);
			ExecuteMeshEnvelope(*db, state, target_node, quack_mesh::EnvelopeKind::TX_ROLLBACK, "", "", GenerateQid(),
			                    0, std::min<int64_t>(tx.query_timeout_ms, 10000));
		}
	} catch (...) {
		// Best-effort rollback must never throw during transaction abort/teardown.
	}
	// H6: Shared catalog was never polluted by uncommitted tx DDL, so no shared invalidation needed on rollback.
}

MeshTransaction::MeshTransaction(TransactionManager &manager, ClientContext &context)
    : Transaction(manager, context), db(context.db.get()) {
}

MeshTransaction::~MeshTransaction() {
	SendBestEffortRemoteRollback(*this);
}

MeshTransactionManager::MeshTransactionManager(AttachedDatabase &db) : TransactionManager(db) {
}

MeshTransactionManager::~MeshTransactionManager() = default;

Transaction &MeshTransactionManager::StartTransaction(ClientContext &context) {
	auto tx = make_uniq<MeshTransaction>(*this, context);
	auto &ref = *tx;
	lock_guard<mutex> guard(lock);
	transactions[ref] = std::move(tx);
	return ref;
}

ErrorData MeshTransactionManager::CommitTransaction(ClientContext &context, Transaction &transaction) {
	unique_ptr<MeshTransaction> owned;
	{
		lock_guard<mutex> guard(lock);
		auto it = transactions.find(transaction);
		if (it != transactions.end()) {
			owned = std::move(it->second);
			transactions.erase(it);
		}
	}
	if (owned && owned->remote_tx_open) {
		const string tx_id = owned->remote_tx_id;
		const string target_node = owned->remote_tx_node;
		const bool invalidates_catalog = owned->remote_tx_invalidates_catalog;
		// M11: Send signed write-set manifest in TX_COMMIT payload.
		const string manifest = ComputeTxWriteSetManifest(owned->applied_write_keys);
		owned->remote_tx_open = false;
		try {
			auto &state = GetMeshState(context);
			const int64_t timeout_ms = GetMeshQueryTimeoutMs(context);
			ScopedMeshPrincipalToken principal_scope(GetMeshConfigString(context, "mesh_principal_token", ""));
			ScopedMeshSessionTimeZone tz_scope(GetMeshConfigString(context, "TimeZone", ""));
			ScopedMeshTxId tx_scope(tx_id);
			ScopedMeshPoolSize pool_scope(GetMeshConfigUInt64(context, "mesh_pool_size_per_peer", 4));
			ExecuteMeshEnvelope(*context.db, state, target_node, quack_mesh::EnvelopeKind::TX_COMMIT, manifest, "",
			                    GenerateQid(), 0, timeout_ms);
			if (invalidates_catalog) {
				InvalidatePeerCatalogCache(*context.db, target_node);
			} else {
				InvalidatePeerStatsCache(*context.db, target_node);
			}
		} catch (std::exception &ex) {
			const string err_msg = ex.what();
			if (invalidates_catalog || err_msg.find("MESH_SCHEMA_CHANGED") != string::npos) {
				InvalidatePeerCatalogCache(*context.db, target_node);
			}
			// M4: Distinguish ambiguous transport/deadline failure from deterministic owner abort.
			if (IsAmbiguousCommitError(err_msg)) {
				return ErrorData(InvalidInputException(
				    "MESH_COMMIT_UNKNOWN(tx_id=%s): commit outcome uncertain on '%s': %s", tx_id, target_node,
				    err_msg));
			}
			return ErrorData(ex);
		}
		return ErrorData();
	}
	if (owned && !owned->pending_writes.empty()) {
		try {
			auto &state = GetMeshState(context);
			const int64_t timeout_ms = GetMeshQueryTimeoutMs(context);
			ScopedMeshPrincipalToken principal_scope(GetMeshConfigString(context, "mesh_principal_token", ""));
			ScopedMeshSessionTimeZone tz_scope(GetMeshConfigString(context, "TimeZone", ""));
			bool invalidate_catalog = false;
			for (const auto &w : owned->pending_writes) {
				if (w.invalidates_catalog) {
					invalidate_catalog = true;
					break;
				}
			}
			ExecuteAtomicMeshWrites(*context.db, state, owned->pending_writes, timeout_ms);
			if (invalidate_catalog) {
				InvalidatePeerCatalogCache(*context.db, owned->pending_writes[0].target_node);
			} else {
				InvalidatePeerStatsCache(*context.db, owned->pending_writes[0].target_node);
			}
		} catch (std::exception &ex) {
			if (string(ex.what()).find("MESH_SCHEMA_CHANGED") != string::npos) {
				InvalidatePeerCatalogCache(*context.db, owned->pending_writes[0].target_node);
			}
			return ErrorData(ex);
		}
	}
	return ErrorData();
}

void MeshTransactionManager::RollbackTransaction(Transaction &transaction) {
	unique_ptr<MeshTransaction> owned;
	{
		lock_guard<mutex> guard(lock);
		auto it = transactions.find(transaction);
		if (it != transactions.end()) {
			owned = std::move(it->second);
			transactions.erase(it);
		}
	}
	if (owned) {
		SendBestEffortRemoteRollback(*owned);
	}
}

void MeshTransactionManager::Checkpoint(ClientContext &, bool) {
}

// ---------------------------------------------------------------------------
// MeshTableEntry
// ---------------------------------------------------------------------------

MeshTableEntry::MeshTableEntry(Catalog &catalog, SchemaCatalogEntry &schema, CreateTableInfo &info,
                               string schema_hash_p, string table_type_p)
    : TableCatalogEntry(catalog, schema, info), schema_hash(std::move(schema_hash_p)),
      remote_table_type(std::move(table_type_p)) {
	// Store columns by moving from info? Note: TableCatalogEntry doesn't own columns, so attach a copy.
	// Wait: info.columns is still intact because TableCatalogEntry only moves constraints!
	for (auto &col : info.columns.Logical()) {
		columns.AddColumn(col.Copy());
	}
}

const ColumnList &MeshTableEntry::GetColumns() const {
	return columns;
}

unique_ptr<BaseStatistics> MeshTableEntry::GetStatistics(ClientContext &context, column_t column_id) {
	if (column_id == COLUMN_IDENTIFIER_ROW_ID || column_id == COLUMN_IDENTIFIER_EMPTY) {
		return nullptr;
	}
	if (column_id >= columns.PhysicalColumnCount()) {
		return nullptr;
	}
	const auto &col = columns.GetColumn(PhysicalIndex(column_id));
	const auto &col_type = col.Type();
	auto &mcat = catalog.Cast<MeshCatalog>();
	// Wave 3 Feature C: Never prune via pre-transaction zone-map bounds when the current
	// explicit transaction has an open live write session on this owner!
	if (!GetActiveRemoteTxIdForNode(context, mcat.remote_node_id).empty()) {
		return nullptr;
	}
	uint64_t row_count = 0;
	MeshColumnStats cstats;
	if (!mcat.GetColumnStats(context, schema.name.GetIdentifierName(), name.GetIdentifierName(),
	                         col.Name().GetIdentifierName(), row_count, cstats)) {
		return nullptr;
	}
	const auto stats_type = BaseStatistics::GetStatsType(col_type);
	if (row_count == 0) {
		if (stats_type == StatisticsType::NUMERIC_STATS) {
			return NumericStats::CreateEmpty(col_type).ToUnique();
		}
		if (stats_type == StatisticsType::STRING_STATS) {
			return StringStats::CreateEmpty(col_type).ToUnique();
		}
		return BaseStatistics::CreateEmpty(col_type).ToUnique();
	}
	if (stats_type == StatisticsType::STRING_STATS && col_type.id() == LogicalTypeId::VARCHAR &&
	    cstats.has_string_stats) {
		auto st = StringStats::CreateEmpty(col_type);
		StringStatsData sdata;
		sdata.has_unicode = cstats.str_has_unicode;
		// Keep has_max_string_length = false on the exposed BaseStatistics so DuckDB's
		// CompressedMaterialization does not wrap UNION ALL GROUP BY keys in un-pushable
		// __internal_compress_string_* projections before MeshOptimizerFun runs; StringStats
		// zone-map pruning uses min/max/min_type/max_type/nullability and does not require it.
		sdata.has_max_string_length = false;
		sdata.max_string_length = 0;
		sdata.has_min_string_length = false;
		sdata.min_string_length = 0;
		sdata.has_total_string_length = false;
		sdata.total_string_length = 0;
		string min_bytes;
		string max_bytes;
		if (cstats.has_str_min_max) {
			min_bytes = cstats.str_min_bytes;
			max_bytes = cstats.str_max_bytes;
			sdata.min = string_t(min_bytes.data(), static_cast<uint32_t>(min_bytes.size()));
			sdata.max = string_t(max_bytes.data(), static_cast<uint32_t>(max_bytes.size()));
			sdata.min_type = cstats.str_min_exact ? StringStatsType::EXACT_STATS : StringStatsType::TRUNCATED_STATS;
			sdata.max_type = cstats.str_max_exact ? StringStatsType::EXACT_STATS : StringStatsType::TRUNCATED_STATS;
		} else if (!cstats.has_no_null) {
			sdata.min_type = StringStatsType::EMPTY_STATS;
			sdata.max_type = StringStatsType::EMPTY_STATS;
		} else {
			sdata.min_type = StringStatsType::NO_STATS;
			sdata.max_type = StringStatsType::NO_STATS;
		}
		StringStats::Merge(st, sdata);
		if (cstats.has_null) {
			st.Set(StatsInfo::CAN_HAVE_NULL_VALUES);
		}
		if (cstats.has_no_null) {
			st.Set(StatsInfo::CAN_HAVE_VALID_VALUES);
		}
		st.SetDistinctCount(cstats.ndv);
		return st.ToUnique();
	}
	if (stats_type != StatisticsType::NUMERIC_STATS) {
		auto st = BaseStatistics::CreateUnknown(col_type);
		if (!cstats.has_null) {
			st.Set(StatsInfo::CANNOT_HAVE_NULL_VALUES);
		}
		if (!cstats.has_no_null) {
			st.Set(StatsInfo::CANNOT_HAVE_VALID_VALUES);
		}
		st.SetDistinctCount(cstats.ndv);
		return st.ToUnique();
	}
	auto st = NumericStats::CreateUnknown(col_type);
	if (!cstats.has_null) {
		st.Set(StatsInfo::CANNOT_HAVE_NULL_VALUES);
	}
	if (!cstats.has_no_null) {
		st.Set(StatsInfo::CANNOT_HAVE_VALID_VALUES);
	}
	st.SetDistinctCount(cstats.ndv);
	if (cstats.has_min_max && !cstats.min_str.empty() && !cstats.max_str.empty()) {
		try {
			Value min_v = Value(cstats.min_str).CastAs(context, col_type);
			Value max_v = Value(cstats.max_str).CastAs(context, col_type);
			if (!min_v.IsNull() && !max_v.IsNull()) {
				NumericStats::SetMin(st, min_v);
				NumericStats::SetMax(st, max_v);
			}
		} catch (...) {
			// Leave min/max unknown if value parsing fails for this type.
		}
	}
	return st.ToUnique();
}

TableFunction MeshTableEntry::GetScanFunction(ClientContext &, unique_ptr<FunctionData> &bind_data) {
	auto &mcat = catalog.Cast<MeshCatalog>();
	auto scan_bind = make_uniq<MeshScanBindData>();
	scan_bind->table_entry = this;
	scan_bind->remote_node_id = mcat.remote_node_id;
	scan_bind->schema_name = schema.name.GetIdentifierName();
	scan_bind->table_name = name.GetIdentifierName();
	scan_bind->schema_hash = schema_hash;
	for (const auto &col : columns.Physical()) {
		scan_bind->column_names.push_back(col.Name().GetIdentifierName());
		scan_bind->column_types.push_back(col.Type());
	}
	bind_data = std::move(scan_bind);
	return CreateMeshFragmentScanFunction();
}

TableStorageInfo MeshTableEntry::GetStorageInfo(ClientContext &) {
	return TableStorageInfo();
}

// ---------------------------------------------------------------------------
// MeshSchemaEntry
// ---------------------------------------------------------------------------

MeshSchemaEntry::MeshSchemaEntry(Catalog &catalog, CreateSchemaInfo &info, bool is_tx_overlay_p)
    : SchemaCatalogEntry(catalog, info), is_tx_overlay(is_tx_overlay_p) {
}

void MeshSchemaEntry::ClearTables() {
	std::lock_guard<std::mutex> guard(tables_mu);
	for (auto &kv : tables) {
		if (kv.second) {
			retired_tables.push_back(std::move(kv.second));
		}
	}
	tables.clear();
}

void MeshSchemaEntry::AddOrReplaceTable(unique_ptr<MeshTableEntry> entry) {
	std::lock_guard<std::mutex> guard(tables_mu);
	const string key = entry->name.GetIdentifierName();
	auto it = tables.find(key);
	if (it != tables.end() && it->second) {
		// OPT-3: Avoid accumulating retired_tables when schema_hash, table_type, defaults, and constraints are unchanged.
		bool same_meta = (it->second->schema_hash == entry->schema_hash &&
		                  it->second->remote_table_type == entry->remote_table_type &&
		                  it->second->GetConstraints().size() == entry->GetConstraints().size() &&
		                  it->second->GetColumns().PhysicalColumnCount() == entry->GetColumns().PhysicalColumnCount());
		if (same_meta) {
			const auto &old_cols = it->second->GetColumns();
			const auto &new_cols = entry->GetColumns();
			for (idx_t i = 0; i < old_cols.PhysicalColumnCount(); ++i) {
				const auto &oc = old_cols.GetColumn(PhysicalIndex(i));
				const auto &nc = new_cols.GetColumn(PhysicalIndex(i));
				if (oc.HasDefaultValue() != nc.HasDefaultValue() ||
				    (oc.HasDefaultValue() && oc.DefaultValue().ToString() != nc.DefaultValue().ToString())) {
					same_meta = false;
					break;
				}
			}
		}
		if (same_meta) {
			return;
		}
		retired_tables.push_back(std::move(it->second));
	}
	tables[key] = std::move(entry);
}

void MeshSchemaEntry::Scan(ClientContext &, CatalogType type, const std::function<void(CatalogEntry &)> &callback) {
	Scan(type, callback);
}

void MeshSchemaEntry::Scan(CatalogType type, const std::function<void(CatalogEntry &)> &callback) {
	if (type != CatalogType::TABLE_ENTRY) {
		return;
	}
	std::lock_guard<std::mutex> guard(tables_mu);
	for (auto &kv : tables) {
		callback(*kv.second);
	}
}

optional_ptr<CatalogEntry> MeshSchemaEntry::CreateIndex(CatalogTransaction, CreateIndexInfo &, TableCatalogEntry &) {
	throw NotImplementedException("CREATE INDEX is not supported on remote mesh catalogs");
}
optional_ptr<CatalogEntry> MeshSchemaEntry::CreateFunction(CatalogTransaction, CreateFunctionInfo &) {
	throw NotImplementedException("CREATE FUNCTION is not supported on remote mesh catalogs");
}
optional_ptr<CatalogEntry> MeshSchemaEntry::CreateTable(CatalogTransaction transaction, BoundCreateTableInfo &info) {
	// BUG-10 F12: Support `CREATE TABLE IF NOT EXISTS ... AS SELECT` on an existing remote table as a no-op
	// (DuckDB routes existing-table IGNORE_ON_CONFLICT CTAS to PhysicalCreateTable -> CreateTable).
	const auto &base = info.Base();
	if (base.on_conflict == OnCreateConflict::IGNORE_ON_CONFLICT) {
		const string tname = base.GetTableName().GetIdentifierName();
		{
			std::lock_guard<std::mutex> guard(tables_mu);
			auto it = tables.find(tname);
			if (it != tables.end()) {
				return it->second.get();
			}
		}
		if (transaction.HasContext()) {
			auto &mcat = catalog.Cast<MeshCatalog>();
			if (is_tx_overlay) {
				if (auto *overlay_tx =
				        TryGetActiveTxWithCatalogOverlay(transaction.GetContext(), mcat.remote_node_id)) {
					mcat.EnsureTxCatalogOverlayLoaded(transaction.GetContext(), *overlay_tx, name.GetIdentifierName(),
					                                  tname);
				}
			} else {
				mcat.EnsureCatalogLoaded(transaction.GetContext(), name.GetIdentifierName(), tname);
			}
			std::lock_guard<std::mutex> guard(tables_mu);
			auto it = tables.find(tname);
			if (it != tables.end()) {
				return it->second.get();
			}
		}
	}
	throw NotImplementedException("CREATE TABLE is not supported directly in remote mesh schema");
}
optional_ptr<CatalogEntry> MeshSchemaEntry::CreateView(CatalogTransaction, CreateViewInfo &) {
	throw NotImplementedException("CREATE VIEW is not supported on remote mesh catalogs");
}
optional_ptr<CatalogEntry> MeshSchemaEntry::CreateSequence(CatalogTransaction, CreateSequenceInfo &) {
	throw NotImplementedException("CREATE SEQUENCE is not supported on remote mesh catalogs");
}
optional_ptr<CatalogEntry> MeshSchemaEntry::CreateType(CatalogTransaction, CreateTypeInfo &) {
	throw NotImplementedException("CREATE TYPE is not supported on remote mesh catalogs");
}

optional_ptr<CatalogEntry> MeshSchemaEntry::LookupEntry(CatalogTransaction transaction,
                                                        const EntryLookupInfo &lookup_info) {
	if (lookup_info.GetCatalogType() != CatalogType::TABLE_ENTRY) {
		return nullptr;
	}
	{
		std::lock_guard<std::mutex> guard(tables_mu);
		auto it = tables.find(lookup_info.GetEntryName());
		if (it != tables.end()) {
			return it->second.get();
		}
	}
	if (transaction.HasContext()) {
		auto &mcat = catalog.Cast<MeshCatalog>();
		if (is_tx_overlay) {
			if (auto *overlay_tx = TryGetActiveTxWithCatalogOverlay(transaction.GetContext(), mcat.remote_node_id)) {
				mcat.EnsureTxCatalogOverlayLoaded(transaction.GetContext(), *overlay_tx, name.GetIdentifierName(),
				                                  lookup_info.GetEntryName());
			}
		} else {
			mcat.EnsureCatalogLoaded(transaction.GetContext(), name.GetIdentifierName(), lookup_info.GetEntryName());
		}
		std::lock_guard<std::mutex> guard(tables_mu);
		auto it = tables.find(lookup_info.GetEntryName());
		if (it != tables.end()) {
			return it->second.get();
		}
	}
	return nullptr;
}

void MeshSchemaEntry::DropEntry(ClientContext &, DropInfo &) {
	throw NotImplementedException("DROP is not supported on remote mesh catalogs");
}
void MeshSchemaEntry::Alter(CatalogTransaction, AlterInfo &) {
	throw NotImplementedException("ALTER is not supported on remote mesh catalogs");
}

// ---------------------------------------------------------------------------
// MeshCatalog
// ---------------------------------------------------------------------------

MeshCatalog::MeshCatalog(AttachedDatabase &db, string remote_node_id_p)
    : Catalog(db), remote_node_id(std::move(remote_node_id_p)) {
}

MeshCatalog::~MeshCatalog() = default;

void MeshCatalog::Initialize(bool) {
}

namespace {

thread_local std::unordered_set<const MeshCatalog *> g_tls_refreshing_catalogs;

} // namespace

void MeshCatalog::InvalidateCache() {
	std::lock_guard<std::mutex> guard(cache_mu);
	has_catalog = false;
	cached_catalog_digest.clear();
	last_seen_lsdb_catalog_digest.clear();
	last_catalog_error.clear();
	has_stats = false;
	stats_fetched_at_ms = 0;
	cached_stats_digest.clear();
	last_seen_lsdb_stats_digest.clear();
	table_stats.clear();
	col_stats.clear();
}

void MeshCatalog::InvalidateStatsCache() {
	std::lock_guard<std::mutex> guard(cache_mu);
	has_stats = false;
	stats_fetched_at_ms = 0;
	cached_stats_digest.clear();
	last_seen_lsdb_stats_digest.clear();
	table_stats.clear();
	col_stats.clear();
}

string MeshCatalog::GetCachedTablesJson() {
	std::lock_guard<std::mutex> guard(cache_mu);
	Json arr = Json::array();
	if (!has_catalog) {
		return arr.dump();
	}
	for (auto &kv : schemas) {
		const string sname = kv.first;
		if (!kv.second) {
			continue;
		}
		kv.second->Scan(CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
			auto &tbl = entry.Cast<TableCatalogEntry>();
			Json cols = Json::array();
			for (const auto &col : tbl.GetColumns().Physical()) {
				cols.push_back(col.Name().GetIdentifierName());
			}
			arr.push_back({{"schema", sname}, {"table", tbl.name.GetIdentifierName()}, {"columns", std::move(cols)}});
		});
	}
	return arr.dump();
}

void MeshCatalog::EnsureStatsLoaded(ClientContext &context) {
	if (g_tls_refreshing_catalogs.count(this) > 0) {
		return;
	}
	auto &state = GetMeshState(context);
	string lsdb_stats_digest;
	{
		std::lock_guard<std::mutex> sguard(state.mu);
		auto it = state.lsdb.find(remote_node_id);
		if (it != state.lsdb.end()) {
			lsdb_stats_digest = it->second.stats_digest;
		}
	}

	// OPT-3 + BUG-5: Single-flight stats refresh releasing cache_mu across network RPC.
	// Refresh whenever uncached, LSDB stats_digest changed, OR mesh_stats_ttl_ms expired.
	const int64_t ttl_ms = GetMeshConfigInt64(context, "mesh_stats_ttl_ms", 1500);
	const int64_t check_now_ms = NowEpochMs();
	auto stats_lsdb_changed_locked = [&]() -> bool {
		return !lsdb_stats_digest.empty() && lsdb_stats_digest != last_seen_lsdb_stats_digest &&
		       lsdb_stats_digest != cached_stats_digest;
	};
	auto stats_ttl_expired_locked = [&](int64_t now_ms) -> bool {
		return ttl_ms >= 0 && (stats_fetched_at_ms == 0 || (now_ms - stats_fetched_at_ms) >= ttl_ms);
	};
	{
		std::unique_lock<std::mutex> lock(cache_mu);
		while (true) {
			const bool need_refresh = !has_stats || stats_lsdb_changed_locked() || stats_ttl_expired_locked(check_now_ms);
			if (!need_refresh) {
				return;
			}
			if (stats_refresh_in_flight) {
				if (stats_refresh_thread == std::this_thread::get_id()) {
					return;
				}
				const uint64_t gen = stats_generation;
				cache_cv.wait(lock, [&]() { return !stats_refresh_in_flight || stats_generation != gen; });
				if (has_stats && !stats_lsdb_changed_locked() && !stats_ttl_expired_locked(NowEpochMs())) {
					return;
				}
				// Another thread already attempted and failed; avoid stampede.
				return;
			}
			stats_refresh_in_flight = true;
			stats_refresh_thread = std::this_thread::get_id();
			break;
		}
	}

	struct StatsFlightGuard {
		MeshCatalog *self;
		~StatsFlightGuard() {
			g_tls_refreshing_catalogs.erase(self);
			{
				std::lock_guard<std::mutex> lock(self->cache_mu);
				self->stats_refresh_in_flight = false;
				self->stats_generation++;
			}
			self->cache_cv.notify_all();
		}
	} flight_guard{this};
	g_tls_refreshing_catalogs.insert(this);

	ScopedMeshPrincipalToken principal_scope(GetMeshConfigString(context, "mesh_principal_token", ""));
	ScopedMeshPoolSize pool_scope(GetMeshConfigUInt64(context, "mesh_pool_size_per_peer", 4));
	auto res = ExecuteMeshEnvelope(*context.db, state, remote_node_id, quack_mesh::EnvelopeKind::STATS, "");
	auto chunk = res->Fetch();
	if (!chunk || chunk->size() == 0) {
		return;
	}
	const string st_json_str = chunk->GetValue(0, 0).ToString();
	Json root = Json::parse(st_json_str, nullptr, false);
	if (root.is_discarded() || !root.is_object() || !root.contains("schemas") || !root["schemas"].is_object()) {
		return;
	}

	string new_digest = root.value("stats_digest", string());
	std::unordered_map<string, quack_mesh::TableStats> new_table_stats;
	std::unordered_map<string, std::unordered_map<string, MeshColumnStats>> new_col_stats;
	const auto &schemas_json = root["schemas"];
	for (auto sit = schemas_json.begin(); sit != schemas_json.end(); ++sit) {
		const string sname = sit.key();
		if (!sit.value().is_object()) {
			continue;
		}
		for (auto tit = sit.value().begin(); tit != sit.value().end(); ++tit) {
			const string tname = tit.key();
			const auto &tmeta = tit.value();
			const string key = StringUtil::Lower(sname + "." + tname);
			quack_mesh::TableStats ts;
			ts.row_count = tmeta.value("row_count", uint64_t(0));
			ts.bytes = tmeta.value("approx_bytes", uint64_t(0));
			ts.ndv = ts.row_count;
			ts.stats_known = true;
			new_table_stats[key] = ts;
			if (tmeta.contains("columns") && tmeta["columns"].is_object()) {
				auto &cmap = new_col_stats[key];
				for (auto cit = tmeta["columns"].begin(); cit != tmeta["columns"].end(); ++cit) {
					const auto &cjson = cit.value();
					MeshColumnStats cs;
					cs.ndv = cjson.value("ndv", ts.row_count);
					cs.has_null = cjson.value("has_null", true);
					cs.has_no_null = cjson.value("has_no_null", true);
					if (cjson.contains("min") && cjson.contains("max") && cjson["min"].is_string() &&
					    cjson["max"].is_string()) {
						cs.has_min_max = true;
						cs.min_str = cjson["min"].get<string>();
						cs.max_str = cjson["max"].get<string>();
					}
					if (cjson.contains("has_unicode") && cjson["has_unicode"].is_boolean()) {
						cs.has_string_stats = true;
						cs.str_has_unicode = cjson["has_unicode"].get<bool>();
						cs.str_has_max_length = cjson.value("has_max_string_length", false);
						if (cs.str_has_max_length) {
							cs.str_max_length = cjson.value("max_string_length", uint32_t(0));
						}
						if (cjson.contains("str_min_hex") && cjson.contains("str_max_hex") &&
						    cjson["str_min_hex"].is_string() && cjson["str_max_hex"].is_string()) {
							string min_b;
							string max_b;
							if (HexDecodeBytes(cjson["str_min_hex"].get<string>(), min_b) &&
							    HexDecodeBytes(cjson["str_max_hex"].get<string>(), max_b)) {
								cs.has_str_min_max = true;
								cs.str_min_bytes = std::move(min_b);
								cs.str_max_bytes = std::move(max_b);
								cs.str_min_exact = cjson.value("str_min_exact", false);
								cs.str_max_exact = cjson.value("str_max_exact", false);
							}
						}
					}
					cmap[StringUtil::Lower(cit.key())] = std::move(cs);
				}
			}
		}
	}

	std::lock_guard<std::mutex> lock(cache_mu);
	cached_stats_digest = std::move(new_digest);
	last_seen_lsdb_stats_digest = lsdb_stats_digest;
	table_stats = std::move(new_table_stats);
	col_stats = std::move(new_col_stats);
	stats_fetched_at_ms = NowEpochMs();
	has_stats = true;
}

bool MeshCatalog::GetTableStats(ClientContext &context, const string &schema, const string &table,
                                quack_mesh::TableStats &out, const string &column_name) {
	if (g_tls_refreshing_catalogs.count(this) > 0) {
		return false;
	}
	if (!GetActiveRemoteTxIdForNode(context, remote_node_id).empty()) {
		return false;
	}
	try {
		EnsureStatsLoaded(context);
	} catch (...) {
		return false;
	}
	std::lock_guard<std::mutex> guard(cache_mu);
	const string key = StringUtil::Lower(schema + "." + table);
	auto it = table_stats.find(key);
	if (it == table_stats.end()) {
		return false;
	}
	out = it->second;
	if (!column_name.empty()) {
		auto cit = col_stats.find(key);
		if (cit != col_stats.end()) {
			auto ncol = cit->second.find(StringUtil::Lower(column_name));
			if (ncol != cit->second.end()) {
				out.ndv = ncol->second.ndv;
			}
		}
	}
	return true;
}

bool MeshCatalog::GetColumnStats(ClientContext &context, const string &schema, const string &table,
                                 const string &column_name, uint64_t &row_count_out, MeshColumnStats &out) {
	if (g_tls_refreshing_catalogs.count(this) > 0) {
		return false;
	}
	try {
		EnsureStatsLoaded(context);
	} catch (...) {
		return false;
	}
	std::lock_guard<std::mutex> guard(cache_mu);
	const string key = StringUtil::Lower(schema + "." + table);
	auto it = table_stats.find(key);
	if (it == table_stats.end()) {
		return false;
	}
	row_count_out = it->second.row_count;
	auto cit = col_stats.find(key);
	if (cit == col_stats.end()) {
		return false;
	}
	auto ncol = cit->second.find(StringUtil::Lower(column_name));
	if (ncol == cit->second.end()) {
		return false;
	}
	out = ncol->second;
	return true;
}

namespace {

/// A remote DEFAULT is SQL written by the owner and must never run here with the rights of the local user. Accept only
/// a constant, or a constant cast to the column's own type; anything else becomes a local error() call, so an explicit
/// DEFAULT fails closed. INSERTs that omit the column are not affected (see DropOmittedInsertColumns).
unique_ptr<ParsedExpression> MakeLocalDefault(const string &column, const string &type, const string &default_sql) {
	try {
		Parser parser(Parser::GetBuiltinParser());
		auto parsed = parser.ParseExpressionList(default_sql);
		if (parsed.size() == 1) {
			const ParsedExpression *value = parsed[0].get();
			if (value->GetExpressionClass() == ExpressionClass::CAST &&
			    value->Cast<CastExpression>().TargetType().ToString() == type) {
				value = &value->Cast<CastExpression>().Child();
			}
			if (value->GetExpressionClass() == ExpressionClass::CONSTANT) {
				return std::move(parsed[0]);
			}
		}
	} catch (...) {
		// Not parseable on this node.
	}
	vector<unique_ptr<ParsedExpression>> args;
	args.push_back(ConstantExpression::FromValue(
	    Value("MESH_UNSUPPORTED_DEFAULT: only the owner can evaluate the default of column '" + column + "' (" +
	          default_sql + "); omit the column or pass a value")));
	return make_uniq<FunctionExpression>("error", std::move(args));
}

void PopulateMeshSchemasFromJson(MeshCatalog &catalog, ClientContext &context, const Json &schemas_json,
                                 case_insensitive_map_t<unique_ptr<MeshSchemaEntry>> &target_schemas,
                                 bool is_tx_overlay) {
	// Track present tables per schema so unchanged tables stay in place without retiring.
	for (auto sit = schemas_json.begin(); sit != schemas_json.end(); ++sit) {
		const string sname = sit.key();
		auto existing_schema = target_schemas.find(sname);
		if (existing_schema == target_schemas.end()) {
			CreateSchemaInfo sinfo;
			sinfo.SetSchema(Identifier(sname));
			auto s_entry = make_uniq<MeshSchemaEntry>(catalog, sinfo, is_tx_overlay);
			existing_schema = target_schemas.emplace(sname, std::move(s_entry)).first;
		}
		auto &schema_entry = *existing_schema->second;
		const auto &tables_json = sit.value();
		if (!tables_json.is_object()) {
			schema_entry.ClearTables();
			continue;
		}
		// Check if any previously cached table disappeared; if so clear and rebuild cleanly.
		bool dropped_any = false;
		schema_entry.Scan(CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
			if (!tables_json.contains(entry.name.GetIdentifierName())) {
				dropped_any = true;
			}
		});
		if (dropped_any) {
			schema_entry.ClearTables();
		}
		for (auto tit = tables_json.begin(); tit != tables_json.end(); ++tit) {
			const string tname = tit.key();
			const auto &tmeta = tit.value();
			const string shash = tmeta.value("schema_hash", string());
			const string ttype = tmeta.value("table_type", string("BASE TABLE"));
			CreateTableInfo tinfo(schema_entry, Identifier(tname));
			if (tmeta.contains("columns") && tmeta["columns"].is_array()) {
				idx_t col_idx = 0;
				for (const auto &cjson : tmeta["columns"]) {
					const string cname = cjson.value("name", string());
					const string ctype_str = cjson.value("type", string("VARCHAR"));
					LogicalType ltype = TransformStringToLogicalType(ctype_str, context);
					ColumnDefinition col_def(Identifier(cname), std::move(ltype));
					if (cjson.contains("default_expr") && cjson["default_expr"].is_string()) {
						col_def.SetDefaultValue(
						    MakeLocalDefault(cname, ctype_str, cjson["default_expr"].get<string>()));
					}
					tinfo.columns.AddColumn(std::move(col_def));
					if (cjson.value("not_null", false)) {
						tinfo.constraints.push_back(make_uniq<NotNullConstraint>(LogicalIndex(col_idx)));
					}
					++col_idx;
				}
			}
			auto tbl_entry = make_uniq<MeshTableEntry>(catalog, schema_entry, tinfo, shash, ttype);
			schema_entry.AddOrReplaceTable(std::move(tbl_entry));
		}
	}
	for (auto &sp : target_schemas) {
		if (!schemas_json.contains(sp.first)) {
			sp.second->ClearTables();
		}
	}
}

} // namespace

MeshTxCatalogOverlay &MeshCatalog::EnsureTxCatalogOverlayLoaded(ClientContext &context, MeshTransaction &tx,
                                                                const string &requested_schema,
                                                                const string &requested_table) {
	auto &overlay_ptr = tx.tx_catalog_overlays[remote_node_id];
	if (!overlay_ptr) {
		overlay_ptr = make_uniq<MeshTxCatalogOverlay>();
	}
	auto &overlay = *overlay_ptr;
	if (g_tls_refreshing_catalogs.count(this) > 0) {
		return overlay;
	}

	bool need_refresh = !overlay.loaded;
	if (!need_refresh && !requested_schema.empty()) {
		auto sit = overlay.schemas.find(requested_schema);
		if (sit == overlay.schemas.end() || !sit->second) {
			need_refresh = true;
		} else if (!requested_table.empty()) {
			bool found = false;
			sit->second->Scan(CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
				if (StringUtil::CIEquals(entry.name.GetIdentifierName(), requested_table)) {
					found = true;
				}
			});
			if (!found) {
				need_refresh = true;
			}
		}
	}
	if (!need_refresh) {
		return overlay;
	}

	auto &state = GetMeshState(context);
	struct TlsRefreshGuard {
		const MeshCatalog *self;
		~TlsRefreshGuard() {
			g_tls_refreshing_catalogs.erase(self);
		}
	} tls_guard{this};
	g_tls_refreshing_catalogs.insert(this);

	ScopedMeshPrincipalToken principal_scope(GetMeshConfigString(context, "mesh_principal_token", ""));
	ScopedMeshTxId tx_scope(tx.remote_tx_id);
	ScopedMeshPoolSize pool_scope(GetMeshConfigUInt64(context, "mesh_pool_size_per_peer", 4));
	auto res = ExecuteMeshEnvelope(*context.db, state, remote_node_id, quack_mesh::EnvelopeKind::CATALOG, "");
	auto chunk = res->Fetch();
	if (!chunk || chunk->size() == 0) {
		throw InvalidInputException("MESH_QUERY_ERROR: empty CATALOG reply from '%s'", remote_node_id);
	}
	const string cat_json_str = chunk->GetValue(0, 0).ToString();
	Json root = Json::parse(cat_json_str, nullptr, false);
	if (root.is_discarded() || !root.is_object() || !root.contains("schemas") || !root["schemas"].is_object()) {
		throw InvalidInputException("MESH_MALFORMED: invalid CATALOG JSON from '%s'", remote_node_id);
	}
	PopulateMeshSchemasFromJson(*this, context, root["schemas"], overlay.schemas, true);
	overlay.loaded = true;
	return overlay;
}

void MeshCatalog::EnsureCatalogLoaded(ClientContext &context, const string &requested_schema,
                                      const string &requested_table) {
	if (g_tls_refreshing_catalogs.count(this) > 0) {
		return;
	}
	auto &state = GetMeshState(context);
	string lsdb_digest;
	{
		std::lock_guard<std::mutex> sguard(state.mu);
		auto it = state.lsdb.find(remote_node_id);
		if (it != state.lsdb.end()) {
			lsdb_digest = it->second.catalog_digest;
		}
	}

	auto check_need_refresh_locked = [&]() -> bool {
		if (!has_catalog) {
			return true;
		}
		if (!lsdb_digest.empty() && lsdb_digest != last_seen_lsdb_catalog_digest &&
		    lsdb_digest != cached_catalog_digest) {
			return true;
		}
		if (!requested_schema.empty()) {
			auto sit = schemas.find(requested_schema);
			if (sit == schemas.end()) {
				return true;
			}
			if (!requested_table.empty()) {
				bool found = false;
				sit->second->Scan(CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
					if (StringUtil::CIEquals(entry.name.GetIdentifierName(), requested_table)) {
						found = true;
					}
				});
				if (!found) {
					return true;
				}
			}
		}
		return false;
	};

	// OPT-3: Release cache_mu during network CATALOG RPC (single-flight refresh).
	{
		std::unique_lock<std::mutex> lock(cache_mu);
		while (true) {
			if (!check_need_refresh_locked()) {
				return;
			}
			if (catalog_refresh_in_flight) {
				if (catalog_refresh_thread == std::this_thread::get_id()) {
					return;
				}
				const uint64_t gen = catalog_generation;
				cache_cv.wait(lock, [&]() { return !catalog_refresh_in_flight || catalog_generation != gen; });
				if (!last_catalog_error.empty()) {
					const string err = last_catalog_error;
					throw InvalidInputException("%s", err);
				}
				continue;
			}
			catalog_refresh_in_flight = true;
			catalog_refresh_thread = std::this_thread::get_id();
			last_catalog_error.clear();
			break;
		}
	}

	string refresh_err;
	struct CatalogFlightGuard {
		MeshCatalog *self;
		string *err_ptr;
		~CatalogFlightGuard() {
			g_tls_refreshing_catalogs.erase(self);
			{
				std::lock_guard<std::mutex> lock(self->cache_mu);
				self->last_catalog_error = *err_ptr;
				self->catalog_refresh_in_flight = false;
				self->catalog_generation++;
			}
			self->cache_cv.notify_all();
		}
	} flight_guard{this, &refresh_err};
	g_tls_refreshing_catalogs.insert(this);

	try {
		ScopedMeshPrincipalToken principal_scope(GetMeshConfigString(context, "mesh_principal_token", ""));
		// H6: Shared EnsureCatalogLoaded NEVER attaches tx_id; committed catalog only!
		ScopedMeshTxId tx_scope("");
		ScopedMeshPoolSize pool_scope(GetMeshConfigUInt64(context, "mesh_pool_size_per_peer", 4));
		auto res = ExecuteMeshEnvelope(*context.db, state, remote_node_id, quack_mesh::EnvelopeKind::CATALOG, "");
		auto chunk = res->Fetch();
		if (!chunk || chunk->size() == 0) {
			throw InvalidInputException("MESH_QUERY_ERROR: empty CATALOG reply from '%s'", remote_node_id);
		}
		const string cat_json_str = chunk->GetValue(0, 0).ToString();
		Json root = Json::parse(cat_json_str, nullptr, false);
		if (root.is_discarded() || !root.is_object() || !root.contains("schemas") || !root["schemas"].is_object()) {
			throw InvalidInputException("MESH_MALFORMED: invalid CATALOG JSON from '%s'", remote_node_id);
		}

		std::lock_guard<std::mutex> lock(cache_mu);
		cached_catalog_digest = root.value("catalog_digest", string());
		last_seen_lsdb_catalog_digest = lsdb_digest;
		// Catalog changed (e.g. new/altered table discovered); invalidate cached stats so zone maps refresh immediately.
		has_stats = false;
		stats_fetched_at_ms = 0;
		PopulateMeshSchemasFromJson(*this, context, root["schemas"], schemas, false);
		has_catalog = true;
	} catch (std::exception &ex) {
		refresh_err = ex.what();
		throw;
	}
}

optional_ptr<CatalogEntry> MeshCatalog::CreateSchema(CatalogTransaction, CreateSchemaInfo &) {
	throw NotImplementedException("CREATE SCHEMA is not supported directly on remote mesh catalogs");
}

optional_ptr<SchemaCatalogEntry> MeshCatalog::LookupSchema(CatalogTransaction transaction,
                                                           const EntryLookupInfo &schema_lookup,
                                                           OnEntryNotFound if_not_found) {
	const string sname = schema_lookup.GetEntryName();
	if (StringUtil::CIEquals(sname, "_quack_mesh") || StringUtil::CIEquals(sname, "mesh_tmp")) {
		if (if_not_found == OnEntryNotFound::THROW_EXCEPTION) {
			throw CatalogException("Schema '%s' does not exist in remote mesh catalog '%s'", sname, remote_node_id);
		}
		return nullptr;
	}
	if (transaction.HasContext()) {
		auto &ctx = transaction.GetContext();
		auto &state = GetMeshState(ctx);
		{
			std::lock_guard<std::mutex> sguard(state.mu);
			if (state.revocations.find(remote_node_id) != state.revocations.end()) {
				throw InvalidInputException("MESH_REVOKED: node '%s' has been revoked", remote_node_id);
			}
		}
		// H6: Explicit transactions with uncommitted DDL read exclusively from their private overlay.
		if (auto *overlay_tx = TryGetActiveTxWithCatalogOverlay(ctx, remote_node_id)) {
			auto &overlay = EnsureTxCatalogOverlayLoaded(ctx, *overlay_tx, sname);
			auto oit = overlay.schemas.find(sname);
			if (oit != overlay.schemas.end()) {
				return oit->second.get();
			}
			if (if_not_found == OnEntryNotFound::THROW_EXCEPTION) {
				throw CatalogException("Schema with name %s does not exist on mesh node %s", sname, remote_node_id);
			}
			return nullptr;
		}
		EnsureCatalogLoaded(ctx, sname);
	}
	std::lock_guard<std::mutex> guard(cache_mu);
	auto it = schemas.find(sname);
	if (it != schemas.end()) {
		return it->second.get();
	}
	if (if_not_found == OnEntryNotFound::THROW_EXCEPTION) {
		throw CatalogException("Schema with name %s does not exist on mesh node %s", sname, remote_node_id);
	}
	return nullptr;
}

void MeshCatalog::ScanSchemas(ClientContext &context, std::function<void(SchemaCatalogEntry &)> callback) {
	if (g_tls_refreshing_catalogs.count(this) > 0) {
		return;
	}
	// M1: Guard GetCurrentQuery() with MeshActiveQueryState so RelationFromQuery / direct
	// C++ binder calls without an active query never crash dereferencing null active_query.
	// Also short-circuit incoming `ATTACH ... (TYPE quack)` catalog-introspection queries to
	// prevent A <-> B distributed deadlock.
	if (HasActiveClientQuery(context) && quack_mesh::IsAllowedQuackAttachIntrospectionQuery(context.GetCurrentQuery())) {
		return;
	}
	// H6: Explicit transactions with uncommitted DDL scan their private catalog overlay.
	if (auto *overlay_tx = TryGetActiveTxWithCatalogOverlay(context, remote_node_id)) {
		try {
			auto &overlay = EnsureTxCatalogOverlayLoaded(context, *overlay_tx);
			for (auto &kv : overlay.schemas) {
				callback(*kv.second);
			}
			return;
		} catch (std::exception &ex) {
			const string msg = ex.what();
			if (msg.find("MESH_AUTHN_FAILED") != string::npos || msg.find("MESH_AUTHZ_DENIED") != string::npos ||
			    msg.find("MESH_REVOKED") != string::npos) {
				throw;
			}
		} catch (...) {
		}
	}
	bool skip_refresh = false;
	{
		std::lock_guard<std::mutex> guard(cache_mu);
		if (catalog_refresh_in_flight) {
			skip_refresh = true;
		}
	}
	if (!skip_refresh) {
		try {
			EnsureCatalogLoaded(context);
		} catch (std::exception &ex) {
			const string msg = ex.what();
			if (msg.find("MESH_AUTHN_FAILED") != string::npos || msg.find("MESH_AUTHZ_DENIED") != string::npos ||
			    msg.find("MESH_REVOKED") != string::npos) {
				throw;
			}
			// Unreachable remote peers should not break local information_schema / duckdb_tables() introspection.
		} catch (...) {
			// Unreachable remote peers should not break local information_schema / duckdb_tables() introspection.
		}
	}
	if (g_tls_refreshing_catalogs.count(this) > 0) {
		return;
	}
	std::lock_guard<std::mutex> guard(cache_mu);
	for (auto &kv : schemas) {
		callback(*kv.second);
	}
}

void MeshCatalog::DropSchema(ClientContext &, DropInfo &) {
	throw NotImplementedException("DROP SCHEMA is not supported directly on remote mesh catalogs");
}

PhysicalOperator &MeshCatalog::PlanCreateTableAs(ClientContext &context, PhysicalPlanGenerator &planner,
                                                 LogicalCreateTable &op, PhysicalOperator &plan) {
	CheckSingleNodeWriteTarget(context, GetAttached());
	const auto &create_info = op.info->base->Cast<CreateTableInfo>();
	vector<string> col_names;
	vector<LogicalType> col_types;
	string col_defs;
	for (const auto &col : create_info.columns.Physical()) {
		if (!col_defs.empty()) {
			col_defs += ", ";
		}
		const string cname = col.Name().GetIdentifierName();
		col_defs += QuoteMeshSqlIdentifier(cname) + " " + col.Type().ToString();
		col_names.push_back(cname);
		col_types.push_back(col.Type());
	}
	const string ct_schema = create_info.GetQualifiedName().Schema().GetIdentifierName();
	const string ct_table = create_info.GetTableName().GetIdentifierName();
	bool skip_noop = false;
	if (create_info.on_conflict == OnCreateConflict::IGNORE_ON_CONFLICT) {
		try {
			if (auto *overlay_tx = TryGetActiveTxWithCatalogOverlay(context, remote_node_id)) {
				auto &overlay = EnsureTxCatalogOverlayLoaded(context, *overlay_tx, ct_schema, ct_table);
				auto sit = overlay.schemas.find(ct_schema);
				if (sit != overlay.schemas.end() && sit->second) {
					sit->second->Scan(CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
						if (StringUtil::CIEquals(entry.name.GetIdentifierName(), ct_table)) {
							skip_noop = true;
						}
					});
				}
			} else {
				EnsureCatalogLoaded(context, ct_schema, ct_table);
				std::lock_guard<std::mutex> guard(cache_mu);
				auto sit = schemas.find(ct_schema);
				if (sit != schemas.end() && sit->second) {
					sit->second->Scan(CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
						if (StringUtil::CIEquals(entry.name.GetIdentifierName(), ct_table)) {
							skip_noop = true;
						}
					});
				}
			}
		} catch (...) {
		}
	}
	string ddl = "CREATE ";
	if (create_info.on_conflict == OnCreateConflict::REPLACE_ON_CONFLICT) {
		ddl += "OR REPLACE ";
	}
	ddl += "TABLE ";
	if (create_info.on_conflict == OnCreateConflict::IGNORE_ON_CONFLICT) {
		ddl += "IF NOT EXISTS ";
	}
	ddl += QuoteMeshSqlIdentifier(ct_schema) + "." + QuoteMeshSqlIdentifier(ct_table) + " (" + col_defs + ")";

	auto &w = planner.Make<PhysicalMeshWrite>(MeshWriteOpKind::CTAS, *this, ct_schema, ct_table, "",
	                                          std::move(col_names), std::move(col_types), plan.GetTypes(),
	                                          std::move(ddl), 0, vector<unique_ptr<Expression>>(),
	                                          vector<PhysicalIndex>(), op.estimated_cardinality, skip_noop);
	w.children.push_back(plan);
	return w;
}

PhysicalOperator &MeshCatalog::PlanInsert(ClientContext &context, PhysicalPlanGenerator &planner, LogicalInsert &op,
                                          optional_ptr<PhysicalOperator> plan) {
	D_ASSERT(plan);
	if (op.return_chunk) {
		throw NotImplementedException("MESH_UNSUPPORTED_RETURNING: RETURNING is not supported on remote mesh tables");
	}
	CheckSingleNodeWriteTarget(context, GetAttached());
	auto &mtable = op.table.Cast<MeshTableEntry>();
	vector<string> col_names;
	vector<LogicalType> col_types;
	for (const auto &col : mtable.GetColumns().Physical()) {
		if (!op.column_index_map.empty() && op.column_index_map[col.Physical()] == DConstants::INVALID_INDEX) {
			continue; // omitted by the user: the owner applies its own default
		}
		col_names.push_back(col.Name().GetIdentifierName());
		col_types.push_back(col.Type());
	}
	auto &w = planner.Make<PhysicalMeshWrite>(
	    MeshWriteOpKind::INSERT, *this, mtable.schema.name.GetIdentifierName(), mtable.name.GetIdentifierName(),
	    mtable.schema_hash, std::move(col_names), std::move(col_types), plan->GetTypes(), "", 0,
	    vector<unique_ptr<Expression>>(), vector<PhysicalIndex>(), op.estimated_cardinality);
	w.children.push_back(*plan);
	return w;
}

PhysicalOperator &MeshCatalog::PlanDelete(ClientContext &context, PhysicalPlanGenerator &planner, LogicalDelete &op,
                                          PhysicalOperator &plan) {
	if (op.return_chunk) {
		throw NotImplementedException("MESH_UNSUPPORTED_RETURNING: RETURNING is not supported on remote mesh tables");
	}
	CheckSingleNodeWriteTarget(context, GetAttached());
	auto &mtable = op.table.Cast<MeshTableEntry>();
	auto &bound_ref = op.expressions[0]->Cast<BoundReferenceExpression>();
	auto &w = planner.Make<PhysicalMeshWrite>(
	    MeshWriteOpKind::DELETE, *this, mtable.schema.name.GetIdentifierName(), mtable.name.GetIdentifierName(),
	    mtable.schema_hash, vector<string>(), vector<LogicalType>(), plan.GetTypes(), "", bound_ref.Index(),
	    vector<unique_ptr<Expression>>(), vector<PhysicalIndex>(), op.estimated_cardinality);
	w.children.push_back(plan);
	return w;
}

PhysicalOperator &MeshCatalog::PlanUpdate(ClientContext &context, PhysicalPlanGenerator &planner, LogicalUpdate &op,
                                          PhysicalOperator &plan) {
	if (op.return_chunk) {
		throw NotImplementedException("MESH_UNSUPPORTED_RETURNING: RETURNING is not supported on remote mesh tables");
	}
	CheckSingleNodeWriteTarget(context, GetAttached());
	auto &mtable = op.table.Cast<MeshTableEntry>();
	vector<string> col_names;
	vector<LogicalType> col_types;
	for (const auto &col : mtable.GetColumns().Physical()) {
		col_names.push_back(col.Name().GetIdentifierName());
		col_types.push_back(col.Type());
	}
	auto &w = planner.Make<PhysicalMeshWrite>(
	    MeshWriteOpKind::UPDATE, *this, mtable.schema.name.GetIdentifierName(), mtable.name.GetIdentifierName(),
	    mtable.schema_hash, std::move(col_names), std::move(col_types), plan.GetTypes(), "", 0,
	    std::move(op.expressions), op.columns, op.estimated_cardinality);
	w.children.push_back(plan);
	return w;
}

PhysicalOperator &MeshCatalog::PlanMergeInto(ClientContext &, PhysicalPlanGenerator &, LogicalMergeInto &,
                                             PhysicalOperator &) {
	throw NotImplementedException("MESH_UNSUPPORTED_MERGE: MERGE INTO is not supported on remote mesh tables");
}

DatabaseSize MeshCatalog::GetDatabaseSize(ClientContext &) {
	return DatabaseSize();
}

// ---------------------------------------------------------------------------
// Extension Registration & Auto-Attach Helpers
// ---------------------------------------------------------------------------

void RegisterMeshStorage(ExtensionLoader &loader) {
	auto &db = loader.GetDatabaseInstance();
	auto &config = DBConfig::GetConfig(db);

	auto ext = make_shared_ptr<StorageExtension>();
	ext->attach = MeshAttach;
	ext->create_transaction_manager = MeshCreateTransactionManager;
	StorageExtension::Register(config, "mesh", std::move(ext));

	PlannerExtension planner_ext;
	planner_ext.post_bind_function = MeshPostBind;
	PlannerExtension::Register(config, std::move(planner_ext));

	// M1: Track active client queries per connection so ScanSchemas never calls GetCurrentQuery()
	// when no query is active (e.g. Connection::RelationFromQuery).
	ExtensionCallback::Register(config, make_shared_ptr<MeshActiveQueryCallback>());

	{
		FunctionSignature sig;
		sig.AddParameter(LogicalType::LIST(LogicalType::VARCHAR));
		sig.AddParameter(LogicalType::LIST(LogicalType::VARCHAR));
		sig.AddKeywordOnly(Identifier("row_limit"), LogicalType::BIGINT, Value(LogicalType::BIGINT));
		TableFunction fn("mesh_parallel_union_scan", std::move(sig), MeshParallelUnionScanExecute,
		                 MeshParallelUnionScanSqlBind, MeshParallelUnionScanInitGlobal, MeshParallelUnionScanInitLocal);
		fn.projection_pushdown = false;
		fn.filter_pushdown = false;
		fn.order_preservation_type = OrderPreservationType::NO_ORDER;
		fn.to_string = MeshParallelUnionScanToString;
		loader.RegisterFunction(fn);
	}
}

void SyncAttachedPeerCatalogs(DatabaseInstance &db, MeshInstanceState &state) {
	if (!state.initialized) {
		return;
	}
	vector<string> peers_to_attach;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		std::unordered_set<string> seen;
		auto add_candidate = [&](const string &pid) {
			if (!pid.empty() && pid != state.node_id && state.revocations.find(pid) == state.revocations.end() &&
			    seen.insert(pid).second) {
				peers_to_attach.push_back(pid);
			}
		};
		for (const auto &kv : state.links) {
			add_candidate(kv.first);
		}
		for (const auto &kv : state.lsdb) {
			add_candidate(kv.first);
			Json edges = Json::parse(kv.second.links_json, nullptr, false);
			if (edges.is_array()) {
				for (const auto &e : edges) {
					if (e.is_object() && e.contains("peer_id") && e["peer_id"].is_string()) {
						add_candidate(e["peer_id"].get<string>());
					}
				}
			}
		}
	}

	auto &db_mgr = DatabaseManager::Get(db);
	for (const auto &peer : peers_to_attach) {
		if (db_mgr.GetDatabase(Identifier(peer))) {
			continue;
		}
		Connection conn(db);
		InvokeMeshHostConnectionMarker(GetMeshState(db), conn);
		const string sql = StringUtil::Format("ATTACH IF NOT EXISTS %s AS %s (TYPE mesh)",
		                                      SqlQuote("mesh:" + peer), QuoteMeshSqlIdentifier(peer));
		conn.Query(sql);
	}
}

TableFunction MakeMeshFragmentScanFunction() {
	TableFunction fn("MeshFragmentScan", {}, MeshFragmentScanExecute, nullptr, MeshFragmentScanInitGlobal);
	fn.projection_pushdown = false;
	fn.filter_pushdown = false;
	fn.to_string = MeshFragmentScanToString;
	fn.cardinality = [](ClientContext &, const FunctionData *bind_data_p) -> unique_ptr<NodeStatistics> {
		if (!bind_data_p) {
			return nullptr;
		}
		const auto &bind = bind_data_p->Cast<MeshFragmentScanBindData>();
		if (bind.est_rows == 0) {
			return nullptr;
		}
		return make_uniq<NodeStatistics>(bind.est_rows, bind.est_rows);
	};
	return fn;
}

TableFunction MakeMeshParallelUnionScanFunction() {
	TableFunction fn("MeshParallelUnionScan", {}, MeshParallelUnionScanExecute, nullptr,
	                 MeshParallelUnionScanInitGlobal, MeshParallelUnionScanInitLocal);
	fn.projection_pushdown = false;
	fn.filter_pushdown = false;
	fn.order_preservation_type = OrderPreservationType::NO_ORDER;
	fn.to_string = MeshParallelUnionScanToString;
	fn.cardinality = [](ClientContext &, const FunctionData *bind_data_p) -> unique_ptr<NodeStatistics> {
		if (!bind_data_p) {
			return nullptr;
		}
		const auto &bind = bind_data_p->Cast<MeshParallelUnionScanBindData>();
		uint64_t total_est = 0;
		for (const auto &br : bind.branches) {
			total_est += br.est_rows;
		}
		if (bind.limit.IsValid()) {
			const uint64_t lim = bind.limit.GetIndex();
			const uint64_t est = total_est > 0 ? std::min<uint64_t>(total_est, lim) : lim;
			return make_uniq<NodeStatistics>(est, est);
		}
		if (total_est == 0) {
			return nullptr;
		}
		return make_uniq<NodeStatistics>(total_est, total_est);
	};
	return fn;
}

void InvalidatePeerCatalogCache(DatabaseInstance &db, const string &remote_node_id) {
	auto &db_mgr = DatabaseManager::Get(db);
	for (const auto &attached : db_mgr.GetDatabases()) {
		if (attached && attached->GetCatalog().GetCatalogType() == "mesh") {
			auto &mcat = attached->GetCatalog().Cast<MeshCatalog>();
			if (mcat.remote_node_id == remote_node_id) {
				mcat.InvalidateCache();
			}
		}
	}
}

void InvalidatePeerStatsCache(DatabaseInstance &db, const string &remote_node_id) {
	auto &db_mgr = DatabaseManager::Get(db);
	for (const auto &attached : db_mgr.GetDatabases()) {
		if (attached && attached->GetCatalog().GetCatalogType() == "mesh") {
			auto &mcat = attached->GetCatalog().Cast<MeshCatalog>();
			if (mcat.remote_node_id == remote_node_id) {
				mcat.InvalidateStatsCache();
			}
		}
	}
}

} // namespace duckdb
