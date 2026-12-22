#include "quack_mesh/transport_pool.hpp"

#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh/quack_transport.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/external_extension_provider.hpp"
#include "duckdb/main/extension_install_info.hpp"
#include "duckdb/main/settings.hpp"

#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>
#include <unordered_map>

namespace duckdb {

namespace {

/// Forwards external-extension loading from the hidden pool `DuckDB` to the host `DatabaseInstance`'s
/// `ExternalExtensionProvider` (needed when `quack_mesh` runs as a loadable extension whose own DSO
/// does not statically link DuckDB's `loadable_extensions` library). Holds a `weak_ptr` so it can
/// never dangle past `owner_db` teardown.
class ForwardingExternalExtensionProvider final : public ExternalExtensionProvider {
public:
	explicit ForwardingExternalExtensionProvider(weak_ptr<DatabaseInstance> owner_db_in)
	    : owner_db_(std::move(owner_db_in)) {
	}

	string GetName() const override {
		if (auto db = owner_db_.lock()) {
			return db->config.GetExternalExtensionProvider().GetName();
		}
		return ExternalExtensionProvider::GetName();
	}

	bool SupportsExternalExtensions() const override {
		if (auto db = owner_db_.lock()) {
			return db->config.GetExternalExtensionProvider().SupportsExternalExtensions();
		}
		return false;
	}

	unique_ptr<ExtensionInstallInfo> Install(DatabaseInstance &db, FileSystem &fs, const string &local_path,
	                                         const string &extension, ExtensionInstallOptions &options,
	                                         optional_ptr<ClientContext> context) override {
		if (auto owner = owner_db_.lock()) {
			return owner->config.GetExternalExtensionProvider().Install(db, fs, local_path, extension, options, context);
		}
		return ExternalExtensionProvider::Install(db, fs, local_path, extension, options, context);
	}

	void *OpenLibrary(const string &filename, const string &filebase) override {
		if (auto owner = owner_db_.lock()) {
			return owner->config.GetExternalExtensionProvider().OpenLibrary(filename, filebase);
		}
		return ExternalExtensionProvider::OpenLibrary(filename, filebase);
	}

	void *TryLoadFunction(void *library, const string &function_name) override {
		if (auto owner = owner_db_.lock()) {
			return owner->config.GetExternalExtensionProvider().TryLoadFunction(library, function_name);
		}
		return ExternalExtensionProvider::TryLoadFunction(library, function_name);
	}

	string GetLibraryError() override {
		if (auto owner = owner_db_.lock()) {
			return owner->config.GetExternalExtensionProvider().GetLibraryError();
		}
		return ExternalExtensionProvider::GetLibraryError();
	}

private:
	weak_ptr<DatabaseInstance> owner_db_;
};

class MeshTransportPool;

struct MeshTransportPoolLease {
	std::shared_ptr<MeshTransportPool> pool;
	std::shared_ptr<DuckDB> db;
	std::shared_ptr<quack_mesh::PoolSlotRecord> slot;
	std::atomic<bool> unhealthy{false};

	MeshTransportPoolLease(std::shared_ptr<MeshTransportPool> pool_in, std::shared_ptr<DuckDB> db_in,
	                       std::shared_ptr<quack_mesh::PoolSlotRecord> slot_in)
	    : pool(std::move(pool_in)), db(std::move(db_in)), slot(std::move(slot_in)) {
	}

	void MarkUnhealthy() noexcept {
		unhealthy.store(true, std::memory_order_release);
	}

	~MeshTransportPoolLease();
};

class MeshTransportPool : public std::enable_shared_from_this<MeshTransportPool> {
public:
	MeshTransportPool(string node_id_in, int64_t started_at_ms_in)
	    : node_id_(std::move(node_id_in)), started_at_ms_(started_at_ms_in) {
	}

	bool MatchesInstance(const string &node_id, int64_t started_at_ms) const {
		return node_id_ == node_id && started_at_ms_ == started_at_ms;
	}

	std::shared_ptr<DuckDB> EnsurePoolDb(DatabaseInstance *owner_db) {
		std::lock_guard<std::mutex> guard(init_mu_);
		if (pool_db_) {
			return pool_db_;
		}
		if (pool_db_failed_ || shutdown_flag_.load(std::memory_order_acquire)) {
			return nullptr;
		}
		try {
			DBConfig cfg;
			cfg.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
			uint64_t pool_threads = 4;
			if (owner_db) {
				cfg.linked_extensions = owner_db->config.linked_extensions;
				if (owner_db->config.options.maximum_threads > 0) {
					pool_threads = std::clamp<uint64_t>(owner_db->config.options.maximum_threads, 2, 8);
				}
				if (Settings::Get<AllowUnsignedExtensionsSetting>(*owner_db)) {
					cfg.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
				}
				const string ext_dir = Settings::Get<ExtensionDirectorySetting>(*owner_db);
				if (!ext_dir.empty()) {
					cfg.SetOptionByName("extension_directory", Value(ext_dir));
				}
			}
			cfg.SetOptionByName("threads", Value::UBIGINT(pool_threads));
			auto db = std::make_shared<DuckDB>(nullptr, &cfg);
			if (owner_db && !db->instance->config.GetExternalExtensionProvider().SupportsExternalExtensions() &&
			    owner_db->config.GetExternalExtensionProvider().SupportsExternalExtensions()) {
				db->instance->config.SetExternalExtensionProvider(
				    make_shared_ptr<ForwardingExternalExtensionProvider>(owner_db->shared_from_this()));
			}
			Connection init_conn(*db);
			auto load_res = init_conn.Query("LOAD quack;");
			if (load_res->HasError()) {
				load_res = init_conn.Query("LOAD httpfs; LOAD quack;");
			}
			if (load_res->HasError()) {
				pool_db_failed_ = true;
				return nullptr;
			}
			// Best-effort streaming / keep-alive tuning inside the hidden pool DB.
			init_conn.Query("SET GLOBAL quack_fetch_read_ahead = 2;");
			init_conn.Query("SET GLOBAL http_retries = 0;");
			init_conn.Query("SET GLOBAL http_keep_alive = true;");
			pool_db_ = std::move(db);
			return pool_db_;
		} catch (...) {
			pool_db_failed_ = true;
			return nullptr;
		}
	}

	void DetachSlot(const std::shared_ptr<DuckDB> &db, const std::shared_ptr<quack_mesh::PoolSlotRecord> &slot) {
		if (!slot) {
			return;
		}
		if (db) {
			std::lock_guard<std::mutex> ddl_guard(ddl_mu_);
			try {
				Connection c(*db);
				ApplyPerConnectionHttpSettings(c, 2000);
				c.Query("DETACH IF EXISTS " + QuoteMeshSqlIdentifier(slot->catalog_name));
				c.Query("DROP SECRET IF EXISTS " + QuoteMeshSqlIdentifier(slot->secret_name));
			} catch (...) {
			}
		}
		slots_.MarkDetached(slot);
	}

	bool AttachSlot(MeshInstanceState &state, const std::shared_ptr<DuckDB> &db,
	                const std::shared_ptr<quack_mesh::PoolSlotRecord> &slot, const string &uri, bool disable_ssl,
	                const string &token, int64_t deadline_ms) {
		if (!db || !slot) {
			return false;
		}
		std::lock_guard<std::mutex> ddl_guard(ddl_mu_);
		const int64_t rem_ms = deadline_ms - NowEpochMs();
		if (rem_ms <= 0) {
			return false;
		}
		try {
			Connection c(*db);
			ApplyPerConnectionHttpSettings(c, rem_ms);
			ScopedDeadlineWatchdog wd(state, &c, deadline_ms);

			// Clean up any leftover catalog/secret before re-attaching.
			c.Query("DETACH IF EXISTS " + QuoteMeshSqlIdentifier(slot->catalog_name));
			const string sec_sql = StringUtil::Format(
			    "CREATE OR REPLACE SECRET %s (TYPE quack, TOKEN %s, SCOPE %s)",
			    QuoteMeshSqlIdentifier(slot->secret_name), SqlQuote(token), SqlQuote(uri));
			auto sec_res = c.Query(sec_sql);
			if (sec_res->HasError() || wd.Triggered()) {
				c.Query("DROP SECRET IF EXISTS " + QuoteMeshSqlIdentifier(slot->secret_name));
				return false;
			}

			const string att_sql = StringUtil::Format(
			    "ATTACH %s AS %s (TYPE quack, SECRET %s, DISABLE_SSL %s)", SqlQuote(uri),
			    QuoteMeshSqlIdentifier(slot->catalog_name), SqlQuote(slot->secret_name),
			    disable_ssl ? "true" : "false");
			auto att_res = c.Query(att_sql);
			if (att_res->HasError() || wd.Triggered()) {
				c.Query("DETACH IF EXISTS " + QuoteMeshSqlIdentifier(slot->catalog_name));
				c.Query("DROP SECRET IF EXISTS " + QuoteMeshSqlIdentifier(slot->secret_name));
				return false;
			}
			slots_.MarkAttached(slot, uri, disable_ssl, token);
			return true;
		} catch (...) {
			try {
				Connection c(*db);
				c.Query("DETACH IF EXISTS " + QuoteMeshSqlIdentifier(slot->catalog_name));
				c.Query("DROP SECRET IF EXISTS " + QuoteMeshSqlIdentifier(slot->secret_name));
			} catch (...) {
			}
			return false;
		}
	}

	void ReleaseLease(const std::shared_ptr<DuckDB> &db, const std::shared_ptr<quack_mesh::PoolSlotRecord> &slot,
	                  bool mark_unhealthy) {
		const bool must_detach = slots_.PrepareRelease(slot, mark_unhealthy);
		if (must_detach) {
			DetachSlot(db, slot);
		}
		slots_.CompleteRelease(slot, must_detach);
	}

	void EvictPeer(const string &peer_id) {
		auto idle_slots = slots_.EvictPeer(peer_id);
		if (idle_slots.empty()) {
			return;
		}
		std::shared_ptr<DuckDB> db;
		{
			std::lock_guard<std::mutex> guard(init_mu_);
			db = pool_db_;
		}
		for (const auto &slot : idle_slots) {
			DetachSlot(db, slot);
		}
	}

	void Shutdown() {
		shutdown_flag_.store(true, std::memory_order_release);
		auto idle_slots = slots_.Shutdown();
		std::shared_ptr<DuckDB> db;
		{
			std::lock_guard<std::mutex> guard(init_mu_);
			db = std::move(pool_db_);
		}
		for (const auto &slot : idle_slots) {
			DetachSlot(db, slot);
		}
	}

	bool TrySubmit(MeshInstanceState &state, DatabaseInstance *owner_db, const string &peer_id, const string &uri,
	               bool disable_ssl, const string &token, const string &inner_sql, int64_t timeout_ms,
	               uint64_t pool_size, PooledTransportResult &out, string &err_out) {
		auto db = EnsurePoolDb(owner_db);
		if (!db) {
			return false;
		}

		quack_mesh::AcquiredSlot acq;
		if (!slots_.Acquire(peer_id, uri, disable_ssl, token, pool_size, acq)) {
			return false;
		}

		auto lease = std::make_shared<MeshTransportPoolLease>(shared_from_this(), db, acq.slot);
		const int64_t effective_timeout_ms = std::clamp<int64_t>(timeout_ms, 50, 86400000);
		const int64_t deadline_ms = NowEpochMs() + effective_timeout_ms;

		const bool reused_existing_slot = !acq.needs_attach;
		if (acq.needs_detach_before_attach) {
			DetachSlot(db, acq.slot);
		}
		if (acq.needs_attach) {
			if (!AttachSlot(state, db, acq.slot, uri, disable_ssl, token, deadline_ms)) {
				lease->MarkUnhealthy();
				return false;
			}
		}

		auto submit_once = [&](unique_ptr<Connection> &conn_out, unique_ptr<QueryResult> &res_out,
		                       bool &hit_deadline_out) {
			hit_deadline_out = false;
			const int64_t rem_ms = std::max<int64_t>(50, deadline_ms - NowEpochMs());
			conn_out = make_uniq<Connection>(*db);
			ApplyPerConnectionHttpSettings(*conn_out, rem_ms);
			const string call_sql = BuildQuackQueryByNameCall(acq.slot->catalog_name, inner_sql);
			ScopedDeadlineWatchdog wd(state, conn_out.get(), deadline_ms);
			res_out = conn_out->Submit(call_sql);
			hit_deadline_out = wd.Triggered() || NowEpochMs() >= deadline_ms;
			wd.Reset();
		};

		unique_ptr<Connection> conn;
		unique_ptr<QueryResult> res;
		bool hit_deadline = false;
		submit_once(conn, res, hit_deadline);

		if (res && !res->HasError() && !hit_deadline) {
			out.conn = std::move(conn);
			out.res = std::move(res);
			out.lease = std::static_pointer_cast<void>(std::move(lease));
			return true;
		}

		if (hit_deadline) {
			res.reset();
			conn.reset();
			lease->MarkUnhealthy();
			err_out = "MESH_DEADLINE: query deadline exceeded";
			return false;
		}

		const string first_err = res ? res->GetError() : "IO Error: pooled query returned null result";
		res.reset();
		conn.reset();

		const bool is_stale_slot_err =
		    IsRetryableMeshTransportError(first_err) || first_err.find("does not exist") != string::npos ||
		    first_err.find("Invalid connection id") != string::npos ||
		    (reused_existing_slot && first_err.find("Authorization failed") != string::npos);
		if (!is_stale_slot_err) {
			// Deterministic remote SQL/auth/mesh error: TCP connection is healthy; surface directly without fallback.
			err_out = first_err;
			return false;
		}

		// Stale keep-alive slot after server restart/disconnect: detach & re-attach once within remaining budget.
		if (reused_existing_slot && NowEpochMs() + 50 < deadline_ms) {
			DetachSlot(db, acq.slot);
			if (AttachSlot(state, db, acq.slot, uri, disable_ssl, token, deadline_ms)) {
				submit_once(conn, res, hit_deadline);
				if (res && !res->HasError() && !hit_deadline) {
					out.conn = std::move(conn);
					out.res = std::move(res);
					out.lease = std::static_pointer_cast<void>(std::move(lease));
					return true;
				}
				if (hit_deadline) {
					res.reset();
					conn.reset();
					lease->MarkUnhealthy();
					err_out = "MESH_DEADLINE: query deadline exceeded";
					return false;
				}
				const string retry_err = res ? res->GetError() : "IO Error: pooled retry returned null result";
				res.reset();
				conn.reset();
				if (!IsRetryableMeshTransportError(retry_err)) {
					err_out = retry_err;
					return false;
				}
			}
		}

		// Transport failure on pooled slot: detach on release and let caller fall back / failover cleanly.
		lease->MarkUnhealthy();
		return false;
	}

private:
	string node_id_;
	int64_t started_at_ms_ = 0;
	std::atomic<bool> shutdown_flag_{false};
	std::mutex init_mu_;
	std::shared_ptr<DuckDB> pool_db_;
	bool pool_db_failed_ = false;
	std::mutex ddl_mu_;
	quack_mesh::PeerSlotTable slots_;
};

MeshTransportPoolLease::~MeshTransportPoolLease() {
	if (pool && slot) {
		pool->ReleaseLease(db, slot, unhealthy.load(std::memory_order_acquire));
	}
}

std::mutex g_pool_registry_mu;
std::unordered_map<const MeshInstanceState *, std::shared_ptr<MeshTransportPool>> g_pool_registry;

std::shared_ptr<MeshTransportPool> GetOrCreatePool(const MeshInstanceState &state, const string &node_id,
                                                   int64_t started_at_ms) {
	std::shared_ptr<MeshTransportPool> stale;
	std::shared_ptr<MeshTransportPool> active;
	{
		std::lock_guard<std::mutex> guard(g_pool_registry_mu);
		auto it = g_pool_registry.find(&state);
		if (it != g_pool_registry.end()) {
			if (it->second->MatchesInstance(node_id, started_at_ms)) {
				return it->second;
			}
			stale = std::move(it->second);
			g_pool_registry.erase(it);
		}
		active = std::make_shared<MeshTransportPool>(node_id, started_at_ms);
		g_pool_registry[&state] = active;
	}
	if (stale) {
		stale->Shutdown();
	}
	return active;
}

} // namespace

bool TrySubmitPooledQuackQuery(MeshInstanceState &state, const string &peer_id, const string &uri, bool disable_ssl,
                               const string &token, const string &inner_sql, int64_t timeout_ms, uint64_t pool_size,
                               PooledTransportResult &out, string &err_out) {
	out.Reset();
	err_out.clear();
	if (pool_size == 0 || peer_id.empty() || uri.empty() || token.empty() || inner_sql.empty()) {
		return false;
	}

	string node_id;
	int64_t started_at_ms = 0;
	DatabaseInstance *owner_db = nullptr;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (state.auth_mode == "quack_oauth") {
			return false;
		}
		if (static_cast<bool>(state.host_connection_marker)) {
			return false;
		}
		if (!state.ssl_ca_file.empty()) {
			return false;
		}
		node_id = state.node_id;
		started_at_ms = state.started_at_ms;
		owner_db = state.owner_db;
	}

	if (owner_db && !Settings::Get<EnableExternalAccessSetting>(*owner_db)) {
		return false;
	}

	auto pool = GetOrCreatePool(state, node_id, started_at_ms);
	return pool->TrySubmit(state, owner_db, peer_id, uri, disable_ssl, token, inner_sql, timeout_ms, pool_size, out,
	                       err_out);
}

void MarkPooledLeaseUnhealthy(const std::shared_ptr<void> &lease) {
	if (!lease) {
		return;
	}
	auto *raw = static_cast<MeshTransportPoolLease *>(lease.get());
	raw->MarkUnhealthy();
}

void EvictTransportPoolPeer(const MeshInstanceState &state, const string &peer_id) {
	if (peer_id.empty()) {
		return;
	}
	std::shared_ptr<MeshTransportPool> pool;
	{
		std::lock_guard<std::mutex> guard(g_pool_registry_mu);
		auto it = g_pool_registry.find(&state);
		if (it != g_pool_registry.end()) {
			pool = it->second;
		}
	}
	if (pool) {
		pool->EvictPeer(peer_id);
	}
}

void ShutdownTransportPool(const MeshInstanceState &state) {
	std::shared_ptr<MeshTransportPool> pool;
	{
		std::lock_guard<std::mutex> guard(g_pool_registry_mu);
		auto it = g_pool_registry.find(&state);
		if (it != g_pool_registry.end()) {
			pool = std::move(it->second);
			g_pool_registry.erase(it);
		}
	}
	if (pool) {
		pool->Shutdown();
	}
}

} // namespace duckdb
