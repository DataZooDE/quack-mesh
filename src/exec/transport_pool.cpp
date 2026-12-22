#include "quack_mesh/transport_pool.hpp"

#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh/quack_transport.hpp"

#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/common/constants.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/external_extension_provider.hpp"
#include "duckdb/main/extension_install_info.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/main/settings.hpp"

#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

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

/// M2: Returns true iff `owner_db` has non-default HTTP/TLS settings or a matching scoped `quack` secret
/// with custom attributes (e.g. `ssl_fingerprint`, `extra_http_headers`, custom CA/TLS keys) that are not
/// carried into the hidden pool DB, requiring graceful decline to ephemeral `quack_query`.
bool OwnerHasCustomTlsOrSecretPolicy(DatabaseInstance &owner_db, const string &uri) {
	// 1. Check built-in http_proxy setting
	if (!owner_db.config.options.http_proxy.empty()) {
		return true;
	}

	// 2. Check httpfs TLS settings on owner_db without creating a Connection
	{
		ExtensionOption ca_opt;
		if (owner_db.config.TryGetExtensionOption(Identifier("ca_cert_file"), ca_opt) &&
		    ca_opt.setting_index.IsValid()) {
			Value val;
			if (owner_db.config.user_settings.TryGetSetting(ca_opt.setting_index.GetIndex(), val) && !val.IsNull() &&
			    !val.ToString().empty()) {
				return true;
			}
		}
	}
	{
		ExtensionOption verify_opt;
		if (owner_db.config.TryGetExtensionOption(Identifier("enable_server_cert_verification"), verify_opt) &&
		    verify_opt.setting_index.IsValid()) {
			Value val;
			if (owner_db.config.user_settings.TryGetSetting(verify_opt.setting_index.GetIndex(), val) &&
			    !val.IsNull() && val != verify_opt.default_value) {
				return true;
			}
		}
	}

	// 3. Check matching scoped `quack` secrets in owner_db's SecretManager for non-token attributes.
	// M1: Use VisibilityBound::AllCommitted() so runtime-committed secrets remain visible even when
	// an older transaction holds open a snapshot on the system catalog (GetSystemTransaction only sees Through(0)).
	try {
		auto &sm = SecretManager::Get(owner_db);
		CatalogTransaction txn(owner_db, MAX_TRANSACTION_ID, VisibilityBound::AllCommitted());
		for (const auto &entry : sm.AllSecrets(txn)) {
			if (!entry.secret || StringUtil::Lower(entry.secret->GetType().GetIdentifierName()) != "quack") {
				continue;
			}
			const auto &scopes = entry.secret->GetScope();
			bool scope_matches = scopes.empty();
			if (!scope_matches) {
				for (const auto &sc : scopes) {
					if (sc.empty() || uri == sc || StringUtil::StartsWith(uri, sc)) {
						scope_matches = true;
						break;
					}
				}
			}
			if (!scope_matches) {
				continue;
			}
			const auto *kv = dynamic_cast<const KeyValueSecret *>(entry.secret.get());
			if (!kv) {
				return true;
			}
			for (const auto &pair : kv->secret_map) {
				const string lk = StringUtil::Lower(pair.first.GetIdentifierName());
				if (lk == "token") {
					continue;
				}
				if (!pair.second.IsNull() && !pair.second.ToString().empty()) {
					return true;
				}
			}
		}
	} catch (...) {
		// Fail closed if secret inspection unexpectedly fails.
		return true;
	}
	return false;
}

/// M9: Reads `owner_db`'s effective `quack_fetch_read_ahead` setting without creating a `Connection` on `owner_db`.
/// Respects explicit operator overrides of `quack_fetch_read_ahead`, `mesh_tune_quack_streaming = false`, and
/// `lock_configuration = true`.
int64_t ComputeEffectiveOwnerFetchReadAhead(DatabaseInstance &owner_db) {
	ExtensionOption ra_opt;
	if (owner_db.config.TryGetExtensionOption(Identifier("quack_fetch_read_ahead"), ra_opt) &&
	    ra_opt.setting_index.IsValid()) {
		Value ra_val;
		if (owner_db.config.user_settings.TryGetSetting(ra_opt.setting_index.GetIndex(), ra_val) && !ra_val.IsNull()) {
			try {
				return std::max<int64_t>(0, ra_val.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>());
			} catch (...) {
			}
		}
	}

	bool tune_enabled = true;
	ExtensionOption tune_opt;
	if (owner_db.config.TryGetExtensionOption(Identifier("mesh_tune_quack_streaming"), tune_opt) &&
	    tune_opt.setting_index.IsValid()) {
		Value tune_val;
		if (owner_db.config.user_settings.TryGetSetting(tune_opt.setting_index.GetIndex(), tune_val) &&
		    !tune_val.IsNull()) {
			try {
				tune_enabled = tune_val.DefaultCastAs(LogicalType::BOOLEAN).GetValue<bool>();
			} catch (...) {
			}
		}
	}

	if (!tune_enabled || Settings::Get<LockConfigurationSetting>(owner_db)) {
		return 0;
	}
	return 2;
}

/// Applies the owner's effective `quack_fetch_read_ahead` value directly onto a pooled `Connection`
/// (overriding any `pool_db_` default or `ApplyPerConnectionHttpSettings` fallback).
void ApplyPoolConnectionReadAhead(Connection &conn, int64_t read_ahead) {
	if (!conn.context) {
		return;
	}
	auto &db_config = DBConfig::GetConfig(*conn.context);
	ExtensionOption ra_opt;
	if (!db_config.TryGetExtensionOption(Identifier("quack_fetch_read_ahead"), ra_opt) ||
	    !ra_opt.setting_index.IsValid()) {
		return;
	}
	try {
		Value v = Value::BIGINT(std::max<int64_t>(0, read_ahead)).DefaultCastAs(ra_opt.type);
		if (ra_opt.set_function) {
			ra_opt.set_function(*conn.context, SetScope::LOCAL, v);
		}
		conn.context->config.user_settings.SetUserSetting(ra_opt.setting_index.GetIndex(), std::move(v));
	} catch (...) {
	}
}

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

	uint64_t PeerGeneration(const string &peer_id) const {
		return slots_.PeerGeneration(peer_id);
	}

	size_t AttachedSlotCount(const string &peer_id) const {
		return slots_.AttachedSlotCount(peer_id);
	}

	std::shared_ptr<DuckDB> EnsurePoolDb(DatabaseInstance &owner_db, int64_t initial_read_ahead) {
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
			cfg.linked_extensions = owner_db.config.linked_extensions;
			if (owner_db.config.options.maximum_threads > 0) {
				pool_threads = std::clamp<uint64_t>(owner_db.config.options.maximum_threads, 2, 8);
			}
			if (Settings::Get<AllowUnsignedExtensionsSetting>(owner_db)) {
				cfg.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
			}
			const string ext_dir = Settings::Get<ExtensionDirectorySetting>(owner_db);
			if (!ext_dir.empty()) {
				cfg.SetOptionByName("extension_directory", Value(ext_dir));
			}
			cfg.SetOptionByName("threads", Value::UBIGINT(pool_threads));
			auto db = std::make_shared<DuckDB>(nullptr, &cfg);
			if (!db->instance->config.GetExternalExtensionProvider().SupportsExternalExtensions() &&
			    owner_db.config.GetExternalExtensionProvider().SupportsExternalExtensions()) {
				db->instance->config.SetExternalExtensionProvider(
				    make_shared_ptr<ForwardingExternalExtensionProvider>(owner_db.shared_from_this()));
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
			// M9: Propagate owner DB's effective read-ahead instead of hardcoding 2.
			init_conn.Query(StringUtil::Format("SET GLOBAL quack_fetch_read_ahead = %lld;",
			                                   static_cast<long long>(std::max<int64_t>(0, initial_read_ahead))));
			init_conn.Query("SET GLOBAL http_retries = 0;");
			init_conn.Query("SET GLOBAL http_keep_alive = true;");
			pool_db_ = std::move(db);
			return pool_db_;
		} catch (...) {
			pool_db_failed_ = true;
			return nullptr;
		}
	}

	~MeshTransportPool() {
		JoinBackgroundDetaches();
	}

	bool DetachSlot(const std::shared_ptr<DuckDB> &db, const std::shared_ptr<quack_mesh::PoolSlotRecord> &slot,
	                MeshInstanceState *state = nullptr, int64_t deadline_ms = 0) {
		if (!slot) {
			return true;
		}
		bool cleanup_completed = false;
		if (!db) {
			cleanup_completed = true;
		} else {
			// H4 + L3 + R3-8: Per-slot mutex isolates DETACH I/O and bounds it to the caller's remaining
			// deadline, tracking whether DETACH + DROP SECRET actually completed so timed-out retired slots
			// still queue background cleanup on release instead of leaking catalogs/secrets.
			std::lock_guard<std::mutex> ddl_guard(slot->ddl_mu);
			int64_t timeout_ms = 2000;
			if (deadline_ms > 0) {
				const int64_t rem_ms = deadline_ms - NowEpochMs();
				if (rem_ms <= 0) {
					slots_.MarkDetached(slot, /*cleanup_completed=*/false);
					return false;
				}
				timeout_ms = std::clamp<int64_t>(rem_ms, 50, 2000);
			}
			try {
				Connection c(*db);
				ApplyPerConnectionHttpSettings(c, timeout_ms);
				if (state && deadline_ms > 0) {
					const int64_t eff_deadline = std::min<int64_t>(deadline_ms, NowEpochMs() + timeout_ms);
					ScopedDeadlineWatchdog wd(*state, &c, eff_deadline);
					auto d_res = c.Query("DETACH IF EXISTS " + QuoteMeshSqlIdentifier(slot->catalog_name));
					if (!wd.Triggered() && d_res && !d_res->HasError()) {
						auto s_res = c.Query("DROP SECRET IF EXISTS " + QuoteMeshSqlIdentifier(slot->secret_name));
						if (!wd.Triggered() && s_res && !s_res->HasError()) {
							cleanup_completed = true;
						}
					}
				} else {
					auto d_res = c.Query("DETACH IF EXISTS " + QuoteMeshSqlIdentifier(slot->catalog_name));
					auto s_res = c.Query("DROP SECRET IF EXISTS " + QuoteMeshSqlIdentifier(slot->secret_name));
					if (d_res && !d_res->HasError() && s_res && !s_res->HasError()) {
						cleanup_completed = true;
					}
				}
			} catch (...) {
			}
		}
		slots_.MarkDetached(slot, cleanup_completed);
		return cleanup_completed;
	}

	bool AttachSlot(MeshInstanceState &state, const std::shared_ptr<DuckDB> &db,
	                const std::shared_ptr<quack_mesh::PoolSlotRecord> &slot, const string &uri, bool disable_ssl,
	                const string &token, int64_t deadline_ms, int64_t owner_read_ahead) {
		if (!db || !slot) {
			return false;
		}
		// H4: Per-slot mutex isolates remote ATTACH I/O so a blackholed peer never blocks healthy peers.
		std::lock_guard<std::mutex> ddl_guard(slot->ddl_mu);
		const int64_t rem_ms = deadline_ms - NowEpochMs();
		if (rem_ms <= 0) {
			return false;
		}
		try {
			Connection c(*db);
			ApplyPerConnectionHttpSettings(c, rem_ms);
			ApplyPoolConnectionReadAhead(c, owner_read_ahead);
			ScopedDeadlineWatchdog wd(state, &c, deadline_ms);

			// Clean up any leftover catalog/secret before re-attaching.
			c.Query("DETACH IF EXISTS " + QuoteMeshSqlIdentifier(slot->catalog_name));
			const string sec_sql = StringUtil::Format(
			    "CREATE OR REPLACE SECRET %s (TYPE quack, TOKEN %s, SCOPE %s)",
			    QuoteMeshSqlIdentifier(slot->secret_name), SqlQuote(token), SqlQuote(uri));
			auto sec_res = c.Query(sec_sql);
			if (sec_res->HasError() || wd.Triggered()) {
				auto s_drop = c.Query("DROP SECRET IF EXISTS " + QuoteMeshSqlIdentifier(slot->secret_name));
				slots_.MarkDetached(slot, s_drop && !s_drop->HasError() && !wd.Triggered());
				return false;
			}

			const string att_sql = StringUtil::Format(
			    "ATTACH %s AS %s (TYPE quack, SECRET %s, DISABLE_SSL %s)", SqlQuote(uri),
			    QuoteMeshSqlIdentifier(slot->catalog_name), SqlQuote(slot->secret_name),
			    disable_ssl ? "true" : "false");
			auto att_res = c.Query(att_sql);
			if (att_res->HasError() || wd.Triggered()) {
				auto d_res = c.Query("DETACH IF EXISTS " + QuoteMeshSqlIdentifier(slot->catalog_name));
				auto s_res = c.Query("DROP SECRET IF EXISTS " + QuoteMeshSqlIdentifier(slot->secret_name));
				const bool cleaned =
				    d_res && !d_res->HasError() && s_res && !s_res->HasError() && !wd.Triggered();
				slots_.MarkDetached(slot, cleaned);
				return false;
			}
			slots_.MarkAttached(slot, uri, disable_ssl, token);
			return true;
		} catch (...) {
			bool cleaned = false;
			try {
				Connection c(*db);
				auto d_res = c.Query("DETACH IF EXISTS " + QuoteMeshSqlIdentifier(slot->catalog_name));
				auto s_res = c.Query("DROP SECRET IF EXISTS " + QuoteMeshSqlIdentifier(slot->secret_name));
				cleaned = d_res && !d_res->HasError() && s_res && !s_res->HasError();
			} catch (...) {
			}
			slots_.MarkDetached(slot, cleaned);
			return false;
		}
	}

	void DetachSlotsAsyncOrSync(const std::shared_ptr<DuckDB> &db,
	                            std::vector<std::shared_ptr<quack_mesh::PoolSlotRecord>> slots_to_detach) {
		if (!db || slots_to_detach.empty()) {
			return;
		}
		auto run_detach_batch = [db, slots_to_detach]() {
			for (const auto &slot : slots_to_detach) {
				if (!slot) {
					continue;
				}
				std::lock_guard<std::mutex> ddl_guard(slot->ddl_mu);
				try {
					Connection c(*db);
					ApplyPerConnectionHttpSettings(c, 1000);
					c.Query("DETACH IF EXISTS " + QuoteMeshSqlIdentifier(slot->catalog_name));
					c.Query("DROP SECRET IF EXISTS " + QuoteMeshSqlIdentifier(slot->secret_name));
				} catch (...) {
				}
			}
		};
		if (shutdown_flag_.load(std::memory_order_acquire)) {
			run_detach_batch();
			return;
		}
		// R3-7: Catch std::system_error / thread creation failure and fall back to synchronous detach
		// so peer eviction/revocation cleanup can never throw and abort caller persistence!
		try {
			auto done = std::make_shared<std::atomic<bool>>(false);
			// Copy (do not move) run_detach_batch so the catch fallback still owns db & slots_to_detach
			// if std::thread construction throws std::system_error.
			std::thread th([run_detach_batch, done]() {
				run_detach_batch();
				done->store(true, std::memory_order_release);
			});
			std::vector<std::thread> finished;
			{
				std::lock_guard<std::mutex> guard(bg_detach_mu_);
				for (auto it = bg_detaches_.begin(); it != bg_detaches_.end();) {
					if (it->done->load(std::memory_order_acquire)) {
						finished.push_back(std::move(it->th));
						it = bg_detaches_.erase(it);
					} else {
						++it;
					}
				}
				bg_detaches_.push_back(BgDetachTask{std::move(th), std::move(done)});
			}
			for (auto &t : finished) {
				if (t.joinable()) {
					t.join();
				}
			}
		} catch (...) {
			run_detach_batch();
		}
	}

	void ReleaseLease(const std::shared_ptr<DuckDB> &db, const std::shared_ptr<quack_mesh::PoolSlotRecord> &slot,
	                  bool mark_unhealthy) {
		bool is_retired = false;
		const bool must_detach = slots_.PrepareRelease(slot, mark_unhealthy, &is_retired);
		if (must_detach && is_retired) {
			// R3-8: Retired slot (including one whose earlier bounded DetachSlot timed out) queues
			// cleanup on the background detach path so catalogs/secrets never leak until mesh_down!
			(void)slots_.CompleteRelease(slot, /*detached=*/true, /*cleanup_completed=*/true);
			DetachSlotsAsyncOrSync(db, {slot});
			return;
		}
		bool cleanup_completed = true;
		if (must_detach) {
			cleanup_completed = DetachSlot(db, slot);
		}
		// F3: If EvictPeer/Shutdown retired this slot between PrepareRelease and CompleteRelease
		// while still attached/dirty, CompleteRelease hands cleanup ownership back here.
		if (slots_.CompleteRelease(slot, must_detach, cleanup_completed)) {
			DetachSlotsAsyncOrSync(db, {slot});
		}
	}

	void EvictPeer(const string &peer_id) {
		attach_backoff_.ClearPeer(peer_id);
		auto idle_slots = slots_.EvictPeer(peer_id);
		if (idle_slots.empty()) {
			return;
		}
		for (const auto &slot : idle_slots) {
			slots_.MarkDetached(slot, /*cleanup_completed=*/true);
		}
		std::shared_ptr<DuckDB> db;
		{
			std::lock_guard<std::mutex> guard(init_mu_);
			db = pool_db_;
		}
		DetachSlotsAsyncOrSync(db, std::move(idle_slots));
	}

	void Shutdown() {
		shutdown_flag_.store(true, std::memory_order_release);
		attach_backoff_.ClearAll();
		auto idle_slots = slots_.Shutdown();
		JoinBackgroundDetaches();
		std::shared_ptr<DuckDB> db;
		{
			std::lock_guard<std::mutex> guard(init_mu_);
			db = std::move(pool_db_);
		}
		for (const auto &slot : idle_slots) {
			DetachSlot(db, slot);
		}
	}

	bool TrySubmit(DatabaseInstance &owner_db, MeshInstanceState &state, const string &peer_id, const string &uri,
	               bool disable_ssl, const string &token, const string &inner_sql, int64_t deadline_ms,
	               uint64_t pool_size, uint64_t expected_peer_gen, int64_t owner_read_ahead,
	               PooledTransportResult &out, string &err_out) {
		if (NowEpochMs() >= deadline_ms) {
			return false;
		}

		auto db = EnsurePoolDb(owner_db, owner_read_ahead);
		if (!db) {
			return false;
		}
		if (NowEpochMs() >= deadline_ms) {
			return false;
		}

		const quack_mesh::AttachBackoffKey backoff_key{peer_id, uri, disable_ssl, quack_mesh::HashTokenFnv1a64(token)};

		quack_mesh::AcquiredSlot acq;
		if (!slots_.AcquireWithGeneration(peer_id, uri, disable_ssl, token, pool_size, expected_peer_gen, acq)) {
			return false;
		}

		auto lease = std::make_shared<MeshTransportPoolLease>(shared_from_this(), db, acq.slot);

		const bool reused_existing_slot = !acq.needs_attach;
		if (acq.needs_attach && attach_backoff_.IsBlocked(backoff_key, NowEpochMs())) {
			// M5: Fast-path decline while negative ATTACH backoff is active (do not poison slot unnecessarily).
			return false;
		}

		if (acq.needs_detach_before_attach) {
			DetachSlot(db, acq.slot, &state, deadline_ms);
			if (NowEpochMs() >= deadline_ms) {
				lease->MarkUnhealthy();
				err_out = "MESH_DEADLINE: query deadline exceeded";
				return false;
			}
		}
		if (acq.needs_attach) {
			if (!AttachSlot(state, db, acq.slot, uri, disable_ssl, token, deadline_ms, owner_read_ahead)) {
				attach_backoff_.RecordFailure(backoff_key, NowEpochMs());
				lease->MarkUnhealthy();
				return false;
			}
			attach_backoff_.RecordSuccess(backoff_key);
		}

		auto submit_once = [&](unique_ptr<Connection> &conn_out, unique_ptr<QueryResult> &res_out,
		                       bool &hit_deadline_out) {
			hit_deadline_out = false;
			const int64_t rem_ms = deadline_ms - NowEpochMs();
			if (rem_ms <= 0) {
				hit_deadline_out = true;
				return;
			}
			conn_out = make_uniq<Connection>(*db);
			ApplyPerConnectionHttpSettings(*conn_out, std::max<int64_t>(50, rem_ms));
			// M9: Always enforce owner's current effective quack_fetch_read_ahead on this pooled connection.
			ApplyPoolConnectionReadAhead(*conn_out, owner_read_ahead);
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

		// H3 + M3 + L2: Classify deterministically before any retry or slot health decision.
		const auto err_kind =
		    quack_mesh::ClassifyPooledQuackError(first_err, acq.slot->catalog_name, reused_existing_slot);
		if (err_kind == quack_mesh::PooledQuackErrorKind::Deterministic) {
			if (!quack_mesh::IsSlotPreservingRemoteMeshError(first_err)) {
				// Defensive H3 guard: untagged non-MESH_* error may indicate an unknown session-fatal
				// quack state; detach & recreate on release while still surfacing err_out directly.
				lease->MarkUnhealthy();
			}
			err_out = first_err;
			return false;
		}

		// StaleSession or Transport on a reused keep-alive slot: detach & re-attach ONCE within remaining budget.
		if (reused_existing_slot && NowEpochMs() + 50 < deadline_ms) {
			DetachSlot(db, acq.slot, &state, deadline_ms);
			if (NowEpochMs() >= deadline_ms) {
				lease->MarkUnhealthy();
				err_out = "MESH_DEADLINE: query deadline exceeded";
				return false;
			}
			if (AttachSlot(state, db, acq.slot, uri, disable_ssl, token, deadline_ms, owner_read_ahead)) {
				attach_backoff_.RecordSuccess(backoff_key);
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
				const auto retry_kind =
				    quack_mesh::ClassifyPooledQuackError(retry_err, acq.slot->catalog_name, /*reused=*/false);
				if (retry_kind == quack_mesh::PooledQuackErrorKind::Deterministic) {
					if (!quack_mesh::IsSlotPreservingRemoteMeshError(retry_err)) {
						lease->MarkUnhealthy();
					}
					err_out = retry_err;
					return false;
				}
			} else {
				attach_backoff_.RecordFailure(backoff_key, NowEpochMs());
			}
		}

		// Transport / stale failure on pooled slot: detach on release and let caller fall back / failover cleanly.
		lease->MarkUnhealthy();
		return false;
	}

private:
	struct BgDetachTask {
		std::thread th;
		std::shared_ptr<std::atomic<bool>> done;
	};

	void JoinBackgroundDetaches() {
		std::vector<BgDetachTask> tasks;
		{
			std::lock_guard<std::mutex> guard(bg_detach_mu_);
			tasks.swap(bg_detaches_);
		}
		for (auto &task : tasks) {
			if (task.th.joinable() && task.th.get_id() != std::this_thread::get_id()) {
				task.th.join();
			}
		}
	}

	string node_id_;
	int64_t started_at_ms_ = 0;
	std::atomic<bool> shutdown_flag_{false};
	std::mutex init_mu_;
	std::shared_ptr<DuckDB> pool_db_;
	bool pool_db_failed_ = false;
	std::mutex bg_detach_mu_;
	std::vector<BgDetachTask> bg_detaches_;
	quack_mesh::PeerSlotTable slots_;
	quack_mesh::AttachFailureBackoffCache attach_backoff_;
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

bool TrySubmitPooledQuackQuery(DatabaseInstance &owner_db, MeshInstanceState &state, const string &peer_id,
                               const string &uri, bool disable_ssl, const string &token, const string &inner_sql,
                               int64_t timeout_ms, uint64_t pool_size, PooledTransportResult &out, string &err_out) {
	out.Reset();
	err_out.clear();

	// H4: Compute absolute deadline ONCE at entry before acquiring any locks.
	const int64_t effective_timeout_ms = std::clamp<int64_t>(timeout_ms, 50, 86400000);
	const int64_t deadline_ms = NowEpochMs() + effective_timeout_ms;

	if (pool_size == 0 || peer_id.empty() || uri.empty() || token.empty() || inner_sql.empty()) {
		return false;
	}

	// H2: Respect enable_external_access sandbox before creating any pool entry or hidden DB.
	if (!Settings::Get<EnableExternalAccessSetting>(owner_db)) {
		return false;
	}

	// M2: Decline pooling when owner DB has custom TLS/proxy settings or scoped `quack` secrets with
	// non-token attributes (ssl_fingerprint, extra_http_headers, custom CA).
	if (OwnerHasCustomTlsOrSecretPolicy(owner_db, uri)) {
		return false;
	}

	// M3: Verify that `peer_id` still has an active, non-revoked link matching the caller's exact
	// `(uri, effective_token, disable_ssl)` under `state.mu` both before pool lookup and after snapshotting
	// `peer_gen`, preventing a dropped or rotated link credential from attaching a stale pooled slot.
	auto link_matches_locked = [&](const MeshInstanceState &s) -> bool {
		if (!s.initialized) {
			return false;
		}
		if (s.revocations.find(peer_id) != s.revocations.end()) {
			return false;
		}
		auto lit = s.links.find(peer_id);
		if (lit == s.links.end() || lit->second.state == "DOWN") {
			return false;
		}
		const auto &link = lit->second;
		if (link.uri != uri) {
			return false;
		}
		if (EffectiveLinkDisableSsl(s, link) != disable_ssl) {
			return false;
		}
		const bool flat_discovery = !s.dns_domain.empty() || !s.tunnel_secret.empty() || s.mdns_enabled;
		const string expected_token =
		    !link.outbound_token.empty() ? link.outbound_token : (flat_discovery ? "dns-mesh" : "");
		return expected_token == token;
	};

	string node_id;
	int64_t started_at_ms = 0;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		// L2 + M3: Never recreate a transport pool after mesh_down() or for a dropped/rotated link.
		if (!link_matches_locked(state)) {
			return false;
		}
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
	}

	auto pool = GetOrCreatePool(state, node_id, started_at_ms);
	// L3 + M3: Snapshot peer generation before re-checking live link credentials so any concurrent
	// EvictPeer / drop / token rotation is detected either here or in AcquireWithGeneration.
	const uint64_t peer_gen = pool->PeerGeneration(peer_id);
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (!link_matches_locked(state)) {
			return false;
		}
	}

	const int64_t owner_read_ahead = ComputeEffectiveOwnerFetchReadAhead(owner_db);
	return pool->TrySubmit(owner_db, state, peer_id, uri, disable_ssl, token, inner_sql, deadline_ms, pool_size,
	                       peer_gen, owner_read_ahead, out, err_out);
}

bool TrySubmitPooledQuackQuery(MeshInstanceState &state, const string &peer_id, const string &uri, bool disable_ssl,
                               const string &token, const string &inner_sql, int64_t timeout_ms, uint64_t pool_size,
                               PooledTransportResult &out, string &err_out) {
	out.Reset();
	err_out.clear();
	DatabaseInstance *owner_db = nullptr;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		owner_db = state.owner_db;
	}
	if (!owner_db) {
		// H2: Fail closed to ephemeral path if owner_db is unavailable (never bypass EnableExternalAccess).
		return false;
	}
	return TrySubmitPooledQuackQuery(*owner_db, state, peer_id, uri, disable_ssl, token, inner_sql, timeout_ms,
	                                 pool_size, out, err_out);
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

bool HasActiveTransportPool(const MeshInstanceState &state) {
	std::lock_guard<std::mutex> guard(g_pool_registry_mu);
	return g_pool_registry.find(&state) != g_pool_registry.end();
}

size_t GetTransportPoolAttachedSlotCount(const MeshInstanceState &state, const string &peer_id) {
	std::shared_ptr<MeshTransportPool> pool;
	{
		std::lock_guard<std::mutex> guard(g_pool_registry_mu);
		auto it = g_pool_registry.find(&state);
		if (it != g_pool_registry.end()) {
			pool = it->second;
		}
	}
	return pool ? pool->AttachedSlotCount(peer_id) : 0;
}

} // namespace duckdb
