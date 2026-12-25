#pragma once

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/storage/storage_extension.hpp"
#include "duckdb/storage/table_storage_info.hpp"
#include "duckdb/transaction/transaction.hpp"
#include "duckdb/transaction/transaction_manager.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/fragment_planner.hpp"
#include "quack_mesh/mesh_state.hpp"

#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace duckdb {

struct MeshColumnStats {
	uint64_t ndv = 0;
	bool has_min_max = false;
	string min_str;
	string max_str;
	bool has_null = true;
	bool has_no_null = true;
	// W4: VARCHAR / StringStats zone-map fields
	bool has_string_stats = false;
	bool has_str_min_max = false;
	string str_min_bytes;
	string str_max_bytes;
	bool str_min_exact = false;
	bool str_max_exact = false;
	bool str_has_unicode = true;
	bool str_has_max_length = false;
	uint32_t str_max_length = 0;
};

class MeshCatalog;
class MeshSchemaEntry;

struct PendingMeshWrite {
	string target_node;
	quack_mesh::EnvelopeKind kind = quack_mesh::EnvelopeKind::WRITE;
	string sql;
	string schema_hash;
	string qid;
	int64_t batch = 0;
	bool invalidates_catalog = false;
};

struct MeshTxCatalogOverlay {
	bool loaded = false;
	case_insensitive_map_t<unique_ptr<MeshSchemaEntry>> schemas;
};

class MeshTransaction : public Transaction {
public:
	MeshTransaction(TransactionManager &manager, ClientContext &context);
	~MeshTransaction() override;

	vector<PendingMeshWrite> pending_writes;
	string remote_tx_id;
	string remote_tx_node;
	bool remote_tx_open = false;
	bool remote_tx_invalidates_catalog = false;
	std::unordered_set<string> dirtied_tables;

	// M11: Ordered applied write keys ("qid:batch") for signed TX_COMMIT manifest verification.
	vector<string> applied_write_keys;
	std::unordered_set<string> applied_write_key_set;

	// H6: Transaction-scoped private catalog overlay (never pollutes shared MeshCatalog::schemas).
	std::unordered_map<string, unique_ptr<MeshTxCatalogOverlay>> tx_catalog_overlays;

	// Saved session metadata for best-effort TX_ROLLBACK inside RollbackTransaction(Transaction &)
	DatabaseInstance *db = nullptr;
	string principal_token;
	string session_tz;
	int64_t query_timeout_ms = 60000;
};

class MeshTransactionManager : public TransactionManager {
public:
	explicit MeshTransactionManager(AttachedDatabase &db);
	~MeshTransactionManager() override;

	Transaction &StartTransaction(ClientContext &context) override;
	ErrorData CommitTransaction(ClientContext &context, Transaction &transaction) override;
	void RollbackTransaction(Transaction &transaction) override;
	void Checkpoint(ClientContext &context, bool force = false) override;

private:
	mutex lock;
	reference_map_t<Transaction, unique_ptr<MeshTransaction>> transactions;
};

class MeshTableEntry : public TableCatalogEntry {
public:
	MeshTableEntry(Catalog &catalog, SchemaCatalogEntry &schema, CreateTableInfo &info, string schema_hash_p,
	               string table_type_p);

	const string schema_hash;
	const string remote_table_type;

	const ColumnList &GetColumns() const override;
	unique_ptr<BaseStatistics> GetStatistics(ClientContext &context, column_t column_id) override;
	TableFunction GetScanFunction(ClientContext &context, unique_ptr<FunctionData> &bind_data) override;
	TableStorageInfo GetStorageInfo(ClientContext &context) override;
	bool IsDuckTable() const override {
		return false;
	}

private:
	ColumnList columns;
};

class MeshSchemaEntry : public SchemaCatalogEntry {
public:
	MeshSchemaEntry(Catalog &catalog, CreateSchemaInfo &info, bool is_tx_overlay_p = false);

	const bool is_tx_overlay = false;

	void AddOrReplaceTable(unique_ptr<MeshTableEntry> entry);
	void ClearTables();

	void Scan(ClientContext &context, CatalogType type, const std::function<void(CatalogEntry &)> &callback) override;
	void Scan(CatalogType type, const std::function<void(CatalogEntry &)> &callback) override;

	optional_ptr<CatalogEntry> CreateIndex(CatalogTransaction transaction, CreateIndexInfo &info,
	                                       TableCatalogEntry &table) override;
	optional_ptr<CatalogEntry> CreateFunction(CatalogTransaction transaction, CreateFunctionInfo &info) override;
	optional_ptr<CatalogEntry> CreateTable(CatalogTransaction transaction, BoundCreateTableInfo &info) override;
	optional_ptr<CatalogEntry> CreateView(CatalogTransaction transaction, CreateViewInfo &info) override;
	optional_ptr<CatalogEntry> CreateSequence(CatalogTransaction transaction, CreateSequenceInfo &info) override;
	optional_ptr<CatalogEntry> CreateType(CatalogTransaction transaction, CreateTypeInfo &info) override;

	optional_ptr<CatalogEntry> LookupEntry(CatalogTransaction transaction,
	                                       const EntryLookupInfo &lookup_info) override;
	void DropEntry(ClientContext &context, DropInfo &info) override;
	void Alter(CatalogTransaction transaction, AlterInfo &info) override;

private:
	mutable std::mutex tables_mu;
	case_insensitive_map_t<unique_ptr<MeshTableEntry>> tables;
	vector<unique_ptr<MeshTableEntry>> retired_tables;
};

class MeshCatalog : public Catalog {
public:
	MeshCatalog(AttachedDatabase &db, string remote_node_id_p);
	~MeshCatalog() override;

	const string remote_node_id;

	void Initialize(bool load_builtin) override;
	string GetCatalogType() override {
		return "mesh";
	}
	bool Supports(RemoteCapability capability) const override {
		return capability == RemoteCapability::IS_REMOTE;
	}
	CatalogLookupBehavior CatalogTypeLookupRule(CatalogType type) const override {
		if (type == CatalogType::SCHEMA_ENTRY || type == CatalogType::TABLE_ENTRY || type == CatalogType::VIEW_ENTRY) {
			return CatalogLookupBehavior::STANDARD;
		}
		return CatalogLookupBehavior::NEVER_LOOKUP;
	}

	optional_ptr<CatalogEntry> CreateSchema(CatalogTransaction transaction, CreateSchemaInfo &info) override;
	optional_ptr<SchemaCatalogEntry> LookupSchema(CatalogTransaction transaction, const EntryLookupInfo &schema_lookup,
	                                              OnEntryNotFound if_not_found) override;
	void ScanSchemas(ClientContext &context, std::function<void(SchemaCatalogEntry &)> callback) override;
	void DropSchema(ClientContext &context, DropInfo &info) override;

	PhysicalOperator &PlanCreateTableAs(ClientContext &context, PhysicalPlanGenerator &planner, LogicalCreateTable &op,
	                                    PhysicalOperator &plan) override;
	PhysicalOperator &PlanInsert(ClientContext &context, PhysicalPlanGenerator &planner, LogicalInsert &op,
	                             optional_ptr<PhysicalOperator> plan) override;
	PhysicalOperator &PlanDelete(ClientContext &context, PhysicalPlanGenerator &planner, LogicalDelete &op,
	                             PhysicalOperator &plan) override;
	PhysicalOperator &PlanUpdate(ClientContext &context, PhysicalPlanGenerator &planner, LogicalUpdate &op,
	                             PhysicalOperator &plan) override;
	PhysicalOperator &PlanMergeInto(ClientContext &context, PhysicalPlanGenerator &planner, LogicalMergeInto &op,
	                                PhysicalOperator &plan) override;

	DatabaseSize GetDatabaseSize(ClientContext &context) override;
	bool InMemory() override {
		return false;
	}
	string GetDBPath() override {
		return "mesh:" + remote_node_id;
	}

	/// Lazily fetches remote CATALOG if uncached, LSDB catalog_digest changed, or `(schema, table)` is missing.
	void EnsureCatalogLoaded(ClientContext &context, const string &requested_schema = "",
	                         const string &requested_table = "");
	/// H6: Lazily fetches tx-scoped CATALOG into `tx`'s private overlay (never touches shared `schemas`).
	MeshTxCatalogOverlay &EnsureTxCatalogOverlayLoaded(ClientContext &context, MeshTransaction &tx,
	                                                   const string &requested_schema = "",
	                                                   const string &requested_table = "");
	void InvalidateCache();
	void InvalidateStatsCache();

	/// Fetches & caches remote table statistics (row_count, bytes, ndv) via EnvelopeKind::STATS.
	bool GetTableStats(ClientContext &context, const string &schema, const string &table, quack_mesh::TableStats &out,
	                   const string &column_name = "");

	/// Fetches & caches per-column min/max/nullability statistics for zone-map pruning (OPT-7).
	bool GetColumnStats(ClientContext &context, const string &schema, const string &table, const string &column_name,
	                    uint64_t &row_count_out, MeshColumnStats &out);

	/// Returns already-cached remote tables as a JSON array of `{schema, table, columns}` without any network RPC.
	string GetCachedTablesJson();

private:
	void EnsureStatsLoaded(ClientContext &context);

	std::mutex cache_mu;
	std::condition_variable cache_cv;
	bool has_catalog = false;
	bool catalog_refresh_in_flight = false;
	std::thread::id catalog_refresh_thread;
	uint64_t catalog_generation = 0;
	string last_catalog_error;
	string cached_catalog_digest;
	string last_seen_lsdb_catalog_digest;
	case_insensitive_map_t<unique_ptr<MeshSchemaEntry>> schemas;

	bool has_stats = false;
	bool stats_refresh_in_flight = false;
	std::thread::id stats_refresh_thread;
	uint64_t stats_generation = 0;
	int64_t stats_fetched_at_ms = 0;
	string cached_stats_digest;
	string last_seen_lsdb_stats_digest;
	std::unordered_map<string, quack_mesh::TableStats> table_stats;
	std::unordered_map<string, std::unordered_map<string, MeshColumnStats>> col_stats;
};

struct MeshSemiJoinState {
	std::mutex mu;
	quack_mesh::JoinStrategy planned_strategy = quack_mesh::JoinStrategy::RUNTIME_IN_FILTER;
	uint64_t mesh_in_list_max = quack_mesh::kDefaultMeshInListMax;
	uint64_t mesh_inline_limit = quack_mesh::kDefaultMeshInlineLimitBytes;
	LogicalType key_type = LogicalType::VARCHAR;
	std::unordered_set<string> str_keys;
	std::unordered_set<int64_t> int_keys;
	bool is_integral = false;
	bool finalized = false;
	std::optional<string> cached_predicate;
	string cached_probe_col_sql;

	bool IsEmptyLocked() const {
		return is_integral ? int_keys.empty() : str_keys.empty();
	}

	static bool IsSignedInt64Compatible(const LogicalType &type) {
		switch (type.id()) {
		case LogicalTypeId::TINYINT:
		case LogicalTypeId::SMALLINT:
		case LogicalTypeId::INTEGER:
		case LogicalTypeId::BIGINT:
		case LogicalTypeId::UTINYINT:
		case LogicalTypeId::USMALLINT:
		case LogicalTypeId::UINTEGER:
			return true;
		default:
			return false;
		}
	}
};

struct MeshScanBindData : public TableFunctionData {
	optional_ptr<TableCatalogEntry> table_entry;
	string remote_node_id;
	string schema_name;
	string table_name;
	string schema_hash;
	vector<string> column_names;
	vector<LogicalType> column_types;
	vector<string> pushed_where_clauses;
};

struct MeshFragmentScanBindData : public TableFunctionData {
	string remote_node_id;
	string sql;
	string schema_hash_spec;
	vector<string> column_names;
	vector<LogicalType> column_types;
	quack_mesh::FragmentExecStrategy strategy = quack_mesh::FragmentExecStrategy::REMOTE_PUSHDOWN;
	uint64_t est_rows = 0;
	uint64_t est_bytes = 0;
	std::shared_ptr<MeshSemiJoinState> semi_join_state;
	string semi_join_probe_col_sql;
};

TableFunction MakeMeshFragmentScanFunction();

struct MeshParallelUnionScanBindData : public TableFunctionData {
	vector<MeshFragmentScanBindData> branches;
	vector<string> column_names;
	vector<LogicalType> column_types;
	optional_idx limit;
};

TableFunction MakeMeshParallelUnionScanFunction();

/// Registers the `"mesh"` StorageExtension and the post-bind write check (PlannerExtension).
void RegisterMeshStorage(ExtensionLoader &loader);

/// Automatically attaches `'mesh:<peer>' AS <peer> (TYPE mesh)` for every non-self, non-revoked peer in links/LSDB.
void SyncAttachedPeerCatalogs(DatabaseInstance &db, MeshInstanceState &state);

/// Invalidates cached MeshCatalog state for `remote_node_id` across all attached databases.
void InvalidatePeerCatalogCache(DatabaseInstance &db, const string &remote_node_id);

/// Invalidates cached MeshCatalog statistics for `remote_node_id` across all attached databases.
void InvalidatePeerStatsCache(DatabaseInstance &db, const string &remote_node_id);

} // namespace duckdb
