#pragma once

#include "duckdb/common/types/value.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh/transport_pool.hpp"

#include <utility>
#include <vector>

namespace duckdb {

void RegisterMeshExecFunctions(ExtensionLoader &loader);

/// Throws MESH_AUTHZ_DENIED unless `sql` only reads (QUERY) or writes (WRITE*) user tables of this node. `conn` must be
/// the connection that runs `sql` afterwards, so that names resolve the same way (e.g. tables created in its
/// transaction).
void CheckRemoteSql(MeshInstanceState &state, Connection &conn, quack_mesh::EnvelopeKind kind, const string &qid,
                    const string &sql);
/// Same guard operating on already-parsed statements (also used by perf benchmarks to time guard overhead directly).
void CheckRemoteSqlStatements(MeshInstanceState &state, Connection &conn, quack_mesh::EnvelopeKind kind,
                              const string &qid, const vector<unique_ptr<SQLStatement>> &statements);

string QuoteMeshSqlIdentifier(const string &ident);
/// False for types whose text does not say which member type it has (UNION, VARIANT, also nested).
bool HasMeshSqlLiteral(const LogicalType &type);
string FormatMeshSqlLiteral(const Value &val, const LogicalType &type);

/// Computes deterministic 64-hex-char SHA-256 schema hash for a table's ordered (name, type) pairs.
string ComputeTableSchemaHash(const string &schema_name, const string &table_name,
                              const vector<std::pair<string, string>> &columns);

/// Builds canonical CATALOG JSON payload (`catalog_digest`, `schemas -> tables -> {schema_hash, table_type, columns}`).
string ComputeCatalogJsonAndDigest(DatabaseInstance &db, MeshInstanceState &state);
/// The same as seen by the open transaction of `conn`.
string ComputeCatalogJson(Connection &conn, MeshInstanceState &state);

/// Schemas that peers must never see: they are left out of CATALOG and STATS and look missing to every other request.
bool IsInternalMeshSchema(const string &schema_name);

/// Builds canonical STATS JSON payload (`stats_digest`, `schemas -> tables -> {row_count, approx_bytes, columns -> {ndv, min, max, has_null, has_no_null}}`).
/// Under auth_mode = 'quack_oauth' everything derived from column values (min, max, string bounds) is left out.
string ComputeStatsJsonAndDigest(DatabaseInstance &db, MeshInstanceState &state);

/// Lightweight digest-only helpers for PublishSelfLsa (never trigger remote catalog binds).
string ComputeLocalCatalogDigest(DatabaseInstance &db, MeshInstanceState &state);
string ComputeLocalStatsDigest(DatabaseInstance &db, MeshInstanceState &state);

/// Sets per-connection `http_retries = 0` and `http_timeout` without mutating global DBConfig.
void ApplyPerConnectionHttpSettings(Connection &conn, int64_t timeout_ms);

/// Sets per-connection `TimeZone` via `user_settings` without mutating global DBConfig.
void ApplyPerConnectionTimeZone(Connection &conn, const string &tz);

/// Reads a uint64_t / int64_t / string / bool extension setting (with fallback default).
uint64_t GetMeshConfigUInt64(ClientContext &context, const string &name, uint64_t default_val);
int64_t GetMeshConfigInt64(ClientContext &context, const string &name, int64_t default_val);
string GetMeshConfigString(ClientContext &context, const string &name, const string &default_val);
bool GetMeshConfigBool(ClientContext &context, const string &name, bool default_val);

/// Reads `mesh_query_timeout` clamped safely to [50, 86400000] ms (prevents int64_t overflow & allows sub-second deadlines).
int64_t GetMeshQueryTimeoutMs(ClientContext &context);

/// RAII thread-local scope for forwarding `mesh_principal_token` into envelope builders.
class ScopedMeshPrincipalToken {
public:
	explicit ScopedMeshPrincipalToken(const string &token);
	~ScopedMeshPrincipalToken();
	ScopedMeshPrincipalToken(const ScopedMeshPrincipalToken &) = delete;
	ScopedMeshPrincipalToken &operator=(const ScopedMeshPrincipalToken &) = delete;

private:
	string prev_;
};

/// RAII thread-local scope for forwarding coordinator session `TimeZone` into envelope builders.
class ScopedMeshSessionTimeZone {
public:
	explicit ScopedMeshSessionTimeZone(const string &tz);
	~ScopedMeshSessionTimeZone();
	ScopedMeshSessionTimeZone(const ScopedMeshSessionTimeZone &) = delete;
	ScopedMeshSessionTimeZone &operator=(const ScopedMeshSessionTimeZone &) = delete;

private:
	string prev_;
};

/// RAII thread-local scope for forwarding active explicit-transaction `tx_id` into envelope builders.
class ScopedMeshTxId {
public:
	explicit ScopedMeshTxId(const string &tx_id);
	~ScopedMeshTxId();
	ScopedMeshTxId(const ScopedMeshTxId &) = delete;
	ScopedMeshTxId &operator=(const ScopedMeshTxId &) = delete;

private:
	string prev_;
};

/// RAII thread-local scope for forwarding `mesh_pool_size_per_peer` into transport dispatchers.
class ScopedMeshPoolSize {
public:
	explicit ScopedMeshPoolSize(uint64_t pool_size);
	~ScopedMeshPoolSize();
	ScopedMeshPoolSize(const ScopedMeshPoolSize &) = delete;
	ScopedMeshPoolSize &operator=(const ScopedMeshPoolSize &) = delete;

private:
	bool prev_has_ = false;
	uint64_t prev_val_ = 4;
};

/// RAII concurrency guard bounded by `mesh_max_inflight`.
class MeshInflightGuard {
public:
	MeshInflightGuard(MeshInstanceState &state, uint64_t max_inflight, ClientContext *context = nullptr,
	                  int64_t deadline_ms = 0);
	~MeshInflightGuard();
	MeshInflightGuard(const MeshInflightGuard &) = delete;
	MeshInflightGuard &operator=(const MeshInflightGuard &) = delete;

private:
	MeshInstanceState *state_ = nullptr;
};

/// Verifies a JSON object of `"schema.table": "hash"` pairs against the local catalog as seen by `conn` (or by a new
/// connection); throws MESH_SCHEMA_CHANGED on mismatch.
void VerifySchemaHash(Connection &conn, MeshInstanceState &state, const string &schema_hash_spec,
                      bool allow_view_prepare = true);
/// Verifies schema_hash entries without issuing a separate `Prepare()`. Base tables are checked
/// immediately via catalog metadata; views are checked against the `Submit()` result schema when
/// `sql` is a direct `SELECT * FROM <view>` (catching stale `ViewCatalogEntry::GetColumnInfo()`
/// after `ALTER TABLE`), otherwise falling back to cached view column info.
void VerifySchemaHashNoPrepare(Connection &conn, MeshInstanceState &state, const string &sql,
                               const string &schema_hash_spec, const vector<string> &result_names,
                               const vector<LogicalType> &result_types);
void VerifySchemaHashOnOwner(DatabaseInstance &db, MeshInstanceState &state, const string &schema_hash_spec);

/// Clears the owner-side QUERY bind schema LRU cache and verified schema-hash set (W3).
void InvalidateBindSchemaCache(MeshInstanceState &state);

/// Closes and rolls back all active owner-side explicit transactions and joins the tx reaper (C1).
/// Must be called on `mesh_down()` / host shutdown to break the `DatabaseInstance <-> tx_conn` cycle.
/// Hosts closing a file-backed database should always invoke `mesh_down()` (or `CloseAllOwnerTxs`)
/// before dropping the `DatabaseInstance` handle to avoid async teardown on the detached reaper thread (L12).
void CloseAllOwnerTxs(MeshInstanceState &state);

/// Re-enables owner-side explicit transaction acceptance on `mesh_up()` after `CloseAllOwnerTxs` (C1).
void ResetOwnerTxManager(MeshInstanceState &state);

/// Computes canonical signed write-set manifest for `TX_COMMIT` (`manifest_sha256=<hex>;count=<N>`) (M11).
string ComputeTxWriteSetManifest(const vector<string> &ordered_write_keys);

/// Cleans up expired `mesh_tmp.q_*` staging tables older than `ttl_ms` (default 1 hour).
void RunWriteTmpTtlGc(DatabaseInstance &db, MeshInstanceState &state, int64_t ttl_ms = 3600000);

/// Submits an envelope along an explicit route (used by fail-fast reroute-once in MeshFragmentScan).
/// Uses persistent TCP keep-alive `MeshTransportPool` when eligible, falling back seamlessly to ephemeral `quack_query`.
PooledTransportResult SubmitMeshEnvelopeForRoute(DatabaseInstance &db, MeshInstanceState &state,
                                                 const vector<string> &route, quack_mesh::EnvelopeKind kind,
                                                 const string &sql, const string &schema_hash = "",
                                                 const string &qid = "", int64_t batch = 0, int64_t timeout_ms = 60000);

/// Marks a direct link as SUSPECT for 15s and recomputes the routing table. In memory only: the gossip agent persists
/// the links.
void MarkLinkSuspect(MeshInstanceState &state, const string &peer_id);

/// Computes a backup route avoiding the failed link / relay in `failed_route`.
vector<string> FindAlternativeRoute(MeshInstanceState &state, const string &dest_node,
                                    const vector<string> &failed_route);

/// Submits an envelope to `dest_node` (supports self-route `{self}` and multi-hop `quack_query` relay).
/// Returns live `PooledTransportResult` ready for streaming via `QueryResultStream`.
PooledTransportResult SubmitMeshEnvelope(DatabaseInstance &db, MeshInstanceState &state, const string &dest_node,
                                         quack_mesh::EnvelopeKind kind, const string &sql,
                                         const string &schema_hash = "", const string &qid = "", int64_t batch = 0,
                                         int64_t timeout_ms = 60000);

/// Executes an envelope to completion and materializes all rows (for CATALOG, WRITE, WRITE_STAGE, WRITE_COMMIT).
unique_ptr<QueryResult> ExecuteMeshEnvelope(DatabaseInstance &db, MeshInstanceState &state, const string &dest_node,
                                            quack_mesh::EnvelopeKind kind, const string &sql,
                                            const string &schema_hash = "", const string &qid = "", int64_t batch = 0,
                                            int64_t timeout_ms = 60000);

} // namespace duckdb
