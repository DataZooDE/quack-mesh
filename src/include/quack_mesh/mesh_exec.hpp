#pragma once

#include "duckdb/common/types/value.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/mesh_state.hpp"

#include <utility>
#include <vector>

namespace duckdb {

void RegisterMeshExecFunctions(ExtensionLoader &loader);

string QuoteMeshSqlIdentifier(const string &ident);
string FormatMeshSqlLiteral(const Value &val, const LogicalType &type);

/// Computes deterministic 64-hex-char SHA-256 schema hash for a table's ordered (name, type) pairs.
string ComputeTableSchemaHash(const string &schema_name, const string &table_name,
                              const vector<std::pair<string, string>> &columns);

/// Builds canonical CATALOG JSON payload (`catalog_digest`, `schemas -> tables -> {schema_hash, table_type, columns}`).
string ComputeCatalogJsonAndDigest(DatabaseInstance &db, MeshInstanceState &state);

/// Verifies comma-separated `schema.table=hash` pairs against local catalog; throws MESH_SCHEMA_CHANGED on mismatch.
void VerifySchemaHashOnOwner(DatabaseInstance &db, MeshInstanceState &state, const string &schema_hash_spec);

/// Cleans up expired `mesh_tmp.q_*` staging tables older than `ttl_ms` (default 1 hour).
void RunWriteTmpTtlGc(DatabaseInstance &db, MeshInstanceState &state, int64_t ttl_ms = 3600000);

/// Submits an envelope to `dest_node` (supports self-route `{self}` and multi-hop `quack_query` relay).
/// Returns live `(Connection, QueryResult)` ready for streaming via `QueryResultStream`.
std::pair<unique_ptr<Connection>, unique_ptr<QueryResult>>
SubmitMeshEnvelope(DatabaseInstance &db, MeshInstanceState &state, const string &dest_node, quack_mesh::EnvelopeKind kind,
                   const string &sql, const string &schema_hash = "", const string &qid = "", int64_t batch = 0,
                   int64_t timeout_ms = 60000);

/// Executes an envelope to completion and materializes all rows (for CATALOG, WRITE, WRITE_STAGE, WRITE_COMMIT).
unique_ptr<QueryResult> ExecuteMeshEnvelope(DatabaseInstance &db, MeshInstanceState &state, const string &dest_node,
                                            quack_mesh::EnvelopeKind kind, const string &sql,
                                            const string &schema_hash = "", const string &qid = "", int64_t batch = 0,
                                            int64_t timeout_ms = 60000);

} // namespace duckdb
