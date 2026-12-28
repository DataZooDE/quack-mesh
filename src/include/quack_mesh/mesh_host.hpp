#pragma once

#include "duckdb/common/string.hpp"
#include "duckdb/common/types.hpp"
#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/common/vector.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/mesh_auth_bridge.hpp"
#include "quack_mesh/mesh_state.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>

namespace duckdb {

using MeshExecutionBinder =
    std::function<void(Connection &conn, const quack_mesh::Envelope &env, const MeshAuthResult &auth)>;
using MeshHostConnectionMarker = std::function<void(Connection &conn)>;
using MeshPeerIdentityVerifier = std::function<bool(const quack_mesh::Envelope &env)>;
using MeshControlPolicyChecker =
    std::function<bool(const quack_mesh::Envelope &env, const MeshAuthResult &auth)>;
using MeshMetadataFilter =
    std::function<bool(const MeshAuthResult &auth, const string &schema, const string &table)>;
using MeshControlAuditCallback =
    std::function<void(const string &event, const quack_mesh::Envelope &env, const MeshAuthResult &auth,
                       bool allowed, const string &reason)>;
/// Host-provided checker for schema-qualified read-only table macros in QUERY envelopes.
/// Receives exact resolved `(catalog, schema, name)` and returns true only for approved
/// host-installed read-only pack definitions.
using MeshPackMacroChecker =
    std::function<bool(const string &catalog, const string &schema, const string &name)>;
/// Optional host-provided checker authorizing a single unqualified host-internal trampoline
/// table function (e.g. `gw_invoke(pack, tool[, {...}])`) when it is the sole body of an
/// already-approved pack table macro. Never consulted for top-level remote SQL.
using MeshPackMacroTrampolineChecker =
    std::function<bool(const string &catalog, const string &schema, const string &name,
                       const string &fn_name, const string &arg0, const string &arg1)>;

/// Request passed to a host-supplied `IMeshTransport`.
struct MeshTransportRequest {
	string peer_id;
	vector<string> route;
	quack_mesh::Envelope env;
	int64_t deadline_ms = 0;
	std::shared_ptr<std::atomic<bool>> cancel_token;
	MeshAuthResult caller_context;
	uint32_t max_attempts = 1;
};

/// Single-pass streaming response returned by `IMeshTransport::OpenStream`.
class MeshTransportStream {
public:
	virtual ~MeshTransportStream() = default;
	virtual const vector<LogicalType> &GetTypes() const = 0;
	virtual const vector<string> &GetNames() const = 0;
	/// Returns the next chunk, or nullptr on clean end-of-stream. Throws on error.
	virtual unique_ptr<DataChunk> NextChunk() = 0;
	/// Idempotent cooperative cancellation.
	virtual void Cancel() = 0;
};

/// Host-supplied transport hook for host-driven sender-side stream dispatch via
/// `OpenMeshTransportStream` (does not alter default URI dialing inside `mesh_exec`).
/// Implementations must be thread-safe and honor `deadline_ms` and `cancel_token`.
class IMeshTransport {
public:
	virtual ~IMeshTransport() = default;
	virtual unique_ptr<MeshTransportStream> OpenStream(const MeshTransportRequest &req) = 0;
};

/// Single-pass streaming handle returned by `ExecuteHostAuthenticatedQuery`.
/// Owns a single DuckDB `Connection`, `QueryResultStream`, and deadline watchdog.
class MeshHostStream {
public:
	MeshHostStream(MeshInstanceState &state, unique_ptr<Connection> conn, unique_ptr<QueryResult> res,
	               int64_t deadline_ms);
	~MeshHostStream();

	MeshHostStream(const MeshHostStream &) = delete;
	MeshHostStream &operator=(const MeshHostStream &) = delete;

	const vector<LogicalType> &GetTypes() const {
		return types_;
	}
	const vector<string> &GetNames() const {
		return names_;
	}
	/// Streams the next chunk from the single underlying query execution.
	/// Returns nullptr on clean EOF; throws on deadline or query error.
	unique_ptr<DataChunk> NextChunk();
	/// Interrupts the underlying execution safely (idempotent).
	void Cancel();

private:
	MeshInstanceState *state_ = nullptr;
	unique_ptr<Connection> conn_;
	unique_ptr<QueryResultStream<ChunkFormat>> stream_;
	ScopedDeadlineWatchdog watchdog_;
	int64_t deadline_ms_ = 0;
	vector<LogicalType> types_;
	vector<string> names_;
	std::atomic<bool> cancelled_{false};
	bool finished_ = false;
};

/// Installs (or clears when null) a host-provided `IMeshAuthorizer` used in `quack_oauth` mode.
void SetMeshAuthorizer(DatabaseInstance &db, std::shared_ptr<IMeshAuthorizer> authorizer);

/// Installs (or clears when empty) a binder invoked on BOTH `prep_conn` and `stream_conn`
/// immediately before `Prepare()` and `Submit()` during owner `QUERY` execution.
void SetMeshExecutionBinder(DatabaseInstance &db, MeshExecutionBinder binder);

/// Installs (or clears when empty) a marker invoked on internal control/transport connections.
void SetMeshHostConnectionMarker(DatabaseInstance &db, MeshHostConnectionMarker marker);

/// Installs (or clears when null) a thread-safe host transport for `OpenMeshTransportStream`.
/// Returned streams retain a `shared_ptr` to the transport until destroyed.
void SetMeshTransport(DatabaseInstance &db, std::shared_ptr<IMeshTransport> transport);
std::shared_ptr<IMeshTransport> GetMeshTransport(DatabaseInstance &db);
unique_ptr<MeshTransportStream> OpenMeshTransportStream(DatabaseInstance &db, const MeshTransportRequest &req);

/// Installs (or clears when empty) a default-deny, QUERY-only checker validating exact resolved
/// `(catalog, schema, name)` for schema-qualified table macros against host-installed read-only packs.
void SetMeshPackMacroChecker(DatabaseInstance &db, MeshPackMacroChecker checker);

/// Installs (or clears when empty) an optional default-deny checker authorizing a host-internal
/// trampoline table function inside the body of an already-approved pack table macro.
void SetMeshPackMacroTrampolineChecker(DatabaseInstance &db, MeshPackMacroTrampolineChecker checker);

/// Receiver host API: accepts `QUERY` envelopes only, enforces `CheckRemoteSql`, binds
/// `verified_principal` via any registered `MeshExecutionBinder`, verifies `env.schema_hash` if set,
/// and executes `conn.Submit(env.sql)` ONCE on a single connection (no separate `Prepare`).
unique_ptr<MeshHostStream> ExecuteHostAuthenticatedQuery(DatabaseInstance &db, const quack_mesh::Envelope &env,
                                                         const MeshAuthResult &verified_principal);

/// Host-only C++ toggle (NOT SQL-writable). When `true`, `MeshExecBind` unconditionally throws
/// `MESH_WRITE_DENIED` on `WRITE`/`WRITE_STAGE`/`WRITE_COMMIT` before any authorizer or SQL runs,
/// in all `auth_mode`s.
void SetMeshRemoteWritesDisabled(DatabaseInstance &db, bool disabled);
bool IsMeshRemoteWritesDisabled(DatabaseInstance &db);

/// Installs (or clears when empty) a host callback binding `(env.origin, env.origin_pubkey)` to
/// transport or enrollment provenance for unpinned 1-hop origins.
void SetMeshPeerIdentityVerifier(DatabaseInstance &db, MeshPeerIdentityVerifier verifier);

/// Installs (or clears when empty) a host policy callback evaluated on control/metadata RPCs
/// (`PING`, `LSDB_DELTA`, `TRACE`, `CATALOG`, `STATS`).
void SetMeshControlPolicyChecker(DatabaseInstance &db, MeshControlPolicyChecker checker);

/// Installs (or clears when empty) a host grant-filter callback invoked per `(schema, table)`
/// when returning `CATALOG` or `STATS` metadata.
void SetMeshMetadataFilter(DatabaseInstance &db, MeshMetadataFilter filter);

/// Installs (or clears when empty) a host audit callback invoked on control, metadata, pairing,
/// and transaction-rollback RPCs.
void SetMeshControlAuditCallback(DatabaseInstance &db, MeshControlAuditCallback callback);

/// Host-only per-instance C++ toggle (NOT SQL-writable). When `true`, control/metadata/pairing RPCs
/// (`PING`, `LSDB_DELTA`, `TRACE`, `CATALOG`, `STATS`, `PAIR_HELLO`, `PAIR_STATUS`) are
/// unconditionally rejected with `MESH_AUTHZ_DENIED` on both owner and relay paths.
void SetMeshControlRpcsDisabled(DatabaseInstance &db, bool disabled);
bool IsMeshControlRpcsDisabled(DatabaseInstance &db);

/// Internal dispatch helpers for invoking host-registered hooks without holding `state.mu`.
/// `InvokeMeshExecutionBinder` precedes every execution of remote SQL and also runs the remote SQL guard on `conn`.
void InvokeMeshExecutionBinder(MeshInstanceState &state, Connection &conn, const quack_mesh::Envelope &env,
                               const MeshAuthResult &auth);
void InvokeMeshHostConnectionMarker(MeshInstanceState &state, Connection &conn);
bool InvokeMeshPeerIdentityVerifier(MeshInstanceState &state, const quack_mesh::Envelope &env,
                                    bool &has_verifier_out);
bool InvokeMeshControlPolicyChecker(MeshInstanceState &state, const quack_mesh::Envelope &env,
                                    const MeshAuthResult &auth, bool &has_checker_out);
bool InvokeMeshMetadataFilter(MeshInstanceState &state, const MeshAuthResult &auth, const string &schema,
                              const string &table, bool &has_filter_out);
void InvokeMeshControlAuditCallback(MeshInstanceState &state, const string &event, const quack_mesh::Envelope &env,
                                    const MeshAuthResult &auth, bool allowed, const string &reason);
bool HasMeshPackMacroChecker(MeshInstanceState &state);
bool InvokeMeshPackMacroChecker(MeshInstanceState &state, const string &catalog, const string &schema,
                                const string &name, bool &has_checker_out);
bool HasMeshPackMacroTrampolineChecker(MeshInstanceState &state);
bool InvokeMeshPackMacroTrampolineChecker(MeshInstanceState &state, const string &catalog, const string &schema,
                                          const string &name, const string &fn_name, const string &arg0,
                                          const string &arg1, bool &has_checker_out);

/// C++ peer-link auth helpers sharing exact logic with `quack_mesh_check_token` and
/// `quack_mesh_check_authorization`.
bool AuthenticateMeshPeerToken(DatabaseInstance &db, const string &session_id, const string &client_token);
bool AuthorizeMeshPeerQuery(DatabaseInstance &db, const string &session_id, const string &query);
void RemoveMeshPeerSession(DatabaseInstance &db, const string &session_id);

} // namespace duckdb
