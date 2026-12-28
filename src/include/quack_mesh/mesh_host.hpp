#pragma once

#include "duckdb/common/string.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/mesh_auth_bridge.hpp"
#include "quack_mesh/mesh_state.hpp"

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

/// Installs (or clears when null) a host-provided `IMeshAuthorizer` used in `quack_oauth` mode.
void SetMeshAuthorizer(DatabaseInstance &db, std::shared_ptr<IMeshAuthorizer> authorizer);

/// Installs (or clears when empty) a binder invoked on BOTH `prep_conn` and `stream_conn`
/// immediately before `Prepare()` and `Submit()` during owner `QUERY` execution.
void SetMeshExecutionBinder(DatabaseInstance &db, MeshExecutionBinder binder);

/// Installs (or clears when empty) a marker invoked on internal control/transport connections.
void SetMeshHostConnectionMarker(DatabaseInstance &db, MeshHostConnectionMarker marker);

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

/// C++ peer-link auth helpers sharing exact logic with `quack_mesh_check_token` and
/// `quack_mesh_check_authorization`.
bool AuthenticateMeshPeerToken(DatabaseInstance &db, const string &session_id, const string &client_token);
bool AuthorizeMeshPeerQuery(DatabaseInstance &db, const string &session_id, const string &query);
void RemoveMeshPeerSession(DatabaseInstance &db, const string &session_id);

} // namespace duckdb
