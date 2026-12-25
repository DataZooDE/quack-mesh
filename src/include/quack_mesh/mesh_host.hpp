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

/// Internal dispatch helpers for invoking host-registered hooks without holding `state.mu`.
/// `InvokeMeshExecutionBinder` precedes every execution of remote SQL and also runs the remote SQL guard on `conn`.
void InvokeMeshExecutionBinder(MeshInstanceState &state, Connection &conn, const quack_mesh::Envelope &env,
                               const MeshAuthResult &auth);
void InvokeMeshHostConnectionMarker(MeshInstanceState &state, Connection &conn);

/// C++ peer-link auth helpers sharing exact logic with `quack_mesh_check_token` and
/// `quack_mesh_check_authorization`.
bool AuthenticateMeshPeerToken(DatabaseInstance &db, const string &session_id, const string &client_token);
bool AuthorizeMeshPeerQuery(DatabaseInstance &db, const string &session_id, const string &query);
void RemoveMeshPeerSession(DatabaseInstance &db, const string &session_id);

} // namespace duckdb
