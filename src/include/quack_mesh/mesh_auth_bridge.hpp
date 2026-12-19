#pragma once

#include "duckdb/main/database.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/mesh_state.hpp"

namespace duckdb {

/// Validates `env.principal` (JWT) via `quack_oauth_check_token` and authorizes `env.sql` via
/// `quack_oauth_inspect_sql` + `quack_oauth_policies` when `state.auth_mode == "quack_oauth"`.
/// Throws `InvalidInputException` with `MESH_AUTHN_FAILED` or `MESH_AUTHZ_DENIED` on failure.
void VerifyAndAuthorizeOAuthEnvelope(DatabaseInstance &db, MeshInstanceState &state, const quack_mesh::Envelope &env,
                                     bool verify_sql_policy);

} // namespace duckdb
