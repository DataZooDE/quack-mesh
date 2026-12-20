#pragma once

#include "duckdb/common/string.hpp"
#include "duckdb/common/vector.hpp"
#include "duckdb/main/database.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/mesh_state.hpp"

namespace duckdb {

/// Verified caller identity returned by `IMeshAuthorizer::Authorize(...)`.
struct MeshAuthResult {
	string principal;
	vector<string> roles;
	vector<string> scopes;
};

/// Abstract authorization gateway (DIP) for delegating envelope authentication & SQL policy checks.
class IMeshAuthorizer {
public:
	virtual ~IMeshAuthorizer() = default;
	virtual MeshAuthResult Authorize(DatabaseInstance &db, MeshInstanceState &state, const quack_mesh::Envelope &env,
	                                 bool verify_sql_policy) const = 0;
};

/// `quack-oauth` implementation of `IMeshAuthorizer`.
class QuackOAuthAuthorizer final : public IMeshAuthorizer {
public:
	MeshAuthResult Authorize(DatabaseInstance &db, MeshInstanceState &state, const quack_mesh::Envelope &env,
	                         bool verify_sql_policy) const override;
};

/// Delegates stateless AuthN (and SQL AST AuthZ + audit logging when `verify_sql_policy` is true)
/// to the host-injected `IMeshAuthorizer` (if installed via `SetMeshAuthorizer`), or otherwise to
/// `quack_oauth_authorize_sql(token, query_string)` when `state.auth_mode == "quack_oauth"`.
/// Throws `InvalidInputException` with `MESH_AUTHN_FAILED` or `MESH_AUTHZ_DENIED` on failure.
MeshAuthResult VerifyAndAuthorizeOAuthEnvelope(DatabaseInstance &db, MeshInstanceState &state,
                                               const quack_mesh::Envelope &env, bool verify_sql_policy);

} // namespace duckdb
