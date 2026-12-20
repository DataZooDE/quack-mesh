#pragma once

#include "duckdb/main/database.hpp"
#include "quack_mesh/envelope.hpp"
#include "quack_mesh/mesh_state.hpp"

namespace duckdb {

/// Abstract authorization gateway (DIP) for delegating envelope authentication & SQL policy checks.
class IMeshAuthorizer {
public:
	virtual ~IMeshAuthorizer() = default;
	virtual void Authorize(DatabaseInstance &db, MeshInstanceState &state, const quack_mesh::Envelope &env,
	                       bool verify_sql_policy) const = 0;
};

/// `quack-oauth` implementation of `IMeshAuthorizer`.
class QuackOAuthAuthorizer final : public IMeshAuthorizer {
public:
	void Authorize(DatabaseInstance &db, MeshInstanceState &state, const quack_mesh::Envelope &env,
	               bool verify_sql_policy) const override;
};

/// Delegates stateless AuthN (and SQL AST AuthZ + audit logging when `verify_sql_policy` is true)
/// to `quack_oauth_authorize_sql(token, query_string)` when `state.auth_mode == "quack_oauth"`.
/// Throws `InvalidInputException` with `MESH_AUTHN_FAILED` or `MESH_AUTHZ_DENIED` on failure.
void VerifyAndAuthorizeOAuthEnvelope(DatabaseInstance &db, MeshInstanceState &state, const quack_mesh::Envelope &env,
                                     bool verify_sql_policy);

} // namespace duckdb
