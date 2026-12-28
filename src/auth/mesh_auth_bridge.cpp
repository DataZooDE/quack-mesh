#include "quack_mesh/mesh_auth_bridge.hpp"
#include "quack_mesh/auth_bridge_core.hpp"
#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/quack_transport.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/settings.hpp"

namespace duckdb {

void SetMeshAuthorizer(DatabaseInstance &db, std::shared_ptr<IMeshAuthorizer> authorizer) {
	auto &state = GetMeshState(db);
	std::shared_ptr<IMeshAuthorizer> old;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		old = std::move(state.host_authorizer);
		state.host_authorizer = std::move(authorizer);
	}
	old.reset();
}

void SetMeshExecutionBinder(DatabaseInstance &db, MeshExecutionBinder binder) {
	auto &state = GetMeshState(db);
	MeshExecutionBinder old;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		old = std::move(state.host_execution_binder);
		state.host_execution_binder = std::move(binder);
	}
}

void SetMeshHostConnectionMarker(DatabaseInstance &db, MeshHostConnectionMarker marker) {
	auto &state = GetMeshState(db);
	MeshHostConnectionMarker old;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		old = std::move(state.host_connection_marker);
		state.host_connection_marker = std::move(marker);
	}
}

void SetMeshRemoteWritesDisabled(DatabaseInstance &db, bool disabled) {
	auto &state = GetMeshState(db);
	state.remote_writes_disabled.store(disabled, std::memory_order_release);
}

bool IsMeshRemoteWritesDisabled(DatabaseInstance &db) {
	auto &state = GetMeshState(db);
	return state.remote_writes_disabled.load(std::memory_order_acquire);
}

void SetMeshPeerIdentityVerifier(DatabaseInstance &db, MeshPeerIdentityVerifier verifier) {
	auto &state = GetMeshState(db);
	MeshPeerIdentityVerifier old;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		old = std::move(state.peer_identity_verifier);
		state.peer_identity_verifier = std::move(verifier);
	}
}

void SetMeshControlPolicyChecker(DatabaseInstance &db, MeshControlPolicyChecker checker) {
	auto &state = GetMeshState(db);
	MeshControlPolicyChecker old;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		old = std::move(state.control_policy_checker);
		state.control_policy_checker = std::move(checker);
	}
}

void SetMeshMetadataFilter(DatabaseInstance &db, MeshMetadataFilter filter) {
	auto &state = GetMeshState(db);
	MeshMetadataFilter old;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		old = std::move(state.metadata_filter);
		state.metadata_filter = std::move(filter);
	}
}

void SetMeshControlAuditCallback(DatabaseInstance &db, MeshControlAuditCallback callback) {
	auto &state = GetMeshState(db);
	MeshControlAuditCallback old;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		old = std::move(state.control_audit_callback);
		state.control_audit_callback = std::move(callback);
	}
}

void SetMeshControlRpcsDisabled(DatabaseInstance &db, bool disabled) {
	auto &state = GetMeshState(db);
	state.control_rpcs_disabled.store(disabled, std::memory_order_release);
}

bool IsMeshControlRpcsDisabled(DatabaseInstance &db) {
	auto &state = GetMeshState(db);
	return state.control_rpcs_disabled.load(std::memory_order_acquire);
}

void InvokeMeshExecutionBinder(MeshInstanceState &state, Connection &conn, const quack_mesh::Envelope &env,
                               const MeshAuthResult &auth) {
	if (env.kind == quack_mesh::EnvelopeKind::QUERY || env.kind == quack_mesh::EnvelopeKind::WRITE ||
	    env.kind == quack_mesh::EnvelopeKind::WRITE_STAGE || env.kind == quack_mesh::EnvelopeKind::WRITE_COMMIT) {
		// Lock down the remote execution context: disable replacement scans (file/URL/Python), hide attached
		// non-served catalog names from error suggestions, and set enable_external_access=false in user_settings
		// (gates ClientContext checks like bind_attach/bind_external_resource; note that in DuckDB 2.0.1
		// EnableExternalAccessSetting is GLOBAL_ONLY, so full OpenerFileSystem blocking requires opening the DB
		// with enable_external_access=false).
		conn.context->config.use_replacement_scans = false;
		conn.context->config.user_settings.SetUserSetting(EnableExternalAccessSetting::SettingIndex,
		                                                  Value::BOOLEAN(false));
		conn.context->config.user_settings.SetUserSetting(CatalogErrorMaxSchemasSetting::SettingIndex,
		                                                  Value::UBIGINT(0));
		CheckRemoteSql(state, conn, env.kind, env.qid, env.sql);
	}
	MeshExecutionBinder binder;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		binder = state.host_execution_binder;
	}
	if (binder) {
		binder(conn, env, auth);
	}
}

void InvokeMeshHostConnectionMarker(MeshInstanceState &state, Connection &conn) {
	MeshHostConnectionMarker marker;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		marker = state.host_connection_marker;
	}
	if (marker) {
		marker(conn);
	}
}

bool InvokeMeshPeerIdentityVerifier(MeshInstanceState &state, const quack_mesh::Envelope &env,
                                    bool &has_verifier_out) {
	MeshPeerIdentityVerifier verifier;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		verifier = state.peer_identity_verifier;
	}
	has_verifier_out = static_cast<bool>(verifier);
	if (!verifier) {
		return false;
	}
	return verifier(env);
}

bool InvokeMeshControlPolicyChecker(MeshInstanceState &state, const quack_mesh::Envelope &env,
                                    const MeshAuthResult &auth, bool &has_checker_out) {
	MeshControlPolicyChecker checker;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		checker = state.control_policy_checker;
	}
	has_checker_out = static_cast<bool>(checker);
	if (!checker) {
		return false;
	}
	return checker(env, auth);
}

bool InvokeMeshMetadataFilter(MeshInstanceState &state, const MeshAuthResult &auth, const string &schema,
                              const string &table, bool &has_filter_out) {
	MeshMetadataFilter filter;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		filter = state.metadata_filter;
	}
	has_filter_out = static_cast<bool>(filter);
	if (!filter) {
		return false;
	}
	return filter(auth, schema, table);
}

void InvokeMeshControlAuditCallback(MeshInstanceState &state, const string &event, const quack_mesh::Envelope &env,
                                    const MeshAuthResult &auth, bool allowed, const string &reason) {
	MeshControlAuditCallback cb;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		cb = state.control_audit_callback;
	}
	if (cb) {
		quack_mesh::Envelope redacted = env;
		redacted.principal = env.principal.empty() ? "" : "<redacted>";
		if (env.kind == quack_mesh::EnvelopeKind::PAIR_HELLO || env.kind == quack_mesh::EnvelopeKind::PAIR_STATUS) {
			redacted.sql = "<redacted>";
		}
		redacted.sig.clear();
		cb(event, redacted, auth, allowed, SanitizeMeshError(reason));
	}
}

MeshAuthResult QuackOAuthAuthorizer::Authorize(DatabaseInstance &db, MeshInstanceState &state,
                                               const quack_mesh::Envelope &env, bool verify_sql_policy) const {
	if (env.principal.empty()) {
		throw InvalidInputException("MESH_AUTHN_FAILED: missing principal bearer token in quack_oauth mode");
	}
	if (verify_sql_policy && env.sql.empty()) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: empty SQL statement in quack_oauth mode");
	}

	std::string authz_sql;
	std::string err;
	if (!quack_mesh::BuildQuackOAuthAuthorizeSql(env.principal, verify_sql_policy ? env.sql : "", authz_sql, err)) {
		throw InvalidInputException("MESH_AUTHN_FAILED: %s", err);
	}

	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
	auto res = conn.Query(authz_sql);
	if (res->HasError()) {
		const string qerr = res->GetError();
		const string qerr_lower = StringUtil::Lower(qerr);
		if (qerr_lower.find("quack_oauth_authorize_sql") != string::npos &&
		    (qerr_lower.find("does not exist") != string::npos || qerr_lower.find("not found") != string::npos)) {
			throw InvalidInputException(
			    "MESH_AUTHN_FAILED: quack_oauth_authorize_sql not found — upgrade quack_oauth");
		}
		throw InvalidInputException("MESH_AUTHN_FAILED: %s", qerr);
	}

	auto chunk = res->Fetch();
	if (!chunk || chunk->size() == 0) {
		throw InvalidInputException("MESH_AUTHN_FAILED: empty quack_oauth_authorize_sql result");
	}

	const bool allowed = !chunk->GetValue(0, 0).IsNull() && chunk->GetValue(0, 0).GetValue<bool>();
	const string reason = chunk->GetValue(1, 0).IsNull() ? "" : chunk->GetValue(1, 0).ToString();
	const string subject = chunk->GetValue(2, 0).IsNull() ? "" : chunk->GetValue(2, 0).ToString();
	const string action = chunk->GetValue(3, 0).IsNull() ? "" : chunk->GetValue(3, 0).ToString();

	if (!allowed) {
		if (StringUtil::StartsWith(reason, "authn:")) {
			throw InvalidInputException("MESH_AUTHN_FAILED: %s", reason);
		}
		throw InvalidInputException("MESH_AUTHZ_DENIED: %s (action=%s, subject=%s)", reason, action, subject);
	}

	MeshAuthResult auth_result;
	auth_result.principal = subject;
	return auth_result;
}

MeshAuthResult VerifyAndAuthorizeOAuthEnvelope(DatabaseInstance &db, MeshInstanceState &state,
                                               const quack_mesh::Envelope &env, bool verify_sql_policy) {
	std::shared_ptr<IMeshAuthorizer> custom_authorizer;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		custom_authorizer = state.host_authorizer;
	}
	if (custom_authorizer) {
		return custom_authorizer->Authorize(db, state, env, verify_sql_policy);
	}
	static const QuackOAuthAuthorizer kAuthorizer;
	return kAuthorizer.Authorize(db, state, env, verify_sql_policy);
}

} // namespace duckdb
