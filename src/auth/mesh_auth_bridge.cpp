#include "quack_mesh/mesh_auth_bridge.hpp"
#include "quack_mesh/auth_bridge_core.hpp"
#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/mesh_exec.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

#include <nlohmann/json.hpp>

#include <sstream>
#include <unordered_set>
#include <vector>

namespace duckdb {

namespace {

using Json = nlohmann::json;

bool ExtractJwtClaims(const string &jwt, string &sub_out, std::unordered_set<string> &scopes_out) {
	sub_out.clear();
	scopes_out.clear();
	const auto p1 = jwt.find('.');
	if (p1 == string::npos) {
		return false;
	}
	const auto p2 = jwt.find('.', p1 + 1);
	if (p2 == string::npos) {
		return false;
	}
	const string payload_b64 = jwt.substr(p1 + 1, p2 - (p1 + 1));
	std::vector<uint8_t> raw;
	if (!quack_mesh::Base64UrlDecode(payload_b64, raw)) {
		return false;
	}
	const string payload_str(raw.begin(), raw.end());
	Json claims = Json::parse(payload_str, nullptr, false);
	if (claims.is_discarded() || !claims.is_object()) {
		return false;
	}
	if (claims.contains("sub") && claims["sub"].is_string()) {
		sub_out = claims["sub"].get<string>();
	}
	auto add_space_list = [&](const char *key) {
		if (claims.contains(key) && claims[key].is_string()) {
			std::istringstream iss(claims[key].get<string>());
			string tok;
			while (iss >> tok) {
				scopes_out.insert(tok);
			}
		} else if (claims.contains(key) && claims[key].is_array()) {
			for (const auto &el : claims[key]) {
				if (el.is_string()) {
					scopes_out.insert(el.get<string>());
				}
			}
		}
	};
	add_space_list("scope");
	add_space_list("scp");
	add_space_list("roles");
	return true;
}

bool MatchObjectPattern(const string &pattern, const string &object_name) {
	const string p = StringUtil::Lower(pattern);
	const string o = StringUtil::Lower(object_name);
	if (p == "*" || p == o) {
		return true;
	}
	if (p.size() >= 2 && p.substr(p.size() - 2) == ".*") {
		const string prefix = p.substr(0, p.size() - 1); // "schema."
		if (o.rfind(prefix, 0) == 0) {
			return true;
		}
	}
	// Match unqualified table against schema.table or vice versa if object_name has catalog prefix
	const auto dot_o = o.find('.');
	if (dot_o != string::npos) {
		const auto dot2 = o.find('.', dot_o + 1);
		if (dot2 != string::npos) {
			// catalog.schema.table -> compare schema.table
			const string st = o.substr(dot_o + 1);
			if (p == st) {
				return true;
			}
			if (p.size() >= 2 && p.substr(p.size() - 2) == ".*" && st.rfind(p.substr(0, p.size() - 1), 0) == 0) {
				return true;
			}
		}
	}
	return false;
}

string ResolvePolicyTable(Connection &conn) {
	Value sname_val;
	if (conn.context && conn.context->TryGetCurrentSetting(Identifier("quack_oauth_server_secret_name"), sname_val) &&
	    !sname_val.IsNull()) {
		const string sname = sname_val.ToString();
		if (!sname.empty()) {
			try {
				auto &sm = SecretManager::Get(*conn.context);
				auto tx = CatalogTransaction::GetSystemCatalogTransaction(*conn.context);
				auto match = sm.LookupSecret(tx, sname, "quack_oauth_server");
				if (match.HasMatch()) {
					const auto &kv = dynamic_cast<const KeyValueSecret &>(match.GetSecret());
					Value pt_val;
					if (kv.TryGetValue("policy_table", pt_val) && !pt_val.IsNull()) {
						const string pt = pt_val.ToString();
						if (!pt.empty()) {
							return pt;
						}
					}
				}
			} catch (...) {
			}
		}
	}
	return "main.quack_oauth_policies";
}

} // namespace

void QuackOAuthAuthorizer::Authorize(DatabaseInstance &db, MeshInstanceState &state,
                                     const quack_mesh::Envelope &env, bool verify_sql_policy) const {
	if (env.principal.empty()) {
		throw InvalidInputException("MESH_AUTHN_FAILED: missing principal bearer token in quack_oauth mode");
	}

	std::string verify_sql;
	std::string err;
	if (!quack_mesh::BuildQuackOAuthVerifySql(env.principal, verify_sql, err)) {
		throw InvalidInputException("MESH_AUTHN_FAILED: %s", err);
	}

	Connection conn(db);
	if (state.disable_ssl) {
		// Envelope principal is carried inside an Ed25519-signed mesh envelope rather than plaintext HTTP headers.
		conn.Query("SET quack_oauth_trust_plaintext = true");
	}
	auto vres = conn.Query(verify_sql);
	if (vres->HasError()) {
		throw InvalidInputException("MESH_AUTHN_FAILED: %s", vres->GetError());
	}
	auto vchunk = vres->Fetch();
	if (!vchunk || vchunk->size() == 0) {
		throw InvalidInputException("MESH_AUTHN_FAILED: empty token verification result");
	}
	auto vval = vchunk->GetValue(0, 0);
	if (vval.IsNull() || !vval.GetValue<bool>()) {
		throw InvalidInputException("MESH_AUTHN_FAILED: bearer token rejected by quack_oauth_check_token");
	}

	if (!verify_sql_policy) {
		return;
	}

	// Inspect SQL AST via quack_oauth_inspect_sql
	std::string inspect_sql;
	if (!quack_mesh::BuildQuackOAuthInspectSql(env.sql, inspect_sql, err)) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: %s", err);
	}
	auto ires = conn.Query(inspect_sql);
	if (ires->HasError()) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: quack_oauth_inspect_sql failed: %s", ires->GetError());
	}
	auto ichunk = ires->Fetch();
	if (!ichunk || ichunk->size() == 0) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: empty SQL inspection result");
	}

	const string action = ichunk->GetValue(0, 0).IsNull() ? "" : ichunk->GetValue(0, 0).ToString();
	const Value objects_val = ichunk->GetValue(1, 0);
	const bool is_unsafe = !ichunk->GetValue(3, 0).IsNull() && ichunk->GetValue(3, 0).GetValue<bool>();
	const string inspect_err = ichunk->GetValue(4, 0).IsNull() ? "" : ichunk->GetValue(4, 0).ToString();
	if (is_unsafe || !inspect_err.empty()) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: unsafe or invalid SQL (%s)", inspect_err);
	}

	vector<string> objects;
	if (!objects_val.IsNull() && objects_val.type().id() == LogicalTypeId::LIST) {
		for (const auto &child : ListValue::GetChildren(objects_val)) {
			if (!child.IsNull()) {
				objects.push_back(child.ToString());
			}
		}
	}
	if (objects.empty()) {
		// Require an explicit wildcard policy match when no table object was extracted (e.g. table functions).
		objects.push_back("*");
	}

	string sub;
	std::unordered_set<string> jwt_scopes;
	if (!ExtractJwtClaims(env.principal, sub, jwt_scopes)) {
		throw InvalidInputException("MESH_AUTHN_FAILED: malformed JWT claims payload");
	}

	const string raw_policy_table = ResolvePolicyTable(conn);
	vector<string> pt_parts;
	{
		std::istringstream iss(raw_policy_table);
		string seg;
		while (std::getline(iss, seg, '.')) {
			if (seg.empty()) {
				throw InvalidInputException("MESH_AUTHZ_DENIED: invalid policy_table '%s'", raw_policy_table);
			}
			pt_parts.push_back(QuoteMeshSqlIdentifier(seg));
		}
	}
	if (pt_parts.empty() || pt_parts.size() > 3) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: invalid policy_table '%s'", raw_policy_table);
	}
	string quoted_policy_table;
	for (size_t i = 0; i < pt_parts.size(); ++i) {
		if (i > 0) {
			quoted_policy_table += ".";
		}
		quoted_policy_table += pt_parts[i];
	}

	auto pres = conn.Query("SELECT subject, any_scope, actions, object_pattern, allow FROM " + quoted_policy_table +
	                       " ORDER BY priority ASC");
	if (pres->HasError()) {
		throw InvalidInputException("MESH_AUTHZ_DENIED: failed to read policy table '%s': %s", raw_policy_table,
		                            pres->GetError());
	}

	struct PolicyRule {
		string subject;
		bool has_subject = false;
		vector<string> any_scope;
		vector<string> actions;
		string object_pattern;
		bool allow = false;
	};
	vector<PolicyRule> rules;
	while (auto pchunk = pres->Fetch()) {
		if (pchunk->size() == 0) {
			break;
		}
		for (idx_t r = 0; r < pchunk->size(); ++r) {
			PolicyRule rule;
			Value sv = pchunk->GetValue(0, r);
			if (!sv.IsNull()) {
				rule.has_subject = true;
				rule.subject = sv.ToString();
			}
			Value scv = pchunk->GetValue(1, r);
			if (!scv.IsNull() && scv.type().id() == LogicalTypeId::LIST) {
				for (const auto &el : ListValue::GetChildren(scv)) {
					if (!el.IsNull()) {
						rule.any_scope.push_back(el.ToString());
					}
				}
			}
			Value acv = pchunk->GetValue(2, r);
			if (!acv.IsNull() && acv.type().id() == LogicalTypeId::LIST) {
				for (const auto &el : ListValue::GetChildren(acv)) {
					if (!el.IsNull()) {
						rule.actions.push_back(StringUtil::Lower(el.ToString()));
					}
				}
			}
			Value opv = pchunk->GetValue(3, r);
			rule.object_pattern = opv.IsNull() ? "" : opv.ToString();
			Value alv = pchunk->GetValue(4, r);
			rule.allow = !alv.IsNull() && alv.GetValue<bool>();
			rules.push_back(std::move(rule));
		}
	}

	const string action_lower = StringUtil::Lower(action);
	for (const auto &obj : objects) {
		bool matched = false;
		bool allowed = false;
		for (const auto &rule : rules) {
			if (rule.has_subject && rule.subject != sub) {
				continue;
			}
			if (!rule.any_scope.empty()) {
				bool scope_ok = false;
				for (const auto &s : rule.any_scope) {
					if (jwt_scopes.count(s) > 0) {
						scope_ok = true;
						break;
					}
				}
				if (!scope_ok) {
					continue;
				}
			}
			if (!rule.actions.empty()) {
				bool act_ok = false;
				for (const auto &a : rule.actions) {
					if (a == action_lower || a == "*") {
						act_ok = true;
						break;
					}
				}
				if (!act_ok) {
					continue;
				}
			}
			if (!MatchObjectPattern(rule.object_pattern, obj)) {
				continue;
			}
			matched = true;
			allowed = rule.allow;
			break;
		}
		if (!matched || !allowed) {
			throw InvalidInputException("MESH_AUTHZ_DENIED: %s on '%s' denied by policy for subject '%s'", action, obj,
			                            sub);
		}
	}
}

void VerifyAndAuthorizeOAuthEnvelope(DatabaseInstance &db, MeshInstanceState &state, const quack_mesh::Envelope &env,
                                     bool verify_sql_policy) {
	static const QuackOAuthAuthorizer kAuthorizer;
	kAuthorizer.Authorize(db, state, env, verify_sql_policy);
}

} // namespace duckdb
