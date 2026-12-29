#include "quack_mesh/dns_naming.hpp"
#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/mesh_state.hpp"
#include "quack_mesh/transport_pool.hpp"
#include "quack_mesh/quack_transport.hpp"
#include "quack_mesh/tunnel_bridge.hpp"
#include "quack_mesh/tunnel_spec.hpp"

#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/main/settings.hpp"
#include "duckdb/parser/keyword_helper.hpp"
#include "duckdb/storage/storage_manager.hpp"

#include <nlohmann/json.hpp>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <algorithm>
#include <chrono>
#include <cctype>
#include <cmath>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <limits>
#include <queue>
#include <sstream>

namespace duckdb {

namespace {

using Json = nlohmann::json;

string QuoteSqlIdentifier(const string &ident) {
	return "\"" + StringUtil::Replace(ident, "\"", "\"\"") + "\"";
}

string QualifiedMeshTable(const MeshInstanceState &state, const string &table) {
	if (state.state_catalog.empty()) {
		return "_quack_mesh." + table;
	}
	return QuoteSqlIdentifier(state.state_catalog) + "._quack_mesh." + table;
}

void ExecWriteSql(DatabaseInstance &db, MeshInstanceState &state, const string &sql) {
	std::lock_guard<std::mutex> guard(state.db_write_mu);
	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
	auto res = conn.Query(sql);
	if (res->HasError()) {
		throw InvalidInputException("quack_mesh SQL state error: %s", SanitizeMeshError(res->GetError()));
	}
}

unique_ptr<QueryResult> ExecReadSql(DatabaseInstance &db, const string &sql) {
	Connection conn(db);
	InvokeMeshHostConnectionMarker(GetMeshState(db), conn);
	auto res = conn.Query(sql);
	if (res->HasError()) {
		throw InvalidInputException("quack_mesh SQL read error: %s", SanitizeMeshError(res->GetError()));
	}
	return res;
}

SecretPersistType PersistTypeForState(DatabaseInstance &db, const MeshInstanceState &state) {
	if (!SecretManager::Get(db).PersistentSecretsEnabled() || state.state_in_memory) {
		return SecretPersistType::TEMPORARY;
	}
	return SecretPersistType::PERSISTENT;
}

string SecretStorageForState(DatabaseInstance &db, const MeshInstanceState &state) {
	if (!SecretManager::Get(db).PersistentSecretsEnabled() || state.state_in_memory) {
		return "memory";
	}
	return "local_file";
}

string GetKvField(const KeyValueSecret &kv, const char *key) {
	auto it = kv.secret_map.find(key);
	if (it == kv.secret_map.end() || it->second.IsNull()) {
		return {};
	}
	return it->second.ToString();
}

void RegisterPeerKvSecret(ClientContext &context, const MeshInstanceState &state, const string &name,
                          const unordered_map<string, string> &fields, const vector<string> &redact_keys) {
	vector<string> scope;
	auto secret = make_uniq<KeyValueSecret>(scope, Identifier("quack_mesh_peer"), Identifier("config"), Identifier(name));
	for (const auto &kv : fields) {
		secret->secret_map[Identifier(kv.first)] = Value(kv.second);
	}
	for (const auto &rk : redact_keys) {
		secret->redact_keys.insert(Identifier(rk));
	}
	auto &sm = SecretManager::Get(context);
	auto txn = CatalogTransaction::GetSystemCatalogTransaction(context);
	sm.RegisterSecret(txn, std::move(secret), OnCreateConflict::REPLACE_ON_CONFLICT,
	                  PersistTypeForState(*context.db, state), SecretStorageForState(*context.db, state));
}

Json EncodeRotationChain(const vector<MeshKeyRotationProof> &chain) {
	Json arr = Json::array();
	for (const auto &step : chain) {
		if (step.prev_pubkey.empty() || step.new_pubkey.empty() || step.rotation_sig.empty()) {
			continue;
		}
		arr.push_back({{"prev_pubkey", step.prev_pubkey},
		               {"new_pubkey", step.new_pubkey},
		               {"rotation_sig", step.rotation_sig}});
	}
	return arr;
}

vector<MeshKeyRotationProof> DecodeRotationChain(const Json &arr) {
	vector<MeshKeyRotationProof> out;
	if (!arr.is_array()) {
		return out;
	}
	for (const auto &el : arr) {
		if (!el.is_object()) {
			continue;
		}
		MeshKeyRotationProof step;
		step.prev_pubkey = el.value("prev_pubkey", string());
		step.new_pubkey = el.value("new_pubkey", string());
		step.rotation_sig = el.value("rotation_sig", string());
		if (!step.prev_pubkey.empty() && !step.new_pubkey.empty() && !step.rotation_sig.empty()) {
			out.push_back(std::move(step));
			if (out.size() >= kMaxKeyRotationHistory) {
				break;
			}
		}
	}
	return out;
}

bool VerifyKeyRotationChain(const string &node_id, const string &known_pub, const string &target_pub,
                            const string &rec_prev_pub, const string &rec_rot_sig,
                            const vector<MeshKeyRotationProof> &chain,
                            const std::unordered_set<string> &revoked_pubkeys) {
	if (known_pub.empty() || target_pub.empty()) {
		return false;
	}
	if (revoked_pubkeys.count(known_pub) > 0 || revoked_pubkeys.count(target_pub) > 0) {
		return false;
	}
	if (known_pub == target_pub) {
		return true;
	}
	// Fast path: single-step rotation directly from known_pub -> target_pub.
	if (rec_prev_pub == known_pub && revoked_pubkeys.count(rec_prev_pub) == 0 && !rec_rot_sig.empty() &&
	    quack_mesh::VerifyLsaRotation(node_id, target_pub, rec_rot_sig, known_pub)) {
		return true;
	}

	// Collect all candidate signed steps (bounded chain + direct step).
	vector<MeshKeyRotationProof> edges;
	edges.reserve(chain.size() + 1);
	for (const auto &step : chain) {
		if (!step.prev_pubkey.empty() && !step.new_pubkey.empty() && !step.rotation_sig.empty()) {
			edges.push_back(step);
		}
	}
	if (!rec_prev_pub.empty() && !rec_rot_sig.empty()) {
		edges.push_back({rec_prev_pub, target_pub, rec_rot_sig});
	}

	std::queue<std::pair<string, size_t>> q;
	std::unordered_set<string> visited;
	q.push({known_pub, 0});
	visited.insert(known_pub);

	while (!q.empty()) {
		const auto [cur, depth] = q.front();
		q.pop();
		if (depth >= kMaxKeyRotationHistory) {
			continue;
		}
		for (const auto &e : edges) {
			if (e.prev_pubkey != cur) {
				continue;
			}
			if (revoked_pubkeys.find(e.prev_pubkey) != revoked_pubkeys.end() ||
			    revoked_pubkeys.find(e.new_pubkey) != revoked_pubkeys.end()) {
				continue;
			}
			if (visited.count(e.new_pubkey) != 0) {
				continue;
			}
			if (!quack_mesh::VerifyLsaRotation(node_id, e.new_pubkey, e.rotation_sig, e.prev_pubkey)) {
				continue;
			}
			if (e.new_pubkey == target_pub) {
				return true;
			}
			visited.insert(e.new_pubkey);
			q.push({e.new_pubkey, depth + 1});
		}
	}
	return false;
}

inline constexpr size_t kMaxLsdbSyncBatchItems = kMaxLsdbEntries * 4;
inline constexpr size_t kMaxLsdbSyncJsonBytes = 8 * 1024 * 1024;
inline constexpr int64_t kMaxRevokedTimestampMs = 4102444800000LL; // 2100-01-01T00:00:00Z

bool VerifyRotationHistoryPubkey(const string &node_id, const string &candidate_pub, const string &current_pub,
                                 const vector<MeshKeyRotationProof> &chain) {
	if (candidate_pub.empty() || current_pub.empty()) {
		return false;
	}
	if (candidate_pub == current_pub) {
		return true;
	}
	// Walk backwards from current_pub through verified rotation chain edges to confirm candidate_pub is an ancestor.
	std::unordered_set<string> visited;
	std::queue<string> q;
	q.push(current_pub);
	visited.insert(current_pub);
	while (!q.empty()) {
		const string cur = q.front();
		q.pop();
		for (const auto &e : chain) {
			if (e.new_pubkey != cur || e.prev_pubkey.empty() || e.rotation_sig.empty()) {
				continue;
			}
			if (visited.count(e.prev_pubkey) > 0) {
				continue;
			}
			if (!quack_mesh::VerifyLsaRotation(node_id, e.new_pubkey, e.rotation_sig, e.prev_pubkey)) {
				continue;
			}
			if (e.prev_pubkey == candidate_pub) {
				return true;
			}
			visited.insert(e.prev_pubkey);
			q.push(e.prev_pubkey);
		}
	}
	return false;
}

bool VerifyRevocationByLocalHistory(const string &node_id, const quack_mesh::RevocationRecord &rev,
                                    const string &current_pub, const vector<MeshKeyRotationProof> &chain) {
	if (!current_pub.empty() && quack_mesh::VerifyRevocationSignature(rev, current_pub)) {
		return true;
	}
	for (const auto &e : chain) {
		if (!e.prev_pubkey.empty() && VerifyRotationHistoryPubkey(node_id, e.prev_pubkey, current_pub, chain) &&
		    quack_mesh::VerifyRevocationSignature(rev, e.prev_pubkey)) {
			return true;
		}
	}
	return false;
}

string ResolveRevocationIssuerPubkeyLocked(const MeshInstanceState &state, const quack_mesh::RevocationRecord &rev) {
	if (rev.issuer_id.empty()) {
		return {};
	}
	if (!state.admin_pubkey_b64.empty()) {
		// Managed mesh: single concrete admin key is the sole revocation authority.
		return state.admin_pubkey_b64;
	}
	if (rev.issuer_id == state.node_id) {
		if (!state.identity_pubkey_b64.empty() &&
		    quack_mesh::VerifyRevocationSignature(rev, state.identity_pubkey_b64)) {
			return state.identity_pubkey_b64;
		}
		for (const auto &e : state.key_rotation_chain) {
			if (!e.prev_pubkey.empty() &&
			    VerifyRotationHistoryPubkey(state.node_id, e.prev_pubkey, state.identity_pubkey_b64,
			                                state.key_rotation_chain) &&
			    quack_mesh::VerifyRevocationSignature(rev, e.prev_pubkey)) {
				return e.prev_pubkey;
			}
		}
		return state.identity_pubkey_b64;
	}
	if (auto lit = state.links.find(rev.issuer_id); lit != state.links.end() && !lit->second.pubkey.empty()) {
		return lit->second.pubkey;
	}
	if (auto lsit = state.lsdb.find(rev.issuer_id); lsit != state.lsdb.end() && !lsit->second.pubkey.empty()) {
		return lsit->second.pubkey;
	}
	return {};
}

/// Authorizes a revocation strictly for:
///   - When `state.admin_pubkey_b64` is set (managed mesh): ONLY signatures from that single mesh admin key.
///   - When unset (unmanaged mesh): local administrative revocations signed by `state.node_id` (current or
///     verified rotated ancestor key), or self-revocations with matching non-empty `revoked_pubkey == issuer_pub`.
/// Arbitrary cross-node peer-revokes-peer is ALWAYS rejected fail-closed.
bool IsRevocationAuthorizedLocked(const MeshInstanceState &state, const quack_mesh::RevocationRecord &rev,
                                  const string &issuer_pub) {
	if (rev.revoked_node_id.empty() || rev.issuer_id.empty() || rev.issuer_sig.empty() || issuer_pub.empty()) {
		return false;
	}
	if (rev.revoked_node_id == state.node_id) {
		return false;
	}
	if (!state.admin_pubkey_b64.empty()) {
		return issuer_pub == state.admin_pubkey_b64;
	}
	if (rev.issuer_id == state.node_id) {
		return true;
	}
	if (rev.issuer_id == rev.revoked_node_id) {
		return !rev.revoked_pubkey.empty() && rev.revoked_pubkey == issuer_pub;
	}
	return false;
}

bool DecodeLsaAdjacencyRefs(const string &links_json, std::unordered_map<string, string> &out) {
	out.clear();
	const Json arr = Json::parse(links_json, nullptr, false);
	if (!arr.is_array() || arr.size() > kMaxLsdbEntries) {
		return false;
	}
	for (const auto &item : arr) {
		if (!item.is_object()) {
			return false;
		}
		auto pid_it = item.find("peer_id");
		if (pid_it == item.end() || !pid_it->is_string() || pid_it->get_ref<const string &>().empty()) {
			return false;
		}
		const string &peer_id = pid_it->get_ref<const string &>();
		auto uri_it = item.find("uri");
		if (uri_it != item.end() && !uri_it->is_string()) {
			return false;
		}
		auto state_it = item.find("state");
		if (state_it != item.end()) {
			if (!state_it->is_string()) {
				return false;
			}
			quack_mesh::LinkState ls;
			if (!state_it->get_ref<const string &>().empty() &&
			    !quack_mesh::ParseLinkState(state_it->get_ref<const string &>(), ls)) {
				return false;
			}
		}
		for (const char *metric_key : {"rtt_ms", "mbps"}) {
			auto mit = item.find(metric_key);
			if (mit != item.end()) {
				if (!mit->is_number()) {
					return false;
				}
				const double val = mit->get<double>();
				if (!std::isfinite(val) || val < 0.0) {
					return false;
				}
			}
		}
		string pubkey;
		auto pk_it = item.find("pubkey");
		if (pk_it != item.end()) {
			if (!pk_it->is_string()) {
				return false;
			}
			pubkey = pk_it->get<string>();
		}
		auto [it, inserted] = out.emplace(peer_id, pubkey);
		if (!inserted) {
			if (!pubkey.empty() && !it->second.empty() && it->second != pubkey) {
				return false; // conflicting duplicate link entries in a single signed LSA
			}
			if (it->second.empty() && !pubkey.empty()) {
				it->second = std::move(pubkey);
			}
		}
	}
	return true;
}

using VoucherRefMap = std::unordered_map<string, std::unordered_map<string, string>>;
using VouchersByTarget = std::unordered_map<string, std::unordered_set<string>>;

void RemoveVoucherRefs(const string &voucher_id, VoucherRefMap &voucher_refs, VouchersByTarget &vouchers_by_target) {
	if (auto old_it = voucher_refs.find(voucher_id); old_it != voucher_refs.end()) {
		for (const auto &kv : old_it->second) {
			if (auto vit = vouchers_by_target.find(kv.first); vit != vouchers_by_target.end()) {
				vit->second.erase(voucher_id);
				if (vit->second.empty()) {
					vouchers_by_target.erase(vit);
				}
			}
		}
		voucher_refs.erase(old_it);
	}
}

void ReplaceVoucherRefs(const string &voucher_id, std::unordered_map<string, string> new_refs,
                        VoucherRefMap &voucher_refs, VouchersByTarget &vouchers_by_target) {
	RemoveVoucherRefs(voucher_id, voucher_refs, vouchers_by_target);
	for (const auto &kv : new_refs) {
		if (kv.first != voucher_id) {
			vouchers_by_target[kv.first].insert(voucher_id);
		}
	}
	voucher_refs.emplace(voucher_id, std::move(new_refs));
}

/// Returns true iff an unknown node's LSA is vouched for by trusted peers at hop depth < kDefaultMaxHops.
/// If ANY trusted voucher supplies a non-empty `pubkey`, empty vouches cannot bypass it, and conflicting
/// non-empty pubkeys (not compatible via equality or a valid key-rotation chain) fail closed.
bool IsLsaVouchedByTrustedPeers(const MeshLsaRecord &rec, const VoucherRefMap &voucher_refs,
                                const VouchersByTarget &vouchers_by_target,
                                const std::unordered_map<string, size_t> &hop_depth,
                                const std::unordered_set<string> &revoked_pubkeys, const string &admin_pubkey_b64,
                                size_t &admitted_depth_out) {
	auto vit = vouchers_by_target.find(rec.node_id);
	if (vit == vouchers_by_target.end() || vit->second.empty()) {
		return false;
	}
	bool has_eligible_voucher = false;
	bool has_pinned_voucher = false;
	size_t min_depth = std::numeric_limits<size_t>::max();
	std::unordered_set<string> distinct_pubs;
	for (const auto &voucher_id : vit->second) {
		auto dit = hop_depth.find(voucher_id);
		if (dit == hop_depth.end() || dit->second >= quack_mesh::kDefaultMaxHops) {
			continue;
		}
		auto rit = voucher_refs.find(voucher_id);
		if (rit == voucher_refs.end()) {
			continue;
		}
		auto tit = rit->second.find(rec.node_id);
		if (tit == rit->second.end()) {
			continue;
		}
		has_eligible_voucher = true;
		min_depth = std::min(min_depth, dit->second);
		if (!tit->second.empty()) {
			has_pinned_voucher = true;
			distinct_pubs.insert(tit->second);
		}
	}
	if (!has_eligible_voucher) {
		return false;
	}
	if (has_pinned_voucher) {
		for (const auto &ref_pub : distinct_pubs) {
			if (ref_pub == rec.pubkey) {
				continue;
			}
			if (!admin_pubkey_b64.empty()) {
				// Managed mesh: require single admin key authorization (never fall through to old-key chain),
				// and still reject rotations from/to revoked keys.
				if (revoked_pubkeys.count(ref_pub) > 0 || revoked_pubkeys.count(rec.pubkey) > 0 ||
				    !quack_mesh::VerifyLsaAdminRotation(rec.node_id, ref_pub, rec.pubkey, rec.admin_rotation_sig,
				                                        admin_pubkey_b64)) {
					return false;
				}
			} else if (!VerifyKeyRotationChain(rec.node_id, ref_pub, rec.pubkey, rec.prev_pubkey, rec.rotation_sig,
			                                   rec.rotation_chain, revoked_pubkeys)) {
				return false;
			}
		}
	}
	admitted_depth_out = min_depth + 1;
	return true;
}

void PurgeRevokedPubkeyFromLsdbLocked(MeshInstanceState &state, const string &pubkey,
                                      vector<string> &lsas_to_delete) {
	if (pubkey.empty()) {
		return;
	}
	for (auto it = state.lsdb.begin(); it != state.lsdb.end();) {
		if (it->second.pubkey == pubkey || it->second.prev_pubkey == pubkey) {
			lsas_to_delete.push_back(it->first);
			it = state.lsdb.erase(it);
		} else {
			++it;
		}
	}
}

int64_t ClampRevocationTimestampMs(int64_t ts_ms) {
	if (ts_ms < 0 || ts_ms > kMaxRevokedTimestampMs) {
		return NowEpochMs();
	}
	return ts_ms;
}

void ApplySyncRevocationsLocked(MeshInstanceState &state, const Json &revs_arr,
                                vector<quack_mesh::RevocationRecord> &revs_to_persist,
                                vector<quack_mesh::RevocationRecord> &pubkeys_to_persist,
                                vector<string> &links_to_delete, vector<string> &lsas_to_delete) {
	// Cap Ed25519 signature verifications rather than raw array prefix index so >kMaxLsdbSyncBatchItems
	// ignored/already-applied/cross-node entries cannot mask a valid revocation later in the array.
	size_t verifications = 0;
	for (const auto &r : revs_arr) {
		if (verifications >= kMaxLsdbSyncBatchItems) {
			break;
		}
		if (!r.is_object() || !r.contains("revoked_node_id") || !r.contains("revoked_pubkey")) {
			continue;
		}
		quack_mesh::RevocationRecord rev;
		try {
			rev.revoked_node_id = r["revoked_node_id"].get<string>();
			rev.revoked_pubkey = r["revoked_pubkey"].get<string>();
			rev.revoked_at_ms = r.value("revoked_at_ms", NowEpochMs());
			rev.reason = r.value("reason", string("lsdb_sync"));
			rev.issuer_id = r.value("issuer_id", string());
			rev.issuer_sig = r.value("issuer_sig", string());
		} catch (const Json::exception &) {
			continue; // wrongly typed field: skip this record only
		}
		// Reject extreme timestamps that could fail TIMESTAMP serialization or mismatch after reload.
		if (rev.revoked_at_ms < 0 || rev.revoked_at_ms > kMaxRevokedTimestampMs) {
			continue;
		}
		const bool is_managed_admin = !state.admin_pubkey_b64.empty();
		const bool is_local_admin = (!is_managed_admin && rev.issuer_id == state.node_id);
		// Skip cheap O(1) duplicates BEFORE consuming Ed25519 verification budget.
		if (is_local_admin || is_managed_admin) {
			auto existing_rev = state.revocations.find(rev.revoked_node_id);
			if (existing_rev != state.revocations.end() &&
			    (!existing_rev->second.empty() || rev.revoked_pubkey.empty())) {
				continue; // monotonic: already revoked (never downgrade non-empty pubkey to empty)
			}
		} else {
			if (state.revocations.count(rev.revoked_node_id) > 0) {
				continue;
			}
			auto lit_early = state.links.find(rev.revoked_node_id);
			const bool has_matching_link = (lit_early != state.links.end() && !lit_early->second.pubkey.empty() &&
			                                lit_early->second.pubkey == rev.revoked_pubkey);
			if (!has_matching_link && state.revoked_pubkeys.count(rev.revoked_pubkey) > 0) {
				continue;
			}
		}
		const string issuer_pub = ResolveRevocationIssuerPubkeyLocked(state, rev);
		if (!IsRevocationAuthorizedLocked(state, rev, issuer_pub)) {
			continue;
		}
		++verifications;
		if (!quack_mesh::VerifyRevocationSignature(rev, issuer_pub)) {
			continue;
		}
		auto lit = state.links.find(rev.revoked_node_id);
		const bool is_pinned_self =
		    (!is_managed_admin && !is_local_admin && lit != state.links.end() && lit->second.pubkey == issuer_pub);

		if (is_managed_admin || is_local_admin || is_pinned_self) {
			auto existing_rev = state.revocations.find(rev.revoked_node_id);
			if (existing_rev != state.revocations.end() &&
			    (!existing_rev->second.empty() || rev.revoked_pubkey.empty())) {
				continue; // monotonic: already revoked (never downgrade non-empty pubkey to empty)
			}
			state.revocations[rev.revoked_node_id] = rev.revoked_pubkey;
			if (!rev.revoked_pubkey.empty()) {
				state.revoked_pubkeys.insert(rev.revoked_pubkey);
			}
			state.revocation_records.push_back(rev);
			if (lit != state.links.end()) {
				links_to_delete.push_back(rev.revoked_node_id);
				state.links.erase(lit);
			}
			if (state.lsdb.erase(rev.revoked_node_id) > 0) {
				lsas_to_delete.push_back(rev.revoked_node_id);
			}
			PurgeRevokedPubkeyFromLsdbLocked(state, rev.revoked_pubkey, lsas_to_delete);
			for (auto sit = state.auth_sessions.begin(); sit != state.auth_sessions.end();) {
				if (sit->second.id == rev.revoked_node_id) {
					sit = state.auth_sessions.erase(sit);
				} else {
					++sit;
				}
			}
			revs_to_persist.push_back(std::move(rev));
		} else {
			// Unpinned (LSDB-only) self-revocation: permanently blacklist the compromised pubkey in
			// `_quack_mesh.revoked_pubkeys` without banning an unpinned node_id or touching `_quack_mesh.revocations`.
			if (state.revoked_pubkeys.count(rev.revoked_pubkey) > 0) {
				continue;
			}
			state.revoked_pubkeys.insert(rev.revoked_pubkey);
			state.revocation_records.push_back(rev);
			PurgeRevokedPubkeyFromLsdbLocked(state, rev.revoked_pubkey, lsas_to_delete);
			pubkeys_to_persist.push_back(std::move(rev));
		}
	}
}

std::unordered_map<string, size_t> ComputeHopDepthsLocked(const MeshInstanceState &state,
                                                           const VoucherRefMap &voucher_refs) {
	std::unordered_map<string, size_t> hop_depth;
	std::queue<string> depth_q;
	for (const auto &kv : state.links) {
		if (!kv.second.pubkey.empty() && state.revocations.count(kv.first) == 0 &&
		    state.revoked_pubkeys.count(kv.second.pubkey) == 0) {
			hop_depth[kv.first] = 1;
			depth_q.push(kv.first);
		}
	}
	while (!depth_q.empty()) {
		const string cur = depth_q.front();
		depth_q.pop();
		const size_t d = hop_depth[cur];
		if (d >= quack_mesh::kDefaultMaxHops) {
			continue;
		}
		auto rit = voucher_refs.find(cur);
		if (rit == voucher_refs.end()) {
			continue;
		}
		for (const auto &kv : rit->second) {
			if (state.lsdb.count(kv.first) > 0 && hop_depth.find(kv.first) == hop_depth.end()) {
				hop_depth[kv.first] = d + 1;
				depth_q.push(kv.first);
			}
		}
	}
	return hop_depth;
}

void ApplySyncLsasLocked(MeshInstanceState &state, const Json &lsas_arr, vector<MeshLsaRecord> &to_persist,
                         vector<MeshPeerLink> &rotated_links_to_persist) {
	const int64_t now_ms = NowEpochMs();
	struct CandidateLsa {
		MeshLsaRecord rec;
		std::unordered_map<string, string> refs;
	};
	vector<CandidateLsa> candidates;
	const size_t limit = std::min(lsas_arr.size(), kMaxLsdbSyncBatchItems);
	candidates.reserve(limit);
	for (size_t i = 0; i < limit; ++i) {
		const auto &item = lsas_arr[i];
		if (!item.is_object() || !item.contains("node_id") || !item.contains("epoch") || !item.contains("seq") ||
		    !item.contains("pubkey") || !item["epoch"].is_number_integer() || !item["seq"].is_number_integer()) {
			continue;
		}
		CandidateLsa cand;
		auto &rec = cand.rec;
		try {
			rec.node_id = item["node_id"].get<string>();
			rec.epoch = item["epoch"].get<int64_t>();
			rec.seq = item["seq"].get<int64_t>();
			rec.links_json = item.value("links_json", string("[]"));
			rec.catalog_digest = item.value("catalog_digest", string());
			rec.stats_digest = item.value("stats_digest", string());
			rec.pubkey = item["pubkey"].get<string>();
			rec.prev_pubkey = item.value("prev_pubkey", string());
			rec.sig = item.value("sig", string());
			rec.rotation_sig = item.value("rotation_sig", string());
			rec.admin_rotation_sig = item.value("admin_rotation_sig", string());
			if (item.contains("rotation_chain")) {
				rec.rotation_chain = DecodeRotationChain(item["rotation_chain"]);
			}
		} catch (const Json::exception &) {
			continue; // wrongly typed field: skip this record only
		}
		if (rec.node_id.empty() || rec.node_id == state.node_id || rec.sig.empty() ||
		    state.revocations.find(rec.node_id) != state.revocations.end() ||
		    state.revoked_pubkeys.find(rec.pubkey) != state.revoked_pubkeys.end() ||
		    (!rec.prev_pubkey.empty() && state.revoked_pubkeys.find(rec.prev_pubkey) != state.revoked_pubkeys.end())) {
			continue;
		}
		// Reject stale updates for already-known LSDB entries BEFORE JSON link decoding and Ed25519 verification.
		if (auto cur_it = state.lsdb.find(rec.node_id); cur_it != state.lsdb.end()) {
			if (rec.epoch < cur_it->second.epoch ||
			    (rec.epoch == cur_it->second.epoch && rec.seq <= cur_it->second.seq)) {
				continue;
			}
		}
		// The signature covers `links_json` as an opaque string, so validate & decode it in one pass here.
		if (!DecodeLsaAdjacencyRefs(rec.links_json, cand.refs)) {
			continue;
		}
		if (!quack_mesh::VerifyLsaFields(rec.node_id, rec.epoch, rec.seq, rec.links_json, rec.catalog_digest,
		                                 rec.stats_digest, rec.pubkey, rec.prev_pubkey, rec.sig, rec.pubkey)) {
			continue;
		}
		candidates.push_back(std::move(cand));
	}

	// Sort ascending by (epoch, seq) so multi-step updates for the same node apply in order.
	std::sort(candidates.begin(), candidates.end(), [](const CandidateLsa &a, const CandidateLsa &b) {
		if (a.rec.epoch != b.rec.epoch) {
			return a.rec.epoch < b.rec.epoch;
		}
		if (a.rec.seq != b.rec.seq) {
			return a.rec.seq < b.rec.seq;
		}
		return a.rec.node_id < b.rec.node_id;
	});

	// Seed voucher refs from existing non-revoked remote LSDB entries (exclude self so unpinned links cannot vouch).
	VoucherRefMap voucher_refs;
	VouchersByTarget vouchers_by_target;
	for (const auto &kv : state.lsdb) {
		if (kv.first == state.node_id || state.revocations.count(kv.first) > 0 ||
		    state.revoked_pubkeys.count(kv.second.pubkey) > 0 ||
		    (!kv.second.prev_pubkey.empty() && state.revoked_pubkeys.count(kv.second.prev_pubkey) > 0)) {
			continue;
		}
		std::unordered_map<string, string> refs;
		if (DecodeLsaAdjacencyRefs(kv.second.links_json, refs)) {
			ReplaceVoucherRefs(kv.first, std::move(refs), voucher_refs, vouchers_by_target);
		}
	}

	auto accept_known = [&](CandidateLsa &cand) -> bool {
		auto &rec = cand.rec;
		auto cur_it = state.lsdb.find(rec.node_id);
		auto lit = state.links.find(rec.node_id);
		const bool has_pinned_link = (lit != state.links.end() && !lit->second.pubkey.empty());
		if (cur_it == state.lsdb.end() && !has_pinned_link) {
			return false;
		}
		if (cur_it != state.lsdb.end()) {
			if (rec.epoch < cur_it->second.epoch ||
			    (rec.epoch == cur_it->second.epoch && rec.seq <= cur_it->second.seq)) {
				return false;
			}
		}
		string known_pub;
		if (has_pinned_link) {
			known_pub = lit->second.pubkey;
		} else if (cur_it != state.lsdb.end() && !cur_it->second.pubkey.empty()) {
			known_pub = cur_it->second.pubkey;
		}
		if (!known_pub.empty() && rec.pubkey != known_pub) {
			if (!state.admin_pubkey_b64.empty() &&
			    !quack_mesh::VerifyLsaAdminRotation(rec.node_id, known_pub, rec.pubkey, rec.admin_rotation_sig,
			                                        state.admin_pubkey_b64)) {
				return false;
			}
			if (state.admin_pubkey_b64.empty() &&
			    !VerifyKeyRotationChain(rec.node_id, known_pub, rec.pubkey, rec.prev_pubkey, rec.rotation_sig,
			                            rec.rotation_chain, state.revoked_pubkeys)) {
				return false;
			}
			if (state.revoked_pubkeys.count(known_pub) > 0 || state.revoked_pubkeys.count(rec.pubkey) > 0) {
				return false;
			}
			if (has_pinned_link) {
				if (!state.admin_pubkey_b64.empty()) {
					// Admin-authorized rotation immediately invalidates the old key (zero grace window).
					lit->second.prev_pubkey.clear();
					lit->second.rotated_at_ms = 0;
				} else {
					lit->second.prev_pubkey = known_pub;
					lit->second.rotated_at_ms = now_ms;
				}
				lit->second.pubkey = rec.pubkey;
				rotated_links_to_persist.push_back(lit->second);
			}
		}
		rec.received_at_ms = now_ms;
		rec.rx_seq = state.next_rx_seq++;
		state.lsdb[rec.node_id] = rec;
		ReplaceVoucherRefs(rec.node_id, std::move(cand.refs), voucher_refs, vouchers_by_target);
		to_persist.push_back(rec);
		return true;
	};

	// Pass 1: Admit updates for directly pinned links and already-known LSDB entries first,
	// so voucher_refs reflects each known peer's latest signed adjacency before admitting newcomers.
	vector<bool> handled(candidates.size(), false);
	std::unordered_map<string, vector<size_t>> pending_by_node;
	for (size_t i = 0; i < candidates.size(); ++i) {
		const auto &nid = candidates[i].rec.node_id;
		auto lit = state.links.find(nid);
		const bool is_known = (lit != state.links.end() && !lit->second.pubkey.empty()) || state.lsdb.count(nid) > 0;
		if (is_known) {
			handled[i] = true;
			accept_known(candidates[i]);
		} else {
			pending_by_node[nid].push_back(i);
		}
	}

	// Compute BFS hop depths from pinned direct links (bounded by kDefaultMaxHops).
	std::unordered_map<string, size_t> hop_depth = ComputeHopDepthsLocked(state, voucher_refs);

	// Pass 2: Stage tentative BFS admissions (bounded by kDefaultMaxHops, relaxing hop_depth on shorter paths),
	// then run a final fixed-point conflict & reachability rollback so late-discovered conflicting vouchers
	// always fail closed before anything is committed or persisted.
	std::queue<string> work_q;
	std::unordered_set<string> in_queue;
	std::unordered_set<string> tentative_nodes;
	auto enqueue_target = [&](const string &target_id) {
		if (pending_by_node.count(target_id) > 0 && in_queue.insert(target_id).second) {
			work_q.push(target_id);
		}
	};
	auto relax_depth_from = [&](const string &root_id) {
		std::queue<string> rq;
		rq.push(root_id);
		while (!rq.empty()) {
			const string cur = rq.front();
			rq.pop();
			auto cdit = hop_depth.find(cur);
			if (cdit == hop_depth.end() || cdit->second >= quack_mesh::kDefaultMaxHops) {
				continue;
			}
			auto rit = voucher_refs.find(cur);
			if (rit == voucher_refs.end()) {
				continue;
			}
			const size_t next_d = cdit->second + 1;
			for (const auto &edge : rit->second) {
				if (state.lsdb.count(edge.first) > 0) {
					auto dit = hop_depth.find(edge.first);
					if (dit == hop_depth.end() || next_d < dit->second) {
						hop_depth[edge.first] = next_d;
						rq.push(edge.first);
					}
				}
				enqueue_target(edge.first);
			}
		}
	};
	for (const auto &kv : hop_depth) {
		if (kv.second >= quack_mesh::kDefaultMaxHops) {
			continue;
		}
		auto rit = voucher_refs.find(kv.first);
		if (rit == voucher_refs.end()) {
			continue;
		}
		for (const auto &edge : rit->second) {
			enqueue_target(edge.first);
		}
	}

	while (!work_q.empty()) {
		const string nid = work_q.front();
		work_q.pop();
		in_queue.erase(nid);
		auto pit = pending_by_node.find(nid);
		if (pit == pending_by_node.end()) {
			continue;
		}
		bool admitted_or_updated = false;
		for (size_t idx : pit->second) {
			if (handled[idx]) {
				continue;
			}
			auto &cand = candidates[idx];
			if (state.lsdb.count(nid) > 0) {
				handled[idx] = true;
				auto cur_it = state.lsdb.find(nid);
				if (cand.rec.epoch < cur_it->second.epoch ||
				    (cand.rec.epoch == cur_it->second.epoch && cand.rec.seq <= cur_it->second.seq)) {
					continue;
				}
				if (cand.rec.pubkey != cur_it->second.pubkey) {
					if (!state.admin_pubkey_b64.empty()) {
						if (!quack_mesh::VerifyLsaAdminRotation(nid, cur_it->second.pubkey, cand.rec.pubkey,
						                                        cand.rec.admin_rotation_sig, state.admin_pubkey_b64) ||
						    state.revoked_pubkeys.count(cur_it->second.pubkey) > 0 ||
						    state.revoked_pubkeys.count(cand.rec.pubkey) > 0) {
							continue;
						}
					} else if (!VerifyKeyRotationChain(nid, cur_it->second.pubkey, cand.rec.pubkey, cand.rec.prev_pubkey,
					                                   cand.rec.rotation_sig, cand.rec.rotation_chain,
					                                   state.revoked_pubkeys)) {
						continue;
					}
				}
				cand.rec.received_at_ms = now_ms;
				state.lsdb[nid] = cand.rec;
				ReplaceVoucherRefs(nid, std::move(cand.refs), voucher_refs, vouchers_by_target);
				admitted_or_updated = true;
				continue;
			}
			if (state.lsdb.size() >= kMaxLsdbEntries) {
				break;
			}
			size_t admitted_depth = 0;
			if (!IsLsaVouchedByTrustedPeers(cand.rec, voucher_refs, vouchers_by_target, hop_depth,
			                                state.revoked_pubkeys, state.admin_pubkey_b64, admitted_depth)) {
				continue;
			}
			handled[idx] = true;
			cand.rec.received_at_ms = now_ms;
			state.lsdb[nid] = cand.rec;
			tentative_nodes.insert(nid);
			hop_depth[nid] = admitted_depth;
			ReplaceVoucherRefs(nid, std::move(cand.refs), voucher_refs, vouchers_by_target);
			admitted_or_updated = true;
		}
		if (admitted_or_updated) {
			relax_depth_from(nid);
		}
	}

	// Final fixed-point conflict & reachability rollback for tentative admissions.
	// Recompute hop depths from pinned direct links on each pass so disconnected tentative cycles
	// (e.g., X <-> Y whose sole upstream voucher rolled back) can never keep each other alive.
	bool rolled_back = true;
	while (rolled_back) {
		rolled_back = false;
		hop_depth = ComputeHopDepthsLocked(state, voucher_refs);
		for (auto it = tentative_nodes.begin(); it != tentative_nodes.end();) {
			const string nid = *it;
			size_t check_depth = 0;
			if (hop_depth.find(nid) == hop_depth.end() ||
			    !IsLsaVouchedByTrustedPeers(state.lsdb.at(nid), voucher_refs, vouchers_by_target, hop_depth,
			                                state.revoked_pubkeys, state.admin_pubkey_b64, check_depth)) {
				RemoveVoucherRefs(nid, voucher_refs, vouchers_by_target);
				state.lsdb.erase(nid);
				it = tentative_nodes.erase(it);
				rolled_back = true;
			} else {
				++it;
			}
		}
	}

	// Commit surviving tentative admissions with monotonic rx_seq and enqueue persistence.
	for (const auto &nid : tentative_nodes) {
		auto &rec = state.lsdb.at(nid);
		rec.rx_seq = state.next_rx_seq++;
		to_persist.push_back(rec);
	}
}

bool TableHasColumn(DatabaseInstance &db, const string &catalog_name, const string &table_name,
                    const string &column_name) {
	auto res = ExecReadSql(
	    db, StringUtil::Format("SELECT count(*) FROM information_schema.columns "
	                           "WHERE table_catalog = %s AND table_schema = '_quack_mesh' "
	                           "AND table_name = %s AND column_name = %s",
	                           SqlQuote(catalog_name), SqlQuote(table_name), SqlQuote(column_name)));
	auto chunk = res->Fetch();
	return chunk && chunk->size() > 0 && chunk->GetValue(0, 0).GetValue<int64_t>() > 0;
}

void DropSecretIfExists(ClientContext &context, const string &name) {
	auto &sm = SecretManager::Get(context);
	auto txn = CatalogTransaction::GetSystemCatalogTransaction(context);
	if (sm.GetSecretByName(txn, name)) {
		sm.DropSecretByName(txn, Identifier(name), OnEntryNotFound::RETURN_NULL);
	}
}

} // namespace

MeshInstanceState::~MeshInstanceState() {
	{
		std::lock_guard<std::mutex> guard(mu);
		initialized = false;
		has_lazy_discovery.store(false, std::memory_order_release);
	}
	StopDeadlineWatchdog(*this);
	CloseAllOwnerTxs(*this);
	StopBackgroundGossipAgent(*this);
	ShutdownTransportPool(*this);
	StopMdnsService(*this);
	std::unordered_map<int32_t, string> dirs;
	{
		std::lock_guard<std::mutex> guard(mu);
		dirs.swap(managed_viz_dirs);
	}
	for (const auto &kv : dirs) {
		if (!kv.second.empty()) {
			std::error_code ec;
			std::filesystem::remove_all(kv.second, ec);
		}
	}
}

namespace {

void DeadlineWatchdogLoop(MeshInstanceState *state) {
	while (true) {
		std::unique_lock<std::mutex> lock(state->watchdog_mu);
		if (state->watchdog_stop) {
			break;
		}
		if (state->active_deadlines.empty()) {
			state->watchdog_cv.wait(lock,
			                        [&]() { return state->watchdog_stop || !state->active_deadlines.empty(); });
			continue;
		}
		const int64_t now_ms = NowEpochMs();
		int64_t earliest_ms = std::numeric_limits<int64_t>::max();
		for (auto it = state->active_deadlines.begin(); it != state->active_deadlines.end();) {
			if (now_ms >= it->second.deadline_ms) {
				if (it->second.triggered) {
					it->second.triggered->store(true, std::memory_order_release);
				}
				if (it->second.conn) {
					try {
						it->second.conn->Interrupt();
					} catch (...) {
					}
				}
				it = state->active_deadlines.erase(it);
			} else {
				earliest_ms = std::min(earliest_ms, it->second.deadline_ms);
				++it;
			}
		}
		if (earliest_ms < std::numeric_limits<int64_t>::max()) {
			const int64_t wait_ms = std::max<int64_t>(1, earliest_ms - NowEpochMs());
			state->watchdog_cv.wait_for(lock, std::chrono::milliseconds(std::min<int64_t>(wait_ms, 100)));
		}
	}
}

} // namespace

uint64_t RegisterDeadlineWatchdog(MeshInstanceState &state, Connection *conn, int64_t deadline_ms,
                                  std::shared_ptr<std::atomic<bool>> triggered) {
	if (!conn || deadline_ms <= 0) {
		return 0;
	}
	std::lock_guard<std::mutex> lock(state.watchdog_mu);
	if (state.watchdog_stop) {
		return 0;
	}
	if (!state.watchdog_started) {
		state.watchdog_thread = std::thread(DeadlineWatchdogLoop, &state);
		state.watchdog_started = true;
	}
	const uint64_t id = state.next_watchdog_id++;
	state.active_deadlines[id] = MeshWatchdogEntry{id, conn, deadline_ms, std::move(triggered)};
	state.watchdog_cv.notify_one();
	return id;
}

void UnregisterDeadlineWatchdog(MeshInstanceState &state, uint64_t id) {
	if (id == 0) {
		return;
	}
	std::lock_guard<std::mutex> lock(state.watchdog_mu);
	state.active_deadlines.erase(id);
}

void StopDeadlineWatchdog(MeshInstanceState &state) {
	std::thread to_join;
	{
		std::lock_guard<std::mutex> lock(state.watchdog_mu);
		state.watchdog_stop = true;
		state.active_deadlines.clear();
		if (state.watchdog_thread.joinable()) {
			to_join = std::move(state.watchdog_thread);
		}
	}
	state.watchdog_cv.notify_all();
	if (to_join.joinable()) {
		to_join.join();
	}
}

MeshInstanceState &GetMeshState(DatabaseInstance &db) {
	return *db.GetObjectCache().GetOrCreate<MeshInstanceState>(MeshInstanceState::ObjectType());
}

MeshInstanceState &GetMeshState(ClientContext &context) {
	return GetMeshState(*context.db);
}

int64_t NowEpochMs() {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

string FormatEpochMsUtc(int64_t ms) {
	const std::time_t secs = static_cast<std::time_t>(ms / 1000);
	int64_t rem_ms = ms % 1000;
	if (rem_ms < 0) {
		rem_ms += 1000;
	}
	std::tm tm_utc {};
#ifdef _WIN32
	gmtime_s(&tm_utc, &secs);
#else
	gmtime_r(&secs, &tm_utc);
#endif
	std::ostringstream oss;
	oss << std::put_time(&tm_utc, "%Y-%m-%d %H:%M:%S") << '.' << std::setw(3) << std::setfill('0') << rem_ms;
	return oss.str();
}

string SqlQuote(const string &val) {
	string out = "'";
	out.reserve(val.size() + 2);
	for (char c : val) {
		if (c == '\'') {
			out += "''";
		} else {
			out.push_back(c);
		}
	}
	out.push_back('\'');
	return out;
}

string SanitizeIdentifierSuffix(const string &raw) {
	if (raw.empty()) {
		return "node";
	}
	bool all_clean = true;
	for (unsigned char c : raw) {
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) {
			all_clean = false;
			break;
		}
	}
	if (all_clean) {
		return raw;
	}
	string out;
	out.reserve(raw.size() + 10);
	for (unsigned char c : raw) {
		if (std::isalnum(c) || c == '_') {
			out.push_back(static_cast<char>(std::tolower(c)));
		} else {
			out.push_back('_');
		}
	}
	// Append short SHA-256 tag so distinct IDs like "plant-17", "plant_17", and "Plant_17" never collide.
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> digest{};
	if (quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(raw.data()), raw.size(), digest)) {
		static constexpr char kHex[] = "0123456789abcdef";
		out += "_h";
		for (size_t i = 0; i < 4; ++i) {
			out.push_back(kHex[(digest[i] >> 4) & 0xF]);
			out.push_back(kHex[digest[i] & 0xF]);
		}
	}
	return out;
}

string GenerateRandomBase64UrlToken(size_t num_bytes) {
	vector<uint8_t> buf(num_bytes);
	string err;
	if (!quack_mesh::RandomBytes(buf.data(), buf.size(), err)) {
		throw InternalException("quack_mesh random token generation failed: %s", err);
	}
	return quack_mesh::Base64UrlEncode(buf);
}

string GenerateQid() {
	return "q-" + GenerateRandomBase64UrlToken(16);
}

void EnsureMeshSchema(DatabaseInstance &db, MeshInstanceState &state) {
	const string cat = QuoteSqlIdentifier(state.state_catalog);
	ExecWriteSql(db, state, "CREATE SCHEMA IF NOT EXISTS " + cat + "._quack_mesh");

	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + QualifiedMeshTable(state, "config") +
	                 " (node_id VARCHAR PRIMARY KEY, listen VARCHAR NOT NULL, advertise VARCHAR NOT NULL, "
	                 "epoch BIGINT NOT NULL, pubkey VARCHAR NOT NULL, prev_pubkey VARCHAR, "
	                 "auth_mode VARCHAR NOT NULL, created_at TIMESTAMP NOT NULL, "
	                 "disable_ssl BOOLEAN NOT NULL DEFAULT true, ssl_cert_file VARCHAR, ssl_key_file VARCHAR, "
	                 "ssl_ca_file VARCHAR, pull_interval_ms BIGINT NOT NULL DEFAULT 5000, "
	                 "key_rotated_at_ms BIGINT NOT NULL DEFAULT 0)");
	const string cfg_tbl = QualifiedMeshTable(state, "config");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS disable_ssl BOOLEAN DEFAULT true");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS ssl_cert_file VARCHAR");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS ssl_key_file VARCHAR");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS ssl_ca_file VARCHAR");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS pull_interval_ms BIGINT DEFAULT 5000");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS key_rotated_at_ms BIGINT DEFAULT 0");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS key_rotation_sig VARCHAR DEFAULT ''");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS dns_domain VARCHAR DEFAULT ''");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS dns_port INTEGER DEFAULT 9494");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS dns_trust VARCHAR DEFAULT 'auto'");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS dns_srv BOOLEAN DEFAULT false");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS dns_srv_name VARCHAR DEFAULT ''");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS tunnel_secret VARCHAR DEFAULT ''");
	ExecWriteSql(db, state,
	             "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS tunnel_tag VARCHAR DEFAULT 'tag:quack-tunnel'");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS tunnel_port INTEGER DEFAULT 9494");
	ExecWriteSql(db, state,
	             "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS tunnel_remote_port INTEGER DEFAULT -1");
	ExecWriteSql(db, state, "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS mdns_enabled BOOLEAN DEFAULT false");
	ExecWriteSql(db, state,
	             "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS rotation_chain_json VARCHAR DEFAULT '[]'");
	ExecWriteSql(db, state,
	             "ALTER TABLE " + cfg_tbl + " ADD COLUMN IF NOT EXISTS admin_pubkey VARCHAR DEFAULT ''");

	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + QualifiedMeshTable(state, "links") +
	                 " (peer_id VARCHAR PRIMARY KEY, uri VARCHAR NOT NULL, pubkey VARCHAR NOT NULL, "
	                 "secret_name VARCHAR NOT NULL, state VARCHAR NOT NULL, rtt_ms DOUBLE NOT NULL DEFAULT 0.0, "
	                 "mbps DOUBLE NOT NULL DEFAULT 0.0, failures INTEGER NOT NULL DEFAULT 0, last_ok TIMESTAMP, "
	                 "source VARCHAR NOT NULL DEFAULT 'paired', via_tunnel VARCHAR NOT NULL DEFAULT '', "
	                 "remote_uri VARCHAR NOT NULL DEFAULT '', disable_ssl BOOLEAN NOT NULL DEFAULT false, "
	                 "has_disable_ssl_override BOOLEAN NOT NULL DEFAULT false)");
	const string links_tbl = QualifiedMeshTable(state, "links");
	ExecWriteSql(db, state, "ALTER TABLE " + links_tbl + " ADD COLUMN IF NOT EXISTS source VARCHAR DEFAULT 'paired'");
	ExecWriteSql(db, state, "ALTER TABLE " + links_tbl + " ADD COLUMN IF NOT EXISTS via_tunnel VARCHAR DEFAULT ''");
	ExecWriteSql(db, state, "ALTER TABLE " + links_tbl + " ADD COLUMN IF NOT EXISTS remote_uri VARCHAR DEFAULT ''");
	ExecWriteSql(db, state,
	             "ALTER TABLE " + links_tbl + " ADD COLUMN IF NOT EXISTS disable_ssl BOOLEAN DEFAULT false");
	ExecWriteSql(db, state,
	             "ALTER TABLE " + links_tbl + " ADD COLUMN IF NOT EXISTS has_disable_ssl_override BOOLEAN DEFAULT false");
	ExecWriteSql(db, state, "ALTER TABLE " + links_tbl + " ADD COLUMN IF NOT EXISTS rotated_at_ms BIGINT DEFAULT 0");

	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + QualifiedMeshTable(state, "migrations") +
	                 " (migration_id VARCHAR PRIMARY KEY, applied_at TIMESTAMP NOT NULL)");
	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + QualifiedMeshTable(state, "links_quarantine") +
	                 " (peer_id VARCHAR, uri VARCHAR, pubkey VARCHAR, secret_name VARCHAR, state VARCHAR, "
	                 "rtt_ms DOUBLE, mbps DOUBLE, failures INTEGER, last_ok TIMESTAMP, source VARCHAR, "
	                 "via_tunnel VARCHAR, remote_uri VARCHAR, disable_ssl BOOLEAN, "
	                 "has_disable_ssl_override BOOLEAN, rotated_at_ms BIGINT, "
	                 "quarantined_at TIMESTAMP NOT NULL, quarantine_reason VARCHAR NOT NULL)");
	QuarantineUnpairedLinksMigration(db, state, /*only_if_unapplied=*/true);

	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + QualifiedMeshTable(state, "invites") +
	                 " (token_id VARCHAR PRIMARY KEY, expires_at TIMESTAMP NOT NULL, reusable BOOLEAN NOT NULL, "
	                 "remaining_uses INTEGER NOT NULL, ephemeral BOOLEAN NOT NULL, auto_approve BOOLEAN NOT NULL, "
	                 "tags VARCHAR[] NOT NULL)");

	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + QualifiedMeshTable(state, "pending_peers") +
	                 " (node_id VARCHAR PRIMARY KEY, pubkey VARCHAR NOT NULL, advertise_uri VARCHAR NOT NULL, "
	                 "requested_at TIMESTAMP NOT NULL, status VARCHAR NOT NULL)");

	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + QualifiedMeshTable(state, "revocations") +
	                 " (revoked_node_id VARCHAR PRIMARY KEY, revoked_pubkey VARCHAR NOT NULL, "
	                 "revoked_at TIMESTAMP NOT NULL, reason VARCHAR NOT NULL, issuer_id VARCHAR NOT NULL, "
	                 "issuer_sig VARCHAR NOT NULL)");

	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + QualifiedMeshTable(state, "revoked_pubkeys") +
	                 " (pubkey VARCHAR PRIMARY KEY, revoked_node_id VARCHAR NOT NULL, "
	                 "revoked_at TIMESTAMP NOT NULL, reason VARCHAR NOT NULL, issuer_id VARCHAR NOT NULL, "
	                 "issuer_sig VARCHAR NOT NULL)");

	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + QualifiedMeshTable(state, "lsa") +
	                 " (node_id VARCHAR PRIMARY KEY, epoch BIGINT NOT NULL, seq BIGINT NOT NULL, "
	                 "links_json VARCHAR NOT NULL, catalog_digest VARCHAR NOT NULL, stats_digest VARCHAR NOT NULL, "
	                 "pubkey VARCHAR NOT NULL, prev_pubkey VARCHAR DEFAULT '', sig VARCHAR DEFAULT '', "
	                 "received_at TIMESTAMP NOT NULL, rx_seq BIGINT NOT NULL)");
	ExecWriteSql(db, state,
	             "ALTER TABLE " + QualifiedMeshTable(state, "lsa") +
	                 " ADD COLUMN IF NOT EXISTS prev_pubkey VARCHAR DEFAULT ''");
	ExecWriteSql(db, state,
	             "ALTER TABLE " + QualifiedMeshTable(state, "lsa") +
	                 " ADD COLUMN IF NOT EXISTS sig VARCHAR DEFAULT ''");
	ExecWriteSql(db, state,
	             "ALTER TABLE " + QualifiedMeshTable(state, "lsa") +
	                 " ADD COLUMN IF NOT EXISTS rotation_sig VARCHAR DEFAULT ''");
	ExecWriteSql(db, state,
	             "ALTER TABLE " + QualifiedMeshTable(state, "lsa") +
	                 " ADD COLUMN IF NOT EXISTS rotation_chain_json VARCHAR DEFAULT '[]'");
	ExecWriteSql(db, state,
	             "ALTER TABLE " + QualifiedMeshTable(state, "lsa") +
	                 " ADD COLUMN IF NOT EXISTS admin_rotation_sig VARCHAR DEFAULT ''");

	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + QualifiedMeshTable(state, "write_log") +
	                 " (qid VARCHAR NOT NULL, batch INTEGER NOT NULL, applied_at TIMESTAMP NOT NULL, "
	                 "rows BIGINT NOT NULL, PRIMARY KEY (qid, batch))");

	// OPT-3: Migrate any legacy physical `_quack_mesh.trace_local` table to a VIEW over `mesh_trace_local()`.
	// Check table_type first because `DROP TABLE IF EXISTS` fails in DuckDB if the object is already a VIEW.
	{
		auto check = ExecReadSql(
		    db, StringUtil::Format("SELECT table_type FROM information_schema.tables "
		                           "WHERE table_catalog = %s AND table_schema = '_quack_mesh' "
		                           "AND table_name = 'trace_local' LIMIT 1",
		                           SqlQuote(state.state_catalog)));
		if (auto chunk = check->Fetch(); chunk && chunk->size() > 0 && !chunk->GetValue(0, 0).IsNull()) {
			const string ttype = StringUtil::Upper(chunk->GetValue(0, 0).ToString());
			if (ttype == "BASE TABLE") {
				ExecWriteSql(db, state, "DROP TABLE IF EXISTS " + QualifiedMeshTable(state, "trace_local"));
			}
		}
	}
	ExecWriteSql(db, state,
	             "CREATE OR REPLACE VIEW " + QualifiedMeshTable(state, "trace_local") +
	                 " AS SELECT * FROM mesh_trace_local()");
}

vector<QuarantinedLinkInfo> QuarantineUnpairedLinksMigration(DatabaseInstance &db, MeshInstanceState &state,
                                                             bool only_if_unapplied, const string &reason) {
	static constexpr const char *kMigrationId = "quarantine_unpaired_links_v1";
	vector<QuarantinedLinkInfo> quarantined;

	const string mig_tbl = QualifiedMeshTable(state, "migrations");
	const string quar_tbl = QualifiedMeshTable(state, "links_quarantine");
	const string links_tbl = QualifiedMeshTable(state, "links");

	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + mig_tbl +
	                 " (migration_id VARCHAR PRIMARY KEY, applied_at TIMESTAMP NOT NULL)");
	ExecWriteSql(db, state,
	             "CREATE TABLE IF NOT EXISTS " + quar_tbl +
	                 " (peer_id VARCHAR, uri VARCHAR, pubkey VARCHAR, secret_name VARCHAR, state VARCHAR, "
	                 "rtt_ms DOUBLE, mbps DOUBLE, failures INTEGER, last_ok TIMESTAMP, source VARCHAR, "
	                 "via_tunnel VARCHAR, remote_uri VARCHAR, disable_ssl BOOLEAN, "
	                 "has_disable_ssl_override BOOLEAN, rotated_at_ms BIGINT, "
	                 "quarantined_at TIMESTAMP NOT NULL, quarantine_reason VARCHAR NOT NULL)");

	if (only_if_unapplied) {
		auto applied_res = ExecReadSql(
		    db, "SELECT count(*) FROM " + mig_tbl + " WHERE migration_id = " + SqlQuote(kMigrationId));
		auto applied_chunk = applied_res->Fetch();
		if (applied_chunk && applied_chunk->size() > 0 && applied_chunk->GetValue(0, 0).GetValue<int64_t>() > 0) {
			return quarantined;
		}
	}

	const bool has_links_tbl = [&]() {
		auto chk = ExecReadSql(
		    db, StringUtil::Format("SELECT count(*) FROM information_schema.tables "
		                           "WHERE table_catalog = %s AND table_schema = '_quack_mesh' AND table_name = 'links'",
		                           SqlQuote(state.state_catalog)));
		auto c = chk->Fetch();
		return c && c->size() > 0 && c->GetValue(0, 0).GetValue<int64_t>() > 0;
	}();

	const int64_t now_ms = NowEpochMs();
	const string now_sql = "TIMESTAMP " + SqlQuote(FormatEpochMsUtc(now_ms));

	if (has_links_tbl && TableHasColumn(db, state.state_catalog, "links", "source")) {
		const bool has_via = TableHasColumn(db, state.state_catalog, "links", "via_tunnel");
		const bool has_remote = TableHasColumn(db, state.state_catalog, "links", "remote_uri");
		const bool has_dis_ssl = TableHasColumn(db, state.state_catalog, "links", "disable_ssl");
		const bool has_dis_ovr = TableHasColumn(db, state.state_catalog, "links", "has_disable_ssl_override");
		const bool has_rot = TableHasColumn(db, state.state_catalog, "links", "rotated_at_ms");

		auto qres = ExecReadSql(
		    db, "SELECT peer_id, COALESCE(source, '<null>'), pubkey, uri FROM " + links_tbl +
		            " WHERE source IS NULL OR source <> 'paired'");
		std::unordered_set<string> quarantined_ids;
		while (auto chunk = qres->Fetch()) {
			for (idx_t r = 0; r < chunk->size(); ++r) {
				QuarantinedLinkInfo info;
				info.peer_id = chunk->GetValue(0, r).IsNull() ? "" : chunk->GetValue(0, r).ToString();
				info.source = chunk->GetValue(1, r).IsNull() ? "<null>" : chunk->GetValue(1, r).ToString();
				info.pubkey = chunk->GetValue(2, r).IsNull() ? "" : chunk->GetValue(2, r).ToString();
				info.uri = chunk->GetValue(3, r).IsNull() ? "" : chunk->GetValue(3, r).ToString();
				if (!info.peer_id.empty()) {
					quarantined_ids.insert(info.peer_id);
				}
				quarantined.push_back(std::move(info));
			}
		}

		// Collect peer_ids already in links_quarantine too, so leftover LSAs from earlier runs are cleaned.
		{
			auto prev_q = ExecReadSql(db, "SELECT DISTINCT peer_id FROM " + quar_tbl);
			while (auto chunk = prev_q->Fetch()) {
				for (idx_t r = 0; r < chunk->size(); ++r) {
					if (!chunk->GetValue(0, r).IsNull()) {
						const string pid = chunk->GetValue(0, r).ToString();
						if (!pid.empty()) {
							quarantined_ids.insert(pid);
						}
					}
				}
			}
		}

		// Resolve self node_id so self LSAs never vouch for quarantined peers.
		string self_node_id;
		{
			std::lock_guard<std::mutex> guard(state.mu);
			self_node_id = state.node_id;
		}
		if (self_node_id.empty()) {
			auto has_cfg = ExecReadSql(
			    db, StringUtil::Format("SELECT count(*) FROM information_schema.tables "
			                           "WHERE table_catalog = %s AND table_schema = '_quack_mesh' AND table_name = 'config'",
			                           SqlQuote(state.state_catalog)));
			auto hc = has_cfg->Fetch();
			if (hc && hc->size() > 0 && hc->GetValue(0, 0).GetValue<int64_t>() > 0) {
				auto cfg_r = ExecReadSql(db, "SELECT node_id FROM " + QualifiedMeshTable(state, "config") + " LIMIT 1");
				auto cc = cfg_r->Fetch();
				if (cc && cc->size() > 0 && !cc->GetValue(0, 0).IsNull()) {
					self_node_id = cc->GetValue(0, 0).ToString();
				}
			}
		}

		// Collect peer_ids vouched for by remaining paired links or non-self/non-quarantined LSAs so
		// unvouched persisted LSAs of quarantined peers are also removed (preventing origin-check fallback).
		vector<string> lsas_to_purge;
		if (!quarantined_ids.empty()) {
			std::unordered_set<string> vouched_ids;
			auto paired_res = ExecReadSql(
			    db, "SELECT peer_id FROM " + links_tbl + " WHERE source = 'paired'");
			while (auto chunk = paired_res->Fetch()) {
				for (idx_t r = 0; r < chunk->size(); ++r) {
					vouched_ids.insert(chunk->GetValue(0, r).ToString());
				}
			}
			const bool has_lsa_tbl = [&]() {
				auto chk = ExecReadSql(
				    db, StringUtil::Format("SELECT count(*) FROM information_schema.tables "
				                           "WHERE table_catalog = %s AND table_schema = '_quack_mesh' AND table_name = 'lsa'",
				                           SqlQuote(state.state_catalog)));
				auto c = chk->Fetch();
				return c && c->size() > 0 && c->GetValue(0, 0).GetValue<int64_t>() > 0;
			}();
			if (has_lsa_tbl) {
				auto lsa_res = ExecReadSql(
				    db, "SELECT node_id, links_json FROM " + QualifiedMeshTable(state, "lsa"));
				while (auto chunk = lsa_res->Fetch()) {
					for (idx_t r = 0; r < chunk->size(); ++r) {
						const string nid = chunk->GetValue(0, r).ToString();
						if (nid == self_node_id || quarantined_ids.count(nid) > 0) {
							continue; // self and quarantined peers cannot vouch for quarantined entries
						}
						const string lj = chunk->GetValue(1, r).ToString();
						std::unordered_map<string, string> refs;
						if (DecodeLsaAdjacencyRefs(lj, refs)) {
							for (const auto &kv : refs) {
								vouched_ids.insert(kv.first);
							}
						}
					}
				}
				for (const auto &qid : quarantined_ids) {
					if (vouched_ids.count(qid) == 0) {
						lsas_to_purge.push_back(qid);
					}
				}
			}
		}

		const string eff_reason = reason.empty() ? (only_if_unapplied ? "startup_quarantine" : "manual_purge_unpaired_links") : reason;
		const string select_cols =
		    string("peer_id, uri, pubkey, secret_name, state, rtt_ms, mbps, failures, last_ok, COALESCE(source, ''), ") +
		    (has_via ? "COALESCE(via_tunnel, '')" : "''") + ", " +
		    (has_remote ? "COALESCE(remote_uri, '')" : "''") + ", " +
		    (has_dis_ssl ? "COALESCE(disable_ssl, false)" : "false") + ", " +
		    (has_dis_ovr ? "COALESCE(has_disable_ssl_override, false)" : "false") + ", " +
		    (has_rot ? "COALESCE(rotated_at_ms, 0)" : "0") + ", " + now_sql + ", " + SqlQuote(eff_reason);

		string tx_sql = "BEGIN TRANSACTION; ";
		if (!quarantined.empty()) {
			tx_sql += "INSERT INTO " + quar_tbl +
			          " (peer_id, uri, pubkey, secret_name, state, rtt_ms, mbps, failures, last_ok, source, "
			          "via_tunnel, remote_uri, disable_ssl, has_disable_ssl_override, rotated_at_ms, "
			          "quarantined_at, quarantine_reason) SELECT " +
			          select_cols + " FROM " + links_tbl + " WHERE source IS NULL OR source <> 'paired'; ";
			tx_sql += "DELETE FROM " + links_tbl + " WHERE source IS NULL OR source <> 'paired'; ";
		}
		if (!lsas_to_purge.empty()) {
			const string lsa_tbl = QualifiedMeshTable(state, "lsa");
			for (const auto &lid : lsas_to_purge) {
				tx_sql += "DELETE FROM " + lsa_tbl + " WHERE node_id = " + SqlQuote(lid) + "; ";
			}
		}
		if (only_if_unapplied) {
			tx_sql += "INSERT OR IGNORE INTO " + mig_tbl + " (migration_id, applied_at) VALUES (" +
			          SqlQuote(kMigrationId) + ", " + now_sql + "); ";
		}
		tx_sql += "COMMIT;";
		ExecWriteSql(db, state, tx_sql);

		if (!quarantined.empty()) {
			string peer_list;
			for (size_t i = 0; i < quarantined.size(); ++i) {
				if (i > 0) {
					peer_list += ", ";
				}
				peer_list += quarantined[i].peer_id + " (source=" + quarantined[i].source + ")";
			}
			fprintf(stderr,
			        "quack_mesh WARNING: quarantined %llu non-paired link(s) from _quack_mesh.links into "
			        "_quack_mesh.links_quarantine (and removed %llu unvouched LSA(s)): %s\n",
			        static_cast<unsigned long long>(quarantined.size()),
			        static_cast<unsigned long long>(lsas_to_purge.size()), peer_list.c_str());
		}
	} else if (only_if_unapplied) {
		ExecWriteSql(db, state,
		             "INSERT OR IGNORE INTO " + mig_tbl + " (migration_id, applied_at) VALUES (" +
		                 SqlQuote(kMigrationId) + ", " + now_sql + ")");
	}
	return quarantined;
}

void PersistIdentitySecret(ClientContext &context, MeshInstanceState &state) {
	vector<string> scope;
	auto secret = make_uniq<KeyValueSecret>(scope, Identifier("quack_mesh_identity"), Identifier("config"),
	                                        Identifier("quack_mesh_identity"));
	secret->secret_map[Identifier("node_id")] = Value(state.node_id);
	secret->secret_map[Identifier("public_key")] = Value(state.identity_pubkey_b64);
	auto keys = SnapshotIdentityKeys(state);
	secret->secret_map[Identifier("private_key")] = Value(
	    keys ? quack_mesh::Base64UrlEncode(keys->private_key.data(), keys->private_key.size()) : string());
	secret->redact_keys.insert(Identifier("private_key"));

	auto &sm = SecretManager::Get(context);
	auto txn = CatalogTransaction::GetSystemCatalogTransaction(context);
	sm.RegisterSecret(txn, std::move(secret), OnCreateConflict::REPLACE_ON_CONFLICT,
	                  PersistTypeForState(*context.db, state), SecretStorageForState(*context.db, state));
}

bool LoadIdentitySecret(ClientContext &context, const string &expected_pubkey, quack_mesh::Ed25519KeyPair &out) {
	auto &sm = SecretManager::Get(context);
	auto txn = CatalogTransaction::GetSystemCatalogTransaction(context);
	auto entry = sm.GetSecretByName(txn, "quack_mesh_identity");
	if (!entry) {
		return false;
	}
	const auto *kv = dynamic_cast<const KeyValueSecret *>(entry->secret.get());
	if (!kv || kv->GetType() != "quack_mesh_identity") {
		return false;
	}
	const string priv_b64 = GetKvField(*kv, "private_key");
	vector<uint8_t> priv_bytes;
	if (!quack_mesh::Base64UrlDecode(priv_b64, priv_bytes) ||
	    priv_bytes.size() != quack_mesh::kEd25519PrivateKeyBytes) {
		quack_mesh::SecureCleanse(priv_bytes.data(), priv_bytes.size());
		return false;
	}
	std::copy(priv_bytes.begin(), priv_bytes.end(), out.private_key.begin());
	quack_mesh::SecureCleanse(priv_bytes.data(), priv_bytes.size());

	string err;
	if (!quack_mesh::DeriveEd25519PublicKey(out.private_key, out.public_key, err)) {
		out.Scrub();
		return false;
	}
	const string derived_b64 = quack_mesh::Base64UrlEncode(out.public_key.data(), out.public_key.size());
	if (!expected_pubkey.empty() && derived_b64 != expected_pubkey) {
		out.Scrub();
		return false;
	}
	return true;
}

void PersistPeerSecrets(ClientContext &context, MeshInstanceState &state, const MeshPeerLink &link) {
	const string suffix = SanitizeIdentifierSuffix(link.peer_id);
	RegisterPeerKvSecret(context, state, "quack_mesh_in_" + suffix,
	                     {{"kind", "peer_link"},
	                      {"peer_id", link.peer_id},
	                      {"inbound_token", link.inbound_token},
	                      {"outbound_token", link.outbound_token}},
	                     {"inbound_token", "outbound_token"});

	auto &sm = SecretManager::Get(context);
	const auto secret_types = sm.AllSecretTypes();
	const bool has_quack_secret =
	    std::any_of(secret_types.begin(), secret_types.end(), [](const SecretType &t) { return t.name == "quack"; });
	if (!link.outbound_token.empty() && has_quack_secret) {
		const string secret_name = link.secret_name.empty() ? ("quack_mesh_link_" + suffix) : link.secret_name;
		const bool use_temp = state.state_in_memory || !SecretManager::Get(*context.db).PersistentSecretsEnabled();
		const string persist_kw = use_temp ? "" : "PERSISTENT ";
		const string sql = StringUtil::Format(
		    "CREATE OR REPLACE %sSECRET %s (TYPE quack, TOKEN %s, SCOPE %s)", persist_kw,
		    QuoteSqlIdentifier(secret_name), SqlQuote(link.outbound_token), SqlQuote(link.uri));
		ExecWriteSql(*context.db, state, sql);
	}
}

void DeletePeerSecrets(ClientContext &context, MeshInstanceState &state, const string &peer_id) {
	const string suffix = SanitizeIdentifierSuffix(peer_id);
	DropSecretIfExists(context, "quack_mesh_in_" + suffix);
	DropSecretIfExists(context, "quack_mesh_link_" + suffix);
	DropSecretIfExists(context, "quack_mesh_pending_" + suffix);
}

void PersistInviteSecret(ClientContext &context, MeshInstanceState &state, const MeshInviteRecord &inv) {
	const string suffix = SanitizeIdentifierSuffix(inv.token_id);
	RegisterPeerKvSecret(context, state, "quack_mesh_invite_" + suffix,
	                     {{"kind", "invite"}, {"token_id", inv.token_id}, {"secret_nonce", inv.secret_nonce}},
	                     {"secret_nonce"});
}

void PersistPendingSecret(ClientContext &context, MeshInstanceState &state, const MeshPendingPeer &pending) {
	const string suffix = SanitizeIdentifierSuffix(pending.node_id);
	RegisterPeerKvSecret(context, state, "quack_mesh_pending_" + suffix,
	                     {{"kind", "pending"},
	                      {"node_id", pending.node_id},
	                      {"reverse_link_token", pending.reverse_link_token},
	                      {"peer_link_token", pending.peer_link_token}},
	                     {"reverse_link_token", "peer_link_token"});
}

void PersistClusterTokenSecret(ClientContext &context, MeshInstanceState &state) {
	if (state.cluster_token.empty()) {
		DropSecretIfExists(context, "quack_mesh_cluster_token");
		return;
	}
	RegisterPeerKvSecret(context, state, "quack_mesh_cluster_token",
	                     {{"kind", "cluster_token"}, {"cluster_token", state.cluster_token}}, {"cluster_token"});
}

void PersistConfigRow(DatabaseInstance &db, MeshInstanceState &state, int64_t created_at_ms) {
	const string tbl = QualifiedMeshTable(state, "config");
	const string prev_sql = state.prev_identity_pubkey_b64.empty() ? "NULL" : SqlQuote(state.prev_identity_pubkey_b64);
	const string cert_sql = state.ssl_cert_file.empty() ? "NULL" : SqlQuote(state.ssl_cert_file);
	const string key_sql = state.ssl_key_file.empty() ? "NULL" : SqlQuote(state.ssl_key_file);
	const string ca_sql = state.ssl_ca_file.empty() ? "NULL" : SqlQuote(state.ssl_ca_file);
	const string rot_chain_sql = SqlQuote(EncodeRotationChain(state.key_rotation_chain).dump());
	const string sql = StringUtil::Format(
	    "BEGIN TRANSACTION; DELETE FROM %s; "
	    "INSERT INTO %s (node_id, listen, advertise, epoch, pubkey, prev_pubkey, auth_mode, created_at, "
	    "disable_ssl, ssl_cert_file, ssl_key_file, ssl_ca_file, pull_interval_ms, key_rotated_at_ms, key_rotation_sig, "
	    "dns_domain, dns_port, dns_trust, dns_srv, dns_srv_name, "
	    "tunnel_secret, tunnel_tag, tunnel_port, tunnel_remote_port, mdns_enabled, rotation_chain_json, admin_pubkey) "
	    "VALUES (%s, %s, %s, %lld, %s, %s, %s, TIMESTAMP %s, %s, %s, %s, %s, %lld, %lld, %s, %s, %d, %s, %s, %s, "
	    "%s, %s, %d, %d, %s, %s, %s); "
	    "COMMIT;",
	    tbl, tbl, SqlQuote(state.node_id), SqlQuote(state.listen), SqlQuote(state.advertise),
	    static_cast<long long>(state.epoch), SqlQuote(state.identity_pubkey_b64), prev_sql,
	    SqlQuote(state.auth_mode), SqlQuote(FormatEpochMsUtc(created_at_ms)),
	    state.disable_ssl ? "true" : "false", cert_sql, key_sql, ca_sql,
	    static_cast<long long>(state.pull_interval_ms), static_cast<long long>(state.key_rotated_at_ms),
	    SqlQuote(state.key_rotation_sig), SqlQuote(state.dns_domain), static_cast<int>(state.dns_port),
	    SqlQuote(state.dns_trust), state.dns_srv ? "true" : "false", SqlQuote(state.dns_srv_name),
	    SqlQuote(state.tunnel_secret), SqlQuote(state.tunnel_tag), static_cast<int>(state.tunnel_port),
	    static_cast<int>(state.tunnel_remote_port), state.mdns_enabled ? "true" : "false", rot_chain_sql,
	    SqlQuote(state.admin_pubkey_b64));
	ExecWriteSql(db, state, sql);
}

void ClearConfigRow(DatabaseInstance &db, MeshInstanceState &state) {
	try {
		const string tbl = QualifiedMeshTable(state, "config");
		ExecWriteSql(db, state, "DELETE FROM " + tbl);
	} catch (...) {
	}
}

bool PeekPersistedConfig(ClientContext &context, const string &catalog_name, MeshPersistedConfigPreview &out) {
	auto &db = *context.db;
	auto check = ExecReadSql(
	    db, StringUtil::Format("SELECT count(*) FROM information_schema.tables "
	                           "WHERE table_catalog = %s AND table_schema = '_quack_mesh' AND table_name = 'config'",
	                           SqlQuote(catalog_name)));
	auto check_chunk = check->Fetch();
	if (!check_chunk || check_chunk->size() == 0 || check_chunk->GetValue(0, 0).GetValue<int64_t>() == 0) {
		return false;
	}
	const string cfg_tbl =
	    catalog_name.empty() ? "_quack_mesh.config" : (QuoteSqlIdentifier(catalog_name) + "._quack_mesh.config");
	const bool cfg_has_admin_pub = TableHasColumn(db, catalog_name, "config", "admin_pubkey");
	auto cfg_res = ExecReadSql(
	    db, string("SELECT node_id, listen, advertise, auth_mode, "
	               "COALESCE(disable_ssl, true), ssl_cert_file, ssl_key_file, ssl_ca_file, "
	               "COALESCE(pull_interval_ms, 5000), COALESCE(dns_domain, ''), COALESCE(dns_port, 9494), "
	               "COALESCE(dns_trust, 'auto'), COALESCE(dns_srv, false), COALESCE(dns_srv_name, ''), "
	               "COALESCE(tunnel_secret, ''), COALESCE(tunnel_tag, 'tag:quack-tunnel'), "
	               "COALESCE(tunnel_port, 9494), COALESCE(tunnel_remote_port, -1), COALESCE(mdns_enabled, false), ") +
	            (cfg_has_admin_pub ? "COALESCE(admin_pubkey, '')" : "''") + ", pubkey FROM " + cfg_tbl);
	auto cfg_chunk = cfg_res->Fetch();
	if (!cfg_chunk || cfg_chunk->size() == 0) {
		return false;
	}
	out.node_id = cfg_chunk->GetValue(0, 0).ToString();
	out.listen = cfg_chunk->GetValue(1, 0).ToString();
	out.advertise = cfg_chunk->GetValue(2, 0).ToString();
	out.auth_mode = cfg_chunk->GetValue(3, 0).ToString();
	out.disable_ssl = cfg_chunk->GetValue(4, 0).GetValue<bool>();
	out.ssl_cert_file = cfg_chunk->GetValue(5, 0).IsNull() ? "" : cfg_chunk->GetValue(5, 0).ToString();
	out.ssl_key_file = cfg_chunk->GetValue(6, 0).IsNull() ? "" : cfg_chunk->GetValue(6, 0).ToString();
	out.ssl_ca_file = cfg_chunk->GetValue(7, 0).IsNull() ? "" : cfg_chunk->GetValue(7, 0).ToString();
	const int64_t raw_pull_ms = cfg_chunk->GetValue(8, 0).GetValue<int64_t>();
	out.pull_interval_ms = raw_pull_ms <= 0 ? 0 : std::max<int64_t>(200, raw_pull_ms);
	out.dns_domain = cfg_chunk->GetValue(9, 0).IsNull() ? "" : cfg_chunk->GetValue(9, 0).ToString();
	const int32_t raw_dns_port = cfg_chunk->GetValue(10, 0).GetValue<int32_t>();
	out.dns_port = (raw_dns_port > 0 && raw_dns_port <= 65535) ? static_cast<uint16_t>(raw_dns_port) : 9494;
	out.dns_trust = cfg_chunk->GetValue(11, 0).IsNull() ? "auto" : cfg_chunk->GetValue(11, 0).ToString();
	out.dns_srv = cfg_chunk->GetValue(12, 0).GetValue<bool>();
	out.dns_srv_name = cfg_chunk->GetValue(13, 0).IsNull() ? "" : cfg_chunk->GetValue(13, 0).ToString();
	out.tunnel_secret = cfg_chunk->GetValue(14, 0).IsNull() ? "" : cfg_chunk->GetValue(14, 0).ToString();
	out.tunnel_tag = cfg_chunk->GetValue(15, 0).IsNull() ? "tag:quack-tunnel" : cfg_chunk->GetValue(15, 0).ToString();
	const int32_t raw_tunnel_port = cfg_chunk->GetValue(16, 0).GetValue<int32_t>();
	out.tunnel_port = (raw_tunnel_port > 0 && raw_tunnel_port <= 65535) ? static_cast<uint16_t>(raw_tunnel_port) : 9494;
	out.tunnel_remote_port = cfg_chunk->GetValue(17, 0).GetValue<int32_t>();
	out.mdns_enabled = cfg_chunk->GetValue(18, 0).GetValue<bool>();
	out.admin_pubkey_b64 = cfg_chunk->GetValue(19, 0).IsNull() ? "" : cfg_chunk->GetValue(19, 0).ToString();
	out.pubkey_b64 = cfg_chunk->GetValue(20, 0).IsNull() ? "" : cfg_chunk->GetValue(20, 0).ToString();

	auto &sm = SecretManager::Get(context);
	auto txn = CatalogTransaction::GetSystemCatalogTransaction(context);
	if (auto entry = sm.GetSecretByName(txn, "quack_mesh_cluster_token")) {
		if (const auto *kv = dynamic_cast<const KeyValueSecret *>(entry->secret.get())) {
			out.cluster_token = GetKvField(*kv, "cluster_token");
		}
	}
	return true;
}

void UpdateLinkMetricsRow(DatabaseInstance &db, MeshInstanceState &state, const MeshPeerLink &link) {
	const string tbl = QualifiedMeshTable(state, "links");
	const string last_ok_sql =
	    link.last_ok_ms > 0 ? ("TIMESTAMP " + SqlQuote(FormatEpochMsUtc(link.last_ok_ms))) : "NULL";
	const string sql = StringUtil::Format(
	    "UPDATE %s SET state = %s, rtt_ms = %f, mbps = %f, failures = %d, last_ok = %s WHERE peer_id = %s",
	    tbl, SqlQuote(link.state), link.rtt_ms, link.mbps, link.failures, last_ok_sql, SqlQuote(link.peer_id));
	ExecWriteSql(db, state, sql);
}

void PersistLinkRow(DatabaseInstance &db, MeshInstanceState &state, const MeshPeerLink &link) {
	const string tbl = QualifiedMeshTable(state, "links");
	const string last_ok_sql =
	    link.last_ok_ms > 0 ? ("TIMESTAMP " + SqlQuote(FormatEpochMsUtc(link.last_ok_ms))) : "NULL";
	const string sql = StringUtil::Format(
	    "INSERT OR REPLACE INTO %s (peer_id, uri, pubkey, secret_name, state, rtt_ms, mbps, failures, last_ok, source, "
	    "via_tunnel, remote_uri, disable_ssl, has_disable_ssl_override, rotated_at_ms) "
	    "VALUES (%s, %s, %s, %s, %s, %f, %f, %d, %s, %s, %s, %s, %s, %s, %lld)",
	    tbl, SqlQuote(link.peer_id), SqlQuote(link.uri), SqlQuote(link.pubkey), SqlQuote(link.secret_name),
	    SqlQuote(link.state), link.rtt_ms, link.mbps, link.failures, last_ok_sql,
	    SqlQuote(link.source.empty() ? "paired" : link.source), SqlQuote(link.via_tunnel), SqlQuote(link.remote_uri),
	    link.disable_ssl ? "true" : "false", link.has_disable_ssl_override ? "true" : "false",
	    static_cast<long long>(link.rotated_at_ms));
	ExecWriteSql(db, state, sql);
}

void DeleteLinkRow(DatabaseInstance &db, MeshInstanceState &state, const string &peer_id) {
	const string tbl = QualifiedMeshTable(state, "links");
	ExecWriteSql(db, state, StringUtil::Format("DELETE FROM %s WHERE peer_id = %s", tbl, SqlQuote(peer_id)));
}

void PersistInviteRow(DatabaseInstance &db, MeshInstanceState &state, const MeshInviteRecord &inv) {
	const string tbl = QualifiedMeshTable(state, "invites");
	string tags_sql = "[]::VARCHAR[]";
	if (!inv.tags.empty()) {
		tags_sql = "[";
		for (size_t i = 0; i < inv.tags.size(); ++i) {
			if (i > 0) {
				tags_sql += ", ";
			}
			tags_sql += SqlQuote(inv.tags[i]);
		}
		tags_sql += "]::VARCHAR[]";
	}
	const string sql = StringUtil::Format(
	    "INSERT OR REPLACE INTO %s "
	    "(token_id, expires_at, reusable, remaining_uses, ephemeral, auto_approve, tags) "
	    "VALUES (%s, TIMESTAMP %s, %s, %d, %s, %s, %s)",
	    tbl, SqlQuote(inv.token_id), SqlQuote(FormatEpochMsUtc(inv.expires_ms)), inv.reusable ? "true" : "false",
	    inv.remaining_uses, inv.ephemeral ? "true" : "false", inv.auto_approve ? "true" : "false", tags_sql);
	ExecWriteSql(db, state, sql);
}

void UpdateInviteRemainingUses(DatabaseInstance &db, MeshInstanceState &state, const string &token_id,
                               int32_t remaining_uses) {
	const string tbl = QualifiedMeshTable(state, "invites");
	ExecWriteSql(db, state,
	             StringUtil::Format("UPDATE %s SET remaining_uses = %d WHERE token_id = %s", tbl, remaining_uses,
	                                SqlQuote(token_id)));
}

void PersistPendingRow(DatabaseInstance &db, MeshInstanceState &state, const MeshPendingPeer &pending) {
	const string tbl = QualifiedMeshTable(state, "pending_peers");
	const string sql = StringUtil::Format(
	    "INSERT OR REPLACE INTO %s (node_id, pubkey, advertise_uri, requested_at, status) "
	    "VALUES (%s, %s, %s, TIMESTAMP %s, %s)",
	    tbl, SqlQuote(pending.node_id), SqlQuote(pending.pubkey), SqlQuote(pending.advertise_uri),
	    SqlQuote(FormatEpochMsUtc(pending.requested_at_ms)), SqlQuote(pending.status));
	ExecWriteSql(db, state, sql);
}

void PersistRevocationRow(DatabaseInstance &db, MeshInstanceState &state, const string &revoked_node_id,
                          const string &revoked_pubkey, int64_t revoked_at_ms, const string &reason,
                          const string &issuer_id, const string &issuer_sig) {
	const string tbl = QualifiedMeshTable(state, "revocations");
	const int64_t safe_ts = ClampRevocationTimestampMs(revoked_at_ms);
	const string sql = StringUtil::Format(
	    "INSERT OR REPLACE INTO %s "
	    "(revoked_node_id, revoked_pubkey, revoked_at, reason, issuer_id, issuer_sig) "
	    "VALUES (%s, %s, TIMESTAMP %s, %s, %s, %s)",
	    tbl, SqlQuote(revoked_node_id), SqlQuote(revoked_pubkey), SqlQuote(FormatEpochMsUtc(safe_ts)),
	    SqlQuote(reason), SqlQuote(issuer_id), SqlQuote(issuer_sig));
	ExecWriteSql(db, state, sql);
}

void PersistRevokedPubkeyRow(DatabaseInstance &db, MeshInstanceState &state, const string &pubkey,
                             const string &revoked_node_id, int64_t revoked_at_ms, const string &reason,
                             const string &issuer_id, const string &issuer_sig) {
	const string tbl = QualifiedMeshTable(state, "revoked_pubkeys");
	const int64_t safe_ts = ClampRevocationTimestampMs(revoked_at_ms);
	const string sql = StringUtil::Format(
	    "INSERT OR REPLACE INTO %s "
	    "(pubkey, revoked_node_id, revoked_at, reason, issuer_id, issuer_sig) "
	    "VALUES (%s, %s, TIMESTAMP %s, %s, %s, %s)",
	    tbl, SqlQuote(pubkey), SqlQuote(revoked_node_id), SqlQuote(FormatEpochMsUtc(safe_ts)),
	    SqlQuote(reason), SqlQuote(issuer_id), SqlQuote(issuer_sig));
	ExecWriteSql(db, state, sql);
}

void PersistLsaRow(DatabaseInstance &db, MeshInstanceState &state, const MeshLsaRecord &lsa) {
	const string tbl = QualifiedMeshTable(state, "lsa");
	const string rot_chain_sql = SqlQuote(EncodeRotationChain(lsa.rotation_chain).dump());
	const string sql = StringUtil::Format(
	    "INSERT INTO %s "
	    "(node_id, epoch, seq, links_json, catalog_digest, stats_digest, pubkey, prev_pubkey, sig, rotation_sig, "
	    "admin_rotation_sig, rotation_chain_json, received_at, rx_seq) "
	    "VALUES (%s, %lld, %lld, %s, %s, %s, %s, %s, %s, %s, %s, %s, TIMESTAMP %s, %lld) "
	    "ON CONFLICT (node_id) DO UPDATE SET "
	    "epoch = excluded.epoch, seq = excluded.seq, links_json = excluded.links_json, "
	    "catalog_digest = excluded.catalog_digest, stats_digest = excluded.stats_digest, "
	    "pubkey = excluded.pubkey, prev_pubkey = excluded.prev_pubkey, sig = excluded.sig, "
	    "rotation_sig = excluded.rotation_sig, admin_rotation_sig = excluded.admin_rotation_sig, "
	    "rotation_chain_json = excluded.rotation_chain_json, "
	    "received_at = excluded.received_at, rx_seq = excluded.rx_seq "
	    "WHERE excluded.epoch > %s.epoch OR (excluded.epoch = %s.epoch AND excluded.seq > %s.seq)",
	    tbl, SqlQuote(lsa.node_id), static_cast<long long>(lsa.epoch), static_cast<long long>(lsa.seq),
	    SqlQuote(lsa.links_json), SqlQuote(lsa.catalog_digest), SqlQuote(lsa.stats_digest), SqlQuote(lsa.pubkey),
	    SqlQuote(lsa.prev_pubkey), SqlQuote(lsa.sig), SqlQuote(lsa.rotation_sig), SqlQuote(lsa.admin_rotation_sig),
	    rot_chain_sql, SqlQuote(FormatEpochMsUtc(lsa.received_at_ms)), static_cast<long long>(lsa.rx_seq), tbl, tbl,
	    tbl);
	ExecWriteSql(db, state, sql);
}

void DeleteLsaRow(DatabaseInstance &db, MeshInstanceState &state, const string &node_id) {
	ExecWriteSql(db, state,
	             "DELETE FROM " + QualifiedMeshTable(state, "lsa") + " WHERE node_id = " + SqlQuote(node_id));
}

void RecordTraceLocal(DatabaseInstance &, MeshInstanceState &state, const string &qid, const string &role,
                      const string &peer_in, const string &peer_out, int64_t t0_ms, int64_t t_first_ms,
                      int64_t t_end_ms, int64_t rows, int64_t bytes, const string &error, int32_t attempt,
                      int32_t hop, const string &node_id_override) {
	string nid = node_id_override;
	if (nid.empty()) {
		std::lock_guard<std::mutex> guard(state.mu);
		nid = state.node_id;
	}
	MeshTraceRecord rec;
	rec.qid = qid;
	rec.attempt = attempt;
	rec.hop = hop;
	rec.node_id = std::move(nid);
	rec.role = role;
	rec.peer_in = peer_in;
	rec.peer_out = peer_out;
	rec.t0 = t0_ms;
	rec.t_first = t_first_ms;
	rec.t_end = t_end_ms;
	rec.rows = rows;
	rec.bytes = bytes;
	rec.error = error;

	std::lock_guard<std::mutex> guard(state.trace_mu);
	rec.rowid = state.next_trace_rowid++;
	if (state.trace_ring.size() >= kMaxTraceRingEntries) {
		state.trace_ring.pop_front();
	}
	state.trace_ring.push_back(std::move(rec));
}

vector<MeshTraceRecord> SnapshotTraceLocal(MeshInstanceState &state, const string &qid_filter) {
	std::lock_guard<std::mutex> guard(state.trace_mu);
	vector<MeshTraceRecord> out;
	if (qid_filter.empty()) {
		out.reserve(state.trace_ring.size());
		for (const auto &r : state.trace_ring) {
			out.push_back(r);
		}
	} else {
		for (const auto &r : state.trace_ring) {
			if (r.qid == qid_filter) {
				out.push_back(r);
			}
		}
	}
	return out;
}

bool LoadStateFromSql(ClientContext &context, MeshInstanceState &state) {
	auto &db = *context.db;
	auto check = ExecReadSql(
	    db, StringUtil::Format("SELECT count(*) FROM information_schema.tables "
	                           "WHERE table_catalog = %s AND table_schema = '_quack_mesh' AND table_name = 'config'",
	                           SqlQuote(state.state_catalog)));
	auto check_chunk = check->Fetch();
	if (!check_chunk || check_chunk->size() == 0 || check_chunk->GetValue(0, 0).GetValue<int64_t>() == 0) {
		return false;
	}

	const bool cfg_has_rot_chain = TableHasColumn(db, state.state_catalog, "config", "rotation_chain_json");
	const bool cfg_has_admin_pub = TableHasColumn(db, state.state_catalog, "config", "admin_pubkey");
	auto cfg_res = ExecReadSql(
	    db, string("SELECT node_id, listen, advertise, epoch, pubkey, prev_pubkey, auth_mode, "
	               "COALESCE(disable_ssl, true), ssl_cert_file, ssl_key_file, ssl_ca_file, "
	               "COALESCE(pull_interval_ms, 5000), COALESCE(key_rotated_at_ms, 0), COALESCE(key_rotation_sig, ''), "
	               "COALESCE(dns_domain, ''), COALESCE(dns_port, 9494), COALESCE(dns_trust, 'auto'), "
	               "COALESCE(dns_srv, false), COALESCE(dns_srv_name, ''), "
	               "COALESCE(tunnel_secret, ''), COALESCE(tunnel_tag, 'tag:quack-tunnel'), "
	               "COALESCE(tunnel_port, 9494), COALESCE(tunnel_remote_port, -1), COALESCE(mdns_enabled, false), ") +
	            (cfg_has_rot_chain ? "COALESCE(rotation_chain_json, '[]')" : "'[]'") + ", " +
	            (cfg_has_admin_pub ? "COALESCE(admin_pubkey, '')" : "''") + " FROM " +
	            QualifiedMeshTable(state, "config"));
	auto cfg_chunk = cfg_res->Fetch();
	if (!cfg_chunk || cfg_chunk->size() == 0) {
		return false;
	}

	// Read all SQL tables WITHOUT holding state.mu (avoids lock inversion with pre_bind/catalog hooks).
	string l_node_id = cfg_chunk->GetValue(0, 0).ToString();
	string l_listen = cfg_chunk->GetValue(1, 0).ToString();
	string l_advertise = cfg_chunk->GetValue(2, 0).ToString();
	int64_t l_epoch = cfg_chunk->GetValue(3, 0).GetValue<int64_t>();
	string l_pubkey = cfg_chunk->GetValue(4, 0).ToString();
	string l_prev_pubkey = cfg_chunk->GetValue(5, 0).IsNull() ? "" : cfg_chunk->GetValue(5, 0).ToString();
	string l_auth_mode = cfg_chunk->GetValue(6, 0).ToString();
	bool l_disable_ssl = cfg_chunk->GetValue(7, 0).GetValue<bool>();
	string l_ssl_cert_file = cfg_chunk->GetValue(8, 0).IsNull() ? "" : cfg_chunk->GetValue(8, 0).ToString();
	string l_ssl_key_file = cfg_chunk->GetValue(9, 0).IsNull() ? "" : cfg_chunk->GetValue(9, 0).ToString();
	string l_ssl_ca_file = cfg_chunk->GetValue(10, 0).IsNull() ? "" : cfg_chunk->GetValue(10, 0).ToString();
	const int64_t raw_pull_ms = cfg_chunk->GetValue(11, 0).GetValue<int64_t>();
	int64_t l_pull_interval_ms = raw_pull_ms <= 0 ? 0 : std::max<int64_t>(200, raw_pull_ms);
	int64_t l_key_rotated_at_ms = cfg_chunk->GetValue(12, 0).GetValue<int64_t>();
	string l_key_rotation_sig = cfg_chunk->GetValue(13, 0).IsNull() ? "" : cfg_chunk->GetValue(13, 0).ToString();
	string l_dns_domain = cfg_chunk->GetValue(14, 0).IsNull() ? "" : cfg_chunk->GetValue(14, 0).ToString();
	const int32_t raw_dns_port = cfg_chunk->GetValue(15, 0).GetValue<int32_t>();
	uint16_t l_dns_port = (raw_dns_port > 0 && raw_dns_port <= 65535) ? static_cast<uint16_t>(raw_dns_port) : 9494;
	string l_dns_trust = cfg_chunk->GetValue(16, 0).IsNull() ? "auto" : cfg_chunk->GetValue(16, 0).ToString();
	bool l_dns_srv = cfg_chunk->GetValue(17, 0).GetValue<bool>();
	string l_dns_srv_name = cfg_chunk->GetValue(18, 0).IsNull() ? "" : cfg_chunk->GetValue(18, 0).ToString();
	string l_tunnel_secret = cfg_chunk->GetValue(19, 0).IsNull() ? "" : cfg_chunk->GetValue(19, 0).ToString();
	string l_tunnel_tag = cfg_chunk->GetValue(20, 0).IsNull() ? "tag:quack-tunnel" : cfg_chunk->GetValue(20, 0).ToString();
	const int32_t raw_tunnel_port = cfg_chunk->GetValue(21, 0).GetValue<int32_t>();
	uint16_t l_tunnel_port =
	    (raw_tunnel_port > 0 && raw_tunnel_port <= 65535) ? static_cast<uint16_t>(raw_tunnel_port) : 9494;
	int32_t l_tunnel_remote_port = cfg_chunk->GetValue(22, 0).GetValue<int32_t>();
	bool l_mdns_enabled = cfg_chunk->GetValue(23, 0).GetValue<bool>();
	vector<MeshKeyRotationProof> l_key_rotation_chain =
	    DecodeRotationChain(Json::parse(cfg_chunk->GetValue(24, 0).ToString(), nullptr, false));
	string l_admin_pubkey = cfg_chunk->GetValue(25, 0).IsNull() ? "" : cfg_chunk->GetValue(25, 0).ToString();
	string l_cluster_token;

	auto loaded_keys = std::make_shared<quack_mesh::Ed25519KeyPair>();
	if (!LoadIdentitySecret(context, l_pubkey, *loaded_keys)) {
		throw InvalidInputException(
		    "mesh_up: found _quack_mesh.config for node '%s' but matching quack_mesh_identity secret is missing",
		    l_node_id);
	}
	string l_fingerprint = quack_mesh::KeyFingerprintSha256(loaded_keys->public_key);

	// Unconditionally quarantine any pre-existing non-paired link rows (regardless of dns_trust)
	// before loading `_quack_mesh.links` into memory. Under dns_trust='oauth', always re-run so
	// rows created during a downgrade cannot survive a subsequent upgrade.
	QuarantineUnpairedLinksMigration(db, state, /*only_if_unapplied=*/(l_dns_trust != "oauth"), "startup_quarantine");

	std::unordered_map<string, MeshPeerLink> l_links;
	const bool links_has_rotated_at = TableHasColumn(db, state.state_catalog, "links", "rotated_at_ms");
	auto links_res = ExecReadSql(
	    db, string("SELECT peer_id, uri, pubkey, secret_name, state, rtt_ms, mbps, failures, COALESCE(epoch_ms(last_ok), 0), "
	               "COALESCE(source, 'paired'), COALESCE(via_tunnel, ''), COALESCE(remote_uri, ''), "
	               "COALESCE(disable_ssl, false), COALESCE(has_disable_ssl_override, false), ") +
	            (links_has_rotated_at ? "COALESCE(rotated_at_ms, 0)" : "0") + " FROM " +
	            QualifiedMeshTable(state, "links"));
	while (auto chunk = links_res->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); ++r) {
			MeshPeerLink link;
			link.peer_id = chunk->GetValue(0, r).ToString();
			link.uri = chunk->GetValue(1, r).ToString();
			link.pubkey = chunk->GetValue(2, r).ToString();
			link.secret_name = chunk->GetValue(3, r).ToString();
			link.state = chunk->GetValue(4, r).ToString();
			link.rtt_ms = chunk->GetValue(5, r).GetValue<double>();
			link.mbps = chunk->GetValue(6, r).GetValue<double>();
			link.failures = chunk->GetValue(7, r).GetValue<int32_t>();
			link.last_ok_ms = chunk->GetValue(8, r).GetValue<int64_t>();
			link.source = chunk->GetValue(9, r).IsNull() ? "paired" : chunk->GetValue(9, r).ToString();
			link.via_tunnel = chunk->GetValue(10, r).IsNull() ? "" : chunk->GetValue(10, r).ToString();
			link.remote_uri = chunk->GetValue(11, r).IsNull() ? "" : chunk->GetValue(11, r).ToString();
			link.disable_ssl = chunk->GetValue(12, r).GetValue<bool>();
			link.has_disable_ssl_override = chunk->GetValue(13, r).GetValue<bool>();
			link.rotated_at_ms = chunk->GetValue(14, r).GetValue<int64_t>();
			l_links[link.peer_id] = std::move(link);
		}
	}

	std::unordered_map<string, MeshInviteRecord> l_invites;
	auto inv_res = ExecReadSql(
	    db, "SELECT token_id, epoch_ms(expires_at), reusable, remaining_uses, ephemeral, auto_approve, tags FROM " +
	            QualifiedMeshTable(state, "invites"));
	while (auto chunk = inv_res->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); ++r) {
			MeshInviteRecord inv;
			inv.token_id = chunk->GetValue(0, r).ToString();
			inv.expires_ms = chunk->GetValue(1, r).GetValue<int64_t>();
			inv.reusable = chunk->GetValue(2, r).GetValue<bool>();
			inv.remaining_uses = chunk->GetValue(3, r).GetValue<int32_t>();
			inv.ephemeral = chunk->GetValue(4, r).GetValue<bool>();
			inv.auto_approve = chunk->GetValue(5, r).GetValue<bool>();
			auto tags_val = chunk->GetValue(6, r);
			if (!tags_val.IsNull()) {
				for (const auto &el : ListValue::GetChildren(tags_val)) {
					inv.tags.push_back(el.ToString());
				}
			}
			l_invites[inv.token_id] = std::move(inv);
		}
	}

	std::unordered_map<string, MeshPendingPeer> l_pending_peers;
	auto pend_res = ExecReadSql(db, "SELECT node_id, pubkey, advertise_uri, epoch_ms(requested_at), status FROM " +
	                                    QualifiedMeshTable(state, "pending_peers"));
	while (auto chunk = pend_res->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); ++r) {
			MeshPendingPeer p;
			p.node_id = chunk->GetValue(0, r).ToString();
			p.pubkey = chunk->GetValue(1, r).ToString();
			p.advertise_uri = chunk->GetValue(2, r).ToString();
			p.requested_at_ms = chunk->GetValue(3, r).GetValue<int64_t>();
			p.status = chunk->GetValue(4, r).ToString();
			l_pending_peers[p.node_id] = std::move(p);
		}
	}

	std::unordered_map<string, string> l_revocations;
	std::unordered_set<string> l_revoked_pubkeys;
	std::vector<quack_mesh::RevocationRecord> l_revocation_records;
	auto rev_res = ExecReadSql(db, "SELECT revoked_node_id, revoked_pubkey, epoch_ms(revoked_at), reason, issuer_id, "
	                               "issuer_sig FROM " +
	                                   QualifiedMeshTable(state, "revocations"));
	while (auto chunk = rev_res->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); ++r) {
			quack_mesh::RevocationRecord rev;
			rev.revoked_node_id = chunk->GetValue(0, r).ToString();
			rev.revoked_pubkey = chunk->GetValue(1, r).ToString();
			rev.revoked_at_ms = chunk->GetValue(2, r).GetValue<int64_t>();
			rev.reason = chunk->GetValue(3, r).ToString();
			rev.issuer_id = chunk->GetValue(4, r).ToString();
			rev.issuer_sig = chunk->GetValue(5, r).ToString();
			if (rev.revoked_node_id.empty() || rev.revoked_node_id == l_node_id || rev.issuer_id.empty() ||
			    rev.issuer_sig.empty()) {
				continue;
			}
			if (!l_admin_pubkey.empty()) {
				// Managed mesh: strictly verify against the single configured mesh admin key.
				if (quack_mesh::VerifyRevocationSignature(rev, l_admin_pubkey)) {
					auto existing_rev = l_revocations.find(rev.revoked_node_id);
					if (existing_rev == l_revocations.end() ||
					    (existing_rev->second.empty() && !rev.revoked_pubkey.empty())) {
						l_revocations[rev.revoked_node_id] = rev.revoked_pubkey;
					}
					if (!rev.revoked_pubkey.empty()) {
						l_revoked_pubkeys.insert(rev.revoked_pubkey);
					}
					l_revocation_records.push_back(std::move(rev));
				}
			} else if (rev.issuer_id == l_node_id) {
				// Unmanaged mesh: cryptographically verify local-admin signature (current key or verified rotation
				// history) instead of blindly trusting issuer_id == l_node_id on disk.
				if (!VerifyRevocationByLocalHistory(l_node_id, rev, l_pubkey, l_key_rotation_chain)) {
					continue;
				}
				auto existing_rev = l_revocations.find(rev.revoked_node_id);
				if (existing_rev == l_revocations.end() ||
				    (existing_rev->second.empty() && !rev.revoked_pubkey.empty())) {
					l_revocations[rev.revoked_node_id] = rev.revoked_pubkey;
				}
				if (!rev.revoked_pubkey.empty()) {
					l_revoked_pubkeys.insert(rev.revoked_pubkey);
				}
				l_revocation_records.push_back(std::move(rev));
			} else if (rev.issuer_id == rev.revoked_node_id && !rev.revoked_pubkey.empty() &&
			           quack_mesh::VerifyRevocationSignature(rev, rev.revoked_pubkey)) {
				// `_quack_mesh.revocations` stores only pinned self-revocations (both node_id + pubkey ban).
				auto existing_rev = l_revocations.find(rev.revoked_node_id);
				if (existing_rev == l_revocations.end() || existing_rev->second.empty()) {
					l_revocations[rev.revoked_node_id] = rev.revoked_pubkey;
				}
				l_revoked_pubkeys.insert(rev.revoked_pubkey);
				l_revocation_records.push_back(std::move(rev));
			}
		}
	}

	// Restore unpinned (LSDB-only) key-only tombstones strictly into l_revoked_pubkeys (never banning node_id).
	auto rpk_tbl_check = ExecReadSql(
	    db, StringUtil::Format("SELECT count(*) FROM information_schema.tables "
	                           "WHERE table_catalog = %s AND table_schema = '_quack_mesh' "
	                           "AND table_name = 'revoked_pubkeys'",
	                           SqlQuote(state.state_catalog)));
	auto rpk_tbl_chunk = rpk_tbl_check->Fetch();
	if (rpk_tbl_chunk && rpk_tbl_chunk->size() > 0 && rpk_tbl_chunk->GetValue(0, 0).GetValue<int64_t>() > 0) {
		auto rpk_res = ExecReadSql(db, "SELECT pubkey, revoked_node_id, epoch_ms(revoked_at), reason, issuer_id, "
		                               "issuer_sig FROM " +
		                                   QualifiedMeshTable(state, "revoked_pubkeys"));
		while (auto chunk = rpk_res->Fetch()) {
			for (idx_t r = 0; r < chunk->size(); ++r) {
				quack_mesh::RevocationRecord rev;
				rev.revoked_pubkey = chunk->GetValue(0, r).ToString();
				rev.revoked_node_id = chunk->GetValue(1, r).ToString();
				rev.revoked_at_ms = chunk->GetValue(2, r).GetValue<int64_t>();
				rev.reason = chunk->GetValue(3, r).ToString();
				rev.issuer_id = chunk->GetValue(4, r).ToString();
				rev.issuer_sig = chunk->GetValue(5, r).ToString();
				if (rev.revoked_pubkey.empty() || rev.revoked_node_id.empty() || rev.revoked_node_id == l_node_id ||
				    rev.issuer_id != rev.revoked_node_id || rev.issuer_sig.empty()) {
					continue;
				}
				if (l_admin_pubkey.empty() && quack_mesh::VerifyRevocationSignature(rev, rev.revoked_pubkey)) {
					l_revoked_pubkeys.insert(rev.revoked_pubkey);
					l_revocation_records.push_back(std::move(rev));
				}
			}
		}
	}

	std::unordered_map<string, MeshLsaRecord> l_lsdb;
	int64_t l_lsa_seq = 0;
	int64_t max_rx = 0;
	const bool lsa_has_rot_chain = TableHasColumn(db, state.state_catalog, "lsa", "rotation_chain_json");
	const bool lsa_has_prev_pubkey = TableHasColumn(db, state.state_catalog, "lsa", "prev_pubkey");
	const bool lsa_has_admin_rot_sig = TableHasColumn(db, state.state_catalog, "lsa", "admin_rotation_sig");
	auto lsa_res = ExecReadSql(
	    db, string("SELECT node_id, epoch, seq, links_json, catalog_digest, stats_digest, pubkey, COALESCE(sig, ''), "
	               "COALESCE(rotation_sig, ''), epoch_ms(received_at), rx_seq, ") +
	            (lsa_has_rot_chain ? "COALESCE(rotation_chain_json, '[]')" : "'[]'") + ", " +
	            (lsa_has_prev_pubkey ? "COALESCE(prev_pubkey, '')" : "''") + ", " +
	            (lsa_has_admin_rot_sig ? "COALESCE(admin_rotation_sig, '')" : "''") + " FROM " +
	            QualifiedMeshTable(state, "lsa") + " ORDER BY node_id = " + SqlQuote(l_node_id) +
	            " DESC, received_at DESC LIMIT " + std::to_string(kMaxLsdbEntries));
	while (auto chunk = lsa_res->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); ++r) {
			MeshLsaRecord rec;
			rec.node_id = chunk->GetValue(0, r).ToString();
			rec.epoch = chunk->GetValue(1, r).GetValue<int64_t>();
			rec.seq = chunk->GetValue(2, r).GetValue<int64_t>();
			rec.links_json = chunk->GetValue(3, r).ToString();
			rec.catalog_digest = chunk->GetValue(4, r).ToString();
			rec.stats_digest = chunk->GetValue(5, r).ToString();
			rec.pubkey = chunk->GetValue(6, r).ToString();
			rec.sig = chunk->GetValue(7, r).ToString();
			rec.rotation_sig = chunk->GetValue(8, r).ToString();
			rec.received_at_ms = chunk->GetValue(9, r).GetValue<int64_t>();
			rec.rx_seq = chunk->GetValue(10, r).GetValue<int64_t>();
			rec.rotation_chain =
			    DecodeRotationChain(Json::parse(chunk->GetValue(11, r).ToString(), nullptr, false));
			rec.prev_pubkey = chunk->GetValue(12, r).ToString();
			rec.admin_rotation_sig = chunk->GetValue(13, r).ToString();
			max_rx = std::max(max_rx, rec.rx_seq);
			if (rec.node_id == l_node_id) {
				l_lsa_seq = std::max(l_lsa_seq, rec.seq);
			}
			if (l_revocations.count(rec.node_id) > 0 || l_revoked_pubkeys.count(rec.pubkey) > 0 ||
			    (!rec.prev_pubkey.empty() && l_revoked_pubkeys.count(rec.prev_pubkey) > 0)) {
				continue;
			}
			l_lsdb[rec.node_id] = std::move(rec);
		}
	}

	// Restore peer inbound/outbound tokens and invite nonces from SecretManager
	auto &sm = SecretManager::Get(context);
	auto txn = CatalogTransaction::GetSystemCatalogTransaction(context);
	for (const auto &entry : sm.AllSecrets(txn)) {
		const auto *kv = dynamic_cast<const KeyValueSecret *>(entry.secret.get());
		if (!kv) {
			continue;
		}
		if (kv->GetType() == "quack_mesh_peer") {
			const string kind = GetKvField(*kv, "kind");
			if (kind == "peer_link") {
				const string pid = GetKvField(*kv, "peer_id");
				auto it = l_links.find(pid);
				if (it != l_links.end()) {
					it->second.inbound_token = GetKvField(*kv, "inbound_token");
					it->second.outbound_token = GetKvField(*kv, "outbound_token");
				}
			} else if (kind == "invite") {
				const string tid = GetKvField(*kv, "token_id");
				auto it = l_invites.find(tid);
				if (it != l_invites.end()) {
					it->second.secret_nonce = GetKvField(*kv, "secret_nonce");
				}
			} else if (kind == "pending") {
				const string nid = GetKvField(*kv, "node_id");
				auto it = l_pending_peers.find(nid);
				if (it != l_pending_peers.end()) {
					it->second.reverse_link_token = GetKvField(*kv, "reverse_link_token");
					it->second.peer_link_token = GetKvField(*kv, "peer_link_token");
				}
			} else if (kind == "cluster_token") {
				l_cluster_token = GetKvField(*kv, "cluster_token");
			}
		} else if (kv->GetType() == "quack") {
			const string tok = GetKvField(*kv, "token");
			for (auto &pair : l_links) {
				if (pair.second.secret_name == kv->GetName().GetIdentifierName() && pair.second.outbound_token.empty()) {
					pair.second.outbound_token = tok;
				}
			}
		}
	}

	std::lock_guard<std::mutex> state_guard(state.mu);
	state.node_id = std::move(l_node_id);
	state.listen = std::move(l_listen);
	state.advertise = std::move(l_advertise);
	state.epoch = l_epoch;
	state.identity_pubkey_b64 = std::move(l_pubkey);
	state.prev_identity_pubkey_b64 = std::move(l_prev_pubkey);
	state.admin_pubkey_b64 = std::move(l_admin_pubkey);
	state.auth_mode = std::move(l_auth_mode);
	state.disable_ssl = l_disable_ssl;
	state.ssl_cert_file = std::move(l_ssl_cert_file);
	state.ssl_key_file = std::move(l_ssl_key_file);
	state.ssl_ca_file = std::move(l_ssl_ca_file);
	state.pull_interval_ms = l_pull_interval_ms;
	state.key_rotated_at_ms = l_key_rotated_at_ms;
	state.key_rotation_sig = std::move(l_key_rotation_sig);
	state.key_rotation_chain = std::move(l_key_rotation_chain);
	state.dns_domain = std::move(l_dns_domain);
	state.dns_port = l_dns_port;
	state.dns_trust = std::move(l_dns_trust);
	state.dns_srv = l_dns_srv;
	state.dns_srv_name = std::move(l_dns_srv_name);
	state.tunnel_secret = std::move(l_tunnel_secret);
	state.tunnel_tag = std::move(l_tunnel_tag);
	state.tunnel_port = l_tunnel_port;
	state.tunnel_remote_port = l_tunnel_remote_port;
	state.mdns_enabled = l_mdns_enabled;
	RefreshLazyDiscoveryFlagLocked(state);
	state.cluster_token = std::move(l_cluster_token);
	state.identity_fingerprint = std::move(l_fingerprint);
	state.identity_keys = std::move(loaded_keys);
	state.links = std::move(l_links);
	state.invites = std::move(l_invites);
	state.pending_peers = std::move(l_pending_peers);
	state.revocations = std::move(l_revocations);
	state.revoked_pubkeys = std::move(l_revoked_pubkeys);
	state.revocation_records = std::move(l_revocation_records);
	state.lsdb = std::move(l_lsdb);
	state.lsa_seq = std::max(state.lsa_seq, l_lsa_seq);
	state.next_rx_seq = max_rx + 1;
	state.initialized = true;
	RecomputeRoutingTableLocked(state);
	return true;
}

void RecomputeRoutingTableLocked(MeshInstanceState &state) {
	const int64_t now_ms = NowEpochMs();
	quack_mesh::Lsdb rebuilt;
	rebuilt.SetAdminPubkey(state.admin_pubkey_b64);
	// Apply authoritative verified revocation maps directly:
	//   - state.revocations holds node_id bans (local admin + pinned self-revocations)
	//   - state.revoked_pubkeys holds pubkey-only tombstones (surviving key rotation & LSDB-only self-revocations)
	for (const auto &kv : state.revocations) {
		rebuilt.RecordTrustedRevocation(kv.first, kv.second);
	}
	for (const auto &pk : state.revoked_pubkeys) {
		rebuilt.RecordTrustedRevocation("", pk);
	}

	for (const auto &kv : state.lsdb) {
		const auto &rec = kv.second;
		if (state.revocations.find(rec.node_id) != state.revocations.end() ||
		    state.revoked_pubkeys.find(rec.pubkey) != state.revoked_pubkeys.end() ||
		    (!rec.prev_pubkey.empty() && state.revoked_pubkeys.find(rec.prev_pubkey) != state.revoked_pubkeys.end())) {
			continue;
		}
		quack_mesh::Lsa lsa;
		lsa.node_id = rec.node_id;
		lsa.epoch = static_cast<uint64_t>(std::max<int64_t>(0, rec.epoch));
		lsa.seq = static_cast<uint64_t>(std::max<int64_t>(0, rec.seq));
		lsa.pubkey = rec.pubkey;
		lsa.prev_pubkey = rec.prev_pubkey;
		lsa.admin_rotation_sig = rec.admin_rotation_sig;

		if (!quack_mesh::DecodeLsaLinksJson(rec.links_json, lsa.links)) {
			continue;
		}
		if (rec.node_id == state.node_id) {
			for (auto &ll : lsa.links) {
				auto lit = state.links.find(ll.peer_id);
				if (lit != state.links.end()) {
					if (lit->second.state == "DOWN") {
						ll.state = quack_mesh::LinkState::DEAD;
					} else if (lit->second.suspect_until_ms > now_ms) {
						ll.state = quack_mesh::LinkState::SUSPECT;
					}
				}
			}
		}
		rebuilt.MergeLsa(lsa, rec.received_at_ms > 0 ? rec.received_at_ms : now_ms);
	}

	state.routing_table = quack_mesh::ComputeRoutes(rebuilt, state.node_id, quack_mesh::kDefaultMaxHops);
}

void PublishSelfLsa(DatabaseInstance &db, MeshInstanceState &state) {
	// OPT-7: Compute live catalog & stats digests BEFORE acquiring state.mu (avoids lock inversion).
	string live_catalog_digest;
	string live_stats_digest;
	try {
		live_catalog_digest = ComputeLocalCatalogDigest(db, state);
	} catch (...) {
	}
	try {
		live_stats_digest = ComputeLocalStatsDigest(db, state);
	} catch (...) {
	}

	MeshLsaRecord self_lsa;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		const int64_t now_ms = NowEpochMs();
		Json links_arr = Json::array();
		for (const auto &kv : state.links) {
			if (kv.second.state == "DOWN") {
				continue;
			}
			Json l = Json::object();
			l["peer_id"] = kv.second.peer_id;
			l["uri"] = kv.second.uri;
			l["pubkey"] = kv.second.pubkey;
			l["rtt_ms"] = kv.second.rtt_ms;
			l["mbps"] = kv.second.mbps;
			l["state"] = (kv.second.suspect_until_ms > now_ms) ? "SUSPECT" : kv.second.state;
			links_arr.push_back(std::move(l));
		}
		self_lsa.node_id = state.node_id;
		self_lsa.epoch = state.epoch;
		self_lsa.seq = ++state.lsa_seq;
		self_lsa.links_json = links_arr.dump();
		self_lsa.catalog_digest = std::move(live_catalog_digest);
		self_lsa.stats_digest = std::move(live_stats_digest);
		self_lsa.pubkey = state.identity_pubkey_b64;
		self_lsa.prev_pubkey = state.prev_identity_pubkey_b64;
		self_lsa.rotation_sig = state.key_rotation_sig;
		self_lsa.rotation_chain = state.key_rotation_chain;
		string sign_err;
		if (!state.identity_keys ||
		    !quack_mesh::SignLsaFields(self_lsa.node_id, self_lsa.epoch, self_lsa.seq, self_lsa.links_json,
		                               self_lsa.catalog_digest, self_lsa.stats_digest, self_lsa.pubkey,
		                               self_lsa.prev_pubkey, state.identity_keys->private_key, self_lsa.sig,
		                               sign_err)) {
			throw InvalidInputException("MESH_NOT_READY: cannot sign own LSA: %s", sign_err);
		}
		self_lsa.received_at_ms = now_ms;
		self_lsa.rx_seq = state.next_rx_seq++;
		state.lsdb[self_lsa.node_id] = self_lsa;
		state.last_lsa_originated_ms = now_ms;
		RecomputeRoutingTableLocked(state);
	}
	PersistLsaRow(db, state, self_lsa);
}

string BuildLsdbSyncJson(MeshInstanceState &state, uint64_t since_rx_seq) {
	std::lock_guard<std::mutex> guard(state.mu);
	Json root = Json::object();
	root["node_id"] = state.node_id;
	root["epoch"] = state.epoch;
	root["head_rx_seq"] = state.next_rx_seq > 0 ? state.next_rx_seq - 1 : 0;
	Json lsas = Json::array();
	for (const auto &kv : state.lsdb) {
		const auto &r = kv.second;
		if (since_rx_seq > 0 && static_cast<uint64_t>(r.rx_seq) <= since_rx_seq) {
			continue;
		}
		Json item = Json::object();
		item["node_id"] = r.node_id;
		item["epoch"] = r.epoch;
		item["seq"] = r.seq;
		item["links_json"] = r.links_json;
		item["catalog_digest"] = r.catalog_digest;
		item["stats_digest"] = r.stats_digest;
		item["pubkey"] = r.pubkey;
		item["prev_pubkey"] = r.prev_pubkey;
		item["sig"] = r.sig;
		item["rotation_sig"] = r.rotation_sig;
		if (!r.admin_rotation_sig.empty()) {
			item["admin_rotation_sig"] = r.admin_rotation_sig;
		}
		if (!r.rotation_chain.empty()) {
			item["rotation_chain"] = EncodeRotationChain(r.rotation_chain);
		}
		item["rx_seq"] = r.rx_seq;
		lsas.push_back(std::move(item));
	}
	Json revs = Json::array();
	for (const auto &rev : state.revocation_records) {
		Json r = Json::object();
		r["revoked_node_id"] = rev.revoked_node_id;
		r["revoked_pubkey"] = rev.revoked_pubkey;
		r["revoked_at_ms"] = rev.revoked_at_ms;
		r["reason"] = rev.reason;
		r["issuer_id"] = rev.issuer_id;
		r["issuer_sig"] = rev.issuer_sig;
		revs.push_back(std::move(r));
	}
	root["lsas"] = std::move(lsas);
	root["revocations"] = std::move(revs);
	return root.dump();
}

void MergeLsdbSyncJson(DatabaseInstance &db, MeshInstanceState &state, const string &sync_json) {
	if (sync_json.empty() || sync_json.size() > kMaxLsdbSyncJsonBytes) {
		return;
	}
	Json root = Json::parse(sync_json, nullptr, false);
	if (root.is_discarded() || !root.is_object()) {
		return;
	}

	vector<MeshLsaRecord> to_persist;
	vector<MeshPeerLink> rotated_links_to_persist;
	vector<quack_mesh::RevocationRecord> revs_to_persist;
	vector<quack_mesh::RevocationRecord> pubkeys_to_persist;
	vector<string> links_to_delete;
	vector<string> lsas_to_delete;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (auto revs_it = root.find("revocations"); revs_it != root.end() && revs_it->is_array()) {
			ApplySyncRevocationsLocked(state, *revs_it, revs_to_persist, pubkeys_to_persist, links_to_delete,
			                           lsas_to_delete);
		}
		if (auto lsas_it = root.find("lsas"); lsas_it != root.end() && lsas_it->is_array()) {
			ApplySyncLsasLocked(state, *lsas_it, to_persist, rotated_links_to_persist);
		}
		RecomputeRoutingTableLocked(state);
	}

	for (const auto &peer_id : links_to_delete) {
		DeleteLinkRow(db, state, peer_id);
		EvictTransportPoolPeer(state, peer_id);
	}
	for (const auto &node_id : lsas_to_delete) {
		DeleteLsaRow(db, state, node_id);
	}
	for (const auto &rev : revs_to_persist) {
		PersistRevocationRow(db, state, rev.revoked_node_id, rev.revoked_pubkey, rev.revoked_at_ms, rev.reason,
		                     rev.issuer_id.empty() ? state.node_id : rev.issuer_id, rev.issuer_sig);
	}
	for (const auto &rev : pubkeys_to_persist) {
		PersistRevokedPubkeyRow(db, state, rev.revoked_pubkey, rev.revoked_node_id, rev.revoked_at_ms, rev.reason,
		                        rev.issuer_id, rev.issuer_sig);
	}
	for (const auto &rec : to_persist) {
		PersistLsaRow(db, state, rec);
	}
	for (const auto &link : rotated_links_to_persist) {
		PersistLinkRow(db, state, link);
	}
}

vector<string> FindRouteToNode(MeshInstanceState &state, const string &dest_node) {
	std::lock_guard<std::mutex> guard(state.mu);
	if (dest_node.empty() || state.node_id.empty()) {
		return {};
	}
	auto is_revoked = [&](const string &id) {
		auto key_revoked = [&](const auto &nodes) {
			auto it = nodes.find(id);
			return it != nodes.end() && state.revoked_pubkeys.count(it->second.pubkey) > 0;
		};
		return state.revocations.count(id) > 0 || key_revoked(state.links) || key_revoked(state.lsdb);
	};
	if (is_revoked(dest_node)) {
		return {};
	}
	if (dest_node == state.node_id) {
		return {state.node_id};
	}
	if (auto rt_entry = state.routing_table.GetRoute(dest_node); rt_entry && rt_entry->reachable) {
		return vector<string>(rt_entry->path.begin(), rt_entry->path.end());
	}
	auto direct_it = state.links.find(dest_node);
	if (direct_it != state.links.end() && direct_it->second.state != "DOWN") {
		return {state.node_id, dest_node};
	}

	// Build adjacency list from direct links + LSDB
	std::unordered_map<string, vector<string>> adj;
	for (const auto &kv : state.links) {
		if (kv.second.state != "DOWN" && !is_revoked(kv.first)) {
			adj[state.node_id].push_back(kv.first);
			adj[kv.first].push_back(state.node_id);
		}
	}
	for (const auto &kv : state.lsdb) {
		if (is_revoked(kv.first)) {
			continue;
		}
		vector<quack_mesh::LsaLink> links;
		if (!quack_mesh::DecodeLsaLinksJson(kv.second.links_json, links)) {
			continue;
		}
		for (const auto &ll : links) {
			if (!is_revoked(ll.peer_id)) {
				adj[kv.first].push_back(ll.peer_id);
			}
		}
	}

	std::queue<string> q;
	std::unordered_map<string, string> parent;
	q.push(state.node_id);
	parent[state.node_id] = "";

	while (!q.empty()) {
		string cur = q.front();
		q.pop();
		if (cur == dest_node) {
			vector<string> path;
			for (string at = dest_node; !at.empty(); at = parent[at]) {
				path.push_back(at);
			}
			std::reverse(path.begin(), path.end());
			return path;
		}
		auto it = adj.find(cur);
		if (it == adj.end()) {
			continue;
		}
		// Deterministic sorted neighbor order
		auto neighbors = it->second;
		std::sort(neighbors.begin(), neighbors.end());
		for (const auto &nxt : neighbors) {
			if (parent.find(nxt) == parent.end()) {
				parent[nxt] = cur;
				q.push(nxt);
			}
		}
	}
	return {};
}

bool LookupNodePubkey(MeshInstanceState &state, const string &node_id, string &pubkey_out) {
	string unused_prev;
	return LookupNodePubkeys(state, node_id, pubkey_out, unused_prev);
}

bool LookupNodePubkeys(MeshInstanceState &state, const string &node_id, string &pubkey_out, string &prev_pubkey_out) {
	pubkey_out.clear();
	prev_pubkey_out.clear();
	std::lock_guard<std::mutex> guard(state.mu);
	if (node_id == state.node_id) {
		pubkey_out = state.identity_pubkey_b64;
		prev_pubkey_out = state.prev_identity_pubkey_b64;
		return !pubkey_out.empty();
	}
	// [CRIT-07] Prefer locally pinned state.links pubkeys BEFORE state.lsdb; no links_json fallback.
	// Also expose prev_pubkey during the key-rotation grace window so peers mid-rotation never deadlock.
	auto lit = state.links.find(node_id);
	if (lit != state.links.end() && !lit->second.pubkey.empty()) {
		pubkey_out = lit->second.pubkey;
		if (!lit->second.prev_pubkey.empty()) {
			prev_pubkey_out = lit->second.prev_pubkey;
		} else {
			auto lsit = state.lsdb.find(node_id);
			if (lsit != state.lsdb.end() && lsit->second.pubkey == pubkey_out) {
				prev_pubkey_out = lsit->second.prev_pubkey;
			}
		}
		return true;
	}
	auto lsit = state.lsdb.find(node_id);
	if (lsit != state.lsdb.end() && !lsit->second.pubkey.empty()) {
		pubkey_out = lsit->second.pubkey;
		prev_pubkey_out = lsit->second.prev_pubkey;
		return true;
	}
	return false;
}

std::shared_ptr<quack_mesh::CachingDnsResolver> GetOrCreateDnsResolver(MeshInstanceState &state) {
	std::lock_guard<std::mutex> guard(state.mu);
	if (!state.dns_resolver) {
		state.dns_resolver = std::make_shared<quack_mesh::CachingDnsResolver>(
		    std::make_shared<quack_mesh::SystemDnsResolver>());
	}
	return state.dns_resolver;
}

void ClearDnsCache(MeshInstanceState &state) {
	std::shared_ptr<quack_mesh::CachingDnsResolver> resolver;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		resolver = state.dns_resolver;
	}
	if (resolver) {
		resolver->Clear();
	}
}

bool ResolveAndRegisterDnsPeer(MeshInstanceState &state, const string &node_id, string &fqdn_out, string &err_out) {
	fqdn_out.clear();
	err_out.clear();

	string dns_domain;
	string self_id;
	uint16_t dns_port = 9494;
	string cluster_token;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (!state.initialized || state.dns_domain.empty()) {
			err_out = "dns_domain is not configured";
			return false;
		}
		if (node_id == state.node_id) {
			err_out = "cannot resolve self as remote DNS peer";
			return false;
		}
		if (state.revocations.find(node_id) != state.revocations.end()) {
			err_out = "MESH_REVOKED: node '" + node_id + "' has been revoked";
			return false;
		}
		dns_domain = state.dns_domain;
		self_id = state.node_id;
		dns_port = state.dns_port;
		cluster_token = state.cluster_token;
	}
	(void)self_id;

	if (!quack_mesh::BuildDnsFqdnForNode(node_id, dns_domain, fqdn_out, err_out)) {
		return false;
	}

	auto resolver = GetOrCreateDnsResolver(state);
	const auto host_res = resolver->ResolveHost(fqdn_out);
	if (!host_res.found) {
		err_out = host_res.error.empty() ? ("NXDOMAIN for '" + fqdn_out + "'") : host_res.error;
		return false;
	}

	std::lock_guard<std::mutex> guard(state.mu);
	if (state.revocations.find(node_id) != state.revocations.end()) {
		err_out = "MESH_REVOKED: node '" + node_id + "' has been revoked";
		return false;
	}
	// Never overwrite an existing paired link or pinned pubkey.
	auto existing = state.links.find(node_id);
	if (existing != state.links.end()) {
		return true;
	}
	MeshPeerLink link;
	link.peer_id = node_id;
	link.uri = quack_mesh::BuildDnsPeerUri(fqdn_out, dns_port);
	link.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(node_id);
	link.state = "UP";
	link.source = "dns";
	link.outbound_token = cluster_token;
	link.last_ok_ms = NowEpochMs();
	state.links[node_id] = std::move(link);
	RecomputeRoutingTableLocked(state);
	return true;
}

void StartMdnsService(MeshInstanceState &state) {
	StopMdnsService(state);

	quack_mesh::MdnsConfig cfg;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (!state.initialized || !state.mdns_enabled) {
			return;
		}
		if (!quack_mesh::IsValidDnsLabel(state.node_id)) {
			return;
		}
		cfg.node_id = state.node_id;
		cfg.pubkey_b64url = state.identity_pubkey_b64;
		cfg.tls = !state.disable_ssl;
		uint16_t parsed_port = 9494;
		string parsed_host;
		string perr;
		auto try_set_ipv4 = [&](const string &host) {
			if (!host.empty() && host != "0.0.0.0" && host != "127.0.0.1" && host != "localhost") {
				in_addr addr4{};
				if (::inet_pton(AF_INET, host.c_str(), &addr4) == 1) {
					cfg.ip_address = host;
					cfg.bind_interface = host;
				}
			}
		};
		if (!state.advertise.empty() && quack_mesh::ParseQuackHostPort(state.advertise, parsed_host, parsed_port, perr)) {
			cfg.service_port = parsed_port;
			try_set_ipv4(parsed_host);
		} else if (!state.listen.empty() &&
		           quack_mesh::ParseQuackHostPort(state.listen, parsed_host, parsed_port, perr)) {
			cfg.service_port = parsed_port;
			try_set_ipv4(parsed_host);
		}
		if (cfg.ip_address.empty()) {
			cfg.ip_address = quack_mesh::MdnsService::DetectLocalIpv4();
		}
	}

	auto svc = std::make_shared<quack_mesh::MdnsService>(std::move(cfg));
	string err;
	if (!svc->Start(err)) {
		// Keep node usable; mesh_doctor() reports mdns_sd status.
		return;
	}
	std::lock_guard<std::mutex> guard(state.mu);
	state.mdns_service = std::move(svc);
}

void StopMdnsService(MeshInstanceState &state) {
	std::shared_ptr<quack_mesh::MdnsService> svc;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		svc = std::move(state.mdns_service);
	}
	if (svc) {
		svc->Stop(); // emits RFC 6762 TTL=0 goodbye packet
	}
}

bool ResolveAndRegisterTunnelPeer(DatabaseInstance &db, MeshInstanceState &state, const string &node_id,
                                  string &target_out, string &err_out) {
	target_out.clear();
	err_out.clear();

	string tunnel_secret;
	string tunnel_backend;
	string tunnel_tag;
	string self_id;
	string self_ip;
	uint16_t tunnel_port = 9494;
	string cluster_token;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (!state.initialized || state.tunnel_secret.empty()) {
			err_out = "tunnel_secret is not configured";
			return false;
		}
		if (state.tunnel_backend != "tailscale" && state.tunnel_backend != "netbird") {
			err_out = "tunnel backend '" + state.tunnel_backend + "' does not support peer discovery";
			return false;
		}
		if (node_id == state.node_id) {
			err_out = "cannot resolve self as remote tunnel peer";
			return false;
		}
		if (state.revocations.find(node_id) != state.revocations.end()) {
			err_out = "MESH_REVOKED: node '" + node_id + "' has been revoked";
			return false;
		}
		tunnel_secret = state.tunnel_secret;
		tunnel_backend = state.tunnel_backend;
		tunnel_tag = state.tunnel_tag;
		self_id = state.node_id;
		self_ip = state.tunnel_self_ip;
		tunnel_port = state.tunnel_port;
		cluster_token = state.cluster_token;
	}

	// NetBird manages access groups server-side and returns empty tags from tunnel_peers().
	const string eff_tag = (tunnel_backend == "netbird") ? "" : tunnel_tag;
	vector<TunnelRawPeer> raw_peers;
	try {
		raw_peers = QueryRawTunnelPeers(db, tunnel_secret, eff_tag, /*online_only=*/true);
	} catch (const std::exception &ex) {
		err_out = ex.what();
		return false;
	}

	string matched_target;
	const string want_lower = StringUtil::Lower(node_id);
	for (const auto &rp : raw_peers) {
		quack_mesh::TunnelPeerCandidate cand{rp.backend, rp.host_name, rp.dns_name, rp.mesh_ip, rp.tags, rp.online};
		string dial_target;
		if (!quack_mesh::MatchesTunnelPeerFilter(cand, eff_tag, self_id, self_ip, dial_target)) {
			continue;
		}
		if (StringUtil::Lower(rp.host_name) == want_lower) {
			matched_target = std::move(dial_target);
			break;
		}
	}
	if (matched_target.empty()) {
		err_out = "peer '" + node_id + "' not found in tunnel_peers('" + tunnel_secret + "') matching tag '" +
		          eff_tag + "'";
		return false;
	}

	TunnelImportResult imp;
	try {
		imp = EnsureImportTunnel(db, state, node_id, tunnel_secret, matched_target, tunnel_port);
	} catch (const std::exception &ex) {
		err_out = ex.what();
		return false;
	}

	const string host_fmt =
	    (matched_target.find(':') != string::npos && matched_target.front() != '[') ? ("[" + matched_target + "]")
	                                                                                : matched_target;
	const string remote_uri = StringUtil::Format("quack:%s:%u", host_fmt, static_cast<unsigned>(tunnel_port));
	target_out = remote_uri;

	std::lock_guard<std::mutex> guard(state.mu);
	if (state.revocations.find(node_id) != state.revocations.end()) {
		err_out = "MESH_REVOKED: node '" + node_id + "' has been revoked";
		return false;
	}
	auto existing = state.links.find(node_id);
	if (existing != state.links.end()) {
		if (existing->second.source == "paired" && existing->second.via_tunnel.empty()) {
			return true;
		}
		existing->second.via_tunnel = tunnel_secret;
		existing->second.remote_uri = remote_uri;
		existing->second.uri = imp.local_uri;
		existing->second.tunnel_id = imp.tunnel_id;
		existing->second.disable_ssl = true;
		existing->second.has_disable_ssl_override = true;
		if (existing->second.outbound_token.empty()) {
			existing->second.outbound_token = cluster_token;
		}
		existing->second.state = "UP";
		existing->second.last_ok_ms = NowEpochMs();
		RecomputeRoutingTableLocked(state);
		return true;
	}

	MeshPeerLink link;
	link.peer_id = node_id;
	link.uri = imp.local_uri;
	link.remote_uri = remote_uri;
	link.via_tunnel = tunnel_secret;
	link.tunnel_id = imp.tunnel_id;
	link.disable_ssl = true;
	link.has_disable_ssl_override = true;
	link.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(node_id);
	link.state = "UP";
	link.source = "tunnel";
	link.outbound_token = cluster_token;
	link.last_ok_ms = NowEpochMs();
	state.links[node_id] = std::move(link);
	RecomputeRoutingTableLocked(state);
	return true;
}

bool ResolveAndRegisterMdnsPeer(MeshInstanceState &state, const string &node_id, string &addr_out, string &err_out) {
	addr_out.clear();
	err_out.clear();

	std::shared_ptr<quack_mesh::MdnsService> svc;
	string cluster_token;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		if (!state.initialized || !state.mdns_enabled || !state.mdns_service) {
			err_out = "mDNS service is not running";
			return false;
		}
		if (node_id == state.node_id) {
			err_out = "cannot resolve self via mDNS";
			return false;
		}
		if (state.revocations.find(node_id) != state.revocations.end()) {
			err_out = "MESH_REVOKED: node '" + node_id + "' has been revoked";
			return false;
		}
		svc = state.mdns_service;
		cluster_token = state.cluster_token;
	}

	if (!quack_mesh::IsValidDnsLabel(node_id)) {
		err_out = "node_id '" + node_id + "' is not a valid RFC 1123 DNS label";
		return false;
	}

	quack_mesh::MdnsPeerRecord rec;
	if (!svc->ResolvePeer(node_id, rec, 600)) {
		err_out = "mDNS peer '" + node_id + "' not found on _quack-mesh._tcp.local";
		return false;
	}

	const string dial_addr = !rec.ip.empty() ? rec.ip : rec.host;
	if (dial_addr.empty() || rec.port == 0) {
		err_out = "mDNS peer '" + node_id + "' missing address or port";
		return false;
	}
	addr_out = quack_mesh::BuildDnsPeerUri(dial_addr, rec.port);

	std::lock_guard<std::mutex> guard(state.mu);
	if (state.revocations.find(node_id) != state.revocations.end()) {
		err_out = "MESH_REVOKED: node '" + node_id + "' has been revoked";
		return false;
	}
	auto existing = state.links.find(node_id);
	if (existing != state.links.end()) {
		return true;
	}
	MeshPeerLink link;
	link.peer_id = node_id;
	link.uri = addr_out;
	link.secret_name = "quack_mesh_link_" + SanitizeIdentifierSuffix(node_id);
	link.state = "UP";
	link.source = "mdns";
	link.outbound_token = cluster_token;
	link.last_ok_ms = NowEpochMs();
	state.links[node_id] = std::move(link);
	RecomputeRoutingTableLocked(state);
	return true;
}

} // namespace duckdb
