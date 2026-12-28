#pragma once

#include "duckdb/common/optional_idx.hpp"
#include "duckdb/common/string.hpp"
#include "duckdb/common/types.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/storage/object_cache.hpp"

#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/dns_resolver.hpp"
#include "quack_mesh/lsdb.hpp"
#include "quack_mesh/mdns_sd.hpp"
#include "quack_mesh/router.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace quack_mesh {
struct Envelope;
}

namespace duckdb {

class ColumnDataCollection;
class Connection;
class IMeshAuthorizer;
class IMeshTransport;
class QueryResult;
struct MeshAuthResult;

inline constexpr size_t kMaxTraceRingEntries = 4096;
inline constexpr size_t kMaxBindSchemaCacheEntries = 256;
/// Route computation is quadratic in the number of nodes and runs under `state.mu` (about 1.7 s at this size).
inline constexpr size_t kMaxLsdbEntries = 1024;
/// Upper bound on non-paired dynamically pinned peer links (dns/srv/tunnel/mdns).
inline constexpr size_t kMaxDynamicLinks = 256;

struct MeshBindSchemaCacheEntry {
	string key;
	vector<LogicalType> return_types;
	vector<string> names;
};

struct MeshTraceRecord {
	int64_t rowid = 0;
	string qid;
	int32_t attempt = 1;
	int32_t hop = 0;
	string node_id;
	string role;
	string peer_in;
	string peer_out;
	int64_t t0 = 0;
	int64_t t_first = 0;
	int64_t t_end = 0;
	int64_t rows = 0;
	int64_t bytes = 0;
	string error;
};

struct MeshWatchdogEntry {
	uint64_t id = 0;
	Connection *conn = nullptr;
	int64_t deadline_ms = 0;
	std::shared_ptr<std::atomic<bool>> triggered;
};

enum class MeshTxSessionState : uint8_t {
	ACTIVE = 0,
	COMMITTING = 1,
	COMMITTED = 2,
	ABORTED = 3
};

struct MeshTxStreamController {
	~MeshTxStreamController();

	// All mutable fields are guarded by owning MeshOwnerTxSession::gate_mu,
	// except stream->Fetch() which runs outside gate_mu exclusively while chunk_fetching == true.
	unique_ptr<QueryResultStream<ChunkFormat>> stream;
	unique_ptr<ColumnDataCollection> spooled;
	idx_t spooled_offset = 0;
	bool spooled_complete = false;
	bool stream_closed = false;
	bool revoked = false;
	string revoke_error;
	bool chunk_fetching = false;
	std::condition_variable fetch_cv;
};

struct MeshOriginTxTombstones {
	std::deque<std::pair<string, int64_t>> fifo;
	std::unordered_map<string, int64_t> by_tx_id;
};

struct MeshOwnerTxSession {
	~MeshOwnerTxSession();

	string tx_id;
	string origin;
	string principal_key;

	// conn_mu guards tx_conn pointer lifetime so Interrupt() can be called safely
	// while another thread operates on tx_conn (M10). Lock order: gate_mu -> conn_mu -> state_mu.
	std::mutex conn_mu;
	unique_ptr<Connection> tx_conn;

	// Thread-agnostic, revocable CV gate replacing exec_mu (fixes B1, B2, M6).
	// Never held locked across streaming Fetch() boundaries; any thread may acquire/release op_busy.
	std::mutex gate_mu;
	std::condition_variable gate_cv;
	bool op_busy = false;
	std::shared_ptr<MeshTxStreamController> active_stream;

	// Commit/abort state transition signaling for concurrent/retried TX_COMMIT (M4/B3/B4).
	std::mutex state_mu;
	std::condition_variable state_cv;
	MeshTxSessionState tx_state = MeshTxSessionState::ACTIVE;
	string commit_error;
	int64_t finished_ms = 0;

	int64_t created_ms = 0;
	int64_t last_activity_ms = 0;
	int64_t lease_timeout_ms = 60000;
	int64_t max_lifetime_ms = 600000;

	// H7/M7: Guarded by MeshInstanceState::active_txs_mu.
	// in_flight > 0 exempts from lease_timeout_ms (idle) ONLY, NEVER from max_lifetime_ms!
	size_t in_flight = 0;
	// M10: Set before Interrupt() to stop new operations on a closing session.
	std::atomic<bool> closing{false};

	vector<string> stage_tables;
	// M11: Ordered write-set keys ("qid:batch") for signed TX_COMMIT manifest verification.
	vector<string> applied_write_order;
	std::unordered_map<string, int64_t> applied_write_rows;
	bool closed = false;
};

struct MeshTxReaperShared {
	std::mutex mu;
	std::condition_variable cv;
	std::atomic<bool> stop{false};
	bool started = false;
	uint64_t wake_epoch = 0;
	std::thread worker;
	weak_ptr<DatabaseInstance> db_weak;
};

struct MeshTxReaper {
	~MeshTxReaper();

	std::shared_ptr<MeshTxReaperShared> shared = std::make_shared<MeshTxReaperShared>();
};

struct MeshKeyRotationProof {
	string prev_pubkey;
	string new_pubkey;
	string rotation_sig;
};

inline constexpr size_t kMaxKeyRotationHistory = 8;

struct MeshPeerLink {
	string peer_id;
	string uri;
	string pubkey;
	string prev_pubkey;
	string secret_name;
	string state = "UP";
	string inbound_token;
	string outbound_token;
	string source = "paired"; // "paired" | "dns" | "srv" | "tunnel" | "mdns"
	string via_tunnel;        // erpl_tunnel secret name (empty for direct links)
	string remote_uri;        // original URI behind via_tunnel (uri holds local 127.0.0.1 forward)
	int64_t tunnel_id = -1;   // managed erpl_tunnel import id (-1 if none)
	bool disable_ssl = false;
	bool has_disable_ssl_override = false;
	double rtt_ms = 0.0;
	double mbps = 0.0;
	bool metrics_initialized = false;
	int32_t failures = 0;
	int64_t last_ok_ms = 0;
	int64_t rotated_at_ms = 0;
	uint64_t peer_rx_cursor = 0;
	int64_t suspect_until_ms = 0;
};

struct MeshInviteRecord {
	string token_id;
	string secret_nonce;
	int64_t expires_ms = 0;
	bool reusable = false;
	int32_t remaining_uses = 1;
	bool ephemeral = false;
	bool auto_approve = false;
	vector<string> tags;
};

struct MeshPendingPeer {
	string node_id;
	string pubkey;
	string advertise_uri;
	int64_t requested_at_ms = 0;
	string status = "PENDING";
	string reverse_link_token;
	string peer_link_token;
};

struct MeshLsaRecord {
	string node_id;
	int64_t epoch = 1;
	int64_t seq = 0;
	string links_json = "[]";
	string catalog_digest;
	string stats_digest;
	string pubkey;
	string prev_pubkey;
	string sig;
	string rotation_sig;
	string admin_rotation_sig;
	vector<MeshKeyRotationProof> rotation_chain;
	int64_t received_at_ms = 0;
	int64_t rx_seq = 0;
};

struct MeshAuthSession {
	enum class Kind { LINK, INVITE, CLUSTER };
	Kind kind = Kind::LINK;
	string id;
	uint64_t seq = 0;
};

struct MeshLastQueryInfo {
	string qid;
	string dest;
	vector<string> route;
	int32_t attempts = 0;
	int64_t rows = 0;
	int64_t bytes = 0;
	int64_t elapsed_ms = 0;
	string error;
};

struct MeshInstanceState : public ObjectCacheEntry {
	~MeshInstanceState() override;

	mutable std::mutex mu;
	/// Serializes the mesh's own statements on its state tables. Never held while SQL of a peer runs: that can take
	/// minutes, or need this lock itself when it reads from another node.
	std::mutex db_write_mu;
	/// Serializes remote writes, write_log and mesh_tmp. May be held when db_write_mu is taken, not the other way
	/// round.
	std::mutex remote_write_mu;
	std::mutex lifecycle_mu;

	bool initialized = false;
	bool serving = false;
	bool host_managed_listener = false;
	bool host_managed_export = false;
	bool disable_ssl = true;
	string ssl_cert_file;
	string ssl_key_file;
	string ssl_ca_file;

	string state_catalog;
	bool state_in_memory = true;

	string node_id;
	string listen;
	string advertise;
	int64_t epoch = 1;
	int64_t lsa_seq = 0;
	int64_t next_rx_seq = 1;
	int64_t started_at_ms = 0;
	int64_t pull_interval_ms = 5000;
	int64_t last_lsa_originated_ms = 0;
	string auth_mode = "mesh_key";
	string server_internal_token;

	// Flat-mesh DNS mode configuration (Tailscale MagicDNS / Kubernetes CoreDNS)
	string dns_domain;
	uint16_t dns_port = 9494;
	string dns_trust = "auto"; // "auto" | "oauth" | "tofu" | "dns_txt" | "network"
	bool dns_srv = false;
	string dns_srv_name;
	string cluster_token; // stored redacted in DuckDB SecretManager (quack_mesh_peer)
	std::shared_ptr<quack_mesh::CachingDnsResolver> dns_resolver;

	// quack_tunnel (formerly erpl_tunnel) provider integration (Tailscale tags, NetBird, SSH bastion)
	string tunnel_secret;
	string tunnel_tag = "tag:quack-tunnel";
	uint16_t tunnel_port = 9494;
	int32_t tunnel_remote_port = -1; // -1 = inherit local listen port, 0 = SSH server-allocated
	int64_t export_tunnel_id = -1;
	string tunnel_backend;
	string tunnel_self_ip;
	std::unordered_map<int64_t, string> managed_tunnels; // tunnel_id -> label (owned by quack_mesh only)

	// Local LAN mDNS / DNS-SD (_quack-mesh._tcp.local)
	bool mdns_enabled = false;
	std::shared_ptr<quack_mesh::MdnsService> mdns_service;

	// Lock-free O(1) fast path for PlannerExtension::pre_bind_function
	std::atomic<bool> has_lazy_discovery{false};

	std::shared_ptr<const quack_mesh::Ed25519KeyPair> identity_keys;
	vector<std::shared_ptr<const quack_mesh::Ed25519KeyPair>> prev_identity_keys_history;
	string identity_pubkey_b64;
	string prev_identity_pubkey_b64;
	string admin_pubkey_b64;
	int64_t key_rotated_at_ms = 0;
	string key_rotation_sig;
	vector<MeshKeyRotationProof> key_rotation_chain;
	string identity_fingerprint;

	std::unordered_map<string, MeshPeerLink> links;
	std::unordered_map<string, MeshInviteRecord> invites;
	std::unordered_map<string, MeshPendingPeer> pending_peers;
	std::unordered_map<string, string> revocations;
	std::unordered_set<string> revoked_pubkeys;
	std::unordered_map<string, MeshLsaRecord> lsdb;
	std::unordered_map<string, MeshAuthSession> auth_sessions;
	std::deque<std::pair<string, uint64_t>> auth_session_order;
	uint64_t next_auth_session_seq = 1;

	quack_mesh::RoutingTable routing_table;
	std::vector<quack_mesh::RevocationRecord> revocation_records;
	MeshLastQueryInfo last_query_info;

	// Managed temporary dashboard directories created by mesh_visualize(), keyed by port.
	std::unordered_map<int32_t, string> managed_viz_dirs;

	// Background gossip & probe agent
	DatabaseInstance *owner_db = nullptr;
	std::thread gossip_thread;
	std::atomic<bool> stop_gossip{false};
	std::atomic<uint64_t> gossip_wake_epoch{0};
	std::mutex gossip_cv_mu;
	std::condition_variable gossip_cv;

	// Concurrency limiter for remote fragment execution (mesh_max_inflight)
	std::mutex inflight_mu;
	std::condition_variable inflight_cv;
	uint64_t inflight_count = 0;

	// Bounded O(1) in-memory trace ring buffer (OPT-3)
	std::mutex trace_mu;
	std::deque<MeshTraceRecord> trace_ring;
	int64_t next_trace_rowid = 1;

	// Bounded LRU cache for MeshExecBind QUERY schema resolution & verified schema hashes (W3)
	std::mutex bind_schema_mu;
	string bind_schema_catalog_key;
	std::list<MeshBindSchemaCacheEntry> bind_schema_lru;
	std::unordered_map<string, std::list<MeshBindSchemaCacheEntry>::iterator> bind_schema_cache;
	std::unordered_set<string> verified_schema_hashes;
	std::atomic<uint64_t> bind_schema_cache_hits{0};
	std::atomic<uint64_t> bind_schema_cache_misses{0};

	// Active deadline watchdog (OPT-2)
	std::mutex watchdog_mu;
	std::condition_variable watchdog_cv;
	std::thread watchdog_thread;
	bool watchdog_started = false;
	bool watchdog_stop = false;
	uint64_t next_watchdog_id = 1;
	std::unordered_map<uint64_t, MeshWatchdogEntry> active_deadlines;

	// Owner-side leased multi-statement DuckDB transactions (Wave 3 Feature C).
	// Declaration order guarantees tx_reaper stops before active_txs are rolled back & destroyed.
	std::mutex active_txs_mu;
	bool tx_accepting = true;
	std::unordered_map<string, std::shared_ptr<MeshOwnerTxSession>> active_txs;
	// L9: FIFO queue capping retained COMMITTED/ABORTED outcome entries in active_txs.
	std::deque<string> finished_tx_order;
	// M12 + L9: Bounded per-origin FIFO tombstones preventing late TX_BEGIN after out-of-order TX_ROLLBACK.
	std::unordered_map<string, MeshOriginTxTombstones> rolled_back_tx_tombstones;
	MeshTxReaper tx_reaper;

	// Host-injectable C++ hooks (never SQL-writable)
	std::shared_ptr<IMeshAuthorizer> host_authorizer;
	std::shared_ptr<IMeshTransport> host_transport;
	std::function<void(Connection &, const quack_mesh::Envelope &, const MeshAuthResult &)> host_execution_binder;
	std::function<void(Connection &)> host_connection_marker;
	std::function<bool(const quack_mesh::Envelope &)> peer_identity_verifier;
	std::function<bool(const quack_mesh::Envelope &, const MeshAuthResult &)> control_policy_checker;
	std::function<bool(const MeshAuthResult &, const string &, const string &)> metadata_filter;
	std::function<void(const string &, const quack_mesh::Envelope &, const MeshAuthResult &, bool, const string &)>
	    control_audit_callback;
	std::function<bool(const string &, const string &, const string &)> pack_macro_checker;
	std::function<bool(const string &, const string &, const string &, const string &, const string &, const string &)>
	    pack_macro_trampoline_checker;
	std::atomic<bool> remote_writes_disabled{false};
	std::atomic<bool> control_rpcs_disabled{false};
	size_t max_dynamic_links = kMaxDynamicLinks;

	// Test-only lifecycle hook for deterministic fault/timing injection (guarded by mu; empty in production).
	std::function<void(const string &stage, const string &tx_id)> test_tx_hook;

	static string ObjectType() {
		return "quack_mesh_state";
	}
	string GetObjectType() override {
		return ObjectType();
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx();
	}
};

MeshInstanceState &GetMeshState(DatabaseInstance &db);
MeshInstanceState &GetMeshState(ClientContext &context);

/// Returns true if outbound Quack connections on `link` must disable TLS.
/// Tunneled links (127.0.0.1 loopback forwards over SSH/WireGuard) always disable inner TLS.
inline bool EffectiveLinkDisableSsl(const MeshInstanceState &state, const MeshPeerLink &link) {
	if (!link.via_tunnel.empty()) {
		return true;
	}
	return link.has_disable_ssl_override ? link.disable_ssl : state.disable_ssl;
}

/// Updates the lock-free pre_bind discovery fast-path flag (call under state.mu).
inline void RefreshLazyDiscoveryFlagLocked(MeshInstanceState &state) {
	state.has_lazy_discovery.store(
	    !state.dns_domain.empty() || !state.tunnel_secret.empty() || state.mdns_enabled,
	    std::memory_order_release);
}

/// Returns a thread-safe snapshot of the node's Ed25519 identity keypair under `state.mu`.
inline std::shared_ptr<const quack_mesh::Ed25519KeyPair> SnapshotIdentityKeys(const MeshInstanceState &state) {
	std::lock_guard<std::mutex> guard(state.mu);
	return state.identity_keys;
}

int64_t NowEpochMs();
string FormatEpochMsUtc(int64_t ms);
string SqlQuote(const string &val);
string SanitizeIdentifierSuffix(const string &raw);
string GenerateRandomBase64UrlToken(size_t num_bytes);
string GenerateQid();

/// Creates `_quack_mesh.*` schema & tables inside `state.state_catalog`.
void EnsureMeshSchema(DatabaseInstance &db, MeshInstanceState &state);

struct QuarantinedLinkInfo {
	string peer_id;
	string source;
	string pubkey;
	string uri;
};

/// Moves every `_quack_mesh.links` row whose `source` is NULL or not `'paired'` into
/// `_quack_mesh.links_quarantine` and deletes it from `_quack_mesh.links` (regardless of current
/// `dns_trust`). When `only_if_unapplied` is true, records completion in `_quack_mesh.migrations`.
vector<QuarantinedLinkInfo> QuarantineUnpairedLinksMigration(DatabaseInstance &db, MeshInstanceState &state,
                                                             bool only_if_unapplied,
                                                             const string &reason = "startup_quarantine");

/// Secrets persistence via DuckDB SecretManager.
void PersistIdentitySecret(ClientContext &context, MeshInstanceState &state);
bool LoadIdentitySecret(ClientContext &context, const string &expected_pubkey, quack_mesh::Ed25519KeyPair &out);

void PersistPeerSecrets(ClientContext &context, MeshInstanceState &state, const MeshPeerLink &link);
void DeletePeerSecrets(ClientContext &context, MeshInstanceState &state, const string &peer_id);

void PersistInviteSecret(ClientContext &context, MeshInstanceState &state, const MeshInviteRecord &inv);
void PersistPendingSecret(ClientContext &context, MeshInstanceState &state, const MeshPendingPeer &pending);
void PersistClusterTokenSecret(ClientContext &context, MeshInstanceState &state);

struct MeshPersistedConfigPreview {
	string node_id;
	string listen;
	string advertise;
	string pubkey_b64;
	string auth_mode = "mesh_key";
	bool disable_ssl = true;
	string ssl_cert_file;
	string ssl_key_file;
	string ssl_ca_file;
	int64_t pull_interval_ms = 5000;
	string dns_domain;
	uint16_t dns_port = 9494;
	string dns_trust = "auto";
	bool dns_srv = false;
	string dns_srv_name;
	string tunnel_secret;
	string tunnel_tag = "tag:quack-tunnel";
	uint16_t tunnel_port = 9494;
	int32_t tunnel_remote_port = -1;
	bool mdns_enabled = false;
	string admin_pubkey_b64;
	string cluster_token;
};

/// Read-only peek of `_quack_mesh.config` in `catalog_name` without mutating `state`.
bool PeekPersistedConfig(ClientContext &context, const string &catalog_name, MeshPersistedConfigPreview &out);

/// SQL table persistence helpers (serialized via state.db_write_mu).
void PersistConfigRow(DatabaseInstance &db, MeshInstanceState &state, int64_t created_at_ms);
void ClearConfigRow(DatabaseInstance &db, MeshInstanceState &state);
void PersistLinkRow(DatabaseInstance &db, MeshInstanceState &state, const MeshPeerLink &link);
void UpdateLinkMetricsRow(DatabaseInstance &db, MeshInstanceState &state, const MeshPeerLink &link);
void DeleteLinkRow(DatabaseInstance &db, MeshInstanceState &state, const string &peer_id);
void PersistInviteRow(DatabaseInstance &db, MeshInstanceState &state, const MeshInviteRecord &inv);
void UpdateInviteRemainingUses(DatabaseInstance &db, MeshInstanceState &state, const string &token_id,
                               int32_t remaining_uses);
void PersistPendingRow(DatabaseInstance &db, MeshInstanceState &state, const MeshPendingPeer &pending);
void PersistRevocationRow(DatabaseInstance &db, MeshInstanceState &state, const string &revoked_node_id,
                          const string &revoked_pubkey, int64_t revoked_at_ms, const string &reason,
                          const string &issuer_id, const string &issuer_sig);
void PersistRevokedPubkeyRow(DatabaseInstance &db, MeshInstanceState &state, const string &pubkey,
                             const string &revoked_node_id, int64_t revoked_at_ms, const string &reason,
                             const string &issuer_id, const string &issuer_sig);
void PersistLsaRow(DatabaseInstance &db, MeshInstanceState &state, const MeshLsaRecord &lsa);
void DeleteLsaRow(DatabaseInstance &db, MeshInstanceState &state, const string &node_id);
void RecordTraceLocal(DatabaseInstance &db, MeshInstanceState &state, const string &qid, const string &role,
                      const string &peer_in, const string &peer_out, int64_t t0_ms, int64_t t_first_ms,
                      int64_t t_end_ms, int64_t rows, int64_t bytes, const string &error, int32_t attempt = 1,
                      int32_t hop = 0, const string &node_id_override = "");
vector<MeshTraceRecord> SnapshotTraceLocal(MeshInstanceState &state, const string &qid_filter = "");

/// Per-instance active query deadline watchdog helpers (OPT-2).
uint64_t RegisterDeadlineWatchdog(MeshInstanceState &state, Connection *conn, int64_t deadline_ms,
                                  std::shared_ptr<std::atomic<bool>> triggered);
void UnregisterDeadlineWatchdog(MeshInstanceState &state, uint64_t id);
void StopDeadlineWatchdog(MeshInstanceState &state);

class ScopedDeadlineWatchdog {
public:
	ScopedDeadlineWatchdog() = default;
	ScopedDeadlineWatchdog(MeshInstanceState &state, Connection *conn, int64_t deadline_ms) {
		Arm(state, conn, deadline_ms);
	}
	~ScopedDeadlineWatchdog() {
		Reset();
	}
	ScopedDeadlineWatchdog(const ScopedDeadlineWatchdog &) = delete;
	ScopedDeadlineWatchdog &operator=(const ScopedDeadlineWatchdog &) = delete;

	void Arm(MeshInstanceState &state, Connection *conn, int64_t deadline_ms) {
		Reset();
		if (!conn || deadline_ms <= 0) {
			return;
		}
		state_ = &state;
		triggered_ = std::make_shared<std::atomic<bool>>(false);
		id_ = RegisterDeadlineWatchdog(state, conn, deadline_ms, triggered_);
	}

	void Reset() {
		if (state_ && id_ != 0) {
			UnregisterDeadlineWatchdog(*state_, id_);
			id_ = 0;
		}
	}

	bool Triggered() const {
		return triggered_ && triggered_->load(std::memory_order_acquire);
	}

private:
	MeshInstanceState *state_ = nullptr;
	uint64_t id_ = 0;
	std::shared_ptr<std::atomic<bool>> triggered_;
};

/// Restores all `_quack_mesh.*` tables + secrets into `state`. Returns false if `_quack_mesh.config` is missing/empty.
bool LoadStateFromSql(ClientContext &context, MeshInstanceState &state);

/// Signs a new self LSA from current `state.links`, updates `routing_table`, & persists. Throws if signing fails.
void PublishSelfLsa(DatabaseInstance &db, MeshInstanceState &state);

/// Recomputes `state.routing_table` from `state.lsdb` & revocations (call under `state.mu`).
void RecomputeRoutingTableLocked(MeshInstanceState &state);

/// Serializes / merges LSAs + signed revocations JSON. Merging skips records that are malformed or badly signed.
string BuildLsdbSyncJson(MeshInstanceState &state, uint64_t since_rx_seq = 0);
void MergeLsdbSyncJson(DatabaseInstance &db, MeshInstanceState &state, const string &sync_json);

/// Computes shortest hop path (via Dijkstra `routing_table` with BFS fallback) from `state.node_id` to `dest_node`.
vector<string> FindRouteToNode(MeshInstanceState &state, const string &dest_node);

/// Looks up a node's public key(s) in `state.links`, `state.lsdb`, or self.
bool LookupNodePubkey(MeshInstanceState &state, const string &node_id, string &pubkey_out);
bool LookupNodePubkeys(MeshInstanceState &state, const string &node_id, string &pubkey_out, string &prev_pubkey_out);

/// Flat-mesh DNS resolver & peer registration helpers.
std::shared_ptr<quack_mesh::CachingDnsResolver> GetOrCreateDnsResolver(MeshInstanceState &state);
void ClearDnsCache(MeshInstanceState &state);
bool ResolveAndRegisterDnsPeer(MeshInstanceState &state, const string &node_id, string &fqdn_out, string &err_out);

/// mDNS/DNS-SD (_quack-mesh._tcp.local) and erpl_tunnel discovery helpers.
void StartMdnsService(MeshInstanceState &state);
void StopMdnsService(MeshInstanceState &state);
bool ResolveAndRegisterTunnelPeer(DatabaseInstance &db, MeshInstanceState &state, const string &node_id,
                                  string &target_out, string &err_out);
bool ResolveAndRegisterMdnsPeer(MeshInstanceState &state, const string &node_id, string &addr_out, string &err_out);

/// Background gossip agent lifecycle (implemented in src/control/gossip_agent.cpp).
void StartBackgroundGossipAgent(DatabaseInstance &db, MeshInstanceState &state);
void StopBackgroundGossipAgent(MeshInstanceState &state);
void WakeBackgroundGossipAgent(MeshInstanceState &state);

} // namespace duckdb
