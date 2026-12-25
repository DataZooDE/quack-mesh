#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace quack_mesh {

inline constexpr const char *kMdnsServiceType = "_quack-mesh._tcp.local";
inline constexpr const char *kMdnsMulticastAddr = "224.0.0.251";
inline constexpr uint16_t kMdnsPort = 5353;
inline constexpr uint16_t kDnsTypePtr = 12;

struct MdnsConfig {
	std::string node_id;
	std::string ip_address;
	uint16_t service_port = 9494;
	std::string pubkey_b64url;
	bool tls = false;
	std::string multicast_group = kMdnsMulticastAddr;
	uint16_t mdns_port = kMdnsPort;
	std::string bind_interface;
	bool loopback_only = false;
	uint32_t default_ttl_sec = 120;
};

struct MdnsPeerRecord {
	std::string node_id;
	std::string host;
	std::string ip;
	uint16_t port = 0;
	std::string pubkey;
	bool tls = false;
	uint32_t ttl_sec = 120;
};

/// RFC 6762 / RFC 6763 wire helpers (exposed for deterministic Catch2 testing and adversarial fuzzing).
bool BuildMdnsQueryPacket(const std::string &qname, uint16_t qtype, std::vector<uint8_t> &out, std::string &err);
bool BuildMdnsAnnouncementPacket(const MdnsConfig &cfg, uint32_t ttl_sec, std::vector<uint8_t> &out, std::string &err);
bool ParseMdnsPacket(const uint8_t *pkt, size_t pkt_len, std::vector<std::pair<std::string, uint16_t>> &questions_out,
                     std::vector<MdnsPeerRecord> &peers_out, std::vector<std::string> &goodbyes_out, std::string &err);

/// Pure POSIX-socket mDNS/DNS-SD responder + browser (zero libavahi / zero libresolv).
class MdnsService {
public:
	using ClockFn = std::function<std::chrono::steady_clock::time_point()>;

	static constexpr uint32_t kMinPositiveTtlSec = 5;
	static constexpr uint32_t kMaxPositiveTtlSec = 300;
	static constexpr size_t kMaxCachedPeers = 1024;

	explicit MdnsService(MdnsConfig config, ClockFn clock = std::chrono::steady_clock::now);
	~MdnsService();

	MdnsService(const MdnsService &) = delete;
	MdnsService &operator=(const MdnsService &) = delete;

	bool Start(std::string &err);
	void Stop();
	bool IsRunning() const;
	uint16_t BoundPort() const;

	/// Optional unicast loopback target ports for deterministic rootless 2-instance unit tests.
	void SetLoopbackPeerPorts(std::vector<uint16_t> ports);

	std::vector<MdnsPeerRecord> Browse(int timeout_ms = 500);
	bool ResolvePeer(const std::string &node_id, MdnsPeerRecord &out, int timeout_ms = 500);
	std::vector<MdnsPeerRecord> CachedPeers() const;

	/// Ingest a raw RFC 6762 response packet into the peer cache (respects TTL clamping, goodbye, and self-skip).
	bool IngestPacket(const uint8_t *pkt, size_t pkt_len);

	static std::string DetectLocalIpv4();

private:
	struct CacheEntry {
		MdnsPeerRecord record;
		std::chrono::steady_clock::time_point expires_at;
	};

	MdnsConfig config_;
	ClockFn clock_;
	intptr_t sock_fd_ = -1;
	uint16_t bound_port_ = 0;
	std::atomic<bool> running_{false};
	std::thread worker_;

	mutable std::mutex mu_;
	std::condition_variable cv_;
	std::unordered_map<std::string, CacheEntry> cache_;
	std::vector<uint16_t> loopback_peer_ports_;
};

} // namespace quack_mesh
