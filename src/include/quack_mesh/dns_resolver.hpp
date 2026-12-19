#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace quack_mesh {

inline constexpr uint16_t kDnsTypeA = 1;
inline constexpr uint16_t kDnsTypeTxt = 16;
inline constexpr uint16_t kDnsTypeAaaa = 28;
inline constexpr uint16_t kDnsTypeSrv = 33;
inline constexpr uint16_t kDnsClassIn = 1;

struct DnsHostResult {
	bool found = false;
	bool nxdomain = false;
	std::vector<std::string> addresses;
	uint32_t ttl_seconds = 60;
	std::string error;
};

struct DnsSrvRecord {
	std::string target;
	uint16_t port = 0;
	uint16_t priority = 0;
	uint16_t weight = 0;
};

struct DnsSrvResult {
	bool found = false;
	bool nxdomain = false;
	std::vector<DnsSrvRecord> records;
	uint32_t ttl_seconds = 60;
	std::string error;
};

struct DnsTxtResult {
	bool found = false;
	bool nxdomain = false;
	std::vector<std::string> records;
	uint32_t ttl_seconds = 60;
	std::string error;
};

struct DnsNameserver {
	std::string host;
	uint16_t port = 53;
};

class IDnsResolver {
public:
	virtual ~IDnsResolver() = default;
	virtual DnsHostResult ResolveHost(const std::string &fqdn) = 0;
	virtual DnsSrvResult ResolveSrv(const std::string &service_fqdn) = 0;
	virtual DnsTxtResult ResolveTxt(const std::string &fqdn) = 0;
};

/// RFC 1035 wire helpers exposed for deterministic Catch2 testing and adversarial fuzz cases.
bool BuildDnsQueryPacket(const std::string &fqdn, uint16_t qtype, uint16_t tx_id, std::vector<uint8_t> &out,
                         std::string &err);
bool DecodeDnsName(const uint8_t *pkt, size_t pkt_len, size_t offset, std::string &name_out, size_t &next_offset_out,
                   std::string &err);
bool ParseDnsSrvResponse(const uint8_t *pkt, size_t pkt_len, uint16_t expected_tx_id, DnsSrvResult &out,
                         std::string &err, bool *truncated_out = nullptr);
bool ParseDnsTxtResponse(const uint8_t *pkt, size_t pkt_len, uint16_t expected_tx_id, DnsTxtResult &out,
                         std::string &err, bool *truncated_out = nullptr);
std::vector<DnsNameserver> ParseResolvConfContent(const std::string &content);

/// Pure POSIX-socket RFC 1035 UDP (+ TCP truncation fallback on TC bit) and getaddrinfo resolver.
/// Zero external shared library dependencies (does NOT link libresolv).
class SystemDnsResolver final : public IDnsResolver {
public:
	explicit SystemDnsResolver(std::vector<DnsNameserver> custom_nameservers = {}, int timeout_ms = 2000);

	DnsHostResult ResolveHost(const std::string &fqdn) override;
	DnsSrvResult ResolveSrv(const std::string &service_fqdn) override;
	DnsTxtResult ResolveTxt(const std::string &fqdn) override;

	static std::vector<DnsNameserver> ReadSystemNameservers();

private:
	std::vector<DnsNameserver> custom_nameservers_;
	int timeout_ms_;
};

/// Thread-safe positive/negative TTL cache wrapping any IDnsResolver.
class CachingDnsResolver final : public IDnsResolver {
public:
	using ClockFn = std::function<std::chrono::steady_clock::time_point()>;

	static constexpr uint32_t kMinPositiveTtlSec = 5;
	static constexpr uint32_t kMaxPositiveTtlSec = 300;
	static constexpr uint32_t kNegativeTtlSec = 10;

	explicit CachingDnsResolver(std::shared_ptr<IDnsResolver> inner,
	                            ClockFn clock = std::chrono::steady_clock::now);

	DnsHostResult ResolveHost(const std::string &fqdn) override;
	DnsSrvResult ResolveSrv(const std::string &service_fqdn) override;
	DnsTxtResult ResolveTxt(const std::string &fqdn) override;

	void Invalidate(const std::string &fqdn);
	void Clear();

private:
	template <typename T>
	struct CacheEntry {
		T value;
		std::chrono::steady_clock::time_point expires_at;
	};

	std::shared_ptr<IDnsResolver> inner_;
	ClockFn clock_;
	std::mutex mutex_;
	std::unordered_map<std::string, CacheEntry<DnsHostResult>> host_cache_;
	std::unordered_map<std::string, CacheEntry<DnsSrvResult>> srv_cache_;
	std::unordered_map<std::string, CacheEntry<DnsTxtResult>> txt_cache_;
};

} // namespace quack_mesh
