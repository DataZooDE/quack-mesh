#include "quack_mesh/mdns_sd.hpp"
#include "quack_mesh/dns_naming.hpp"
#include "quack_mesh/dns_resolver.hpp"
#include "quack_mesh/tunnel_spec.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <cstddef>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

namespace quack_mesh {

namespace {

inline constexpr size_t kMdnsHeaderLen = 12;
inline constexpr uint16_t kDnsTypeAny = 255;
inline constexpr uint16_t kMdnsCacheFlushFlag = 0x8000;
inline constexpr size_t kMaxMdnsPacketBytes = 9000;

char ToLowerAscii(char c) {
	if (c >= 'A' && c <= 'Z') {
		return static_cast<char>(c - 'A' + 'a');
	}
	return c;
}

std::string ToLowerCopy(const std::string &s) {
	std::string out;
	out.reserve(s.size());
	for (char c : s) {
		out.push_back(ToLowerAscii(c));
	}
	return out;
}

uint16_t ReadU16Be(const uint8_t *p) {
	return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]));
}

uint32_t ReadU32Be(const uint8_t *p) {
	return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
	       (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

void WriteU16Be(std::vector<uint8_t> &buf, uint16_t v) {
	buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
	buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

void WriteU32Be(std::vector<uint8_t> &buf, uint32_t v) {
	buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
	buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
	buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
	buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

bool AppendDnsName(std::vector<uint8_t> &buf, const std::string &name, std::string &err) {
	std::string clean = name;
	if (!clean.empty() && clean.back() == '.') {
		clean.pop_back();
	}
	if (clean.empty() || clean.size() > 253) {
		err = "invalid mDNS domain name length";
		return false;
	}
	size_t start = 0;
	while (start < clean.size()) {
		size_t dot = clean.find('.', start);
		if (dot == std::string::npos) {
			dot = clean.size();
		}
		const size_t len = dot - start;
		if (len == 0 || len > 63) {
			err = "invalid mDNS label length";
			return false;
		}
		buf.push_back(static_cast<uint8_t>(len));
		for (size_t i = start; i < dot; ++i) {
			buf.push_back(static_cast<uint8_t>(ToLowerAscii(clean[i])));
		}
		start = dot + 1;
	}
	buf.push_back(0);
	return true;
}

bool ExtractNodeFromInstanceName(const std::string &instance_name, std::string &node_out) {
	const std::string lower = ToLowerCopy(instance_name);
	const std::string suffix = std::string(".") + kMdnsServiceType;
	if (lower.size() <= suffix.size()) {
		return false;
	}
	if (lower.compare(lower.size() - suffix.size(), suffix.size(), suffix) != 0) {
		return false;
	}
	const std::string label = lower.substr(0, lower.size() - suffix.size());
	if (!IsValidDnsLabel(label)) {
		return false;
	}
	node_out = label;
	return true;
}

uint32_t ClampMdnsTtl(uint32_t ttl_sec) {
	return std::clamp(ttl_sec, MdnsService::kMinPositiveTtlSec, MdnsService::kMaxPositiveTtlSec);
}

void AppendRrHeader(std::vector<uint8_t> &pkt, const std::string &name, uint16_t rr_type, uint16_t rr_class,
                    uint32_t ttl, const std::vector<uint8_t> &rdata, std::string &err) {
	if (!AppendDnsName(pkt, name, err)) {
		return;
	}
	WriteU16Be(pkt, rr_type);
	WriteU16Be(pkt, rr_class);
	WriteU32Be(pkt, ttl);
	WriteU16Be(pkt, static_cast<uint16_t>(rdata.size()));
	pkt.insert(pkt.end(), rdata.begin(), rdata.end());
}

} // namespace

bool BuildMdnsQueryPacket(const std::string &qname, uint16_t qtype, std::vector<uint8_t> &out, std::string &err) {
	out.clear();
	err.clear();

	WriteU16Be(out, 0);      // tx_id = 0 per RFC 6762
	WriteU16Be(out, 0x0000); // standard query
	WriteU16Be(out, 1);      // QDCOUNT = 1
	WriteU16Be(out, 0);      // ANCOUNT = 0
	WriteU16Be(out, 0);      // NSCOUNT = 0
	WriteU16Be(out, 0);      // ARCOUNT = 0

	if (!AppendDnsName(out, qname, err)) {
		out.clear();
		return false;
	}
	WriteU16Be(out, qtype);
	WriteU16Be(out, kDnsClassIn);
	return true;
}

bool BuildMdnsAnnouncementPacket(const MdnsConfig &cfg, uint32_t ttl_sec, std::vector<uint8_t> &out, std::string &err) {
	out.clear();
	err.clear();

	if (!IsValidDnsLabel(cfg.node_id)) {
		err = "mDNS node_id must be a valid exact RFC 1123 label: " + cfg.node_id;
		return false;
	}
	if (cfg.service_port == 0) {
		err = "mDNS service_port must be > 0";
		return false;
	}

	const std::string ip_str = cfg.ip_address.empty() ? MdnsService::DetectLocalIpv4() : cfg.ip_address;
	in_addr ipv4{};
	if (inet_pton(AF_INET, ip_str.c_str(), &ipv4) != 1) {
		err = "invalid mDNS IPv4 address: " + ip_str;
		return false;
	}

	std::string validated_pk;
	if (!cfg.pubkey_b64url.empty()) {
		if (!ParseDnsTxtPubkeyRecord("v=1;pk=" + cfg.pubkey_b64url, validated_pk, err)) {
			return false;
		}
	}

	const std::string node_lower = ToLowerCopy(cfg.node_id);
	const std::string instance_fqdn = node_lower + "." + kMdnsServiceType;
	const std::string host_fqdn = node_lower + ".local";
	const bool include_txt = !validated_pk.empty();
	const uint16_t ancount = include_txt ? 4 : 3;

	WriteU16Be(out, 0);      // tx_id = 0
	WriteU16Be(out, 0x8400); // QR=1, AA=1 (authoritative mDNS response)
	WriteU16Be(out, 0);      // QDCOUNT
	WriteU16Be(out, ancount);
	WriteU16Be(out, 0);      // NSCOUNT
	WriteU16Be(out, 0);      // ARCOUNT

	// 1. PTR: _quack-mesh._tcp.local -> <node_id>._quack-mesh._tcp.local (shared RR, no cache-flush)
	std::vector<uint8_t> ptr_rdata;
	if (!AppendDnsName(ptr_rdata, instance_fqdn, err)) {
		out.clear();
		return false;
	}
	AppendRrHeader(out, kMdnsServiceType, kDnsTypePtr, kDnsClassIn, ttl_sec, ptr_rdata, err);
	if (!err.empty()) {
		out.clear();
		return false;
	}

	// 2. SRV: <node_id>._quack-mesh._tcp.local -> <node_id>.local:<service_port>
	std::vector<uint8_t> srv_rdata;
	WriteU16Be(srv_rdata, 0); // priority
	WriteU16Be(srv_rdata, 0); // weight
	WriteU16Be(srv_rdata, cfg.service_port);
	if (!AppendDnsName(srv_rdata, host_fqdn, err)) {
		out.clear();
		return false;
	}
	AppendRrHeader(out, instance_fqdn, kDnsTypeSrv, static_cast<uint16_t>(kDnsClassIn | kMdnsCacheFlushFlag), ttl_sec,
	               srv_rdata, err);
	if (!err.empty()) {
		out.clear();
		return false;
	}

	// 3. TXT: v=1, node=<node_id>, pk=<ed25519_pub_b64>, tls=<0|1>
	if (include_txt) {
		std::vector<uint8_t> txt_rdata;
		const std::vector<std::string> kvs = {
		    "v=1",
		    "node=" + node_lower,
		    "pk=" + validated_pk,
		    cfg.tls ? "tls=1" : "tls=0",
		};
		for (const auto &kv : kvs) {
			if (kv.size() > 255) {
				err = "mDNS TXT chunk exceeds 255 bytes";
				out.clear();
				return false;
			}
			txt_rdata.push_back(static_cast<uint8_t>(kv.size()));
			txt_rdata.insert(txt_rdata.end(), kv.begin(), kv.end());
		}
		AppendRrHeader(out, instance_fqdn, kDnsTypeTxt, static_cast<uint16_t>(kDnsClassIn | kMdnsCacheFlushFlag),
		               ttl_sec, txt_rdata, err);
		if (!err.empty()) {
			out.clear();
			return false;
		}
	}

	// 4. A: <node_id>.local -> IPv4
	std::vector<uint8_t> a_rdata(4);
	std::memcpy(a_rdata.data(), &ipv4.s_addr, 4);
	AppendRrHeader(out, host_fqdn, kDnsTypeA, static_cast<uint16_t>(kDnsClassIn | kMdnsCacheFlushFlag), ttl_sec,
	               a_rdata, err);
	if (!err.empty()) {
		out.clear();
		return false;
	}

	return true;
}

bool ParseMdnsPacket(const uint8_t *pkt, size_t pkt_len, std::vector<std::pair<std::string, uint16_t>> &questions_out,
                     std::vector<MdnsPeerRecord> &peers_out, std::vector<std::string> &goodbyes_out, std::string &err) {
	questions_out.clear();
	peers_out.clear();
	goodbyes_out.clear();
	err.clear();

	if (pkt == nullptr || pkt_len < kMdnsHeaderLen) {
		err = "mDNS packet shorter than 12-byte header";
		return false;
	}

	const uint16_t flags = ReadU16Be(pkt + 2);
	const bool is_response = (flags & 0x8000U) != 0;
	const uint16_t qdcount = ReadU16Be(pkt + 4);
	const uint16_t ancount = ReadU16Be(pkt + 6);
	const uint16_t nscount = ReadU16Be(pkt + 8);
	const uint16_t arcount = ReadU16Be(pkt + 10);

	size_t pos = kMdnsHeaderLen;
	for (uint16_t i = 0; i < qdcount; ++i) {
		std::string qname;
		size_t next = 0;
		if (!DecodeDnsName(pkt, pkt_len, pos, qname, next, err)) {
			return false;
		}
		if (next + 4 > pkt_len) {
			err = "truncated mDNS question section";
			return false;
		}
		const uint16_t qtype = ReadU16Be(pkt + next);
		if (!is_response) {
			questions_out.emplace_back(std::move(qname), qtype);
		}
		pos = next + 4;
	}

	if (!is_response) {
		return true;
	}

	struct PartialPeer {
		MdnsPeerRecord rec;
		bool has_srv = false;
		bool has_txt = false;
		bool goodbye = false;
	};
	std::unordered_map<std::string, PartialPeer> by_node;
	std::unordered_map<std::string, std::string> host_ipv4;
	std::unordered_set<std::string> goodbye_set;

	auto parse_rr_section = [&](uint16_t count, bool collect) -> bool {
		for (uint16_t i = 0; i < count; ++i) {
			std::string rr_name;
			size_t next = 0;
			if (!DecodeDnsName(pkt, pkt_len, pos, rr_name, next, err)) {
				return false;
			}
			if (next + 10 > pkt_len) {
				err = "truncated mDNS RR header";
				return false;
			}
			const uint16_t rr_type = ReadU16Be(pkt + next);
			const uint16_t rr_class = static_cast<uint16_t>(ReadU16Be(pkt + next + 2) & 0x7FFFU);
			const uint32_t rr_ttl = ReadU32Be(pkt + next + 4);
			const uint16_t rdlen = ReadU16Be(pkt + next + 8);
			const size_t rdata_start = next + 10;
			if (rdata_start + rdlen > pkt_len) {
				err = "truncated mDNS RR RDATA";
				return false;
			}
			const size_t rdata_end = rdata_start + rdlen;

			if (collect && rr_class == kDnsClassIn) {
				if (rr_type == kDnsTypePtr && ToLowerCopy(rr_name) == kMdnsServiceType) {
					std::string target;
					size_t target_end = 0;
					if (!DecodeDnsName(pkt, pkt_len, rdata_start, target, target_end, err)) {
						return false;
					}
					if (target_end != rdata_end) {
						err = "malformed mDNS PTR RDATA trailing bytes";
						return false;
					}
					std::string node_id;
					if (ExtractNodeFromInstanceName(target, node_id)) {
						if (rr_ttl == 0) {
							goodbye_set.insert(node_id);
							by_node[node_id].goodbye = true;
						} else {
							auto &entry = by_node[node_id];
							entry.rec.node_id = node_id;
							entry.rec.ttl_sec = entry.has_srv ? std::min(entry.rec.ttl_sec, rr_ttl) : rr_ttl;
						}
					}
				} else if (rr_type == kDnsTypeSrv) {
					if (rdlen < 7) {
						err = "malformed mDNS SRV RDATA shorter than 7 bytes";
						return false;
					}
					std::string node_id;
					if (ExtractNodeFromInstanceName(rr_name, node_id)) {
						const uint16_t port = ReadU16Be(pkt + rdata_start + 4);
						std::string target;
						size_t target_end = 0;
						if (!DecodeDnsName(pkt, pkt_len, rdata_start + 6, target, target_end, err)) {
							return false;
						}
						if (target_end != rdata_end) {
							err = "malformed mDNS SRV target trailing bytes";
							return false;
						}
						if (rr_ttl == 0) {
							goodbye_set.insert(node_id);
							by_node[node_id].goodbye = true;
						} else if (port > 0 && !target.empty()) {
							auto &entry = by_node[node_id];
							entry.rec.node_id = node_id;
							entry.rec.host = target;
							entry.rec.port = port;
							entry.rec.ttl_sec = (entry.has_srv || entry.has_txt)
							                        ? std::min(entry.rec.ttl_sec, rr_ttl)
							                        : rr_ttl;
							entry.has_srv = true;
						}
					}
				} else if (rr_type == kDnsTypeTxt) {
					std::string node_id;
					if (ExtractNodeFromInstanceName(rr_name, node_id)) {
						std::vector<std::string> txts;
						size_t p = rdata_start;
						while (p < rdata_end) {
							const uint8_t slen = pkt[p++];
							if (p + slen > rdata_end) {
								err = "truncated mDNS TXT character-string";
								return false;
							}
							txts.emplace_back(reinterpret_cast<const char *>(pkt + p), slen);
							p += slen;
						}
						if (rr_ttl == 0) {
							goodbye_set.insert(node_id);
							by_node[node_id].goodbye = true;
						} else {
							std::string txt_node, txt_pk, txt_err;
							bool txt_tls = false;
							if (ParseMdnsTxtRecord(txts, txt_node, txt_pk, txt_tls, txt_err) && txt_node == node_id) {
								auto &entry = by_node[node_id];
								entry.rec.node_id = node_id;
								entry.rec.pubkey = std::move(txt_pk);
								entry.rec.tls = txt_tls;
								entry.rec.ttl_sec = (entry.has_srv || entry.has_txt)
								                        ? std::min(entry.rec.ttl_sec, rr_ttl)
								                        : rr_ttl;
								entry.has_txt = true;
							}
						}
					}
				} else if (rr_type == kDnsTypeA) {
					if (rdlen != 4) {
						err = "malformed mDNS A RDATA length";
						return false;
					}
					if (rr_ttl > 0) {
						char buf[INET_ADDRSTRLEN] = {};
						if (inet_ntop(AF_INET, pkt + rdata_start, buf, sizeof(buf)) != nullptr) {
							host_ipv4[ToLowerCopy(rr_name)] = std::string(buf);
						}
					}
				}
			}
			pos = rdata_end;
		}
		return true;
	};

	if (!parse_rr_section(ancount, true)) {
		return false;
	}
	if (!parse_rr_section(nscount, false)) {
		return false;
	}
	if (!parse_rr_section(arcount, true)) {
		return false;
	}

	for (const auto &g : goodbye_set) {
		goodbyes_out.push_back(g);
	}
	std::sort(goodbyes_out.begin(), goodbyes_out.end());

	for (auto &kv : by_node) {
		if (kv.second.goodbye || !kv.second.has_srv) {
			continue;
		}
		auto &rec = kv.second.rec;
		auto ait = host_ipv4.find(ToLowerCopy(rec.host));
		if (ait != host_ipv4.end()) {
			rec.ip = ait->second;
		}
		peers_out.push_back(std::move(rec));
	}
	std::sort(peers_out.begin(), peers_out.end(),
	          [](const MdnsPeerRecord &a, const MdnsPeerRecord &b) { return a.node_id < b.node_id; });
	return true;
}

#ifdef _WIN32
using MdnsSockFd = SOCKET;
inline constexpr MdnsSockFd kInvalidMdnsSock = INVALID_SOCKET;
using MdnsSSize = std::ptrdiff_t;
using MdnsSockLen = int;
inline void EnsureMdnsWinsock() {
	static const bool ok = [] {
		WSADATA wsa{};
		return ::WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
	}();
	(void)ok;
}
inline void CloseMdnsSock(MdnsSockFd fd) {
	if (fd != INVALID_SOCKET) {
		::closesocket(fd);
	}
}
inline int PollMdnsSock(pollfd *pfd, int timeout_ms) {
	return ::WSAPoll(pfd, 1, timeout_ms);
}
inline std::string LastSockErrText() {
	return "WSA error " + std::to_string(::WSAGetLastError());
}
#else
using MdnsSockFd = int;
inline constexpr MdnsSockFd kInvalidMdnsSock = -1;
using MdnsSSize = ssize_t;
using MdnsSockLen = socklen_t;
inline void EnsureMdnsWinsock() {}
inline void CloseMdnsSock(MdnsSockFd fd) {
	if (fd >= 0) {
		close(fd);
	}
}
inline int PollMdnsSock(pollfd *pfd, int timeout_ms) {
	return poll(pfd, 1, timeout_ms);
}
inline std::string LastSockErrText() {
	return std::strerror(errno);
}
#endif

std::string MdnsService::DetectLocalIpv4() {
#ifdef _WIN32
	EnsureMdnsWinsock();
	ULONG buflen = 16384;
	std::vector<uint8_t> buf(buflen);
	auto *addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data());
	ULONG rc = ::GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
	                                  nullptr, addrs, &buflen);
	if (rc == ERROR_BUFFER_OVERFLOW) {
		buf.resize(buflen);
		addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data());
		rc = ::GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
		                            nullptr, addrs, &buflen);
	}
	if (rc != NO_ERROR) {
		return "127.0.0.1";
	}
	for (auto *aa = addrs; aa != nullptr; aa = aa->Next) {
		if (aa->OperStatus != IfOperStatusUp || aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
			continue;
		}
		for (auto *ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
			if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) {
				continue;
			}
			const auto *a = reinterpret_cast<const sockaddr_in *>(ua->Address.lpSockaddr);
			char ipbuf[INET_ADDRSTRLEN] = {};
			if (inet_ntop(AF_INET, &a->sin_addr, ipbuf, sizeof(ipbuf)) == nullptr) {
				continue;
			}
			std::string ip(ipbuf);
			if (ip.rfind("169.254.", 0) == 0 || ip == "127.0.0.1") {
				continue;
			}
			return ip;
		}
	}
	return "127.0.0.1";
#else
	ifaddrs *ifaddr = nullptr;
	if (getifaddrs(&ifaddr) != 0 || ifaddr == nullptr) {
		return "127.0.0.1";
	}
	std::string preferred;
	std::string fallback;
	for (ifaddrs *ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr == nullptr || ifa->ifa_addr->sa_family != AF_INET) {
			continue;
		}
		if ((ifa->ifa_flags & IFF_UP) == 0 || (ifa->ifa_flags & IFF_LOOPBACK) != 0) {
			continue;
		}
		const auto *a = reinterpret_cast<const sockaddr_in *>(ifa->ifa_addr);
		char buf[INET_ADDRSTRLEN] = {};
		if (inet_ntop(AF_INET, &a->sin_addr, buf, sizeof(buf)) == nullptr) {
			continue;
		}
		const bool is_lan_mcast =
		    (ifa->ifa_flags & IFF_MULTICAST) != 0 && (ifa->ifa_flags & IFF_POINTOPOINT) == 0;
		if (is_lan_mcast) {
			preferred = std::string(buf);
			break;
		}
		if (fallback.empty()) {
			fallback = std::string(buf);
		}
	}
	freeifaddrs(ifaddr);
	if (!preferred.empty()) {
		return preferred;
	}
	return fallback.empty() ? "127.0.0.1" : fallback;
#endif
}

MdnsService::MdnsService(MdnsConfig config, ClockFn clock) : config_(std::move(config)), clock_(std::move(clock)) {
}

MdnsService::~MdnsService() {
	Stop();
}

bool MdnsService::Start(std::string &err) {
	err.clear();
	if (running_.load()) {
		return true;
	}
	if (!IsValidDnsLabel(config_.node_id)) {
		err = "mDNS node_id must be a valid exact RFC 1123 label: " + config_.node_id;
		return false;
	}
	if (config_.service_port == 0) {
		err = "mDNS service_port must be > 0";
		return false;
	}
	if (config_.ip_address.empty()) {
		config_.ip_address = DetectLocalIpv4();
	}

	EnsureMdnsWinsock();
	MdnsSockFd fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd == kInvalidMdnsSock) {
		err = "failed to create mDNS UDP socket";
		return false;
	}

	int reuse = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&reuse), sizeof(reuse));
#ifdef SO_REUSEPORT
	setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, reinterpret_cast<const char *>(&reuse), sizeof(reuse));
#endif

	sockaddr_in bind_addr{};
	bind_addr.sin_family = AF_INET;
	bind_addr.sin_port = htons(config_.mdns_port);
	if (config_.loopback_only) {
		bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	} else {
		bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
	}

	if (bind(fd, reinterpret_cast<const sockaddr *>(&bind_addr), sizeof(bind_addr)) != 0) {
		err = "failed to bind mDNS UDP socket: " + LastSockErrText();
		CloseMdnsSock(fd);
		return false;
	}

	sockaddr_in actual{};
	MdnsSockLen alen = static_cast<MdnsSockLen>(sizeof(actual));
	if (getsockname(fd, reinterpret_cast<sockaddr *>(&actual), &alen) == 0) {
		bound_port_ = ntohs(actual.sin_port);
	}

	if (!config_.loopback_only) {
		ip_mreq mreq{};
		if (inet_pton(AF_INET, config_.multicast_group.c_str(), &mreq.imr_multiaddr) != 1) {
			err = "invalid mDNS multicast group: " + config_.multicast_group;
			CloseMdnsSock(fd);
			return false;
		}
		// Always bind multicast TX/RX to an explicit interface IPv4 when available so
		// air-gapped VLANs / Docker `internal: true` bridges without a default route do
		// not fail sendto(224.0.0.251:5353) with ENETUNREACH.
		const std::string mcast_iface =
		    !config_.bind_interface.empty() ? config_.bind_interface : DetectLocalIpv4();
		in_addr iface{};
		bool have_iface = false;
		if (!mcast_iface.empty() && mcast_iface != "127.0.0.1" &&
		    inet_pton(AF_INET, mcast_iface.c_str(), &iface) == 1) {
			mreq.imr_interface = iface;
			have_iface = true;
		} else {
			mreq.imr_interface.s_addr = htonl(INADDR_ANY);
		}
		if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, reinterpret_cast<const char *>(&mreq), sizeof(mreq)) != 0) {
			err = "IP_ADD_MEMBERSHIP failed for mDNS group " + config_.multicast_group + ": " + LastSockErrText();
			CloseMdnsSock(fd);
			return false;
		}
		unsigned char loop = 1;
		setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, reinterpret_cast<const char *>(&loop), sizeof(loop));
		unsigned char ttl = 255;
		setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, reinterpret_cast<const char *>(&ttl), sizeof(ttl));
		if (have_iface) {
			setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, reinterpret_cast<const char *>(&iface), sizeof(iface));
		}
	}

	sock_fd_ = static_cast<intptr_t>(fd);
	running_.store(true);

	// Emit initial unsolicited announcement on startup (best-effort)
	{
		std::vector<uint8_t> ann;
		std::string aerr;
		if (BuildMdnsAnnouncementPacket(config_, config_.default_ttl_sec, ann, aerr)) {
			sockaddr_in dst{};
			dst.sin_family = AF_INET;
			inet_pton(AF_INET, config_.multicast_group.c_str(), &dst.sin_addr);
			if (config_.loopback_only) {
				std::lock_guard<std::mutex> lk(mu_);
				for (uint16_t p : loopback_peer_ports_) {
					dst.sin_port = htons(p);
					sendto(static_cast<MdnsSockFd>(sock_fd_), reinterpret_cast<const char *>(ann.data()),
					       static_cast<int>(ann.size()), 0, reinterpret_cast<const sockaddr *>(&dst), sizeof(dst));
				}
			} else {
				dst.sin_port = htons(config_.mdns_port);
				sendto(static_cast<MdnsSockFd>(sock_fd_), reinterpret_cast<const char *>(ann.data()),
				       static_cast<int>(ann.size()), 0, reinterpret_cast<const sockaddr *>(&dst), sizeof(dst));
			}
		}
	}

	worker_ = std::thread([this]() {
		std::vector<uint8_t> buf(kMaxMdnsPacketBytes);
		const std::string self_lower = ToLowerCopy(config_.node_id);
		const std::string self_instance = self_lower + "." + kMdnsServiceType;
		const std::string self_host = self_lower + ".local";

		while (running_.load()) {
			pollfd pfd{static_cast<MdnsSockFd>(sock_fd_), POLLIN, 0};
			const int prc = PollMdnsSock(&pfd, 40);
			if (prc <= 0) {
				continue;
			}
			if ((pfd.revents & POLLIN) == 0) {
				continue;
			}
			sockaddr_in from{};
			MdnsSockLen flen = static_cast<MdnsSockLen>(sizeof(from));
			const MdnsSSize n = recvfrom(static_cast<MdnsSockFd>(sock_fd_), reinterpret_cast<char *>(buf.data()),
			                             static_cast<int>(buf.size()), 0, reinterpret_cast<sockaddr *>(&from), &flen);
			if (n < static_cast<MdnsSSize>(kMdnsHeaderLen)) {
				continue;
			}

			std::vector<std::pair<std::string, uint16_t>> questions;
			std::vector<MdnsPeerRecord> peers;
			std::vector<std::string> goodbyes;
			std::string perr;
			if (!ParseMdnsPacket(buf.data(), static_cast<size_t>(n), questions, peers, goodbyes, perr)) {
				continue;
			}

			if (!questions.empty()) {
				bool should_answer = false;
				for (const auto &q : questions) {
					const std::string ql = ToLowerCopy(q.first);
					const uint16_t qt = q.second;
					if (ql == kMdnsServiceType && (qt == kDnsTypePtr || qt == kDnsTypeAny)) {
						should_answer = true;
						break;
					}
					if (ql == self_instance &&
					    (qt == kDnsTypeSrv || qt == kDnsTypeTxt || qt == kDnsTypeAny || qt == kDnsTypePtr)) {
						should_answer = true;
						break;
					}
					if (ql == self_host && (qt == kDnsTypeA || qt == kDnsTypeAny)) {
						should_answer = true;
						break;
					}
				}
				if (should_answer) {
					std::vector<uint8_t> ann;
					std::string aerr;
					if (BuildMdnsAnnouncementPacket(config_, config_.default_ttl_sec, ann, aerr)) {
						sockaddr_in dst{};
						if (config_.loopback_only) {
							dst = from;
						} else {
							dst.sin_family = AF_INET;
							inet_pton(AF_INET, config_.multicast_group.c_str(), &dst.sin_addr);
							dst.sin_port = htons(config_.mdns_port);
						}
						std::lock_guard<std::mutex> lk(mu_);
						if (sock_fd_ >= 0) {
							sendto(static_cast<MdnsSockFd>(sock_fd_), reinterpret_cast<const char *>(ann.data()),
							       static_cast<int>(ann.size()), 0, reinterpret_cast<const sockaddr *>(&dst),
							       sizeof(dst));
						}
					}
				}
			} else {
				IngestPacket(buf.data(), static_cast<size_t>(n));
			}
		}
	});

	return true;
}

void MdnsService::Stop() {
	if (!running_.exchange(false)) {
		return;
	}
	if (worker_.joinable()) {
		worker_.join();
	}

	intptr_t fd_to_close = -1;
	std::vector<uint16_t> peers_copy;
	{
		std::lock_guard<std::mutex> lk(mu_);
		fd_to_close = sock_fd_;
		sock_fd_ = -1;
		peers_copy = loopback_peer_ports_;
	}

	if (fd_to_close >= 0) {
		// Emit mDNS goodbye (TTL=0) cleanly before closing socket.
		std::vector<uint8_t> goodbye;
		std::string gerr;
		if (BuildMdnsAnnouncementPacket(config_, 0, goodbye, gerr)) {
			sockaddr_in dst{};
			dst.sin_family = AF_INET;
			inet_pton(AF_INET, config_.multicast_group.c_str(), &dst.sin_addr);
			if (config_.loopback_only) {
				for (uint16_t p : peers_copy) {
					dst.sin_port = htons(p);
					sendto(static_cast<MdnsSockFd>(fd_to_close), reinterpret_cast<const char *>(goodbye.data()),
					       static_cast<int>(goodbye.size()), 0, reinterpret_cast<const sockaddr *>(&dst), sizeof(dst));
				}
			} else {
				dst.sin_port = htons(config_.mdns_port);
				sendto(static_cast<MdnsSockFd>(fd_to_close), reinterpret_cast<const char *>(goodbye.data()),
				       static_cast<int>(goodbye.size()), 0, reinterpret_cast<const sockaddr *>(&dst), sizeof(dst));
			}
		}
		CloseMdnsSock(static_cast<MdnsSockFd>(fd_to_close));
	}
}

bool MdnsService::IsRunning() const {
	return running_.load();
}

uint16_t MdnsService::BoundPort() const {
	return bound_port_;
}

void MdnsService::SetLoopbackPeerPorts(std::vector<uint16_t> ports) {
	std::lock_guard<std::mutex> lk(mu_);
	loopback_peer_ports_ = std::move(ports);
}

bool MdnsService::IngestPacket(const uint8_t *pkt, size_t pkt_len) {
	std::vector<std::pair<std::string, uint16_t>> questions;
	std::vector<MdnsPeerRecord> peers;
	std::vector<std::string> goodbyes;
	std::string err;
	if (!ParseMdnsPacket(pkt, pkt_len, questions, peers, goodbyes, err)) {
		return false;
	}

	const std::string self_lower = ToLowerCopy(config_.node_id);
	const auto now = clock_();
	bool changed = false;
	{
		std::lock_guard<std::mutex> lk(mu_);
		for (auto it = cache_.begin(); it != cache_.end();) {
			if (now >= it->second.expires_at) {
				it = cache_.erase(it);
			} else {
				++it;
			}
		}
		for (const auto &g : goodbyes) {
			if (g != self_lower && cache_.erase(g) > 0) {
				changed = true;
			}
		}
		for (auto &rec : peers) {
			if (rec.node_id == self_lower ||
			    (cache_.size() >= kMaxCachedPeers && cache_.find(rec.node_id) == cache_.end())) {
				continue;
			}
			const uint32_t clamped_ttl = ClampMdnsTtl(rec.ttl_sec);
			rec.ttl_sec = clamped_ttl;
			cache_[rec.node_id] = CacheEntry{rec, now + std::chrono::seconds(clamped_ttl)};
			changed = true;
		}
	}
	if (changed) {
		cv_.notify_all();
	}
	return true;
}

std::vector<MdnsPeerRecord> MdnsService::CachedPeers() const {
	const auto now = clock_();
	std::vector<MdnsPeerRecord> out;
	std::lock_guard<std::mutex> lk(mu_);
	for (const auto &kv : cache_) {
		if (now < kv.second.expires_at) {
			out.push_back(kv.second.record);
		}
	}
	std::sort(out.begin(), out.end(),
	          [](const MdnsPeerRecord &a, const MdnsPeerRecord &b) { return a.node_id < b.node_id; });
	return out;
}

std::vector<MdnsPeerRecord> MdnsService::Browse(int timeout_ms) {
	std::vector<uint8_t> qpkt;
	std::string qerr;
	if (BuildMdnsQueryPacket(kMdnsServiceType, kDnsTypePtr, qpkt, qerr)) {
		sockaddr_in dst{};
		dst.sin_family = AF_INET;
		inet_pton(AF_INET, config_.multicast_group.c_str(), &dst.sin_addr);
		std::lock_guard<std::mutex> lk(mu_);
		if (sock_fd_ >= 0) {
			if (config_.loopback_only) {
				for (uint16_t p : loopback_peer_ports_) {
					dst.sin_port = htons(p);
					sendto(static_cast<MdnsSockFd>(sock_fd_), reinterpret_cast<const char *>(qpkt.data()),
					       static_cast<int>(qpkt.size()), 0, reinterpret_cast<const sockaddr *>(&dst), sizeof(dst));
				}
			} else {
				dst.sin_port = htons(config_.mdns_port);
				sendto(static_cast<MdnsSockFd>(sock_fd_), reinterpret_cast<const char *>(qpkt.data()),
				       static_cast<int>(qpkt.size()), 0, reinterpret_cast<const sockaddr *>(&dst), sizeof(dst));
			}
		}
	}

	if (timeout_ms > 0) {
		std::this_thread::sleep_for(std::chrono::milliseconds(timeout_ms));
	}
	return CachedPeers();
}

bool MdnsService::ResolvePeer(const std::string &node_id, MdnsPeerRecord &out, int timeout_ms) {
	out = MdnsPeerRecord{};
	if (!IsValidDnsLabel(node_id)) {
		return false;
	}
	const std::string key = ToLowerCopy(node_id);
	if (key == ToLowerCopy(config_.node_id)) {
		return false;
	}

	auto lookup_locked = [&]() -> bool {
		const auto now = clock_();
		auto it = cache_.find(key);
		if (it != cache_.end() && now < it->second.expires_at) {
			out = it->second.record;
			return true;
		}
		return false;
	};

	{
		std::lock_guard<std::mutex> lk(mu_);
		if (lookup_locked()) {
			return true;
		}
	}

	// Send targeted SRV query for <node_id>._quack-mesh._tcp.local (and fallback PTR query).
	const std::string instance = key + "." + kMdnsServiceType;
	std::vector<uint8_t> qsrv, qptr;
	std::string err;
	const bool ok_srv = BuildMdnsQueryPacket(instance, kDnsTypeSrv, qsrv, err);
	const bool ok_ptr = BuildMdnsQueryPacket(kMdnsServiceType, kDnsTypePtr, qptr, err);
	{
		std::lock_guard<std::mutex> lk(mu_);
		if (sock_fd_ >= 0) {
			sockaddr_in dst{};
			dst.sin_family = AF_INET;
			inet_pton(AF_INET, config_.multicast_group.c_str(), &dst.sin_addr);
			auto send_pkt = [&](const std::vector<uint8_t> &pkt) {
				if (config_.loopback_only) {
					for (uint16_t p : loopback_peer_ports_) {
						dst.sin_port = htons(p);
						sendto(static_cast<MdnsSockFd>(sock_fd_), reinterpret_cast<const char *>(pkt.data()),
						       static_cast<int>(pkt.size()), 0, reinterpret_cast<const sockaddr *>(&dst), sizeof(dst));
					}
				} else {
					dst.sin_port = htons(config_.mdns_port);
					sendto(static_cast<MdnsSockFd>(sock_fd_), reinterpret_cast<const char *>(pkt.data()),
					       static_cast<int>(pkt.size()), 0, reinterpret_cast<const sockaddr *>(&dst), sizeof(dst));
				}
			};
			if (ok_srv) {
				send_pkt(qsrv);
			}
			if (ok_ptr) {
				send_pkt(qptr);
			}
		}
	}

	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(0, timeout_ms));
	std::unique_lock<std::mutex> lk(mu_);
	while (!lookup_locked()) {
		if (cv_.wait_until(lk, deadline) == std::cv_status::timeout) {
			return lookup_locked();
		}
	}
	return true;
}

} // namespace quack_mesh
