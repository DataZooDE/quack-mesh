#include "quack_mesh/dns_resolver.hpp"
#include "quack_mesh/crypto_ed25519.hpp"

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
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cstring>
#include <fstream>
#include <limits>
#include <sstream>
#include <unordered_set>

namespace quack_mesh {

namespace {

inline constexpr size_t kDnsHeaderLen = 12;
inline constexpr size_t kMaxDnsNameLen = 255;
inline constexpr int kMaxCompressionJumps = 16;
inline constexpr size_t kMaxUdpResponseBytes = 4096;
inline constexpr size_t kMaxTcpResponseBytes = 65535;

char ToLowerAscii(char c) {
	if (c >= 'A' && c <= 'Z') {
		return static_cast<char>(c - 'A' + 'a');
	}
	return c;
}

std::string NormalizeCacheKey(const std::string &name) {
	std::string out = name;
	while (!out.empty() && out.back() == '.') {
		out.pop_back();
	}
	for (char &c : out) {
		c = ToLowerAscii(c);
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

uint16_t NextTxId() {
	uint8_t raw[2] = {0, 0};
	std::string err;
	if (!RandomBytes(raw, sizeof(raw), err)) {
		return 0x4D53; // fallback non-zero constant only if OpenSSL RAND fails
	}
	uint16_t id = ReadU16Be(raw);
	return id == 0 ? 1 : id;
}

bool IsValidIpLiteral(const std::string &host) {
	if (host.empty()) {
		return false;
	}
	in_addr v4{};
	if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
		return true;
	}
	in6_addr v6{};
	return inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

#ifdef _WIN32
using SocketFd = SOCKET;
inline constexpr SocketFd kInvalidSock = INVALID_SOCKET;
using SSizeCompat = std::ptrdiff_t;
using SockLenCompat = int;
inline void EnsureDnsWinsock() {
	static const bool ok = [] {
		WSADATA wsa{};
		return ::WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
	}();
	(void)ok;
}
inline void CloseSock(SocketFd fd) {
	if (fd != INVALID_SOCKET) {
		::closesocket(fd);
	}
}
inline int LastSockErr() {
	return ::WSAGetLastError();
}
inline bool IsSockWouldBlock(int e) {
	return e == WSAEWOULDBLOCK || e == WSAEINTR;
}
inline bool IsSockInterrupted(int e) {
	return e == WSAEINTR;
}
inline bool IsSockInProgress(int e) {
	return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS;
}
inline int PollSock(pollfd *pfd, int timeout_ms) {
	return ::WSAPoll(pfd, 1, timeout_ms);
}
inline void SetNonBlocking(SocketFd fd) {
	u_long mode = 1;
	(void)::ioctlsocket(fd, FIONBIO, &mode);
}
inline constexpr int kSendFlags = 0;
#else
using SocketFd = int;
inline constexpr SocketFd kInvalidSock = -1;
using SSizeCompat = ssize_t;
using SockLenCompat = socklen_t;
inline void EnsureDnsWinsock() {}
inline void CloseSock(SocketFd fd) {
	if (fd >= 0) {
		close(fd);
	}
}
inline int LastSockErr() {
	return errno;
}
inline bool IsSockWouldBlock(int e) {
	return e == EINTR || e == EAGAIN || e == EWOULDBLOCK;
}
inline bool IsSockInterrupted(int e) {
	return e == EINTR;
}
inline bool IsSockInProgress(int e) {
	return e == EINPROGRESS;
}
inline int PollSock(pollfd *pfd, int timeout_ms) {
	return poll(pfd, 1, timeout_ms);
}
inline void SetNonBlocking(SocketFd fd) {
	const int flags = fcntl(fd, F_GETFL, 0);
	if (flags >= 0) {
		(void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	}
}
inline constexpr int kSendFlags = MSG_NOSIGNAL;
#endif

struct SocketGuard {
	SocketFd fd = kInvalidSock;
	explicit SocketGuard(SocketFd f = kInvalidSock) : fd(f) {}
	SocketGuard(const SocketGuard &) = delete;
	SocketGuard &operator=(const SocketGuard &) = delete;
	~SocketGuard() {
		CloseSock(fd);
	}
	SocketFd get() const {
		return fd;
	}
};

struct AddrInfoGuard {
	addrinfo *ptr = nullptr;
	explicit AddrInfoGuard(addrinfo *p = nullptr) : ptr(p) {}
	AddrInfoGuard(const AddrInfoGuard &) = delete;
	AddrInfoGuard &operator=(const AddrInfoGuard &) = delete;
	~AddrInfoGuard() {
		if (ptr != nullptr) {
			freeaddrinfo(ptr);
		}
	}
};

bool BuildSockAddr(const DnsNameserver &ns, sockaddr_storage &ss, SockLenCompat &len_out) {
	std::memset(&ss, 0, sizeof(ss));
	in_addr v4{};
	if (inet_pton(AF_INET, ns.host.c_str(), &v4) == 1) {
		auto *a = reinterpret_cast<sockaddr_in *>(&ss);
		a->sin_family = AF_INET;
		a->sin_addr = v4;
		a->sin_port = htons(ns.port);
		len_out = static_cast<SockLenCompat>(sizeof(sockaddr_in));
		return true;
	}
	in6_addr v6{};
	if (inet_pton(AF_INET6, ns.host.c_str(), &v6) == 1) {
		auto *a = reinterpret_cast<sockaddr_in6 *>(&ss);
		a->sin6_family = AF_INET6;
		a->sin6_addr = v6;
		a->sin6_port = htons(ns.port);
		len_out = static_cast<SockLenCompat>(sizeof(sockaddr_in6));
		return true;
	}
	return false;
}

int RemainingTimeoutMs(std::chrono::steady_clock::time_point deadline) {
	const auto now = std::chrono::steady_clock::now();
	if (now >= deadline) {
		return 0;
	}
	const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
	if (ms > std::numeric_limits<int>::max()) {
		return std::numeric_limits<int>::max();
	}
	return static_cast<int>(ms);
}

bool SendAllWithTimeout(SocketFd fd, const uint8_t *buf, size_t len, std::chrono::steady_clock::time_point deadline) {
	size_t sent = 0;
	while (sent < len) {
		const int rem = RemainingTimeoutMs(deadline);
		if (rem <= 0) {
			return false;
		}
		pollfd pfd{fd, POLLOUT, 0};
		const int prc = PollSock(&pfd, rem);
		if (prc <= 0) {
			if (prc < 0 && IsSockInterrupted(LastSockErr())) {
				continue;
			}
			return false;
		}
		const SSizeCompat n =
		    send(fd, reinterpret_cast<const char *>(buf + sent), static_cast<int>(len - sent), kSendFlags);
		if (n < 0) {
			if (IsSockWouldBlock(LastSockErr())) {
				continue;
			}
			return false;
		}
		if (n == 0) {
			return false;
		}
		sent += static_cast<size_t>(n);
	}
	return true;
}

bool RecvAllWithTimeout(SocketFd fd, uint8_t *buf, size_t len, std::chrono::steady_clock::time_point deadline) {
	size_t got = 0;
	while (got < len) {
		const int rem = RemainingTimeoutMs(deadline);
		if (rem <= 0) {
			return false;
		}
		pollfd pfd{fd, POLLIN, 0};
		const int prc = PollSock(&pfd, rem);
		if (prc <= 0) {
			if (prc < 0 && IsSockInterrupted(LastSockErr())) {
				continue;
			}
			return false;
		}
		const SSizeCompat n = recv(fd, reinterpret_cast<char *>(buf + got), static_cast<int>(len - got), 0);
		if (n < 0) {
			if (IsSockWouldBlock(LastSockErr())) {
				continue;
			}
			return false;
		}
		if (n == 0) {
			return false;
		}
		got += static_cast<size_t>(n);
	}
	return true;
}

bool ExchangeUdp(const DnsNameserver &ns, const std::vector<uint8_t> &query, uint16_t expected_tx_id, int timeout_ms,
                 std::vector<uint8_t> &resp_out, std::string &err) {
	EnsureDnsWinsock();
	sockaddr_storage ss{};
	SockLenCompat slen = 0;
	if (!BuildSockAddr(ns, ss, slen)) {
		err = "invalid nameserver IP: " + ns.host;
		return false;
	}
	SocketGuard sock(socket(ss.ss_family, SOCK_DGRAM, 0));
	if (sock.get() == kInvalidSock) {
		err = "failed to create UDP socket";
		return false;
	}
	// Connect UDP socket to target nameserver so kernel filters replies from unexpected peers.
	if (connect(sock.get(), reinterpret_cast<const sockaddr *>(&ss), slen) != 0) {
		err = "UDP connect failed for " + ns.host;
		return false;
	}
	SetNonBlocking(sock.get());

	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(50, timeout_ms));
	if (!SendAllWithTimeout(sock.get(), query.data(), query.size(), deadline)) {
		err = "UDP send failed or timed out";
		return false;
	}

	std::vector<uint8_t> buf(kMaxUdpResponseBytes);
	while (true) {
		const int rem = RemainingTimeoutMs(deadline);
		if (rem <= 0) {
			err = "UDP DNS query timed out";
			return false;
		}
		pollfd pfd{sock.get(), POLLIN, 0};
		const int prc = PollSock(&pfd, rem);
		if (prc < 0) {
			if (IsSockInterrupted(LastSockErr())) {
				continue;
			}
			err = "UDP poll failed";
			return false;
		}
		if (prc == 0) {
			err = "UDP DNS query timed out";
			return false;
		}
		const SSizeCompat n = recv(sock.get(), reinterpret_cast<char *>(buf.data()), static_cast<int>(buf.size()), 0);
		if (n < 0) {
			if (IsSockWouldBlock(LastSockErr())) {
				continue;
			}
			err = "UDP recv failed";
			return false;
		}
		if (static_cast<size_t>(n) < kDnsHeaderLen) {
			continue;
		}
		if (ReadU16Be(buf.data()) != expected_tx_id) {
			continue; // ignore stale/mismatched tx_id
		}
		buf.resize(static_cast<size_t>(n));
		resp_out = std::move(buf);
		return true;
	}
}

bool ExchangeTcp(const DnsNameserver &ns, const std::vector<uint8_t> &query, int timeout_ms,
                 std::vector<uint8_t> &resp_out, std::string &err) {
	EnsureDnsWinsock();
	if (query.size() > 65535) {
		err = "DNS TCP query too large";
		return false;
	}
	sockaddr_storage ss{};
	SockLenCompat slen = 0;
	if (!BuildSockAddr(ns, ss, slen)) {
		err = "invalid nameserver IP: " + ns.host;
		return false;
	}
	SocketGuard sock(socket(ss.ss_family, SOCK_STREAM, 0));
	if (sock.get() == kInvalidSock) {
		err = "failed to create TCP socket";
		return false;
	}
	SetNonBlocking(sock.get());

	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(50, timeout_ms));
	int crc = connect(sock.get(), reinterpret_cast<const sockaddr *>(&ss), slen);
	if (crc != 0) {
		if (!IsSockInProgress(LastSockErr())) {
			err = "TCP connect failed for " + ns.host;
			return false;
		}
		while (true) {
			const int rem = RemainingTimeoutMs(deadline);
			if (rem <= 0) {
				err = "TCP DNS connect timed out";
				return false;
			}
			pollfd pfd{sock.get(), POLLOUT, 0};
			const int prc = PollSock(&pfd, rem);
			if (prc < 0) {
				if (IsSockInterrupted(LastSockErr())) {
					continue;
				}
				err = "TCP connect poll failed";
				return false;
			}
			if (prc == 0) {
				err = "TCP DNS connect timed out";
				return false;
			}
			int so_err = 0;
			SockLenCompat so_len = static_cast<SockLenCompat>(sizeof(so_err));
			if (getsockopt(sock.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&so_err), &so_len) != 0 ||
			    so_err != 0) {
				err = "TCP DNS connect error";
				return false;
			}
			break;
		}
	}

	std::vector<uint8_t> framed;
	framed.reserve(2 + query.size());
	WriteU16Be(framed, static_cast<uint16_t>(query.size()));
	framed.insert(framed.end(), query.begin(), query.end());
	if (!SendAllWithTimeout(sock.get(), framed.data(), framed.size(), deadline)) {
		err = "TCP DNS send failed or timed out";
		return false;
	}

	uint8_t len_hdr[2] = {0, 0};
	if (!RecvAllWithTimeout(sock.get(), len_hdr, 2, deadline)) {
		err = "TCP DNS response length read failed";
		return false;
	}
	const size_t rlen = ReadU16Be(len_hdr);
	if (rlen < kDnsHeaderLen || rlen > kMaxTcpResponseBytes) {
		err = "invalid TCP DNS response length";
		return false;
	}
	std::vector<uint8_t> buf(rlen);
	if (!RecvAllWithTimeout(sock.get(), buf.data(), rlen, deadline)) {
		err = "TCP DNS response body read failed";
		return false;
	}
	resp_out = std::move(buf);
	return true;
}

bool ParseHeaderAndSkipQuestions(const uint8_t *pkt, size_t pkt_len, uint16_t expected_tx_id, uint16_t &ancount_out,
                                  size_t &answer_offset_out, bool &nxdomain_out, bool *truncated_out,
                                  std::string &err) {
	nxdomain_out = false;
	ancount_out = 0;
	answer_offset_out = 0;
	if (truncated_out != nullptr) {
		*truncated_out = false;
	}
	if (pkt == nullptr || pkt_len < kDnsHeaderLen) {
		err = "DNS packet shorter than 12-byte header";
		return false;
	}
	const uint16_t tx_id = ReadU16Be(pkt);
	if (tx_id != expected_tx_id) {
		err = "DNS transaction ID mismatch";
		return false;
	}
	const uint16_t flags = ReadU16Be(pkt + 2);
	if ((flags & 0x8000U) == 0) {
		err = "DNS packet is not a response";
		return false;
	}
	if (truncated_out != nullptr && (flags & 0x0200U) != 0) {
		*truncated_out = true;
	}
	const uint16_t rcode = static_cast<uint16_t>(flags & 0x000FU);
	if (rcode == 3) {
		nxdomain_out = true;
		return true;
	}
	if (rcode != 0) {
		err = "DNS error rcode=" + std::to_string(rcode);
		return false;
	}

	const uint16_t qdcount = ReadU16Be(pkt + 4);
	ancount_out = ReadU16Be(pkt + 6);
	size_t pos = kDnsHeaderLen;
	for (uint16_t i = 0; i < qdcount; ++i) {
		std::string qname;
		size_t next = 0;
		if (!DecodeDnsName(pkt, pkt_len, pos, qname, next, err)) {
			return false;
		}
		if (next + 4 > pkt_len) {
			err = "truncated DNS question section";
			return false;
		}
		pos = next + 4;
	}
	answer_offset_out = pos;
	return true;
}

uint32_t ClampPositiveTtl(uint32_t ttl_seconds) {
	return std::clamp(ttl_seconds, CachingDnsResolver::kMinPositiveTtlSec, CachingDnsResolver::kMaxPositiveTtlSec);
}

} // namespace

bool BuildDnsQueryPacket(const std::string &fqdn, uint16_t qtype, uint16_t tx_id, std::vector<uint8_t> &out,
                         std::string &err) {
	out.clear();
	err.clear();

	std::string clean = fqdn;
	if (!clean.empty() && clean.back() == '.') {
		clean.pop_back();
	}
	if (clean.empty() || clean.size() > 253) {
		err = "invalid DNS query name length";
		return false;
	}

	out.reserve(kDnsHeaderLen + clean.size() + 6);
	WriteU16Be(out, tx_id);
	WriteU16Be(out, 0x0100U); // RD=1 standard recursive query
	WriteU16Be(out, 1);       // QDCOUNT=1
	WriteU16Be(out, 0);       // ANCOUNT=0
	WriteU16Be(out, 0);       // NSCOUNT=0
	WriteU16Be(out, 0);       // ARCOUNT=0

	size_t start = 0;
	while (start < clean.size()) {
		size_t dot = clean.find('.', start);
		if (dot == std::string::npos) {
			dot = clean.size();
		}
		const size_t len = dot - start;
		if (len == 0 || len > 63) {
			err = "invalid DNS label length in query name";
			out.clear();
			return false;
		}
		out.push_back(static_cast<uint8_t>(len));
		for (size_t i = start; i < dot; ++i) {
			const unsigned char ch = static_cast<unsigned char>(clean[i]);
			if (ch <= 0x20 || ch >= 0x7F) {
				err = "invalid control/whitespace byte in DNS query name";
				out.clear();
				return false;
			}
			out.push_back(static_cast<uint8_t>(ToLowerAscii(clean[i])));
		}
		start = dot + 1;
	}
	out.push_back(0);
	WriteU16Be(out, qtype);
	WriteU16Be(out, kDnsClassIn);
	return true;
}

bool DecodeDnsName(const uint8_t *pkt, size_t pkt_len, size_t offset, std::string &name_out, size_t &next_offset_out,
                   std::string &err) {
	name_out.clear();
	next_offset_out = 0;
	err.clear();

	if (pkt == nullptr || offset >= pkt_len) {
		err = "DNS name offset out of bounds";
		return false;
	}

	size_t pos = offset;
	bool jumped = false;
	int jumps = 0;
	size_t total_len = 0;

	while (true) {
		if (pos >= pkt_len) {
			err = "truncated DNS name";
			return false;
		}
		const uint8_t len = pkt[pos];
		if (len == 0) {
			if (!jumped) {
				next_offset_out = pos + 1;
			}
			return true;
		}
		const uint8_t type_bits = static_cast<uint8_t>(len & 0xC0U);
		if (type_bits == 0xC0U) {
			if (pos + 1 >= pkt_len) {
				err = "truncated DNS compression pointer";
				return false;
			}
			if (++jumps > kMaxCompressionJumps) {
				err = "DNS compression pointer loop detected";
				return false;
			}
			const size_t ptr = (static_cast<size_t>(len & 0x3FU) << 8) | static_cast<size_t>(pkt[pos + 1]);
			if (ptr >= pkt_len || ptr == pos) {
				err = "DNS compression pointer out of bounds or self-referential";
				return false;
			}
			if (!jumped) {
				next_offset_out = pos + 2;
				jumped = true;
			}
			pos = ptr;
			continue;
		}
		if (type_bits != 0) {
			err = "unsupported/reserved DNS label type";
			return false;
		}
		if (pos + 1 + len > pkt_len) {
			err = "truncated DNS label";
			return false;
		}
		const size_t add_len = len + (name_out.empty() ? 0 : 1);
		total_len += add_len;
		if (total_len > kMaxDnsNameLen) {
			err = "DNS name exceeds 255 bytes";
			return false;
		}
		if (!name_out.empty()) {
			name_out.push_back('.');
		}
		for (size_t i = 0; i < len; ++i) {
			name_out.push_back(ToLowerAscii(static_cast<char>(pkt[pos + 1 + i])));
		}
		pos += 1 + len;
	}
}

bool ParseDnsSrvResponse(const uint8_t *pkt, size_t pkt_len, uint16_t expected_tx_id, DnsSrvResult &out,
                         std::string &err, bool *truncated_out) {
	out = DnsSrvResult{};
	err.clear();

	uint16_t ancount = 0;
	size_t pos = 0;
	bool nxdomain = false;
	if (!ParseHeaderAndSkipQuestions(pkt, pkt_len, expected_tx_id, ancount, pos, nxdomain, truncated_out, err)) {
		return false;
	}
	if (nxdomain) {
		out.nxdomain = true;
		return true;
	}

	uint32_t min_ttl = std::numeric_limits<uint32_t>::max();
	for (uint16_t i = 0; i < ancount; ++i) {
		std::string rr_name;
		size_t next = 0;
		if (!DecodeDnsName(pkt, pkt_len, pos, rr_name, next, err)) {
			return false;
		}
		if (next + 10 > pkt_len) {
			err = "truncated DNS SRV RR header";
			return false;
		}
		const uint16_t rr_type = ReadU16Be(pkt + next);
		const uint16_t rr_class = ReadU16Be(pkt + next + 2);
		const uint32_t rr_ttl = ReadU32Be(pkt + next + 4);
		const uint16_t rdlen = ReadU16Be(pkt + next + 8);
		const size_t rdata_start = next + 10;
		if (rdata_start + rdlen > pkt_len) {
			err = "truncated DNS SRV RDATA";
			return false;
		}
		const size_t rdata_end = rdata_start + rdlen;

		if (rr_type == kDnsTypeSrv && rr_class == kDnsClassIn) {
			if (rdlen < 7) {
				err = "malformed DNS SRV RDATA shorter than 7 bytes";
				return false;
			}
			DnsSrvRecord rec;
			rec.priority = ReadU16Be(pkt + rdata_start);
			rec.weight = ReadU16Be(pkt + rdata_start + 2);
			rec.port = ReadU16Be(pkt + rdata_start + 4);
			size_t target_end = 0;
			if (!DecodeDnsName(pkt, pkt_len, rdata_start + 6, rec.target, target_end, err)) {
				return false;
			}
			if (target_end != rdata_end) {
				err = "malformed DNS SRV target trailing bytes";
				return false;
			}
			if (!rec.target.empty() && rec.target != ".") {
				min_ttl = std::min(min_ttl, rr_ttl);
				out.records.push_back(std::move(rec));
			}
		}
		pos = rdata_end;
	}

	std::sort(out.records.begin(), out.records.end(), [](const DnsSrvRecord &a, const DnsSrvRecord &b) {
		if (a.priority != b.priority) {
			return a.priority < b.priority;
		}
		if (a.weight != b.weight) {
			return a.weight > b.weight;
		}
		if (a.target != b.target) {
			return a.target < b.target;
		}
		return a.port < b.port;
	});
	if (!out.records.empty()) {
		out.found = true;
		out.ttl_seconds = (min_ttl == std::numeric_limits<uint32_t>::max()) ? 60 : min_ttl;
	}
	return true;
}

bool ParseDnsTxtResponse(const uint8_t *pkt, size_t pkt_len, uint16_t expected_tx_id, DnsTxtResult &out,
                         std::string &err, bool *truncated_out) {
	out = DnsTxtResult{};
	err.clear();

	uint16_t ancount = 0;
	size_t pos = 0;
	bool nxdomain = false;
	if (!ParseHeaderAndSkipQuestions(pkt, pkt_len, expected_tx_id, ancount, pos, nxdomain, truncated_out, err)) {
		return false;
	}
	if (nxdomain) {
		out.nxdomain = true;
		return true;
	}

	uint32_t min_ttl = std::numeric_limits<uint32_t>::max();
	for (uint16_t i = 0; i < ancount; ++i) {
		std::string rr_name;
		size_t next = 0;
		if (!DecodeDnsName(pkt, pkt_len, pos, rr_name, next, err)) {
			return false;
		}
		if (next + 10 > pkt_len) {
			err = "truncated DNS TXT RR header";
			return false;
		}
		const uint16_t rr_type = ReadU16Be(pkt + next);
		const uint16_t rr_class = ReadU16Be(pkt + next + 2);
		const uint32_t rr_ttl = ReadU32Be(pkt + next + 4);
		const uint16_t rdlen = ReadU16Be(pkt + next + 8);
		const size_t rdata_start = next + 10;
		if (rdata_start + rdlen > pkt_len) {
			err = "truncated DNS TXT RDATA";
			return false;
		}
		const size_t rdata_end = rdata_start + rdlen;

		if (rr_type == kDnsTypeTxt && rr_class == kDnsClassIn) {
			std::string value;
			size_t p = rdata_start;
			while (p < rdata_end) {
				const uint8_t slen = pkt[p++];
				if (p + slen > rdata_end) {
					err = "truncated DNS TXT character-string";
					return false;
				}
				value.append(reinterpret_cast<const char *>(pkt + p), slen);
				p += slen;
			}
			min_ttl = std::min(min_ttl, rr_ttl);
			out.records.push_back(std::move(value));
		}
		pos = rdata_end;
	}

	if (!out.records.empty()) {
		out.found = true;
		out.ttl_seconds = (min_ttl == std::numeric_limits<uint32_t>::max()) ? 60 : min_ttl;
	}
	return true;
}

std::vector<DnsNameserver> ParseResolvConfContent(const std::string &content) {
	std::vector<DnsNameserver> out;
	std::istringstream iss(content);
	std::string line;
	while (std::getline(iss, line)) {
		const size_t hash_pos = line.find_first_of("#;");
		if (hash_pos != std::string::npos) {
			line.resize(hash_pos);
		}
		std::istringstream ls(line);
		std::string keyword;
		std::string addr;
		if (!(ls >> keyword >> addr)) {
			continue;
		}
		if (keyword != "nameserver") {
			continue;
		}
		if (IsValidIpLiteral(addr)) {
			out.push_back(DnsNameserver{addr, 53});
		}
	}
	return out;
}

SystemDnsResolver::SystemDnsResolver(std::vector<DnsNameserver> custom_nameservers, int timeout_ms)
    : custom_nameservers_(std::move(custom_nameservers)), timeout_ms_(timeout_ms) {
}

std::vector<DnsNameserver> SystemDnsResolver::ReadSystemNameservers() {
#ifdef _WIN32
	EnsureDnsWinsock();
	ULONG buflen = 16384;
	std::vector<uint8_t> buf(buflen);
	auto *addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data());
	ULONG rc = ::GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &buflen);
	if (rc == ERROR_BUFFER_OVERFLOW) {
		buf.resize(buflen);
		addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data());
		rc = ::GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &buflen);
	}
	if (rc != NO_ERROR) {
		return {};
	}
	std::vector<DnsNameserver> out;
	std::unordered_set<std::string> seen;
	for (auto *aa = addrs; aa != nullptr; aa = aa->Next) {
		for (auto *dns = aa->FirstDnsServerAddress; dns != nullptr; dns = dns->Next) {
			if (!dns->Address.lpSockaddr) {
				continue;
			}
			char ipbuf[INET6_ADDRSTRLEN] = {};
			const auto fam = dns->Address.lpSockaddr->sa_family;
			if (fam == AF_INET) {
				const auto *a = reinterpret_cast<const sockaddr_in *>(dns->Address.lpSockaddr);
				if (inet_ntop(AF_INET, &a->sin_addr, ipbuf, sizeof(ipbuf)) != nullptr) {
					std::string s(ipbuf);
					if (seen.insert(s).second) {
						out.push_back({std::move(s), 53});
					}
				}
			} else if (fam == AF_INET6) {
				const auto *a = reinterpret_cast<const sockaddr_in6 *>(dns->Address.lpSockaddr);
				if (inet_ntop(AF_INET6, &a->sin6_addr, ipbuf, sizeof(ipbuf)) != nullptr) {
					std::string s(ipbuf);
					// Skip Windows legacy site-local placeholder DNS addresses (fec0:0:0:ffff::*)
					if (s.rfind("fec0:0:0:ffff:", 0) == 0) {
						continue;
					}
					if (seen.insert(s).second) {
						out.push_back({std::move(s), 53});
					}
				}
			}
		}
	}
	return out;
#else
	std::ifstream f("/etc/resolv.conf");
	if (!f.is_open()) {
		return {};
	}
	std::ostringstream oss;
	oss << f.rdbuf();
	return ParseResolvConfContent(oss.str());
#endif
}

DnsHostResult SystemDnsResolver::ResolveHost(const std::string &fqdn) {
	EnsureDnsWinsock();
	DnsHostResult result;
	const std::string clean = NormalizeCacheKey(fqdn);
	if (clean.empty() || clean.size() > 253) {
		result.error = "invalid hostname";
		return result;
	}

	addrinfo hints{};
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	addrinfo *raw_res = nullptr;
	const int rc = getaddrinfo(clean.c_str(), nullptr, &hints, &raw_res);
	AddrInfoGuard guard(raw_res);
	if (rc != 0) {
		if (rc == EAI_NONAME) {
			result.nxdomain = true;
		}
		result.error = gai_strerror(rc);
		return result;
	}

	std::unordered_set<std::string> seen;
	for (addrinfo *p = raw_res; p != nullptr; p = p->ai_next) {
		char buf[INET6_ADDRSTRLEN] = {};
		if (p->ai_family == AF_INET) {
			const auto *a = reinterpret_cast<const sockaddr_in *>(p->ai_addr);
			if (inet_ntop(AF_INET, &a->sin_addr, buf, sizeof(buf)) != nullptr) {
				std::string s(buf);
				if (seen.insert(s).second) {
					result.addresses.push_back(std::move(s));
				}
			}
		} else if (p->ai_family == AF_INET6) {
			const auto *a = reinterpret_cast<const sockaddr_in6 *>(p->ai_addr);
			if (inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof(buf)) != nullptr) {
				std::string s(buf);
				if (seen.insert(s).second) {
					result.addresses.push_back(std::move(s));
				}
			}
		}
	}
	if (!result.addresses.empty()) {
		result.found = true;
		result.ttl_seconds = 60;
	}
	return result;
}

DnsSrvResult SystemDnsResolver::ResolveSrv(const std::string &service_fqdn) {
	DnsSrvResult result;
	const auto servers = custom_nameservers_.empty() ? ReadSystemNameservers() : custom_nameservers_;
	if (servers.empty()) {
		result.error = "no DNS nameservers configured";
		return result;
	}

	const uint16_t tx_id = NextTxId();
	std::vector<uint8_t> query;
	if (!BuildDnsQueryPacket(service_fqdn, kDnsTypeSrv, tx_id, query, result.error)) {
		return result;
	}

	std::string last_err;
	for (const auto &ns : servers) {
		std::vector<uint8_t> resp;
		std::string err;
		if (!ExchangeUdp(ns, query, tx_id, timeout_ms_, resp, err)) {
			last_err = err;
			continue;
		}
		bool truncated = false;
		DnsSrvResult parsed;
		if (!ParseDnsSrvResponse(resp.data(), resp.size(), tx_id, parsed, err, &truncated)) {
			if (!truncated) {
				last_err = err;
				continue;
			}
		}
		if (truncated) {
			std::vector<uint8_t> tcp_resp;
			if (ExchangeTcp(ns, query, timeout_ms_, tcp_resp, err)) {
				DnsSrvResult tcp_parsed;
				if (ParseDnsSrvResponse(tcp_resp.data(), tcp_resp.size(), tx_id, tcp_parsed, err)) {
					return tcp_parsed;
				}
			}
			last_err = err;
			continue;
		}
		return parsed;
	}
	result.error = last_err.empty() ? "DNS SRV lookup failed" : last_err;
	return result;
}

DnsTxtResult SystemDnsResolver::ResolveTxt(const std::string &fqdn) {
	DnsTxtResult result;
	const auto servers = custom_nameservers_.empty() ? ReadSystemNameservers() : custom_nameservers_;
	if (servers.empty()) {
		result.error = "no DNS nameservers configured";
		return result;
	}

	const uint16_t tx_id = NextTxId();
	std::vector<uint8_t> query;
	if (!BuildDnsQueryPacket(fqdn, kDnsTypeTxt, tx_id, query, result.error)) {
		return result;
	}

	std::string last_err;
	for (const auto &ns : servers) {
		std::vector<uint8_t> resp;
		std::string err;
		if (!ExchangeUdp(ns, query, tx_id, timeout_ms_, resp, err)) {
			last_err = err;
			continue;
		}
		bool truncated = false;
		DnsTxtResult parsed;
		if (!ParseDnsTxtResponse(resp.data(), resp.size(), tx_id, parsed, err, &truncated)) {
			if (!truncated) {
				last_err = err;
				continue;
			}
		}
		if (truncated) {
			std::vector<uint8_t> tcp_resp;
			if (ExchangeTcp(ns, query, timeout_ms_, tcp_resp, err)) {
				DnsTxtResult tcp_parsed;
				if (ParseDnsTxtResponse(tcp_resp.data(), tcp_resp.size(), tx_id, tcp_parsed, err)) {
					return tcp_parsed;
				}
			}
			last_err = err;
			continue;
		}
		return parsed;
	}
	result.error = last_err.empty() ? "DNS TXT lookup failed" : last_err;
	return result;
}

CachingDnsResolver::CachingDnsResolver(std::shared_ptr<IDnsResolver> inner, ClockFn clock)
    : inner_(std::move(inner)), clock_(std::move(clock)) {
}

DnsHostResult CachingDnsResolver::ResolveHost(const std::string &fqdn) {
	const std::string key = NormalizeCacheKey(fqdn);
	const auto now = clock_();
	{
		std::lock_guard<std::mutex> lock(mutex_);
		auto it = host_cache_.find(key);
		if (it != host_cache_.end() && now < it->second.expires_at) {
			return it->second.value;
		}
	}
	DnsHostResult res = inner_->ResolveHost(key);
	if (res.found || res.nxdomain) {
		const uint32_t ttl = res.found ? ClampPositiveTtl(res.ttl_seconds) : kNegativeTtlSec;
		std::lock_guard<std::mutex> lock(mutex_);
		host_cache_[key] = CacheEntry<DnsHostResult>{res, clock_() + std::chrono::seconds(ttl)};
	}
	return res;
}

DnsSrvResult CachingDnsResolver::ResolveSrv(const std::string &service_fqdn) {
	const std::string key = NormalizeCacheKey(service_fqdn);
	const auto now = clock_();
	{
		std::lock_guard<std::mutex> lock(mutex_);
		auto it = srv_cache_.find(key);
		if (it != srv_cache_.end() && now < it->second.expires_at) {
			return it->second.value;
		}
	}
	DnsSrvResult res = inner_->ResolveSrv(key);
	if (res.found || res.nxdomain) {
		const uint32_t ttl = res.found ? ClampPositiveTtl(res.ttl_seconds) : kNegativeTtlSec;
		std::lock_guard<std::mutex> lock(mutex_);
		srv_cache_[key] = CacheEntry<DnsSrvResult>{res, clock_() + std::chrono::seconds(ttl)};
	}
	return res;
}

DnsTxtResult CachingDnsResolver::ResolveTxt(const std::string &fqdn) {
	const std::string key = NormalizeCacheKey(fqdn);
	const auto now = clock_();
	{
		std::lock_guard<std::mutex> lock(mutex_);
		auto it = txt_cache_.find(key);
		if (it != txt_cache_.end() && now < it->second.expires_at) {
			return it->second.value;
		}
	}
	DnsTxtResult res = inner_->ResolveTxt(key);
	if (res.found || res.nxdomain) {
		const uint32_t ttl = res.found ? ClampPositiveTtl(res.ttl_seconds) : kNegativeTtlSec;
		std::lock_guard<std::mutex> lock(mutex_);
		txt_cache_[key] = CacheEntry<DnsTxtResult>{res, clock_() + std::chrono::seconds(ttl)};
	}
	return res;
}

void CachingDnsResolver::Invalidate(const std::string &fqdn) {
	const std::string key = NormalizeCacheKey(fqdn);
	std::lock_guard<std::mutex> lock(mutex_);
	host_cache_.erase(key);
	srv_cache_.erase(key);
	txt_cache_.erase(key);
}

void CachingDnsResolver::Clear() {
	std::lock_guard<std::mutex> lock(mutex_);
	host_cache_.clear();
	srv_cache_.clear();
	txt_cache_.clear();
}

} // namespace quack_mesh
