#include "quack_mesh/tunnel_spec.hpp"
#include "quack_mesh/dns_naming.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <unordered_set>

namespace quack_mesh {

namespace {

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

std::string TrimAscii(const std::string &s) {
	size_t b = 0;
	while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) {
		++b;
	}
	size_t e = s.size();
	while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) {
		--e;
	}
	return s.substr(b, e - b);
}

bool HasWhitespaceOrControl(const std::string &s) {
	return std::any_of(s.begin(), s.end(), [](char c) {
		const unsigned char u = static_cast<unsigned char>(c);
		return u <= 0x20 || u == 0x7F;
	});
}

bool ParseStrictPort(const std::string &s, uint16_t &out_port) {
	if (s.empty() || s.size() > 5) {
		return false;
	}
	uint32_t val = 0;
	for (char c : s) {
		if (c < '0' || c > '9') {
			return false;
		}
		val = val * 10 + static_cast<uint32_t>(c - '0');
	}
	if (val < 1 || val > 65535) {
		return false;
	}
	out_port = static_cast<uint16_t>(val);
	return true;
}

struct SocketGuard {
	int fd = -1;
	explicit SocketGuard(int f) : fd(f) {}
	SocketGuard(const SocketGuard &) = delete;
	SocketGuard &operator=(const SocketGuard &) = delete;
	~SocketGuard() {
		if (fd >= 0) {
			close(fd);
		}
	}
};

} // namespace

bool ParseQuackHostPort(const std::string &uri, std::string &out_host, uint16_t &out_port, std::string &err) {
	out_host.clear();
	out_port = 0;
	err.clear();

	static constexpr const char *kScheme = "quack:";
	static constexpr size_t kSchemeLen = 6;
	if (uri.size() <= kSchemeLen || uri.compare(0, kSchemeLen, kScheme) != 0) {
		err = "URI must start with 'quack:'";
		return false;
	}
	if (HasWhitespaceOrControl(uri)) {
		err = "URI must not contain whitespace or control characters";
		return false;
	}

	const std::string rest = uri.substr(kSchemeLen);
	if (rest.front() == '[') {
		const size_t rb = rest.find(']');
		if (rb == std::string::npos || rb == 1) {
			err = "malformed bracketed IPv6 host in URI";
			return false;
		}
		if (rb + 2 >= rest.size() || rest[rb + 1] != ':') {
			err = "missing port after bracketed IPv6 host in URI";
			return false;
		}
		const std::string host = rest.substr(1, rb - 1);
		const std::string port_str = rest.substr(rb + 2);
		uint16_t port = 0;
		if (!ParseStrictPort(port_str, port)) {
			err = "invalid port in URI (must be 1..65535)";
			return false;
		}
		out_host = host;
		out_port = port;
		return true;
	}

	const size_t colon = rest.rfind(':');
	if (colon == std::string::npos || colon == 0 || colon + 1 >= rest.size()) {
		err = "URI must be formatted as quack:<host>:<port>";
		return false;
	}
	const std::string host = rest.substr(0, colon);
	const std::string port_str = rest.substr(colon + 1);
	if (host.find_first_of(":[]/") != std::string::npos) {
		err = "invalid host characters in URI (bracket IPv6 literals)";
		return false;
	}
	uint16_t port = 0;
	if (!ParseStrictPort(port_str, port)) {
		err = "invalid port in URI (must be 1..65535)";
		return false;
	}
	out_host = host;
	out_port = port;
	return true;
}

std::string NormalizeTunnelTag(const std::string &tag) {
	std::string trimmed = TrimAscii(tag);
	if (trimmed.empty()) {
		return "";
	}
	std::string lower = ToLowerCopy(trimmed);
	if (lower.compare(0, 4, "tag:") == 0) {
		return lower;
	}
	return "tag:" + lower;
}

bool MatchesTunnelPeerFilter(const TunnelPeerCandidate &peer, const std::string &required_tag,
                             const std::string &self_host, const std::string &self_ip,
                             std::string &out_dial_target) {
	out_dial_target.clear();
	if (!peer.online) {
		return false;
	}
	if (peer.host_name.empty() || HasWhitespaceOrControl(peer.host_name)) {
		return false;
	}
	if (!self_host.empty() && ToLowerCopy(peer.host_name) == ToLowerCopy(self_host)) {
		return false;
	}
	if (!self_ip.empty() && !peer.mesh_ip.empty() && peer.mesh_ip == self_ip) {
		return false;
	}

	const std::string req = NormalizeTunnelTag(required_tag);
	if (!req.empty()) {
		bool matched = false;
		for (const auto &t : peer.tags) {
			if (NormalizeTunnelTag(t) == req) {
				matched = true;
				break;
			}
		}
		if (!matched) {
			return false;
		}
	}

	if (!peer.mesh_ip.empty() && !HasWhitespaceOrControl(peer.mesh_ip)) {
		out_dial_target = peer.mesh_ip;
		return true;
	}
	if (!peer.dns_name.empty() && !HasWhitespaceOrControl(peer.dns_name)) {
		std::string d = peer.dns_name;
		while (!d.empty() && d.back() == '.') {
			d.pop_back();
		}
		if (!d.empty()) {
			out_dial_target = std::move(d);
			return true;
		}
	}
	return false;
}

uint16_t PickEphemeralLoopbackPort() {
	SocketGuard sock(socket(AF_INET, SOCK_STREAM, 0));
	if (sock.fd < 0) {
		return 0;
	}
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	if (bind(sock.fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) != 0) {
		return 0;
	}
	socklen_t len = sizeof(addr);
	if (getsockname(sock.fd, reinterpret_cast<sockaddr *>(&addr), &len) != 0) {
		return 0;
	}
	return ntohs(addr.sin_port);
}

bool ParseMdnsTxtRecord(const std::vector<std::string> &txt_strings, std::string &out_node, std::string &out_pubkey,
                        bool &out_tls, std::string &err) {
	out_node.clear();
	out_pubkey.clear();
	out_tls = false;
	err.clear();

	bool has_v = false;
	bool has_node = false;
	bool has_pk = false;
	bool has_tls = false;

	auto handle_kv = [&](const std::string &entry) -> bool {
		if (entry.empty()) {
			return true;
		}
		const size_t eq = entry.find('=');
		if (eq == std::string::npos || eq == 0) {
			err = "malformed mDNS TXT entry (missing key=value): " + entry;
			return false;
		}
		const std::string key = ToLowerCopy(entry.substr(0, eq));
		const std::string val = entry.substr(eq + 1);
		if (key == "v") {
			if (has_v || val != "1") {
				err = "invalid or duplicate mDNS TXT version";
				return false;
			}
			has_v = true;
		} else if (key == "node") {
			if (has_node || !IsValidDnsLabel(val)) {
				err = "invalid or duplicate mDNS TXT node label: " + val;
				return false;
			}
			out_node = ToLowerCopy(val);
			has_node = true;
		} else if (key == "pk") {
			if (has_pk) {
				err = "duplicate mDNS TXT pk field";
				return false;
			}
			std::string parsed_pk;
			std::string pk_err;
			if (!ParseDnsTxtPubkeyRecord("v=1;pk=" + val, parsed_pk, pk_err)) {
				err = "invalid mDNS TXT pk: " + pk_err;
				return false;
			}
			out_pubkey = std::move(parsed_pk);
			has_pk = true;
		} else if (key == "tls") {
			if (has_tls || (val != "0" && val != "1")) {
				err = "invalid or duplicate mDNS TXT tls field";
				return false;
			}
			out_tls = (val == "1");
			has_tls = true;
		}
		// Unknown keys ignored per RFC 6763 forward compatibility.
		return true;
	};

	for (const auto &raw : txt_strings) {
		size_t start = 0;
		while (start <= raw.size()) {
			size_t semi = raw.find(';', start);
			if (semi == std::string::npos) {
				if (!handle_kv(raw.substr(start))) {
					return false;
				}
				break;
			}
			if (!handle_kv(raw.substr(start, semi - start))) {
				return false;
			}
			start = semi + 1;
		}
	}

	if (!has_v || !has_node || !has_pk) {
		err = "mDNS TXT record missing required v=1, node, or pk field";
		return false;
	}
	return true;
}

} // namespace quack_mesh
