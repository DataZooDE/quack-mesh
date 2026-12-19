#include "quack_mesh/dns_naming.hpp"
#include "quack_mesh/crypto_ed25519.hpp"

#include <algorithm>
#include <cctype>
#include <vector>

namespace quack_mesh {

namespace {

char ToLowerAscii(char c) {
	if (c >= 'A' && c <= 'Z') {
		return static_cast<char>(c - 'A' + 'a');
	}
	return c;
}

bool IsAllDigits(const std::string &s) {
	return !s.empty() && std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
}

bool IsValidBase64UrlChars(const std::string &s) {
	return std::all_of(s.begin(), s.end(), [](char c) {
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
	});
}

} // namespace

bool IsValidDnsLabel(const std::string &label) {
	if (label.empty() || label.size() > 63) {
		return false;
	}
	if (label.front() == '-' || label.back() == '-') {
		return false;
	}
	for (char c : label) {
		const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
		if (!ok) {
			return false;
		}
	}
	return true;
}

bool NormalizeDnsDomain(const std::string &domain, std::string &out, std::string &err) {
	out.clear();
	err.clear();
	if (domain.empty()) {
		err = "DNS domain must not be empty";
		return false;
	}

	size_t begin = 0;
	size_t end = domain.size();
	if (domain.front() == '.') {
		++begin;
	}
	if (end > begin && domain[end - 1] == '.') {
		--end;
	}
	if (begin >= end) {
		err = "DNS domain must not be empty";
		return false;
	}

	const size_t len = end - begin;
	if (len > 253) {
		err = "DNS domain exceeds 253 characters";
		return false;
	}

	std::string normalized;
	normalized.reserve(len);
	std::vector<std::string> labels;
	size_t label_start = begin;
	for (size_t i = begin; i <= end; ++i) {
		if (i == end || domain[i] == '.') {
			const size_t label_len = i - label_start;
			if (label_len == 0) {
				err = "DNS domain contains an empty label";
				return false;
			}
			std::string label;
			label.reserve(label_len);
			for (size_t j = label_start; j < i; ++j) {
				label.push_back(ToLowerAscii(domain[j]));
			}
			if (!IsValidDnsLabel(label)) {
				err = "invalid RFC 1123 DNS label in domain: " + label;
				return false;
			}
			labels.push_back(std::move(label));
			label_start = i + 1;
		}
	}

	if (labels.size() < 2) {
		err = "DNS domain must contain at least two labels";
		return false;
	}
	// RFC 1123 / ICANN rule: TLD must not be all-numeric (also rejects IPv4 dotted-quad literals).
	if (IsAllDigits(labels.back())) {
		err = "DNS domain must not be an IP address literal";
		return false;
	}

	for (size_t i = 0; i < labels.size(); ++i) {
		if (i > 0) {
			normalized.push_back('.');
		}
		normalized += labels[i];
	}
	out = std::move(normalized);
	return true;
}

bool BuildDnsFqdnForNode(const std::string &node_id, const std::string &dns_domain, std::string &fqdn_out,
                         std::string &err) {
	fqdn_out.clear();
	err.clear();

	std::string norm_domain;
	if (!NormalizeDnsDomain(dns_domain, norm_domain, err)) {
		return false;
	}
	if (!IsValidDnsLabel(node_id)) {
		err = "node_id is not a valid exact RFC 1123 DNS label (underscores and special chars rejected): " + node_id;
		return false;
	}

	std::string lower_node;
	lower_node.reserve(node_id.size());
	for (char c : node_id) {
		lower_node.push_back(ToLowerAscii(c));
	}
	if (lower_node.size() + 1 + norm_domain.size() > 253) {
		err = "combined FQDN exceeds 253 characters";
		return false;
	}
	fqdn_out = lower_node + "." + norm_domain;
	return true;
}

bool DnsNodeIdFromFqdn(const std::string &fqdn, const std::string &dns_domain, std::string &node_id_out,
                       std::string &err) {
	node_id_out.clear();
	err.clear();

	std::string norm_domain;
	if (!NormalizeDnsDomain(dns_domain, norm_domain, err)) {
		return false;
	}

	std::string norm_fqdn = fqdn;
	if (!norm_fqdn.empty() && norm_fqdn.back() == '.') {
		norm_fqdn.pop_back();
	}
	if (norm_fqdn.empty() || norm_fqdn.size() > 253) {
		err = "invalid FQDN length";
		return false;
	}
	for (char &c : norm_fqdn) {
		c = ToLowerAscii(c);
	}

	const std::string suffix = "." + norm_domain;
	if (norm_fqdn.size() <= suffix.size()) {
		err = "FQDN does not belong to DNS domain: " + fqdn;
		return false;
	}
	if (norm_fqdn.compare(norm_fqdn.size() - suffix.size(), suffix.size(), suffix) != 0) {
		err = "FQDN domain mismatch: " + fqdn;
		return false;
	}

	const std::string prefix = norm_fqdn.substr(0, norm_fqdn.size() - suffix.size());
	if (!IsValidDnsLabel(prefix)) {
		err = "FQDN prefix is not a single exact RFC 1123 label: " + prefix;
		return false;
	}

	node_id_out = prefix;
	return true;
}

bool ParseDnsTxtPubkeyRecord(const std::string &txt, std::string &pubkey_b64url_out, std::string &err) {
	pubkey_b64url_out.clear();
	err.clear();

	static constexpr const char *kPrefix = "v=1;pk=";
	static constexpr size_t kPrefixLen = 7;
	static constexpr size_t kExpectedB64Len = 43; // unpadded base64url of 32 bytes

	if (txt.size() != kPrefixLen + kExpectedB64Len || txt.compare(0, kPrefixLen, kPrefix) != 0) {
		err = "TXT record must match exact format 'v=1;pk=<43-char-base64url>'";
		return false;
	}

	const std::string pk = txt.substr(kPrefixLen);
	if (!IsValidBase64UrlChars(pk)) {
		err = "TXT pubkey contains invalid base64url characters";
		return false;
	}

	std::vector<uint8_t> raw;
	if (!Base64UrlDecode(pk, raw) || raw.size() != kEd25519PublicKeyBytes) {
		err = "TXT pubkey must decode to exactly 32 Ed25519 bytes";
		return false;
	}
	if (Base64UrlEncode(raw) != pk) {
		err = "TXT pubkey is not canonical unpadded base64url";
		return false;
	}

	pubkey_b64url_out = pk;
	return true;
}

std::string BuildDnsPeerUri(const std::string &fqdn, uint16_t port) {
	return "quack:" + fqdn + ":" + std::to_string(port);
}

} // namespace quack_mesh
