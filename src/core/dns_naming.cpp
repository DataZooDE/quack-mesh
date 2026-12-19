#include "quack_mesh/dns_naming.hpp"

namespace quack_mesh {

bool IsValidDnsLabel(const std::string &) {
	return false;
}

bool NormalizeDnsDomain(const std::string &, std::string &, std::string &err) {
	err = "not implemented";
	return false;
}

bool BuildDnsFqdnForNode(const std::string &, const std::string &, std::string &, std::string &err) {
	err = "not implemented";
	return false;
}

bool DnsNodeIdFromFqdn(const std::string &, const std::string &, std::string &, std::string &err) {
	err = "not implemented";
	return false;
}

bool ParseDnsTxtPubkeyRecord(const std::string &, std::string &, std::string &err) {
	err = "not implemented";
	return false;
}

std::string BuildDnsPeerUri(const std::string &, uint16_t) {
	return "";
}

} // namespace quack_mesh
