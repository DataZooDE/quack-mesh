#include "quack_mesh/dns_resolver.hpp"

namespace quack_mesh {

bool BuildDnsQueryPacket(const std::string &, uint16_t, uint16_t, std::vector<uint8_t> &, std::string &err) {
	err = "not implemented";
	return false;
}

bool DecodeDnsName(const uint8_t *, size_t, size_t, std::string &, size_t &, std::string &err) {
	err = "not implemented";
	return false;
}

bool ParseDnsSrvResponse(const uint8_t *, size_t, uint16_t, DnsSrvResult &, std::string &err, bool *) {
	err = "not implemented";
	return false;
}

bool ParseDnsTxtResponse(const uint8_t *, size_t, uint16_t, DnsTxtResult &, std::string &err, bool *) {
	err = "not implemented";
	return false;
}

std::vector<DnsNameserver> ParseResolvConfContent(const std::string &) {
	return {};
}

SystemDnsResolver::SystemDnsResolver(std::vector<DnsNameserver> custom_nameservers, int timeout_ms)
    : custom_nameservers_(std::move(custom_nameservers)), timeout_ms_(timeout_ms) {
}

DnsHostResult SystemDnsResolver::ResolveHost(const std::string &) {
	return DnsHostResult{false, false, {}, 0, "not implemented"};
}

DnsSrvResult SystemDnsResolver::ResolveSrv(const std::string &) {
	return DnsSrvResult{false, false, {}, 0, "not implemented"};
}

DnsTxtResult SystemDnsResolver::ResolveTxt(const std::string &) {
	return DnsTxtResult{false, false, {}, 0, "not implemented"};
}

std::vector<DnsNameserver> SystemDnsResolver::ReadSystemNameservers() {
	return {};
}

CachingDnsResolver::CachingDnsResolver(std::shared_ptr<IDnsResolver> inner, ClockFn clock)
    : inner_(std::move(inner)), clock_(std::move(clock)) {
}

DnsHostResult CachingDnsResolver::ResolveHost(const std::string &) {
	return DnsHostResult{false, false, {}, 0, "not implemented"};
}

DnsSrvResult CachingDnsResolver::ResolveSrv(const std::string &) {
	return DnsSrvResult{false, false, {}, 0, "not implemented"};
}

DnsTxtResult CachingDnsResolver::ResolveTxt(const std::string &) {
	return DnsTxtResult{false, false, {}, 0, "not implemented"};
}

void CachingDnsResolver::Invalidate(const std::string &) {
}

void CachingDnsResolver::Clear() {
}

} // namespace quack_mesh
