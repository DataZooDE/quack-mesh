#include "quack_mesh/mdns_sd.hpp"

namespace quack_mesh {

bool BuildMdnsQueryPacket(const std::string &, uint16_t, std::vector<uint8_t> &, std::string &err) {
	err = "not implemented";
	return false;
}

bool BuildMdnsAnnouncementPacket(const MdnsConfig &, uint32_t, std::vector<uint8_t> &, std::string &err) {
	err = "not implemented";
	return false;
}

bool ParseMdnsPacket(const uint8_t *, size_t, std::vector<std::pair<std::string, uint16_t>> &,
                     std::vector<MdnsPeerRecord> &, std::vector<std::string> &, std::string &err) {
	err = "not implemented";
	return false;
}

MdnsService::MdnsService(MdnsConfig config, ClockFn clock) : config_(std::move(config)), clock_(std::move(clock)) {
}

MdnsService::~MdnsService() {
	Stop();
}

bool MdnsService::Start(std::string &err) {
	err = "not implemented";
	return false;
}

void MdnsService::Stop() {
}

bool MdnsService::IsRunning() const {
	return false;
}

uint16_t MdnsService::BoundPort() const {
	return 0;
}

void MdnsService::SetLoopbackPeerPorts(std::vector<uint16_t>) {
}

std::vector<MdnsPeerRecord> MdnsService::Browse(int) {
	return {};
}

bool MdnsService::ResolvePeer(const std::string &, MdnsPeerRecord &, int) {
	return false;
}

std::vector<MdnsPeerRecord> MdnsService::CachedPeers() const {
	return {};
}

bool MdnsService::IngestPacket(const uint8_t *, size_t) {
	return false;
}

std::string MdnsService::DetectLocalIpv4() {
	return "";
}

} // namespace quack_mesh
