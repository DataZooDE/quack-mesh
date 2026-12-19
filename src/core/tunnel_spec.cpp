#include "quack_mesh/tunnel_spec.hpp"

namespace quack_mesh {

bool ParseQuackHostPort(const std::string &, std::string &, uint16_t &, std::string &err) {
	err = "not implemented";
	return false;
}

std::string NormalizeTunnelTag(const std::string &) {
	return "";
}

bool MatchesTunnelPeerFilter(const TunnelPeerCandidate &, const std::string &, const std::string &,
                             const std::string &, std::string &) {
	return false;
}

uint16_t PickEphemeralLoopbackPort() {
	return 0;
}

bool ParseMdnsTxtRecord(const std::vector<std::string> &, std::string &, std::string &, bool &, std::string &err) {
	err = "not implemented";
	return false;
}

} // namespace quack_mesh
