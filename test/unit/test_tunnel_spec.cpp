#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/tunnel_spec.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>
#include <vector>

using namespace quack_mesh;

TEST_CASE("ParseQuackHostPort parses IPv4, hostname, and bracketed IPv6 URIs", "[tunnel][spec]") {
	std::string host;
	uint16_t port = 0;
	std::string err;

	REQUIRE(ParseQuackHostPort("quack:100.64.0.17:9494", host, port, err));
	REQUIRE(host == "100.64.0.17");
	REQUIRE(port == 9494);

	REQUIRE(ParseQuackHostPort("quack:plant-17.tail12345.ts.net:9501", host, port, err));
	REQUIRE(host == "plant-17.tail12345.ts.net");
	REQUIRE(port == 9501);

	REQUIRE(ParseQuackHostPort("quack:[::1]:1", host, port, err));
	REQUIRE(host == "::1");
	REQUIRE(port == 1);

	REQUIRE(ParseQuackHostPort("quack:[fd7a:115c:a1e0::1]:65535", host, port, err));
	REQUIRE(host == "fd7a:115c:a1e0::1");
	REQUIRE(port == 65535);

	// Reject malformed URIs
	REQUIRE_FALSE(ParseQuackHostPort("", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("http://10.0.0.1:9494", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("quack::9494", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("quack:host", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("quack:host:0", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("quack:host:65536", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("quack:host:abc", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("quack:host:9494/path", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("quack:host :9494", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("quack:[::1:9494", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("quack:[]:9494", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("quack:::1:9494", host, port, err));
	REQUIRE_FALSE(ParseQuackHostPort("quack:host:+9494", host, port, err));
}

TEST_CASE("NormalizeTunnelTag trims, lowercases, and ensures tag: prefix", "[tunnel][spec]") {
	REQUIRE(NormalizeTunnelTag("") == "");
	REQUIRE(NormalizeTunnelTag("   \t  ") == "");
	REQUIRE(NormalizeTunnelTag("quack-mesh") == "tag:quack-mesh");
	REQUIRE(NormalizeTunnelTag("  Quack-Mesh  ") == "tag:quack-mesh");
	REQUIRE(NormalizeTunnelTag("tag:quack-tunnel") == "tag:quack-tunnel");
	REQUIRE(NormalizeTunnelTag("TAG:Quack-Mesh") == "tag:quack-mesh");
}

TEST_CASE("MatchesTunnelPeerFilter enforces online, self-exclusion, tags, node_id validity, and IP preference",
          "[tunnel][spec]") {
	std::string target;

	TunnelPeerCandidate good;
	good.backend = "tailscale";
	good.host_name = "plant-17";
	good.dns_name = "plant-17.tail12345.ts.net.";
	good.mesh_ip = "100.64.0.17";
	good.tags = {"tag:quack-tunnel", "tag:prod"};
	good.online = true;

	REQUIRE(MatchesTunnelPeerFilter(good, "tag:quack-tunnel", "hub", "100.64.0.1", target));
	REQUIRE(target == "100.64.0.17"); // mesh_ip preferred over dns_name

	// Unprefixed tag matches normalized tag
	REQUIRE(MatchesTunnelPeerFilter(good, "prod", "hub", "100.64.0.1", target));

	// Empty required_tag disables tag filtering
	REQUIRE(MatchesTunnelPeerFilter(good, "", "hub", "100.64.0.1", target));

	// Missing required tag rejected
	REQUIRE_FALSE(MatchesTunnelPeerFilter(good, "tag:quack-mesh", "hub", "100.64.0.1", target));

	// Falls back to dns_name (trailing dot stripped) when mesh_ip empty
	TunnelPeerCandidate dns_only = good;
	dns_only.mesh_ip.clear();
	REQUIRE(MatchesTunnelPeerFilter(dns_only, "tag:quack-tunnel", "hub", "100.64.0.1", target));
	REQUIRE(target == "plant-17.tail12345.ts.net");

	// Offline rejected
	TunnelPeerCandidate offline = good;
	offline.online = false;
	REQUIRE_FALSE(MatchesTunnelPeerFilter(offline, "tag:quack-tunnel", "hub", "100.64.0.1", target));

	// Self excluded by host_name (case-insensitive) or mesh_ip
	REQUIRE_FALSE(MatchesTunnelPeerFilter(good, "tag:quack-tunnel", "PLANT-17", "100.64.0.99", target));
	REQUIRE_FALSE(MatchesTunnelPeerFilter(good, "tag:quack-tunnel", "other", "100.64.0.17", target));

	// Invalid host_name / missing dial target rejected
	TunnelPeerCandidate empty_host = good;
	empty_host.host_name.clear();
	REQUIRE_FALSE(MatchesTunnelPeerFilter(empty_host, "", "hub", "100.64.0.1", target));

	TunnelPeerCandidate bad_host = good;
	bad_host.host_name = "bad node\n";
	REQUIRE_FALSE(MatchesTunnelPeerFilter(bad_host, "", "hub", "100.64.0.1", target));

	TunnelPeerCandidate no_addr = good;
	no_addr.mesh_ip.clear();
	no_addr.dns_name.clear();
	REQUIRE_FALSE(MatchesTunnelPeerFilter(no_addr, "", "hub", "100.64.0.1", target));
}

TEST_CASE("PickEphemeralLoopbackPort returns a usable free loopback TCP port", "[tunnel][spec]") {
	uint16_t port = PickEphemeralLoopbackPort();
	REQUIRE(port > 0);

	// Verify we can actually bind the returned port immediately on 127.0.0.1
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(fd >= 0);
	int reuse = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = htons(port);
	const int bind_rc = bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
	close(fd);
	REQUIRE(bind_rc == 0);
}

TEST_CASE("ParseMdnsTxtRecord handles RFC 6763 key=value arrays and semicolon strings", "[tunnel][mdns]") {
	Ed25519KeyPair kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));
	const std::string pk = Base64UrlEncode(kp.public_key.data(), kp.public_key.size());

	std::string node;
	std::string parsed_pk;
	bool tls = true;

	// Separate RFC 6763 character-strings
	REQUIRE(ParseMdnsTxtRecord({"v=1", "node=plant-17", "pk=" + pk, "tls=0"}, node, parsed_pk, tls, err));
	REQUIRE(node == "plant-17");
	REQUIRE(parsed_pk == pk);
	REQUIRE_FALSE(tls);

	// Single semicolon-delimited string
	REQUIRE(ParseMdnsTxtRecord({"v=1;node=HUB;pk=" + pk + ";tls=1"}, node, parsed_pk, tls, err));
	REQUIRE(node == "hub");
	REQUIRE(parsed_pk == pk);
	REQUIRE(tls);

	// Unknown extra key ignored cleanly for forward compatibility
	REQUIRE(ParseMdnsTxtRecord({"v=1", "node=plant-03", "pk=" + pk, "tls=1", "role=edge"}, node, parsed_pk, tls, err));
	REQUIRE(node == "plant-03");

	// Reject invalid records
	REQUIRE_FALSE(ParseMdnsTxtRecord({}, node, parsed_pk, tls, err));
	REQUIRE_FALSE(ParseMdnsTxtRecord({"v=2", "node=plant-17", "pk=" + pk}, node, parsed_pk, tls, err));
	REQUIRE_FALSE(ParseMdnsTxtRecord({"v=1", "node=plant_17", "pk=" + pk}, node, parsed_pk, tls, err)); // underscore!
	REQUIRE_FALSE(ParseMdnsTxtRecord({"v=1", "node=plant-17", "pk=badkey"}, node, parsed_pk, tls, err));
	REQUIRE_FALSE(ParseMdnsTxtRecord({"v=1", "node=plant-17", "pk=" + pk, "tls=yes"}, node, parsed_pk, tls, err));
	REQUIRE_FALSE(ParseMdnsTxtRecord({"v=1", "node=plant-17"}, node, parsed_pk, tls, err));
	REQUIRE_FALSE(ParseMdnsTxtRecord({"v=1", "node=a", "node=b", "pk=" + pk}, node, parsed_pk, tls, err));
}
