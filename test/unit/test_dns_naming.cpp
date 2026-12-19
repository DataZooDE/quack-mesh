#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/dns_naming.hpp"

#include <string>

using namespace quack_mesh;

TEST_CASE("IsValidDnsLabel enforces strict RFC 1123 single label without underscore", "[dns][naming]") {
	REQUIRE(IsValidDnsLabel("hub"));
	REQUIRE(IsValidDnsLabel("plant-17"));
	REQUIRE(IsValidDnsLabel("Plant-17"));
	REQUIRE(IsValidDnsLabel("a"));
	REQUIRE(IsValidDnsLabel("0"));
	REQUIRE(IsValidDnsLabel("a-1-b"));
	REQUIRE(IsValidDnsLabel(std::string(63, 'a')));

	// Exact match only: underscores and non-label characters rejected
	REQUIRE_FALSE(IsValidDnsLabel(""));
	REQUIRE_FALSE(IsValidDnsLabel("plant_17"));
	REQUIRE_FALSE(IsValidDnsLabel("-plant17"));
	REQUIRE_FALSE(IsValidDnsLabel("plant17-"));
	REQUIRE_FALSE(IsValidDnsLabel("plant.17"));
	REQUIRE_FALSE(IsValidDnsLabel("plant..17"));
	REQUIRE_FALSE(IsValidDnsLabel("plant/17"));
	REQUIRE_FALSE(IsValidDnsLabel("plant 17"));
	REQUIRE_FALSE(IsValidDnsLabel("plant@17"));
	REQUIRE_FALSE(IsValidDnsLabel(std::string(64, 'a')));
}

TEST_CASE("NormalizeDnsDomain normalizes valid multi-label domains and rejects bad inputs", "[dns][naming]") {
	std::string out;
	std::string err;

	REQUIRE(NormalizeDnsDomain("tail12345.ts.net", out, err));
	REQUIRE(out == "tail12345.ts.net");

	REQUIRE(NormalizeDnsDomain("Quack-Mesh.Prod.Svc.Cluster.Local.", out, err));
	REQUIRE(out == "quack-mesh.prod.svc.cluster.local");

	REQUIRE(NormalizeDnsDomain(".mesh.local.", out, err));
	REQUIRE(out == "mesh.local");

	// Reject invalid domains
	REQUIRE_FALSE(NormalizeDnsDomain("", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain(".", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("..", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("..mesh.local", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("mesh.local..", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("mesh..local", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("localhost", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("mesh_local.corp", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("mesh.local/path", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("mesh.local:9494", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("mesh.local ", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain(" mesh.local", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("100.64.0.17", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("127.0.0.1", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("::1", out, err));
	REQUIRE_FALSE(NormalizeDnsDomain("-bad.example.com", out, err));

	// > 253 chars rejected
	std::string too_long = std::string(60, 'a') + "." + std::string(60, 'b') + "." + std::string(60, 'c') + "." +
	                       std::string(60, 'd') + ".example.com";
	REQUIRE(too_long.size() > 253);
	REQUIRE_FALSE(NormalizeDnsDomain(too_long, out, err));
}

TEST_CASE("BuildDnsFqdnForNode uses exact match only (no underscore mapping)", "[dns][naming]") {
	std::string fqdn;
	std::string err;

	REQUIRE(BuildDnsFqdnForNode("plant-17", "tail12345.ts.net", fqdn, err));
	REQUIRE(fqdn == "plant-17.tail12345.ts.net");

	REQUIRE(BuildDnsFqdnForNode("HUB", "Quack-Mesh.Prod.Svc.Cluster.Local.", fqdn, err));
	REQUIRE(fqdn == "hub.quack-mesh.prod.svc.cluster.local");

	// Reject underscore (NO '_' -> '-' translation!)
	REQUIRE_FALSE(BuildDnsFqdnForNode("plant_17", "mesh.local", fqdn, err));
	REQUIRE_FALSE(BuildDnsFqdnForNode("a..b", "mesh.local", fqdn, err));
	REQUIRE_FALSE(BuildDnsFqdnForNode("a/b", "mesh.local", fqdn, err));
	REQUIRE_FALSE(BuildDnsFqdnForNode("a b", "mesh.local", fqdn, err));
	REQUIRE_FALSE(BuildDnsFqdnForNode("a.b", "mesh.local", fqdn, err));
	REQUIRE_FALSE(BuildDnsFqdnForNode(std::string(64, 'a'), "mesh.local", fqdn, err));

	// Combined FQDN > 253 chars rejected
	std::string long_domain = std::string(60, 'a') + "." + std::string(60, 'b') + "." + std::string(60, 'c') + "." +
	                          std::string(40, 'd') + ".com";
	REQUIRE(long_domain.size() <= 253);
	REQUIRE_FALSE(BuildDnsFqdnForNode(std::string(50, 'x'), long_domain, fqdn, err));
}

TEST_CASE("DnsNodeIdFromFqdn extracts exact single label and rejects prefix/domain mismatches", "[dns][naming]") {
	std::string node_id;
	std::string err;

	REQUIRE(DnsNodeIdFromFqdn("plant-17.quack-mesh.prod.svc.cluster.local.", "quack-mesh.prod.svc.cluster.local",
	                          node_id, err));
	REQUIRE(node_id == "plant-17");

	REQUIRE(DnsNodeIdFromFqdn("HUB.TAIL12345.TS.NET", "tail12345.ts.net", node_id, err));
	REQUIRE(node_id == "hub");

	// Multi-label prefix rejected
	REQUIRE_FALSE(DnsNodeIdFromFqdn("sub.plant-17.mesh.local", "mesh.local", node_id, err));
	// Exact domain without label rejected
	REQUIRE_FALSE(DnsNodeIdFromFqdn("mesh.local", "mesh.local", node_id, err));
	// Domain mismatch rejected (including suffix trap)
	REQUIRE_FALSE(DnsNodeIdFromFqdn("plant-17.evil-mesh.local", "mesh.local", node_id, err));
	REQUIRE_FALSE(DnsNodeIdFromFqdn("plant-17.other.local", "mesh.local", node_id, err));
	// Underscore label rejected
	REQUIRE_FALSE(DnsNodeIdFromFqdn("plant_17.mesh.local", "mesh.local", node_id, err));
}

TEST_CASE("ParseDnsTxtPubkeyRecord strictly validates v=1;pk=<base64url> 32-byte Ed25519 keys", "[dns][naming]") {
	Ed25519KeyPair kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));
	const std::string pk_b64 = Base64UrlEncode(kp.public_key.data(), kp.public_key.size());
	REQUIRE(pk_b64.size() == 43);

	std::string parsed_pk;
	REQUIRE(ParseDnsTxtPubkeyRecord("v=1;pk=" + pk_b64, parsed_pk, err));
	REQUIRE(parsed_pk == pk_b64);

	// Wrong version, extra junk, whitespace, bad base64url, wrong byte length
	REQUIRE_FALSE(ParseDnsTxtPubkeyRecord("", parsed_pk, err));
	REQUIRE_FALSE(ParseDnsTxtPubkeyRecord("v=2;pk=" + pk_b64, parsed_pk, err));
	REQUIRE_FALSE(ParseDnsTxtPubkeyRecord("pk=" + pk_b64, parsed_pk, err));
	REQUIRE_FALSE(ParseDnsTxtPubkeyRecord("v=1;pk=" + pk_b64 + ";extra=1", parsed_pk, err));
	REQUIRE_FALSE(ParseDnsTxtPubkeyRecord("v=1;pk=" + pk_b64 + ";", parsed_pk, err));
	REQUIRE_FALSE(ParseDnsTxtPubkeyRecord("v=1; pk=" + pk_b64, parsed_pk, err));
	REQUIRE_FALSE(ParseDnsTxtPubkeyRecord("v=1;pk=" + pk_b64 + " ", parsed_pk, err));
	REQUIRE_FALSE(ParseDnsTxtPubkeyRecord("v=1;pk=" + pk_b64 + "=", parsed_pk, err));
	REQUIRE_FALSE(ParseDnsTxtPubkeyRecord("v=1;pk=" + Base64UrlEncode(std::string(31, 'x')), parsed_pk, err));
	REQUIRE_FALSE(ParseDnsTxtPubkeyRecord("v=1;pk=" + Base64UrlEncode(std::string(33, 'x')), parsed_pk, err));
	REQUIRE_FALSE(ParseDnsTxtPubkeyRecord("v=1;pk=not+valid/b64url", parsed_pk, err));
}

TEST_CASE("BuildDnsPeerUri formats quack URI", "[dns][naming]") {
	REQUIRE(BuildDnsPeerUri("plant-17.mesh.local", 9494) == "quack:plant-17.mesh.local:9494");
	REQUIRE(BuildDnsPeerUri("hub.quack-mesh.prod.svc.cluster.local", 9501) ==
	        "quack:hub.quack-mesh.prod.svc.cluster.local:9501");
}
