#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/dns_resolver.hpp"
#include "quack_mesh/mdns_sd.hpp"

#include <chrono>
#include <string>
#include <vector>

using namespace quack_mesh;

namespace {

MdnsConfig MakeTestMdnsConfig(const std::string &node_id, const std::string &ip, uint16_t service_port,
                              const std::string &pubkey_b64, bool tls = false) {
	MdnsConfig cfg;
	cfg.node_id = node_id;
	cfg.ip_address = ip;
	cfg.service_port = service_port;
	cfg.pubkey_b64url = pubkey_b64;
	cfg.tls = tls;
	cfg.multicast_group = "127.0.0.1";
	cfg.mdns_port = 0;
	cfg.loopback_only = true;
	cfg.default_ttl_sec = 120;
	return cfg;
}

} // namespace

TEST_CASE("mDNS query and announcement packets round-trip PTR, SRV, TXT, and A records", "[mdns][wire]") {
	Ed25519KeyPair kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));
	const std::string pk = Base64UrlEncode(kp.public_key.data(), kp.public_key.size());

	// Query packet round-trip
	std::vector<uint8_t> qpkt;
	REQUIRE(BuildMdnsQueryPacket(kMdnsServiceType, kDnsTypePtr, qpkt, err));
	REQUIRE(qpkt.size() > 12);
	std::vector<std::pair<std::string, uint16_t>> questions;
	std::vector<MdnsPeerRecord> peers;
	std::vector<std::string> goodbyes;
	REQUIRE(ParseMdnsPacket(qpkt.data(), qpkt.size(), questions, peers, goodbyes, err));
	REQUIRE(questions.size() == 1);
	REQUIRE(questions[0].first == kMdnsServiceType);
	REQUIRE(questions[0].second == kDnsTypePtr);
	REQUIRE(peers.empty());
	REQUIRE(goodbyes.empty());

	// Announcement round-trip
	MdnsConfig cfg = MakeTestMdnsConfig("plant-17", "192.168.10.17", 9501, pk, true);
	std::vector<uint8_t> apkt;
	REQUIRE(BuildMdnsAnnouncementPacket(cfg, 120, apkt, err));
	REQUIRE(ParseMdnsPacket(apkt.data(), apkt.size(), questions, peers, goodbyes, err));
	REQUIRE(goodbyes.empty());
	REQUIRE(peers.size() == 1);
	REQUIRE(peers[0].node_id == "plant-17");
	REQUIRE(peers[0].host == "plant-17.local");
	REQUIRE(peers[0].ip == "192.168.10.17");
	REQUIRE(peers[0].port == 9501);
	REQUIRE(peers[0].pubkey == pk);
	REQUIRE(peers[0].tls == true);
	REQUIRE(peers[0].ttl_sec == 120);

	// Goodbye packet (TTL=0)
	std::vector<uint8_t> gpkt;
	REQUIRE(BuildMdnsAnnouncementPacket(cfg, 0, gpkt, err));
	REQUIRE(ParseMdnsPacket(gpkt.data(), gpkt.size(), questions, peers, goodbyes, err));
	REQUIRE(peers.empty());
	REQUIRE(!goodbyes.empty());
	REQUIRE(goodbyes[0] == "plant-17");

	// Reject underscore node_id (exact RFC 1123 match only)
	MdnsConfig bad_cfg = cfg;
	bad_cfg.node_id = "plant_17";
	REQUIRE_FALSE(BuildMdnsAnnouncementPacket(bad_cfg, 120, apkt, err));
}

TEST_CASE("ParseMdnsPacket rejects truncated and adversarial compression-loop packets safely", "[mdns][wire]") {
	Ed25519KeyPair kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));
	const std::string pk = Base64UrlEncode(kp.public_key.data(), kp.public_key.size());
	MdnsConfig cfg = MakeTestMdnsConfig("plant-03", "10.0.0.3", 9494, pk, false);
	std::vector<uint8_t> apkt;
	REQUIRE(BuildMdnsAnnouncementPacket(cfg, 60, apkt, err));

	std::vector<std::pair<std::string, uint16_t>> questions;
	std::vector<MdnsPeerRecord> peers;
	std::vector<std::string> goodbyes;

	REQUIRE_FALSE(ParseMdnsPacket(nullptr, 0, questions, peers, goodbyes, err));
	for (size_t len = 0; len < apkt.size(); ++len) {
		REQUIRE_FALSE(ParseMdnsPacket(apkt.data(), len, questions, peers, goodbyes, err));
	}

	// Self-loop compression pointer in answer section
	std::vector<uint8_t> loop_pkt = {0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01,
	                                 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C};
	REQUIRE_FALSE(ParseMdnsPacket(loop_pkt.data(), loop_pkt.size(), questions, peers, goodbyes, err));
}

TEST_CASE("MdnsService caches peers with clamped TTL [5s,300s], skips self, and evicts on goodbye", "[mdns][cache]") {
	Ed25519KeyPair kp_self, kp_peer;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp_self, err));
	REQUIRE(GenerateEd25519KeyPair(kp_peer, err));
	const std::string pk_self = Base64UrlEncode(kp_self.public_key.data(), kp_self.public_key.size());
	const std::string pk_peer = Base64UrlEncode(kp_peer.public_key.data(), kp_peer.public_key.size());

	auto now = std::chrono::steady_clock::now();
	MdnsService svc(MakeTestMdnsConfig("hub", "127.0.0.1", 9500, pk_self), [&]() { return now; });

	// Self announcement is ignored
	std::vector<uint8_t> self_pkt;
	REQUIRE(BuildMdnsAnnouncementPacket(MakeTestMdnsConfig("HUB", "127.0.0.1", 9500, pk_self), 60, self_pkt, err));
	REQUIRE(svc.IngestPacket(self_pkt.data(), self_pkt.size()));
	REQUIRE(svc.CachedPeers().empty());

	// Low TTL=1s clamped up to 5s
	std::vector<uint8_t> peer_pkt;
	REQUIRE(BuildMdnsAnnouncementPacket(MakeTestMdnsConfig("plant-17", "10.0.0.17", 9501, pk_peer), 1, peer_pkt, err));
	REQUIRE(svc.IngestPacket(peer_pkt.data(), peer_pkt.size()));
	REQUIRE(svc.CachedPeers().size() == 1);
	now += std::chrono::seconds(4);
	REQUIRE(svc.CachedPeers().size() == 1);
	now += std::chrono::seconds(2); // 6s > 5s
	REQUIRE(svc.CachedPeers().empty());

	// High TTL=9999s clamped down to 300s
	REQUIRE(
	    BuildMdnsAnnouncementPacket(MakeTestMdnsConfig("plant-17", "10.0.0.17", 9501, pk_peer), 9999, peer_pkt, err));
	REQUIRE(svc.IngestPacket(peer_pkt.data(), peer_pkt.size()));
	now += std::chrono::seconds(299);
	REQUIRE(svc.CachedPeers().size() == 1);
	now += std::chrono::seconds(2); // 301s > 300s
	REQUIRE(svc.CachedPeers().empty());

	// Goodbye (TTL=0) evicts immediately
	REQUIRE(BuildMdnsAnnouncementPacket(MakeTestMdnsConfig("plant-17", "10.0.0.17", 9501, pk_peer), 120, peer_pkt, err));
	REQUIRE(svc.IngestPacket(peer_pkt.data(), peer_pkt.size()));
	REQUIRE(svc.CachedPeers().size() == 1);
	std::vector<uint8_t> goodbye_pkt;
	REQUIRE(
	    BuildMdnsAnnouncementPacket(MakeTestMdnsConfig("plant-17", "10.0.0.17", 9501, pk_peer), 0, goodbye_pkt, err));
	REQUIRE(svc.IngestPacket(goodbye_pkt.data(), goodbye_pkt.size()));
	REQUIRE(svc.CachedPeers().empty());
}

TEST_CASE("MdnsService peer cache is bounded and reuses the space of expired peers", "[mdns][cache]") {
	Ed25519KeyPair kp;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp, err));
	const std::string pk = Base64UrlEncode(kp.public_key.data(), kp.public_key.size());

	auto now = std::chrono::steady_clock::now();
	MdnsService svc(MakeTestMdnsConfig("hub", "127.0.0.1", 9500, pk), [&]() { return now; });
	auto announce = [&](const std::string &node_id, uint16_t port, uint32_t ttl_sec) {
		std::vector<uint8_t> pkt;
		REQUIRE(BuildMdnsAnnouncementPacket(MakeTestMdnsConfig(node_id, "10.0.0.17", port, pk), ttl_sec, pkt, err));
		REQUIRE(svc.IngestPacket(pkt.data(), pkt.size()));
	};

	announce("plant-17", 9501, 300);
	for (size_t i = 0; i < 2 * MdnsService::kMaxCachedPeers; ++i) {
		announce("flood-" + std::to_string(i), 9501, 120);
	}
	REQUIRE(svc.CachedPeers().size() == MdnsService::kMaxCachedPeers);

	// A peer that is already known still updates while the cache is full.
	announce("plant-17", 9502, 300);
	MdnsPeerRecord rec;
	REQUIRE(svc.ResolvePeer("plant-17", rec, 0));
	REQUIRE(rec.port == 9502);

	// Once the flood has expired, new peers are accepted again.
	now += std::chrono::seconds(121);
	announce("plant-18", 9501, 120);
	REQUIRE(svc.CachedPeers().size() == 2);
}

TEST_CASE("MdnsService live 2-instance loopback announce, browse, resolve, and goodbye", "[mdns][network]") {
	Ed25519KeyPair kp_hub, kp_plant;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(kp_hub, err));
	REQUIRE(GenerateEd25519KeyPair(kp_plant, err));
	const std::string pk_hub = Base64UrlEncode(kp_hub.public_key.data(), kp_hub.public_key.size());
	const std::string pk_plant = Base64UrlEncode(kp_plant.public_key.data(), kp_plant.public_key.size());

	MdnsService hub(MakeTestMdnsConfig("hub", "127.0.0.1", 19501, pk_hub));
	MdnsService plant(MakeTestMdnsConfig("plant-17", "127.0.0.1", 19502, pk_plant, true));
	REQUIRE(hub.Start(err));
	REQUIRE(plant.Start(err));
	REQUIRE(hub.BoundPort() > 0);
	REQUIRE(plant.BoundPort() > 0);

	hub.SetLoopbackPeerPorts({plant.BoundPort()});
	plant.SetLoopbackPeerPorts({hub.BoundPort()});

	// Browse discovers plant-17 via live UDP PTR query -> response
	auto found = hub.Browse(400);
	REQUIRE(found.size() == 1);
	REQUIRE(found[0].node_id == "plant-17");
	REQUIRE(found[0].port == 19502);
	REQUIRE(found[0].pubkey == pk_plant);
	REQUIRE(found[0].tls == true);

	// ResolvePeer hits cache immediately
	MdnsPeerRecord resolved;
	REQUIRE(hub.ResolvePeer("plant-17", resolved, 200));
	REQUIRE(resolved.node_id == "plant-17");
	REQUIRE(resolved.port == 19502);

	// Stop emits goodbye (TTL=0) so hub evicts plant-17
	plant.Stop();
	bool evicted = false;
	for (int i = 0; i < 20; ++i) {
		if (hub.CachedPeers().empty()) {
			evicted = true;
			break;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(25));
	}
	REQUIRE(evicted);

	hub.Stop();
	REQUIRE_FALSE(hub.IsRunning());
}
