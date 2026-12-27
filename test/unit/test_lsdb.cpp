#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/lsdb.hpp"

#include <optional>
#include <string>
#include <vector>

using namespace quack_mesh;

namespace {

Lsa MakeSampleLsa(const std::string &node_id, uint64_t epoch, uint64_t seq, const std::string &pubkey_b64) {
	Lsa lsa;
	lsa.node_id = node_id;
	lsa.epoch = epoch;
	lsa.seq = seq;
	lsa.pubkey = pubkey_b64;
	lsa.prev_pubkey = "";
	lsa.links.push_back(LsaLink{"region_south", "quack:rs.corp:9494", LinkState::UP, 12.5, 100.0});
	return lsa;
}

std::optional<Lsa> FindLsa(const Lsdb &lsdb, const std::string &node_id) {
	for (const auto &lsa : lsdb.GetAllLsas()) {
		if (lsa.node_id == node_id) {
			return lsa;
		}
	}
	return std::nullopt;
}

} // namespace

TEST_CASE("LSDB merge keeps strictly higher (epoch, seq)", "[lsdb][merge]") {
	Lsdb lsdb;
	const std::string pk_a = "pubkey_a_b64";

	auto s1 = lsdb.MergeLsa(MakeSampleLsa("plant_17", 1, 1, pk_a), 1000);
	REQUIRE(s1 == LsaMergeStatus::ACCEPTED);
	REQUIRE(lsdb.GetAllLsas().size() == 1);

	auto got1 = FindLsa(lsdb, "plant_17");
	REQUIRE(got1.has_value());
	REQUIRE(got1->epoch == 1);
	REQUIRE(got1->seq == 1);
	REQUIRE(got1->received_at_ms == 1000);

	// Duplicate (epoch, seq) is ignored as stale without advancing received_at_ms
	auto s_dup = lsdb.MergeLsa(MakeSampleLsa("plant_17", 1, 1, pk_a), 5000);
	REQUIRE(s_dup == LsaMergeStatus::IGNORED_STALE);
	REQUIRE(FindLsa(lsdb, "plant_17")->received_at_ms == 1000);

	// Lower seq in same epoch is ignored
	auto s_old_seq = lsdb.MergeLsa(MakeSampleLsa("plant_17", 1, 0, pk_a), 5500);
	REQUIRE(s_old_seq == LsaMergeStatus::IGNORED_STALE);

	// Lower epoch even with huge seq is ignored
	auto s_old_epoch = lsdb.MergeLsa(MakeSampleLsa("plant_17", 0, 999, pk_a), 5600);
	REQUIRE(s_old_epoch == LsaMergeStatus::IGNORED_STALE);

	// Higher seq in same epoch is accepted
	auto s2 = lsdb.MergeLsa(MakeSampleLsa("plant_17", 1, 2, pk_a), 6000);
	REQUIRE(s2 == LsaMergeStatus::ACCEPTED);
	REQUIRE(FindLsa(lsdb, "plant_17")->seq == 2);
	REQUIRE(FindLsa(lsdb, "plant_17")->received_at_ms == 6000);

	// Higher epoch with lower seq (restart) is accepted
	auto s3 = lsdb.MergeLsa(MakeSampleLsa("plant_17", 2, 1, pk_a), 9000);
	REQUIRE(s3 == LsaMergeStatus::ACCEPTED);
	REQUIRE(FindLsa(lsdb, "plant_17")->epoch == 2);
	REQUIRE(FindLsa(lsdb, "plant_17")->seq == 1);

	// Empty node_id rejected as malformed
	Lsa bad = MakeSampleLsa("", 1, 1, pk_a);
	REQUIRE(lsdb.MergeLsa(bad, 9500) == LsaMergeStatus::REJECTED_MALFORMED);
}

TEST_CASE("LSDB signed revocation recording, tampering rejection, and IsRevoked lookup", "[lsdb][revocation]") {
	Ed25519KeyPair hub_keys;
	Ed25519KeyPair plant_keys;
	Ed25519KeyPair attacker_keys;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(hub_keys, err));
	REQUIRE(GenerateEd25519KeyPair(plant_keys, err));
	REQUIRE(GenerateEd25519KeyPair(attacker_keys, err));

	const std::string hub_pk = Base64UrlEncode(hub_keys.public_key.data(), hub_keys.public_key.size());
	const std::string plant_pk = Base64UrlEncode(plant_keys.public_key.data(), plant_keys.public_key.size());
	const std::string attacker_pk = Base64UrlEncode(attacker_keys.public_key.data(), attacker_keys.public_key.size());

	Lsdb lsdb;
	lsdb.SetAdminPubkey(hub_pk);
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("hub", 1, 1, hub_pk), 1000) == LsaMergeStatus::ACCEPTED);
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("plant_17", 1, 1, plant_pk), 1000) == LsaMergeStatus::ACCEPTED);

	RevocationRecord rev;
	rev.revoked_node_id = "plant_17";
	rev.revoked_pubkey = plant_pk;
	rev.revoked_at_ms = 2000;
	rev.reason = "decommissioned";
	rev.issuer_id = "hub";
	REQUIRE(SignRevocation(rev, hub_keys.private_key, err));
	REQUIRE(VerifyRevocationSignature(rev, hub_pk));
	REQUIRE_FALSE(VerifyRevocationSignature(rev, attacker_pk));
	// These bytes are what other nodes verify: they must not change.
	REQUIRE(RevocationCanonicalBytes(rev) ==
	        R"({"issuer_id":"hub","reason":"decommissioned","revoked_at_ms":2000,"revoked_node_id":"plant_17","revoked_pubkey":")" +
	            plant_pk + R"("})");

	// Tampered revocation fails signature check and is NOT recorded
	RevocationRecord tampered = rev;
	tampered.revoked_node_id = "innocent_node";
	REQUIRE_FALSE(VerifyRevocationSignature(tampered, hub_pk));
	REQUIRE_FALSE(lsdb.RecordRevocation(tampered, hub_pk, err));
	REQUIRE_FALSE(lsdb.IsRevoked("innocent_node"));

	// A valid signed revocation is recorded and purges plant_17's active LSA
	REQUIRE(lsdb.RecordRevocation(rev, hub_pk, err));

	REQUIRE(lsdb.IsRevoked("plant_17"));
	REQUIRE(lsdb.IsPubkeyRevoked(plant_pk));
	REQUIRE(lsdb.IsRevoked("other_id", plant_pk));
	REQUIRE_FALSE(lsdb.IsRevoked("hub"));
	REQUIRE_FALSE(FindLsa(lsdb, "plant_17").has_value());

	// Subsequent LSAs from revoked node_id or pubkey are rejected
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("plant_17", 2, 1, plant_pk), 4000) == LsaMergeStatus::REJECTED_REVOKED);
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("renamed_plant", 1, 1, plant_pk), 4000) == LsaMergeStatus::REJECTED_REVOKED);
}

TEST_CASE("DecodeLsaLinksJson reads links and rejects any wrongly typed field", "[lsdb][json]") {
	std::vector<LsaLink> links;
	REQUIRE(DecodeLsaLinksJson(
	    R"([{"peer_id":"plant_17","uri":"quack:p17:9494","pubkey":"pk","state":"UP","rtt_ms":14.25,"mbps":250},)"
	    R"({"peer_id":"plant_03","state":"DEAD"},{"peer_id":"plant_05"}])",
	    links));
	REQUIRE(links.size() == 3);
	REQUIRE(links[0].peer_id == "plant_17");
	REQUIRE(links[0].uri == "quack:p17:9494");
	REQUIRE(links[0].state == LinkState::UP);
	REQUIRE(links[0].rtt_ms == 14.25);
	REQUIRE(links[0].mbps == 250.0);
	REQUIRE(links[1].state == LinkState::DEAD);
	REQUIRE(links[2].state == LinkState::UP);
	REQUIRE(DecodeLsaLinksJson("[]", links));
	REQUIRE(links.empty());

	for (const char *bad :
	     {"", "{bad", "null", "{}", "[1]", "[{}]", R"([{"peer_id":""}])", R"([{"peer_id":null}])",
	      R"([{"peer_id":"x","uri":1}])", R"([{"peer_id":"x","rtt_ms":"1"}])", R"([{"peer_id":"x","rtt_ms":-1}])",
	      R"([{"peer_id":"x","mbps":null}])", R"([{"peer_id":"x","state":true}])", R"([{"peer_id":"x","state":"up"}])",
	      R"([{"peer_id":"ok"},{"peer_id":"x","uri":[]}])"}) {
		INFO(bad);
		REQUIRE_FALSE(DecodeLsaLinksJson(bad, links));
	}
}

TEST_CASE("LSA signing and authenticated key-rotation proof", "[lsdb][crit07]") {
	Ed25519KeyPair k1, k2, k_evil;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(k1, err));
	REQUIRE(GenerateEd25519KeyPair(k2, err));
	REQUIRE(GenerateEd25519KeyPair(k_evil, err));

	const std::string k1_b64 = Base64UrlEncode(k1.public_key.data(), k1.public_key.size());
	const std::string k2_b64 = Base64UrlEncode(k2.public_key.data(), k2.public_key.size());
	const std::string evil_b64 = Base64UrlEncode(k_evil.public_key.data(), k_evil.public_key.size());

	// Legitimate rotation K1 -> K2: signed by K2, rotation proof signed by K1
	std::string lsa_sig, rot_sig;
	REQUIRE(SignLsaFields("plant_17", 1, 5, "[]", "cat", "st", k2_b64, k1_b64, k2.private_key, lsa_sig, err));
	REQUIRE(SignLsaRotation("plant_17", k2_b64, k1.private_key, rot_sig, err));
	REQUIRE(VerifyLsaFields("plant_17", 1, 5, "[]", "cat", "st", k2_b64, k1_b64, lsa_sig, k2_b64));
	REQUIRE(VerifyLsaRotation("plant_17", k2_b64, rot_sig, k1_b64));

	// Forged rotation K1 -> K_evil: attacker signs LSA with K_evil and rotation proof with K_evil (not K1)
	std::string evil_lsa_sig, evil_rot_sig;
	REQUIRE(SignLsaFields("plant_17", 1, 6, "[]", "cat", "st", evil_b64, k1_b64, k_evil.private_key, evil_lsa_sig, err));
	REQUIRE(SignLsaRotation("plant_17", evil_b64, k_evil.private_key, evil_rot_sig, err));
	REQUIRE(VerifyLsaFields("plant_17", 1, 6, "[]", "cat", "st", evil_b64, k1_b64, evil_lsa_sig, evil_b64));
	REQUIRE_FALSE(VerifyLsaRotation("plant_17", evil_b64, evil_rot_sig, k1_b64));
	REQUIRE_FALSE(VerifyLsaRotation("plant_17", evil_b64, rot_sig, k1_b64)); // reusing K1->K2 proof for K_evil fails
}

TEST_CASE("LSA signature covers catalog_digest and stats_digest", "[lsdb][opt7]") {
	Ed25519KeyPair shard_keys;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(shard_keys, err));
	const std::string shard_pk = Base64UrlEncode(shard_keys.public_key.data(), shard_keys.public_key.size());

	std::string sig;
	REQUIRE(SignLsaFields("shard_01", 1, 2, "[]", "cat", "stats", shard_pk, "", shard_keys.private_key, sig, err));
	REQUIRE(VerifyLsaFields("shard_01", 1, 2, "[]", "cat", "stats", shard_pk, "", sig, shard_pk));
	REQUIRE_FALSE(VerifyLsaFields("shard_01", 1, 2, "[]", "cat", "old_stats", shard_pk, "", sig, shard_pk));
	REQUIRE_FALSE(VerifyLsaFields("shard_01", 1, 2, "[]", "old_cat", "stats", shard_pk, "", sig, shard_pk));
}

TEST_CASE("Chained back-to-back and simultaneous key rotation proofs verify cleanly and reject forgery",
          "[lsdb][key_rotation]") {
	Ed25519KeyPair a0, a1, a2, b0, b1, evil;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(a0, err));
	REQUIRE(GenerateEd25519KeyPair(a1, err));
	REQUIRE(GenerateEd25519KeyPair(a2, err));
	REQUIRE(GenerateEd25519KeyPair(b0, err));
	REQUIRE(GenerateEd25519KeyPair(b1, err));
	REQUIRE(GenerateEd25519KeyPair(evil, err));

	const std::string a0_pk = Base64UrlEncode(a0.public_key.data(), a0.public_key.size());
	const std::string a1_pk = Base64UrlEncode(a1.public_key.data(), a1.public_key.size());
	const std::string a2_pk = Base64UrlEncode(a2.public_key.data(), a2.public_key.size());
	const std::string b0_pk = Base64UrlEncode(b0.public_key.data(), b0.public_key.size());
	const std::string b1_pk = Base64UrlEncode(b1.public_key.data(), b1.public_key.size());
	const std::string evil_pk = Base64UrlEncode(evil.public_key.data(), evil.public_key.size());

	// Back-to-back double rotation on node_a: a0 -> a1 -> a2 before peer observes a1
	std::string rot_a01, rot_a12, lsa_sig_a2;
	REQUIRE(SignLsaRotation("node_a", a1_pk, a0.private_key, rot_a01, err));
	REQUIRE(SignLsaRotation("node_a", a2_pk, a1.private_key, rot_a12, err));
	REQUIRE(SignLsaFields("node_a", 1, 10, "[]", "cat", "st", a2_pk, a1_pk, a2.private_key, lsa_sig_a2, err));

	// Peer knowing only a0 can cryptographically walk a0 -> a1 -> a2
	REQUIRE(VerifyLsaFields("node_a", 1, 10, "[]", "cat", "st", a2_pk, a1_pk, lsa_sig_a2, a2_pk));
	REQUIRE(VerifyLsaRotation("node_a", a1_pk, rot_a01, a0_pk));
	REQUIRE(VerifyLsaRotation("node_a", a2_pk, rot_a12, a1_pk));

	// Forged second hop a1 -> evil signed by evil (not a1) fails chain verification
	std::string forged_rot;
	REQUIRE(SignLsaRotation("node_a", evil_pk, evil.private_key, forged_rot, err));
	REQUIRE_FALSE(VerifyLsaRotation("node_a", evil_pk, forged_rot, a1_pk));

	// Simultaneous rotation on adjacent peer node_b: b0 -> b1 while node_a rotated a0 -> a1
	std::string rot_b01, lsa_sig_b1;
	REQUIRE(SignLsaRotation("node_b", b1_pk, b0.private_key, rot_b01, err));
	REQUIRE(SignLsaFields("node_b", 1, 7, "[]", "cat", "st", b1_pk, b0_pk, b1.private_key, lsa_sig_b1, err));
	REQUIRE(VerifyLsaFields("node_b", 1, 7, "[]", "cat", "st", b1_pk, b0_pk, lsa_sig_b1, b1_pk));
	REQUIRE(VerifyLsaRotation("node_b", b1_pk, rot_b01, b0_pk));

	// Cross-node replay of node_b's rotation proof for node_a fails
	REQUIRE_FALSE(VerifyLsaRotation("node_a", b1_pk, rot_b01, b0_pk));
}

TEST_CASE("S5: Lsdb::RecordRevocation rejects arbitrary peer-revokes-peer without admin authority",
          "[lsdb][s5][security]") {
	Ed25519KeyPair peer_a, peer_b;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(peer_a, err));
	REQUIRE(GenerateEd25519KeyPair(peer_b, err));
	const std::string peer_a_pk = Base64UrlEncode(peer_a.public_key.data(), peer_a.public_key.size());
	const std::string peer_b_pk = Base64UrlEncode(peer_b.public_key.data(), peer_b.public_key.size());

	Lsdb lsdb;
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("peer_a", 1, 1, peer_a_pk), 1000) == LsaMergeStatus::ACCEPTED);
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("peer_b", 1, 1, peer_b_pk), 1000) == LsaMergeStatus::ACCEPTED);

	// Arbitrary peer_a tries to revoke peer_b using peer_a's own valid signature.
	RevocationRecord forged;
	forged.revoked_node_id = "peer_b";
	forged.revoked_pubkey = peer_b_pk;
	forged.revoked_at_ms = 2000;
	forged.reason = "malicious";
	forged.issuer_id = "peer_a";
	REQUIRE(SignRevocation(forged, peer_a.private_key, err));
	REQUIRE(VerifyRevocationSignature(forged, peer_a_pk));
	REQUIRE_FALSE(lsdb.RecordRevocation(forged, peer_a_pk, err));
	REQUIRE_FALSE(lsdb.IsRevoked("peer_b"));
	REQUIRE_FALSE(lsdb.IsPubkeyRevoked(peer_b_pk));
	REQUIRE(FindLsa(lsdb, "peer_b").has_value());

	// Self-revocation with empty pubkey must also be rejected.
	RevocationRecord empty_self;
	empty_self.revoked_node_id = "peer_a";
	empty_self.revoked_pubkey = "";
	empty_self.revoked_at_ms = 2100;
	empty_self.reason = "bad_self";
	empty_self.issuer_id = "peer_a";
	REQUIRE(SignRevocation(empty_self, peer_a.private_key, err));
	REQUIRE_FALSE(lsdb.RecordRevocation(empty_self, peer_a_pk, err));
	REQUIRE_FALSE(lsdb.IsRevoked("peer_a"));

	// Valid self-revocation (no admin key configured) IS allowed.
	RevocationRecord valid_self;
	valid_self.revoked_node_id = "peer_a";
	valid_self.revoked_pubkey = peer_a_pk;
	valid_self.revoked_at_ms = 2200;
	valid_self.reason = "key_compromised";
	valid_self.issuer_id = "peer_a";
	REQUIRE(SignRevocation(valid_self, peer_a.private_key, err));
	REQUIRE(lsdb.RecordRevocation(valid_self, peer_a_pk, err));
	REQUIRE(lsdb.IsRevoked("peer_a"));
	REQUIRE(lsdb.IsPubkeyRevoked(peer_a_pk));

	// Managed mesh (admin_pubkey set): non-admin self-revocation AND peer-revokes-peer are rejected;
	// only the single concrete admin key is authorized for revocation and admin rotation proofs.
	Ed25519KeyPair admin_k, node_k, next_k, stolen_next_k;
	REQUIRE(GenerateEd25519KeyPair(admin_k, err));
	REQUIRE(GenerateEd25519KeyPair(node_k, err));
	REQUIRE(GenerateEd25519KeyPair(next_k, err));
	REQUIRE(GenerateEd25519KeyPair(stolen_next_k, err));
	const std::string admin_pk = Base64UrlEncode(admin_k.public_key.data(), admin_k.public_key.size());
	const std::string node_pk = Base64UrlEncode(node_k.public_key.data(), node_k.public_key.size());
	const std::string next_pk = Base64UrlEncode(next_k.public_key.data(), next_k.public_key.size());
	const std::string stolen_next_pk =
	    Base64UrlEncode(stolen_next_k.public_key.data(), stolen_next_k.public_key.size());

	Lsdb managed;
	managed.SetAdminPubkey(admin_pk);
	REQUIRE(managed.MergeLsa(MakeSampleLsa("node_m", 1, 1, node_pk), 1000) == LsaMergeStatus::ACCEPTED);

	RevocationRecord self_m;
	self_m.revoked_node_id = "node_m";
	self_m.revoked_pubkey = node_pk;
	self_m.revoked_at_ms = 2300;
	self_m.reason = "self";
	self_m.issuer_id = "node_m";
	REQUIRE(SignRevocation(self_m, node_k.private_key, err));
	REQUIRE_FALSE(managed.RecordRevocation(self_m, node_pk, err));
	REQUIRE_FALSE(managed.IsRevoked("node_m"));

	RevocationRecord admin_rev;
	admin_rev.revoked_node_id = "node_m";
	admin_rev.revoked_pubkey = node_pk;
	admin_rev.revoked_at_ms = 2400;
	admin_rev.reason = "admin_revoked";
	admin_rev.issuer_id = "mesh_admin";
	REQUIRE(SignRevocation(admin_rev, admin_k.private_key, err));
	REQUIRE(managed.RecordRevocation(admin_rev, admin_pk, err));
	REQUIRE(managed.IsRevoked("node_m"));
	REQUIRE(managed.IsPubkeyRevoked(node_pk));

	std::string admin_rot_sig, stolen_rot_sig;
	REQUIRE(SignLsaAdminRotation("node_m", node_pk, next_pk, admin_k.private_key, admin_rot_sig, err));
	REQUIRE(VerifyLsaAdminRotation("node_m", node_pk, next_pk, admin_rot_sig, admin_pk));
	REQUIRE_FALSE(VerifyLsaAdminRotation("node_m", node_pk, stolen_next_pk, admin_rot_sig, admin_pk));
	REQUIRE(SignLsaAdminRotation("node_m", node_pk, stolen_next_pk, node_k.private_key, stolen_rot_sig, err));
	REQUIRE_FALSE(VerifyLsaAdminRotation("node_m", node_pk, stolen_next_pk, stolen_rot_sig, admin_pk));

	// P0 #3: Lsdb::MergeLsa in managed mode rejects unauthorized pubkey change even on higher (epoch, seq),
	// and accepts pubkey change only with a valid admin_rotation_sig.
	Lsdb managed_rot;
	managed_rot.SetAdminPubkey(admin_pk);
	REQUIRE(managed_rot.MergeLsa(MakeSampleLsa("node_r", 1, 1, node_pk), 1000) == LsaMergeStatus::ACCEPTED);
	Lsa unauthorized_rot = MakeSampleLsa("node_r", 1, 2, stolen_next_pk);
	unauthorized_rot.prev_pubkey = node_pk;
	unauthorized_rot.admin_rotation_sig = stolen_rot_sig;
	REQUIRE(managed_rot.MergeLsa(unauthorized_rot, 2000) == LsaMergeStatus::REJECTED_MALFORMED);
	REQUIRE(FindLsa(managed_rot, "node_r")->pubkey == node_pk);
	Lsa authorized_rot = MakeSampleLsa("node_r", 1, 3, next_pk);
	authorized_rot.prev_pubkey = node_pk;
	REQUIRE(SignLsaAdminRotation("node_r", node_pk, next_pk, admin_k.private_key, authorized_rot.admin_rotation_sig,
	                             err));
	REQUIRE(managed_rot.MergeLsa(authorized_rot, 3000) == LsaMergeStatus::ACCEPTED);
	REQUIRE(FindLsa(managed_rot, "node_r")->pubkey == next_pk);
}
