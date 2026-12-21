#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/lsdb.hpp"

#include <string>
#include <vector>

using namespace quack_mesh;

namespace {

Lsa MakeSampleLsa(const std::string &node_id, uint64_t epoch, uint64_t seq, const std::string &pubkey_b64) {
	Lsa lsa;
	lsa.node_id = node_id;
	lsa.epoch = epoch;
	lsa.seq = seq;
	lsa.catalog_digest = "cat-" + node_id + "-" + std::to_string(seq);
	lsa.stats_digest = "stats-" + node_id + "-" + std::to_string(seq);
	lsa.pubkey = pubkey_b64;
	lsa.prev_pubkey = "";
	lsa.links.push_back(LsaLink{"region_south", "quack:rs.corp:9494", LinkState::UP, 12.5, 100.0});
	return lsa;
}

} // namespace

TEST_CASE("LSDB merge keeps strictly higher (epoch, seq) and assigns monotonic rx_seq", "[lsdb][merge]") {
	Lsdb lsdb;
	const std::string pk_a = "pubkey_a_b64";

	auto s1 = lsdb.MergeLsa(MakeSampleLsa("plant_17", 1, 1, pk_a), 1000);
	REQUIRE(s1 == LsaMergeStatus::ACCEPTED);
	REQUIRE(lsdb.Size() == 1);
	REQUIRE(lsdb.HeadRxSeq() == 1);

	auto got1 = lsdb.GetLsa("plant_17");
	REQUIRE(got1.has_value());
	REQUIRE(got1->epoch == 1);
	REQUIRE(got1->seq == 1);
	REQUIRE(got1->rx_seq == 1);
	REQUIRE(got1->received_at_ms == 1000);

	// Duplicate (epoch, seq) is ignored as stale without advancing rx_seq or received_at_ms
	auto s_dup = lsdb.MergeLsa(MakeSampleLsa("plant_17", 1, 1, pk_a), 5000);
	REQUIRE(s_dup == LsaMergeStatus::IGNORED_STALE);
	REQUIRE(lsdb.HeadRxSeq() == 1);
	REQUIRE(lsdb.GetLsa("plant_17")->received_at_ms == 1000);

	// Lower seq in same epoch is ignored
	auto s_old_seq = lsdb.MergeLsa(MakeSampleLsa("plant_17", 1, 0, pk_a), 5500);
	REQUIRE(s_old_seq == LsaMergeStatus::IGNORED_STALE);

	// Lower epoch even with huge seq is ignored
	auto s_old_epoch = lsdb.MergeLsa(MakeSampleLsa("plant_17", 0, 999, pk_a), 5600);
	REQUIRE(s_old_epoch == LsaMergeStatus::IGNORED_STALE);

	// Higher seq in same epoch is accepted
	auto s2 = lsdb.MergeLsa(MakeSampleLsa("plant_17", 1, 2, pk_a), 6000);
	REQUIRE(s2 == LsaMergeStatus::ACCEPTED);
	REQUIRE(lsdb.HeadRxSeq() == 2);
	REQUIRE(lsdb.GetLsa("plant_17")->seq == 2);
	REQUIRE(lsdb.GetLsa("plant_17")->rx_seq == 2);
	REQUIRE(lsdb.GetLsa("plant_17")->received_at_ms == 6000);

	// Higher epoch with lower seq (restart) is accepted
	auto s3 = lsdb.MergeLsa(MakeSampleLsa("plant_17", 2, 1, pk_a), 9000);
	REQUIRE(s3 == LsaMergeStatus::ACCEPTED);
	REQUIRE(lsdb.HeadRxSeq() == 3);
	REQUIRE(lsdb.GetLsa("plant_17")->epoch == 2);
	REQUIRE(lsdb.GetLsa("plant_17")->seq == 1);

	// Empty node_id rejected as malformed
	Lsa bad = MakeSampleLsa("", 1, 1, pk_a);
	REQUIRE(lsdb.MergeLsa(bad, 9500) == LsaMergeStatus::REJECTED_MALFORMED);
}

TEST_CASE("LSDB delta extraction GetDeltasSince(rx_seq) returns ordered incremental updates", "[lsdb][delta]") {
	Lsdb lsdb;

	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("n1", 1, 1, "pk1"), 1000) == LsaMergeStatus::ACCEPTED); // rx_seq 1
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("n2", 1, 1, "pk2"), 1010) == LsaMergeStatus::ACCEPTED); // rx_seq 2
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("n3", 1, 1, "pk3"), 1020) == LsaMergeStatus::ACCEPTED); // rx_seq 3

	auto all = lsdb.GetDeltasSince(0);
	REQUIRE(all.size() == 3);
	REQUIRE(all[0].node_id == "n1");
	REQUIRE(all[0].rx_seq == 1);
	REQUIRE(all[1].node_id == "n2");
	REQUIRE(all[1].rx_seq == 2);
	REQUIRE(all[2].node_id == "n3");
	REQUIRE(all[2].rx_seq == 3);

	// Update n1 -> moves to rx_seq 4
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("n1", 1, 2, "pk1"), 2000) == LsaMergeStatus::ACCEPTED);

	auto since2 = lsdb.GetDeltasSince(2);
	REQUIRE(since2.size() == 2);
	REQUIRE(since2[0].node_id == "n3");
	REQUIRE(since2[0].rx_seq == 3);
	REQUIRE(since2[1].node_id == "n1");
	REQUIRE(since2[1].rx_seq == 4);

	auto since_head = lsdb.GetDeltasSince(lsdb.HeadRxSeq());
	REQUIRE(since_head.empty());

	// MergeDeltas batch helper
	Lsdb peer;
	REQUIRE(peer.MergeDeltas(all, 3000) == 3);
	REQUIRE(peer.Size() == 3);
}

TEST_CASE("LSDB ages out LSAs older than 120s via PruneExpired", "[lsdb][ageing]") {
	Lsdb lsdb;
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("old_node", 1, 1, "pk1"), 1000) == LsaMergeStatus::ACCEPTED);
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("boundary_node", 1, 1, "pk2"), 10000) == LsaMergeStatus::ACCEPTED);
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("fresh_node", 1, 1, "pk3"), 50000) == LsaMergeStatus::ACCEPTED);

	// At now_ms = 130000:
	// - old_node age = 129000 > 120000 -> pruned
	// - boundary_node age = 120000 (not older than 120s) -> kept
	// - fresh_node age = 80000 -> kept
	auto pruned = lsdb.PruneExpired(130000);
	REQUIRE(pruned == std::vector<std::string>{"old_node"});
	REQUIRE_FALSE(lsdb.GetLsa("old_node").has_value());
	REQUIRE(lsdb.GetLsa("boundary_node").has_value());
	REQUIRE(lsdb.GetLsa("fresh_node").has_value());
	REQUIRE(lsdb.Size() == 2);

	// 1ms later boundary_node is older than 120s -> pruned
	auto pruned2 = lsdb.PruneExpired(130001);
	REQUIRE(pruned2 == std::vector<std::string>{"boundary_node"});
	REQUIRE(lsdb.Size() == 1);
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

	Lsdb lsdb;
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
	REQUIRE_FALSE(VerifyRevocationSignature(rev, attacker_keys.public_key));

	// Tampered revocation fails signature check and is NOT recorded
	RevocationRecord tampered = rev;
	tampered.revoked_node_id = "innocent_node";
	REQUIRE_FALSE(VerifyRevocationSignature(tampered, hub_pk));
	REQUIRE_FALSE(lsdb.RecordRevocation(tampered, hub_pk, err));
	REQUIRE_FALSE(lsdb.IsRevoked("innocent_node"));

	// Forged revocation inside an LSA is rejected and does NOT mark target revoked
	Lsa forged_lsa = MakeSampleLsa("hub", 1, 2, hub_pk);
	forged_lsa.revocations.push_back(tampered);
	REQUIRE(lsdb.MergeLsa(forged_lsa, 2500) == LsaMergeStatus::REJECTED_INVALID_REVOCATION);
	REQUIRE_FALSE(lsdb.IsRevoked("innocent_node"));

	// Valid signed revocation inside hub LSA records revocation and purges plant_17's active LSA
	Lsa hub_rev_lsa = MakeSampleLsa("hub", 1, 3, hub_pk);
	hub_rev_lsa.revocations.push_back(rev);
	REQUIRE(lsdb.MergeLsa(hub_rev_lsa, 3000) == LsaMergeStatus::ACCEPTED);

	REQUIRE(lsdb.IsRevoked("plant_17"));
	REQUIRE(lsdb.IsPubkeyRevoked(plant_pk));
	REQUIRE(lsdb.IsRevoked("other_id", plant_pk));
	REQUIRE_FALSE(lsdb.IsRevoked("hub"));
	REQUIRE_FALSE(lsdb.GetLsa("plant_17").has_value());

	// Subsequent LSAs from revoked node_id or pubkey are rejected
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("plant_17", 2, 1, plant_pk), 4000) == LsaMergeStatus::REJECTED_REVOKED);
	REQUIRE(lsdb.MergeLsa(MakeSampleLsa("renamed_plant", 1, 1, plant_pk), 4000) == LsaMergeStatus::REJECTED_REVOKED);

	// Direct RecordRevocation works with raw public key as well
	Lsdb lsdb2;
	REQUIRE(lsdb2.RecordRevocation(rev, hub_keys.public_key, err));
	REQUIRE(lsdb2.IsRevoked("plant_17"));
	REQUIRE(lsdb2.GetRevocations().size() == 1);
}

TEST_CASE("LSDB JSON serialization matches HLD §6.3 LSA and LSDB_DELTA structure", "[lsdb][json]") {
	Ed25519KeyPair hub_keys;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(hub_keys, err));
	const std::string hub_pk = Base64UrlEncode(hub_keys.public_key.data(), hub_keys.public_key.size());

	Lsa lsa;
	lsa.node_id = "region_south";
	lsa.epoch = 3;
	lsa.seq = 42;
	lsa.links.push_back(LsaLink{"plant_17", "quack:p17.internal:9494", LinkState::UP, 14.25, 250.5});
	lsa.links.push_back(LsaLink{"plant_03", "quack:p03.internal:9494", LinkState::DEAD, 99.0, 10.0});
	RevocationRecord rev;
	rev.revoked_node_id = "old_plant";
	rev.revoked_pubkey = "old_pk";
	rev.revoked_at_ms = 1766050000000LL;
	rev.reason = "rotated_out";
	rev.issuer_id = "region_south";
	REQUIRE(SignRevocation(rev, hub_keys.private_key, err));
	lsa.revocations.push_back(rev);
	lsa.catalog_digest = "sha256:cat123";
	lsa.stats_digest = "sha256:stats456";
	lsa.pubkey = hub_pk;
	lsa.prev_pubkey = "prev_pk_b64";
	lsa.received_at_ms = 1766050005000LL;
	lsa.rx_seq = 7;

	const std::string lsa_json = EncodeLsaJson(lsa);
	Lsa decoded_lsa;
	REQUIRE(DecodeLsaJson(lsa_json, decoded_lsa, err));
	REQUIRE(decoded_lsa.node_id == lsa.node_id);
	REQUIRE(decoded_lsa.epoch == lsa.epoch);
	REQUIRE(decoded_lsa.seq == lsa.seq);
	REQUIRE(decoded_lsa.links.size() == 2);
	REQUIRE(decoded_lsa.links[0].peer_id == "plant_17");
	REQUIRE(decoded_lsa.links[0].state == LinkState::UP);
	REQUIRE(decoded_lsa.links[1].state == LinkState::DEAD);
	REQUIRE(decoded_lsa.revocations.size() == 1);
	REQUIRE(decoded_lsa.revocations[0].revoked_node_id == "old_plant");
	REQUIRE(decoded_lsa.revocations[0].issuer_sig == rev.issuer_sig);
	REQUIRE(decoded_lsa.catalog_digest == lsa.catalog_digest);
	REQUIRE(decoded_lsa.stats_digest == lsa.stats_digest);
	REQUIRE(decoded_lsa.pubkey == lsa.pubkey);
	REQUIRE(decoded_lsa.prev_pubkey == lsa.prev_pubkey);
	REQUIRE(decoded_lsa.received_at_ms == lsa.received_at_ms);
	REQUIRE(decoded_lsa.rx_seq == lsa.rx_seq);

	Lsdb lsdb;
	REQUIRE(lsdb.MergeLsa(lsa, 1766050005000LL) == LsaMergeStatus::ACCEPTED);
	auto payload = lsdb.BuildDeltaPayload(0, "region_south", 3, 98765);
	REQUIRE(payload.node_id == "region_south");
	REQUIRE(payload.epoch == 3);
	REQUIRE(payload.uptime_ms == 98765);
	REQUIRE(payload.head_rx_seq == 1);
	REQUIRE(payload.lsas.size() == 1);

	const std::string delta_json = EncodeLsdbDeltaJson(payload);
	LsdbDeltaPayload decoded_delta;
	REQUIRE(DecodeLsdbDeltaJson(delta_json, decoded_delta, err));
	REQUIRE(decoded_delta.node_id == "region_south");
	REQUIRE(decoded_delta.epoch == 3);
	REQUIRE(decoded_delta.uptime_ms == 98765);
	REQUIRE(decoded_delta.head_rx_seq == 1);
	REQUIRE(decoded_delta.lsas.size() == 1);
	REQUIRE(decoded_delta.lsas[0].node_id == "region_south");

	// Reject malformed JSON
	Lsa bad_lsa;
	REQUIRE_FALSE(DecodeLsaJson("{bad", bad_lsa, err));
	REQUIRE_FALSE(DecodeLsaJson(R"({"node_id":"","epoch":1,"seq":1})", bad_lsa, err));
	REQUIRE_FALSE(DecodeLsaJson(R"({"node_id":"x","epoch":-1,"seq":1})", bad_lsa, err));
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

TEST_CASE("LSDB propagates updated catalog_digest and stats_digest across sequence bumps", "[lsdb][opt7]") {
	Ed25519KeyPair shard_keys;
	std::string err;
	REQUIRE(GenerateEd25519KeyPair(shard_keys, err));
	const std::string shard_pk = Base64UrlEncode(shard_keys.public_key.data(), shard_keys.public_key.size());

	Lsdb lsdb;
	Lsa lsa1 = MakeSampleLsa("shard_01", 1, 1, shard_pk);
	lsa1.catalog_digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	lsa1.stats_digest = "1111111111111111111111111111111111111111111111111111111111111111";
	REQUIRE(lsdb.MergeLsa(lsa1, 1000) == LsaMergeStatus::ACCEPTED);

	// After a write, stats_digest changes while catalog_digest stays identical -> higher seq updates LSDB.
	Lsa lsa2 = lsa1;
	lsa2.seq = 2;
	lsa2.stats_digest = "2222222222222222222222222222222222222222222222222222222222222222";
	REQUIRE(lsdb.MergeLsa(lsa2, 2000) == LsaMergeStatus::ACCEPTED);

	auto latest = lsdb.GetLsa("shard_01");
	REQUIRE(latest.has_value());
	REQUIRE(latest->catalog_digest == lsa1.catalog_digest);
	REQUIRE(latest->stats_digest == lsa2.stats_digest);

	// Signature covers stats_digest and catalog_digest (tampering stats_digest fails verification).
	std::string sig;
	REQUIRE(SignLsaFields("shard_01", 1, 2, "[]", lsa2.catalog_digest, lsa2.stats_digest, shard_pk, "",
	                      shard_keys.private_key, sig, err));
	REQUIRE(VerifyLsaFields("shard_01", 1, 2, "[]", lsa2.catalog_digest, lsa2.stats_digest, shard_pk, "", sig,
	                        shard_pk));
	REQUIRE_FALSE(VerifyLsaFields("shard_01", 1, 2, "[]", lsa2.catalog_digest, lsa1.stats_digest, shard_pk, "", sig,
	                              shard_pk));
}

TEST_CASE("LSDB delta propagates string zone-map stats_digest invalidation across peers", "[lsdb][w4]") {
	Lsdb lsdb;
	Lsa shard_emea = MakeSampleLsa("shard_emea", 1, 1, "pk_emea");
	shard_emea.stats_digest = "str_stats_emea_v1";
	REQUIRE(lsdb.MergeLsa(shard_emea, 1000) == LsaMergeStatus::ACCEPTED);
	const uint64_t rx1 = lsdb.HeadRxSeq();

	// Inserting a new string region value bumps stats_digest + seq; delta since rx1 carries only the update.
	Lsa shard_emea_v2 = shard_emea;
	shard_emea_v2.seq = 2;
	shard_emea_v2.stats_digest = "str_stats_emea_v2_with_apac";
	REQUIRE(lsdb.MergeLsa(shard_emea_v2, 2000) == LsaMergeStatus::ACCEPTED);

	auto deltas = lsdb.GetDeltasSince(rx1);
	REQUIRE(deltas.size() == 1);
	REQUIRE(deltas[0].node_id == "shard_emea");
	REQUIRE(deltas[0].stats_digest == "str_stats_emea_v2_with_apac");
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
