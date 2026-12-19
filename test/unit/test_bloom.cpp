#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/bloom.hpp"

#include <cstdint>
#include <string>
#include <vector>

using namespace quack_mesh;

TEST_CASE("BloomFilter has zero false negatives and deterministic binary serialization", "[bloom][serialize]") {
	BloomFilter bf;
	std::string err;
	REQUIRE(BloomFilter::Create(1000, 0.01, bf, err));
	REQUIRE(bf.NumBits() > 0);
	REQUIRE(bf.NumHashes() >= 1);

	for (int i = 0; i < 1000; ++i) {
		bf.Add("matnr_" + std::to_string(i));
		bf.AddInt64(1000000LL + i);
	}

	for (int i = 0; i < 1000; ++i) {
		REQUIRE(bf.Contains("matnr_" + std::to_string(i)));
		REQUIRE(bf.ContainsInt64(1000000LL + i));
	}

	const std::vector<uint8_t> blob1 = bf.Serialize();
	const std::vector<uint8_t> blob2 = bf.Serialize();
	REQUIRE(blob1 == blob2);
	REQUIRE(blob1.size() == bf.SerializedSize());

	BloomFilter restored;
	REQUIRE(BloomFilter::Deserialize(blob1, restored, err));
	REQUIRE(restored.NumBits() == bf.NumBits());
	REQUIRE(restored.NumHashes() == bf.NumHashes());
	REQUIRE(restored.Seed() == bf.Seed());
	REQUIRE(restored.Serialize() == blob1);

	for (int i = 0; i < 1000; ++i) {
		REQUIRE(restored.Contains("matnr_" + std::to_string(i)));
		REQUIRE(restored.ContainsInt64(1000000LL + i));
	}
}

TEST_CASE("BloomFilter enforces bounded 1% FPR and zero false negatives on 50k keys", "[bloom][fpr]") {
	constexpr size_t kNumKeys = 50000;
	BloomFilter bf;
	std::string err;
	REQUIRE(BloomFilter::Create(kNumKeys, 0.01, bf, err));

	for (size_t i = 0; i < kNumKeys; ++i) {
		bf.Add("inserted_key_" + std::to_string(i));
	}

	// Zero false negatives across all 50k inserted keys
	for (size_t i = 0; i < kNumKeys; ++i) {
		REQUIRE(bf.Contains("inserted_key_" + std::to_string(i)));
	}

	// Measure false positive rate on 50k disjoint keys
	size_t false_positives = 0;
	for (size_t i = 0; i < kNumKeys; ++i) {
		if (bf.Contains("absent_key_" + std::to_string(i))) {
			++false_positives;
		}
	}

	const double measured_fpr = static_cast<double>(false_positives) / static_cast<double>(kNumKeys);
	// Target FPR is 1%; allow statistical margin up to 1.6%
	REQUIRE(measured_fpr <= 0.016);

	// Tighter target FPR (0.1%) produces smaller empirical FPR
	BloomFilter tight;
	REQUIRE(BloomFilter::Create(10000, 0.001, tight, err));
	for (size_t i = 0; i < 10000; ++i) {
		tight.AddInt64(static_cast<int64_t>(i));
	}
	size_t tight_fp = 0;
	for (size_t i = 100000; i < 150000; ++i) {
		if (tight.ContainsInt64(static_cast<int64_t>(i))) {
			++tight_fp;
		}
	}
	REQUIRE(static_cast<double>(tight_fp) / 50000.0 <= 0.0025);
}

TEST_CASE("BloomFilter rejects malformed blobs and invalid parameters", "[bloom][validation]") {
	BloomFilter bad;
	std::string err;

	REQUIRE_FALSE(BloomFilter::Create(100, 0.0, bad, err));
	REQUIRE_FALSE(BloomFilter::Create(100, 1.0, bad, err));
	REQUIRE_FALSE(BloomFilter::Create(100, -0.05, bad, err));

	BloomFilter valid(256, 0.01);
	valid.Add("abc");
	const std::vector<uint8_t> good_blob = valid.Serialize();

	// Empty & truncated headers
	REQUIRE_FALSE(BloomFilter::Deserialize(std::vector<uint8_t>{}, bad, err));
	REQUIRE_FALSE(BloomFilter::Deserialize(std::vector<uint8_t>(good_blob.begin(), good_blob.begin() + 10), bad, err));

	// Bad magic
	{
		auto blob = good_blob;
		blob[0] = 'X';
		REQUIRE_FALSE(BloomFilter::Deserialize(blob, bad, err));
	}

	// Unsupported version
	{
		auto blob = good_blob;
		blob[4] = 99;
		REQUIRE_FALSE(BloomFilter::Deserialize(blob, bad, err));
	}

	// Invalid k == 0 and k > kMaxBloomHashes
	{
		auto blob = good_blob;
		blob[5] = 0;
		REQUIRE_FALSE(BloomFilter::Deserialize(blob, bad, err));
	}
	{
		auto blob = good_blob;
		blob[5] = 64;
		REQUIRE_FALSE(BloomFilter::Deserialize(blob, bad, err));
	}

	// Non-zero reserved bytes
	{
		auto blob = good_blob;
		blob[6] = 1;
		REQUIRE_FALSE(BloomFilter::Deserialize(blob, bad, err));
	}

	// Truncated payload or trailing bytes
	{
		auto blob = good_blob;
		blob.pop_back();
		REQUIRE_FALSE(BloomFilter::Deserialize(blob, bad, err));
	}
	{
		auto blob = good_blob;
		blob.push_back(0x00);
		REQUIRE_FALSE(BloomFilter::Deserialize(blob, bad, err));
	}

	// Zero num_bits in header
	{
		auto blob = good_blob;
		for (size_t i = 8; i < 16; ++i) {
			blob[i] = 0;
		}
		REQUIRE_FALSE(BloomFilter::Deserialize(blob, bad, err));
	}
}

TEST_CASE("BloomFilter Merge combines matching filters and rejects mismatched filters", "[bloom][merge]") {
	BloomFilter a(500, 0.01, 42);
	BloomFilter b(500, 0.01, 42);
	BloomFilter diff_seed(500, 0.01, 99);

	a.Add("k1");
	b.Add("k2");

	std::string err;
	REQUIRE(a.Merge(b, err));
	REQUIRE(a.Contains("k1"));
	REQUIRE(a.Contains("k2"));
	REQUIRE_FALSE(a.Merge(diff_seed, err));
}
