#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace quack_mesh {

inline constexpr double kDefaultBloomTargetFpr = 0.01;
inline constexpr uint64_t kDefaultBloomSeed = 0x9E3779B97F4A7C15ULL;
inline constexpr uint8_t kBloomFormatVersion = 1;
inline constexpr uint8_t kMaxBloomHashes = 32;
inline constexpr size_t kBloomHeaderBytes = 24;
inline constexpr uint64_t kMaxBloomBits = 512ULL * 1024ULL * 1024ULL; // 64 MiB max bitset

class BloomFilter {
public:
	BloomFilter() = default;

	/// Constructs a Bloom filter sized for `expected_items` and `target_fpr` (clamped safely).
	explicit BloomFilter(size_t expected_items, double target_fpr = kDefaultBloomTargetFpr,
	                     uint64_t seed = kDefaultBloomSeed);

	/// Validated factory: rejects invalid `target_fpr` (<= 0 or >= 1 or NaN) and oversized allocations.
	static bool Create(size_t expected_items, double target_fpr, BloomFilter &out, std::string &err,
	                   uint64_t seed = kDefaultBloomSeed);

	void Add(const uint8_t *data, size_t len);
	void Add(const std::string &key);
	void AddInt64(int64_t key);

	bool Contains(const uint8_t *data, size_t len) const;
	bool Contains(const std::string &key) const;
	bool ContainsInt64(int64_t key) const;

	/// Deterministic portable little-endian binary serialization.
	std::vector<uint8_t> Serialize() const;

	/// Validates magic, version, header fields, bounds, and exact payload byte length.
	static bool Deserialize(const uint8_t *data, size_t len, BloomFilter &out, std::string &err);
	static bool Deserialize(const std::vector<uint8_t> &blob, BloomFilter &out, std::string &err);

	/// Bitwise-OR merges `other` into `*this` if parameters (num_bits, num_hashes, seed) match.
	bool Merge(const BloomFilter &other, std::string &err);

	void Clear();

	uint64_t NumBits() const {
		return num_bits_;
	}
	size_t NumBytes() const {
		return (static_cast<size_t>(num_bits_) + 7) / 8;
	}
	uint8_t NumHashes() const {
		return num_hashes_;
	}
	uint64_t Seed() const {
		return seed_;
	}
	double TargetFpr() const {
		return target_fpr_;
	}
	size_t SerializedSize() const {
		return kBloomHeaderBytes + NumBytes();
	}
	bool Empty() const {
		return num_bits_ == 0;
	}

private:
	uint64_t num_bits_ = 0;
	uint8_t num_hashes_ = 0;
	uint64_t seed_ = kDefaultBloomSeed;
	double target_fpr_ = kDefaultBloomTargetFpr;
	std::vector<uint64_t> words_;
};

} // namespace quack_mesh
