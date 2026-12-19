#include "quack_mesh/bloom.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace quack_mesh {

namespace {

constexpr uint8_t kBloomMagic[4] = {'Q', 'M', 'B', '1'};
constexpr double kLn2 = 0.69314718055994530942;

uint64_t SplitMix64(uint64_t x) noexcept {
	x += 0x9E3779B97F4A7C15ULL;
	x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
	x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
	return x ^ (x >> 31);
}

uint64_t Rotl64(uint64_t x, unsigned int b) noexcept {
	return (x << b) | (x >> (64U - b));
}

uint64_t ReadLe64(const uint8_t *p) noexcept {
	return static_cast<uint64_t>(p[0]) | (static_cast<uint64_t>(p[1]) << 8) | (static_cast<uint64_t>(p[2]) << 16) |
	       (static_cast<uint64_t>(p[3]) << 24) | (static_cast<uint64_t>(p[4]) << 32) |
	       (static_cast<uint64_t>(p[5]) << 40) | (static_cast<uint64_t>(p[6]) << 48) |
	       (static_cast<uint64_t>(p[7]) << 56);
}

void WriteLe64(uint8_t *p, uint64_t v) noexcept {
	p[0] = static_cast<uint8_t>(v & 0xFFU);
	p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
	p[2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
	p[3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
	p[4] = static_cast<uint8_t>((v >> 32) & 0xFFU);
	p[5] = static_cast<uint8_t>((v >> 40) & 0xFFU);
	p[6] = static_cast<uint8_t>((v >> 48) & 0xFFU);
	p[7] = static_cast<uint8_t>((v >> 56) & 0xFFU);
}

void SipRound(uint64_t &v0, uint64_t &v1, uint64_t &v2, uint64_t &v3) noexcept {
	v0 += v1;
	v1 = Rotl64(v1, 13);
	v1 ^= v0;
	v0 = Rotl64(v0, 32);
	v2 += v3;
	v3 = Rotl64(v3, 16);
	v3 ^= v2;
	v0 += v3;
	v3 = Rotl64(v3, 21);
	v3 ^= v0;
	v2 += v1;
	v1 = Rotl64(v1, 17);
	v1 ^= v2;
	v2 = Rotl64(v2, 32);
}

uint64_t SipHash24(uint64_t k0, uint64_t k1, const uint8_t *data, size_t len) noexcept {
	uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
	uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
	uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
	uint64_t v3 = 0x7465646279746573ULL ^ k1;

	const size_t blocks = len / 8;
	for (size_t i = 0; i < blocks; ++i) {
		uint64_t m = ReadLe64(data + i * 8);
		v3 ^= m;
		SipRound(v0, v1, v2, v3);
		SipRound(v0, v1, v2, v3);
		v0 ^= m;
	}

	uint64_t tail = static_cast<uint64_t>(len & 0xFFU) << 56;
	const size_t rem = len & 7U;
	const uint8_t *tail_ptr = data + blocks * 8;
	for (size_t i = 0; i < rem; ++i) {
		tail |= static_cast<uint64_t>(tail_ptr[i]) << (8U * i);
	}

	v3 ^= tail;
	SipRound(v0, v1, v2, v3);
	SipRound(v0, v1, v2, v3);
	v0 ^= tail;

	v2 ^= 0xFFU;
	SipRound(v0, v1, v2, v3);
	SipRound(v0, v1, v2, v3);
	SipRound(v0, v1, v2, v3);
	SipRound(v0, v1, v2, v3);

	return v0 ^ v1 ^ v2 ^ v3;
}

void ComputeDoubleHash(uint64_t seed, const uint8_t *data, size_t len, uint64_t &h1, uint64_t &h2) noexcept {
	static const uint8_t kEmptyByte = 0;
	const uint8_t *ptr = (data != nullptr) ? data : &kEmptyByte;
	const uint64_t k0 = SplitMix64(seed);
	const uint64_t k1 = SplitMix64(k0);
	const uint64_t k2 = SplitMix64(k1);
	const uint64_t k3 = SplitMix64(k2);
	h1 = SipHash24(k0, k1, ptr, len);
	h2 = SipHash24(k2, k3, ptr, len);
}

bool ComputeSizing(size_t expected_items, double target_fpr, uint64_t &num_bits_out, uint8_t &num_hashes_out,
                   std::string &err) {
	if (!std::isfinite(target_fpr) || target_fpr <= 0.0 || target_fpr >= 1.0) {
		err = "BloomFilter target_fpr must be strictly between 0 and 1";
		return false;
	}
	const double n = static_cast<double>(std::max<size_t>(expected_items, 1));
	const double raw_bits = std::ceil((-n * std::log(target_fpr)) / (kLn2 * kLn2));
	if (!std::isfinite(raw_bits) || raw_bits > static_cast<double>(kMaxBloomBits)) {
		err = "BloomFilter requested size exceeds maximum allowed bits";
		return false;
	}
	uint64_t bits = static_cast<uint64_t>(std::max(raw_bits, 64.0));
	// Round up to multiple of 64 bits for clean word alignment.
	bits = ((bits + 63ULL) / 64ULL) * 64ULL;
	if (bits > kMaxBloomBits) {
		err = "BloomFilter rounded size exceeds maximum allowed bits";
		return false;
	}

	const double raw_k = std::round((static_cast<double>(bits) / n) * kLn2);
	const uint8_t k = static_cast<uint8_t>(std::clamp(static_cast<int>(raw_k), 1, static_cast<int>(kMaxBloomHashes)));

	num_bits_out = bits;
	num_hashes_out = k;
	return true;
}

} // namespace

BloomFilter::BloomFilter(size_t expected_items, double target_fpr, uint64_t seed) {
	double clamped_fpr = std::isfinite(target_fpr) ? std::clamp(target_fpr, 1e-6, 0.5) : kDefaultBloomTargetFpr;
	BloomFilter tmp;
	std::string err;
	if (Create(expected_items, clamped_fpr, tmp, err, seed)) {
		*this = std::move(tmp);
	}
}

bool BloomFilter::Create(size_t expected_items, double target_fpr, BloomFilter &out, std::string &err, uint64_t seed) {
	err.clear();
	uint64_t num_bits = 0;
	uint8_t num_hashes = 0;
	if (!ComputeSizing(expected_items, target_fpr, num_bits, num_hashes, err)) {
		return false;
	}

	BloomFilter bf;
	bf.num_bits_ = num_bits;
	bf.num_hashes_ = num_hashes;
	bf.seed_ = seed;
	bf.target_fpr_ = target_fpr;
	bf.words_.assign((num_bits + 63ULL) / 64ULL, 0ULL);
	out = std::move(bf);
	return true;
}

void BloomFilter::Add(const uint8_t *data, size_t len) {
	if (num_bits_ == 0 || num_hashes_ == 0) {
		return;
	}
	uint64_t h1 = 0;
	uint64_t h2 = 0;
	ComputeDoubleHash(seed_, data, len, h1, h2);

	const uint64_t m = num_bits_;
	const uint64_t step = h2 % m;
	uint64_t pos = h1 % m;
	for (uint8_t i = 0; i < num_hashes_; ++i) {
		words_[pos >> 6U] |= (1ULL << (pos & 63U));
		pos = (pos + step + i) % m;
	}
}

void BloomFilter::Add(const std::string &key) {
	Add(reinterpret_cast<const uint8_t *>(key.data()), key.size());
}

void BloomFilter::AddInt64(int64_t key) {
	uint8_t buf[8];
	WriteLe64(buf, static_cast<uint64_t>(key));
	Add(buf, sizeof(buf));
}

bool BloomFilter::Contains(const uint8_t *data, size_t len) const {
	if (num_bits_ == 0 || num_hashes_ == 0) {
		return false;
	}
	uint64_t h1 = 0;
	uint64_t h2 = 0;
	ComputeDoubleHash(seed_, data, len, h1, h2);

	const uint64_t m = num_bits_;
	const uint64_t step = h2 % m;
	uint64_t pos = h1 % m;
	for (uint8_t i = 0; i < num_hashes_; ++i) {
		if ((words_[pos >> 6U] & (1ULL << (pos & 63U))) == 0) {
			return false;
		}
		pos = (pos + step + i) % m;
	}
	return true;
}

bool BloomFilter::Contains(const std::string &key) const {
	return Contains(reinterpret_cast<const uint8_t *>(key.data()), key.size());
}

bool BloomFilter::ContainsInt64(int64_t key) const {
	uint8_t buf[8];
	WriteLe64(buf, static_cast<uint64_t>(key));
	return Contains(buf, sizeof(buf));
}

std::vector<uint8_t> BloomFilter::Serialize() const {
	const size_t payload_bytes = NumBytes();
	std::vector<uint8_t> out(kBloomHeaderBytes + payload_bytes, 0);

	std::memcpy(out.data(), kBloomMagic, sizeof(kBloomMagic));
	out[4] = kBloomFormatVersion;
	out[5] = num_hashes_;
	out[6] = 0;
	out[7] = 0;
	WriteLe64(out.data() + 8, num_bits_);
	WriteLe64(out.data() + 16, seed_);

	for (size_t i = 0; i < payload_bytes; ++i) {
		const uint64_t word = words_[i / 8];
		out[kBloomHeaderBytes + i] = static_cast<uint8_t>((word >> ((i % 8) * 8U)) & 0xFFU);
	}
	return out;
}

bool BloomFilter::Deserialize(const uint8_t *data, size_t len, BloomFilter &out, std::string &err) {
	err.clear();
	if (data == nullptr || len < kBloomHeaderBytes) {
		err = "BloomFilter blob shorter than 24-byte header";
		return false;
	}
	if (std::memcmp(data, kBloomMagic, sizeof(kBloomMagic)) != 0) {
		err = "invalid BloomFilter magic";
		return false;
	}
	if (data[4] != kBloomFormatVersion) {
		err = "unsupported BloomFilter format version";
		return false;
	}
	const uint8_t k = data[5];
	if (k == 0 || k > kMaxBloomHashes) {
		err = "invalid BloomFilter hash count";
		return false;
	}
	if (data[6] != 0 || data[7] != 0) {
		err = "non-zero reserved flags in BloomFilter header";
		return false;
	}

	const uint64_t num_bits = ReadLe64(data + 8);
	const uint64_t seed = ReadLe64(data + 16);
	if (num_bits == 0 || num_bits > kMaxBloomBits) {
		err = "BloomFilter num_bits out of bounds";
		return false;
	}

	const uint64_t expected_payload = (num_bits + 7ULL) / 8ULL;
	if (len - kBloomHeaderBytes != expected_payload) {
		err = "BloomFilter payload length mismatch";
		return false;
	}

	BloomFilter bf;
	bf.num_bits_ = num_bits;
	bf.num_hashes_ = k;
	bf.seed_ = seed;
	bf.words_.assign((num_bits + 63ULL) / 64ULL, 0ULL);

	const uint8_t *payload = data + kBloomHeaderBytes;
	for (size_t i = 0; i < static_cast<size_t>(expected_payload); ++i) {
		bf.words_[i / 8] |= static_cast<uint64_t>(payload[i]) << ((i % 8) * 8U);
	}

	out = std::move(bf);
	return true;
}

bool BloomFilter::Deserialize(const std::vector<uint8_t> &blob, BloomFilter &out, std::string &err) {
	return Deserialize(blob.data(), blob.size(), out, err);
}

bool BloomFilter::Merge(const BloomFilter &other, std::string &err) {
	err.clear();
	if (num_bits_ == 0 || num_bits_ != other.num_bits_ || num_hashes_ != other.num_hashes_ || seed_ != other.seed_) {
		err = "cannot merge incompatible BloomFilters";
		return false;
	}
	for (size_t i = 0; i < words_.size(); ++i) {
		words_[i] |= other.words_[i];
	}
	return true;
}

void BloomFilter::Clear() {
	std::fill(words_.begin(), words_.end(), 0ULL);
}

} // namespace quack_mesh
