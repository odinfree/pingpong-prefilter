#ifndef R695_PPFS_CHECKPOINT_HPP
#define R695_PPFS_CHECKPOINT_HPP

#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace r695_ppfs {

constexpr std::size_t kRate = 136;
constexpr std::size_t kTailOps = 96;
constexpr std::size_t kAbsorbBytesPerOp = 49;
constexpr std::size_t kCheckpointPayloadBytes = 8'146;
constexpr std::size_t kCheckpointBytes = 16 + kCheckpointPayloadBytes;
constexpr std::uint64_t kOps = 12'733'855;
constexpr std::uint64_t kResidualLen = 97;
constexpr std::uint64_t kBaseNonce = 11'024'017'180'859;
constexpr const char *kCheckpointSha256 =
    "8e7d46e51bd99e6555edffab89553902f1e12c03173e96cfe300df898de65607";
constexpr const char *kOpsSha256 =
    "580e4aab1d9ea6361e412ad432bc0a719d7655114b621f0d419ebd6acd154a8f";
constexpr const char *kWidthSha256 =
    "5fc4fbc546ec18b955810a28d019050d727f7cbba27b7e417883690fb7507747";
constexpr const char *kSourceCommit =
    "56e6535a4f7c09c5316cceef58e9d2b226022d27";
constexpr const char *kSourceTree =
    "8acf4d0bbbf4d0158533f935a48fbf8fc579a17d";
constexpr const char *kOfficialBaseCommit =
    "1f99759dbd3983cbc850175caad96eb57b4dc461";
constexpr const char *kPingpongSha256 =
    "867a9a4354c521dc88cfce5ad2e90b0778f0c60934bd6ca3edac28fdb033c782";
constexpr const char *kBindingSha256 =
    "830b779c89d8f6c0d94c9391e0f89373fc0f613c6f5d397c66627b82fb0111fc";

inline std::uint32_t rotr32(std::uint32_t value, unsigned int count) {
    return (value >> count) | (value << (32U - count));
}

inline void sha256_transform(std::uint32_t state[8], const unsigned char block[64]) {
    static constexpr std::uint32_t kRound[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
    };
    std::uint32_t words[64];
    for (int i = 0; i < 16; ++i) {
        const int offset = i * 4;
        words[i] =
            (static_cast<std::uint32_t>(block[offset]) << 24) |
            (static_cast<std::uint32_t>(block[offset + 1]) << 16) |
            (static_cast<std::uint32_t>(block[offset + 2]) << 8) |
            static_cast<std::uint32_t>(block[offset + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        const std::uint32_t s0 =
            rotr32(words[i - 15], 7) ^ rotr32(words[i - 15], 18) ^
            (words[i - 15] >> 3);
        const std::uint32_t s1 =
            rotr32(words[i - 2], 17) ^ rotr32(words[i - 2], 19) ^
            (words[i - 2] >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }
    std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    std::uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        const std::uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        const std::uint32_t choose = (e & f) ^ ((~e) & g);
        const std::uint32_t t1 = h + s1 + choose + kRound[i] + words[i];
        const std::uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t t2 = s0 + majority;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

inline std::array<unsigned char, 32> sha256(
    const unsigned char *data,
    std::size_t size
) {
    std::uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    std::size_t offset = 0;
    while (size - offset >= 64) {
        sha256_transform(state, data + offset);
        offset += 64;
    }
    unsigned char final_blocks[128] = {0};
    const std::size_t remainder = size - offset;
    if (remainder != 0) std::memcpy(final_blocks, data + offset, remainder);
    final_blocks[remainder] = 0x80;
    const std::size_t final_size = remainder < 56 ? 64 : 128;
    if (size > std::numeric_limits<std::uint64_t>::max() / 8U) {
        throw std::runtime_error("SHA-256 input is too large");
    }
    const std::uint64_t bit_length = static_cast<std::uint64_t>(size) * 8U;
    for (int i = 0; i < 8; ++i) {
        final_blocks[final_size - 1 - static_cast<std::size_t>(i)] =
            static_cast<unsigned char>(bit_length >> (i * 8));
    }
    sha256_transform(state, final_blocks);
    if (final_size == 128) sha256_transform(state, final_blocks + 64);
    std::array<unsigned char, 32> output{};
    for (int i = 0; i < 8; ++i) {
        output[i * 4] = static_cast<unsigned char>(state[i] >> 24);
        output[i * 4 + 1] = static_cast<unsigned char>(state[i] >> 16);
        output[i * 4 + 2] = static_cast<unsigned char>(state[i] >> 8);
        output[i * 4 + 3] = static_cast<unsigned char>(state[i]);
    }
    return output;
}

inline std::array<unsigned char, 32> sha256(const std::vector<unsigned char> &data) {
    return sha256(data.data(), data.size());
}

inline std::string hex(const unsigned char *bytes, std::size_t size) {
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < size; ++i) {
        output << std::setw(2) << static_cast<unsigned int>(bytes[i]);
    }
    return output.str();
}

inline std::string hex(const std::array<unsigned char, 32> &bytes) {
    return hex(bytes.data(), bytes.size());
}

inline std::vector<unsigned char> read_exact_file(const std::string &path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input) throw std::runtime_error("cannot open checkpoint: " + path);
    const std::streampos end = input.tellg();
    if (end < 0 || static_cast<std::uint64_t>(end) != kCheckpointBytes) {
        throw std::runtime_error("checkpoint size mismatch: expected 8162 bytes");
    }
    std::vector<unsigned char> bytes(kCheckpointBytes);
    input.seekg(0);
    input.read(reinterpret_cast<char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    if (!input || input.gcount() != static_cast<std::streamsize>(bytes.size())) {
        throw std::runtime_error("checkpoint read was truncated");
    }
    return bytes;
}

class Cursor {
public:
    explicit Cursor(const std::vector<unsigned char> &bytes) : bytes_(bytes), position_(0) {}

    const unsigned char *take(std::size_t length) {
        if (length > bytes_.size() - position_) {
            throw std::runtime_error("checkpoint payload is truncated");
        }
        const unsigned char *result = bytes_.data() + position_;
        position_ += length;
        return result;
    }

    std::uint64_t u64_le() {
        const unsigned char *bytes = take(8);
        std::uint64_t value = 0;
        for (int i = 7; i >= 0; --i) value = (value << 8) | bytes[i];
        return value;
    }

    std::uint16_t u16_le() {
        const unsigned char *bytes = take(2);
        return static_cast<std::uint16_t>(bytes[0]) |
            static_cast<std::uint16_t>(bytes[1] << 8);
    }

    std::size_t position() const { return position_; }

private:
    const std::vector<unsigned char> &bytes_;
    std::size_t position_;
};

inline void require(bool condition, const std::string &message) {
    if (!condition) throw std::runtime_error(message);
}

inline bool lower_hex(const unsigned char *bytes, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i) {
        if (!(bytes[i] >= '0' && bytes[i] <= '9') &&
            !(bytes[i] >= 'a' && bytes[i] <= 'f')) return false;
    }
    return true;
}

struct Metadata {
    std::uint64_t n_ops = 0;
    std::uint64_t rounds_div = 0;
    std::uint64_t rounds_mul = 0;
    std::uint64_t fold_div = 0;
    std::uint64_t fold_mul = 0;
    std::uint64_t endpoint_div_m = 0;
    std::uint64_t endpoint_mul_m = 0;
    std::uint64_t round1_m = 0;
    std::uint64_t seed_m = 0;
    std::uint64_t flag_w = 0;
    std::uint64_t chunk_w = 0;
    std::string source_commit;
    std::string source_tree;
    std::string official_base_commit;
    std::string pingpong_sha256;
    std::string binding_sha256;
    std::string ops_sha256;
    std::string width_sha256;
    std::vector<std::uint16_t> wid_div;
    std::vector<std::uint16_t> wid_mul;
};

struct Checkpoint {
    Metadata meta;
    std::array<std::uint64_t, 25> state{};
    std::array<unsigned char, kRate> residual{};
    std::array<std::array<unsigned char, kAbsorbBytesPerOp>, kTailOps> tail{};
    std::uint64_t residual_len = 0;
    std::uint64_t tail_nonce = 0;
    std::string checkpoint_sha256;
};

inline std::string fixed_string(Cursor &cursor, std::size_t length, const char *name) {
    const unsigned char *bytes = cursor.take(length);
    require(lower_hex(bytes, length), std::string(name) + " is not canonical lowercase hex");
    return std::string(reinterpret_cast<const char *>(bytes), length);
}

inline std::string fixed_hex(Cursor &cursor, std::size_t length) {
    const unsigned char *bytes = cursor.take(length);
    return hex(bytes, length);
}

inline Checkpoint load_authenticated(
    const std::string &path,
    std::uint64_t operator_ops,
    const std::string &operator_ops_sha256
) {
    require(operator_ops == kOps, "operator ops count mismatch: expected 12733855");
    require(operator_ops_sha256 == kOpsSha256,
            "operator ops SHA-256 mismatch: expected exact r695/W1265 artifact");

    const std::vector<unsigned char> bytes = read_exact_file(path);
    const std::string checkpoint_sha = hex(sha256(bytes));
    require(checkpoint_sha == kCheckpointSha256,
            "checkpoint SHA-256 mismatch: expected exact sealed PPFSCKP2");

    Cursor cursor(bytes);
    const unsigned char *magic = cursor.take(8);
    require(std::memcmp(magic, "PPFSCKP2", 8) == 0,
            "bad checkpoint magic: expected PPFSCKP2");
    require(cursor.u64_le() == kCheckpointPayloadBytes,
            "checkpoint payload length mismatch");

    Checkpoint checkpoint;
    checkpoint.checkpoint_sha256 = checkpoint_sha;
    checkpoint.meta.n_ops = cursor.u64_le();
    checkpoint.residual_len = cursor.u64_le();
    checkpoint.meta.source_commit = fixed_string(cursor, 40, "source commit");
    checkpoint.meta.source_tree = fixed_string(cursor, 40, "source tree");
    checkpoint.meta.official_base_commit = fixed_string(cursor, 40, "official base commit");
    checkpoint.meta.pingpong_sha256 = fixed_hex(cursor, 32);
    checkpoint.meta.binding_sha256 = fixed_hex(cursor, 32);
    checkpoint.meta.ops_sha256 = fixed_hex(cursor, 32);
    checkpoint.meta.rounds_div = cursor.u64_le();
    checkpoint.meta.rounds_mul = cursor.u64_le();
    checkpoint.meta.fold_div = cursor.u64_le();
    checkpoint.meta.fold_mul = cursor.u64_le();
    checkpoint.meta.endpoint_div_m = cursor.u64_le();
    checkpoint.meta.endpoint_mul_m = cursor.u64_le();
    checkpoint.meta.round1_m = cursor.u64_le();
    checkpoint.meta.seed_m = cursor.u64_le();
    checkpoint.meta.flag_w = cursor.u64_le();
    checkpoint.meta.chunk_w = cursor.u64_le();
    const std::uint64_t wid_div_len = cursor.u64_le();
    const std::uint64_t wid_mul_len = cursor.u64_le();

    require(checkpoint.meta.n_ops == kOps, "checkpoint ops count mismatch");
    require(checkpoint.residual_len == kResidualLen, "checkpoint residual length mismatch");
    require(checkpoint.meta.source_commit == kSourceCommit, "checkpoint source commit mismatch");
    require(checkpoint.meta.source_tree == kSourceTree, "checkpoint source tree mismatch");
    require(checkpoint.meta.official_base_commit == kOfficialBaseCommit,
            "checkpoint official base commit mismatch");
    require(checkpoint.meta.pingpong_sha256 == kPingpongSha256,
            "checkpoint pingpong source SHA-256 mismatch");
    require(checkpoint.meta.binding_sha256 == kBindingSha256,
            "checkpoint binding SHA-256 mismatch");
    require(checkpoint.meta.ops_sha256 == kOpsSha256, "checkpoint ops SHA-256 mismatch");
    require(checkpoint.meta.rounds_div == 695 && checkpoint.meta.rounds_mul == 694,
            "checkpoint round geometry mismatch");
    require(checkpoint.meta.fold_div == 54 && checkpoint.meta.fold_mul == 53,
            "checkpoint dual fold geometry mismatch");
    require(checkpoint.meta.endpoint_div_m == 54 && checkpoint.meta.endpoint_mul_m == 53,
            "checkpoint endpoint geometry mismatch");
    require(checkpoint.meta.round1_m == 58 && checkpoint.meta.seed_m == 66,
            "checkpoint round-one/seed geometry mismatch");
    require(checkpoint.meta.flag_w == 22 && checkpoint.meta.chunk_w == 22,
            "checkpoint compare geometry mismatch");
    require(wid_div_len == 695 && wid_mul_len == 694,
            "checkpoint width-array lengths mismatch");

    std::vector<unsigned char> width_bytes;
    width_bytes.reserve(static_cast<std::size_t>((wid_div_len + wid_mul_len) * 2));
    checkpoint.meta.wid_div.reserve(static_cast<std::size_t>(wid_div_len));
    checkpoint.meta.wid_mul.reserve(static_cast<std::size_t>(wid_mul_len));
    for (std::uint64_t i = 0; i < wid_div_len + wid_mul_len; ++i) {
        const std::uint16_t width = cursor.u16_le();
        require(width >= 8 && width <= 259, "checkpoint width is outside 8..=259");
        width_bytes.push_back(static_cast<unsigned char>(width));
        width_bytes.push_back(static_cast<unsigned char>(width >> 8));
        if (i < wid_div_len) checkpoint.meta.wid_div.push_back(width);
        else checkpoint.meta.wid_mul.push_back(width);
    }
    checkpoint.meta.width_sha256 = hex(sha256(width_bytes));
    require(checkpoint.meta.width_sha256 == kWidthSha256,
            "checkpoint WIDTH_SCHEDULE/WIDTH_REPAIR materialization mismatch");
    require(checkpoint.meta.wid_div.front() == 259 && checkpoint.meta.wid_div.back() == 8,
            "checkpoint divide width endpoints mismatch");
    require(checkpoint.meta.wid_mul.front() == 259 && checkpoint.meta.wid_mul.back() == 8,
            "checkpoint multiply width endpoints mismatch");

    for (std::uint64_t &lane : checkpoint.state) lane = cursor.u64_le();
    require(checkpoint.state[0] == 0xe02384f8b577020cULL,
            "checkpoint SHAKE state known vector mismatch");
    const unsigned char *residual = cursor.take(kRate);
    std::memcpy(checkpoint.residual.data(), residual, kRate);
    for (std::size_t i = static_cast<std::size_t>(checkpoint.residual_len); i < kRate; ++i) {
        require(checkpoint.residual[i] == 0, "checkpoint residual padding is not canonical zero");
    }

    for (std::size_t i = 0; i < kTailOps; ++i) {
        const unsigned char *record = cursor.take(kAbsorbBytesPerOp);
        std::memcpy(checkpoint.tail[i].data(), record, kAbsorbBytesPerOp);
        require(checkpoint.tail[i][0] == 6, "checkpoint tail contains a non-X operation");
    }
    require(cursor.position() == bytes.size(), "checkpoint has trailing bytes");

    std::uint64_t nonce = 0;
    for (std::size_t bit = 0; bit < 48; ++bit) {
        std::uint64_t first = 0, second = 0;
        std::memcpy(&first, checkpoint.tail[2 * bit].data() + 17, 8);
        std::memcpy(&second, checkpoint.tail[2 * bit + 1].data() + 17, 8);
        require(first == second && first <= 1, "checkpoint tail nonce pair mismatch");
        nonce |= first << bit;
    }
    checkpoint.tail_nonce = nonce;
    require(checkpoint.tail_nonce == kBaseNonce, "checkpoint base tail nonce mismatch");
    return checkpoint;
}

inline bool sha256_selftest() {
    static const unsigned char empty[1] = {0};
    const unsigned char abc[3] = {'a', 'b', 'c'};
    return hex(sha256(empty, 0)) ==
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" &&
           hex(sha256(abc, 3)) ==
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
}

}  // namespace r695_ppfs

#endif  // R695_PPFS_CHECKPOINT_HPP
