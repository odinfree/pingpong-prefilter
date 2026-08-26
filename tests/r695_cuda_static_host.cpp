#define R695_CUDA_STATIC_HOST 1
#include "../gpu_filter/pingpong_filter.cu"

#include <cstdio>

namespace {

void init_model(const r695_ppfs::Checkpoint &checkpoint) {
    for (int i = 0; i < 24; ++i) c_RC[i] = H_RC[i];
    for (int i = 0; i < 4; ++i) c_PMOD[i] = H_PMOD[i];
    for (int width = 0; width <= VALUE_WIDTH; ++width) {
        for (int limb = 0; limb < 5; ++limb) {
            const int low = 64 * limb;
            c_masks[width][limb] = width >= low + 64
                ? ~0ULL
                : (width > low ? ((1ULL << (width - low)) - 1ULL) : 0ULL);
        }
    }
    c_rounds_div = static_cast<int>(checkpoint.meta.rounds_div);
    c_rounds_mul = static_cast<int>(checkpoint.meta.rounds_mul);
    c_fold_div = static_cast<int>(checkpoint.meta.fold_div);
    c_fold_mul = static_cast<int>(checkpoint.meta.fold_mul);
    c_endpoint_div_m = static_cast<int>(checkpoint.meta.endpoint_div_m);
    c_endpoint_mul_m = static_cast<int>(checkpoint.meta.endpoint_mul_m);
    c_round1_m = static_cast<int>(checkpoint.meta.round1_m);
    c_seed_m = static_cast<int>(checkpoint.meta.seed_m);
    for (int round = 0; round < c_rounds_div; ++round) {
        c_wid_div[round] = checkpoint.meta.wid_div[round];
    }
    for (int round = 0; round < c_rounds_mul; ++round) {
        c_wid_mul[round] = checkpoint.meta.wid_mul[round];
    }
}

void init_sponge(const r695_ppfs::Checkpoint &checkpoint) {
    for (int i = 0; i < 25; ++i) c_state0[i] = checkpoint.state[i];
    const std::size_t length = checkpoint.residual_len + TAIL_OPS * ABSORB_BPO;
    const std::size_t full_blocks = length / RATE;
    const std::size_t block_count = full_blocks + 1;
    if (block_count > MAX_BLK) throw std::runtime_error("static sponge exceeds MAX_BLK");
    std::vector<u8> stream_bytes(block_count * RATE, 0);
    std::memcpy(stream_bytes.data(), checkpoint.residual.data(), checkpoint.residual_len);
    for (int op = 0; op < TAIL_OPS; ++op) {
        std::memcpy(stream_bytes.data() + checkpoint.residual_len + op * ABSORB_BPO,
                    checkpoint.tail[op].data(), ABSORB_BPO);
    }
    for (int op = 0; op < TAIL_OPS; ++op) {
        const std::size_t offset = checkpoint.residual_len + op * ABSORB_BPO + 17;
        for (int byte = 0; byte < 8; ++byte) stream_bytes[offset + byte] = 0;
        const u32 block = static_cast<u32>(offset / RATE);
        const u32 lane = static_cast<u32>((offset % RATE) / 8);
        const u32 shift = static_cast<u32>(8 * (offset % 8));
        const u32 nonce_bit = static_cast<u32>(op / 2);
        c_patch[op] = block | (lane << 8) | (shift << 13) | (nonce_bit << 19);
    }
    stream_bytes[length] ^= 0x1f;
    stream_bytes[full_blocks * RATE + RATE - 1] ^= 0x80;
    for (std::size_t block = 0; block < block_count; ++block) {
        for (int lane = 0; lane < 17; ++lane) {
            std::memcpy(&c_stream[block * 17 + lane],
                        &stream_bytes[block * RATE + lane * 8], 8);
        }
    }
    c_nblk = static_cast<int>(block_count);
}

void print_u4(const char *name, const u64 value[4]) {
    std::printf("%s=%016llx%016llx%016llx%016llx\n",
                name, value[3], value[2], value[1], value[0]);
}

bool equal_u4(const u64 left[4], const u64 right[4]) {
    return left[0] == right[0] && left[1] == right[1] &&
           left[2] == right[2] && left[3] == right[3];
}

unsigned long long screen_nonce_host(u64 nonce, const std::vector<u64> &comb) {
    std::vector<u64> xof(static_cast<std::size_t>(NUM_TESTS) * 8);
    SqState sponge{};
    fs_init_kernel(&nonce, 1, &sponge);
    fs_squeeze_kernel(&sponge, xof.data(), 1, NUM_TESTS * 8, NUM_TESTS * 8, nullptr);

    std::vector<Jac> jacobians(static_cast<std::size_t>(NUM_TESTS) * 2);
    for (int shot = 0; shot < NUM_TESTS; ++shot) {
        const u64 *words = &xof[static_cast<std::size_t>(shot) * 8];
        comb_mul2(&jacobians[2 * shot], &jacobians[2 * shot + 1],
                  words, words + 4, comb.data());
    }
    std::vector<u64> affine;
    h_batch_to_affine(jacobians, affine);
    unsigned long long mismatches = 0;
    u32 tape[TAPE_WORDS] = {0};
    for (int shot = 0; shot < NUM_TESTS; ++shot) {
        const u64 *tx = &affine[static_cast<std::size_t>(2 * shot) * 8];
        const u64 *ty = tx + 4;
        const u64 *ox = &affine[static_cast<std::size_t>(2 * shot + 1) * 8];
        const u64 *oy = ox + 4;
        const int target_infinity = u4_is_zero(tx) && u4_is_zero(ty);
        const int other_infinity = u4_is_zero(ox) && u4_is_zero(oy);
        mismatches += static_cast<unsigned long long>(
            shot_verdict(tx, ty, ox, oy, target_infinity, other_infinity, tape));
    }
    return mismatches;
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 2 || argc > 3 || (argc == 3 && std::string(argv[2]) != "--fixed32")) {
        std::fprintf(stderr,
            "usage: r695_cuda_static_host <exact-final.ppfsckp2> [--fixed32]\n");
        return 2;
    }
    try {
        const r695_ppfs::Checkpoint checkpoint = r695_ppfs::load_authenticated(
            argv[1], r695_ppfs::kOps, r695_ppfs::kOpsSha256);
        init_model(checkpoint);
        init_sponge(checkpoint);

        if (argc == 3) {
            std::vector<u64> comb;
            build_comb(comb);
            for (u64 nonce = r695_ppfs::kBaseNonce;
                 nonce < r695_ppfs::kBaseNonce + 32; ++nonce) {
                std::printf("%llu %llu\n", nonce, screen_nonce_host(nonce, comb));
                std::fflush(stdout);
            }
            return 0;
        }

        // Restored exact CPU selftest vector, sealed to ee4a71db... against
        // artifact 580e4aab... and checkpoint 8e7d46e5....
        const u64 tx[4] = {
            0x65de3855cff0bf49ULL, 0x9faf388ec9405d01ULL,
            0xea2a499cf854248bULL, 0x45b89d2f7056b6e8ULL,
        };
        const u64 ty[4] = {
            0x8eec36fcd195deb6ULL, 0x4ff919b3e2452086ULL,
            0x46602f9997c4c8b8ULL, 0x13219dcc8b07ed63ULL,
        };
        const u64 ox[4] = {
            0xd582dbb9546e0351ULL, 0xe79e3e43ff7785d7ULL,
            0x84a5306219ce92b0ULL, 0x6fb1f0489ae2ddd5ULL,
        };
        const u64 oy[4] = {
            0x5e847c7289945821ULL, 0x486d81e0bb057905ULL,
            0x04927b0d8d91fdddULL, 0x6e06d98d26bee584ULL,
        };
        const u64 expected_x[4] = {
            0xbe27a69a7028aaa1ULL, 0xc8dd98b696ddff49ULL,
            0xe8f5a3e0f60c6b64ULL, 0x406a41bbcc40bdfaULL,
        };
        const u64 expected_y[4] = {
            0x2b842c82c89be82fULL, 0xe2f0dfd6aafcbd04ULL,
            0x5f1353230ff8f7d4ULL, 0xc31643d3e1ac4ce6ULL,
        };
        u32 tape[TAPE_WORDS] = {0};
        u64 got_x[4], got_y[4];
        point_add_classical(got_x, got_y, tx, ty, ox, oy, tape);
        print_u4("known_gx", got_x);
        print_u4("known_gy", got_y);
        std::printf("binding_width_sha256=%s\n", checkpoint.meta.width_sha256.c_str());
        std::printf("binding_phase=disabled\n");
        if (!equal_u4(got_x, expected_x) || !equal_u4(got_y, expected_y)) {
            std::fprintf(stderr, "static device-model known vector mismatch\n");
            return 1;
        }
        return 0;
    } catch (const std::exception &error) {
        std::fprintf(stderr, "r695_cuda_static_host: %s\n", error.what());
        return 2;
    }
}
