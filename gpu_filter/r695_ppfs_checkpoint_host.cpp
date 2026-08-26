#include "r695_ppfs_checkpoint.hpp"

#include <cerrno>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

std::uint64_t parse_u64(const std::string &value, const char *name) {
    if (value.empty() || value[0] == '-') throw std::runtime_error(std::string("bad ") + name);
    errno = 0;
    char *end = nullptr;
    const unsigned long long parsed = std::strtoull(value.c_str(), &end, 10);
    if (errno != 0 || end == value.c_str() || *end != '\0') {
        throw std::runtime_error(std::string("bad ") + name);
    }
    return static_cast<std::uint64_t>(parsed);
}

void selftest() {
    if (!r695_ppfs::sha256_selftest()) throw std::runtime_error("SHA-256 KAT failed");
    static const unsigned char empty[1] = {0};
    const unsigned char abc[3] = {'a', 'b', 'c'};
    std::cout << "sha256_empty=" << r695_ppfs::hex(r695_ppfs::sha256(empty, 0)) << '\n';
    std::cout << "sha256_abc=" << r695_ppfs::hex(r695_ppfs::sha256(abc, 3)) << '\n';
    std::cout << "binding_ops=" << r695_ppfs::kOps << '\n';
    std::cout << "binding_folds=54/53\n";
    std::cout << "binding_phase=disabled\n";
}

}  // namespace

int main(int argc, char **argv) {
    try {
        if (argc == 2 && std::string(argv[1]) == "--selftest") {
            selftest();
            return 0;
        }
        std::string checkpoint_path;
        std::string ops_sha;
        std::uint64_t ops = 0;
        bool have_ops = false;
        bool known_vector = false;
        for (int i = 1; i < argc; ++i) {
            const std::string arg = argv[i];
            auto next = [&]() -> std::string {
                if (++i >= argc) throw std::runtime_error("missing value for " + arg);
                return argv[i];
            };
            if (arg == "--checkpoint") checkpoint_path = next();
            else if (arg == "--ops") { ops = parse_u64(next(), "--ops"); have_ops = true; }
            else if (arg == "--ops-sha256") ops_sha = next();
            else if (arg == "--known-vector") known_vector = true;
            else throw std::runtime_error("unknown argument: " + arg);
        }
        if (checkpoint_path.empty() || !have_ops || ops_sha.empty()) {
            throw std::runtime_error(
                "usage: r695_ppfs_checkpoint_host --checkpoint PATH --ops COUNT "
                "--ops-sha256 HEX [--known-vector]"
            );
        }
        const r695_ppfs::Checkpoint checkpoint =
            r695_ppfs::load_authenticated(checkpoint_path, ops, ops_sha);
        std::cout << "checkpoint=authenticated\n";
        std::cout << "checkpoint_sha256=" << checkpoint.checkpoint_sha256 << '\n';
        std::cout << "ops=" << checkpoint.meta.n_ops << '\n';
        std::cout << "ops_sha256=" << checkpoint.meta.ops_sha256 << '\n';
        std::cout << "source_commit=" << checkpoint.meta.source_commit << '\n';
        std::cout << "rounds=" << checkpoint.meta.rounds_div << '/'
                  << checkpoint.meta.rounds_mul << '\n';
        std::cout << "folds=" << checkpoint.meta.fold_div << '/'
                  << checkpoint.meta.fold_mul << '\n';
        std::cout << "width_lengths=" << checkpoint.meta.wid_div.size() << '/'
                  << checkpoint.meta.wid_mul.size() << '\n';
        std::cout << "width_sha256=" << checkpoint.meta.width_sha256 << '\n';
        std::cout << "residual_len=" << checkpoint.residual_len << '\n';
        std::cout << "tail_nonce=" << checkpoint.tail_nonce << '\n';
        std::cout << "phase=disabled\n";
        if (known_vector) {
            std::cout << "state0=" << std::hex << std::setw(16) << std::setfill('0')
                      << checkpoint.state[0] << std::dec << '\n';
        }
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "r695_ppfs_checkpoint_host: " << error.what() << '\n';
        return 2;
    }
}
