import hashlib
import os
import re
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CUDA_SOURCE = ROOT / "gpu_filter/pingpong_filter.cu"
BUILD_SCRIPT = ROOT / "gpu_filter/build.sh"
RUST_BINARY = Path(
    os.environ.get(
        "PINGPONG_FILTER_BIN",
        "/Users/odin/Documents/coding with codin/ecdsafail-522-profile-codex/target/release/pingpong_filter",
    )
)
INSTALL_MARKER = Path(
    os.environ.get(
        "PINGPONG_FILTER_INSTALL_MARKER",
        str(RUST_BINARY.parents[2] / ".pingpong-filter-installing"),
    )
)
OPS_BIN = Path(
    os.environ.get(
        "PINGPONG_FILTER_OPS_BIN",
        "/Users/odin/Documents/coding with codin/ecdsafail-522-carry-handoff-codex/ops.bin",
    )
)

SOURCE_COMMIT = "5a610ec0fc1025d06faa3117333d2dc8248a6a5d"
SOURCE_TREE = "40f31e2c31f04e480042dcf1ed3f705d3fe262a3"
BINDING_SHA256 = "a2b78ba0f097c97ec6604efbce433df3a1fff14e22581f021927b8c8fe0e82f1"
OPS_SHA256 = "961049d362033b9d7168ce9d87de96f07e0aa675b68780aaf5a0fddd4421502d"
CHECKPOINT_SHA256 = "7fb030d5a1b3eeea02a31cf8dcee63ed31f8cffeebc3aa31f987c5dd0fafd056"

CHECKPOINT_SIZE = 8_086
PAYLOAD_SIZE = 8_070
N_OPS = 12_550_038
ROUNDS_DIV = 694
ROUNDS_MUL = 693
RATE = 136

# Absolute offsets are independently pinned by the admitted Rust Task 3 wire
# tests.  The CUDA parser is exercised only through its public inspection CLI.
OFF = {
    "payload_len": 8,
    "n_ops": 16,
    "residual_len": 24,
    "source_commit": 32,
    "source_tree": 72,
    "binding_sha256": 112,
    "ops_sha256": 144,
    "rounds_div": 176,
    "rounds_mul": 184,
    "fold_div": 192,
    "fold_mul": 200,
    "endpoint_div_m": 208,
    "endpoint_mul_m": 216,
    "round1_m": 224,
    "seed_m": 232,
    "flag_w": 240,
    "chunk_w": 248,
    "wid_div_len": 256,
    "wid_mul_len": 264,
    "wid_div": 272,
}


class CudaSourceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = CUDA_SOURCE.read_text()

    def test_cuda_has_one_sealed_checkpoint_authority(self):
        for required in (
            "PPFSCKP2",
            "read_checkpoint_v2",
            "EXACT_CHECKPOINT_SHA256",
            "c_fold_div",
            "c_fold_mul",
            "c_endpoint_div_m",
            "c_endpoint_mul_m",
            "c_round1_m",
            "c_seed_m",
            "c_flag_w",
            "c_chunk_w",
        ):
            with self.subTest(required=required):
                self.assertIn(required, self.source)

        for forbidden in (
            "PPFSCKP1",
            "build_model",
            "BREAK_1",
            "SLOPE_2",
            "c_fold_w",
            '"--ops"',
            "--allow-op-mismatch",
            "SUB4_PP_WIDTH_RESCALE",
            "SUB4_PP_REPLAY_FOLD_WINDOW",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.source)

    def test_checkpoint_is_parsed_before_any_cuda_runtime_call(self):
        production_main = self.source.rindex("int main(")
        parser_call = self.source.index("read_checkpoint_v2(", production_main)
        first_cuda_call = self.source.index("cudaSetDevice(", production_main)
        self.assertLess(parser_call, first_cuda_call)

    def test_verbose_device_evidence_includes_the_physical_gpu_uuid(self):
        self.assertIn("prop.uuid.bytes", self.source)
        self.assertIn("device UUID: GPU-", self.source)
        self.assertRegex(
            self.source,
            r"device UUID: GPU-%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-",
        )

    def test_range_validation_and_checked_planner_precede_cuda(self):
        production_main = self.source.rindex("int main(")
        validation_call = self.source.index("validate_nonce_range(", production_main)
        planner_call = self.source.index("BatchPlanner planner(", production_main)
        first_cuda_call = self.source.index("cudaSetDevice(", production_main)
        self.assertLess(validation_call, first_cuda_call)
        self.assertGreater(planner_call, first_cuda_call)
        self.assertNotIn("for (long long b0 = from; b0 <= to; b0 += batch)", self.source)
        self.assertNotIn("WARNING -- the nonce tail", self.source)
        self.assertNotIn("alias to nonce", self.source)

    def test_normal_nvcc_build_pins_the_host_language_standard(self):
        self.assertRegex(BUILD_SCRIPT.read_text(), r"NVCC_FLAGS=\([^)]*-std=c\+\+17")

    def test_normal_nvcc_build_does_not_bypass_host_compiler_compatibility(self):
        build = BUILD_SCRIPT.read_text()
        self.assertNotIn("-allow-unsupported-compiler", build)
        self.assertNotIn("NVCC_EXTRA", build)

    def test_nvcc_environment_injection_and_nonexact_arch_fail_before_execution(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-nvcc-env-") as temporary:
            directory = Path(temporary)
            fake_bin = directory / "bin"
            fake_bin.mkdir()
            marker = directory / "nvcc-called"
            nvcc = fake_bin / "nvcc"
            nvcc.write_text(f"#!/bin/sh\n: > {str(marker)!r}\nexit 0\n")
            nvcc.chmod(0o755)
            base_env = {
                "PATH": f"{fake_bin}:/usr/bin:/bin",
                "ARCH": "sm_89",
                "OUT": str(directory / "pingpong_gpu"),
            }
            poisoned = (
                ("NVCC_PREPEND_FLAGS", "-allow-unsupported-compiler"),
                ("NVCC_APPEND_FLAGS", "-allow-unsupported-compiler"),
                ("NVCC_CCBIN", "/tmp/forged-host-compiler"),
                ("ARCH", "sm_89 & echo injected"),
            )
            for name, value in poisoned:
                with self.subTest(name=name):
                    marker.unlink(missing_ok=True)
                    env = dict(base_env)
                    env[name] = value
                    result = subprocess.run(
                        ["/bin/bash", str(BUILD_SCRIPT)],
                        env=env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(marker.exists(), result.stdout + result.stderr)

    def test_nvcc_build_uses_the_explicit_absolute_host_compiler(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-nvcc-host-") as temporary:
            directory = Path(temporary)
            fake_bin = directory / "bin"
            fake_bin.mkdir()
            argv_log = directory / "nvcc.argv"
            collision_marker = directory / "path-nvcc-called"
            host_compiler = directory / "bound-g++"
            host_compiler.write_text("#!/bin/sh\nexit 0\n")
            host_compiler.chmod(0o755)
            nvcc = directory / "bound-nvcc"
            nvcc.write_text(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + repr(str(argv_log)) + "\n"
            )
            nvcc.chmod(0o755)
            path_nvcc = fake_bin / "nvcc"
            path_nvcc.write_text(f"#!/bin/sh\n: > {str(collision_marker)!r}\nexit 99\n")
            path_nvcc.chmod(0o755)
            result = subprocess.run(
                ["/bin/bash", str(BUILD_SCRIPT)],
                env={
                    "PATH": f"{fake_bin}:/usr/bin:/bin",
                    "ARCH": "sm_89",
                    "OUT": str(directory / "pingpong_gpu"),
                    "HOST_COMPILER": str(host_compiler),
                    "NVCC_BIN": str(nvcc),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse(collision_marker.exists())
            argv = argv_log.read_text().splitlines()
            self.assertIn("-ccbin", argv)
            self.assertEqual(argv[argv.index("-ccbin") + 1], str(host_compiler))

    def test_host_parser_rejects_path_resolved_or_symlink_cxx_before_execution(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-host-parser-cxx-") as temporary:
            directory = Path(temporary)
            fake_bin = directory / "bin"
            fake_bin.mkdir()
            marker = directory / "cxx-called"
            forged = fake_bin / "c++"
            forged.write_text(f"#!/bin/sh\n: > {str(marker)!r}\nexit 0\n")
            forged.chmod(0o755)
            linked = directory / "linked-cxx"
            linked.symlink_to(forged)
            for cxx in ("c++", str(linked)):
                with self.subTest(cxx=cxx):
                    marker.unlink(missing_ok=True)
                    result = subprocess.run(
                        ["/bin/bash", str(BUILD_SCRIPT), "--host-parser"],
                        env={"PATH": f"{fake_bin}:/usr/bin:/bin", "CXX": cxx},
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(marker.exists(), result.stdout + result.stderr)

    def test_checkpoint_domains_drive_the_exact_device_paths(self):
        self.assertRegex(
            self.source,
            r"pingpong_divide[\s\S]*?walk_back_round\([^;]*c_fold_div\)",
        )
        multiply = self.source[self.source.index("pingpong_multiply") :]
        self.assertRegex(multiply, r"smdapf\([^;]*c_fold_mul\)")
        self.assertRegex(multiply, r"walk_back_round\([^;]*c_fold_div\)")
        self.assertNotRegex(multiply, r"walk_back_round\([^;]*c_fold_mul\)")
        self.assertEqual(
            len(re.findall(r"conditional_mod_negate\([^;]*c_endpoint_div_m\)", multiply)),
            2,
        )
        self.assertNotRegex(multiply, r"conditional_mod_negate\([^;]*c_endpoint_mul_m\)")
        self.assertRegex(multiply, r"mod_double_pm\([^;]*c_endpoint_mul_m\)")
        self.assertRegex(self.source, r"fused_round1_forward\([^;]*c_round1_m\)")
        self.assertRegex(self.source, r"fused_round1_reverse\([^;]*c_round1_m\)")

    def test_every_checkpoint_geometry_field_is_uploaded(self):
        for symbol in (
            "c_wid_div",
            "c_wid_mul",
            "c_rounds_div",
            "c_rounds_mul",
            "c_fold_div",
            "c_fold_mul",
            "c_endpoint_div_m",
            "c_endpoint_mul_m",
            "c_round1_m",
            "c_seed_m",
            "c_flag_w",
            "c_chunk_w",
        ):
            with self.subTest(symbol=symbol):
                self.assertRegex(
                    self.source,
                    rf"cudaMemcpyToSymbol\(\s*{re.escape(symbol)}\s*,",
                )


class CudaCheckpointParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not RUST_BINARY.is_file():
            raise AssertionError(f"missing admitted Rust binary: {RUST_BINARY}")
        if not OPS_BIN.is_file():
            raise AssertionError(f"missing exact ops artifact: {OPS_BIN}")
        if hashlib.sha256(OPS_BIN.read_bytes()).hexdigest() != OPS_SHA256:
            raise AssertionError("ops artifact does not have the exact admitted digest")

        cls.temporary = tempfile.TemporaryDirectory(prefix="pingpong-cuda-checkpoint-")
        cls.directory = Path(cls.temporary.name)
        cls.checkpoint = cls.directory / "exact.ckp"
        cls.inspector = cls.directory / "checkpoint_inspector"

        dump = subprocess.run(
            [
                str(RUST_BINARY),
                "--install-marker",
                str(INSTALL_MARKER),
                "--ops-bin",
                str(OPS_BIN),
                "--dump-checkpoint",
                str(cls.checkpoint),
            ],
            env={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "RUST_BACKTRACE": "0",
                "SUB4_PP_ROUNDS": "694",
                "SUB4_PP_ROUNDS_MUL": "693",
                "SUB4_PP_LAZY_ODD_RESTORE": "1",
                "SUB4_PP_ELIDE_ROUND0_A0": "1",
                "SUB4_PP_ELIDE_GENERIC_S2": "1",
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if dump.returncode != 0:
            raise AssertionError(
                f"failed to generate admitted checkpoint:\nstdout={dump.stdout}\nstderr={dump.stderr}"
            )
        cls.blob = cls.checkpoint.read_bytes()
        if len(cls.blob) != CHECKPOINT_SIZE:
            raise AssertionError("Rust emitted a noncanonical checkpoint size")
        if hashlib.sha256(cls.blob).hexdigest() != CHECKPOINT_SHA256:
            raise AssertionError("Rust emitted a noncanonical checkpoint digest")

        compile_result = subprocess.run(
            [
                os.environ.get("CXX", "c++"),
                "-std=c++17",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-DPPFS_CHECKPOINT_PARSER_ONLY",
                "-x",
                "c++",
                str(CUDA_SOURCE),
                "-o",
                str(cls.inspector),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if compile_result.returncode != 0:
            raise AssertionError(
                "failed to compile CUDA source's host-only checkpoint parser:\n"
                f"stdout={compile_result.stdout}\nstderr={compile_result.stderr}"
            )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    @classmethod
    def inspect(cls, blob: bytes, name: str, *extra: str):
        path = cls.directory / f"{name}.ckp"
        path.write_bytes(blob)
        return subprocess.run(
            [str(cls.inspector), "--inspect-checkpoint", str(path), *extra],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    @classmethod
    def run_host(cls, *args: str):
        return subprocess.run(
            [str(cls.inspector), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def assert_rejected(self, blob: bytes, label: str) -> None:
        result = self.inspect(blob, label)
        self.assertNotEqual(result.returncode, 0, f"accepted {label}")
        self.assertEqual(result.stdout, "", f"printed success for {label}")

    @staticmethod
    def changed(blob: bytes, offset: int) -> bytes:
        mutant = bytearray(blob)
        mutant[offset] ^= 1
        return bytes(mutant)

    @staticmethod
    def changed_u64(blob: bytes, offset: int, value: int) -> bytes:
        mutant = bytearray(blob)
        struct.pack_into("<Q", mutant, offset, value)
        return bytes(mutant)

    def test_exact_checkpoint_inspects_without_cuda(self):
        result = self.inspect(self.blob, "exact")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            "".join(
                (
                    "checkpoint=ok\n",
                    f"checkpoint_sha256={CHECKPOINT_SHA256}\n",
                    f"n_ops={N_OPS}\n",
                    f"source_commit={SOURCE_COMMIT}\n",
                    f"source_tree={SOURCE_TREE}\n",
                    f"binding_sha256={BINDING_SHA256}\n",
                    f"ops_bin_sha256={OPS_SHA256}\n",
                    "rounds=694/693\n",
                    "folds=54/53\n",
                    "domains=54/53/58/66\n",
                    "flag_chunk=22/22\n",
                    "width_lengths=694/693\n",
                    "checkpoint_bytes=8086\n",
                    "payload_bytes=8070\n",
                    "residual_len=72\n",
                )
            ),
        )

    def test_inspection_mode_is_exclusive(self):
        result = self.inspect(self.blob, "mixed-mode", "--from", "0")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_checked_batch_planner_handles_boundary_ranges_exactly(self):
        signed_max = (1 << 63) - 1
        cases = (
            (0, 33, 32, "0 32\n32 2\n"),
            (
                signed_max - 1022,
                signed_max - 1,
                1024,
                f"{signed_max - 1022} 1022\n",
            ),
            (signed_max, signed_max, 1, f"{signed_max} 1\n"),
        )
        for start, end, batch, expected in cases:
            with self.subTest(start=start, end=end, batch=batch):
                result = self.run_host(
                    "--plan-batches", str(start), str(end), str(batch)
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)

    def test_screen_range_rejects_nonce_alias_domain_fail_closed(self):
        signed_max = (1 << 63) - 1
        domain_max = (1 << 48) - 1
        allowed = self.run_host(
            "--validate-nonce-range", str(domain_max), str(domain_max)
        )
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertEqual(allowed.stdout, "")

        result = self.run_host("--validate-nonce-range", "0", str(signed_max))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("48-bit", result.stderr)

    def test_truncation_at_every_field_class_and_trailing_bytes_are_rejected(self):
        width_bytes = 2 * (ROUNDS_DIV + ROUNDS_MUL)
        sponge_start = OFF["wid_div"] + width_bytes
        residual_start = sponge_start + 25 * 8
        tail_start = residual_start + RATE
        cuts = (
            0,
            7,
            8,
            15,
            OFF["n_ops"] + 7,
            OFF["source_commit"] + 39,
            OFF["binding_sha256"] + 31,
            OFF["rounds_div"] + 7,
            OFF["wid_div"] + 1,
            sponge_start + 199,
            residual_start + RATE - 1,
            tail_start + 48,
            CHECKPOINT_SIZE - 1,
        )
        for cut in cuts:
            with self.subTest(cut=cut):
                self.assert_rejected(self.blob[:cut], f"truncated-{cut}")
        self.assert_rejected(self.blob + b"x", "trailing-byte")

    def test_overflow_and_noncanonical_lengths_are_rejected(self):
        cases = (
            ("payload-overflow", "payload_len", (1 << 64) - 1),
            ("payload-short", "payload_len", PAYLOAD_SIZE - 1),
            ("residual-overflow", "residual_len", (1 << 64) - 1),
            ("residual-rate", "residual_len", RATE),
            ("div-width-overflow", "wid_div_len", (1 << 64) - 1),
            ("mul-width-overflow", "wid_mul_len", (1 << 64) - 1),
            ("div-width-long", "wid_div_len", ROUNDS_DIV + 1),
            ("mul-width-long", "wid_mul_len", ROUNDS_MUL + 1),
        )
        for label, field, value in cases:
            with self.subTest(label=label):
                self.assert_rejected(
                    self.changed_u64(self.blob, OFF[field], value), label
                )

    def test_every_identity_domain_and_width_class_is_fail_closed(self):
        byte_fields = (
            "source_commit",
            "source_tree",
            "binding_sha256",
            "ops_sha256",
        )
        for field in byte_fields:
            with self.subTest(field=field):
                self.assert_rejected(
                    self.changed(self.blob, OFF[field]), f"bad-{field}"
                )

        scalar_fields = (
            "n_ops",
            "rounds_div",
            "rounds_mul",
            "fold_div",
            "fold_mul",
            "endpoint_div_m",
            "endpoint_mul_m",
            "round1_m",
            "seed_m",
            "flag_w",
            "chunk_w",
        )
        for field in scalar_fields:
            old = struct.unpack_from("<Q", self.blob, OFF[field])[0]
            with self.subTest(field=field):
                self.assert_rejected(
                    self.changed_u64(self.blob, OFF[field], old + 1),
                    f"bad-{field}",
                )

        mul_start = OFF["wid_div"] + 2 * ROUNDS_DIV
        for family, start, length in (
            ("div", OFF["wid_div"], ROUNDS_DIV),
            ("mul", mul_start, ROUNDS_MUL),
        ):
            for index in (0, length // 2, length - 1):
                with self.subTest(family=family, index=index):
                    self.assert_rejected(
                        self.changed(self.blob, start + 2 * index),
                        f"bad-{family}-width-{index}",
                    )

    def test_sponge_residual_padding_tail_and_digest_are_fail_closed(self):
        width_bytes = 2 * (ROUNDS_DIV + ROUNDS_MUL)
        sponge_start = OFF["wid_div"] + width_bytes
        residual_start = sponge_start + 25 * 8
        residual_len = struct.unpack_from("<Q", self.blob, OFF["residual_len"])[0]
        tail_start = residual_start + RATE

        cases = (
            ("sponge", sponge_start),
            ("live-residual", residual_start),
            ("residual-padding", residual_start + residual_len),
            ("tail", tail_start),
            ("tail-end", CHECKPOINT_SIZE - 1),
        )
        for label, offset in cases:
            with self.subTest(label=label):
                result = self.inspect(self.changed(self.blob, offset), label)
                self.assertNotEqual(result.returncode, 0, f"accepted {label}")
                self.assertEqual(result.stdout, "")

        digest_mutant = self.changed(self.blob, sponge_start + 17)
        result = self.inspect(digest_mutant, "pinned-digest")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checkpoint SHA-256", result.stderr)


if __name__ == "__main__":
    unittest.main()
