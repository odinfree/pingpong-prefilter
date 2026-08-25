import hashlib
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINARY = Path(
    "/Users/odin/Documents/coding with codin/ecdsafail-522-profile-codex/target/release/pingpong_filter"
)
BINARY = Path(os.environ.get("PINGPONG_FILTER_BIN", DEFAULT_BINARY))
BUILDER = BINARY.with_name("build_circuit")
INSTALL_MARKER = Path(
    os.environ.get(
        "PINGPONG_FILTER_INSTALL_MARKER",
        str(BINARY.parents[2] / ".pingpong-filter-installing"),
    )
)
OPS_BIN = Path(os.environ.get("PINGPONG_FILTER_OPS_BIN", ""))
BINDING = ROOT / "generated/5a610ec-694-693-binding.rs"

SOURCE_COMMIT = b"5a610ec0fc1025d06faa3117333d2dc8248a6a5d"
SOURCE_TREE = b"40f31e2c31f04e480042dcf1ed3f705d3fe262a3"
BINDING_SHA256 = bytes.fromhex(
    "a2b78ba0f097c97ec6604efbce433df3a1fff14e22581f021927b8c8fe0e82f1"
)
OPS_SHA256 = bytes.fromhex(
    "961049d362033b9d7168ce9d87de96f07e0aa675b68780aaf5a0fddd4421502d"
)
CHECKPOINT_SHA256 = bytes.fromhex(
    "7fb030d5a1b3eeea02a31cf8dcee63ed31f8cffeebc3aa31f987c5dd0fafd056"
)
N_OPS = 12_550_038
OPS_SIZE = 45_761_657
ROUNDS_DIV = 694
ROUNDS_MUL = 693

# Absolute file offsets in PPFSCKP2. The 8-byte magic and u64 payload length
# precede the payload.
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


def exact_env(**extra: str) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "RUST_BACKTRACE": "0",
        "SUB4_PP_ROUNDS": "694",
        "SUB4_PP_ROUNDS_MUL": "693",
        "SUB4_PP_LAZY_ODD_RESTORE": "1",
        "SUB4_PP_ELIDE_ROUND0_A0": "1",
        "SUB4_PP_ELIDE_GENERIC_S2": "1",
    }
    env.update(extra)
    return env


def binding_array(name: str) -> list[int]:
    text = BINDING.read_text()
    match = re.search(
        rf"pub const {name}: \[u16; [0-9]+\] = \[(.*?)\];", text, re.DOTALL
    )
    if match is None:
        raise AssertionError(f"missing generated {name}")
    return [int(token) for token in re.findall(r"\b[0-9]+\b", match.group(1))]


def expected_widths(rounds: int) -> list[int]:
    schedule = binding_array("WIDTH_SCHEDULE")
    repair = set(binding_array("WIDTH_REPAIR"))
    widths = []
    for round_index in range(rounds):
        if round_index == 0:
            widths.append(259)
            continue
        source_index = round_index * (704 - 1) // (ROUNDS_DIV - 1)
        width = schedule[source_index] + int(source_index in repair)
        widths.append(max(8, min(259, width)))
    return widths


class CheckpointV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not BINARY.is_file():
            raise AssertionError(f"missing installed release binary: {BINARY}")
        if not BUILDER.is_file():
            raise AssertionError(f"missing installed release builder: {BUILDER}")
        if not OPS_BIN.is_file():
            raise AssertionError(
                "set PINGPONG_FILTER_OPS_BIN to the freshly built exact artifact"
            )
        cls.temporary = tempfile.TemporaryDirectory(prefix="pingpong-checkpoint-v2-")
        cls.directory = Path(cls.temporary.name)
        cls.checkpoint = cls.directory / "exact.ckp"
        result = cls.run_binary(
            "--ops-bin", str(OPS_BIN), "--dump-checkpoint", str(cls.checkpoint)
        )
        if result.returncode != 0:
            raise AssertionError(
                "failed to create canonical checkpoint:\n"
                f"stdout={result.stdout}\nstderr={result.stderr}"
            )
        cls.blob = cls.checkpoint.read_bytes()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    @staticmethod
    def run_binary(*args: str, env: dict[str, str] | None = None):
        command = [str(BINARY), "--install-marker", str(INSTALL_MARKER), *args]
        inherited: list[int] = []
        if os.name == "posix" and os.uname().sysname == "Linux":
            for index, token in enumerate(command[:-1]):
                if token != "--ops-bin":
                    continue
                flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
                descriptor = os.open(command[index + 1], flags)
                inherited.append(descriptor)
                command[index + 1] = f"/proc/self/fd/{descriptor}"
        try:
            return subprocess.run(
                command,
                env=exact_env(**(env or {})),
                pass_fds=tuple(inherited),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        finally:
            for descriptor in inherited:
                os.close(descriptor)

    def inspect_blob(self, blob: bytes, name: str = "mutant.ckp"):
        path = self.directory / name
        path.write_bytes(blob)
        return self.run_binary(
            "--ops-bin", str(OPS_BIN), "--inspect-checkpoint", str(path)
        )

    def build_candidate(self, nonce: int, name: str) -> Path:
        candidate_dir = self.directory / name
        candidate_dir.mkdir()
        built = subprocess.run(
            [str(BUILDER)],
            cwd=candidate_dir,
            env=exact_env(SUB4_PINGPONG_TAIL_NONCE=str(nonce)),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        self.assertEqual(built.stderr, "")
        self.assertIn(f"emitted ops : {N_OPS}", built.stdout)
        return candidate_dir / "ops.bin"

    def inspect_candidate(self, candidate: Path, nonce: int):
        return self.run_binary(
            "--ops-bin",
            str(OPS_BIN),
            "--inspect-checkpoint",
            str(self.checkpoint),
            "--inspect-candidate-artifact",
            str(candidate),
            "--candidate-nonce",
            str(nonce),
        )

    def assert_checkpoint_rejected(self, blob: bytes, label: str) -> None:
        result = self.inspect_blob(blob, f"{label}.ckp")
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

    def test_exact_v2_dump_and_inspect_round_trip(self):
        self.assertEqual(self.blob[:8], b"PPFSCKP2")
        self.assertEqual(struct.unpack_from("<Q", self.blob, 8)[0], len(self.blob) - 16)
        self.assertEqual(struct.unpack_from("<Q", self.blob, OFF["n_ops"])[0], N_OPS)
        self.assertEqual(self.blob[32:72], SOURCE_COMMIT)
        self.assertEqual(self.blob[72:112], SOURCE_TREE)
        self.assertEqual(self.blob[112:144], BINDING_SHA256)
        self.assertEqual(self.blob[144:176], OPS_SHA256)

        scalars = struct.unpack_from("<12Q", self.blob, OFF["rounds_div"])
        self.assertEqual(
            scalars,
            (694, 693, 54, 53, 54, 53, 58, 66, 22, 22, 694, 693),
        )
        div_start = OFF["wid_div"]
        mul_start = div_start + 2 * ROUNDS_DIV
        got_div = list(struct.unpack_from(f"<{ROUNDS_DIV}H", self.blob, div_start))
        got_mul = list(struct.unpack_from(f"<{ROUNDS_MUL}H", self.blob, mul_start))
        self.assertEqual(got_div, expected_widths(ROUNDS_DIV))
        self.assertEqual(got_mul, expected_widths(ROUNDS_MUL))
        self.assertEqual(len(self.blob), 8_086)
        self.assertEqual(hashlib.sha256(self.blob).digest(), CHECKPOINT_SHA256)
        residual_len = struct.unpack_from("<Q", self.blob, OFF["residual_len"])[0]
        self.assertEqual(residual_len, 72)
        residual_start = mul_start + 2 * ROUNDS_MUL + 25 * 8
        self.assertLess(residual_len, 136)
        self.assertEqual(
            self.blob[residual_start + residual_len : residual_start + 136],
            bytes(136 - residual_len),
        )

        result = self.run_binary(
            "--ops-bin", str(OPS_BIN), "--inspect-checkpoint", str(self.checkpoint)
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("checkpoint=ok\n", result.stdout)
        self.assertIn(f"n_ops={N_OPS}\n", result.stdout)
        self.assertIn(f"source_commit={SOURCE_COMMIT.decode()}\n", result.stdout)
        self.assertIn(f"source_tree={SOURCE_TREE.decode()}\n", result.stdout)
        self.assertIn(f"binding_sha256={BINDING_SHA256.hex()}\n", result.stdout)
        self.assertIn(f"ops_bin_sha256={OPS_SHA256.hex()}\n", result.stdout)
        self.assertIn("rounds=694/693\n", result.stdout)
        self.assertIn("folds=54/53\n", result.stdout)
        self.assertIn("domains=54/53/58/66\n", result.stdout)
        self.assertIn("flag_chunk=22/22\n", result.stdout)
        self.assertIn("width_lengths=694/693\n", result.stdout)

    def test_missing_ops_bin_is_rejected_for_every_circuit_building_mode(self):
        nonce_file = self.directory / "one-nonce.txt"
        nonce_file.write_text("82505456522172\n")
        commands = (
            ("--selftest",),
            ("--dump-checkpoint", str(self.directory / "missing.ckp")),
            ("--nonces", str(nonce_file)),
            ("--from", "0", "--to", "0"),
        )
        for command in commands:
            with self.subTest(command=command):
                result = self.run_binary(*command)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--ops-bin is required", result.stderr)

    def test_v1_truncation_payload_lengths_and_trailing_bytes_are_rejected(self):
        self.assert_checkpoint_rejected(b"PPFSCKP1" + self.blob[8:], "v1-magic")
        for label, blob in (
            ("truncated-header", self.blob[:15]),
            ("truncated-payload", self.blob[:-1]),
            ("short-fixed-payload", self.blob[:100]),
            ("trailing-byte", self.blob + b"x"),
            (
                "payload-minus-one",
                self.changed_u64(self.blob, OFF["payload_len"], len(self.blob) - 17),
            ),
            (
                "payload-plus-one",
                self.changed_u64(self.blob, OFF["payload_len"], len(self.blob) - 15),
            ),
            (
                "payload-overflow",
                self.changed_u64(self.blob, OFF["payload_len"], (1 << 64) - 1),
            ),
        ):
            with self.subTest(label=label):
                self.assert_checkpoint_rejected(blob, label)

        oversized = self.directory / "oversized-sparse.ckp"
        with oversized.open("wb") as output:
            output.write(b"PPFSCKP2")
            output.truncate(1 << 40)
        result = self.run_binary(
            "--ops-bin",
            str(OPS_BIN),
            "--inspect-checkpoint",
            str(oversized),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("noncanonical checkpoint file size", result.stderr)

    def test_identity_hash_and_arithmetic_metadata_corruption_is_rejected(self):
        byte_fields = (
            "source_commit",
            "source_tree",
            "binding_sha256",
            "ops_sha256",
        )
        for field in byte_fields:
            with self.subTest(field=field):
                self.assert_checkpoint_rejected(
                    self.changed(self.blob, OFF[field]), f"bad-{field}"
                )
        for label, value in (("source-nonhex", ord("g")), ("source-uppercase", ord("A"))):
            mutant = bytearray(self.blob)
            mutant[OFF["source_commit"]] = value
            self.assert_checkpoint_rejected(bytes(mutant), label)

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
            with self.subTest(field=field):
                old = struct.unpack_from("<Q", self.blob, OFF[field])[0]
                self.assert_checkpoint_rejected(
                    self.changed_u64(self.blob, OFF[field], old + 1), f"bad-{field}"
                )

    def test_width_lengths_width_bytes_residual_and_tail_are_fail_closed(self):
        for family, field, exact in (
            ("div", "wid_div_len", ROUNDS_DIV),
            ("mul", "wid_mul_len", ROUNDS_MUL),
        ):
            for value in (exact - 1, exact + 1, (1 << 64) - 1):
                with self.subTest(family=family, value=value):
                    self.assert_checkpoint_rejected(
                        self.changed_u64(self.blob, OFF[field], value),
                        f"bad-{family}-length-{value}",
                    )
        mul_start = OFF["wid_div"] + 2 * ROUNDS_DIV
        for family, start, length in (
            ("div", OFF["wid_div"], ROUNDS_DIV),
            ("mul", mul_start, ROUNDS_MUL),
        ):
            for index in (0, length // 2, length - 1):
                with self.subTest(family=family, index=index):
                    self.assert_checkpoint_rejected(
                        self.changed(self.blob, start + 2 * index),
                        f"bad-{family}-width-{index}",
                    )
        for residual_len in (71, 73, 136, (1 << 64) - 1):
            with self.subTest(residual_len=residual_len):
                self.assert_checkpoint_rejected(
                    self.changed_u64(
                        self.blob, OFF["residual_len"], residual_len
                    ),
                    f"bad-residual-length-{residual_len}",
                )
        self.assert_checkpoint_rejected(self.blob[:-1], "bad-tail-length")

    def test_sponge_live_and_dead_residual_and_tail_corruption_is_rejected(self):
        width_bytes = 2 * (ROUNDS_DIV + ROUNDS_MUL)
        sponge_start = OFF["wid_div"] + width_bytes
        residual_start = sponge_start + 25 * 8
        tail_start = residual_start + 136
        residual_len = struct.unpack_from("<Q", self.blob, OFF["residual_len"])[0]

        self.assert_checkpoint_rejected(
            self.changed(self.blob, sponge_start), "bad-sponge-state"
        )
        self.assertGreater(residual_len, 0)
        self.assert_checkpoint_rejected(
            self.changed(self.blob, residual_start), "bad-live-residual"
        )
        self.assertLess(residual_len, 136)
        self.assert_checkpoint_rejected(
            self.changed(self.blob, residual_start + residual_len),
            "noncanonical-residual-padding",
        )
        self.assert_checkpoint_rejected(
            self.changed(self.blob, tail_start), "bad-tail-template"
        )

    def test_bad_ops_magic_count_size_and_same_count_sha_are_rejected(self):
        bad_size = self.directory / "bad-size.ops"
        bad_size.write_bytes(b"QECCOPSZ" + struct.pack("<Q", N_OPS))

        bad_magic = self.directory / "bad-magic.ops"
        with bad_magic.open("wb") as output:
            output.write(b"QECCOPSY" + struct.pack("<Q", N_OPS))
            output.seek(OPS_SIZE - 1)
            output.write(b"\0")

        bad_count = self.directory / "bad-count.ops"
        with bad_count.open("wb") as output:
            output.write(b"QECCOPSZ" + struct.pack("<Q", N_OPS + 1))
            output.seek(OPS_SIZE - 1)
            output.write(b"\0")

        bad_sha = self.directory / "bad-sha.ops"
        shutil.copyfile(OPS_BIN, bad_sha)
        with bad_sha.open("r+b") as output:
            output.seek(16)
            original = output.read(1)
            output.seek(16)
            output.write(bytes([original[0] ^ 1]))

        for label, path in (
            ("bad size", bad_size),
            ("bad ops magic", bad_magic),
            ("bad ops count", bad_count),
            ("bad ops SHA-256", bad_sha),
        ):
            with self.subTest(label=label):
                result = self.run_binary(
                    "--ops-bin",
                    str(path),
                    "--inspect-checkpoint",
                    str(self.checkpoint),
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(label, result.stderr)

    def test_artifact_failure_never_replaces_checkpoint_destination(self):
        destination = self.directory / "artifact-failure.ckp"
        old = b"retain this checkpoint\n"
        destination.write_bytes(old)
        bad_artifact = self.directory / "short.ops"
        bad_artifact.write_bytes(b"QECCOPSZ" + struct.pack("<Q", N_OPS))
        result = self.run_binary(
            "--ops-bin",
            str(bad_artifact),
            "--dump-checkpoint",
            str(destination),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(destination.read_bytes(), old)

    def test_cli_rejects_ambiguous_or_malformed_modes_and_inputs(self):
        without_ops = self.run_binary(
            "--inspect-checkpoint", str(self.checkpoint)
        )
        self.assertNotEqual(without_ops.returncode, 0)
        self.assertIn("--ops-bin is required", without_ops.stderr)

        cases = (
            (
                "mixed inspect/selftest",
                (
                    "--ops-bin",
                    str(OPS_BIN),
                    "--inspect-checkpoint",
                    str(self.checkpoint),
                    "--selftest",
                ),
            ),
            (
                "duplicate ops",
                (
                    "--ops-bin",
                    str(OPS_BIN),
                    "--ops-bin",
                    str(OPS_BIN),
                    "--selftest",
                ),
            ),
            (
                "zero jobs",
                ("--ops-bin", str(OPS_BIN), "--from", "0", "--to", "0", "--jobs", "0"),
            ),
            (
                "one-sided range",
                ("--ops-bin", str(OPS_BIN), "--from", "0"),
            ),
            (
                "wrapping range",
                (
                    "--ops-bin",
                    str(OPS_BIN),
                    "--from",
                    str((1 << 64) - 2),
                    "--to",
                    str((1 << 64) - 1),
                ),
            ),
        )
        for label, command in cases:
            with self.subTest(label=label):
                result = self.run_binary(*command)
                self.assertNotEqual(result.returncode, 0)

        malformed = self.directory / "malformed-nonces.txt"
        malformed.write_text("82505456522172\nnot-a-nonce\n")
        result = self.run_binary(
            "--ops-bin", str(OPS_BIN), "--nonces", str(malformed)
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid nonce token", result.stderr)

    def test_atomic_dump_failure_retains_the_old_destination(self):
        destination = self.directory / "atomic.ckp"
        old = b"old checkpoint must survive\n"
        destination.write_bytes(old)
        before = set(self.directory.iterdir())
        result = self.run_binary(
            "--ops-bin",
            str(OPS_BIN),
            "--dump-checkpoint",
            str(destination),
            env={"PINGPONG_CHECKPOINT_INJECT_WRITE_FAILURE": "before-rename"},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("injected checkpoint write failure", result.stderr)
        self.assertEqual(destination.read_bytes(), old)
        self.assertEqual(set(self.directory.iterdir()), before)

    def test_dump_target_may_not_alias_the_verified_ops_artifact(self):
        symlink_alias = self.directory / "ops-symlink.bin"
        symlink_alias.symlink_to(OPS_BIN)
        hardlink_alias = self.directory / "ops-hardlink.bin"
        os.link(OPS_BIN, hardlink_alias)
        before = hashlib.sha256(OPS_BIN.read_bytes()).digest()
        for alias in (symlink_alias, hardlink_alias):
            with self.subTest(alias=alias.name):
                result = self.run_binary(
                    "--ops-bin",
                    str(OPS_BIN),
                    "--dump-checkpoint",
                    str(alias),
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("aliases --ops-bin", result.stderr)
        self.assertTrue(symlink_alias.is_symlink())
        self.assertTrue(os.path.samefile(OPS_BIN, hardlink_alias))
        self.assertEqual(hashlib.sha256(OPS_BIN.read_bytes()).digest(), before)

    def test_checkpoint_dump_is_deterministic(self):
        second = self.directory / "second.ckp"
        result = self.run_binary(
            "--ops-bin", str(OPS_BIN), "--dump-checkpoint", str(second)
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(second.read_bytes(), self.blob)
        self.assertEqual(
            hashlib.sha256(second.read_bytes()).digest(),
            CHECKPOINT_SHA256,
        )

    def test_exact_artifact_selftest_succeeds(self):
        result = self.run_binary("--ops-bin", str(OPS_BIN), "--selftest")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"n_ops = {N_OPS}", result.stderr)
        self.assertNotIn("MISMATCH", result.stderr)

    def test_inherited_nonce_reproduces_classical_negative_control(self):
        nonce_file = self.directory / "inherited-nonce.txt"
        nonce_file.write_text("82505456522172\n")
        result = self.run_binary(
            "--ops-bin",
            str(OPS_BIN),
            "--nonces",
            str(nonce_file),
            "--jobs",
            "1",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "82505456522172 28\n")

    def test_real_nonce_varying_artifact_is_authenticated_against_checkpoint(self):
        candidate = self.build_candidate(10, "candidate-nonce-10")
        self.assertNotEqual(candidate.stat().st_size, OPS_SIZE)
        self.assertNotEqual(hashlib.sha256(candidate.read_bytes()).digest(), OPS_SHA256)
        result = self.inspect_candidate(candidate, 10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("candidate_artifact=ok\n", result.stdout)
        self.assertIn("candidate_nonce=10\n", result.stdout)
        self.assertIn(f"candidate_ops_size={candidate.stat().st_size}\n", result.stdout)
        self.assertIn(
            f"candidate_ops_sha256={hashlib.sha256(candidate.read_bytes()).hexdigest()}\n",
            result.stdout,
        )

    def test_candidate_tail_must_encode_the_declared_nonce(self):
        candidate = self.build_candidate(10, "candidate-wrong-declaration")
        result = self.inspect_candidate(candidate, 11)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("candidate tail does not encode nonce 11", result.stderr)

    def test_candidate_artifact_symlink_is_rejected(self):
        candidate = self.build_candidate(10, "candidate-symlink-target")
        alias = self.directory / "candidate.ops.symlink"
        alias.symlink_to(candidate)
        result = self.inspect_candidate(alias, 10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("candidate artifact must be a regular non-symlink file", result.stderr)

    def test_candidate_header_count_and_truncation_are_rejected(self):
        bad_count = self.directory / "candidate-bad-count.ops"
        bad_count.write_bytes(b"QECCOPSZ" + (N_OPS - 1).to_bytes(8, "little"))
        result = self.inspect_candidate(bad_count, 10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("bad candidate ops count", result.stderr)

        truncated = self.directory / "candidate-truncated.ops"
        truncated.write_bytes(b"QECCOPSZ" + N_OPS.to_bytes(8, "little"))
        result = self.inspect_candidate(truncated, 10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("candidate artifact decode failed", result.stderr)

    def test_candidate_compressed_stream_rejects_a_trailing_frame(self):
        zstd = shutil.which("zstd")
        self.assertIsNotNone(zstd, "zstd command is required for artifact mutation tests")
        candidate = self.build_candidate(10, "candidate-trailing-frame-source")
        trailing = self.directory / "candidate-trailing-frame.ops"
        shutil.copyfile(candidate, trailing)
        empty_frame = subprocess.run(
            [zstd, "-3", "-q", "-c"],
            input=b"",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(empty_frame.returncode, 0, empty_frame.stderr.decode())
        self.assertNotEqual(empty_frame.stdout, b"")
        with trailing.open("ab") as output:
            output.write(empty_frame.stdout)
        result = self.inspect_candidate(trailing, 10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("compressed ops artifact has trailing bytes", result.stderr)

    def test_candidate_nonce_is_restricted_to_the_exact_48_bit_domain(self):
        candidate = self.build_candidate(10, "candidate-domain")
        result = self.inspect_candidate(candidate, 1 << 48)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("candidate nonce is outside the exact 48-bit domain", result.stderr)

    def test_candidate_prefix_and_nontarget_tail_mutations_are_rejected(self):
        zstd = shutil.which("zstd")
        self.assertIsNotNone(zstd, "zstd command is required for artifact mutation tests")
        candidate = self.build_candidate(10, "candidate-mutation-source")
        raw = self.directory / "candidate.raw"
        with candidate.open("rb", buffering=0) as source, raw.open("wb") as output:
            header = source.read(16)
            decoded = subprocess.run(
                [zstd, "-d", "-q", "-c"],
                stdin=source,
                stdout=output,
                stderr=subprocess.PIPE,
            )
        self.assertEqual(decoded.returncode, 0, decoded.stderr.decode())
        self.assertEqual(raw.stat().st_size, N_OPS * 56)

        for label, offset, expected_error in (
            ("prefix", 24, "candidate prefix does not match the sealed checkpoint"),
            ("padding", 4, "noncanonical nonzero op padding at record 0"),
            (
                "tail-control",
                (N_OPS - 1) * 56 + 8,
                "candidate tail record 95 differs outside q_target",
            ),
        ):
            with self.subTest(label=label):
                with raw.open("r+b") as body:
                    body.seek(offset)
                    original = body.read(1)
                    body.seek(offset)
                    body.write(bytes([original[0] ^ 1]))
                mutant = self.directory / f"candidate-{label}.ops"
                with mutant.open("wb", buffering=0) as output:
                    output.write(header)
                    encoded = subprocess.run(
                        [zstd, "-3", "-q", "-c", str(raw)],
                        stdout=output,
                        stderr=subprocess.PIPE,
                    )
                self.assertEqual(encoded.returncode, 0, encoded.stderr.decode())
                result = self.inspect_candidate(mutant, 10)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected_error, result.stderr)
                with raw.open("r+b") as body:
                    body.seek(offset)
                    body.write(original)


@unittest.skipUnless(
    os.name == "posix" and os.uname().sysname == "Linux",
    "Linux procfd integration",
)
class LinuxProcFdPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not BINARY.is_file() or not OPS_BIN.is_file():
            raise unittest.SkipTest(
                "set PINGPONG_FILTER_BIN and PINGPONG_FILTER_OPS_BIN for Linux procfd integration"
            )
        cls.temporary = tempfile.TemporaryDirectory(prefix="pingpong-procfd-policy-")
        cls.directory = Path(cls.temporary.name)
        cls.checkpoint = cls.directory / "exact.ppfsckp2"
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        ops_fd = os.open(OPS_BIN, flags)
        try:
            result = subprocess.run(
                [
                    str(BINARY),
                    "--install-marker",
                    str(INSTALL_MARKER),
                    "--ops-bin",
                    f"/proc/self/fd/{ops_fd}",
                    "--dump-checkpoint",
                    str(cls.checkpoint),
                ],
                env=exact_env(),
                pass_fds=(ops_fd,),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        finally:
            os.close(ops_fd)
        if result.returncode != 0:
            raise AssertionError(f"cannot create procfd checkpoint: {result.stderr}")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_exact_ops_accepts_only_canonical_inherited_self_procfd(self):
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        ops_fd = os.open(OPS_BIN, flags)
        checkpoint_fd = os.open(self.checkpoint, flags)
        symlink_alias = self.directory / "ordinary-ops-symlink.bin"
        symlink_alias.symlink_to(OPS_BIN)

        def inspect(ops_path: str):
            return subprocess.run(
                [
                    str(BINARY),
                    "--install-marker",
                    str(INSTALL_MARKER),
                    "--ops-bin",
                    ops_path,
                    "--inspect-checkpoint",
                    f"/proc/self/fd/{checkpoint_fd}",
                ],
                env=exact_env(),
                pass_fds=(ops_fd, checkpoint_fd),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

        try:
            accepted = inspect(f"/proc/self/fd/{ops_fd}")
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertIn("checkpoint=ok\n", accepted.stdout)

            rejected = (
                str(OPS_BIN),
                str(symlink_alias),
                f"/dev/fd/{ops_fd}",
                f"/proc/{os.getpid()}/fd/{ops_fd}",
                f"/proc/self/fd/0{ops_fd}",
                f"/proc/self/fd/{ops_fd}/",
                f"/proc/self/fd/{ops_fd}suffix",
            )
            for ops_path in rejected:
                with self.subTest(ops_path=ops_path):
                    result = inspect(ops_path)
                    self.assertNotEqual(result.returncode, 0, f"accepted {ops_path}")
                    self.assertEqual(result.stdout, "", f"printed success for {ops_path}")
        finally:
            os.close(checkpoint_fd)
            os.close(ops_fd)


if __name__ == "__main__":
    unittest.main()
