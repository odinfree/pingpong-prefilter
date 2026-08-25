#!/usr/bin/env python3
"""Contract tests for the exact Q1263 CPU/trusted-evaluator parity fixture."""

import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
NONCES = FIXTURES / "7eae186-694-693-nonces.txt"
PARITY = FIXTURES / "7eae186-694-693-parity.tsv"
MANIFEST = FIXTURES / "7eae186-694-693-parity.manifest.json"
COLLECTOR = ROOT / "tools" / "collect_parity_fixtures.py"
PREDECLARATION_COMMIT = "4a6dcd1b82a3677006cb33d48e70aab0ceb869ac"
SOURCE_COMMIT = "7eae1860027d9cc8b311d08d95c2b8b7f9ea0f89"
SOURCE_TREE = "35f7f7dda756748daaebd2e0f0bcf2d81fc473d2"
SOURCE_PARENT_COMMIT = "64f9aaa510b338041bc15d54b32c97fc2f1f5442"
SOURCE_PARENT_TREE = "ee4501ca7700ca90227d0ccb0ea109f9f0a4d2e7"
OPS_SHA256 = "fa85021cc75985dbec0516d62f4c73a75b3a1c56d0e4a0184cd96d1e0536dbc2"
CHECKPOINT_SHA256 = "f10b365b3523cf5262a2f94b81f886f3fb82304ffb4b10bc1559b96f0a344b63"
PARITY_SHA256 = "80e55b3663529af8fb056eacb641c14a4df5bc249a029935e18bf5b17a41b80e"
MANIFEST_SHA256 = "456056e4ab5462e2d72e39960f4be179ab680ab7cddc8cf3f6d5363b83b9f83e"
EXECUTABLE_SHA256 = {
    "build_circuit": "f290e8e925de8e25becaaf84560765665773d8e58f1278c25789d4c8f1668292",
    "eval_circuit": "899b03969e110b2975a8dc93bdb98d8262a167a177b49f084c7fda9afc5cd75c",
    "pingpong_filter": "3b1cec6935c49c31aa2161b3a3862a8d9d83fe7c31fc23e7daf622b93f48f366",
}
TSV_COLUMNS = (
    "set",
    "nonce",
    "cpu_classical",
    "eval_classical",
    "eval_phase",
    "eval_ancilla",
    "avg_t",
    "status",
)

EXPECTED_NONCES = (
    *range(15),
    82505456522172,
    *range(1_000_000_000, 1_000_000_016),
)
EXPECTED_NONCE_BYTES = (
    "\n".join(str(nonce) for nonce in EXPECTED_NONCES) + "\n"
).encode("ascii")


def load_collector(test: unittest.TestCase):
    test.assertTrue(COLLECTOR.is_file(), "RED: parity collector is not implemented")
    spec = importlib.util.spec_from_file_location("task5_parity_collector", COLLECTOR)
    test.assertIsNotNone(spec)
    test.assertIsNotNone(spec.loader)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NoncePredeclarationTests(unittest.TestCase):
    def test_exact_nonce_bytes_order_uniqueness_and_split(self) -> None:
        self.assertEqual(NONCES.read_bytes(), EXPECTED_NONCE_BYTES)
        nonces = tuple(int(line) for line in NONCES.read_text("ascii").splitlines())
        self.assertEqual(nonces, EXPECTED_NONCES)
        self.assertEqual(len(nonces), 32)
        self.assertEqual(len(set(nonces)), 32)
        self.assertEqual(nonces[:16], EXPECTED_NONCES[:16])
        self.assertEqual(nonces[16:], EXPECTED_NONCES[16:])


class CollectorUnitTests(unittest.TestCase):
    @staticmethod
    def pair_manifest(tsv: bytes) -> bytes:
        manifest = json.loads(MANIFEST.read_text("ascii"))
        manifest["tsv_sha256"] = hashlib.sha256(tsv).hexdigest()
        return (
            json.dumps(manifest, sort_keys=True, indent=2)
            + "\n"
        ).encode("ascii")

    @staticmethod
    def pair_variants() -> tuple[bytes, bytes]:
        old = PARITY.read_bytes()
        new = old.replace(b"908693.033", b"908693.034", 1)
        if new == old:
            raise AssertionError("active parity variant seam is absent")
        return old, new

    def test_named_population_boundaries_are_derived_from_predeclaration(self) -> None:
        collector = load_collector(self)
        for name in (
            "DEVELOPMENT_COUNT",
            "HELDOUT_COUNT",
            "PREDECLARED_CONTROL_NONCE",
            "PREDECLARED_CONTROL_INDEX",
            "LIVE_NEGATIVE_CONTROL_NONCE",
        ):
            self.assertTrue(hasattr(collector, name), f"RED: missing named constant {name}")
        self.assertEqual(collector.DEVELOPMENT_COUNT, 16)
        self.assertEqual(collector.HELDOUT_COUNT, 16)
        self.assertEqual(collector.PREDECLARED_CONTROL_NONCE, 82505456522172)
        self.assertEqual(
            collector.PREDECLARED_CONTROL_INDEX,
            EXPECTED_NONCES.index(collector.PREDECLARED_CONTROL_NONCE),
        )
        self.assertEqual(collector.LIVE_NEGATIVE_CONTROL_NONCE, 1200595782693)

    def test_predeclaration_parent_check_rejects_inherited_git_dir_fail_open(self) -> None:
        collector = load_collector(self)
        with tempfile.TemporaryDirectory(prefix="q1263-predeclaration-git-env-") as temporary:
            repository = Path(temporary) / "repository"
            git_environment = {
                "PATH": "/usr/bin:/bin",
                "HOME": "/var/empty",
                "LANG": "C",
                "LC_ALL": "C",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_SYSTEM": "/dev/null",
                "GIT_NO_REPLACE_OBJECTS": "1",
                "GIT_OPTIONAL_LOCKS": "0",
            }

            def git(*arguments: str) -> str:
                result = subprocess.run(
                    [
                        "/usr/bin/git",
                        "--no-replace-objects",
                        "-c",
                        "core.hooksPath=/dev/null",
                        "-c",
                        "commit.gpgsign=false",
                        "-C",
                        str(repository),
                        *arguments,
                    ],
                    env=git_environment,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.strip()

            subprocess.run(
                ["/usr/bin/git", "init", "--quiet", str(repository)],
                env=git_environment,
                check=True,
            )
            nonce_file = repository / "tests/fixtures/5a610ec-694-693-nonces.txt"
            nonce_file.parent.mkdir(parents=True)
            nonce_file.write_bytes(EXPECTED_NONCE_BYTES)
            git("add", "--", "tests/fixtures/5a610ec-694-693-nonces.txt")
            git(
                "-c",
                "user.name=Q1263 Test",
                "-c",
                "user.email=q1263@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "fixture already present",
            )
            git(
                "-c",
                "user.name=Q1263 Test",
                "-c",
                "user.email=q1263@example.invalid",
                "commit",
                "--quiet",
                "--allow-empty",
                "-m",
                "false predeclaration",
            )
            false_predeclaration = git("rev-parse", "HEAD")
            canonical_repository = repository.resolve()
            active_nonce_file = repository / "tests/fixtures/7eae186-694-693-nonces.txt"
            active_nonce_file.write_bytes(EXPECTED_NONCE_BYTES)

            with (
                mock.patch.object(collector, "ROOT", canonical_repository),
                mock.patch.object(collector, "PREDECLARED_NONCES", nonce_file),
                mock.patch.object(collector, "EXACT_NONCES", active_nonce_file),
                mock.patch.object(
                    collector, "PREDECLARATION_COMMIT", false_predeclaration
                ),
                mock.patch.dict(
                    os.environ,
                    {"GIT_DIR": str(canonical_repository / "does-not-exist.git")},
                    clear=False,
                ),
            ):
                with self.assertRaisesRegex(
                    RuntimeError,
                    "nonce fixture predates the declared predeclaration commit",
                ):
                    collector.validate_predeclaration(active_nonce_file)

    def test_collector_is_bound_to_current_q1263_local_parity_authority(self) -> None:
        collector = load_collector(self)
        self.assertEqual(
            collector.AUTHORITY_CLASSIFICATION,
            "q1263-local-parity-evidence-only",
        )
        self.assertIs(collector.CURRENT_REPAIR_AUTHORITY, True)
        self.assertEqual(
            collector.OWNED_PATH_HASHES["src/bin/pingpong_filter.rs"],
            "081577fd1aa4df8cba97998d115b30383337724d2b11794abb460c2851658c90",
        )
        self.assertEqual(
            collector.EXPECTED_EXECUTABLE_SHA256["pingpong_filter"],
            "3b1cec6935c49c31aa2161b3a3862a8d9d83fe7c31fc23e7daf622b93f48f366",
        )
        self.assertEqual(
            collector.exact_env(),
            {
                "PATH": "/usr/bin:/bin",
                "HOME": "/var/empty",
                "SUB4_PP_ROUNDS": "694",
                "SUB4_PP_ROUNDS_MUL": "693",
                "SUB4_PP_LAZY_ODD_RESTORE": "1",
                "SUB4_PP_ELIDE_ROUND0_A0": "1",
                "SUB4_PP_ELIDE_GENERIC_S2": "1",
            },
        )
        source = COLLECTOR.read_text()
        inspect_block = source.split("def inspect_checkpoint(", 1)[1].split(
            "def authority_snapshot(", 1
        )[0]
        cpu_block = source.split("def run_cpu_filter(", 1)[1].split(
            "def run_builder(", 1
        )[0]
        self.assertIn('"--install-marker"', inspect_block)
        self.assertIn('"--install-marker"', cpu_block)

    def test_executable_hashes_are_pinned_and_mutations_fail(self) -> None:
        collector = load_collector(self)
        self.assertTrue(
            hasattr(collector, "EXPECTED_EXECUTABLE_SHA256"),
            "RED: executable hashes are not predeclared",
        )
        self.assertTrue(
            hasattr(collector, "validate_executable"),
            "RED: executable identities are not pin-validated",
        )
        self.assertEqual(collector.EXPECTED_EXECUTABLE_SHA256, EXECUTABLE_SHA256)
        with tempfile.TemporaryDirectory(prefix="task5-executable-mutation-") as temporary:
            directory = Path(temporary)
            for role in EXECUTABLE_SHA256:
                executable = directory / role
                original = f"synthetic executable for {role}\n".encode("ascii")
                executable.write_bytes(original)
                executable.chmod(0o755)
                synthetic_sha256 = hashlib.sha256(original).hexdigest()
                with mock.patch.dict(
                    collector.EXPECTED_EXECUTABLE_SHA256,
                    {role: synthetic_sha256},
                ):
                    identity = collector.validate_executable(role, executable)
                    self.assertEqual(identity["sha256"], synthetic_sha256)
                    mutated = bytearray(original)
                    mutated[-1] ^= 1
                    executable.write_bytes(mutated)
                    executable.chmod(0o755)
                    with self.assertRaisesRegex(RuntimeError, "bad SHA-256"):
                        collector.validate_executable(role, executable)

    def test_cpu_parser_requires_an_exact_unique_nonce_join(self) -> None:
        collector = load_collector(self)
        output = "\n".join(f"{nonce} {index}" for index, nonce in enumerate(EXPECTED_NONCES)) + "\n"
        parsed = collector.parse_cpu_rows(output, EXPECTED_NONCES)
        self.assertEqual(parsed, dict(zip(EXPECTED_NONCES, range(32), strict=True)))
        with self.assertRaisesRegex(RuntimeError, "duplicate CPU nonce"):
            collector.parse_cpu_rows("0 1\n0 1\n", (0,))
        with self.assertRaisesRegex(RuntimeError, "CPU nonce join"):
            collector.parse_cpu_rows("0 1\n", (0, 1))
        with self.assertRaisesRegex(RuntimeError, "malformed CPU row"):
            collector.parse_cpu_rows("0 1 2\n", (0,))

    def test_dirty_evaluator_row_is_fixture_data(self) -> None:
        collector = load_collector(self)
        self.assertIn(
            "expected_nonce",
            inspect.signature(collector.parse_evaluator_row).parameters,
            "RED: appended ledger rows are not bound to the requested nonce",
        )
        before = b"timestamp\tcommit\ttoffoli\tclifford\tqubits\tops\tcorrect\tnotes\n"
        appended = (
            b"1787609000\tnogit\t908686.110\t1.000\t1263\t12550038\tFAIL\t"
            b"q1263-parity-82505456522172 | classical mismatch\n"
        )
        output = textwrap.dedent(
            """
              classical mismatches    : 28
              phase-garbage batches   : 12
              ancilla-garbage batches : 0
            !! correctness FAILED: classical mismatch
            """
        )
        row = collector.parse_evaluator_row(
            output,
            before,
            before + appended,
            1,
            expected_nonce=82505456522172,
        )
        self.assertEqual(
            row,
            {
                "eval_classical": "28",
                "eval_phase": "12",
                "eval_ancilla": "0",
                "avg_t": "908686.110",
                "status": "FAIL",
            },
        )
        with self.assertRaisesRegex(RuntimeError, "exactly one classical"):
            collector.parse_evaluator_row(
                output + output,
                before,
                before + appended,
                1,
                expected_nonce=82505456522172,
            )
        wrong_nonce = appended.replace(b"82505456522172", b"82505456522173")
        with self.assertRaisesRegex(RuntimeError, "requested nonce"):
            collector.parse_evaluator_row(
                output,
                before,
                before + wrong_nonce,
                1,
                expected_nonce=82505456522172,
            )

    def test_ledger_is_restored_even_when_parser_fails(self) -> None:
        collector = load_collector(self)
        with tempfile.TemporaryDirectory(prefix="task5-ledger-test-") as temporary:
            directory = Path(temporary)
            ledger = directory / "results.tsv"
            original = b"timestamp\tcommit\ttoffoli\tclifford\tqubits\tops\tcorrect\tnotes\n"
            ledger.write_bytes(original)
            ledger.chmod(0o640)
            fixed_ns = 1_700_000_000_123_456_789
            os.utime(ledger, ns=(fixed_ns, fixed_ns))
            evaluator = directory / "fake-evaluator"
            evaluator.write_text(
                "#!/usr/bin/env python3\n"
                "from pathlib import Path\n"
                f"ledger = Path({str(ledger)!r})\n"
                "with ledger.open('ab') as output:\n"
                "    output.write(b'1787609000\\tnogit\\t1.000\\t2.000\\t1263\\t12550038\\tFAIL\\tq1263-parity-0 | bad\\n')\n"
                "print('  classical mismatches    : 1')\n"
                "print('  classical mismatches    : 1')\n"
                "print('  phase-garbage batches   : 2')\n"
                "print('  ancilla-garbage batches : 0')\n"
                "raise SystemExit(1)\n"
            )
            evaluator.chmod(0o755)
            snapshot = collector.LedgerSnapshot.capture(ledger)
            with self.assertRaisesRegex(RuntimeError, "exactly one classical"):
                collector.trusted_evaluator_row(
                    directory,
                    0,
                    evaluator,
                    snapshot,
                )
            restored = ledger.stat()
            self.assertEqual(ledger.read_bytes(), original)
            self.assertEqual(stat.S_IMODE(restored.st_mode), 0o640)
            self.assertEqual(restored.st_mtime_ns, fixed_ns)

    def test_guarded_action_cannot_leak_ledger_metadata_drift(self) -> None:
        collector = load_collector(self)
        with tempfile.TemporaryDirectory(prefix="task5-ledger-action-") as temporary:
            ledger = Path(temporary) / "results.tsv"
            ledger.write_bytes(b"sealed\n")
            fixed_ns = 1_700_000_000_123_456_789
            os.utime(ledger, ns=(fixed_ns, fixed_ns))
            snapshot = collector.LedgerSnapshot.capture(ledger)

            def drift() -> str:
                ledger.read_bytes()
                os.utime(ledger, ns=(fixed_ns + 1_000_000, fixed_ns))
                return "authority"

            self.assertTrue(
                hasattr(collector, "with_restored_ledger"),
                "RED: authority checks are not wrapped by ledger restoration",
            )
            self.assertEqual(
                collector.with_restored_ledger(snapshot, drift),
                "authority",
            )
            # A delayed filesystem reader may touch atime after restoration;
            # the pre-evaluation assertion must repair that restorable field.
            os.utime(ledger, ns=(fixed_ns + 2_000_000, fixed_ns))
            try:
                snapshot.assert_matches()
            except RuntimeError as error:
                self.fail(f"RED: delayed atime drift was not repaired: {error}")
            restored = collector.LedgerSnapshot.capture(ledger)
            self.assertEqual(snapshot.differences(restored), [])

    def test_ledger_restore_repairs_unreadable_bytes_and_full_metadata(self) -> None:
        collector = load_collector(self)
        with tempfile.TemporaryDirectory(prefix="task5-ledger-unreadable-") as temporary:
            ledger = Path(temporary) / "results.tsv"
            ledger.write_bytes(b"sealed-ledger\n")
            ledger.chmod(0o640)
            fixed_ns = 1_700_000_000_123_456_789
            os.utime(ledger, ns=(fixed_ns, fixed_ns))
            snapshot = collector.LedgerSnapshot.capture(ledger)
            ledger.write_bytes(b"mutated-ledger\n")
            ledger.chmod(0)
            os.utime(ledger, ns=(fixed_ns + 4_000_000, fixed_ns + 5_000_000))
            try:
                snapshot.restore()
            except PermissionError as error:
                self.fail(f"RED: unreadable ledger metadata was not repaired first: {error}")
            restored = collector.LedgerSnapshot.capture(ledger)
            self.assertEqual(snapshot.differences(restored), [])

    def test_ledger_restore_repairs_flags_owner_and_mode_before_read(self) -> None:
        collector = load_collector(self)
        events: list[str] = []
        state = {"mode": 0, "uid": 999, "gid": 998, "flags": 2}

        class OrderedLedger:
            def __init__(self, parent: Path) -> None:
                self.parent = parent

            def stat(self, *, follow_symlinks: bool):
                if follow_symlinks:
                    raise AssertionError("ledger stat unexpectedly followed symlinks")
                return SimpleNamespace(
                    st_mode=stat.S_IFREG | state["mode"],
                    st_dev=1,
                    st_ino=2,
                    st_nlink=1,
                    st_uid=state["uid"],
                    st_gid=state["gid"],
                    st_atime_ns=3,
                    st_mtime_ns=4,
                    st_flags=state["flags"],
                )

            def read_bytes(self) -> bytes:
                events.append("read")
                if events[:4] != ["chflags", "chown", "chmod", "read"]:
                    raise AssertionError(f"adverse metadata repair order: {events!r}")
                return b"sealed\n"

        with tempfile.TemporaryDirectory(prefix="task5-ledger-order-") as temporary:
            ledger = OrderedLedger(Path(temporary))
            snapshot = collector.LedgerSnapshot(
                ledger,
                b"sealed\n",
                device=1,
                inode=2,
                links=1,
                mode=0o640,
                uid=501,
                gid=20,
                atime_ns=3,
                mtime_ns=4,
                flags=0,
            )

            def chflags(_path, flags: int, *, follow_symlinks: bool) -> None:
                events.append("chflags")
                state["flags"] = flags

            def chown(_path, uid: int, gid: int, *, follow_symlinks: bool) -> None:
                events.append("chown")
                state["uid"] = uid
                state["gid"] = gid

            def chmod(_path, mode: int, *, follow_symlinks: bool) -> None:
                events.append("chmod")
                state["mode"] = mode

            with (
                mock.patch.object(collector.os, "chflags", create=True, side_effect=chflags),
                mock.patch.object(collector.os, "chown", side_effect=chown),
                mock.patch.object(collector.os, "chmod", side_effect=chmod),
                mock.patch.object(collector.os, "utime"),
                mock.patch.object(
                    collector.LedgerSnapshot,
                    "capture",
                    return_value=snapshot,
                ),
            ):
                snapshot.restore()
            self.assertEqual(events[:4], ["chflags", "chown", "chmod", "read"])

    def test_pair_publication_rolls_back_every_injected_failure(self) -> None:
        collector = load_collector(self)
        for name in (
            "PUBLICATION_FAILURE_POINTS",
            "PUBLICATION_INJECTION_ENV",
            "publish_pair_transactionally",
            "publication_marker",
            "verify_published_pair",
        ):
            self.assertTrue(hasattr(collector, name), f"RED: missing pair API {name}")
        expected_points = (
            "after_marker",
            "after_tsv_stage",
            "after_manifest_stage",
            "after_tsv_publish",
            "after_manifest_publish",
        )
        self.assertEqual(collector.PUBLICATION_FAILURE_POINTS, expected_points)
        with tempfile.TemporaryDirectory(prefix="task5-pair-publish-") as temporary:
            directory = Path(temporary)
            tsv_path = directory / "parity.tsv"
            manifest_path = directory / "parity.manifest.json"
            old_tsv, new_tsv = self.pair_variants()
            old_manifest = self.pair_manifest(old_tsv)
            new_manifest = self.pair_manifest(new_tsv)
            collector.publish_pair_transactionally(
                tsv_path,
                old_tsv,
                manifest_path,
                old_manifest,
            )
            for failure_point in expected_points:
                with self.subTest(failure_point=failure_point):
                    os.environ[collector.PUBLICATION_INJECTION_ENV] = failure_point
                    try:
                        with self.assertRaisesRegex(RuntimeError, "injected publication failure"):
                            collector.publish_pair_transactionally(
                                tsv_path,
                                new_tsv,
                                manifest_path,
                                new_manifest,
                            )
                    finally:
                        os.environ.pop(collector.PUBLICATION_INJECTION_ENV, None)
                    self.assertEqual(tsv_path.read_bytes(), old_tsv)
                    self.assertEqual(manifest_path.read_bytes(), old_manifest)
                    self.assertFalse(collector.publication_marker(tsv_path).exists())
                    collector.verify_published_pair(tsv_path, manifest_path)

            for failure_point in expected_points:
                with self.subTest(failure_point=failure_point, prior_pair="absent"):
                    absent = directory / failure_point
                    absent.mkdir()
                    absent_tsv = absent / "parity.tsv"
                    absent_manifest = absent / "parity.manifest.json"
                    os.environ[collector.PUBLICATION_INJECTION_ENV] = failure_point
                    try:
                        with self.assertRaisesRegex(RuntimeError, "injected publication failure"):
                            collector.publish_pair_transactionally(
                                absent_tsv,
                                new_tsv,
                                absent_manifest,
                                new_manifest,
                            )
                    finally:
                        os.environ.pop(collector.PUBLICATION_INJECTION_ENV, None)
                    self.assertFalse(collector.path_entry_exists(absent_tsv))
                    self.assertFalse(collector.path_entry_exists(absent_manifest))
                    self.assertFalse(
                        collector.path_entry_exists(collector.publication_marker(absent_tsv))
                    )

    def test_losing_marker_race_never_rolls_back_another_publisher(self) -> None:
        collector = load_collector(self)
        with tempfile.TemporaryDirectory(prefix="task5-publisher-race-") as temporary:
            directory = Path(temporary)
            tsv_path = directory / "parity.tsv"
            manifest_path = directory / "parity.manifest.json"
            old_tsv, new_tsv = self.pair_variants()
            old_manifest = self.pair_manifest(old_tsv)
            new_manifest = self.pair_manifest(new_tsv)
            collector.publish_pair_transactionally(
                tsv_path,
                old_tsv,
                manifest_path,
                old_manifest,
            )
            old_inodes = (tsv_path.stat().st_ino, manifest_path.stat().st_ino)
            marker = collector.publication_marker(tsv_path)
            real_verify = collector.verify_publication_state

            def competing_publisher(*args, **kwargs):
                verified = real_verify(*args, **kwargs)
                marker.write_text("owned by competing publisher\n")
                return verified

            with mock.patch.object(
                collector,
                "verify_publication_state",
                side_effect=competing_publisher,
            ):
                with self.assertRaisesRegex(RuntimeError, "publication marker"):
                    collector.publish_pair_transactionally(
                        tsv_path,
                        new_tsv,
                        manifest_path,
                        new_manifest,
                    )
            self.assertEqual((tsv_path.stat().st_ino, manifest_path.stat().st_ino), old_inodes)
            self.assertEqual(tsv_path.read_bytes(), old_tsv)
            self.assertEqual(manifest_path.read_bytes(), old_manifest)
            self.assertEqual(marker.read_text(), "owned by competing publisher\n")
            marker.unlink()

    def test_pair_verifier_rejects_marker_missing_half_and_hash_mismatch(self) -> None:
        collector = load_collector(self)
        self.assertTrue(
            hasattr(collector, "publish_pair_transactionally"),
            "RED: pair publication is not transactional",
        )
        self.assertTrue(
            hasattr(collector, "verify_published_pair"),
            "RED: pair verifier is absent",
        )
        with tempfile.TemporaryDirectory(prefix="task5-pair-verify-") as temporary:
            directory = Path(temporary)
            tsv_path = directory / "parity.tsv"
            manifest_path = directory / "parity.manifest.json"
            tsv, mutated_tsv = self.pair_variants()
            manifest = self.pair_manifest(tsv)
            collector.publish_pair_transactionally(tsv_path, tsv, manifest_path, manifest)
            collector.verify_published_pair(tsv_path, manifest_path)

            marker = collector.publication_marker(tsv_path)
            marker.write_text("incomplete\n")
            with self.assertRaisesRegex(RuntimeError, "publication marker"):
                collector.verify_published_pair(tsv_path, manifest_path)
            marker.unlink()

            marker.symlink_to(directory / "missing-marker-target")
            self.assertFalse(marker.exists(), "test requires a broken marker symlink")
            with self.assertRaisesRegex(RuntimeError, "publication marker"):
                collector.verify_published_pair(tsv_path, manifest_path)
            marker.unlink()

            real_verify_bytes = collector.verify_pair_bytes

            def marker_during_read(tsv_bytes: bytes, manifest_bytes: bytes):
                verified = real_verify_bytes(tsv_bytes, manifest_bytes)
                marker.write_text("publication began during verification\n")
                return verified

            with mock.patch.object(
                collector,
                "verify_pair_bytes",
                side_effect=marker_during_read,
            ):
                with self.assertRaisesRegex(RuntimeError, "publication marker"):
                    collector.verify_published_pair(tsv_path, manifest_path)
            marker.unlink()

            manifest_path.unlink()
            with self.assertRaisesRegex(RuntimeError, "incomplete parity pair"):
                collector.verify_published_pair(tsv_path, manifest_path)
            manifest_path.write_bytes(manifest)
            tsv_path.write_bytes(mutated_tsv)
            with self.assertRaisesRegex(RuntimeError, "TSV SHA-256"):
                collector.verify_published_pair(tsv_path, manifest_path)


class ParityFixtureContractTests(unittest.TestCase):
    def test_collected_fixture_exists(self) -> None:
        self.assertTrue(
            PARITY.is_file(),
            "RED: exact parity fixture has not been collected",
        )

    def test_fixture_schema_split_equality_and_negative_control(self) -> None:
        self.assertTrue(PARITY.is_file(), "RED: exact parity fixture has not been collected")
        lines = PARITY.read_text("ascii").splitlines()
        self.assertEqual(tuple(lines[0].split("\t")), TSV_COLUMNS)
        rows = [dict(zip(TSV_COLUMNS, line.split("\t"), strict=True)) for line in lines[1:]]
        self.assertEqual(len(rows), 32)
        self.assertEqual(tuple(int(row["nonce"]) for row in rows), EXPECTED_NONCES)
        self.assertEqual([row["set"] for row in rows[:16]], ["development"] * 16)
        self.assertEqual([row["set"] for row in rows[16:]], ["heldout"] * 16)
        for row in rows:
            self.assertEqual(row["cpu_classical"], row["eval_classical"])
            self.assertIn(row["status"], ("OK", "FAIL"))
        inherited = rows[15]
        self.assertEqual(
            (
                inherited["eval_classical"],
                inherited["eval_phase"],
                inherited["eval_ancilla"],
                inherited["avg_t"],
            ),
            ("28", "12", "0", "908686.110"),
        )
        self.assertNotEqual(inherited["nonce"], "1200595782693")

    def test_manifest_seals_authorities_and_double_collection(self) -> None:
        self.assertTrue(MANIFEST.is_file(), "RED: parity manifest has not been collected")
        manifest = json.loads(MANIFEST.read_text("ascii"))
        self.assertEqual(manifest["schema"], "pingpong-parity-v2")
        self.assertEqual(manifest["predeclaration_commit"], PREDECLARATION_COMMIT)
        self.assertEqual(manifest["source_commit"], SOURCE_COMMIT)
        self.assertEqual(manifest["source_tree"], SOURCE_TREE)
        self.assertEqual(manifest["source_parent_commit"], SOURCE_PARENT_COMMIT)
        self.assertEqual(manifest["source_parent_tree"], SOURCE_PARENT_TREE)
        self.assertEqual(manifest["collections"], 2)
        self.assertEqual(manifest["row_count"], 32)
        self.assertEqual(manifest["development_rows"], 16)
        self.assertEqual(manifest["heldout_rows"], 16)
        self.assertEqual(manifest["cpu_evaluator_equalities"], 32)
        self.assertEqual(manifest["ops_bin"]["sha256"], OPS_SHA256)
        self.assertEqual(manifest["checkpoint"]["sha256"], CHECKPOINT_SHA256)
        self.assertEqual(
            manifest["predeclared_parity_control"]["classification"],
            "historical_explicit_nonce_parity_control",
        )
        self.assertEqual(
            manifest["live_negative_control"],
            {
                "classification": "official_live_inherited_negative_control",
                "nonce": "1200595782693",
                "cpu_classical": "23",
                "eval_classical": "23",
                "eval_phase": "14",
                "eval_ancilla": "0",
                "avg_t": "908687.202",
                "status": "FAIL",
            },
        )
        self.assertEqual(manifest["tsv_sha256"], hashlib.sha256(PARITY.read_bytes()).hexdigest())
        for name in ("build_circuit", "eval_circuit", "pingpong_filter"):
            executable = manifest["executables"][name]
            self.assertTrue(Path(executable["path"]).is_absolute())
            self.assertEqual(executable["sha256"], EXECUTABLE_SHA256[name])

    def test_sealed_fixture_hashes_and_pair_coherence_are_unchanged(self) -> None:
        collector = load_collector(self)
        self.assertEqual(hashlib.sha256(PARITY.read_bytes()).hexdigest(), PARITY_SHA256)
        self.assertEqual(hashlib.sha256(MANIFEST.read_bytes()).hexdigest(), MANIFEST_SHA256)
        self.assertTrue(
            hasattr(collector, "verify_published_pair"),
            "RED: sealed pair has no coherence verifier",
        )
        collector.verify_published_pair(PARITY, MANIFEST)


if __name__ == "__main__":
    unittest.main()
