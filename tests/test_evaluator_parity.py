#!/usr/bin/env python3
"""Contract tests for the exact-522 CPU/trusted-evaluator parity fixture."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
NONCES = FIXTURES / "522d002-694-693-nonces.txt"
PARITY = FIXTURES / "522d002-694-693-parity.tsv"
MANIFEST = FIXTURES / "522d002-694-693-parity.manifest.json"
COLLECTOR = ROOT / "tools" / "collect_parity_fixtures.py"
PREDECLARATION_COMMIT = "a635dace26df54bbea77de5d5bd95e41c311fac1"
SOURCE_COMMIT = "522d00296ab014b0f4d128915b53851516f17f4d"
SOURCE_TREE = "eab2326ce33549eceeb5c10aa64eae33f148b0ac"
OPS_SHA256 = "a4995dc4be4b7b314853d379941141b3b5753110412c07e8a2bc5d097d218ed1"
CHECKPOINT_SHA256 = "d8a7179adefae378ce27cfdd1355078378b5457e720c481764309934ac07d22e"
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
        before = b"timestamp\tcommit\ttoffoli\tclifford\tqubits\tops\tcorrect\tnotes\n"
        appended = (
            b"1787609000\tnogit\t908692.614\t1.000\t1266\t12553305\tFAIL\t"
            b"task5-parity-82505456522172\n"
        )
        output = textwrap.dedent(
            """
              classical mismatches    : 17
              phase-garbage batches   : 12
              ancilla-garbage batches : 0
            !! correctness FAILED: classical mismatch
            """
        )
        row = collector.parse_evaluator_row(output, before, before + appended, 1)
        self.assertEqual(
            row,
            {
                "eval_classical": "17",
                "eval_phase": "12",
                "eval_ancilla": "0",
                "avg_t": "908692.614",
                "status": "FAIL",
            },
        )
        with self.assertRaisesRegex(RuntimeError, "exactly one classical"):
            collector.parse_evaluator_row(output + output, before, before + appended, 1)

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
                "    output.write(b'1787609000\\tnogit\\t1.000\\t2.000\\t1266\\t12553305\\tFAIL\\tbad\\n')\n"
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
            ("17", "12", "0", "908692.614"),
        )

    def test_manifest_seals_authorities_and_double_collection(self) -> None:
        self.assertTrue(MANIFEST.is_file(), "RED: parity manifest has not been collected")
        manifest = json.loads(MANIFEST.read_text("ascii"))
        self.assertEqual(manifest["schema"], "pingpong-parity-v1")
        self.assertEqual(manifest["predeclaration_commit"], PREDECLARATION_COMMIT)
        self.assertEqual(manifest["source_commit"], SOURCE_COMMIT)
        self.assertEqual(manifest["source_tree"], SOURCE_TREE)
        self.assertEqual(manifest["collections"], 2)
        self.assertEqual(manifest["row_count"], 32)
        self.assertEqual(manifest["development_rows"], 16)
        self.assertEqual(manifest["heldout_rows"], 16)
        self.assertEqual(manifest["cpu_evaluator_equalities"], 32)
        self.assertEqual(manifest["ops_bin"]["sha256"], OPS_SHA256)
        self.assertEqual(manifest["checkpoint"]["sha256"], CHECKPOINT_SHA256)
        self.assertEqual(manifest["tsv_sha256"], hashlib.sha256(PARITY.read_bytes()).hexdigest())
        for name in ("build_circuit", "eval_circuit", "pingpong_filter"):
            executable = manifest["executables"][name]
            self.assertTrue(Path(executable["path"]).is_absolute())
            self.assertRegex(executable["sha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
