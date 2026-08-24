#!/usr/bin/env python3
"""Contract tests for the exact-522 CPU/trusted-evaluator parity fixture."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
NONCES = FIXTURES / "522d002-694-693-nonces.txt"
PARITY = FIXTURES / "522d002-694-693-parity.tsv"

EXPECTED_NONCES = (
    *range(15),
    82505456522172,
    *range(1_000_000_000, 1_000_000_016),
)
EXPECTED_NONCE_BYTES = (
    "\n".join(str(nonce) for nonce in EXPECTED_NONCES) + "\n"
).encode("ascii")


class NoncePredeclarationTests(unittest.TestCase):
    def test_exact_nonce_bytes_order_uniqueness_and_split(self) -> None:
        self.assertEqual(NONCES.read_bytes(), EXPECTED_NONCE_BYTES)
        nonces = tuple(int(line) for line in NONCES.read_text("ascii").splitlines())
        self.assertEqual(nonces, EXPECTED_NONCES)
        self.assertEqual(len(nonces), 32)
        self.assertEqual(len(set(nonces)), 32)
        self.assertEqual(nonces[:16], EXPECTED_NONCES[:16])
        self.assertEqual(nonces[16:], EXPECTED_NONCES[16:])


class ParityFixtureContractTests(unittest.TestCase):
    def test_collected_fixture_exists(self) -> None:
        self.assertTrue(
            PARITY.is_file(),
            "RED: exact parity fixture has not been collected",
        )


if __name__ == "__main__":
    unittest.main()
