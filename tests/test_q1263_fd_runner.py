#!/usr/bin/env python3
"""Security-contract tests for the Q1263 descriptor-bound discovery runner."""

from __future__ import annotations

import hashlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import q1263_fd_runner as runner  # noqa: E402


SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64


def test_authority() -> dict[str, object]:
    return runner._authority_document_unchecked()


def host(suffix: str, *, instance: str | None = None) -> runner.PhysicalHost:
    nibble = suffix.lower()[0]
    return runner.PhysicalHost(
        provider_instance=instance or f"runpod-{suffix}",
        gpu_uuid=f"GPU-{nibble * 8}-{nibble * 4}-{nibble * 4}-{nibble * 4}-{nibble * 12}",
        machine_id_sha256=nibble * 64,
        host_fingerprint_sha256=(hex((int(nibble, 16) + 1) % 16)[2:]) * 64,
    )


def gpu(suffix: str = "a") -> dict[str, object]:
    nibble = suffix.lower()[0]
    return {
        "name": runner.RTX4090_NAME,
        "sms": runner.RTX4090_SMS,
        "architecture": runner.RTX4090_ARCH,
        "gpu_uuid": f"GPU-{nibble * 8}-{nibble * 4}-{nibble * 4}-{nibble * 4}-{nibble * 12}",
        "gx": "OK",
        "gy": "OK",
        "selftest": "PASS",
    }


def gpu_selftest_stderr(suffix: str = "a") -> bytes:
    nibble = suffix.lower()[0]
    lines = (
        "checkpoint: 12550038 ops, residual_len=72",
        "device 0: NVIDIA GeForce RTX 4090, 128 SMs, sm_89",
        f"device UUID: GPU-{nibble * 8}-{nibble * 4}-{nibble * 4}-{nibble * 4}-{nibble * 12}",
        "comb table: 8160 points built on the host in 0.01s",
        *runner.SELFTEST_XOF_LINES,
        *runner.SELFTEST_FIELD_LINES,
        "gx OK",
        "gy OK",
    )
    return ("\n".join(lines) + "\n").encode("ascii")


class AuthorityTests(unittest.TestCase):
    def test_live_context_receipts_are_required_before_authority_binds(self) -> None:
        for name in ("CONTROL_MANIFEST_SHA256", "CUSTODY_MANIFEST_SHA256"):
            with self.subTest(name=name), mock.patch.object(runner, name, ""):
                with self.assertRaisesRegex(runner.AuthorityUnbound, name.lower().split("_")[0]):
                    runner.bound_authority_document()

    def test_live_authority_serializes_exact_parent_candidate_and_custody_context(self) -> None:
        with mock.patch.object(runner, "CONTROL_MANIFEST_SHA256", SHA_A), mock.patch.object(
            runner, "CONTROL_MANIFEST_SIZE", 12_345
        ), mock.patch.object(runner, "CUSTODY_MANIFEST_SHA256", SHA_B), mock.patch.object(
            runner, "CUSTODY_MANIFEST_SIZE", 23_456
        ):
            authority = runner.bound_authority_document()
        self.assertEqual(authority["schema"], "q1263-discovery-authority-v2")
        self.assertEqual(
            authority["source"],
            {
                "commit": runner.SOURCE_COMMIT,
                "tree": runner.SOURCE_TREE,
                "parent_commit": runner.SOURCE_PARENT_COMMIT,
                "parent_tree": runner.SOURCE_PARENT_TREE,
                "candidate_nonce": str(runner.CANDIDATE_NONCE),
            },
        )
        self.assertEqual(authority["artifact"]["name"], runner.OPS_NAME)
        self.assertEqual(authority["checkpoint"]["name"], runner.CHECKPOINT_NAME)
        self.assertEqual(
            authority["fixtures"]["control_manifest"],
            {
                "name": runner.CONTROL_MANIFEST_NAME,
                "schema": "pingpong-parity-v2",
                "size": 12_345,
                "sha256": SHA_A,
            },
        )
        self.assertEqual(
            authority["official_live_negative_control"],
            {
                "classification": "official_live_inherited_negative_control",
                "nonce": str(runner.CANDIDATE_NONCE),
                "cpu_classical": "22",
                "eval_classical": "22",
                "eval_phase": "12",
                "eval_ancilla": "0",
                "avg_t": "908692.676",
                "status": "FAIL",
            },
        )
        self.assertEqual(
            authority["custody"]["active_manifest"],
            {"name": runner.CUSTODY_MANIFEST_NAME, "size": 23_456, "sha256": SHA_B},
        )

    def test_fixture_and_checkpoint_authority_are_exactly_bound(self) -> None:
        self.assertEqual(
            runner.NONCES_32_SHA256,
            "cbc0eaa39a4369482483d03b1bf1a8db0f2b6453aa2eeccc2c839ba428253eee",
        )
        self.assertEqual(
            runner.P3_NONCES_SHA256,
            "558218012f4b52afd8a64be7f0c09aef6c85a64ee11ef1463685ce25558667df",
        )
        self.assertEqual(
            runner.CHECKPOINT_SHA256,
            "9f297217bc96d89450230b6e09113280a3ae5b79ffa337c2036aff409fe615e7",
        )
        with mock.patch.object(runner, "CONTROL_MANIFEST_SHA256", SHA_A), mock.patch.object(
            runner, "CONTROL_MANIFEST_SIZE", 12_345
        ), mock.patch.object(runner, "CUSTODY_MANIFEST_SHA256", SHA_B), mock.patch.object(
            runner, "CUSTODY_MANIFEST_SIZE", 23_456
        ):
            authority = runner.bound_authority_document()
        self.assertEqual(authority["checkpoint"]["sha256"], runner.CHECKPOINT_SHA256)
        self.assertEqual(authority["checkpoint"]["residual_bytes"], 72)
        self.assertNotIn("residual_qubits", authority["checkpoint"])

        alternate = json.loads(json.dumps(authority))
        alternate["checkpoint"]["sha256"] = SHA_A
        with self.assertRaisesRegex(runner.ReceiptError, "checkpoint"):
            runner.validate_authority_document(
                alternate,
                expected_authority=alternate,
            )

    @unittest.skipUnless(sys.platform.startswith("linux"), "runner is Linux-only")
    def test_both_commands_hard_nack_before_files_or_outputs(self) -> None:
        for command in ("p3", "p4"):
            with self.subTest(command=command), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary) / "must-not-exist"
                completed = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "tools/q1263_fd_runner.py"),
                        command,
                        "--cpu-binary",
                        str(Path(temporary) / "missing-cpu"),
                        "--gpu-binary",
                        str(Path(temporary) / "missing-gpu"),
                        "--output-dir",
                        str(output),
                    ],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(completed.returncode, runner.HARD_NACK_EXIT)
                self.assertEqual(completed.stdout, "")
                expected = "HARD_NACK_P3" if command == "p3" else "HARD_NACK_PHASE_CLOSED"
                self.assertIn(expected, completed.stderr)
                self.assertFalse(output.exists())

    def test_unbound_authority_precedes_all_file_custody_even_off_linux_test_host(self) -> None:
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(
            runner.sys, "platform", "linux"
        ), mock.patch.object(
            runner, "CHECKPOINT_SHA256", None
        ), mock.patch.object(runner.FrozenFile, "open") as custody_open, mock.patch(
            "sys.stderr", stderr
        ):
            output = Path(temporary) / "must-not-exist"
            status = runner.main(
                [
                    "p3",
                    "--cpu-binary",
                    str(Path(temporary) / "missing-cpu"),
                    "--output-dir",
                    str(output),
                ]
            )
        self.assertEqual(status, runner.HARD_NACK_EXIT)
        self.assertIn("HARD_NACK_UNBOUND_AUTHORITY", stderr.getvalue())
        custody_open.assert_not_called()
        self.assertFalse(output.exists())

    def test_bound_p4_and_incomplete_p3_stop_before_file_custody(self) -> None:
        for command, expected in (
            ("p4", "HARD_NACK_PHASE_CLOSED"),
            ("p3", "HARD_NACK_P3"),
        ):
            stderr = io.StringIO()
            with self.subTest(command=command), mock.patch.object(
                runner.sys, "platform", "linux"
            ), mock.patch.object(runner.FrozenFile, "open") as custody_open, mock.patch(
                "sys.stderr", stderr
            ):
                status = runner.main([command])
            self.assertEqual(status, runner.HARD_NACK_EXIT)
            self.assertIn(expected, stderr.getvalue())
            custody_open.assert_not_called()

    def test_production_environment_is_explicit_and_rejects_debug_controls(self) -> None:
        environment = runner.build_clean_environment(path="/usr/bin", home="/tmp/q1263-home")
        self.assertEqual(environment["SUB4_PP_ROUNDS"], "694")
        self.assertEqual(environment["SUB4_PP_ROUNDS_MUL"], "693")
        for key in (
            "SUB4_PP_LAZY_ODD_RESTORE",
            "SUB4_PP_ELIDE_ROUND0_A0",
            "SUB4_PP_ELIDE_GENERIC_S2",
        ):
            self.assertEqual(environment[key], "1")
        self.assertNotIn("USER", environment)
        for name in (
            "SUB4_PP_SELFTEST",
            "SUB4_PP_DEBUG_DUMP",
            "GPU_SELFTEST_MODE",
            "LD_PRELOAD",
        ):
            with self.subTest(name=name), self.assertRaises(runner.AdmissionError):
                runner.build_clean_environment(
                    path="/usr/bin",
                    home="/tmp/q1263-home",
                    additions={name: "1"},
                )
        for path in ("/usr/bin:", "/usr/bin:.", "/usr/bin:../bin"):
            with self.subTest(path=path), self.assertRaises(runner.AdmissionError):
                runner.build_clean_environment(path=path, home="/tmp/q1263-home")


class P3AuthorityInputTests(unittest.TestCase):
    def test_p3_custody_and_cli_require_the_live_v2_context_manifest(self) -> None:
        for field in (
            "control_manifest",
            "live_negative_control_log",
            "original_custody_manifest",
            "active_custody_manifest",
        ):
            self.assertIn(field, runner.P3Custody.__dataclass_fields__)
        parsed = runner._parser().parse_args(
            [
                "p3",
                "--control-manifest",
                "/sealed/live.json",
                "--live-negative-control-log",
                "/sealed/control.log",
                "--original-custody-manifest",
                "/sealed/original.md",
                "--custody-manifest",
                "/sealed/active.md",
            ]
        )
        self.assertEqual(parsed.control_manifest, "/sealed/live.json")
        self.assertEqual(parsed.live_negative_control_log, "/sealed/control.log")
        self.assertEqual(parsed.original_custody_manifest, "/sealed/original.md")
        self.assertEqual(parsed.custody_manifest, "/sealed/active.md")

    def test_fixture_custody_is_distinct_from_sorted_row_domain(self) -> None:
        fixture_path = ROOT / runner.P3_NONCES_NAME
        frozen = runner.FrozenFile.open(
            fixture_path,
            expected_sha256=runner.P3_NONCES_SHA256,
            expected_size=runner.P3_NONCES_SIZE,
        )
        try:
            population = runner.load_nonce_population(
                frozen,
                expected_count=runner.P3_PARITY_COUNT,
            )
        finally:
            frozen.close()
        self.assertEqual(population, tuple(sorted(population)))
        self.assertEqual(len(population), 256)
        self.assertEqual(
            runner.ExactSetDomain(population).document()["values_sha256"],
            runner.P3_NORMALIZED_NONCES_SHA256,
        )
        self.assertNotEqual(runner.P3_NORMALIZED_NONCES_SHA256, runner.P3_NONCES_SHA256)

    def test_trusted_control_rows_are_normalized_and_source_bound(self) -> None:
        nonce_path = ROOT / runner.NONCES_32_NAME
        parity_path = ROOT / runner.CONTROL_PARITY_NAME
        nonce_file = runner.FrozenFile.open(
            nonce_path,
            expected_sha256=runner.NONCES_32_SHA256,
            expected_size=runner.NONCES_32_SIZE,
        )
        parity_file = runner.FrozenFile.open(
            parity_path,
            expected_sha256=runner.CONTROL_PARITY_SHA256,
            expected_size=runner.CONTROL_PARITY_SIZE,
        )
        try:
            nonces = runner.load_nonce_population(nonce_file, expected_count=32)
            normalized = runner.load_trusted_control_rows(parity_file, nonces=nonces)
        finally:
            parity_file.close()
            nonce_file.close()
        self.assertEqual(len(normalized.splitlines()), 32)
        self.assertEqual(hashlib.sha256(normalized).hexdigest(), runner.CONTROL_ROWS_SHA256)
        self.assertIn(b"13 23\n", normalized)
        self.assertIn(b"82505456522172 28\n", normalized)

    def test_p3_budget_deadline_and_teardown_reserve_are_exact(self) -> None:
        admitted = runner.admit_p3_budget(
            spent_usd="70.25",
            projected_usd="30",
            teardown_reserve_usd="5",
            daily_cap_usd="500",
            now_epoch=1_000,
            deadline_epoch=2_000,
            estimated_seconds=700,
            teardown_reserve_seconds=100,
        )
        self.assertEqual(admitted["decision"], "ADMIT_P3")
        self.assertEqual(admitted["daily_cap_usd"], "500")
        self.assertEqual(admitted["effective_end_epoch"], 1_800)
        long_deadline = runner.admit_p3_budget(
            spent_usd="0",
            projected_usd="1",
            teardown_reserve_usd="1",
            daily_cap_usd="500",
            now_epoch=1_000,
            deadline_epoch=100_000,
            estimated_seconds=100,
            teardown_reserve_seconds=100,
        )
        self.assertEqual(long_deadline["effective_end_epoch"], 1_200)
        self.assertEqual(
            runner._remaining_runtime(
                deadline_epoch=long_deadline["effective_end_epoch"],
                teardown_reserve_seconds=100,
                clock=lambda: 1_000,
            ),
            100,
        )
        with self.assertRaisesRegex(runner.AdmissionError, "exactly 500"):
            runner.admit_p3_budget(
                spent_usd="0",
                projected_usd="1",
                teardown_reserve_usd="1",
                daily_cap_usd="501",
                now_epoch=1_000,
                deadline_epoch=2_000,
                estimated_seconds=100,
                teardown_reserve_seconds=100,
            )
        with self.assertRaisesRegex(runner.AdmissionError, "deadline"):
            runner.admit_p3_budget(
                spent_usd="0",
                projected_usd="1",
                teardown_reserve_usd="1",
                daily_cap_usd="500",
                now_epoch=1_000,
                deadline_epoch=1_150,
                estimated_seconds=100,
                teardown_reserve_seconds=100,
            )
        with self.assertRaisesRegex(runner.AdmissionError, "budget"):
            runner.admit_p3_budget(
                spent_usd="490",
                projected_usd="10",
                teardown_reserve_usd="1",
                daily_cap_usd="500",
                now_epoch=1_000,
                deadline_epoch=2_000,
                estimated_seconds=100,
                teardown_reserve_seconds=100,
            )
        with self.assertRaisesRegex(runner.AdmissionError, "calendar day"):
            runner.admit_p3_budget(
                spent_usd="0",
                projected_usd="1",
                teardown_reserve_usd="1",
                daily_cap_usd="500",
                now_epoch=82_750,
                deadline_epoch=90_000,
                estimated_seconds=100,
                teardown_reserve_seconds=100,
            )

    def test_gpu_selftest_and_sass_are_exactly_4090_sm89(self) -> None:
        stderr = gpu_selftest_stderr("a")
        self.assertEqual(runner.parse_gpu_selftest(stderr), gpu("a"))
        with self.assertRaises(runner.AdmissionError):
            runner.parse_gpu_selftest(stderr + b"SELFTEST FAILED\n")
        self.assertEqual(runner.validate_sass_listing(b"elf.1.sm_89.cubin\n"), ("sm_89",))
        with self.assertRaisesRegex(runner.AdmissionError, "sm_89"):
            runner.validate_sass_listing(b"elf.1.sm_90.cubin\n")

    def test_checkpoint_inspection_rejects_contradictory_extra_lines(self) -> None:
        exact = runner.CHECKPOINT_INSPECTION_STDOUT
        runner.validate_checkpoint_inspection(exact)
        with self.assertRaises(runner.AdmissionError):
            runner.validate_checkpoint_inspection(exact + b"checkpoint=bad\n")

    def test_cpu_selftest_rejects_contradictory_extra_lines(self) -> None:
        runner.validate_cpu_selftest(b"", runner.CPU_SELFTEST_STDERR)
        with self.assertRaises(runner.AdmissionError):
            runner.validate_cpu_selftest(
                b"", runner.CPU_SELFTEST_STDERR + b"SELFTEST FAILED\n"
            )


class CustodyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="q1263-custody-")
        self.root = Path(self.temporary.name)
        self.payload = self.root / "payload.bin"
        self.payload.write_bytes(b"sealed payload\n")
        self.digest = hashlib.sha256(self.payload.read_bytes()).hexdigest()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_rejects_symlink_and_wrong_hash(self) -> None:
        alias = self.root / "alias.bin"
        alias.symlink_to(self.payload)
        with self.assertRaises(runner.CustodyError):
            runner.FrozenFile.open(alias, expected_sha256=self.digest)
        with self.assertRaisesRegex(runner.CustodyError, "SHA-256"):
            runner.FrozenFile.open(self.payload, expected_sha256=SHA_A)

    def test_rejects_missing_and_hardlinked_custody_inputs(self) -> None:
        with self.assertRaises(runner.CustodyError):
            runner.FrozenFile.open(self.root / "missing", expected_sha256=self.digest)
        alias = self.root / "hardlink.bin"
        os.link(self.payload, alias)
        with self.assertRaisesRegex(runner.CustodyError, "single-link"):
            runner.FrozenFile.open(self.payload, expected_sha256=self.digest)

    def test_retained_descriptor_resists_path_swap(self) -> None:
        frozen = runner.FrozenFile.open(self.payload, expected_sha256=self.digest)
        try:
            original_inode = frozen.inode
            moved = self.root / "moved.bin"
            self.payload.rename(moved)
            self.payload.write_bytes(b"attacker replacement\n")
            self.assertNotEqual(os.stat(self.payload).st_ino, original_inode)
            self.assertEqual(frozen.read_bytes(), b"sealed payload\n")
            frozen.revalidate()
            self.assertTrue(frozen.proc_path.endswith(f"/{frozen.fd}"))
        finally:
            frozen.close()

    def test_detects_in_place_mutation_on_recheck(self) -> None:
        frozen = runner.FrozenFile.open(self.payload, expected_sha256=self.digest)
        try:
            with self.payload.open("r+b") as mutable:
                mutable.seek(0)
                mutable.write(b"SEIZED")
                mutable.flush()
                os.fsync(mutable.fileno())
            with self.assertRaises(runner.CustodyError):
                frozen.revalidate()
        finally:
            frozen.close()

    def test_fd_exec_contract_uses_clean_launcher_and_retained_fds(self) -> None:
        self.payload.chmod(0o700)
        executable = runner.FrozenFile.open(
            self.payload,
            expected_sha256=self.digest,
            executable=True,
        )
        fixture_path = self.root / "fixture"
        fixture_path.write_bytes(b"fixture\n")
        fixture_sha = hashlib.sha256(fixture_path.read_bytes()).hexdigest()
        fixture = runner.FrozenFile.open(fixture_path, expected_sha256=fixture_sha)
        captured: dict[str, object] = {}

        class FakeProcess:
            pid = 43210
            stdout = io.BytesIO()
            stderr = io.BytesIO()

            def poll(self):
                return None

            def wait(self, timeout=None):
                return 0

        def fake_popen(argv, **kwargs):
            captured["argv"] = argv
            captured.update(kwargs)
            return FakeProcess()

        try:
            with mock.patch.object(runner.sys, "platform", "linux"):
                child = runner.spawn_fd_executable(
                    executable,
                    ["pingpong_filter", "--fixture", fixture.proc_path],
                    inputs=(fixture,),
                    environment=runner.build_clean_environment(
                        path="/usr/bin", home="/tmp/q1263-home"
                    ),
                    popen_factory=fake_popen,
                )
            self.assertTrue(captured["start_new_session"])
            self.assertTrue(captured["close_fds"])
            passed = set(captured["pass_fds"])
            self.assertTrue({executable.fd, fixture.fd}.issubset(passed))
            self.assertEqual(len(passed), 3)
            self.assertIs(captured["stdout"], subprocess.PIPE)
            self.assertIs(captured["stderr"], subprocess.PIPE)
            self.assertNotIn("USER", captured["env"])
            self.assertRegex(captured["executable"], r"^/proc/self/fd/[1-9][0-9]*$")
            self.assertEqual(captured["cwd"], "/")
            self.assertIn("os.execve(executable_fd, argv, dict(os.environ))", captured["argv"][3])
            self.assertEqual(child.group_id, 43210)
        finally:
            fixture.close()
            executable.close()


class RowCaptureTests(unittest.TestCase):
    def capture(
        self,
        payload: bytes,
        domain: runner.RowDomain,
        *,
        max_count: int = 1,
        root: Path | None = None,
    ) -> runner.CaptureResult:
        target = root or Path(self.temporary.name)
        return runner.capture_rows(
            io.BytesIO(payload),
            domain,
            raw_path=target / "raw.rows",
            survivors_path=target / "survivors.rows",
            receipt_path=target / "capture.json",
            max_count=max_count,
            classification="test_only",
        )

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="q1263-rows-")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_contiguous_rows_are_streamed_to_raw_survivors_and_receipt(self) -> None:
        result = self.capture(b"10 0\n11 1\n12 0\n", runner.ContiguousDomain(10, 13))
        root = Path(self.temporary.name)
        self.assertEqual((root / "raw.rows").read_bytes(), b"10 0\n11 1\n12 0\n")
        self.assertEqual((root / "survivors.rows").read_bytes(), b"11 1\n")
        self.assertEqual(result.row_count, 3)
        self.assertEqual(result.survivor_count, 1)
        receipt_data = (root / "capture.json").read_bytes()
        receipt = json.loads(receipt_data)
        self.assertEqual(receipt_data, runner.canonical_json(receipt))
        self.assertEqual(receipt["submit"], "CLOSED")
        self.assertFalse(receipt["is_validator"])

    def test_exact_set_parity_allows_counts_through_9024(self) -> None:
        result = self.capture(
            b"2 9024\n7 0\n19 12\n",
            runner.ExactSetDomain((2, 7, 19)),
            max_count=9024,
        )
        self.assertEqual(result.row_count, 3)
        self.assertEqual(result.survivor_count, 2)

    def test_malformed_gap_duplicate_crlf_leading_zero_and_count_are_rejected(self) -> None:
        cases = {
            "malformed": b"10\t0\n11 0\n12 0\n",
            "gap": b"10 0\n12 0\n13 0\n",
            "duplicate": b"10 0\n10 0\n12 0\n",
            "crlf": b"10 0\r\n11 0\n12 0\n",
            "leading-zero-nonce": b"010 0\n11 0\n12 0\n",
            "leading-zero-count": b"10 00\n11 0\n12 0\n",
            "screen-count": b"10 2\n11 0\n12 0\n",
            "missing-final-newline": b"10 0\n11 0\n12 0",
        }
        for label, payload in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                with self.assertRaises(runner.RowFormatError):
                    self.capture(
                        payload,
                        runner.ContiguousDomain(10, 13),
                        root=Path(temporary),
                    )

    def test_preexisting_output_is_never_overwritten(self) -> None:
        root = Path(self.temporary.name)
        (root / "raw.rows").write_bytes(b"do not replace\n")
        with self.assertRaises(runner.CustodyError):
            self.capture(b"10 0\n", runner.ContiguousDomain(10, 11))
        self.assertEqual((root / "raw.rows").read_bytes(), b"do not replace\n")

    def test_in_place_output_race_is_detected_on_the_same_descriptor(self) -> None:
        root = Path(self.temporary.name)

        class MutatingStream:
            def __init__(self) -> None:
                self.lines = iter((b"10 0\n", b"11 0\n", b""))
                self.calls = 0

            def readline(self, _limit: int) -> bytes:
                self.calls += 1
                if self.calls == 3:
                    with (root / "raw.rows").open("r+b") as output:
                        output.write(b"99")
                        output.flush()
                        os.fsync(output.fileno())
                return next(self.lines)

        with self.assertRaisesRegex(runner.CustodyError, "changed while it was streamed"):
            runner.capture_rows(
                MutatingStream(),
                runner.ContiguousDomain(10, 12),
                raw_path=root / "raw.rows",
                survivors_path=root / "survivors.rows",
                receipt_path=root / "capture.json",
                max_count=1,
                classification="test_only",
            )

    def test_descriptor_relative_publication_cannot_escape_a_swapped_directory(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-output-swap-", dir=os.path.realpath("/tmp")
        ) as temporary:
            root = Path(temporary).resolve()
            output_path = root / "held-output"
            output_path.mkdir(mode=0o700)
            held_path = root / "held-output-original"
            output = runner.OutputDirectory.open(output_path)
            try:
                output_path.rename(held_path)
                output_path.mkdir(mode=0o700)
                with self.assertRaises(runner.CustodyError):
                    runner.write_canonical_new(output, "race.json", {"sealed": True})
            finally:
                output.close()
            self.assertFalse((output_path / "race.json").exists())

    def test_published_output_is_retained_and_revalidated_without_reopen(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-output-retain-", dir=os.path.realpath("/tmp")
        ) as temporary:
            root = Path(temporary).resolve()
            output_path = root / "retained-output"
            output_path.mkdir(mode=0o700)
            output = runner.OutputDirectory.open(output_path)
            try:
                runner.write_canonical_new(output, "sealed.json", {"sealed": True})
                (output_path / "sealed.json").write_bytes(b"tampered\n")
                with self.assertRaises(runner.CustodyError):
                    output.revalidate_publications()
            finally:
                output.close()


class QualificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="q1263-parity-")
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def result(self, name: str, payload: bytes) -> runner.CaptureResult:
        values = tuple(range(100, 100 + len(payload.splitlines())))
        return runner.capture_rows(
            io.BytesIO(payload),
            runner.ExactSetDomain(values),
            raw_path=self.root / f"{name}.raw",
            survivors_path=self.root / f"{name}.survivors",
            receipt_path=self.root / f"{name}.json",
            max_count=9024,
            classification="test_parity",
        )

    def sealed_p3_result(self, classification: str = "p3_parity") -> runner.CaptureResult:
        return runner.with_expected_capture_receipt(runner.CaptureResult(
            domain={
                "kind": "exact_set",
                "count": runner.P3_PARITY_COUNT,
                "values_sha256": runner.P3_NORMALIZED_NONCES_SHA256,
            },
            max_count=9024,
            row_count=runner.P3_PARITY_COUNT,
            raw_size=4096,
            raw_sha256=SHA_C,
            survivor_count=0,
            survivors_size=0,
            survivors_sha256=hashlib.sha256(b"").hexdigest(),
            receipt_sha256=SHA_D,
            classification=classification,
        ))

    def sealed_control_result(self) -> runner.CaptureResult:
        return runner.with_expected_capture_receipt(runner.CaptureResult(
            domain={
                "kind": "exact_set",
                "count": runner.NONCES_32_COUNT,
                "values_sha256": runner.NONCES_32_NORMALIZED_SHA256,
            },
            max_count=9024,
            row_count=runner.NONCES_32_COUNT,
            raw_size=322,
            raw_sha256=runner.CONTROL_ROWS_SHA256,
            survivor_count=runner.NONCES_32_COUNT,
            survivors_size=322,
            survivors_sha256=runner.CONTROL_ROWS_SHA256,
            receipt_sha256=SHA_D,
            classification="p3_control",
        ))

    @staticmethod
    def process_record(*, stdout_size: int = 1, stderr_size: int = 0) -> dict[str, object]:
        stdout = b"x" * stdout_size
        stderr = b"y" * stderr_size
        return {
            "exit_status": 0,
            "stdout": {"size": len(stdout), "sha256": hashlib.sha256(stdout).hexdigest()},
            "stderr": {"size": len(stderr), "sha256": hashlib.sha256(stderr).hexdigest()},
        }

    def p3_support(self) -> dict[str, object]:
        runtime = {
            "binaries": {
                name: {"size": 1, "sha256": digest}
                for name, digest in (
                    ("cpu", SHA_A),
                    ("gpu", SHA_B),
                    ("cuobjdump", SHA_C),
                    ("launcher", SHA_D),
                )
            },
            "install_marker": {
                "basename": ".pingpong-filter-installing",
                "path_sha256": SHA_D,
                "absent": True,
            },
            "processes": {
                "cuobjdump_sass": self.process_record(),
                "cpu_checkpoint_inspect": self.process_record(),
                "cpu_selftest": self.process_record(stdout_size=0, stderr_size=1),
                "gpu_checkpoint_inspect": self.process_record(),
                "gpu_selftest": self.process_record(stdout_size=0, stderr_size=1),
            },
            "sass_architectures": [runner.RTX4090_ARCH],
            "invocations": {
                "cpu_control": 1,
                "gpu_control": runner.NONCES_32_COUNT,
                "cpu_parity": 1,
                "gpu_parity": runner.P3_PARITY_COUNT,
            },
        }
        budget = runner.admit_p3_budget(
            spent_usd="0",
            projected_usd="1",
            teardown_reserve_usd="1",
            daily_cap_usd="500",
            now_epoch=1_000,
            deadline_epoch=2_000,
            estimated_seconds=100,
            teardown_reserve_seconds=100,
        )
        control_cpu = self.sealed_control_result()
        control_gpu = self.sealed_control_result()
        parity_cpu = self.sealed_p3_result()
        parity_gpu = self.sealed_p3_result()
        physical_host = host("a")
        qualification = gpu()
        progress = runner.build_p3_progress_document(
            test_authority(),
            (
                ("ADMISSION_COMPLETE", {"budget": budget}),
                (
                    "RUNTIME_QUALIFIED",
                    {
                        "runtime_sha256": hashlib.sha256(
                            runner.canonical_json(runtime)
                        ).hexdigest(),
                        "physical_host": physical_host.document(),
                        "gpu_qualification": qualification,
                    },
                ),
                (
                    "CONTROL_32_COMPLETE",
                    {
                        "cpu_capture_receipt_sha256": control_cpu.receipt_sha256,
                        "gpu_capture_receipt_sha256": control_gpu.receipt_sha256,
                        "rows_sha256": control_cpu.raw_sha256,
                    },
                ),
                (
                    "PARITY_256_COMPLETE",
                    {
                        "cpu_capture_receipt_sha256": parity_cpu.receipt_sha256,
                        "gpu_capture_receipt_sha256": parity_gpu.receipt_sha256,
                        "rows_sha256": parity_cpu.raw_sha256,
                    },
                ),
            ),
        )
        return {
            "control_cpu_capture": control_cpu,
            "control_gpu_capture": control_gpu,
            "runtime_evidence": runtime,
            "budget_admission": budget,
            "progress": progress,
        }

    def test_cpu_gpu_byte_mismatch_is_rejected(self) -> None:
        cpu = self.result("cpu", b"100 0\n101 1\n")
        gpu_result = self.result("gpu", b"100 0\n101 2\n")
        with self.assertRaisesRegex(runner.AdmissionError, "byte-identical"):
            runner.require_exact_parity(cpu, gpu_result, expected_rows=2)

    def test_non_4090_or_bad_selftest_is_rejected(self) -> None:
        wrong = gpu()
        wrong["name"] = "NVIDIA H100 80GB HBM3"
        with self.assertRaisesRegex(runner.AdmissionError, "RTX 4090"):
            runner.validate_gpu_qualification(wrong)
        wrong = gpu()
        wrong["gy"] = "FAIL"
        with self.assertRaisesRegex(runner.AdmissionError, "selftest"):
            runner.validate_gpu_qualification(wrong)

    def test_p3_rejects_any_population_other_than_the_sealed_256(self) -> None:
        synthetic = self.result("synthetic", b"100 0\n101 1\n")
        with self.assertRaisesRegex(runner.AdmissionError, "sealed 256-nonce"):
            runner.make_p3_receipt(
                authority=test_authority(),
                cpu_capture=synthetic,
                gpu_capture=synthetic,
                gpu_qualification=gpu(),
                physical_host=host("a"),
                **self.p3_support(),
            )

    def test_same_host_is_rejected_on_every_identity_axis(self) -> None:
        p3 = host("a")
        for field in (
            "provider_instance",
            "gpu_uuid",
            "machine_id_sha256",
            "host_fingerprint_sha256",
        ):
            candidate = host("b")
            values = candidate.__dict__.copy()
            values[field] = getattr(p3, field)
            with self.subTest(field=field), self.assertRaises(runner.AdmissionError):
                runner.require_distinct_physical_host(p3, runner.PhysicalHost(**values))

    def test_p3_receipt_is_discovery_only_and_admits_only_p4(self) -> None:
        cpu = self.sealed_p3_result()
        gpu_result = self.sealed_p3_result()
        receipt = runner.make_p3_receipt(
            authority=test_authority(),
            cpu_capture=cpu,
            gpu_capture=gpu_result,
            gpu_qualification=gpu(),
            physical_host=host("a"),
            **self.p3_support(),
        )
        self.assertEqual(receipt["decision"], "ADMIT_P4")
        self.assertEqual(receipt["submit"], "CLOSED")
        self.assertFalse(receipt["is_validator"])
        self.assertEqual(receipt["evidence_classification"], "discovery_only")
        self.assertEqual(receipt["runtime"]["binaries"]["cpu"]["sha256"], SHA_A)
        self.assertTrue(receipt["runtime"]["install_marker"]["absent"])
        self.assertEqual(
            receipt["parity"]["population"],
            {
                "name": runner.P3_NONCES_NAME,
                "count": 256,
                "sha256": runner.P3_NONCES_SHA256,
                "normalized_values_sha256": runner.P3_NORMALIZED_NONCES_SHA256,
            },
        )
        self.assertEqual(
            receipt["control"]["trusted_manifest"],
            {
                "name": runner.CONTROL_MANIFEST_NAME,
                "schema": runner.CONTROL_MANIFEST_SCHEMA,
                "size": runner.CONTROL_MANIFEST_SIZE,
                "sha256": runner.CONTROL_MANIFEST_SHA256,
            },
        )
        runner.validate_p3_receipt(receipt, expected_authority=test_authority())

        stale = json.loads(json.dumps(receipt))
        stale["authority"]["source"]["commit"] = "0" * 40
        with self.assertRaises(runner.ReceiptError):
            runner.validate_p3_receipt(stale, expected_authority=test_authority())

        stale_runtime = json.loads(json.dumps(receipt))
        stale_runtime["runtime"]["sass_architectures"] = ["sm_90"]
        with self.assertRaises(runner.ReceiptError):
            runner.validate_p3_receipt(stale_runtime, expected_authority=test_authority())

        forged = json.loads(json.dumps(receipt))
        forged["control"]["cpu_capture"] = {"forged": True}
        forged["control"]["gpu_capture"] = {"forged": True}
        forged["parity"]["cpu_rows"] = {"size": 1, "sha256": SHA_A}
        forged["parity"]["gpu_rows"] = {"size": 1, "sha256": SHA_A}
        forged["progress"]["chain_tail_sha256"] = SHA_B
        with self.assertRaises(runner.ReceiptError):
            runner.validate_p3_receipt(forged, expected_authority=test_authority())

    def test_p4_revalidates_held_p3_and_repeats_parity_on_a_distinct_host(self) -> None:
        p3_capture = self.sealed_p3_result()
        p3_document = runner.make_p3_receipt(
            authority=test_authority(),
            cpu_capture=p3_capture,
            gpu_capture=p3_capture,
            gpu_qualification=gpu("a"),
            physical_host=host("a"),
            **self.p3_support(),
        )
        p3_data = runner.canonical_json(p3_document)
        p3_path = self.root / "p3.json"
        p3_path.write_bytes(p3_data)
        frozen = runner.FrozenFile.open(
            p3_path,
            expected_sha256=hashlib.sha256(p3_data).hexdigest(),
            expected_size=len(p3_data),
        )
        try:
            p3_path.rename(self.root / "p3-held.json")
            p3_path.write_bytes(b"stale path replacement\n")
            p4_capture = self.sealed_p3_result(classification="p4_parity")
            receipt = runner.make_p4_qualification_receipt(
                authority=test_authority(),
                p3_receipt_file=frozen,
                cpu_capture=p4_capture,
                gpu_capture=p4_capture,
                gpu_qualification=gpu("b"),
                physical_host=host("b"),
            )
            forged_capture = replace(p4_capture, receipt_sha256=SHA_D)
            self.assertNotEqual(
                forged_capture.receipt_sha256,
                runner.expected_capture_receipt_sha256(forged_capture),
            )
            with self.assertRaisesRegex(runner.ReceiptError, "derivable"):
                runner.make_p4_qualification_receipt(
                    authority=test_authority(),
                    p3_receipt_file=frozen,
                    cpu_capture=forged_capture,
                    gpu_capture=forged_capture,
                    gpu_qualification=gpu("b"),
                    physical_host=host("b"),
                )
        finally:
            frozen.close()
        self.assertEqual(receipt["terminal"], "P4_DISTINCT_HOST_PARITY_QUALIFIED")
        self.assertEqual(receipt["decision"], "ADMIT_FIXED_P4_SCREEN")
        self.assertEqual(receipt["submit"], "CLOSED")
        self.assertEqual(receipt["p3_receipt_sha256"], hashlib.sha256(p3_data).hexdigest())


class P3LifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="q1263-p3-life-", dir=os.path.realpath("/tmp")
        )
        self.root = Path(self.temporary.name).resolve()
        self.inputs = self.root / "inputs"
        self.output = self.root / "output"
        self.inputs.mkdir()
        self.output.mkdir(mode=0o700)
        self.machine_id = self.inputs / "machine-id"
        self.machine_id.write_text("0123456789abcdef0123456789abcdef\n", encoding="ascii")
        self.marker = self.inputs / ".pingpong-filter-installing"
        self.counts: dict[int, int] = {}
        for line in (ROOT / runner.CONTROL_PARITY_NAME).read_text().splitlines()[1:]:
            fields = line.split("\t")
            self.counts[int(fields[1])] = int(fields[2])
        self.next_pid = 900_000_000
        self.calls: list[list[str]] = []
        self.timeouts: list[float] = []

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def freeze(self, name: str, data: bytes, *, executable: bool = False) -> runner.FrozenFile:
        path = self.inputs / name
        path.write_bytes(data)
        if executable:
            path.chmod(0o700)
        return runner.FrozenFile.open(
            path,
            expected_sha256=hashlib.sha256(data).hexdigest(),
            executable=executable,
        )

    def custody(self) -> runner.P3Custody:
        return runner.P3Custody(
            cpu_binary=self.freeze("cpu", b"cpu binary\n", executable=True),
            gpu_binary=self.freeze("gpu", b"gpu binary\n", executable=True),
            cuobjdump=self.freeze("cuobjdump", b"cuobjdump binary\n", executable=True),
            ops=self.freeze("ops.bin", b"ops snapshot\n"),
            checkpoint=self.freeze("checkpoint.ppfsckp2", b"checkpoint snapshot\n"),
            control_nonces=self.freeze(
                "control-nonces.txt", (ROOT / runner.NONCES_32_NAME).read_bytes()
            ),
            p3_nonces=self.freeze(
                "p3-nonces.txt", (ROOT / runner.P3_NONCES_NAME).read_bytes()
            ),
            control_parity=self.freeze(
                "control-parity.tsv", (ROOT / runner.CONTROL_PARITY_NAME).read_bytes()
            ),
            control_manifest=self.freeze(
                "control-manifest.json", (ROOT / runner.CONTROL_MANIFEST_NAME).read_bytes()
            ),
            live_negative_control_log=self.freeze(
                "live-negative-control.log", b"sealed live negative control\n"
            ),
            original_custody_manifest=self.freeze(
                "original-custody.md", b"sealed original custody manifest\n"
            ),
            active_custody_manifest=self.freeze(
                "active-custody.md", b"sealed active custody manifest\n"
            ),
        )

    def checkpoint_inspection(self) -> bytes:
        return runner.CHECKPOINT_INSPECTION_STDOUT

    def popen(self, launcher_argv, **_kwargs):
        final_argv = json.loads(launcher_argv[5])
        self.calls.append(final_argv)
        program = final_argv[0]
        stdout = b""
        stderr = b""
        if program == "cuobjdump":
            stdout = b"elf.1.sm_89.cubin\n"
        elif program == "pingpong_filter":
            if "--inspect-checkpoint" in final_argv:
                stdout = self.checkpoint_inspection()
            elif "--selftest" in final_argv:
                stderr = runner.CPU_SELFTEST_STDERR
            else:
                nonce_path = final_argv[final_argv.index("--nonces") + 1]
                descriptor = int(nonce_path.rsplit("/", 1)[1])
                data = os.pread(descriptor, os.fstat(descriptor).st_size, 0)
                nonces = sorted(int(line) for line in data.decode("ascii").splitlines())
                stdout = b"".join(
                    f"{nonce} {self.counts.get(nonce, nonce % 41)}\n".encode("ascii")
                    for nonce in nonces
                )
        elif program == "pingpong_gpu":
            if "--inspect-checkpoint" in final_argv:
                stdout = self.checkpoint_inspection()
            elif "--selftest" in final_argv:
                stderr = gpu_selftest_stderr("a")
            else:
                nonce = int(final_argv[final_argv.index("--from") + 1])
                stdout = f"{nonce} {self.counts.get(nonce, nonce % 41)}\n".encode("ascii")
        else:
            raise AssertionError(final_argv)

        self.next_pid += 1

        class FakeProcess:
            def __init__(
                self, pid: int, out: bytes, err: bytes, timeouts: list[float]
            ) -> None:
                self.pid = pid
                self.returncode = None
                self.out = out
                self.err = err
                self.timeouts = timeouts

            def poll(self):
                return self.returncode

            def communicate(self, timeout=None):
                self.timeouts.append(timeout)
                self.returncode = 0
                return self.out, self.err

            def wait(self, timeout=None):
                self.returncode = 0
                return 0

        return FakeProcess(self.next_pid, stdout, stderr, self.timeouts)

    def test_real_p3_lifecycle_seals_control_parity_runtime_and_progress(self) -> None:
        custody = self.custody()
        held_launchers: list[runner.FrozenFile] = []
        original_hold_launcher = runner._hold_launcher_interpreter

        def hold_launcher_once() -> runner.FrozenFile:
            launcher = original_hold_launcher()
            held_launchers.append(launcher)
            return launcher

        try:
            with mock.patch.object(runner.sys, "platform", "linux"), mock.patch.object(
                runner,
                "_hold_launcher_interpreter",
                side_effect=hold_launcher_once,
            ) as hold_launcher:
                envelope = runner.run_p3_lifecycle(
                    authority=test_authority(),
                    custody=custody,
                    install_marker=self.marker,
                    output_directory=self.output,
                    provider_instance="runpod-p3-a",
                    machine_id_path=self.machine_id,
                    environment=runner.build_clean_environment(
                        path="/usr/bin", home="/tmp/q1263-home"
                    ),
                    spent_usd="70",
                    projected_usd="20",
                    teardown_reserve_usd="5",
                    daily_cap_usd="500",
                    deadline_epoch=2_000,
                    estimated_seconds=700,
                    teardown_reserve_seconds=100,
                    jobs=12,
                    clock=lambda: 1_000,
                    hostname_getter=lambda: "q1263-p3-host",
                    popen_factory=self.popen,
                )
        finally:
            custody.close()
        receipt = envelope.document
        self.assertEqual(receipt["terminal"], "P3_DEVICE_PARITY_QUALIFIED")
        self.assertEqual(receipt["decision"], "ADMIT_P4")
        self.assertEqual(receipt["submit"], "CLOSED")
        self.assertEqual(receipt["control"]["expected_rows"]["sha256"], runner.CONTROL_ROWS_SHA256)
        self.assertTrue(receipt["control"]["byte_identical_to_trusted"])
        self.assertTrue(receipt["parity"]["byte_identical"])
        self.assertEqual(receipt["gpu_qualification"], gpu("a"))
        self.assertEqual(receipt["budget"]["daily_cap_usd"], "500")
        self.assertEqual(receipt["progress"]["receipt_count"], 4)
        self.assertEqual(len(self.calls), 295)
        self.assertEqual(hold_launcher.call_count, 1)
        self.assertEqual(len(held_launchers), 1)
        self.assertTrue(held_launchers[0].closed)
        self.assertIn("launcher", receipt["runtime"]["binaries"])
        self.assertEqual(len(self.timeouts), 295)
        self.assertGreater(min(self.timeouts), 0)
        self.assertLessEqual(max(self.timeouts), 700)
        self.assertEqual((self.output / "p3-control-cpu.raw").read_bytes(),
                         (self.output / "p3-control-gpu.raw").read_bytes())
        self.assertEqual((self.output / "p3-parity-cpu.raw").read_bytes(),
                         (self.output / "p3-parity-gpu.raw").read_bytes())
        self.assertEqual((self.output / "p3-final.json").read_bytes(), envelope.data)
        runner.validate_p3_receipt(receipt, expected_authority=test_authority())

    def test_finalization_and_closure_must_finish_before_hard_deadline(self) -> None:
        custody = self.custody()
        monotonic_now = [1_000.0]
        closed_outputs: list[runner.OutputDirectory] = []
        original_close = runner.OutputDirectory.close

        def close_after_deadline(output: runner.OutputDirectory) -> None:
            original_close(output)
            closed_outputs.append(output)
            monotonic_now[0] = 1_800.0

        try:
            with mock.patch.object(runner.sys, "platform", "linux"), mock.patch.object(
                runner.OutputDirectory,
                "close",
                new=close_after_deadline,
            ), self.assertRaisesRegex(
                runner.AdmissionError,
                "finalization exceeded the hard monotonic deadline",
            ):
                runner.run_p3_lifecycle(
                    authority=test_authority(),
                    custody=custody,
                    install_marker=self.marker,
                    output_directory=self.output,
                    provider_instance="runpod-p3-a",
                    machine_id_path=self.machine_id,
                    environment=runner.build_clean_environment(
                        path="/usr/bin", home="/tmp/q1263-home"
                    ),
                    spent_usd="70",
                    projected_usd="20",
                    teardown_reserve_usd="5",
                    daily_cap_usd="500",
                    deadline_epoch=2_000,
                    estimated_seconds=700,
                    teardown_reserve_seconds=100,
                    jobs=12,
                    clock=lambda: 1_000,
                    monotonic_clock=lambda: monotonic_now[0],
                    hostname_getter=lambda: "q1263-p3-host",
                    popen_factory=self.popen,
                )
        finally:
            custody.close()
        self.assertEqual(len(self.calls), 295)
        self.assertEqual(len(closed_outputs), 1)
        self.assertTrue(closed_outputs[0].closed)

    def test_present_install_marker_hard_nacks_before_process_or_output(self) -> None:
        self.marker.write_text("incomplete\n", encoding="ascii")
        custody = self.custody()
        try:
            with mock.patch.object(runner.sys, "platform", "linux"), self.assertRaisesRegex(
                runner.AdmissionError, "installation marker"
            ):
                runner.run_p3_lifecycle(
                    authority=test_authority(),
                    custody=custody,
                    install_marker=self.marker,
                    output_directory=self.output,
                    provider_instance="runpod-p3-a",
                    machine_id_path=self.machine_id,
                    environment=runner.build_clean_environment(
                        path="/usr/bin", home="/tmp/q1263-home"
                    ),
                    spent_usd="0",
                    projected_usd="1",
                    teardown_reserve_usd="1",
                    daily_cap_usd="500",
                    deadline_epoch=2_000,
                    estimated_seconds=100,
                    teardown_reserve_seconds=100,
                    jobs=12,
                    clock=lambda: 1_000,
                    hostname_getter=lambda: "q1263-p3-host",
                    popen_factory=self.popen,
                )
        finally:
            custody.close()
        self.assertEqual(self.calls, [])
        self.assertEqual(list(self.output.iterdir()), [])

    def test_preexisting_output_hard_nacks_before_process(self) -> None:
        retained = b"retain me\n"
        (self.output / "p3-final.json").write_bytes(retained)
        custody = self.custody()
        try:
            with mock.patch.object(runner.sys, "platform", "linux"), self.assertRaisesRegex(
                runner.CustodyError, "preexisting"
            ):
                runner.run_p3_lifecycle(
                    authority=test_authority(),
                    custody=custody,
                    install_marker=self.marker,
                    output_directory=self.output,
                    provider_instance="runpod-p3-a",
                    machine_id_path=self.machine_id,
                    environment=runner.build_clean_environment(
                        path="/usr/bin", home="/tmp/q1263-home"
                    ),
                    spent_usd="0",
                    projected_usd="1",
                    teardown_reserve_usd="1",
                    daily_cap_usd="500",
                    deadline_epoch=2_000,
                    estimated_seconds=100,
                    teardown_reserve_seconds=100,
                    jobs=12,
                    clock=lambda: 1_000,
                    hostname_getter=lambda: "q1263-p3-host",
                    popen_factory=self.popen,
                )
        finally:
            custody.close()
        self.assertEqual(self.calls, [])
        self.assertEqual((self.output / "p3-final.json").read_bytes(), retained)

    def test_closed_deadline_stops_before_launcher(self) -> None:
        executable = self.freeze("deadline-cpu", b"deadline binary\n", executable=True)
        launches = 0

        class FakeProcess:
            pid = 900_100_000

            def poll(self):
                return None

        def popen(*_args, **_kwargs):
            nonlocal launches
            launches += 1
            return FakeProcess()

        try:
            with mock.patch.object(runner.sys, "platform", "linux"), self.assertRaisesRegex(
                runner.AdmissionError, "deadline"
            ):
                runner.run_fd_process(
                    executable,
                    ["pingpong_filter", "--selftest"],
                    inputs=(),
                    environment=runner.build_clean_environment(
                        path="/usr/bin", home="/tmp/q1263-home"
                    ),
                    deadline_epoch=1_050,
                    teardown_reserve_seconds=100,
                    clock=lambda: 1_000,
                    label="deadline canary",
                    popen_factory=popen,
                )
        finally:
            executable.close()
        self.assertEqual(launches, 0)

    def test_nonzero_child_result_is_never_captured_as_evidence(self) -> None:
        executable = self.freeze("nonzero-cpu", b"nonzero binary\n", executable=True)

        class FakeProcess:
            pid = 900_100_001
            returncode = None

            def poll(self):
                return self.returncode

            def communicate(self, timeout=None):
                self.returncode = 7
                return b"0 0\n", b"failed\n"

        try:
            with mock.patch.object(runner.sys, "platform", "linux"), self.assertRaisesRegex(
                runner.AdmissionError, "exactly zero"
            ):
                runner.run_fd_process(
                    executable,
                    ["pingpong_filter", "--from", "0", "--to", "0"],
                    inputs=(),
                    environment=runner.build_clean_environment(
                        path="/usr/bin", home="/tmp/q1263-home"
                    ),
                    deadline_epoch=2_000,
                    teardown_reserve_seconds=100,
                    clock=lambda: 1_000,
                    label="nonzero canary",
                    popen_factory=lambda *_args, **_kwargs: FakeProcess(),
                )
        finally:
            executable.close()

    def test_unexpected_process_failure_cancels_the_owned_child(self) -> None:
        executable = self.freeze("broken-pipe-cpu", b"broken pipe binary\n", executable=True)

        class FakeProcess:
            pid = 900_100_002

            def poll(self):
                return None

            def communicate(self, timeout=None):
                raise RuntimeError("pipe failure")

        try:
            with mock.patch.object(runner.sys, "platform", "linux"), mock.patch.object(
                runner, "cancel_owned_child"
            ) as cancel, self.assertRaisesRegex(RuntimeError, "pipe failure"):
                runner.run_fd_process(
                    executable,
                    ["pingpong_filter", "--selftest"],
                    inputs=(),
                    environment=runner.build_clean_environment(
                        path="/usr/bin", home="/tmp/q1263-home"
                    ),
                    deadline_epoch=2_000,
                    teardown_reserve_seconds=100,
                    clock=lambda: 1_000,
                    label="broken-pipe canary",
                    popen_factory=lambda *_args, **_kwargs: FakeProcess(),
                )
        finally:
            executable.close()
        cancel.assert_called_once()

    def test_oversized_kernel_pipe_is_stopped_before_unbounded_buffering(self) -> None:
        executable = self.freeze("oversized-cpu", b"oversized binary\n", executable=True)
        launched: list[subprocess.Popen[bytes]] = []

        def popen(*_args, **_kwargs):
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    (
                        "import os,time;"
                        f"os.write(1,b'x'*{runner.MAX_FIXTURE_BYTES + 1});"
                        "time.sleep(60)"
                    ),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            launched.append(process)
            return process

        try:
            with mock.patch.object(runner.sys, "platform", "linux"), self.assertRaisesRegex(
                runner.AdmissionError, "oversized stdout"
            ):
                runner.run_fd_process(
                    executable,
                    ["pingpong_filter", "--selftest"],
                    inputs=(),
                    environment=runner.build_clean_environment(
                        path="/usr/bin", home="/tmp/q1263-home"
                    ),
                    deadline_epoch=10,
                    teardown_reserve_seconds=1,
                    clock=lambda: 0,
                    label="oversized-pipe canary",
                    popen_factory=popen,
                )
        finally:
            executable.close()
            for process in launched:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
        self.assertEqual(len(launched), 1)
        self.assertIsNotNone(launched[0].poll())


class ReceiptChainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="q1263-chain-")
        self.root = Path(self.temporary.name)
        self.p3_host = host("a")
        self.p4_host = host("b")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def capture(self, index: int, start: int, stop: int) -> runner.CaptureResult:
        rows = b"".join(f"{nonce} 0\n".encode("ascii") for nonce in range(start, stop))
        return runner.capture_rows(
            io.BytesIO(rows),
            runner.ContiguousDomain(start, stop),
            raw_path=self.root / f"{index}.raw",
            survivors_path=self.root / f"{index}.survivors",
            receipt_path=self.root / f"{index}.capture.json",
            max_count=1,
            classification="p4_screen",
        )

    def envelope(
        self,
        index: int,
        start: int,
        stop: int,
        previous: str,
    ) -> runner.ReceiptEnvelope:
        receipt = runner.make_p4_chunk_receipt(
            authority=test_authority(),
            p3_receipt_sha256=SHA_B,
            p4_qualification_receipt_sha256=SHA_C,
            index=index,
            start=start,
            stop=stop,
            previous_receipt_sha256=previous,
            capture=self.capture(index, start, stop),
            physical_host=self.p4_host,
            p3_host=self.p3_host,
        )
        return runner.ReceiptEnvelope.from_document(receipt)

    def synthetic_envelope(
        self,
        index: int,
        start: int,
        stop: int,
        previous: str,
    ) -> runner.ReceiptEnvelope:
        capture = runner.with_expected_capture_receipt(
            runner.CaptureResult(
                domain=runner.ContiguousDomain(start, stop).document(),
                max_count=1,
                row_count=stop - start,
                raw_size=stop - start,
                raw_sha256=SHA_A,
                survivor_count=0,
                survivors_size=0,
                survivors_sha256=hashlib.sha256(b"").hexdigest(),
                receipt_sha256=SHA_D,
                classification="p4_screen",
            )
        )
        receipt = runner.make_p4_chunk_receipt(
            authority=test_authority(),
            p3_receipt_sha256=SHA_B,
            p4_qualification_receipt_sha256=SHA_C,
            index=index,
            start=start,
            stop=stop,
            previous_receipt_sha256=previous,
            capture=capture,
            physical_host=self.p4_host,
            p3_host=self.p3_host,
        )
        return runner.ReceiptEnvelope.from_document(receipt)

    def test_contiguous_sha_chain_and_discovery_terminal(self) -> None:
        first = self.envelope(0, runner.P4_START, runner.P4_START + 2, SHA_C)
        second = self.envelope(1, runner.P4_START + 2, runner.P4_START + 4, first.sha256)
        tail = runner.validate_p4_chunk_chain(
            [first, second],
            authority=test_authority(),
            p3_receipt_sha256=SHA_B,
            p4_qualification_receipt_sha256=SHA_C,
            p3_host=self.p3_host,
            expected_tail_sha256=second.sha256,
            expected_stop=runner.P4_START + 4,
        )
        self.assertEqual(tail, second.sha256)
        with self.assertRaises(runner.ReceiptError):
            runner.make_p4_final_receipt(
                authority=test_authority(),
                p3_receipt_sha256=SHA_B,
                p4_qualification_receipt_sha256=SHA_C,
                envelopes=[first, second],
                p3_host=self.p3_host,
            )

        envelopes: list[runner.ReceiptEnvelope] = []
        cursor = runner.P4_START
        previous = SHA_C
        while cursor < runner.P4_STOP:
            stop = min(cursor + runner.P4_BATCH, runner.P4_STOP)
            envelope = self.synthetic_envelope(
                len(envelopes), cursor, stop, previous
            )
            envelopes.append(envelope)
            previous = envelope.sha256
            cursor = stop
        final = runner.make_p4_final_receipt(
            authority=test_authority(),
            p3_receipt_sha256=SHA_B,
            p4_qualification_receipt_sha256=SHA_C,
            envelopes=envelopes,
            p3_host=self.p3_host,
        )
        self.assertEqual(final["terminal"], "DISCOVERY_COMPLETE")
        self.assertEqual(final["submit"], "CLOSED")
        self.assertFalse(final["is_validator"])

    def test_orphan_stale_and_tampered_chunks_are_rejected(self) -> None:
        orphan = self.envelope(1, runner.P4_START + 2, runner.P4_START + 4, SHA_C)
        with self.assertRaises(runner.ReceiptError):
            runner.validate_p4_chunk_chain(
                [orphan],
                authority=test_authority(),
                p3_receipt_sha256=SHA_B,
                p4_qualification_receipt_sha256=SHA_C,
                p3_host=self.p3_host,
            )

        first = self.envelope(0, runner.P4_START, runner.P4_START + 2, SHA_C)
        stale_doc = json.loads(json.dumps(first.document))
        stale_doc["authority"]["source"]["tree"] = "0" * 40
        stale = runner.ReceiptEnvelope.from_document(stale_doc)
        with self.assertRaises(runner.ReceiptError):
            runner.validate_p4_chunk_chain(
                [stale],
                authority=test_authority(),
                p3_receipt_sha256=SHA_B,
                p4_qualification_receipt_sha256=SHA_C,
                p3_host=self.p3_host,
            )

        with self.assertRaises(runner.ReceiptError):
            runner.validate_p4_chunk_chain(
                [first],
                authority=test_authority(),
                p3_receipt_sha256=SHA_B,
                p4_qualification_receipt_sha256=SHA_C,
                p3_host=self.p3_host,
                expected_tail_sha256=SHA_D,
            )

        noncanonical = first.data + b"\n"
        with self.assertRaises(runner.ReceiptError):
            runner.ReceiptEnvelope.from_bytes(noncanonical)

    def test_forged_p4_capture_receipt_digest_is_rejected(self) -> None:
        start = runner.P4_START
        stop = start + 1
        capture = runner.CaptureResult(
            domain=runner.ContiguousDomain(start, stop).document(),
            max_count=1,
            row_count=1,
            raw_size=1,
            raw_sha256=SHA_A,
            survivor_count=0,
            survivors_size=0,
            survivors_sha256=hashlib.sha256(b"").hexdigest(),
            receipt_sha256=SHA_D,
            classification="p4_screen",
        )
        self.assertNotEqual(
            capture.receipt_sha256,
            runner.expected_capture_receipt_sha256(capture),
        )
        with self.assertRaisesRegex(runner.ReceiptError, "derivable"):
            runner.make_p4_chunk_receipt(
                authority=test_authority(),
                p3_receipt_sha256=SHA_B,
                p4_qualification_receipt_sha256=SHA_C,
                index=0,
                start=start,
                stop=stop,
                previous_receipt_sha256=SHA_C,
                capture=capture,
                physical_host=self.p4_host,
                p3_host=self.p3_host,
            )

        legitimate = self.envelope(0, start, stop, SHA_C)
        forged_document = json.loads(json.dumps(legitimate.document))
        forged_document["capture"]["capture_receipt_sha256"] = SHA_D
        forged = runner.ReceiptEnvelope.from_document(forged_document)
        with self.assertRaisesRegex(runner.ReceiptError, "derivable"):
            runner.validate_p4_chunk_chain(
                [forged],
                authority=test_authority(),
                p3_receipt_sha256=SHA_B,
                p4_qualification_receipt_sha256=SHA_C,
                p3_host=self.p3_host,
                expected_stop=stop,
            )

    def test_wrong_chain_link_and_same_host_are_rejected(self) -> None:
        first = self.envelope(0, runner.P4_START, runner.P4_START + 2, SHA_C)
        second = self.envelope(1, runner.P4_START + 2, runner.P4_START + 4, SHA_C)
        with self.assertRaises(runner.ReceiptError):
            runner.validate_p4_chunk_chain(
                [first, second],
                authority=test_authority(),
                p3_receipt_sha256=SHA_B,
                p4_qualification_receipt_sha256=SHA_C,
                p3_host=self.p3_host,
            )

        capture = self.capture(9, runner.P4_START, runner.P4_START + 1)
        with self.assertRaises(runner.AdmissionError):
            runner.make_p4_chunk_receipt(
                authority=test_authority(),
                p3_receipt_sha256=SHA_B,
                p4_qualification_receipt_sha256=SHA_C,
                index=0,
                start=runner.P4_START,
                stop=runner.P4_START + 1,
                previous_receipt_sha256=SHA_B,
                capture=capture,
                physical_host=self.p3_host,
                p3_host=self.p3_host,
            )


class BudgetAndCancellationTests(unittest.TestCase):
    def test_budget_deadline_and_fixed_range_are_fail_closed(self) -> None:
        admitted = runner.admit_p4_budget(
            spent_usd="75.315",
            projected_usd="20",
            teardown_reserve_usd="5",
            daily_cap_usd="500",
            now_epoch=1000,
            deadline_epoch=2000,
            estimated_seconds=500,
        )
        self.assertEqual(admitted["range"], {"start": runner.P4_START, "stop": runner.P4_STOP})
        self.assertEqual(admitted["batch"], runner.P4_BATCH)
        self.assertEqual(admitted["window"], runner.P4_WINDOW)

        with self.assertRaisesRegex(runner.AdmissionError, "exactly 500"):
            runner.admit_p4_budget(
                spent_usd="1",
                projected_usd="1",
                teardown_reserve_usd="1",
                daily_cap_usd="501",
                now_epoch=1000,
                deadline_epoch=2000,
                estimated_seconds=500,
            )

        with self.assertRaisesRegex(runner.AdmissionError, "budget"):
            runner.admit_p4_budget(
                spent_usd="490",
                projected_usd="10",
                teardown_reserve_usd="1",
                daily_cap_usd="500",
                now_epoch=1000,
                deadline_epoch=2000,
                estimated_seconds=500,
            )
        with self.assertRaisesRegex(runner.AdmissionError, "deadline"):
            runner.admit_p4_budget(
                spent_usd="1",
                projected_usd="1",
                teardown_reserve_usd="1",
                daily_cap_usd="500",
                now_epoch=1000,
                deadline_epoch=1200,
                estimated_seconds=500,
            )
        with self.assertRaisesRegex(runner.AdmissionError, "fixed P4 range"):
            runner.admit_p4_budget(
                spent_usd="1",
                projected_usd="1",
                teardown_reserve_usd="1",
                daily_cap_usd="500",
                now_epoch=1000,
                deadline_epoch=2000,
                estimated_seconds=500,
                requested_start=runner.P4_START + 1,
            )

    def test_cancel_refuses_a_group_not_owned_by_the_child(self) -> None:
        process = mock.Mock()
        process.pid = 1234
        process.poll.return_value = None
        child = runner._owned_child(process)
        with self.assertRaises(runner.CancellationError):
            runner.cancel_owned_child(child, getpgid=lambda _pid: 9999)

    def test_cancel_signals_the_owned_group_after_its_leader_exits(self) -> None:
        class ExitedLeader:
            pid = 4321

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

        group_exists = True
        signals: list[int] = []

        def killpg(_group: int, sent_signal: int) -> None:
            nonlocal group_exists
            signals.append(sent_signal)
            if sent_signal == 0:
                if not group_exists:
                    raise ProcessLookupError
            elif sent_signal == signal.SIGTERM:
                group_exists = False

        runner.cancel_owned_child(
            runner._owned_child(ExitedLeader()),
            grace_seconds=0.01,
            killpg=killpg,
        )
        self.assertEqual(signals, [0, signal.SIGTERM, 0])

    @unittest.skipUnless(sys.platform.startswith("linux"), "process groups require Linux")
    def test_owned_child_process_group_is_cancelled(self) -> None:
        process = subprocess.Popen(
            [sys.executable, "-I", "-c", "import time; time.sleep(60)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        child = runner._owned_child(process)
        try:
            runner.cancel_owned_child(child, grace_seconds=0.25)
            self.assertIsNotNone(process.poll())
            self.assertEqual(os.getpgid(os.getpid()), os.getpgrp())
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
