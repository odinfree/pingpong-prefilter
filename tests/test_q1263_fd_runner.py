#!/usr/bin/env python3
"""Security-contract tests for the Q1263 descriptor-bound discovery runner."""

from __future__ import annotations

import fcntl
import hashlib
import io
import json
import os
import signal
import stat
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
                "cpu_classical": "23",
                "eval_classical": "23",
                "eval_phase": "14",
                "eval_ancilla": "0",
                "avg_t": "908687.202",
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
            "f10b365b3523cf5262a2f94b81f886f3fb82304ffb4b10bc1559b96f0a344b63",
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

    def test_early_main_returns_reset_every_terminal_lifecycle_global(self) -> None:
        cases = (
            (
                "non-linux",
                ["p4"],
                mock.patch.object(runner.sys, "platform", "darwin"),
            ),
            (
                "unbound-authority",
                ["p4"],
                mock.patch.object(runner.sys, "platform", "linux"),
                mock.patch.object(
                    runner,
                    "bound_authority_document",
                    side_effect=runner.AuthorityUnbound("test authority is unavailable"),
                ),
            ),
            (
                "closed-p4",
                ["p4"],
                mock.patch.object(runner.sys, "platform", "linux"),
                mock.patch.object(runner, "bound_authority_document", return_value=test_authority()),
            ),
        )
        for case in cases:
            label, argv, *patches = case
            with self.subTest(label=label), mock.patch("sys.stderr", io.StringIO()):
                runner._TERMINAL_OUTPUT_SEALED = True
                runner._TERMINAL_PAIR_RELEASED = True
                runner._TERMINAL_ATTESTATION_COMMITTED = True
                runner._TERMINAL_SUCCESS_EXIT_ARMED = True
                runner._TERMINAL_SUCCESS_COMMAND = "p4-consume-p3"
                try:
                    with patches[0]:
                        if len(patches) == 2:
                            with patches[1]:
                                status = runner.main(argv)
                        else:
                            status = runner.main(argv)
                    self.assertEqual(status, runner.HARD_NACK_EXIT)
                    self.assertFalse(runner._TERMINAL_OUTPUT_SEALED)
                    self.assertFalse(runner._TERMINAL_PAIR_RELEASED)
                    self.assertFalse(runner._TERMINAL_ATTESTATION_COMMITTED)
                    self.assertFalse(runner._TERMINAL_SUCCESS_EXIT_ARMED)
                    self.assertEqual(runner._TERMINAL_SUCCESS_COMMAND, "")
                finally:
                    runner._TERMINAL_OUTPUT_SEALED = False
                    runner._TERMINAL_PAIR_RELEASED = False
                    runner._TERMINAL_ATTESTATION_COMMITTED = False
                    runner._TERMINAL_SUCCESS_EXIT_ARMED = False
                    runner._TERMINAL_SUCCESS_COMMAND = ""

    def test_p4_consume_parser_requires_predeclared_receipt_identity(self) -> None:
        parser = runner._parser()
        command = [
            "p4-consume-p3",
            "--p3-receipt",
            "/receipt.json",
            "--p3-receipt-sha256",
            SHA_A,
            "--p3-receipt-size",
            "1",
            "--p4-provider-instance",
            "p4:opaque:instance",
        ]
        arguments = parser.parse_args(command)
        self.assertEqual(arguments.command, "p4-consume-p3")
        for option in (
            "--p3-receipt",
            "--p3-receipt-sha256",
            "--p3-receipt-size",
            "--p4-provider-instance",
        ):
            missing = command.copy()
            index = missing.index(option)
            del missing[index : index + 2]
            with self.subTest(option=option), self.assertRaises(SystemExit):
                parser.parse_args(missing)
        with self.assertRaises(SystemExit):
            parser.parse_args(
                [
                    "p4-consume-p3",
                    "--p3-receipt",
                    "/receipt.json",
                    "--p3-receipt-sha256",
                    SHA_A,
                    "--p3-receipt-size",
                    "1",
                    "--p4-provider-instance",
                    "p4:opaque:instance",
                    "--machine-id",
                    "/machine-id",
                ]
            )

    @unittest.skipUnless(sys.platform.startswith("linux"), "signal handoff requires Linux")
    def test_p4_consume_signal_boundaries_require_only_attestation_commit(self) -> None:
        module_path = str(ROOT / "tools")
        cases = (
            ("before-seal", False, False, runner.HARD_NACK_EXIT),
            ("after-seal", True, False, runner.HARD_NACK_EXIT),
            ("after-commit", True, True, 0),
        )
        for boundary, output_sealed, committed, expected_status in cases:
            with self.subTest(boundary=boundary):
                code = (
                    "import os,signal,sys;"
                    f"sys.path.insert(0,{module_path!r});"
                    "import q1263_fd_runner as runner\n"
                    "runner.bound_authority_document=lambda: runner._authority_document_unchecked()\n"
                    "def fake(*_args):\n"
                    f" runner._TERMINAL_OUTPUT_SEALED={output_sealed!r}\n"
                    f" runner._TERMINAL_ATTESTATION_COMMITTED={committed!r}\n"
                    " os.kill(os.getpid(),signal.SIGTERM)\n"
                    "runner._run_p4_consume_p3_cli=fake\n"
                    "raise SystemExit(runner.main(['p4-consume-p3','--p3-receipt','/r','--p3-receipt-sha256','a'*64,'--p3-receipt-size','1','--p4-provider-instance','p4:opaque:instance']))\n"
                )
                completed = subprocess.run(
                    [sys.executable, "-I", "-c", code],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(
                    completed.returncode,
                    expected_status,
                    completed.stdout + completed.stderr,
                )

    @unittest.skipUnless(sys.platform.startswith("linux"), "terminal handoff is Linux-only")
    def test_main_exits_zero_only_for_complete_sealed_terminal_handoff(self) -> None:
        module_path = str(ROOT / "tools")
        cases = (
            (True, True, False, 0),
            (True, True, True, 0),
            (True, False, False, runner.HARD_NACK_EXIT),
            (False, True, False, runner.HARD_NACK_EXIT),
        )
        for output_sealed, pair_released, interrupted, expected_status in cases:
            with self.subTest(
                output_sealed=output_sealed,
                pair_released=pair_released,
                interrupted=interrupted,
            ):
                code = (
                    "import sys;"
                    f"sys.path.insert(0,{module_path!r});"
                    "import q1263_fd_runner as runner\n"
                    "def fake(*_args):\n"
                    f" runner._TERMINAL_OUTPUT_SEALED={output_sealed!r}\n"
                    f" runner._TERMINAL_PAIR_RELEASED={pair_released!r}\n"
                    + (
                        " raise runner.RunnerInterrupted('injected after final close')\n"
                        if interrupted
                        else " return None\n"
                    )
                    + "runner._run_p3_cli=fake\n"
                    "raise SystemExit(runner.main(['p3']))\n"
                )
                completed = subprocess.run(
                    [sys.executable, "-I", "-c", code],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(
                    completed.returncode,
                    expected_status,
                    completed.stdout + completed.stderr,
                )

    @unittest.skipUnless(sys.platform.startswith("linux"), "terminal handoff is Linux-only")
    def test_post_return_signal_cannot_turn_complete_handoff_into_nonzero(self) -> None:
        code = (
            "import inspect,os,signal,sys;"
            f"sys.path.insert(0,{str(ROOT / 'tools')!r});"
            "import q1263_fd_runner as runner\n"
            "def fake(*_args):\n"
            " runner._TERMINAL_OUTPUT_SEALED=True\n"
            " runner._TERMINAL_PAIR_RELEASED=True\n"
            "runner._run_p3_cli=fake\n"
            "source,start=inspect.getsourcelines(runner.main)\n"
            "target=next(start+i for i,line in enumerate(source) if 'if not _terminal_handoff_committed()' in line)\n"
            "sent=False\n"
            "def trace(frame,event,arg):\n"
            " global sent\n"
            " if frame.f_code is runner.main.__code__ and event=='line' and frame.f_lineno==target and not sent:\n"
            "  sent=True\n"
            "  os.kill(os.getpid(),signal.SIGTERM)\n"
            " return trace\n"
            "sys.settrace(trace)\n"
            "raise SystemExit(runner.main(['p3']))\n"
        )
        completed = subprocess.run(
            [sys.executable, "-I", "-c", code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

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
                "--receipt",
                "/sealed/p3-final.json",
            ]
        )
        self.assertEqual(parsed.control_manifest, "/sealed/live.json")
        self.assertEqual(parsed.live_negative_control_log, "/sealed/control.log")
        self.assertEqual(parsed.original_custody_manifest, "/sealed/original.md")
        self.assertEqual(parsed.custody_manifest, "/sealed/active.md")
        self.assertEqual(parsed.receipt, "/sealed/p3-final.json")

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
        self.receipt_index = 0

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def valid_p3_receipt(self, p3_host: runner.PhysicalHost) -> dict[str, object]:
        fixture = QualificationTests(methodName="runTest")
        fixture.setUp()
        try:
            return fixture.valid_p3_receipt(p3_host)
        finally:
            fixture.tearDown()

    def write_p3_receipt(
        self, *, p3_host: runner.PhysicalHost | None = None
    ) -> tuple[Path, bytes, str]:
        receipt = self.valid_p3_receipt(p3_host or host("a", instance="p3:opaque:instance"))
        data = runner.canonical_json(receipt)
        path = self.root / f"p3-receipt-{self.receipt_index}.json"
        self.receipt_index += 1
        path.write_bytes(data)
        path.chmod(0o600)
        return path, data, hashlib.sha256(data).hexdigest()

    def test_p4_consume_rejects_receipt_custody_drift(self) -> None:
        path, data, digest = self.write_p3_receipt()
        p4_identity = runner.HostIdentity(
            machine_id_sha256="e" * 64,
            hostname_sha256="f" * 64,
            host_fingerprint_sha256="0" * 64,
        )
        valid = lambda receipt_path=path, expected_sha256=digest, expected_size=len(data): (
            runner.consume_p3_for_p4(
                authority=test_authority(),
                p3_receipt_path=receipt_path,
                p3_receipt_sha256=expected_sha256,
                p3_receipt_size=expected_size,
                p4_provider_instance="p4:opaque:instance",
            )
        )
        with mock.patch.object(runner, "capture_host_identity", return_value=p4_identity) as capture:
            attestation = valid()
        self.assertEqual(attestation["p3_receipt"], {"size": len(data), "sha256": digest})
        capture.assert_called_once_with("/etc/machine-id")

        for expected_sha256, expected_size in ((SHA_A, len(data)), (digest, len(data) + 1)):
            with self.subTest(expected_sha256=expected_sha256, expected_size=expected_size):
                with mock.patch.object(runner, "capture_host_identity", return_value=p4_identity), self.assertRaises(
                    runner.CustodyError
                ):
                    valid(expected_sha256=expected_sha256, expected_size=expected_size)

        alias = self.root / "p3-receipt-alias.json"
        alias.symlink_to(path)
        with mock.patch.object(runner, "capture_host_identity", return_value=p4_identity), self.assertRaises(
            runner.CustodyError
        ):
            valid(receipt_path=alias)

        hard_link = self.root / "p3-receipt-hardlink.json"
        os.link(path, hard_link)
        with mock.patch.object(runner, "capture_host_identity", return_value=p4_identity), self.assertRaises(
            runner.CustodyError
        ):
            valid()
        hard_link.unlink()

        same_provider_path, same_provider_data, same_provider_digest = self.write_p3_receipt(
            p3_host=host("a", instance="p4:opaque:instance")
        )
        with mock.patch.object(runner, "capture_host_identity", return_value=p4_identity), self.assertRaises(
            runner.AdmissionError
        ):
            valid(
                receipt_path=same_provider_path,
                expected_sha256=same_provider_digest,
                expected_size=len(same_provider_data),
            )

        same_machine_path, same_machine_data, same_machine_digest = self.write_p3_receipt(
            p3_host=host("e", instance="p3:opaque:other")
        )
        with mock.patch.object(runner, "capture_host_identity", return_value=p4_identity), self.assertRaises(
            runner.AdmissionError
        ):
            valid(
                receipt_path=same_machine_path,
                expected_sha256=same_machine_digest,
                expected_size=len(same_machine_data),
            )

        original_load = runner.load_receipt
        replacement = self.root / "replacement.json"
        replacement.write_bytes(b"{}")
        replacement.chmod(0o600)

        def replace_path_after_open(frozen: runner.FrozenFile) -> runner.ReceiptEnvelope:
            held = self.root / "held-p3-receipt.json"
            path.rename(held)
            os.replace(replacement, path)
            return original_load(frozen)

        with mock.patch.object(runner, "capture_host_identity", return_value=p4_identity), mock.patch.object(
            runner, "load_receipt", side_effect=replace_path_after_open
        ):
            replaced = valid()
        self.assertEqual(replaced["p3_receipt"], {"size": len(data), "sha256": digest})

    def test_p4_consume_is_read_only_and_emits_one_attestation(self) -> None:
        path, data, digest = self.write_p3_receipt()
        arguments = runner._parser().parse_args(
            [
                "p4-consume-p3",
                "--p3-receipt",
                str(path),
                "--p3-receipt-sha256",
                digest,
                "--p3-receipt-size",
                str(len(data)),
                "--p4-provider-instance",
                "p4:opaque:instance",
            ]
        )
        p4_identity = runner.HostIdentity(
            machine_id_sha256="e" * 64,
            hostname_sha256="f" * 64,
            host_fingerprint_sha256="0" * 64,
        )
        before = sorted(entry.name for entry in self.root.iterdir())
        lines: list[str] = []

        def emit(line: str) -> None:
            lines.append(line)
            runner._TERMINAL_OUTPUT_SEALED = True

        with mock.patch.object(runner, "capture_host_identity", return_value=p4_identity), mock.patch.object(
            runner, "_emit_sealed_terminal_output", side_effect=emit
        ), mock.patch.object(runner, "publish_terminal_receipt_pair") as publish, mock.patch.object(
            runner, "rollback_terminal_receipt_pair"
        ) as rollback:
            attestation = runner._run_p4_consume_p3_cli(arguments, test_authority())
        self.assertEqual(sorted(entry.name for entry in self.root.iterdir()), before)
        publish.assert_not_called()
        rollback.assert_not_called()
        self.assertEqual(
            lines,
            [runner.canonical_json(attestation).decode("ascii").removesuffix("\n")],
        )
        self.assertNotIn("\n", lines[0])

        for raw in ("0", "01", "+1", "1.0", "not-a-decimal"):
            with self.subTest(raw=raw):
                malformed = runner._parser().parse_args(
                    [
                        "p4-consume-p3",
                        "--p3-receipt",
                        str(path),
                        "--p3-receipt-sha256",
                        digest,
                        "--p3-receipt-size",
                        raw,
                        "--p4-provider-instance",
                        "p4:opaque:instance",
                    ]
                )
                with self.assertRaisesRegex(runner.AdmissionError, "minimal positive decimal"):
                    runner._run_p4_consume_p3_cli(malformed, test_authority())

        if sys.platform.startswith("linux"):
            descriptor = os.memfd_create(
                "q1263-p4-consume-terminal-test",
                os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING,
            )
            os.fchmod(descriptor, 0o600)
            code = (
                "import sys;"
                f"sys.path.insert(0,{str(ROOT / 'tools')!r});"
                "import q1263_fd_runner as runner\n"
                "runner.bound_authority_document=lambda: runner._authority_document_unchecked()\n"
                "runner.capture_host_identity=lambda _path: runner.HostIdentity('e'*64,'f'*64,'0'*64)\n"
                "raise SystemExit(runner.main(sys.argv[1:]))\n"
            )
            try:
                completed = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        code,
                        "p4-consume-p3",
                        "--p3-receipt",
                        str(path),
                        "--p3-receipt-sha256",
                        digest,
                        "--p3-receipt-size",
                        str(len(data)),
                        "--p4-provider-instance",
                        "p4:opaque:instance",
                    ],
                    stdout=descriptor,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                payload = os.pread(descriptor, 4097, 0)
                document = json.loads(payload)
                self.assertEqual(payload, runner.canonical_json(document))
                runner.validate_p4_p3_binding_attestation(
                    document,
                    expected_authority=test_authority(),
                )
                self.assertEqual(
                    fcntl.fcntl(descriptor, fcntl.F_GET_SEALS),
                    runner._required_memfd_seals(),
                )
            finally:
                os.close(descriptor)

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

    def test_custody_source_open_requests_nonblocking_no_follow_flags(self) -> None:
        real_open = os.open
        observed_flags: list[int] = []

        def capture_open(path: os.PathLike[str] | str, flags: int, *args: object) -> int:
            observed_flags.append(flags)
            return real_open(path, flags, *args)

        with mock.patch.object(runner.os, "open", side_effect=capture_open):
            frozen = runner.FrozenFile.open(self.payload, expected_sha256=self.digest)
        try:
            self.assertTrue(observed_flags)
            source_flags = observed_flags[0]
            self.assertEqual(source_flags & os.O_NONBLOCK, os.O_NONBLOCK)
            if hasattr(os, "O_NOFOLLOW"):
                self.assertEqual(source_flags & os.O_NOFOLLOW, os.O_NOFOLLOW)
        finally:
            frozen.close()

    @unittest.skipUnless(sys.platform.startswith("linux"), "FIFO open behavior requires Linux")
    def test_custody_source_fifo_is_rejected_without_blocking(self) -> None:
        fifo = self.root / "payload.fifo"
        os.mkfifo(fifo, 0o600)
        code = (
            "import sys;"
            f"sys.path.insert(0,{str(ROOT / 'tools')!r});"
            "import q1263_fd_runner as runner\n"
            "try:\n"
            " runner.FrozenFile.open(sys.argv[1],expected_sha256='a'*64)\n"
            "except runner.CustodyError:\n"
            " raise SystemExit(0)\n"
            "raise SystemExit(1)\n"
        )
        completed = subprocess.run(
            [sys.executable, "-I", "-c", code, str(fifo)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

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

    @unittest.skipIf(sys.platform.startswith("linux"), "Linux custody reads an immutable memfd")
    def test_portable_fallback_detects_in_place_mutation_on_recheck(self) -> None:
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

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed memfd custody requires Linux")
    def test_custody_executes_and_reads_only_a_kernel_sealed_snapshot(self) -> None:
        frozen = runner.FrozenFile.open(self.payload, expected_sha256=self.digest)
        try:
            required = (
                fcntl.F_SEAL_WRITE
                | fcntl.F_SEAL_GROW
                | fcntl.F_SEAL_SHRINK
                | fcntl.F_SEAL_SEAL
            )
            self.assertEqual(fcntl.fcntl(frozen.fd, fcntl.F_GET_SEALS), required)
            self.assertEqual(frozen.required_seals, required)
            self.assertTrue(frozen.is_sealed_memfd)
            self.assertRegex(os.readlink(frozen.proc_path), r"^/memfd:q1263-custody(?: \(deleted\))?$")

            with self.payload.open("r+b", buffering=0) as mutable:
                mutable.seek(0)
                mutable.write(b"POISONED payload\n")
                mutable.truncate()
                os.fsync(mutable.fileno())
            self.assertEqual(frozen.read_bytes(), b"sealed payload\n")

            writable = os.open(frozen.proc_path, os.O_WRONLY)
            try:
                with self.assertRaises(OSError):
                    os.write(writable, b"X")
            finally:
                os.close(writable)

            self.payload.write_bytes(b"sealed payload\n")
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

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed launcher custody requires Linux")
    def test_launcher_interpreter_is_kernel_sealed_before_exec(self) -> None:
        launcher = runner._hold_launcher_interpreter()
        try:
            self.assertTrue(launcher.is_sealed_memfd)
            self.assertEqual(
                fcntl.fcntl(launcher.fd, fcntl.F_GET_SEALS),
                runner._required_memfd_seals(),
            )
            self.assertEqual(hashlib.sha256(launcher.read_bytes()).hexdigest(), launcher.expected_sha256)
        finally:
            launcher.close()

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed descriptor exec requires Linux")
    def test_real_exec_reads_the_sealed_input_after_its_source_is_replaced(self) -> None:
        shell_path = Path("/bin/sh").resolve()
        shell_data = shell_path.read_bytes()
        executable = runner.FrozenFile.open(
            shell_path,
            expected_sha256=hashlib.sha256(shell_data).hexdigest(),
            expected_size=len(shell_data),
            executable=True,
        )
        fixture = runner.FrozenFile.open(self.payload, expected_sha256=self.digest)
        try:
            moved = self.root / "original-payload.bin"
            self.payload.rename(moved)
            self.payload.write_bytes(b"attacker replacement\n")
            evidence = runner.run_fd_process(
                executable,
                [
                    "sh",
                    "-c",
                    'IFS= read -r line < "$1"; printf "%s\\n" "$line"',
                    "sh",
                    fixture.proc_path,
                ],
                inputs=(fixture,),
                environment=runner.build_clean_environment(
                    path="/usr/bin:/bin", home="/tmp/q1263-home"
                ),
                deadline_epoch=time.monotonic() + 10,
                teardown_reserve_seconds=1,
                clock=time.monotonic,
                label="sealed exec integration",
            )
            self.assertEqual(evidence.stdout, b"sealed payload\n")
            self.assertEqual(evidence.stderr, b"")
        finally:
            fixture.close()
            executable.close()

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed custody admission requires Linux")
    def test_p3_custody_rejects_one_unsealed_descriptor(self) -> None:
        sealed = runner.FrozenFile.open(self.payload, expected_sha256=self.digest)
        raw_fd = os.open(self.payload, os.O_RDONLY)
        info = os.fstat(raw_fd)
        unsealed = runner.FrozenFile(
            path=str(self.payload),
            fd=raw_fd,
            expected_sha256=self.digest,
            expected_size=info.st_size,
            signature=runner._stat_signature(info),
        )
        fields = {name: sealed for name in runner.P3Custody.__dataclass_fields__}
        fields["checkpoint"] = unsealed
        custody = runner.P3Custody(**fields)
        try:
            with self.assertRaisesRegex(runner.CustodyError, "not an exact sealed memfd"):
                custody.require_kernel_seals()
        finally:
            unsealed.close()
            sealed.close()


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
        runner._TERMINAL_OUTPUT_SEALED = False
        runner._TERMINAL_PAIR_RELEASED = False
        self.temporary.cleanup()

    @unittest.skipUnless(sys.platform.startswith("linux"), "terminal memfd requires Linux")
    def test_terminal_output_is_self_sealed_and_byte_compared_by_runner(self) -> None:
        descriptor = os.memfd_create(
            "q1263-terminal-output-test",
            os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING,
        )
        os.fchmod(descriptor, 0o600)
        line = (
            "P3_DEVICE_PARITY_QUALIFIED "
            f"receipt_sha256={SHA_A} receipt_identity=1:2 receipt=/tmp/r"
        )
        try:
            runner._emit_sealed_terminal_output(line, descriptor=descriptor)
            payload = f"{line}\n".encode("ascii")
            self.assertEqual(os.pread(descriptor, len(payload) + 1, 0), payload)
            self.assertEqual(
                fcntl.fcntl(descriptor, fcntl.F_GET_SEALS),
                runner._required_memfd_seals(),
            )
            self.assertTrue(runner._TERMINAL_OUTPUT_SEALED)
        finally:
            os.close(descriptor)

    @unittest.skipUnless(sys.platform.startswith("linux"), "terminal memfd requires Linux")
    def test_terminal_output_rejects_duplicate_writer_forgery_before_self_seal(self) -> None:
        descriptor = os.memfd_create(
            "q1263-terminal-output-forgery-test",
            os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING,
        )
        os.fchmod(descriptor, 0o600)
        attacker_fd = os.open(
            f"/proc/self/fd/{descriptor}",
            os.O_RDWR | getattr(os, "O_CLOEXEC", 0),
        )
        expected_line = (
            "P3_DEVICE_PARITY_QUALIFIED "
            f"receipt_sha256={SHA_A} receipt_identity=1:2 receipt=/tmp/r"
        )
        forged_line = (
            "P3_DEVICE_PARITY_QUALIFIED "
            f"receipt_sha256={SHA_B} receipt_identity=3:4 receipt=/tmp/x"
        )
        original_fcntl = runner.fcntl.fcntl
        injected = False

        def forge_before_first_seal(fd: int, command: int, *arguments):
            nonlocal injected
            if fd == descriptor and command == fcntl.F_ADD_SEALS and not injected:
                injected = True
                forged = f"{forged_line}\n".encode("ascii")
                os.ftruncate(attacker_fd, 0)
                self.assertEqual(os.pwrite(attacker_fd, forged, 0), len(forged))
                os.fsync(attacker_fd)
            return original_fcntl(fd, command, *arguments)

        try:
            with mock.patch.object(
                runner.fcntl,
                "fcntl",
                side_effect=forge_before_first_seal,
            ), self.assertRaisesRegex(
                runner.CustodyError,
                "sealed terminal output bytes differ",
            ):
                runner._emit_sealed_terminal_output(
                    expected_line,
                    descriptor=descriptor,
                )
            self.assertTrue(injected)
            self.assertEqual(
                fcntl.fcntl(descriptor, fcntl.F_GET_SEALS),
                runner._required_memfd_seals(),
            )
            self.assertEqual(
                os.pread(descriptor, 4097, 0),
                f"{forged_line}\n".encode("ascii"),
            )
            self.assertFalse(runner._TERMINAL_OUTPUT_SEALED)
        finally:
            os.close(attacker_fd)
            os.close(descriptor)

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

    def test_interrupted_terminal_publication_leaves_no_receipt(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-output-interrupt-", dir=os.path.realpath("/tmp")
        ) as temporary:
            output_path = Path(temporary).resolve() / "output"
            output_path.mkdir(mode=0o700)
            output = runner.OutputDirectory.open(output_path)
            original_write = runner._write_all

            def interrupt_after_partial_write(descriptor: int, payload: bytes) -> None:
                original_write(descriptor, payload[: max(1, len(payload) // 2)])
                os.kill(os.getpid(), signal.SIGTERM)

            try:
                with runner.OwnedChildSignalGuard(), mock.patch.object(
                    runner, "_write_all", side_effect=interrupt_after_partial_write
                ), self.assertRaises(runner.RunnerInterrupted):
                    runner.write_canonical_new(output, "p3-final.json", {"terminal": True})
                self.assertFalse((output_path / "p3-final.json").exists())
            finally:
                output.close()

    def test_signal_after_kernel_create_before_python_ownership_removes_zero_byte_output(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-output-create-race-", dir=os.path.realpath("/tmp")
        ) as temporary:
            output_path = Path(temporary).resolve() / "output"
            output_path.mkdir(mode=0o700)
            terminal = output_path / "p3-final.json"
            output = runner.OutputDirectory.open(output_path)
            original_open = runner.os.open
            injected = False

            def interrupt_after_create(path, flags, *args, **kwargs):
                nonlocal injected
                descriptor = original_open(path, flags, *args, **kwargs)
                if path == "p3-final.json" and flags & os.O_CREAT:
                    injected = True
                    try:
                        os.kill(os.getpid(), signal.SIGTERM)
                    except BaseException:
                        os.close(descriptor)
                        raise
                return descriptor

            try:
                with runner.OwnedChildSignalGuard(), mock.patch.object(
                    runner.os, "open", side_effect=interrupt_after_create
                ), self.assertRaises(runner.RunnerInterrupted):
                    runner.write_canonical_new(output, "p3-final.json", {"terminal": True})
                self.assertTrue(injected)
                self.assertFalse(terminal.exists())
            finally:
                output.close()

    def test_create_failure_cleanup_preserves_attacker_replacement_inode(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-output-create-attacker-", dir=os.path.realpath("/tmp")
        ) as temporary:
            output_path = Path(temporary).resolve() / "output"
            output_path.mkdir(mode=0o700)
            terminal = output_path / "p3-final.json"
            attacker = output_path / "attacker.json"
            attacker_payload = b"attacker-owned\n"
            attacker.write_bytes(attacker_payload)
            attacker.chmod(0o600)
            output = runner.OutputDirectory.open(output_path)
            original_open = runner.os.open

            def create_replace_then_interrupt(path, flags, *args, **kwargs):
                descriptor = original_open(path, flags, *args, **kwargs)
                if path == "p3-final.json" and flags & os.O_CREAT:
                    os.replace(attacker, terminal)
                    os.kill(os.getpid(), signal.SIGTERM)
                return descriptor

            try:
                with runner.OwnedChildSignalGuard(), mock.patch.object(
                    runner.os, "open", side_effect=create_replace_then_interrupt
                ), self.assertRaises((runner.CustodyError, runner.RunnerInterrupted)):
                    runner.write_canonical_new(output, "p3-final.json", {"terminal": True})
            finally:
                output.close()
            self.assertEqual(terminal.read_bytes(), attacker_payload)

    def test_external_receipt_is_same_directory_create_new_and_retained(self) -> None:
        with tempfile.TemporaryDirectory(prefix="q1263-external-receipt-") as temporary:
            receipt = Path(temporary).resolve() / "qualified.json"
            payload = b'{"terminal":"P3_DEVICE_PARITY_QUALIFIED"}\n'
            destination = runner.ReceiptDestination.open(receipt)
            try:
                identity = destination.publish(payload)
                info = os.lstat(receipt)
                self.assertEqual(identity, f"{info.st_dev}:{info.st_ino}")
                self.assertEqual(receipt.read_bytes(), payload)
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
                self.assertEqual(info.st_nlink, 1)
                destination.commit()
            finally:
                destination.close()
            self.assertEqual(receipt.read_bytes(), payload)
            self.assertFalse(any(Path(temporary).glob(".q1263-receipt-*.tmp")))

    def test_interrupted_external_publication_leaves_no_terminal_or_stage(self) -> None:
        with tempfile.TemporaryDirectory(prefix="q1263-external-interrupt-") as temporary:
            directory = Path(temporary).resolve()
            receipt = directory / "qualified.json"
            destination = runner.ReceiptDestination.open(receipt)
            original_write = runner._write_all

            def interrupt_after_partial_write(descriptor: int, payload: bytes) -> None:
                original_write(descriptor, payload[: max(1, len(payload) // 2)])
                os.kill(os.getpid(), signal.SIGTERM)

            try:
                with runner.OwnedChildSignalGuard(), mock.patch.object(
                    runner, "_write_all", side_effect=interrupt_after_partial_write
                ), self.assertRaises(runner.RunnerInterrupted):
                    destination.publish(b'{"terminal":true}\n')
            finally:
                destination.close()
            self.assertFalse(receipt.exists())
            self.assertFalse(any(directory.glob(".q1263-receipt-*.tmp")))

    def test_interruption_after_terminal_link_rolls_back_the_exact_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="q1263-external-linked-interrupt-") as temporary:
            directory = Path(temporary).resolve()
            receipt = directory / "qualified.json"
            destination = runner.ReceiptDestination.open(receipt)
            original_unlink = os.unlink
            interrupted = False

            def interrupt_after_staging_unlink(path, *args, **kwargs):
                nonlocal interrupted
                result = original_unlink(path, *args, **kwargs)
                if not interrupted and str(path).startswith(".q1263-receipt-"):
                    interrupted = True
                    os.kill(os.getpid(), signal.SIGTERM)
                return result

            try:
                with runner.OwnedChildSignalGuard(), mock.patch.object(
                    runner.os, "unlink", side_effect=interrupt_after_staging_unlink
                ), self.assertRaises(runner.RunnerInterrupted):
                    destination.publish(b'{"terminal":true}\n')
            finally:
                destination.close()
            self.assertTrue(interrupted)
            self.assertFalse(receipt.exists())
            self.assertFalse(any(directory.glob(".q1263-receipt-*.tmp")))

    def test_signal_after_kernel_link_before_python_return_rolls_back_terminal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="q1263-external-link-race-") as temporary:
            directory = Path(temporary).resolve()
            receipt = directory / "qualified.json"
            destination = runner.ReceiptDestination.open(receipt)
            original_link = runner.os.link
            injected = False

            def link_then_interrupt(*args, **kwargs):
                nonlocal injected
                result = original_link(*args, **kwargs)
                injected = True
                os.kill(os.getpid(), signal.SIGTERM)
                return result

            try:
                with runner.OwnedChildSignalGuard(), mock.patch.object(
                    runner.os, "link", side_effect=link_then_interrupt
                ), self.assertRaises(runner.RunnerInterrupted):
                    destination.publish(b'{"terminal":true}\n')
            finally:
                destination.close()
            self.assertTrue(injected)
            self.assertFalse(receipt.exists())
            self.assertFalse(any(directory.glob(".q1263-receipt-*.tmp")))

    def test_exception_after_kernel_link_before_python_return_rolls_back_terminal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="q1263-external-link-exception-") as temporary:
            directory = Path(temporary).resolve()
            receipt = directory / "qualified.json"
            destination = runner.ReceiptDestination.open(receipt)
            original_link = runner.os.link
            injected = False

            def link_then_raise(*args, **kwargs):
                nonlocal injected
                original_link(*args, **kwargs)
                injected = True
                raise RuntimeError("injected after kernel link")

            try:
                with mock.patch.object(
                    runner.os, "link", side_effect=link_then_raise
                ), self.assertRaises(RuntimeError):
                    destination.publish(b'{"terminal":true}\n')
            finally:
                destination.close()
            self.assertTrue(injected)
            self.assertFalse(receipt.exists())
            self.assertFalse(any(directory.glob(".q1263-receipt-*.tmp")))

    def test_terminal_link_rollback_preserves_attacker_replacement_inode(self) -> None:
        with tempfile.TemporaryDirectory(prefix="q1263-external-link-attacker-") as temporary:
            directory = Path(temporary).resolve()
            receipt = directory / "qualified.json"
            attacker = directory / "attacker.json"
            attacker_payload = b'attacker-owned\n'
            attacker.write_bytes(attacker_payload)
            attacker.chmod(0o600)
            destination = runner.ReceiptDestination.open(receipt)
            original_link = runner.os.link

            def link_replace_then_interrupt(*args, **kwargs):
                result = original_link(*args, **kwargs)
                os.replace(attacker, receipt)
                os.kill(os.getpid(), signal.SIGTERM)
                return result

            try:
                with runner.OwnedChildSignalGuard(), mock.patch.object(
                    runner.os, "link", side_effect=link_replace_then_interrupt
                ), self.assertRaises((runner.CustodyError, runner.RunnerInterrupted)):
                    destination.publish(b'{"terminal":true}\n')
            finally:
                destination.close()
            self.assertEqual(receipt.read_bytes(), attacker_payload)
            self.assertFalse(any(directory.glob(".q1263-receipt-*.tmp")))

    def test_receipt_and_identity_roll_back_together_when_commit_is_interrupted(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-receipt-pair-interrupt-", dir=os.path.realpath("/tmp")
        ) as temporary:
            directory = Path(temporary).resolve()
            output_path = directory / "output"
            output_path.mkdir(mode=0o700)
            receipt = directory / "qualified.json"
            arguments = runner._parser().parse_args(
                [
                    "p3",
                    "--cpu-binary", "/cpu",
                    "--cpu-sha256", SHA_A,
                    "--gpu-binary", "/gpu",
                    "--gpu-sha256", SHA_B,
                    "--cuobjdump", "/cuobjdump",
                    "--cuobjdump-sha256", SHA_C,
                    "--ops", "/ops",
                    "--checkpoint", "/checkpoint",
                    "--live-negative-control-log", "/negative-control",
                    "--original-custody-manifest", "/original-custody",
                    "--custody-manifest", "/active-custody",
                    "--install-marker", "/install-marker",
                    "--output-dir", str(output_path),
                    "--receipt", str(receipt),
                    "--provider-instance", "runpod:test",
                    "--machine-id", "/machine-id",
                    "--spent-usd", "0",
                    "--projected-usd", "0",
                    "--teardown-reserve-usd", "0",
                    "--deadline-epoch", "1",
                    "--estimated-seconds", "0",
                    "--teardown-reserve-seconds", "0",
                ]
            )
            custody = mock.Mock()
            envelope = runner.ReceiptEnvelope.from_bytes(b'{"terminal":"test"}\n')

            def interrupt_before_commit(_destination) -> None:
                os.kill(os.getpid(), signal.SIGTERM)

            stdout = io.StringIO()
            with runner.OwnedChildSignalGuard(), mock.patch.object(
                runner.P3Custody, "open_paths", return_value=custody
            ), mock.patch.object(
                runner, "run_p3_lifecycle", return_value=envelope
            ), mock.patch.object(
                runner.ReceiptDestination, "commit", autospec=True,
                side_effect=interrupt_before_commit,
            ), mock.patch.object(
                sys, "stdout", stdout
            ), self.assertRaises(runner.RunnerInterrupted):
                runner._run_p3_cli(arguments, test_authority())
            custody.close.assert_called_once_with()
            self.assertEqual(stdout.getvalue(), "")
            self.assertFalse(receipt.exists())
            self.assertFalse((output_path / "receipt.identity").exists())

    def test_signal_immediately_before_final_close_keeps_authenticated_handoff_atomic(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-receipt-auth-handoff-", dir=os.path.realpath("/tmp")
        ) as temporary:
            directory = Path(temporary).resolve()
            output_path = directory / "output"
            output_path.mkdir(mode=0o700)
            receipt = directory / "qualified.json"
            marker = output_path / "receipt.identity"
            arguments = runner._parser().parse_args(
                [
                    "p3",
                    "--cpu-binary", "/cpu",
                    "--cpu-sha256", SHA_A,
                    "--gpu-binary", "/gpu",
                    "--gpu-sha256", SHA_B,
                    "--cuobjdump", "/cuobjdump",
                    "--cuobjdump-sha256", SHA_C,
                    "--ops", "/ops",
                    "--checkpoint", "/checkpoint",
                    "--live-negative-control-log", "/negative-control",
                    "--original-custody-manifest", "/original-custody",
                    "--custody-manifest", "/active-custody",
                    "--install-marker", "/install-marker",
                    "--output-dir", str(output_path),
                    "--receipt", str(receipt),
                    "--provider-instance", "runpod:test",
                    "--machine-id", "/machine-id",
                    "--spent-usd", "0",
                    "--projected-usd", "0",
                    "--teardown-reserve-usd", "0",
                    "--deadline-epoch", "1",
                    "--estimated-seconds", "0",
                    "--teardown-reserve-seconds", "0",
                ]
            )
            custody = mock.Mock()
            envelope = runner.ReceiptEnvelope.from_bytes(b'{"terminal":"test"}\n')
            original_close = runner.close_terminal_receipt_pair

            def interrupt_then_close(destination, output, **kwargs) -> None:
                os.kill(os.getpid(), signal.SIGTERM)
                original_close(destination, output, **kwargs)

            emitted: list[str] = []

            def record_sealed_output(line: str, *, descriptor: int = 1) -> None:
                self.assertEqual(descriptor, 1)
                emitted.append(line)
                runner._TERMINAL_OUTPUT_SEALED = True

            with runner.OwnedChildSignalGuard(), mock.patch.object(
                runner.P3Custody, "open_paths", return_value=custody
            ), mock.patch.object(
                runner, "run_p3_lifecycle", return_value=envelope
            ), mock.patch.object(
                runner,
                "close_terminal_receipt_pair",
                side_effect=interrupt_then_close,
            ), mock.patch.object(
                runner,
                "_emit_sealed_terminal_output",
                side_effect=record_sealed_output,
            ), self.assertRaises(runner.RunnerInterrupted):
                runner._run_p3_cli(arguments, test_authority())

            receipt_info = receipt.stat()
            identity = f"{receipt_info.st_dev}:{receipt_info.st_ino}"
            self.assertEqual(marker.read_text(encoding="ascii"), f"{identity}\n")
            self.assertEqual(
                emitted,
                [
                    "P3_DEVICE_PARITY_QUALIFIED "
                    f"receipt_sha256={envelope.sha256} "
                    f"receipt_identity={identity} "
                    f"receipt={receipt}"
                ],
            )
            self.assertTrue(runner._TERMINAL_OUTPUT_SEALED)
            self.assertTrue(runner._TERMINAL_PAIR_RELEASED)

    def test_receipt_pair_rolls_back_at_each_publication_boundary(self) -> None:
        for boundary in ("before-identity", "after-identity", "after-commit"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory(
                prefix=f"q1263-receipt-pair-{boundary}-", dir=os.path.realpath("/tmp")
            ) as temporary:
                directory = Path(temporary).resolve()
                output_path = directory / "output"
                output_path.mkdir(mode=0o700)
                receipt = directory / "qualified.json"
                destination = runner.ReceiptDestination.open(receipt)
                output = runner.OutputDirectory.open(output_path)
                original_write = runner.write_bytes_new
                original_commit = runner.ReceiptDestination.commit

                def interrupt_before_identity(*_args, **_kwargs):
                    os.kill(os.getpid(), signal.SIGTERM)

                def interrupt_after_identity(*args, **kwargs):
                    result = original_write(*args, **kwargs)
                    os.kill(os.getpid(), signal.SIGTERM)
                    return result

                def interrupt_after_commit(instance):
                    original_commit(instance)
                    os.kill(os.getpid(), signal.SIGTERM)

                try:
                    with runner.OwnedChildSignalGuard(), self.assertRaises(
                        runner.RunnerInterrupted
                    ):
                        if boundary == "before-identity":
                            with mock.patch.object(
                                runner, "write_bytes_new", side_effect=interrupt_before_identity
                            ):
                                runner.publish_terminal_receipt_pair(
                                    destination, output, b'{"terminal":true}\n'
                                )
                        elif boundary == "after-identity":
                            with mock.patch.object(
                                runner, "write_bytes_new", side_effect=interrupt_after_identity
                            ):
                                runner.publish_terminal_receipt_pair(
                                    destination, output, b'{"terminal":true}\n'
                                )
                        else:
                            with mock.patch.object(
                                runner.ReceiptDestination,
                                "commit",
                                autospec=True,
                                side_effect=interrupt_after_commit,
                            ):
                                runner.publish_terminal_receipt_pair(
                                    destination, output, b'{"terminal":true}\n'
                                )
                finally:
                    output.close()
                    destination.close()
                self.assertFalse(receipt.exists())
                self.assertFalse((output_path / "receipt.identity").exists())
                self.assertFalse(any(directory.glob(".q1263-receipt-*.tmp")))

    def test_receipt_pair_rollback_preserves_replaced_identity_marker(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-receipt-pair-attacker-", dir=os.path.realpath("/tmp")
        ) as temporary:
            directory = Path(temporary).resolve()
            output_path = directory / "output"
            output_path.mkdir(mode=0o700)
            receipt = directory / "qualified.json"
            marker = output_path / "receipt.identity"
            replacement = output_path / "attacker.identity"
            replacement_payload = b"attacker-owned\n"
            destination = runner.ReceiptDestination.open(receipt)
            output = runner.OutputDirectory.open(output_path)
            original_write = runner.write_bytes_new

            def replace_marker_then_interrupt(*args, **kwargs):
                result = original_write(*args, **kwargs)
                replacement.write_bytes(replacement_payload)
                replacement.chmod(0o600)
                os.replace(replacement, marker)
                os.kill(os.getpid(), signal.SIGTERM)
                return result

            try:
                with runner.OwnedChildSignalGuard(), mock.patch.object(
                    runner, "write_bytes_new", side_effect=replace_marker_then_interrupt
                ), self.assertRaises(runner.CustodyError):
                    runner.publish_terminal_receipt_pair(
                        destination, output, b'{"terminal":true}\n'
                    )
            finally:
                output.close()
                destination.close()
            self.assertFalse(receipt.exists())
            self.assertEqual(marker.read_bytes(), replacement_payload)

    def test_committed_pair_final_close_interruption_keeps_both_exact_names(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-receipt-pair-final-close-", dir=os.path.realpath("/tmp")
        ) as temporary:
            directory = Path(temporary).resolve()
            output_path = directory / "output"
            output_path.mkdir(mode=0o700)
            receipt = directory / "qualified.json"
            marker = output_path / "receipt.identity"
            payload = b'{"terminal":true}\n'
            destination = runner.ReceiptDestination.open(receipt)
            output = runner.OutputDirectory.open(output_path)
            identity = runner.publish_terminal_receipt_pair(destination, output, payload)
            original_output_close = output.close

            def close_marker_then_interrupt() -> None:
                original_output_close()
                os.kill(os.getpid(), signal.SIGTERM)

            with runner.OwnedChildSignalGuard(), mock.patch.object(
                output, "close", side_effect=close_marker_then_interrupt
            ), self.assertRaises(runner.RunnerInterrupted):
                runner.close_terminal_receipt_pair(destination, output)

            receipt_info = os.lstat(receipt)
            marker_info = os.lstat(marker)
            self.assertEqual(receipt.read_bytes(), payload)
            self.assertEqual(marker.read_text(encoding="ascii"), f"{identity}\n")
            self.assertEqual(identity, f"{receipt_info.st_dev}:{receipt_info.st_ino}")
            self.assertEqual(stat.S_IMODE(receipt_info.st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(marker_info.st_mode), 0o600)
            self.assertEqual(receipt_info.st_nlink, 1)
            self.assertEqual(marker_info.st_nlink, 1)

    def test_committed_pair_missing_receipt_before_close_rolls_back_marker(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-receipt-pair-preclose-missing-", dir=os.path.realpath("/tmp")
        ) as temporary:
            directory = Path(temporary).resolve()
            output_path = directory / "output"
            output_path.mkdir(mode=0o700)
            receipt = directory / "qualified.json"
            marker = output_path / "receipt.identity"
            destination = runner.ReceiptDestination.open(receipt)
            output = runner.OutputDirectory.open(output_path)
            runner.publish_terminal_receipt_pair(
                destination, output, b'{"terminal":true}\n'
            )
            receipt.unlink()

            with self.assertRaises((runner.CustodyError, FileNotFoundError)):
                runner.close_terminal_receipt_pair(destination, output)

            self.assertFalse(receipt.exists())
            self.assertFalse(marker.exists())

    def test_committed_pair_missing_marker_before_close_rolls_back_receipt(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-receipt-pair-preclose-marker-", dir=os.path.realpath("/tmp")
        ) as temporary:
            directory = Path(temporary).resolve()
            output_path = directory / "output"
            output_path.mkdir(mode=0o700)
            receipt = directory / "qualified.json"
            marker = output_path / "receipt.identity"
            destination = runner.ReceiptDestination.open(receipt)
            output = runner.OutputDirectory.open(output_path)
            runner.publish_terminal_receipt_pair(
                destination, output, b'{"terminal":true}\n'
            )
            marker.unlink()

            with self.assertRaises((runner.CustodyError, FileNotFoundError)):
                runner.close_terminal_receipt_pair(destination, output)

            self.assertFalse(receipt.exists())
            self.assertFalse(marker.exists())

    def test_final_close_receipt_replacement_rolls_back_owned_marker_only(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="q1263-receipt-pair-close-replacement-", dir=os.path.realpath("/tmp")
        ) as temporary:
            directory = Path(temporary).resolve()
            output_path = directory / "output"
            output_path.mkdir(mode=0o700)
            receipt = directory / "qualified.json"
            marker = output_path / "receipt.identity"
            replacement = directory / "attacker.json"
            replacement_payload = b"attacker-owned\n"
            replacement.write_bytes(replacement_payload)
            replacement.chmod(0o600)
            destination = runner.ReceiptDestination.open(receipt)
            output = runner.OutputDirectory.open(output_path)
            runner.publish_terminal_receipt_pair(
                destination, output, b'{"terminal":true}\n'
            )
            original_output_close = output.close

            def close_marker_then_replace_receipt() -> None:
                original_output_close()
                os.replace(replacement, receipt)

            with mock.patch.object(
                output, "close", side_effect=close_marker_then_replace_receipt
            ), self.assertRaises(runner.CustodyError):
                runner.close_terminal_receipt_pair(destination, output)

            self.assertEqual(receipt.read_bytes(), replacement_payload)
            self.assertFalse(marker.exists())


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

    def p3_support(
        self, *, physical_host: runner.PhysicalHost | None = None
    ) -> dict[str, object]:
        runtime = {
            "binaries": {
                name: {
                    "size": 1,
                    "sha256": digest,
                    "storage": "linux_memfd",
                    "seals": list(runner._MEMFD_SEAL_NAMES),
                }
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
        physical_host = physical_host or host("a")
        qualification = gpu()
        qualification["gpu_uuid"] = physical_host.gpu_uuid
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

    def valid_p3_receipt(self, p3_host: runner.PhysicalHost) -> dict[str, object]:
        capture = self.sealed_p3_result()
        qualification = gpu()
        qualification["gpu_uuid"] = p3_host.gpu_uuid
        return runner.make_p3_receipt(
            authority=test_authority(),
            cpu_capture=capture,
            gpu_capture=capture,
            gpu_qualification=qualification,
            physical_host=p3_host,
            **self.p3_support(physical_host=p3_host),
        )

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

    def test_p4_binding_attestation_carries_only_validated_v3_evidence(self) -> None:
        authority = test_authority()
        receipt = self.valid_p3_receipt(
            p3_host=host("a", instance="p3:opaque:instance"),
        )
        envelope = runner.ReceiptEnvelope.from_document(receipt)
        attestation = runner.make_p4_p3_binding_attestation(
            authority=authority,
            p3_envelope=envelope,
            p4_provider_instance="p4:opaque:instance",
            p4_host_identity=runner.HostIdentity(
                machine_id_sha256="e" * 64,
                hostname_sha256="f" * 64,
                host_fingerprint_sha256="0" * 64,
            ),
        )
        self.assertEqual(attestation["schema"], "q1263-p4-p3-binding-attestation-v1")
        self.assertEqual(
            attestation["p3_receipt"],
            {"size": len(envelope.data), "sha256": envelope.sha256},
        )
        self.assertEqual(
            attestation["p3_physical_host"]["provider_instance"], "p3:opaque:instance"
        )
        self.assertEqual(attestation["p3_binaries"]["cpu"], {"size": 1, "sha256": SHA_A})
        self.assertEqual(attestation["p3_parity"]["count"], 256)
        self.assertEqual(attestation["p3_parity"]["rows_size"], 4096)
        self.assertEqual(attestation["decision"], "ADMIT_P4_PARITY_ONLY")
        self.assertEqual(attestation["submit"], "CLOSED")
        runner.validate_p4_p3_binding_attestation(attestation, expected_authority=authority)

    def test_p4_binding_attestation_rejects_mutation(self) -> None:
        authority = test_authority()
        receipt = self.valid_p3_receipt(host("a", instance="p3:opaque:instance"))
        envelope = runner.ReceiptEnvelope.from_document(receipt)
        attestation = runner.make_p4_p3_binding_attestation(
            authority=authority,
            p3_envelope=envelope,
            p4_provider_instance="p4:opaque:instance",
            p4_host_identity=runner.HostIdentity(
                machine_id_sha256="e" * 64,
                hostname_sha256="f" * 64,
                host_fingerprint_sha256="0" * 64,
            ),
        )
        mutations = (
            (("schema",), "not-the-schema"),
            (("terminal",), "NOT_P3_RECEIPT_V3_BOUND"),
            (("authority_sha256",), "not-a-sha256"),
            (("p3_receipt", "size"), 0),
            (("p3_receipt", "sha256"), "not-a-sha256"),
            (("p3_binaries", "cpu", "sha256"), "not-a-sha256"),
            (("p3_binaries", "gpu", "sha256"), "not-a-sha256"),
            (("p3_parity", "count"), 1),
            (("p3_parity", "rows_size"), 0),
            (("p3_parity", "cpu_rows_sha256"), "not-a-sha256"),
            (("p3_parity", "gpu_rows_sha256"), SHA_B),
            (("p3_physical_host", "provider_instance"), "invalid provider"),
            (("p3_physical_host", "gpu_uuid"), "not-a-gpu-uuid"),
            (("p3_physical_host", "machine_id_sha256"), "not-a-sha256"),
            (("p3_physical_host", "host_fingerprint_sha256"), "not-a-sha256"),
            (("p4_pre_gpu_host", "provider_instance"), "invalid provider"),
            (("p4_pre_gpu_host", "machine_id_sha256"), "not-a-sha256"),
            (("p4_pre_gpu_host", "host_fingerprint_sha256"), "not-a-sha256"),
            (("decision",), "ADMIT_P4"),
            (("evidence_classification",), "official"),
            (("is_validator",), True),
            (("submit",), "OPEN"),
        )
        for path, value in mutations:
            forged = json.loads(json.dumps(attestation))
            target = forged
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(
                (runner.ReceiptError, runner.AdmissionError)
            ):
                runner.validate_p4_p3_binding_attestation(
                    forged, expected_authority=authority
                )

    def test_p4_binding_attestation_preserves_opaque_provider_instance(self) -> None:
        authority = test_authority()
        opaque_p3_instance = "p3:opaque:with:many:colons"
        receipt = self.valid_p3_receipt(host("a", instance=opaque_p3_instance))
        attestation = runner.make_p4_p3_binding_attestation(
            authority=authority,
            p3_envelope=runner.ReceiptEnvelope.from_document(receipt),
            p4_provider_instance="p4:opaque:with:many:colons",
            p4_host_identity=runner.HostIdentity(
                machine_id_sha256="e" * 64,
                hostname_sha256="f" * 64,
                host_fingerprint_sha256="0" * 64,
            ),
        )
        round_tripped = runner.ReceiptEnvelope.from_bytes(runner.canonical_json(attestation))
        self.assertEqual(round_tripped.data, runner.canonical_json(attestation))
        self.assertEqual(
            round_tripped.document["p3_physical_host"]["provider_instance"],
            opaque_p3_instance,
        )
        self.assertEqual(
            round_tripped.document["p4_pre_gpu_host"]["provider_instance"],
            "p4:opaque:with:many:colons",
        )
        runner.validate_p4_p3_binding_attestation(
            round_tripped.document, expected_authority=authority
        )


@unittest.skipUnless(sys.platform.startswith("linux"), "P3 lifecycle requires Linux memfd custody")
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

    def test_hup_int_and_term_all_enter_owned_child_teardown(self) -> None:
        for shutdown_signal in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=shutdown_signal), mock.patch.object(
                runner, "_cancel_all_registered_children"
            ) as cancel, self.assertRaisesRegex(
                runner.RunnerInterrupted, str(shutdown_signal)
            ):
                with runner.OwnedChildSignalGuard():
                    os.kill(os.getpid(), shutdown_signal)
            self.assertEqual(cancel.call_count, 2)
            self.assertEqual(cancel.call_args_list, [mock.call(), mock.call()])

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

    @unittest.skipUnless(sys.platform.startswith("linux"), "child adoption requires Linux")
    def test_registration_failure_cancels_the_already_spawned_group(self) -> None:
        shell_path = Path("/bin/sh").resolve()
        shell_data = shell_path.read_bytes()
        executable = runner.FrozenFile.open(
            shell_path,
            expected_sha256=hashlib.sha256(shell_data).hexdigest(),
            expected_size=len(shell_data),
            executable=True,
        )
        captured: list[runner.OwnedChild] = []
        original_spawn = runner.spawn_fd_executable

        def capture_spawn(*args, **kwargs):
            child = original_spawn(*args, **kwargs)
            captured.append(child)
            return child

        try:
            with mock.patch.object(
                runner, "spawn_fd_executable", side_effect=capture_spawn
            ), mock.patch.object(
                runner,
                "_register_owned_child",
                side_effect=runner.CancellationError("synthetic registry failure"),
            ), self.assertRaisesRegex(runner.CancellationError, "registry failure"):
                runner.run_fd_process(
                    executable,
                    ["sh", "-c", "sleep 60"],
                    inputs=(),
                    environment=runner.build_clean_environment(
                        path="/usr/bin:/bin", home="/tmp/q1263-home"
                    ),
                    deadline_epoch=time.monotonic() + 30,
                    teardown_reserve_seconds=1,
                    clock=time.monotonic,
                    label="registration failure",
                )
            self.assertEqual(len(captured), 1)
            self.assertIsNotNone(captured[0].process.poll())
            self.assertFalse(runner.owned_child_group_exists(captured[0]))
        finally:
            for child in captured:
                if child.process.poll() is None or runner.owned_child_group_exists(child):
                    runner.cancel_owned_child(child, grace_seconds=0.25)
            executable.close()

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
    @unittest.skipUnless(sys.platform.startswith("linux"), "runner signal teardown requires Linux")
    def test_runner_sigterm_reaps_owned_child_and_grandchild_without_terminal_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="q1263-runner-signal-") as temporary:
            root = Path(temporary)
            pids = root / "owned.pids"
            terminal = root / "p3-final.json"
            helper = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    (
                        "import hashlib,pathlib,sys,time;"
                        f"sys.path.insert(0,{str(ROOT / 'tools')!r});"
                        "import q1263_fd_runner as r;"
                        "shell=pathlib.Path('/bin/sh').resolve();data=shell.read_bytes();"
                        "exe=r.FrozenFile.open(shell,expected_sha256=hashlib.sha256(data).hexdigest(),expected_size=len(data),executable=True);"
                        "\ntry:"
                        "\n r.run_fd_process(exe,['sh','-c','sleep 60 & grandchild=$!; printf \"%s %s\\\\n\" \"$$\" \"$grandchild\" > \"$1\"; wait \"$grandchild\"','sh',sys.argv[1]],inputs=(),environment=r.build_clean_environment(path='/usr/bin:/bin',home='/tmp/q1263-home'),deadline_epoch=time.monotonic()+50,teardown_reserve_seconds=1,clock=time.monotonic,label='signal integration')"
                        "\nexcept r.RunnerError: raise SystemExit(r.HARD_NACK_EXIT)"
                        "\nelse: pathlib.Path(sys.argv[2]).write_text('terminal must not publish\\n')"
                        "\nfinally: exe.close()"
                    ),
                    str(pids),
                    str(terminal),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            owned: tuple[int, int] | None = None
            try:
                deadline = time.monotonic() + 10
                while not pids.exists() and helper.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(pids.exists(), "runner never exposed its owned process group")
                owned = tuple(int(value) for value in pids.read_text().split())
                self.assertEqual(len(owned), 2)
                os.kill(helper.pid, signal.SIGTERM)
                stdout, stderr = helper.communicate(timeout=15)
                self.assertEqual(helper.returncode, runner.HARD_NACK_EXIT, stdout + stderr)
                self.assertFalse(terminal.exists())
                residue = []
                residue_deadline = time.monotonic() + 5
                while time.monotonic() < residue_deadline:
                    residue = []
                    for pid in owned:
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            pass
                        else:
                            residue.append(pid)
                    if not residue:
                        break
                    time.sleep(0.02)
                self.assertEqual(residue, [], f"runner left owned process residue: {residue}")
            finally:
                if helper.poll() is None:
                    helper.kill()
                    helper.wait(timeout=5)
                if owned is not None:
                    try:
                        os.killpg(owned[0], signal.SIGKILL)
                    except ProcessLookupError:
                        pass


if __name__ == "__main__":
    unittest.main()
