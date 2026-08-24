#!/usr/bin/env python3
"""Behavioral tests for the fail-closed P3/P4 hunt entrypoint."""

import os
import json
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HUNT = ROOT / "hunt.sh"
MAX_NONCE = (1 << 48) - 1
SOURCE_COMMIT = "522d00296ab014b0f4d128915b53851516f17f4d"
SOURCE_TREE = "eab2326ce33549eceeb5c10aa64eae33f148b0ac"
PREFILTER_COMMIT = "1" * 40
PREFILTER_TREE = "2" * 40


def executable(path: Path, source: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source)
    path.chmod(0o755)


class SyntheticHunt:
    """Real wrapper process with only its external command boundaries faked."""

    def __init__(self, directory: Path) -> None:
        self.root = directory
        self.prefilter = directory / "prefilter"
        self.challenge = directory / "challenge"
        self.fakebin = directory / "fakebin"
        self.tmpdir = directory / "tmp"
        self.receipt = directory / "receipt.json"
        self.log = directory / "calls.log"
        self.ops = directory / "ops.bin"
        self.checkpoint = directory / "exact.ckp"
        self.ledger = self.challenge / "results.tsv"
        self.screen_survivors = directory / "screen-survivors.txt"

        (self.prefilter / "tests/fixtures").mkdir(parents=True)
        (self.prefilter / "gpu_filter").mkdir(parents=True)
        (self.challenge / "target/release").mkdir(parents=True)
        (self.challenge / "src/bin").mkdir(parents=True)
        self.fakebin.mkdir()
        self.tmpdir.mkdir()
        shutil.copy2(HUNT, self.prefilter / "hunt.sh")
        for name in (
            "522d002-694-693-nonces.txt",
            "522d002-694-693-parity.tsv",
            "522d002-694-693-parity.manifest.json",
        ):
            shutil.copy2(ROOT / "tests/fixtures" / name, self.prefilter / "tests/fixtures" / name)

        self.ops.touch()
        os.truncate(self.ops, 45_725_252)
        self.checkpoint.touch()
        os.truncate(self.checkpoint, 8_086)
        self.ledger.write_bytes(b"sealed-ledger\n")
        self.screen_survivors.write_text("")
        for relative in (
            "Cargo.toml",
            "Cargo.lock",
            "src/bin/pingpong_filter.rs",
            "src/bin/pingpong_binding.rs",
        ):
            path = self.challenge / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"synthetic {relative}\n")

        parity = ROOT / "tests/fixtures/522d002-694-693-parity.tsv"
        cpu_source = f"""#!/usr/bin/env python3
import pathlib, sys
log = pathlib.Path({str(self.log)!r})
with log.open('a') as out: out.write('CPU ' + ' '.join(sys.argv[1:]) + '\\n')
args = sys.argv[1:]
if '--inspect-checkpoint' in args:
    print('checkpoint=ok')
    raise SystemExit(0)
if '--selftest' in args:
    print('SHAKE256 synthetic OK', file=sys.stderr)
    print('classical model synthetic OK', file=sys.stderr)
    raise SystemExit(0)
if '--nonces' in args:
    nonce_path = pathlib.Path(args[args.index('--nonces') + 1])
    rows = {{}}
    for line in pathlib.Path({str(parity)!r}).read_text().splitlines()[1:]:
        fields = line.split('\\t')
        rows[int(fields[1])] = int(fields[2])
    for nonce in sorted(int(item) for item in nonce_path.read_text().split()):
        if 'PF_PHASE' in __import__('os').environ:
            print(nonce, 0, 0)
        else:
            print(nonce, rows[nonce])
    raise SystemExit(0)
raise SystemExit(90)
"""
        executable(self.challenge / "target/release/pingpong_filter", cpu_source)

        gpu_source = f"""#!/usr/bin/env python3
import pathlib, sys
log = pathlib.Path({str(self.log)!r})
with log.open('a') as out: out.write('GPU ' + ' '.join(sys.argv[1:]) + '\\n')
args = sys.argv[1:]
if '--inspect-checkpoint' in args:
    print('checkpoint=ok')
    raise SystemExit(0)
rows = {{}}
for line in pathlib.Path({str(parity)!r}).read_text().splitlines()[1:]:
    fields = line.split('\\t')
    rows[int(fields[1])] = int(fields[2])
start = int(args[args.index('--from') + 1])
end = int(args[args.index('--to') + 1])
if '--screen' in args:
    survivors = {{int(item) for item in pathlib.Path({str(self.screen_survivors)!r}).read_text().split()}}
    for nonce in range(start, end + 1): print(nonce, 0 if nonce in survivors else 1)
else:
    for nonce in range(start, end + 1): print(nonce, rows[nonce])
"""
        executable(self.prefilter / "gpu_filter/pingpong_gpu", gpu_source)
        builder_source = f"""#!/usr/bin/env python3
import os, pathlib, shutil
log = pathlib.Path({str(self.log)!r})
with log.open('a') as out: out.write('BUILDER ' + os.environ.get('SUB4_PINGPONG_TAIL_NONCE', '') + '\\n')
shutil.copyfile({str(self.ops)!r}, 'ops.bin')
print('emitted ops   : 12553305')
print('=== build_circuit OK ===')
"""
        executable(
            self.challenge / "target/release/build_circuit",
            builder_source,
        )
        evaluator_source = f"""#!/usr/bin/env python3
import os, pathlib, sys
nonce = int(os.environ['SUB4_PINGPONG_TAIL_NONCE'])
log = pathlib.Path({str(self.log)!r})
with log.open('a') as out: out.write(f'EVALUATOR {{nonce}}\\n')
note = next((arg.split('=', 1)[1] for arg in sys.argv[1:] if arg.startswith('--note=')), '')
phase = 0 if nonce == 10 else 2
status = 'OK' if phase == 0 else 'FAIL'
suffix = '' if status == 'OK' else ' | synthetic dirty confirmation'
with pathlib.Path({str(self.ledger)!r}).open('ab') as ledger:
    ledger.write(f'1\\t{SOURCE_COMMIT}\\t908000.000\\t0.000\\t1266\\t12553305\\t{{status}}\\t{{note}}{{suffix}}\\n'.encode('ascii'))
print('classical mismatches  : 0')
print(f'phase-garbage batches : {{phase}}')
print('ancilla-garbage batches : 0')
print('avg executed Toffoli : 908000.000')
print('qubits               : 1266')
if status == 'OK':
    print('=== experiment OK ===')
    raise SystemExit(0)
print('!! correctness FAILED: synthetic')
raise SystemExit(1)
"""
        executable(
            self.challenge / "target/release/eval_circuit",
            evaluator_source,
        )

        git_source = f"""#!/bin/sh
case "$*" in
  *"rev-parse HEAD^{{commit}}"*)
    case "$*" in *{self.challenge!s}*) printf '%s\\n' {SOURCE_COMMIT} ;; *) printf '%s\\n' {PREFILTER_COMMIT} ;; esac ;;
  *"rev-parse HEAD^{{tree}}"*)
    case "$*" in *{self.challenge!s}*) printf '%s\\n' {SOURCE_TREE} ;; *) printf '%s\\n' {PREFILTER_TREE} ;; esac ;;
  *"diff --name-only -z"*) printf 'Cargo.lock\\0Cargo.toml\\0' ;;
  *"diff --cached --name-only -z"*) : ;;
  *"ls-files --others --exclude-standard -z"*) printf 'src/bin/pingpong_binding.rs\\0src/bin/pingpong_filter.rs\\0' ;;
  *"status --porcelain"*) : ;;
  *"diff --quiet"*) : ;;
  *) : ;;
esac
"""
        executable(self.fakebin / "git", git_source)

        shasum_source = """#!/bin/sh
path=$3
case "$path" in
  *ops.bin) digest=a4995dc4be4b7b314853d379941141b3b5753110412c07e8a2bc5d097d218ed1 ;;
  *exact.ckp|*checkpoint.ppfsckp2) digest=d8a7179adefae378ce27cfdd1355078378b5457e720c481764309934ac07d22e ;;
  *522d002-694-693-nonces.txt) digest=cbc0eaa39a4369482483d03b1bf1a8db0f2b6453aa2eeccc2c839ba428253eee ;;
  *522d002-694-693-parity.tsv) digest=30b28bccbb50a31f1e71e1db2b285d7659caa11d27ab16682bcb9ec36c516df4 ;;
  *522d002-694-693-parity.manifest.json) digest=4a23c7a5d63104e6ec68cc8fdef3bc56394e292ad6f019f454c371d162d15415 ;;
  *Cargo.toml) digest=2d58635bb729a3bb7e04cf1cf4ce1fda28096b98dcc23754520c645d32290b8a ;;
  *Cargo.lock) digest=a898022e584c7bba293bc5c459c7a02bcd88c498e9b2013c1498ee66df5ab7e2 ;;
  *pingpong_filter.rs) digest=19be3f82b95c07978ec529d03562c483aa22b117691cf514624fbbfe9f3d46f8 ;;
  *pingpong_binding.rs) digest=82c6e68ef58a3420cda948da9c4125bfb2fadd757221d4d4299ad087cc2e3c12 ;;
  *) digest=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
esac
printf '%s  %s\\n' "$digest" "$path"
"""
        executable(self.fakebin / "shasum", shasum_source)

    def invocation(self, start: str = "10", count: str = "3", extra_env=None):
        env = {
            "PATH": f"{self.fakebin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "TMPDIR": str(self.tmpdir),
        }
        if extra_env:
            env.update(extra_env)
        command = [
            "bash",
            str(self.prefilter / "hunt.sh"),
                "--repo",
                str(self.challenge),
                "--ops-bin",
                str(self.ops),
                "--checkpoint",
                str(self.checkpoint),
                "--from",
                start,
                "--count",
                count,
                "--provider",
                "runpod",
                "--instance",
                "test-instance",
                "--spend-usd",
                "0",
                "--receipt",
            str(self.receipt),
        ]
        return command, env

    def run(self, start: str = "10", count: str = "3", extra_env=None):
        command, env = self.invocation(start, count, extra_env)
        return subprocess.run(
            command,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )


class HuntArgumentTests(unittest.TestCase):
    def test_range_overflow_is_rejected_before_any_external_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-range-red-") as temporary:
            directory = Path(temporary)
            receipt = directory / "receipt.json"
            result = subprocess.run(
                [
                    "bash",
                    str(HUNT),
                    "--repo",
                    str(directory / "challenge"),
                    "--ops-bin",
                    str(directory / "ops.bin"),
                    "--checkpoint",
                    str(directory / "exact.ckp"),
                    "--from",
                    str(MAX_NONCE),
                    "--count",
                    "2",
                    "--provider",
                    "runpod",
                    "--instance",
                    "test-instance",
                    "--spend-usd",
                    "0",
                    "--receipt",
                    str(receipt),
                ],
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("48-bit", result.stderr)
            self.assertFalse(receipt.exists())

    def test_duplicate_named_argument_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-duplicate-red-") as temporary:
            directory = Path(temporary)
            result = subprocess.run(
                [
                    "bash",
                    str(HUNT),
                    "--repo", str(directory / "challenge"),
                    "--ops-bin", str(directory / "ops.bin"),
                    "--checkpoint", str(directory / "exact.ckp"),
                    "--from", "0",
                    "--count", "1",
                    "--count", "2",
                    "--provider", "runpod",
                    "--instance", "test-instance",
                    "--spend-usd", "0",
                    "--receipt", str(directory / "receipt.json"),
                ],
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("duplicate --count", result.stderr)

    def test_zero_count_and_inherited_circuit_knob_fail_before_checkout_access(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-early-guards-") as temporary:
            directory = Path(temporary)
            base = [
                "bash", str(HUNT),
                "--repo", str(directory / "challenge"),
                "--ops-bin", str(directory / "ops.bin"),
                "--checkpoint", str(directory / "exact.ckp"),
                "--from", "0", "--count", "0",
                "--provider", "runpod", "--instance", "test-instance",
                "--spend-usd", "0", "--receipt", str(directory / "receipt.json"),
            ]
            zero = subprocess.run(
                base,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(zero.returncode, 2, zero.stdout + zero.stderr)
            self.assertIn("count > 0", zero.stderr)

            knob_args = list(base)
            knob_args[knob_args.index("0", knob_args.index("--count"))] = "1"
            knob = subprocess.run(
                knob_args,
                env={
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "SUB4_PP_R1": "1",
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(knob.returncode, 2, knob.stdout + knob.stderr)
            self.assertIn("inherited circuit-affecting", knob.stderr)
            self.assertNotIn("does not exist", knob.stderr)


class HuntExecutionTests(unittest.TestCase):
    def test_exact_count_and_empty_survivors_are_a_successful_bounded_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-empty-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            before = harness.ledger.read_bytes()
            result = harness.run(start="10", count="3")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = harness.log.read_text().splitlines()
            screen_calls = [line for line in calls if line.startswith("GPU ") and " --screen" in line]
            self.assertEqual(len(screen_calls), 1)
            self.assertIn("--from 10 --to 12", screen_calls[0])
            self.assertNotIn("--to 13", screen_calls[0])
            self.assertNotIn("BUILDER", calls)
            self.assertNotIn("EVALUATOR", calls)
            receipt = json.loads(harness.receipt.read_text())
            self.assertEqual(receipt["range"], {"from": 10, "count": 3, "to": 12})
            self.assertEqual(receipt["survivor_count"], 0)
            self.assertEqual(receipt["trusted_triples"], [])
            self.assertEqual(receipt["submit"], "CLOSED")
            self.assertFalse(receipt["screen_is_validator"])
            self.assertEqual(receipt["source_commit"], SOURCE_COMMIT)
            self.assertEqual(receipt["source_tree"], SOURCE_TREE)
            self.assertEqual(receipt["prefilter_commit"], PREFILTER_COMMIT)
            self.assertEqual(receipt["prefilter_tree"], PREFILTER_TREE)
            self.assertEqual(receipt["ops"]["count"], 12_553_305)
            self.assertEqual(receipt["checkpoint"]["schema"], "PPFSCKP2")
            self.assertEqual(receipt["provider"], "runpod")
            self.assertEqual(receipt["instance"], "test-instance")
            self.assertEqual(receipt["spend_usd"], "0")
            self.assertRegex(receipt["utc_calendar_date"], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
            self.assertRegex(receipt["zurich_calendar_date"], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
            self.assertEqual(harness.ledger.read_bytes(), before)
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_injected_cpu_failure_restores_ledger_cleans_workspace_and_precedes_gpu(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-cleanup-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            before = harness.ledger.read_bytes()
            executable(
                harness.challenge / "target/release/pingpong_filter",
                f"""#!/usr/bin/env python3
import pathlib
with pathlib.Path({str(harness.ledger)!r}).open('ab') as ledger: ledger.write(b'injected-drift\\n')
with pathlib.Path({str(harness.log)!r}).open('a') as log: log.write('CPU_INJECTED_FAILURE\\n')
raise SystemExit(73)
""",
            )
            result = harness.run()
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("CPU checkpoint inspection failed", result.stderr)
            calls = harness.log.read_text().splitlines()
            self.assertEqual(calls, ["CPU_INJECTED_FAILURE"])
            self.assertEqual(harness.ledger.read_bytes(), before)
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_missing_gpu_binary_is_a_hard_pre_screen_blocker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-no-gpu-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            (harness.prefilter / "gpu_filter/pingpong_gpu").unlink()
            result = harness.run()
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("BLOCKED_LOCAL_NVCC", result.stderr)
            self.assertFalse(harness.log.exists())
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_every_survivor_is_phase_ranked_then_trusted_and_receipted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-confirm-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n11\n")
            before = harness.ledger.read_bytes()
            result = harness.run(start="10", count="3")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            receipt = json.loads(harness.receipt.read_text())
            self.assertEqual(receipt["survivor_count"], 2)
            self.assertEqual(
                receipt["trusted_triples"],
                [
                    {
                        "nonce": 10,
                        "classical": 0,
                        "phase": 0,
                        "ancilla": 0,
                        "avg_t": "908000.000",
                        "status": "OK",
                    },
                    {
                        "nonce": 11,
                        "classical": 0,
                        "phase": 2,
                        "ancilla": 0,
                        "avg_t": "908000.000",
                        "status": "FAIL",
                    },
                ],
            )
            calls = harness.log.read_text().splitlines()
            self.assertEqual([line for line in calls if line.startswith("BUILDER ")], ["BUILDER 10", "BUILDER 11"])
            self.assertEqual([line for line in calls if line.startswith("EVALUATOR ")], ["EVALUATOR 10", "EVALUATOR 11"])
            self.assertEqual(harness.ledger.read_bytes(), before)
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_signal_terminates_active_evaluator_before_ledger_restore(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-signal-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            ready = harness.root / "evaluator.ready"
            pid_file = harness.root / "evaluator.pid"
            before = harness.ledger.read_bytes()
            executable(
                harness.challenge / "target/release/eval_circuit",
                f"""#!/usr/bin/env python3
import os, pathlib, time
with pathlib.Path({str(harness.ledger)!r}).open('ab') as ledger: ledger.write(b'injected-evaluator-drift\\n')
pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))
pathlib.Path({str(ready)!r}).write_text('ready\\n')
time.sleep(5)
raise SystemExit(74)
""",
            )
            command, env = harness.invocation(start="10", count="1")
            process = subprocess.Popen(
                command,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            deadline = time.monotonic() + 10
            while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready.exists(), "evaluator never reached the injected blocking point")
            interrupted = time.monotonic()
            process.terminate()
            stdout, stderr = process.communicate(timeout=8)
            self.assertEqual(process.returncode, 143, stdout + stderr)
            self.assertLess(time.monotonic() - interrupted, 3.0)
            evaluator_pid = int(pid_file.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(evaluator_pid, 0)
            self.assertEqual(harness.ledger.read_bytes(), before)
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])


class HuntStaticContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = HUNT.read_text()

    def test_legacy_count_only_and_checkpoint_creation_interfaces_are_absent(self) -> None:
        self.assertNotRegex(self.source, r"--ops(?!-bin)")
        for forbidden in (
            "--allow-op-mismatch",
            "--dump-checkpoint",
            "PPFSCKP1",
            "rev-parse --short",
            "rm -rf",
            "xargs -P",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.source)

    def test_exact_cpu_guards_precede_gpu_inspection_and_screening(self) -> None:
        cpu_inspect = self.source.index('run_exact_env "$FLT" --ops-bin "$OPS_SNAPSHOT" --inspect-checkpoint')
        cpu_selftest = self.source.index('run_exact_env "$FLT" --ops-bin "$OPS_SNAPSHOT" --selftest')
        cpu_fixture = self.source.index('cmp -s "$W/cpu32.sealed" "$W/cpu32.actual"')
        gpu_inspect = self.source.index('run_exact_env "$GPU" --inspect-checkpoint')
        gpu_screen = self.source.index('run_exact_env "$GPU" --checkpoint "$CHECKPOINT_SNAPSHOT" --from "$FROM"')
        self.assertLess(cpu_inspect, cpu_selftest)
        self.assertLess(cpu_selftest, cpu_fixture)
        self.assertLess(cpu_fixture, gpu_inspect)
        self.assertLess(gpu_inspect, gpu_screen)

    def test_cleanup_receipt_and_ranking_only_invariants_are_explicit(self) -> None:
        for required in (
            'find "$W" -depth -delete',
            'python3 -c "$LEDGER_CODE" restore',
            '"screen_is_validator": False',
            '"submit": "CLOSED"',
            'sorted(rows, key=lambda row: (row[2], row[0]))',
            'phase ranking rejected a survivor',
        ):
            with self.subTest(required=required):
                self.assertIn(required, self.source)


if __name__ == "__main__":
    unittest.main()
