#!/usr/bin/env python3
"""Behavioral tests for the fail-closed P3/P4 hunt entrypoint."""

import ast
import base64
import os
import hashlib
import json
import re
import shlex
import signal
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HUNT = ROOT / "hunt.sh"
MAX_NONCE = (1 << 48) - 1
SOURCE_COMMIT = "7eae1860027d9cc8b311d08d95c2b8b7f9ea0f89"
SOURCE_TREE = "35f7f7dda756748daaebd2e0f0bcf2d81fc473d2"
SOURCE_PARENT_COMMIT = "64f9aaa510b338041bc15d54b32c97fc2f1f5442"
SOURCE_PARENT_TREE = "ee4501ca7700ca90227d0ccb0ea109f9f0a4d2e7"
PREFILTER_COMMIT = "1" * 40
PREFILTER_TREE = "2" * 40
P3_NONCES = ROOT / "tests/fixtures/7eae186-694-693-p3-nonces-256.txt"
P3_NONCES_SHA256 = "558218012f4b52afd8a64be7f0c09aef6c85a64ee11ef1463685ce25558667df"
OPS_SHA256 = "fa85021cc75985dbec0516d62f4c73a75b3a1c56d0e4a0184cd96d1e0536dbc2"
CHECKPOINT_SHA256 = "f10b365b3523cf5262a2f94b81f886f3fb82304ffb4b10bc1559b96f0a344b63"
OPS_SIZE = 45_761_652
QUBITS = 1263
CANDIDATE_NONCE = 1_200_595_782_693
OPS_NAME = "candidate-tree-35f7f7d-nonce-1200595782693.ops.bin"
CHECKPOINT_NAME = "exact-7eae186-35f7f7d-nonce-1200595782693.ppfsckp2"
AUTHORITY_NAMESPACE = (
    "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693"
)
P4_PROTOCOL_DOMAIN = AUTHORITY_NAMESPACE + "-P4-v1"
P4_POSTRUN_DOMAIN = AUTHORITY_NAMESPACE + "-P4-postrun-v1"
SYNTHETIC_OPS_SHA256 = "d1d4b46f90a9b6084d46ca7aa4248cdcfc179e860889ed8da6899c939c14ee70"
SYNTHETIC_VARYING_OPS_SHA256 = "df68fd393b01606adb579b80a30941d2c55262bc1fc5b631dd509b64ac016825"
SYNTHETIC_CHECKPOINT_SHA256 = "8ea3e84f92c7607636dbe9d772fbc541ff108f4509cef6234cdb6cf571db33ad"


def apply_evaluator_overlay(source: bytes) -> bytes:
    wrapper = HUNT.read_text()
    code = re.search(
        r"EVAL_RUNTIME_OVERLAY_CODE='\n(.*?)\n'\n\nSOURCE_SNAPSHOT_CODE=",
        wrapper,
        re.DOTALL,
    )
    if code is None:
        raise AssertionError("missing evaluator overlay implementation")
    replacement_block = re.search(
        r"replacements = \[\n(.*?)\n\]\nfor encoded_old",
        code.group(1),
        re.DOTALL,
    )
    if replacement_block is None:
        raise AssertionError("missing evaluator overlay replacement table")
    replacements = ast.literal_eval("[" + replacement_block.group(1) + "]")
    transformed = source
    for encoded_old, encoded_new in replacements:
        old = base64.b64decode(encoded_old, validate=True)
        new = base64.b64decode(encoded_new, validate=True)
        if transformed.count(old) != 1:
            raise AssertionError("synthetic evaluator does not match an exact overlay literal once")
        transformed = transformed.replace(old, new, 1)
    return transformed


def executable(path: Path, source: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source)
    path.chmod(0o755)


def reap_process(process: subprocess.Popen[str]) -> None:
    """Best-effort test cleanup so a failed readiness assertion leaves no worker."""
    if process.poll() is None:
        process.terminate()
    try:
        process.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate(timeout=8)


def stop_ack_controller(controller: tuple[threading.Event, threading.Thread]) -> None:
    stop, thread = controller
    stop.set()
    thread.join(timeout=2)


class SyntheticHunt:
    """Real wrapper process with only its external command boundaries faked."""

    def __init__(self, directory: Path) -> None:
        self.root = directory
        self.prefilter = directory / "prefilter"
        self.challenge = directory / "challenge"
        self.fakebin = directory / "fakebin"
        self.tmpdir = directory / "tmp"
        self.receipt = directory / "receipt.json"
        self.p3_receipt = directory / "p3-receipt.json"
        self.log = directory / "calls.log"
        self.ops = directory / OPS_NAME
        self.checkpoint = directory / CHECKPOINT_NAME
        self.ledger = self.challenge / "results.tsv"
        self.score = self.challenge / "score.json"
        self.screen_survivors = directory / "screen-survivors.txt"
        self.builder_mode = directory / "builder-mode.txt"
        self.cargo_home = directory / "cargo-home"
        self.rustup_home = directory / "rustup-home"
        self.progress = directory / "p4-progress"
        self.machine_id = directory / "machine-id"

        (self.prefilter / "tests/fixtures").mkdir(parents=True)
        (self.prefilter / "gpu_filter").mkdir(parents=True)
        (self.prefilter / "overlays").mkdir(parents=True)
        (self.prefilter / "tools").mkdir(parents=True)
        (self.challenge / "target/release").mkdir(parents=True)
        (self.challenge / "src/bin").mkdir(parents=True)
        self.fakebin.mkdir()
        self.tmpdir.mkdir()
        self.cargo_home.mkdir()
        self.rustup_home.mkdir()
        self.progress.mkdir(mode=0o700)
        self.progress.chmod(0o700)
        live_machine_id = Path("/etc/machine-id")
        if sys.platform.startswith("linux") and live_machine_id.is_file():
            self.machine_id.write_bytes(live_machine_id.read_bytes())
        else:
            self.machine_id.write_text("11111111111111111111111111111111\n")
        (self.root / "synthetic-rust-sysroot").mkdir()
        shutil.copy2(HUNT, self.prefilter / "hunt.sh")
        shutil.copy2(
            ROOT / "tools/q1263_fd_runner.py",
            self.prefilter / "tools/q1263_fd_runner.py",
        )
        shutil.copy2(
            ROOT / "overlays/pingpong_eval_runtime.rs",
            self.prefilter / "overlays/pingpong_eval_runtime.rs",
        )
        for name in (
            "7eae186-694-693-nonces.txt",
            "7eae186-694-693-parity.tsv",
            "7eae186-694-693-parity.manifest.json",
            "7eae186-694-693-p3-nonces-256.txt",
        ):
            shutil.copy2(ROOT / "tests/fixtures" / name, self.prefilter / "tests/fixtures" / name)

        self.ops.touch()
        os.truncate(self.ops, OPS_SIZE)
        with self.ops.open("r+b") as artifact:
            artifact.write(b"QECCOPSZ" + struct.pack("<Q", 12_550_038))
        self.checkpoint.touch()
        os.truncate(self.checkpoint, 8_086)
        self.ledger.write_bytes(b"sealed-ledger\n")
        self.screen_survivors.write_text("")
        self.builder_mode.write_text("canonical\n")
        for relative in (
            "Cargo.toml",
            "Cargo.lock",
            "src/bin/pingpong_filter.rs",
            "src/bin/pingpong_binding.rs",
        ):
            path = self.challenge / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"synthetic {relative}\n")
        synthetic_eval_source = r"""use std::time::{SystemTime, UNIX_EPOCH};

fn parse_note() -> String {
    let mut args = std::env::args().skip(1);
    let mut note = String::new();
    while let Some(a) = args.next() {
        if a == "--note" {
            if let Some(v) = args.next() {
                note = v;
            }
        } else if let Some(rest) = a.strip_prefix("--note=") {
            note = rest.to_string();
        }
    }
    note.replace('\t', " ").replace('\n', " ")
}

fn append_results_row() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/results.tsv");
}
fn write_score() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/score.json");
}
fn main() {
    let note = parse_note();
}
"""
        synthetic_eval = self.challenge / "src/bin/eval_circuit.rs"
        synthetic_eval.write_text(synthetic_eval_source)
        self.synthetic_eval_overlay = self.root / "eval_circuit.runtime-overlay.rs"
        self.synthetic_eval_overlay.write_bytes(apply_evaluator_overlay(synthetic_eval.read_bytes()))
        self.eval_source_original_sha = hashlib.sha256(synthetic_eval.read_bytes()).hexdigest()
        self.eval_runtime_overlay_sha = hashlib.sha256(self.synthetic_eval_overlay.read_bytes()).hexdigest()
        self.eval_runtime_helper_sha = hashlib.sha256(
            (self.prefilter / "overlays/pingpong_eval_runtime.rs").read_bytes()
        ).hexdigest()
        self.eval_runtime_overlay_document = {
            "schema": "pingpong-eval-runtime-overlay-v1",
            "method": "exact-literal-runtime-path-overlay-v1",
            "path": "src/bin/eval_circuit.rs",
            "original_sha256": self.eval_source_original_sha,
            "transformed_sha256": self.eval_runtime_overlay_sha,
            "helper_path": "src/bin/pingpong_eval_runtime.rs",
            "helper_sha256": self.eval_runtime_helper_sha,
            "arguments": {"results": "--results-path", "score": "--score-path"},
            "evidence_classification": "wrapper_overlay_local_confirmation_only",
        }
        self.eval_runtime_overlay_identity_sha = hashlib.sha256(
            (json.dumps(self.eval_runtime_overlay_document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
        ).hexdigest()
        (self.challenge / "rust-toolchain").write_text('[toolchain]\nchannel = "1.93.0"\n')

        parity = ROOT / "tests/fixtures/7eae186-694-693-parity.tsv"
        parity_rows = {}
        for line in parity.read_text().splitlines()[1:]:
            fields = line.split("\t")
            parity_rows[int(fields[1])] = int(fields[2])
        p3_values = [int(item) for item in P3_NONCES.read_text().splitlines()]
        p3_rows = "".join(
            f"{nonce} {parity_rows.get(nonce, (nonce ^ (nonce >> 17)) & 1)}\n"
            for nonce in sorted(p3_values)
        ).encode("ascii")
        self.p3_rows = p3_rows
        p3_rows_sha = hashlib.sha256(p3_rows).hexdigest()
        cpu_source = f"""#!/usr/bin/env python3
import hashlib, os, pathlib, stat, struct, sys
log = pathlib.Path({str(self.log)!r})
with log.open('a') as out: out.write('CPU ' + ' '.join(sys.argv[1:]) + '\\n')
args = sys.argv[1:]
if '--inspect-checkpoint' in args:
    print('checkpoint=ok')
    if '--inspect-candidate-artifact' in args:
        candidate = pathlib.Path(args[args.index('--inspect-candidate-artifact') + 1])
        nonce = int(args[args.index('--candidate-nonce') + 1])
        info = os.lstat(candidate)
        if not stat.S_ISREG(info.st_mode):
            print('rebuilt artifact must be regular', file=sys.stderr)
            raise SystemExit(2)
        with candidate.open('rb') as source:
            header = source.read(16)
        if header != b'QECCOPSZ' + struct.pack('<Q', 12_550_038):
            print('rebuilt artifact header/count rejected', file=sys.stderr)
            raise SystemExit(2)
        size = info.st_size
        digest = {{
            {OPS_SIZE}: {SYNTHETIC_OPS_SHA256!r},
            45_761_598: {SYNTHETIC_VARYING_OPS_SHA256!r},
        }}.get(size)
        if digest is None:
            print('rebuilt artifact size rejected', file=sys.stderr)
            raise SystemExit(2)
        print('candidate_artifact=ok')
        print(f'candidate_nonce={{nonce}}')
        print(f'candidate_ops_size={{size}}')
        print(f'candidate_ops_sha256={{digest}}')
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
            print(nonce, rows.get(nonce, (nonce ^ (nonce >> 17)) & 1))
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
if '--selftest' in args:
    print('device 0: NVIDIA GeForce RTX 4090, 128 SMs, sm_89', file=sys.stderr)
    print('device UUID: GPU-11111111-2222-3333-4444-555555555555', file=sys.stderr)
    print('gx OK', file=sys.stderr)
    print('gy OK', file=sys.stderr)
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
    for nonce in range(start, end + 1): print(nonce, rows.get(nonce, (nonce ^ (nonce >> 17)) & 1))
"""
        executable(self.prefilter / "gpu_filter/pingpong_gpu", gpu_source)
        (self.prefilter / "gpu_filter/pingpong_filter.cu").write_text("synthetic CUDA source\n")
        executable(
            self.prefilter / "gpu_filter/build.sh",
            f"""#!/usr/bin/env bash
set -eu
test -f {str(self.prefilter / 'gpu_filter/pingpong_gpu')!r} || exit 77
cp -p {str(self.prefilter / 'gpu_filter/pingpong_gpu')!r} "$OUT"
""",
        )
        builder_source = f"""#!/usr/bin/env python3
import os, pathlib, shutil
log = pathlib.Path({str(self.log)!r})
with log.open('a') as out: out.write('BUILDER ' + os.environ.get('SUB4_PINGPONG_TAIL_NONCE', '') + '\\n')
shutil.copyfile({str(self.ops)!r}, 'ops.bin')
mode = pathlib.Path({str(self.builder_mode)!r}).read_text().strip()
if mode == 'varying':
    os.truncate('ops.bin', 45_761_598)
elif mode == 'bad-header':
    with open('ops.bin', 'r+b') as artifact: artifact.write(b'BADCORR!')
elif mode != 'canonical':
    raise SystemExit(88)
print('emitted ops   : 12550038')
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
    ledger.write(f'1\\t{SOURCE_COMMIT}\\t908000.000\\t0.000\\t{QUBITS}\\t12550038\\t{{status}}\\t{{note}}{{suffix}}\\n'.encode('ascii'))
pathlib.Path({str(self.score)!r}).write_text('{{"score": 1149528000}}\\n')
print('classical mismatches  : 0')
print(f'phase-garbage batches : {{phase}}')
print('ancilla-garbage batches : 0')
print('avg executed Toffoli : 908000.000')
print('qubits               : {QUBITS}')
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

        executable(
            self.fakebin / "cargo",
            f"""#!/usr/bin/env python3
import pathlib, shutil, sys
args = sys.argv[1:]
if args == ['--version']:
    print('cargo 1.93.0 (synthetic component)')
    raise SystemExit(0)
target = pathlib.Path(args[args.index('--target-dir') + 1]) / 'release'
target.mkdir(parents=True, exist_ok=True)
for name in ('pingpong_filter', 'build_circuit', 'eval_circuit'):
    shutil.copy2(pathlib.Path({str(self.challenge / 'target/release')!r}) / name, target / name)
""",
        )
        executable(
            self.fakebin / "rustc",
            f"""#!/bin/sh
case "$*" in
  "--print sysroot") printf '%s\\n' {str(self.root / 'synthetic-rust-sysroot')!r} ;;
  *) printf '%s\\n' 'rustc 1.93.0 (synthetic component)' 'binary: rustc' 'host: x86_64-unknown-linux-gnu' ;;
esac
""",
        )
        executable(self.fakebin / "nvcc", "#!/bin/sh\nprintf '%s\\n' 'Cuda compilation tools, release 12.8, synthetic'\n")
        executable(self.fakebin / "g++", "#!/bin/sh\nprintf '%s\\n' 'g++ (synthetic host compiler) 13.2.0'\n")
        executable(
            self.fakebin / "cc",
            f"""#!/bin/sh
case "$1" in
  -print-prog-name=ld) printf '%s\\n' {str(self.fakebin / 'ld')!r} ;;
  --version) printf '%s\\n' 'cc (synthetic native compiler) 13.2.0' ;;
  *) exit 84 ;;
esac
""",
        )
        executable(self.fakebin / "ar", "#!/bin/sh\nprintf '%s\\n' 'GNU ar (synthetic) 2.41'\n")
        executable(self.fakebin / "ld", "#!/bin/sh\nprintf '%s\\n' 'GNU ld (synthetic) 2.41'\n")
        executable(
            self.fakebin / "rustup",
            f"""#!/usr/bin/env python3
import sys
args = sys.argv[1:]
if args == ['--version']:
    print('rustup 1.28.2 (synthetic)')
elif args == ['show', 'active-toolchain']:
    print("1.93.0-x86_64-unknown-linux-gnu (overridden by '" + str(__import__('pathlib').Path.cwd() / 'rust-toolchain') + "')")
elif args == ['which', '--toolchain', '1.93.0-x86_64-unknown-linux-gnu', 'cargo']:
    print({str(self.fakebin / 'cargo')!r})
elif args == ['which', '--toolchain', '1.93.0-x86_64-unknown-linux-gnu', 'rustc']:
    print({str(self.fakebin / 'rustc')!r})
else:
    raise SystemExit(82)
""",
        )
        executable(
            self.fakebin / "cuobjdump",
            """#!/bin/sh
case "$1" in
  --version) printf '%s\n' 'cuobjdump release 12.8, synthetic' ;;
  --list-elf) printf '%s\n' 'ELF file    1: synthetic.sm_89.cubin' ;;
  *) exit 83 ;;
esac
""",
        )

        def make_archive(path: Path, inputs: list[tuple[str, Path, int]]) -> None:
            import io
            import tarfile

            with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as archive:
                for relative, source, mode in inputs:
                    data = source.read_bytes()
                    info = tarfile.TarInfo(relative)
                    info.size = len(data)
                    info.mode = mode
                    info.uid = info.gid = info.mtime = 0
                    info.uname = info.gname = ""
                    archive.addfile(info, io.BytesIO(data))

        challenge_archive = self.root / "challenge-source.tar"
        prefilter_archive = self.root / "prefilter-source.tar"
        self.challenge_archive = challenge_archive
        self.prefilter_archive = prefilter_archive
        make_archive(
            challenge_archive,
            [
                ("Cargo.lock", self.challenge / "Cargo.lock", 0o644),
                ("Cargo.toml", self.challenge / "Cargo.toml", 0o644),
                ("rust-toolchain", self.challenge / "rust-toolchain", 0o644),
                ("src/bin/eval_circuit.rs", self.challenge / "src/bin/eval_circuit.rs", 0o644),
            ],
        )
        make_archive(
            prefilter_archive,
            [
                ("gpu_filter/build.sh", self.prefilter / "gpu_filter/build.sh", 0o755),
                ("gpu_filter/pingpong_filter.cu", self.prefilter / "gpu_filter/pingpong_filter.cu", 0o644),
            ],
        )

        self.write_p3_v3_receipt(
            raw_size=len(p3_rows),
            raw_sha256=p3_rows_sha,
        )

        git_source = f"""#!/usr/bin/env python3
import hashlib, pathlib, sys, tarfile
args = sys.argv[1:]
joined = ' '.join(args)
repo = pathlib.Path(args[args.index('-C') + 1]) if '-C' in args else pathlib.Path('.')
challenge = repo.resolve() == pathlib.Path({str(self.challenge)!r}).resolve()
archive_path = pathlib.Path({str(challenge_archive)!r} if challenge else {str(prefilter_archive)!r})
if 'rev-parse' in args and 'HEAD^{{commit}}' in args:
    print({SOURCE_COMMIT!r} if challenge else {PREFILTER_COMMIT!r})
elif 'rev-parse' in args and 'HEAD^{{tree}}' in args:
    print({SOURCE_TREE!r} if challenge else {PREFILTER_TREE!r})
elif 'rev-parse' in args and 'HEAD^' in args:
    print({SOURCE_PARENT_COMMIT!r} if challenge else {PREFILTER_COMMIT!r})
elif 'rev-parse' in args and 'HEAD^^{{tree}}' in args:
    print({SOURCE_PARENT_TREE!r} if challenge else {PREFILTER_TREE!r})
elif 'rev-parse' in args and any(item.endswith('^{{commit}}') for item in args):
    print({SOURCE_COMMIT!r} if challenge else {PREFILTER_COMMIT!r})
elif 'rev-parse' in args and any(item.endswith('^{{tree}}') for item in args):
    print({SOURCE_TREE!r} if challenge else {PREFILTER_TREE!r})
elif 'ls-tree' in args:
    selected = set(args[args.index('--') + 1:]) if '--' in args else None
    with tarfile.open(archive_path, 'r:') as opened:
        for member in opened.getmembers():
            if not member.isfile() or (selected is not None and member.name not in selected):
                continue
            data = opened.extractfile(member).read()
            object_id = hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\\0' + data).hexdigest()
            mode = '100755' if member.mode == 0o755 else '100644'
            sys.stdout.buffer.write(f'{{mode}} blob {{object_id}}\\t{{member.name}}\\0'.encode('ascii'))
elif 'archive' in args:
    sys.stdout.buffer.write(archive_path.read_bytes())
elif 'diff --name-only -z' in joined:
    sys.stdout.buffer.write(b'Cargo.lock\\0Cargo.toml\\0')
elif 'diff --cached --name-only -z' in joined:
    pass
elif 'ls-files --others --exclude-standard -z' in joined:
    sys.stdout.buffer.write(b'src/bin/pingpong_binding.rs\\0src/bin/pingpong_filter.rs\\0')
elif 'status --porcelain' in joined or 'diff --quiet' in joined:
    pass
"""
        executable(self.fakebin / "git", git_source)

        shasum_source = f"""#!/bin/sh
path=$3
case "$path" in
  */confirms/*/ops.bin)
    size=$(wc -c < "$path" | tr -d '[:space:]')
    case "$size" in
      {OPS_SIZE}) digest=d1d4b46f90a9b6084d46ca7aa4248cdcfc179e860889ed8da6899c939c14ee70 ;;
      45761598) digest=df68fd393b01606adb579b80a30941d2c55262bc1fc5b631dd509b64ac016825 ;;
      *) digest=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb ;;
    esac ;;
  *ops.bin) digest=d1d4b46f90a9b6084d46ca7aa4248cdcfc179e860889ed8da6899c939c14ee70 ;;
  *exact-7eae186-35f7f7d-nonce-1200595782693.ppfsckp2) digest=8ea3e84f92c7607636dbe9d772fbc541ff108f4509cef6234cdb6cf571db33ad ;;
  *7eae186-694-693-p3-nonces-256.txt) digest=558218012f4b52afd8a64be7f0c09aef6c85a64ee11ef1463685ce25558667df ;;
  *7eae186-694-693-nonces.txt) digest=cbc0eaa39a4369482483d03b1bf1a8db0f2b6453aa2eeccc2c839ba428253eee ;;
  *7eae186-694-693-parity.tsv) digest=80e55b3663529af8fb056eacb641c14a4df5bc249a029935e18bf5b17a41b80e ;;
  *7eae186-694-693-parity.manifest.json) digest=456056e4ab5462e2d72e39960f4be179ab680ab7cddc8cf3f6d5363b83b9f83e ;;
  *Cargo.toml) digest=2d58635bb729a3bb7e04cf1cf4ce1fda28096b98dcc23754520c645d32290b8a ;;
  *Cargo.lock) digest=a898022e584c7bba293bc5c459c7a02bcd88c498e9b2013c1498ee66df5ab7e2 ;;
  *pingpong_filter.rs) digest=081577fd1aa4df8cba97998d115b30383337724d2b11794abb460c2851658c90 ;;
  *pingpong_binding.rs) digest=641fa1c1692c6990b09e806c85924d16bba1d343d2bbeba091a5b2e2b910d922 ;;
  *rust-toolchain) digest=92b454c1ccf330de9b94242f73bc3214370fb420d5152baeec12dc82ceef9dcc ;;
  *cpu256.actual|*gpu256.actual) digest=$(/usr/bin/python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$path") ;;
  *) digest=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
esac
printf '%s  %s\\n' "$digest" "$path"
"""
        executable(self.fakebin / "shasum", shasum_source)

        # Synthetic boundary: production pins /usr/bin/git.  The copied wrapper
        # binds this explicit fake by absolute path so repository identities can
        # be exercised without forging a real SHA-1 object graph.
        wrapper_source = (self.prefilter / "hunt.sh").read_text()
        wrapper_source = wrapper_source.replace(
            "CORE_GIT=/usr/bin/git", f"CORE_GIT={self.fakebin / 'git'}", 1
        )
        wrapper_source = wrapper_source.replace(
            '"git": "/usr/bin/git"',
            f'"git": {json.dumps(str(self.fakebin / "git"))}',
            1,
        )
        wrapper_source = wrapper_source.replace(
            "HOST_MACHINE_ID_PATH=/etc/machine-id", f"HOST_MACHINE_ID_PATH={self.machine_id}", 1
        )
        wrapper_source = wrapper_source.replace(
            "PROVIDER_HARD_NACK=1", "PROVIDER_HARD_NACK=0", 1
        )
        synthetic_source_hashes = {
            "2d58635bb729a3bb7e04cf1cf4ce1fda28096b98dcc23754520c645d32290b8a": hashlib.sha256((self.challenge / "Cargo.toml").read_bytes()).hexdigest(),
            "a898022e584c7bba293bc5c459c7a02bcd88c498e9b2013c1498ee66df5ab7e2": hashlib.sha256((self.challenge / "Cargo.lock").read_bytes()).hexdigest(),
            "081577fd1aa4df8cba97998d115b30383337724d2b11794abb460c2851658c90": hashlib.sha256((self.challenge / "src/bin/pingpong_filter.rs").read_bytes()).hexdigest(),
            "641fa1c1692c6990b09e806c85924d16bba1d343d2bbeba091a5b2e2b910d922": hashlib.sha256((self.challenge / "src/bin/pingpong_binding.rs").read_bytes()).hexdigest(),
            "92b454c1ccf330de9b94242f73bc3214370fb420d5152baeec12dc82ceef9dcc": hashlib.sha256((self.challenge / "rust-toolchain").read_bytes()).hexdigest(),
            "b35314bc47a5f8eecbf60459e6c76c9b43aa034eeb9b7ec3421655d74f9e890b": self.eval_source_original_sha,
            "f9b8837c0e251b5531d3b0aa4838748fe64e16577f56ffffbf28412454917ebf": self.eval_runtime_overlay_sha,
            "94ef3c4ca8a8a7f49569a15c85b0474d0a77108aa2fd80f04f801be67d97d1b7": self.eval_runtime_overlay_identity_sha,
            OPS_SHA256: SYNTHETIC_OPS_SHA256,
            CHECKPOINT_SHA256: SYNTHETIC_CHECKPOINT_SHA256,
        }
        for production_sha, synthetic_hash in synthetic_source_hashes.items():
            wrapper_source = wrapper_source.replace(production_sha, synthetic_hash)
        wrapper_source = wrapper_source.replace(
            "P4_TEST_ONLY_SEAM=disabled", "P4_TEST_ONLY_SEAM=synthetic-harness-v1", 1
        ).replace("P4_CHUNK_MAX=8388608", "P4_CHUNK_MAX=2", 1).replace(
            "P4_ACK_TIMEOUT_SECONDS=900", "P4_ACK_TIMEOUT_SECONDS=3", 1
        )
        (self.prefilter / "hunt.sh").write_text(wrapper_source)
        (self.prefilter / "hunt.sh").chmod(0o755)

    def write_p3_v3_receipt(
        self,
        *,
        raw_size: int,
        raw_sha256: str,
        cpu_binary_size: int | None = None,
        cpu_binary_sha256: str | None = None,
        gpu_binary_size: int | None = None,
        gpu_binary_sha256: str | None = None,
    ) -> None:
        """Write an internally coherent canonical v3 qualification receipt."""
        from dataclasses import replace
        from tests import test_q1263_fd_runner as runner_contract

        runner_fixture = runner_contract.QualificationTests(methodName="runTest")
        runner_fixture.setUp()
        try:
            runner = runner_contract.runner
            authority = runner_contract.test_authority()
            p3_host = runner_contract.host(
                "a", instance="p3:qualification-instance"
            )
            capture = runner.with_expected_capture_receipt(
                replace(
                    runner_fixture.sealed_p3_result(),
                    raw_size=raw_size,
                    raw_sha256=raw_sha256,
                )
            )
            support = runner_fixture.p3_support(physical_host=p3_host)
            cpu_binary = (self.challenge / "target/release/pingpong_filter").read_bytes()
            gpu_binary = (self.prefilter / "gpu_filter/pingpong_gpu").read_bytes()
            binary_overrides = {
                "cpu": {
                    "size": len(cpu_binary) if cpu_binary_size is None else cpu_binary_size,
                    "sha256": hashlib.sha256(cpu_binary).hexdigest()
                    if cpu_binary_sha256 is None else cpu_binary_sha256,
                },
                "gpu": {
                    "size": len(gpu_binary) if gpu_binary_size is None else gpu_binary_size,
                    "sha256": hashlib.sha256(gpu_binary).hexdigest()
                    if gpu_binary_sha256 is None else gpu_binary_sha256,
                },
            }
            for name, identity in binary_overrides.items():
                support["runtime_evidence"]["binaries"][name].update(identity)
            qualification = runner_contract.gpu()
            qualification["gpu_uuid"] = p3_host.gpu_uuid
            control_cpu = support["control_cpu_capture"]
            control_gpu = support["control_gpu_capture"]
            support["progress"] = runner.build_p3_progress_document(
                authority,
                (
                    (
                        "ADMISSION_COMPLETE",
                        {"budget": support["budget_admission"]},
                    ),
                    (
                        "RUNTIME_QUALIFIED",
                        {
                            "runtime_sha256": hashlib.sha256(
                                runner.canonical_json(support["runtime_evidence"])
                            ).hexdigest(),
                            "physical_host": p3_host.document(),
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
                            "cpu_capture_receipt_sha256": capture.receipt_sha256,
                            "gpu_capture_receipt_sha256": capture.receipt_sha256,
                            "rows_sha256": capture.raw_sha256,
                        },
                    ),
                ),
            )
            document = runner.make_p3_receipt(
                authority=authority,
                cpu_capture=capture,
                gpu_capture=capture,
                gpu_qualification=qualification,
                physical_host=p3_host,
                **support,
            )
            self.p3_receipt.write_bytes(runner.canonical_json(document))
        finally:
            runner_fixture.tearDown()
        self.p3_receipt.chmod(0o600)

    def replace_wrapper_once(self, needle: str, replacement: str) -> None:
        """Install an explicit source-only seam in this synthetic wrapper copy."""
        wrapper = self.prefilter / "hunt.sh"
        source = wrapper.read_text()
        if source.count(needle) != 1:
            raise AssertionError(f"synthetic wrapper seam is not unique: {needle!r}")
        wrapper.write_text(source.replace(needle, replacement, 1))
        wrapper.chmod(0o755)

    def refresh_prefilter_archive(self, update_p3_receipt: bool = False) -> None:
        import io
        import tarfile

        inputs = (
            ("gpu_filter/build.sh", self.prefilter / "gpu_filter/build.sh", 0o755),
            ("gpu_filter/pingpong_filter.cu", self.prefilter / "gpu_filter/pingpong_filter.cu", 0o644),
        )
        with tarfile.open(self.prefilter_archive, "w", format=tarfile.GNU_FORMAT) as archive:
            for relative, source, mode in inputs:
                if not source.is_file():
                    continue
                data = source.read_bytes()
                info = tarfile.TarInfo(relative)
                info.size = len(data)
                info.mode = mode
                info.uid = info.gid = info.mtime = 0
                info.uname = info.gname = ""
                archive.addfile(info, io.BytesIO(data))
        if update_p3_receipt:
            receipt = json.loads(self.p3_receipt.read_text())
            if receipt.get("schema") == "q1263-p3-discovery-receipt-v3":
                return
            rows = []
            for relative, source, mode in inputs:
                if not source.is_file():
                    raise AssertionError("cannot qualify an incomplete synthetic prefilter tree")
                data = source.read_bytes()
                rows.append({
                    "path": relative,
                    "mode": "0500" if mode == 0o755 else "0400",
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "provenance": "exact-git-tree",
                })
            manifest = {
                "schema": "pingpong-private-source-snapshot-v2",
                "method": "exact-git-tree-plus-authorized-overlays-v2",
                "kind": "prefilter",
                "commit": PREFILTER_COMMIT,
                "tree": PREFILTER_TREE,
                "archive_sha256": hashlib.sha256(self.prefilter_archive.read_bytes()).hexdigest(),
                "overlays": {},
                "runtime_path_overlay": None,
                "file_count": len(rows),
                "total_size": sum(row["size"] for row in rows),
                "files": rows,
            }
            manifest_sha = hashlib.sha256(
                (json.dumps(manifest, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
            ).hexdigest()
            receipt["runtime_build"]["source_snapshots"]["prefilter"]["manifest_sha256"] = manifest_sha
            self.p3_receipt.write_text(json.dumps(receipt, sort_keys=True, indent=2, allow_nan=False) + "\n")
            self.p3_receipt.chmod(0o600)

    def bind_test_core_python(self, path: Path) -> None:
        self.replace_wrapper_once("CORE_PYTHON=/usr/bin/python3", f"CORE_PYTHON={path}")

    def bind_test_adoption_tr(self, path: Path) -> None:
        needle = "tracked_pgid=$(/usr/bin/tr -d '[:space:]' < \"$tracked_ready\")"
        replacement = f"tracked_pgid=$(\"{path}\" -d '[:space:]' < \"$tracked_ready\")"
        self.replace_wrapper_once(needle, replacement)

    def invocation(self, start: str = "10", count: str = "3", extra_env=None, instance: str = "test-instance"):
        env = {
            "PATH": f"{self.fakebin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "TMPDIR": str(self.tmpdir),
        }
        if extra_env:
            env.update(extra_env)
        p3_receipt_payload = self.p3_receipt.read_bytes()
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
                "--p3-receipt",
                str(self.p3_receipt),
                "--p3-receipt-sha256",
                hashlib.sha256(p3_receipt_payload).hexdigest(),
                "--p3-receipt-size",
                str(len(p3_receipt_payload)),
                "--progress-dir",
                str(self.progress),
                "--rustup", str(self.fakebin / "rustup"),
                "--cargo-home", str(self.cargo_home),
                "--rustup-home", str(self.rustup_home),
                "--nvcc", str(self.fakebin / "nvcc"),
                "--cuobjdump", str(self.fakebin / "cuobjdump"),
                "--host-compiler", str(self.fakebin / "g++"),
                "--cc", str(self.fakebin / "cc"),
                "--ar", str(self.fakebin / "ar"),
                "--provider",
                "runpod",
                "--instance",
                instance,
                "--spend-cap-usd",
                "0",
                "--receipt",
            str(self.receipt),
        ]
        return command, env

    def start_ack_controller(self):
        stop = threading.Event()

        def controller() -> None:
            acknowledged = set()
            while not stop.is_set():
                manifest = self.progress / "manifest.json"
                chunks = self.progress / "chunks"
                acks = self.progress / "acks"
                if manifest.is_file() and chunks.is_dir() and acks.is_dir():
                    manifest_sha = hashlib.sha256(manifest.read_bytes()).hexdigest()
                    for chunk in sorted(chunks.glob("[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9].json")):
                        index = int(chunk.stem)
                        if index in acknowledged:
                            continue
                        receipt_sha = hashlib.sha256(chunk.read_bytes()).hexdigest()
                        ack = acks / f"{index:012d}.ack.json"
                        document = {
                            "schema": "pingpong-p4-controller-ack-v1",
                            "manifest_sha256": manifest_sha,
                            "chunk_index": index,
                            "chunk_receipt_sha256": receipt_sha,
                            "decision": "CONTINUE",
                            "retrieval": "RETRIEVED_AND_VERIFIED",
                            "controller": "synthetic-upload-watcher",
                            "submit": "CLOSED",
                        }
                        payload = (json.dumps(document, sort_keys=True, indent=2) + "\n").encode("ascii")
                        stage = self.root / f".ack-{index}-{threading.get_ident()}.tmp"
                        try:
                            with stage.open("xb") as output:
                                os.fchmod(output.fileno(), 0o600)
                                output.write(payload)
                                output.flush()
                                os.fsync(output.fileno())
                            try:
                                os.link(stage, ack)
                            except FileExistsError:
                                pass
                        finally:
                            stage.unlink(missing_ok=True)
                        acknowledged.add(index)
                stop.wait(0.01)

        thread = threading.Thread(target=controller, name="synthetic-p4-ack-controller", daemon=True)
        thread.start()
        return stop, thread

    def run(
        self,
        start: str = "10",
        count: str = "3",
        extra_env=None,
        auto_ack: bool = True,
        instance: str = "test-instance",
        timeout: float | None = None,
    ):
        command, env = self.invocation(start, count, extra_env, instance)
        controller = self.start_ack_controller() if auto_ack else None
        try:
            return subprocess.run(
                command,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
            )
        finally:
            if controller is not None:
                stop, thread = controller
                stop.set()
                thread.join(timeout=2)

    def qualify_invocation(self, extra_env=None):
        env = {
            "PATH": f"{self.fakebin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "TMPDIR": str(self.tmpdir),
        }
        if extra_env:
            env.update(extra_env)
        command = [
            "bash",
            str(self.prefilter / "hunt.sh"),
            "--repo", str(self.challenge),
            "--ops-bin", str(self.ops),
            "--checkpoint", str(self.checkpoint),
            "--qualify-only",
            "--rustup", str(self.fakebin / "rustup"),
            "--cargo-home", str(self.cargo_home),
            "--rustup-home", str(self.rustup_home),
            "--nvcc", str(self.fakebin / "nvcc"),
            "--cuobjdump", str(self.fakebin / "cuobjdump"),
            "--host-compiler", str(self.fakebin / "g++"),
            "--cc", str(self.fakebin / "cc"),
            "--ar", str(self.fakebin / "ar"),
            "--provider", "runpod",
            "--instance", "test-instance",
            "--spend-cap-usd", "0",
            "--receipt", str(self.receipt),
        ]
        return command, env

    def run_qualify(self, extra_env=None):
        command, env = self.qualify_invocation(extra_env)
        return subprocess.run(
            command,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )


class HuntArgumentTests(unittest.TestCase):
    def test_provider_entrypoint_is_hard_nacked_before_workspace_or_lock_creation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-provider-hard-nack-") as temporary:
            directory = Path(temporary)
            challenge = directory / "challenge"
            cargo_home = directory / "cargo-home"
            rustup_home = directory / "rustup-home"
            tmpdir = directory / "tmp"
            for path in (challenge, cargo_home, rustup_home, tmpdir):
                path.mkdir()
            ops = directory / "ops.bin"
            checkpoint = directory / "checkpoint.ppfsckp2"
            ops.write_bytes(b"synthetic ops")
            checkpoint.write_bytes(b"synthetic checkpoint")
            receipt = directory / "receipt.json"
            result = subprocess.run(
                [
                    "/bin/bash", str(HUNT),
                    "--repo", str(challenge), "--ops-bin", str(ops),
                    "--checkpoint", str(checkpoint), "--qualify-only",
                    "--rustup", "/usr/bin/true", "--cargo-home", str(cargo_home),
                    "--rustup-home", str(rustup_home), "--nvcc", "/usr/bin/true",
                    "--cuobjdump", "/usr/bin/true", "--host-compiler", "/usr/bin/true",
                    "--cc", "/usr/bin/true", "--ar", "/usr/bin/true",
                    "--provider", "runpod", "--instance", "blocked-provider-instance",
                    "--spend-cap-usd", "0", "--receipt", str(receipt),
                ],
                env={"PATH": "/bin:/usr/bin", "TMPDIR": str(tmpdir)},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("HARD_NACK_PROVIDER", result.stderr)
            self.assertIn("runtime/input FD binding and validator-output sealing", result.stderr)
            self.assertFalse(receipt.exists())
            self.assertEqual(list(tmpdir.glob("pingpong-hunt.*")), [])

    def test_ack_wait_tolerates_atomic_hardlink_publication_settling(self) -> None:
        source = HUNT.read_text()
        match = re.search(r"ACK_WAIT_CODE='\n(.*?)\n'\n\nverify_progress_lock", source, re.DOTALL)
        self.assertIsNotNone(match)
        with tempfile.TemporaryDirectory(prefix="hunt-ack-settle-") as temporary:
            progress = Path(temporary)
            acks = progress / "acks"
            acks.mkdir()
            manifest_sha = "a" * 64
            receipt_sha = "b" * 64
            document = {
                "schema": "pingpong-p4-controller-ack-v1",
                "manifest_sha256": manifest_sha,
                "chunk_index": 0,
                "chunk_receipt_sha256": receipt_sha,
                "decision": "CONTINUE",
                "retrieval": "RETRIEVED_AND_VERIFIED",
                "controller": "synthetic-upload-watcher",
                "submit": "CLOSED",
            }
            stage = progress / ".ack-stage"
            final = acks / "000000000000.ack.json"
            stage.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n")
            stage.chmod(0o600)
            os.link(stage, final)
            process = subprocess.Popen(
                ["/usr/bin/python3", "-I", "-c", match.group(1), str(progress), manifest_sha, "0", receipt_sha, "2"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.addCleanup(reap_process, process)
            time.sleep(0.2)
            stage.unlink()
            stdout, stderr = process.communicate(timeout=3)
            self.assertEqual(process.returncode, 0, stdout + stderr)

    def test_postrun_sampler_matches_the_sealed_shake256_known_answer(self) -> None:
        source = HUNT.read_text()
        match = re.search(r"P4_SAMPLE_CODE='\n(.*?)\n'\nrun_tracked", source, re.DOTALL)
        self.assertIsNotNone(match)
        with tempfile.TemporaryDirectory(prefix="hunt-postrun-kat-") as temporary:
            directory = Path(temporary)
            seed = directory / "seed.txt"
            nonces = directory / "nonces.txt"
            result = subprocess.run(
                [
                    "/usr/bin/python3", "-I", "-c", match.group(1),
                    "0" * 64, SOURCE_COMMIT, SOURCE_TREE,
                    OPS_SHA256,
                    CHECKPOINT_SHA256,
                    "75477988409344", "100000000", "64", str(seed), str(nonces),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(
                hashlib.sha256(seed.read_bytes()).hexdigest(),
                "e53d4a7a3296527bafdd56bd25b68b36c3b79cc87a5ef01ce446ff2118bd1d81",
            )
            self.assertEqual(
                hashlib.sha256(nonces.read_bytes()).hexdigest(),
                "f65554647711a2049d0a108a227208b2fb2892312c545088baf196610bb802d5",
            )
            values = [int(item) for item in nonces.read_text().splitlines()]
            self.assertEqual(len(values), 64)
            self.assertEqual(values, sorted(set(values)))
            self.assertTrue(all(75_477_988_409_344 <= value < 75_478_088_409_344 for value in values))

    def test_mode_specific_spend_caps_and_canonical_decimal_are_enforced_early(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-spend-guards-") as temporary:
            directory = Path(temporary)
            common = [
                "bash", str(HUNT),
                "--repo", str(directory / "challenge"),
                "--ops-bin", str(directory / "ops.bin"),
                "--checkpoint", str(directory / "exact.ckp"),
                "--provider", "runpod", "--instance", "test-instance",
                "--receipt", str(directory / "receipt.json"),
            ]
            cases = (
                (common + ["--qualify-only", "--spend-cap-usd", "5.01"], "P3 spend"),
                (
                    common
                    + [
                        "--from", "75477988409344", "--count", "100000000",
                        "--p3-receipt", str(directory / "p3.json"),
                        "--p3-receipt-sha256", "a" * 64,
                        "--p3-receipt-size", "1",
                        "--progress-dir", str(directory),
                        "--spend-cap-usd", "25.01",
                    ],
                    "P4 spend",
                ),
                (common + ["--qualify-only", "--spend-cap-usd", "01"], "canonical decimal"),
                (common + ["--qualify-only", "--spend-cap-usd", "1.20"], "canonical decimal"),
            )
            for command, diagnostic in cases:
                with self.subTest(diagnostic=diagnostic):
                    result = subprocess.run(
                        command,
                        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertNotIn("does not exist", result.stderr)

    def test_production_p4_requires_the_exact_pilot_lease_and_progress_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p4-lease-") as temporary:
            directory = Path(temporary)
            common = [
                "/bin/bash", str(HUNT),
                "--repo", str(directory / "challenge"),
                "--ops-bin", str(directory / "ops.bin"),
                "--checkpoint", str(directory / "exact.ckp"),
                "--p3-receipt", str(directory / "p3.json"),
                "--p3-receipt-sha256", "a" * 64,
                "--p3-receipt-size", "1",
                "--progress-dir", str(directory),
                "--provider", "runpod", "--instance", "p4-instance",
                "--spend-cap-usd", "0", "--receipt", str(directory / "receipt.json"),
            ]
            cases = (
                (common + ["--from", "75477988409343", "--count", "100000000"], "--from must be exactly 75477988409344"),
                (common + ["--from", "75477988409344", "--count", "99999999"], "--count must be exactly 100000000"),
            )
            for command, diagnostic in cases:
                with self.subTest(diagnostic=diagnostic):
                    result = subprocess.run(command, env={"PATH": "/bin:/usr/bin"}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertNotIn("does not exist", result.stderr)

            missing_progress = [item for item in common if item not in ("--progress-dir", str(directory))]
            missing_progress += ["--from", "75477988409344", "--count", "100000000"]
            result = subprocess.run(missing_progress, env={"PATH": "/bin:/usr/bin"}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("requires --progress-dir", result.stderr)

            challenge = directory / "challenge"
            progress = directory / "progress"
            alias = directory / "progress-alias"
            challenge.mkdir()
            progress.mkdir(mode=0o700)
            alias.symlink_to(progress, target_is_directory=True)
            for name in ("ops.bin", "exact.ckp", "p3.json"):
                (directory / name).write_bytes(b"synthetic")
            aliased_receipt = [
                "/bin/bash", str(HUNT),
                "--repo", str(challenge), "--ops-bin", str(directory / "ops.bin"),
                "--checkpoint", str(directory / "exact.ckp"),
                "--from", "75477988409344", "--count", "100000000",
                "--p3-receipt", str(directory / "p3.json"),
                "--p3-receipt-sha256", hashlib.sha256(b"synthetic").hexdigest(),
                "--p3-receipt-size", str(len(b"synthetic")),
                "--progress-dir", str(progress),
                "--rustup", "/usr/bin/true", "--cargo-home", str(directory),
                "--rustup-home", str(directory), "--nvcc", "/usr/bin/true",
                "--cuobjdump", "/usr/bin/true", "--host-compiler", "/usr/bin/true",
                "--cc", "/usr/bin/true", "--ar", "/usr/bin/true",
                "--provider", "runpod", "--instance", "p4-instance",
                "--spend-cap-usd", "0", "--receipt", str(alias / "receipt.json"),
            ]
            result = subprocess.run(aliased_receipt, env={"PATH": "/bin:/usr/bin"}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("final receipt must be outside --progress-dir", result.stderr)

    def test_production_progress_manifest_predeclares_the_exact_twelve_chunks(self) -> None:
        source = HUNT.read_text()
        match = re.search(r"PROGRESS_RESUME_CODE='\n(.*?)\n'\n\nSCREEN_VALIDATOR", source, re.DOTALL)
        self.assertIsNotNone(match)
        with tempfile.TemporaryDirectory(prefix="hunt-p4-plan-") as temporary:
            root = Path(temporary)
            directory = root / "progress"
            outputs = root / "outputs"
            directory.mkdir(mode=0o700)
            outputs.mkdir(mode=0o700)
            lock = directory / ".controller.lock"
            lock.touch(mode=0o600)
            lock.chmod(0o600)
            info = lock.stat()
            result = subprocess.run(
                [
                    "/usr/bin/python3", "-I", "-c", match.group(1),
                    str(directory), f"{info.st_dev}:{info.st_ino}",
                    str(outputs / "state.json"), str(outputs / "survivors.txt"), str(outputs / "instances.json"),
                    SOURCE_COMMIT, SOURCE_TREE, SOURCE_PARENT_COMMIT, SOURCE_PARENT_TREE,
                    str(CANDIDATE_NONCE), AUTHORITY_NAMESPACE, OPS_NAME, CHECKPOINT_NAME,
                    PREFILTER_COMMIT, PREFILTER_TREE,
                    "a" * 64, "b" * 64, "c" * 64, "qualification-instance",
                    "GPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "d" * 64, "e" * 64,
                    "f" * 64, "0" * 64, "25", "75477988409344", "100000000", "8388608",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            manifest = json.loads((directory / "manifest.json").read_text())
            chunks = manifest["chunking"]["chunks"]
            self.assertEqual(len(chunks), 12)
            self.assertTrue(all(chunk["count"] <= 2**23 for chunk in chunks))
            self.assertEqual(chunks[0], {"index": 0, "from": 75477988409344, "count": 8388608, "to_exclusive": 75477996797952, "to_inclusive": 75477996797951})
            self.assertEqual(chunks[-1], {"index": 11, "from": 75478080684032, "count": 7725312, "to_exclusive": 75478088409344, "to_inclusive": 75478088409343})

    def test_empty_progress_resume_rejects_canonical_json_bool_integer_aliases(self) -> None:
        source = HUNT.read_text()
        match = re.search(r"PROGRESS_RESUME_CODE='\n(.*?)\n'\n\nSCREEN_VALIDATOR", source, re.DOTALL)
        self.assertIsNotNone(match)
        with tempfile.TemporaryDirectory(prefix="hunt-p4-manifest-type-alias-") as temporary:
            root = Path(temporary)
            progress = root / "progress"
            outputs = root / "outputs"
            progress.mkdir(mode=0o700)
            outputs.mkdir(mode=0o700)
            lock = progress / ".controller.lock"
            lock.touch(mode=0o600)
            lock.chmod(0o600)

            def invoke(label: str) -> subprocess.CompletedProcess[str]:
                info = lock.stat()
                return subprocess.run(
                    [
                        "/usr/bin/python3", "-I", "-c", match.group(1),
                        str(progress), f"{info.st_dev}:{info.st_ino}",
                        str(outputs / f"state-{label}.json"),
                        str(outputs / f"survivors-{label}.txt"),
                        str(outputs / f"instances-{label}.json"),
                        SOURCE_COMMIT, SOURCE_TREE, SOURCE_PARENT_COMMIT, SOURCE_PARENT_TREE,
                        str(CANDIDATE_NONCE), AUTHORITY_NAMESPACE, OPS_NAME, CHECKPOINT_NAME,
                        PREFILTER_COMMIT, PREFILTER_TREE,
                        "a" * 64, "b" * 64, "c" * 64, "qualification-instance",
                        "GPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "d" * 64, "e" * 64,
                        "f" * 64, "0" * 64, "25", "75477988409344", "100000000", "8388608",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )

            initialized = invoke("initial")
            self.assertEqual(initialized.returncode, 0, initialized.stdout + initialized.stderr)
            manifest_path = progress / "manifest.json"
            manifest = json.loads(manifest_path.read_text())
            self.assertIs(manifest["ack_required_before_next_chunk"], True)
            manifest["ack_required_before_next_chunk"] = 1
            manifest_path.write_text(
                json.dumps(manifest, sort_keys=True, indent=2, allow_nan=False) + "\n"
            )
            manifest_path.chmod(0o600)
            rejected = invoke("boolean-aliased")
            self.assertEqual(rejected.returncode, 2, rejected.stdout + rejected.stderr)
            self.assertFalse((outputs / "state-boolean-aliased.json").exists())

    def test_p3_population_is_reproducible_unique_u48_and_contains_exact_32(self) -> None:
        existing = [
            int(item)
            for item in (ROOT / "tests/fixtures/7eae186-694-693-nonces.txt").read_text().splitlines()
        ]
        population = [int(item) for item in P3_NONCES.read_text().splitlines()]
        reproduced = list(existing)
        # Deterministic extra population: seed 0x123456789abc, step
        # 0x19e3779b97f5 modulo 2^48; retain the first 224 new values.
        for index in range(10_000):
            nonce = (0x123456789ABC + index * 0x19E3779B97F5) & ((1 << 48) - 1)
            if nonce not in reproduced:
                reproduced.append(nonce)
            if len(reproduced) == 256:
                break
        self.assertEqual(population, reproduced)
        self.assertEqual(len(population), 256)
        self.assertEqual(len(set(population)), 256)
        self.assertTrue(all(0 <= nonce < 1 << 48 for nonce in population))
        self.assertEqual(hashlib.sha256(P3_NONCES.read_bytes()).hexdigest(), P3_NONCES_SHA256)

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
                    "--spend-cap-usd",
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
                    "--spend-cap-usd", "0",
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
                "--p3-receipt", str(directory / "p3-receipt.json"),
                "--provider", "runpod", "--instance", "test-instance",
                "--spend-cap-usd", "0", "--receipt", str(directory / "receipt.json"),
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
            self.assertIn("inherited loader, Python, Git, Bash, circuit", knob.stderr)
            self.assertIn("SUB4_PP_R1", knob.stderr)
            self.assertNotIn("does not exist", knob.stderr)

    def test_fixed_early_helpers_ignore_inherited_path_collisions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-core-path-collision-") as temporary:
            directory = Path(temporary)
            fake_bin = directory / "bin"
            fake_bin.mkdir()
            markers = []
            for name in ("python3", "git", "sed", "grep"):
                marker = directory / f"{name}-called"
                markers.append(marker)
                executable(fake_bin / name, f"#!/bin/sh\n: > {str(marker)!r}\nexit 99\n")
            result = subprocess.run(
                [
                    "/bin/bash", str(HUNT),
                    "--repo", str(directory / "challenge"),
                    "--ops-bin", str(directory / "ops.bin"),
                    "--checkpoint", str(directory / "exact.ckp"),
                    "--from", str(MAX_NONCE), "--count", "2",
                    "--provider", "runpod", "--instance", "test-instance",
                    "--spend-cap-usd", "0", "--receipt", str(directory / "receipt.json"),
                ],
                env={"PATH": f"{fake_bin}:/usr/bin:/bin"},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("48-bit", result.stderr)
            self.assertFalse(any(marker.exists() for marker in markers))

    def test_clean_launch_marker_cannot_retain_unreviewed_environment(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-clean-marker-") as temporary:
            directory = Path(temporary)
            base = [
                "/bin/bash", str(HUNT),
                "--repo", str(directory / "challenge"),
                "--ops-bin", str(directory / "ops.bin"),
                "--checkpoint", str(directory / "exact.ckp"),
                "--qualify-only", "--provider", "runpod", "--instance", "test-instance",
                "--spend-cap-usd", "0", "--receipt", str(directory / "receipt.json"),
            ]
            forged = subprocess.run(
                base,
                env={
                    "PATH": "/bin:/usr/bin",
                    "PINGPONG_CLEAN_LAUNCH": "v1",
                    "UNREVIEWED_UTILITY_CONTROL": "yes",
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(forged.returncode, 2, forged.stdout + forged.stderr)
            self.assertIn("clean-launch marker retained", forged.stderr)

            bash_control = subprocess.run(
                base,
                env={"PATH": "/bin:/usr/bin", "PROMPT_COMMAND": "forged"},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(bash_control.returncode, 2, bash_control.stdout + bash_control.stderr)
            self.assertIn("inherited loader, Python, Git, Bash", bash_control.stderr)
            self.assertIn("PROMPT_COMMAND", bash_control.stderr)

            marker = directory / "bash-env-called"
            bash_env = directory / "bash-env"
            bash_env.write_text(f": > {str(marker)!r}\n")
            clean = subprocess.run(
                [
                    "/usr/bin/env", "-i", "PATH=/bin:/usr/bin",
                    "/bin/bash", "--noprofile", "--norc", str(HUNT),
                    "--repo", str(directory / "challenge"),
                    "--ops-bin", str(directory / "ops.bin"),
                    "--checkpoint", str(directory / "exact.ckp"),
                    "--from", str(MAX_NONCE), "--count", "2",
                    "--provider", "runpod", "--instance", "test-instance",
                    "--spend-cap-usd", "0", "--receipt", str(directory / "receipt.json"),
                ],
                env={"PATH": "/bin:/usr/bin", "BASH_ENV": str(bash_env)},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(clean.returncode, 2, clean.stdout + clean.stderr)
            self.assertIn("48-bit", clean.stderr)
            self.assertFalse(marker.exists())


class HuntExecutionTests(unittest.TestCase):
    def test_qualify_only_runs_exact_256_parity_without_screen_or_range(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p3-qualify-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.ledger.unlink()
            harness.score.mkdir()
            result = harness.run_qualify()
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            receipt = json.loads(harness.receipt.read_text())
            self.assertEqual(receipt["schema"], "pingpong-hunt-p3-receipt-v2")
            self.assertEqual(receipt["terminal"], "P3_DEVICE_PARITY_QUALIFIED")
            self.assertEqual(receipt["decision"], "ADMIT_P4")
            self.assertIsNone(receipt["range"])
            self.assertFalse(receipt["screen_performed"])
            self.assertFalse(receipt["qualification_is_validator"])
            self.assertEqual(
                receipt["evidence_classification"],
                "discovery_only_local_diagnostic",
            )
            self.assertFalse(receipt["candidate_admission_authority"])
            self.assertTrue(receipt["official_untouched_9024_replay_required"])
            self.assertTrue(receipt["independent_reproduction_required"])
            self.assertEqual(
                receipt["physical_host"]["gpu_uuid"],
                "GPU-11111111-2222-3333-4444-555555555555",
            )
            self.assertEqual(receipt["parity_population"]["count"], 256)
            self.assertEqual(receipt["parity_population"]["sha256"], P3_NONCES_SHA256)
            self.assertEqual(
                receipt["parity_population"]["cpu_rows_sha256"],
                receipt["parity_population"]["gpu_rows_sha256"],
            )
            self.assertEqual(receipt["ops"]["size"], OPS_SIZE)
            self.assertEqual(receipt["ops"]["size"], harness.ops.stat().st_size)

            wrapper = (harness.prefilter / "hunt.sh").read_text()
            self.assertNotIn("P3_VERIFY_CODE=", wrapper)
            calls = harness.log.read_text().splitlines()
            self.assertTrue(any(line.startswith("GPU ") and " --selftest" in line for line in calls))
            self.assertFalse(any(line.startswith("GPU ") and " --screen" in line for line in calls))
            self.assertFalse(any(line.startswith(("BUILDER ", "EVALUATOR ")) for line in calls))
            self.assertTrue(harness.score.is_dir())

    def test_qualify_uses_bound_nvcc_not_inherited_path_collision(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-nvcc-path-collision-") as temporary:
            directory = Path(temporary)
            harness = SyntheticHunt(directory)
            collision_bin = directory / "collision-bin"
            collision_bin.mkdir()
            marker = directory / "path-nvcc-called"
            executable(
                collision_bin / "nvcc",
                f"#!/bin/sh\n: > {str(marker)!r}\nexit 99\n",
            )
            command, env = harness.qualify_invocation()
            env["PATH"] = f"{collision_bin}:{harness.fakebin}:/usr/bin:/bin"
            result = subprocess.run(
                command,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse(marker.exists())
            receipt = json.loads(harness.receipt.read_text())
            self.assertEqual(
                receipt["runtime_build"]["toolchains"]["nvcc"]["logical_path"],
                str(harness.fakebin / "nvcc"),
            )

    def test_normal_hunt_requires_a_verified_p3_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p3-required-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            command, env = harness.invocation(start="10", count="1")
            p3_index = command.index("--p3-receipt")
            del command[p3_index:p3_index + 2]
            result = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("--p3-receipt", result.stderr)
            self.assertFalse(harness.receipt.exists())

    def test_normal_hunt_requires_canonical_predeclared_p3_receipt_identity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p3-v3-identity-args-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            command, env = harness.invocation(start="10", count="1")
            payload = harness.p3_receipt.read_bytes()
            digest = hashlib.sha256(payload).hexdigest()
            size = str(len(payload))

            def without(option: str) -> list[str]:
                modified = list(command)
                index = modified.index(option)
                del modified[index:index + 2]
                return modified

            missing_sha = subprocess.run(
                without("--p3-receipt-sha256"),
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            self.assertEqual(missing_sha.returncode, 2, missing_sha.stdout + missing_sha.stderr)
            self.assertIn("--p3-receipt-sha256", missing_sha.stderr)

            missing_size = subprocess.run(
                without("--p3-receipt-size"),
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            self.assertEqual(missing_size.returncode, 2, missing_size.stdout + missing_size.stderr)
            self.assertIn("--p3-receipt-size", missing_size.stderr)

            for label, supplied_sha, supplied_size in (
                ("uppercase", digest.upper(), size),
                ("nonminimal-size", digest, "0" + size),
            ):
                with self.subTest(label=label):
                    malformed = list(command)
                    malformed[malformed.index("--p3-receipt-sha256") + 1] = supplied_sha
                    malformed[malformed.index("--p3-receipt-size") + 1] = supplied_size
                    result = subprocess.run(
                        malformed,
                        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    )
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertIn("P3 receipt", result.stderr)
                    self.assertFalse(harness.log.exists())

            qualify, qualify_env = harness.qualify_invocation()
            rejected_qualify = subprocess.run(
                qualify + ["--p3-receipt-sha256", digest, "--p3-receipt-size", size],
                env=qualify_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            self.assertEqual(
                rejected_qualify.returncode,
                2,
                rejected_qualify.stdout + rejected_qualify.stderr,
            )
            self.assertIn("--qualify-only accepts no", rejected_qualify.stderr)

    def test_p4_v3_source_replacement_during_custody_capture_fails_before_screen(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p3-v3-integrated-race-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            ready = harness.root / "custody-copy.ready"
            release = harness.root / "custody-copy.release"
            pause = (
                "        os.fsync(out_fd)\n"
                f"        open({json.dumps(str(ready))}, \"x\").close()\n"
                "        import time\n"
                f"        while not os.path.exists({json.dumps(str(release))}): time.sleep(0.01)\n"
            )
            harness.replace_wrapper_once("        os.fsync(out_fd)\n", pause)
            command, env = harness.invocation(start="10", count="1")
            process = subprocess.Popen(
                command,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 15
                while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                if not ready.exists():
                    stdout, stderr = process.communicate(timeout=5)
                    self.assertTrue(
                        ready.exists(),
                        "wrapper never entered P4 custody-copy race window\n" + stdout + stderr,
                    )
                payload = harness.p3_receipt.read_bytes()
                replacement = harness.root / "same-bytes-new-inode.json"
                replacement.write_bytes(payload)
                replacement.chmod(0o600)
                os.replace(replacement, harness.p3_receipt)
                release.write_text("release\n")
                stdout, stderr = process.communicate(timeout=15)
            finally:
                if process.poll() is None:
                    release.write_text("release\n")
                    process.kill()
                    process.communicate(timeout=5)
            self.assertEqual(process.returncode, 2, stdout + stderr)
            self.assertIn("failed local inode custody capture", stderr)
            calls = harness.log.read_text().splitlines() if harness.log.exists() else []
            self.assertFalse(any(line.startswith("GPU ") and " --screen" in line for line in calls))
            self.assertFalse(harness.receipt.exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "FIFO open behavior requires Linux")
    def test_p4_v3_regular_to_fifo_swap_before_custody_open_is_bounded_and_pre_screen(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p3-v3-fifo-open-race-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            ready = harness.root / "p3-source-open.ready"
            release = harness.root / "p3-source-open.release"
            wrapper = harness.prefilter / "hunt.sh"
            source = wrapper.read_text()
            match = re.search(
                r"P4_P3_RECEIPT_BIND_CODE='\n(.*?)\n'\nP4_BIND_ATTESTATION_CODE=",
                source,
                re.DOTALL,
            )
            self.assertIsNotNone(match, "missing dedicated P4 local custody binder")
            bind_code = match.group(1)
            open_match = re.search(
                r"(?m)^(?P<indent> +)descriptor = os\.open\(path, flags\)$",
                bind_code,
            )
            self.assertIsNotNone(open_match, "missing P4 source open boundary")
            indent = open_match.group("indent")
            pause = (
                f'{indent}open({json.dumps(str(ready))}, "x").close()\n'
                f"{indent}import time\n"
                f"{indent}while not os.path.exists({json.dumps(str(release))}): time.sleep(0.01)\n"
            )
            bind_code = (
                bind_code[:open_match.start()]
                + pause
                + bind_code[open_match.start():]
            )
            wrapper.write_text(source[:match.start(1)] + bind_code + source[match.end(1):])
            wrapper.chmod(0o755)

            command, env = harness.invocation(start="10", count="1")
            process = subprocess.Popen(
                command,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 15
                while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                if not ready.exists():
                    stdout, stderr = process.communicate(timeout=5)
                    self.fail("wrapper never reached the P4 source open boundary\n" + stdout + stderr)
                held = harness.root / "held-p3-receipt.json"
                os.replace(harness.p3_receipt, held)
                os.mkfifo(harness.p3_receipt, 0o600)
                harness.p3_receipt.chmod(0o600)
                release.write_text("release\n")
                try:
                    stdout, stderr = process.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    writer = os.open(harness.p3_receipt, os.O_WRONLY | os.O_NONBLOCK)
                    os.close(writer)
                    stdout, stderr = process.communicate(timeout=5)
                    self.fail("P4 custody source open blocked on a swapped FIFO\n" + stdout + stderr)
            finally:
                if process.poll() is None:
                    release.write_text("release\n")
                    try:
                        writer = os.open(harness.p3_receipt, os.O_WRONLY | os.O_NONBLOCK)
                    except OSError:
                        writer = -1
                    if writer >= 0:
                        os.close(writer)
                    process.terminate()
                    process.communicate(timeout=5)
            self.assertEqual(process.returncode, 2, stdout + stderr)
            self.assertIn("failed local inode custody capture", stderr)
            calls = harness.log.read_text().splitlines() if harness.log.exists() else []
            self.assertFalse(any(line.startswith("GPU ") and " --screen" in line for line in calls))
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(list(harness.root.rglob("p3-v3.receipt.json")), [])

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed P4 receipt consumer requires Linux")
    def test_p3_receipt_rejects_unknown_noncanonical_and_nested_binding_drift(self) -> None:
        mutations = {
            "unknown_key": lambda document: document.__setitem__("unexpected", True),
            "bool_count": lambda document: document["parity"]["population"].__setitem__("count", True),
            "device_arch": lambda document: document["gpu_qualification"].__setitem__("architecture", "sm_80"),
            "sass_arch": lambda document: document["runtime"].__setitem__("sass_architectures", ["sm_80"]),
            "binary_sha": lambda document: document["runtime"]["binaries"]["cpu"].__setitem__("sha256", "bad"),
            "decision": lambda document: document.__setitem__("decision", "HOLD"),
            "validator_claim": lambda document: document.__setitem__("is_validator", True),
            "control_disagreement": lambda document: document["control"]["gpu_capture"]["raw"].__setitem__("sha256", "b" * 64),
            "same_p4_instance": lambda document: document["physical_host"].__setitem__("provider_instance", "runpod:test-instance"),
            "p3_overspend": lambda document: document["budget"].__setitem__("spent_usd", "500"),
            "nonexact_gpu_name": lambda document: document["gpu_qualification"].__setitem__("name", "NVIDIA GeForce RTX 4090 Ti"),
            "wrong_sm_count": lambda document: document["gpu_qualification"].__setitem__("sms", 127),
            "deadline_before_now": lambda document: document["budget"].__setitem__("deadline_epoch", 999),
            "zurich_timezone_drift": lambda document: document["budget"].__setitem__("calendar_timezone", "UTC"),
            "calendar_date_drift": lambda document: document["budget"].__setitem__("calendar_date", "1970-01-02"),
            "effective_end_drift": lambda document: document["budget"].__setitem__("effective_end_epoch", 1199),
            "authority_source_drift": lambda document: document["authority"]["source"].__setitem__("commit", "b" * 40),
            "physical_host_unknown": lambda document: document["physical_host"].__setitem__("unreviewed", True),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix="hunt-p3-strict-red-") as temporary:
                harness = SyntheticHunt(Path(temporary))
                document = json.loads(harness.p3_receipt.read_text())
                mutate(document)
                harness.p3_receipt.write_bytes(
                    (json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
                )
                harness.p3_receipt.chmod(0o600)
                result = harness.run(start="10", count="1")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("HARD_NACK_P4_P3_BIND", result.stderr)
                calls = harness.log.read_text().splitlines() if harness.log.exists() else []
                self.assertFalse(any(line.startswith("GPU ") and " --screen" in line for line in calls))
                self.assertFalse(harness.receipt.exists())

        with tempfile.TemporaryDirectory(prefix="hunt-p3-canonical-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            document = json.loads(harness.p3_receipt.read_text())
            harness.p3_receipt.write_text(json.dumps(document, sort_keys=True) + "\n")
            harness.p3_receipt.chmod(0o600)
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("HARD_NACK_P4_P3_BIND", result.stderr)

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed P4 receipt consumer requires Linux")
    def test_different_labels_cannot_reuse_the_same_physical_p3_host(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p3-same-physical-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            from tests import test_q1263_fd_runner as runner_contract

            machine_id = harness.machine_id.read_text().strip().lower()
            hostname = os.uname().nodename
            current = runner_contract.runner.PhysicalHost(
                provider_instance="vast:spoofed-different-p3-label",
                gpu_uuid="GPU-11111111-2222-3333-4444-555555555555",
                machine_id_sha256=hashlib.sha256(b"Q1263-machine-id-v1\0" + machine_id.encode("ascii")).hexdigest(),
                host_fingerprint_sha256=hashlib.sha256(b"Q1263-physical-host-v1\0" + machine_id.encode("ascii") + b"\0" + hostname.encode("ascii")).hexdigest(),
            )
            fixture = runner_contract.QualificationTests(methodName="runTest")
            fixture.setUp()
            try:
                document = fixture.valid_p3_receipt(current)
                harness.p3_receipt.write_bytes(runner_contract.runner.canonical_json(document))
            finally:
                fixture.tearDown()
            harness.p3_receipt.chmod(0o600)
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("HARD_NACK_P4_P3_BIND", result.stderr)
            calls = harness.log.read_text().splitlines() if harness.log.exists() else []
            self.assertFalse(any(line.startswith("GPU ") and " --screen" in line for line in calls))
            self.assertFalse(harness.receipt.exists())

    def test_machine_identity_requires_canonical_nonplaceholder_bytes(self) -> None:
        invalid_values = {
            "leading_space": b" 11111111111111111111111111111111\n",
            "extra_newline": b"11111111111111111111111111111111\n\n",
            "all_zero": b"00000000000000000000000000000000\n",
            "all_f": b"ffffffffffffffffffffffffffffffff\n",
        }
        for label, value in invalid_values.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix="hunt-machine-id-red-") as temporary:
                harness = SyntheticHunt(Path(temporary))
                harness.machine_id.write_bytes(value)
                result = harness.run(start="10", count="1")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("physical host identity", result.stderr)
                self.assertFalse(harness.log.exists())
                self.assertFalse(harness.receipt.exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed P4 receipt consumer requires Linux")
    def test_p4_repeats_256_parity_and_rejects_a_valid_but_nonmatching_p3_hash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p3-parity-replay-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.write_p3_v3_receipt(raw_size=4096, raw_sha256="c" * 64)
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("fresh P4 256-row parity", result.stderr)
            calls = harness.log.read_text().splitlines()
            self.assertTrue(any(line.startswith("GPU ") and " --selftest" in line for line in calls))
            self.assertFalse(any(line.startswith("GPU ") and " --screen" in line for line in calls))
            self.assertFalse(harness.receipt.exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed P4 receipt consumer requires Linux")
    def test_p4_rejects_fresh_binary_mismatch_before_parity_and_screen(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p3-binary-provenance-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.write_p3_v3_receipt(
                raw_size=len(harness.p3_rows),
                raw_sha256=hashlib.sha256(harness.p3_rows).hexdigest(),
                cpu_binary_sha256="d" * 64,
            )
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("fresh P4 binary provenance", result.stderr)
            calls = harness.log.read_text().splitlines() if harness.log.exists() else []
            self.assertFalse(any(line.startswith("CPU ") for line in calls))
            self.assertFalse(any(line.startswith("GPU ") for line in calls))
            self.assertFalse(harness.receipt.exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed P4 receipt consumer requires Linux")
    def test_p4_rejects_matching_fresh_rows_with_attested_size_drift_before_screen(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p3-parity-size-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.write_p3_v3_receipt(
                raw_size=len(harness.p3_rows) + 1,
                raw_sha256=hashlib.sha256(harness.p3_rows).hexdigest(),
            )
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("fresh P4 256-row parity size and hash", result.stderr)
            calls = harness.log.read_text().splitlines()
            self.assertTrue(any(line.startswith("GPU ") and " --selftest" in line for line in calls))
            self.assertFalse(any(line.startswith("GPU ") and " --screen" in line for line in calls))
            self.assertFalse(harness.receipt.exists())

    def test_signal_during_ready_adoption_kills_the_entire_validated_group(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-adoption-race-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            adoption_arm = harness.root / "adoption.arm"
            adoption_started = harness.root / "adoption.started"
            adoption_release = harness.root / "adoption.release"
            child_pid_file = harness.root / "adoption-child.pid"
            adoption_arm.write_text("armed\n")
            executable(
                harness.fakebin / "cargo",
                f"""#!/usr/bin/env python3
import pathlib, subprocess, sys, time
if sys.argv[1:] != ['--version']: raise SystemExit(90)
child = subprocess.Popen(['sleep', '30'])
pathlib.Path({str(child_pid_file)!r}).write_text(str(child.pid))
time.sleep(30)
""",
            )
            executable(
                harness.fakebin / "tr",
                f"""#!/usr/bin/env python3
import os, pathlib, sys, time
data = sys.stdin.read()
if pathlib.Path({str(adoption_arm)!r}).exists() and data.strip().isdecimal():
    marker_deadline = time.monotonic() + 0.5
    while not pathlib.Path({str(child_pid_file)!r}).exists() and time.monotonic() < marker_deadline:
        time.sleep(0.005)
if (pathlib.Path({str(adoption_arm)!r}).exists()
        and pathlib.Path({str(child_pid_file)!r}).exists()
        and data.strip().isdecimal()):
    try: os.kill(int(data.strip()), 0)
    except (ProcessLookupError, PermissionError): pass
    else:
        pathlib.Path({str(adoption_started)!r}).write_text('started\\n')
        deadline = time.monotonic() + 10
        while not pathlib.Path({str(adoption_release)!r}).exists() and time.monotonic() < deadline:
            time.sleep(0.01)
sys.stdout.write(data.translate({{ord(c): None for c in ' \\t\\r\\n\\v\\f'}}))
""",
            )
            harness.bind_test_adoption_tr(harness.fakebin / "tr")
            command, env = harness.invocation(start="10", count="1")
            process = subprocess.Popen(
                command,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.addCleanup(reap_process, process)
            deadline = time.monotonic() + 20
            while not adoption_started.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(adoption_started.exists(), "shell never entered the delayed PGID-adoption window")
            child_deadline = time.monotonic() + 2
            while not child_pid_file.exists() and process.poll() is None and time.monotonic() < child_deadline:
                time.sleep(0.01)
            self.assertTrue(child_pid_file.exists(), "tracked leader never created its same-group child")
            process.terminate()
            adoption_release.write_text("release\n")
            stdout, stderr = process.communicate(timeout=8)
            self.assertEqual(process.returncode, 143, stdout + stderr)
            child_pid = int(child_pid_file.read_text())
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                pass
            else:
                os.kill(child_pid, 9)
                self.fail("same-group child survived the pre-adoption signal")
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_tracked_leader_exit_with_live_same_group_child_is_drained_and_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-descendant-escape-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            child_pid = harness.root / "escaped-child.pid"
            late_marker = harness.root / "escaped-child.late"
            executable(
                harness.fakebin / "cuobjdump",
                f"""#!/bin/sh
case "$1" in
  --version)
    /bin/sh -c '/bin/sleep 5; printf escaped > {str(late_marker)!s}' &
    printf '%s\n' "$!" > {str(child_pid)!s}
    printf '%s\n' 'cuobjdump release 12.8, synthetic'
    ;;
  --list-elf) printf '%s\n' 'ELF file    1: synthetic.sm_89.cubin' ;;
  *) exit 83 ;;
esac
""",
            )
            result = harness.run_qualify()
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("surviving same-group descendant", result.stderr)
            self.assertTrue(child_pid.exists())
            with self.assertRaises(ProcessLookupError):
                os.kill(int(child_pid.read_text()), 0)
            time.sleep(0.1)
            self.assertFalse(late_marker.exists())
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_exact_count_and_empty_survivors_are_a_successful_bounded_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-empty-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            before = harness.ledger.read_bytes()
            result = harness.run(start="10", count="3")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = harness.log.read_text().splitlines()
            screen_calls = [line for line in calls if line.startswith("GPU ") and " --screen" in line]
            self.assertEqual(len(screen_calls), 2)
            self.assertIn("--from 10 --to 11", screen_calls[0])
            self.assertIn("--from 12 --to 12", screen_calls[1])
            self.assertTrue(all("--to 13" not in call for call in screen_calls))
            self.assertNotIn("BUILDER", calls)
            self.assertNotIn("EVALUATOR", calls)
            receipt = json.loads(harness.receipt.read_text())
            self.assertEqual(receipt["schema"], "pingpong-hunt-p4-receipt-v3")
            p3_payload = harness.p3_receipt.read_bytes()
            p3_document = json.loads(p3_payload)
            qualification = receipt["qualification"]
            self.assertEqual(
                set(qualification),
                {
                    "p3_receipt", "binding_attestation", "p3_physical_host",
                    "p4_pre_gpu_host", "binary_provenance", "parity", "decision",
                    "evidence_classification", "is_validator", "submit",
                },
            )
            self.assertEqual(qualification["decision"], "ADMIT_P4_PARITY_ONLY")
            self.assertEqual(qualification["evidence_classification"], "discovery_only")
            self.assertFalse(qualification["is_validator"])
            self.assertEqual(qualification["submit"], "CLOSED")
            p3_evidence = qualification["p3_receipt"]
            self.assertEqual(p3_evidence["schema"], "q1263-p3-discovery-receipt-v3")
            self.assertEqual(p3_evidence["size"], len(p3_payload))
            self.assertEqual(p3_evidence["sha256"], hashlib.sha256(p3_payload).hexdigest())
            self.assertEqual(base64.b64decode(p3_evidence["canonical_bytes_base64"]), p3_payload)
            local_identity = p3_evidence["local_custody_identity"]
            local_identity_payload = (
                json.dumps(local_identity, sort_keys=True, separators=(",", ":"), allow_nan=False)
                + "\n"
            ).encode("ascii")
            self.assertEqual(
                p3_evidence["local_custody_identity_sha256"],
                hashlib.sha256(local_identity_payload).hexdigest(),
            )
            self.assertRegex(
                p3_evidence["local_custody_identity_file_signature"],
                r"^(?:0|[1-9][0-9]*)(?::(?:0|[1-9][0-9]*)){7}$",
            )
            attestation_evidence = qualification["binding_attestation"]
            attestation_payload = (
                json.dumps(
                    attestation_evidence["document"],
                    sort_keys=True,
                    separators=(",", ":"),
                    allow_nan=False,
                )
                + "\n"
            ).encode("ascii")
            self.assertEqual(attestation_evidence["size"], len(attestation_payload))
            self.assertEqual(attestation_evidence["sha256"], hashlib.sha256(attestation_payload).hexdigest())
            self.assertRegex(
                attestation_evidence["file_signature"],
                r"^(?:0|[1-9][0-9]*)(?::(?:0|[1-9][0-9]*)){7}$",
            )
            self.assertEqual(qualification["p3_physical_host"], p3_document["physical_host"])
            self.assertEqual(
                qualification["p4_pre_gpu_host"]["provider_instance"],
                "runpod:test-instance",
            )
            p3_binaries = {
                name: {
                    "size": p3_document["runtime"]["binaries"][name]["size"],
                    "sha256": p3_document["runtime"]["binaries"][name]["sha256"],
                }
                for name in ("cpu", "gpu")
            }
            self.assertEqual(qualification["binary_provenance"]["p3"], p3_binaries)
            self.assertEqual(qualification["binary_provenance"]["p4"], p3_binaries)
            self.assertTrue(qualification["binary_provenance"]["exact_match"])
            parity = qualification["parity"]
            self.assertEqual(parity["count"], 256)
            self.assertEqual(parity["rows_size"], len(harness.p3_rows))
            self.assertEqual(
                {
                    parity["p3_cpu_rows_sha256"], parity["p3_gpu_rows_sha256"],
                    parity["p4_cpu_rows_sha256"], parity["p4_gpu_rows_sha256"],
                },
                {hashlib.sha256(harness.p3_rows).hexdigest()},
            )
            self.assertTrue(parity["exact_match"])
            self.assertEqual(receipt["range"], {"from": 10, "count": 3, "to": 12})
            self.assertEqual(receipt["survivor_count"], 0)
            self.assertEqual(receipt["trusted_triples"], [])
            self.assertEqual(receipt["submit"], "CLOSED")
            self.assertFalse(receipt["screen_is_validator"])
            self.assertFalse(receipt["qualification_is_validator"])
            self.assertEqual(receipt["source_commit"], SOURCE_COMMIT)
            self.assertEqual(receipt["source_tree"], SOURCE_TREE)
            self.assertEqual(receipt.get("source_parent_commit"), SOURCE_PARENT_COMMIT)
            self.assertEqual(receipt.get("source_parent_tree"), SOURCE_PARENT_TREE)
            self.assertEqual(receipt.get("candidate_nonce"), CANDIDATE_NONCE)
            self.assertEqual(receipt.get("authority_namespace"), AUTHORITY_NAMESPACE)
            self.assertEqual(receipt["prefilter_commit"], PREFILTER_COMMIT)
            self.assertEqual(receipt["prefilter_tree"], PREFILTER_TREE)
            self.assertEqual(receipt["geometry"]["qubits"], QUBITS)
            self.assertEqual(receipt["ops"].get("name"), OPS_NAME)
            self.assertEqual(receipt["ops"]["count"], 12_550_038)
            self.assertEqual(receipt["checkpoint"].get("name"), CHECKPOINT_NAME)
            self.assertEqual(receipt["checkpoint"]["schema"], "PPFSCKP2")
            self.assertEqual(receipt["provider"], "runpod")
            self.assertEqual(receipt["instance"], "test-instance")
            self.assertEqual(receipt["authorized_spend_cap_usd"], "0")
            self.assertEqual(receipt["physical_host"]["gpu_uuid"], "GPU-11111111-2222-3333-4444-555555555555")
            p3_physical = json.loads(harness.p3_receipt.read_text())["physical_host"]
            self.assertNotEqual(receipt["physical_host"]["machine_id_sha256"], p3_physical["machine_id_sha256"])
            self.assertEqual(receipt["binaries"]["pingpong_gpu"]["architecture"], "sm_89")
            self.assertEqual(receipt["runtime_build"]["cuda"]["environment"]["NVCC_EXTRA"], "unset")
            for toolchain in ("cargo", "rustc", "nvcc"):
                identity = receipt["runtime_build"]["toolchains"][toolchain]
                self.assertTrue(Path(identity["logical_path"]).is_absolute())
                self.assertTrue(Path(identity["resolved_path"]).is_absolute())
                self.assertRegex(identity["sha256"], r"^[0-9a-f]{64}$")
            self.assertIn("cargo 1.93.0", receipt["runtime_build"]["toolchains"]["cargo"]["version"])
            self.assertIn("rustc 1.93.0", receipt["runtime_build"]["toolchains"]["rustc"]["version"])
            self.assertIn("release 12.8", receipt["runtime_build"]["toolchains"]["nvcc"]["version"])
            for toolchain in ("rustup", "cuobjdump", "host_compiler", "cc", "ar", "ld"):
                identity = receipt["runtime_build"]["toolchains"][toolchain]
                self.assertTrue(Path(identity["resolved_path"]).is_absolute())
                self.assertRegex(identity["sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(receipt["runtime_build"]["rust_host"], "x86_64-unknown-linux-gnu")
            self.assertEqual(receipt["runtime_build"]["environment"]["HOME"], "<private-workspace>/home")
            self.assertEqual(receipt["no_submit_ack"], "yes")
            manifest_bytes = (harness.progress / "manifest.json").read_bytes()
            manifest = json.loads(manifest_bytes)
            self.assertEqual(manifest["protocol_domain"], P4_PROTOCOL_DOMAIN)
            self.assertEqual(manifest.get("source_parent_commit"), SOURCE_PARENT_COMMIT)
            self.assertEqual(manifest.get("source_parent_tree"), SOURCE_PARENT_TREE)
            self.assertEqual(manifest.get("candidate_nonce"), CANDIDATE_NONCE)
            self.assertEqual(manifest.get("authority_namespace"), AUTHORITY_NAMESPACE)
            self.assertEqual(manifest["geometry"]["qubits"], QUBITS)
            self.assertEqual(manifest.get("ops_name"), OPS_NAME)
            self.assertEqual(manifest.get("checkpoint_name"), CHECKPOINT_NAME)
            self.assertEqual(
                manifest["chunking"]["chunks"],
                [
                    {"index": 0, "from": 10, "count": 2, "to_exclusive": 12, "to_inclusive": 11},
                    {"index": 1, "from": 12, "count": 1, "to_exclusive": 13, "to_inclusive": 12},
                ],
            )
            previous = None
            for index in range(2):
                chunk_path = harness.progress / "chunks" / f"{index:012d}.json"
                chunk_bytes = chunk_path.read_bytes()
                chunk = json.loads(chunk_bytes)
                self.assertEqual(chunk["previous_receipt_sha256"], previous)
                self.assertEqual(chunk["physical_host"], receipt["physical_host"])
                previous = hashlib.sha256(chunk_bytes).hexdigest()
                ack = json.loads((harness.progress / "acks" / f"{index:012d}.ack.json").read_text())
                self.assertEqual(ack["chunk_receipt_sha256"], previous)
                self.assertEqual(ack["retrieval"], "RETRIEVED_AND_VERIFIED")
            self.assertEqual(receipt["progress"]["manifest_sha256"], hashlib.sha256(manifest_bytes).hexdigest())
            self.assertEqual(receipt["progress"]["chain_tail_receipt_sha256"], previous)
            self.assertEqual(receipt["progress"]["acknowledged_chunk_count"], 2)
            self.assertTrue(receipt["progress"]["all_chunks_controller_acknowledged"])
            self.assertEqual(receipt["postrun_parity"]["domain"], P4_POSTRUN_DOMAIN)
            self.assertTrue(receipt["postrun_parity"]["exact_match"])
            self.assertEqual(
                receipt["postrun_parity"]["cpu_rows_sha256"],
                receipt["postrun_parity"]["gpu_rows_sha256"],
            )
            self.assertTrue(Path(receipt["postrun_parity"]["evidence_bundle_path"]).is_file())
            self.assertRegex(receipt["utc_calendar_date"], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
            self.assertRegex(receipt["zurich_calendar_date"], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
            self.assertEqual(harness.ledger.read_bytes(), before)
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])
            self.assertEqual(list(harness.root.glob(".receipt.json.*.tmp")), [])

    def test_unacknowledged_chunk_resumes_on_a_new_instance_without_rescreening(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p4-resume-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            first = harness.run(start="10", count="3", auto_ack=False, instance="p4-worker-a")
            self.assertEqual(first.returncode, 2, first.stdout + first.stderr)
            self.assertIn("controller acknowledgement was lost", first.stderr)
            self.assertTrue((harness.progress / "chunks/000000000000.json").is_file())
            self.assertFalse((harness.progress / "acks/000000000000.ack.json").exists())
            first_screen_calls = [
                line for line in harness.log.read_text().splitlines()
                if line.startswith("GPU ") and " --screen" in line
            ]
            self.assertEqual(len(first_screen_calls), 1)
            self.assertIn("--from 10 --to 11", first_screen_calls[0])

            second = harness.run(start="10", count="3", instance="p4-worker-b")
            self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
            all_screen_calls = [
                line for line in harness.log.read_text().splitlines()
                if line.startswith("GPU ") and " --screen" in line
            ]
            self.assertEqual(len(all_screen_calls), 2)
            self.assertEqual(sum("--from 10 --to 11" in line for line in all_screen_calls), 1)
            self.assertEqual(sum("--from 12 --to 12" in line for line in all_screen_calls), 1)
            receipt = json.loads(harness.receipt.read_text())
            self.assertEqual(
                [chunk["instance"] for chunk in receipt["progress"]["chunks"]],
                ["p4-worker-a", "p4-worker-b"],
            )

    def test_resume_waits_for_a_hardlink_ack_to_settle_before_advancing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p4-resume-ack-settle-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            first = harness.run(start="10", count="3", auto_ack=False, instance="p4-worker-a")
            self.assertEqual(first.returncode, 2, first.stdout + first.stderr)
            manifest_bytes = (harness.progress / "manifest.json").read_bytes()
            chunk_bytes = (harness.progress / "chunks/000000000000.json").read_bytes()
            ack_document = {
                "schema": "pingpong-p4-controller-ack-v1",
                "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                "chunk_index": 0,
                "chunk_receipt_sha256": hashlib.sha256(chunk_bytes).hexdigest(),
                "decision": "CONTINUE",
                "retrieval": "RETRIEVED_AND_VERIFIED",
                "controller": "synthetic-upload-watcher",
                "submit": "CLOSED",
            }
            stage = harness.root / ".manual-ack-stage"
            stage.write_text(json.dumps(ack_document, sort_keys=True, indent=2) + "\n")
            stage.chmod(0o600)
            ack = harness.progress / "acks/000000000000.ack.json"
            os.link(stage, ack)
            controller = harness.start_ack_controller()
            self.addCleanup(stop_ack_controller, controller)
            command, env = harness.invocation(start="10", count="3", instance="p4-worker-b")
            process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.addCleanup(reap_process, process)
            time.sleep(0.3)
            self.assertIsNone(process.poll(), "resume rejected a legitimate nlink=2 ACK publication window")
            stage.unlink()
            stdout, stderr = process.communicate(timeout=30)
            self.assertEqual(process.returncode, 0, stdout + stderr)
            screen_calls = [
                line for line in harness.log.read_text().splitlines()
                if line.startswith("GPU ") and " --screen" in line
            ]
            self.assertEqual(sum("--from 10 --to 11" in line for line in screen_calls), 1)
            self.assertEqual(sum("--from 12 --to 12" in line for line in screen_calls), 1)

    def test_private_build_snapshot_is_immune_to_transient_live_source_mutation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-source-snapshot-toctou-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            live_source = harness.challenge / "src/bin/pingpong_filter.rs"
            live_cuda = harness.prefilter / "gpu_filter/pingpong_filter.cu"
            executable(
                harness.fakebin / "cargo",
                f"""#!/usr/bin/env python3
import pathlib, shutil, sys
args = sys.argv[1:]
if args == ['--version']:
    print('cargo 1.93.0 (synthetic component)')
    raise SystemExit(0)
manifest = pathlib.Path(args[args.index('--manifest-path') + 1])
live = pathlib.Path({str(live_source)!r})
original = live.read_bytes()
live.write_bytes(b'transient poisoned live source\\n')
try:
    if manifest.parent.resolve() == pathlib.Path({str(harness.challenge)!r}).resolve(): raise SystemExit(86)
    if (manifest.parent / 'src/bin/pingpong_filter.rs').read_bytes() != original: raise SystemExit(87)
    target = pathlib.Path(args[args.index('--target-dir') + 1]) / 'release'
    target.mkdir(parents=True, exist_ok=True)
    for name in ('pingpong_filter', 'build_circuit', 'eval_circuit'):
        shutil.copy2(pathlib.Path({str(harness.challenge / 'target/release')!r}) / name, target / name)
finally:
    live.write_bytes(original)
""",
            )
            executable(
                harness.prefilter / "gpu_filter/build.sh",
                f"""#!/bin/bash
set -eu
cd "$(dirname "$0")"
live_cuda={str(live_cuda)!r}
live_dir={str(live_cuda.parent)!r}
test "$(pwd -P)" != "$(cd "$live_dir" && pwd -P)" || exit 85
test "$(< pingpong_filter.cu)" = 'synthetic CUDA source' || exit 86
printf '%s\n' 'transient poisoned live CUDA source' > "$live_cuda"
trap 'printf "%s\\n" "synthetic CUDA source" > "$live_cuda"' EXIT
test "$(< pingpong_filter.cu)" = 'synthetic CUDA source' || exit 87
cp -p {str(harness.prefilter / 'gpu_filter/pingpong_gpu')!r} "$OUT"
""",
            )
            harness.refresh_prefilter_archive(update_p3_receipt=True)
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            receipt = json.loads(harness.receipt.read_text())
            snapshot = receipt["runtime_build"]["source_snapshots"]["challenge"]
            self.assertEqual(snapshot["commit"], SOURCE_COMMIT)
            self.assertEqual(snapshot["tree"], SOURCE_TREE)
            self.assertRegex(snapshot["manifest_sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(live_source.read_text(), "synthetic src/bin/pingpong_filter.rs\n")
            self.assertEqual(live_cuda.read_text(), "synthetic CUDA source\n")

    def test_real_git_snapshot_is_canonical_deterministic_and_replace_ref_immune(self) -> None:
        import tarfile

        source = HUNT.read_text()
        function_start = source.index("run_git_archive() {")
        function_end = source.index("\n}\n\nEVAL_RUNTIME_OVERLAY_CODE=", function_start) + 3
        archive_function = source[function_start:function_end]
        snapshot_match = re.search(
            r"SOURCE_SNAPSHOT_CODE='\n(.*?)\n'\n\nSOURCE_SNAPSHOT_VERIFY_CODE=",
            source,
            re.DOTALL,
        )
        self.assertIsNotNone(snapshot_match)
        self.assertIn('"$SOURCE_COMMIT"', source[source.index("run_git_archive \"$W/challenge-source.tar\""):])
        self.assertIn('"$PREFILTER_COMMIT"', source[source.index("run_git_archive \"$W/prefilter-source.tar\""):])

        with tempfile.TemporaryDirectory(prefix="hunt-real-git-snapshot-") as temporary:
            root = Path(temporary)
            repo = root / "repo"
            (repo / "gpu_filter").mkdir(parents=True)
            build = repo / "gpu_filter/build.sh"
            cuda = repo / "gpu_filter/pingpong_filter.cu"
            build.write_text("#!/bin/bash\nprintf 'original\\n'\n")
            build.chmod(0o755)
            cuda.write_text("original CUDA\n")

            def git(*arguments: str, env=None) -> str:
                completed = subprocess.run(
                    ["/usr/bin/git", "-C", str(repo), *arguments],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=True,
                )
                return completed.stdout.strip()

            git("init", "-q")
            git("config", "tar.umask", "0000")
            git("add", "gpu_filter/build.sh", "gpu_filter/pingpong_filter.cu")
            commit_env = {**os.environ, "GIT_AUTHOR_DATE": "2001-02-03T04:05:06Z", "GIT_COMMITTER_DATE": "2001-02-03T04:05:06Z"}
            git("-c", "user.name=Snapshot Test", "-c", "user.email=snapshot@example.invalid", "commit", "-q", "-m", "original", env=commit_env)
            original_commit = git("--no-replace-objects", "rev-parse", "HEAD^{commit}")
            original_tree = git("--no-replace-objects", "rev-parse", "HEAD^{tree}")
            cuda.write_text("replacement poison\n")
            git("add", "gpu_filter/pingpong_filter.cu")
            poison_env = {**os.environ, "GIT_AUTHOR_DATE": "2001-02-03T04:05:07Z", "GIT_COMMITTER_DATE": "2001-02-03T04:05:07Z"}
            git("-c", "user.name=Snapshot Test", "-c", "user.email=snapshot@example.invalid", "commit", "-q", "-m", "replacement", env=poison_env)
            poison_commit = git("--no-replace-objects", "rev-parse", "HEAD^{commit}")
            git("replace", original_commit, poison_commit)

            runner = root / "run-archive.sh"
            runner.write_text(
                "#!/bin/bash\nset -eu\n"
                "CORE_ENV=/usr/bin/env\nCORE_GIT=/usr/bin/git\nCORE_PATH=/bin:/usr/bin\n"
                "run_tracked() { out=$1; err=$2; cwd=$3; shift 3; (cd \"$cwd\" && \"$@\") >\"$out\" 2>\"$err\"; }\n"
                + archive_function
                + "\nrun_git_archive \"$1\" \"$2\" \"$3\" \"$4\" -- gpu_filter/build.sh gpu_filter/pingpong_filter.cu\n"
            )
            runner.chmod(0o755)
            manifests = []
            archives = []
            for index in range(2):
                archive = root / f"source-{index}.tar"
                error = root / f"archive-{index}.err"
                subprocess.run(
                    ["/bin/bash", str(runner), str(archive), str(error), str(repo), original_commit],
                    check=True,
                )
                self.assertEqual(error.read_bytes(), b"")
                with tarfile.open(archive, "r:") as opened:
                    members = {member.name: member for member in opened.getmembers()}
                    self.assertEqual(members["gpu_filter/build.sh"].mode, 0o755)
                    self.assertEqual(members["gpu_filter/pingpong_filter.cu"].mode, 0o644)
                    self.assertEqual(opened.extractfile(members["gpu_filter/pingpong_filter.cu"]).read(), b"original CUDA\n")
                snapshot_root = root / f"snapshot-{index}"
                manifest = root / f"manifest-{index}.json"
                descriptor = os.open(archive, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    subprocess.run(
                        [
                            "/usr/bin/python3", "-I", "-c", snapshot_match.group(1),
                            str(archive), str(descriptor), str(repo), "/usr/bin/git",
                            str(snapshot_root), str(manifest), "prefilter",
                            original_commit, original_tree,
                            "gpu_filter/build.sh,gpu_filter/pingpong_filter.cu",
                            "-",
                        ],
                        pass_fds=(descriptor,),
                        check=True,
                    )
                finally:
                    os.close(descriptor)
                archives.append(archive.read_bytes())
                manifests.append(manifest.read_bytes())
                time.sleep(1.1)
            self.assertEqual(archives[0], archives[1])
            self.assertEqual(manifests[0], manifests[1])

    def test_snapshot_rejects_forged_archive_bytes_claiming_exact_git_tree(self) -> None:
        import io
        import tarfile

        source = HUNT.read_text()
        snapshot_match = re.search(
            r"SOURCE_SNAPSHOT_CODE='\n(.*?)\n'\n\nSOURCE_SNAPSHOT_VERIFY_CODE=",
            source,
            re.DOTALL,
        )
        self.assertIsNotNone(snapshot_match)
        with tempfile.TemporaryDirectory(prefix="hunt-snapshot-forged-tree-") as temporary:
            root = Path(temporary)
            repo = root / "repo"
            repo.mkdir()
            payload = repo / "payload.bin"
            payload.write_bytes(b"exact committed payload\n")
            subprocess.run(["/usr/bin/git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["/usr/bin/git", "-C", str(repo), "add", "payload.bin"], check=True)
            subprocess.run(
                [
                    "/usr/bin/git", "-C", str(repo), "-c", "user.name=Snapshot Test",
                    "-c", "user.email=snapshot@example.invalid", "commit", "-q", "-m", "exact",
                ],
                env={**os.environ, "GIT_AUTHOR_DATE": "2001-02-03T04:05:06Z", "GIT_COMMITTER_DATE": "2001-02-03T04:05:06Z"},
                check=True,
            )
            commit = subprocess.check_output(
                ["/usr/bin/git", "-C", str(repo), "--no-replace-objects", "rev-parse", "HEAD^{commit}"],
                text=True,
            ).strip()
            tree = subprocess.check_output(
                ["/usr/bin/git", "-C", str(repo), "--no-replace-objects", "rev-parse", "HEAD^{tree}"],
                text=True,
            ).strip()
            archive = root / "source.tar"
            with tarfile.open(archive, "w", format=tarfile.GNU_FORMAT) as opened:
                member = tarfile.TarInfo("payload.bin")
                forged_payload = b"forged caller-controlled payload\n"
                member.size = len(forged_payload)
                member.mode = 0o644
                member.uid = member.gid = member.mtime = 0
                member.uname = member.gname = ""
                opened.addfile(member, io.BytesIO(forged_payload))
            snapshot_root = root / "snapshot"
            manifest = root / "manifest.json"
            descriptor = os.open(archive, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                result = subprocess.run(
                    [
                        "/usr/bin/python3", "-I", "-c", snapshot_match.group(1),
                        str(archive), str(descriptor), str(repo), "/usr/bin/git",
                        str(snapshot_root), str(manifest), "prefilter",
                        commit, tree, "payload.bin", "-",
                    ],
                    pass_fds=(descriptor,),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            finally:
                os.close(descriptor)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertFalse(manifest.exists())
            self.assertFalse((snapshot_root / "payload.bin").exists())

    def test_private_build_identity_rejects_same_inode_mutate_build_restore(self) -> None:
        source = HUNT.read_text()
        identity_match = re.search(
            r"SOURCE_BUILD_IDENTITY_CODE='\n(.*?)\n'\n\nPRIVATE_SOURCE_PARENT=",
            source,
            re.DOTALL,
        )
        self.assertIsNotNone(identity_match)
        identity_code = re.sub(
            r"authorized_overlays = \{\n.*?\n\}\noverlay_provenance =",
            'authorized_overlays = {"challenge": {}, "prefilter": {}}\noverlay_provenance =',
            identity_match.group(1),
            count=1,
            flags=re.DOTALL,
        )
        self.assertNotEqual(identity_code, identity_match.group(1))
        self.assertIn('os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))', source)
        self.assertIn("os.fchdir(descriptor)", source)

        with tempfile.TemporaryDirectory(prefix="hunt-build-input-mutate-restore-") as temporary:
            root = Path(temporary)
            sources = root / "private-source-inputs"
            challenge = sources / "challenge"
            prefilter = sources / "prefilter"
            challenge.mkdir(parents=True, mode=0o700)
            (prefilter / "gpu_filter").mkdir(parents=True, mode=0o700)
            binding = challenge / "binding.rs"
            build = prefilter / "gpu_filter/build.sh"
            cuda = prefilter / "gpu_filter/pingpong_filter.cu"
            binding.write_bytes(b"v2\n")
            build.write_bytes(b"#!/bin/sh\n")
            cuda.write_bytes(b"exact cuda\n")
            challenge_repository = root / "challenge-repo"
            prefilter_repository = root / "prefilter-repo"
            shutil.copytree(challenge, challenge_repository)
            shutil.copytree(prefilter, prefilter_repository)

            def commit_repository(repository: Path) -> tuple[str, str]:
                subprocess.run(["/usr/bin/git", "-C", str(repository), "init", "-q"], check=True)
                subprocess.run(["/usr/bin/git", "-C", str(repository), "add", "."], check=True)
                subprocess.run(
                    [
                        "/usr/bin/git", "-C", str(repository), "-c", "user.name=Identity Test",
                        "-c", "user.email=identity@example.invalid", "commit", "-q", "-m", "exact",
                    ],
                    env={**os.environ, "GIT_AUTHOR_DATE": "2001-02-03T04:05:06Z", "GIT_COMMITTER_DATE": "2001-02-03T04:05:06Z"},
                    check=True,
                )
                commit = subprocess.check_output(
                    ["/usr/bin/git", "-C", str(repository), "--no-replace-objects", "rev-parse", "HEAD^{commit}"], text=True,
                ).strip()
                tree = subprocess.check_output(
                    ["/usr/bin/git", "-C", str(repository), "--no-replace-objects", "rev-parse", "HEAD^{tree}"], text=True,
                ).strip()
                return commit, tree

            challenge_commit, challenge_tree = commit_repository(challenge_repository)
            prefilter_commit, prefilter_tree = commit_repository(prefilter_repository)
            for path in (binding, build, cuda):
                path.chmod(0o400)
            for directory in (prefilter / "gpu_filter", challenge, prefilter):
                directory.chmod(0o500)
            sources.chmod(0o700)

            runtime_overlay = {
                "schema": "pingpong-eval-runtime-overlay-v1",
                "method": "exact-literal-runtime-path-overlay-v1",
                "path": "src/bin/eval_circuit.rs",
                "original_sha256": "b35314bc47a5f8eecbf60459e6c76c9b43aa034eeb9b7ec3421655d74f9e890b",
                "transformed_sha256": "f9b8837c0e251b5531d3b0aa4838748fe64e16577f56ffffbf28412454917ebf",
                "helper_path": "src/bin/pingpong_eval_runtime.rs",
                "helper_sha256": "0f984c23d9a3fc8b154fcce8cf69d052f60560f2bf3b2092cd2b1649f4acc743",
                "arguments": {"results": "--results-path", "score": "--score-path"},
                "evidence_classification": "wrapper_overlay_local_confirmation_only",
            }

            def write_manifest(path: Path, kind: str, commit: str, tree: str, files: list[tuple[str, Path]]) -> str:
                rows = []
                for relative, source_path in files:
                    data = source_path.read_bytes()
                    rows.append({
                        "path": relative, "mode": "0400", "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(), "provenance": "exact-git-tree",
                    })
                document = {
                    "schema": "pingpong-private-source-snapshot-v2",
                    "method": "exact-git-tree-plus-authorized-overlays-v2",
                    "kind": kind,
                    "commit": commit,
                    "tree": tree,
                    "archive_sha256": "3" * 64,
                    "overlays": {},
                    "runtime_path_overlay": runtime_overlay if kind == "challenge" else None,
                    "file_count": len(rows),
                    "total_size": sum(row["size"] for row in rows),
                    "files": rows,
                }
                payload = (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
                path.write_bytes(payload)
                path.chmod(0o600)
                return hashlib.sha256(payload).hexdigest()

            challenge_manifest = root / "challenge.manifest.json"
            prefilter_manifest = root / "prefilter.manifest.json"
            challenge_manifest_sha = write_manifest(challenge_manifest, "challenge", challenge_commit, challenge_tree, [("binding.rs", binding)])
            prefilter_manifest_sha = write_manifest(
                prefilter_manifest, "prefilter", prefilter_commit, prefilter_tree,
                [("gpu_filter/build.sh", build), ("gpu_filter/pingpong_filter.cu", cuda)],
            )
            identity = root / "identity.json"
            common = [
                str(challenge_manifest), challenge_manifest_sha,
                str(prefilter_manifest), prefilter_manifest_sha,
                str(challenge_repository), challenge_commit, challenge_tree,
                str(prefilter_repository), prefilter_commit, prefilter_tree, "/usr/bin/git",
                str(challenge), str(prefilter),
            ]
            captured = subprocess.run(
                [
                    "/usr/bin/python3", "-I", "-c", identity_code,
                    "capture", str(identity), "-", *common,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(captured.returncode, 0, captured.stdout + captured.stderr)
            capture_fields = captured.stdout.split()
            self.assertEqual(len(capture_fields), 5)
            identity_sha = capture_fields[0]
            self.assertRegex(identity_sha, r"^[0-9a-f]{64}$")
            self.assertTrue(all(field.isdecimal() for field in capture_fields[1:]))

            binding.chmod(0o600)
            with binding.open("r+b", buffering=0) as mutable:
                mutable.write(b"vX\n")
                os.fsync(mutable.fileno())
            built = root / "compiler-observed.bin"
            built.write_bytes(binding.read_bytes())
            with binding.open("r+b", buffering=0) as mutable:
                mutable.write(b"v2\n")
                os.fsync(mutable.fileno())
            binding.chmod(0o400)
            self.assertEqual(built.read_bytes(), b"vX\n")
            self.assertEqual(binding.read_bytes(), b"v2\n")

            verified = subprocess.run(
                [
                    "/usr/bin/python3", "-I", "-c", identity_code,
                    "verify", str(identity), identity_sha, *common,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(verified.returncode, 2, verified.stdout + verified.stderr)

    def test_independent_build_capture_rejects_post_child_tree_and_manifest_double_swap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-source-child-handoff-swap-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            attack = harness.root / "swap-authenticated-source.py"
            attack.write_text(
                """import hashlib, json, os, pathlib, shutil, sys
source_root, manifest_name, workspace = map(pathlib.Path, sys.argv[1:])
original = workspace / "authenticated-prefilter-original"
source_root.parent.chmod(0o700)
workspace.chmod(0o700)
source_root.chmod(0o700)
os.rename(source_root, original)
shutil.copytree(original, source_root, copy_function=shutil.copy2)
source_root.chmod(0o500)
cuda = source_root / "gpu_filter/pingpong_filter.cu"
cuda.chmod(0o600)
poison = b"poisoned CUDA after authenticated child\\n"
with cuda.open("wb", buffering=0) as output:
    output.write(poison)
    os.fsync(output.fileno())
cuda.chmod(0o400)
document = json.loads(manifest_name.read_text(encoding="ascii"))
for row in document["files"]:
    if row["path"] == "gpu_filter/pingpong_filter.cu":
        row["size"] = len(poison)
        row["sha256"] = hashlib.sha256(poison).hexdigest()
document["total_size"] = sum(row["size"] for row in document["files"])
payload = (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\\n").encode("ascii")
stage = workspace / "poisoned-prefilter-manifest.json"
stage.write_bytes(payload)
stage.chmod(0o600)
os.replace(stage, manifest_name)
"""
            )
            needle = (
                '[ ! -s "$W/prefilter-snapshot.out" ] && [ ! -s "$W/prefilter-snapshot.err" ] '
                '|| die "BLOCKED_LOCAL_NVCC: private prefilter source materialization emitted unexpected diagnostics"\n'
            )
            harness.replace_wrapper_once(
                needle,
                needle
                + f'"$CORE_PYTHON" -I {str(attack)!r} "$PREFILTER_BUILD_SOURCE" '
                '"$W/prefilter-source.manifest.json" "$W"\n',
            )
            command, environment = harness.qualify_invocation()
            result = subprocess.run(
                command,
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("failed to capture exact private build-input identities", result.stderr)
            self.assertFalse(harness.receipt.exists())
            self.assertFalse(harness.log.exists(), "a compiler or screening command ran after the double swap")

    def test_rust_path_remap_produces_identical_real_binaries_across_private_roots(self) -> None:
        source = HUNT.read_text()
        self.assertIn('RUST_PATH_REMAP="--remap-path-prefix=$PRIVATE_WORKSPACE_REAL=/pingpong/private-workspace"', source)
        self.assertIn('"CARGO_ENCODED_RUSTFLAGS=$RUST_PATH_REMAP"', source)
        rustc = shutil.which("rustc")
        self.assertIsNotNone(rustc, "a real rustc is required for the reproducibility regression")
        with tempfile.TemporaryDirectory(prefix="hunt-rust-remap-") as temporary:
            root = Path(temporary)
            hashes = []
            for private_name in ("short", "a-much-longer-random-private-workspace-name"):
                private_root = root / private_name
                source_root = private_root / "private-challenge-source/src/bin"
                source_root.mkdir(parents=True)
                rust_source = source_root / "path_probe.rs"
                rust_source.write_text('fn main() { println!("{}", file!()); }\n')
                binary = private_root / "path_probe"
                subprocess.run(
                    [
                        rustc,
                        "-C", "debuginfo=0",
                        "-C", "opt-level=3",
                        f"--remap-path-prefix={private_root}=/pingpong/private-workspace",
                        str(rust_source),
                        "-o", str(binary),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=True,
                )
                hashes.append(hashlib.sha256(binary.read_bytes()).hexdigest())
            self.assertEqual(hashes[0], hashes[1])

    def test_evaluator_runtime_paths_are_an_exact_hash_bound_source_overlay(self) -> None:
        source = HUNT.read_text()
        self.assertIn("EVAL_SOURCE_ORIGINAL_SHA256=", source)
        self.assertIn("EVAL_RUNTIME_OVERLAY_SHA256=", source)
        self.assertIn("EVAL_RUNTIME_OVERLAY_CODE='", source)
        self.assertIn('"--results-path"', source)
        self.assertIn('"--score-path"', source)
        self.assertIn('"$EVAL" --results-path "$LEDGER" --score-path "$SCORE"', source)
        self.assertIn('"$FLT" --install-marker "$REPO/.pingpong-filter-installing"', source)
        self.assertNotIn('RUST_PATH_REMAP="--remap-path-prefix=$W=', source)

    def test_all_real_production_binaries_are_source_root_reproducible_and_eval_restores_live_state(self) -> None:
        import platform
        import tarfile

        challenge = Path(
            "/Users/odin/Documents/coding with codin/ecdsafail-522-profile-codex"
        )
        cargo = shutil.which("cargo")
        if cargo is None or not challenge.is_dir():
            self.skipTest("exact challenge checkout and a real Cargo are required")
        commit = subprocess.run(
            ["/usr/bin/git", "-C", str(challenge), "--no-replace-objects", "rev-parse", "HEAD^{commit}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        ).stdout.strip()
        if commit != SOURCE_COMMIT:
            self.skipTest("exact challenge commit is unavailable")

        with tempfile.TemporaryDirectory(prefix="hunt-real-production-repro-") as temporary:
            root = Path(temporary).resolve()
            archive = root / "source.tar"
            with archive.open("wb") as output:
                subprocess.run(
                    ["/usr/bin/git", "-C", str(challenge), "--no-replace-objects", "archive", "--format=tar", SOURCE_COMMIT],
                    stdout=output,
                    stderr=subprocess.PIPE,
                    check=True,
                )
            stable_darwin_target = root / "stable-darwin-target"
            binary_sets = []
            for index, private_name in enumerate(("short", "a-much-longer-random-private-production-root")):
                private_root = root / private_name
                source_root = private_root / "private-challenge-source"
                source_root.mkdir(parents=True)
                with tarfile.open(archive, "r:") as opened:
                    opened.extractall(source_root, filter="data")
                for relative in ("Cargo.toml", "Cargo.lock"):
                    destination = source_root / relative
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(challenge / relative, destination)
                shutil.copy2(
                    ROOT / "generated/7eae186-694-693-binding.rs",
                    source_root / "src/bin/pingpong_binding.rs",
                )
                shutil.copy2(ROOT / "pingpong_filter.rs", source_root / "src/bin/pingpong_filter.rs")
                original_eval = source_root / "src/bin/eval_circuit.rs"
                original_eval.write_bytes(apply_evaluator_overlay(original_eval.read_bytes()))
                shutil.copy2(
                    ROOT / "overlays/pingpong_eval_runtime.rs",
                    source_root / "src/bin/pingpong_eval_runtime.rs",
                )
                target = stable_darwin_target if platform.system() == "Darwin" else private_root / "cargo-target"
                if target.exists():
                    shutil.rmtree(target)
                build_env = os.environ.copy()
                for name in ("RUSTFLAGS", "CARGO_TARGET_DIR", "CARGO_INCREMENTAL", "CARGO_ENCODED_RUSTFLAGS"):
                    build_env.pop(name, None)
                build_env["CARGO_INCREMENTAL"] = "0"
                build_env["CARGO_ENCODED_RUSTFLAGS"] = (
                    f"--remap-path-prefix={private_root.resolve()}=/pingpong/private-workspace"
                )
                completed = subprocess.run(
                    [
                        cargo, "build", "--release", "--locked", "--offline",
                        "--manifest-path", "Cargo.toml", "--target-dir", str(target),
                        "--bin", "build_circuit", "--bin", "eval_circuit", "--bin", "pingpong_filter",
                    ],
                    cwd=source_root,
                    env=build_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                copied = root / f"built-{index}"
                copied.mkdir()
                current = {}
                for name in ("build_circuit", "eval_circuit", "pingpong_filter"):
                    source_binary = target / "release" / name
                    destination = copied / name
                    shutil.copy2(source_binary, destination)
                    current[name] = destination.read_bytes()
                    self.assertNotIn(str(private_root).encode(), current[name])
                binary_sets.append(current)
            for name in ("build_circuit", "eval_circuit", "pingpong_filter"):
                self.assertEqual(
                    hashlib.sha256(binary_sets[0][name]).hexdigest(),
                    hashlib.sha256(binary_sets[1][name]).hexdigest(),
                    name,
                )

            state_match = re.search(r"STATE_CODE='\n(.*?)\n'\n\nADOPT_GROUP_CODE=", HUNT.read_text(), re.DOTALL)
            self.assertIsNotNone(state_match)
            managed = (root / "managed-live").resolve()
            managed.mkdir()
            ledger = managed / "results.tsv"
            score = managed / "score.json"
            ledger.write_bytes(b"sealed-live-ledger\n")
            score.write_bytes(b'{"sealed": true}\n')
            os.chmod(ledger, 0o640)
            os.chmod(score, 0o600)
            state_dir = root / "managed-state"
            state_dir.mkdir()
            ledger_anchor = managed / ".ledger.anchor"
            score_anchor = managed / ".score.anchor"
            ledger_before = ledger.read_bytes()
            score_before = score.read_bytes()
            before_stat = os.stat(ledger)

            def state(action: str, label: str, target: Path, required: str, anchor: Path) -> None:
                subprocess.run(
                    [
                        "/usr/bin/python3", "-I", "-c", state_match.group(1), action, label,
                        str(target), str(state_dir / f"{label}.bin"), str(state_dir / f"{label}.json"),
                        required, str(anchor),
                    ],
                    check=True,
                )

            state("snapshot", "results.tsv", ledger, "required", ledger_anchor)
            state("snapshot", "score.json", score, "optional", score_anchor)
            bad_ops = managed / "ops.bin"
            bad_ops.write_bytes(b"invalid compressed ops")
            evaluator = root / "built-1/eval_circuit"
            private_ledger = (
                root
                / "a-much-longer-random-private-production-root/private-challenge-source/results.tsv"
            )
            private_ledger_before = private_ledger.read_bytes()
            evaluated = subprocess.run(
                [
                    str(evaluator), "--results-path", str(ledger), "--score-path", str(score),
                    "--note=runtime-path-binding-test",
                ],
                cwd=managed,
                env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(evaluated.returncode, 1, evaluated.stdout + evaluated.stderr)
            appended = ledger.read_bytes()[len(ledger_before):]
            self.assertEqual(appended.count(b"\n"), 1)
            self.assertIn(b"runtime-path-binding-test | load:", appended)
            self.assertEqual(private_ledger.read_bytes(), private_ledger_before)
            state("finalize", "results.tsv", ledger, "required", ledger_anchor)
            state("finalize", "score.json", score, "optional", score_anchor)
            after_stat = os.stat(ledger)
            stat_fields = lambda value: (
                value.st_dev, value.st_ino, value.st_nlink, value.st_mode, value.st_uid,
                value.st_gid, value.st_atime_ns, value.st_mtime_ns, getattr(value, "st_flags", None),
            )
            self.assertEqual(stat_fields(after_stat), stat_fields(before_stat))
            self.assertEqual(ledger.read_bytes(), ledger_before)
            self.assertEqual(score.read_bytes(), score_before)

    def test_progress_verifier_rejects_manifest_chain_ack_or_identity_corruption(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-p4-corruption-") as temporary:
            base = Path(temporary)
            harness = SyntheticHunt(base / "baseline")
            result = harness.run(start="10", count="3")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            source = (harness.prefilter / "hunt.sh").read_text()
            match = re.search(r"PROGRESS_RESUME_CODE='\n(.*?)\n'\n\nSCREEN_VALIDATOR", source, re.DOTALL)
            self.assertIsNotNone(match)
            manifest = json.loads((harness.progress / "manifest.json").read_text())

            def canonical_write(path: Path, document) -> None:
                path.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n")
                path.chmod(0o600)

            for label in ("manifest", "predecessor", "p3_instance", "physical_host", "ack", "orphan_ack", "symlink"):
                with self.subTest(label=label):
                    copied = base / f"corrupt-{label}"
                    shutil.copytree(harness.progress, copied, symlinks=True)
                    if label == "manifest":
                        document = json.loads((copied / "manifest.json").read_text())
                        document["range"]["count"] += 1
                        canonical_write(copied / "manifest.json", document)
                    elif label == "predecessor":
                        path = copied / "chunks/000000000001.json"
                        document = json.loads(path.read_text())
                        document["previous_receipt_sha256"] = "0" * 64
                        canonical_write(path, document)
                    elif label == "p3_instance":
                        path = copied / "chunks/000000000000.json"
                        document = json.loads(path.read_text())
                        document["instance"] = manifest["qualification"]["p3_instance"]
                        canonical_write(path, document)
                    elif label == "physical_host":
                        path = copied / "chunks/000000000000.json"
                        document = json.loads(path.read_text())
                        document["physical_host"]["gpu_uuid"] = manifest["qualification"]["p3_gpu_uuid"]
                        document["physical_host"]["machine_id_sha256"] = manifest["qualification"]["p3_machine_id_sha256"]
                        document["physical_host"]["fingerprint_sha256"] = manifest["qualification"]["p3_host_fingerprint_sha256"]
                        canonical_write(path, document)
                    elif label == "ack":
                        path = copied / "acks/000000000001.ack.json"
                        document = json.loads(path.read_text())
                        document["chunk_receipt_sha256"] = "0" * 64
                        canonical_write(path, document)
                    elif label == "orphan_ack":
                        shutil.copy2(
                            copied / "acks/000000000001.ack.json",
                            copied / "acks/000000000002.ack.json",
                        )
                    else:
                        path = copied / "chunks/000000000001.json"
                        path.unlink()
                        path.symlink_to(copied / "chunks/000000000000.json")
                    output = base / f"state-{label}.json"
                    lock_info = (copied / ".controller.lock").stat()
                    invocation = [
                        "/usr/bin/python3", "-I", "-c", match.group(1),
                        str(copied), f"{lock_info.st_dev}:{lock_info.st_ino}", str(output), str(base / f"survivors-{label}.txt"), str(base / f"instances-{label}.json"),
                        manifest["source_commit"], manifest["source_tree"],
                        manifest["source_parent_commit"], manifest["source_parent_tree"],
                        str(manifest["candidate_nonce"]), manifest["authority_namespace"],
                        manifest["ops_name"], manifest["checkpoint_name"],
                        manifest["prefilter_commit"], manifest["prefilter_tree"],
                        manifest["ops_sha256"], manifest["checkpoint_sha256"],
                        manifest["qualification"]["p3_receipt_sha256"], manifest["qualification"]["p3_instance"],
                        manifest["qualification"]["p3_gpu_uuid"], manifest["qualification"]["p3_machine_id_sha256"], manifest["qualification"]["p3_host_fingerprint_sha256"],
                        manifest["cpu_binary_sha256"], manifest["gpu_binary_sha256"], manifest["authorized_spend_cap_usd"],
                        str(manifest["range"]["from"]), str(manifest["range"]["count"]), str(manifest["chunking"]["max_count"]),
                    ]
                    rejected = subprocess.run(invocation, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    self.assertEqual(rejected.returncode, 2, rejected.stdout + rejected.stderr)
                    self.assertFalse(output.exists())

    def test_progress_initialization_recovers_every_exact_empty_partial_state(self) -> None:
        source = HUNT.read_text()
        match = re.search(r"PROGRESS_RESUME_CODE='\n(.*?)\n'\n\nSCREEN_VALIDATOR", source, re.DOTALL)
        self.assertIsNotNone(match)
        with tempfile.TemporaryDirectory(prefix="hunt-progress-init-recovery-") as temporary:
            root = Path(temporary)
            outputs = root / "outputs"
            outputs.mkdir(mode=0o700)

            def invoke(progress: Path, label: str) -> subprocess.CompletedProcess[str]:
                lock = progress / ".controller.lock"
                lock_info = lock.stat()
                return subprocess.run(
                    [
                        "/usr/bin/python3", "-I", "-c", match.group(1),
                        str(progress), f"{lock_info.st_dev}:{lock_info.st_ino}",
                        str(outputs / f"state-{label}.json"), str(outputs / f"survivors-{label}.txt"), str(outputs / f"instances-{label}.json"),
                        SOURCE_COMMIT, SOURCE_TREE, SOURCE_PARENT_COMMIT, SOURCE_PARENT_TREE,
                        str(CANDIDATE_NONCE), AUTHORITY_NAMESPACE, OPS_NAME, CHECKPOINT_NAME,
                        PREFILTER_COMMIT, PREFILTER_TREE,
                        "a" * 64, "b" * 64, "c" * 64, "qualification-instance",
                        "d" * 64, "e" * 64, "f" * 64,
                        "1" * 64, "2" * 64, "25", "10", "3", "2",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )

            baseline = root / "baseline"
            baseline.mkdir(mode=0o700)
            (baseline / ".controller.lock").touch(mode=0o600)
            baseline_result = invoke(baseline, "baseline")
            self.assertEqual(baseline_result.returncode, 0, baseline_result.stdout + baseline_result.stderr)
            manifest_payload = (baseline / "manifest.json").read_bytes()

            partials = {
                "marker_only": (0, "none"),
                "one_directory": (1, "none"),
                "all_directories": (4, "none"),
                "short_stage": (4, "short_stage"),
                "full_stage": (4, "full_stage"),
                "linked_publication": (4, "linked_publication"),
                "manifest_before_marker_cleanup": (4, "manifest"),
            }
            directory_names = ("chunks", "acks", "bundles", "postrun")
            for label, (directory_count, publication) in partials.items():
                with self.subTest(label=label):
                    progress = root / label
                    progress.mkdir(mode=0o700)
                    (progress / ".controller.lock").touch(mode=0o600)
                    (progress / ".initializing-v1").touch(mode=0o600)
                    for directory_name in directory_names[:directory_count]:
                        (progress / directory_name).mkdir(mode=0o700)
                    stage = progress / ".manifest.json.initializing"
                    if publication == "short_stage":
                        stage.write_bytes(manifest_payload[: len(manifest_payload) // 2])
                        stage.chmod(0o600)
                    elif publication in ("full_stage", "linked_publication"):
                        stage.write_bytes(manifest_payload)
                        stage.chmod(0o600)
                        if publication == "linked_publication":
                            os.link(stage, progress / "manifest.json")
                    elif publication == "manifest":
                        (progress / "manifest.json").write_bytes(manifest_payload)
                        (progress / "manifest.json").chmod(0o600)
                    result = invoke(progress, label)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(
                        set(path.name for path in progress.iterdir()),
                        {".controller.lock", "manifest.json", "chunks", "acks", "bundles", "postrun"},
                    )
                    self.assertEqual((progress / "manifest.json").read_bytes(), manifest_payload)

    def test_postrun_gpu_mismatch_blocks_final_receipt_after_acknowledged_screen(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-postrun-mismatch-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            gpu = harness.prefilter / "gpu_filter/pingpong_gpu"
            marker = harness.root / "screen-has-run"
            source = gpu.read_text()
            source = source.replace(
                "if '--screen' in args:\n",
                f"if '--screen' in args:\n    pathlib.Path({str(marker)!r}).write_text('yes\\n')\n",
                1,
            ).replace(
                "else:\n    for nonce in range(start, end + 1): print(nonce, rows.get(nonce, (nonce ^ (nonce >> 17)) & 1))\n",
                f"else:\n    for nonce in range(start, end + 1):\n        value = rows.get(nonce, (nonce ^ (nonce >> 17)) & 1)\n        if pathlib.Path({str(marker)!r}).exists() and nonce == 10: value += 1\n        print(nonce, value)\n",
                1,
            )
            gpu.write_text(source)
            gpu.chmod(0o755)
            result = harness.run(start="10", count="3")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("post-run exact CPU/GPU parity failed", result.stderr)
            self.assertTrue((harness.progress / "acks/000000000001.ack.json").is_file())
            self.assertFalse(harness.receipt.exists())
            self.assertFalse((harness.progress / "postrun/postrun-parity.tar").exists())

    def test_injected_cpu_failure_restores_ledger_cleans_workspace_and_precedes_gpu(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-cleanup-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            before = harness.ledger.read_bytes()
            executable(
                harness.challenge / "target/release/pingpong_filter",
                f"""#!/usr/bin/env python3
import os, pathlib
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
            (harness.prefilter / "gpu_filter/pingpong_filter.cu").unlink()
            harness.refresh_prefilter_archive()
            result = harness.run()
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("BLOCKED_LOCAL_NVCC", result.stderr)
            self.assertFalse(harness.log.exists())
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_dangling_install_marker_blocks_wrapper_before_private_builds(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-dangling-install-marker-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            marker = harness.challenge / ".pingpong-filter-installing"
            marker.symlink_to(harness.root / "missing-marker-target")
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("incomplete installer marker", result.stderr)
            self.assertTrue(marker.is_symlink())
            self.assertFalse((harness.root / "missing-marker-target").exists())
            self.assertFalse(harness.receipt.exists())
            self.assertFalse(harness.log.exists())

    def test_every_survivor_is_phase_ranked_then_trusted_and_receipted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-confirm-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n11\n")
            before = harness.ledger.read_bytes()
            result = harness.run(start="10", count="3")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            receipt = json.loads(harness.receipt.read_text())
            self.assertEqual(receipt["survivor_count"], 2)
            self.assertEqual(receipt["terminal"], "P4_WRAPPER_OVERLAY_LOCAL_CONFIRMATIONS_COMPLETE")
            self.assertEqual(
                receipt["evidence_classification"],
                "discovery_only_local_diagnostic",
            )
            self.assertFalse(receipt["candidate_admission_authority"])
            self.assertTrue(receipt["official_untouched_9024_replay_required"])
            self.assertTrue(receipt["independent_reproduction_required"])
            self.assertEqual(
                receipt["confirmation_evidence_classification"],
                "wrapper_overlay_local_evaluator_confirmation_only",
            )
            self.assertTrue(receipt["official_evaluator_replay_required_before_candidate_admission"])
            trusted = receipt["trusted_triples"]
            core_trusted = []
            for item in trusted:
                bundle = harness.progress / "bundles" / f"{item['nonce']}.tar"
                self.assertEqual(
                    item["evidence_classification"],
                    "wrapper_overlay_local_evaluator_confirmation_only",
                )
                self.assertTrue(item["official_evaluator_replay_required"])
                self.assertFalse(item["is_validator"])
                self.assertEqual(Path(item["evidence_bundle_path"]).resolve(), bundle.resolve())
                self.assertEqual(item["evidence_bundle_sha256"], hashlib.sha256(bundle.read_bytes()).hexdigest())
                self.assertEqual(item["producer_runtime"]["schema"], "pingpong-p4-producer-runtime-v1")
                self.assertEqual(
                    item["producer_runtime"]["binaries"]["build_circuit_sha256"],
                    receipt["binaries"]["build_circuit"]["sha256"],
                )
                core_trusted.append({
                    key: value for key, value in item.items()
                    if key not in {
                        "evidence_classification", "official_evaluator_replay_required",
                        "is_validator", "evidence_bundle_path", "evidence_bundle_sha256",
                        "producer_runtime",
                    }
                })
            self.assertEqual(
                core_trusted,
                [
                    {
                        "nonce": 10,
                        "classical": 0,
                        "phase": 0,
                        "ancilla": 0,
                        "avg_t": "908000.000",
                        "status": "OK",
                        "candidate_ops_size": OPS_SIZE,
                        "candidate_ops_sha256": SYNTHETIC_OPS_SHA256,
                    },
                    {
                        "nonce": 11,
                        "classical": 0,
                        "phase": 2,
                        "ancilla": 0,
                        "avg_t": "908000.000",
                        "status": "FAIL",
                        "candidate_ops_size": OPS_SIZE,
                        "candidate_ops_sha256": SYNTHETIC_OPS_SHA256,
                    },
                ],
            )
            calls = harness.log.read_text().splitlines()
            self.assertEqual([line for line in calls if line.startswith("BUILDER ")], ["BUILDER 10", "BUILDER 11"])
            self.assertEqual([line for line in calls if line.startswith("EVALUATOR ")], ["EVALUATOR 10", "EVALUATOR 11"])
            self.assertEqual(harness.ledger.read_bytes(), before)
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_resume_reuses_verified_survivor_bundles_without_duplicate_evaluation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-bundle-resume-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            first = harness.run(start="10", count="3", instance="p4-worker-a")
            self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
            bundle = harness.progress / "bundles/10.tar"
            first_bundle_sha = hashlib.sha256(bundle.read_bytes()).hexdigest()
            first_receipt = json.loads(harness.receipt.read_text())
            first_build_sha = first_receipt["binaries"]["build_circuit"]["sha256"]
            first_eval_sha = first_receipt["binaries"]["eval_circuit"]["sha256"]
            first_cargo_sha = first_receipt["runtime_build"]["toolchains"]["cargo"]["sha256"]
            first_calls = harness.log.read_text().splitlines()
            self.assertEqual(first_calls.count("BUILDER 10"), 1)
            self.assertEqual(first_calls.count("EVALUATOR 10"), 1)

            harness.receipt = harness.root / "receipt-resumed.json"
            with (harness.challenge / "target/release/build_circuit").open("a") as output:
                output.write("# second-build-byte-identity\n")
            with (harness.challenge / "target/release/eval_circuit").open("a") as output:
                output.write("# second-eval-byte-identity\n")
            with (harness.fakebin / "cargo").open("a") as output:
                output.write("# second-cargo-byte-identity\n")
            second = harness.run(start="10", count="3", instance="p4-worker-b")
            self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
            calls = harness.log.read_text().splitlines()
            self.assertEqual(calls.count("BUILDER 10"), 1)
            self.assertEqual(calls.count("EVALUATOR 10"), 1)
            self.assertEqual(hashlib.sha256(bundle.read_bytes()).hexdigest(), first_bundle_sha)
            resumed_receipt = json.loads(harness.receipt.read_text())
            trusted = resumed_receipt["trusted_triples"][0]
            self.assertEqual(trusted["producer_runtime"]["binaries"]["build_circuit_sha256"], first_build_sha)
            self.assertEqual(trusted["producer_runtime"]["binaries"]["eval_circuit_sha256"], first_eval_sha)
            self.assertEqual(trusted["producer_runtime"]["toolchains"]["cargo"]["sha256"], first_cargo_sha)
            self.assertNotEqual(resumed_receipt["binaries"]["build_circuit"]["sha256"], first_build_sha)
            self.assertNotEqual(resumed_receipt["binaries"]["eval_circuit"]["sha256"], first_eval_sha)

    def test_survivor_bundle_double_swap_uses_one_snapshot_and_final_receipt_rebinds_original(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-bundle-double-swap-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            first = harness.run(start="10", count="1", instance="p4-worker-a")
            self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
            bundle = harness.progress / "bundles/10.tar"
            original_sha = hashlib.sha256(bundle.read_bytes()).hexdigest()
            saved = harness.root / "bundle-a.saved"
            shutil.copy2(bundle, saved)
            saved.chmod(0o600)
            alternate = harness.root / "bundle-b.invalid"
            alternate.write_bytes(b"reviewer-forged-bundle-b\n")
            alternate.chmod(0o600)

            snapshot_needle = "    bundle_bytes = safe_bytes(path, 256 * 1024 * 1024, sealed=True)\n"
            snapshot_replacement = (
                snapshot_needle
                + '    if mode == "verify": os.replace('
                + json.dumps(str(alternate))
                + ", bundle_path)\n"
            )
            harness.replace_wrapper_once(snapshot_needle, snapshot_replacement)
            receipt_needle = "RECEIPT_MODE=p4\n"
            restore_command = (
                '"$CORE_PYTHON" -I -c \'import os,sys; os.replace(sys.argv[1], sys.argv[2])\' '
                + json.dumps(str(saved))
                + " "
                + json.dumps(str(bundle))
                + "\n"
            )
            harness.replace_wrapper_once(receipt_needle, restore_command + receipt_needle)
            harness.receipt = harness.root / "receipt-resumed.json"
            second = harness.run(start="10", count="1", instance="p4-worker-b")
            self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
            self.assertEqual(hashlib.sha256(bundle.read_bytes()).hexdigest(), original_sha)
            trusted = json.loads(harness.receipt.read_text())["trusted_triples"]
            self.assertEqual(len(trusted), 1)
            self.assertEqual((trusted[0]["nonce"], trusted[0]["phase"]), (10, 0))

    def test_survivor_bundle_rejects_canonical_json_bool_integer_alias(self) -> None:
        import io
        import tarfile

        with tempfile.TemporaryDirectory(prefix="hunt-bundle-type-alias-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            first = harness.run(start="10", count="1", instance="p4-worker-a")
            self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
            bundle = harness.progress / "bundles/10.tar"
            with tarfile.open(bundle, "r:") as archive:
                members = archive.getmembers()
                contents = {}
                for member in members:
                    extracted = archive.extractfile(member)
                    self.assertIsNotNone(extracted)
                    contents[member.name] = extracted.read()
            manifest = json.loads(contents["manifest.json"].decode("ascii"))
            self.assertEqual(manifest["trusted_result"]["classical"], 0)
            self.assertIs(type(manifest["trusted_result"]["classical"]), int)
            manifest["trusted_result"]["classical"] = False
            contents["manifest.json"] = (
                json.dumps(manifest, sort_keys=True, indent=2, allow_nan=False) + "\n"
            ).encode("ascii")
            stage = harness.progress / "bundles/.10.boolean-alias.tmp"
            with tarfile.open(stage, "w", format=tarfile.GNU_FORMAT) as archive:
                for name in sorted(contents):
                    data = contents[name]
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mode = 0o400
                    info.uid = info.gid = info.mtime = 0
                    info.uname = info.gname = ""
                    archive.addfile(info, io.BytesIO(data))
            stage.chmod(0o600)
            os.replace(stage, bundle)

            harness.receipt = harness.root / "receipt-resumed.json"
            second = harness.run(start="10", count="1", instance="p4-worker-b")
            self.assertEqual(second.returncode, 2, second.stdout + second.stderr)
            self.assertIn("existing survivor bundle failed strict verification", second.stderr)
            self.assertFalse(harness.receipt.exists())

    def test_survivor_bundle_rejects_noncanonical_row_and_status_mismatch(self) -> None:
        import io
        import tarfile

        with tempfile.TemporaryDirectory(prefix="hunt-bundle-row-domain-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            first = harness.run(start="10", count="1", instance="p4-worker-a")
            self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
            bundle = harness.progress / "bundles/10.tar"
            original = bundle.read_bytes()

            for label in ("leading-zero", "status-mismatch"):
                with self.subTest(label=label):
                    with tarfile.open(fileobj=io.BytesIO(original), mode="r:") as archive:
                        contents = {}
                        for member in archive.getmembers():
                            extracted = archive.extractfile(member)
                            self.assertIsNotNone(extracted)
                            contents[member.name] = extracted.read()
                    manifest = json.loads(contents["manifest.json"].decode("ascii"))
                    row = contents["trusted-row.tsv"].decode("ascii").rstrip("\n").split("\t")
                    if label == "leading-zero":
                        row[1] = "00"
                    else:
                        row[5] = "FAIL"
                        manifest["trusted_result"]["status"] = "FAIL"
                    contents["trusted-row.tsv"] = ("\t".join(row) + "\n").encode("ascii")
                    manifest["files"]["trusted-row.tsv"] = {
                        "size": len(contents["trusted-row.tsv"]),
                        "sha256": hashlib.sha256(contents["trusted-row.tsv"]).hexdigest(),
                    }
                    contents["manifest.json"] = (
                        json.dumps(manifest, sort_keys=True, indent=2, allow_nan=False) + "\n"
                    ).encode("ascii")
                    stage = harness.progress / f"bundles/.10.{label}.tmp"
                    with tarfile.open(stage, "w", format=tarfile.GNU_FORMAT) as archive:
                        for name in sorted(contents):
                            data = contents[name]
                            info = tarfile.TarInfo(name)
                            info.size = len(data)
                            info.mode = 0o400
                            info.uid = info.gid = info.mtime = 0
                            info.uname = info.gname = ""
                            archive.addfile(info, io.BytesIO(data))
                    stage.chmod(0o600)
                    os.replace(stage, bundle)
                    harness.receipt = harness.root / f"receipt-{label}.json"
                    result = harness.run(start="10", count="1", instance="p4-worker-b")
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertIn("existing survivor bundle failed strict verification", result.stderr)
                    self.assertFalse(harness.receipt.exists())
                    bundle.write_bytes(original)
                    bundle.chmod(0o600)

    def test_final_receipt_rejects_outer_trusted_row_drift_from_immutable_bundle(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-bundle-final-binding-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            receipt_needle = "RECEIPT_MODE=p4\n"
            mutate = (
                '"$CORE_PYTHON" -I -c \'import os,sys; p=sys.argv[1]; '
                'f=open(p, encoding="ascii"); rows=f.read().splitlines(); f.close(); '
                'fields=rows[0].split("\\t"); fields[2]=str(int(fields[2])+1); '
                'stage=p+".review-swap"; out=open(stage,"x",encoding="ascii",newline="\\n"); '
                'out.write("\\t".join(fields)+"\\n"); out.flush(); os.fsync(out.fileno()); '
                'out.close(); os.replace(stage,p); d=os.open(os.path.dirname(p),os.O_RDONLY); '
                'os.fsync(d); os.close(d)\' "$W/trusted.tsv"\n'
            )
            harness.replace_wrapper_once(receipt_needle, mutate + receipt_needle)
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("failed to publish machine-readable run receipt", result.stderr)
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(harness.ledger.read_bytes(), b"sealed-ledger\n")

    def test_final_receipt_reapplies_full_survivor_bundle_contract_after_shell_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-bundle-final-contract-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            mutator = harness.root / "forge-bundle-and-outer-row.py"
            mutator.write_text(
                """import hashlib, io, json, os, sys, tarfile
bundle, trusted = sys.argv[1:]
with tarfile.open(bundle, "r:") as archive:
    contents = {}
    for member in archive.getmembers():
        extracted = archive.extractfile(member)
        if extracted is None: raise SystemExit(2)
        contents[member.name] = extracted.read()
manifest = json.loads(contents["manifest.json"].decode("ascii"))
manifest["is_validator"] = True
manifest["progress_manifest_sha256"] = "9" * 64
contents["manifest.json"] = (json.dumps(manifest, sort_keys=True, indent=2, allow_nan=False) + "\\n").encode("ascii")
stage = bundle + ".review-forgery"
with tarfile.open(stage, "w", format=tarfile.GNU_FORMAT) as archive:
    for name in sorted(contents):
        data = contents[name]
        info = tarfile.TarInfo(name)
        info.size = len(data); info.mode = 0o400; info.uid = 0; info.gid = 0
        info.uname = ""; info.gname = ""; info.mtime = 0
        archive.addfile(info, io.BytesIO(data))
os.chmod(stage, 0o600)
with open(stage, "rb") as source: forged_sha = hashlib.sha256(source.read()).hexdigest()
os.replace(stage, bundle)
with open(trusted, encoding="ascii") as source: fields = source.read().rstrip("\\n").split("\\t")
fields[-1] = forged_sha
trusted_stage = trusted + ".review-forgery"
with open(trusted_stage, "x", encoding="ascii", newline="\\n") as output:
    output.write("\\t".join(fields) + "\\n"); output.flush(); os.fsync(output.fileno())
os.replace(trusted_stage, trusted)
for path in (os.path.dirname(bundle), os.path.dirname(trusted)):
    descriptor = os.open(path, os.O_RDONLY); os.fsync(descriptor); os.close(descriptor)
"""
            )
            receipt_needle = "RECEIPT_MODE=p4\n"
            mutation = (
                '"$CORE_PYTHON" -I '
                + json.dumps(str(mutator))
                + ' "$PROGRESS_DIR/bundles/10.tar" "$W/trusted.tsv"\n'
            )
            harness.replace_wrapper_once(receipt_needle, mutation + receipt_needle)
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("failed to publish machine-readable run receipt", result.stderr)
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(harness.ledger.read_bytes(), b"sealed-ledger\n")

    def test_final_receipt_rejects_self_consistent_bundle_ops_and_ledger_forgery(self) -> None:
        mutator_source = """import hashlib, io, json, os, sys, tarfile
mode, bundle, trusted = sys.argv[1:]
with tarfile.open(bundle, "r:") as archive:
    contents = {member.name: archive.extractfile(member).read() for member in archive.getmembers()}
manifest = json.loads(contents["manifest.json"].decode("ascii"))
outer_fields = open(trusted, encoding="ascii").read().rstrip("\\n").split("\\t")
if mode == "ops":
    contents["ops.bin"] = b"FORGED"
    digest = hashlib.sha256(contents["ops.bin"]).hexdigest()
    trusted_fields = contents["trusted-row.tsv"].decode("ascii").rstrip("\\n").split("\\t")
    trusted_fields[6:8] = [str(len(contents["ops.bin"])), digest]
    contents["trusted-row.tsv"] = ("\\t".join(trusted_fields) + "\\n").encode("ascii")
    outer_fields[6:8] = trusted_fields[6:8]
    manifest["trusted_result"]["candidate_ops_size"] = len(contents["ops.bin"])
    manifest["trusted_result"]["candidate_ops_sha256"] = digest
else:
    contents["ledger-row.tsv"] = b"forged\\n"
for name in ("ops.bin", "trusted-row.tsv", "ledger-row.tsv"):
    manifest["files"][name] = {"size": len(contents[name]), "sha256": hashlib.sha256(contents[name]).hexdigest()}
contents["manifest.json"] = (json.dumps(manifest, sort_keys=True, indent=2, allow_nan=False) + "\\n").encode("ascii")
stage = bundle + ".review-forgery"
with tarfile.open(stage, "w", format=tarfile.GNU_FORMAT) as archive:
    for name in sorted(contents):
        data = contents[name]
        info = tarfile.TarInfo(name); info.size = len(data); info.mode = 0o400
        info.uid = 0; info.gid = 0; info.uname = ""; info.gname = ""; info.mtime = 0
        archive.addfile(info, io.BytesIO(data))
os.chmod(stage, 0o600)
with open(stage, "rb") as source: outer_fields[-1] = hashlib.sha256(source.read()).hexdigest()
os.replace(stage, bundle)
trusted_stage = trusted + ".review-forgery"
with open(trusted_stage, "x", encoding="ascii", newline="\\n") as output:
    output.write("\\t".join(outer_fields) + "\\n"); output.flush(); os.fsync(output.fileno())
os.replace(trusted_stage, trusted)
"""
        for mode in ("ops", "ledger"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix=f"hunt-bundle-final-{mode}-") as temporary:
                harness = SyntheticHunt(Path(temporary))
                harness.screen_survivors.write_text("10\n")
                mutator = harness.root / "forge-bundle-semantics.py"
                mutator.write_text(mutator_source)
                receipt_needle = "RECEIPT_MODE=p4\n"
                mutation = (
                    '"$CORE_PYTHON" -I '
                    + json.dumps(str(mutator))
                    + " "
                    + mode
                    + ' "$PROGRESS_DIR/bundles/10.tar" "$W/trusted.tsv"\n'
                )
                harness.replace_wrapper_once(receipt_needle, mutation + receipt_needle)
                result = harness.run(start="10", count="1")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("failed to publish machine-readable run receipt", result.stderr)
                self.assertFalse(harness.receipt.exists())
                self.assertEqual(harness.ledger.read_bytes(), b"sealed-ledger\n")

    def test_final_receipt_seals_progress_p3_and_host_inputs_inside_publisher(self) -> None:
        mutations = {
            "durable-ack": """import os, sys
path = sys.argv[1]
with open(path, "ab") as output: output.write(b"x"); output.flush(); os.fsync(output.fileno())
""",
            "progress-instances": """import json, os, sys
path = sys.argv[1]
with open(path, encoding="ascii") as source: document = json.load(source)
document[0]["provider"] = "forged-provider"
document[0]["receipt_sha256"] = "9" * 64
stage = path + ".review-forgery"
with open(stage, "x", encoding="ascii", newline="\\n") as output:
    json.dump(document, output, sort_keys=True, indent=2, allow_nan=False); output.write("\\n"); output.flush(); os.fsync(output.fileno())
os.replace(stage, path)
descriptor = os.open(os.path.dirname(path), os.O_RDONLY); os.fsync(descriptor); os.close(descriptor)
""",
            "p3-receipt": """import os, sys
path = sys.argv[1]
with open(path, "ab") as output: output.write(b"review-drift\\n"); output.flush(); os.fsync(output.fileno())
""",
            "p3-receipt-replaced": """import os, sys
path = sys.argv[1]
payload = open(path, "rb").read()
stage = path + ".same-bytes-new-inode"
with open(stage, "xb") as output:
    os.fchmod(output.fileno(), 0o600); output.write(payload); output.flush(); os.fsync(output.fileno())
os.replace(stage, path)
""",
            "p3-local-identity": """import os, sys
path = sys.argv[1]
payload = open(path, "rb").read()
stage = path + ".same-bytes-new-inode"
with open(stage, "xb") as output:
    os.fchmod(output.fileno(), 0o600); output.write(payload); output.flush(); os.fsync(output.fileno())
os.replace(stage, path)
""",
            "p4-bind-attestation": """import os, sys
path = sys.argv[1]
with open(path, "ab") as output: output.write(b"review-drift\\n"); output.flush(); os.fsync(output.fileno())
""",
            "p4-bind-attestation-replaced": """import os, sys
path = sys.argv[1]
payload = open(path, "rb").read()
stage = path + ".same-bytes-new-inode"
with open(stage, "xb") as output:
    os.fchmod(output.fileno(), 0o600); output.write(payload); output.flush(); os.fsync(output.fileno())
os.replace(stage, path)
""",
            "p4-bind-attestation-unsealed": """import os, sys
path = sys.argv[1]
payload = open(path, "rb").read()
stage = path + ".self-consistent-unsealed"
with open(stage, "xb") as output:
    os.fchmod(output.fileno(), 0o644); output.write(payload); output.flush(); os.fsync(output.fileno())
os.replace(stage, path)
""",
            "host-device": """import hashlib, json, os, sys
device_path, host_path = sys.argv[1:]
with open(device_path, encoding="ascii") as source: device = json.load(source)
with open(host_path, encoding="ascii") as source: host = json.load(source)
device["gpu_uuid"] = "GPU-99999999-8888-7777-6666-555555555555"
host["gpu_uuid"] = device["gpu_uuid"]
for key, value in (("machine_id_sha256", b"forged-machine"), ("hostname_sha256", b"forged-host"), ("fingerprint_sha256", b"forged-fingerprint")):
    host[key] = hashlib.sha256(value).hexdigest()
for path, document in ((device_path, device), (host_path, host)):
    stage = path + ".review-forgery"
    with open(stage, "x", encoding="ascii", newline="\\n") as output:
        json.dump(document, output, sort_keys=True, indent=2, allow_nan=False); output.write("\\n"); output.flush(); os.fsync(output.fileno())
    os.replace(stage, path)
""",
        }
        for label, source in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix=f"hunt-final-input-{label}-") as temporary:
                harness = SyntheticHunt(Path(temporary))
                script = harness.root / f"mutate-{label}.py"
                script.write_text(source)
                if label == "durable-ack":
                    arguments = ' "$PROGRESS_DIR/acks/000000000000.ack.json"'
                elif label == "progress-instances":
                    arguments = ' "$PROGRESS_INSTANCES"'
                elif label in ("p3-receipt", "p3-receipt-replaced"):
                    arguments = ' "$P3_LOCAL_RECEIPT"'
                elif label == "p3-local-identity":
                    arguments = ' "$P3_LOCAL_IDENTITY"'
                elif label in (
                    "p4-bind-attestation",
                    "p4-bind-attestation-replaced",
                    "p4-bind-attestation-unsealed",
                ):
                    arguments = ' "$P4_BIND_ATTESTATION"'
                else:
                    arguments = ' "$W/gpu-device.json" "$W/physical-host.json"'
                receipt_needle = "RECEIPT_MODE=p4\n"
                mutation = '"$CORE_PYTHON" -I ' + json.dumps(str(script)) + arguments + "\n"
                harness.replace_wrapper_once(receipt_needle, mutation + receipt_needle)
                result = harness.run(start="10", count="1")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("failed to publish machine-readable run receipt", result.stderr)
                self.assertFalse(harness.receipt.exists())
                self.assertEqual(harness.ledger.read_bytes(), b"sealed-ledger\n")

    @unittest.skipUnless(sys.platform.startswith("linux"), "FIFO open behavior requires Linux")
    def test_final_publisher_rejects_p3_custody_and_attestation_fifos(self) -> None:
        mutator_source = """import os, sys
path = sys.argv[1]
os.replace(path, path + ".held-regular")
os.mkfifo(path, 0o600)
os.chmod(path, 0o600)
"""
        targets = {
            "p3-custody": ' "$P3_LOCAL_RECEIPT"',
            "p4-bind-attestation": ' "$P4_BIND_ATTESTATION"',
        }
        for label, arguments in targets.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix=f"hunt-final-fifo-{label}-") as temporary:
                harness = SyntheticHunt(Path(temporary))
                script = harness.root / f"fifo-{label}.py"
                script.write_text(mutator_source)
                receipt_needle = "RECEIPT_MODE=p4\n"
                mutation = '"$CORE_PYTHON" -I ' + json.dumps(str(script)) + arguments + "\n"
                harness.replace_wrapper_once(receipt_needle, mutation + receipt_needle)
                result = harness.run(start="10", count="1", timeout=30)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("failed to publish machine-readable run receipt", result.stderr)
                self.assertFalse(harness.receipt.exists())
                self.assertEqual(harness.ledger.read_bytes(), b"sealed-ledger\n")

    @unittest.skipUnless(sys.platform.startswith("linux"), "FIFO open behavior requires Linux")
    def test_hash_file_regular_to_fifo_races_fail_bounded_before_final_publication(self) -> None:
        targets = {
            "p4-bind-attestation": "p3-v3.attestation.json",
            "p3-local-identity": "p3-v3.local.identity.json",
        }
        for label, suffix in targets.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix=f"hunt-hash-file-fifo-{label}-") as temporary:
                harness = SyntheticHunt(Path(temporary))
                marker = harness.root / "hash-file-open.ready"
                release = harness.root / "hash-file-open.release"
                wrapper = harness.prefilter / "hunt.sh"
                source = wrapper.read_text()
                hash_start = source.index("hash_file() {")
                hash_end = source.index("\n}\n\ncheck_hash() {", hash_start)
                hash_function = source[hash_start:hash_end]
                before_match = re.search(
                    r"(?m)^(?P<indent> *)before = os\.lstat\(path\)$",
                    hash_function,
                )
                self.assertIsNotNone(before_match, "missing generic hash_file lstat boundary")
                indent = before_match.group("indent")
                pause = (
                    f"{before_match.group(0)}\n"
                    f"{indent}if path.endswith({json.dumps(suffix)}):\n"
                    f'{indent}    with open({json.dumps(str(marker))}, "x", encoding="ascii") as output: output.write(path)\n'
                    f"{indent}    import time\n"
                    f"{indent}    while not os.path.exists({json.dumps(str(release))}): time.sleep(0.01)"
                )
                hash_function = (
                    hash_function[:before_match.start()]
                    + pause
                    + hash_function[before_match.end():]
                )
                wrapper.write_text(source[:hash_start] + hash_function + source[hash_end:])
                wrapper.chmod(0o755)

                command, env = harness.invocation(start="10", count="1")
                controller = harness.start_ack_controller()
                process = subprocess.Popen(
                    command,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                target = None
                try:
                    deadline = time.monotonic() + 30
                    while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.01)
                    if not marker.exists():
                        stdout, stderr = process.communicate(timeout=5)
                        self.fail("wrapper never reached the final hash_file open boundary\n" + stdout + stderr)
                    target = Path(marker.read_text(encoding="ascii"))
                    self.assertTrue(target.is_file(), f"hash_file target is not a regular file: {target}")
                    self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                    os.replace(target, target.with_name(target.name + ".held-regular"))
                    os.mkfifo(target, 0o600)
                    target.chmod(0o600)
                    release.write_text("release\n")
                    try:
                        stdout, stderr = process.communicate(timeout=3)
                    except subprocess.TimeoutExpired:
                        writer = os.open(target, os.O_WRONLY | os.O_NONBLOCK)
                        os.close(writer)
                        stdout, stderr = process.communicate(timeout=8)
                        self.fail(f"generic hash_file blocked on the swapped {label} FIFO\n" + stdout + stderr)
                finally:
                    stop_ack_controller(controller)
                    if process.poll() is None:
                        release.write_text("release\n")
                        if target is not None:
                            try:
                                writer = os.open(target, os.O_WRONLY | os.O_NONBLOCK)
                            except OSError:
                                writer = -1
                            if writer >= 0:
                                os.close(writer)
                        process.terminate()
                        process.communicate(timeout=8)
                self.assertEqual(process.returncode, 2, stdout + stderr)
                self.assertNotIn("Traceback", stderr)
                self.assertFalse(harness.receipt.exists())
                self.assertEqual(harness.ledger.read_bytes(), b"sealed-ledger\n")

    def test_final_receipt_rejects_atomic_postrun_replacement_after_shell_precheck(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-postrun-final-swap-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            receipt_needle = "RECEIPT_MODE=p4\n"
            mutate = (
                '"$CORE_PYTHON" -I -c \'import os,sys; p=sys.argv[1]; '
                'f=open(p,"rb"); data=f.read(); f.close(); stage=p+".review-swap"; '
                'out=open(stage,"xb"); os.fchmod(out.fileno(),0o600); out.write(data+b"x"*10240); '
                'out.flush(); os.fsync(out.fileno()); out.close(); os.replace(stage,p); '
                'd=os.open(os.path.dirname(p),os.O_RDONLY); os.fsync(d); os.close(d)\' '
                '"$P4_POSTRUN_BUNDLE_PATH"\n'
            )
            harness.replace_wrapper_once(receipt_needle, mutate + receipt_needle)
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("failed to publish machine-readable run receipt", result.stderr)
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(harness.ledger.read_bytes(), b"sealed-ledger\n")

    def test_nonce_varying_rebuilt_artifact_reaches_trusted_evaluator(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-varying-artifact-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            harness.builder_mode.write_text("varying\n")
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = harness.log.read_text().splitlines()
            self.assertIn("BUILDER 10", calls)
            self.assertIn("EVALUATOR 10", calls)

    def test_rebuilt_artifact_with_bad_header_never_reaches_evaluator(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-bad-artifact-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            harness.builder_mode.write_text("bad-header\n")
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("rebuilt artifact", result.stderr)
            calls = harness.log.read_text().splitlines()
            self.assertIn("BUILDER 10", calls)
            self.assertNotIn("EVALUATOR 10", calls)

    def test_evaluator_artifact_mutation_is_rejected_and_managed_state_is_restored(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-eval-artifact-mutation-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            before = harness.ledger.read_bytes()
            executable(
                harness.challenge / "target/release/eval_circuit",
                f"""#!/usr/bin/env python3
import os, pathlib
with pathlib.Path({str(harness.ledger)!r}).open('ab') as ledger: ledger.write(b'mutating-evaluator-drift\\n')
pathlib.Path({str(harness.score)!r}).write_text('{{"score": 1}}\\n')
os.truncate('ops.bin', os.stat('ops.bin').st_size - 1)
raise SystemExit(74)
""",
            )
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("post-evaluator nonce-10 artifact", result.stderr)
            self.assertEqual(harness.ledger.read_bytes(), before)
            self.assertFalse(harness.score.exists())
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_evaluator_score_json_state_is_restored_for_present_and_absent_inputs(self) -> None:
        for initially_present in (True, False):
            with self.subTest(initially_present=initially_present):
                with tempfile.TemporaryDirectory(prefix="hunt-score-restore-red-") as temporary:
                    harness = SyntheticHunt(Path(temporary))
                    harness.screen_survivors.write_text("10\n")
                    original = b'{"score": 1153834932}\n'
                    if initially_present:
                        harness.score.write_bytes(original)
                        harness.score.chmod(0o640)
                        fixed_ns = 1_700_000_000_123_456_789
                        os.utime(harness.score, ns=(fixed_ns, fixed_ns))
                        score_link = harness.root / "score.hardlink"
                        os.link(harness.score, score_link)
                        before_stat = harness.score.stat()
                    result = harness.run(start="10", count="1")
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    if initially_present:
                        self.assertEqual(harness.score.read_bytes(), original)
                        after_stat = harness.score.stat()
                        self.assertEqual(after_stat.st_ino, before_stat.st_ino)
                        self.assertEqual(after_stat.st_nlink, before_stat.st_nlink)
                        self.assertEqual(after_stat.st_mode, before_stat.st_mode)
                        self.assertEqual(after_stat.st_atime_ns, before_stat.st_atime_ns)
                        self.assertEqual(after_stat.st_mtime_ns, before_stat.st_mtime_ns)
                        self.assertEqual(score_link.read_bytes(), original)
                    else:
                        self.assertFalse(harness.score.exists())

    def test_evaluator_path_replacement_restores_original_managed_inodes_and_hardlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-replace-restore-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            harness.score.write_bytes(b'{"score": 1153834932}\n')
            harness.ledger.chmod(0o640)
            harness.score.chmod(0o600)
            fixed_ns = 1_700_000_000_123_456_789
            os.utime(harness.ledger, ns=(fixed_ns, fixed_ns))
            os.utime(harness.score, ns=(fixed_ns + 1, fixed_ns + 1))
            ledger_link = harness.root / "results.external-link"
            score_link = harness.root / "score.external-link"
            os.link(harness.ledger, ledger_link)
            os.link(harness.score, score_link)
            ledger_bytes = harness.ledger.read_bytes()
            score_bytes = harness.score.read_bytes()
            ledger_stat = harness.ledger.stat()
            score_stat = harness.score.stat()
            executable(
                harness.challenge / "target/release/eval_circuit",
                f"""#!/usr/bin/env python3
import os, pathlib
ledger = pathlib.Path({str(harness.ledger)!r})
score = pathlib.Path({str(harness.score)!r})
ledger_tmp = ledger.with_name('results.replacement')
score_tmp = score.with_name('score.replacement')
ledger_tmp.write_bytes(ledger.read_bytes() + b'1\\t{SOURCE_COMMIT}\\t908000.000\\t0.000\\t{QUBITS}\\t12550038\\tOK\\tpingpong-hunt-10\\n')
score_tmp.write_text('{{"score": 1149528000}}\\n')
os.replace(ledger_tmp, ledger)
os.replace(score_tmp, score)
print('classical mismatches  : 0')
print('phase-garbage batches : 0')
print('ancilla-garbage batches : 0')
print('avg executed Toffoli : 908000.000')
print('qubits               : {QUBITS}')
print('=== experiment OK ===')
""",
            )
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for path, link, original, before in (
                (harness.ledger, ledger_link, ledger_bytes, ledger_stat),
                (harness.score, score_link, score_bytes, score_stat),
            ):
                after = path.stat()
                self.assertEqual(path.read_bytes(), original)
                self.assertEqual(link.read_bytes(), original)
                self.assertEqual((after.st_dev, after.st_ino), (before.st_dev, before.st_ino))
                self.assertEqual(after.st_nlink, before.st_nlink)
                self.assertEqual(after.st_mode, before.st_mode)
                self.assertEqual(after.st_atime_ns, before.st_atime_ns)
                self.assertEqual(after.st_mtime_ns, before.st_mtime_ns)
            self.assertTrue(harness.receipt.exists())

    def test_nonregular_managed_path_replacement_fails_closed_and_preserves_recovery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-nonregular-recovery-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            harness.score.write_bytes(b'{"score": 1153834932}\n')
            original_score_inode = harness.score.stat().st_ino
            executable(
                harness.challenge / "target/release/eval_circuit",
                f"""#!/usr/bin/env python3
import pathlib
ledger = pathlib.Path({str(harness.ledger)!r})
score = pathlib.Path({str(harness.score)!r})
with ledger.open('ab') as output:
    output.write(b'1\\t{SOURCE_COMMIT}\\t908000.000\\t0.000\\t{QUBITS}\\t12550038\\tOK\\tpingpong-hunt-10\\n')
score.unlink()
score.mkdir()
print('classical mismatches  : 0')
print('phase-garbage batches : 0')
print('ancilla-garbage batches : 0')
print('avg executed Toffoli : 908000.000')
print('qubits               : {QUBITS}')
print('=== experiment OK ===')
""",
            )
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("refusing to replace nonregular evaluator-created score.json", result.stderr)
            self.assertIn("recovery evidence preserved at", result.stderr)
            self.assertTrue(harness.score.is_dir())
            anchors = list(harness.challenge.glob(".pingpong-hunt-managed.*.score.json"))
            self.assertEqual(len(anchors), 1)
            self.assertEqual(anchors[0].stat().st_ino, original_score_inode)
            self.assertEqual(len(list(harness.tmpdir.glob("pingpong-hunt.*"))), 1)
            self.assertFalse(harness.receipt.exists())

    def test_nonregular_score_json_is_rejected_before_cpu_or_gpu_execution(self) -> None:
        for kind in ("symlink", "directory"):
            with self.subTest(kind=kind):
                with tempfile.TemporaryDirectory(prefix="hunt-score-type-red-") as temporary:
                    harness = SyntheticHunt(Path(temporary))
                    target = harness.root / "score-target.json"
                    target.write_bytes(b"preserve-me\n")
                    if kind == "symlink":
                        harness.score.symlink_to(target)
                    else:
                        harness.score.mkdir()
                    result = harness.run(start="10", count="1")
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertIn("score.json", result.stderr)
                    if harness.log.exists():
                        calls = harness.log.read_text().splitlines()
                        self.assertFalse(any(line.startswith(("CPU ", "GPU ")) for line in calls))
                    self.assertEqual(target.read_bytes(), b"preserve-me\n")

    def test_runtime_is_freshly_built_in_private_output_not_taken_from_ignored_targets(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-runtime-provenance-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            templates = harness.root / "runtime-templates"
            templates.mkdir()
            runtime_names = ("pingpong_filter", "build_circuit", "eval_circuit")
            for name in runtime_names:
                shutil.copy2(harness.challenge / "target/release" / name, templates / name)
                executable(harness.challenge / "target/release" / name, "#!/bin/sh\nexit 91\n")
            shutil.copy2(harness.prefilter / "gpu_filter/pingpong_gpu", templates / "pingpong_gpu")
            executable(harness.prefilter / "gpu_filter/pingpong_gpu", "#!/bin/sh\nexit 92\n")
            executable(
                harness.fakebin / "cargo",
                f"""#!/usr/bin/env python3
import os, pathlib, shutil, sys
args = sys.argv[1:]
if args == ['--version']:
    print('cargo 1.93.0 (synthetic provenance)')
    raise SystemExit(0)
target = pathlib.Path(args[args.index('--target-dir') + 1]) / 'release'
target.mkdir(parents=True, exist_ok=True)
for name in {runtime_names!r}: shutil.copy2(pathlib.Path({str(templates)!r}) / name, target / name)
with pathlib.Path({str(harness.log)!r}).open('a') as log: log.write('CARGO_BUILD\\n')
""",
            )
            executable(
                harness.prefilter / "gpu_filter/build.sh",
                f"""#!/usr/bin/env bash
set -eu
cp -p {str(templates / 'pingpong_gpu')!r} "$OUT"
printf 'GPU_BUILD %s %s\\n' "$ARCH" "${{NVCC_EXTRA-unset}}" >> {str(harness.log)!r}
                """,
            )
            harness.refresh_prefilter_archive(update_p3_receipt=True)
            result = harness.run(start="10", count="1", extra_env={"NVCC_EXTRA": "forbidden-inherited-flag"})
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = harness.log.read_text().splitlines()
            self.assertIn("CARGO_BUILD", calls)
            self.assertIn("GPU_BUILD sm_89 unset", calls)

    def test_rustup_challenge_override_binds_real_components_and_private_source_cwd(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-rustup-context-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            toolchain_bin = harness.root / "rustup-toolchain/bin"
            toolchain_bin.mkdir(parents=True)
            executable(
                toolchain_bin / "cargo",
                f"""#!/usr/bin/env python3
import pathlib, shutil, sys
args = sys.argv[1:]
if args == ['--version']:
    print('cargo 1.93.0 (bound synthetic component)')
    raise SystemExit(0)
cwd = pathlib.Path.cwd()
if cwd.resolve() == pathlib.Path({str(harness.challenge)!r}).resolve() or cwd.name != 'challenge' or cwd.parent.name != 'private-source-inputs': raise SystemExit(81)
target = pathlib.Path(args[args.index('--target-dir') + 1]) / 'release'
target.mkdir(parents=True, exist_ok=True)
for name in ('pingpong_filter', 'build_circuit', 'eval_circuit'):
    shutil.copy2(pathlib.Path({str(harness.challenge / 'target/release')!r}) / name, target / name)
with pathlib.Path({str(harness.log)!r}).open('a') as log: log.write('BOUND_CARGO_CWD ' + str(pathlib.Path.cwd()) + '\\n')
""",
            )
            executable(
                toolchain_bin / "rustc",
                f"""#!/bin/sh
case "$*" in
  "--print sysroot") printf '%s\\n' {str(harness.root / 'rustup-toolchain')!r} ;;
  *) printf '%s\\n' 'rustc 1.93.0 (bound synthetic component)' 'binary: rustc' 'host: x86_64-unknown-linux-gnu' ;;
esac
""",
            )
            executable(
                harness.fakebin / "rustup",
                f"""#!/usr/bin/env python3
import pathlib, sys
args = sys.argv[1:]
if args == ['--version']:
    print('rustup 1.28.2 (bound synthetic)')
elif args == ['show', 'active-toolchain']:
    print("1.93.0-x86_64-unknown-linux-gnu (overridden by '" + str(pathlib.Path.cwd() / 'rust-toolchain') + "')")
elif args == ['which', '--toolchain', '1.93.0-x86_64-unknown-linux-gnu', 'cargo']:
    print({str(toolchain_bin / 'cargo')!r})
elif args == ['which', '--toolchain', '1.93.0-x86_64-unknown-linux-gnu', 'rustc']:
    print({str(toolchain_bin / 'rustc')!r})
else:
    raise SystemExit(82)
""",
            )
            executable(harness.fakebin / "cargo", "#!/bin/sh\nexit 91\n")
            executable(harness.fakebin / "rustc", "#!/bin/sh\nexit 92\n")
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            receipt = json.loads(harness.receipt.read_text())
            rust = receipt["runtime_build"]
            self.assertEqual(rust["rust_toolchain"], "1.93.0-x86_64-unknown-linux-gnu")
            self.assertEqual(Path(rust["toolchains"]["cargo"]["resolved_path"]), (toolchain_bin / "cargo").resolve())
            self.assertEqual(Path(rust["toolchains"]["rustc"]["resolved_path"]), (toolchain_bin / "rustc").resolve())
            cargo_cwds = [line.removeprefix("BOUND_CARGO_CWD ") for line in harness.log.read_text().splitlines() if line.startswith("BOUND_CARGO_CWD ")]
            self.assertEqual(len(cargo_cwds), 1)
            self.assertEqual(Path(cargo_cwds[0]).name, "challenge")
            self.assertEqual(Path(cargo_cwds[0]).parent.name, "private-source-inputs")
            self.assertNotEqual(Path(cargo_cwds[0]).resolve(), harness.challenge.resolve())

    def test_cargo_config_in_challenge_ancestor_is_rejected_before_toolchain_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-cargo-config-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            cargo_dir = harness.root / ".cargo"
            cargo_dir.mkdir()
            (cargo_dir / "config.toml").write_text('[build]\nrustflags = ["--cfg", "forged"]\n')
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("Cargo config", result.stderr)
            self.assertFalse(harness.log.exists())
            self.assertFalse(harness.receipt.exists())

    def test_inherited_rust_and_cargo_build_controls_are_rejected(self) -> None:
        for name, value in (
            ("RUSTFLAGS", "--cfg forged"),
            ("RUSTC_WRAPPER", "/tmp/forged-wrapper"),
            ("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "/tmp/forged-linker"),
            ("CC", "/tmp/forged-cc"),
            ("CFLAGS_x86_64_unknown_linux_gnu", "-Dforged"),
            ("PKG_CONFIG_PATH", "/tmp/forged-pkgconfig"),
            ("ZSTD_LIB_DIR", "/tmp/forged-zstd"),
        ):
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory(prefix="hunt-rust-env-red-") as temporary:
                    harness = SyntheticHunt(Path(temporary))
                    result = harness.run(start="10", count="1", extra_env={name: value})
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertIn("inherited loader, Python, Git, Bash, circuit, Rust, or native build controls", result.stderr)
                    self.assertIn(name, result.stderr)
                    self.assertFalse(harness.receipt.exists())

    def test_cuda_build_warning_is_a_hard_pre_execution_blocker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-cuda-warning-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            executable(
                harness.prefilter / "gpu_filter/build.sh",
                f"""#!/usr/bin/env bash
set -eu
cp -p {str(harness.prefilter / 'gpu_filter/pingpong_gpu')!r} "$OUT"
printf '%s\\n' 'nvcc warning: synthetic unsupported boundary'
                """,
            )
            harness.refresh_prefilter_archive(update_p3_receipt=True)
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("warning/unsupported boundary", result.stderr)
            if harness.log.exists():
                calls = harness.log.read_text().splitlines()
                self.assertFalse(any(line.startswith(("CPU ", "GPU ")) for line in calls))
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_gpu_selftest_rejects_a_non_4090_or_non_sm89_device_before_population(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-gpu-device-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            gpu = harness.prefilter / "gpu_filter/pingpong_gpu"
            gpu.write_text(gpu.read_text().replace(
                "NVIDIA GeForce RTX 4090, 128 SMs, sm_89",
                "NVIDIA GeForce RTX 4080, 76 SMs, sm_89",
            ))
            gpu.chmod(0o755)
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("RTX 4090/sm_89", result.stderr)
            calls = harness.log.read_text().splitlines()
            self.assertTrue(any(" --selftest" in line for line in calls if line.startswith("GPU ")))
            self.assertFalse(any("p3-nonces-256" in line for line in calls))
            self.assertFalse(any(" --screen" in line for line in calls if line.startswith("GPU ")))

    def test_gpu_binary_without_exclusive_sm89_sass_is_rejected_before_cpu_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-gpu-sass-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            executable(
                harness.fakebin / "cuobjdump",
                """#!/bin/sh
case "$1" in
  --version) printf '%s\n' 'cuobjdump release 12.8, synthetic' ;;
  --list-elf) printf '%s\n' 'ELF file    1: synthetic.sm_80.cubin' ;;
  *) exit 83 ;;
esac
""",
            )
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("exclusively to sm_89 SASS", result.stderr)
            self.assertFalse(harness.log.exists())
            self.assertFalse(harness.receipt.exists())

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
            controller = harness.start_ack_controller()
            self.addCleanup(stop_ack_controller, controller)
            command, env = harness.invocation(start="10", count="1")
            process = subprocess.Popen(
                command,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.addCleanup(reap_process, process)
            deadline = time.monotonic() + 45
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

    def test_signal_terminates_foreground_gpu_screen_without_waiting_for_it(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-screen-signal-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            gpu = harness.prefilter / "gpu_filter/pingpong_gpu"
            real_gpu = harness.prefilter / "gpu_filter/pingpong_gpu.synthetic-real"
            gpu.rename(real_gpu)
            ready = harness.root / "screen.ready"
            pid_file = harness.root / "screen.pid"
            executable(
                gpu,
                f"""#!/usr/bin/env python3
import os, pathlib, sys, time
if '--screen' not in sys.argv[1:]:
    os.execv({str(real_gpu)!r}, [{str(real_gpu)!r}, *sys.argv[1:]])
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
            self.addCleanup(reap_process, process)
            deadline = time.monotonic() + 45
            while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready.exists(), "GPU screen never reached the injected blocking point")
            interrupted = time.monotonic()
            process.terminate()
            stdout, stderr = process.communicate(timeout=8)
            self.assertEqual(process.returncode, 143, stdout + stderr)
            self.assertLess(time.monotonic() - interrupted, 3.0)
            screen_pid = int(pid_file.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(screen_pid, 0)
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_signal_terminates_range_sized_screen_validator(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-validator-signal-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            ready = harness.root / "validator.ready"
            pid_file = harness.root / "validator.pid"
            real_python = sys.executable
            executable(
                harness.fakebin / "python3",
                f"""#!{real_python}
import os, pathlib, sys, time
args = sys.argv[1:]
if len(args) >= 3 and args[:2] == ['-I', '-c'] and 'raw_name, counts_name, survivors_name' in args[2]:
    pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))
    pathlib.Path({str(ready)!r}).write_text('ready\\n')
    time.sleep(5)
    raise SystemExit(74)
os.execv({real_python!r}, [{real_python!r}, *args])
""",
            )
            harness.bind_test_core_python(harness.fakebin / "python3")
            command, env = harness.invocation(start="10", count="1")
            process = subprocess.Popen(
                command,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.addCleanup(reap_process, process)
            deadline = time.monotonic() + 30
            while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready.exists(), "screen validator never reached the injected blocking point")
            interrupted = time.monotonic()
            process.terminate()
            stdout, stderr = process.communicate(timeout=8)
            self.assertEqual(process.returncode, 143, stdout + stderr)
            self.assertLess(time.monotonic() - interrupted, 3.0)
            validator_pid = int(pid_file.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(validator_pid, 0)
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(list(harness.tmpdir.glob("pingpong-hunt.*")), [])

    def test_ledger_lock_stays_held_until_interrupted_state_is_restored(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-lock-restore-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            harness.screen_survivors.write_text("10\n")
            ready = harness.root / "evaluator.ready"
            observed = harness.root / "contender-observed.bin"
            before = harness.ledger.read_bytes()
            executable(
                harness.challenge / "target/release/eval_circuit",
                f"""#!/usr/bin/env python3
import pathlib, time
with pathlib.Path({str(harness.ledger)!r}).open('ab') as ledger: ledger.write(b'interrupted-drift\\n')
pathlib.Path({str(ready)!r}).write_text('ready\\n')
time.sleep(5)
raise SystemExit(74)
""",
            )
            real_python = sys.executable
            executable(
                harness.fakebin / "python3",
                f"""#!{real_python}
import os, sys, time
args = sys.argv[1:]
if len(args) > 3 and args[:2] == ['-I', '-c'] and args[3] == 'finalize': time.sleep(1)
os.execv({real_python!r}, [{real_python!r}, *args])
""",
            )
            harness.bind_test_core_python(harness.fakebin / "python3")
            controller = harness.start_ack_controller()
            self.addCleanup(stop_ack_controller, controller)
            command, env = harness.invocation(start="10", count="1")
            process = subprocess.Popen(
                command,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.addCleanup(reap_process, process)
            deadline = time.monotonic() + 45
            while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready.exists(), "evaluator never reached the injected blocking point")
            contender = subprocess.Popen(
                [
                    real_python,
                    "-c",
                    (
                        "import fcntl, pathlib, sys; "
                        "handle=open(sys.argv[1], 'rb'); "
                        "fcntl.flock(handle.fileno(), fcntl.LOCK_EX); "
                        "pathlib.Path(sys.argv[2]).write_bytes(handle.read())"
                    ),
                    str(harness.ledger),
                    str(observed),
                ]
            )
            self.addCleanup(reap_process, contender)
            time.sleep(0.1)
            self.assertIsNone(contender.poll(), "contender acquired the ledger lock too early")
            process.terminate()
            stdout, stderr = process.communicate(timeout=8)
            self.assertEqual(process.returncode, 143, stdout + stderr)
            self.assertEqual(contender.wait(timeout=5), 0)
            self.assertEqual(observed.read_bytes(), before)
            self.assertEqual(harness.ledger.read_bytes(), before)

    def test_wrapper_owns_locks_and_termination_precedes_ledger_or_progress_mutation(self) -> None:
        cases = ("ledger", "progress")
        for lock_kind in cases:
            with self.subTest(lock_kind=lock_kind), tempfile.TemporaryDirectory(prefix=f"hunt-{lock_kind}-owner-death-") as temporary:
                harness = SyntheticHunt(Path(temporary))
                ready = harness.root / f"{lock_kind}-owner.ready"
                if lock_kind == "ledger":
                    needle = "  verify_ledger_lock\n  verify_progress_lock\n  MANAGED_RESULTS_SNAPSHOTTED=1\n"
                    replacement = (
                        f"  printf '%s\\n' ready > {str(ready)!r}\n"
                        "  while :; do :; done\n"
                        + "  verify_ledger_lock\n  verify_progress_lock\n  MANAGED_RESULTS_SNAPSHOTTED=1\n"
                    )
                    lock_path = harness.ledger
                else:
                    needle = "verify_progress_lock\n\nprogress_serial=0\n"
                    replacement = (
                        f"printf '%s\\n' ready > {str(ready)!r}\n"
                        "while :; do :; done\n"
                        + "verify_progress_lock\n\nprogress_serial=0\n"
                    )
                    lock_path = harness.progress / ".controller.lock"
                harness.replace_wrapper_once(needle, replacement)
                before_ledger = harness.ledger.read_bytes()
                command, env = harness.invocation(start="10", count="1")
                process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                self.addCleanup(reap_process, process)
                deadline = time.monotonic() + 45
                while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists(), f"wrapper never reached the {lock_kind} protected boundary")
                contender = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        "import fcntl,sys; h=open(sys.argv[1],'rb'); "
                        "\ntry: fcntl.flock(h.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)"
                        "\nexcept BlockingIOError: raise SystemExit(3)",
                        str(lock_path),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.assertEqual(contender.returncode, 3, contender.stdout + contender.stderr)
                process.kill()
                self.assertEqual(process.wait(timeout=8), -signal.SIGKILL)
                released = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        "import fcntl,sys; h=open(sys.argv[1],'rb'); "
                        "fcntl.flock(h.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)",
                        str(lock_path),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.assertEqual(released.returncode, 0, released.stdout + released.stderr)
                self.assertFalse(harness.receipt.exists())
                self.assertEqual(harness.ledger.read_bytes(), before_ledger)
                if lock_kind == "progress":
                    self.assertFalse((harness.progress / "manifest.json").exists())

    def test_post_publication_cleanup_failure_rolls_back_receipt_and_fsyncs_parent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-receipt-cleanup-red-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            rollback_marker = harness.root / "receipt-rollback-observed"
            real_python = sys.executable
            executable(
                harness.fakebin / "python3",
                f"""#!{real_python}
import os, pathlib, sys
args = sys.argv[1:]
if len(args) > 3 and args[:2] == ['-I', '-c'] and args[3] == 'finalize' and pathlib.Path({str(harness.receipt)!r}).exists():
    pathlib.Path({str(rollback_marker)!r}).write_text('cleanup failure injected\\n')
    raise SystemExit(73)
os.execv({real_python!r}, [{real_python!r}, *args])
""",
            )
            harness.bind_test_core_python(harness.fakebin / "python3")
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertTrue(rollback_marker.exists(), "post-publication cleanup failure was not injected")
            self.assertFalse(harness.receipt.exists(), "failed run retained an apparently valid receipt")
            self.assertEqual(list(harness.root.glob(".receipt.json.*.tmp")), [])
            recovery = list(harness.tmpdir.glob("pingpong-hunt.*"))
            self.assertEqual(len(recovery), 1, "managed-state cleanup failure did not preserve recovery evidence")
            self.assertTrue((recovery[0] / ".pingpong-hunt-owned").is_file())
            self.assertIn("recovery evidence preserved", result.stderr)

    def test_receipt_stage_and_publication_are_rolled_back_on_signal(self) -> None:
        seams = {
            "staged": (
                "        stage_identity = (stage_info.st_dev, stage_info.st_ino)\n",
                "        stage_identity = (stage_info.st_dev, stage_info.st_ino)\n"
                "        os.kill(os.getpid(), signal.SIGTERM)\n",
            ),
            "linked": (
                "    os.link(temporary, path)\n    published = True\n",
                "    os.link(temporary, path)\n    published = True\n"
                "    os.kill(os.getpid(), signal.SIGTERM)\n",
            ),
        }
        for phase, (needle, replacement) in seams.items():
            with self.subTest(phase=phase), tempfile.TemporaryDirectory(prefix=f"hunt-receipt-signal-{phase}-") as temporary:
                harness = SyntheticHunt(Path(temporary))
                harness.replace_wrapper_once(needle, replacement)
                result = harness.run(start="10", count="1")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertFalse(harness.receipt.exists(), "interrupted publication retained a final receipt")
                self.assertEqual(list(harness.root.glob(".receipt.json.*.tmp")), [])
                self.assertEqual(harness.ledger.read_bytes(), b"sealed-ledger\n")

    def test_final_gate_reopens_p3_full_ack_chain_and_postrun_evidence(self) -> None:
        mutations = {
            "p3_custody_deleted": (
                '  "$CORE_PYTHON" -I -c \'import os,sys; os.unlink(sys.argv[1])\' "$P3_LOCAL_RECEIPT"\n',
                "P3 local receipt custody drifted at p3-final-verify",
            ),
            "last_ack_deleted": (
                '  "$CORE_PYTHON" -I -c \'import os,sys; os.unlink(sys.argv[1])\' "$PROGRESS_DIR/acks/000000000000.ack.json"\n',
                "P4 chunk/ACK chain drifted before final receipt publication",
            ),
            "postrun_tar_drift": (
                '  "$CORE_PYTHON" -I -c \'import os,sys; f=open(sys.argv[1], "ab"); f.write(b"drift"); f.flush(); os.fsync(f.fileno()); f.close()\' "$PROGRESS_DIR/postrun/postrun-parity.tar"\n',
                "P4 post-run parity evidence identity drifted before final receipt publication",
            ),
        }
        needle = (
            '[ -z "$(git_exact -C "$SCRIPT_DIR" status --porcelain --untracked-files=all)" ] || die "prefilter worktree drifted before receipt publication"\n'
            'if [ "$QUALIFY_ONLY" -eq 0 ]; then\n'
        )
        for label, (mutation, diagnostic) in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix=f"hunt-final-reverify-{label}-") as temporary:
                harness = SyntheticHunt(Path(temporary))
                harness.replace_wrapper_once(needle, needle + mutation)
                result = harness.run(start="10", count="1")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(diagnostic, result.stderr)
                self.assertFalse(harness.receipt.exists())
                self.assertEqual(harness.ledger.read_bytes(), b"sealed-ledger\n")

    def test_final_rebind_rejects_in_memory_p3_size_or_opaque_provider_drift(self) -> None:
        mutations = {
            "receipt-size": '  P3_RECEIPT_EXPECTED_SIZE=$((P3_RECEIPT_EXPECTED_SIZE + 1))\n',
            "opaque-provider-instance": '  P3_PROVIDER_INSTANCE=forged:opaque:provider:instance\n',
        }
        boundary = "  verify_p3_v3_local_binding p3-final-verify\n"
        for label, mutation in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix=f"hunt-final-p3-state-{label}-") as temporary:
                harness = SyntheticHunt(Path(temporary))
                harness.replace_wrapper_once(boundary, boundary + mutation)
                result = harness.run(start="10", count="1")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("P3 v3 final evidence state drifted", result.stderr)
                self.assertFalse(harness.receipt.exists())
                self.assertEqual(harness.ledger.read_bytes(), b"sealed-ledger\n")

    def assert_p3_local_custody_double_swap_is_rejected(
        self, *, boundary: str, inject_after_boundary: bool, label: str
    ) -> None:
        mutator_source = """import hashlib,json,os,stat,sys
receipt,identity,marker=sys.argv[1:]
old=os.lstat(receipt)
payload=open(receipt,"rb").read()
stage=receipt+".same-bytes-new-inode"
with open(stage,"xb") as output:
    os.fchmod(output.fileno(),0o600); output.write(payload); output.flush(); os.fsync(output.fileno())
os.replace(stage,receipt)
new=os.lstat(receipt)
document={"device":new.st_dev,"inode":new.st_ino,"size":new.st_size,"sha256":hashlib.sha256(payload).hexdigest(),"uid":new.st_uid,"mode":stat.S_IMODE(new.st_mode),"mtime_ns":new.st_mtime_ns,"ctime_ns":new.st_ctime_ns}
identity_stage=identity+".self-consistent-new-inode"
with open(identity_stage,"x",encoding="ascii",newline="\\n") as output:
    os.fchmod(output.fileno(),0o600); json.dump(document,output,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False); output.write("\\n"); output.flush(); os.fsync(output.fileno())
os.replace(identity_stage,identity)
with open(marker,"x",encoding="ascii") as output: output.write(f"{old.st_ino} {new.st_ino}\\n")
"""
        with tempfile.TemporaryDirectory(prefix=f"hunt-p3-double-swap-{label}-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            mutator = harness.root / "double-swap.py"
            mutator.write_text(mutator_source)
            marker = harness.root / "double-swap.inodes"
            mutation = (
                '  "$CORE_PYTHON" -I '
                + json.dumps(str(mutator))
                + ' "$P3_LOCAL_RECEIPT" "$P3_LOCAL_IDENTITY" '
                + json.dumps(str(marker))
                + "\n"
            )
            replacement = boundary + mutation if inject_after_boundary else mutation + boundary
            harness.replace_wrapper_once(boundary, replacement)
            result = harness.run(start="10", count="1")
            self.assertTrue(marker.exists(), result.stdout + result.stderr)
            old_inode, new_inode = marker.read_text().split()
            self.assertNotEqual(old_inode, new_inode)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("P3 local receipt custody drifted", result.stderr)
            self.assertFalse(harness.receipt.exists())
            self.assertEqual(harness.ledger.read_bytes(), b"sealed-ledger\n")

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed P4 receipt consumer requires Linux")
    def test_early_p3_local_custody_double_swap_is_rejected(self) -> None:
        self.assert_p3_local_custody_double_swap_is_rejected(
            boundary="  verify_p3_v3_local_binding() {\n",
            inject_after_boundary=False,
            label="early",
        )

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed P4 receipt consumer requires Linux")
    def test_final_p3_local_custody_double_swap_is_rejected(self) -> None:
        self.assert_p3_local_custody_double_swap_is_rejected(
            boundary="  verify_p3_v3_local_binding p3-final-verify\n",
            inject_after_boundary=True,
            label="final",
        )

    def test_full_p4_publication_ignores_removed_transferred_receipt_after_custody(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hunt-final-p3-transferred-gone-") as temporary:
            harness = SyntheticHunt(Path(temporary))
            p3_payload = harness.p3_receipt.read_bytes()
            boundary = "fi\n\nGPU_BUILD_SCRIPT=\"$PREFILTER_BUILD_SOURCE/gpu_filter/build.sh\"\n"
            mutation = (
                '"$CORE_PYTHON" -I -c \'import os,sys; os.unlink(sys.argv[1])\' "$P3_RECEIPT"\n'
            )
            harness.replace_wrapper_once(boundary, "fi\n" + mutation + '\nGPU_BUILD_SCRIPT="$PREFILTER_BUILD_SOURCE/gpu_filter/build.sh"\n')
            result = harness.run(start="10", count="1")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse(harness.p3_receipt.exists())
            receipt = json.loads(harness.receipt.read_text())
            self.assertEqual(
                base64.b64decode(receipt["qualification"]["p3_receipt"]["canonical_bytes_base64"]),
                p3_payload,
            )
            self.assertEqual(receipt["submit"], "CLOSED")


class HuntStaticContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = HUNT.read_text()

    def test_legacy_count_only_and_checkpoint_creation_interfaces_are_absent(self) -> None:
        cli_source = self.source[:self.source.index("START_EPOCH=")]
        self.assertNotRegex(cli_source, r"(?<![A-Za-z0-9_-])--ops(?![A-Za-z0-9_-])")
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

    def test_p4_v3_binding_uses_dedicated_state_and_local_custody(self) -> None:
        for required in (
            "P3_RECEIPT_EXPECTED_SHA256=",
            "P3_RECEIPT_EXPECTED_SIZE=",
            "P4_BIND_AUTH_LINE=",
            "P4_BIND_ATTESTATION=",
            "P4_BIND_ATTESTATION_SHA256=",
            "P3_LOCAL_IDENTITY=",
            "P3_LOCAL_IDENTITY_FILE_SIGNATURE=",
            "P3_LOCAL_IDENTITY_SHA256=",
            "P4_P3_RECEIPT_BIND_CODE=",
            "capture_p4_bind_auth_output()",
            "verify_p3_v3_local_binding()",
        ):
            with self.subTest(required=required):
                self.assertIn(required, self.source)
        binding_start = self.source.index(
            'if [ "$QUALIFY_ONLY" -eq 0 ]; then',
            self.source.index("P4_POSTRUN_BUNDLE_SHA256="),
        )
        binding_end = self.source.index("\nfi\n\nGPU_BUILD_SCRIPT=", binding_start)
        binding_route = self.source[binding_start:binding_end]
        self.assertNotIn("P3_VERIFY_CODE=", self.source)
        self.assertNotIn("P3_RETIRED_V2_VALIDATOR_CODE=", self.source)
        self.assertNotIn("retired_p3_v2_verifier", self.source)
        self.assertNotIn("from zoneinfo import ZoneInfo", binding_route)
        self.assertEqual(
            re.findall(r"(?m)^  ([a-z][a-z0-9_]*)\(\) \{", binding_route),
            ["verify_p3_v3_local_binding"],
        )
        self.assertNotRegex(binding_route, r"(?m)^  [A-Z][A-Z0-9_]+_CODE='")
        self.assertNotIn('verify_p3_receipt p3-final-verify', self.source)
        self.assertNotRegex(
            self.source,
            r"(?:RECEIPT_AUTH_LINE|RECEIPT_ID_READY|RECEIPT_PUBLISHED)=.*P4_BIND_ATTESTATION",
        )
        initial_identity_binding = binding_route.index(
            'P3_LOCAL_IDENTITY_BINDING=$("$CORE_PYTHON" -I -c "$P4_P3_RECEIPT_BIND_CODE" capture'
        )
        runner_consumer = binding_route.index(
            '"$P3_FD_RUNNER" "$P3_FD_RUNNER_SHA256" p4-consume-p3'
        )
        self.assertLess(initial_identity_binding, runner_consumer)
        self.assertEqual(
            binding_route.count(
                '"$P3_LOCAL_IDENTITY" "$P3_LOCAL_IDENTITY_FILE_SIGNATURE" "$P3_LOCAL_IDENTITY_SHA256"'
            ),
            2,
        )
        self.assertIn(
            "P3_FINAL_IDENTITY_FILE_SIGNATURE=$P3_LOCAL_IDENTITY_FILE_SIGNATURE",
            self.source,
        )
        self.assertIn(
            "P3_FINAL_IDENTITY_SHA256=$P3_LOCAL_IDENTITY_SHA256",
            self.source,
        )
        self.assertNotIn(
            'P3_FINAL_IDENTITY_BINDING=$(hash_file "$P3_FINAL_IDENTITY_NAME" signature-and-sha256)',
            self.source,
        )
        final_p3_start = self.source.index(
            "    p3_data = read_bound(p[\"p3_custody_path\"]",
            self.source.index("RECEIPT_CODE='"),
        )
        final_p3_end = self.source.index(
            "    manifest_name = os.path.join(p[\"progress_path\"]",
            final_p3_start,
        )
        final_p3_verifier = self.source[final_p3_start:final_p3_end]
        for retired_body_fragment in (
            "pingpong-hunt-p3-receipt-v2",
            "parity_population",
            'p3_document.get("source_commit")',
            'expected_p3_identity = " ".join',
        ):
            with self.subTest(retired_body_fragment=retired_body_fragment):
                self.assertNotIn(retired_body_fragment, final_p3_verifier)
        for required_v3_fragment in (
            "q1263-p3-discovery-receipt-v3",
            "q1263-p4-p3-binding-attestation-v1",
            "strict_compact_json(p3_data)",
            'p4_bind["p3_receipt"]',
        ):
            with self.subTest(required_v3_fragment=required_v3_fragment):
                self.assertIn(required_v3_fragment, final_p3_verifier)

    def test_p4_v3_local_custody_copy_survives_transferred_path_removal(self) -> None:
        match = re.search(
            r"P4_P3_RECEIPT_BIND_CODE='\n(.*?)\n'\nP4_BIND_ATTESTATION_CODE=",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(match, "missing dedicated P4 local custody binder")
        bind_code = match.group(1)
        with tempfile.TemporaryDirectory(prefix="hunt-p3-v3-local-custody-") as temporary:
            directory = Path(temporary)
            transferred = directory / "transferred-v3.json"
            custody = directory / "p3-v3.receipt.json"
            identity = directory / "p3.local.identity.json"
            payload = b'{"sealed":"p3-v3"}\n'
            transferred.write_bytes(payload)
            transferred.chmod(0o600)
            digest = hashlib.sha256(payload).hexdigest()
            replacement = directory / "replacement-v3.json"
            replacement.write_bytes(b'{"sealed":"replacement"}\n')
            replacement.chmod(0o600)
            os.replace(replacement, transferred)
            replaced = subprocess.run(
                [
                    sys.executable, "-I", "-c", bind_code, "capture", str(transferred),
                    digest, str(len(payload)), str(custody), str(identity),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            self.assertEqual(replaced.returncode, 2, replaced.stdout + replaced.stderr)
            self.assertFalse(custody.exists())
            self.assertFalse(identity.exists())
            transferred.write_bytes(payload)
            transferred.chmod(0o600)
            captured = subprocess.run(
                [
                    sys.executable, "-I", "-c", bind_code, "capture", str(transferred),
                    digest, str(len(payload)), str(custody), str(identity),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            self.assertEqual(captured.returncode, 0, captured.stdout + captured.stderr)
            identity_info = identity.stat()
            identity_signature = ":".join(
                str(value)
                for value in (
                    identity_info.st_dev,
                    identity_info.st_ino,
                    identity_info.st_nlink,
                    stat.S_IMODE(identity_info.st_mode),
                    identity_info.st_uid,
                    identity_info.st_size,
                    identity_info.st_mtime_ns,
                    identity_info.st_ctime_ns,
                )
            )
            identity_sha256 = hashlib.sha256(identity.read_bytes()).hexdigest()
            self.assertEqual(
                captured.stdout,
                f"{identity_signature} {identity_sha256}\n",
            )
            self.assertEqual(custody.read_bytes(), payload)
            self.assertEqual(stat.S_IMODE(custody.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(identity.stat().st_mode), 0o600)
            local_identity = json.loads(identity.read_text(encoding="ascii"))
            self.assertEqual(local_identity["sha256"], digest)
            self.assertEqual(local_identity["size"], len(payload))
            transferred.unlink()
            verified = subprocess.run(
                [
                    sys.executable, "-I", "-c", bind_code, "verify", str(custody),
                    digest, str(len(payload)), str(identity), identity_signature,
                    identity_sha256,
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)

            custody_payload = custody.read_bytes()
            custody_stage = directory / "p3-v3.same-bytes-new-inode.json"
            custody_stage.write_bytes(custody_payload)
            custody_stage.chmod(0o600)
            os.replace(custody_stage, custody)
            custody_info = custody.stat()
            replacement_identity = {
                "device": custody_info.st_dev,
                "inode": custody_info.st_ino,
                "size": custody_info.st_size,
                "sha256": digest,
                "uid": custody_info.st_uid,
                "mode": stat.S_IMODE(custody_info.st_mode),
                "mtime_ns": custody_info.st_mtime_ns,
                "ctime_ns": custody_info.st_ctime_ns,
            }
            identity_stage = directory / "p3.local.self-consistent-new-inode.json"
            identity_stage.write_text(
                json.dumps(
                    replacement_identity,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                )
                + "\n",
                encoding="ascii",
            )
            identity_stage.chmod(0o600)
            os.replace(identity_stage, identity)
            rejected = subprocess.run(
                [
                    sys.executable, "-I", "-c", bind_code, "verify", str(custody),
                    digest, str(len(payload)), str(identity), identity_signature,
                    identity_sha256,
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            self.assertEqual(rejected.returncode, 2, rejected.stdout + rejected.stderr)

    def test_p4_v3_custody_cleanup_preserves_a_replaced_owned_path(self) -> None:
        match = re.search(
            r"P4_P3_RECEIPT_BIND_CODE='\n(.*?)\n'\nP4_BIND_ATTESTATION_CODE=",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(match, "missing dedicated P4 local custody binder")
        with tempfile.TemporaryDirectory(prefix="hunt-p3-v3-cleanup-race-") as temporary:
            directory = Path(temporary)
            transferred = directory / "transferred-v3.json"
            custody = directory / "p3-v3.receipt.json"
            identity = directory / "p3.local.identity.json"
            held = directory / "held-created-custody.json"
            replacement = directory / "replacement-custody.json"
            source_replacement = directory / "replacement-source.json"
            ready = directory / "copy.ready"
            release = directory / "copy.release"
            payload = b'{"sealed":"p3-v3"}\n'
            replacement_payload = b"replacement-owned-by-caller\n"
            transferred.write_bytes(payload)
            transferred.chmod(0o600)
            replacement.write_bytes(replacement_payload)
            replacement.chmod(0o600)
            source_replacement.write_bytes(payload)
            source_replacement.chmod(0o600)
            digest = hashlib.sha256(payload).hexdigest()
            pause = (
                "        os.fsync(out_fd)\n"
                f"        open({str(ready)!r}, 'x').close()\n"
                "        import time\n"
                f"        while not os.path.exists({str(release)!r}): time.sleep(0.01)\n"
            )
            bind_code = match.group(1).replace(
                "        os.fsync(out_fd)\n",
                pause,
                1,
            )
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    bind_code,
                    "capture",
                    str(transferred),
                    digest,
                    str(len(payload)),
                    str(custody),
                    str(identity),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 10
                while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), "custody capture never reached its committed-copy race window")
                os.replace(custody, held)
                os.replace(replacement, custody)
                os.replace(source_replacement, transferred)
                release.write_text("release\n")
                stdout, stderr = process.communicate(timeout=10)
            finally:
                if process.poll() is None:
                    release.write_text("release\n")
                    process.kill()
                    process.communicate(timeout=5)
            self.assertEqual(process.returncode, 2, stdout + stderr)
            self.assertEqual(custody.read_bytes(), replacement_payload)
            self.assertFalse(identity.exists())

    def test_p4_v3_special_file_readers_are_nonblocking_fail_closed(self) -> None:
        binder_match = re.search(
            r"P4_P3_RECEIPT_BIND_CODE='\n(.*?)\n'\nP4_BIND_ATTESTATION_CODE=",
            self.source,
            re.DOTALL,
        )
        attestation_match = re.search(
            r"P4_BIND_ATTESTATION_CODE='\n(.*?)\n'\nP3_AUTH_MEMFD_CODE=",
            self.source,
            re.DOTALL,
        )
        receipt_match = re.search(
            r"RECEIPT_CODE='\n(.*?)\n'\nRECEIPT_MODE=p4",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(binder_match)
        self.assertIsNotNone(attestation_match)
        self.assertIsNotNone(receipt_match)
        read_bound = re.search(
            r"def read_bound\(.*?\n(?=def strict_json)",
            receipt_match.group(1),
            re.DOTALL,
        )
        self.assertIsNotNone(read_bound)
        for label, code in (
            ("p4-custody-binder", binder_match.group(1)),
            ("p4-bind-attestation", attestation_match.group(1)),
            ("final-publisher", read_bound.group(0)),
        ):
            with self.subTest(label=label):
                self.assertIn("O_NONBLOCK", code)
                self.assertIn("O_NOFOLLOW", code)
                self.assertIn("except OSError:", code)
                opened = code.index("opened = os.fstat(descriptor)")
                first_read_candidates = [
                    position
                    for needle in ("os.pread(descriptor", "os.read(descriptor")
                    if (position := code.find(needle, opened)) >= 0
                ]
                self.assertTrue(first_read_candidates, f"{label} has no descriptor read")
                first_read = min(first_read_candidates)
                before_read = code[opened:first_read]
                if label == "p4-custody-binder":
                    self.assertIn("require_regular(opened)", before_read)
                    self.assertIn("stat.S_ISREG(info.st_mode)", code)
                else:
                    self.assertIn("stat.S_ISREG(opened.st_mode)", before_read)

    def test_generic_hash_file_is_nonblocking_and_rebinds_regular_metadata(self) -> None:
        hash_start = self.source.index("hash_file() {")
        hash_end = self.source.index("\n}\n\ncheck_hash() {", hash_start)
        hash_function = self.source[hash_start:hash_end]
        for required in (
            "O_CLOEXEC",
            "O_NONBLOCK",
            "O_NOFOLLOW",
            "except OSError:",
        ):
            with self.subTest(required=required):
                self.assertIn(required, hash_function)
        opened = hash_function.index("opened = os.fstat(descriptor)")
        first_read = hash_function.index("os.read(descriptor", opened)
        self.assertIn("stat.S_ISREG(opened.st_mode)", hash_function[opened:first_read])
        for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns"):
            with self.subTest(field=field):
                self.assertIn(field, hash_function)
        self.assertGreaterEqual(hash_function.count("signature("), 6)
        self.assertLess(hash_function.index("os.lstat(path)"), hash_function.index("os.open(path"))
        self.assertLess(hash_function.index("os.fstat(descriptor)"), first_read)
        self.assertGreater(hash_function.rindex("os.lstat(path)"), first_read)
        self.assertIn("hashlib.sha256()", hash_function)
        self.assertIn("digest.hexdigest()", hash_function)

    @unittest.skipUnless(sys.platform.startswith("linux"), "special-file open behavior requires Linux")
    def test_p4_v3_binder_rejects_special_source_custody_and_identity_files(self) -> None:
        match = re.search(
            r"P4_P3_RECEIPT_BIND_CODE='\n(.*?)\n'\nP4_BIND_ATTESTATION_CODE=",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        bind_code = match.group(1)
        with tempfile.TemporaryDirectory(prefix="hunt-p4-special-binder-") as temporary:
            directory = Path(temporary)
            transferred = directory / "transferred.json"
            custody = directory / "custody.json"
            identity = directory / "identity.json"
            payload = b'{"sealed":"p3-v3"}\n'
            transferred.write_bytes(payload)
            transferred.chmod(0o600)
            digest = hashlib.sha256(payload).hexdigest()

            captured = subprocess.run(
                [
                    sys.executable, "-I", "-c", bind_code, "capture", str(transferred),
                    digest, str(len(payload)), str(custody), str(identity),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
            )
            self.assertEqual(captured.returncode, 0, captured.stdout + captured.stderr)
            identity_signature, identity_sha256 = captured.stdout.strip().split()
            verified = subprocess.run(
                [
                    sys.executable, "-I", "-c", bind_code, "verify", str(custody),
                    digest, str(len(payload)), str(identity), identity_signature,
                    identity_sha256,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
            )
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)

            for boundary in ("source", "custody", "identity"):
                for kind in ("fifo", "socket", "char"):
                    with self.subTest(boundary=boundary, kind=kind):
                        special = Path("/dev/null") if kind == "char" else directory / f"{boundary}-{kind}"
                        socket_handle = None
                        if kind == "fifo":
                            os.mkfifo(special, 0o600)
                            special.chmod(0o600)
                        elif kind == "socket":
                            socket_handle = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                            socket_handle.bind(str(special))
                            special.chmod(0o600)
                        try:
                            if boundary == "source":
                                rejected_custody = directory / f"rejected-{kind}.custody"
                                rejected_identity = directory / f"rejected-{kind}.identity"
                                command = [
                                    sys.executable, "-I", "-c", bind_code, "capture", str(special),
                                    digest, str(len(payload)), str(rejected_custody), str(rejected_identity),
                                ]
                            elif boundary == "custody":
                                rejected_custody = rejected_identity = None
                                command = [
                                    sys.executable, "-I", "-c", bind_code, "verify", str(special),
                                    digest, str(len(payload)), str(identity), identity_signature,
                                    identity_sha256,
                                ]
                            else:
                                rejected_custody = rejected_identity = None
                                command = [
                                    sys.executable, "-I", "-c", bind_code, "verify", str(custody),
                                    digest, str(len(payload)), str(special), identity_signature,
                                    identity_sha256,
                                ]
                            try:
                                rejected = subprocess.run(
                                    command,
                                    stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE,
                                    text=True,
                                    timeout=2,
                                )
                            except subprocess.TimeoutExpired:
                                self.fail(f"{boundary} {kind} substitution blocked the P4 binder")
                            self.assertEqual(rejected.returncode, 2, rejected.stdout + rejected.stderr)
                            self.assertNotIn("Traceback", rejected.stderr)
                            if rejected_custody is not None:
                                self.assertFalse(rejected_custody.exists())
                                self.assertFalse(rejected_identity.exists())
                        finally:
                            if socket_handle is not None:
                                socket_handle.close()

    @unittest.skipUnless(sys.platform.startswith("linux"), "special-file open behavior requires Linux")
    def test_p4_v3_attestation_verifier_rejects_special_files_without_blocking(self) -> None:
        match = re.search(
            r"P4_BIND_ATTESTATION_CODE='\n(.*?)\n'\nP3_AUTH_MEMFD_CODE=",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        attestation_code = match.group(1)
        receipt_payload = b'{"sealed":"p3-v3"}\n'
        receipt_digest = hashlib.sha256(receipt_payload).hexdigest()
        authority_sha = "f961e0f0efb513644334a031163a6ba7c32ff5bd6bd14b7e47e3ac519a33fb04"
        p4_provider = "runpod:p4-test"
        p4_machine = "d" * 64
        p4_host = "e" * 64
        document = {
            "schema": "q1263-p4-p3-binding-attestation-v1",
            "terminal": "P3_RECEIPT_V3_BOUND",
            "authority_sha256": authority_sha,
            "p3_receipt": {"size": len(receipt_payload), "sha256": receipt_digest},
            "p3_physical_host": {
                "provider_instance": "runpod:p3-test",
                "gpu_uuid": "GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "machine_id_sha256": "a" * 64,
                "host_fingerprint_sha256": "b" * 64,
            },
            "p4_pre_gpu_host": {
                "provider_instance": p4_provider,
                "machine_id_sha256": p4_machine,
                "host_fingerprint_sha256": p4_host,
            },
            "p3_binaries": {
                "cpu": {"size": 1, "sha256": "a" * 64},
                "gpu": {"size": 1, "sha256": "b" * 64},
            },
            "p3_parity": {
                "count": 256,
                "rows_size": 4096,
                "cpu_rows_sha256": "c" * 64,
                "gpu_rows_sha256": "c" * 64,
            },
            "decision": "ADMIT_P4_PARITY_ONLY",
            "evidence_classification": "discovery_only",
            "is_validator": False,
            "submit": "CLOSED",
        }
        payload = (
            json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
            + "\n"
        ).encode("ascii")
        attestation_digest = hashlib.sha256(payload).hexdigest()
        arguments = [
            "-", attestation_digest, receipt_digest, str(len(receipt_payload)), authority_sha,
            p4_provider, p4_machine, p4_host,
        ]
        with tempfile.TemporaryDirectory(prefix="hunt-p4-special-attestation-") as temporary:
            directory = Path(temporary)
            regular = directory / "attestation.json"
            regular.write_bytes(payload)
            regular.chmod(0o600)
            accepted = subprocess.run(
                [sys.executable, "-I", "-c", attestation_code, "verify", str(regular), *arguments],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
            )
            self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
            self.assertEqual(len(accepted.stdout.split()), 13)

            for kind in ("fifo", "socket", "char"):
                with self.subTest(kind=kind):
                    special = Path("/dev/null") if kind == "char" else directory / f"attestation-{kind}"
                    socket_handle = None
                    if kind == "fifo":
                        os.mkfifo(special, 0o600)
                        special.chmod(0o600)
                    elif kind == "socket":
                        socket_handle = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        socket_handle.bind(str(special))
                        special.chmod(0o600)
                    try:
                        try:
                            rejected = subprocess.run(
                                [sys.executable, "-I", "-c", attestation_code, "verify", str(special), *arguments],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                text=True,
                                timeout=2,
                            )
                        except subprocess.TimeoutExpired:
                            self.fail(f"{kind} substitution blocked the P4 attestation verifier")
                        self.assertEqual(rejected.returncode, 2, rejected.stdout + rejected.stderr)
                        self.assertNotIn("Traceback", rejected.stderr)
                    finally:
                        if socket_handle is not None:
                            socket_handle.close()

    @unittest.skipUnless(sys.platform.startswith("linux"), "FIFO open behavior requires Linux")
    def test_final_publisher_regular_to_fifo_read_bound_race_is_bounded(self) -> None:
        receipt_match = re.search(
            r"RECEIPT_CODE='\n(.*?)\n'\nRECEIPT_MODE=p4",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(receipt_match)
        read_bound_match = re.search(
            r"def read_bound\(.*?\n(?=def strict_json)",
            receipt_match.group(1),
            re.DOTALL,
        )
        self.assertIsNotNone(read_bound_match)
        read_bound = read_bound_match.group(0)
        open_match = re.search(
            r"(?m)^(?P<indent> +)descriptor = os\.open\(path, .*\)$",
            read_bound,
        )
        self.assertIsNotNone(open_match)
        with tempfile.TemporaryDirectory(prefix="hunt-final-read-bound-fifo-") as temporary:
            directory = Path(temporary)
            source = directory / "p3-custody.json"
            held = directory / "held-p3-custody.json"
            ready = directory / "publisher-open.ready"
            release = directory / "publisher-open.release"
            payload = b'{"sealed":"p3-v3"}\n'
            source.write_bytes(payload)
            source.chmod(0o600)
            indent = open_match.group("indent")
            pause = (
                f'{indent}open({str(ready)!r}, "x").close()\n'
                f"{indent}import time\n"
                f"{indent}while not os.path.exists({str(release)!r}): time.sleep(0.01)\n"
            )
            read_bound = (
                read_bound[:open_match.start()]
                + pause
                + read_bound[open_match.start():]
            )
            script = (
                "import hashlib, os, re, stat, sys\n"
                + read_bound
                + "read_bound(sys.argv[1], sys.argv[2], 1024 * 1024, sealed=True)\n"
            )
            process = subprocess.Popen(
                [sys.executable, "-I", "-c", script, str(source), hashlib.sha256(payload).hexdigest()],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                if not ready.exists():
                    stdout, stderr = process.communicate(timeout=2)
                    self.fail("final publisher never reached its bound-input open boundary\n" + stdout + stderr)
                os.replace(source, held)
                os.mkfifo(source, 0o600)
                source.chmod(0o600)
                release.write_text("release\n")
                try:
                    stdout, stderr = process.communicate(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    stdout, stderr = process.communicate(timeout=5)
                    self.fail("final publisher blocked on a swapped FIFO\n" + stdout + stderr)
            finally:
                if process.poll() is None:
                    release.write_text("release\n")
                    process.kill()
                    process.communicate(timeout=5)
            self.assertEqual(process.returncode, 2, stdout + stderr)
            self.assertNotIn("Traceback", stderr)

    def test_exact_cpu_guards_precede_gpu_inspection_and_screening(self) -> None:
        cpu_inspect = self.source.index(
            '"$FLT" --install-marker "$REPO/.pingpong-filter-installing" '
            '--ops-bin "$OPS_SNAPSHOT" --inspect-checkpoint'
        )
        cpu_selftest = self.source.index(
            '"$FLT" --install-marker "$REPO/.pingpong-filter-installing" '
            '--ops-bin "$OPS_SNAPSHOT" --selftest'
        )
        cpu_fixture = self.source.index('cmp -s "$W/cpu32.sealed" "$W/cpu32.actual"')
        gpu_inspect = self.source.index('"$GPU" --inspect-checkpoint')
        gpu_screen = self.source.index('"$GPU" --checkpoint "$CHECKPOINT_SNAPSHOT" --from "$PROGRESS_CURSOR"')
        self.assertLess(cpu_inspect, cpu_selftest)
        self.assertLess(cpu_selftest, cpu_fixture)
        self.assertLess(cpu_fixture, gpu_inspect)
        self.assertLess(gpu_inspect, gpu_screen)

    def test_p4_v3_provenance_gates_have_the_exact_pre_screen_order(self) -> None:
        p3_bind = self.source.index('"$P3_FD_RUNNER" "$P3_FD_RUNNER_SHA256" p4-consume-p3')
        fresh_binary_identity = self.source.index('FLT_SIZE=')
        fresh_binary_gate = self.source.index('fresh P4 binary provenance does not match the P3 v3 attestation')
        distinct_gpu = self.source.index('P4 physical GPU UUID matches the P3 qualification host')
        fresh_parity_equal = self.source.index('GPU/CPU parity failed on the exact P3 256-row population')
        attested_parity_gate = self.source.index('fresh P4 256-row parity size and hash do not match the P3 v3 attestation')
        fixed_screen = self.source.index(
            '"$GPU" --checkpoint "$CHECKPOINT_SNAPSHOT" --from "$PROGRESS_CURSOR" '
            '--to "$chunk_to" --screen'
        )
        self.assertLess(p3_bind, fresh_binary_identity)
        self.assertLess(fresh_binary_identity, fresh_binary_gate)
        self.assertLess(fresh_binary_gate, distinct_gpu)
        self.assertLess(distinct_gpu, fresh_parity_equal)
        self.assertLess(fresh_parity_equal, attested_parity_gate)
        self.assertLess(attested_parity_gate, fixed_screen)

    def test_cleanup_receipt_and_ranking_only_invariants_are_explicit(self) -> None:
        for required in (
            'find "$W" -depth -delete',
            '"$CORE_PYTHON" -I -c "$STATE_CODE" "$managed_action" results.tsv',
            '"screen_is_validator": False',
            '"qualification_is_validator": False',
            '"submit": "CLOSED"',
            '"evidence_classification": "discovery_only_local_diagnostic"',
            '"candidate_admission_authority": False',
            'sorted(rows, key=lambda row: (row[2], row[0]))',
            'phase ranking rejected a survivor',
        ):
            with self.subTest(required=required):
                self.assertIn(required, self.source)

    def test_clean_execution_uses_fixed_core_helpers_and_explicit_build_tools(self) -> None:
        self.assertTrue(self.source.startswith("#!/bin/bash\n"))
        self.assertIn("CORE_PATH=/bin:/usr/bin", self.source)
        self.assertIn("BOUND_PATH=$CORE_PATH", self.source)
        self.assertIn('GPU_BUILD_COMMAND=("$CORE_BASH" --noprofile --norc gpu_filter/build.sh)', self.source)
        self.assertIn('"bound:$PREFILTER_SOURCE_DEV:$PREFILTER_SOURCE_INO:$PREFILTER_BUILD_SOURCE"', self.source)
        self.assertIn('"NVCC_BIN=$NVCC_RESOLVED"', self.source)
        self.assertNotRegex(self.source, r"(?m)^[^#\n]*\bpython3\s+-c\b")
        self.assertNotIn("shasum", self.source)
        self.assertIn('verify_tool_identity helper-python3 "$CORE_PYTHON"', self.source)
        self.assertIn("immediately-before-receipt", self.source)

    def test_git_snapshots_and_lock_ownership_are_fail_closed(self) -> None:
        for required in (
            '"GIT_NO_REPLACE_OBJECTS=1"',
            '"$CORE_GIT" --no-replace-objects',
            '-c tar.umask=0022 archive --format=tar',
            'SOURCE_SNAPSHOT_LAUNCH_CODE=',
            'getattr(os, "O_NOFOLLOW", 0)',
            'ls_tree_arguments = ["ls-tree", "-r", "-z", "--full-tree", commit]',
            'hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\\0" + data)',
            'tarfile.open(fileobj=io.BytesIO(archive), mode="r:")',
            'SOURCE_BUILD_IDENTITY_CODE=',
            'authorized_overlays = {',
            'git_trees = {',
            'elif row["git_blob_sha1"] != authority["git_blob_sha1"]',
            '"mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns',
            'os.fchdir(descriptor)',
            'exec "$CORE_PYTHON" -I -c "$LOCK_REEXEC_CODE"',
            'os.execve(bash, [bash, "--noprofile", "--norc", script, *arguments], environment)',
            'PINGPONG_LEDGER_LOCK_FD',
            'PINGPONG_PROGRESS_LOCK_FD',
        ):
            with self.subTest(required=required):
                self.assertIn(required, self.source)
        self.assertNotIn("LEDGER_LOCK_PID", self.source)
        self.assertNotIn("PROGRESS_LOCK_PID", self.source)
        self.assertNotIn("signal.pause()", self.source)

    def test_provider_execution_is_explicitly_hard_nacked_for_open_races(self) -> None:
        readme = (ROOT / "README.md").read_text()
        self.assertIn("PROVIDER_ADMISSION_STATUS=HARD_NACK_PROVIDER", self.source)
        self.assertIn("PROVIDER_HARD_NACK=1", self.source)
        self.assertIn("runtime/input FD binding and validator-output sealing", self.source)
        self.assertIn("**`HARD_NACK_PROVIDER`**", readme)
        self.assertIn("built executable or live fixture/input can be swapped", readme)
        self.assertIn("validated row/output file can be", readme)

    def test_future_p3_has_one_sealed_runner_route_and_p4_stays_closed(self) -> None:
        self.assertIn("PROVIDER_HARD_NACK=1", self.source)
        self.assertIn("P4_HARD_NACK=1", self.source)
        self.assertIn(
            'if [ "$QUALIFY_ONLY" -eq 1 ] && [ "$P4_TEST_ONLY_SEAM" = disabled ]; then',
            self.source,
        )
        delegate = self.source.index(
            'run_tracked_auth_memfd "$W/p3-runner.err"'
        )
        delegate_exit = self.source.index("  exit 0\nfi", delegate)
        first_legacy_p3 = self.source.index(
            'run_tracked "$W/cpu-inspect.out"', delegate_exit
        )
        self.assertLess(delegate, delegate_exit)
        self.assertLess(delegate_exit, first_legacy_p3)
        self.assertIn('"$P3_FD_RUNNER" "$P3_FD_RUNNER_SHA256" p3', self.source)
        self.assertIn("fcntl.F_ADD_SEALS", self.source)
        self.assertIn("fcntl.F_GET_SEALS", self.source)
        for seal in ("F_SEAL_WRITE", "F_SEAL_GROW", "F_SEAL_SHRINK", "F_SEAL_SEAL"):
            self.assertIn(seal, self.source)

    def test_runner_bootstrap_hash_matches_this_frozen_preintegration_tip(self) -> None:
        match = re.search(r"(?m)^P3_FD_RUNNER_SHA256=([0-9a-f]{64})$", self.source)
        self.assertIsNotNone(match)
        self.assertEqual(
            match.group(1),
            hashlib.sha256((ROOT / "tools/q1263_fd_runner.py").read_bytes()).hexdigest(),
        )

    def test_p3_receipt_binding_rejects_same_content_replacement_inode(self) -> None:
        match = re.search(
            r"P3_RECEIPT_BIND_CODE='\n(.*?)\n'\nP4_P3_RECEIPT_BIND_CODE=",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        binding = match.group(1)
        with tempfile.TemporaryDirectory(prefix="q1263-wrapper-receipt-bind-") as temporary:
            directory = Path(temporary)
            receipt = directory / "qualified.json"
            marker = directory / "receipt.identity"
            runner_output = directory / "runner.out"
            payload = b'{"terminal":"P3_DEVICE_PARITY_QUALIFIED"}\n'
            receipt.write_bytes(payload)
            receipt.chmod(0o600)
            original = receipt.stat()
            marker.write_text(f"{original.st_dev}:{original.st_ino}\n", encoding="ascii")
            marker.chmod(0o600)
            trusted_line = (
                "P3_DEVICE_PARITY_QUALIFIED "
                f"receipt_sha256={hashlib.sha256(payload).hexdigest()} "
                f"receipt_identity={original.st_dev}:{original.st_ino} "
                f"receipt={receipt}"
            )
            runner_output.write_text(f"{trusted_line}\n", encoding="ascii")
            runner_output.chmod(0o600)

            accepted = subprocess.run(
                [sys.executable, "-I", "-c", binding, trusted_line, str(receipt), str(marker)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
            self.assertEqual(accepted.stdout, f"{original.st_dev}:{original.st_ino}\n")

            replacement = directory / "replacement.json"
            replacement.write_bytes(payload)
            replacement.chmod(0o600)
            os.replace(replacement, receipt)
            self.assertNotEqual(receipt.stat().st_ino, original.st_ino)

            rejected = subprocess.run(
                [sys.executable, "-I", "-c", binding, trusted_line, str(receipt), str(marker)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertNotEqual(rejected.returncode, 0, rejected.stdout + rejected.stderr)

            replacement_info = receipt.stat()
            marker.write_text(
                f"{replacement_info.st_dev}:{replacement_info.st_ino}\n",
                encoding="ascii",
            )
            self_consistent_replacement = subprocess.run(
                [sys.executable, "-I", "-c", binding, trusted_line, str(receipt), str(marker)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertNotEqual(
                self_consistent_replacement.returncode,
                0,
                self_consistent_replacement.stdout + self_consistent_replacement.stderr,
            )

            forged_output = directory / "forged-runner.out"
            forged_output.write_text(
                "P3_DEVICE_PARITY_QUALIFIED "
                f"receipt_sha256={hashlib.sha256(payload).hexdigest()} "
                f"receipt_identity={replacement_info.st_dev}:{replacement_info.st_ino} "
                f"receipt={receipt}\n",
                encoding="ascii",
            )
            forged_output.chmod(0o600)
            os.replace(forged_output, runner_output)
            triple_replacement = subprocess.run(
                [sys.executable, "-I", "-c", binding, trusted_line, str(receipt), str(marker)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertNotEqual(
                triple_replacement.returncode,
                0,
                triple_replacement.stdout + triple_replacement.stderr,
            )
            self.assertGreaterEqual(self.source.count('$P3_RECEIPT_BIND_CODE'), 2)

    def test_future_p3_cleanup_adoption_uses_authenticated_runner_binding(self) -> None:
        adopt_start = self.source.index("adopt_published_receipt() {")
        cleanup_start = self.source.index("cleanup() {", adopt_start)
        adopt = self.source[adopt_start:cleanup_start]
        self.assertIn('run_tracked_auth_memfd "$W/p3-runner.err"', self.source)
        self.assertIn('os.memfd_create("q1263-runner-auth-output"', self.source)
        self.assertIn('fcntl.F_ADD_SEALS', self.source)
        self.assertIn('capture_receipt_auth_output', self.source)
        self.assertIn('[ -n "$RECEIPT_AUTH_LINE" ]', adopt)
        self.assertIn('"$P3_RECEIPT_BIND_CODE"', adopt)
        self.assertIn(
            '"$RECEIPT_AUTH_LINE" "$RECEIPT" "$RECEIPT_ID_READY"',
            adopt,
        )

    def test_future_p3_parent_only_accepts_runner_sealed_transport(self) -> None:
        auth_match = re.search(
            r"P3_AUTH_MEMFD_CODE='\n(.*?)\n'\nP3_FD_RUNNER_SHA256=",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(auth_match)
        auth_code = auth_match.group(1)
        self.assertIn('mode not in ("preflight", "capture")', auth_code)
        self.assertIn("F_GET_SEALS", auth_code)
        self.assertNotIn("F_ADD_SEALS", auth_code)
        self.assertNotIn("exec 196< <(", self.source)
        self.assertIn('>&196 2> "$auth_tracked_stderr" &', self.source)

        p3_start = self.source.index(
            'if [ "$QUALIFY_ONLY" -eq 1 ] && [ "$P4_TEST_ONLY_SEAM" = disabled ]; then'
        )
        p3_end = self.source.index("\nfi\n\nif [ \"$QUALIFY_ONLY\" -eq 0 ]", p3_start)
        p3_route = self.source[p3_start:p3_end]
        self.assertIn(
            'if [ "$p3_runner_rc" -ne 0 ]; then\n'
            '    capture_receipt_auth_output || true\n'
            '    die "HARD_NACK_P3: descriptor runner did not qualify the exact P3 population"\n'
            "  fi\n"
            "  capture_receipt_auth_output",
            p3_route,
        )
        self.assertNotIn(
            'capture_receipt_auth_output || true\n    RECEIPT_AUTH_LINE=',
            p3_route,
        )

        adopt_start = self.source.index("adopt_published_receipt() {")
        cleanup_start = self.source.index("cleanup() {", adopt_start)
        adopt = self.source[adopt_start:cleanup_start]
        self.assertIn('[ "$RECEIPT_AUTH_REQUIRED" -eq 0 ] || return 1', adopt)

    def test_future_p3_cleanup_rejects_self_consistent_replacement_pair(self) -> None:
        binding_match = re.search(
            r"P3_RECEIPT_BIND_CODE='\n(.*?)\n'\nP4_P3_RECEIPT_BIND_CODE=",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(binding_match)
        adopt_start = self.source.index("adopt_published_receipt() {")
        cleanup_start = self.source.index("cleanup() {", adopt_start)
        adopt = self.source[adopt_start:cleanup_start]
        with tempfile.TemporaryDirectory(prefix="q1263-cleanup-adopt-bind-") as temporary:
            directory = Path(temporary)
            receipt = directory / "qualified.json"
            marker = directory / "receipt.identity"
            runner_output = directory / "runner.out"
            original_payload = b'{"terminal":"P3_DEVICE_PARITY_QUALIFIED"}\n'
            receipt.write_bytes(original_payload)
            receipt.chmod(0o600)
            original = receipt.stat()
            trusted_line = (
                "P3_DEVICE_PARITY_QUALIFIED "
                f"receipt_sha256={hashlib.sha256(original_payload).hexdigest()} "
                f"receipt_identity={original.st_dev}:{original.st_ino} "
                f"receipt={receipt}"
            )
            runner_output.write_text(f"{trusted_line}\n", encoding="ascii")
            runner_output.chmod(0o600)

            replacement = directory / "replacement.json"
            replacement_payload = b"attacker-owned\n"
            replacement.write_bytes(replacement_payload)
            replacement.chmod(0o600)
            os.replace(replacement, receipt)
            replacement_info = receipt.stat()
            marker.write_text(
                f"{replacement_info.st_dev}:{replacement_info.st_ino}\n",
                encoding="ascii",
            )
            marker.chmod(0o600)
            forged_output = directory / "forged-runner.out"
            forged_output.write_text(
                "P3_DEVICE_PARITY_QUALIFIED "
                f"receipt_sha256={hashlib.sha256(replacement_payload).hexdigest()} "
                f"receipt_identity={replacement_info.st_dev}:{replacement_info.st_ino} "
                f"receipt={receipt}\n",
                encoding="ascii",
            )
            forged_output.chmod(0o600)
            os.replace(forged_output, runner_output)

            harness = (
                "set -eu\n"
                f"CORE_PYTHON={shlex.quote(sys.executable)}\n"
                f"RECEIPT={shlex.quote(str(receipt))}\n"
                f"RECEIPT_ID_READY={shlex.quote(str(marker))}\n"
                f"RECEIPT_AUTH_LINE={shlex.quote(trusted_line)}\n"
                "RECEIPT_PUBLISHED=0\n"
                "RECEIPT_ID=\n"
                + adopt
                + "\nif adopt_published_receipt; then exit 91; fi\n"
            )
            completed = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-c", harness],
                env={
                    "PATH": "/bin:/usr/bin",
                    "P3_RECEIPT_BIND_CODE": binding_match.group(1),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertEqual(receipt.read_bytes(), replacement_payload)

    @unittest.skipUnless(sys.platform.startswith("linux"), "authenticated memfd requires Linux")
    def test_p4_v3_sealed_memfd_capture_isolated_from_p3_adoption(self) -> None:
        auth_code = re.search(
            r"P3_AUTH_MEMFD_CODE='\n(.*?)\n'\nP3_FD_RUNNER_SHA256=",
            self.source,
            re.DOTALL,
        )
        attestation_code = re.search(
            r"P4_BIND_ATTESTATION_CODE='\n(.*?)\n'\nP3_AUTH_MEMFD_CODE=",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(auth_code)
        self.assertIsNotNone(attestation_code)
        capture_start = self.source.index("capture_p4_bind_auth_output() {")
        capture_end = self.source.index("\n\nreceipt_identity_evidence_present()", capture_start)
        capture_function = self.source[capture_start:capture_end]
        binding_start = self.source.index(
            'if [ "$QUALIFY_ONLY" -eq 0 ]; then',
            self.source.index("P4_POSTRUN_BUNDLE_SHA256="),
        )
        binding_end = self.source.index("\nfi\n\nGPU_BUILD_SCRIPT=", binding_start)
        binding_route = self.source[binding_start:binding_end]
        self.assertIn('--p3-receipt "$P3_LOCAL_RECEIPT"', binding_route)
        self.assertNotIn('--p3-receipt "$P3_RECEIPT"', binding_route)
        self.assertLess(
            self.source.index('"$P4_P3_RECEIPT_BIND_CODE" capture', binding_start),
            self.source.index('"$GPU" --checkpoint "$CHECKPOINT_SNAPSHOT" --from "$PROGRESS_CURSOR"'),
        )

        receipt_payload = b'{"sealed":"p3-v3"}\n'
        receipt_digest = hashlib.sha256(receipt_payload).hexdigest()
        p4_machine_sha = "d" * 64
        p4_host_sha = "e" * 64
        p4_provider_instance = "runpod:p4-test"
        from tests import test_q1263_fd_runner as runner_contract

        canonical_p3_host = runner_contract.runner.PhysicalHost(
            provider_instance="runpod:p3-test",
            gpu_uuid="GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            machine_id_sha256="a" * 64,
            host_fingerprint_sha256="c" * 64,
        ).document()
        runner_sha256 = hashlib.sha256(
            (ROOT / "tools/q1263_fd_runner.py").read_bytes()
        ).hexdigest()
        self.assertIn(f"P3_FD_RUNNER_SHA256={runner_sha256}", self.source)
        self.assertEqual(
            set(canonical_p3_host),
            {
                "provider_instance",
                "gpu_uuid",
                "machine_id_sha256",
                "host_fingerprint_sha256",
            },
        )
        attestation = {
            "schema": "q1263-p4-p3-binding-attestation-v1",
            "terminal": "P3_RECEIPT_V3_BOUND",
            "authority_sha256": "f961e0f0efb513644334a031163a6ba7c32ff5bd6bd14b7e47e3ac519a33fb04",
            "p3_receipt": {"size": len(receipt_payload), "sha256": receipt_digest},
            "p3_physical_host": canonical_p3_host,
            "p4_pre_gpu_host": {
                "provider_instance": p4_provider_instance,
                "machine_id_sha256": p4_machine_sha,
                "host_fingerprint_sha256": p4_host_sha,
            },
            "p3_binaries": {
                "cpu": {"size": 1, "sha256": "a" * 64},
                "gpu": {"size": 1, "sha256": "b" * 64},
            },
            "p3_parity": {
                "count": 256,
                "rows_size": 4096,
                "cpu_rows_sha256": "c" * 64,
                "gpu_rows_sha256": "c" * 64,
            },
            "decision": "ADMIT_P4_PARITY_ONLY",
            "evidence_classification": "discovery_only",
            "is_validator": False,
            "submit": "CLOSED",
        }
        attestation_line = json.dumps(
            attestation,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        with tempfile.TemporaryDirectory(prefix="q1263-p4-bind-memfd-") as temporary:
            directory = Path(temporary)
            attestation_path = directory / "p3-v3.attestation.json"
            parse_output = directory / "parse.out"
            local_identity = directory / "p3-v3.local.identity.json"
            harness = (
                "set -eu\n"
                f"CORE_PYTHON={shlex.quote(sys.executable)}\n"
                "CLEANUP_ACTIVE=1\n"
                "RECEIPT_AUTH_MEMFD_FD=196\n"
                "P4_BIND_AUTH_LINE=\n"
                f"P4_BIND_ATTESTATION={shlex.quote(str(attestation_path))}\n"
                "P4_BIND_ATTESTATION_SHA256=\n"
                f"P3_LOCAL_IDENTITY={shlex.quote(str(local_identity))}\n"
                "RECEIPT_AUTH_LINE=\nRECEIPT_ID=\nRECEIPT_ID_READY=\nRECEIPT_PUBLISHED=0\n"
                + capture_function
                + "\n"
                + "capture_p4_bind_auth_output\n"
                + "[ -z \"$RECEIPT_AUTH_MEMFD_FD\" ]\n"
                + "if \"$CORE_PYTHON\" -I -c 'import os; os.fstat(196)' 2>/dev/null; then exit 91; fi\n"
                + f'"$CORE_PYTHON" -I -c "$P4_BIND_ATTESTATION_CODE" capture "$P4_BIND_AUTH_LINE" "$P4_BIND_ATTESTATION" - {receipt_digest} {len(receipt_payload)} f961e0f0efb513644334a031163a6ba7c32ff5bd6bd14b7e47e3ac519a33fb04 {p4_provider_instance} {p4_machine_sha} {p4_host_sha} > {shlex.quote(str(parse_output))}\n'
                + f"set -- $(cat {shlex.quote(str(parse_output))})\n"
                + "[ \"$#\" -eq 13 ]\n"
                + "P4_BIND_ATTESTATION_SHA256=${12}\n"
                + "P4_BIND_ATTESTATION_SIZE=${13}\n"
                + "[ -z \"$RECEIPT_AUTH_LINE$RECEIPT_ID$RECEIPT_ID_READY\" ]\n"
                + "[ \"$RECEIPT_PUBLISHED\" -eq 0 ]\n"
                + "[ ! -e \"$P3_LOCAL_IDENTITY\" ]\n"
                + "printf 'hash=%s\\nsize=%s\\np3_state=empty\\nline=%s\\n' \"$P4_BIND_ATTESTATION_SHA256\" \"$P4_BIND_ATTESTATION_SIZE\" \"$P4_BIND_AUTH_LINE\"\n"
            )
            launcher = (
                "import fcntl,os,sys\n"
                "fd=os.memfd_create('q1263-p4-bind-auth-output',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)\n"
                "os.fchmod(fd,0o600)\n"
                "os.write(fd,(sys.argv[2]+'\\n').encode('ascii'))\n"
                "required=fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL\n"
                "fcntl.fcntl(fd,fcntl.F_ADD_SEALS,required)\n"
                "os.dup2(fd,196,inheritable=True)\n"
                "if fd != 196: os.close(fd)\n"
                "os.execve('/bin/bash',['/bin/bash','--noprofile','--norc','-c',sys.argv[1]],dict(os.environ))\n"
            )
            completed = subprocess.run(
                [sys.executable, "-I", "-c", launcher, harness, attestation_line],
                env={
                    "PATH": "/bin:/usr/bin",
                    "P3_AUTH_MEMFD_CODE": auth_code.group(1),
                    "P4_BIND_ATTESTATION_CODE": attestation_code.group(1),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            captured = attestation_path.read_bytes()
            self.assertEqual(captured, (attestation_line + "\n").encode("ascii"))
            self.assertEqual(stat.S_IMODE(attestation_path.stat().st_mode), 0o600)
            captured_sha = hashlib.sha256(captured).hexdigest()
            self.assertIn(f"hash={captured_sha}\n", completed.stdout)
            self.assertIn(f"size={len(captured)}\n", completed.stdout)
            self.assertIn("p3_state=empty\n", completed.stdout)
            self.assertIn(f"line={attestation_line}\n", completed.stdout)

            legacy_attestation = json.loads(attestation_line)
            legacy_attestation["p3_physical_host"]["hostname_sha256"] = "f" * 64
            legacy_line = json.dumps(
                legacy_attestation,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            legacy_path = directory / "legacy-host-field.attestation.json"
            rejected = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    attestation_code.group(1),
                    "capture",
                    legacy_line,
                    str(legacy_path),
                    "-",
                    receipt_digest,
                    str(len(receipt_payload)),
                    "f961e0f0efb513644334a031163a6ba7c32ff5bd6bd14b7e47e3ac519a33fb04",
                    p4_provider_instance,
                    p4_machine_sha,
                    p4_host_sha,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            self.assertEqual(rejected.returncode, 2, rejected.stdout + rejected.stderr)
            self.assertFalse(legacy_path.exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "authenticated memfd requires Linux")
    def test_tracked_auth_memfd_seals_stdout_against_same_inode_writer(self) -> None:
        tracked_start = self.source.index("run_tracked_auth_memfd() {")
        tracked_end = self.source.index("\n\nHOST_IDENTITY_CODE=", tracked_start)
        capture_start = self.source.index("capture_receipt_auth_output() {")
        capture_end = self.source.index("\n\ncleanup() {", capture_start)
        tracked_function = self.source[tracked_start:tracked_end]
        capture_function = self.source[capture_start:capture_end]
        helpers_match = re.search(
            r"SHUTDOWN_DEFERRAL_ACTIVE=0\n.*?\n\nrun_tracked\(\) \{",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(helpers_match)
        helpers = helpers_match.group(0).rsplit("\n\n", 1)[0]
        with tempfile.TemporaryDirectory(prefix="q1263-auth-memfd-") as temporary:
            directory = Path(temporary)
            stderr = directory / "runner.err"
            expected = "authenticated-pipe-line"
            child_code = (
                "import sys;"
                f"sys.path.insert(0,{str(ROOT / 'tools')!r});"
                "import q1263_fd_runner as runner;"
                f"runner._emit_sealed_terminal_output({expected!r})"
            )
            harness = (
                "set -eu\n"
                f"CORE_PYTHON={shlex.quote(sys.executable)}\n"
                f"W={shlex.quote(str(directory))}\n"
                "TRACKED_SEQUENCE=0\n"
                "ACTIVE_READY=\nACTIVE_PID=\nACTIVE_PGID=\n"
                "RECEIPT_AUTH_MEMFD_FD=196\nRECEIPT_AUTH_LINE=\n"
                'WRAPPER_PGID=$("$CORE_PYTHON" -I -c "import os; print(os.getpgrp())")\n'
                "terminate_active_group() { return 0; }\n"
                "trap ':' HUP\ntrap ':' INT\ntrap ':' TERM\n"
                + helpers
                + "\n"
                + tracked_function
                + "\n"
                + capture_function
                + "\n"
                + '"$CORE_PYTHON" -I -c "$P3_AUTH_MEMFD_CODE" preflight 196\n'
                + "exec 195<> /proc/self/fd/196\n"
                + f'run_tracked_auth_memfd {shlex.quote(str(stderr))} - "$CORE_PYTHON" -I -c '
                + shlex.quote(child_code)
                + "\n"
                + "capture_receipt_auth_output\n"
                + "if printf x >&195 2>/dev/null; then exit 92; fi\n"
                + "exec 195>&-\n"
                + "printf '%s\\n' \"$RECEIPT_AUTH_LINE\"\n"
            )
            launcher = (
                "import os,sys\n"
                "fd=os.memfd_create('q1263-runner-auth-output', os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)\n"
                "os.fchmod(fd,0o600)\n"
                "os.dup2(fd,196,inheritable=True)\n"
                "os.execve('/bin/bash',['/bin/bash','--noprofile','--norc','-c',sys.argv[1]],dict(os.environ))\n"
            )
            completed = subprocess.run(
                [sys.executable, "-I", "-c", launcher, harness],
                env={
                    "PATH": "/bin:/usr/bin",
                    "TRACKED_CODE": re.search(
                        r"TRACKED_CODE='\n(.*?)\n'\n\nSHUTDOWN_DEFERRAL_ACTIVE=0",
                        self.source,
                        re.DOTALL,
                    ).group(1),
                    "P3_AUTH_MEMFD_CODE": re.search(
                        r"P3_AUTH_MEMFD_CODE='\n(.*?)\n'\nP3_FD_RUNNER_SHA256=",
                        self.source,
                        re.DOTALL,
                    ).group(1),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertEqual(completed.stdout, f"{expected}\n")
            self.assertEqual(stderr.read_bytes(), b"")

    def test_tracked_launch_defers_term_until_exact_group_registration(self) -> None:
        lifecycle_start = self.source.index("adopt_active_group() {")
        lifecycle_end = self.source.index("\n\nrestore_managed_state() {", lifecycle_start)
        lifecycle = self.source[lifecycle_start:lifecycle_end]
        tracked_code = re.search(
            r"TRACKED_CODE='\n(.*?)\n'\n\nSHUTDOWN_DEFERRAL_ACTIVE=0",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(tracked_code)
        tracked_start = self.source.index("run_tracked_auth_memfd() {")
        tracked_end = self.source.index("\n\nHOST_IDENTITY_CODE=", tracked_start)
        tracked = self.source[tracked_start:tracked_end]
        helpers_match = re.search(
            r"SHUTDOWN_DEFERRAL_ACTIVE=0\n.*?\n\nrun_tracked\(\) \{",
            self.source,
            re.DOTALL,
        )
        helpers = "" if helpers_match is None else helpers_match.group(0).rsplit("\n\n", 1)[0]
        launch = (
            '    "$auth_tracked_ready" "$auth_tracked_cwd" "$@" >&196 '
            '2> "$auth_tracked_stderr" &\n'
            "  ACTIVE_PID=$!"
        )
        self.assertEqual(tracked.count(launch), 1)

        with tempfile.TemporaryDirectory(prefix="q1263-launch-register-signal-") as temporary:
            directory = Path(temporary)
            gap = directory / "launch-gap"
            release = directory / "launch-release"
            pids = directory / "owned.pids"
            stderr = directory / "tracked.err"
            auth_output = directory / "auth.out"
            tracked = tracked.replace(
                launch,
                launch.split("\n", 1)[0]
                + "\n"
                + f"  : > {shlex.quote(str(gap))}\n"
                + f"  while [ ! -e {shlex.quote(str(release))} ]; do sleep 0.01 || true; done\n"
                + "  ACTIVE_PID=$!",
                1,
            )
            child = (
                'sleep 15 & descendant=$!; '
                'printf "%s %s\\n" "$$" "$descendant" > "$1"; '
                'wait "$descendant"'
            )
            harness = (
                "set -u\n"
                f"CORE_PYTHON={shlex.quote(sys.executable)}\n"
                f"W={shlex.quote(str(directory))}\n"
                "TRACKED_SEQUENCE=0\nACTIVE_READY=\nACTIVE_PID=\nACTIVE_PGID=\n"
                "RECEIPT_AUTH_MEMFD_FD=196\nRECEIPT_AUTH_LINE=\n"
                'WRAPPER_PGID=$("$CORE_PYTHON" -I -c "import os; print(os.getpgrp())")\n'
                "trap 'exit 129' HUP\ntrap 'exit 130' INT\ntrap 'exit 143' TERM\n"
                + lifecycle
                + "\n"
                + helpers
                + "\n"
                + tracked
                + "\n"
                + f"exec 196> {shlex.quote(str(auth_output))}\n"
                + f"run_tracked_auth_memfd {shlex.quote(str(stderr))} - /bin/sh -c "
                + shlex.quote(child)
                + f" q1263-launch {shlex.quote(str(pids))}\n"
                + "exit $?\n"
            )
            process = subprocess.Popen(
                ["/bin/bash", "--noprofile", "--norc", "-c", harness],
                env={
                    "PATH": "/bin:/usr/bin",
                    "ADOPT_GROUP_CODE": re.search(
                        r"ADOPT_GROUP_CODE='\n(.*?)\n'\n\nadopt_active_group\(\)",
                        self.source,
                        re.DOTALL,
                    ).group(1),
                    "TRACKED_CODE": tracked_code.group(1),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            owned: tuple[int, int] | None = None
            try:
                deadline = time.monotonic() + 10
                while (
                    (not gap.exists() or not pids.exists())
                    and process.poll() is None
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.01)
                self.assertTrue(gap.exists(), "wrapper never entered the launch-registration gap")
                self.assertTrue(pids.exists(), "tracked group never created its descendant")
                owned = tuple(int(value) for value in pids.read_text().split())
                self.assertEqual(len(owned), 2)
                process.send_signal(signal.SIGTERM)
                time.sleep(0.05)
                release.write_text("release\n")
                stdout, process_stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 143, stdout + process_stderr)
                residue = list(owned)
                deadline = time.monotonic() + 5
                while residue and time.monotonic() < deadline:
                    residue = []
                    for pid in owned:
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            pass
                        else:
                            residue.append(pid)
                    if residue:
                        time.sleep(0.02)
                self.assertEqual(residue, [], f"queued launch signal left group residue: {residue}")
            finally:
                if process.poll() is None:
                    try:
                        release.write_text("release\n")
                        process.send_signal(signal.SIGTERM)
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)

    def test_generic_launch_defers_term_until_exact_group_registration(self) -> None:
        lifecycle_start = self.source.index("adopt_active_group() {")
        lifecycle_end = self.source.index("\n\nrestore_managed_state() {", lifecycle_start)
        lifecycle = self.source[lifecycle_start:lifecycle_end]
        tracked_code = re.search(
            r"TRACKED_CODE='\n(.*?)\n'\n\nSHUTDOWN_DEFERRAL_ACTIVE=0",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(tracked_code)
        tracked_start = self.source.index("run_tracked() {")
        tracked_end = self.source.index("\n\nrun_tracked_auth_memfd() {", tracked_start)
        tracked = self.source[tracked_start:tracked_end]
        helpers_match = re.search(
            r"SHUTDOWN_DEFERRAL_ACTIVE=0\n.*?\n\nrun_tracked\(\) \{",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(helpers_match)
        helpers = helpers_match.group(0).rsplit("\n\n", 1)[0]
        launch = (
            '  "$CORE_PYTHON" -I -c "$TRACKED_CODE" "$tracked_ready" "$tracked_cwd" "$@" '
            '> "$tracked_stdout" 2> "$tracked_stderr" &\n'
            "  ACTIVE_PID=$!"
        )
        self.assertEqual(tracked.count(launch), 1)

        with tempfile.TemporaryDirectory(prefix="q1263-generic-launch-signal-") as temporary:
            directory = Path(temporary)
            gap = directory / "launch-gap"
            release = directory / "launch-release"
            pids = directory / "owned.pids"
            stdout_path = directory / "tracked.out"
            stderr_path = directory / "tracked.err"
            tracked = tracked.replace(
                launch,
                launch.split("\n", 1)[0]
                + "\n"
                + f"  : > {shlex.quote(str(gap))}\n"
                + f"  while [ ! -e {shlex.quote(str(release))} ]; do sleep 0.01 || true; done\n"
                + "  ACTIVE_PID=$!",
                1,
            )
            child = (
                'sleep 15 & descendant=$!; '
                'printf "%s %s\\n" "$$" "$descendant" > "$1"; '
                'wait "$descendant"'
            )
            harness = (
                "set -u\n"
                f"CORE_PYTHON={shlex.quote(sys.executable)}\n"
                f"W={shlex.quote(str(directory))}\n"
                "TRACKED_SEQUENCE=0\nACTIVE_READY=\nACTIVE_PID=\nACTIVE_PGID=\n"
                'WRAPPER_PGID=$("$CORE_PYTHON" -I -c "import os; print(os.getpgrp())")\n'
                "trap 'exit 129' HUP\ntrap 'exit 130' INT\ntrap 'exit 143' TERM\n"
                + lifecycle
                + "\n"
                + helpers
                + "\n"
                + tracked
                + "\n"
                + f"run_tracked {shlex.quote(str(stdout_path))} {shlex.quote(str(stderr_path))} - /bin/sh -c "
                + shlex.quote(child)
                + f" q1263-generic-launch {shlex.quote(str(pids))}\n"
                + "exit $?\n"
            )
            process = subprocess.Popen(
                ["/bin/bash", "--noprofile", "--norc", "-c", harness],
                env={
                    "PATH": "/bin:/usr/bin",
                    "ADOPT_GROUP_CODE": re.search(
                        r"ADOPT_GROUP_CODE='\n(.*?)\n'\n\nadopt_active_group\(\)",
                        self.source,
                        re.DOTALL,
                    ).group(1),
                    "TRACKED_CODE": tracked_code.group(1),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            owned: tuple[int, int] | None = None
            try:
                deadline = time.monotonic() + 10
                while (
                    (not gap.exists() or not pids.exists())
                    and process.poll() is None
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.01)
                self.assertTrue(gap.exists(), "generic wrapper never entered launch-registration gap")
                self.assertTrue(pids.exists(), "generic tracked group never created its descendant")
                owned = tuple(int(value) for value in pids.read_text().split())
                self.assertEqual(len(owned), 2)
                process.send_signal(signal.SIGTERM)
                time.sleep(0.05)
                release.write_text("release\n")
                process_stdout, process_stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 143, process_stdout + process_stderr)
                residue = list(owned)
                deadline = time.monotonic() + 5
                while residue and time.monotonic() < deadline:
                    residue = []
                    for pid in owned:
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            pass
                        else:
                            residue.append(pid)
                    if residue:
                        time.sleep(0.02)
                self.assertEqual(residue, [], f"queued generic launch signal left residue: {residue}")
            finally:
                if process.poll() is None:
                    try:
                        release.write_text("release\n")
                        process.send_signal(signal.SIGTERM)
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)

    def test_generic_malformed_ready_registration_drains_exact_group(self) -> None:
        lifecycle_start = self.source.index("adopt_active_group() {")
        lifecycle_end = self.source.index("\n\nrestore_managed_state() {", lifecycle_start)
        lifecycle = self.source[lifecycle_start:lifecycle_end]
        tracked_code = re.search(
            r"TRACKED_CODE='\n(.*?)\n'\n\nSHUTDOWN_DEFERRAL_ACTIVE=0",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(tracked_code)
        tracked_start = self.source.index("run_tracked() {")
        tracked_end = self.source.index("\n\nrun_tracked_auth_memfd() {", tracked_start)
        tracked = self.source[tracked_start:tracked_end]
        helpers_match = re.search(
            r"SHUTDOWN_DEFERRAL_ACTIVE=0\n.*?\n\nrun_tracked\(\) \{",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(helpers_match)
        helpers = helpers_match.group(0).rsplit("\n\n", 1)[0]
        registration = "  tracked_pgid=$(/usr/bin/tr -d '[:space:]' < \"$tracked_ready\")\n"
        self.assertEqual(tracked.count(registration), 1)

        with tempfile.TemporaryDirectory(prefix="q1263-generic-malformed-ready-") as temporary:
            directory = Path(temporary)
            barrier = directory / "registration.barrier"
            release = directory / "registration.release"
            pids = directory / "owned.pids"
            stdout_path = directory / "tracked.out"
            stderr_path = directory / "tracked.err"
            tracked = tracked.replace(
                registration,
                f"  : > {shlex.quote(str(barrier))}\n"
                + f"  while [ ! -e {shlex.quote(str(release))} ]; do sleep 0.01 || true; done\n"
                + registration,
                1,
            )
            child = (
                'sleep 15 & descendant=$!; '
                'printf "%s %s\\n" "$$" "$descendant" > "$1"; '
                'wait "$descendant"'
            )
            harness = (
                "set -u\n"
                f"CORE_PYTHON={shlex.quote(sys.executable)}\n"
                f"W={shlex.quote(str(directory))}\n"
                "TRACKED_SEQUENCE=0\nACTIVE_READY=\nACTIVE_PID=\nACTIVE_PGID=\n"
                'WRAPPER_PGID=$("$CORE_PYTHON" -I -c "import os; print(os.getpgrp())")\n'
                "trap 'exit 129' HUP\ntrap 'exit 130' INT\ntrap 'exit 143' TERM\n"
                + lifecycle
                + "\n"
                + helpers
                + "\n"
                + tracked
                + "\n"
                + f"run_tracked {shlex.quote(str(stdout_path))} {shlex.quote(str(stderr_path))} - /bin/sh -c "
                + shlex.quote(child)
                + f" q1263-generic-registration {shlex.quote(str(pids))}\n"
                + "exit $?\n"
            )
            process = subprocess.Popen(
                ["/bin/bash", "--noprofile", "--norc", "-c", harness],
                env={
                    "PATH": "/bin:/usr/bin",
                    "ADOPT_GROUP_CODE": re.search(
                        r"ADOPT_GROUP_CODE='\n(.*?)\n'\n\nadopt_active_group\(\)",
                        self.source,
                        re.DOTALL,
                    ).group(1),
                    "TRACKED_CODE": tracked_code.group(1),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            owned: tuple[int, int] | None = None
            try:
                deadline = time.monotonic() + 10
                while (
                    (not barrier.exists() or not pids.exists())
                    and process.poll() is None
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.01)
                self.assertTrue(barrier.exists(), "generic wrapper never reached ready registration")
                self.assertTrue(pids.exists(), "generic tracked group never created its descendant")
                owned = tuple(int(value) for value in pids.read_text().split())
                self.assertEqual(len(owned), 2)
                ready_files = list(directory.glob("tracked.*.ready"))
                self.assertEqual(len(ready_files), 1)
                ready_files[0].write_text("malformed\n")
                release.write_text("release\n")
                process_stdout, process_stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 2, process_stdout + process_stderr)
                residue = list(owned)
                deadline = time.monotonic() + 5
                while residue and time.monotonic() < deadline:
                    residue = []
                    for pid in owned:
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            pass
                        else:
                            residue.append(pid)
                    if residue:
                        time.sleep(0.02)
                self.assertEqual(residue, [], f"generic registration failure left residue: {residue}")
            finally:
                if process.poll() is None:
                    try:
                        release.write_text("release\n")
                        process.send_signal(signal.SIGTERM)
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)

    def test_generic_and_auth_launch_register_before_releasing_deferred_signals(self) -> None:
        for name, end_marker, launch_marker in (
            ("run_tracked", "\n\nrun_tracked_auth_memfd() {", '> "$tracked_stdout" 2> "$tracked_stderr" &'),
            ("run_tracked_auth_memfd", "\n\nHOST_IDENTITY_CODE=", '>&196 2> "$auth_tracked_stderr" &'),
        ):
            with self.subTest(name=name):
                start = self.source.index(f"{name}() {{")
                body = self.source[start:self.source.index(end_marker, start)]
                for marker in (
                    "begin_shutdown_deferral",
                    launch_marker,
                    "ACTIVE_PID=$!",
                    "ACTIVE_PGID=$",
                    "finish_shutdown_deferral",
                ):
                    self.assertIn(marker, body)
                deferred = body.index("begin_shutdown_deferral")
                launched = body.index(launch_marker)
                pid_owned = body.index("ACTIVE_PID=$!", launched)
                pgid_owned = body.index("ACTIVE_PGID=$", pid_owned)
                released = body.index("finish_shutdown_deferral", pgid_owned)
                self.assertLess(deferred, launched)
                self.assertLess(launched, pid_owned)
                self.assertLess(pid_owned, pgid_owned)
                self.assertLess(pgid_owned, released)

    def test_malformed_ready_registration_drains_exact_group(self) -> None:
        lifecycle_start = self.source.index("adopt_active_group() {")
        lifecycle_end = self.source.index("\n\nrestore_managed_state() {", lifecycle_start)
        lifecycle = self.source[lifecycle_start:lifecycle_end]
        tracked_code = re.search(
            r"TRACKED_CODE='\n(.*?)\n'\n\nSHUTDOWN_DEFERRAL_ACTIVE=0",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(tracked_code)
        tracked_start = self.source.index("run_tracked_auth_memfd() {")
        tracked_end = self.source.index("\n\nHOST_IDENTITY_CODE=", tracked_start)
        tracked = self.source[tracked_start:tracked_end]
        helpers_match = re.search(
            r"SHUTDOWN_DEFERRAL_ACTIVE=0\n.*?\n\nrun_tracked\(\) \{",
            self.source,
            re.DOTALL,
        )
        helpers = "" if helpers_match is None else helpers_match.group(0).rsplit("\n\n", 1)[0]
        registration = "  auth_tracked_pgid=$(/usr/bin/tr -d '[:space:]' < \"$auth_tracked_ready\")\n"
        self.assertEqual(tracked.count(registration), 1)

        with tempfile.TemporaryDirectory(prefix="q1263-malformed-ready-") as temporary:
            directory = Path(temporary)
            barrier = directory / "registration.barrier"
            release = directory / "registration.release"
            pids = directory / "owned.pids"
            stderr = directory / "tracked.err"
            auth_output = directory / "auth.out"
            tracked = tracked.replace(
                registration,
                f"  : > {shlex.quote(str(barrier))}\n"
                + f"  while [ ! -e {shlex.quote(str(release))} ]; do sleep 0.01 || true; done\n"
                + registration,
                1,
            )
            child = (
                'sleep 15 & descendant=$!; '
                'printf "%s %s\\n" "$$" "$descendant" > "$1"; '
                'wait "$descendant"'
            )
            harness = (
                "set -u\n"
                f"CORE_PYTHON={shlex.quote(sys.executable)}\n"
                f"W={shlex.quote(str(directory))}\n"
                "TRACKED_SEQUENCE=0\nACTIVE_READY=\nACTIVE_PID=\nACTIVE_PGID=\n"
                "RECEIPT_AUTH_MEMFD_FD=196\nRECEIPT_AUTH_LINE=\n"
                'WRAPPER_PGID=$("$CORE_PYTHON" -I -c "import os; print(os.getpgrp())")\n'
                "trap 'exit 129' HUP\ntrap 'exit 130' INT\ntrap 'exit 143' TERM\n"
                + lifecycle
                + "\n"
                + helpers
                + "\n"
                + tracked
                + "\n"
                + f"exec 196> {shlex.quote(str(auth_output))}\n"
                + f"run_tracked_auth_memfd {shlex.quote(str(stderr))} - /bin/sh -c "
                + shlex.quote(child)
                + f" q1263-registration {shlex.quote(str(pids))}\n"
                + "exit $?\n"
            )
            process = subprocess.Popen(
                ["/bin/bash", "--noprofile", "--norc", "-c", harness],
                env={
                    "PATH": "/bin:/usr/bin",
                    "ADOPT_GROUP_CODE": re.search(
                        r"ADOPT_GROUP_CODE='\n(.*?)\n'\n\nadopt_active_group\(\)",
                        self.source,
                        re.DOTALL,
                    ).group(1),
                    "TRACKED_CODE": tracked_code.group(1),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            owned: tuple[int, int] | None = None
            try:
                deadline = time.monotonic() + 10
                while (
                    (not barrier.exists() or not pids.exists())
                    and process.poll() is None
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.01)
                self.assertTrue(barrier.exists(), "wrapper never reached ready registration")
                self.assertTrue(pids.exists(), "tracked group never created its descendant")
                owned = tuple(int(value) for value in pids.read_text().split())
                self.assertEqual(len(owned), 2)
                ready_files = list(directory.glob("tracked.*.ready"))
                self.assertEqual(len(ready_files), 1)
                ready_files[0].write_text("malformed\n")
                release.write_text("release\n")
                stdout, process_stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 2, stdout + process_stderr)
                residue = list(owned)
                deadline = time.monotonic() + 5
                while residue and time.monotonic() < deadline:
                    residue = []
                    for pid in owned:
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            pass
                        else:
                            residue.append(pid)
                    if residue:
                        time.sleep(0.02)
                self.assertEqual(residue, [], f"registration failure left group residue: {residue}")
            finally:
                if process.poll() is None:
                    try:
                        release.write_text("release\n")
                        process.send_signal(signal.SIGTERM)
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)

    def test_committed_receipt_signal_after_auth_fd_close_cannot_orphan_pair(self) -> None:
        binding = re.search(
            r"P3_RECEIPT_BIND_CODE='\n(.*?)\n'\nP4_P3_RECEIPT_BIND_CODE=",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(binding)
        rollback = re.search(
            r"ROLLBACK_RECEIPT_CODE='\n(.*?)\n'\n\nrollback_published_receipt\(\)",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(rollback)
        receipt_start = self.source.index("rollback_published_receipt() {")
        cleanup_end = self.source.index("\ntrap cleanup EXIT", receipt_start)
        receipt_functions = self.source[receipt_start:cleanup_end]
        helpers_match = re.search(
            r"SHUTDOWN_DEFERRAL_ACTIVE=0\n.*?\n\nrun_tracked\(\) \{",
            self.source,
            re.DOTALL,
        )
        helpers = "" if helpers_match is None else helpers_match.group(0).rsplit("\n\n", 1)[0]

        with tempfile.TemporaryDirectory(prefix="q1263-auth-capture-signal-") as temporary:
            root = Path(temporary)
            tmp_base = root / "tmp"
            workspace = tmp_base / "pingpong-hunt.capture"
            workspace.mkdir(parents=True)
            (workspace / ".pingpong-hunt-owned").write_text("owned\n")
            receipt = root / "qualified.json"
            payload = b'{"terminal":"P3_DEVICE_PARITY_QUALIFIED"}\n'
            receipt.write_bytes(payload)
            receipt.chmod(0o600)
            receipt_info = receipt.stat()
            marker = workspace / "receipt.identity"
            marker.write_text(f"{receipt_info.st_dev}:{receipt_info.st_ino}\n", encoding="ascii")
            marker.chmod(0o600)
            trusted_line = (
                "P3_DEVICE_PARITY_QUALIFIED "
                f"receipt_sha256={hashlib.sha256(payload).hexdigest()} "
                f"receipt_identity={receipt_info.st_dev}:{receipt_info.st_ino} "
                f"receipt={receipt}"
            )
            auth_file = root / "auth.txt"
            auth_file.write_text(f"{trusted_line}\n", encoding="ascii")
            capture_started = root / "capture.started"
            capture_release = root / "capture.release"
            boundary = "  RECEIPT_AUTH_MEMFD_FD=\n"
            self.assertGreaterEqual(receipt_functions.count(boundary), 1)
            receipt_functions = receipt_functions.replace(
                boundary,
                boundary
                + f"  : > {shlex.quote(str(capture_started))}\n"
                + f"  while [ ! -e {shlex.quote(str(capture_release))} ]; do sleep 0.01 || true; done\n",
                1,
            )
            workspace_info = workspace.stat()
            fake_auth_code = (
                "import os,sys;fd=int(sys.argv[2]);"
                "data=os.pread(fd,4096,0);"
                "sys.stdout.write(data.decode('ascii').removesuffix('\\n'))"
            )
            harness = (
                "set -u\n"
                f"CORE_PYTHON={shlex.quote(sys.executable)}\n"
                f"TMP_BASE={shlex.quote(str(tmp_base))}\n"
                f"W={shlex.quote(str(workspace))}\n"
                f"W_ID={workspace_info.st_dev}:{workspace_info.st_ino}\n"
                "WORKSPACE_READY=1\nRECOVERY_REQUIRED=0\n"
                "MANAGED_RESULTS_SNAPSHOTTED=0\nMANAGED_SCORE_SNAPSHOTTED=0\n"
                "LEDGER_ANCHOR=none\nSCORE_ANCHOR=none\nLEDGER_LOCK_FD=\nPROGRESS_LOCK_FD=\n"
                "ACTIVE_PID=\nACTIVE_PGID=\nACTIVE_READY=\n"
                f"RECEIPT={shlex.quote(str(receipt))}\n"
                f"RECEIPT_ID_READY={shlex.quote(str(marker))}\n"
                "RECEIPT_AUTH_LINE=\nRECEIPT_AUTH_MEMFD_FD=196\nRECEIPT_AUTH_REQUIRED=1\n"
                "RECEIPT_PUBLISHED=0\nRECEIPT_ID=\n"
                "restore_managed_state() { return 0; }\n"
                "release_ledger_lock() { return 0; }\n"
                "release_progress_lock() { return 0; }\n"
                "terminate_active_group() { return 0; }\n"
                + helpers
                + "\n"
                + receipt_functions
                + "\ntrap cleanup EXIT\ntrap 'exit 129' HUP\ntrap 'exit 130' INT\ntrap 'exit 143' TERM\n"
                + f"exec 196< {shlex.quote(str(auth_file))}\n"
                + "capture_receipt_auth_output\n"
                + "exit 91\n"
            )
            process = subprocess.Popen(
                ["/bin/bash", "--noprofile", "--norc", "-c", harness],
                env={
                    "PATH": "/bin:/usr/bin",
                    "P3_AUTH_MEMFD_CODE": fake_auth_code,
                    "P3_RECEIPT_BIND_CODE": binding.group(1),
                    "ROLLBACK_RECEIPT_CODE": rollback.group(1),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            deadline = time.monotonic() + 10
            while (
                not capture_started.exists()
                and process.poll() is None
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            self.assertTrue(capture_started.exists(), "wrapper never entered post-close capture gap")
            process.send_signal(signal.SIGTERM)
            time.sleep(0.05)
            capture_release.write_text("release\n")
            stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 143, stdout + stderr)
            self.assertFalse(
                receipt.exists(),
                "committed receipt escaped authenticated rollback: " + stdout + stderr,
            )
            self.assertFalse(
                workspace.exists(),
                "successful adoption rollback left identity state: " + stdout + stderr,
            )

    def test_cleanup_auth_capture_keeps_signals_ignored_until_restore_and_rollback(self) -> None:
        binding = re.search(
            r"P3_RECEIPT_BIND_CODE='\n(.*?)\n'\nP4_P3_RECEIPT_BIND_CODE=",
            self.source,
            re.DOTALL,
        )
        rollback = re.search(
            r"ROLLBACK_RECEIPT_CODE='\n(.*?)\n'\n\nrollback_published_receipt\(\)",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(binding)
        self.assertIsNotNone(rollback)
        receipt_start = self.source.index("rollback_published_receipt() {")
        cleanup_end = self.source.index("\ntrap cleanup EXIT", receipt_start)
        receipt_functions = self.source[receipt_start:cleanup_end]
        helpers_match = re.search(
            r"SHUTDOWN_DEFERRAL_ACTIVE=0\n.*?\n\nrun_tracked\(\) \{",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(helpers_match)
        helpers = helpers_match.group(0).rsplit("\n\n", 1)[0]

        with tempfile.TemporaryDirectory(prefix="q1263-cleanup-auth-signal-") as temporary:
            root = Path(temporary)
            tmp_base = root / "tmp"
            workspace = tmp_base / "pingpong-hunt.cleanup-capture"
            workspace.mkdir(parents=True)
            (workspace / ".pingpong-hunt-owned").write_text("owned\n")
            receipt = root / "qualified.json"
            payload = b'{"terminal":"P3_DEVICE_PARITY_QUALIFIED"}\n'
            receipt.write_bytes(payload)
            receipt.chmod(0o600)
            receipt_info = receipt.stat()
            marker = workspace / "receipt.identity"
            marker.write_text(f"{receipt_info.st_dev}:{receipt_info.st_ino}\n", encoding="ascii")
            marker.chmod(0o600)
            trusted_line = (
                "P3_DEVICE_PARITY_QUALIFIED "
                f"receipt_sha256={hashlib.sha256(payload).hexdigest()} "
                f"receipt_identity={receipt_info.st_dev}:{receipt_info.st_ino} "
                f"receipt={receipt}"
            )
            auth_file = root / "auth.txt"
            auth_file.write_text(f"{trusted_line}\n", encoding="ascii")
            capture_started = root / "cleanup-capture.started"
            capture_release = root / "cleanup-capture.release"
            restore_marker = root / "managed.restore"
            workspace_info = workspace.stat()
            fake_auth_code = (
                "import os,pathlib,sys,time;"
                f"started=pathlib.Path({str(capture_started)!r});"
                f"release=pathlib.Path({str(capture_release)!r});"
                "started.write_text('started\\n');"
                "deadline=time.monotonic()+10;"
                "\nwhile not release.exists() and time.monotonic()<deadline: time.sleep(0.01)"
                "\nfd=int(sys.argv[2]);data=os.pread(fd,4096,0);"
                "sys.stdout.write(data.decode('ascii').removesuffix('\\n'))"
            )
            harness = (
                "set -u\n"
                f"CORE_PYTHON={shlex.quote(sys.executable)}\n"
                f"TMP_BASE={shlex.quote(str(tmp_base))}\n"
                f"W={shlex.quote(str(workspace))}\n"
                f"W_ID={workspace_info.st_dev}:{workspace_info.st_ino}\n"
                "WORKSPACE_READY=1\nRECOVERY_REQUIRED=0\n"
                "MANAGED_RESULTS_SNAPSHOTTED=0\nMANAGED_SCORE_SNAPSHOTTED=0\n"
                "LEDGER_ANCHOR=none\nSCORE_ANCHOR=none\nLEDGER_LOCK_FD=\nPROGRESS_LOCK_FD=\n"
                "ACTIVE_PID=\nACTIVE_PGID=\nACTIVE_READY=\n"
                f"RECEIPT={shlex.quote(str(receipt))}\n"
                f"RECEIPT_ID_READY={shlex.quote(str(marker))}\n"
                "RECEIPT_AUTH_LINE=\nRECEIPT_AUTH_MEMFD_FD=196\nRECEIPT_AUTH_REQUIRED=1\n"
                "RECEIPT_PUBLISHED=0\nRECEIPT_ID=\n"
                f"restore_managed_state() {{ printf restored > {shlex.quote(str(restore_marker))}; return 0; }}\n"
                "release_ledger_lock() { return 0; }\n"
                "release_progress_lock() { return 0; }\n"
                "terminate_active_group() { return 0; }\n"
                + helpers
                + "\n"
                + receipt_functions
                + "\ntrap cleanup EXIT\ntrap 'exit 129' HUP\ntrap 'exit 130' INT\ntrap 'exit 143' TERM\n"
                + f"exec 196< {shlex.quote(str(auth_file))}\n"
                + "exit 91\n"
            )
            process = subprocess.Popen(
                ["/bin/bash", "--noprofile", "--norc", "-c", harness],
                env={
                    "PATH": "/bin:/usr/bin",
                    "P3_AUTH_MEMFD_CODE": fake_auth_code,
                    "P3_RECEIPT_BIND_CODE": binding.group(1),
                    "ROLLBACK_RECEIPT_CODE": rollback.group(1),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            deadline = time.monotonic() + 10
            while (
                not capture_started.exists()
                and process.poll() is None
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            self.assertTrue(capture_started.exists(), "cleanup never entered authenticated capture")
            process.send_signal(signal.SIGTERM)
            time.sleep(0.05)
            capture_release.write_text("release\n")
            stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 91, stdout + stderr)
            self.assertTrue(restore_marker.exists(), "cleanup skipped managed-state restoration")
            self.assertFalse(receipt.exists(), "cleanup signal left an adopted receipt unrolled")
            self.assertFalse(workspace.exists(), "cleanup signal skipped private-workspace finalization")

    def test_cleanup_preserves_committed_identity_when_auth_adoption_fails(self) -> None:
        receipt_start = self.source.index("rollback_published_receipt() {")
        cleanup_end = self.source.index("\ntrap cleanup EXIT", receipt_start)
        receipt_functions = self.source[receipt_start:cleanup_end]
        helpers_match = re.search(
            r"SHUTDOWN_DEFERRAL_ACTIVE=0\n.*?\n\nrun_tracked\(\) \{",
            self.source,
            re.DOTALL,
        )
        helpers = "" if helpers_match is None else helpers_match.group(0).rsplit("\n\n", 1)[0]
        with tempfile.TemporaryDirectory(prefix="q1263-auth-adoption-recovery-") as temporary:
            root = Path(temporary)
            tmp_base = root / "tmp"
            workspace = tmp_base / "pingpong-hunt.recovery"
            workspace.mkdir(parents=True)
            (workspace / ".pingpong-hunt-owned").write_text("owned\n")
            receipt = root / "qualified.json"
            receipt.write_text('{"terminal":"P3_DEVICE_PARITY_QUALIFIED"}\n')
            receipt.chmod(0o600)
            receipt_info = receipt.stat()
            marker = workspace / "receipt.identity"
            marker.write_text(f"{receipt_info.st_dev}:{receipt_info.st_ino}\n")
            marker.chmod(0o600)
            workspace_info = workspace.stat()
            harness = (
                "set -u\n"
                f"CORE_PYTHON={shlex.quote(sys.executable)}\n"
                f"TMP_BASE={shlex.quote(str(tmp_base))}\n"
                f"W={shlex.quote(str(workspace))}\n"
                f"W_ID={workspace_info.st_dev}:{workspace_info.st_ino}\n"
                "WORKSPACE_READY=1\nRECOVERY_REQUIRED=0\n"
                "MANAGED_RESULTS_SNAPSHOTTED=0\nMANAGED_SCORE_SNAPSHOTTED=0\n"
                "LEDGER_ANCHOR=none\nSCORE_ANCHOR=none\nLEDGER_LOCK_FD=\nPROGRESS_LOCK_FD=\n"
                "ACTIVE_PID=\nACTIVE_PGID=\nACTIVE_READY=\n"
                f"RECEIPT={shlex.quote(str(receipt))}\n"
                f"RECEIPT_ID_READY={shlex.quote(str(marker))}\n"
                "RECEIPT_AUTH_LINE=\nRECEIPT_AUTH_MEMFD_FD=\nRECEIPT_AUTH_REQUIRED=1\n"
                "RECEIPT_PUBLISHED=0\nRECEIPT_ID=\n"
                "restore_managed_state() { return 0; }\n"
                "release_ledger_lock() { return 0; }\n"
                "release_progress_lock() { return 0; }\n"
                "terminate_active_group() { return 0; }\n"
                + helpers
                + "\n"
                + receipt_functions
                + "\ntrap cleanup EXIT\nexit 2\n"
            )
            completed = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-c", harness],
                env={"PATH": "/bin:/usr/bin", "P3_AUTH_MEMFD_CODE": "raise SystemExit(2)"},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(completed.returncode, 2, completed.stdout + completed.stderr)
            self.assertTrue(receipt.exists())
            self.assertTrue(workspace.exists(), "cleanup discarded unauthenticated identity evidence")
            self.assertTrue(marker.exists())
            self.assertIn("receipt authentication/adoption failed", completed.stderr)

    @unittest.skipUnless(sys.platform.startswith("linux"), "authenticated memfd requires Linux")
    def test_clean_reexec_creates_inheritable_unsealed_auth_memfd(self) -> None:
        code_match = re.search(
            r"AUTH_MEMFD_REEXEC_CODE='\n(.*?)\n'\n\nif \[ \"\$\{PINGPONG_CLEAN_LAUNCH-\}\" != v1 \]",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(code_match)
        with tempfile.TemporaryDirectory(prefix="q1263-auth-reexec-") as temporary:
            verifier = Path(temporary) / "verify.sh"
            verifier.write_text(
                "#!/bin/bash\n"
                "set -eu\n"
                f"{shlex.quote(sys.executable)} -I -c "
                + shlex.quote(
                    "import fcntl,os,stat; "
                    "fd=int(os.environ['PINGPONG_AUTH_MEMFD_FD']); "
                    "info=os.fstat(fd); "
                    "assert fd==196 and stat.S_ISREG(info.st_mode) and info.st_nlink==0; "
                    "assert stat.S_IMODE(info.st_mode)==0o600 and info.st_size==0; "
                    "assert os.get_inheritable(fd) and fcntl.fcntl(fd,fcntl.F_GET_SEALS)==0; "
                    "print('AUTH_MEMFD_READY')"
                )
                + "\n",
                encoding="ascii",
            )
            verifier.chmod(0o700)
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    code_match.group(1),
                    "/bin/bash",
                    str(verifier),
                ],
                env={
                    "PATH": "/bin:/usr/bin",
                    "LANG": "C",
                    "LC_ALL": "C",
                    "TZ": "UTC",
                    "PINGPONG_CLEAN_LAUNCH": "v1",
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertEqual(completed.stdout, "AUTH_MEMFD_READY\n")

    @unittest.skipUnless(sys.platform.startswith("linux"), "sealed bootstrap requires Linux")
    def test_runner_bootstrap_executes_sealed_bytes_and_rejects_path_swap(self) -> None:
        match = re.search(
            r"P3_RUNNER_BOOTSTRAP_CODE='\n(.*?)\n'\n# This checkpoint",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        bootstrap = match.group(1)
        with tempfile.TemporaryDirectory(prefix="q1263-bootstrap-swap-") as temporary:
            directory = Path(temporary)
            marker = directory / "marker"
            stable = directory / "stable.py"
            stable.write_text(
                "import fcntl,os,pathlib\n"
                "fd=int(__file__.rsplit('/',1)[1])\n"
                "required=fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL\n"
                "assert fcntl.fcntl(fd,fcntl.F_GET_SEALS)==required\n"
                "pathlib.Path(os.environ['Q1263_BOOTSTRAP_MARKER']).write_text('SEALED\\n')\n"
            )
            stable_digest = hashlib.sha256(stable.read_bytes()).hexdigest()
            completed = subprocess.run(
                [sys.executable, "-I", "-c", bootstrap, str(stable), stable_digest],
                env={"Q1263_BOOTSTRAP_MARKER": str(marker)},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertEqual(marker.read_text(), "SEALED\n")

            marker.unlink()
            original = directory / "runner.py"
            held = directory / "runner.original.py"
            original.write_text(
                "import os,pathlib\n"
                "pathlib.Path(os.environ['Q1263_BOOTSTRAP_MARKER']).write_text('ORIGINAL\\n')\n"
                + "#" + ("x" * (32 * 1024 * 1024)) + "\n"
            )
            original_digest = hashlib.sha256(original.read_bytes()).hexdigest()
            process = subprocess.Popen(
                [sys.executable, "-I", "-c", bootstrap, str(original), original_digest],
                env={"Q1263_BOOTSTRAP_MARKER": str(marker)},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                source_fd_seen = False
                deadline = time.monotonic() + 10
                while process.poll() is None and time.monotonic() < deadline:
                    for entry in Path(f"/proc/{process.pid}/fd").iterdir():
                        try:
                            target = os.readlink(entry)
                        except FileNotFoundError:
                            continue
                        if target == str(original):
                            os.kill(process.pid, signal.SIGSTOP)
                            source_fd_seen = True
                            break
                    if source_fd_seen:
                        break
                    time.sleep(0.001)
                self.assertTrue(source_fd_seen, "bootstrap source descriptor was not observed")
                original.rename(held)
                original.write_text(
                    "import os,pathlib\n"
                    "pathlib.Path(os.environ['Q1263_BOOTSTRAP_MARKER']).write_text('EVIL\\n')\n"
                )
                os.kill(process.pid, signal.SIGCONT)
                stdout, stderr = process.communicate(timeout=20)
                self.assertEqual(process.returncode, 78, stdout + stderr)
                self.assertFalse(marker.exists())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)

    def test_runner_bootstrap_source_open_is_nonblocking_and_precedes_reads(self) -> None:
        match = re.search(
            r"P3_RUNNER_BOOTSTRAP_CODE='\n(.*?)\n'\n# This checkpoint",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        bootstrap = match.group(1)
        self.assertIn("O_NONBLOCK", bootstrap)
        opened = bootstrap.index("opened = os.fstat(source_fd)")
        first_read = bootstrap.index("os.pread(source_fd", opened)
        self.assertIn("stat.S_ISREG(opened.st_mode)", bootstrap[opened:first_read])

    @unittest.skipUnless(sys.platform.startswith("linux"), "FIFO open behavior requires Linux")
    def test_runner_bootstrap_rejects_fifo_without_blocking(self) -> None:
        match = re.search(
            r"P3_RUNNER_BOOTSTRAP_CODE='\n(.*?)\n'\n# This checkpoint",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        bootstrap = match.group(1)
        with tempfile.TemporaryDirectory(prefix="q1263-bootstrap-fifo-") as temporary:
            fifo = Path(temporary) / "runner.py"
            os.mkfifo(fifo, 0o600)
            completed = subprocess.run(
                [sys.executable, "-I", "-c", bootstrap, str(fifo), "a" * 64],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=3,
            )
        self.assertEqual(completed.returncode, 78, completed.stdout + completed.stderr)

    def test_live_ops_size_is_single_sourced_into_p3_verification_and_receipts(self) -> None:
        runner_source = (ROOT / "tools/q1263_fd_runner.py").read_text()
        active_sources = {
            "hunt.sh": self.source,
            "tests/test_hunt_wrapper.py": (ROOT / "tests/test_hunt_wrapper.py").read_text(),
            "README.md": (ROOT / "README.md").read_text(),
            "tools/q1263_fd_runner.py": runner_source,
        }
        stale_spellings = (
            "45761" + "654",
            "45_761_" + "654",
            "45,761," + "654",
        )
        for name, source in active_sources.items():
            for stale in stale_spellings:
                with self.subTest(name=name, stale=stale):
                    self.assertNotIn(stale, source)
        self.assertIn("OPS_SIZE=45761652", self.source)
        self.assertIn("OPS_SIZE = 45_761_652", runner_source)
        runner_sha256 = hashlib.sha256(runner_source.encode("utf-8")).hexdigest()
        self.assertIn(
            f"P3_FD_RUNNER_SHA256={runner_sha256}",
            self.source,
        )
        self.assertIn(
            '"$P3_FD_RUNNER" "$P3_FD_RUNNER_SHA256" p4-consume-p3',
            self.source,
        )
        self.assertIn(
            '--ops-name "$OPS_NAME" --ops-size "$OPS_SIZE" --ops-path "$OPS_BIN"',
            self.source,
        )

    def test_readme_binds_active_postrun_domain_to_live_authority_namespace(self) -> None:
        readme = (ROOT / "README.md").read_text()
        self.assertIn(f"`{P4_POSTRUN_DOMAIN}`", readme)
        self.assertNotIn("`MC-" + "522-P4-postrun-v1`", readme)

    def test_final_revalidation_and_receipt_signal_cleanup_are_explicit(self) -> None:
        for required in (
            'verify_p3_v3_local_binding p3-final-verify',
            'P4 chunk/ACK chain drifted before final receipt publication',
            'P4 post-run parity evidence drifted before final receipt publication',
            'signal.pthread_sigmask(signal.SIG_BLOCK, blocked_signals)',
            'receipt staging identity drifted during cleanup',
        ):
            with self.subTest(required=required):
                self.assertIn(required, self.source)

    def test_p4_contract_seals_range_chunks_ack_sample_and_bundles(self) -> None:
        for required in (
            "P4_FROM=75477988409344",
            "P4_COUNT=100000000",
            "P4_CHUNK_MAX=8388608",
            f'"protocol_domain": "{P4_PROTOCOL_DOMAIN}"',
            f'"domain": "{P4_POSTRUN_DOMAIN}"',
            '"ack_required_before_next_chunk": True',
            '"schema": "pingpong-p4-survivor-bundle-v1"',
            '"evidence_classification": "wrapper_overlay_local_evaluator_confirmation_only"',
            '"official_evaluator_replay_required": True',
        ):
            with self.subTest(required=required):
                self.assertIn(required, self.source)
        postrun_start = self.source.index("POSTRUN_EVIDENCE_CODE='")
        postrun_end = self.source.index("run_tracked \"$W/postrun-evidence.out\"", postrun_start)
        postrun = self.source[postrun_start:postrun_end]
        rollback = postrun.index("os.unlink(final_path)", postrun.index("except BaseException:"))
        self.assertIn("os.fsync(directory)", postrun[rollback:])

    def test_archive_verifiers_hash_and_parse_one_snapshot_and_rebind_trusted_rows(self) -> None:
        postrun_start = self.source.index("POSTRUN_EVIDENCE_CODE='")
        postrun_end = self.source.index('run_tracked "$W/postrun-evidence.out"', postrun_start)
        postrun = self.source[postrun_start:postrun_end]
        self.assertIn("archive_bytes = read_regular(path, sealed=True)", postrun)
        self.assertIn('tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:")', postrun)
        self.assertNotIn('tarfile.open(path, "r:")', postrun)

        bundle_start = self.source.index("  BUNDLE_CODE='")
        bundle_end = self.source.index('  mkdir "$W/confirms"', bundle_start)
        bundle = self.source[bundle_start:bundle_end]
        self.assertIn("bundle_bytes = safe_bytes(path, 256 * 1024 * 1024, sealed=True)", bundle)
        self.assertIn('tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:")', bundle)
        self.assertIn('contents["manifest.json"] != canonical(expected)', bundle)
        self.assertNotIn('tarfile.open(path, "r:")', bundle)

        receipt_start = self.source.index("RECEIPT_CODE='")
        receipt = self.source[receipt_start:self.source.index("RECEIPT_MODE=p4", receipt_start)]
        self.assertIn("bundle_trusted_fields != outer_fields", receipt)
        self.assertIn("bundle_trusted_result != expected_trusted_result", receipt)
        self.assertIn("type(trusted_result[name]) is not int", receipt)
        self.assertIn('postrun_contents["manifest.json"] != expected_postrun_bytes', receipt)
        self.assertIn("postrun_bytes = b\"\".join(chunks)", receipt)
        self.assertIn('tarfile.open(fileobj=io.BytesIO(postrun_bytes), mode="r:")', receipt)
        self.assertIn("manifest_payload_sha = hashlib.sha256(manifest_payload).hexdigest()", self.source)
        self.assertIn("recovered_manifest_sha != manifest_payload_sha", self.source)
        self.assertIn("manifest_sha != manifest_payload_sha", self.source)
        for forbidden in (
            "recovered_manifest != expected_manifest",
            "manifest != expected_manifest(files",
            "postrun_manifest != expected_postrun_manifest",
        ):
            self.assertNotIn(forbidden, self.source)

    def test_readme_matches_missing_nvcc_exit_and_wrapper_diagnostic(self) -> None:
        readme = (ROOT / "README.md").read_text()
        self.assertIn("`build.sh` exits `2`", readme)
        self.assertIn("`BLOCKED_LOCAL_NVCC`", readme)
        self.assertNotIn("`build.sh` exits `77`", readme)

    def test_cleanup_restores_managed_evidence_before_releasing_ledger_lock(self) -> None:
        cleanup_start = self.source.index("cleanup() {")
        cleanup_end = self.source.index("trap cleanup EXIT", cleanup_start)
        cleanup = self.source[cleanup_start:cleanup_end]
        self.assertIn("restore_managed_state", cleanup)
        self.assertIn("release_ledger_lock", cleanup)
        self.assertLess(
            cleanup.index("restore_managed_state"),
            cleanup.index("release_ledger_lock"),
        )

    def test_receipt_uses_complete_same_directory_create_new_publication(self) -> None:
        receipt_start = self.source.rindex("\nRECEIPT_CODE='") + 1
        receipt = self.source[receipt_start:self.source.index("\nRECEIPT_MODE=", receipt_start)]
        self.assertIn("tempfile.mkstemp", receipt)
        self.assertIn("os.link(temporary, path)", receipt)
        self.assertNotIn(
            "os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL",
            receipt,
        )
        self.assertIn("if finished_dt < started_dt: raise SystemExit(2)", receipt)


if __name__ == "__main__":
    unittest.main()
