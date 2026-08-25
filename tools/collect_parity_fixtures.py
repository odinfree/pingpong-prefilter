#!/usr/bin/env python3
"""Collect a sealed exact-Q1263 CPU/trusted-evaluator parity fixture twice."""

import argparse
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Iterable


# ---------------------------------------------------------------------------
# Exact campaign contract
# ---------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parents[1]
# This is local parity evidence for exactly one source/tree/artifact/checkpoint
# tuple. It is not a validator, promotion receipt, or submission authority.
AUTHORITY_CLASSIFICATION = "q1263-local-parity-evidence-only"
CURRENT_REPAIR_AUTHORITY = True
PARITY_SCHEMA = "pingpong-parity-v2"
SOURCE_COMMIT = "01c019d5eac64739baf121bb25c5b732552b1106"
SOURCE_TREE = "2b3b07e278cc1d9a888520b43a6026acc9a08faf"
SOURCE_PARENT_COMMIT = "037b888f9e43a78b7ad3d31d9f4719b8ca161ae7"
SOURCE_PARENT_TREE = "a9d641f0ff19110a04aa2125434d0c778bdfbbde"
PREDECLARATION_COMMIT = "4a6dcd1b82a3677006cb33d48e70aab0ceb869ac"
ROUNDS_DIV = 694
ROUNDS_MUL = 693
N_OPS = 12_550_038
OPS_SIZE = 45_761_654
OPS_SHA256 = "3d4e466365dc4345e81bc45200ab862da9eaa308780d17e940532b381b1516a5"
OPS_NAME = "candidate-tree-2b3b07e-nonce-900613964630.ops.bin"
CHECKPOINT_SIZE = 8_086
CHECKPOINT_SHA256 = "9f297217bc96d89450230b6e09113280a3ae5b79ffa337c2036aff409fe615e7"
CHECKPOINT_NAME = "exact-01c019d-2b3b07e-nonce-900613964630.ppfsckp2"
BINDING_SHA256 = "fe347482467f03b6fc4cfea041926b4c71ee23ab0aa434c4cfb3bcbfb05c428e"
NONCE_SHA256 = "cbc0eaa39a4369482483d03b1bf1a8db0f2b6453aa2eeccc2c839ba428253eee"
EXPECTED_EXECUTABLE_SHA256 = {
    "build_circuit": "0becf236c1a970fc26f85dff2cf2b8c7f0b32e75866b9d71da9646dbd32f4a00",
    "eval_circuit": "4f76f53aeff1f0a9800d04455b898c161cbe4e4b435e6b0d22e4c1e9157b12b4",
    "pingpong_filter": "e5418757d56e2e170609cbf1131574befc2eb156a17e2dc869cc8febe9df8698",
}
PUBLICATION_INJECTION_ENV = "PINGPONG_PARITY_INJECT_PUBLICATION_FAILURE"
PUBLICATION_MARKER_BYTES = b"Q1263 parity pair publication incomplete\n"
PUBLICATION_FAILURE_POINTS = (
    "after_marker",
    "after_tsv_stage",
    "after_manifest_stage",
    "after_tsv_publish",
    "after_manifest_publish",
)

PREDECLARED_NONCES = ROOT / "tests/fixtures/5a610ec-694-693-nonces.txt"
EXACT_NONCES = ROOT / "tests/fixtures/01c019d-694-693-nonces.txt"
EXACT_OUTPUT = ROOT / "tests/fixtures/01c019d-694-693-parity.tsv"

PREDECLARED_CONTROL_NONCE = 82505456522172
LIVE_NEGATIVE_CONTROL_NONCE = 900613964630
LIVE_NEGATIVE_CONTROL_EVIDENCE = ("22", "12", "0", "908692.676")
LIVE_NEGATIVE_CONTROL_LOG_NAME = "official-negative-control-9024.log"
LIVE_NEGATIVE_CONTROL_LOG_SIZE = 3_261
LIVE_NEGATIVE_CONTROL_LOG_SHA256 = (
    "aa864521d64fd8ccb825fb55f24d95d9bc740269e1dee650ad5c602e31fea16d"
)
ORIGINAL_CUSTODY_MANIFEST_NAME = "MANIFEST.source-rebase-baf956e5.md"
ORIGINAL_CUSTODY_MANIFEST_SIZE = 6_792
ORIGINAL_CUSTODY_MANIFEST_SHA256 = (
    "baf956e50e445c39a206675d295ef3866dd828dd399d05854f8236a247b874b8"
)
EXPECTED_NONCES = (
    *range(15),
    PREDECLARED_CONTROL_NONCE,
    *range(1_000_000_000, 1_000_000_016),
)
PREDECLARED_CONTROL_INDEX = EXPECTED_NONCES.index(PREDECLARED_CONTROL_NONCE)
DEVELOPMENT_COUNT = PREDECLARED_CONTROL_INDEX + 1
HELDOUT_COUNT = len(EXPECTED_NONCES) - DEVELOPMENT_COUNT
EXPECTED_NONCE_BYTES = (
    "\n".join(str(nonce) for nonce in EXPECTED_NONCES) + "\n"
).encode("ascii")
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
OWNED_PATH_HASHES = {
    "Cargo.toml": "2d58635bb729a3bb7e04cf1cf4ce1fda28096b98dcc23754520c645d32290b8a",
    "Cargo.lock": "a898022e584c7bba293bc5c459c7a02bcd88c498e9b2013c1498ee66df5ab7e2",
    "src/bin/pingpong_filter.rs": "21ba315bb1ed39541a10008ecdd1b7d8878110342159e8b4186f46ed30d56bae",
    "src/bin/pingpong_binding.rs": BINDING_SHA256,
}


# ---------------------------------------------------------------------------
# Hash, environment, and Git helpers
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as source:
        while block := source.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def exact_env(*, nonce: int | None = None) -> dict[str, str]:
    environment = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/var/empty",
        "SUB4_PP_ROUNDS": str(ROUNDS_DIV),
        "SUB4_PP_ROUNDS_MUL": str(ROUNDS_MUL),
        "SUB4_PP_LAZY_ODD_RESTORE": "1",
        "SUB4_PP_ELIDE_ROUND0_A0": "1",
        "SUB4_PP_ELIDE_GENERIC_S2": "1",
    }
    if nonce is not None:
        environment["SUB4_PINGPONG_TAIL_NONCE"] = str(nonce)
    return environment


def git_bytes(repository: Path, *arguments: str) -> bytes:
    environment = {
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
    run = subprocess.run(
        [
            "/usr/bin/git",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.attributesFile=/dev/null",
            "-C",
            str(repository),
            *arguments,
        ],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if run.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(arguments)} failed: {run.stderr.decode(errors='replace').strip()}"
        )
    return run.stdout


def git_text(repository: Path, *arguments: str) -> str:
    return git_bytes(repository, *arguments).decode("utf-8").strip()


def git_paths(repository: Path, *arguments: str) -> set[str]:
    return {
        os.fsdecode(item)
        for item in git_bytes(repository, *arguments).split(b"\0")
        if item
    }


# ---------------------------------------------------------------------------
# Predeclaration and ledger transaction
# ---------------------------------------------------------------------------

def load_nonce_population(nonce_file: Path) -> tuple[int, ...]:
    data = nonce_file.read_bytes()
    if data != EXPECTED_NONCE_BYTES:
        raise RuntimeError("nonce fixture bytes/order differ from the predeclaration")
    if sha256_bytes(data) != NONCE_SHA256:
        raise RuntimeError("nonce fixture SHA-256 differs from the predeclaration")
    nonces = tuple(int(line) for line in data.decode("ascii").splitlines())
    if nonces != EXPECTED_NONCES or len(set(nonces)) != len(EXPECTED_NONCES):
        raise RuntimeError("nonce fixture population/split is noncanonical")
    return nonces


def validate_predeclaration(nonce_file: Path) -> None:
    if git_text(ROOT, "rev-parse", f"{PREDECLARATION_COMMIT}^{{commit}}") != PREDECLARATION_COMMIT:
        raise RuntimeError("predeclaration commit is unavailable")
    ancestry = subprocess.run(
        [
            "/usr/bin/git",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.attributesFile=/dev/null",
            "-C",
            str(ROOT),
            "merge-base",
            "--is-ancestor",
            PREDECLARATION_COMMIT,
            "HEAD",
        ],
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": "/var/empty",
            "LANG": "C",
            "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
        },
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if ancestry.returncode != 0:
        raise RuntimeError("predeclaration commit is not an ancestor of Q1263 parity HEAD")
    if nonce_file.resolve() != EXACT_NONCES.resolve():
        raise RuntimeError("active nonce fixture path is not the exact 01c019d mirror")
    relative = PREDECLARED_NONCES.resolve().relative_to(ROOT).as_posix()
    committed = git_bytes(ROOT, "show", f"{PREDECLARATION_COMMIT}:{relative}")
    if committed != EXPECTED_NONCE_BYTES or nonce_file.read_bytes() != committed:
        raise RuntimeError(
            "active nonce mirror differs from the committed historical predeclaration"
        )
    parent_fixture = git_bytes(
        ROOT,
        "ls-tree",
        "-z",
        "--name-only",
        f"{PREDECLARATION_COMMIT}^",
        "--",
        relative,
    )
    if parent_fixture == os.fsencode(relative) + b"\0":
        raise RuntimeError("nonce fixture predates the declared predeclaration commit")
    if parent_fixture:
        raise RuntimeError("predeclaration parent fixture lookup is noncanonical")


class LedgerSnapshot:
    """Restorable results.tsv bytes and metadata (excluding non-restorable ctime)."""

    def __init__(
        self,
        ledger: Path,
        data: bytes,
        *,
        device: int,
        inode: int,
        links: int,
        mode: int,
        uid: int,
        gid: int,
        atime_ns: int,
        mtime_ns: int,
        flags: int | None,
    ) -> None:
        self.ledger = ledger
        self.data = data
        self.device = device
        self.inode = inode
        self.links = links
        self.mode = mode
        self.uid = uid
        self.gid = gid
        self.atime_ns = atime_ns
        self.mtime_ns = mtime_ns
        self.flags = flags

    @classmethod
    def capture(cls, ledger: Path) -> "LedgerSnapshot":
        ledger = ledger.resolve()
        before = ledger.stat(follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise RuntimeError(f"results ledger is not a regular file: {ledger}")
        data = ledger.read_bytes()
        os.utime(ledger, ns=(before.st_atime_ns, before.st_mtime_ns), follow_symlinks=False)
        return cls(
            ledger,
            data,
            device=before.st_dev,
            inode=before.st_ino,
            links=before.st_nlink,
            mode=stat.S_IMODE(before.st_mode),
            uid=before.st_uid,
            gid=before.st_gid,
            atime_ns=before.st_atime_ns,
            mtime_ns=before.st_mtime_ns,
            flags=getattr(before, "st_flags", None),
        )

    def metadata(self) -> dict[str, int | str | None]:
        return {
            "path": str(self.ledger),
            "sha256": sha256_bytes(self.data),
            "size": len(self.data),
            "device": self.device,
            "inode": self.inode,
            "links": self.links,
            "mode": f"{self.mode:04o}",
            "uid": self.uid,
            "gid": self.gid,
            "atime_ns": self.atime_ns,
            "mtime_ns": self.mtime_ns,
            "flags": self.flags,
        }

    def differences(self, actual: "LedgerSnapshot") -> list[str]:
        fields = (
            "data",
            "device",
            "inode",
            "links",
            "mode",
            "uid",
            "gid",
            "atime_ns",
            "mtime_ns",
            "flags",
        )
        return [name for name in fields if getattr(self, name) != getattr(actual, name)]

    def assert_matches(self) -> None:
        actual = LedgerSnapshot.capture(self.ledger)
        differences = self.differences(actual)
        if "atime_ns" in differences:
            # Access time is changed by integrity readers and may be updated by
            # a delayed filesystem indexer. It is fully restorable, unlike
            # content/identity drift, so repair it before the hard comparison.
            os.utime(
                self.ledger,
                ns=(self.atime_ns, actual.mtime_ns),
                follow_symlinks=False,
            )
            actual = LedgerSnapshot.capture(self.ledger)
            differences = self.differences(actual)
        if differences:
            raise RuntimeError(f"results.tsv drifted: {', '.join(differences)}")

    def restore(self) -> None:
        identity_drift = False
        current_data: bytes | None = None
        try:
            current = self.ledger.stat(follow_symlinks=False)
            if not stat.S_ISREG(current.st_mode):
                raise RuntimeError("results.tsv became a non-regular file")
            identity_drift = (current.st_dev, current.st_ino) != (self.device, self.inode)

            # Repair metadata that can prevent opening the file before reading
            # its potentially adverse bytes. Flags come first because append or
            # immutable flags can also block chmod/chown.
            current_flags = getattr(current, "st_flags", None)
            if current_flags not in (None, 0):
                if not hasattr(os, "chflags"):
                    raise RuntimeError(
                        "results.tsv has blocking flags and os.chflags is unavailable"
                    )
                os.chflags(self.ledger, 0, follow_symlinks=False)
                current = self.ledger.stat(follow_symlinks=False)
            if (current.st_uid, current.st_gid) != (self.uid, self.gid):
                os.chown(self.ledger, self.uid, self.gid, follow_symlinks=False)
                current = self.ledger.stat(follow_symlinks=False)
            working_mode = self.mode | stat.S_IRUSR | stat.S_IWUSR
            if stat.S_IMODE(current.st_mode) != working_mode:
                os.chmod(self.ledger, working_mode, follow_symlinks=False)
            current_data = self.ledger.read_bytes()
        except FileNotFoundError:
            identity_drift = True

        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        content_changed = current_data != self.data
        if content_changed:
            with self.ledger.open("r+b" if self.ledger.exists() else "wb") as output:
                output.seek(0)
                output.write(self.data)
                output.truncate()
                output.flush()
                os.fsync(output.fileno())
        restored_stat = self.ledger.stat(follow_symlinks=False)
        if (restored_stat.st_uid, restored_stat.st_gid) != (self.uid, self.gid):
            os.chown(self.ledger, self.uid, self.gid, follow_symlinks=False)
            restored_stat = self.ledger.stat(follow_symlinks=False)
        if stat.S_IMODE(restored_stat.st_mode) != self.mode:
            os.chmod(self.ledger, self.mode, follow_symlinks=False)
        os.utime(
            self.ledger,
            ns=(self.atime_ns, self.mtime_ns),
            follow_symlinks=False,
        )
        if self.flags is not None:
            final_flags = getattr(
                self.ledger.stat(follow_symlinks=False), "st_flags", None
            )
            if final_flags != self.flags:
                if not hasattr(os, "chflags"):
                    raise RuntimeError(
                        "results.tsv flags drifted and os.chflags is unavailable"
                    )
                os.chflags(self.ledger, self.flags, follow_symlinks=False)
        if identity_drift:
            directory_descriptor = os.open(self.ledger.parent, os.O_RDONLY)
            try:
                os.fsync(directory_descriptor)
            finally:
                os.close(directory_descriptor)

        actual = LedgerSnapshot.capture(self.ledger)
        differences = self.differences(actual)
        if identity_drift and "inode" not in differences:
            differences.append("inode was replaced during evaluation")
        if differences:
            raise RuntimeError(
                f"failed to restore exact results.tsv bytes/metadata: {', '.join(differences)}"
            )


def with_restored_ledger(snapshot: LedgerSnapshot, action):
    """Run an action that may stat/read the ledger, then restore it exactly."""
    try:
        return action()
    finally:
        snapshot.restore()


# ---------------------------------------------------------------------------
# Trusted evaluator output parsing
# ---------------------------------------------------------------------------

def one_metric(label: str, pattern: str, output: str) -> str:
    matches = re.findall(pattern, output)
    if len(matches) != 1:
        raise RuntimeError(f"expected exactly one {label} metric, found {len(matches)}")
    return matches[0]


def parse_evaluator_row(
    output: str,
    before: bytes,
    after: bytes,
    returncode: int,
    *,
    expected_nonce: int,
) -> dict[str, str]:
    if not after.startswith(before):
        raise RuntimeError("results.tsv changed outside a canonical append")
    appended = after[len(before) :]
    if not appended or not appended.endswith(b"\n") or appended.count(b"\n") != 1:
        raise RuntimeError("evaluator must append exactly one LF-terminated results row")
    if b"\r" in appended:
        raise RuntimeError("evaluator appended a noncanonical CR byte")
    try:
        fields = appended[:-1].decode("ascii").split("\t")
    except UnicodeDecodeError as error:
        raise RuntimeError("evaluator appended a non-ASCII results row") from error
    if len(fields) != 8:
        raise RuntimeError(f"evaluator results row has {len(fields)} fields, expected 8")
    timestamp, commit, avg_t, avg_cliff, qubits, n_ops, correct, note = fields
    canonical_fields = {
        "timestamp": (timestamp, r"[0-9]{1,20}"),
        "commit": (commit, r"(?:[0-9a-f]{7,40}|nogit)"),
        "average Toffoli": (avg_t, r"[0-9]+\.[0-9]{3}"),
        "average Clifford": (avg_cliff, r"[0-9]+\.[0-9]{3}"),
        "qubits": (qubits, r"[0-9]+"),
        "operation count": (n_ops, r"[0-9]+"),
        "correct": (correct, r"(?:OK|FAIL)"),
    }
    for label, (value, pattern) in canonical_fields.items():
        if re.fullmatch(pattern, value) is None:
            raise RuntimeError(f"noncanonical evaluator {label} field: {value!r}")
    if int(n_ops) != N_OPS:
        raise RuntimeError(f"evaluator row operation count {n_ops} != {N_OPS}")
    expected_note = f"q1263-parity-{expected_nonce}"
    note_prefix, separator, note_suffix = note.partition(" | ")
    if note.count("q1263-parity-") != 1 or note_prefix != expected_note:
        raise RuntimeError(
            f"evaluator results row is not bound to requested nonce {expected_nonce}"
        )
    if correct == "OK":
        if separator or note_suffix:
            raise RuntimeError("successful evaluator row has a noncanonical note suffix")
    elif not separator or not note_suffix:
        raise RuntimeError("dirty evaluator row is missing its canonical failure suffix")

    classical = one_metric(
        "classical", r"classical mismatches\s*:\s*([0-9]+)", output
    )
    phase = one_metric(
        "phase", r"phase-garbage batches\s*:\s*([0-9]+)", output
    )
    ancilla = one_metric(
        "ancilla", r"ancilla-garbage batches\s*:\s*([0-9]+)", output
    )
    output_average = re.findall(r"avg executed Toffoli\s*:\s*([0-9]+\.[0-9]{3})", output)
    if len(output_average) > 1:
        raise RuntimeError("expected at most one stdout average Toffoli metric")
    if output_average and output_average[0] != avg_t:
        raise RuntimeError("stdout and results.tsv average Toffoli disagree")

    ok_markers = output.count("=== experiment OK ===")
    fail_markers = output.count("!! correctness FAILED:")
    if returncode == 0:
        if correct != "OK" or ok_markers != 1 or fail_markers != 0:
            raise RuntimeError("successful evaluator status is internally inconsistent")
    elif returncode == 1:
        if correct != "FAIL" or ok_markers != 0 or fail_markers != 1:
            raise RuntimeError("dirty evaluator status is internally inconsistent")
    else:
        raise RuntimeError(f"evaluator returned infrastructure status {returncode}")
    return {
        "eval_classical": classical,
        "eval_phase": phase,
        "eval_ancilla": ancilla,
        "avg_t": avg_t,
        "status": correct,
    }


def trusted_evaluator_row(
    challenge: Path,
    nonce: int,
    evaluator: Path,
    expected_ledger: LedgerSnapshot,
    working_directory: Path | None = None,
) -> dict[str, str]:
    if working_directory is None:
        with tempfile.TemporaryDirectory(prefix="pf-parity-eval-") as temporary:
            return trusted_evaluator_row(
                challenge,
                nonce,
                evaluator,
                expected_ledger,
                Path(temporary),
            )

    ledger = challenge / "results.tsv"
    if ledger.resolve() != expected_ledger.ledger:
        raise RuntimeError("trusted evaluator ledger path differs from the snapshot")
    expected_ledger.assert_matches()
    run: subprocess.CompletedProcess[str] | None = None
    post_bytes: bytes | None = None
    execution_error: BaseException | None = None
    restore_error: BaseException | None = None
    try:
        run = subprocess.run(
            [str(evaluator), f"--note=q1263-parity-{nonce}"],
            cwd=working_directory,
            env=exact_env(nonce=nonce),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        post_bytes = ledger.read_bytes()
    except BaseException as error:
        execution_error = error
    finally:
        try:
            expected_ledger.restore()
        except BaseException as error:
            restore_error = error
    if restore_error is not None:
        raise RuntimeError(f"results.tsv restoration failed: {restore_error}") from restore_error
    if execution_error is not None:
        raise RuntimeError(f"trusted evaluator execution failed: {execution_error}") from execution_error
    if run is None or post_bytes is None:
        raise RuntimeError("trusted evaluator produced no inspectable result")
    combined = run.stdout + "\n" + run.stderr
    return parse_evaluator_row(
        combined,
        expected_ledger.data,
        post_bytes,
        run.returncode,
        expected_nonce=nonce,
    )


def parse_cpu_rows(output: str, expected_nonces: Iterable[int]) -> dict[int, int]:
    expected = tuple(expected_nonces)
    rows: dict[int, int] = {}
    for line_number, line in enumerate(output.splitlines(), start=1):
        fields = line.split()
        if len(fields) != 2 or any(re.fullmatch(r"[0-9]+", field) is None for field in fields):
            raise RuntimeError(f"malformed CPU row {line_number}: {line!r}")
        nonce, count = map(int, fields)
        if nonce in rows:
            raise RuntimeError(f"duplicate CPU nonce {nonce}")
        rows[nonce] = count
    if set(rows) != set(expected) or len(rows) != len(expected):
        raise RuntimeError("CPU nonce join does not exactly match the predeclaration")
    return rows


# ---------------------------------------------------------------------------
# Source, artifact, and executable authority
# ---------------------------------------------------------------------------

def validate_regular_file(
    file_path: Path,
    *,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    executable: bool = False,
) -> dict[str, str | int]:
    resolved = file_path.resolve(strict=True)
    metadata = resolved.stat()
    if not stat.S_ISREG(metadata.st_mode):
        raise RuntimeError(f"not a regular file: {resolved}")
    if executable and not os.access(resolved, os.X_OK):
        raise RuntimeError(f"not executable: {resolved}")
    if expected_size is not None and metadata.st_size != expected_size:
        raise RuntimeError(f"bad size for {resolved}: {metadata.st_size} != {expected_size}")
    digest = sha256_file(resolved)
    if expected_sha256 is not None and digest != expected_sha256:
        raise RuntimeError(f"bad SHA-256 for {resolved}: {digest} != {expected_sha256}")
    return {"path": str(resolved), "size": metadata.st_size, "sha256": digest}


def validate_executable(role: str, executable: Path) -> dict[str, str | int]:
    try:
        expected_sha256 = EXPECTED_EXECUTABLE_SHA256[role]
    except KeyError as error:
        raise RuntimeError(f"unknown executable role: {role}") from error
    return validate_regular_file(
        executable,
        expected_sha256=expected_sha256,
        executable=True,
    )


def validate_challenge(challenge: Path) -> dict[str, str]:
    challenge = challenge.resolve(strict=True)
    if challenge.resolve() != challenge:
        raise RuntimeError("challenge path is not canonical")
    git_directory = challenge / ".git"
    git_metadata = git_directory.stat(follow_symlinks=False)
    if not stat.S_ISDIR(git_metadata.st_mode) or git_directory.is_symlink():
        raise RuntimeError("challenge must be a standalone clone with a real .git directory")
    if Path(git_text(challenge, "rev-parse", "--show-toplevel")) != challenge:
        raise RuntimeError("challenge Git top-level differs from the canonical checkout")
    if Path(git_text(challenge, "rev-parse", "--absolute-git-dir")) != git_directory:
        raise RuntimeError("challenge Git directory differs from the contained .git authority")
    if git_text(challenge, "rev-parse", "HEAD^{commit}") != SOURCE_COMMIT:
        raise RuntimeError("challenge source commit drifted")
    if git_text(challenge, "rev-parse", "HEAD^{tree}") != SOURCE_TREE:
        raise RuntimeError("challenge source tree drifted")
    if git_text(challenge, "rev-parse", "HEAD^") != SOURCE_PARENT_COMMIT:
        raise RuntimeError("challenge source parent drifted")
    if git_text(challenge, "rev-parse", "HEAD^^{tree}") != SOURCE_PARENT_TREE:
        raise RuntimeError("challenge source parent tree drifted")
    if path_entry_exists(challenge / ".pingpong-filter-installing"):
        raise RuntimeError("incomplete pingpong-filter installation marker exists")

    unstaged = git_paths(challenge, "diff", "--name-only", "-z")
    staged = git_paths(challenge, "diff", "--cached", "--name-only", "-z")
    untracked = git_paths(challenge, "ls-files", "--others", "--exclude-standard", "-z")
    if unstaged != {"Cargo.toml", "Cargo.lock"}:
        raise RuntimeError(f"unexpected challenge unstaged paths: {sorted(unstaged)}")
    if staged:
        raise RuntimeError(f"unexpected challenge staged paths: {sorted(staged)}")
    expected_untracked = {
        "src/bin/pingpong_filter.rs",
        "src/bin/pingpong_binding.rs",
    }
    if untracked != expected_untracked:
        raise RuntimeError(f"unexpected challenge untracked paths: {sorted(untracked)}")

    actual_hashes: dict[str, str] = {}
    for relative, expected_digest in OWNED_PATH_HASHES.items():
        file_path = challenge / relative
        digest = sha256_file(file_path)
        if digest != expected_digest:
            raise RuntimeError(
                f"installer-owned bytes drifted at {relative}: {digest} != {expected_digest}"
            )
        actual_hashes[relative] = digest
    return actual_hashes


def inspect_checkpoint(
    challenge: Path,
    filter_binary: Path,
    ops_bin: Path,
    checkpoint: Path,
) -> None:
    run = subprocess.run(
        [
            str(filter_binary),
            "--install-marker",
            str(challenge / ".pingpong-filter-installing"),
            "--ops-bin",
            str(ops_bin),
            "--inspect-checkpoint",
            str(checkpoint),
        ],
        env=exact_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if run.returncode != 0:
        raise RuntimeError(
            f"checkpoint inspection failed:\nstdout={run.stdout}\nstderr={run.stderr}"
        )
    required = (
        "checkpoint=ok\n",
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
    )
    for line in required:
        if run.stdout.count(line) != 1:
            raise RuntimeError(f"checkpoint inspection omitted or duplicated {line.strip()!r}")
    if run.stderr:
        raise RuntimeError(f"checkpoint inspection emitted stderr: {run.stderr}")


def authority_snapshot(
    challenge: Path,
    filter_binary: Path,
    builder: Path,
    evaluator: Path,
    ops_bin: Path,
    checkpoint: Path,
    nonce_file: Path,
    negative_control_log: Path,
    original_custody_manifest: Path,
) -> dict[str, object]:
    owned_paths = validate_challenge(challenge)
    load_nonce_population(nonce_file)
    executables = {
        "build_circuit": validate_executable("build_circuit", builder),
        "eval_circuit": validate_executable("eval_circuit", evaluator),
        "pingpong_filter": validate_executable("pingpong_filter", filter_binary),
    }
    release_directories = {Path(item["path"]).parent for item in executables.values()}
    if len(release_directories) != 1:
        raise RuntimeError("builder, evaluator, and CPU filter are not from one release build")
    if ops_bin.name != OPS_NAME:
        raise RuntimeError(f"ops artifact name {ops_bin.name!r} != {OPS_NAME!r}")
    ops_identity = validate_regular_file(
        ops_bin,
        expected_size=OPS_SIZE,
        expected_sha256=OPS_SHA256,
    )
    if checkpoint.name != CHECKPOINT_NAME:
        raise RuntimeError(
            f"checkpoint name {checkpoint.name!r} != {CHECKPOINT_NAME!r}"
        )
    checkpoint_identity = validate_regular_file(
        checkpoint,
        expected_size=CHECKPOINT_SIZE,
        expected_sha256=CHECKPOINT_SHA256,
    )
    if negative_control_log.name != LIVE_NEGATIVE_CONTROL_LOG_NAME:
        raise RuntimeError("live negative-control log name drifted")
    if original_custody_manifest.name != ORIGINAL_CUSTODY_MANIFEST_NAME:
        raise RuntimeError("original custody-manifest name drifted")
    inspect_checkpoint(challenge, filter_binary, ops_bin, checkpoint)
    return {
        "owned_paths": owned_paths,
        "executables": executables,
        "ops_bin": ops_identity,
        "checkpoint": checkpoint_identity,
        "live_negative_control_log": validate_regular_file(
            negative_control_log,
            expected_size=LIVE_NEGATIVE_CONTROL_LOG_SIZE,
            expected_sha256=LIVE_NEGATIVE_CONTROL_LOG_SHA256,
        ),
        "original_custody_manifest": validate_regular_file(
            original_custody_manifest,
            expected_size=ORIGINAL_CUSTODY_MANIFEST_SIZE,
            expected_sha256=ORIGINAL_CUSTODY_MANIFEST_SHA256,
        ),
        "nonce_fixture": validate_regular_file(
            nonce_file,
            expected_size=len(EXPECTED_NONCE_BYTES),
            expected_sha256=NONCE_SHA256,
        ),
    }


# ---------------------------------------------------------------------------
# CPU/trusted collection
# ---------------------------------------------------------------------------

def run_cpu_filter(
    challenge: Path,
    filter_binary: Path,
    ops_bin: Path,
    nonce_file: Path,
    nonces: tuple[int, ...],
    jobs: int,
) -> dict[int, int]:
    run = subprocess.run(
        [
            str(filter_binary),
            "--install-marker",
            str(challenge / ".pingpong-filter-installing"),
            "--ops-bin",
            str(ops_bin),
            "--nonces",
            str(nonce_file),
            "--jobs",
            str(jobs),
        ],
        env=exact_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if run.returncode != 0:
        raise RuntimeError(
            f"CPU filter failed:\nstdout={run.stdout}\nstderr={run.stderr}"
        )
    if run.stderr:
        raise RuntimeError(f"CPU filter emitted stderr: {run.stderr}")
    return parse_cpu_rows(run.stdout, nonces)


def run_builder(builder: Path, nonce: int, working_directory: Path) -> Path:
    run = subprocess.run(
        [str(builder)],
        cwd=working_directory,
        env=exact_env(nonce=nonce),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if run.returncode != 0:
        raise RuntimeError(
            f"builder failed for nonce {nonce}:\nstdout={run.stdout}\nstderr={run.stderr}"
        )
    emitted = re.findall(r"emitted ops\s*:\s*([0-9]+)", run.stdout)
    if emitted != [str(N_OPS)] or run.stdout.count("=== build_circuit OK ===") != 1:
        raise RuntimeError(f"builder output is noncanonical for nonce {nonce}")
    if run.stderr:
        raise RuntimeError(f"builder emitted stderr for nonce {nonce}: {run.stderr}")
    contents = {entry.name for entry in working_directory.iterdir()}
    if contents != {"ops.bin"}:
        raise RuntimeError(f"builder working directory contains unexpected entries: {contents}")
    built_ops = working_directory / "ops.bin"
    with built_ops.open("rb") as source:
        header = source.read(16)
    if len(header) != 16 or header[:8] != b"QECCOPSZ":
        raise RuntimeError(f"builder emitted bad ops header for nonce {nonce}")
    count = int.from_bytes(header[8:], "little")
    if count != N_OPS:
        raise RuntimeError(f"builder emitted {count} ops for nonce {nonce}, expected {N_OPS}")
    if nonce == LIVE_NEGATIVE_CONTROL_NONCE:
        validate_regular_file(
            built_ops,
            expected_size=OPS_SIZE,
            expected_sha256=OPS_SHA256,
        )
    return built_ops


def collect_pass(
    pass_number: int,
    challenge: Path,
    filter_binary: Path,
    builder: Path,
    evaluator: Path,
    ops_bin: Path,
    nonce_file: Path,
    nonces: tuple[int, ...],
    ledger_snapshot: LedgerSnapshot,
    jobs: int,
) -> list[dict[str, str]]:
    cpu_rows = run_cpu_filter(challenge, filter_binary, ops_bin, nonce_file, nonces, jobs)
    rows: list[dict[str, str]] = []
    started = time.monotonic()
    for index, nonce in enumerate(nonces):
        ledger_snapshot.assert_matches()
        with tempfile.TemporaryDirectory(prefix="pf-parity-") as temporary:
            working_directory = Path(temporary)
            run_builder(builder, nonce, working_directory)
            trusted = trusted_evaluator_row(
                challenge,
                nonce,
                evaluator,
                ledger_snapshot,
                working_directory,
            )
            if {entry.name for entry in working_directory.iterdir()} != {"ops.bin"}:
                raise RuntimeError("trusted evaluator created unexpected working-directory state")
        cpu_classical = cpu_rows[nonce]
        if cpu_classical != int(trusted["eval_classical"]):
            raise RuntimeError(
                f"CPU/evaluator classical mismatch for nonce {nonce}: "
                f"{cpu_classical} != {trusted['eval_classical']}"
            )
        row = {
            "set": "development" if index < DEVELOPMENT_COUNT else "heldout",
            "nonce": str(nonce),
            "cpu_classical": str(cpu_classical),
            **trusted,
        }
        rows.append(row)
        if (index + 1) % 8 == 0 or index + 1 == len(nonces):
            elapsed = time.monotonic() - started
            print(
                f"pass={pass_number} rows={index + 1}/{len(nonces)} "
                f"elapsed_seconds={elapsed:.3f}",
                flush=True,
            )
    ledger_snapshot.assert_matches()
    predeclared_control = rows[PREDECLARED_CONTROL_INDEX]
    predeclared_evidence = (
        predeclared_control["eval_classical"],
        predeclared_control["eval_phase"],
        predeclared_control["eval_ancilla"],
        predeclared_control["avg_t"],
    )
    if predeclared_evidence != ("28", "12", "0", "908686.110"):
        raise RuntimeError(f"predeclared parity control drifted: {predeclared_evidence}")
    return rows


def collect_live_negative_control(
    pass_number: int,
    challenge: Path,
    filter_binary: Path,
    builder: Path,
    evaluator: Path,
    ops_bin: Path,
    ledger_snapshot: LedgerSnapshot,
) -> dict[str, str]:
    with tempfile.TemporaryDirectory(prefix="pf-live-control-") as temporary:
        working_directory = Path(temporary)
        nonce_file = working_directory / "live-negative-control-nonce.txt"
        nonce_file.write_text(f"{LIVE_NEGATIVE_CONTROL_NONCE}\n", encoding="ascii")
        cpu_rows = run_cpu_filter(
            challenge,
            filter_binary,
            ops_bin,
            nonce_file,
            (LIVE_NEGATIVE_CONTROL_NONCE,),
            1,
        )
        nonce_file.unlink()
        run_builder(builder, LIVE_NEGATIVE_CONTROL_NONCE, working_directory)
        trusted = trusted_evaluator_row(
            challenge,
            LIVE_NEGATIVE_CONTROL_NONCE,
            evaluator,
            ledger_snapshot,
            working_directory,
        )
        if {entry.name for entry in working_directory.iterdir()} != {"ops.bin"}:
            raise RuntimeError("live negative-control evaluation left unexpected state")
    cpu_classical = cpu_rows[LIVE_NEGATIVE_CONTROL_NONCE]
    if cpu_classical != int(trusted["eval_classical"]):
        raise RuntimeError("live negative-control CPU/evaluator classical mismatch")
    evidence = (
        trusted["eval_classical"],
        trusted["eval_phase"],
        trusted["eval_ancilla"],
        trusted["avg_t"],
    )
    if evidence != LIVE_NEGATIVE_CONTROL_EVIDENCE or cpu_classical != 22:
        raise RuntimeError(
            f"official live inherited negative control drifted: cpu={cpu_classical} eval={evidence}"
        )
    print(f"pass={pass_number} live_negative_control=ok", flush=True)
    return {
        "classification": "official_live_inherited_negative_control",
        "nonce": str(LIVE_NEGATIVE_CONTROL_NONCE),
        "cpu_classical": str(cpu_classical),
        **trusted,
    }


# ---------------------------------------------------------------------------
# Canonical evidence and pair-transactional publication
# ---------------------------------------------------------------------------

def canonical_tsv(rows: list[dict[str, str]]) -> bytes:
    lines = ["\t".join(TSV_COLUMNS)]
    for row in rows:
        if set(row) != set(TSV_COLUMNS):
            raise RuntimeError(f"parity row has noncanonical columns: {sorted(row)}")
        values = [row[column] for column in TSV_COLUMNS]
        if any("\t" in value or "\n" in value or "\r" in value for value in values):
            raise RuntimeError("parity row contains a noncanonical control character")
        lines.append("\t".join(values))
    return ("\n".join(lines) + "\n").encode("ascii")


def canonical_manifest(
    rows: list[dict[str, str]],
    tsv: bytes,
    authority: dict[str, object],
    ledger: LedgerSnapshot,
    live_negative_control: dict[str, str],
) -> bytes:
    triples = Counter(
        f"{row['eval_classical']}/{row['eval_phase']}/{row['eval_ancilla']}"
        for row in rows
    )
    statuses = Counter(row["status"] for row in rows)
    predeclared_control = rows[PREDECLARED_CONTROL_INDEX]
    manifest = {
        "schema": PARITY_SCHEMA,
        "authority_classification": AUTHORITY_CLASSIFICATION,
        "predeclaration_commit": PREDECLARATION_COMMIT,
        "source_commit": SOURCE_COMMIT,
        "source_tree": SOURCE_TREE,
        "source_parent_commit": SOURCE_PARENT_COMMIT,
        "source_parent_tree": SOURCE_PARENT_TREE,
        "geometry": {"rounds_div": ROUNDS_DIV, "rounds_mul": ROUNDS_MUL},
        "collections": 2,
        "row_count": len(rows),
        "development_rows": DEVELOPMENT_COUNT,
        "heldout_rows": HELDOUT_COUNT,
        "cpu_evaluator_equalities": sum(
            row["cpu_classical"] == row["eval_classical"] for row in rows
        ),
        "evaluator_triples": dict(sorted(triples.items())),
        "statuses": dict(sorted(statuses.items())),
        "predeclared_parity_control": {
            "classification": "historical_explicit_nonce_parity_control",
            "nonce": predeclared_control["nonce"],
            "classical": predeclared_control["eval_classical"],
            "phase": predeclared_control["eval_phase"],
            "ancilla": predeclared_control["eval_ancilla"],
            "avg_t": predeclared_control["avg_t"],
            "status": predeclared_control["status"],
        },
        "live_negative_control": live_negative_control,
        "ops_bin": authority["ops_bin"],
        "checkpoint": authority["checkpoint"],
        "live_negative_control_log": authority["live_negative_control_log"],
        "original_custody_manifest": authority["original_custody_manifest"],
        "nonce_fixture": authority["nonce_fixture"],
        "owned_paths": authority["owned_paths"],
        "executables": authority["executables"],
        "ledger_original": ledger.metadata(),
        "ledger_restored": True,
        "tsv_columns": list(TSV_COLUMNS),
        "tsv_sha256": sha256_bytes(tsv),
    }
    return (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("ascii")


def publication_marker(tsv_path: Path) -> Path:
    return tsv_path.with_name(f".{tsv_path.name}.task5-publishing")


def path_entry_exists(path: Path) -> bool:
    try:
        path.stat(follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def regular_publication_target_exists(path: Path) -> bool:
    try:
        metadata = path.stat(follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(metadata.st_mode):
        raise RuntimeError(f"publication target is not a regular file: {path}")
    return True


def fsync_directory(directory: Path) -> None:
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def stage_bytes(destination: Path, data: bytes, mode: int) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.task5-",
        dir=destination.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as output:
            os.fchmod(output.fileno(), mode)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        return temporary
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


class PublicationFileSnapshot:
    def __init__(
        self,
        destination: Path,
        data: bytes,
        *,
        mode: int,
        uid: int,
        gid: int,
        atime_ns: int,
        mtime_ns: int,
        flags: int | None,
    ) -> None:
        self.destination = destination
        self.data = data
        self.mode = mode
        self.uid = uid
        self.gid = gid
        self.atime_ns = atime_ns
        self.mtime_ns = mtime_ns
        self.flags = flags

    @classmethod
    def capture(cls, destination: Path) -> "PublicationFileSnapshot | None":
        if not path_entry_exists(destination):
            return None
        metadata = destination.stat(follow_symlinks=False)
        if not stat.S_ISREG(metadata.st_mode):
            raise RuntimeError(f"publication target is not a regular file: {destination}")
        data = destination.read_bytes()
        os.utime(
            destination,
            ns=(metadata.st_atime_ns, metadata.st_mtime_ns),
            follow_symlinks=False,
        )
        return cls(
            destination,
            data,
            mode=stat.S_IMODE(metadata.st_mode),
            uid=metadata.st_uid,
            gid=metadata.st_gid,
            atime_ns=metadata.st_atime_ns,
            mtime_ns=metadata.st_mtime_ns,
            flags=getattr(metadata, "st_flags", None),
        )

    def restore(self) -> None:
        temporary = stage_bytes(self.destination, self.data, self.mode)
        try:
            os.replace(temporary, self.destination)
        finally:
            temporary.unlink(missing_ok=True)
        metadata = self.destination.stat(follow_symlinks=False)
        if (metadata.st_uid, metadata.st_gid) != (self.uid, self.gid):
            os.chown(
                self.destination,
                self.uid,
                self.gid,
                follow_symlinks=False,
            )
        os.chmod(self.destination, self.mode, follow_symlinks=False)
        os.utime(
            self.destination,
            ns=(self.atime_ns, self.mtime_ns),
            follow_symlinks=False,
        )
        if self.flags is not None:
            current_flags = getattr(
                self.destination.stat(follow_symlinks=False), "st_flags", None
            )
            if current_flags != self.flags:
                if not hasattr(os, "chflags"):
                    raise RuntimeError(
                        "publication flags drifted and os.chflags is unavailable"
                    )
                os.chflags(self.destination, self.flags, follow_symlinks=False)
        fsync_directory(self.destination.parent)


def _require_identity_file(
    manifest: dict[str, object],
    key: str,
    *,
    name: str,
    size: int,
    sha256: str,
) -> None:
    identity = manifest.get(key)
    if not isinstance(identity, dict) or set(identity) != {"path", "size", "sha256"}:
        raise RuntimeError(f"invalid active {key} identity")
    path = identity.get("path")
    if (
        not isinstance(path, str)
        or not Path(path).is_absolute()
        or Path(path).name != name
        or identity.get("size") != size
        or identity.get("sha256") != sha256
    ):
        raise RuntimeError(f"active {key} identity differs from the 01c019d authority")


def verify_active_tsv_bytes(tsv: bytes) -> None:
    try:
        lines = tsv.decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise RuntimeError("active parity TSV is not ASCII") from error
    if not lines or tuple(lines[0].split("\t")) != TSV_COLUMNS:
        raise RuntimeError("active parity TSV header is noncanonical")
    try:
        rows = [
            dict(zip(TSV_COLUMNS, line.split("\t"), strict=True))
            for line in lines[1:]
        ]
    except ValueError as error:
        raise RuntimeError("active parity TSV row width is noncanonical") from error
    if len(rows) != len(EXPECTED_NONCES):
        raise RuntimeError("active parity TSV row count is noncanonical")
    if tuple(int(row["nonce"]) for row in rows) != EXPECTED_NONCES:
        raise RuntimeError("active parity TSV nonce order differs from the predeclaration")
    if any(row["cpu_classical"] != row["eval_classical"] for row in rows):
        raise RuntimeError("active parity TSV contains a CPU/evaluator mismatch")
    control = rows[PREDECLARED_CONTROL_INDEX]
    if (
        control["eval_classical"],
        control["eval_phase"],
        control["eval_ancilla"],
        control["avg_t"],
        control["status"],
    ) != ("28", "12", "0", "908686.110", "FAIL"):
        raise RuntimeError("active historical explicit-nonce parity control drifted")


def verify_active_manifest_identity(manifest: dict[str, object]) -> None:
    exact_scalars = {
        "schema": PARITY_SCHEMA,
        "authority_classification": AUTHORITY_CLASSIFICATION,
        "predeclaration_commit": PREDECLARATION_COMMIT,
        "source_commit": SOURCE_COMMIT,
        "source_tree": SOURCE_TREE,
        "source_parent_commit": SOURCE_PARENT_COMMIT,
        "source_parent_tree": SOURCE_PARENT_TREE,
        "collections": 2,
        "row_count": len(EXPECTED_NONCES),
        "development_rows": DEVELOPMENT_COUNT,
        "heldout_rows": HELDOUT_COUNT,
        "cpu_evaluator_equalities": len(EXPECTED_NONCES),
        "ledger_restored": True,
    }
    for key, value in exact_scalars.items():
        if manifest.get(key) != value:
            raise RuntimeError(f"active parity manifest {key} is not exact")
    if manifest.get("geometry") != {"rounds_div": ROUNDS_DIV, "rounds_mul": ROUNDS_MUL}:
        raise RuntimeError("active parity geometry is not exact")
    if manifest.get("tsv_columns") != list(TSV_COLUMNS):
        raise RuntimeError("active parity TSV columns are not exact")

    _require_identity_file(
        manifest,
        "ops_bin",
        name=OPS_NAME,
        size=OPS_SIZE,
        sha256=OPS_SHA256,
    )
    _require_identity_file(
        manifest,
        "checkpoint",
        name=CHECKPOINT_NAME,
        size=CHECKPOINT_SIZE,
        sha256=CHECKPOINT_SHA256,
    )
    _require_identity_file(
        manifest,
        "nonce_fixture",
        name=EXACT_NONCES.name,
        size=len(EXPECTED_NONCE_BYTES),
        sha256=NONCE_SHA256,
    )
    _require_identity_file(
        manifest,
        "live_negative_control_log",
        name=LIVE_NEGATIVE_CONTROL_LOG_NAME,
        size=LIVE_NEGATIVE_CONTROL_LOG_SIZE,
        sha256=LIVE_NEGATIVE_CONTROL_LOG_SHA256,
    )
    _require_identity_file(
        manifest,
        "original_custody_manifest",
        name=ORIGINAL_CUSTODY_MANIFEST_NAME,
        size=ORIGINAL_CUSTODY_MANIFEST_SIZE,
        sha256=ORIGINAL_CUSTODY_MANIFEST_SHA256,
    )

    if manifest.get("predeclared_parity_control") != {
        "classification": "historical_explicit_nonce_parity_control",
        "nonce": str(PREDECLARED_CONTROL_NONCE),
        "classical": "28",
        "phase": "12",
        "ancilla": "0",
        "avg_t": "908686.110",
        "status": "FAIL",
    }:
        raise RuntimeError("historical parity control was relabeled or changed")
    if manifest.get("live_negative_control") != {
        "classification": "official_live_inherited_negative_control",
        "nonce": str(LIVE_NEGATIVE_CONTROL_NONCE),
        "cpu_classical": "22",
        "eval_classical": "22",
        "eval_phase": "12",
        "eval_ancilla": "0",
        "avg_t": "908692.676",
        "status": "FAIL",
    }:
        raise RuntimeError("official live negative control was relabeled or changed")

    owned_paths = manifest.get("owned_paths")
    if owned_paths != OWNED_PATH_HASHES:
        raise RuntimeError("active installed source identities are not exact")
    executables = manifest.get("executables")
    if not isinstance(executables, dict) or set(executables) != set(EXPECTED_EXECUTABLE_SHA256):
        raise RuntimeError("active executable identities are incomplete")
    for role, digest in EXPECTED_EXECUTABLE_SHA256.items():
        identity = executables.get(role)
        if not isinstance(identity, dict) or identity.get("sha256") != digest:
            raise RuntimeError(f"active {role} executable identity is not exact")


def verify_pair_bytes(tsv: bytes, manifest_bytes: bytes) -> dict[str, object]:
    try:
        manifest = json.loads(manifest_bytes.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError(f"invalid parity manifest: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("schema") != PARITY_SCHEMA:
        raise RuntimeError("invalid parity manifest schema")
    verify_active_manifest_identity(manifest)
    verify_active_tsv_bytes(tsv)
    expected_tsv_sha256 = manifest.get("tsv_sha256")
    if not isinstance(expected_tsv_sha256, str) or re.fullmatch(
        r"[0-9a-f]{64}", expected_tsv_sha256
    ) is None:
        raise RuntimeError("invalid manifest TSV SHA-256 field")
    actual_tsv_sha256 = sha256_bytes(tsv)
    if actual_tsv_sha256 != expected_tsv_sha256:
        raise RuntimeError(
            f"parity TSV SHA-256 {actual_tsv_sha256} != manifest {expected_tsv_sha256}"
        )
    return manifest


def read_publication_pair(
    tsv_path: Path,
    manifest_path: Path,
    *,
    allow_absent: bool,
) -> tuple[bytes, bytes, dict[str, object]] | None:
    tsv_exists = regular_publication_target_exists(tsv_path)
    manifest_exists = regular_publication_target_exists(manifest_path)
    if tsv_exists != manifest_exists:
        raise RuntimeError("incomplete parity pair: TSV and manifest must both exist")
    if not tsv_exists:
        if allow_absent:
            return None
        raise RuntimeError("incomplete parity pair: TSV and manifest are absent")
    tsv = tsv_path.read_bytes()
    manifest = manifest_path.read_bytes()
    return tsv, manifest, verify_pair_bytes(tsv, manifest)


def verify_publication_state(
    tsv_path: Path,
    manifest_path: Path,
    *,
    allow_absent: bool,
) -> dict[str, object] | None:
    marker = publication_marker(tsv_path)
    if path_entry_exists(marker):
        raise RuntimeError(f"incomplete parity publication marker exists: {marker}")
    first = read_publication_pair(tsv_path, manifest_path, allow_absent=allow_absent)
    if path_entry_exists(marker):
        raise RuntimeError(f"incomplete parity publication marker exists: {marker}")
    second = read_publication_pair(tsv_path, manifest_path, allow_absent=allow_absent)
    if path_entry_exists(marker):
        raise RuntimeError(f"incomplete parity publication marker exists: {marker}")
    if first is None or second is None:
        if first is not second:
            raise RuntimeError("parity publication changed during verification")
        return None
    if first[:2] != second[:2]:
        raise RuntimeError("parity publication changed during verification")
    return first[2]


def verify_published_pair(
    tsv_path: Path,
    manifest_path: Path,
) -> dict[str, object]:
    verified = verify_publication_state(tsv_path, manifest_path, allow_absent=False)
    if verified is None:
        raise RuntimeError("incomplete parity pair")
    return verified


def remove_for_rollback(destination: Path) -> None:
    if not path_entry_exists(destination):
        return
    metadata = destination.stat(follow_symlinks=False)
    if not stat.S_ISREG(metadata.st_mode):
        raise RuntimeError(f"rollback target is not a regular file: {destination}")
    destination.unlink()
    fsync_directory(destination.parent)


def restore_publication_target(
    destination: Path,
    snapshot: PublicationFileSnapshot | None,
) -> None:
    if snapshot is None:
        remove_for_rollback(destination)
    else:
        snapshot.restore()


def publish_pair_transactionally(
    tsv_path: Path,
    tsv: bytes,
    manifest_path: Path,
    manifest: bytes,
) -> None:
    if tsv_path.parent.resolve() != manifest_path.parent.resolve():
        raise RuntimeError("TSV and manifest publication targets must be siblings")
    if tsv_path.resolve() == manifest_path.resolve():
        raise RuntimeError("TSV and manifest publication targets alias")
    verify_pair_bytes(tsv, manifest)
    tsv_path.parent.mkdir(parents=True, exist_ok=True)
    verify_publication_state(tsv_path, manifest_path, allow_absent=True)

    injection = os.environ.get(PUBLICATION_INJECTION_ENV)
    if injection is not None and injection not in PUBLICATION_FAILURE_POINTS:
        raise RuntimeError(f"unknown publication failure injection: {injection}")
    marker = publication_marker(tsv_path)
    try:
        marker_descriptor = os.open(
            marker,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError as error:
        raise RuntimeError(f"publication marker already exists: {marker}") from error
    try:
        with os.fdopen(marker_descriptor, "wb") as marker_output:
            marker_output.write(PUBLICATION_MARKER_BYTES)
            marker_output.flush()
            os.fsync(marker_output.fileno())
        fsync_directory(marker.parent)
    except BaseException:
        # The exclusive marker is deliberately retained if its durable creation
        # cannot be established; verifiers then fail closed.
        raise

    marker_created = True
    old_tsv: PublicationFileSnapshot | None = None
    old_manifest: PublicationFileSnapshot | None = None
    snapshots_captured = False
    tsv_published = False
    manifest_published = False
    staged_tsv: Path | None = None
    staged_manifest: Path | None = None

    def inject(point: str) -> None:
        if injection == point:
            raise RuntimeError(f"injected publication failure {point}")

    try:
        inject("after_marker")

        prior_pair = read_publication_pair(tsv_path, manifest_path, allow_absent=True)
        old_tsv = PublicationFileSnapshot.capture(tsv_path)
        old_manifest = PublicationFileSnapshot.capture(manifest_path)
        snapshots_captured = True
        if prior_pair is None:
            if old_tsv is not None or old_manifest is not None:
                raise RuntimeError("parity publication changed while sealing rollback state")
        elif (
            old_tsv is None
            or old_manifest is None
            or old_tsv.data != prior_pair[0]
            or old_manifest.data != prior_pair[1]
        ):
            raise RuntimeError("parity publication changed while sealing rollback state")
        tsv_mode = old_tsv.mode if old_tsv is not None else 0o644
        manifest_mode = old_manifest.mode if old_manifest is not None else 0o644

        staged_tsv = stage_bytes(tsv_path, tsv, tsv_mode)
        inject("after_tsv_stage")
        staged_manifest = stage_bytes(manifest_path, manifest, manifest_mode)
        inject("after_manifest_stage")

        os.replace(staged_tsv, tsv_path)
        staged_tsv = None
        tsv_published = True
        fsync_directory(tsv_path.parent)
        inject("after_tsv_publish")
        os.replace(staged_manifest, manifest_path)
        staged_manifest = None
        manifest_published = True
        fsync_directory(manifest_path.parent)
        inject("after_manifest_publish")

        published = read_publication_pair(tsv_path, manifest_path, allow_absent=False)
        if published is None or published[0] != tsv or published[1] != manifest:
            raise RuntimeError("published parity pair bytes failed exact verification")
        marker.unlink()
        fsync_directory(marker.parent)
        marker_created = False
    except BaseException as publication_error:
        rollback_error: BaseException | None = None
        try:
            if tsv_published:
                restore_publication_target(tsv_path, old_tsv)
            if manifest_published:
                restore_publication_target(manifest_path, old_manifest)
            if snapshots_captured:
                restored = read_publication_pair(
                    tsv_path,
                    manifest_path,
                    allow_absent=True,
                )
                if old_tsv is None and old_manifest is None:
                    if restored is not None:
                        raise RuntimeError("rollback failed to remove the new parity pair")
                elif (
                    old_tsv is None
                    or old_manifest is None
                    or restored is None
                    or restored[0] != old_tsv.data
                    or restored[1] != old_manifest.data
                ):
                    raise RuntimeError("rollback failed to restore the prior parity pair")
            if marker_created:
                marker.unlink(missing_ok=True)
                fsync_directory(marker.parent)
                marker_created = False
        except BaseException as error:
            rollback_error = error
        if rollback_error is not None:
            marker_retention_error: BaseException | None = None
            try:
                if not path_entry_exists(marker):
                    retained_descriptor = os.open(
                        marker,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                        0o600,
                    )
                    with os.fdopen(retained_descriptor, "wb") as retained_output:
                        retained_output.write(PUBLICATION_MARKER_BYTES)
                        retained_output.flush()
                        os.fsync(retained_output.fileno())
                    fsync_directory(marker.parent)
            except BaseException as error:
                marker_retention_error = error
            retention = (
                f"; marker retention failed: {marker_retention_error}"
                if marker_retention_error is not None
                else f"; publication marker retained at {marker}"
            )
            raise RuntimeError(
                f"{publication_error}; rollback failed: {rollback_error}{retention}"
            ) from rollback_error
        raise RuntimeError(str(publication_error)) from publication_error
    finally:
        if staged_tsv is not None:
            staged_tsv.unlink(missing_ok=True)
        if staged_manifest is not None:
            staged_manifest.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# CLI orchestration
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--challenge", type=Path, required=True)
    parser.add_argument("--filter", dest="filter_binary", type=Path, required=True)
    parser.add_argument("--builder", type=Path)
    parser.add_argument("--evaluator", type=Path)
    parser.add_argument("--ops-bin", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--negative-control-log", type=Path, required=True)
    parser.add_argument("--original-custody-manifest", type=Path, required=True)
    parser.add_argument("--nonces", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=12)
    return parser.parse_args()


def main() -> None:
    arguments = parse_args()
    challenge = arguments.challenge.resolve()
    filter_binary = arguments.filter_binary.resolve()
    builder = (arguments.builder or filter_binary.with_name("build_circuit")).resolve()
    evaluator = (arguments.evaluator or filter_binary.with_name("eval_circuit")).resolve()
    ops_bin = arguments.ops_bin.resolve()
    checkpoint = arguments.checkpoint.resolve()
    negative_control_log = arguments.negative_control_log.resolve()
    original_custody_manifest = arguments.original_custody_manifest.resolve()
    nonce_file = arguments.nonces.resolve()
    output = arguments.output.resolve()
    manifest_output = output.with_suffix(".manifest.json")

    if nonce_file != EXACT_NONCES.resolve():
        raise RuntimeError(f"nonce file must be the predeclared fixture {EXACT_NONCES}")
    if output != EXACT_OUTPUT.resolve():
        raise RuntimeError(f"output must be the exact Q1263 fixture {EXACT_OUTPUT}")
    if not 1 <= arguments.jobs <= 64:
        raise RuntimeError("--jobs must be in 1..64")
    verify_publication_state(output, manifest_output, allow_absent=True)

    nonces = load_nonce_population(nonce_file)
    validate_predeclaration(nonce_file)
    ledger_file = challenge / "results.tsv"
    total_started = time.monotonic()
    with ledger_file.open("rb") as ledger_lock:
        fcntl.flock(ledger_lock.fileno(), fcntl.LOCK_EX)
        ledger = LedgerSnapshot.capture(ledger_file)
        initial_authority = with_restored_ledger(
            ledger,
            lambda: authority_snapshot(
                challenge,
                filter_binary,
                builder,
                evaluator,
                ops_bin,
                checkpoint,
                nonce_file,
                negative_control_log,
                original_custody_manifest,
            ),
        )
        first_live_negative_control = collect_live_negative_control(
            1,
            challenge,
            filter_binary,
            builder,
            evaluator,
            ops_bin,
            ledger,
        )
        first_rows = collect_pass(
            1,
            challenge,
            filter_binary,
            builder,
            evaluator,
            ops_bin,
            nonce_file,
            nonces,
            ledger,
            arguments.jobs,
        )
        first_tsv = canonical_tsv(first_rows)
        first_manifest = canonical_manifest(
            first_rows,
            first_tsv,
            initial_authority,
            ledger,
            first_live_negative_control,
        )
        second_live_negative_control = collect_live_negative_control(
            2,
            challenge,
            filter_binary,
            builder,
            evaluator,
            ops_bin,
            ledger,
        )
        second_rows = collect_pass(
            2,
            challenge,
            filter_binary,
            builder,
            evaluator,
            ops_bin,
            nonce_file,
            nonces,
            ledger,
            arguments.jobs,
        )
        second_tsv = canonical_tsv(second_rows)
        second_manifest = canonical_manifest(
            second_rows,
            second_tsv,
            initial_authority,
            ledger,
            second_live_negative_control,
        )
        if first_live_negative_control != second_live_negative_control:
            raise RuntimeError("second live negative control produced different evidence")
        if first_tsv != second_tsv:
            raise RuntimeError("second trusted collection produced different TSV bytes")
        if first_manifest != second_manifest:
            raise RuntimeError("second trusted collection produced different manifest bytes")
        final_authority = with_restored_ledger(
            ledger,
            lambda: authority_snapshot(
                challenge,
                filter_binary,
                builder,
                evaluator,
                ops_bin,
                checkpoint,
                nonce_file,
                negative_control_log,
                original_custody_manifest,
            ),
        )
        if final_authority != initial_authority:
            raise RuntimeError("source/artifact/executable authorities drifted during collection")
        ledger.assert_matches()
        publish_pair_transactionally(
            output,
            first_tsv,
            manifest_output,
            first_manifest,
        )
        verify_published_pair(output, manifest_output)
        ledger.assert_matches()
        fcntl.flock(ledger_lock.fileno(), fcntl.LOCK_UN)

    elapsed = time.monotonic() - total_started
    print("collection=ok")
    print(f"rows={len(first_rows)}")
    print(f"cpu_evaluator_equalities={len(EXPECTED_NONCES)}")
    print("double_collection=byte-identical")
    print("live_negative_control_double_collection=byte-identical")
    print("ledger_restored=exact")
    print(f"tsv_sha256={sha256_bytes(first_tsv)}")
    print(f"manifest_sha256={sha256_bytes(first_manifest)}")
    print(f"elapsed_seconds={elapsed:.3f}")


if __name__ == "__main__":
    main()
