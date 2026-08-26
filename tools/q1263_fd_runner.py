#!/usr/bin/env python3
"""Descriptor-bound, discovery-only Q1263 P3/P4 runner primitives.

This program deliberately cannot start provider work until every static
authority constant is bound.  It never performs official validation or a
submission; successful receipts remain discovery-only with ``submit=CLOSED``.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import io
import json
import math
import os
import re
import selectors
import secrets
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field, replace
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Any, BinaryIO, Callable, Mapping, Sequence
from zoneinfo import ZoneInfo


SOURCE_COMMIT = "7eae1860027d9cc8b311d08d95c2b8b7f9ea0f89"
SOURCE_TREE = "35f7f7dda756748daaebd2e0f0bcf2d81fc473d2"
SOURCE_PARENT_COMMIT = "64f9aaa510b338041bc15d54b32c97fc2f1f5442"
SOURCE_PARENT_TREE = "ee4501ca7700ca90227d0ccb0ea109f9f0a4d2e7"
CANDIDATE_NONCE = 1_200_595_782_693
BINDING_NAME = "generated/7eae186-694-693-binding.rs"
BINDING_SIZE = 4_586
BINDING_SHA256 = "641fa1c1692c6990b09e806c85924d16bba1d343d2bbeba091a5b2e2b910d922"
OPS_COUNT = 12_550_038
OPS_NAME = "candidate-tree-35f7f7d-nonce-1200595782693.ops.bin"
OPS_SIZE = 45_761_652
OPS_SHA256 = "fa85021cc75985dbec0516d62f4c73a75b3a1c56d0e4a0184cd96d1e0536dbc2"

CHECKPOINT_SCHEMA = "PPFSCKP2"
CHECKPOINT_SIZE = 8_086
CHECKPOINT_PAYLOAD_SIZE = 8_070
CHECKPOINT_RESIDUAL_BYTES = 72
# Two independent Q1263 checkpoint builds and two host parsers agree exactly.
CHECKPOINT_NAME = "exact-7eae186-35f7f7d-nonce-1200595782693.ppfsckp2"
CHECKPOINT_SHA256 = "f10b365b3523cf5262a2f94b81f886f3fb82304ffb4b10bc1559b96f0a344b63"
CHECKPOINT_INSPECTION_STDOUT = (
    "checkpoint=ok\n"
    "payload_bytes=8070\n"
    "n_ops=12550038\n"
    "residual_len=72\n"
    "source_commit=7eae1860027d9cc8b311d08d95c2b8b7f9ea0f89\n"
    "source_tree=35f7f7dda756748daaebd2e0f0bcf2d81fc473d2\n"
    "binding_sha256=641fa1c1692c6990b09e806c85924d16bba1d343d2bbeba091a5b2e2b910d922\n"
    "ops_bin_sha256=fa85021cc75985dbec0516d62f4c73a75b3a1c56d0e4a0184cd96d1e0536dbc2\n"
    "rounds=694/693\n"
    "folds=54/53\n"
    "domains=54/53/58/66\n"
    "flag_chunk=22/22\n"
    "width_lengths=694/693\n"
).encode("ascii")

SELFTEST_XOF_LINES = (
    "xof[0..32] nonce 3004060              = fa52862204d5da4c87a5278527564fc96ab8fa74040c43593b976ea3dc188d9b",
    "xof[0..32] nonce 7                    = 6abec733f3e2d0a71c21a1bbd9159107cf92b522cbf024f4840a3b48482b0809",
    "xof[0..32] nonce 1                    = 1936e311d7b87e7c85efef38ff016417d45ad125e41d8bfd21e7fb02ea1df29b",
    "xof[0..32] nonce 281474976710663      = 6abec733f3e2d0a71c21a1bbd9159107cf92b522cbf024f4840a3b48482b0809",
)
SELFTEST_FIELD_LINES = (
    "k1 = 9b8d18dca36e973b59430c0474fab86ac94f56278527a5874cdad504228652fa",
    "k2 = 03500093bd22d49e74d9b200405103a13291d52bb11ab44ea1cbc196df40eb4d",
    "tx = aac422845230ef1e7f3e195b20ee1b02a08addf58b0e10f4e8a172ecc7f77de4",
    "ty = 7682bc36d556b4963d239a3410bd0f82417f193eb61b7bf3710717007eda583f",
    "ox = ecf284c37ac7134853ea1cfa97e36733a46a57edb2f1ed86417f6bed82c78582",
    "oy = 77ed5989db65f264b4653f0b4e4029569c0df94d4e77190557ab7cb1906157c0",
    "ex = e8b5f0752c1bd663ab8dbd325e93de4943adca04cca7210297391779d5dfd87b",
    "ey = 2eed843f767b36e12dd9a8f68b41adf20bfe1b7d23f1d85238811732730437e3",
    "gx = e8b5f0752c1bd663ab8dbd325e93de4943adca04cca7210297391779d5dfd87b",
    "gy = 2eed843f767b36e12dd9a8f68b41adf20bfe1b7d23f1d85238811732730437e3",
)
CPU_SELFTEST_STDERR = (
    "\n".join(
        (
            'SHAKE256("")[0..32] = 46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f  OK',
            "n_ops = 12550038",
            "prefix residual len = 72  residual[0..16] = 01000000000000ffffffffffffffff03",
            *SELFTEST_XOF_LINES,
            *SELFTEST_FIELD_LINES[:8],
            SELFTEST_FIELD_LINES[8] + "  OK",
            SELFTEST_FIELD_LINES[9] + "  OK",
        )
    )
    + "\n"
).encode("ascii")

NONCES_32_NAME = "tests/fixtures/7eae186-694-693-nonces.txt"
NONCES_32_SHA256 = "cbc0eaa39a4369482483d03b1bf1a8db0f2b6453aa2eeccc2c839ba428253eee"
NONCES_32_SIZE = 226
NONCES_32_COUNT = 32
NONCES_32_NORMALIZED_SHA256 = (
    "4cb0c36def4bdb0a138391b2db07ea7c333fafd70ca7813852e844ab1213c621"
)
CONTROL_PARITY_NAME = "tests/fixtures/7eae186-694-693-parity.tsv"
CONTROL_PARITY_SHA256 = "80e55b3663529af8fb056eacb641c14a4df5bc249a029935e18bf5b17a41b80e"
CONTROL_PARITY_SIZE = 1_483
CONTROL_ROWS_SHA256 = "bcd6ce6b3c2bfb4a2f110a7e1671c1d3cc239991af867ab2801567cec2499c2a"
CONTROL_MANIFEST_NAME = "tests/fixtures/7eae186-694-693-parity.manifest.json"
CONTROL_MANIFEST_SCHEMA = "pingpong-parity-v2"
CONTROL_MANIFEST_SHA256 = "456056e4ab5462e2d72e39960f4be179ab680ab7cddc8cf3f6d5363b83b9f83e"
CONTROL_MANIFEST_SIZE = 4_834
P3_NONCES_NAME = "tests/fixtures/7eae186-694-693-p3-nonces-256.txt"
P3_NONCES_SHA256 = "558218012f4b52afd8a64be7f0c09aef6c85a64ee11ef1463685ce25558667df"
P3_NONCES_SIZE = 3_721
P3_PARITY_COUNT = 256
P3_NORMALIZED_NONCES_SHA256 = (
    "9922d470ecccf9bc91f906b61b89ea256b17fd45dfe9c7788630a324a15119c9"
)

LIVE_NEGATIVE_CONTROL = {
    "classification": "official_live_inherited_negative_control",
    "nonce": str(CANDIDATE_NONCE),
    "cpu_classical": "23",
    "eval_classical": "23",
    "eval_phase": "14",
    "eval_ancilla": "0",
    "avg_t": "908687.202",
    "status": "FAIL",
}
PREDECLARED_PARITY_CONTROL = {
    "classification": "historical_explicit_nonce_parity_control",
    "nonce": "82505456522172",
    "classical": "28",
    "phase": "12",
    "ancilla": "0",
    "avg_t": "908686.110",
    "status": "FAIL",
}
LIVE_NEGATIVE_CONTROL_LOG_NAME = "official-parent-control-9024.log"
LIVE_NEGATIVE_CONTROL_LOG_SIZE = 3_262
LIVE_NEGATIVE_CONTROL_LOG_SHA256 = (
    "e664a630fea22b59d8edb8e689a3842d91dee68168a2cfcc23e87aa30e4af8ff"
)
ORIGINAL_CUSTODY_MANIFEST_NAME = "MANIFEST.md"
ORIGINAL_CUSTODY_MANIFEST_SIZE = 6_866
ORIGINAL_CUSTODY_MANIFEST_SHA256 = (
    "8022a3e0395847801d7e723807e378df46ae88af97427feb2782a899a1583f1e"
)
CUSTODY_MANIFEST_NAME = "MANIFEST.live-runner-7eae186.md"
CUSTODY_MANIFEST_SIZE = 5_726
CUSTODY_MANIFEST_SHA256 = "3cfaea9d9a7bd152a5ac15dcd55f63d0224ce0ac0c07008a85d194bfff438924"

P4_START = 75_477_988_409_344
P4_STOP = 75_478_088_409_344
P4_BATCH = 524_288
P4_WINDOW = 512
MAX_NONCE = (1 << 48) - 1

RTX4090_NAME = "NVIDIA GeForce RTX 4090"
RTX4090_SMS = 128
RTX4090_ARCH = "sm_89"

REQUIRED_FEATURE_CONTROLS = {
    "SUB4_PP_ROUNDS": "694",
    "SUB4_PP_ROUNDS_MUL": "693",
    "SUB4_PP_LAZY_ODD_RESTORE": "1",
    "SUB4_PP_ELIDE_ROUND0_A0": "1",
    "SUB4_PP_ELIDE_GENERIC_S2": "1",
}
BASE_ENVIRONMENT = {
    "LANG": "C",
    "LC_ALL": "C",
    "TZ": "UTC",
    "RUST_BACKTRACE": "0",
}
ALLOWED_ENVIRONMENT_ADDITIONS = {
    "CUDA_VISIBLE_DEVICES",
    "NVIDIA_VISIBLE_DEVICES",
    "CUDA_DEVICE_ORDER",
}

HARD_NACK_EXIT = 78
MAX_ROW_BYTES = 64
MAX_FIXTURE_BYTES = 1024 * 1024
DAILY_CAP_USD = Decimal("500")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_GPU_UUID = re.compile(
    r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)
_IDENTIFIER = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_ROW = re.compile(rb"(0|[1-9][0-9]*) (0|[1-9][0-9]*)\n\Z")


class RunnerError(RuntimeError):
    """Base class for fail-closed runner errors."""


class AuthorityUnbound(RunnerError):
    """A required source or artifact authority value is not sealed."""


class CustodyError(RunnerError):
    """A retained descriptor or create-new output failed its custody checks."""


class RowFormatError(RunnerError):
    """A filter output row or its declared domain is noncanonical."""


class ReceiptError(RunnerError):
    """A receipt is stale, noncanonical, or has a broken hash chain."""


class AdmissionError(RunnerError):
    """A qualification, budget, deadline, or identity gate is closed."""


class CancellationError(RunnerError):
    """A process group cannot be proven to belong to this runner."""


class RunnerInterrupted(RunnerError):
    """The runner received an external shutdown signal."""


def _is_sha256(value: object) -> bool:
    return type(value) is str and _SHA256.fullmatch(value) is not None


def _require_sha256(value: object, label: str) -> str:
    if not _is_sha256(value):
        raise ReceiptError(f"{label} is not a lowercase SHA-256 digest")
    return value


def canonical_json(document: object) -> bytes:
    """Return the sole receipt encoding accepted by this runner."""

    try:
        encoded = json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as error:
        raise ReceiptError("receipt is not canonical-JSON encodable") from error
    return encoded + b"\n"


def _strict_json(data: bytes) -> dict[str, object]:
    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        document: dict[str, object] = {}
        for key, value in pairs:
            if key in document:
                raise ReceiptError(f"duplicate JSON key: {key}")
            document[key] = value
        return document

    try:
        decoded = data.decode("ascii")
        document = json.loads(decoded, object_pairs_hook=unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ReceiptError("receipt is not strict ASCII JSON") from error
    if type(document) is not dict or canonical_json(document) != data:
        raise ReceiptError("receipt bytes are not canonical")
    return document


def _authority_document_unchecked() -> dict[str, object]:
    return {
        "schema": "q1263-discovery-authority-v2",
        "source": {
            "commit": SOURCE_COMMIT,
            "tree": SOURCE_TREE,
            "parent_commit": SOURCE_PARENT_COMMIT,
            "parent_tree": SOURCE_PARENT_TREE,
            "candidate_nonce": str(CANDIDATE_NONCE),
        },
        "binding": {
            "name": BINDING_NAME,
            "size": BINDING_SIZE,
            "sha256": BINDING_SHA256,
        },
        "artifact": {
            "name": OPS_NAME,
            "count": OPS_COUNT,
            "size": OPS_SIZE,
            "sha256": OPS_SHA256,
        },
        "checkpoint": {
            "name": CHECKPOINT_NAME,
            "schema": CHECKPOINT_SCHEMA,
            "size": CHECKPOINT_SIZE,
            "payload_size": CHECKPOINT_PAYLOAD_SIZE,
            "residual_bytes": CHECKPOINT_RESIDUAL_BYTES,
            "sha256": CHECKPOINT_SHA256,
        },
        "fixtures": {
            "nonces_32": {
                "name": NONCES_32_NAME,
                "size": NONCES_32_SIZE,
                "count": NONCES_32_COUNT,
                "sha256": NONCES_32_SHA256,
                "normalized_values_sha256": NONCES_32_NORMALIZED_SHA256,
            },
            "control_parity": {
                "name": CONTROL_PARITY_NAME,
                "size": CONTROL_PARITY_SIZE,
                "sha256": CONTROL_PARITY_SHA256,
                "normalized_rows_sha256": CONTROL_ROWS_SHA256,
            },
            "control_manifest": {
                "name": CONTROL_MANIFEST_NAME,
                "schema": CONTROL_MANIFEST_SCHEMA,
                "size": CONTROL_MANIFEST_SIZE,
                "sha256": CONTROL_MANIFEST_SHA256,
            },
            "p3_nonces_256": {
                "name": P3_NONCES_NAME,
                "size": P3_NONCES_SIZE,
                "sha256": P3_NONCES_SHA256,
                "count": P3_PARITY_COUNT,
                "normalized_values_sha256": P3_NORMALIZED_NONCES_SHA256,
            },
        },
        "predeclared_parity_control": dict(PREDECLARED_PARITY_CONTROL),
        "official_live_negative_control": dict(LIVE_NEGATIVE_CONTROL),
        "custody": {
            "live_negative_control_log": {
                "name": LIVE_NEGATIVE_CONTROL_LOG_NAME,
                "size": LIVE_NEGATIVE_CONTROL_LOG_SIZE,
                "sha256": LIVE_NEGATIVE_CONTROL_LOG_SHA256,
            },
            "original_manifest": {
                "name": ORIGINAL_CUSTODY_MANIFEST_NAME,
                "size": ORIGINAL_CUSTODY_MANIFEST_SIZE,
                "sha256": ORIGINAL_CUSTODY_MANIFEST_SHA256,
            },
            "active_manifest": {
                "name": CUSTODY_MANIFEST_NAME,
                "size": CUSTODY_MANIFEST_SIZE,
                "sha256": CUSTODY_MANIFEST_SHA256,
            },
        },
        "geometry": {"rounds_div": 694, "rounds_mul": 693},
        "feature_controls": dict(REQUIRED_FEATURE_CONTROLS),
        "evidence_classification": "discovery_only",
        "submit": "CLOSED",
    }


def bound_authority_document() -> dict[str, object]:
    """Return exact Q1263 authority, or fail before any data-plane action."""

    missing = [
        label
        for label, value in (
            ("binding.sha256", BINDING_SHA256),
            ("artifact.sha256", OPS_SHA256),
            ("checkpoint.sha256", CHECKPOINT_SHA256),
            ("fixtures.nonces_32.sha256", NONCES_32_SHA256),
            ("fixtures.nonces_32.normalized_values_sha256", NONCES_32_NORMALIZED_SHA256),
            ("fixtures.control_parity.sha256", CONTROL_PARITY_SHA256),
            ("fixtures.control_parity.normalized_rows_sha256", CONTROL_ROWS_SHA256),
            ("control_manifest.sha256", CONTROL_MANIFEST_SHA256),
            ("fixtures.p3_nonces_256.sha256", P3_NONCES_SHA256),
            (
                "fixtures.p3_nonces_256.normalized_values_sha256",
                P3_NORMALIZED_NONCES_SHA256,
            ),
            ("custody.live_negative_control_log.sha256", LIVE_NEGATIVE_CONTROL_LOG_SHA256),
            ("custody.original_manifest.sha256", ORIGINAL_CUSTODY_MANIFEST_SHA256),
            ("custody.active_manifest.sha256", CUSTODY_MANIFEST_SHA256),
        )
        if not _is_sha256(value)
    ]
    for label, value in (
        ("control_manifest.size", CONTROL_MANIFEST_SIZE),
        ("custody.active_manifest.size", CUSTODY_MANIFEST_SIZE),
    ):
        if type(value) is not int or value <= 0:
            missing.append(label)
    if missing:
        raise AuthorityUnbound("unbound authority: " + ", ".join(missing))
    authority = _authority_document_unchecked()
    _validate_authority_shape(authority)
    return authority


def _validate_authority_shape(authority: object) -> dict[str, object]:
    if type(authority) is not dict:
        raise ReceiptError("authority must be an object")
    checkpoint = authority.get("checkpoint")
    if type(checkpoint) is not dict:
        raise ReceiptError("authority checkpoint must be an object")
    checkpoint_sha = checkpoint.get("sha256")
    _require_sha256(checkpoint_sha, "authority checkpoint SHA-256")
    if checkpoint_sha != CHECKPOINT_SHA256:
        raise ReceiptError("authority checkpoint SHA-256 does not match exact Q1263 binding")
    expected = _authority_document_unchecked()
    if authority != expected:
        raise ReceiptError("authority does not match exact Q1263 static bindings")
    return authority


def validate_authority_document(
    authority: object, *, expected_authority: Mapping[str, object]
) -> None:
    _validate_authority_shape(authority)
    _validate_authority_shape(dict(expected_authority))
    if authority != expected_authority:
        raise ReceiptError("receipt authority is stale or does not match the expected checkpoint")


def build_clean_environment(
    *, path: str, home: str, additions: Mapping[str, str] | None = None
) -> dict[str, str]:
    """Build a non-inheriting production environment with exact feature flags."""

    _validate_absolute_search_path(path)
    if (
        type(home) is not str
        or not os.path.isabs(home)
        or os.path.normpath(home) != home
        or home == "/"
        or "\x00" in home
    ):
        raise AdmissionError("HOME must be an explicit canonical private path")
    environment = dict(BASE_ENVIRONMENT)
    environment.update({"PATH": path, "HOME": home})
    environment.update(REQUIRED_FEATURE_CONTROLS)
    for key, value in (additions or {}).items():
        if type(key) is not str or type(value) is not str or not key or "\x00" in key + value:
            raise AdmissionError("environment additions must be nonempty strings without NUL")
        upper = key.upper()
        if "SELFTEST" in upper or "DEBUG" in upper:
            raise AdmissionError(f"selftest/debug control is forbidden in production: {key}")
        if key.startswith("SUB4_PP_") and key not in REQUIRED_FEATURE_CONTROLS:
            raise AdmissionError(f"unbound SUB4_PP control is forbidden: {key}")
        if key in REQUIRED_FEATURE_CONTROLS and value != REQUIRED_FEATURE_CONTROLS[key]:
            raise AdmissionError(f"exact production feature control changed: {key}")
        if key not in REQUIRED_FEATURE_CONTROLS and key not in ALLOWED_ENVIRONMENT_ADDITIONS:
            raise AdmissionError(f"environment addition is not on the production allowlist: {key}")
        environment[key] = value
    return environment


def _validate_absolute_search_path(path: object) -> None:
    if type(path) is not str or "\x00" in path:
        raise AdmissionError("PATH must be an explicit absolute search path")
    components = path.split(":")
    if not components or any(
        not component
        or not os.path.isabs(component)
        or os.path.normpath(component) != component
        for component in components
    ):
        raise AdmissionError("PATH contains an empty, relative, or noncanonical component")


def _validate_clean_environment(environment: Mapping[str, str]) -> None:
    required = {**BASE_ENVIRONMENT, **REQUIRED_FEATURE_CONTROLS}
    allowed = {*required, "PATH", "HOME", *ALLOWED_ENVIRONMENT_ADDITIONS}
    if set(environment) - allowed:
        raise AdmissionError("exec environment contains a non-allowlisted key")
    if any(environment.get(key) != value for key, value in required.items()):
        raise AdmissionError("exec environment changed an exact production control")
    _validate_absolute_search_path(environment.get("PATH"))
    home = environment.get("HOME")
    if (
        type(home) is not str
        or not os.path.isabs(home)
        or os.path.normpath(home) != home
        or home == "/"
        or "\x00" in home
    ):
        raise AdmissionError("exec environment HOME is not an explicit canonical private path")
    if any(type(key) is not str or type(value) is not str for key, value in environment.items()):
        raise AdmissionError("exec environment must contain strings only")


def _hash_fd(descriptor: int) -> tuple[int, str]:
    digest = hashlib.sha256()
    offset = 0
    while True:
        try:
            chunk = os.pread(descriptor, 1024 * 1024, offset)
        except AttributeError:  # pragma: no cover - all supported hosts have pread
            current = os.lseek(descriptor, 0, os.SEEK_CUR)
            try:
                os.lseek(descriptor, offset, os.SEEK_SET)
                chunk = os.read(descriptor, 1024 * 1024)
            finally:
                os.lseek(descriptor, current, os.SEEK_SET)
        if not chunk:
            return offset, digest.hexdigest()
        digest.update(chunk)
        offset += len(chunk)


def _stat_signature(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_nlink,
        stat.S_IMODE(info.st_mode),
        info.st_size,
    )


_MEMFD_SEAL_NAMES = (
    "F_SEAL_WRITE",
    "F_SEAL_GROW",
    "F_SEAL_SHRINK",
    "F_SEAL_SEAL",
)


def _is_linux_kernel() -> bool:
    return os.name == "posix" and hasattr(os, "uname") and os.uname().sysname == "Linux"


def _required_memfd_seals() -> int:
    values = tuple(getattr(fcntl, name, None) for name in _MEMFD_SEAL_NAMES)
    if any(type(value) is not int for value in values):
        raise CustodyError("Linux memfd sealing constants are unavailable")
    return sum(values)


def _emit_sealed_terminal_output(line: str, *, descriptor: int = 1) -> None:
    """Write, seal, and byte-compare the sole authenticated success record."""

    global _TERMINAL_OUTPUT_SEALED
    _TERMINAL_OUTPUT_SEALED = False
    if type(line) is not str or not line or "\n" in line or "\r" in line:
        raise CustodyError("terminal output line is not one canonical record")
    try:
        payload = f"{line}\n".encode("ascii", errors="strict")
    except UnicodeEncodeError as error:
        raise CustodyError("terminal output line is not strict ASCII") from error
    if len(payload) > 4096:
        raise CustodyError("terminal output line exceeds the authenticated bound")
    if not _is_linux_kernel():
        raise CustodyError("terminal output sealing requires Linux")
    if type(descriptor) is not int or descriptor < 0:
        raise CustodyError("terminal output descriptor is invalid")
    add_seals = getattr(fcntl, "F_ADD_SEALS", None)
    get_seals = getattr(fcntl, "F_GET_SEALS", None)
    if type(add_seals) is not int or type(get_seals) is not int:
        raise CustodyError("terminal output memfd sealing is unavailable")
    required_seals = _required_memfd_seals()
    previous_mask = _block_shutdown_signals()
    try:
        opened = os.fstat(descriptor)
        opened_identity = (
            opened.st_dev,
            opened.st_ino,
            opened.st_nlink,
            stat.S_IMODE(opened.st_mode),
            opened.st_uid,
        )
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened_identity[2:] != (0, 0o600, os.geteuid())
            or opened.st_size != 0
            or fcntl.fcntl(descriptor, get_seals) != 0
        ):
            raise CustodyError("terminal output descriptor is not a fresh writable memfd")
        try:
            if os.lseek(descriptor, 0, os.SEEK_CUR) != 0:
                raise CustodyError("terminal output memfd offset is not initial")
        except OSError as error:
            raise CustodyError("terminal output descriptor is not seekable") from error

        offset = 0
        while offset < len(payload):
            written = os.pwrite(descriptor, payload[offset:], offset)
            if written <= 0:
                raise CustodyError("short write to terminal output memfd")
            offset += written
        os.fsync(descriptor)
        written_info = os.fstat(descriptor)
        if (
            (
                written_info.st_dev,
                written_info.st_ino,
                written_info.st_nlink,
                stat.S_IMODE(written_info.st_mode),
                written_info.st_uid,
            )
            != opened_identity
            or written_info.st_size != len(payload)
        ):
            raise CustodyError("terminal output memfd identity changed while writing")

        # The authenticated runner, not its parent wrapper, performs the first
        # and only transition from writable bytes to immutable bytes.
        fcntl.fcntl(descriptor, add_seals, required_seals)
        if fcntl.fcntl(descriptor, get_seals) != required_seals:
            raise CustodyError("terminal output memfd does not have the exact seals")
        sealed = os.fstat(descriptor)
        sealed_signature = (
            sealed.st_dev,
            sealed.st_ino,
            sealed.st_nlink,
            stat.S_IMODE(sealed.st_mode),
            sealed.st_uid,
            sealed.st_size,
            sealed.st_mtime_ns,
            sealed.st_ctime_ns,
        )
        sealed_bytes = os.pread(descriptor, len(payload) + 1, 0)
        if sealed_bytes != payload:
            raise CustodyError("sealed terminal output bytes differ from runner intent")
        after = os.fstat(descriptor)
        if (
            (
                after.st_dev,
                after.st_ino,
                after.st_nlink,
                stat.S_IMODE(after.st_mode),
                after.st_uid,
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            )
            != sealed_signature
            or fcntl.fcntl(descriptor, get_seals) != required_seals
        ):
            raise CustodyError("sealed terminal output identity changed during compare")
        _TERMINAL_OUTPUT_SEALED = True
    finally:
        _restore_signal_mask(previous_mask)


def _copy_to_sealed_memfd(
    source_fd: int,
    *,
    expected_sha256: str,
    expected_size: int | None,
    executable: bool,
) -> tuple[int, int, tuple[int, ...]]:
    """Authenticate source bytes while copying them into one sealed memfd."""

    memfd_create = getattr(os, "memfd_create", None)
    close_on_exec = getattr(os, "MFD_CLOEXEC", None)
    allow_sealing = getattr(os, "MFD_ALLOW_SEALING", None)
    add_seals = getattr(fcntl, "F_ADD_SEALS", None)
    get_seals = getattr(fcntl, "F_GET_SEALS", None)
    if (
        not callable(memfd_create)
        or type(close_on_exec) is not int
        or type(allow_sealing) is not int
        or type(add_seals) is not int
        or type(get_seals) is not int
    ):
        raise CustodyError("Linux memfd sealing support is unavailable")
    required_seals = _required_memfd_seals()
    writable_fd = memfd_create("q1263-custody", close_on_exec | allow_sealing)
    readonly_fd = -1
    try:
        os.fchmod(writable_fd, 0o500 if executable else 0o400)
        digest = hashlib.sha256()
        copied = 0
        while True:
            chunk = os.pread(source_fd, 1024 * 1024, copied)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                written = os.write(writable_fd, view)
                if written <= 0:
                    raise CustodyError("short write while sealing custody bytes")
                view = view[written:]
            digest.update(chunk)
            copied += len(chunk)
            if expected_size is not None and copied > expected_size:
                raise CustodyError("custody input size does not match authority")
        if expected_size is not None and copied != expected_size:
            raise CustodyError("custody input size does not match authority")
        if digest.hexdigest() != expected_sha256:
            raise CustodyError("custody input SHA-256 does not match authority")
        if os.fstat(writable_fd).st_size != copied:
            raise CustodyError("sealed custody copy has an unexpected size")
        fcntl.fcntl(writable_fd, add_seals, required_seals)
        if fcntl.fcntl(writable_fd, get_seals) != required_seals:
            raise CustodyError("custody memfd does not have the exact required seals")
        readonly_fd = os.open(
            f"/proc/self/fd/{writable_fd}",
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
        )
        writable_info = os.fstat(writable_fd)
        readonly_info = os.fstat(readonly_fd)
        if (
            (readonly_info.st_dev, readonly_info.st_ino)
            != (writable_info.st_dev, writable_info.st_ino)
            or fcntl.fcntl(readonly_fd, get_seals) != required_seals
        ):
            raise CustodyError("read-only custody descriptor lost its sealed memfd identity")
        os.set_inheritable(readonly_fd, False)
        return readonly_fd, required_seals, _stat_signature(readonly_info)
    except BaseException:
        if readonly_fd >= 0:
            os.close(readonly_fd)
        raise
    finally:
        os.close(writable_fd)


@dataclass
class FrozenFile:
    """An authenticated regular file held by descriptor for its whole use."""

    path: str
    fd: int
    expected_sha256: str
    expected_size: int
    signature: tuple[int, ...]
    required_seals: int = 0
    is_sealed_memfd: bool = False
    closed: bool = False

    @classmethod
    def open(
        cls,
        path: os.PathLike[str] | str,
        *,
        expected_sha256: str,
        expected_size: int | None = None,
        executable: bool = False,
    ) -> "FrozenFile":
        if not _is_sha256(expected_sha256):
            raise CustodyError("expected SHA-256 must be a lowercase digest")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            descriptor = os.open(os.fspath(path), flags)
        except OSError as error:
            raise CustodyError(f"cannot open a no-follow custody descriptor for {path}") from error
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise CustodyError("custody input must be a single-link regular file")
            if executable and stat.S_IMODE(info.st_mode) & 0o111 == 0:
                raise CustodyError("custody executable has no executable mode bit")
            if expected_size is not None and (
                type(expected_size) is not int or expected_size < 0 or info.st_size != expected_size
            ):
                raise CustodyError("custody input size does not match authority")
            if _is_linux_kernel():
                sealed_fd, required_seals, sealed_signature = _copy_to_sealed_memfd(
                    descriptor,
                    expected_sha256=expected_sha256,
                    expected_size=expected_size if expected_size is not None else info.st_size,
                    executable=executable,
                )
                after = os.fstat(descriptor)
                if _stat_signature(after) != _stat_signature(info):
                    os.close(sealed_fd)
                    raise CustodyError("custody input changed while it was authenticated")
                os.close(descriptor)
                descriptor = sealed_fd
                return cls(
                    path=os.fspath(path),
                    fd=descriptor,
                    expected_sha256=expected_sha256,
                    expected_size=sealed_signature[4],
                    signature=sealed_signature,
                    required_seals=required_seals,
                    is_sealed_memfd=True,
                )
            actual_size, actual_sha = _hash_fd(descriptor)
            if actual_size != info.st_size or actual_sha != expected_sha256:
                raise CustodyError("custody input SHA-256 does not match authority")
            after = os.fstat(descriptor)
            if _stat_signature(after) != _stat_signature(info):
                raise CustodyError("custody input changed while it was authenticated")
            return cls(
                path=os.fspath(path),
                fd=descriptor,
                expected_sha256=expected_sha256,
                expected_size=actual_size,
                signature=_stat_signature(after),
            )
        except BaseException:
            os.close(descriptor)
            raise

    @property
    def inode(self) -> int:
        return self.signature[1]

    @property
    def proc_path(self) -> str:
        if self.closed:
            raise CustodyError("custody descriptor is closed")
        return f"/proc/self/fd/{self.fd}"

    def read_bytes(self, *, maximum_size: int | None = None) -> bytes:
        self.revalidate()
        if maximum_size is not None and self.expected_size > maximum_size:
            raise CustodyError("custody input exceeds the read limit")
        chunks: list[bytes] = []
        offset = 0
        while offset < self.expected_size:
            chunk = os.pread(self.fd, min(1024 * 1024, self.expected_size - offset), offset)
            if not chunk:
                raise CustodyError("custody input ended before its sealed size")
            chunks.append(chunk)
            offset += len(chunk)
        data = b"".join(chunks)
        self.revalidate()
        return data

    def revalidate(self) -> None:
        if self.closed:
            raise CustodyError("custody descriptor is closed")
        try:
            info = os.fstat(self.fd)
        except OSError as error:
            raise CustodyError("custody descriptor is no longer valid") from error
        if _stat_signature(info) != self.signature:
            raise CustodyError("retained custody descriptor metadata changed")
        if self.is_sealed_memfd:
            get_seals = getattr(fcntl, "F_GET_SEALS", None)
            if (
                type(get_seals) is not int
                or self.required_seals != _required_memfd_seals()
                or fcntl.fcntl(self.fd, get_seals) != self.required_seals
            ):
                raise CustodyError("retained custody descriptor lost its memfd seals")
        size, digest = _hash_fd(self.fd)
        if size != self.expected_size or digest != self.expected_sha256:
            raise CustodyError("retained custody descriptor content changed")
        if _stat_signature(os.fstat(self.fd)) != self.signature:
            raise CustodyError("retained custody descriptor changed during recheck")

    def close(self) -> None:
        if not self.closed:
            os.close(self.fd)
            self.closed = True

    def __enter__(self) -> "FrozenFile":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


@dataclass
class P3Custody:
    """All executable and data inputs retained for a complete P3 run."""

    cpu_binary: FrozenFile
    gpu_binary: FrozenFile
    cuobjdump: FrozenFile
    ops: FrozenFile
    checkpoint: FrozenFile
    control_nonces: FrozenFile
    p3_nonces: FrozenFile
    control_parity: FrozenFile
    control_manifest: FrozenFile
    live_negative_control_log: FrozenFile
    original_custody_manifest: FrozenFile
    active_custody_manifest: FrozenFile

    @classmethod
    def open_paths(
        cls,
        *,
        cpu_binary_path: os.PathLike[str] | str,
        cpu_binary_sha256: str,
        gpu_binary_path: os.PathLike[str] | str,
        gpu_binary_sha256: str,
        cuobjdump_path: os.PathLike[str] | str,
        cuobjdump_sha256: str,
        ops_path: os.PathLike[str] | str,
        checkpoint_path: os.PathLike[str] | str,
        control_nonces_path: os.PathLike[str] | str,
        p3_nonces_path: os.PathLike[str] | str,
        control_parity_path: os.PathLike[str] | str,
        control_manifest_path: os.PathLike[str] | str,
        live_negative_control_log_path: os.PathLike[str] | str,
        original_custody_manifest_path: os.PathLike[str] | str,
        active_custody_manifest_path: os.PathLike[str] | str,
    ) -> "P3Custody":
        opened: list[FrozenFile] = []

        def hold(
            path: os.PathLike[str] | str,
            digest: str,
            *,
            size: int | None = None,
            executable: bool = False,
        ) -> FrozenFile:
            frozen = FrozenFile.open(
                path,
                expected_sha256=digest,
                expected_size=size,
                executable=executable,
            )
            opened.append(frozen)
            return frozen

        try:
            return cls(
                cpu_binary=hold(
                    cpu_binary_path,
                    cpu_binary_sha256,
                    executable=True,
                ),
                gpu_binary=hold(
                    gpu_binary_path,
                    gpu_binary_sha256,
                    executable=True,
                ),
                cuobjdump=hold(
                    cuobjdump_path,
                    cuobjdump_sha256,
                    executable=True,
                ),
                ops=hold(ops_path, OPS_SHA256, size=OPS_SIZE),
                checkpoint=hold(
                    checkpoint_path,
                    CHECKPOINT_SHA256,
                    size=CHECKPOINT_SIZE,
                ),
                control_nonces=hold(
                    control_nonces_path,
                    NONCES_32_SHA256,
                    size=NONCES_32_SIZE,
                ),
                p3_nonces=hold(
                    p3_nonces_path,
                    P3_NONCES_SHA256,
                    size=P3_NONCES_SIZE,
                ),
                control_parity=hold(
                    control_parity_path,
                    CONTROL_PARITY_SHA256,
                    size=CONTROL_PARITY_SIZE,
                ),
                control_manifest=hold(
                    control_manifest_path,
                    CONTROL_MANIFEST_SHA256,
                    size=CONTROL_MANIFEST_SIZE,
                ),
                live_negative_control_log=hold(
                    live_negative_control_log_path,
                    LIVE_NEGATIVE_CONTROL_LOG_SHA256,
                    size=LIVE_NEGATIVE_CONTROL_LOG_SIZE,
                ),
                original_custody_manifest=hold(
                    original_custody_manifest_path,
                    ORIGINAL_CUSTODY_MANIFEST_SHA256,
                    size=ORIGINAL_CUSTODY_MANIFEST_SIZE,
                ),
                active_custody_manifest=hold(
                    active_custody_manifest_path,
                    CUSTODY_MANIFEST_SHA256,
                    size=CUSTODY_MANIFEST_SIZE,
                ),
            )
        except BaseException:
            for frozen in reversed(opened):
                frozen.close()
            raise

    def files(self) -> tuple[FrozenFile, ...]:
        return (
            self.cpu_binary,
            self.gpu_binary,
            self.cuobjdump,
            self.ops,
            self.checkpoint,
            self.control_nonces,
            self.p3_nonces,
            self.control_parity,
            self.control_manifest,
            self.live_negative_control_log,
            self.original_custody_manifest,
            self.active_custody_manifest,
        )

    def revalidate(self) -> None:
        for frozen in self.files():
            frozen.revalidate()

    def require_kernel_seals(self) -> None:
        """Reject any Linux P3 input not backed by the exact sealed memfd contract."""

        if not _is_linux_kernel():
            raise CustodyError("P3 kernel-seal admission requires Linux")
        required = _required_memfd_seals()
        for frozen in self.files():
            frozen.revalidate()
            if not frozen.is_sealed_memfd or frozen.required_seals != required:
                raise CustodyError(
                    f"P3 custody input is not an exact sealed memfd: {frozen.path}"
                )

    def close(self) -> None:
        for frozen in reversed(self.files()):
            frozen.close()

    def __enter__(self) -> "P3Custody":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


@dataclass
class InstallMarkerCustody:
    path: str
    parent_fd: int
    parent_identity: tuple[int, int, int]
    closed: bool = False

    @classmethod
    def open(cls, path: os.PathLike[str] | str) -> "InstallMarkerCustody":
        raw = os.fspath(path)
        if not os.path.isabs(raw) or os.path.basename(raw) != ".pingpong-filter-installing":
            raise AdmissionError("CPU installation marker path is not exact and absolute")
        parent = os.path.dirname(raw)
        if os.path.realpath(parent) != parent:
            raise AdmissionError("CPU installation marker parent is not canonical")
        try:
            os.lstat(raw)
        except FileNotFoundError:
            pass
        else:
            raise AdmissionError("CPU installation marker exists; installation is incomplete")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_DIRECTORY", 0)
        )
        try:
            descriptor = os.open(parent, flags)
        except OSError as error:
            raise AdmissionError("CPU installation marker parent cannot be held") from error
        info = os.fstat(descriptor)
        current = os.lstat(parent)
        identity = (info.st_dev, info.st_ino, stat.S_IMODE(info.st_mode))
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_ISLNK(current.st_mode)
            or not stat.S_ISDIR(current.st_mode)
            or (current.st_dev, current.st_ino, stat.S_IMODE(current.st_mode)) != identity
        ):
            os.close(descriptor)
            raise AdmissionError("CPU installation marker parent identity is invalid")
        return cls(path=raw, parent_fd=descriptor, parent_identity=identity)

    def revalidate(self) -> None:
        if self.closed:
            raise AdmissionError("CPU installation marker custody is closed")
        parent = os.path.dirname(self.path)
        opened = os.fstat(self.parent_fd)
        current = os.lstat(parent)
        if (
            not stat.S_ISDIR(opened.st_mode)
            or not stat.S_ISDIR(current.st_mode)
            or stat.S_ISLNK(current.st_mode)
            or (opened.st_dev, opened.st_ino, stat.S_IMODE(opened.st_mode))
            != self.parent_identity
            or (current.st_dev, current.st_ino, stat.S_IMODE(current.st_mode))
            != self.parent_identity
            or os.path.realpath(parent) != parent
        ):
            raise AdmissionError("CPU installation marker parent identity drifted")
        try:
            os.lstat(self.path)
        except FileNotFoundError:
            return
        raise AdmissionError("CPU installation marker appeared during P3")

    def document(self) -> dict[str, object]:
        self.revalidate()
        return {
            "basename": ".pingpong-filter-installing",
            "path_sha256": hashlib.sha256(self.path.encode("utf-8")).hexdigest(),
            "absent": True,
        }

    def close(self) -> None:
        if not self.closed:
            os.close(self.parent_fd)
            self.closed = True


@dataclass
class _CreateNewOwnership:
    """Hold create-new ownership before shutdown signals can be delivered."""

    path: str
    dir_fd: int | None
    descriptor: int
    signature: tuple[int, ...]
    previous_mask: set[signal.Signals] | None
    claimed: bool = False
    closed: bool = False

    @classmethod
    def open(
        cls,
        path: os.PathLike[str] | str,
        *,
        dir_fd: int | None = None,
    ) -> "_CreateNewOwnership":
        raw = os.fspath(path)
        previous_mask = _block_shutdown_signals()
        descriptor = -1
        try:
            descriptor = _open_exclusive(raw, dir_fd=dir_fd)
            signature = _stat_signature(os.fstat(descriptor))
            return cls(
                path=raw,
                dir_fd=dir_fd,
                descriptor=descriptor,
                signature=signature,
                previous_mask=previous_mask,
            )
        except BaseException:
            cleanup_error: BaseException | None = None
            try:
                if descriptor >= 0:
                    try:
                        opened = os.fstat(descriptor)
                        try:
                            current = os.stat(
                                raw,
                                dir_fd=dir_fd,
                                follow_symlinks=False,
                            )
                        except FileNotFoundError:
                            if opened.st_nlink != 0:
                                cleanup_error = CustodyError(
                                    "create-new name vanished while its inode remains linked"
                                )
                        else:
                            if _stat_signature(current)[:2] == _stat_signature(opened)[:2]:
                                os.unlink(raw, dir_fd=dir_fd)
                            else:
                                cleanup_error = CustodyError(
                                    "refusing to remove a replacement create-new path"
                                )
                    except BaseException as caught:
                        cleanup_error = caught
                    try:
                        os.close(descriptor)
                    except BaseException as caught:
                        if cleanup_error is None:
                            cleanup_error = caught
            finally:
                try:
                    _restore_signal_mask(previous_mask)
                finally:
                    if cleanup_error is not None:
                        raise CustodyError(
                            "create-new failure cleanup could not prove exact ownership"
                        ) from cleanup_error
            raise

    def claim(self) -> int:
        """Restore signal delivery only after the caller holds this object."""

        if self.closed or self.previous_mask is None or self.claimed:
            raise CustodyError("create-new ownership cannot be claimed twice")
        previous_mask = self.previous_mask
        self.previous_mask = None
        _restore_signal_mask(previous_mask)
        self.claimed = True
        return self.descriptor

    def rollback(self) -> None:
        """Remove only the exact create-new inode, then release its descriptor."""

        if self.closed:
            return
        if self.previous_mask is not None:
            previous_mask = self.previous_mask
            self.previous_mask = None
        else:
            previous_mask = _block_shutdown_signals()
        failure: BaseException | None = None
        try:
            opened = os.fstat(self.descriptor)
            try:
                current = os.stat(
                    self.path,
                    dir_fd=self.dir_fd,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                if opened.st_nlink != 0:
                    failure = CustodyError(
                        "create-new path vanished while its inode remains linked"
                    )
            else:
                if (
                    not stat.S_ISREG(opened.st_mode)
                    or not stat.S_ISREG(current.st_mode)
                    or (opened.st_dev, opened.st_ino)
                    != (self.signature[0], self.signature[1])
                    or (current.st_dev, current.st_ino)
                    != (self.signature[0], self.signature[1])
                    or stat.S_IMODE(opened.st_mode) != 0o600
                    or stat.S_IMODE(current.st_mode) != 0o600
                ):
                    failure = CustodyError(
                        "refusing to roll back a different create-new inode"
                    )
                else:
                    os.unlink(self.path, dir_fd=self.dir_fd)
                    if self.dir_fd is not None:
                        os.fsync(self.dir_fd)
        finally:
            try:
                os.close(self.descriptor)
            finally:
                self.closed = True
                _restore_signal_mask(previous_mask)
        if failure is not None:
            raise failure

    def disown_locked(self) -> None:
        """Transfer the descriptor while the caller has shutdown signals blocked."""

        if self.closed or not self.claimed or self.previous_mask is not None:
            raise CustodyError("create-new descriptor transfer is not owned")
        self.descriptor = -1
        self.closed = True

    def close(self) -> None:
        if self.closed:
            return
        if not self.claimed or self.previous_mask is not None:
            self.rollback()
            return
        os.close(self.descriptor)
        self.closed = True


@dataclass
class OutputDirectory:
    path: str
    fd: int
    identity: tuple[int, ...]
    published: dict[str, tuple[int, tuple[int, ...], str]] = field(default_factory=dict)
    closed: bool = False

    @staticmethod
    def _identity(info: os.stat_result) -> tuple[int, ...]:
        return (
            info.st_dev,
            info.st_ino,
            stat.S_IMODE(info.st_mode),
            info.st_uid,
        )

    @staticmethod
    def _name(name: object) -> str:
        if type(name) is not str or re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name
        ) is None:
            raise CustodyError("P3 output name is noncanonical")
        return name

    @classmethod
    def open(cls, path: os.PathLike[str] | str) -> "OutputDirectory":
        raw = os.fspath(path)
        if not os.path.isabs(raw) or os.path.realpath(raw) != raw:
            raise CustodyError("P3 output directory must be an absolute canonical path")
        temp_roots = tuple(
            root
            for root in {os.path.realpath("/tmp"), os.path.realpath("/var/tmp")}
            if os.path.isdir(root)
        )
        within_temp = any(
            raw != root and os.path.commonpath((root, raw)) == root for root in temp_roots
        )
        if not within_temp:
            raise CustodyError("P3 output directory must be a private OS-temp child")
        current = os.lstat(raw)
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_DIRECTORY", 0)
        )
        descriptor = os.open(raw, flags)
        opened = os.fstat(descriptor)
        identity = cls._identity(opened)
        if (
            not stat.S_ISDIR(opened.st_mode)
            or not stat.S_ISDIR(current.st_mode)
            or stat.S_ISLNK(current.st_mode)
            or stat.S_IMODE(opened.st_mode) & 0o077 != 0
            or opened.st_uid != os.geteuid()
            or opened.st_nlink < 2
            or cls._identity(current) != identity
        ):
            os.close(descriptor)
            raise CustodyError("P3 output directory identity is invalid")
        return cls(path=raw, fd=descriptor, identity=identity)

    def revalidate(self) -> None:
        if self.closed:
            raise CustodyError("P3 output directory custody is closed")
        opened = os.fstat(self.fd)
        current = os.lstat(self.path)
        if (
            not stat.S_ISDIR(opened.st_mode)
            or not stat.S_ISDIR(current.st_mode)
            or stat.S_ISLNK(current.st_mode)
            or opened.st_nlink < 2
            or current.st_nlink < 2
            or self._identity(opened) != self.identity
            or self._identity(current) != self.identity
            or os.path.realpath(self.path) != self.path
        ):
            raise CustodyError("P3 output directory identity drifted")

    def open_new(self, name: str) -> _CreateNewOwnership:
        """Create one output relative to the retained directory descriptor."""

        name = self._name(name)
        self.revalidate()
        ownership = _CreateNewOwnership.open(name, dir_fd=self.fd)
        try:
            self.revalidate()
            return ownership
        except BaseException:
            ownership.rollback()
            raise

    def exists(self, name: str) -> bool:
        name = self._name(name)
        self.revalidate()
        try:
            os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        except FileNotFoundError:
            self.revalidate()
            return False
        self.revalidate()
        return True

    def retain_publication(
        self,
        name: str,
        descriptor: int,
        *,
        expected_sha256: str,
    ) -> None:
        """Retain a duplicate of a sealed output until final publication."""

        name = self._name(name)
        if name in self.published or not _is_sha256(expected_sha256):
            raise CustodyError("P3 output publication identity is duplicated or malformed")
        self.revalidate()
        signature = _stat_signature(os.fstat(descriptor))
        current = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        if _stat_signature(current) != signature:
            raise CustodyError("P3 output name does not identify its create-new descriptor")
        retained = os.dup(descriptor)
        os.set_inheritable(retained, False)
        self.published[name] = (retained, signature, expected_sha256)
        self.revalidate_publications()

    def revalidate_publications(self) -> None:
        self.revalidate()
        for name, (descriptor, signature, digest) in self.published.items():
            opened = os.fstat(descriptor)
            if _stat_signature(opened) != signature:
                raise CustodyError(f"retained P3 output metadata changed: {name}")
            size, current_digest = _hash_fd(descriptor)
            if size != signature[4] or current_digest != digest:
                raise CustodyError(f"retained P3 output content changed: {name}")
            current = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
            if _stat_signature(current) != signature:
                raise CustodyError(f"published P3 output name changed: {name}")
        self.revalidate()

    def sync(self) -> None:
        self.revalidate_publications()
        os.fsync(self.fd)

    def rollback_new(self, name: str, descriptor: int, signature: tuple[int, ...]) -> None:
        """Remove only the create-new inode held by ``descriptor``."""

        name = self._name(name)
        self.revalidate()
        opened = _stat_signature(os.fstat(descriptor))
        try:
            current = _stat_signature(os.stat(name, dir_fd=self.fd, follow_symlinks=False))
        except FileNotFoundError as error:
            raise CustodyError("create-new output vanished before rollback") from error
        expected_identity = signature[:4]
        if opened[:4] != expected_identity or current[:4] != expected_identity:
            raise CustodyError("refusing to roll back a different output inode")
        retained = self.published.get(name)
        if retained is not None:
            retained_fd, retained_signature, _digest = retained
            if retained_signature[:4] != expected_identity:
                raise CustodyError("retained output identity drifted before rollback")
        os.unlink(name, dir_fd=self.fd)
        if retained is not None:
            os.close(retained[0])
            self.published.pop(name)
        os.fsync(self.fd)
        try:
            os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise CustodyError("create-new output still exists after rollback")
        self.revalidate_publications()

    def rollback_publication(self, name: str) -> None:
        """Remove one retained publication only while its exact inode is held."""

        name = self._name(name)
        retained = self.published.get(name)
        if retained is None:
            return
        descriptor, signature, digest = retained
        self.revalidate()
        opened = _stat_signature(os.fstat(descriptor))
        try:
            current = _stat_signature(
                os.stat(name, dir_fd=self.fd, follow_symlinks=False)
            )
        except FileNotFoundError as error:
            raise CustodyError("retained publication vanished before rollback") from error
        size, current_digest = _hash_fd(descriptor)
        if (
            opened != signature
            or current != signature
            or signature[2] != 1
            or signature[3] != 0o600
            or size != signature[4]
            or current_digest != digest
        ):
            raise CustodyError("refusing to roll back a different retained publication")
        os.unlink(name, dir_fd=self.fd)
        os.fsync(self.fd)
        os.close(descriptor)
        self.published.pop(name)
        self.revalidate_publications()

    def close(self) -> None:
        if not self.closed:
            for descriptor, _signature, _digest in reversed(tuple(self.published.values())):
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            self.published.clear()
            os.close(self.fd)
            self.closed = True


@dataclass
class ReceiptDestination:
    """Publish one terminal receipt atomically in its caller-selected directory."""

    path: str
    basename: str
    parent_fd: int
    parent_identity: tuple[int, ...]
    published_fd: int | None = None
    published_signature: tuple[int, ...] | None = None
    published_sha256: str | None = None
    committed: bool = False
    closed: bool = False

    @classmethod
    def open(cls, path: os.PathLike[str] | str) -> "ReceiptDestination":
        raw = os.fspath(path)
        if not os.path.isabs(raw) or os.path.realpath(raw) != raw:
            raise CustodyError("terminal receipt path must be absolute and canonical")
        parent = os.path.dirname(raw)
        basename = OutputDirectory._name(os.path.basename(raw))
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_DIRECTORY", 0)
        )
        try:
            parent_fd = os.open(parent, flags)
        except OSError as error:
            raise CustodyError("terminal receipt parent cannot be held") from error
        opened = os.fstat(parent_fd)
        current = os.lstat(parent)
        identity = OutputDirectory._identity(opened)
        if (
            not stat.S_ISDIR(opened.st_mode)
            or not stat.S_ISDIR(current.st_mode)
            or stat.S_ISLNK(current.st_mode)
            or OutputDirectory._identity(current) != identity
            or os.path.realpath(parent) != parent
        ):
            os.close(parent_fd)
            raise CustodyError("terminal receipt parent identity is invalid")
        destination = cls(
            path=raw,
            basename=basename,
            parent_fd=parent_fd,
            parent_identity=identity,
        )
        destination.require_absent()
        return destination

    def revalidate_parent(self) -> None:
        if self.closed:
            raise CustodyError("terminal receipt destination is closed")
        parent = os.path.dirname(self.path)
        opened = os.fstat(self.parent_fd)
        current = os.lstat(parent)
        if (
            not stat.S_ISDIR(opened.st_mode)
            or not stat.S_ISDIR(current.st_mode)
            or stat.S_ISLNK(current.st_mode)
            or OutputDirectory._identity(opened) != self.parent_identity
            or OutputDirectory._identity(current) != self.parent_identity
            or os.path.realpath(parent) != parent
        ):
            raise CustodyError("terminal receipt parent identity drifted")

    def require_absent(self) -> None:
        self.revalidate_parent()
        try:
            os.stat(self.basename, dir_fd=self.parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise CustodyError("terminal receipt destination already exists")

    def publish(self, payload: bytes) -> str:
        """Stage, link create-new, and retain the exact terminal receipt inode."""

        if type(payload) is not bytes or not payload:
            raise CustodyError("terminal receipt payload is empty or non-binary")
        if self.published_fd is not None:
            raise CustodyError("terminal receipt destination was already published")
        self.require_absent()
        digest = hashlib.sha256(payload).hexdigest()
        temporary = f".q1263-receipt-{secrets.token_hex(16)}.tmp"
        ownership = _CreateNewOwnership.open(temporary, dir_fd=self.parent_fd)
        descriptor = ownership.descriptor
        initial_signature = ownership.signature
        try:
            ownership.claim()
            _write_all(descriptor, payload)
            _verify_written_output(
                descriptor,
                initial_signature=initial_signature,
                expected_size=len(payload),
                expected_sha256=digest,
            )
            self.revalidate_parent()
            self.require_absent()
            previous_mask = _block_shutdown_signals()
            try:
                os.link(
                    temporary,
                    self.basename,
                    src_dir_fd=self.parent_fd,
                    dst_dir_fd=self.parent_fd,
                    follow_symlinks=False,
                )
                after_link_signature = _stat_signature(os.fstat(descriptor))
                stage_after_link = _stat_signature(
                    os.stat(temporary, dir_fd=self.parent_fd, follow_symlinks=False)
                )
                final_after_link = _stat_signature(
                    os.stat(
                        self.basename,
                        dir_fd=self.parent_fd,
                        follow_symlinks=False,
                    )
                )
                if (
                    after_link_signature != stage_after_link
                    or after_link_signature != final_after_link
                    or after_link_signature[2:] != (2, 0o600, len(payload))
                ):
                    raise CustodyError("terminal receipt hard-link identity is invalid")
                os.fsync(self.parent_fd)
                os.unlink(temporary, dir_fd=self.parent_fd)
                os.fsync(self.parent_fd)
                signature = _stat_signature(os.fstat(descriptor))
                current = _stat_signature(
                    os.stat(
                        self.basename,
                        dir_fd=self.parent_fd,
                        follow_symlinks=False,
                    )
                )
                if signature != current or signature[2:] != (1, 0o600, len(payload)):
                    raise CustodyError("terminal receipt link identity is invalid")
                size, current_digest = _hash_fd(descriptor)
                if size != len(payload) or current_digest != digest:
                    raise CustodyError("terminal receipt bytes changed during publication")
                self.published_fd = descriptor
                self.published_signature = signature
                self.published_sha256 = digest
                self.committed = False
                ownership.disown_locked()
            finally:
                _restore_signal_mask(previous_mask)
            return f"{signature[0]}:{signature[1]}"
        except BaseException as error:
            previous_mask = _block_shutdown_signals()
            cleanup_error: BaseException | None = None
            try:
                if self.published_fd is not None:
                    try:
                        self.rollback()
                    except BaseException as caught:
                        cleanup_error = caught
                else:
                    try:
                        opened = _stat_signature(os.fstat(descriptor))
                        current = _stat_signature(
                            os.stat(
                                self.basename,
                                dir_fd=self.parent_fd,
                                follow_symlinks=False,
                            )
                        )
                    except FileNotFoundError:
                        pass
                    else:
                        if opened[0:2] != current[0:2]:
                            pass
                        elif (
                            opened != current
                            or opened[2] not in {1, 2}
                            or opened[3:] != (0o600, len(payload))
                        ):
                            cleanup_error = CustodyError(
                                "refusing to roll back a different terminal receipt inode"
                            )
                        else:
                            os.unlink(self.basename, dir_fd=self.parent_fd)
                if not ownership.closed:
                    try:
                        ownership.rollback()
                    except BaseException as caught:
                        if cleanup_error is None:
                            cleanup_error = caught
                os.fsync(self.parent_fd)
            finally:
                _restore_signal_mask(previous_mask)
            if cleanup_error is not None:
                raise CustodyError(
                    "terminal receipt rollback could not prove exact ownership"
                ) from cleanup_error
            raise
        finally:
            if not ownership.closed:
                ownership.close()

    def revalidate_publication(self) -> None:
        self.revalidate_parent()
        if (
            self.published_fd is None
            or self.published_signature is None
            or self.published_sha256 is None
        ):
            raise CustodyError("terminal receipt publication is not retained")
        opened = _stat_signature(os.fstat(self.published_fd))
        current = _stat_signature(
            os.stat(self.basename, dir_fd=self.parent_fd, follow_symlinks=False)
        )
        size, digest = _hash_fd(self.published_fd)
        if (
            opened != self.published_signature
            or current != self.published_signature
            or size != self.published_signature[4]
            or digest != self.published_sha256
        ):
            raise CustodyError("terminal receipt publication identity drifted")

    def rollback(self) -> None:
        if self.published_fd is None:
            return
        previous_mask = _block_shutdown_signals()
        try:
            self.revalidate_publication()
            os.unlink(self.basename, dir_fd=self.parent_fd)
            os.fsync(self.parent_fd)
            os.close(self.published_fd)
            self.published_fd = None
            self.published_signature = None
            self.published_sha256 = None
            self.committed = False
        finally:
            _restore_signal_mask(previous_mask)

    def commit(self) -> None:
        self.revalidate_publication()
        self.committed = True

    def close(self) -> None:
        if not self.closed:
            try:
                if self.published_fd is not None:
                    if self.committed:
                        self.revalidate_publication()
                        os.close(self.published_fd)
                        self.published_fd = None
                    else:
                        self.rollback()
            finally:
                if self.published_fd is not None:
                    os.close(self.published_fd)
                    self.published_fd = None
                os.close(self.parent_fd)
                self.closed = True


@dataclass(frozen=True)
class HostIdentity:
    machine_id_sha256: str
    hostname_sha256: str
    host_fingerprint_sha256: str

    def __post_init__(self) -> None:
        for label, value in (
            ("machine-id", self.machine_id_sha256),
            ("hostname", self.hostname_sha256),
            ("host fingerprint", self.host_fingerprint_sha256),
        ):
            if not _is_sha256(value):
                raise AdmissionError(f"{label} digest is noncanonical")

    def document(self) -> dict[str, str]:
        return {
            "method": "q1263-linux-machine-id-hostname-sha256-v1",
            "machine_id_sha256": self.machine_id_sha256,
            "hostname_sha256": self.hostname_sha256,
            "host_fingerprint_sha256": self.host_fingerprint_sha256,
        }


def capture_host_identity(
    machine_id_path: os.PathLike[str] | str,
    *,
    hostname_getter: Callable[[], str] = lambda: os.uname().nodename,
) -> HostIdentity:
    """Hash a stable Linux machine-id plus canonical hostname without retaining raw IDs."""

    path = os.fspath(machine_id_path)
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 4096:
        raise AdmissionError("Linux machine-id evidence is unavailable or malformed")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
            before.st_dev,
            before.st_ino,
        ):
            raise AdmissionError("Linux machine-id identity changed while opening")
        raw = os.read(descriptor, 4097)
    finally:
        os.close(descriptor)
    after = os.lstat(path)
    if (after.st_dev, after.st_ino, after.st_size) != (
        opened.st_dev,
        opened.st_ino,
        len(raw),
    ):
        raise AdmissionError("Linux machine-id identity changed while reading")
    try:
        machine_id = raw.decode("ascii", errors="strict").removesuffix("\n").lower()
    except UnicodeDecodeError as error:
        raise AdmissionError("Linux machine-id is not ASCII") from error
    if re.fullmatch(r"[0-9a-f]{32}", machine_id) is None or machine_id in {
        "0" * 32,
        "f" * 32,
    }:
        raise AdmissionError("Linux machine-id is noncanonical")
    hostname = hostname_getter()
    if type(hostname) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", hostname) is None:
        raise AdmissionError("Linux hostname evidence is noncanonical")
    machine_bytes = machine_id.encode("ascii")
    hostname_bytes = hostname.encode("ascii")
    return HostIdentity(
        machine_id_sha256=hashlib.sha256(
            b"Q1263-machine-id-v1\0" + machine_bytes
        ).hexdigest(),
        hostname_sha256=hashlib.sha256(
            b"Q1263-hostname-v1\0" + hostname_bytes
        ).hexdigest(),
        host_fingerprint_sha256=hashlib.sha256(
            b"Q1263-physical-host-v1\0" + machine_bytes + b"\0" + hostname_bytes
        ).hexdigest(),
    )


FD_EXEC_STUB = """\
import json
import os
import sys
executable_fd = int(sys.argv[1])
argv = json.loads(sys.argv[2])
if type(argv) is not list or not argv or any(type(item) is not str for item in argv):
    raise SystemExit(126)
os.execve(executable_fd, argv, dict(os.environ))
"""


_OWNERSHIP_TOKEN = object()
_SHUTDOWN_SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
_ACTIVE_OWNED_CHILDREN: dict[int, "OwnedChild"] = {}
_SIGNAL_GUARD_DEPTH = 0
_PREVIOUS_SIGNAL_HANDLERS: dict[int, object] = {}
_HANDLING_SHUTDOWN_SIGNAL = False
_TERMINAL_OUTPUT_SEALED = False
_TERMINAL_PAIR_RELEASED = False
_TERMINAL_ATTESTATION_COMMITTED = False
_TERMINAL_SUCCESS_EXIT_ARMED = False
_TERMINAL_SUCCESS_COMMAND = ""


def _terminal_handoff_committed() -> bool:
    if _TERMINAL_SUCCESS_COMMAND == "p3":
        return _TERMINAL_OUTPUT_SEALED and _TERMINAL_PAIR_RELEASED
    if _TERMINAL_SUCCESS_COMMAND == "p4-consume-p3":
        return _TERMINAL_OUTPUT_SEALED and _TERMINAL_ATTESTATION_COMMITTED
    return False


@dataclass(frozen=True)
class OwnedChild:
    process: Any
    group_id: int
    _token: object


def _owned_child(process: Any) -> OwnedChild:
    pid = getattr(process, "pid", None)
    if type(pid) is not int or pid <= 1:
        raise CancellationError("launcher returned an invalid child process ID")
    return OwnedChild(process=process, group_id=pid, _token=_OWNERSHIP_TOKEN)


def _block_shutdown_signals() -> set[signal.Signals]:
    pthread_sigmask = getattr(signal, "pthread_sigmask", None)
    if not callable(pthread_sigmask):
        raise CancellationError("runner cannot block shutdown signals around child adoption")
    return pthread_sigmask(signal.SIG_BLOCK, set(_SHUTDOWN_SIGNALS))


def _restore_signal_mask(previous: set[signal.Signals]) -> None:
    signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def _register_owned_child(child: OwnedChild) -> None:
    if child._token is not _OWNERSHIP_TOKEN or child.group_id != getattr(child.process, "pid", None):
        raise CancellationError("cannot register a child without exact process-group ownership")
    if child.group_id in _ACTIVE_OWNED_CHILDREN:
        raise CancellationError("owned child process group is already registered")
    _ACTIVE_OWNED_CHILDREN[child.group_id] = child


def _unregister_owned_child(child: OwnedChild) -> None:
    registered = _ACTIVE_OWNED_CHILDREN.get(child.group_id)
    if registered is not None and registered is not child:
        raise CancellationError("owned child registry identity drifted")
    _ACTIVE_OWNED_CHILDREN.pop(child.group_id, None)


def _cancel_all_registered_children() -> None:
    failures: list[str] = []
    for group_id, child in tuple(_ACTIVE_OWNED_CHILDREN.items()):
        try:
            if child.process.poll() is None or owned_child_group_exists(child):
                cancel_owned_child(child)
            if owned_child_group_exists(child):
                failures.append(str(group_id))
                continue
        except RunnerError as error:
            failures.append(f"{group_id}:{error}")
            continue
        _ACTIVE_OWNED_CHILDREN.pop(group_id, None)
    if failures:
        raise CancellationError(
            "runner-owned process groups survived teardown: " + ",".join(failures)
        )


def _shutdown_signal_handler(signum: int, _frame: object) -> None:
    global _HANDLING_SHUTDOWN_SIGNAL
    if _HANDLING_SHUTDOWN_SIGNAL:
        raise RunnerInterrupted(f"reentrant shutdown signal {signum}")
    _HANDLING_SHUTDOWN_SIGNAL = True
    try:
        _cancel_all_registered_children()
        if _TERMINAL_SUCCESS_EXIT_ARMED and _terminal_handoff_committed():
            os._exit(0)
    finally:
        _HANDLING_SHUTDOWN_SIGNAL = False
    raise RunnerInterrupted(f"runner interrupted by signal {signum}")


class OwnedChildSignalGuard:
    """Install bounded teardown for runner-owned new-session process groups."""

    def __enter__(self) -> "OwnedChildSignalGuard":
        global _SIGNAL_GUARD_DEPTH
        if _SIGNAL_GUARD_DEPTH == 0:
            if _ACTIVE_OWNED_CHILDREN:
                raise CancellationError("owned child registry was nonempty before signal guard")
            for signum in _SHUTDOWN_SIGNALS:
                _PREVIOUS_SIGNAL_HANDLERS[signum] = signal.getsignal(signum)
                signal.signal(signum, _shutdown_signal_handler)
        _SIGNAL_GUARD_DEPTH += 1
        return self

    def __exit__(self, *_exc: object) -> None:
        global _SIGNAL_GUARD_DEPTH
        if _SIGNAL_GUARD_DEPTH <= 0:
            raise CancellationError("owned child signal guard depth underflow")
        _SIGNAL_GUARD_DEPTH -= 1
        if _SIGNAL_GUARD_DEPTH == 0:
            try:
                _cancel_all_registered_children()
            finally:
                for signum in _SHUTDOWN_SIGNALS:
                    signal.signal(signum, _PREVIOUS_SIGNAL_HANDLERS.pop(signum))


def _hold_launcher_interpreter() -> FrozenFile:
    path = os.path.realpath(sys.executable)
    if not os.path.isabs(path) or not path:
        raise AdmissionError("isolated launcher interpreter path is unavailable")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        current = os.lstat(path)
        signature = _stat_signature(opened)
        if (
            not stat.S_ISREG(opened.st_mode)
            or stat.S_IMODE(opened.st_mode) & 0o111 == 0
            or _stat_signature(current) != signature
        ):
            raise AdmissionError("isolated launcher interpreter is not a stable executable")
        size, digest = _hash_fd(descriptor)
        if size != signature[4] or _stat_signature(os.fstat(descriptor)) != signature:
            raise AdmissionError("isolated launcher interpreter changed while held")
    finally:
        os.close(descriptor)
    return FrozenFile.open(
        path,
        expected_sha256=digest,
        expected_size=size,
        executable=True,
    )


def spawn_fd_executable(
    executable: FrozenFile,
    argv: Sequence[str],
    *,
    inputs: Sequence[FrozenFile],
    environment: Mapping[str, str],
    launcher: FrozenFile | None = None,
    popen_factory: Callable[..., Any] = subprocess.Popen,
) -> OwnedChild:
    """Start one clean-session child whose final image is execve'd by FD."""

    if not sys.platform.startswith("linux"):
        raise AdmissionError("descriptor execution is Linux-only")
    if not argv or any(type(item) is not str or not item or "\x00" in item for item in argv):
        raise AdmissionError("exec argv must contain nonempty NUL-free strings")
    _validate_clean_environment(environment)
    executable.revalidate()
    for item in inputs:
        item.revalidate()
    owns_launcher = launcher is None
    if launcher is None:
        launcher = _hold_launcher_interpreter()
    try:
        launcher.revalidate()
        descriptors = tuple(
            sorted({launcher.fd, executable.fd, *(item.fd for item in inputs)})
        )
        launcher_path = launcher.proc_path
        launcher_argv = [
            launcher_path,
            "-I",
            "-c",
            FD_EXEC_STUB,
            str(executable.fd),
            json.dumps(list(argv), ensure_ascii=True, separators=(",", ":")),
        ]
        process = popen_factory(
            launcher_argv,
            executable=launcher_path,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            pass_fds=descriptors,
            start_new_session=True,
            cwd="/",
            env=dict(environment),
        )
        child = _owned_child(process)
        try:
            launcher.revalidate()
        except BaseException:
            cancel_owned_child(child)
            raise
        return child
    finally:
        if owns_launcher:
            launcher.close()


def _close_process_pipes(process: Any) -> None:
    for stream_name in ("stdout", "stderr"):
        stream = getattr(process, stream_name, None)
        try:
            stream.close()
        except (AttributeError, OSError, ValueError):
            pass


def cancel_owned_child(
    child: OwnedChild,
    *,
    grace_seconds: float = 5.0,
    getpgid: Callable[[int], int] = os.getpgid,
    killpg: Callable[[int, int], None] = os.killpg,
    monotonic_clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> None:
    """Cancel only a child proven to lead its own start_new_session group."""

    pid = getattr(child.process, "pid", None)
    if child._token is not _OWNERSHIP_TOKEN:
        raise CancellationError("child was not created by this runner")
    if type(pid) is not int or pid <= 1 or child.group_id != pid:
        raise CancellationError("child process-group ownership token is invalid")
    if child.group_id in {os.getpid(), os.getpgrp()}:
        raise CancellationError("refusing to signal the runner's process group")
    if not math.isfinite(grace_seconds) or grace_seconds <= 0:
        raise CancellationError("owned-child cancellation grace is invalid")
    if child.process.poll() is None:
        try:
            current_group = getpgid(pid)
        except ProcessLookupError as error:
            raise CancellationError("live child vanished before group verification") from error
        if current_group != child.group_id:
            raise CancellationError("child no longer leads the owned process group")

    def group_exists() -> bool:
        try:
            killpg(child.group_id, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError as error:
            raise CancellationError("owned process group is no longer signalable") from error

    def wait_group_empty(limit: float) -> bool:
        while monotonic_clock() < limit:
            if not group_exists():
                return True
            sleeper(min(0.01, max(0.0, limit - monotonic_clock())))
        return not group_exists()

    if not group_exists():
        if child.process.poll() is None:
            child.process.wait(timeout=grace_seconds)
        _close_process_pipes(child.process)
        return
    killpg(child.group_id, signal.SIGTERM)
    term_limit = monotonic_clock() + grace_seconds
    if child.process.poll() is None:
        try:
            child.process.wait(timeout=grace_seconds)
        except subprocess.TimeoutExpired:
            pass
    if wait_group_empty(term_limit):
        _close_process_pipes(child.process)
        return
    killpg(child.group_id, signal.SIGKILL)
    kill_limit = monotonic_clock() + grace_seconds
    if child.process.poll() is None:
        try:
            child.process.wait(timeout=grace_seconds)
        except subprocess.TimeoutExpired:
            pass
    if not wait_group_empty(kill_limit):
        _close_process_pipes(child.process)
        raise CancellationError("owned process group survived SIGKILL")
    _close_process_pipes(child.process)


def owned_child_group_exists(
    child: OwnedChild,
    *,
    killpg: Callable[[int, int], None] = os.killpg,
) -> bool:
    if (
        child._token is not _OWNERSHIP_TOKEN
        or child.group_id != getattr(child.process, "pid", None)
        or child.group_id in {os.getpid(), os.getpgrp()}
    ):
        raise CancellationError("child process-group ownership token is invalid")
    try:
        killpg(child.group_id, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError as error:
        raise CancellationError("owned process group is no longer signalable") from error


@dataclass(frozen=True)
class ProcessEvidence:
    stdout: bytes
    stderr: bytes

    def document(self) -> dict[str, object]:
        return {
            "exit_status": 0,
            "stdout": {
                "size": len(self.stdout),
                "sha256": hashlib.sha256(self.stdout).hexdigest(),
            },
            "stderr": {
                "size": len(self.stderr),
                "sha256": hashlib.sha256(self.stderr).hexdigest(),
            },
        }


def _remaining_runtime(
    *, deadline_epoch: float, teardown_reserve_seconds: float, clock: Callable[[], float]
) -> float:
    remaining = deadline_epoch - teardown_reserve_seconds - clock()
    if not math.isfinite(remaining) or remaining <= 0:
        raise AdmissionError("P3 deadline reached its teardown reserve")
    return remaining


def _communicate_bounded(
    process: Any,
    *,
    timeout: float,
    label: str,
) -> tuple[bytes, bytes]:
    """Drain real subprocess pipes incrementally with a hard per-pipe cap."""

    stdout_pipe = getattr(process, "stdout", None)
    stderr_pipe = getattr(process, "stderr", None)
    try:
        stdout_fd = stdout_pipe.fileno()
        stderr_fd = stderr_pipe.fileno()
    except (AttributeError, OSError, ValueError):
        # Test launchers have no kernel pipes. Production subprocesses always do.
        stdout, stderr = process.communicate(timeout=timeout)
        if type(stdout) is bytes and len(stdout) > MAX_FIXTURE_BYTES:
            raise AdmissionError(f"{label} emitted oversized stdout")
        if type(stderr) is bytes and len(stderr) > MAX_FIXTURE_BYTES:
            raise AdmissionError(f"{label} emitted oversized stderr")
        return stdout, stderr

    buffers = {stdout_fd: bytearray(), stderr_fd: bytearray()}
    selector = selectors.DefaultSelector()
    deadline = time.monotonic() + timeout
    try:
        for descriptor in buffers:
            os.set_blocking(descriptor, False)
            selector.register(descriptor, selectors.EVENT_READ)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(label, timeout)
            for key, _mask in selector.select(min(remaining, 0.25)):
                descriptor = key.fd
                try:
                    chunk = os.read(descriptor, 64 * 1024)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(descriptor)
                    continue
                buffers[descriptor].extend(chunk)
                if len(buffers[descriptor]) > MAX_FIXTURE_BYTES:
                    stream_name = "stdout" if descriptor == stdout_fd else "stderr"
                    raise AdmissionError(f"{label} emitted oversized {stream_name}")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(label, timeout)
        process.wait(timeout=remaining)
        return bytes(buffers[stdout_fd]), bytes(buffers[stderr_fd])
    finally:
        selector.close()
        for pipe in (stdout_pipe, stderr_pipe):
            try:
                pipe.close()
            except (AttributeError, OSError):
                pass


def run_fd_process(
    executable: FrozenFile,
    argv: Sequence[str],
    *,
    inputs: Sequence[FrozenFile],
    environment: Mapping[str, str],
    deadline_epoch: float,
    teardown_reserve_seconds: float,
    clock: Callable[[], float],
    label: str,
    launcher: FrozenFile | None = None,
    popen_factory: Callable[..., Any] = subprocess.Popen,
) -> ProcessEvidence:
    """Run one child under the runner's shutdown-signal containment guard."""

    with OwnedChildSignalGuard():
        return _run_fd_process_guarded(
            executable,
            argv,
            inputs=inputs,
            environment=environment,
            deadline_epoch=deadline_epoch,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=clock,
            label=label,
            launcher=launcher,
            popen_factory=popen_factory,
        )


def _run_fd_process_guarded(
    executable: FrozenFile,
    argv: Sequence[str],
    *,
    inputs: Sequence[FrozenFile],
    environment: Mapping[str, str],
    deadline_epoch: float,
    teardown_reserve_seconds: float,
    clock: Callable[[], float],
    label: str,
    launcher: FrozenFile | None = None,
    popen_factory: Callable[..., Any] = subprocess.Popen,
) -> ProcessEvidence:
    """Run one held-FD child and require a bounded, exact zero-status result."""

    timeout = _remaining_runtime(
        deadline_epoch=deadline_epoch,
        teardown_reserve_seconds=teardown_reserve_seconds,
        clock=clock,
    )
    previous_mask = _block_shutdown_signals()
    child: OwnedChild | None = None
    try:
        child = spawn_fd_executable(
            executable,
            argv,
            inputs=inputs,
            environment=environment,
            launcher=launcher,
            popen_factory=popen_factory,
        )
        _register_owned_child(child)
    except BaseException:
        if child is not None and (
            child.process.poll() is None or owned_child_group_exists(child)
        ):
            cancel_owned_child(child)
        raise
    finally:
        _restore_signal_mask(previous_mask)
    try:
        try:
            stdout, stderr = _communicate_bounded(
                child.process,
                timeout=timeout,
                label=label,
            )
        except subprocess.TimeoutExpired as error:
            cancel_owned_child(child)
            raise AdmissionError(f"{label} exceeded the bounded P3 deadline") from error
        except BaseException:
            if child.process.poll() is None or owned_child_group_exists(child):
                cancel_owned_child(child)
            raise
        status = child.process.poll()
        if owned_child_group_exists(child):
            cancel_owned_child(child)
            raise AdmissionError(f"{label} left a surviving owned process-group member")
        if type(stdout) is not bytes or type(stderr) is not bytes:
            raise AdmissionError(f"{label} returned non-binary process pipes")
        if len(stdout) > MAX_FIXTURE_BYTES or len(stderr) > MAX_FIXTURE_BYTES:
            raise AdmissionError(f"{label} emitted oversized process diagnostics")
        if type(status) is not int or status != 0:
            raise AdmissionError(f"{label} did not exit exactly zero")
        executable.revalidate()
        for frozen in inputs:
            frozen.revalidate()
        if launcher is not None:
            launcher.revalidate()
        return ProcessEvidence(stdout=stdout, stderr=stderr)
    finally:
        previous_mask = _block_shutdown_signals()
        try:
            _unregister_owned_child(child)
        finally:
            _restore_signal_mask(previous_mask)


def validate_checkpoint_inspection(stdout: bytes) -> None:
    if stdout != CHECKPOINT_INSPECTION_STDOUT:
        raise AdmissionError("checkpoint inspection is not the exact canonical authority report")


def validate_cpu_selftest(stdout: bytes, stderr: bytes) -> None:
    if stdout:
        raise AdmissionError("CPU selftest emitted unexpected stdout")
    if stderr != CPU_SELFTEST_STDERR:
        raise AdmissionError("CPU selftest diagnostics are not the exact Core C KAT")


def run_gpu_population(
    *,
    gpu_binary: FrozenFile,
    checkpoint: FrozenFile,
    nonces: tuple[int, ...],
    environment: Mapping[str, str],
    deadline_epoch: float,
    teardown_reserve_seconds: float,
    clock: Callable[[], float],
    label: str,
    popen_factory: Callable[..., Any],
    launcher: FrozenFile | None = None,
) -> bytes:
    """Collect scattered exact-mode GPU rows via one-nonce held-FD invocations."""

    rows: list[bytes] = []
    for nonce in nonces:
        evidence = run_fd_process(
            gpu_binary,
            [
                "pingpong_gpu",
                "--checkpoint",
                checkpoint.proc_path,
                "--from",
                str(nonce),
                "--to",
                str(nonce),
            ],
            inputs=(checkpoint,),
            environment=environment,
            deadline_epoch=deadline_epoch,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=clock,
            label=f"{label} nonce {nonce}",
            launcher=launcher,
            popen_factory=popen_factory,
        )
        if evidence.stderr:
            raise AdmissionError(f"{label} emitted unexpected stderr")
        rows.append(evidence.stdout)
    return b"".join(rows)


class RowDomain:
    @property
    def row_count(self) -> int:
        raise NotImplementedError

    def expected_nonce(self, index: int) -> int:
        raise NotImplementedError

    def document(self) -> dict[str, object]:
        raise NotImplementedError


def _validate_nonce(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= MAX_NONCE:
        raise RowFormatError(f"{label} is outside the 48-bit nonce domain")
    return value


@dataclass(frozen=True)
class ContiguousDomain(RowDomain):
    start: int
    stop: int

    def __post_init__(self) -> None:
        _validate_nonce(self.start, "range start")
        if type(self.stop) is not int or not self.start < self.stop <= MAX_NONCE + 1:
            raise RowFormatError("range stop must form a nonempty 48-bit half-open range")

    @property
    def row_count(self) -> int:
        return self.stop - self.start

    def expected_nonce(self, index: int) -> int:
        if type(index) is not int or not 0 <= index < self.row_count:
            raise IndexError(index)
        return self.start + index

    def document(self) -> dict[str, object]:
        return {"kind": "contiguous", "start": self.start, "stop": self.stop}


@dataclass(frozen=True)
class ExactSetDomain(RowDomain):
    values: tuple[int, ...]

    def __post_init__(self) -> None:
        if type(self.values) is not tuple or not self.values:
            raise RowFormatError("exact-set domain must be a nonempty tuple")
        for value in self.values:
            _validate_nonce(value, "exact-set nonce")
        if tuple(sorted(set(self.values))) != self.values:
            raise RowFormatError("exact-set nonces must be unique and strictly increasing")

    @property
    def row_count(self) -> int:
        return len(self.values)

    def expected_nonce(self, index: int) -> int:
        return self.values[index]

    def document(self) -> dict[str, object]:
        return {
            "kind": "exact_set",
            "count": len(self.values),
            "values_sha256": hashlib.sha256(
                b"".join(f"{value}\n".encode("ascii") for value in self.values)
            ).hexdigest(),
        }


def load_nonce_population(frozen: FrozenFile, *, expected_count: int) -> tuple[int, ...]:
    """Authenticate one exact nonce fixture and return its normalized set."""

    if type(expected_count) is not int or expected_count <= 0:
        raise RowFormatError("nonce fixture count authority is invalid")
    data = frozen.read_bytes(maximum_size=MAX_FIXTURE_BYTES)
    lines = data.splitlines(keepends=True)
    if len(lines) != expected_count or b"".join(lines) != data:
        raise RowFormatError("nonce fixture does not have its exact row count")
    values: list[int] = []
    for line in lines:
        match = re.fullmatch(rb"(0|[1-9][0-9]*)\n", line)
        if match is None:
            raise RowFormatError("nonce fixture row is not minimal decimal plus LF")
        values.append(_validate_nonce(int(match.group(1)), "fixture nonce"))
    if len(set(values)) != len(values):
        raise RowFormatError("nonce fixture contains duplicate values")
    frozen.revalidate()
    return tuple(sorted(values))


_CONTROL_HEADER = (
    b"set\tnonce\tcpu_classical\teval_classical\teval_phase\t"
    b"eval_ancilla\tavg_t\tstatus\n"
)
_MINIMAL_DECIMAL = re.compile(rb"0|[1-9][0-9]*\Z")
_AVERAGE_T = re.compile(rb"(0|[1-9][0-9]*)\.[0-9]{3}\Z")


def load_trusted_control_rows(frozen: FrozenFile, *, nonces: tuple[int, ...]) -> bytes:
    """Parse the sealed evaluator TSV into canonical sorted parity rows."""

    if len(nonces) != NONCES_32_COUNT or tuple(sorted(set(nonces))) != nonces:
        raise RowFormatError("trusted control nonce domain is not the exact normalized 32-set")
    data = frozen.read_bytes(maximum_size=MAX_FIXTURE_BYTES)
    if not data.startswith(_CONTROL_HEADER):
        raise RowFormatError("trusted control fixture has a stale header")
    body = data[len(_CONTROL_HEADER) :]
    lines = body.splitlines(keepends=True)
    if len(lines) != NONCES_32_COUNT or b"".join(lines) != body:
        raise RowFormatError("trusted control fixture has a stale row count")
    expected = set(nonces)
    rows: dict[int, int] = {}
    for line in lines:
        if not line.endswith(b"\n") or line.endswith(b"\r\n"):
            raise RowFormatError("trusted control row is not LF-terminated")
        fields = line[:-1].split(b"\t")
        if len(fields) != 8 or fields[0] not in {b"development", b"heldout"}:
            raise RowFormatError("trusted control row has a noncanonical shape")
        if any(_MINIMAL_DECIMAL.fullmatch(field) is None for field in fields[1:6]):
            raise RowFormatError("trusted control row has nonminimal numeric evidence")
        if _AVERAGE_T.fullmatch(fields[6]) is None or fields[7] not in {b"PASS", b"FAIL"}:
            raise RowFormatError("trusted control row has malformed score evidence")
        nonce = _validate_nonce(int(fields[1]), "trusted control nonce")
        cpu_count = int(fields[2])
        if nonce not in expected or nonce in rows or cpu_count != int(fields[3]):
            raise RowFormatError("trusted control row is stale, duplicated, or disagrees")
        if cpu_count > 9024:
            raise RowFormatError("trusted control classical count exceeds 9024")
        rows[nonce] = cpu_count
    if set(rows) != expected:
        raise RowFormatError("trusted control rows do not cover the exact 32-set")
    normalized = b"".join(f"{nonce} {rows[nonce]}\n".encode("ascii") for nonce in nonces)
    if hashlib.sha256(normalized).hexdigest() != CONTROL_ROWS_SHA256:
        raise RowFormatError("trusted control normalized rows do not match Core C authority")
    frozen.revalidate()
    return normalized


@dataclass(frozen=True)
class CaptureResult:
    domain: dict[str, object]
    max_count: int
    row_count: int
    raw_size: int
    raw_sha256: str
    survivor_count: int
    survivors_size: int
    survivors_sha256: str
    receipt_sha256: str
    classification: str

    def document(self) -> dict[str, object]:
        return {
            "domain": self.domain,
            "max_count": self.max_count,
            "row_count": self.row_count,
            "raw": {"size": self.raw_size, "sha256": self.raw_sha256},
            "survivor_count": self.survivor_count,
            "survivors": {
                "size": self.survivors_size,
                "sha256": self.survivors_sha256,
            },
            "capture_receipt_sha256": self.receipt_sha256,
            "classification": self.classification,
        }


def _capture_receipt_document(capture: CaptureResult) -> dict[str, object]:
    return {
        "schema": "q1263-stream-capture-v1",
        "domain": capture.domain,
        "max_count": capture.max_count,
        "row_count": capture.row_count,
        "raw": {"size": capture.raw_size, "sha256": capture.raw_sha256},
        "survivor_count": capture.survivor_count,
        "survivors": {
            "size": capture.survivors_size,
            "sha256": capture.survivors_sha256,
        },
        "classification": capture.classification,
        "is_validator": False,
        "submit": "CLOSED",
    }


def expected_capture_receipt_sha256(capture: CaptureResult) -> str:
    """Recompute the create-new capture receipt digest from sealed fields."""

    return hashlib.sha256(canonical_json(_capture_receipt_document(capture))).hexdigest()


def with_expected_capture_receipt(capture: CaptureResult) -> CaptureResult:
    return replace(capture, receipt_sha256=expected_capture_receipt_sha256(capture))


def _validate_capture_document(
    document: object,
    *,
    expected_domain: Mapping[str, object],
    expected_rows: int,
    expected_max_count: int,
    expected_classification: str,
    expected_raw_size: int | None = None,
    expected_raw_sha256: str | None = None,
) -> CaptureResult:
    exact_keys = {
        "domain",
        "max_count",
        "row_count",
        "raw",
        "survivor_count",
        "survivors",
        "capture_receipt_sha256",
        "classification",
    }
    if type(document) is not dict or set(document) != exact_keys:
        raise ReceiptError("P3 capture evidence has a noncanonical shape")
    raw = document["raw"]
    survivors = document["survivors"]
    try:
        _validate_digest_record(raw, "P3 capture raw rows")
        _validate_digest_record(survivors, "P3 capture survivor rows", allow_empty=True)
    except ReceiptError:
        raise
    survivor_count = document["survivor_count"]
    if (
        document["domain"] != dict(expected_domain)
        or document["max_count"] != expected_max_count
        or document["row_count"] != expected_rows
        or document["classification"] != expected_classification
        or type(survivor_count) is not int
        or not 0 <= survivor_count <= expected_rows
        or not _is_sha256(document["capture_receipt_sha256"])
    ):
        raise ReceiptError("P3 capture domain, count, or classification is stale")
    if survivor_count == 0 and survivors != {
        "size": 0,
        "sha256": hashlib.sha256(b"").hexdigest(),
    }:
        raise ReceiptError("empty P3 survivor capture has nonempty evidence")
    if survivor_count > 0 and survivors["size"] <= 0:
        raise ReceiptError("nonempty P3 survivor capture has empty bytes")
    if survivor_count == expected_rows and survivors != raw:
        raise ReceiptError("all-survivor P3 capture differs from its raw rows")
    if expected_raw_size is not None and raw["size"] != expected_raw_size:
        raise ReceiptError("P3 capture raw size differs from exact authority")
    if expected_raw_sha256 is not None and raw["sha256"] != expected_raw_sha256:
        raise ReceiptError("P3 capture raw digest differs from exact authority")
    capture = CaptureResult(
        domain=dict(document["domain"]),
        max_count=document["max_count"],
        row_count=document["row_count"],
        raw_size=raw["size"],
        raw_sha256=raw["sha256"],
        survivor_count=survivor_count,
        survivors_size=survivors["size"],
        survivors_sha256=survivors["sha256"],
        receipt_sha256=document["capture_receipt_sha256"],
        classification=document["classification"],
    )
    if expected_capture_receipt_sha256(capture) != capture.receipt_sha256:
        raise ReceiptError("P3 capture receipt digest is not derivable from its evidence")
    return capture


def _open_exclusive(
    path: os.PathLike[str] | str, *, dir_fd: int | None = None
) -> int:
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(os.fspath(path), flags, 0o600, dir_fd=dir_fd)
    except OSError as error:
        raise CustodyError(f"create-new output is unavailable: {path}") from error
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
        try:
            try:
                current = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino):
                    os.unlink(path, dir_fd=dir_fd)
                    if dir_fd is not None:
                        os.fsync(dir_fd)
        finally:
            os.close(descriptor)
        raise CustodyError("create-new output did not produce a private single-link regular file")
    return descriptor


def _write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise CustodyError("short write to a create-new output")
        view = view[written:]


def _verify_written_output(
    descriptor: int,
    *,
    initial_signature: tuple[int, ...],
    expected_size: int,
    expected_sha256: str,
) -> None:
    os.fsync(descriptor)
    if _stat_signature(os.fstat(descriptor)) != (
        initial_signature[0],
        initial_signature[1],
        initial_signature[2],
        initial_signature[3],
        expected_size,
    ):
        raise CustodyError("create-new output identity, mode, link count, or size changed")
    size, digest = _hash_fd(descriptor)
    if size != expected_size or digest != expected_sha256:
        raise CustodyError("create-new output changed while it was streamed")
    if _stat_signature(os.fstat(descriptor)) != (
        initial_signature[0],
        initial_signature[1],
        initial_signature[2],
        initial_signature[3],
        expected_size,
    ):
        raise CustodyError("create-new output changed during its final descriptor recheck")


def capture_rows(
    stream: BinaryIO,
    domain: RowDomain,
    *,
    raw_path: os.PathLike[str] | str,
    survivors_path: os.PathLike[str] | str,
    receipt_path: os.PathLike[str] | str,
    max_count: int,
    classification: str,
    output_directory: OutputDirectory | None = None,
) -> CaptureResult:
    """Validate and capture stdout once without reopening mutable handoffs."""

    if type(max_count) is not int or max_count not in {1, 9024}:
        raise RowFormatError("count authority must be 1 for screening or 9024 for parity")
    if type(classification) is not str or _IDENTIFIER.fullmatch(classification) is None:
        raise RowFormatError("capture classification is not a bounded identifier")
    creations: list[_CreateNewOwnership] = []
    try:
        raw_name = os.fspath(raw_path)
        survivors_name = os.fspath(survivors_path)
        receipt_name = os.fspath(receipt_path)
        raw_ownership = (
            output_directory.open_new(raw_name)
            if output_directory is not None
            else _CreateNewOwnership.open(raw_name)
        )
        creations.append(raw_ownership)
        raw_fd = raw_ownership.claim()
        raw_signature = _stat_signature(os.fstat(raw_fd))
        survivors_ownership = (
            output_directory.open_new(survivors_name)
            if output_directory is not None
            else _CreateNewOwnership.open(survivors_name)
        )
        creations.append(survivors_ownership)
        survivors_fd = survivors_ownership.claim()
        survivors_signature = _stat_signature(os.fstat(survivors_fd))
        receipt_ownership = (
            output_directory.open_new(receipt_name)
            if output_directory is not None
            else _CreateNewOwnership.open(receipt_name)
        )
        creations.append(receipt_ownership)
        receipt_fd = receipt_ownership.claim()
        receipt_signature = _stat_signature(os.fstat(receipt_fd))

        raw_digest = hashlib.sha256()
        survivors_digest = hashlib.sha256()
        raw_size = 0
        survivors_size = 0
        survivor_count = 0
        index = 0
        while True:
            line = stream.readline(MAX_ROW_BYTES + 1)
            if line == b"":
                break
            if type(line) is not bytes or len(line) > MAX_ROW_BYTES:
                raise RowFormatError("filter row is non-binary or exceeds its byte bound")
            match = _ROW.fullmatch(line)
            if match is None:
                raise RowFormatError("filter row is not exact '<nonce> <count>\\n'")
            if index >= domain.row_count:
                raise RowFormatError("filter emitted rows beyond the declared domain")
            nonce = int(match.group(1))
            count = int(match.group(2))
            if nonce != domain.expected_nonce(index):
                raise RowFormatError("filter row is gapped, duplicated, reordered, or out of range")
            if count > max_count:
                raise RowFormatError("filter count exceeds its phase authority")
            _write_all(raw_fd, line)
            raw_digest.update(line)
            raw_size += len(line)
            if count:
                _write_all(survivors_fd, line)
                survivors_digest.update(line)
                survivors_size += len(line)
                survivor_count += 1
            index += 1
        if index != domain.row_count:
            raise RowFormatError("filter ended before covering the declared domain")
        _verify_written_output(
            raw_fd,
            initial_signature=raw_signature,
            expected_size=raw_size,
            expected_sha256=raw_digest.hexdigest(),
        )
        _verify_written_output(
            survivors_fd,
            initial_signature=survivors_signature,
            expected_size=survivors_size,
            expected_sha256=survivors_digest.hexdigest(),
        )
        provisional = {
            "schema": "q1263-stream-capture-v1",
            "domain": domain.document(),
            "max_count": max_count,
            "row_count": index,
            "raw": {"size": raw_size, "sha256": raw_digest.hexdigest()},
            "survivor_count": survivor_count,
            "survivors": {"size": survivors_size, "sha256": survivors_digest.hexdigest()},
            "classification": classification,
            "is_validator": False,
            "submit": "CLOSED",
        }
        receipt_bytes = canonical_json(provisional)
        _write_all(receipt_fd, receipt_bytes)
        receipt_sha256 = hashlib.sha256(receipt_bytes).hexdigest()
        _verify_written_output(
            receipt_fd,
            initial_signature=receipt_signature,
            expected_size=len(receipt_bytes),
            expected_sha256=receipt_sha256,
        )
        if output_directory is not None:
            output_directory.retain_publication(
                raw_name,
                raw_fd,
                expected_sha256=raw_digest.hexdigest(),
            )
            output_directory.retain_publication(
                survivors_name,
                survivors_fd,
                expected_sha256=survivors_digest.hexdigest(),
            )
            output_directory.retain_publication(
                receipt_name,
                receipt_fd,
                expected_sha256=receipt_sha256,
            )
            output_directory.sync()
        return CaptureResult(
            domain=domain.document(),
            max_count=max_count,
            row_count=index,
            raw_size=raw_size,
            raw_sha256=raw_digest.hexdigest(),
            survivor_count=survivor_count,
            survivors_size=survivors_size,
            survivors_sha256=survivors_digest.hexdigest(),
            receipt_sha256=receipt_sha256,
            classification=classification,
        )
    finally:
        for ownership in reversed(creations):
            try:
                ownership.close()
            except OSError:
                pass


def write_bytes_new(
    output: OutputDirectory, name: str, data: bytes
) -> tuple[bytes, str]:
    """Publish exact bytes through one retained create-new descriptor."""

    if type(data) is not bytes or not data:
        raise CustodyError("create-new output payload is empty or non-binary")
    ownership = output.open_new(name)
    descriptor = ownership.descriptor
    signature = ownership.signature
    try:
        ownership.claim()
        _write_all(descriptor, data)
        digest = hashlib.sha256(data).hexdigest()
        _verify_written_output(
            descriptor,
            initial_signature=signature,
            expected_size=len(data),
            expected_sha256=digest,
        )
        output.retain_publication(name, descriptor, expected_sha256=digest)
        output.sync()
        return data, digest
    except BaseException:
        previous_mask = _block_shutdown_signals()
        try:
            output.rollback_new(name, descriptor, signature)
        finally:
            _restore_signal_mask(previous_mask)
        raise
    finally:
        ownership.close()


def write_canonical_new(
    output: OutputDirectory, name: str, document: Mapping[str, object]
) -> tuple[bytes, str]:
    """Publish one canonical receipt through its create-new descriptor only."""

    return write_bytes_new(output, name, canonical_json(dict(document)))


def revalidate_terminal_receipt_pair(
    destination: ReceiptDestination,
    output: OutputDirectory,
) -> str:
    """Bind the identity marker bytes to the held terminal receipt inode."""

    marker_name = "receipt.identity"
    destination.revalidate_publication()
    output.revalidate_publications()
    retained = output.published.get(marker_name)
    if (
        retained is None
        or destination.published_signature is None
        or destination.published_sha256 is None
    ):
        raise CustodyError("terminal receipt pair is not retained")
    marker_fd, marker_signature, marker_digest = retained
    receipt_signature = destination.published_signature
    if (
        receipt_signature[2] != 1
        or receipt_signature[3] != 0o600
        or receipt_signature[4] <= 0
        or marker_signature[2] != 1
        or marker_signature[3] != 0o600
    ):
        raise CustodyError("terminal receipt pair mode or link count is invalid")
    identity = f"{receipt_signature[0]}:{receipt_signature[1]}"
    expected_marker = f"{identity}\n".encode("ascii")
    marker_bytes = os.pread(marker_fd, len(expected_marker) + 1, 0)
    if (
        marker_bytes != expected_marker
        or marker_signature[4] != len(expected_marker)
        or marker_digest != hashlib.sha256(expected_marker).hexdigest()
    ):
        raise CustodyError("terminal receipt identity marker is not exact")
    destination.revalidate_publication()
    output.revalidate_publications()
    return identity


def rollback_terminal_receipt_pair(
    destination: ReceiptDestination,
    output: OutputDirectory,
) -> None:
    """Roll back both exact retained names, preserving any replacement inode."""

    previous_mask = _block_shutdown_signals()
    failures: list[BaseException] = []
    try:
        if "receipt.identity" in output.published:
            try:
                output.rollback_publication("receipt.identity")
            except BaseException as error:
                failures.append(error)
        if destination.published_fd is not None:
            try:
                destination.rollback()
            except BaseException as error:
                failures.append(error)
    finally:
        _restore_signal_mask(previous_mask)
    if failures:
        raise CustodyError(
            "terminal receipt pair rollback could not prove exact ownership"
        ) from failures[0]


def publish_terminal_receipt_pair(
    destination: ReceiptDestination,
    output: OutputDirectory,
    payload: bytes,
) -> str:
    """Publish receipt and identity as one rollback-capable transaction."""

    try:
        receipt_identity = destination.publish(payload)
        write_bytes_new(
            output,
            "receipt.identity",
            f"{receipt_identity}\n".encode("ascii"),
        )
        if revalidate_terminal_receipt_pair(destination, output) != receipt_identity:
            raise CustodyError("terminal receipt pair identity changed before commit")
        destination.commit()
        if (
            not destination.committed
            or revalidate_terminal_receipt_pair(destination, output) != receipt_identity
        ):
            raise CustodyError("terminal receipt pair identity changed during commit")
        return receipt_identity
    except BaseException:
        rollback_terminal_receipt_pair(destination, output)
        raise


def close_terminal_receipt_pair(
    destination: ReceiptDestination,
    output: OutputDirectory,
    *,
    signals_already_blocked: bool = False,
) -> None:
    """Release an exact committed pair or roll back every still-owned name."""

    global _TERMINAL_PAIR_RELEASED
    _TERMINAL_PAIR_RELEASED = False
    previous_mask: set[signal.Signals] | None
    if signals_already_blocked:
        pthread_sigmask = getattr(signal, "pthread_sigmask", None)
        if not callable(pthread_sigmask):
            raise CancellationError("runner cannot verify the final-close signal mask")
        current_mask = pthread_sigmask(signal.SIG_BLOCK, set())
        if not set(_SHUTDOWN_SIGNALS).issubset(current_mask):
            raise CancellationError("final close was not entered with shutdown signals blocked")
        previous_mask = None
    else:
        previous_mask = _block_shutdown_signals()
    marker_guard = -1
    receipt_guard = -1
    marker_parent_guard = -1
    receipt_parent_guard = -1
    marker_signature: tuple[int, ...] | None = None
    marker_digest: str | None = None
    receipt_signature: tuple[int, ...] | None = None
    receipt_digest: str | None = None

    retained = output.published.get("receipt.identity")
    marker_fd = retained[0] if retained is not None else -1
    marker_signature = retained[1] if retained is not None else None
    marker_digest = retained[2] if retained is not None else None
    receipt_fd = destination.published_fd
    receipt_signature = destination.published_signature
    receipt_digest = destination.published_sha256

    def guarded_name_is_exact(
        parent_fd: int,
        name: str,
        descriptor: int,
        signature: tuple[int, ...] | None,
        digest: str | None,
    ) -> bool:
        if parent_fd < 0 or descriptor < 0 or signature is None or digest is None:
            return False
        opened = _stat_signature(os.fstat(descriptor))
        try:
            current = _stat_signature(
                os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            )
        except FileNotFoundError:
            return False
        size, current_digest = _hash_fd(descriptor)
        return (
            opened == signature
            and current == signature
            and signature[2] == 1
            and signature[3] == 0o600
            and size == signature[4]
            and current_digest == digest
        )

    def rollback_guarded_names() -> list[BaseException]:
        failures: list[BaseException] = []
        for parent_fd, name, descriptor, signature, digest in (
            (
                marker_parent_guard if marker_parent_guard >= 0 else output.fd,
                "receipt.identity",
                marker_guard if marker_guard >= 0 else marker_fd,
                marker_signature,
                marker_digest,
            ),
            (
                receipt_parent_guard
                if receipt_parent_guard >= 0
                else destination.parent_fd,
                destination.basename,
                receipt_guard if receipt_guard >= 0 else receipt_fd,
                receipt_signature,
                receipt_digest,
            ),
        ):
            try:
                if guarded_name_is_exact(
                    parent_fd,
                    name,
                    descriptor,
                    signature,
                    digest,
                ):
                    os.unlink(name, dir_fd=parent_fd)
                    os.fsync(parent_fd)
            except BaseException as error:
                failures.append(error)
        return failures

    def force_close_handles() -> None:
        if not output.closed:
            for descriptor, _signature, _digest in tuple(output.published.values()):
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            output.published.clear()
            try:
                os.close(output.fd)
            except OSError:
                pass
            output.closed = True
        if not destination.closed:
            if destination.published_fd is not None:
                try:
                    os.close(destination.published_fd)
                except OSError:
                    pass
                destination.published_fd = None
            try:
                os.close(destination.parent_fd)
            except OSError:
                pass
            destination.closed = True

    try:
        if retained is None and receipt_fd is None:
            force_close_handles()
            return

        try:
            if retained is None or receipt_fd is None:
                raise CustodyError("terminal receipt pair is only partially retained")
            marker_guard = os.dup(marker_fd)
            receipt_guard = os.dup(receipt_fd)
            marker_parent_guard = os.dup(output.fd)
            receipt_parent_guard = os.dup(destination.parent_fd)
            for descriptor in (
                marker_guard,
                receipt_guard,
                marker_parent_guard,
                receipt_parent_guard,
            ):
                os.set_inheritable(descriptor, False)

            identity = revalidate_terminal_receipt_pair(destination, output)
            if (
                not destination.committed
                or receipt_signature is None
                or identity != f"{receipt_signature[0]}:{receipt_signature[1]}"
            ):
                raise CustodyError("terminal receipt pair is not committed exactly")

            output.close()
            destination.close()
            if not guarded_name_is_exact(
                marker_parent_guard,
                "receipt.identity",
                marker_guard,
                marker_signature,
                marker_digest,
            ) or not guarded_name_is_exact(
                receipt_parent_guard,
                destination.basename,
                receipt_guard,
                receipt_signature,
                receipt_digest,
            ):
                raise CustodyError("terminal receipt pair drifted during final close")
            _TERMINAL_PAIR_RELEASED = True
        except BaseException as error:
            rollback_failures = rollback_guarded_names()
            force_close_handles()
            if rollback_failures:
                raise CustodyError(
                    "terminal receipt final-close rollback was incomplete"
                ) from rollback_failures[0]
            raise error
    finally:
        force_close_handles()
        for descriptor in (
            receipt_guard,
            marker_guard,
            receipt_parent_guard,
            marker_parent_guard,
        ):
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        if previous_mask is not None:
            _restore_signal_mask(previous_mask)


P3_PROGRESS_PHASES = (
    "ADMISSION_COMPLETE",
    "RUNTIME_QUALIFIED",
    "CONTROL_32_COMPLETE",
    "PARITY_256_COMPLETE",
)


def _p3_progress_receipt(
    *,
    index: int,
    phase: str,
    authority_sha256: str,
    previous_sha256: str,
    evidence: Mapping[str, object],
) -> dict[str, object]:
    return {
        "schema": "q1263-p3-progress-receipt-v1",
        "index": index,
        "phase": phase,
        "authority_sha256": authority_sha256,
        "previous_receipt_sha256": previous_sha256,
        "evidence": json.loads(canonical_json(dict(evidence))),
        "evidence_classification": "discovery_only",
        "submit": "CLOSED",
    }


def build_p3_progress_document(
    authority: Mapping[str, object],
    phase_evidence: Sequence[tuple[str, Mapping[str, object]]],
) -> dict[str, object]:
    """Build the canonical embedded four-link P3 progress chain."""

    if tuple(phase for phase, _evidence in phase_evidence) != P3_PROGRESS_PHASES:
        raise ReceiptError("P3 progress phases are incomplete or out of order")
    authority_sha256 = hashlib.sha256(canonical_json(dict(authority))).hexdigest()
    previous = authority_sha256
    receipts: list[dict[str, object]] = []
    for index, (phase, evidence) in enumerate(phase_evidence):
        document = _p3_progress_receipt(
            index=index,
            phase=phase,
            authority_sha256=authority_sha256,
            previous_sha256=previous,
            evidence=evidence,
        )
        digest = hashlib.sha256(canonical_json(document)).hexdigest()
        receipts.append({"sha256": digest, "document": document})
        previous = digest
    return {
        "schema": "q1263-p3-progress-chain-v2",
        "receipt_count": len(receipts),
        "chain_tail_sha256": previous,
        "receipts": receipts,
    }


def _validate_p3_progress_chain(
    progress: object, *, authority: Mapping[str, object]
) -> list[dict[str, object]]:
    if (
        type(progress) is not dict
        or set(progress) != {"schema", "receipt_count", "chain_tail_sha256", "receipts"}
        or progress.get("schema") != "q1263-p3-progress-chain-v2"
        or progress.get("receipt_count") != len(P3_PROGRESS_PHASES)
        or type(progress.get("receipts")) is not list
        or len(progress["receipts"]) != len(P3_PROGRESS_PHASES)
    ):
        raise ReceiptError("P3 progress evidence is malformed")
    authority_sha256 = hashlib.sha256(canonical_json(dict(authority))).hexdigest()
    previous = authority_sha256
    documents: list[dict[str, object]] = []
    exact_keys = {
        "schema",
        "index",
        "phase",
        "authority_sha256",
        "previous_receipt_sha256",
        "evidence",
        "evidence_classification",
        "submit",
    }
    for index, envelope in enumerate(progress["receipts"]):
        if type(envelope) is not dict or set(envelope) != {"sha256", "document"}:
            raise ReceiptError("P3 progress envelope has a noncanonical shape")
        document = envelope["document"]
        if type(document) is not dict or set(document) != exact_keys:
            raise ReceiptError("P3 progress receipt has a noncanonical shape")
        digest = hashlib.sha256(canonical_json(document)).hexdigest()
        if (
            envelope["sha256"] != digest
            or document["schema"] != "q1263-p3-progress-receipt-v1"
            or document["index"] != index
            or document["phase"] != P3_PROGRESS_PHASES[index]
            or document["authority_sha256"] != authority_sha256
            or document["previous_receipt_sha256"] != previous
            or type(document["evidence"]) is not dict
            or document["evidence_classification"] != "discovery_only"
            or document["submit"] != "CLOSED"
        ):
            raise ReceiptError("P3 progress receipt hash chain is stale or broken")
        documents.append(document)
        previous = digest
    if progress["chain_tail_sha256"] != previous:
        raise ReceiptError("P3 progress chain tail is stale")
    return documents


@dataclass
class P3ProgressWriter:
    output: OutputDirectory
    authority_sha256: str
    previous_sha256: str
    count: int = 0
    receipts: list[dict[str, object]] = field(default_factory=list)

    @classmethod
    def create(
        cls, output: OutputDirectory, authority: Mapping[str, object]
    ) -> "P3ProgressWriter":
        authority_sha256 = hashlib.sha256(canonical_json(dict(authority))).hexdigest()
        return cls(
            output=output,
            authority_sha256=authority_sha256,
            previous_sha256=authority_sha256,
        )

    def append(self, phase: str, evidence: Mapping[str, object]) -> str:
        if self.count >= len(P3_PROGRESS_PHASES) or phase != P3_PROGRESS_PHASES[self.count]:
            raise ReceiptError("P3 progress phase is incomplete or out of order")
        document = _p3_progress_receipt(
            index=self.count,
            phase=phase,
            authority_sha256=self.authority_sha256,
            previous_sha256=self.previous_sha256,
            evidence=evidence,
        )
        _data, digest = write_canonical_new(
            self.output,
            f"p3-progress-{self.count:03d}.json",
            document,
        )
        self.receipts.append({"sha256": digest, "document": document})
        self.previous_sha256 = digest
        self.count += 1
        return digest

    def document(self) -> dict[str, object]:
        if self.count != len(P3_PROGRESS_PHASES) or len(self.receipts) != self.count:
            raise ReceiptError("P3 progress chain is incomplete")
        progress = {
            "schema": "q1263-p3-progress-chain-v2",
            "receipt_count": self.count,
            "chain_tail_sha256": self.previous_sha256,
            "receipts": json.loads(canonical_json(self.receipts)),
        }
        return progress


def require_exact_parity(
    cpu_capture: CaptureResult,
    gpu_capture: CaptureResult,
    *,
    expected_rows: int = P3_PARITY_COUNT,
) -> None:
    if type(expected_rows) is not int or expected_rows <= 0:
        raise AdmissionError("expected parity row count is invalid")
    comparable_cpu = (
        cpu_capture.domain,
        cpu_capture.max_count,
        cpu_capture.row_count,
        cpu_capture.raw_size,
        cpu_capture.raw_sha256,
    )
    comparable_gpu = (
        gpu_capture.domain,
        gpu_capture.max_count,
        gpu_capture.row_count,
        gpu_capture.raw_size,
        gpu_capture.raw_sha256,
    )
    if cpu_capture.row_count != expected_rows or comparable_cpu != comparable_gpu:
        raise AdmissionError("CPU/GPU parity rows are not byte-identical over the exact population")


def validate_gpu_qualification(evidence: object) -> dict[str, object]:
    expected_keys = {"name", "sms", "architecture", "gpu_uuid", "gx", "gy", "selftest"}
    if type(evidence) is not dict or set(evidence) != expected_keys:
        raise AdmissionError("GPU qualification evidence has a noncanonical shape")
    if evidence["name"] != RTX4090_NAME:
        raise AdmissionError("GPU is not the exact NVIDIA GeForce RTX 4090 device")
    if type(evidence["sms"]) is not int or evidence["sms"] != RTX4090_SMS:
        raise AdmissionError("RTX 4090 qualification requires exactly 128 SMs")
    if evidence["architecture"] != RTX4090_ARCH:
        raise AdmissionError("RTX 4090 qualification requires exact sm_89 architecture")
    if type(evidence["gpu_uuid"]) is not str or _GPU_UUID.fullmatch(evidence["gpu_uuid"]) is None:
        raise AdmissionError("GPU qualification has no canonical physical UUID")
    if (evidence["gx"], evidence["gy"], evidence["selftest"]) != ("OK", "OK", "PASS"):
        raise AdmissionError("GPU gx/gy selftest did not pass exactly")
    return evidence


def parse_gpu_selftest(stderr: bytes) -> dict[str, object]:
    """Extract exact hardware/selftest evidence from one verbose CUDA run."""

    if type(stderr) is not bytes or not stderr or len(stderr) > MAX_FIXTURE_BYTES:
        raise AdmissionError("GPU selftest diagnostics are empty or oversized")
    try:
        lines = stderr.decode("utf-8", errors="strict").splitlines()
    except UnicodeDecodeError as error:
        raise AdmissionError("GPU selftest diagnostics are not UTF-8") from error
    device_pattern = re.compile(
        r"device ([0-9]+): (.+), ([1-9][0-9]*) SMs, sm_([0-9]{2})\Z"
    )
    uuid_pattern = re.compile(
        r"device UUID: (GPU-[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
        r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\Z"
    )
    if not stderr.endswith(b"\n") or len(lines) != 20:
        raise AdmissionError("GPU selftest diagnostics have a noncanonical line set")
    if lines[0] != "checkpoint: 12550038 ops, residual_len=72":
        raise AdmissionError("GPU selftest checkpoint diagnostics are stale")
    device_match = device_pattern.fullmatch(lines[1])
    uuid_match = uuid_pattern.fullmatch(lines[2])
    if device_match is None or uuid_match is None:
        raise AdmissionError("GPU selftest did not identify exactly one physical device")
    if re.fullmatch(
        r"comb table: 8160 points built on the host in (0|[1-9][0-9]*)\.[0-9]{2}s",
        lines[3],
    ) is None:
        raise AdmissionError("GPU selftest comb-table diagnostics are noncanonical")
    if tuple(lines[4:8]) != SELFTEST_XOF_LINES:
        raise AdmissionError("GPU selftest XOF KAT diagnostics are stale")
    if tuple(lines[8:18]) != SELFTEST_FIELD_LINES:
        raise AdmissionError("GPU selftest field KAT diagnostics are stale")
    if lines[18:] != ["gx OK", "gy OK"]:
        raise AdmissionError("GPU selftest omitted exact gx/gy success")
    index, name, sms, architecture = device_match.groups()
    if index != "0":
        raise AdmissionError("GPU selftest must bind CUDA device index 0")
    raw_uuid = uuid_match.group(1)
    gpu_uuid = "GPU-" + raw_uuid[4:].lower()
    return validate_gpu_qualification(
        {
            "name": name,
            "sms": int(sms),
            "architecture": f"sm_{architecture}",
            "gpu_uuid": gpu_uuid,
            "gx": "OK",
            "gy": "OK",
            "selftest": "PASS",
        }
    )


def validate_sass_listing(stdout: bytes) -> tuple[str, ...]:
    """Require a nonempty cuobjdump listing containing only sm_89 SASS."""

    if type(stdout) is not bytes or not stdout or len(stdout) > MAX_FIXTURE_BYTES:
        raise AdmissionError("CUDA SASS listing is empty or oversized")
    try:
        text = stdout.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise AdmissionError("CUDA SASS listing is not UTF-8") from error
    architectures = {f"sm_{value}" for value in re.findall(r"sm_([0-9]{2})", text)}
    if architectures != {RTX4090_ARCH}:
        raise AdmissionError("CUDA binary is not bound exclusively to sm_89 SASS")
    return (RTX4090_ARCH,)


@dataclass(frozen=True)
class PhysicalHost:
    provider_instance: str
    gpu_uuid: str
    machine_id_sha256: str
    host_fingerprint_sha256: str

    def __post_init__(self) -> None:
        if (
            type(self.provider_instance) is not str
            or _IDENTIFIER.fullmatch(self.provider_instance) is None
        ):
            raise AdmissionError("provider instance is not a bounded identifier")
        if type(self.gpu_uuid) is not str or _GPU_UUID.fullmatch(self.gpu_uuid) is None:
            raise AdmissionError("physical host GPU UUID is noncanonical")
        for label, value in (
            ("machine-id", self.machine_id_sha256),
            ("host fingerprint", self.host_fingerprint_sha256),
        ):
            if not _is_sha256(value):
                raise AdmissionError(f"physical host {label} digest is noncanonical")

    def document(self) -> dict[str, str]:
        return {
            "provider_instance": self.provider_instance,
            "gpu_uuid": self.gpu_uuid,
            "machine_id_sha256": self.machine_id_sha256,
            "host_fingerprint_sha256": self.host_fingerprint_sha256,
        }

    @classmethod
    def from_document(cls, document: object) -> "PhysicalHost":
        if type(document) is not dict or set(document) != {
            "provider_instance",
            "gpu_uuid",
            "machine_id_sha256",
            "host_fingerprint_sha256",
        }:
            raise ReceiptError("physical host receipt has a noncanonical shape")
        try:
            return cls(**document)
        except (AdmissionError, TypeError) as error:
            raise ReceiptError("physical host receipt is invalid") from error


def require_distinct_physical_host(p3: PhysicalHost, p4: PhysicalHost) -> None:
    for label in (
        "provider_instance",
        "gpu_uuid",
        "machine_id_sha256",
        "host_fingerprint_sha256",
    ):
        if getattr(p3, label) == getattr(p4, label):
            raise AdmissionError(f"P4 is not distinct from P3 on {label}")


def _validate_digest_record(value: object, label: str, *, allow_empty: bool = False) -> None:
    if (
        type(value) is not dict
        or set(value) != {"size", "sha256"}
        or type(value["size"]) is not int
        or value["size"] < (0 if allow_empty else 1)
        or not _is_sha256(value["sha256"])
    ):
        raise ReceiptError(f"{label} digest record is malformed")


def _validate_process_record(value: object, label: str) -> None:
    if type(value) is not dict or set(value) != {"exit_status", "stdout", "stderr"}:
        raise ReceiptError(f"{label} process evidence is malformed")
    if value["exit_status"] != 0:
        raise ReceiptError(f"{label} did not record exact zero exit")
    _validate_digest_record(value["stdout"], f"{label} stdout", allow_empty=True)
    _validate_digest_record(value["stderr"], f"{label} stderr", allow_empty=True)


def _validate_runtime_evidence(runtime: object) -> dict[str, object]:
    if type(runtime) is not dict or set(runtime) != {
        "binaries",
        "install_marker",
        "processes",
        "sass_architectures",
        "invocations",
    }:
        raise ReceiptError("P3 runtime evidence has a noncanonical shape")
    binaries = runtime["binaries"]
    if type(binaries) is not dict or set(binaries) != {
        "cpu",
        "gpu",
        "cuobjdump",
        "launcher",
    }:
        raise ReceiptError("P3 binary identities are malformed")
    for name, identity in binaries.items():
        if (
            type(identity) is not dict
            or set(identity) != {"size", "sha256", "storage", "seals"}
            or identity.get("storage") != "linux_memfd"
            or identity.get("seals") != list(_MEMFD_SEAL_NAMES)
        ):
            raise ReceiptError(f"P3 {name} sealed binary identity is malformed")
        _validate_digest_record(
            {"size": identity["size"], "sha256": identity["sha256"]},
            f"P3 {name} binary",
        )
    marker = runtime["install_marker"]
    if (
        type(marker) is not dict
        or marker.get("basename") != ".pingpong-filter-installing"
        or marker.get("absent") is not True
        or set(marker) != {"basename", "path_sha256", "absent"}
        or not _is_sha256(marker.get("path_sha256"))
    ):
        raise ReceiptError("P3 install-marker evidence is malformed")
    processes = runtime["processes"]
    expected_processes = {
        "cuobjdump_sass",
        "cpu_checkpoint_inspect",
        "cpu_selftest",
        "gpu_checkpoint_inspect",
        "gpu_selftest",
    }
    if type(processes) is not dict or set(processes) != expected_processes:
        raise ReceiptError("P3 process evidence set is malformed")
    for name, evidence in processes.items():
        _validate_process_record(evidence, name)
    if runtime["sass_architectures"] != [RTX4090_ARCH] or runtime["invocations"] != {
        "cpu_control": 1,
        "gpu_control": NONCES_32_COUNT,
        "cpu_parity": 1,
        "gpu_parity": P3_PARITY_COUNT,
    }:
        raise ReceiptError("P3 SASS or process invocation evidence is stale")
    return runtime


def _validate_budget_document(budget: object) -> dict[str, object]:
    if type(budget) is not dict:
        raise ReceiptError("P3 budget receipt is malformed")
    expected_keys = {
        "decision",
        "spent_usd",
        "projected_usd",
        "teardown_reserve_usd",
        "daily_cap_usd",
        "now_epoch",
        "deadline_epoch",
        "estimated_seconds",
        "teardown_reserve_seconds",
        "effective_end_epoch",
        "calendar_timezone",
        "calendar_date",
        "submit",
    }
    if set(budget) != expected_keys:
        raise ReceiptError("P3 budget receipt has a noncanonical shape")
    try:
        expected = admit_p3_budget(
            spent_usd=budget["spent_usd"],
            projected_usd=budget["projected_usd"],
            teardown_reserve_usd=budget["teardown_reserve_usd"],
            daily_cap_usd=budget["daily_cap_usd"],
            now_epoch=budget["now_epoch"],
            deadline_epoch=budget["deadline_epoch"],
            estimated_seconds=budget["estimated_seconds"],
            teardown_reserve_seconds=budget["teardown_reserve_seconds"],
        )
    except AdmissionError as error:
        raise ReceiptError("P3 budget receipt is not admissible") from error
    if budget != expected:
        raise ReceiptError("P3 budget receipt is stale")
    return budget


def _validate_p3_progress_evidence(
    progress: object,
    *,
    authority: Mapping[str, object],
    budget: Mapping[str, object],
    runtime: Mapping[str, object],
    physical_host: PhysicalHost,
    gpu_qualification: Mapping[str, object],
    control_cpu_capture: CaptureResult,
    control_gpu_capture: CaptureResult,
    cpu_capture: CaptureResult,
    gpu_capture: CaptureResult,
) -> dict[str, object]:
    documents = _validate_p3_progress_chain(progress, authority=authority)
    expected_evidence = [
        {"budget": dict(budget)},
        {
            "runtime_sha256": hashlib.sha256(canonical_json(dict(runtime))).hexdigest(),
            "physical_host": physical_host.document(),
            "gpu_qualification": dict(gpu_qualification),
        },
        {
            "cpu_capture_receipt_sha256": control_cpu_capture.receipt_sha256,
            "gpu_capture_receipt_sha256": control_gpu_capture.receipt_sha256,
            "rows_sha256": control_cpu_capture.raw_sha256,
        },
        {
            "cpu_capture_receipt_sha256": cpu_capture.receipt_sha256,
            "gpu_capture_receipt_sha256": gpu_capture.receipt_sha256,
            "rows_sha256": cpu_capture.raw_sha256,
        },
    ]
    if [document["evidence"] for document in documents] != expected_evidence:
        raise ReceiptError("P3 progress chain does not bind the final evidence")
    return dict(progress)


def make_p3_receipt(
    *,
    authority: Mapping[str, object],
    control_cpu_capture: CaptureResult,
    control_gpu_capture: CaptureResult,
    cpu_capture: CaptureResult,
    gpu_capture: CaptureResult,
    gpu_qualification: Mapping[str, object],
    physical_host: PhysicalHost,
    runtime_evidence: Mapping[str, object],
    budget_admission: Mapping[str, object],
    progress: Mapping[str, object],
) -> dict[str, object]:
    _validate_authority_shape(dict(authority))
    control_domain = {
        "kind": "exact_set",
        "count": NONCES_32_COUNT,
        "values_sha256": NONCES_32_NORMALIZED_SHA256,
    }
    if (
        control_cpu_capture.domain != control_domain
        or control_gpu_capture.domain != control_domain
        or control_cpu_capture.classification != "p3_control"
        or control_gpu_capture.classification != "p3_control"
    ):
        raise AdmissionError("P3 control does not cover the sealed normalized 32-set")
    require_exact_parity(
        control_cpu_capture,
        control_gpu_capture,
        expected_rows=NONCES_32_COUNT,
    )
    if (
        control_cpu_capture.raw_sha256 != CONTROL_ROWS_SHA256
        or control_cpu_capture.raw_size != 322
    ):
        raise AdmissionError("P3 32-row control drifted from trusted Core C evidence")
    control_cpu_capture = _validate_capture_document(
        control_cpu_capture.document(),
        expected_domain=control_domain,
        expected_rows=NONCES_32_COUNT,
        expected_max_count=9024,
        expected_classification="p3_control",
        expected_raw_size=322,
        expected_raw_sha256=CONTROL_ROWS_SHA256,
    )
    control_gpu_capture = _validate_capture_document(
        control_gpu_capture.document(),
        expected_domain=control_domain,
        expected_rows=NONCES_32_COUNT,
        expected_max_count=9024,
        expected_classification="p3_control",
        expected_raw_size=322,
        expected_raw_sha256=CONTROL_ROWS_SHA256,
    )

    expected_domain = {
        "kind": "exact_set",
        "count": P3_PARITY_COUNT,
        "values_sha256": P3_NORMALIZED_NONCES_SHA256,
    }
    if cpu_capture.domain != expected_domain or gpu_capture.domain != expected_domain:
        raise AdmissionError("P3 parity does not cover the sealed 256-nonce normalized population")
    if cpu_capture.classification != "p3_parity" or gpu_capture.classification != "p3_parity":
        raise AdmissionError("P3 captures do not have exact p3_parity classification")
    require_exact_parity(cpu_capture, gpu_capture, expected_rows=P3_PARITY_COUNT)
    cpu_capture = _validate_capture_document(
        cpu_capture.document(),
        expected_domain=expected_domain,
        expected_rows=P3_PARITY_COUNT,
        expected_max_count=9024,
        expected_classification="p3_parity",
    )
    gpu_capture = _validate_capture_document(
        gpu_capture.document(),
        expected_domain=expected_domain,
        expected_rows=P3_PARITY_COUNT,
        expected_max_count=9024,
        expected_classification="p3_parity",
    )
    validated_gpu = validate_gpu_qualification(dict(gpu_qualification))
    if validated_gpu["gpu_uuid"] != physical_host.gpu_uuid:
        raise AdmissionError("qualified GPU UUID does not match physical-host custody")
    validated_runtime = _validate_runtime_evidence(dict(runtime_evidence))
    validated_budget = _validate_budget_document(dict(budget_admission))
    progress_document = _validate_p3_progress_evidence(
        progress,
        authority=authority,
        budget=validated_budget,
        runtime=validated_runtime,
        physical_host=physical_host,
        gpu_qualification=validated_gpu,
        control_cpu_capture=control_cpu_capture,
        control_gpu_capture=control_gpu_capture,
        cpu_capture=cpu_capture,
        gpu_capture=gpu_capture,
    )
    return {
        "schema": "q1263-p3-discovery-receipt-v3",
        "terminal": "P3_DEVICE_PARITY_QUALIFIED",
        "authority": json.loads(canonical_json(dict(authority))),
        "runtime": json.loads(canonical_json(dict(validated_runtime))),
        "budget": json.loads(canonical_json(dict(validated_budget))),
        "progress": json.loads(canonical_json(progress_document)),
        "physical_host": physical_host.document(),
        "gpu_qualification": dict(validated_gpu),
        "control": {
            "population": {
                "name": NONCES_32_NAME,
                "count": NONCES_32_COUNT,
                "sha256": NONCES_32_SHA256,
                "normalized_values_sha256": NONCES_32_NORMALIZED_SHA256,
            },
            "trusted_fixture": {
                "name": CONTROL_PARITY_NAME,
                "size": CONTROL_PARITY_SIZE,
                "sha256": CONTROL_PARITY_SHA256,
            },
            "trusted_manifest": {
                "name": CONTROL_MANIFEST_NAME,
                "schema": CONTROL_MANIFEST_SCHEMA,
                "size": CONTROL_MANIFEST_SIZE,
                "sha256": CONTROL_MANIFEST_SHA256,
            },
            "expected_rows": {"size": 322, "sha256": CONTROL_ROWS_SHA256},
            "cpu_capture": control_cpu_capture.document(),
            "gpu_capture": control_gpu_capture.document(),
            "byte_identical_to_trusted": True,
        },
        "parity": {
            "population": {
                "name": P3_NONCES_NAME,
                "count": P3_PARITY_COUNT,
                "sha256": P3_NONCES_SHA256,
                "normalized_values_sha256": P3_NORMALIZED_NONCES_SHA256,
            },
            "cpu_capture": cpu_capture.document(),
            "gpu_capture": gpu_capture.document(),
            "byte_identical": True,
        },
        "decision": "ADMIT_P4",
        "evidence_classification": "discovery_only",
        "is_validator": False,
        "submit": "CLOSED",
    }


def validate_p3_receipt(
    receipt: object, *, expected_authority: Mapping[str, object]
) -> PhysicalHost:
    if type(receipt) is not dict:
        raise ReceiptError("P3 receipt must be an object")
    exact_keys = {
        "schema",
        "terminal",
        "authority",
        "runtime",
        "budget",
        "progress",
        "physical_host",
        "gpu_qualification",
        "control",
        "parity",
        "decision",
        "evidence_classification",
        "is_validator",
        "submit",
    }
    if set(receipt) != exact_keys:
        raise ReceiptError("P3 receipt has a noncanonical shape")
    if (
        receipt["schema"] != "q1263-p3-discovery-receipt-v3"
        or receipt["terminal"] != "P3_DEVICE_PARITY_QUALIFIED"
        or receipt["decision"] != "ADMIT_P4"
        or receipt["evidence_classification"] != "discovery_only"
        or receipt["is_validator"] is not False
        or receipt["submit"] != "CLOSED"
    ):
        raise ReceiptError("P3 receipt attempts to exceed discovery authority")
    validate_authority_document(receipt["authority"], expected_authority=expected_authority)
    physical_host = PhysicalHost.from_document(receipt["physical_host"])
    try:
        validated_gpu = validate_gpu_qualification(receipt["gpu_qualification"])
    except AdmissionError as error:
        raise ReceiptError("P3 GPU qualification is invalid") from error
    if validated_gpu["gpu_uuid"] != physical_host.gpu_uuid:
        raise ReceiptError("P3 GPU UUID and host receipt disagree")
    validated_runtime = _validate_runtime_evidence(receipt["runtime"])
    validated_budget = _validate_budget_document(receipt["budget"])
    control = receipt["control"]
    if type(control) is not dict or set(control) != {
        "population",
        "trusted_fixture",
        "trusted_manifest",
        "expected_rows",
        "cpu_capture",
        "gpu_capture",
        "byte_identical_to_trusted",
    }:
        raise ReceiptError("P3 control evidence is malformed")
    if (
        control["population"]
        != {
            "name": NONCES_32_NAME,
            "count": NONCES_32_COUNT,
            "sha256": NONCES_32_SHA256,
            "normalized_values_sha256": NONCES_32_NORMALIZED_SHA256,
        }
        or control["trusted_fixture"]
        != {
            "name": CONTROL_PARITY_NAME,
            "size": CONTROL_PARITY_SIZE,
            "sha256": CONTROL_PARITY_SHA256,
        }
        or control["trusted_manifest"]
        != {
            "name": CONTROL_MANIFEST_NAME,
            "schema": CONTROL_MANIFEST_SCHEMA,
            "size": CONTROL_MANIFEST_SIZE,
            "sha256": CONTROL_MANIFEST_SHA256,
        }
        or control["expected_rows"] != {"size": 322, "sha256": CONTROL_ROWS_SHA256}
        or control["byte_identical_to_trusted"] is not True
        or control["cpu_capture"] != control["gpu_capture"]
    ):
        raise ReceiptError("P3 32-row control is not an exact trusted match")
    control_domain = {
        "kind": "exact_set",
        "count": NONCES_32_COUNT,
        "values_sha256": NONCES_32_NORMALIZED_SHA256,
    }
    control_cpu_capture = _validate_capture_document(
        control["cpu_capture"],
        expected_domain=control_domain,
        expected_rows=NONCES_32_COUNT,
        expected_max_count=9024,
        expected_classification="p3_control",
        expected_raw_size=322,
        expected_raw_sha256=CONTROL_ROWS_SHA256,
    )
    control_gpu_capture = _validate_capture_document(
        control["gpu_capture"],
        expected_domain=control_domain,
        expected_rows=NONCES_32_COUNT,
        expected_max_count=9024,
        expected_classification="p3_control",
        expected_raw_size=322,
        expected_raw_sha256=CONTROL_ROWS_SHA256,
    )
    parity = receipt["parity"]
    if type(parity) is not dict or set(parity) != {
        "population",
        "cpu_capture",
        "gpu_capture",
        "byte_identical",
    }:
        raise ReceiptError("P3 parity receipt is malformed")
    if (
        parity["population"]
        != {
            "name": P3_NONCES_NAME,
            "count": P3_PARITY_COUNT,
            "sha256": P3_NONCES_SHA256,
            "normalized_values_sha256": P3_NORMALIZED_NONCES_SHA256,
        }
        or parity["byte_identical"] is not True
        or parity["cpu_capture"] != parity["gpu_capture"]
    ):
        raise ReceiptError("P3 CPU/GPU parity is not an exact byte match")
    parity_domain = {
        "kind": "exact_set",
        "count": P3_PARITY_COUNT,
        "values_sha256": P3_NORMALIZED_NONCES_SHA256,
    }
    cpu_capture = _validate_capture_document(
        parity["cpu_capture"],
        expected_domain=parity_domain,
        expected_rows=P3_PARITY_COUNT,
        expected_max_count=9024,
        expected_classification="p3_parity",
    )
    gpu_capture = _validate_capture_document(
        parity["gpu_capture"],
        expected_domain=parity_domain,
        expected_rows=P3_PARITY_COUNT,
        expected_max_count=9024,
        expected_classification="p3_parity",
    )
    _validate_p3_progress_evidence(
        receipt["progress"],
        authority=expected_authority,
        budget=validated_budget,
        runtime=validated_runtime,
        physical_host=physical_host,
        gpu_qualification=validated_gpu,
        control_cpu_capture=control_cpu_capture,
        control_gpu_capture=control_gpu_capture,
        cpu_capture=cpu_capture,
        gpu_capture=gpu_capture,
    )
    return physical_host


@dataclass(frozen=True)
class ReceiptEnvelope:
    document: dict[str, object]
    data: bytes
    sha256: str

    @classmethod
    def from_document(cls, document: Mapping[str, object]) -> "ReceiptEnvelope":
        return cls.from_bytes(canonical_json(dict(document)))

    @classmethod
    def from_bytes(cls, data: bytes) -> "ReceiptEnvelope":
        document = _strict_json(data)
        return cls(document=document, data=data, sha256=hashlib.sha256(data).hexdigest())


def make_p4_p3_binding_attestation(
    *,
    authority: Mapping[str, object],
    p3_envelope: ReceiptEnvelope,
    p4_provider_instance: str,
    p4_host_identity: HostIdentity,
) -> dict[str, object]:
    """Bind validated P3 evidence to a distinct pre-GPU P4 host."""

    if type(p3_envelope) is not ReceiptEnvelope:
        raise ReceiptError("P3 receipt is not held in a canonical envelope")
    canonical_envelope = ReceiptEnvelope.from_bytes(p3_envelope.data)
    if (
        p3_envelope.document != canonical_envelope.document
        or p3_envelope.sha256 != canonical_envelope.sha256
    ):
        raise ReceiptError("P3 receipt envelope does not match its canonical bytes")
    if type(p4_host_identity) is not HostIdentity:
        raise AdmissionError("P4 pre-GPU host identity is not canonical")
    p3_host = validate_p3_receipt(
        canonical_envelope.document,
        expected_authority=authority,
    )
    if (
        type(p4_provider_instance) is not str
        or _IDENTIFIER.fullmatch(p4_provider_instance) is None
    ):
        raise AdmissionError("P4 provider instance is not a bounded opaque identifier")
    for label, p3_value, p4_value in (
        ("provider instance", p3_host.provider_instance, p4_provider_instance),
        ("machine-id", p3_host.machine_id_sha256, p4_host_identity.machine_id_sha256),
        (
            "host fingerprint",
            p3_host.host_fingerprint_sha256,
            p4_host_identity.host_fingerprint_sha256,
        ),
    ):
        if p3_value == p4_value:
            raise AdmissionError(f"P4 pre-GPU host is not distinct from P3 on {label}")
    runtime = canonical_envelope.document["runtime"]
    parity = canonical_envelope.document["parity"]
    return {
        "schema": "q1263-p4-p3-binding-attestation-v1",
        "terminal": "P3_RECEIPT_V3_BOUND",
        "authority_sha256": hashlib.sha256(canonical_json(dict(authority))).hexdigest(),
        "p3_receipt": {
            "size": len(canonical_envelope.data),
            "sha256": canonical_envelope.sha256,
        },
        "p3_physical_host": p3_host.document(),
        "p4_pre_gpu_host": {
            "provider_instance": p4_provider_instance,
            "machine_id_sha256": p4_host_identity.machine_id_sha256,
            "host_fingerprint_sha256": p4_host_identity.host_fingerprint_sha256,
        },
        "p3_binaries": {
            name: {
                "size": runtime["binaries"][name]["size"],
                "sha256": runtime["binaries"][name]["sha256"],
            }
            for name in ("cpu", "gpu")
        },
        "p3_parity": {
            "count": P3_PARITY_COUNT,
            "rows_size": parity["cpu_capture"]["raw"]["size"],
            "cpu_rows_sha256": parity["cpu_capture"]["raw"]["sha256"],
            "gpu_rows_sha256": parity["gpu_capture"]["raw"]["sha256"],
        },
        "decision": "ADMIT_P4_PARITY_ONLY",
        "evidence_classification": "discovery_only",
        "is_validator": False,
        "submit": "CLOSED",
    }


def _validate_p4_pre_gpu_host(document: object) -> dict[str, str]:
    if type(document) is not dict or set(document) != {
        "provider_instance",
        "machine_id_sha256",
        "host_fingerprint_sha256",
    }:
        raise ReceiptError("P4 pre-GPU host has a noncanonical shape")
    provider_instance = document["provider_instance"]
    if (
        type(provider_instance) is not str
        or _IDENTIFIER.fullmatch(provider_instance) is None
    ):
        raise ReceiptError("P4 provider instance is not a bounded opaque identifier")
    _require_sha256(document["machine_id_sha256"], "P4 machine-id SHA-256")
    _require_sha256(
        document["host_fingerprint_sha256"], "P4 host fingerprint SHA-256"
    )
    return {
        "provider_instance": provider_instance,
        "machine_id_sha256": document["machine_id_sha256"],
        "host_fingerprint_sha256": document["host_fingerprint_sha256"],
    }


def validate_p4_p3_binding_attestation(
    attestation: object, *, expected_authority: Mapping[str, object]
) -> dict[str, object]:
    """Fail closed unless a P4 binding attestation has its exact narrow authority."""

    exact_keys = {
        "schema",
        "terminal",
        "authority_sha256",
        "p3_receipt",
        "p3_physical_host",
        "p4_pre_gpu_host",
        "p3_binaries",
        "p3_parity",
        "decision",
        "evidence_classification",
        "is_validator",
        "submit",
    }
    if type(attestation) is not dict or set(attestation) != exact_keys:
        raise ReceiptError("P4/P3 binding attestation has a noncanonical shape")
    if (
        attestation["schema"] != "q1263-p4-p3-binding-attestation-v1"
        or attestation["terminal"] != "P3_RECEIPT_V3_BOUND"
        or attestation["decision"] != "ADMIT_P4_PARITY_ONLY"
        or attestation["evidence_classification"] != "discovery_only"
        or attestation["is_validator"] is not False
        or attestation["submit"] != "CLOSED"
    ):
        raise ReceiptError("P4/P3 binding attestation attempts to exceed discovery authority")
    authority = dict(expected_authority)
    validate_authority_document(authority, expected_authority=authority)
    expected_authority_sha256 = hashlib.sha256(canonical_json(authority)).hexdigest()
    if attestation["authority_sha256"] != expected_authority_sha256:
        raise ReceiptError("P4/P3 binding attestation authority is stale")
    _validate_digest_record(attestation["p3_receipt"], "P3 receipt")
    p3_host = PhysicalHost.from_document(attestation["p3_physical_host"])
    if attestation["p3_physical_host"] != p3_host.document():
        raise ReceiptError("P3 physical host is noncanonical")
    p4_host = _validate_p4_pre_gpu_host(attestation["p4_pre_gpu_host"])
    for label, p3_value, p4_value in (
        ("provider instance", p3_host.provider_instance, p4_host["provider_instance"]),
        ("machine-id", p3_host.machine_id_sha256, p4_host["machine_id_sha256"]),
        (
            "host fingerprint",
            p3_host.host_fingerprint_sha256,
            p4_host["host_fingerprint_sha256"],
        ),
    ):
        if p3_value == p4_value:
            raise ReceiptError(f"P4 pre-GPU host is not distinct from P3 on {label}")
    binaries = attestation["p3_binaries"]
    if type(binaries) is not dict or set(binaries) != {"cpu", "gpu"}:
        raise ReceiptError("P3 binary attestations have a noncanonical shape")
    for name in ("cpu", "gpu"):
        _validate_digest_record(binaries[name], f"P3 {name} binary")
    parity = attestation["p3_parity"]
    if type(parity) is not dict or set(parity) != {
        "count",
        "rows_size",
        "cpu_rows_sha256",
        "gpu_rows_sha256",
    }:
        raise ReceiptError("P3 parity attestation has a noncanonical shape")
    if type(parity["count"]) is not int or parity["count"] != P3_PARITY_COUNT:
        raise ReceiptError("P3 parity count is stale")
    _validate_digest_record(
        {"size": parity["rows_size"], "sha256": parity["cpu_rows_sha256"]},
        "P3 CPU parity rows",
    )
    _require_sha256(parity["gpu_rows_sha256"], "P3 GPU parity rows SHA-256")
    if parity["cpu_rows_sha256"] != parity["gpu_rows_sha256"]:
        raise ReceiptError("P3 parity attestation rows are not byte-identical")
    return attestation


def load_receipt(frozen: FrozenFile) -> ReceiptEnvelope:
    data = frozen.read_bytes(maximum_size=1024 * 1024)
    envelope = ReceiptEnvelope.from_bytes(data)
    frozen.revalidate()
    return envelope


def consume_p3_for_p4(
    *,
    authority: Mapping[str, object],
    p3_receipt_path: os.PathLike[str] | str,
    p3_receipt_sha256: str,
    p3_receipt_size: int,
    p4_provider_instance: str,
) -> dict[str, object]:
    """Read and bind one controller-predeclared P3 v3 receipt for local P4."""

    if type(p3_receipt_size) is not int or p3_receipt_size <= 0:
        raise AdmissionError("P3 receipt size must be a positive integer")
    with FrozenFile.open(
        p3_receipt_path,
        expected_sha256=p3_receipt_sha256,
        expected_size=p3_receipt_size,
    ) as frozen:
        envelope = load_receipt(frozen)
        attestation = make_p4_p3_binding_attestation(
            authority=authority,
            p3_envelope=envelope,
            p4_provider_instance=p4_provider_instance,
            p4_host_identity=capture_host_identity("/etc/machine-id"),
        )
        frozen.revalidate()
    return validate_p4_p3_binding_attestation(
        attestation,
        expected_authority=authority,
    )


def _frozen_identity(frozen: FrozenFile) -> dict[str, object]:
    frozen.revalidate()
    if not frozen.is_sealed_memfd or frozen.required_seals != _required_memfd_seals():
        raise CustodyError("runtime identity is not backed by the exact sealed memfd contract")
    return {
        "size": frozen.expected_size,
        "sha256": frozen.expected_sha256,
        "storage": "linux_memfd",
        "seals": list(_MEMFD_SEAL_NAMES),
    }


def _capture_p3_rows(
    output: OutputDirectory,
    *,
    prefix: str,
    payload: bytes,
    domain: ExactSetDomain,
    classification: str,
) -> CaptureResult:
    result = capture_rows(
        io.BytesIO(payload),
        domain,
        raw_path=f"{prefix}.raw",
        survivors_path=f"{prefix}.survivors",
        receipt_path=f"{prefix}.capture.json",
        max_count=9024,
        classification=classification,
        output_directory=output,
    )
    output.sync()
    return result


def _require_empty_diagnostics(evidence: ProcessEvidence, label: str) -> None:
    if evidence.stderr:
        raise AdmissionError(f"{label} emitted unexpected stderr")


def _preflight_p3_outputs(output: OutputDirectory) -> None:
    names = [f"p3-progress-{index:03d}.json" for index in range(4)]
    for prefix in (
        "p3-control-cpu",
        "p3-control-gpu",
        "p3-parity-cpu",
        "p3-parity-gpu",
    ):
        names.extend((f"{prefix}.raw", f"{prefix}.survivors", f"{prefix}.capture.json"))
    names.extend(("p3-final.json", "receipt.identity"))
    for name in names:
        if output.exists(name):
            raise CustodyError(f"preexisting P3 output is forbidden: {name}")


def run_p3_lifecycle(
    *,
    authority: Mapping[str, object],
    custody: P3Custody,
    install_marker: os.PathLike[str] | str,
    output_directory: os.PathLike[str] | str,
    provider_instance: str,
    machine_id_path: os.PathLike[str] | str,
    environment: Mapping[str, str],
    spent_usd: object,
    projected_usd: object,
    teardown_reserve_usd: object,
    daily_cap_usd: object,
    deadline_epoch: float,
    estimated_seconds: float,
    teardown_reserve_seconds: float,
    jobs: int,
    clock: Callable[[], float] = time.time,
    monotonic_clock: Callable[[], float] = time.monotonic,
    hostname_getter: Callable[[], str] = lambda: os.uname().nodename,
    popen_factory: Callable[..., Any] = subprocess.Popen,
) -> ReceiptEnvelope:
    """Execute the complete discovery-only P3 qualification lifecycle."""

    if not sys.platform.startswith("linux"):
        raise AdmissionError("P3 lifecycle is Linux-only")
    _validate_authority_shape(dict(authority))
    _validate_clean_environment(environment)
    if type(jobs) is not int or not 1 <= jobs <= 256:
        raise AdmissionError("P3 CPU jobs must be an integer in 1..256")
    if _is_linux_kernel():
        custody.require_kernel_seals()
    else:
        # Portable unit tests exercise the lifecycle with synthetic processes;
        # the real CLI is Linux-only and always takes the sealed branch above.
        custody.revalidate()
    marker = InstallMarkerCustody.open(install_marker)
    output: OutputDirectory | None = None
    launcher: FrozenFile | None = None
    try:
        host_identity = capture_host_identity(
            machine_id_path,
            hostname_getter=hostname_getter,
        )
        now_epoch = clock()
        budget = admit_p3_budget(
            spent_usd=spent_usd,
            projected_usd=projected_usd,
            teardown_reserve_usd=teardown_reserve_usd,
            daily_cap_usd=daily_cap_usd,
            now_epoch=now_epoch,
            deadline_epoch=deadline_epoch,
            estimated_seconds=estimated_seconds,
            teardown_reserve_seconds=teardown_reserve_seconds,
        )
        monotonic_now = monotonic_clock()
        if not math.isfinite(monotonic_now):
            raise AdmissionError("P3 monotonic admission clock is not finite")
        runtime_deadline = (
            monotonic_now + float(estimated_seconds) + float(teardown_reserve_seconds)
        )
        control_nonces = load_nonce_population(
            custody.control_nonces,
            expected_count=NONCES_32_COUNT,
        )
        p3_nonces = load_nonce_population(
            custody.p3_nonces,
            expected_count=P3_PARITY_COUNT,
        )
        if hashlib.sha256(
            b"".join(f"{nonce}\n".encode("ascii") for nonce in control_nonces)
        ).hexdigest() != NONCES_32_NORMALIZED_SHA256:
            raise AdmissionError("normalized 32-nonce population is stale")
        if hashlib.sha256(
            b"".join(f"{nonce}\n".encode("ascii") for nonce in p3_nonces)
        ).hexdigest() != P3_NORMALIZED_NONCES_SHA256:
            raise AdmissionError("normalized 256-nonce population is stale")
        trusted_control = load_trusted_control_rows(
            custody.control_parity,
            nonces=control_nonces,
        )
        if not set(control_nonces).issubset(p3_nonces):
            raise AdmissionError("P3 256-set does not contain the complete 32-row control")
        marker.revalidate()
        custody.revalidate()
        output = OutputDirectory.open(output_directory)
        _preflight_p3_outputs(output)
        launcher = _hold_launcher_interpreter()
        progress = P3ProgressWriter.create(output, authority)
        progress.append("ADMISSION_COMPLETE", {"budget": budget})

        sass = run_fd_process(
            custody.cuobjdump,
            ["cuobjdump", "--list-elf", custody.gpu_binary.proc_path],
            inputs=(custody.gpu_binary,),
            environment=environment,
            deadline_epoch=runtime_deadline,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=monotonic_clock,
            label="cuobjdump SASS inspection",
            launcher=launcher,
            popen_factory=popen_factory,
        )
        _require_empty_diagnostics(sass, "cuobjdump SASS inspection")
        sass_architectures = validate_sass_listing(sass.stdout)

        marker.revalidate()
        cpu_inspect = run_fd_process(
            custody.cpu_binary,
            [
                "pingpong_filter",
                "--install-marker",
                marker.path,
                "--ops-bin",
                custody.ops.proc_path,
                "--inspect-checkpoint",
                custody.checkpoint.proc_path,
            ],
            inputs=(custody.ops, custody.checkpoint),
            environment=environment,
            deadline_epoch=runtime_deadline,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=monotonic_clock,
            label="CPU checkpoint inspection",
            launcher=launcher,
            popen_factory=popen_factory,
        )
        marker.revalidate()
        _require_empty_diagnostics(cpu_inspect, "CPU checkpoint inspection")
        validate_checkpoint_inspection(cpu_inspect.stdout)

        marker.revalidate()
        cpu_selftest = run_fd_process(
            custody.cpu_binary,
            [
                "pingpong_filter",
                "--install-marker",
                marker.path,
                "--ops-bin",
                custody.ops.proc_path,
                "--selftest",
            ],
            inputs=(custody.ops,),
            environment=environment,
            deadline_epoch=runtime_deadline,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=monotonic_clock,
            label="CPU selftest",
            launcher=launcher,
            popen_factory=popen_factory,
        )
        marker.revalidate()
        validate_cpu_selftest(cpu_selftest.stdout, cpu_selftest.stderr)

        gpu_inspect = run_fd_process(
            custody.gpu_binary,
            ["pingpong_gpu", "--inspect-checkpoint", custody.checkpoint.proc_path],
            inputs=(custody.checkpoint,),
            environment=environment,
            deadline_epoch=runtime_deadline,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=monotonic_clock,
            label="GPU checkpoint inspection",
            launcher=launcher,
            popen_factory=popen_factory,
        )
        _require_empty_diagnostics(gpu_inspect, "GPU checkpoint inspection")
        validate_checkpoint_inspection(gpu_inspect.stdout)

        gpu_selftest = run_fd_process(
            custody.gpu_binary,
            [
                "pingpong_gpu",
                "--checkpoint",
                custody.checkpoint.proc_path,
                "--selftest",
                "--verbose",
            ],
            inputs=(custody.checkpoint,),
            environment=environment,
            deadline_epoch=runtime_deadline,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=monotonic_clock,
            label="GPU selftest",
            launcher=launcher,
            popen_factory=popen_factory,
        )
        if gpu_selftest.stdout:
            raise AdmissionError("GPU selftest emitted unexpected stdout")
        gpu_qualification = parse_gpu_selftest(gpu_selftest.stderr)
        physical_host = PhysicalHost(
            provider_instance=provider_instance,
            gpu_uuid=str(gpu_qualification["gpu_uuid"]),
            machine_id_sha256=host_identity.machine_id_sha256,
            host_fingerprint_sha256=host_identity.host_fingerprint_sha256,
        )
        runtime_evidence = {
            "binaries": {
                "cpu": _frozen_identity(custody.cpu_binary),
                "gpu": _frozen_identity(custody.gpu_binary),
                "cuobjdump": _frozen_identity(custody.cuobjdump),
                "launcher": _frozen_identity(launcher),
            },
            "install_marker": marker.document(),
            "processes": {
                "cuobjdump_sass": sass.document(),
                "cpu_checkpoint_inspect": cpu_inspect.document(),
                "cpu_selftest": cpu_selftest.document(),
                "gpu_checkpoint_inspect": gpu_inspect.document(),
                "gpu_selftest": gpu_selftest.document(),
            },
            "sass_architectures": list(sass_architectures),
            "invocations": {
                "cpu_control": 1,
                "gpu_control": NONCES_32_COUNT,
                "cpu_parity": 1,
                "gpu_parity": P3_PARITY_COUNT,
            },
        }
        _validate_runtime_evidence(runtime_evidence)
        progress.append(
            "RUNTIME_QUALIFIED",
            {
                "runtime_sha256": hashlib.sha256(
                    canonical_json(runtime_evidence)
                ).hexdigest(),
                "physical_host": physical_host.document(),
                "gpu_qualification": gpu_qualification,
            },
        )

        marker.revalidate()
        cpu_control_process = run_fd_process(
            custody.cpu_binary,
            [
                "pingpong_filter",
                "--install-marker",
                marker.path,
                "--ops-bin",
                custody.ops.proc_path,
                "--nonces",
                custody.control_nonces.proc_path,
                "--jobs",
                str(jobs),
            ],
            inputs=(custody.ops, custody.control_nonces),
            environment=environment,
            deadline_epoch=runtime_deadline,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=monotonic_clock,
            label="CPU 32-row control",
            launcher=launcher,
            popen_factory=popen_factory,
        )
        marker.revalidate()
        _require_empty_diagnostics(cpu_control_process, "CPU 32-row control")
        control_domain = ExactSetDomain(control_nonces)
        control_cpu_capture = _capture_p3_rows(
            output,
            prefix="p3-control-cpu",
            payload=cpu_control_process.stdout,
            domain=control_domain,
            classification="p3_control",
        )
        gpu_control_rows = run_gpu_population(
            gpu_binary=custody.gpu_binary,
            checkpoint=custody.checkpoint,
            nonces=control_nonces,
            environment=environment,
            deadline_epoch=runtime_deadline,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=monotonic_clock,
            label="GPU 32-row control",
            popen_factory=popen_factory,
            launcher=launcher,
        )
        control_gpu_capture = _capture_p3_rows(
            output,
            prefix="p3-control-gpu",
            payload=gpu_control_rows,
            domain=control_domain,
            classification="p3_control",
        )
        require_exact_parity(
            control_cpu_capture,
            control_gpu_capture,
            expected_rows=NONCES_32_COUNT,
        )
        if (
            control_cpu_capture.raw_size != len(trusted_control)
            or control_cpu_capture.raw_sha256 != hashlib.sha256(trusted_control).hexdigest()
        ):
            raise AdmissionError("CPU/GPU 32-row control differs from trusted Core C evidence")
        progress.append(
            "CONTROL_32_COMPLETE",
            {
                "cpu_capture_receipt_sha256": control_cpu_capture.receipt_sha256,
                "gpu_capture_receipt_sha256": control_gpu_capture.receipt_sha256,
                "rows_sha256": control_cpu_capture.raw_sha256,
            },
        )

        marker.revalidate()
        cpu_parity_process = run_fd_process(
            custody.cpu_binary,
            [
                "pingpong_filter",
                "--install-marker",
                marker.path,
                "--ops-bin",
                custody.ops.proc_path,
                "--nonces",
                custody.p3_nonces.proc_path,
                "--jobs",
                str(jobs),
            ],
            inputs=(custody.ops, custody.p3_nonces),
            environment=environment,
            deadline_epoch=runtime_deadline,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=monotonic_clock,
            label="CPU 256-row parity",
            launcher=launcher,
            popen_factory=popen_factory,
        )
        marker.revalidate()
        _require_empty_diagnostics(cpu_parity_process, "CPU 256-row parity")
        parity_domain = ExactSetDomain(p3_nonces)
        cpu_capture = _capture_p3_rows(
            output,
            prefix="p3-parity-cpu",
            payload=cpu_parity_process.stdout,
            domain=parity_domain,
            classification="p3_parity",
        )
        gpu_parity_rows = run_gpu_population(
            gpu_binary=custody.gpu_binary,
            checkpoint=custody.checkpoint,
            nonces=p3_nonces,
            environment=environment,
            deadline_epoch=runtime_deadline,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=monotonic_clock,
            label="GPU 256-row parity",
            popen_factory=popen_factory,
            launcher=launcher,
        )
        gpu_capture = _capture_p3_rows(
            output,
            prefix="p3-parity-gpu",
            payload=gpu_parity_rows,
            domain=parity_domain,
            classification="p3_parity",
        )
        require_exact_parity(cpu_capture, gpu_capture, expected_rows=P3_PARITY_COUNT)
        progress.append(
            "PARITY_256_COMPLETE",
            {
                "cpu_capture_receipt_sha256": cpu_capture.receipt_sha256,
                "gpu_capture_receipt_sha256": gpu_capture.receipt_sha256,
                "rows_sha256": cpu_capture.raw_sha256,
            },
        )

        _remaining_runtime(
            deadline_epoch=runtime_deadline,
            teardown_reserve_seconds=teardown_reserve_seconds,
            clock=monotonic_clock,
        )
        if capture_host_identity(
            machine_id_path,
            hostname_getter=hostname_getter,
        ) != host_identity:
            raise AdmissionError("P3 physical-host identity drifted during qualification")
        marker.revalidate()
        custody.revalidate()
        output.revalidate_publications()
        receipt = make_p3_receipt(
            authority=authority,
            control_cpu_capture=control_cpu_capture,
            control_gpu_capture=control_gpu_capture,
            cpu_capture=cpu_capture,
            gpu_capture=gpu_capture,
            gpu_qualification=gpu_qualification,
            physical_host=physical_host,
            runtime_evidence=runtime_evidence,
            budget_admission=budget,
            progress=progress.document(),
        )
        validate_p3_receipt(receipt, expected_authority=authority)
        data, digest = write_canonical_new(output, "p3-final.json", receipt)
        envelope = ReceiptEnvelope.from_bytes(data)
        if envelope.sha256 != digest:
            raise ReceiptError("P3 final receipt digest changed during publication")
        output.revalidate_publications()
    finally:
        if launcher is not None:
            launcher.close()
        if output is not None:
            output.close()
        marker.close()
    finalization_epoch = monotonic_clock()
    if (
        isinstance(finalization_epoch, bool)
        or not isinstance(finalization_epoch, (int, float))
        or not math.isfinite(finalization_epoch)
    ):
        raise AdmissionError("P3 finalization clock is not finite")
    if finalization_epoch >= runtime_deadline:
        raise AdmissionError("P3 finalization exceeded the hard monotonic deadline")
    return envelope


def make_p4_qualification_receipt(
    *,
    authority: Mapping[str, object],
    p3_receipt_file: FrozenFile,
    cpu_capture: CaptureResult,
    gpu_capture: CaptureResult,
    gpu_qualification: Mapping[str, object],
    physical_host: PhysicalHost,
) -> dict[str, object]:
    """Revalidate held-FD P3 evidence and seal fresh parity on a distinct host."""

    _validate_authority_shape(dict(authority))
    p3_envelope = load_receipt(p3_receipt_file)
    p3_host = validate_p3_receipt(
        p3_envelope.document,
        expected_authority=authority,
    )
    require_distinct_physical_host(p3_host, physical_host)
    expected_domain = {
        "kind": "exact_set",
        "count": P3_PARITY_COUNT,
        "values_sha256": P3_NORMALIZED_NONCES_SHA256,
    }
    if cpu_capture.domain != expected_domain or gpu_capture.domain != expected_domain:
        raise AdmissionError("P4 parity does not repeat the sealed 256-nonce population")
    if cpu_capture.classification != "p4_parity" or gpu_capture.classification != "p4_parity":
        raise AdmissionError("P4 captures do not have exact p4_parity classification")
    require_exact_parity(cpu_capture, gpu_capture, expected_rows=P3_PARITY_COUNT)
    cpu_capture = _validate_capture_document(
        cpu_capture.document(),
        expected_domain=expected_domain,
        expected_rows=P3_PARITY_COUNT,
        expected_max_count=9024,
        expected_classification="p4_parity",
    )
    gpu_capture = _validate_capture_document(
        gpu_capture.document(),
        expected_domain=expected_domain,
        expected_rows=P3_PARITY_COUNT,
        expected_max_count=9024,
        expected_classification="p4_parity",
    )
    validated_gpu = validate_gpu_qualification(dict(gpu_qualification))
    if validated_gpu["gpu_uuid"] != physical_host.gpu_uuid:
        raise AdmissionError("P4 qualified GPU UUID does not match physical-host custody")
    p3_receipt_file.revalidate()
    return {
        "schema": "q1263-p4-qualification-receipt-v1",
        "terminal": "P4_DISTINCT_HOST_PARITY_QUALIFIED",
        "authority": json.loads(canonical_json(dict(authority))),
        "p3_receipt_sha256": p3_envelope.sha256,
        "physical_host": physical_host.document(),
        "gpu_qualification": dict(validated_gpu),
        "parity": {
            "population": {
                "name": P3_NONCES_NAME,
                "count": P3_PARITY_COUNT,
                "sha256": P3_NONCES_SHA256,
                "normalized_values_sha256": P3_NORMALIZED_NONCES_SHA256,
            },
            "cpu_rows": {"size": cpu_capture.raw_size, "sha256": cpu_capture.raw_sha256},
            "gpu_rows": {"size": gpu_capture.raw_size, "sha256": gpu_capture.raw_sha256},
            "cpu_capture_receipt_sha256": cpu_capture.receipt_sha256,
            "gpu_capture_receipt_sha256": gpu_capture.receipt_sha256,
            "byte_identical": True,
        },
        "decision": "ADMIT_FIXED_P4_SCREEN",
        "evidence_classification": "discovery_only",
        "is_validator": False,
        "submit": "CLOSED",
    }


def make_p4_chunk_receipt(
    *,
    authority: Mapping[str, object],
    p3_receipt_sha256: str,
    p4_qualification_receipt_sha256: str,
    index: int,
    start: int,
    stop: int,
    previous_receipt_sha256: str,
    capture: CaptureResult,
    physical_host: PhysicalHost,
    p3_host: PhysicalHost,
) -> dict[str, object]:
    _validate_authority_shape(dict(authority))
    _require_sha256(p3_receipt_sha256, "P3 receipt SHA-256")
    _require_sha256(p4_qualification_receipt_sha256, "P4 qualification receipt SHA-256")
    _require_sha256(previous_receipt_sha256, "previous receipt SHA-256")
    require_distinct_physical_host(p3_host, physical_host)
    if type(index) is not int or index < 0:
        raise ReceiptError("P4 chunk index is invalid")
    if (
        type(start) is not int
        or type(stop) is not int
        or not P4_START <= start < stop <= P4_STOP
    ):
        raise ReceiptError("P4 chunk lies outside the fixed half-open range")
    if capture.domain != ContiguousDomain(start, stop).document():
        raise ReceiptError("P4 capture domain does not match its chunk")
    if capture.max_count != 1 or capture.row_count != stop - start:
        raise ReceiptError("P4 capture is not an exact screening result")
    if capture.classification != "p4_screen":
        raise ReceiptError("P4 capture classification is not exact p4_screen")
    capture = _validate_capture_document(
        capture.document(),
        expected_domain=ContiguousDomain(start, stop).document(),
        expected_rows=stop - start,
        expected_max_count=1,
        expected_classification="p4_screen",
    )
    return {
        "schema": "q1263-p4-chunk-receipt-v1",
        "terminal": "P4_CHUNK_SCREEN_COMPLETE",
        "authority": json.loads(canonical_json(dict(authority))),
        "p3_receipt_sha256": p3_receipt_sha256,
        "p4_qualification_receipt_sha256": p4_qualification_receipt_sha256,
        "index": index,
        "half_open_range": {"start": start, "stop": stop},
        "capture": capture.document(),
        "previous_receipt_sha256": previous_receipt_sha256,
        "physical_host": physical_host.document(),
        "screen_is_validator": False,
        "submit": "CLOSED",
    }


def validate_p4_chunk_chain(
    envelopes: Sequence[ReceiptEnvelope],
    *,
    authority: Mapping[str, object],
    p3_receipt_sha256: str,
    p4_qualification_receipt_sha256: str,
    p3_host: PhysicalHost,
    expected_tail_sha256: str | None = None,
    expected_stop: int | None = None,
) -> str:
    _validate_authority_shape(dict(authority))
    _require_sha256(p3_receipt_sha256, "P3 receipt SHA-256")
    _require_sha256(p4_qualification_receipt_sha256, "P4 qualification receipt SHA-256")
    if not envelopes:
        raise ReceiptError("P4 chunk chain is empty")
    cursor = P4_START
    previous = p4_qualification_receipt_sha256
    p4_host: PhysicalHost | None = None
    for expected_index, envelope in enumerate(envelopes):
        if hashlib.sha256(envelope.data).hexdigest() != envelope.sha256:
            raise ReceiptError("P4 chunk envelope digest is tampered")
        if _strict_json(envelope.data) != envelope.document:
            raise ReceiptError("P4 chunk envelope document does not match its bytes")
        receipt = envelope.document
        exact_keys = {
            "schema",
            "terminal",
            "authority",
            "p3_receipt_sha256",
            "p4_qualification_receipt_sha256",
            "index",
            "half_open_range",
            "capture",
            "previous_receipt_sha256",
            "physical_host",
            "screen_is_validator",
            "submit",
        }
        if set(receipt) != exact_keys:
            raise ReceiptError("P4 chunk receipt has a noncanonical shape")
        if (
            receipt["schema"] != "q1263-p4-chunk-receipt-v1"
            or receipt["terminal"] != "P4_CHUNK_SCREEN_COMPLETE"
            or receipt["p3_receipt_sha256"] != p3_receipt_sha256
            or receipt["p4_qualification_receipt_sha256"]
            != p4_qualification_receipt_sha256
            or receipt["index"] != expected_index
            or receipt["previous_receipt_sha256"] != previous
            or receipt["screen_is_validator"] is not False
            or receipt["submit"] != "CLOSED"
        ):
            raise ReceiptError("P4 chunk receipt is orphaned or exceeds discovery authority")
        validate_authority_document(receipt["authority"], expected_authority=authority)
        range_document = receipt["half_open_range"]
        if type(range_document) is not dict or set(range_document) != {"start", "stop"}:
            raise ReceiptError("P4 chunk range is malformed")
        start = range_document["start"]
        stop = range_document["stop"]
        if (
            type(start) is not int
            or type(stop) is not int
            or start != cursor
            or not start < stop <= P4_STOP
        ):
            raise ReceiptError("P4 chunk chain is gapped, overlapping, or out of range")
        capture = receipt["capture"]
        if type(capture) is not dict or set(capture) != {
            "domain",
            "max_count",
            "row_count",
            "raw",
            "survivor_count",
            "survivors",
            "capture_receipt_sha256",
            "classification",
        }:
            raise ReceiptError("P4 chunk capture has a noncanonical shape")
        if capture.get("domain") != ContiguousDomain(start, stop).document():
            raise ReceiptError("P4 chunk capture has a stale domain")
        if capture.get("max_count") != 1 or capture.get("row_count") != stop - start:
            raise ReceiptError("P4 chunk capture does not cover its exact domain")
        for digest_path in (capture.get("raw"), capture.get("survivors")):
            if (
                type(digest_path) is not dict
                or set(digest_path) != {"size", "sha256"}
                or type(digest_path["size"]) is not int
                or digest_path["size"] < 0
                or not _is_sha256(digest_path["sha256"])
            ):
                raise ReceiptError("P4 chunk capture digest is malformed")
        if (
            type(capture.get("survivor_count")) is not int
            or not 0 <= capture["survivor_count"] <= stop - start
            or capture.get("classification") != "p4_screen"
            or not _is_sha256(capture.get("capture_receipt_sha256"))
        ):
            raise ReceiptError("P4 survivor capture is malformed")
        _validate_capture_document(
            capture,
            expected_domain=ContiguousDomain(start, stop).document(),
            expected_rows=stop - start,
            expected_max_count=1,
            expected_classification="p4_screen",
        )
        current_host = PhysicalHost.from_document(receipt["physical_host"])
        try:
            require_distinct_physical_host(p3_host, current_host)
        except AdmissionError as error:
            raise ReceiptError("P4 chunk reused the P3 physical host") from error
        if p4_host is None:
            p4_host = current_host
        elif current_host != p4_host:
            raise ReceiptError("P4 physical host changed inside one chunk chain")
        cursor = stop
        previous = envelope.sha256
    if expected_stop is not None and cursor != expected_stop:
        raise ReceiptError("P4 chunk chain did not reach the expected stop")
    if expected_tail_sha256 is not None:
        _require_sha256(expected_tail_sha256, "expected P4 chain tail")
        if previous != expected_tail_sha256:
            raise ReceiptError("P4 chain tail digest does not match external custody")
    return previous


def make_p4_final_receipt(
    *,
    authority: Mapping[str, object],
    p3_receipt_sha256: str,
    p4_qualification_receipt_sha256: str,
    envelopes: Sequence[ReceiptEnvelope],
    p3_host: PhysicalHost,
) -> dict[str, object]:
    _validate_authority_shape(dict(authority))
    _require_sha256(p3_receipt_sha256, "P3 receipt SHA-256")
    _require_sha256(p4_qualification_receipt_sha256, "P4 qualification receipt SHA-256")
    chain_tail_sha256 = validate_p4_chunk_chain(
        envelopes,
        authority=authority,
        p3_receipt_sha256=p3_receipt_sha256,
        p4_qualification_receipt_sha256=p4_qualification_receipt_sha256,
        p3_host=p3_host,
        expected_stop=P4_STOP,
    )
    cursor = P4_START
    survivor_count = 0
    for envelope in envelopes:
        expected_stop = min(cursor + P4_BATCH, P4_STOP)
        if envelope.document["half_open_range"] != {
            "start": cursor,
            "stop": expected_stop,
        }:
            raise ReceiptError("DISCOVERY_COMPLETE requires exact fixed-size P4 chunks")
        survivor_count += envelope.document["capture"]["survivor_count"]
        cursor = expected_stop
    return {
        "schema": "q1263-p4-discovery-receipt-v1",
        "terminal": "DISCOVERY_COMPLETE",
        "authority": json.loads(canonical_json(dict(authority))),
        "p3_receipt_sha256": p3_receipt_sha256,
        "p4_qualification_receipt_sha256": p4_qualification_receipt_sha256,
        "chain_tail_sha256": chain_tail_sha256,
        "chunk_count": len(envelopes),
        "range": {"start": P4_START, "stop": P4_STOP},
        "survivor_count": survivor_count,
        "evidence_classification": "discovery_only",
        "is_validator": False,
        "submit": "CLOSED",
    }


def _money(value: object, label: str) -> Decimal:
    if (
        isinstance(value, bool)
        or isinstance(value, float)
        or not isinstance(value, (str, int, Decimal))
    ):
        raise AdmissionError(f"{label} must be an exact decimal string, integer, or Decimal")
    try:
        amount = Decimal(value)
    except (InvalidOperation, ValueError) as error:
        raise AdmissionError(f"{label} is not a decimal amount") from error
    if not amount.is_finite() or amount < 0:
        raise AdmissionError(f"{label} must be finite and nonnegative")
    return amount


def admit_p3_budget(
    *,
    spent_usd: object,
    projected_usd: object,
    teardown_reserve_usd: object,
    daily_cap_usd: object,
    now_epoch: float,
    deadline_epoch: float,
    estimated_seconds: float,
    teardown_reserve_seconds: float,
) -> dict[str, object]:
    """Admit only bounded P3 work inside the exact calendar-day cap."""

    spent = _money(spent_usd, "spent budget")
    projected = _money(projected_usd, "projected cost")
    reserve = _money(teardown_reserve_usd, "teardown reserve")
    cap = _money(daily_cap_usd, "daily cap")
    if cap != DAILY_CAP_USD:
        raise AdmissionError("Q1263 daily cap must be exactly 500 USD")
    if spent + projected + reserve > cap:
        raise AdmissionError("combined P3 budget plus teardown reserve exceeds the daily cap")
    for label, value in (
        ("current time", now_epoch),
        ("deadline", deadline_epoch),
        ("estimated duration", estimated_seconds),
        ("teardown time reserve", teardown_reserve_seconds),
    ):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise AdmissionError(f"{label} must be finite")
    if (
        estimated_seconds <= 0
        or teardown_reserve_seconds <= 0
        or now_epoch >= deadline_epoch
        or now_epoch + estimated_seconds + teardown_reserve_seconds > deadline_epoch
    ):
        raise AdmissionError("deadline does not leave enough time for bounded P3 and teardown")
    zurich = ZoneInfo("Europe/Zurich")
    calendar_date = datetime.fromtimestamp(now_epoch, zurich).date().isoformat()
    completion_date = datetime.fromtimestamp(
        now_epoch + estimated_seconds + teardown_reserve_seconds,
        zurich,
    ).date().isoformat()
    if completion_date != calendar_date:
        raise AdmissionError("bounded P3 plus teardown crosses the Europe/Zurich calendar day")
    return {
        "decision": "ADMIT_P3",
        "spent_usd": str(spent),
        "projected_usd": str(projected),
        "teardown_reserve_usd": str(reserve),
        "daily_cap_usd": str(cap),
        "now_epoch": now_epoch,
        "deadline_epoch": deadline_epoch,
        "estimated_seconds": estimated_seconds,
        "teardown_reserve_seconds": teardown_reserve_seconds,
        "effective_end_epoch": now_epoch + estimated_seconds + teardown_reserve_seconds,
        "calendar_timezone": "Europe/Zurich",
        "calendar_date": calendar_date,
        "submit": "CLOSED",
    }


def admit_p4_budget(
    *,
    spent_usd: object,
    projected_usd: object,
    teardown_reserve_usd: object,
    daily_cap_usd: object,
    now_epoch: float,
    deadline_epoch: float,
    estimated_seconds: float,
    requested_start: int = P4_START,
    requested_stop: int = P4_STOP,
) -> dict[str, object]:
    if requested_start != P4_START or requested_stop != P4_STOP:
        raise AdmissionError("requested work is not the fixed P4 range")
    spent = _money(spent_usd, "spent budget")
    projected = _money(projected_usd, "projected cost")
    reserve = _money(teardown_reserve_usd, "teardown reserve")
    cap = _money(daily_cap_usd, "daily cap")
    if cap != DAILY_CAP_USD:
        raise AdmissionError("Q1263 daily cap must be exactly 500 USD")
    if spent + projected + reserve > cap:
        raise AdmissionError("combined provider budget plus teardown reserve exceeds the daily cap")
    for label, value in (
        ("current time", now_epoch),
        ("deadline", deadline_epoch),
        ("estimated duration", estimated_seconds),
    ):
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise AdmissionError(f"{label} must be finite")
    if (
        estimated_seconds <= 0
        or now_epoch >= deadline_epoch
        or now_epoch + estimated_seconds > deadline_epoch
    ):
        raise AdmissionError("deadline does not leave enough time for bounded work and teardown")
    return {
        "decision": "ADMIT_P4",
        "range": {"start": P4_START, "stop": P4_STOP},
        "batch": P4_BATCH,
        "window": P4_WINDOW,
        "spent_usd": str(spent),
        "projected_usd": str(projected),
        "teardown_reserve_usd": str(reserve),
        "daily_cap_usd": str(cap),
        "deadline_epoch": deadline_epoch,
        "submit": "CLOSED",
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Q1263 descriptor-bound discovery runner (never validator or submitter)"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    p3 = subparsers.add_parser("p3")
    # Deliberately optional at parse time: static authority must fail before
    # even required-argument/path validation or output custody.
    p3.add_argument("--cpu-binary")
    p3.add_argument("--cpu-sha256")
    p3.add_argument("--gpu-binary")
    p3.add_argument("--gpu-sha256")
    p3.add_argument("--cuobjdump")
    p3.add_argument("--cuobjdump-sha256")
    p3.add_argument("--ops")
    p3.add_argument("--checkpoint")
    p3.add_argument("--control-nonces")
    p3.add_argument("--p3-nonces", "--fixture", dest="p3_nonces")
    p3.add_argument("--control-parity")
    p3.add_argument("--control-manifest")
    p3.add_argument("--live-negative-control-log")
    p3.add_argument("--original-custody-manifest")
    p3.add_argument("--custody-manifest")
    p3.add_argument("--install-marker")
    p3.add_argument("--output-dir")
    p3.add_argument("--receipt")
    p3.add_argument("--provider-instance")
    p3.add_argument("--machine-id", default="/etc/machine-id")
    p3.add_argument("--path", default="/usr/bin:/bin")
    p3.add_argument("--home", default="/nonexistent")
    p3.add_argument("--jobs", default="12")
    p3.add_argument("--spent-usd")
    p3.add_argument("--projected-usd")
    p3.add_argument("--teardown-reserve-usd")
    p3.add_argument("--daily-cap-usd", default="500")
    p3.add_argument("--deadline-epoch")
    p3.add_argument("--estimated-seconds")
    p3.add_argument("--teardown-reserve-seconds")
    p3.add_argument("--cuda-visible-devices")
    p3.add_argument("--nvidia-visible-devices")
    p3.add_argument("--cuda-device-order")

    p4 = subparsers.add_parser("p4")
    for name in (
        "cpu-binary",
        "gpu-binary",
        "ops",
        "checkpoint",
        "fixture",
        "output-dir",
        "provider-instance",
    ):
        p4.add_argument(f"--{name}")

    p4_consume_p3 = subparsers.add_parser("p4-consume-p3")
    p4_consume_p3.add_argument("--p3-receipt", required=True)
    p4_consume_p3.add_argument("--p3-receipt-sha256", required=True)
    p4_consume_p3.add_argument("--p3-receipt-size", required=True)
    p4_consume_p3.add_argument("--p4-provider-instance", required=True)
    return parser


def _required_cli(arguments: argparse.Namespace, name: str) -> str:
    value = getattr(arguments, name)
    if type(value) is not str or not value or "\x00" in value:
        raise AdmissionError(f"missing or invalid required P3 --{name.replace('_', '-')}")
    return value


def _cli_seconds(raw: str, label: str) -> float:
    if re.fullmatch(r"(0|[1-9][0-9]*)(\.[0-9]+)?", raw) is None:
        raise AdmissionError(f"{label} must be a nonnegative minimal decimal")
    value = float(Decimal(raw))
    if not math.isfinite(value):
        raise AdmissionError(f"{label} is not finite")
    return value


def _cli_positive_decimal(raw: str, label: str) -> int:
    if type(raw) is not str or re.fullmatch(r"[1-9][0-9]*", raw) is None:
        raise AdmissionError(f"{label} must be a minimal positive decimal")
    return int(raw)


def _run_p3_cli(
    arguments: argparse.Namespace,
    authority: Mapping[str, object],
) -> tuple[ReceiptEnvelope, str]:
    global _TERMINAL_OUTPUT_SEALED, _TERMINAL_PAIR_RELEASED
    global _TERMINAL_ATTESTATION_COMMITTED
    _TERMINAL_OUTPUT_SEALED = False
    _TERMINAL_PAIR_RELEASED = False
    _TERMINAL_ATTESTATION_COMMITTED = False
    cpu_binary = _required_cli(arguments, "cpu_binary")
    cpu_sha256 = _required_cli(arguments, "cpu_sha256")
    gpu_binary = _required_cli(arguments, "gpu_binary")
    gpu_sha256 = _required_cli(arguments, "gpu_sha256")
    cuobjdump = _required_cli(arguments, "cuobjdump")
    cuobjdump_sha256 = _required_cli(arguments, "cuobjdump_sha256")
    ops = _required_cli(arguments, "ops")
    checkpoint = _required_cli(arguments, "checkpoint")
    live_negative_control_log = _required_cli(arguments, "live_negative_control_log")
    original_custody_manifest = _required_cli(arguments, "original_custody_manifest")
    custody_manifest = _required_cli(arguments, "custody_manifest")
    install_marker = _required_cli(arguments, "install_marker")
    output_directory = _required_cli(arguments, "output_dir")
    receipt_path = _required_cli(arguments, "receipt")
    provider_instance = _required_cli(arguments, "provider_instance")
    machine_id = _required_cli(arguments, "machine_id")
    spent_usd = _required_cli(arguments, "spent_usd")
    projected_usd = _required_cli(arguments, "projected_usd")
    teardown_reserve_usd = _required_cli(arguments, "teardown_reserve_usd")
    deadline_epoch = _cli_seconds(
        _required_cli(arguments, "deadline_epoch"),
        "P3 deadline epoch",
    )
    estimated_seconds = _cli_seconds(
        _required_cli(arguments, "estimated_seconds"),
        "P3 estimated seconds",
    )
    teardown_reserve_seconds = _cli_seconds(
        _required_cli(arguments, "teardown_reserve_seconds"),
        "P3 teardown reserve seconds",
    )
    jobs_raw = _required_cli(arguments, "jobs")
    if re.fullmatch(r"[1-9][0-9]*", jobs_raw) is None:
        raise AdmissionError("P3 --jobs must be minimal positive decimal")
    additions = {
        key: value
        for key, value in (
            ("CUDA_VISIBLE_DEVICES", arguments.cuda_visible_devices),
            ("NVIDIA_VISIBLE_DEVICES", arguments.nvidia_visible_devices),
            ("CUDA_DEVICE_ORDER", arguments.cuda_device_order),
        )
        if value is not None
    }
    environment = build_clean_environment(
        path=_required_cli(arguments, "path"),
        home=_required_cli(arguments, "home"),
        additions=additions,
    )
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    control_nonces = arguments.control_nonces or os.path.join(root, NONCES_32_NAME)
    p3_nonces = arguments.p3_nonces or os.path.join(root, P3_NONCES_NAME)
    control_parity = arguments.control_parity or os.path.join(root, CONTROL_PARITY_NAME)
    control_manifest = arguments.control_manifest or os.path.join(root, CONTROL_MANIFEST_NAME)
    destination = ReceiptDestination.open(receipt_path)
    output: OutputDirectory | None = None
    terminal_mask: set[signal.Signals] | None = None
    try:
        custody = P3Custody.open_paths(
            cpu_binary_path=cpu_binary,
            cpu_binary_sha256=cpu_sha256,
            gpu_binary_path=gpu_binary,
            gpu_binary_sha256=gpu_sha256,
            cuobjdump_path=cuobjdump,
            cuobjdump_sha256=cuobjdump_sha256,
            ops_path=ops,
            checkpoint_path=checkpoint,
            control_nonces_path=control_nonces,
            p3_nonces_path=p3_nonces,
            control_parity_path=control_parity,
            control_manifest_path=control_manifest,
            live_negative_control_log_path=live_negative_control_log,
            original_custody_manifest_path=original_custody_manifest,
            active_custody_manifest_path=custody_manifest,
        )
        try:
            envelope = run_p3_lifecycle(
                authority=authority,
                custody=custody,
                install_marker=install_marker,
                output_directory=output_directory,
                provider_instance=provider_instance,
                machine_id_path=machine_id,
                environment=environment,
                spent_usd=spent_usd,
                projected_usd=projected_usd,
                teardown_reserve_usd=teardown_reserve_usd,
                daily_cap_usd=arguments.daily_cap_usd,
                deadline_epoch=deadline_epoch,
                estimated_seconds=estimated_seconds,
                teardown_reserve_seconds=teardown_reserve_seconds,
                jobs=int(jobs_raw),
            )
        finally:
            custody.close()
        output = OutputDirectory.open(output_directory)
        terminal_mask = _block_shutdown_signals()
        receipt_identity = publish_terminal_receipt_pair(
            destination,
            output,
            envelope.data,
        )
        _emit_sealed_terminal_output(
            "P3_DEVICE_PARITY_QUALIFIED "
            f"receipt_sha256={envelope.sha256} "
            f"receipt_identity={receipt_identity} "
            f"receipt={arguments.receipt}"
        )
        close_terminal_receipt_pair(
            destination,
            output,
            signals_already_blocked=True,
        )
        return envelope, receipt_identity
    except BaseException:
        _TERMINAL_PAIR_RELEASED = False
        if (
            output is not None
            and not output.closed
            and not destination.closed
        ):
            rollback_terminal_receipt_pair(destination, output)
        raise
    finally:
        try:
            if output is not None:
                if not output.closed or not destination.closed:
                    close_terminal_receipt_pair(
                        destination,
                        output,
                        signals_already_blocked=terminal_mask is not None,
                    )
            elif not destination.closed:
                destination.close()
        finally:
            if terminal_mask is not None:
                _restore_signal_mask(terminal_mask)


def _run_p4_consume_p3_cli(
    arguments: argparse.Namespace,
    authority: Mapping[str, object],
) -> dict[str, object]:
    global _TERMINAL_OUTPUT_SEALED, _TERMINAL_ATTESTATION_COMMITTED
    global _TERMINAL_PAIR_RELEASED
    _TERMINAL_OUTPUT_SEALED = False
    _TERMINAL_ATTESTATION_COMMITTED = False
    _TERMINAL_PAIR_RELEASED = False
    p3_receipt = _required_cli(arguments, "p3_receipt")
    p3_receipt_sha256 = _required_cli(arguments, "p3_receipt_sha256")
    p3_receipt_size = _cli_positive_decimal(
        _required_cli(arguments, "p3_receipt_size"),
        "P3 receipt size",
    )
    p4_provider_instance = _required_cli(arguments, "p4_provider_instance")
    with OwnedChildSignalGuard():
        previous_mask = _block_shutdown_signals()
        try:
            attestation = consume_p3_for_p4(
                authority=authority,
                p3_receipt_path=p3_receipt,
                p3_receipt_sha256=p3_receipt_sha256,
                p3_receipt_size=p3_receipt_size,
                p4_provider_instance=p4_provider_instance,
            )
            _emit_sealed_terminal_output(
                canonical_json(attestation).decode("ascii").removesuffix("\n")
            )
            _TERMINAL_ATTESTATION_COMMITTED = True
        finally:
            _restore_signal_mask(previous_mask)
    if not _TERMINAL_OUTPUT_SEALED or not _TERMINAL_ATTESTATION_COMMITTED:
        raise CustodyError("P4/P3 binding terminal handoff did not commit exactly")
    return attestation


def main(argv: Sequence[str] | None = None) -> int:
    global _TERMINAL_OUTPUT_SEALED, _TERMINAL_PAIR_RELEASED
    global _TERMINAL_ATTESTATION_COMMITTED, _TERMINAL_SUCCESS_EXIT_ARMED
    global _TERMINAL_SUCCESS_COMMAND
    arguments = _parser().parse_args(argv)
    _TERMINAL_OUTPUT_SEALED = False
    _TERMINAL_PAIR_RELEASED = False
    _TERMINAL_ATTESTATION_COMMITTED = False
    _TERMINAL_SUCCESS_EXIT_ARMED = False
    _TERMINAL_SUCCESS_COMMAND = ""
    if not sys.platform.startswith("linux"):
        print("HARD_NACK_PLATFORM: Q1263 FD runner is Linux-only", file=sys.stderr)
        return HARD_NACK_EXIT
    try:
        authority = bound_authority_document()
    except AuthorityUnbound as error:
        print(f"HARD_NACK_UNBOUND_AUTHORITY: {error}", file=sys.stderr)
        return HARD_NACK_EXIT
    if arguments.command == "p4-consume-p3":
        run_cli = _run_p4_consume_p3_cli
        failure = "P4/P3 binding terminal handoff did not commit exactly"
    elif arguments.command == "p4":
        print(
            "HARD_NACK_PHASE_CLOSED: P4 requires a separately admitted distinct-host gate",
            file=sys.stderr,
        )
        return HARD_NACK_EXIT
    else:
        run_cli = _run_p3_cli
        failure = "terminal receipt handoff did not commit exactly"
    _TERMINAL_SUCCESS_COMMAND = arguments.command
    _TERMINAL_SUCCESS_EXIT_ARMED = True
    try:
        with OwnedChildSignalGuard():
            try:
                run_cli(arguments, authority)
                if not _terminal_handoff_committed():
                    raise CustodyError(failure)
                # Exit inside both the success-aware interrupt scope and the
                # signal guard.  No post-commit signal may turn this exact
                # durable handoff into a nonzero parent result.
                os._exit(0)
            except RunnerInterrupted:
                if _terminal_handoff_committed():
                    os._exit(0)
                raise
    except (RunnerError, OSError, ValueError) as error:
        terminal = "HARD_NACK_P4_P3_BIND" if arguments.command == "p4-consume-p3" else "HARD_NACK_P3"
        print(f"{terminal}: {error}", file=sys.stderr)
        return HARD_NACK_EXIT
    finally:
        _TERMINAL_SUCCESS_EXIT_ARMED = False
        _TERMINAL_SUCCESS_COMMAND = ""
    raise AssertionError("terminal success must exit without interpreter teardown")


if __name__ == "__main__":
    raise SystemExit(main())
