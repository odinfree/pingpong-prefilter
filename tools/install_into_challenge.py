#!/usr/bin/env python3
"""Install the exact source-bound diagnostic filter into a challenge worktree."""

import argparse
import hashlib
import os
import re
import subprocess
import tempfile
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BIN_BLOCK = (
    '\n[[bin]]\nname = "pingpong_filter"\n'
    'path = "src/bin/pingpong_filter.rs"\n'
)
MARKER_NAME = ".pingpong-filter-installing"
PREVIOUS_IMPLEMENTATION_COMMIT = "fa8e6876eb5e6dbf17a2f9f09e4fcbcf0b13e83a"
OWNED_PATHS = (
    "Cargo.toml",
    "Cargo.lock",
    "src/bin/pingpong_filter.rs",
    "src/bin/pingpong_binding.rs",
)


def run(*args: str) -> str:
    return subprocess.check_output(args, text=True).strip()


def extract_one(pattern: str, text: str, label: str) -> str:
    matches = re.findall(pattern, text, re.MULTILINE)
    if len(matches) != 1:
        raise SystemExit(f"expected exactly one {label}, found {len(matches)}")
    return matches[0]


def git_object_bytes(challenge: Path, spec: str) -> bytes | None:
    result = subprocess.run(
        ["git", "-C", str(challenge), "show", spec],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return result.stdout if result.returncode == 0 else None


def git_paths(challenge: Path, *args: str) -> set[str]:
    output = subprocess.check_output(
        ["git", "-C", str(challenge), *args],
        text=False,
    )
    return {os.fsdecode(item) for item in output.split(b"\0") if item}


def worktree_bytes(path: Path) -> bytes | None:
    return path.read_bytes() if path.is_file() else None


def expected_cargo_bytes(pristine: bytes, *, include_sha2: bool = True) -> bytes:
    try:
        cargo = pristine.decode()
    except UnicodeDecodeError as error:
        raise SystemExit("challenge Cargo.toml must be valid UTF-8") from error
    try:
        document = tomllib.loads(cargo)
    except tomllib.TOMLDecodeError as error:
        raise SystemExit(f"invalid challenge Cargo.toml: {error}") from error
    matching_bins = [
        entry for entry in document.get("bin", []) if entry.get("name") == "pingpong_filter"
    ]
    if len(matching_bins) > 1:
        raise SystemExit("duplicate pingpong_filter bin")
    if matching_bins and matching_bins[0].get("path") != "src/bin/pingpong_filter.rs":
        raise SystemExit("pingpong_filter bin has an unexpected path")
    if not matching_bins:
        cargo += BIN_BLOCK
    dependencies = document.get("dependencies")
    if not isinstance(dependencies, dict):
        raise SystemExit("challenge Cargo.toml must contain [dependencies]")
    if not include_sha2:
        if "sha2" in dependencies:
            raise SystemExit("pristine challenge unexpectedly has direct sha2")
        return cargo.encode()
    if "sha2" in dependencies:
        if dependencies["sha2"] != "0.10":
            raise SystemExit("challenge has an unexpected direct sha2 dependency")
    else:
        if cargo.count("[dependencies]\n") != 1:
            raise SystemExit("expected exactly one [dependencies] table")
        cargo = cargo.replace(
            "[dependencies]\n", '[dependencies]\nsha2 = "0.10"\n', 1
        )
    return cargo.encode()


def expected_lock_bytes(pristine: bytes) -> bytes:
    try:
        lock = pristine.decode()
    except UnicodeDecodeError as error:
        raise SystemExit("challenge Cargo.lock must be valid UTF-8") from error
    package = (
        '[[package]]\nname = "quantum_ecc"\nversion = "0.1.0"\n'
        'dependencies = [\n "alloy-primitives",\n "ruint",\n "sha3",\n "zstd",\n]\n'
    )
    updated = package.replace(' "sha3",\n', ' "sha2",\n "sha3",\n', 1)
    if lock.count(package) != 1:
        if lock.count(updated) == 1:
            return pristine
        raise SystemExit("unexpected quantum_ecc dependency list in Cargo.lock")
    candidate = lock.replace(package, updated, 1)
    # sha2 must already be transitively locked; only root dependency metadata
    # may change under the authorized minimal deterministic delta.
    if candidate.count('name = "sha2"\nversion = "0.10.9"') != 1:
        raise SystemExit("Cargo.lock does not contain the pinned sha2 0.10 package")
    return candidate.encode()


def validate_worktree(
    challenge: Path,
    expected: dict[str, bytes],
    previous: dict[str, bytes],
) -> None:
    marker = challenge / MARKER_NAME
    if marker.exists():
        raise SystemExit(f"incomplete installation marker exists: {marker}")

    dirty = set()
    dirty.update(git_paths(challenge, "diff", "--name-only", "-z"))
    dirty.update(git_paths(challenge, "diff", "--cached", "--name-only", "-z"))
    dirty.update(git_paths(challenge, "ls-files", "--others", "--exclude-standard", "-z"))
    unexpected = sorted(dirty.difference(OWNED_PATHS))
    if unexpected:
        raise SystemExit(f"dirty challenge path(s): {', '.join(unexpected)}")

    for relative in OWNED_PATHS:
        head = git_object_bytes(challenge, f"HEAD:{relative}")
        index = git_object_bytes(challenge, f":{relative}")
        working = worktree_bytes(challenge / relative)
        allowed = (head, previous[relative], expected[relative])
        if index not in allowed:
            raise SystemExit(f"unexpected installer-owned bytes in index: {relative}")
        if working not in allowed:
            raise SystemExit(f"unexpected installer-owned bytes in worktree: {relative}")


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.rollback-",
        dir=path.parent,
    )
    temporary_path = Path(temporary)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_path, path)
    finally:
        temporary_path.unlink(missing_ok=True)


def restore(path: Path, data: bytes | None) -> None:
    if data is None:
        path.unlink(missing_ok=True)
    else:
        atomic_write(path, data)


def publish_transactionally(challenge: Path, expected: dict[str, bytes]) -> None:
    destinations = {relative: challenge / relative for relative in OWNED_PATHS}
    if all(worktree_bytes(destinations[name]) == data for name, data in expected.items()):
        return

    injection = os.environ.get("PINGPONG_INSTALL_INJECT_FAILURE")
    valid_injections = {"after-rust", "after-binding", "after-cargo", "after-lock"}
    if injection is not None and injection not in valid_injections:
        raise SystemExit(f"unknown publication failure injection: {injection}")

    backups = {name: worktree_bytes(path) for name, path in destinations.items()}
    marker = challenge / MARKER_NAME
    with tempfile.TemporaryDirectory(
        prefix=".pingpong-install-stage-",
        dir=challenge,
    ) as temporary:
        stage = Path(temporary)
        staged = {}
        for relative, data in expected.items():
            path = stage / Path(relative).name
            path.write_bytes(data)
            if path.read_bytes() != data:
                raise SystemExit(f"failed to validate staged bytes for {relative}")
            staged[relative] = path

        marker.write_text(
            "source_commit=522d00296ab014b0f4d128915b53851516f17f4d\n"
            "binding_sha256=82c6e68ef58a3420cda948da9c4125bfb2fadd757221d4d4299ad087cc2e3c12\n"
        )
        published = (
            ("src/bin/pingpong_filter.rs", "after-rust"),
            ("src/bin/pingpong_binding.rs", "after-binding"),
            ("Cargo.toml", "after-cargo"),
            ("Cargo.lock", "after-lock"),
        )
        try:
            for relative, failure_point in published:
                destination = destinations[relative]
                destination.parent.mkdir(parents=True, exist_ok=True)
                os.replace(staged[relative], destination)
                if injection == failure_point:
                    raise RuntimeError(f"injected publication failure {failure_point}")
            for relative, data in expected.items():
                if worktree_bytes(destinations[relative]) != data:
                    raise RuntimeError(f"installed bytes failed validation: {relative}")
            marker.unlink()
        except BaseException as error:
            rollback_errors = []
            for relative, destination in destinations.items():
                try:
                    restore(destination, backups[relative])
                except BaseException as rollback_error:
                    rollback_errors.append(f"{relative}: {rollback_error}")
            if rollback_errors:
                raise SystemExit(
                    f"{error}; rollback failed ({'; '.join(rollback_errors)}); "
                    f"runtime-invalid marker retained at {marker}"
                ) from error
            marker.unlink(missing_ok=True)
            raise SystemExit(str(error)) from error


def install(challenge: Path, binding_path: Path) -> None:
    challenge = challenge.resolve()
    binding_path = binding_path.resolve()
    rust_path = ROOT / "pingpong_filter.rs"
    binding = binding_path.read_text()
    rust = rust_path.read_text()

    want_commit = extract_one(
        r'^pub const SOURCE_COMMIT: &str = "([0-9a-f]{40})";$',
        binding,
        "binding source commit",
    )
    want_tree = extract_one(
        r'^pub const SOURCE_TREE: &str = "([0-9a-f]{40})";$',
        binding,
        "binding source tree",
    )
    want_binding_sha = extract_one(
        r'^const BINDING_FILE_SHA256: &str = "([0-9a-f]{64})";$',
        rust,
        "Rust binding SHA-256",
    )
    got_binding_sha = hashlib.sha256(binding_path.read_bytes()).hexdigest()
    if got_binding_sha != want_binding_sha:
        raise SystemExit(
            f"binding SHA-256 {got_binding_sha} != pinned {want_binding_sha}"
        )

    got_commit = run("git", "-C", str(challenge), "rev-parse", "HEAD^{commit}")
    if got_commit != want_commit:
        raise SystemExit(f"challenge HEAD {got_commit} != binding {want_commit}")
    got_tree = run("git", "-C", str(challenge), "rev-parse", "HEAD^{tree}")
    if got_tree != want_tree:
        raise SystemExit(f"challenge tree {got_tree} != binding {want_tree}")

    pristine_cargo = git_object_bytes(challenge, "HEAD:Cargo.toml")
    if pristine_cargo is None:
        raise SystemExit("challenge HEAD has no Cargo.toml")
    pristine_lock = git_object_bytes(challenge, "HEAD:Cargo.lock")
    if pristine_lock is None:
        raise SystemExit("challenge HEAD has no Cargo.lock")
    expected = {
        "Cargo.toml": expected_cargo_bytes(pristine_cargo),
        "Cargo.lock": expected_lock_bytes(pristine_lock),
        "src/bin/pingpong_filter.rs": rust_path.read_bytes(),
        "src/bin/pingpong_binding.rs": binding_path.read_bytes(),
    }
    previous_rust = git_object_bytes(
        ROOT, f"{PREVIOUS_IMPLEMENTATION_COMMIT}:pingpong_filter.rs"
    )
    if previous_rust is None:
        previous_rust = expected["src/bin/pingpong_filter.rs"]
    previous = {
        "Cargo.toml": expected_cargo_bytes(pristine_cargo, include_sha2=False),
        "Cargo.lock": pristine_lock,
        "src/bin/pingpong_filter.rs": previous_rust,
        "src/bin/pingpong_binding.rs": binding_path.read_bytes(),
    }
    validate_worktree(challenge, expected, previous)
    publish_transactionally(challenge, expected)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--challenge", type=Path, required=True)
    parser.add_argument("--binding", type=Path, required=True)
    args = parser.parse_args()
    install(args.challenge, args.binding)


if __name__ == "__main__":
    main()
