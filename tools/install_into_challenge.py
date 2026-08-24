#!/usr/bin/env python3
"""Install the exact source-bound diagnostic filter into a challenge worktree."""

import argparse
import hashlib
import re
import shutil
import subprocess
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BIN_BLOCK = (
    '\n[[bin]]\nname = "pingpong_filter"\n'
    'path = "src/bin/pingpong_filter.rs"\n'
)


def run(*args: str) -> str:
    return subprocess.check_output(args, text=True).strip()


def extract_one(pattern: str, text: str, label: str) -> str:
    matches = re.findall(pattern, text, re.MULTILINE)
    if len(matches) != 1:
        raise SystemExit(f"expected exactly one {label}, found {len(matches)}")
    return matches[0]


def copy_if_changed(source: Path, destination: Path) -> None:
    if destination.is_file() and destination.read_bytes() == source.read_bytes():
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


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

    cargo_path = challenge / "Cargo.toml"
    cargo = cargo_path.read_text()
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

    copy_if_changed(rust_path, challenge / "src/bin/pingpong_filter.rs")
    copy_if_changed(binding_path, challenge / "src/bin/pingpong_binding.rs")
    if cargo_path.read_text() != cargo:
        cargo_path.write_text(cargo)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--challenge", type=Path, required=True)
    parser.add_argument("--binding", type=Path, required=True)
    args = parser.parse_args()
    install(args.challenge, args.binding)


if __name__ == "__main__":
    main()
