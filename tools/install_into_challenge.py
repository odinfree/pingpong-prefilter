#!/usr/bin/env python3
"""Install the exact source-bound diagnostic filter into a challenge worktree."""

import argparse
import hashlib
import os
import re
import secrets
import stat
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GIT = "/usr/bin/git"
GIT_FIXED_ARGS = (
    "--no-replace-objects",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.attributesFile=/dev/null",
)
BIN_BLOCK = (
    '\n[[bin]]\nname = "pingpong_filter"\n'
    'path = "src/bin/pingpong_filter.rs"\n'
)
MARKER_NAME = ".pingpong-filter-installing"
PREVIOUS_IMPLEMENTATION_COMMITS = (
    "fa8e6876eb5e6dbf17a2f9f09e4fcbcf0b13e83a",
    "3e60957ea8e68c87bfdd99874e31dfa188ab6b98",
)
OWNED_PATHS = (
    "Cargo.toml",
    "Cargo.lock",
    "src/bin/pingpong_filter.rs",
    "src/bin/pingpong_binding.rs",
)
INSTALLED_MODE = 0o644


def reject_git_environment() -> None:
    exact = {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_REPLACE_REF_BASE",
        "GIT_NAMESPACE",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
    }
    dangerous = sorted(
        name
        for name in os.environ
        if name in exact
        or name.startswith("GIT_CONFIG_KEY_")
        or name.startswith("GIT_CONFIG_VALUE_")
    )
    if dangerous:
        raise SystemExit(f"inherited Git control environment is forbidden: {', '.join(dangerous)}")


def git_environment() -> dict[str, str]:
    return {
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


def git_command(challenge: Path, *args: str) -> list[str]:
    git_dir = challenge / ".git"
    return [
        GIT,
        *GIT_FIXED_ARGS,
        f"--git-dir={git_dir}",
        f"--work-tree={challenge}",
        *args,
    ]


def git_text(challenge: Path, *args: str) -> str:
    return subprocess.check_output(
        git_command(challenge, *args), env=git_environment(), text=True
    ).strip()


def extract_one(pattern: str, text: str, label: str) -> str:
    matches = re.findall(pattern, text, re.MULTILINE)
    if len(matches) != 1:
        raise SystemExit(f"expected exactly one {label}, found {len(matches)}")
    return matches[0]


def git_object_bytes(challenge: Path, spec: str) -> bytes | None:
    result = subprocess.run(
        git_command(challenge, "show", spec),
        env=git_environment(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return result.stdout if result.returncode == 0 else None


def git_paths(challenge: Path, *args: str) -> set[str]:
    output = subprocess.check_output(
        git_command(challenge, *args),
        env=git_environment(),
        text=False,
    )
    return {os.fsdecode(item) for item in output.split(b"\0") if item}


@dataclass(frozen=True)
class FileSnapshot:
    data: bytes
    dev: int
    ino: int
    mode: int
    uid: int
    gid: int
    mtime_ns: int
    ctime_ns: int


@dataclass
class DirectoryBinding:
    path: Path
    descriptor: int
    dev: int
    ino: int

    def verify(self) -> None:
        opened = os.fstat(self.descriptor)
        current = self.path.lstat()
        if (
            not stat.S_ISDIR(opened.st_mode)
            or not stat.S_ISDIR(current.st_mode)
            or (opened.st_dev, opened.st_ino) != (self.dev, self.ino)
            or (current.st_dev, current.st_ino) != (self.dev, self.ino)
            or self.path.resolve(strict=True) != self.path
        ):
            raise SystemExit(f"installer destination parent identity drifted: {self.path}")

    def close(self) -> None:
        os.close(self.descriptor)


@dataclass(frozen=True)
class RepositoryBinding:
    top: Path
    git_dir: Path
    index: Path
    index_dev: int
    index_ino: int
    index_mode: int
    index_size: int
    index_mtime_ns: int
    index_ctime_ns: int


def bind_repository(challenge: Path) -> RepositoryBinding:
    git_dir = challenge / ".git"
    git_info = git_dir.lstat()
    if (
        not stat.S_ISDIR(git_info.st_mode)
        or git_dir.resolve(strict=True) != git_dir
        or git_dir.parent != challenge
    ):
        raise SystemExit(f"challenge Git directory is not a real contained directory: {git_dir}")
    top = Path(git_text(challenge, "rev-parse", "--show-toplevel"))
    actual_git_dir = Path(git_text(challenge, "rev-parse", "--absolute-git-dir"))
    index = Path(git_text(challenge, "rev-parse", "--git-path", "index"))
    if not index.is_absolute():
        index = (challenge / index).resolve(strict=True)
    if top != challenge or actual_git_dir != git_dir or index != git_dir / "index":
        raise SystemExit(
            "challenge Git worktree authority drifted: "
            f"top={top} git_dir={actual_git_dir} index={index}"
        )
    index_info = index.lstat()
    if not stat.S_ISREG(index_info.st_mode) or index_info.st_nlink != 1:
        raise SystemExit(f"challenge Git index is not a private regular file: {index}")
    alternates = git_dir / "objects/info/alternates"
    if os.path.lexists(alternates):
        raise SystemExit(f"challenge Git alternates are forbidden: {alternates}")
    return RepositoryBinding(
        top=top,
        git_dir=git_dir,
        index=index,
        index_dev=index_info.st_dev,
        index_ino=index_info.st_ino,
        index_mode=stat.S_IMODE(index_info.st_mode),
        index_size=index_info.st_size,
        index_mtime_ns=index_info.st_mtime_ns,
        index_ctime_ns=index_info.st_ctime_ns,
    )


def verify_repository_binding(binding: RepositoryBinding) -> None:
    current = binding.index.lstat()
    if (
        not stat.S_ISREG(current.st_mode)
        or current.st_nlink != 1
        or (
            current.st_dev,
            current.st_ino,
            stat.S_IMODE(current.st_mode),
            current.st_size,
            current.st_mtime_ns,
            current.st_ctime_ns,
        )
        != (
            binding.index_dev,
            binding.index_ino,
            binding.index_mode,
            binding.index_size,
            binding.index_mtime_ns,
            binding.index_ctime_ns,
        )
    ):
        raise SystemExit(f"challenge Git index identity drifted: {binding.index}")
    top = Path(git_text(binding.top, "rev-parse", "--show-toplevel"))
    git_dir = Path(git_text(binding.top, "rev-parse", "--absolute-git-dir"))
    index = Path(git_text(binding.top, "rev-parse", "--git-path", "index"))
    if not index.is_absolute():
        index = (binding.top / index).resolve(strict=True)
    if (top, git_dir, index) != (binding.top, binding.git_dir, binding.index):
        raise SystemExit("challenge Git worktree authority drifted after binding")


def open_destination_parents(challenge: Path) -> dict[str, DirectoryBinding]:
    challenge_real = challenge.resolve(strict=True)
    if challenge_real != challenge:
        raise SystemExit(f"challenge path is not canonical: {challenge}")
    bindings: dict[str, DirectoryBinding] = {}
    try:
        for relative in (".", ".git", "src", "src/bin"):
            directory = challenge if relative == "." else challenge / relative
            info = directory.lstat()
            if (
                not stat.S_ISDIR(info.st_mode)
                or directory.resolve(strict=True) != directory
            ):
                raise SystemExit(
                    f"installer destination parent is not a real contained directory: {directory}"
                )
            try:
                directory.relative_to(challenge)
            except ValueError as error:
                raise SystemExit(
                    f"installer destination escapes the challenge: {directory}"
                ) from error
            descriptor = os.open(
                directory,
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0),
            )
            opened = os.fstat(descriptor)
            if (
                not stat.S_ISDIR(opened.st_mode)
                or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
            ):
                os.close(descriptor)
                raise SystemExit(
                    f"installer destination parent identity drifted while opening: {directory}"
                )
            bindings[relative] = DirectoryBinding(
                directory, descriptor, opened.st_dev, opened.st_ino
            )
        verify_destination_parents(bindings)
        return bindings
    except BaseException:
        for binding in bindings.values():
            binding.close()
        raise


def verify_destination_parents(bindings: dict[str, DirectoryBinding]) -> None:
    for binding in bindings.values():
        binding.verify()


def close_destination_parents(bindings: dict[str, DirectoryBinding]) -> None:
    for binding in reversed(tuple(bindings.values())):
        binding.close()


def destination_parent(
    bindings: dict[str, DirectoryBinding], relative: str
) -> tuple[DirectoryBinding, str]:
    path = Path(relative)
    parent = str(path.parent)
    if parent not in bindings or path.name in ("", ".", ".."):
        raise SystemExit(f"invalid installer-owned destination: {relative}")
    return bindings[parent], path.name


def _read_all(descriptor: int, maximum: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - size))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        size += len(chunk)
        if size > maximum:
            raise SystemExit("bounded installer file grew while reading")


def snapshot_at(
    parent: DirectoryBinding,
    name: str,
    display: Path,
) -> FileSnapshot | None:
    parent.verify()
    try:
        before = os.stat(name, dir_fd=parent.descriptor, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or stat.S_IMODE(before.st_mode) != INSTALLED_MODE
        or before.st_size < 0
        or before.st_size > 64 * 1024 * 1024
    ):
        raise SystemExit(
            f"installer-owned destination is not a private canonical regular file: {display}"
        )
    descriptor = os.open(
        name,
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        dir_fd=parent.descriptor,
    )
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise SystemExit(
                f"installer-owned destination identity drifted while opening: {display}"
            )
        data = _read_all(descriptor, 64 * 1024 * 1024)
    finally:
        os.close(descriptor)
    after = os.stat(name, dir_fd=parent.descriptor, follow_symlinks=False)
    expected_metadata = (
        before.st_dev,
        before.st_ino,
        1,
        INSTALLED_MODE,
        before.st_uid,
        before.st_gid,
        before.st_mtime_ns,
        before.st_ctime_ns,
        len(data),
    )
    actual_metadata = (
        after.st_dev,
        after.st_ino,
        after.st_nlink,
        stat.S_IMODE(after.st_mode),
        after.st_uid,
        after.st_gid,
        after.st_mtime_ns,
        after.st_ctime_ns,
        after.st_size,
    )
    if actual_metadata != expected_metadata:
        raise SystemExit(
            f"installer-owned destination identity drifted while reading: {display}"
        )
    parent.verify()
    return FileSnapshot(
        data=data,
        dev=before.st_dev,
        ino=before.st_ino,
        mode=INSTALLED_MODE,
        uid=before.st_uid,
        gid=before.st_gid,
        mtime_ns=before.st_mtime_ns,
        ctime_ns=before.st_ctime_ns,
    )


def worktree_snapshot(path: Path) -> FileSnapshot | None:
    parent_path = path.parent
    parent_info = parent_path.lstat()
    if not stat.S_ISDIR(parent_info.st_mode) or parent_path.resolve(strict=True) != parent_path:
        raise SystemExit(f"installer destination parent is not a real directory: {parent_path}")
    descriptor = os.open(
        parent_path,
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (parent_info.st_dev, parent_info.st_ino):
            raise SystemExit(f"installer destination parent identity drifted: {parent_path}")
        binding = DirectoryBinding(
            parent_path, descriptor, opened.st_dev, opened.st_ino
        )
        return snapshot_at(binding, path.name, path)
    finally:
        os.close(descriptor)


def worktree_bytes(path: Path) -> bytes | None:
    snapshot = worktree_snapshot(path)
    return None if snapshot is None else snapshot.data


def read_regular_snapshot(path: Path, maximum: int = 16 * 1024 * 1024) -> bytes:
    before = path.lstat()
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or stat.S_IMODE(before.st_mode) != INSTALLED_MODE
        or before.st_size < 0
        or before.st_size > maximum
    ):
        raise SystemExit(f"installer source is not a private canonical regular file: {path}")

    def read_once() -> tuple[bytes, os.stat_result]:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor)
            if (
                opened.st_dev,
                opened.st_ino,
                opened.st_nlink,
                stat.S_IMODE(opened.st_mode),
                opened.st_size,
                opened.st_mtime_ns,
                opened.st_ctime_ns,
            ) != (
                before.st_dev,
                before.st_ino,
                1,
                INSTALLED_MODE,
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            ):
                raise SystemExit(f"installer source identity drifted while opening: {path}")
            return _read_all(descriptor, maximum), opened
        finally:
            os.close(descriptor)

    data, opened = read_once()
    repeated, reopened = read_once()
    after = path.lstat()
    stable = (
        after.st_dev,
        after.st_ino,
        after.st_nlink,
        stat.S_IMODE(after.st_mode),
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ) == (
        before.st_dev,
        before.st_ino,
        1,
        INSTALLED_MODE,
        len(data),
        before.st_mtime_ns,
        before.st_ctime_ns,
    )
    if not stable or repeated != data or (
        reopened.st_dev,
        reopened.st_ino,
        reopened.st_mtime_ns,
        reopened.st_ctime_ns,
    ) != (
        opened.st_dev,
        opened.st_ino,
        opened.st_mtime_ns,
        opened.st_ctime_ns,
    ):
        raise SystemExit(f"installer source identity drifted while reading: {path}")
    return data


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


def git_index_entry(challenge: Path, relative: str) -> tuple[str, bytes] | None:
    output = subprocess.check_output(
        git_command(challenge, "ls-files", "--stage", "-z", "--", relative),
        env=git_environment(),
    )
    records = [record for record in output.split(b"\0") if record]
    if not records:
        return None
    if len(records) != 1:
        raise SystemExit(f"unexpected multiple Git index entries: {relative}")
    try:
        metadata, encoded_path = records[0].split(b"\t", 1)
        mode, object_id, stage = metadata.decode("ascii").split(" ")
    except (ValueError, UnicodeDecodeError) as error:
        raise SystemExit(f"invalid Git index entry: {relative}") from error
    if os.fsdecode(encoded_path) != relative or mode != "100644" or stage != "0":
        raise SystemExit(f"unexpected Git index mode/stage: {relative}")
    blob = git_object_bytes(challenge, object_id)
    if blob is None:
        raise SystemExit(f"missing Git index object: {relative}")
    return mode, blob


def validate_worktree(
    challenge: Path,
    repository: RepositoryBinding,
    source_commit: str,
    expected: dict[str, bytes],
    previous: dict[str, tuple[bytes, ...]],
    marker_identity: tuple[int, int] | None = None,
) -> None:
    verify_repository_binding(repository)
    marker = challenge / MARKER_NAME
    try:
        marker_info = marker.lstat()
    except FileNotFoundError:
        if marker_identity is not None:
            raise SystemExit(f"installation marker disappeared: {marker}")
    else:
        if marker_identity is None:
            raise SystemExit(f"incomplete installation marker exists: {marker}")
        if not stat.S_ISREG(marker_info.st_mode) or marker_info.st_nlink != 1 or (
            marker_info.st_dev,
            marker_info.st_ino,
        ) != marker_identity:
            raise SystemExit(f"installation marker identity drifted: {marker}")

    dirty = set()
    dirty.update(git_paths(challenge, "diff", "--name-only", "-z"))
    dirty.update(git_paths(challenge, "diff", "--cached", "--name-only", "-z"))
    dirty.update(git_paths(challenge, "ls-files", "--others", "-z"))
    allowed_dirty = set(OWNED_PATHS)
    if marker_identity is not None:
        allowed_dirty.add(MARKER_NAME)
    unexpected = sorted(dirty.difference(allowed_dirty))
    if unexpected:
        raise SystemExit(f"dirty challenge path(s): {', '.join(unexpected)}")

    for relative in OWNED_PATHS:
        head = git_object_bytes(challenge, f"{source_commit}:{relative}")
        entry = git_index_entry(challenge, relative)
        index = None if entry is None else entry[1]
        working = worktree_bytes(challenge / relative)
        allowed = (head, expected[relative], *previous[relative])
        if index not in allowed:
            raise SystemExit(f"unexpected installer-owned bytes in index: {relative}")
        if working not in allowed:
            raise SystemExit(f"unexpected installer-owned bytes in worktree: {relative}")
    verify_repository_binding(repository)


def _write_all(descriptor: int, data: bytes) -> None:
    remaining = memoryview(data)
    while remaining:
        written = os.write(descriptor, remaining)
        if written <= 0:
            raise SystemExit("short write while staging installer bytes")
        remaining = remaining[written:]


def create_private_directory(
    root: DirectoryBinding, prefix: str
) -> tuple[str, DirectoryBinding]:
    root.verify()
    for _ in range(32):
        name = f"{prefix}{secrets.token_hex(16)}"
        try:
            os.mkdir(name, mode=0o700, dir_fd=root.descriptor)
        except FileExistsError:
            continue
        descriptor = os.open(
            name,
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=root.descriptor,
        )
        info = os.fstat(descriptor)
        path = root.path / name
        current = os.stat(name, dir_fd=root.descriptor, follow_symlinks=False)
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o700
            or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
        ):
            os.close(descriptor)
            raise SystemExit(f"private installer directory identity drifted: {path}")
        os.fsync(root.descriptor)
        return name, DirectoryBinding(path, descriptor, info.st_dev, info.st_ino)
    raise SystemExit("could not allocate a private installer directory")


def stage_regular_file(
    stage: DirectoryBinding, name: str, data: bytes
) -> FileSnapshot:
    stage.verify()
    descriptor = os.open(
        name,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0),
        INSTALLED_MODE,
        dir_fd=stage.descriptor,
    )
    try:
        os.fchmod(descriptor, INSTALLED_MODE)
        _write_all(descriptor, data)
        os.fsync(descriptor)
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != INSTALLED_MODE
            or info.st_size != len(data)
        ):
            raise SystemExit(f"staged installer file is not canonical: {name}")
    finally:
        os.close(descriptor)
    os.fsync(stage.descriptor)
    snapshot = snapshot_at(stage, name, stage.path / name)
    if snapshot is None or snapshot.data != data or (
        snapshot.dev,
        snapshot.ino,
    ) != (info.st_dev, info.st_ino):
        raise SystemExit(f"failed to validate staged bytes for {name}")
    return snapshot


def remove_empty_private_directory(
    root: DirectoryBinding, name: str, directory: DirectoryBinding
) -> None:
    root.verify()
    directory.verify()
    if os.listdir(directory.descriptor):
        raise SystemExit(f"private installer directory is not empty: {directory.path}")
    os.rmdir(name, dir_fd=root.descriptor)
    os.fsync(root.descriptor)
    try:
        os.stat(name, dir_fd=root.descriptor, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise SystemExit(f"private installer directory removal raced: {directory.path}")


def create_install_marker(root: DirectoryBinding, data: bytes) -> tuple[int, int]:
    root.verify()
    marker = root.path / MARKER_NAME
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(MARKER_NAME, flags, 0o600, dir_fd=root.descriptor)
    except FileExistsError as error:
        raise SystemExit(f"incomplete installation marker exists: {marker}") from error
    try:
        os.fchmod(descriptor, 0o600)
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise SystemExit(f"installation marker is not a private regular file: {marker}")
        _write_all(descriptor, data)
        os.fsync(descriptor)
        identity = (info.st_dev, info.st_ino)
    except BaseException:
        os.close(descriptor)
        os.fsync(root.descriptor)
        raise
    else:
        os.close(descriptor)
    final = os.stat(MARKER_NAME, dir_fd=root.descriptor, follow_symlinks=False)
    if not stat.S_ISREG(final.st_mode) or final.st_nlink != 1 or stat.S_IMODE(
        final.st_mode
    ) != 0o600 or (
        final.st_dev,
        final.st_ino,
    ) != identity:
        raise SystemExit(f"installation marker identity drifted: {marker}")
    os.fsync(root.descriptor)
    root.verify()
    return identity


def ensure_failure_marker(root: DirectoryBinding) -> None:
    root.verify()
    try:
        os.stat(MARKER_NAME, dir_fd=root.descriptor, follow_symlinks=False)
        return
    except FileNotFoundError:
        create_install_marker(root, b"runtime-invalid installer transaction\n")


def unlink_owned_marker(root: DirectoryBinding, identity: tuple[int, int]) -> None:
    marker = root.path / MARKER_NAME
    root.verify()
    descriptor = os.open(
        MARKER_NAME,
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        dir_fd=root.descriptor,
    )
    quarantine_name: str | None = None
    quarantine: DirectoryBinding | None = None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (
            info.st_dev,
            info.st_ino,
        ) != identity:
            raise RuntimeError(f"installation marker identity drifted: {marker}")
        quarantine_name, quarantine = create_private_directory(
            root, ".pingpong-marker-quarantine-"
        )
        os.rename(
            MARKER_NAME,
            "marker",
            src_dir_fd=root.descriptor,
            dst_dir_fd=quarantine.descriptor,
        )
        os.fsync(root.descriptor)
        os.fsync(quarantine.descriptor)
        captured = os.stat(
            "marker", dir_fd=quarantine.descriptor, follow_symlinks=False
        )
        if not stat.S_ISREG(captured.st_mode) or captured.st_nlink != 1 or (
            captured.st_dev,
            captured.st_ino,
        ) != identity:
            ensure_failure_marker(root)
            raise RuntimeError(
                f"installation marker capture raced; unowned node retained at {quarantine.path / 'marker'}"
            )
        os.unlink("marker", dir_fd=quarantine.descriptor)
        os.fsync(quarantine.descriptor)
        removed = os.fstat(descriptor)
        if removed.st_nlink != 0:
            raise RuntimeError(f"installation marker unlink raced: {marker}")
        remove_empty_private_directory(root, quarantine_name, quarantine)
        quarantine.close()
        quarantine = None
        try:
            os.stat(MARKER_NAME, dir_fd=root.descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise RuntimeError(f"installation marker path was recreated: {marker}")
    finally:
        if quarantine is not None:
            quarantine.close()
        os.close(descriptor)


def verify_challenge_identity(challenge: Path, commit: str, tree: str) -> None:
    current_commit = git_text(challenge, "rev-parse", "HEAD^{commit}")
    current_tree = git_text(challenge, "rev-parse", "HEAD^{tree}")
    if current_commit != commit or current_tree != tree:
        raise SystemExit(
            f"challenge HEAD identity drifted: {current_commit}/{current_tree} != {commit}/{tree}"
        )


def cleanup_unpublished_stage(
    stage_root: DirectoryBinding,
    stage_name: str,
    stage: DirectoryBinding,
    staged: dict[str, FileSnapshot],
) -> None:
    for name, expected in staged.items():
        try:
            current = os.stat(name, dir_fd=stage.descriptor, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if (
            not stat.S_ISREG(current.st_mode)
            or (current.st_dev, current.st_ino) != (expected.dev, expected.ino)
        ):
            raise SystemExit(
                f"unpublished installer stage identity drifted; retained at {stage.path}"
            )
        os.unlink(name, dir_fd=stage.descriptor)
    os.fsync(stage.descriptor)
    remove_empty_private_directory(stage_root, stage_name, stage)


def publish_transactionally(
    challenge: Path,
    repository: RepositoryBinding,
    parents: dict[str, DirectoryBinding],
    expected: dict[str, bytes],
    previous: dict[str, tuple[bytes, ...]],
    source_commit: str,
    source_tree: str,
) -> None:
    destinations = {relative: challenge / relative for relative in OWNED_PATHS}
    verify_destination_parents(parents)
    verify_repository_binding(repository)
    if all(
        (
            snapshot := snapshot_at(
                *destination_parent(parents, name), destinations[name]
            )
        )
        is not None
        and snapshot.data == data
        for name, data in expected.items()
    ):
        validate_worktree(
            challenge, repository, source_commit, expected, previous
        )
        verify_challenge_identity(challenge, source_commit, source_tree)
        verify_destination_parents(parents)
        return

    injection = os.environ.get("PINGPONG_INSTALL_INJECT_FAILURE")
    valid_injections = {"after-rust", "after-binding", "after-cargo", "after-lock"}
    if injection is not None and injection not in valid_injections:
        raise SystemExit(f"unknown publication failure injection: {injection}")

    marker = challenge / MARKER_NAME
    stage_root = parents[".git"]
    stage_name, stage = create_private_directory(
        stage_root, ".pingpong-install-stage-"
    )
    staged: dict[str, FileSnapshot] = {}
    marker_identity: tuple[int, int] | None = None
    try:
        for index, (relative, data) in enumerate(expected.items()):
            stage_file = f"new-{index:02d}"
            staged[stage_file] = stage_regular_file(stage, stage_file, data)

        verify_destination_parents(parents)
        verify_repository_binding(repository)
        validate_worktree(
            challenge, repository, source_commit, expected, previous
        )
        verify_challenge_identity(challenge, source_commit, source_tree)
        baselines = {
            relative: snapshot_at(
                *destination_parent(parents, relative), destinations[relative]
            )
            for relative in OWNED_PATHS
        }
        verify_destination_parents(parents)
        marker_identity = create_install_marker(
            parents["."],
            b"source_commit=522d00296ab014b0f4d128915b53851516f17f4d\n"
            b"binding_sha256=82c6e68ef58a3420cda948da9c4125bfb2fadd757221d4d4299ad087cc2e3c12\n",
        )
        published = (
            ("src/bin/pingpong_filter.rs", "after-rust"),
            ("src/bin/pingpong_binding.rs", "after-binding"),
            ("Cargo.toml", "after-cargo"),
            ("Cargo.lock", "after-lock"),
        )
        stage_names = {
            relative: f"new-{tuple(expected).index(relative):02d}"
            for relative in expected
        }
        for relative, failure_point in published:
            parent, basename = destination_parent(parents, relative)
            current = snapshot_at(parent, basename, destinations[relative])
            if current != baselines[relative]:
                raise RuntimeError(
                    f"installer destination changed before publication: {relative}"
                )
            stage_name_for_file = stage_names[relative]
            staged_current = snapshot_at(
                stage, stage_name_for_file, stage.path / stage_name_for_file
            )
            if staged_current != staged[stage_name_for_file]:
                raise RuntimeError(f"installer stage changed before publication: {relative}")
            os.replace(
                stage_name_for_file,
                basename,
                src_dir_fd=stage.descriptor,
                dst_dir_fd=parent.descriptor,
            )
            os.fsync(parent.descriptor)
            installed = snapshot_at(parent, basename, destinations[relative])
            wanted_stage = staged[stage_name_for_file]
            if (
                installed is None
                or installed.data != expected[relative]
                or (installed.dev, installed.ino)
                != (wanted_stage.dev, wanted_stage.ino)
                or installed.mode != INSTALLED_MODE
            ):
                raise RuntimeError(f"installed bytes failed validation: {relative}")
            del staged[stage_name_for_file]
            if injection == failure_point:
                raise RuntimeError(f"injected publication failure {failure_point}")

        os.fsync(stage.descriptor)
        remove_empty_private_directory(stage_root, stage_name, stage)
        stage.close()
        stage = None
        verify_destination_parents(parents)
        verify_repository_binding(repository)
        verify_challenge_identity(challenge, source_commit, source_tree)
        validate_worktree(
            challenge,
            repository,
            source_commit,
            expected,
            previous,
            marker_identity,
        )
        verify_challenge_identity(challenge, source_commit, source_tree)
        verify_repository_binding(repository)
        verify_destination_parents(parents)
        unlink_owned_marker(parents["."], marker_identity)
    except BaseException as error:
        if marker_identity is None:
            try:
                cleanup_unpublished_stage(stage_root, stage_name, stage, staged)
                stage.close()
                stage = None
            except BaseException as cleanup_error:
                raise SystemExit(
                    f"{error}; unpublished stage cleanup failed: {cleanup_error}; "
                    f"evidence retained at {stage.path}"
                ) from error
            raise
        try:
            ensure_failure_marker(parents["."])
        except BaseException as marker_error:
            raise SystemExit(
                f"{error}; fail-closed marker recovery failed: {marker_error}; "
                f"discard this disposable worktree"
            ) from error
        raise SystemExit(
            f"{error}; runtime-invalid marker retained at {marker}; "
            "discard this disposable worktree"
        ) from error
    finally:
        if stage is not None:
            stage.close()


def install(challenge: Path, binding_path: Path) -> None:
    reject_git_environment()
    challenge = challenge.resolve(strict=True)
    binding_path = binding_path.resolve(strict=True)
    repository = bind_repository(challenge)
    parents = open_destination_parents(challenge)
    rust_path = ROOT / "pingpong_filter.rs"
    try:
        binding_bytes = read_regular_snapshot(binding_path)
        rust_bytes = read_regular_snapshot(rust_path)
        try:
            binding = binding_bytes.decode("utf-8")
            rust = rust_bytes.decode("utf-8")
        except UnicodeDecodeError as error:
            raise SystemExit("installer Rust sources must be valid UTF-8") from error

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
        got_binding_sha = hashlib.sha256(binding_bytes).hexdigest()
        if got_binding_sha != want_binding_sha:
            raise SystemExit(
                f"binding SHA-256 {got_binding_sha} != pinned {want_binding_sha}"
            )

        verify_repository_binding(repository)
        verify_challenge_identity(challenge, want_commit, want_tree)

        pristine_cargo = git_object_bytes(challenge, f"{want_commit}:Cargo.toml")
        if pristine_cargo is None:
            raise SystemExit("bound challenge commit has no Cargo.toml")
        pristine_lock = git_object_bytes(challenge, f"{want_commit}:Cargo.lock")
        if pristine_lock is None:
            raise SystemExit("bound challenge commit has no Cargo.lock")
        expected = {
            "Cargo.toml": expected_cargo_bytes(pristine_cargo),
            "Cargo.lock": expected_lock_bytes(pristine_lock),
            "src/bin/pingpong_filter.rs": rust_bytes,
            "src/bin/pingpong_binding.rs": binding_bytes,
        }
        previous_rust = tuple(
            implementation
            for commit in PREVIOUS_IMPLEMENTATION_COMMITS
            if (
                implementation := git_object_bytes(
                    ROOT, f"{commit}:pingpong_filter.rs"
                )
            )
            is not None
        )
        if not previous_rust:
            previous_rust = (expected["src/bin/pingpong_filter.rs"],)
        previous = {
            "Cargo.toml": (
                expected_cargo_bytes(pristine_cargo, include_sha2=False),
            ),
            "Cargo.lock": (pristine_lock,),
            "src/bin/pingpong_filter.rs": previous_rust,
            "src/bin/pingpong_binding.rs": (binding_bytes,),
        }
        validate_worktree(
            challenge, repository, want_commit, expected, previous
        )
        verify_challenge_identity(challenge, want_commit, want_tree)
        publish_transactionally(
            challenge,
            repository,
            parents,
            expected,
            previous,
            want_commit,
            want_tree,
        )
    finally:
        close_destination_parents(parents)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--challenge", type=Path, required=True)
    parser.add_argument("--binding", type=Path, required=True)
    args = parser.parse_args()
    install(args.challenge, args.binding)


if __name__ == "__main__":
    main()
