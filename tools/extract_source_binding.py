#!/usr/bin/env python3
import argparse
import hashlib
import re
import subprocess
from pathlib import Path


EXPECTED_SOURCE_COMMIT = "7eae1860027d9cc8b311d08d95c2b8b7f9ea0f89"
EXPECTED_SOURCE_TREE = "35f7f7dda756748daaebd2e0f0bcf2d81fc473d2"
EXPECTED_SOURCE_PARENT_COMMIT = "64f9aaa510b338041bc15d54b32c97fc2f1f5442"
EXPECTED_SOURCE_PARENT_TREE = "ee4501ca7700ca90227d0ccb0ea109f9f0a4d2e7"
EXPECTED_ROUNDS_DIV = 694
EXPECTED_ROUNDS_MUL = 693
EXPECTED_ROUNDS_DEFAULT = 704
EXPECTED_WIDTH_SCHEDULE_SHA256 = (
    "26b8f32e7b30f9b7b5ceef4a88f351d8bc0621baf26708efff6d05208675fbab"
)
EXPECTED_WIDTH_REPAIR_SHA256 = (
    "ed0650b620e8a8260415c84c0b8354dc17f2e25ade3255cfbe4e107738b4d4eb"
)
EXPECTED_DEFAULTS = {
    "SUB4_PP_REPLAY_FOLD_WINDOW": 54,
    "SUB4_PP_REPLAY_FOLD_WINDOW_MUL": 53,
    "SUB4_PP_ENDPOINT_FOLD_WINDOW": 26,
    "SUB4_PP_REPLAY_FLAG_COMPARE": 22,
    "SUB4_PP_REPLAY_CHUNK_COMPARE": 22,
}
EXPECTED_CANDIDATE_NONCE = 1_200_595_782_693
EXPECTED_GENERIC_S2_BLOCKS = {
    "selector": (
        "fn generic_s2_elision_enabled() -> bool {",
        "\n\nfn toggle_local_s2_host",
        "14dde6e1b105a51407881855f0dc18107f4c648ac2399fc3a5d8e29edafc434c",
    ),
    "local host": (
        "fn toggle_local_s2_host(",
        "\n\n/// Toggle the retained",
        "84a566c6f6b7820ce2d2101bbf4c2963749d2921b2ad9f52e077ec98e57956af",
    ),
    "checkpoint host": (
        "fn toggle_checkpoint_s2_host(",
        "\n\n/// REPORT5",
        "83b3efa097970eb941cda9186320045e0e6e9c1afe49265389d1bf25dc9a1fed",
    ),
    "walk forward": (
        "fn walk_round2_with_s1_host(",
        "\n\n/// One forward walk round",
        "ec11005ab05310054edf4a14d90d49a9117d8aafef7eb84c02fac2a9928427e8",
    ),
    "walk reverse": (
        "fn walk_back_round2_with_s1_host(",
        "\n\n/// Forward walk with both",
        "c3052d36f1fb33afafbf6bf605779c7a011661b3662a03051acf28af51b1e651",
    ),
}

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


def git_environment() -> dict[str, str]:
    """Return a non-inheriting Git environment for immutable object reads."""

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


def git_command(path: Path, *args: str) -> list[str]:
    return [GIT, *GIT_FIXED_ARGS, "-C", str(path), *args]


def exactly_one(pattern: str, text: str, label: str) -> re.Match[str]:
    rows = list(re.finditer(pattern, text, re.S))
    if len(rows) != 1:
        raise ValueError(f"{label} must occur exactly once; found {len(rows)}")
    return rows[0]


def numbers(body: str) -> list[int]:
    return [
        int(token.replace("_", ""))
        for token in re.findall(r"\b[0-9][0-9_]*\b", body)
    ]


def numbers_sha256(values: list[int]) -> str:
    encoded = ",".join(map(str, values)).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def validate_generic_s2_source(text: str) -> None:
    """Bind the exact Q1263 selector and its four materialization blocks."""
    for label, (start, end, expected_sha256) in EXPECTED_GENERIC_S2_BLOCKS.items():
        match = exactly_one(
            re.escape(start) + r"(.*?)" + re.escape(end),
            text,
            f"generic_s2 {label}",
        )
        block = (start + match.group(1)).encode("utf-8")
        if hashlib.sha256(block).hexdigest() != expected_sha256:
            raise ValueError(f"generic_s2 {label} exact binding mismatch")


def extract_pingpong(text: str) -> dict:
    rounds_default = int(
        exactly_one(
            r"const ROUNDS_DEFAULT: usize = ([0-9_]+);",
            text,
            "ROUNDS_DEFAULT",
        )
        .group(1)
        .replace("_", "")
    )
    sched_match = exactly_one(
        r"const WIDTH_SCHEDULE: \[u16; ([0-9_]+)\] = \[(.*?)\];",
        text,
        "WIDTH_SCHEDULE",
    )
    repair_match = exactly_one(
        r"const WIDTH_REPAIR: \[u16; ([0-9_]+)\] = \[(.*?)\];",
        text,
        "WIDTH_REPAIR",
    )
    schedule, repair = numbers(sched_match.group(2)), numbers(repair_match.group(2))
    if len(schedule) != int(sched_match.group(1)) or len(repair) != int(
        repair_match.group(1)
    ):
        raise ValueError("declared width-array length does not match literals")
    if rounds_default != EXPECTED_ROUNDS_DEFAULT:
        raise ValueError(
            "ROUNDS_DEFAULT exact binding mismatch: "
            f"found {rounds_default}, expected {EXPECTED_ROUNDS_DEFAULT}"
        )
    if numbers_sha256(schedule) != EXPECTED_WIDTH_SCHEDULE_SHA256:
        raise ValueError("WIDTH_SCHEDULE exact binding mismatch")
    if numbers_sha256(repair) != EXPECTED_WIDTH_REPAIR_SHA256:
        raise ValueError("WIDTH_REPAIR exact binding mismatch")
    if len(schedule) > rounds_default:
        raise ValueError("WIDTH_SCHEDULE exceeds ROUNDS_DEFAULT")
    exactly_one(
        r'fn width_round_index\([^)]*\) -> usize \{\s*'
        r'if std::env::var\("SUB4_PP_WIDTH_RESCALE"\)'
        r'\.is_ok_and\(\|v\| v == "0"\) \{\s*return round;\s*\}',
        text,
        "rescale default",
    )
    value_width = exactly_one(
        r"fn value_width\(round: usize\) -> usize \{(.*?)\n\}\n\n"
        r"fn value_width_linear",
        text,
        "value_width",
    ).group(1)
    fallback = int(
        exactly_one(
            r"\n\s*return ([0-9_]+);\s*\n\s*\}\s*\n\s*"
            r"value_width_linear\(round\)\s*$",
            value_width,
            "value_width fallback",
        )
        .group(1)
        .replace("_", "")
    )
    if fallback != 8:
        raise ValueError(
            f"value_width fallback exact binding mismatch: found {fallback}, expected 8"
        )
    schedule.extend([fallback] * (rounds_default - len(schedule)))
    return {
        "rounds_default": rounds_default,
        "width_schedule": schedule,
        "width_repair": repair,
        "rescale_default": True,
    }


def default_env(text: str, name: str) -> int:
    match = exactly_one(
        rf'set_default_env\("{re.escape(name)}", "([0-9_]+)"\);', text, name
    )
    value = int(match.group(1).replace("_", ""))
    expected = EXPECTED_DEFAULTS.get(name)
    if expected is None:
        raise ValueError(f"unsupported exact default {name}")
    if value != expected:
        raise ValueError(
            f"{name} exact binding mismatch: found {value}, expected {expected}"
        )
    return value


def candidate_nonce_default(text: str) -> int:
    value = int(
        exactly_one(
            r'std::env::var\("SUB4_PINGPONG_TAIL_NONCE"\)\s*'
            r'\.unwrap_or_default\(\)\s*\.parse::<u64>\(\)\s*'
            r'\.unwrap_or\(([0-9_]+)\);',
            text,
            "SUB4_PINGPONG_TAIL_NONCE fallback",
        )
        .group(1)
        .replace("_", "")
    )
    if value != EXPECTED_CANDIDATE_NONCE:
        raise ValueError(
            "SUB4_PINGPONG_TAIL_NONCE fallback exact binding mismatch: "
            f"found {value}, expected {EXPECTED_CANDIDATE_NONCE}"
        )
    return value


def git(path: Path, *args: str) -> str:
    return subprocess.check_output(
        git_command(path, *args), env=git_environment(), text=True
    ).strip()


def git_blob(path: Path, commit: str, source_path: str) -> str:
    return subprocess.check_output(
        git_command(path, "show", f"{commit}:{source_path}"),
        env=git_environment(),
        text=True,
    )


def extract_binding(challenge: Path, rounds_div: int, rounds_mul: int) -> dict:
    if (rounds_div, rounds_mul) != (EXPECTED_ROUNDS_DIV, EXPECTED_ROUNDS_MUL):
        raise ValueError(
            "round geometry mismatch: "
            f"found {rounds_div}/{rounds_mul}, "
            f"expected {EXPECTED_ROUNDS_DIV}/{EXPECTED_ROUNDS_MUL}"
        )
    commit = git(challenge, "rev-parse", "HEAD^{commit}")
    if commit != EXPECTED_SOURCE_COMMIT:
        raise ValueError(
            f"source commit mismatch: found {commit}, expected {EXPECTED_SOURCE_COMMIT}"
        )
    tree = git(challenge, "rev-parse", f"{commit}^{{tree}}")
    if tree != EXPECTED_SOURCE_TREE:
        raise ValueError(
            f"source tree mismatch: found {tree}, expected {EXPECTED_SOURCE_TREE}"
        )
    parent = git(challenge, "rev-parse", f"{commit}^")
    if parent != EXPECTED_SOURCE_PARENT_COMMIT:
        raise ValueError(
            "source parent mismatch: "
            f"found {parent}, expected {EXPECTED_SOURCE_PARENT_COMMIT}"
        )
    parent_tree = git(challenge, "rev-parse", f"{parent}^{{tree}}")
    if parent_tree != EXPECTED_SOURCE_PARENT_TREE:
        raise ValueError(
            "source parent tree mismatch: "
            f"found {parent_tree}, expected {EXPECTED_SOURCE_PARENT_TREE}"
        )
    pingpong_source = git_blob(challenge, commit, "src/point_add/pingpong_div.rs")
    validate_generic_s2_source(pingpong_source)
    ping = extract_pingpong(pingpong_source)
    route = git_blob(challenge, commit, "src/point_add/mod.rs")
    return {
        "schema": "pingpong-source-binding-v3",
        "source_commit": commit,
        "source_tree": tree,
        "source_parent_commit": parent,
        "source_parent_tree": parent_tree,
        **ping,
        "rounds_div": rounds_div,
        "rounds_mul": rounds_mul,
        "candidate_nonce": candidate_nonce_default(route),
        "fold_div": default_env(route, "SUB4_PP_REPLAY_FOLD_WINDOW"),
        "fold_mul": default_env(route, "SUB4_PP_REPLAY_FOLD_WINDOW_MUL"),
        "endpoint_fold": default_env(route, "SUB4_PP_ENDPOINT_FOLD_WINDOW"),
        "flag_compare": default_env(route, "SUB4_PP_REPLAY_FLAG_COMPARE"),
        "chunk_compare": default_env(route, "SUB4_PP_REPLAY_CHUNK_COMPARE"),
    }


def rust_array(name: str, values: list[int]) -> str:
    return (
        f"pub const {name}: [u16; {len(values)}] = [\n    "
        + ", ".join(map(str, values))
        + ",\n];\n"
    )


def render(binding: dict) -> str:
    scalar = "\n".join(
        [
            f'pub const BINDING_SCHEMA: &str = "{binding["schema"]}";',
            f'pub const SOURCE_COMMIT: &str = "{binding["source_commit"]}";',
            f'pub const SOURCE_TREE: &str = "{binding["source_tree"]}";',
            f'pub const SOURCE_PARENT_COMMIT: &str = "{binding["source_parent_commit"]}";',
            f'pub const SOURCE_PARENT_TREE: &str = "{binding["source_parent_tree"]}";',
            *[
                f"pub const {name}: usize = {binding[key]};"
                for name, key in (
                    ("ROUNDS_DEFAULT", "rounds_default"),
                    ("CANDIDATE_NONCE", "candidate_nonce"),
                    ("ROUNDS_DIV", "rounds_div"),
                    ("ROUNDS_MUL", "rounds_mul"),
                    ("FOLD_DIV", "fold_div"),
                    ("FOLD_MUL", "fold_mul"),
                    ("ENDPOINT_FOLD", "endpoint_fold"),
                    ("FLAG_COMPARE", "flag_compare"),
                    ("CHUNK_COMPARE", "chunk_compare"),
                )
            ],
        ]
    )
    return (
        "// @generated; do not edit.\n"
        + scalar
        + "\n"
        + rust_array("WIDTH_SCHEDULE", binding["width_schedule"])
        + rust_array("WIDTH_REPAIR", binding["width_repair"])
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--challenge", type=Path, required=True)
    ap.add_argument("--rounds-div", type=int, required=True)
    ap.add_argument("--rounds-mul", type=int, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ns = ap.parse_args()
    ns.output.parent.mkdir(parents=True, exist_ok=True)
    ns.output.write_text(
        render(extract_binding(ns.challenge, ns.rounds_div, ns.rounds_mul))
    )


if __name__ == "__main__":
    main()
