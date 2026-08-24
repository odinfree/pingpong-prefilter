#!/usr/bin/env python3
import argparse
import hashlib
import re
import subprocess
from pathlib import Path


EXPECTED_SOURCE_COMMIT = "522d00296ab014b0f4d128915b53851516f17f4d"
EXPECTED_SOURCE_TREE = "eab2326ce33549eceeb5c10aa64eae33f148b0ac"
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


def git(path: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(path), *args], text=True
    ).strip()


def git_blob(path: Path, commit: str, source_path: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(path), "show", f"{commit}:{source_path}"], text=True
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
    ping = extract_pingpong(
        git_blob(challenge, commit, "src/point_add/pingpong_div.rs")
    )
    route = git_blob(challenge, commit, "src/point_add/mod.rs")
    return {
        "schema": "pingpong-source-binding-v2",
        "source_commit": commit,
        "source_tree": tree,
        **ping,
        "rounds_div": rounds_div,
        "rounds_mul": rounds_mul,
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
            *[
                f"pub const {name}: usize = {binding[key]};"
                for name, key in (
                    ("ROUNDS_DEFAULT", "rounds_default"),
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
