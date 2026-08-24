#!/usr/bin/env python3
import argparse
import re
import subprocess
from pathlib import Path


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
    if len(schedule) > rounds_default:
        raise ValueError("WIDTH_SCHEDULE exceeds ROUNDS_DEFAULT")
    schedule.extend([8] * (rounds_default - len(schedule)))
    exactly_one(
        r'fn width_round_index\([^)]*\) -> usize \{\s*'
        r'if std::env::var\("SUB4_PP_WIDTH_RESCALE"\)'
        r'\.is_ok_and\(\|v\| v == "0"\) \{\s*return round;\s*\}',
        text,
        "rescale default",
    )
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
    return int(match.group(1).replace("_", ""))


def git(path: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(path), *args], text=True
    ).strip()


def extract_binding(challenge: Path, rounds_div: int, rounds_mul: int) -> dict:
    commit = git(challenge, "rev-parse", "HEAD^{commit}")
    tree = git(challenge, "rev-parse", "HEAD^{tree}")
    ping = extract_pingpong(
        (challenge / "src/point_add/pingpong_div.rs").read_text()
    )
    route = (challenge / "src/point_add/mod.rs").read_text()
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
