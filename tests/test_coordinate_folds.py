#!/usr/bin/env python3
"""Deterministic source-locked tests for the circuit-exact coordinate folds."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RUST_PATH = ROOT / "pingpong_filter.rs"
CUDA_PATH = ROOT / "gpu_filter" / "pingpong_filter.cu"

WIDTH = 256
COORD_FOLD_BITS = 53
FC = 0x1000003D1
MASK256 = (1 << WIDTH) - 1
FOLD_MASK = (1 << COORD_FOLD_BITS) - 1

RUST_BEGIN = "// BEGIN CIRCUIT-EXACT COORDINATE FOLDS"
RUST_END = "// END CIRCUIT-EXACT COORDINATE FOLDS"
CUDA_BEGIN = "// BEGIN CIRCUIT-EXACT COORDINATE FOLDS"
CUDA_END = "// END CIRCUIT-EXACT COORDINATE FOLDS"


def ripple_add(a: int, b: int, width: int) -> tuple[int, int]:
    """Independent bit-cell ripple add; return (low width bits, carry-out)."""
    out = 0
    carry = 0
    for bit in range(width):
        total = ((a >> bit) & 1) + ((b >> bit) & 1) + carry
        out |= (total & 1) << bit
        carry = total >> 1
    return out, carry


def fold_reference(value: int) -> int:
    """Complement low 53, add F with a dropped carry, then uncomplement."""
    low = value & FOLD_MASK
    complemented = low ^ FOLD_MASK
    folded, _dropped_carry = ripple_add(complemented, FC, COORD_FOLD_BITS)
    return (value & ~FOLD_MASK) | (folded ^ FOLD_MASK)


def coord_add_reference(reg: int, coord: int) -> int:
    out, carry = ripple_add(reg, coord, WIDTH)
    if carry:
        folded, _dropped_carry = ripple_add(out & FOLD_MASK, FC, COORD_FOLD_BITS)
        out = (out & ~FOLD_MASK) | folded
    return out


def coord_sub_reference(reg: int, coord: int) -> int:
    summed, carry = ripple_add(reg ^ MASK256, coord, WIDTH)
    out = summed ^ MASK256
    return fold_reference(out) if carry else out


def coord_rsub_reference(reg: int, coord: int) -> int:
    coord_plus_one, _dropped_carry = ripple_add(coord, 1, WIDTH)
    out, carry = ripple_add(reg ^ MASK256, coord_plus_one, WIDTH)
    return out if carry else fold_reference(out)


FOLD_CASES = (
    0,
    1,
    FC - 1,
    FC,
    FC + 1,
    (1 << COORD_FOLD_BITS) - FC - 1,
    (1 << COORD_FOLD_BITS) - FC,
    FOLD_MASK - 1,
    FOLD_MASK,
    1 << COORD_FOLD_BITS,
    (1 << 64) - 1,
    (1 << 255) | FC,
)

ADD_CASES = (
    (0, 0),
    (1, 0),
    (0, 1),
    (FC, FC),
    (FOLD_MASK, 1),
    (MASK256 - FC, 1),
    (MASK256, 1),
    (MASK256, 1 << COORD_FOLD_BITS),
    (MASK256 - FC, FC + 1),
    (MASK256 - FC, (1 << COORD_FOLD_BITS) + FC),
)

SUB_CASES = (
    (0, 0),
    (1, 0),
    (0, 1),
    (FC, FC),
    (FC, FC + 1),
    (FC + 1, FC),
    (0, 1 << COORD_FOLD_BITS),
    (1 << COORD_FOLD_BITS, 0),
    (FOLD_MASK, 1 << COORD_FOLD_BITS),
    (1 << COORD_FOLD_BITS, FOLD_MASK),
    (1 << 64, (1 << 64) + FC + 1),
    ((1 << 64) + FC + 1, 1 << 64),
    (1 << 255, (1 << 255) + 1),
    ((1 << 255) + 1, 1 << 255),
    (MASK256 - 1, MASK256),
    (MASK256, MASK256 - 1),
    (0, MASK256),
    (MASK256, 0),
)


def limbs(value: int) -> tuple[int, int, int, int]:
    return tuple((value >> (64 * i)) & ((1 << 64) - 1) for i in range(4))


def rust_u4(value: int) -> str:
    return "[" + ", ".join(f"0x{x:016x}u64" for x in limbs(value)) + "]"


def cpp_u4(value: int) -> str:
    return "{" + ", ".join(f"0x{x:016x}ULL" for x in limbs(value)) + "}"


def extract_block(source: str, begin: str, end: str, label: str) -> str:
    assert source.count(begin) == 1, f"{label}: missing or duplicate begin marker"
    assert source.count(end) == 1, f"{label}: missing or duplicate end marker"
    return source.split(begin, 1)[1].split(end, 1)[0]


def check_source_structure(rust_source: str, cuda_source: str) -> None:
    rust_point_add = rust_source.split("fn point_add_classical_traced", 1)[1].split(
        "// Fiat-Shamir: prefix checkpoint", 1
    )[0]
    assert rust_point_add.count("coord_add_circuit(") == 2
    assert rust_point_add.count("coord_sub_circuit(") == 6
    assert rust_point_add.count("coord_rsub_circuit(") == 2

    cuda_point_add = cuda_source.split("__device__ void point_add_classical", 1)[1].split(
        "__device__ int shot_verdict", 1
    )[0]
    assert cuda_point_add.count("coord_add_circuit(") == 1
    assert cuda_point_add.count("coord_sub_circuit(") == 3
    assert cuda_point_add.count("coord_rsub_circuit(") == 1

    # Coordinate folds stay independent of the now checkpoint-owned CUDA
    # geometry.  The sealed checkpoint supplies split folds and domains.
    assert 'include!("pingpong_binding.rs")' in rust_source
    assert "fn from_binding() -> Self" in rust_source
    assert "fold_div: bound::FOLD_DIV as u32" in rust_source
    assert "fold_mul: bound::FOLD_MUL as u32" in rust_source
    assert "const EXACT_N_OPS: u64 = 12_550_038;" in rust_source
    assert 'const CHECKPOINT_MAGIC: &[u8; 8] = b"PPFSCKP2";' in rust_source
    assert "VALIDATED_OPS" not in rust_source
    assert "c_fold_div, c_fold_mul" in cuda_source
    assert "c_endpoint_div_m, c_endpoint_mul_m, c_round1_m, c_seed_m" in cuda_source
    assert "walk_back_round(u, v, wp, r, sign, wr, c_fold_div)" in cuda_source
    assert "smdapf(nt, sign ^ 1ULL, x, y, c_fold_mul)" in cuda_source
    assert "SUB4_PP_ROUNDS_MUL" not in cuda_source
    assert "SUB4_PP_REPLAY_FOLD_WINDOW" not in cuda_source
    assert "BREAK_1" not in cuda_source


def check_pre_fix_mutations_are_rejected(rust_source: str, cuda_source: str) -> None:
    field_modulus = (1 << WIDTH) - FC
    assert coord_add_reference(MASK256 - FC, 1) == field_modulus
    assert (MASK256 - FC + 1) % field_modulus == 0
    assert any(
        coord_add_reference(reg, coord) != (reg + coord) % field_modulus
        for reg, coord in ADD_CASES
        if reg < field_modulus and coord < field_modulus
    ), "test vectors do not distinguish coord_add from the pre-fix field addition"
    assert any(
        coord_sub_reference(reg, coord) != (reg - coord) % field_modulus
        for reg, coord in SUB_CASES
        if reg < field_modulus and coord < field_modulus
    ), "test vectors do not distinguish coord_sub from the pre-fix field subtraction"
    assert any(
        coord_rsub_reference(reg, coord) != (coord - reg) % field_modulus
        for reg, coord in SUB_CASES
        if reg < field_modulus and coord < field_modulus
    ), "test vectors do not distinguish coord_rsub from the pre-fix field subtraction"

    rust_mutant = rust_source.replace(
        "let dx = coord_sub_circuit(tx, ox);", "let dx = fe_sub(tx, ox);", 1
    )
    assert rust_mutant != rust_source
    try:
        check_source_structure(rust_mutant, cuda_source)
    except AssertionError:
        pass
    else:
        raise AssertionError("Rust pre-fix call-site mutation was not rejected")

    rust_add_mutant = rust_source.replace(
        "let mut x = coord_add_circuit(&dxr, &ox3);",
        "let mut x = fe_add(&fe_norm(&dxr), &ox3);",
        1,
    )
    assert rust_add_mutant != rust_source
    try:
        check_source_structure(rust_add_mutant, cuda_source)
    except AssertionError:
        pass
    else:
        raise AssertionError("Rust pre-fix coord_add call-site mutation was not rejected")

    cuda_mutant = cuda_source.replace(
        "coord_sub_circuit(dx, tx, ox);", "fe_sub(dx, tx, ox);", 1
    )
    assert cuda_mutant != cuda_source
    try:
        check_source_structure(rust_source, cuda_mutant)
    except AssertionError:
        pass
    else:
        raise AssertionError("CUDA pre-fix call-site mutation was not rejected")

    cuda_add_mutant = cuda_source.replace(
        "coord_add_circuit(x, dxr, ox3);", "fe_add(x, dxr, ox3);", 1
    )
    assert cuda_add_mutant != cuda_source
    try:
        check_source_structure(rust_source, cuda_add_mutant)
    except AssertionError:
        pass
    else:
        raise AssertionError("CUDA pre-fix coord_add call-site mutation was not rejected")


def run_rust_helper_tests(rust_source: str) -> None:
    rustc = shutil.which("rustc")
    assert rustc is not None, "rustc is required"
    helper_block = extract_block(rust_source, RUST_BEGIN, RUST_END, "Rust")

    assertions: list[str] = []
    for value in FOLD_CASES:
        assertions.append(
            "{ let mut got = %s; coord_fold_f_complemented(&mut got); "
            "assert_eq!(got, %s); }" % (rust_u4(value), rust_u4(fold_reference(value)))
        )
    for reg, coord in ADD_CASES:
        assertions.append(
            "assert_eq!(coord_add_circuit(&%s, &%s), %s);"
            % (rust_u4(reg), rust_u4(coord), rust_u4(coord_add_reference(reg, coord)))
        )
    for reg, coord in SUB_CASES:
        assertions.append(
            "assert_eq!(coord_sub_circuit(&%s, &%s), %s);"
            % (rust_u4(reg), rust_u4(coord), rust_u4(coord_sub_reference(reg, coord)))
        )
        assertions.append(
            "assert_eq!(coord_rsub_circuit(&%s, &%s), %s);"
            % (rust_u4(reg), rust_u4(coord), rust_u4(coord_rsub_reference(reg, coord)))
        )

    harness = f"""
type U4 = [u64; 4];
const FC: u64 = 0x1000003d1;
const ONE4: U4 = [1, 0, 0, 0];

fn u4_addc(a: &U4, b: &U4) -> (U4, u64) {{
    let mut r = [0u64; 4];
    let mut c = 0u64;
    for i in 0..4 {{
        let s = (a[i] as u128) + (b[i] as u128) + (c as u128);
        r[i] = s as u64;
        c = (s >> 64) as u64;
    }}
    (r, c)
}}

fn u4_not(a: &U4) -> U4 {{ [!a[0], !a[1], !a[2], !a[3]] }}

{helper_block}

fn main() {{
    {chr(10).join(assertions)}
}}
"""
    with tempfile.TemporaryDirectory(prefix="coordinate-fold-rust-") as tmp:
        source_path = Path(tmp) / "harness.rs"
        binary_path = Path(tmp) / "harness"
        source_path.write_text(harness)
        subprocess.run(
            [rustc, "--edition=2021", str(source_path), "-o", str(binary_path)], check=True
        )
        subprocess.run([str(binary_path)], check=True)


def run_cuda_helper_tests(cuda_source: str) -> None:
    cxx = shutil.which("c++")
    assert cxx is not None, "a C++ compiler is required"
    helper_block = extract_block(cuda_source, CUDA_BEGIN, CUDA_END, "CUDA")

    assertions: list[str] = []
    for value in FOLD_CASES:
        assertions.append(
            "{ u64 got[] = %s; const u64 expected[] = %s; "
            "coord_fold_f_complemented(got); assert(eq4(got, expected)); }"
            % (cpp_u4(value), cpp_u4(fold_reference(value)))
        )
    for reg, coord in ADD_CASES:
        add_expected = coord_add_reference(reg, coord)
        assertions.append(
            "{ const u64 reg[] = %s, coord[] = %s, expected[] = %s; u64 got[4]; "
            "coord_add_circuit(got, reg, coord); assert(eq4(got, expected)); }"
            % (cpp_u4(reg), cpp_u4(coord), cpp_u4(add_expected))
        )
    for reg, coord in SUB_CASES:
        sub_expected = coord_sub_reference(reg, coord)
        rsub_expected = coord_rsub_reference(reg, coord)
        assertions.append(
            "{ const u64 reg[] = %s, coord[] = %s, expected[] = %s; u64 got[4]; "
            "coord_sub_circuit(got, reg, coord); assert(eq4(got, expected)); }"
            % (cpp_u4(reg), cpp_u4(coord), cpp_u4(sub_expected))
        )
        assertions.append(
            "{ const u64 reg[] = %s, coord[] = %s, expected[] = %s; u64 got[4]; "
            "coord_rsub_circuit(got, reg, coord); assert(eq4(got, expected)); }"
            % (cpp_u4(reg), cpp_u4(coord), cpp_u4(rsub_expected))
        )

    harness = f"""
#include <cassert>
#include <cstdint>
typedef unsigned long long u64;
#define __host__
#define __device__
#define __forceinline__ inline
#define FCV 0x1000003d1ULL

inline u64 u4_addc(u64 r[4], const u64 a[4], const u64 b[4]) {{
    u64 c = 0;
    for (int i = 0; i < 4; ++i) {{
        u64 s = a[i] + b[i]; u64 c1 = (s < a[i]);
        u64 s2 = s + c; u64 c2 = (s2 < s);
        r[i] = s2; c = c1 | c2;
    }}
    return c;
}}

inline void u4_not(u64 r[4], const u64 a[4]) {{
    for (int i = 0; i < 4; ++i) r[i] = ~a[i];
}}

inline bool eq4(const u64 a[4], const u64 b[4]) {{
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}}

{helper_block}

int main() {{
    {chr(10).join(assertions)}
}}
"""
    with tempfile.TemporaryDirectory(prefix="coordinate-fold-cuda-host-") as tmp:
        source_path = Path(tmp) / "harness.cpp"
        binary_path = Path(tmp) / "harness"
        source_path.write_text(harness)
        subprocess.run([cxx, "-std=c++17", str(source_path), "-o", str(binary_path)], check=True)
        subprocess.run([str(binary_path)], check=True)


def main() -> None:
    rust_source = RUST_PATH.read_text()
    cuda_source = CUDA_PATH.read_text()
    check_source_structure(rust_source, cuda_source)
    check_pre_fix_mutations_are_rejected(rust_source, cuda_source)
    run_rust_helper_tests(rust_source)
    run_cuda_helper_tests(cuda_source)
    print(
        f"PASS: source structure, pre-fix mutations, {len(FOLD_CASES)} fold cases, "
        f"{len(ADD_CASES)} addition pairs, and {len(SUB_CASES)} subtraction pairs "
        "(Rust + CUDA host extraction)"
    )


if __name__ == "__main__":
    main()
