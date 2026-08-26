#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FIXTURE="$ROOT/tests/fixtures/r695_w1265_cpu_fixed32.txt"
CHECKPOINT_B64="$ROOT/tests/fixtures/r695_w1265.ppfsckp2.b64"
DEVICE="${CUDA_DEVICE:-0}"
PARITY_TIMEOUT_SECONDS="${PARITY_TIMEOUT_SECONDS:-900}"
EXPECTED_FIXTURE_SHA256="3020a188d8f2b18d040bc322f065a01d24bd6678ffbd6d6d9743305a7cf72fa9"
EXPECTED_B64_SHA256="9a0190eb89396ea5fffe4662a1b2ac2548000551526c4a0d71e1debc86417e59"
EXPECTED_CHECKPOINT_SHA256="8e7d46e51bd99e6555edffab89553902f1e12c03173e96cfe300df898de65607"
EXPECTED_OPS_SHA256="580e4aab1d9ea6361e412ad432bc0a719d7655114b621f0d419ebd6acd154a8f"

fail() {
  printf 'r695-sm89-parity: %s\n' "$*" >&2
  exit 1
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    fail "sha256sum or shasum is required"
  fi
}

case "$PARITY_TIMEOUT_SECONDS" in
  ''|*[!0-9]*) fail "PARITY_TIMEOUT_SECONDS must be a positive integer" ;;
esac
[ "$PARITY_TIMEOUT_SECONDS" -gt 0 ] || fail "PARITY_TIMEOUT_SECONDS must be positive"
command -v timeout >/dev/null 2>&1 || fail "GNU timeout is required"
command -v nvidia-smi >/dev/null 2>&1 || fail "nvidia-smi is required"
command -v cuobjdump >/dev/null 2>&1 || fail "cuobjdump is required"

TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/r695-sm89-parity.XXXXXX")"
BINARY="$TEMP_DIR/pingpong_gpu"
DECODED_CHECKPOINT="$TEMP_DIR/r695_w1265.ppfsckp2"
DEVICE_ROWS="$TEMP_DIR/device_rows.txt"
ELF_LIST="$TEMP_DIR/elf_list.txt"
PTX_LIST="$TEMP_DIR/ptx_list.txt"
SASS_DUMP="$TEMP_DIR/sass_dump.txt"
SELFTEST_STDOUT="$TEMP_DIR/selftest.stdout"
SELFTEST_STDERR="$TEMP_DIR/selftest.stderr"
GPU_OUTPUT="$TEMP_DIR/gpu_fixed32.txt"
cleanup() {
  for cleanup_file in "$BINARY" "$DECODED_CHECKPOINT" "$DEVICE_ROWS" "$ELF_LIST" \
    "$PTX_LIST" "$SASS_DUMP" "$SELFTEST_STDOUT" "$SELFTEST_STDERR" "$GPU_OUTPUT"; do
    [ ! -e "$cleanup_file" ] || unlink -- "$cleanup_file"
  done
  rmdir -- "$TEMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM

[ "$(sha256_file "$FIXTURE")" = "$EXPECTED_FIXTURE_SHA256" ] || \
  fail "fixed-32 CPU fixture hash mismatch"

if [ "${R695_PPFSCKP2+x}" = x ]; then
  [ -n "$R695_PPFSCKP2" ] || fail "R695_PPFSCKP2 was set but is empty"
  [ -f "$R695_PPFSCKP2" ] || fail "configured R695_PPFSCKP2 is missing"
  CHECKPOINT="$R695_PPFSCKP2"
else
  [ "$(sha256_file "$CHECKPOINT_B64")" = "$EXPECTED_B64_SHA256" ] || \
    fail "committed checkpoint base64 hash mismatch"
  if base64 --help 2>&1 | grep -q -- '--decode'; then
    base64 --decode "$CHECKPOINT_B64" > "$DECODED_CHECKPOINT"
  else
    base64 -D "$CHECKPOINT_B64" > "$DECODED_CHECKPOINT"
  fi
  CHECKPOINT="$DECODED_CHECKPOINT"
fi
[ "$(sha256_file "$CHECKPOINT")" = "$EXPECTED_CHECKPOINT_SHA256" ] || \
  fail "authenticated PPFSCKP2 hash mismatch"

nvidia-smi --query-gpu=name --format=csv,noheader,nounits > "$DEVICE_ROWS"
DEVICE_COUNT="$(sed '/^[[:space:]]*$/d' "$DEVICE_ROWS" | wc -l | tr -d '[:space:]')"
[ "$DEVICE_COUNT" = 1 ] || fail "canary requires exactly one visible GPU"
grep -Fq 'RTX 4090' "$DEVICE_ROWS" || fail "canary requires an RTX 4090"

ARCH=sm_89 OUT="$BINARY" bash "$ROOT/gpu_filter/build.sh"

cuobjdump --list-elf "$BINARY" > "$ELF_LIST"
ELF_COUNT="$(grep -c 'ELF file' "$ELF_LIST" || true)"
[ "$ELF_COUNT" -ge 1 ] || fail "compiled binary contains no native ELF cubin"
ELF_ARCHES="$(grep 'ELF file' "$ELF_LIST" | grep -Eo 'sm_[0-9a-z]+' | sort -u)"
[ "$ELF_ARCHES" = sm_89 ] || fail "native cubin architecture set is not exactly sm_89"
cuobjdump --list-ptx "$BINARY" > "$PTX_LIST"
if grep -q 'PTX file' "$PTX_LIST"; then
  fail "compiled binary embeds PTX and could JIT on a non-sm_89 device"
fi
cuobjdump --dump-sass "$BINARY" > "$SASS_DUMP"
[ -s "$SASS_DUMP" ] || fail "native SASS dump is empty"
SASS_ARCHES="$(grep -Eo 'sm_[0-9a-z]+' "$SASS_DUMP" | sort -u)"
[ "$SASS_ARCHES" = sm_89 ] || fail "SASS dump architecture set is not exactly sm_89"
grep -q 'Function :' "$SASS_DUMP" || fail "SASS dump contains no device functions"

env -u PF_PHASE timeout --signal=TERM --kill-after=30s "${PARITY_TIMEOUT_SECONDS}s" \
  "$BINARY" \
  --checkpoint "$CHECKPOINT" \
  --ops 12733855 \
  --ops-sha256 "$EXPECTED_OPS_SHA256" \
  --device "$DEVICE" --selftest \
  > "$SELFTEST_STDOUT" 2> "$SELFTEST_STDERR"
[ ! -s "$SELFTEST_STDOUT" ] || fail "device self-test emitted unexpected stdout"
DEVICE_GUARD_COUNT="$(grep -c '^device_guard=pass .*RTX 4090.* sms=128 sm_89$' "$SELFTEST_STDERR" || true)"
[ "$DEVICE_GUARD_COUNT" = 1 ] || fail "device guard did not emit one exact pass receipt"
grep -qx 'gx OK' "$SELFTEST_STDERR" || fail "device gx known-answer test failed"
grep -qx 'gy OK' "$SELFTEST_STDERR" || fail "device gy known-answer test failed"

env -u PF_PHASE timeout --signal=TERM --kill-after=30s "${PARITY_TIMEOUT_SECONDS}s" \
  "$BINARY" \
  --checkpoint "$CHECKPOINT" \
  --ops 12733855 \
  --ops-sha256 "$EXPECTED_OPS_SHA256" \
  --from 11024017180859 --to 11024017180890 \
  --device "$DEVICE" --batch 32 --window 1024 \
  > "$GPU_OUTPUT"
diff -u "$FIXTURE" "$GPU_OUTPUT"

printf 'P3_DEVICE_PARITY_QUALIFIED\n'
printf 'checkpoint_sha256=%s\n' "$EXPECTED_CHECKPOINT_SHA256"
printf 'ops_sha256=%s\n' "$EXPECTED_OPS_SHA256"
printf 'fixed32_sha256=%s\n' "$(sha256_file "$GPU_OUTPUT")"
printf 'binary_sha256=%s\n' "$(sha256_file "$BINARY")"
printf 'sass_sha256=%s\n' "$(sha256_file "$SASS_DUMP")"
printf 'device_guard=pass rtx4090 sm_89 sms=128\n'
printf 'native_sass=sm_89 ptx=absent\n'
