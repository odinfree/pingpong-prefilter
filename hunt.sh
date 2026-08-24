#!/usr/bin/env bash
# hunt.sh — end-to-end tail-nonce grind with every guard enabled.
#
#   ./hunt.sh --repo PATH --ops-bin PATH --checkpoint PATH \
#     --from DECIMAL --count DECIMAL --provider NAME --instance ID \
#     --spend-usd DECIMAL --receipt PATH
#
# Screens a nonce range on the GPU, orders survivors by predicted phase residuals,
# and confirms them with the real evaluator. Prints any island it finds.
#
# The guards below are not optional decoration: each one caught a silent failure
# that produced hours of wrong results. See README.md.
set -euo pipefail

die() {
  printf 'hunt.sh: %s\n' "$*" >&2
  exit 2
}

usage() {
  die "usage: hunt.sh --repo PATH --ops-bin PATH --checkpoint PATH --from DECIMAL --count DECIMAL --provider NAME --instance ID --spend-usd DECIMAL --receipt PATH"
}

REPO=
OPS_BIN=
CHECKPOINT=
FROM=
CNT=
PROVIDER=
INSTANCE=
SPEND_USD=
RECEIPT=
SEEN_OPTIONS=
while [ "$#" -gt 0 ]; do
  option=$1
  shift
  case "$option" in
    --repo|--ops-bin|--checkpoint|--from|--count|--provider|--instance|--spend-usd|--receipt)
      case " $SEEN_OPTIONS " in *" $option "*) die "duplicate $option" ;; esac
      SEEN_OPTIONS="$SEEN_OPTIONS $option"
      [ "$#" -gt 0 ] || usage
      value=$1
      shift
      case "$option" in
        --repo) REPO=$value ;;
        --ops-bin) OPS_BIN=$value ;;
        --checkpoint) CHECKPOINT=$value ;;
        --from) FROM=$value ;;
        --count) CNT=$value ;;
        --provider) PROVIDER=$value ;;
        --instance) INSTANCE=$value ;;
        --spend-usd) SPEND_USD=$value ;;
        --receipt) RECEIPT=$value ;;
      esac
      ;;
    *) usage ;;
  esac
done
for required in REPO OPS_BIN CHECKPOINT FROM CNT PROVIDER INSTANCE SPEND_USD RECEIPT; do
  eval "value=\${$required}"
  [ -n "$value" ] || usage
done
case "$FROM" in ''|*[!0-9]*) die "--from must be a decimal unsigned value in the exact 48-bit nonce domain" ;; esac
case "$CNT" in ''|*[!0-9]*) die "--count must be a positive decimal unsigned value in the exact 48-bit nonce domain" ;; esac
TO=$(python3 -c '
import sys
start = int(sys.argv[1], 10)
count = int(sys.argv[2], 10)
limit = 1 << 48
if count <= 0 or start >= limit or start + count > limit:
    raise SystemExit(2)
print(start + count - 1)
' "$FROM" "$CNT") || die "range must have count > 0 and remain inside the exact 48-bit nonce domain without overflow"

SOURCE_COMMIT=522d00296ab014b0f4d128915b53851516f17f4d
SOURCE_TREE=eab2326ce33549eceeb5c10aa64eae33f148b0ac
BINDING_SHA256=82c6e68ef58a3420cda948da9c4125bfb2fadd757221d4d4299ad087cc2e3c12
OPS_SHA256=a4995dc4be4b7b314853d379941141b3b5753110412c07e8a2bc5d097d218ed1
OPS_SIZE=45725252
OPS_COUNT=12553305
CHECKPOINT_SHA256=d8a7179adefae378ce27cfdd1355078378b5457e720c481764309934ac07d22e
CHECKPOINT_SIZE=8086
NONCES_SHA256=cbc0eaa39a4369482483d03b1bf1a8db0f2b6453aa2eeccc2c839ba428253eee
PARITY_SHA256=30b28bccbb50a31f1e71e1db2b285d7659caa11d27ab16682bcb9ec36c516df4
MANIFEST_SHA256=4a23c7a5d63104e6ec68cc8fdef3bc56394e292ad6f019f454c371d162d15415

case "$PROVIDER" in ''|*[!A-Za-z0-9._:-]*) die "--provider must be a short machine-readable label" ;; esac
case "$INSTANCE" in ''|*[!A-Za-z0-9._:-]*) die "--instance must be a short machine-readable identifier" ;; esac
[ "${#PROVIDER}" -le 128 ] || die "--provider is too long"
[ "${#INSTANCE}" -le 128 ] || die "--instance is too long"
case "$SPEND_USD" in ''|*[!0-9.]*) die "--spend-usd must be a nonnegative decimal" ;; esac
python3 -c '
from decimal import Decimal, InvalidOperation
import sys
try:
    value = Decimal(sys.argv[1])
except InvalidOperation:
    raise SystemExit(2)
if not value.is_finite() or value < 0 or value > Decimal("500"):
    raise SystemExit(2)
' "$SPEND_USD" || die "--spend-usd must be finite, nonnegative, and no more than the USD 500 daily provider ceiling"

bad_env=$(env | sed 's/=.*//' | LC_ALL=C grep -E '^(SUB4_|TLM_|KAL_|MOD_|LOWQ_|SQUARE_|ROUND[0-9_]|R84_|KARA_|XTAIL_|ALT_|DIALOG_|CONSTPROP_|SINGLE_|LUD_|B0_|POINT_ADD_|TRACE_|PROFILE_|SKIP_|FOLD_|SPECIAL_|M60_|SECP_|DUMP_|PP_|PF_PHASE$|ZSTD_LEVEL$)' || true)
[ -z "$bad_env" ] || die "inherited circuit-affecting environment variable(s) are forbidden: $(printf '%s' "$bad_env" | tr '\n' ' ')"

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
[ -d "$REPO" ] || die "challenge repository does not exist: $REPO"
REPO=$(cd "$REPO" && pwd -P)
[ -f "$OPS_BIN" ] && [ ! -L "$OPS_BIN" ] || die "--ops-bin must name a regular non-symlink file"
[ -f "$CHECKPOINT" ] && [ ! -L "$CHECKPOINT" ] || die "--checkpoint must name a regular non-symlink file"
OPS_BIN=$(cd "$(dirname "$OPS_BIN")" && printf '%s/%s\n' "$(pwd -P)" "$(basename "$OPS_BIN")")
CHECKPOINT=$(cd "$(dirname "$CHECKPOINT")" && printf '%s/%s\n' "$(pwd -P)" "$(basename "$CHECKPOINT")")
receipt_parent=$(dirname "$RECEIPT")
[ -d "$receipt_parent" ] || die "receipt parent does not exist: $receipt_parent"
receipt_parent=$(cd "$receipt_parent" && pwd -P)
RECEIPT="$receipt_parent/$(basename "$RECEIPT")"
[ ! -e "$RECEIPT" ] && [ ! -L "$RECEIPT" ] || die "receipt destination already exists"

START_EPOCH=$(date +%s)
TMP_BASE=${TMPDIR:-/tmp}
[ -d "$TMP_BASE" ] || die "temporary base is not a directory: $TMP_BASE"
TMP_BASE=$(cd "$TMP_BASE" && pwd -P)
W=
W_ID=
WORKSPACE_READY=0
LEDGER_SNAPSHOTTED=0
LEDGER_LOCK_PID=
ACTIVE_PID=

LEDGER_CODE='
import hashlib, json, os, stat, sys
mode, ledger_name, backup_name, metadata_name = sys.argv[1:5]
ledger = os.path.abspath(ledger_name)
backup = os.path.abspath(backup_name)
metadata_path = os.path.abspath(metadata_name)

def capture(path):
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError("results.tsv is not a regular file")
    with open(path, "rb") as source:
        data = source.read()
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns), follow_symlinks=False)
    return info, data

if mode == "snapshot":
    info, data = capture(ledger)
    with open(backup, "xb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    metadata = {
        "device": info.st_dev, "inode": info.st_ino,
        "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
        "atime_ns": info.st_atime_ns, "mtime_ns": info.st_mtime_ns,
        "flags": getattr(info, "st_flags", None),
        "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
    }
    with open(metadata_path, "x", encoding="ascii") as output:
        json.dump(metadata, output, sort_keys=True)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
elif mode == "verify":
    metadata = json.loads(open(metadata_path, encoding="ascii").read())
    data = open(backup, "rb").read()
    info, current = capture(ledger)
    if current != data:
        raise RuntimeError("results.tsv content drifted")
    if (info.st_dev, info.st_ino) != (metadata["device"], metadata["inode"]):
        raise RuntimeError("results.tsv identity drifted")
    if (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, info.st_atime_ns, info.st_mtime_ns, getattr(info, "st_flags", None)) != (
        metadata["mode"], metadata["uid"], metadata["gid"], metadata["atime_ns"], metadata["mtime_ns"], metadata["flags"]
    ):
        raise RuntimeError("results.tsv metadata drifted")
elif mode == "restore":
    metadata = json.loads(open(metadata_path, encoding="ascii").read())
    data = open(backup, "rb").read()
    info, current = capture(ledger)
    current_identity = (info.st_dev, info.st_ino)
    expected_identity = (metadata["device"], metadata["inode"])
    current_fields = (
        stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid,
        info.st_atime_ns, info.st_mtime_ns, getattr(info, "st_flags", None),
    )
    expected_fields = (
        metadata["mode"], metadata["uid"], metadata["gid"],
        metadata["atime_ns"], metadata["mtime_ns"], metadata["flags"],
    )
    if current != data or current_identity != expected_identity or current_fields != expected_fields:
        flags = getattr(info, "st_flags", 0)
        if flags and hasattr(os, "chflags"):
            os.chflags(ledger, 0, follow_symlinks=False)
        descriptor = os.open(ledger, os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        if os.geteuid() == 0 or (info.st_uid, info.st_gid) != (metadata["uid"], metadata["gid"]):
            os.chown(ledger, metadata["uid"], metadata["gid"], follow_symlinks=False)
        os.chmod(ledger, metadata["mode"], follow_symlinks=False)
        os.utime(ledger, ns=(metadata["atime_ns"], metadata["mtime_ns"]), follow_symlinks=False)
        if metadata["flags"] is not None:
            if not hasattr(os, "chflags"):
                raise RuntimeError("cannot restore results.tsv flags")
            os.chflags(ledger, metadata["flags"], follow_symlinks=False)
        parent = os.open(os.path.dirname(ledger), os.O_RDONLY)
        try: os.fsync(parent)
        finally: os.close(parent)
    final, final_data = capture(ledger)
    if (final.st_dev, final.st_ino) != expected_identity:
        raise RuntimeError("results.tsv inode identity drifted")
    if hashlib.sha256(final_data).hexdigest() != metadata["sha256"] or len(final_data) != metadata["size"]:
        raise RuntimeError("results.tsv content restoration failed")
    if (stat.S_IMODE(final.st_mode), final.st_uid, final.st_gid, final.st_mtime_ns, getattr(final, "st_flags", None)) != (
        metadata["mode"], metadata["uid"], metadata["gid"], metadata["mtime_ns"], metadata["flags"]
    ):
        raise RuntimeError("results.tsv metadata restoration failed")
else:
    raise RuntimeError("unknown ledger action")
'

cleanup() {
  rc=$?
  trap - EXIT HUP INT TERM
  if [ -n "$ACTIVE_PID" ]; then
    kill "$ACTIVE_PID" 2>/dev/null || true
    active_attempt=0
    while kill -0 "$ACTIVE_PID" 2>/dev/null && [ "$active_attempt" -lt 50 ]; do
      active_attempt=$((active_attempt + 1))
      sleep 0.02
    done
    if kill -0 "$ACTIVE_PID" 2>/dev/null; then kill -9 "$ACTIVE_PID" 2>/dev/null || true; fi
    wait "$ACTIVE_PID" 2>/dev/null || true
  fi
  if [ -n "$LEDGER_LOCK_PID" ]; then
    kill "$LEDGER_LOCK_PID" 2>/dev/null || true
    wait "$LEDGER_LOCK_PID" 2>/dev/null || true
  fi
  if [ "$LEDGER_SNAPSHOTTED" -eq 1 ]; then
    if ! python3 -c "$LEDGER_CODE" restore "$LEDGER" "$W/ledger.bin" "$W/ledger.json"; then
      printf '%s\n' 'hunt.sh: failed to restore exact evaluator results.tsv state' >&2
      rc=2
    fi
  fi
  if [ "$WORKSPACE_READY" -eq 1 ]; then
    case "$W" in
      "$TMP_BASE"/pingpong-hunt.*)
        if [ -f "$W/.pingpong-hunt-owned" ]; then
          if python3 -c '
import os, stat, sys
info = os.lstat(sys.argv[1])
if not stat.S_ISDIR(info.st_mode) or f"{info.st_dev}:{info.st_ino}" != sys.argv[2]: raise SystemExit(2)
' "$W" "$W_ID"; then
            find "$W" -depth -delete || rc=2
          else
            printf '%s\n' 'hunt.sh: private-workspace identity changed; refusing cleanup' >&2
            rc=2
          fi
        else
          printf '%s\n' 'hunt.sh: refusing cleanup without private-workspace sentinel' >&2
          rc=2
        fi
        ;;
      *)
        printf '%s\n' 'hunt.sh: refusing cleanup of an unvalidated path' >&2
        rc=2
        ;;
    esac
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

W=$(mktemp -d "$TMP_BASE/pingpong-hunt.XXXXXXXX") || die "mktemp -d failed"
case "$W" in "$TMP_BASE"/pingpong-hunt.*) ;; *) die "mktemp returned an unvalidated path" ;; esac
chmod 700 "$W"
: > "$W/.pingpong-hunt-owned"
W_ID=$(python3 -c '
import os, stat, sys
info = os.lstat(sys.argv[1])
if not stat.S_ISDIR(info.st_mode): raise SystemExit(2)
print(f"{info.st_dev}:{info.st_ino}")
' "$W") || die "failed to bind private-workspace identity"
WORKSPACE_READY=1

hash_file() {
  digest=$(shasum -a 256 "$1" | awk 'NR == 1 {print $1}')
  case "$digest" in ''|*[!0-9a-f]*) die "failed to hash $1" ;; esac
  [ "${#digest}" -eq 64 ] || die "noncanonical SHA-256 for $1"
  printf '%s\n' "$digest"
}

check_hash() {
  actual=$(hash_file "$1")
  [ "$actual" = "$2" ] || die "$3 SHA-256 drifted: $actual"
}

check_size() {
  actual=$(wc -c < "$1" | tr -d '[:space:]')
  [ "$actual" = "$2" ] || die "$3 size drifted: $actual"
}

PREFILTER_COMMIT=$(git -C "$SCRIPT_DIR" rev-parse 'HEAD^{commit}')
PREFILTER_TREE=$(git -C "$SCRIPT_DIR" rev-parse 'HEAD^{tree}')
case "$PREFILTER_COMMIT:$PREFILTER_TREE" in *[!0-9a-f:]*) die "prefilter commit/tree are not full Git object identities" ;; esac
[ "${#PREFILTER_COMMIT}" -eq 40 ] && [ "${#PREFILTER_TREE}" -eq 40 ] || die "prefilter commit/tree must be full 40-character identities"
[ -z "$(git -C "$SCRIPT_DIR" status --porcelain --untracked-files=all)" ] || die "prefilter worktree is not clean"

HEAD_COMMIT=$(git -C "$REPO" rev-parse 'HEAD^{commit}')
HEAD_TREE=$(git -C "$REPO" rev-parse 'HEAD^{tree}')
[ "$HEAD_COMMIT" = "$SOURCE_COMMIT" ] || die "challenge HEAD $HEAD_COMMIT != $SOURCE_COMMIT"
[ "$HEAD_TREE" = "$SOURCE_TREE" ] || die "challenge tree $HEAD_TREE != $SOURCE_TREE"
[ ! -e "$REPO/.pingpong-filter-installing" ] || die "incomplete installer marker exists"
git -C "$REPO" diff --name-only -z > "$W/unstaged.z"
git -C "$REPO" diff --cached --name-only -z > "$W/staged.z"
git -C "$REPO" ls-files --others --exclude-standard -z > "$W/untracked.z"
python3 -c '
import sys
def paths(name):
    raw = open(name, "rb").read()
    if raw and not raw.endswith(b"\0"):
        raise SystemExit(2)
    return {item.decode("utf-8") for item in raw.split(b"\0") if item}
if paths(sys.argv[1]) != {"Cargo.lock", "Cargo.toml"}: raise SystemExit(2)
if paths(sys.argv[2]): raise SystemExit(2)
if paths(sys.argv[3]) != {"src/bin/pingpong_binding.rs", "src/bin/pingpong_filter.rs"}: raise SystemExit(2)
' "$W/unstaged.z" "$W/staged.z" "$W/untracked.z" || die "challenge dirt differs from the four exact installer-owned paths"
check_hash "$REPO/Cargo.toml" 2d58635bb729a3bb7e04cf1cf4ce1fda28096b98dcc23754520c645d32290b8a "installed Cargo.toml"
check_hash "$REPO/Cargo.lock" a898022e584c7bba293bc5c459c7a02bcd88c498e9b2013c1498ee66df5ab7e2 "installed Cargo.lock"
check_hash "$REPO/src/bin/pingpong_filter.rs" 19be3f82b95c07978ec529d03562c483aa22b117691cf514624fbbfe9f3d46f8 "installed Rust filter"
check_hash "$REPO/src/bin/pingpong_binding.rs" "$BINDING_SHA256" "installed source binding"

NONCES_32="$SCRIPT_DIR/tests/fixtures/522d002-694-693-nonces.txt"
PARITY_32="$SCRIPT_DIR/tests/fixtures/522d002-694-693-parity.tsv"
MANIFEST_32="$SCRIPT_DIR/tests/fixtures/522d002-694-693-parity.manifest.json"
check_hash "$NONCES_32" "$NONCES_SHA256" "sealed nonce fixture"
check_hash "$PARITY_32" "$PARITY_SHA256" "sealed parity fixture"
check_hash "$MANIFEST_32" "$MANIFEST_SHA256" "sealed parity manifest"

cp -p "$OPS_BIN" "$W/ops.bin"
cp -p "$CHECKPOINT" "$W/checkpoint.ppfsckp2"
OPS_SNAPSHOT="$W/ops.bin"
CHECKPOINT_SNAPSHOT="$W/checkpoint.ppfsckp2"
check_size "$OPS_SNAPSHOT" "$OPS_SIZE" "exact ops artifact"
check_hash "$OPS_SNAPSHOT" "$OPS_SHA256" "exact ops artifact"
check_size "$CHECKPOINT_SNAPSHOT" "$CHECKPOINT_SIZE" "sealed checkpoint"
check_hash "$CHECKPOINT_SNAPSHOT" "$CHECKPOINT_SHA256" "sealed checkpoint"

pick_executable() {
  candidate=$1
  if [ -f "$candidate" ] && [ -x "$candidate" ] && [ ! -L "$candidate" ]; then
    printf '%s\n' "$candidate"
  elif [ -f "$candidate.exe" ] && [ -x "$candidate.exe" ] && [ ! -L "$candidate.exe" ]; then
    printf '%s\n' "$candidate.exe"
  else
    die "required executable is absent (BLOCKED_LOCAL_NVCC for a missing GPU binary): $candidate"
  fi
}

BIN="$REPO/target/release"
FLT_ORIGINAL=$(pick_executable "$BIN/pingpong_filter")
BUILD_ORIGINAL=$(pick_executable "$BIN/build_circuit")
EVAL_ORIGINAL=$(pick_executable "$BIN/eval_circuit")
GPU_ORIGINAL=$(pick_executable "$SCRIPT_DIR/gpu_filter/pingpong_gpu")
mkdir "$W/bin"
cp -p "$FLT_ORIGINAL" "$W/bin/pingpong_filter"
cp -p "$BUILD_ORIGINAL" "$W/bin/build_circuit"
cp -p "$EVAL_ORIGINAL" "$W/bin/eval_circuit"
cp -p "$GPU_ORIGINAL" "$W/bin/pingpong_gpu"
FLT="$W/bin/pingpong_filter"
BUILD="$W/bin/build_circuit"
EVAL="$W/bin/eval_circuit"
GPU="$W/bin/pingpong_gpu"
FLT_SHA256=$(hash_file "$FLT")
BUILD_SHA256=$(hash_file "$BUILD")
EVAL_SHA256=$(hash_file "$EVAL")
GPU_SHA256=$(hash_file "$GPU")

EXACT_ENV=(env -i "PATH=$PATH" "LANG=C" "LC_ALL=C" "TZ=UTC" "RUST_BACKTRACE=0" "SUB4_PP_ROUNDS=694" "SUB4_PP_ROUNDS_MUL=693")
for infra_name in LD_LIBRARY_PATH DYLD_LIBRARY_PATH CUDA_VISIBLE_DEVICES NVIDIA_VISIBLE_DEVICES CUDA_DEVICE_ORDER SystemRoot WINDIR; do
  eval "infra_value=\${$infra_name-}"
  if [ -n "$infra_value" ]; then EXACT_ENV+=("$infra_name=$infra_value"); fi
done
run_exact_env() { "${EXACT_ENV[@]}" "$@"; }

LEDGER="$REPO/results.tsv"
[ -f "$LEDGER" ] && [ ! -L "$LEDGER" ] || die "evaluator results.tsv must be a regular non-symlink file"
LOCK_CODE='
import fcntl, os, signal, sys, time
ledger, ready = sys.argv[1:3]
handle = open(ledger, "rb")
deadline = time.monotonic() + 10
while True:
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except BlockingIOError:
        if time.monotonic() >= deadline: raise SystemExit(3)
        time.sleep(0.05)
descriptor = os.open(ready, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.close(descriptor)
signal.signal(signal.SIGTERM, lambda *_: raise_system_exit())
def raise_system_exit(): raise SystemExit(0)
while True: signal.pause()
'
python3 -c "$LOCK_CODE" "$LEDGER" "$W/ledger.locked" 2> "$W/ledger-lock.stderr" &
LEDGER_LOCK_PID=$!
attempt=0
while [ ! -f "$W/ledger.locked" ]; do
  kill -0 "$LEDGER_LOCK_PID" 2>/dev/null || die "could not acquire exclusive results.tsv lock"
  attempt=$((attempt + 1))
  [ "$attempt" -lt 240 ] || die "timed out acquiring exclusive results.tsv lock"
  sleep 0.05
done
python3 -c "$LEDGER_CODE" snapshot "$LEDGER" "$W/ledger.bin" "$W/ledger.json" || die "failed to snapshot evaluator results.tsv"
LEDGER_SNAPSHOTTED=1

EXPECTED_CODE='
import sys
nonces = [int(line) for line in open(sys.argv[1], encoding="ascii").read().splitlines()]
if len(nonces) != 32 or len(set(nonces)) != 32: raise SystemExit(2)
rows = {}
lines = open(sys.argv[2], encoding="ascii").read().splitlines()
if lines[:1] != ["set\tnonce\tcpu_classical\teval_classical\teval_phase\teval_ancilla\tavg_t\tstatus"]: raise SystemExit(2)
for line in lines[1:]:
    fields = line.split("\t")
    if len(fields) != 8 or fields[2] != fields[3]: raise SystemExit(2)
    nonce = int(fields[1])
    if nonce in rows: raise SystemExit(2)
    rows[nonce] = int(fields[2])
if set(rows) != set(nonces): raise SystemExit(2)
with open(sys.argv[3], "x", encoding="ascii", newline="\n") as output:
    for nonce in sorted(nonces): output.write(f"{nonce} {rows[nonce]}\n")
'
python3 -c "$EXPECTED_CODE" "$NONCES_32" "$PARITY_32" "$W/cpu32.sealed" || die "sealed 32-row fixture is internally inconsistent"

validate_rows() {
  python3 -c '
import sys
expected = sorted(int(line) for line in open(sys.argv[1], encoding="ascii").read().splitlines())
actual = []
for number, raw in enumerate(open(sys.argv[2], "rb"), 1):
    try: line = raw.decode("ascii")
    except UnicodeDecodeError: raise SystemExit(2)
    fields = line.rstrip("\n").split(" ")
    if len(fields) != 2 or any(not item.isdecimal() for item in fields) or raw != f"{int(fields[0])} {int(fields[1])}\n".encode(): raise SystemExit(2)
    actual.append((int(fields[0]), int(fields[1])))
if [nonce for nonce, _ in actual] != expected: raise SystemExit(2)
with open(sys.argv[3], "x", encoding="ascii", newline="\n") as output:
    for nonce, count in actual: output.write(f"{nonce} {count}\n")
' "$1" "$2" "$3"
}

run_exact_env "$FLT" --ops-bin "$OPS_SNAPSHOT" --inspect-checkpoint "$CHECKPOINT_SNAPSHOT" > "$W/cpu-inspect.out" 2> "$W/cpu-inspect.err" || die "CPU checkpoint inspection failed"
[ ! -s "$W/cpu-inspect.err" ] && [ "$(grep -Fxc 'checkpoint=ok' "$W/cpu-inspect.out" || true)" = 1 ] || die "CPU checkpoint inspection output is noncanonical"
run_exact_env "$FLT" --ops-bin "$OPS_SNAPSHOT" --selftest > "$W/cpu-selftest.out" 2> "$W/cpu-selftest.err" || die "CPU selftest failed"
[ ! -s "$W/cpu-selftest.out" ] || die "CPU selftest emitted unexpected stdout"
if [ ! -s "$W/cpu-selftest.err" ] || ! grep -Eq 'OK$' "$W/cpu-selftest.err"; then
  die "CPU selftest omitted its success diagnostics"
fi
if grep -Fq 'MISMATCH' "$W/cpu-selftest.err"; then die "CPU selftest reported a mismatch"; fi
run_exact_env "$FLT" --ops-bin "$OPS_SNAPSHOT" --nonces "$NONCES_32" --jobs 12 > "$W/cpu32.raw" 2> "$W/cpu32.err" || die "sealed CPU 32-row recheck failed"
[ ! -s "$W/cpu32.err" ] || die "sealed CPU 32-row recheck emitted stderr"
validate_rows "$NONCES_32" "$W/cpu32.raw" "$W/cpu32.actual" || die "sealed CPU 32-row output is malformed"
cmp -s "$W/cpu32.sealed" "$W/cpu32.actual" || die "sealed CPU 32-row counts drifted"

run_exact_env "$GPU" --inspect-checkpoint "$CHECKPOINT_SNAPSHOT" > "$W/gpu-inspect.out" 2> "$W/gpu-inspect.err" || die "GPU checkpoint inspection failed"
[ ! -s "$W/gpu-inspect.err" ] && [ "$(grep -Fxc 'checkpoint=ok' "$W/gpu-inspect.out" || true)" = 1 ] || die "GPU checkpoint inspection output is noncanonical"
: > "$W/gpu32.raw"
while read -r nonce _; do
  run_exact_env "$GPU" --checkpoint "$CHECKPOINT_SNAPSHOT" --from "$nonce" --to "$nonce" >> "$W/gpu32.raw" 2>> "$W/gpu32.err" || die "GPU exact 32-row canary failed at nonce $nonce"
done < "$W/cpu32.sealed"
[ ! -s "$W/gpu32.err" ] || die "GPU exact 32-row canary emitted stderr"
validate_rows "$NONCES_32" "$W/gpu32.raw" "$W/gpu32.actual" || die "GPU exact 32-row canary output is malformed"
cmp -s "$W/cpu32.sealed" "$W/gpu32.actual" || die "GPU/CPU parity failed on the sealed 32-row population"
printf '%s\n' 'guard: CPU sealed fixture == GPU on the exact 32-row population'

SCREEN_VALIDATOR='
import sys
start, count = int(sys.argv[1]), int(sys.argv[2])
counts_name, survivors_name = sys.argv[3:5]
expected = start
seen = 0
with open(counts_name, "x", encoding="ascii", newline="\n") as counts, open(survivors_name, "x", encoding="ascii", newline="\n") as survivors:
    for raw in sys.stdin.buffer:
        try: line = raw.decode("ascii")
        except UnicodeDecodeError: raise SystemExit(2)
        fields = line.rstrip("\n").split(" ")
        if len(fields) != 2 or any(not item.isdecimal() for item in fields): raise SystemExit(2)
        nonce, mismatch = map(int, fields)
        if raw != f"{nonce} {mismatch}\n".encode() or nonce != expected or mismatch not in (0, 1): raise SystemExit(2)
        counts.write(f"{nonce} {mismatch}\n")
        if mismatch == 0: survivors.write(f"{nonce}\n")
        expected += 1
        seen += 1
if seen != count or expected != start + count: raise SystemExit(2)
'
SCREEN_START=$(date +%s)
if ! run_exact_env "$GPU" --checkpoint "$CHECKPOINT_SNAPSHOT" --from "$FROM" --to "$TO" --screen --batch 524288 --window 512 2> "$W/screen.err" | python3 -c "$SCREEN_VALIDATOR" "$FROM" "$CNT" "$W/screen.counts" "$W/survivors.txt"; then
  die "GPU screen failed or emitted a malformed/inexact range"
fi
[ ! -s "$W/screen.err" ] || die "GPU screen emitted stderr"
SCREEN_FINISH=$(date +%s)
NS=$(wc -l < "$W/survivors.txt" | tr -d '[:space:]')
printf 'screen: %s survivors / %s exact rows in %ss\n' "$NS" "$CNT" "$((SCREEN_FINISH - SCREEN_START))"

: > "$W/trusted.tsv"
if [ "$NS" -gt 0 ]; then
  "${EXACT_ENV[@]}" "PF_PHASE=1" "$FLT" --ops-bin "$OPS_SNAPSHOT" --nonces "$W/survivors.txt" --jobs 12 > "$W/phase.raw" 2> "$W/phase.err" || die "phase-ranking pass failed"
  [ ! -s "$W/phase.err" ] || die "phase-ranking pass emitted stderr"
  python3 -c '
import sys
expected = [int(line) for line in open(sys.argv[1], encoding="ascii").read().splitlines()]
rows = []
for raw in open(sys.argv[2], "rb"):
    try: line = raw.decode("ascii")
    except UnicodeDecodeError: raise SystemExit(2)
    fields = line.rstrip("\n").split(" ")
    if len(fields) != 3 or any(not item.isdecimal() for item in fields): raise SystemExit(2)
    nonce, classical, rank = map(int, fields)
    if raw != f"{nonce} {classical} {rank}\n".encode() or classical != 0: raise SystemExit(2)
    rows.append((nonce, classical, rank))
if [nonce for nonce, _, _ in rows] != expected or len(set(nonce for nonce, _, _ in rows)) != len(expected): raise SystemExit(2)
with open(sys.argv[3], "x", encoding="ascii", newline="\n") as phase:
    for nonce, classical, rank in rows: phase.write(f"{nonce} {classical} {rank}\n")
with open(sys.argv[4], "x", encoding="ascii", newline="\n") as order:
    for nonce, _, _ in sorted(rows, key=lambda row: (row[2], row[0])): order.write(f"{nonce}\n")
' "$W/survivors.txt" "$W/phase.raw" "$W/phase.tsv" "$W/order.txt" || die "phase-ranking output did not preserve every survivor exactly once"
  [ "$(wc -l < "$W/order.txt" | tr -d '[:space:]')" = "$NS" ] || die "phase ranking rejected a survivor"

  EVAL_PARSE_CODE='
import re, sys
before_name, after_name, stdout_name, stderr_name, returncode, nonce_text, output_name = sys.argv[1:]
nonce = int(nonce_text)
before = open(before_name, "rb").read()
after = open(after_name, "rb").read()
if not after.startswith(before): raise SystemExit(2)
appended = after[len(before):]
if not appended.endswith(b"\n") or appended.count(b"\n") != 1 or b"\r" in appended: raise SystemExit(2)
try: fields = appended[:-1].decode("ascii").split("\t")
except UnicodeDecodeError: raise SystemExit(2)
if len(fields) != 8: raise SystemExit(2)
timestamp, commit, avg_t, avg_cliff, qubits, n_ops, correct, note = fields
patterns = (
    (timestamp, r"[0-9]{1,20}"), (commit, r"(?:[0-9a-f]{7,40}|nogit)"),
    (avg_t, r"[0-9]+\.[0-9]{3}"), (avg_cliff, r"[0-9]+\.[0-9]{3}"),
    (qubits, r"1266"), (n_ops, r"12553305"), (correct, r"(?:OK|FAIL)"),
)
if any(re.fullmatch(pattern, value) is None for value, pattern in patterns): raise SystemExit(2)
prefix = f"pingpong-hunt-{nonce}"
if correct == "OK":
    if note != prefix: raise SystemExit(2)
else:
    if not note.startswith(prefix + " | ") or len(note) <= len(prefix) + 3: raise SystemExit(2)
stdout = open(stdout_name, encoding="utf-8", errors="strict").read()
stderr = open(stderr_name, encoding="utf-8", errors="strict").read()
combined = stdout + "\n" + stderr
def metric(label, pattern):
    values = re.findall(pattern, combined)
    if len(values) != 1: raise SystemExit(2)
    return int(values[0])
classical = metric("classical", r"classical mismatches\s*:\s*([0-9]+)")
phase = metric("phase", r"phase-garbage batches\s*:\s*([0-9]+)")
ancilla = metric("ancilla", r"ancilla-garbage batches\s*:\s*([0-9]+)")
averages = re.findall(r"avg executed Toffoli\s*:\s*([0-9]+\.[0-9]{3})", combined)
if len(averages) > 1 or (averages and averages[0] != avg_t): raise SystemExit(2)
rc = int(returncode)
ok_marker = combined.count("=== experiment OK ===")
fail_marker = combined.count("!! correctness FAILED:")
triple_clean = classical == 0 and phase == 0 and ancilla == 0
if rc == 0:
    if correct != "OK" or not triple_clean or ok_marker != 1 or fail_marker != 0: raise SystemExit(2)
elif rc == 1:
    if correct != "FAIL" or triple_clean or ok_marker != 0 or fail_marker != 1: raise SystemExit(2)
else:
    raise SystemExit(2)
with open(output_name, "x", encoding="ascii", newline="\n") as output:
    output.write(f"{nonce}\t{classical}\t{phase}\t{ancilla}\t{avg_t}\t{correct}\n")
'

  mkdir "$W/confirms"
  while read -r nonce; do
    case "$nonce" in ''|*[!0-9]*) die "phase order contains a malformed nonce" ;; esac
    confirm_dir="$W/confirms/$nonce"
    mkdir "$confirm_dir"
    (
      cd "$confirm_dir"
      exec "${EXACT_ENV[@]}" "SUB4_PINGPONG_TAIL_NONCE=$nonce" "$BUILD"
    ) > "$confirm_dir/build.out" 2> "$confirm_dir/build.err" &
    ACTIVE_PID=$!
    if wait "$ACTIVE_PID"; then build_rc=0; else build_rc=$?; fi
    ACTIVE_PID=
    if [ "$build_rc" -ne 0 ]; then
      die "trusted builder failed for nonce $nonce"
    fi
    [ ! -s "$confirm_dir/build.err" ] || die "trusted builder emitted stderr for nonce $nonce"
    [ "$(grep -Ec "^emitted ops[[:space:]]*:[[:space:]]*${OPS_COUNT}$" "$confirm_dir/build.out" || true)" = 1 ] || die "trusted builder omitted the exact operation count for nonce $nonce"
    [ "$(grep -Fxc '=== build_circuit OK ===' "$confirm_dir/build.out" || true)" = 1 ] || die "trusted builder omitted its success marker for nonce $nonce"
    check_size "$confirm_dir/ops.bin" "$OPS_SIZE" "trusted nonce-$nonce artifact"
    check_hash "$confirm_dir/ops.bin" "$OPS_SHA256" "trusted nonce-$nonce artifact"
    python3 -c "$LEDGER_CODE" verify "$LEDGER" "$W/ledger.bin" "$W/ledger.json" || die "results.tsv drifted before trusted evaluator nonce $nonce"
    (
      cd "$confirm_dir"
      exec "${EXACT_ENV[@]}" "SUB4_PINGPONG_TAIL_NONCE=$nonce" "$EVAL" "--note=pingpong-hunt-$nonce"
    ) > "$confirm_dir/eval.out" 2> "$confirm_dir/eval.err" &
    ACTIVE_PID=$!
    if wait "$ACTIVE_PID"; then eval_rc=0; else eval_rc=$?; fi
    ACTIVE_PID=
    cp -p "$LEDGER" "$confirm_dir/ledger.post"
    python3 -c "$LEDGER_CODE" restore "$LEDGER" "$W/ledger.bin" "$W/ledger.json" || die "failed to restore results.tsv after trusted evaluator nonce $nonce"
    python3 -c "$EVAL_PARSE_CODE" "$W/ledger.bin" "$confirm_dir/ledger.post" "$confirm_dir/eval.out" "$confirm_dir/eval.err" "$eval_rc" "$nonce" "$confirm_dir/trusted.tsv" || die "trusted evaluator output was noncanonical for nonce $nonce"
    while IFS= read -r trusted_line; do printf '%s\n' "$trusted_line" >> "$W/trusted.tsv"; done < "$confirm_dir/trusted.tsv"
    triple=$(awk -F '\t' 'NR == 1 {print $2 "/" $3 "/" $4}' "$confirm_dir/trusted.tsv")
    if [ "$triple" = "0/0/0" ]; then
      avg_t=$(awk -F '\t' 'NR == 1 {print $5}' "$confirm_dir/trusted.tsv")
      printf 'ISLAND %s q=1266 T=%s (screen only; submit=CLOSED)\n' "$nonce" "$avg_t"
    fi
  done < "$W/order.txt"
fi

CPU32_SHA256=$(hash_file "$W/cpu32.actual")
GPU32_SHA256=$(hash_file "$W/gpu32.actual")
SCREEN_COUNTS_SHA256=$(hash_file "$W/screen.counts")
FINISH_EPOCH=$(date +%s)
RECEIPT_CODE='
import datetime, json, os, sys
from zoneinfo import ZoneInfo
(path, source_commit, source_tree, prefilter_commit, prefilter_tree,
 ops_path, ops_sha, checkpoint_path, checkpoint_sha,
 cpu_path, cpu_sha, gpu_path, gpu_sha, build_path, build_sha, eval_path, eval_sha,
 start, count, end, provider, instance, spend, started, finished,
 survivors, cpu32_sha, gpu32_sha, screen_sha, trusted_name, survivor_name) = sys.argv[1:]
started_dt = datetime.datetime.fromtimestamp(int(started), datetime.timezone.utc)
finished_dt = datetime.datetime.fromtimestamp(int(finished), datetime.timezone.utc)
zurich = ZoneInfo("Europe/Zurich")
started_zurich = started_dt.astimezone(zurich)
finished_zurich = finished_dt.astimezone(zurich)
survivor_nonces = [int(line) for line in open(survivor_name, encoding="ascii").read().splitlines()]
trusted = []
for raw in open(trusted_name, encoding="ascii").read().splitlines():
    fields = raw.split("\t")
    if len(fields) != 6: raise SystemExit(2)
    nonce, classical, phase, ancilla = map(int, fields[:4])
    avg_t, status = fields[4:]
    trusted.append({"nonce": nonce, "classical": classical, "phase": phase, "ancilla": ancilla, "avg_t": avg_t, "status": status})
if sorted(item["nonce"] for item in trusted) != survivor_nonces or len(trusted) != int(survivors): raise SystemExit(2)
trusted.sort(key=lambda item: item["nonce"])
document = {
  "schema": "pingpong-hunt-receipt-v1",
  "terminal": "SCREEN_COMPLETE_NO_SURVIVORS" if not trusted else "SCREEN_AND_CONFIRM_COMPLETE",
  "source_commit": source_commit, "source_tree": source_tree,
  "prefilter_commit": prefilter_commit, "prefilter_tree": prefilter_tree,
  "geometry": {"rounds_div": 694, "rounds_mul": 693, "qubits": 1266},
  "arithmetic": {"fold_div": 54, "fold_mul": 53, "endpoint_div": 54, "endpoint_mul": 53, "round1": 58, "seed": 66},
  "ops": {"path": ops_path, "sha256": ops_sha, "size": 45725252, "count": 12553305},
  "checkpoint": {"path": checkpoint_path, "sha256": checkpoint_sha, "size": 8086, "schema": "PPFSCKP2"},
  "binaries": {
    "pingpong_filter": {"path": cpu_path, "sha256": cpu_sha},
    "pingpong_gpu": {"path": gpu_path, "sha256": gpu_sha},
    "build_circuit": {"path": build_path, "sha256": build_sha},
    "eval_circuit": {"path": eval_path, "sha256": eval_sha},
  },
  "range": {"from": int(start), "count": int(count), "to": int(end)},
  "started_utc": started_dt.isoformat().replace("+00:00", "Z"),
  "finished_utc": finished_dt.isoformat().replace("+00:00", "Z"),
  "started_zurich": started_zurich.isoformat(),
  "finished_zurich": finished_zurich.isoformat(),
  "utc_calendar_date": finished_dt.date().isoformat(),
  "zurich_calendar_date": finished_zurich.date().isoformat(),
  "utc_calendar_dates": sorted({started_dt.date().isoformat(), finished_dt.date().isoformat()}),
  "zurich_calendar_dates": sorted({started_zurich.date().isoformat(), finished_zurich.date().isoformat()}),
  "elapsed_seconds": int(finished) - int(started),
  "provider": provider, "instance": instance, "spend_usd": spend,
  "survivor_count": int(survivors), "trusted_triples": trusted,
  "cpu_canary_sha256": cpu32_sha, "gpu_canary_sha256": gpu32_sha,
  "screen_counts_sha256": screen_sha,
  "screen_is_validator": False, "submit": "CLOSED",
}
payload = (json.dumps(document, sort_keys=True, indent=2) + "\n").encode("ascii")
descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "wb") as output:
    output.write(payload); output.flush(); os.fsync(output.fileno())
directory = os.open(os.path.dirname(path), os.O_RDONLY)
try: os.fsync(directory)
finally: os.close(directory)
'
python3 -c "$RECEIPT_CODE" "$RECEIPT" "$SOURCE_COMMIT" "$SOURCE_TREE" "$PREFILTER_COMMIT" "$PREFILTER_TREE" "$OPS_BIN" "$OPS_SHA256" "$CHECKPOINT" "$CHECKPOINT_SHA256" "$FLT_ORIGINAL" "$FLT_SHA256" "$GPU_ORIGINAL" "$GPU_SHA256" "$BUILD_ORIGINAL" "$BUILD_SHA256" "$EVAL_ORIGINAL" "$EVAL_SHA256" "$FROM" "$CNT" "$TO" "$PROVIDER" "$INSTANCE" "$SPEND_USD" "$START_EPOCH" "$FINISH_EPOCH" "$NS" "$CPU32_SHA256" "$GPU32_SHA256" "$SCREEN_COUNTS_SHA256" "$W/trusted.tsv" "$W/survivors.txt" || die "failed to publish machine-readable run receipt"
printf 'receipt: %s\n' "$RECEIPT"
