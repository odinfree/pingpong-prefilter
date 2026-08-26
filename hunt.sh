#!/bin/bash
# hunt.sh — end-to-end tail-nonce grind with every guard enabled.
#
#   ./hunt.sh --repo PATH --ops-bin PATH --checkpoint PATH --qualify-only \
#     --rustup ABS --cargo-home ABS --rustup-home ABS --nvcc ABS --cuobjdump ABS \
#     --host-compiler ABS --cc ABS --ar ABS --provider NAME --instance ID \
#     --spend-cap-usd DECIMAL --spent-usd DECIMAL --teardown-reserve-usd DECIMAL \
#     --deadline-epoch DECIMAL --estimated-seconds DECIMAL \
#     --teardown-reserve-seconds DECIMAL --live-negative-control-log PATH \
#     --original-custody-manifest PATH --custody-manifest PATH --receipt PATH
#   ./hunt.sh --repo PATH --ops-bin PATH --checkpoint PATH \
#     --from DECIMAL --count DECIMAL --p3-receipt PATH --p3-receipt-sha256 LOWERCASE_SHA256 \
#     --p3-receipt-size MINIMAL_POSITIVE_DECIMAL --progress-dir PATH \
#     --rustup ABS --cargo-home ABS --rustup-home ABS --nvcc ABS --cuobjdump ABS \
#     --host-compiler ABS --cc ABS --ar ABS --provider NAME --instance ID \
#     --spend-cap-usd DECIMAL --receipt PATH
#
# Screens a nonce range on the GPU, orders survivors by predicted phase residuals,
# and confirms them with the real evaluator. Prints any island it finds.
#
# The guards below are not optional decoration: each one caught a silent failure
# that produced hours of wrong results. See README.md.
set -euo pipefail

CORE_PATH=/bin:/usr/bin
PATH=$CORE_PATH
export PATH
CORE_BASH=/bin/bash
CORE_ENV=/usr/bin/env
CORE_PYTHON=/usr/bin/python3
CORE_GIT=/usr/bin/git
HOST_MACHINE_ID_PATH=/etc/machine-id
LANG=C
LC_ALL=C
TZ=UTC
export LANG LC_ALL TZ

for core_helper in "$CORE_BASH" "$CORE_ENV" "$CORE_PYTHON" "$CORE_GIT"; do
  case "$core_helper" in /*) ;; *)
    printf 'hunt.sh: fixed core helper is not absolute: %s\n' "$core_helper" >&2
    exit 2
  esac
  # A fixed logical path may be a distribution-owned symlink (Ubuntu ships
  # /usr/bin/python3 this way).  TOOL_IDENTITY_CODE below resolves it to a
  # regular executable, hashes that target, and revalidates both target and
  # digest before/after builds and immediately before publication.
  [ -f "$core_helper" ] && [ -x "$core_helper" ] || {
    printf 'hunt.sh: fixed core helper is unavailable or does not resolve to a regular executable: %s\n' "$core_helper" >&2
    exit 2
  }
done

inherited_names=$("$CORE_ENV" | /usr/bin/sed 's/=.*//' | /usr/bin/grep -E '^(BASH_|BASHOPTS$|SHELLOPTS$|PS[0-4]$|PROMPT_COMMAND$|ENV$|CDPATH$|GLOBIGNORE$|PYTHON|LD_|DYLD_|GIT_|CARGO_HOME$|RUSTUP_HOME$|SUB4_|TLM_|KAL_|MOD_|LOWQ_|SQUARE_|ROUND[0-9_]|R84_|KARA_|XTAIL_|ALT_|DIALOG_|CONSTPROP_|SINGLE_|LUD_|B0_|POINT_ADD_|TRACE_|PROFILE_|SKIP_|FOLD_|SPECIAL_|M60_|SECP_|DUMP_|PP_|PF_PHASE$|ZSTD_LEVEL$|RUSTFLAGS|RUSTDOCFLAGS|RUSTC$|RUSTDOC$|RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|RUSTUP_TOOLCHAIN|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_|CARGO_TARGET_|CARGO_PROFILE_|CARGO_TARGET_DIR$|CARGO_INCREMENTAL$|CARGO_CONFIG$|CARGO_MANIFEST_DIR$|((HOST_|TARGET_)?(CC|CXX|AR|LD|CPP|RANLIB|NM|OBJCOPY|STRIP|CFLAGS|CXXFLAGS|CPPFLAGS|LDFLAGS))(_|$)|CRATE_CC_NO_DEFAULTS$|ZSTD_SYS_USE_PKG_CONFIG$|ZSTD_LIB_DIR$|ZSTD_INCLUDE_DIR$|ZSTD_STATIC$|PKG_CONFIG)' || true)
if [ -n "$inherited_names" ]; then
  printf 'hunt.sh: inherited loader, Python, Git, Bash, circuit, Rust, or native build controls are forbidden: %s\n' "$(printf '%s' "$inherited_names" | /usr/bin/tr '\n' ' ')" >&2
  exit 2
fi

AUTH_MEMFD_REEXEC_CODE='
import os, sys
bash, script, *arguments = sys.argv[1:]
environment = {
    name: value
    for name in ("PATH", "LANG", "LC_ALL", "TZ", "PINGPONG_CLEAN_LAUNCH", "TMPDIR", "CUDA_VISIBLE_DEVICES", "NVIDIA_VISIBLE_DEVICES", "CUDA_DEVICE_ORDER")
    if (value := os.environ.get(name))
}
if sys.platform.startswith("linux"):
    if not hasattr(os, "memfd_create") or not hasattr(os, "MFD_ALLOW_SEALING"): raise SystemExit(78)
    descriptor = os.memfd_create("q1263-runner-auth-output", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    os.fchmod(descriptor, 0o600)
    os.dup2(descriptor, 196, inheritable=True)
    if descriptor != 196: os.close(descriptor)
    environment["PINGPONG_AUTH_MEMFD_FD"] = "196"
else:
    environment["PINGPONG_AUTH_MEMFD_FD"] = "unavailable"
os.execve(bash, [bash, "--noprofile", "--norc", script, *arguments], environment)
'

if [ "${PINGPONG_CLEAN_LAUNCH-}" != v1 ]; then
  clean_environment=("PATH=$CORE_PATH" "LANG=C" "LC_ALL=C" "TZ=UTC" "PINGPONG_CLEAN_LAUNCH=v1")
  if [ -n "${TMPDIR-}" ]; then clean_environment+=("TMPDIR=$TMPDIR"); fi
  for visible_name in CUDA_VISIBLE_DEVICES NVIDIA_VISIBLE_DEVICES CUDA_DEVICE_ORDER; do
    eval "visible_value=\${$visible_name-}"
    if [ -n "$visible_value" ]; then clean_environment+=("$visible_name=$visible_value"); fi
  done
  exec "$CORE_ENV" -i "${clean_environment[@]}" "$CORE_PYTHON" -I -c \
    "$AUTH_MEMFD_REEXEC_CODE" "$CORE_BASH" "$0" "$@"
fi

clean_names=$("$CORE_ENV" | /usr/bin/sed 's/=.*//' | /usr/bin/grep -Ev '^(PATH|LANG|LC_ALL|TZ|PINGPONG_CLEAN_LAUNCH|PINGPONG_AUTH_MEMFD_FD|PINGPONG_LOCK_REEXEC|PINGPONG_LEDGER_LOCK_FD|PINGPONG_LEDGER_LOCK_ID|PINGPONG_PROGRESS_LOCK_FD|PINGPONG_PROGRESS_LOCK_ID|TMPDIR|CUDA_VISIBLE_DEVICES|NVIDIA_VISIBLE_DEVICES|CUDA_DEVICE_ORDER|PWD|SHLVL|_)$' || true)
if [ -n "$clean_names" ]; then
  printf 'hunt.sh: clean-launch marker retained unreviewed environment names: %s\n' "$(printf '%s' "$clean_names" | /usr/bin/tr '\n' ' ')" >&2
  exit 2
fi
[ "$PATH" = "$CORE_PATH" ] && [ "$LANG" = C ] && [ "$LC_ALL" = C ] && [ "$TZ" = UTC ] || {
  printf '%s\n' 'hunt.sh: clean-launch environment values are noncanonical' >&2
  exit 2
}

die() {
  printf 'hunt.sh: %s\n' "$*" >&2
  exit 2
}

usage() {
  die "usage: hunt.sh --repo PATH --ops-bin PATH --checkpoint PATH (--qualify-only --spent-usd DECIMAL --teardown-reserve-usd DECIMAL --deadline-epoch DECIMAL --estimated-seconds DECIMAL --teardown-reserve-seconds DECIMAL --live-negative-control-log PATH --original-custody-manifest PATH --custody-manifest PATH | --from DECIMAL --count DECIMAL --p3-receipt PATH --p3-receipt-sha256 LOWERCASE_SHA256 --p3-receipt-size MINIMAL_POSITIVE_DECIMAL --progress-dir ABS) --rustup ABS --cargo-home ABS --rustup-home ABS --nvcc ABS --cuobjdump ABS --host-compiler ABS --cc ABS --ar ABS --provider NAME --instance ID --spend-cap-usd DECIMAL --receipt PATH"
}

ORIGINAL_ARGS=("$@")
REPO=
OPS_BIN=
CHECKPOINT=
FROM=
CNT=
PROVIDER=
INSTANCE=
SPEND_CAP_USD=
RECEIPT=
P3_RECEIPT=
P3_RECEIPT_EXPECTED_SHA256=
P3_RECEIPT_EXPECTED_SIZE=
PROGRESS_DIR=
QUALIFY_ONLY=0
P3_SPENT_USD=
P3_TEARDOWN_RESERVE_USD=
P3_DEADLINE_EPOCH=
P3_ESTIMATED_SECONDS=
P3_TEARDOWN_RESERVE_SECONDS=
P3_LIVE_NEGATIVE_CONTROL_LOG=
P3_ORIGINAL_CUSTODY_MANIFEST=
P3_CUSTODY_MANIFEST=
RUSTUP_INPUT=
NVCC_INPUT=
CUOBJDUMP_INPUT=
HOST_COMPILER_INPUT=
CC_INPUT=
AR_INPUT=
CARGO_HOME_INPUT=
RUSTUP_HOME_INPUT=
SEEN_OPTIONS=
while [ "$#" -gt 0 ]; do
  option=$1
  shift
  case "$option" in
    --qualify-only)
      case " $SEEN_OPTIONS " in *" $option "*) die "duplicate $option" ;; esac
      SEEN_OPTIONS="$SEEN_OPTIONS $option"
      QUALIFY_ONLY=1
      ;;
    --repo|--ops-bin|--checkpoint|--from|--count|--p3-receipt|--p3-receipt-sha256|--p3-receipt-size|--progress-dir|--rustup|--cargo-home|--rustup-home|--nvcc|--cuobjdump|--host-compiler|--cc|--ar|--provider|--instance|--spend-cap-usd|--spent-usd|--teardown-reserve-usd|--deadline-epoch|--estimated-seconds|--teardown-reserve-seconds|--live-negative-control-log|--original-custody-manifest|--custody-manifest|--receipt)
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
        --p3-receipt) P3_RECEIPT=$value ;;
        --p3-receipt-sha256) P3_RECEIPT_EXPECTED_SHA256=$value ;;
        --p3-receipt-size) P3_RECEIPT_EXPECTED_SIZE=$value ;;
        --progress-dir) PROGRESS_DIR=$value ;;
        --rustup) RUSTUP_INPUT=$value ;;
        --cargo-home) CARGO_HOME_INPUT=$value ;;
        --rustup-home) RUSTUP_HOME_INPUT=$value ;;
        --nvcc) NVCC_INPUT=$value ;;
        --cuobjdump) CUOBJDUMP_INPUT=$value ;;
        --host-compiler) HOST_COMPILER_INPUT=$value ;;
        --cc) CC_INPUT=$value ;;
        --ar) AR_INPUT=$value ;;
        --provider) PROVIDER=$value ;;
        --instance) INSTANCE=$value ;;
        --spend-cap-usd) SPEND_CAP_USD=$value ;;
        --spent-usd) P3_SPENT_USD=$value ;;
        --teardown-reserve-usd) P3_TEARDOWN_RESERVE_USD=$value ;;
        --deadline-epoch) P3_DEADLINE_EPOCH=$value ;;
        --estimated-seconds) P3_ESTIMATED_SECONDS=$value ;;
        --teardown-reserve-seconds) P3_TEARDOWN_RESERVE_SECONDS=$value ;;
        --live-negative-control-log) P3_LIVE_NEGATIVE_CONTROL_LOG=$value ;;
        --original-custody-manifest) P3_ORIGINAL_CUSTODY_MANIFEST=$value ;;
        --custody-manifest) P3_CUSTODY_MANIFEST=$value ;;
        --receipt) RECEIPT=$value ;;
      esac
      ;;
    *) usage ;;
  esac
done
for required in REPO OPS_BIN CHECKPOINT PROVIDER INSTANCE SPEND_CAP_USD RECEIPT; do
  eval "value=\${$required}"
  [ -n "$value" ] || usage
done
TO=
if [ "$QUALIFY_ONLY" -eq 1 ]; then
  [ -z "$FROM" ] && [ -z "$CNT" ] && [ -z "$P3_RECEIPT" ] && [ -z "$P3_RECEIPT_EXPECTED_SHA256" ] && [ -z "$P3_RECEIPT_EXPECTED_SIZE" ] && [ -z "$PROGRESS_DIR" ] || die "--qualify-only accepts no --from, --count, --p3-receipt, --p3-receipt-sha256, --p3-receipt-size, or --progress-dir"
else
  [ -n "$FROM" ] && [ -n "$CNT" ] || die "normal hunt requires --from and --count"
  [ -z "$P3_SPENT_USD$P3_TEARDOWN_RESERVE_USD$P3_DEADLINE_EPOCH$P3_ESTIMATED_SECONDS$P3_TEARDOWN_RESERVE_SECONDS$P3_LIVE_NEGATIVE_CONTROL_LOG$P3_ORIGINAL_CUSTODY_MANIFEST$P3_CUSTODY_MANIFEST" ] || die "normal hunt rejects P3-only custody, budget, and deadline arguments"
  case "$FROM" in ''|*[!0-9]*) die "--from must be a decimal unsigned value in the exact 48-bit nonce domain" ;; esac
  case "$CNT" in ''|*[!0-9]*) die "--count must be a positive decimal unsigned value in the exact 48-bit nonce domain" ;; esac
  TO=$("$CORE_PYTHON" -I -c '
import sys
start = int(sys.argv[1], 10)
count = int(sys.argv[2], 10)
limit = 1 << 48
if count <= 0 or start >= limit or start + count > limit:
    raise SystemExit(2)
print(start + count - 1)
' "$FROM" "$CNT") || die "range must have count > 0 and remain inside the exact 48-bit nonce domain without overflow"
  [ -n "$P3_RECEIPT" ] || die "normal hunt requires --p3-receipt"
  [ -n "$P3_RECEIPT_EXPECTED_SHA256" ] || die "normal hunt requires --p3-receipt-sha256"
  [ -n "$P3_RECEIPT_EXPECTED_SIZE" ] || die "normal hunt requires --p3-receipt-size"
  case "$P3_RECEIPT_EXPECTED_SHA256" in *[!0-9a-f]*) die "P3 receipt SHA-256 must be lowercase hexadecimal" ;; esac
  [ "${#P3_RECEIPT_EXPECTED_SHA256}" -eq 64 ] || die "P3 receipt SHA-256 must be lowercase hexadecimal"
  case "$P3_RECEIPT_EXPECTED_SIZE" in ''|0|0[0-9]*|*[!0-9]*) die "P3 receipt size must be a minimal positive decimal" ;; esac
  [ -n "$PROGRESS_DIR" ] || die "normal hunt requires --progress-dir"
fi

SOURCE_COMMIT=7eae1860027d9cc8b311d08d95c2b8b7f9ea0f89
SOURCE_TREE=35f7f7dda756748daaebd2e0f0bcf2d81fc473d2
SOURCE_PARENT_COMMIT=64f9aaa510b338041bc15d54b32c97fc2f1f5442
SOURCE_PARENT_TREE=ee4501ca7700ca90227d0ccb0ea109f9f0a4d2e7
QUBITS=1263
CANDIDATE_NONCE=1200595782693
OPS_NAME=candidate-tree-35f7f7d-nonce-1200595782693.ops.bin
CHECKPOINT_NAME=exact-7eae186-35f7f7d-nonce-1200595782693.ppfsckp2
AUTHORITY_NAMESPACE=Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693
P4_PROTOCOL_DOMAIN=Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-v1
P4_POSTRUN_DOMAIN=Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-postrun-v1
DERIVED_AUTHORITY_NAMESPACE="Q${QUBITS}-candidate-${SOURCE_COMMIT:0:7}-official-parent-${SOURCE_PARENT_COMMIT:0:7}-nonce-${CANDIDATE_NONCE}"
[ "$AUTHORITY_NAMESPACE" = "$DERIVED_AUTHORITY_NAMESPACE" ] || die "live authority namespace is inconsistent"
[ "$P4_PROTOCOL_DOMAIN" = "${AUTHORITY_NAMESPACE}-P4-v1" ] || die "P4 protocol domain is inconsistent"
[ "$P4_POSTRUN_DOMAIN" = "${AUTHORITY_NAMESPACE}-P4-postrun-v1" ] || die "P4 post-run domain is inconsistent"
BINDING_SHA256=641fa1c1692c6990b09e806c85924d16bba1d343d2bbeba091a5b2e2b910d922
OPS_SHA256=fa85021cc75985dbec0516d62f4c73a75b3a1c56d0e4a0184cd96d1e0536dbc2
OPS_SIZE=45761652
OPS_COUNT=12550038
CHECKPOINT_SHA256=f10b365b3523cf5262a2f94b81f886f3fb82304ffb4b10bc1559b96f0a344b63
CHECKPOINT_SIZE=8086
NONCES_SHA256=cbc0eaa39a4369482483d03b1bf1a8db0f2b6453aa2eeccc2c839ba428253eee
PARITY_SHA256=80e55b3663529af8fb056eacb641c14a4df5bc249a029935e18bf5b17a41b80e
MANIFEST_SHA256=456056e4ab5462e2d72e39960f4be179ab680ab7cddc8cf3f6d5363b83b9f83e
P3_NONCES_SHA256=558218012f4b52afd8a64be7f0c09aef6c85a64ee11ef1463685ce25558667df
RUST_TOOLCHAIN_SHA256=92b454c1ccf330de9b94242f73bc3214370fb420d5152baeec12dc82ceef9dcc
RUST_CHANNEL=1.93.0
RUST_FILTER_SHA256=081577fd1aa4df8cba97998d115b30383337724d2b11794abb460c2851658c90
EVAL_SOURCE_ORIGINAL_SHA256=b35314bc47a5f8eecbf60459e6c76c9b43aa034eeb9b7ec3421655d74f9e890b
EVAL_RUNTIME_OVERLAY_SHA256=f9b8837c0e251b5531d3b0aa4838748fe64e16577f56ffffbf28412454917ebf
EVAL_RUNTIME_HELPER_SHA256=0f984c23d9a3fc8b154fcce8cf69d052f60560f2bf3b2092cd2b1649f4acc743
EVAL_RUNTIME_OVERLAY_IDENTITY_SHA256=94ef3c4ca8a8a7f49569a15c85b0474d0a77108aa2fd80f04f801be67d97d1b7
P4_FROM=75477988409344
P4_COUNT=100000000
P4_CHUNK_MAX=8388608
P4_ACK_TIMEOUT_SECONDS=900
P4_SAMPLE_SIZE=64
P4_TEST_ONLY_SEAM=disabled
P3_RECEIPT_BIND_CODE='
import hashlib, os, re, stat, sys
runner_line, receipt_name, marker_name = sys.argv[1:]
try: runner_line.encode("ascii", errors="strict")
except UnicodeEncodeError: raise SystemExit(2)
if not 0 < len(runner_line) <= 4096 or "\n" in runner_line or "\r" in runner_line: raise SystemExit(2)
flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)

def signature(info):
    return (info.st_dev, info.st_ino, info.st_nlink, stat.S_IMODE(info.st_mode), info.st_uid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

match = re.fullmatch(r"P3_DEVICE_PARITY_QUALIFIED receipt_sha256=([0-9a-f]{64}) receipt_identity=([1-9][0-9]*:[1-9][0-9]*) receipt=(.+)", runner_line)
if match is None or match.group(3) != receipt_name: raise SystemExit(2)

receipt_before = os.lstat(receipt_name)
receipt_fd = os.open(receipt_name, flags)
marker_before = os.lstat(marker_name)
marker_fd = os.open(marker_name, flags)
try:
    receipt_opened = os.fstat(receipt_fd)
    marker_opened = os.fstat(marker_fd)
    receipt_signature = signature(receipt_opened)
    marker_signature = signature(marker_opened)
    if signature(receipt_before) != receipt_signature or signature(marker_before) != marker_signature: raise SystemExit(2)
    if not stat.S_ISREG(receipt_opened.st_mode) or receipt_opened.st_nlink != 1 or stat.S_IMODE(receipt_opened.st_mode) != 0o600 or receipt_opened.st_uid != os.geteuid() or not 0 < receipt_opened.st_size <= 1024 * 1024: raise SystemExit(2)
    if not stat.S_ISREG(marker_opened.st_mode) or marker_opened.st_nlink != 1 or stat.S_IMODE(marker_opened.st_mode) != 0o600 or marker_opened.st_uid != os.geteuid() or not 0 < marker_opened.st_size <= 128: raise SystemExit(2)
    identity = f"{receipt_opened.st_dev}:{receipt_opened.st_ino}"
    if identity != match.group(2): raise SystemExit(2)
    expected_marker = f"{identity}\n".encode("ascii")
    marker_bytes = os.pread(marker_fd, 129, 0)
    if marker_bytes != expected_marker or hashlib.sha256(marker_bytes).digest() != hashlib.sha256(expected_marker).digest(): raise SystemExit(2)
    digest = hashlib.sha256()
    offset = 0
    while True:
        chunk = os.pread(receipt_fd, 1024 * 1024, offset)
        if not chunk: break
        digest.update(chunk)
        offset += len(chunk)
    if offset != receipt_opened.st_size or digest.hexdigest() != match.group(1): raise SystemExit(2)
    if signature(os.fstat(receipt_fd)) != receipt_signature or signature(os.lstat(receipt_name)) != receipt_signature: raise SystemExit(2)
    if signature(os.fstat(marker_fd)) != marker_signature or signature(os.lstat(marker_name)) != marker_signature: raise SystemExit(2)
finally:
    os.close(marker_fd)
    os.close(receipt_fd)
print(identity)
'
P4_P3_RECEIPT_BIND_CODE='
import hashlib, json, os, re, stat, sys

mode = sys.argv[1] if len(sys.argv) else ""
if mode == "capture" and len(sys.argv) == 7:
    _, _, receipt_name, expected_sha256, expected_size_text, custody_name, identity_name = sys.argv
elif mode == "verify" and len(sys.argv) == 6:
    _, _, receipt_name, expected_sha256, expected_size_text, identity_name = sys.argv
    custody_name = None
else:
    raise SystemExit(2)
if re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None or re.fullmatch(r"[1-9][0-9]*", expected_size_text) is None:
    raise SystemExit(2)
expected_size = int(expected_size_text)
if expected_size <= 0 or expected_size > 1024 * 1024:
    raise SystemExit(2)
flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)

def signature(info):
    return (info.st_dev, info.st_ino, info.st_nlink, stat.S_IMODE(info.st_mode), info.st_uid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

def require_regular(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.geteuid() or info.st_size != expected_size):
        raise SystemExit(2)

def read_checked(path):
    before = os.lstat(path)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        require_regular(opened)
        if signature(before) != signature(opened):
            raise SystemExit(2)
        digest = hashlib.sha256()
        chunks = []
        offset = 0
        while offset < expected_size:
            chunk = os.pread(descriptor, min(1024 * 1024, expected_size - offset), offset)
            if not chunk:
                raise SystemExit(2)
            digest.update(chunk)
            chunks.append(chunk)
            offset += len(chunk)
        if os.pread(descriptor, 1, offset) or digest.hexdigest() != expected_sha256:
            raise SystemExit(2)
        if signature(os.fstat(descriptor)) != signature(opened) or signature(os.lstat(path)) != signature(opened):
            raise SystemExit(2)
        return opened, b"".join(chunks)
    finally:
        os.close(descriptor)

def read_identity(path):
    before = os.lstat(path)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_uid != os.geteuid() or opened.st_size <= 0 or opened.st_size > 4096 or signature(before) != signature(opened)):
            raise SystemExit(2)
        data = os.pread(descriptor, opened.st_size + 1, 0)
        if len(data) != opened.st_size or signature(os.fstat(descriptor)) != signature(opened) or signature(os.lstat(path)) != signature(opened):
            raise SystemExit(2)
    finally:
        os.close(descriptor)
    try:
        document = json.loads(data.decode("ascii"))
        canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii") + b"\n"
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        raise SystemExit(2)
    if data != canonical or type(document) is not dict or set(document) != {"device", "inode", "size", "sha256", "uid", "mode", "mtime_ns", "ctime_ns"}:
        raise SystemExit(2)
    return document

if mode == "capture":
    source_info, data = read_checked(receipt_name)
    out_fd = -1
    identity_fd = -1
    try:
        out_fd = os.open(custody_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o600)
        os.fchmod(out_fd, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(out_fd, view)
            if written <= 0:
                raise SystemExit(2)
            view = view[written:]
        os.fsync(out_fd)
        if signature(os.fstat(out_fd))[:6] != (os.fstat(out_fd).st_dev, os.fstat(out_fd).st_ino, 1, 0o600, os.geteuid(), expected_size):
            raise SystemExit(2)
        if signature(os.lstat(receipt_name)) != signature(source_info):
            raise SystemExit(2)
        custody_info, custody_data = read_checked(custody_name)
        if custody_data != data:
            raise SystemExit(2)
        document = {"device": custody_info.st_dev, "inode": custody_info.st_ino, "size": custody_info.st_size, "sha256": expected_sha256, "uid": custody_info.st_uid, "mode": stat.S_IMODE(custody_info.st_mode), "mtime_ns": custody_info.st_mtime_ns, "ctime_ns": custody_info.st_ctime_ns}
        identity_data = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii") + b"\n"
        identity_fd = os.open(identity_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o600)
        os.fchmod(identity_fd, 0o600)
        identity_view = memoryview(identity_data)
        while identity_view:
            written = os.write(identity_fd, identity_view)
            if written <= 0:
                raise SystemExit(2)
            identity_view = identity_view[written:]
        os.fsync(identity_fd)
    except BaseException:
        for name, descriptor in ((identity_name, identity_fd), (custody_name, out_fd)):
            if descriptor >= 0:
                try: os.close(descriptor)
                except OSError: pass
            try:
                info = os.lstat(name)
                if stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid(): os.unlink(name)
            except FileNotFoundError: pass
        raise
    finally:
        if identity_fd >= 0:
            os.close(identity_fd)
        if out_fd >= 0:
            os.close(out_fd)
    read_checked(custody_name)
    read_identity(identity_name)
else:
    custody_info, _ = read_checked(receipt_name)
    document = read_identity(identity_name)
    expected = {"device": custody_info.st_dev, "inode": custody_info.st_ino, "size": custody_info.st_size, "sha256": expected_sha256, "uid": custody_info.st_uid, "mode": stat.S_IMODE(custody_info.st_mode), "mtime_ns": custody_info.st_mtime_ns, "ctime_ns": custody_info.st_ctime_ns}
    if document != expected:
        raise SystemExit(2)
'
P4_BIND_ATTESTATION_CODE='
import hashlib, json, os, re, stat, sys

(mode, input_name, output_name, expected_attestation_sha256, expected_receipt_sha256,
 expected_receipt_size_text, expected_authority_sha256, expected_provider_instance,
 expected_machine_sha256, expected_host_fingerprint_sha256) = sys.argv[1:]
if mode not in ("capture", "verify") or re.fullmatch(r"[0-9a-f]{64}", expected_receipt_sha256) is None or re.fullmatch(r"[1-9][0-9]*", expected_receipt_size_text) is None or re.fullmatch(r"[0-9a-f]{64}", expected_authority_sha256) is None or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", expected_provider_instance) is None:
    raise SystemExit(2)
if mode == "capture":
    try: data = input_name.encode("ascii", errors="strict") + b"\n"
    except UnicodeEncodeError: raise SystemExit(2)
    if expected_attestation_sha256 != "-" or not data or len(data) > 8192: raise SystemExit(2)
else:
    if re.fullmatch(r"[0-9a-f]{64}", expected_attestation_sha256) is None: raise SystemExit(2)
    before = os.lstat(input_name)
    descriptor = os.open(input_name, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_uid != os.geteuid() or opened.st_size <= 0 or opened.st_size > 8192 or (before.st_dev, before.st_ino, before.st_nlink, stat.S_IMODE(before.st_mode), before.st_uid, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (opened.st_dev, opened.st_ino, opened.st_nlink, stat.S_IMODE(opened.st_mode), opened.st_uid, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)):
            raise SystemExit(2)
        data = os.pread(descriptor, opened.st_size + 1, 0)
        if len(data) != opened.st_size or hashlib.sha256(data).hexdigest() != expected_attestation_sha256 or (os.fstat(descriptor).st_dev, os.fstat(descriptor).st_ino, os.fstat(descriptor).st_nlink, stat.S_IMODE(os.fstat(descriptor).st_mode), os.fstat(descriptor).st_uid, os.fstat(descriptor).st_size, os.fstat(descriptor).st_mtime_ns, os.fstat(descriptor).st_ctime_ns) != (opened.st_dev, opened.st_ino, opened.st_nlink, stat.S_IMODE(opened.st_mode), opened.st_uid, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns): raise SystemExit(2)
    finally: os.close(descriptor)
    after = os.lstat(input_name)
    if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_uid, after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (opened.st_dev, opened.st_ino, opened.st_nlink, stat.S_IMODE(opened.st_mode), opened.st_uid, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns): raise SystemExit(2)
try:
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result: raise ValueError("duplicate key")
            result[key] = value
        return result
    document = json.loads(data.decode("ascii"), object_pairs_hook=unique_object, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("constant")))
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii") + b"\n"
except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
    raise SystemExit(2)
if data != canonical or type(document) is not dict or set(document) != {"schema", "terminal", "authority_sha256", "p3_receipt", "p3_physical_host", "p4_pre_gpu_host", "p3_binaries", "p3_parity", "decision", "evidence_classification", "is_validator", "submit"}:
    raise SystemExit(2)
if document["schema"] != "q1263-p4-p3-binding-attestation-v1" or document["terminal"] != "P3_RECEIPT_V3_BOUND" or document["authority_sha256"] != expected_authority_sha256 or document["decision"] != "ADMIT_P4_PARITY_ONLY" or document["evidence_classification"] != "discovery_only" or document["is_validator"] is not False or document["submit"] != "CLOSED": raise SystemExit(2)
def sha(value): return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
def record(value): return type(value) is dict and set(value) == {"size", "sha256"} and type(value["size"]) is int and value["size"] > 0 and sha(value["sha256"])
if not record(document["p3_receipt"]) or document["p3_receipt"] != {"size": int(expected_receipt_size_text), "sha256": expected_receipt_sha256}: raise SystemExit(2)
p3_host = document["p3_physical_host"]
p4_host = document["p4_pre_gpu_host"]
if type(p3_host) is not dict or set(p3_host) != {"provider_instance", "gpu_uuid", "machine_id_sha256", "hostname_sha256", "host_fingerprint_sha256"} or type(p4_host) is not dict or set(p4_host) != {"provider_instance", "machine_id_sha256", "host_fingerprint_sha256"}: raise SystemExit(2)
if not isinstance(p3_host["provider_instance"], str) or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", p3_host["provider_instance"]) is None or not isinstance(p3_host["gpu_uuid"], str) or re.fullmatch(r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", p3_host["gpu_uuid"]) is None or any(not sha(p3_host[key]) for key in ("machine_id_sha256", "hostname_sha256", "host_fingerprint_sha256")): raise SystemExit(2)
if p4_host != {"provider_instance": expected_provider_instance, "machine_id_sha256": expected_machine_sha256, "host_fingerprint_sha256": expected_host_fingerprint_sha256}: raise SystemExit(2)
if any(p3_host[key] == p4_host[key] for key in ("provider_instance", "machine_id_sha256", "host_fingerprint_sha256")): raise SystemExit(2)
binaries = document["p3_binaries"]
parity = document["p3_parity"]
if type(binaries) is not dict or set(binaries) != {"cpu", "gpu"} or not record(binaries["cpu"]) or not record(binaries["gpu"]) or type(parity) is not dict or set(parity) != {"count", "rows_size", "cpu_rows_sha256", "gpu_rows_sha256"} or type(parity["count"]) is not int or parity["count"] != 256 or type(parity["rows_size"]) is not int or parity["rows_size"] <= 0 or not sha(parity["cpu_rows_sha256"]) or parity["cpu_rows_sha256"] != parity["gpu_rows_sha256"]: raise SystemExit(2)
if mode == "capture":
    descriptor = os.open(output_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0: raise SystemExit(2)
            view = view[written:]
        os.fsync(descriptor)
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_uid != os.geteuid() or opened.st_size != len(data): raise SystemExit(2)
    finally: os.close(descriptor)
print("{} {} {} {} {} {} {} {} {} {} {} {} {}".format(p3_host["provider_instance"], p3_host["gpu_uuid"], p3_host["machine_id_sha256"], p3_host["host_fingerprint_sha256"], binaries["cpu"]["size"], binaries["cpu"]["sha256"], binaries["gpu"]["size"], binaries["gpu"]["sha256"], parity["rows_size"], parity["cpu_rows_sha256"], parity["gpu_rows_sha256"], hashlib.sha256(data).hexdigest(), len(data)))
'
P3_AUTH_MEMFD_CODE='
import fcntl, os, stat, sys
mode, fd_text = sys.argv[1:]
if mode not in ("preflight", "capture") or fd_text != "196": raise SystemExit(2)
descriptor = int(fd_text)
required = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL

def signature(info):
    return (info.st_dev, info.st_ino, info.st_nlink, stat.S_IMODE(info.st_mode), info.st_uid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

opened = os.fstat(descriptor)
if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 0 or stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_uid != os.geteuid() or not os.get_inheritable(descriptor): raise SystemExit(2)
if mode == "preflight":
    if opened.st_size != 0 or fcntl.fcntl(descriptor, fcntl.F_GET_SEALS) != 0: raise SystemExit(2)
    raise SystemExit(0)
if not 0 < opened.st_size <= 4096 or fcntl.fcntl(descriptor, fcntl.F_GET_SEALS) != required: raise SystemExit(2)
sealed = os.fstat(descriptor)
sealed_signature = signature(sealed)
chunks = []
offset = 0
while offset <= 4096:
    chunk = os.pread(descriptor, 4097 - offset, offset)
    if not chunk: break
    chunks.append(chunk)
    offset += len(chunk)
    if offset > 4096: raise SystemExit(2)
data = b"".join(chunks)
if len(data) != sealed.st_size or signature(os.fstat(descriptor)) != sealed_signature: raise SystemExit(2)
if not data.endswith(b"\n") or data.count(b"\n") != 1: raise SystemExit(2)
try: line = data[:-1].decode("ascii", errors="strict")
except UnicodeDecodeError: raise SystemExit(2)
if not line or "\r" in line: raise SystemExit(2)
sys.stdout.write(line)
'
P3_FD_RUNNER_SHA256=2a667de4b7f14a097d978e5e1bfc6dd0c9555f30880056ce2829e447bf04521b
P3_RUNNER_BOOTSTRAP_CODE='
import fcntl, hashlib, os, stat, sys
source, expected_sha256, *arguments = sys.argv[1:]
if not os.path.isabs(source) or len(expected_sha256) != 64 or any(character not in "0123456789abcdef" for character in expected_sha256): raise SystemExit(78)
flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
before = os.lstat(source)
source_fd = os.open(source, flags)
sealed_fd = -1
try:
    opened = os.fstat(source_fd)
    if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(78)
    if not hasattr(os, "memfd_create") or not hasattr(os, "MFD_ALLOW_SEALING"): raise SystemExit(78)
    sealed_fd = os.memfd_create("q1263-runner-entry", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    digest = hashlib.sha256()
    offset = 0
    while True:
        chunk = os.pread(source_fd, 1024 * 1024, offset)
        if not chunk: break
        view = memoryview(chunk)
        while view:
            written = os.write(sealed_fd, view)
            if written <= 0: raise SystemExit(78)
            view = view[written:]
        digest.update(chunk)
        offset += len(chunk)
    after = os.fstat(source_fd)
    current = os.lstat(source)
    if (after.st_dev, after.st_ino, after.st_nlink, after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (opened.st_dev, opened.st_ino, opened.st_nlink, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns): raise SystemExit(78)
    if (current.st_dev, current.st_ino, current.st_nlink, current.st_size, current.st_mtime_ns, current.st_ctime_ns) != (opened.st_dev, opened.st_ino, opened.st_nlink, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns): raise SystemExit(78)
    if offset != opened.st_size or digest.hexdigest() != expected_sha256: raise SystemExit(78)
    required = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    fcntl.fcntl(sealed_fd, fcntl.F_ADD_SEALS, required)
    if fcntl.fcntl(sealed_fd, fcntl.F_GET_SEALS) != required: raise SystemExit(78)
    sealed_path = f"/proc/self/fd/{sealed_fd}"
    sealed = os.pread(sealed_fd, offset, 0)
    if len(sealed) != offset or hashlib.sha256(sealed).hexdigest() != expected_sha256: raise SystemExit(78)
    sys.argv = [sealed_path, *arguments]
    namespace = {"__name__": "__main__", "__file__": sealed_path, "__package__": None, "__cached__": None}
    exec(compile(sealed, sealed_path, "exec"), namespace, namespace)
finally:
    if sealed_fd >= 0: os.close(sealed_fd)
    os.close(source_fd)
'
# This checkpoint intentionally cannot authorize provider execution.  The
# source/archive build boundary is hardened below, but runtime executable/input
# swaps and validator-to-consumer output handoffs still require held-FD/sealed
# contracts before P3/P4 may run on paid hardware.
PROVIDER_ADMISSION_STATUS=HARD_NACK_PROVIDER
PROVIDER_HARD_NACK=1
P4_HARD_NACK=1

if [ "$QUALIFY_ONLY" -eq 0 ]; then
  case "$P4_TEST_ONLY_SEAM" in
    disabled)
      [ "$FROM" = "$P4_FROM" ] || die "P4 --from must be exactly $P4_FROM"
      [ "$CNT" = "$P4_COUNT" ] || die "P4 --count must be exactly $P4_COUNT"
      ;;
    synthetic-harness-v1) ;;
    *) die "P4 test-only protocol seam is unavailable" ;;
  esac
  case "$PROGRESS_DIR" in /*) ;; *) die "P4 --progress-dir must be absolute" ;; esac
fi

case "$PROVIDER" in ''|*[!A-Za-z0-9._:-]*) die "--provider must be a short machine-readable label" ;; esac
case "$INSTANCE" in ''|*[!A-Za-z0-9._:-]*) die "--instance must be a short machine-readable identifier" ;; esac
[ "${#PROVIDER}" -le 128 ] || die "--provider is too long"
[ "${#INSTANCE}" -le 128 ] || die "--instance is too long"
if ! spend_error=$("$CORE_PYTHON" -I -c '
from decimal import Decimal
import re, sys
raw, qualification = sys.argv[1:]
if re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.[0-9]{1,2})?", raw) is None or ("." in raw and raw.endswith("0")):
    print("--spend-cap-usd must be a canonical decimal with at most two fractional digits")
    raise SystemExit(2)
value = Decimal(raw)
limit = Decimal("5") if qualification == "1" else Decimal("25")
if value > limit:
    print(("P3" if qualification == "1" else "P4") + f" spend must not exceed USD {limit}")
    raise SystemExit(2)
' "$SPEND_CAP_USD" "$QUALIFY_ONLY"); then
  die "$spend_error"
fi
for required in RUSTUP_INPUT CARGO_HOME_INPUT RUSTUP_HOME_INPUT NVCC_INPUT CUOBJDUMP_INPUT HOST_COMPILER_INPUT CC_INPUT AR_INPUT; do
  eval "value=\${$required}"
  [ -n "$value" ] || usage
done
for tool_path in "$RUSTUP_INPUT" "$CARGO_HOME_INPUT" "$RUSTUP_HOME_INPUT" "$NVCC_INPUT" "$CUOBJDUMP_INPUT" "$HOST_COMPILER_INPUT" "$CC_INPUT" "$AR_INPUT"; do
  case "$tool_path" in /*) ;; *) die "tool paths must be absolute" ;; esac
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
[ -d "$REPO" ] || die "challenge repository does not exist: $REPO"
REPO=$(cd "$REPO" && pwd -P)
if [ "$QUALIFY_ONLY" -eq 0 ]; then
  [ -d "$PROGRESS_DIR" ] && [ ! -L "$PROGRESS_DIR" ] || die "P4 --progress-dir must name an existing non-symlink directory"
  PROGRESS_DIR=$(cd "$PROGRESS_DIR" && pwd -P) || die "P4 --progress-dir cannot be canonicalized"
  case "$RECEIPT" in "$PROGRESS_DIR"|"$PROGRESS_DIR"/*) die "the final receipt must be outside --progress-dir" ;; esac
fi
[ -f "$OPS_BIN" ] && [ ! -L "$OPS_BIN" ] || die "--ops-bin must name a regular non-symlink file"
[ -f "$CHECKPOINT" ] && [ ! -L "$CHECKPOINT" ] || die "--checkpoint must name a regular non-symlink file"
OPS_BIN=$(cd "$(dirname "$OPS_BIN")" && printf '%s/%s\n' "$(pwd -P)" "$(basename "$OPS_BIN")")
CHECKPOINT=$(cd "$(dirname "$CHECKPOINT")" && printf '%s/%s\n' "$(pwd -P)" "$(basename "$CHECKPOINT")")
receipt_parent=$(dirname "$RECEIPT")
[ -d "$receipt_parent" ] || die "receipt parent does not exist: $receipt_parent"
receipt_parent=$(cd "$receipt_parent" && pwd -P)
RECEIPT="$receipt_parent/$(basename "$RECEIPT")"
[ "$QUALIFY_ONLY" -eq 1 ] || case "$RECEIPT" in
  "$PROGRESS_DIR"|"$PROGRESS_DIR"/*) die "the final receipt must be outside --progress-dir" ;;
esac
[ ! -e "$RECEIPT" ] && [ ! -L "$RECEIPT" ] || die "receipt destination already exists"
if [ "$QUALIFY_ONLY" -eq 0 ]; then
  [ -f "$P3_RECEIPT" ] && [ ! -L "$P3_RECEIPT" ] || die "--p3-receipt must name a regular non-symlink file"
  P3_RECEIPT=$(cd "$(dirname "$P3_RECEIPT")" && printf '%s/%s\n' "$(pwd -P)" "$(basename "$P3_RECEIPT")")
fi

[ "$PROVIDER_HARD_NACK" -eq 0 ] || die "$PROVIDER_ADMISSION_STATUS: hunt.sh is discovery-only and must not run P3/P4 until runtime/input FD binding and validator-output sealing are complete"
if [ "$QUALIFY_ONLY" -eq 0 ] && [ "$P4_TEST_ONLY_SEAM" = disabled ]; then
  [ "$P4_HARD_NACK" -eq 0 ] || die "HARD_NACK_PHASE_CLOSED: P4 requires a separately admitted distinct-host gate"
fi
[ "$(basename "$OPS_BIN")" = "$OPS_NAME" ] || die "--ops-bin must use the exact live custody filename $OPS_NAME"
[ "$(basename "$CHECKPOINT")" = "$CHECKPOINT_NAME" ] || die "--checkpoint must use the exact live custody filename $CHECKPOINT_NAME"

LOCK_REEXEC_CODE='
import fcntl, os, stat, sys, time
bash, script, ledger_path, progress_lock_path, *arguments = sys.argv[1:]
if not os.path.isabs(bash) or not os.path.isabs(script) or not os.path.isabs(ledger_path) or not os.path.isabs(progress_lock_path): raise SystemExit(2)
no_follow = getattr(os, "O_NOFOLLOW", 0)

def open_lock(path, create, progress):
    created = False
    if create:
        try:
            descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | no_follow, 0o600)
            created = True
        except FileExistsError:
            descriptor = os.open(path, os.O_RDWR | no_follow)
    else:
        descriptor = os.open(path, os.O_RDONLY | no_follow)
    info = os.fstat(descriptor)
    before = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino) or info.st_nlink < 1: raise SystemExit(2)
    if progress:
        if created:
            os.fchmod(descriptor, 0o600)
            os.fsync(descriptor)
            parent = os.open(os.path.dirname(path), os.O_RDONLY)
            try: os.fsync(parent)
            finally: os.close(parent)
            info = os.fstat(descriptor)
        if stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid() or info.st_nlink != 1: raise SystemExit(2)
    deadline = time.monotonic() + 10
    while True:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return descriptor, os.fstat(descriptor)
        except BlockingIOError:
            if time.monotonic() >= deadline: raise SystemExit(3)
            time.sleep(0.05)

ledger_fd, ledger_info = open_lock(ledger_path, False, False)
try:
    progress_fd, progress_info = open_lock(progress_lock_path, True, True)
except BaseException:
    os.close(ledger_fd)
    raise
for source, target in ((ledger_fd, 198), (progress_fd, 199)):
    os.dup2(source, target, inheritable=True)
    if source not in (198, 199): os.close(source)
environment = {
    "PATH": "/bin:/usr/bin",
    "LANG": "C",
    "LC_ALL": "C",
    "TZ": "UTC",
    "PINGPONG_CLEAN_LAUNCH": "v1",
    "PINGPONG_LOCK_REEXEC": "v1",
    "PINGPONG_LEDGER_LOCK_FD": "198",
    "PINGPONG_LEDGER_LOCK_ID": f"{ledger_info.st_dev}:{ledger_info.st_ino}",
    "PINGPONG_PROGRESS_LOCK_FD": "199",
    "PINGPONG_PROGRESS_LOCK_ID": f"{progress_info.st_dev}:{progress_info.st_ino}",
}
for name in ("TMPDIR", "CUDA_VISIBLE_DEVICES", "NVIDIA_VISIBLE_DEVICES", "CUDA_DEVICE_ORDER"):
    value = os.environ.get(name)
    if value: environment[name] = value
os.execve(bash, [bash, "--noprofile", "--norc", script, *arguments], environment)
'

LOCK_VERIFY_CODE='
import fcntl, os, stat, sys
kind, path, fd_text, identity, require_path = sys.argv[1:]
fd = int(fd_text)
if fd not in (198, 199) or kind not in ("ledger", "progress") or require_path not in ("yes", "no"): raise SystemExit(2)
expected = tuple(map(int, identity.split(":")))
info = os.fstat(fd)
if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != expected or info.st_nlink < 1 or not os.get_inheritable(fd): raise SystemExit(2)
if kind == "progress" and (stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid() or info.st_nlink != 1): raise SystemExit(2)
if require_path == "yes":
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or (before.st_dev, before.st_ino) != expected: raise SystemExit(2)
try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError: raise SystemExit(2)
'

if [ "$QUALIFY_ONLY" -eq 0 ]; then
  if [ "${PINGPONG_LOCK_REEXEC-}" != v1 ]; then
    exec "$CORE_PYTHON" -I -c "$LOCK_REEXEC_CODE" "$CORE_BASH" "$SCRIPT_DIR/hunt.sh" "$REPO/results.tsv" "$PROGRESS_DIR/.controller.lock" "${ORIGINAL_ARGS[@]}"
  fi
  [ "${PINGPONG_LEDGER_LOCK_FD-}" = 198 ] && [ "${PINGPONG_PROGRESS_LOCK_FD-}" = 199 ] || die "lock-owning wrapper descriptors are noncanonical"
  case "${PINGPONG_LEDGER_LOCK_ID-}:${PINGPONG_PROGRESS_LOCK_ID-}" in ''|*[!0-9:]*) die "lock-owning wrapper identities are noncanonical" ;; esac
else
  [ -z "${PINGPONG_LOCK_REEXEC-}${PINGPONG_LEDGER_LOCK_FD-}${PINGPONG_LEDGER_LOCK_ID-}${PINGPONG_PROGRESS_LOCK_FD-}${PINGPONG_PROGRESS_LOCK_ID-}" ] || die "qualification mode forbids internal P4 lock descriptors"
fi

START_EPOCH=$(date +%s)
TMP_BASE=${TMPDIR:-/tmp}
[ -d "$TMP_BASE" ] || die "temporary base is not a directory: $TMP_BASE"
TMP_BASE=$(cd "$TMP_BASE" && pwd -P)
W=
W_ID=
WORKSPACE_READY=0
MANAGED_RESULTS_SNAPSHOTTED=0
MANAGED_SCORE_SNAPSHOTTED=0
RECOVERY_REQUIRED=0
CLEANUP_ACTIVE=0
LEDGER_ANCHOR=
SCORE_ANCHOR=
LEDGER_LOCK_FD=${PINGPONG_LEDGER_LOCK_FD-}
PROGRESS_LOCK_FD=${PINGPONG_PROGRESS_LOCK_FD-}
LEDGER_LOCK_ID=${PINGPONG_LEDGER_LOCK_ID-}
PROGRESS_LOCK_ID=${PINGPONG_PROGRESS_LOCK_ID-}
ACTIVE_PID=
ACTIVE_PGID=
ACTIVE_READY=
ACTIVE_LEADER_REAPED=0
TRACKED_SEQUENCE=0
RECEIPT_PUBLISHED=0
RECEIPT_ID=
RECEIPT_ID_READY=
RECEIPT_AUTH_OUTPUT=
RECEIPT_AUTH_LINE=
RECEIPT_AUTH_REQUIRED=0
RECEIPT_AUTH_MEMFD_FD=${PINGPONG_AUTH_MEMFD_FD-}
P4_BIND_AUTH_LINE=
P4_BIND_ATTESTATION=
P4_BIND_ATTESTATION_SHA256=
P3_LOCAL_IDENTITY=

STATE_CODE='
import hashlib, json, os, stat, sys
mode, label, target_name, backup_name, metadata_name, requirement, anchor_name = sys.argv[1:8]
target = os.path.abspath(target_name)
backup = os.path.abspath(backup_name)
metadata_path = os.path.abspath(metadata_name)
anchor = os.path.abspath(anchor_name)
required = requirement == "required"

def capture(path):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode): raise RuntimeError(f"{label} is not a regular file")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(descriptor)
        if (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino): raise RuntimeError(f"{label} identity changed while opening")
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
        os.utime(descriptor, ns=(info.st_atime_ns, info.st_mtime_ns))
    finally: os.close(descriptor)
    return info, b"".join(chunks)

def read_backup():
    descriptor = os.open(backup, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
        return b"".join(chunks)
    finally: os.close(descriptor)

def read_metadata():
    with open(metadata_path, encoding="ascii") as source: return json.load(source)

def sync_parent(path):
    descriptor = os.open(os.path.dirname(path), os.O_RDONLY)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)

def identity(info): return (info.st_dev, info.st_ino)
def fields(info, links):
    return (info.st_nlink, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid,
            info.st_atime_ns, info.st_mtime_ns, getattr(info, "st_flags", None)) == (
            links, metadata["mode"], metadata["uid"], metadata["gid"],
            metadata["atime_ns"], metadata["mtime_ns"], metadata["flags"])

def restore_bytes_and_metadata(data, expected):
    anchor_info = os.lstat(anchor)
    if not stat.S_ISREG(anchor_info.st_mode) or identity(anchor_info) != expected: raise RuntimeError(f"{label} recovery anchor identity drifted")
    flags = getattr(anchor_info, "st_flags", 0)
    if flags:
        if not hasattr(os, "chflags"): raise RuntimeError(f"cannot clear {label} recovery-anchor flags")
        os.chflags(anchor, 0, follow_symlinks=False)
    descriptor = os.open(anchor, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if identity(opened) != expected: raise RuntimeError(f"{label} recovery anchor changed while opening")
        os.ftruncate(descriptor, 0)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0: raise RuntimeError(f"{label} recovery write failed")
            view = view[written:]
        os.fsync(descriptor)
        if os.geteuid() == 0 or (opened.st_uid, opened.st_gid) != (metadata["uid"], metadata["gid"]): os.fchown(descriptor, metadata["uid"], metadata["gid"])
        os.fchmod(descriptor, metadata["mode"])
        os.utime(descriptor, ns=(metadata["atime_ns"], metadata["mtime_ns"]))
    finally: os.close(descriptor)
    if metadata["flags"] is not None:
        if not hasattr(os, "chflags"): raise RuntimeError(f"cannot restore {label} flags")
        os.chflags(anchor, metadata["flags"], follow_symlinks=False)

def repair_present(finalize):
    data = read_backup()
    if hashlib.sha256(data).hexdigest() != metadata["sha256"] or len(data) != metadata["size"]: raise RuntimeError(f"{label} byte backup drifted")
    expected = (metadata["device"], metadata["inode"])
    restore_bytes_and_metadata(data, expected)
    try: target_info = os.lstat(target)
    except FileNotFoundError: target_info = None
    if target_info is None or identity(target_info) != expected:
        if target_info is not None and not stat.S_ISREG(target_info.st_mode): raise RuntimeError(f"refusing to replace nonregular evaluator-created {label}")
        stage = anchor + ".restore"
        if os.path.lexists(stage): raise RuntimeError(f"{label} recovery staging path already exists")
        os.link(anchor, stage, follow_symlinks=False)
        try: os.replace(stage, target)
        except BaseException:
            try: os.unlink(stage)
            except FileNotFoundError: pass
            raise
        sync_parent(target)
    repaired, repaired_data = capture(target)
    if identity(repaired) != expected or repaired_data != data or not fields(repaired, metadata["nlink"] + 1): raise RuntimeError(f"{label} repair verification failed")
    anchor_after, anchor_data = capture(anchor)
    if identity(anchor_after) != expected or anchor_data != data: raise RuntimeError(f"{label} recovery anchor verification failed")
    if finalize:
        os.unlink(anchor)
        sync_parent(target)
        final, final_data = capture(target)
        if identity(final) != expected or final_data != data or not fields(final, metadata["nlink"]): raise RuntimeError(f"{label} final restoration failed")

if mode == "snapshot":
    if os.path.dirname(anchor) != os.path.dirname(target) or os.path.lexists(anchor): raise RuntimeError(f"{label} recovery anchor path is unsafe")
    anchor_created = False
    try:
        try: info, data = capture(target)
        except FileNotFoundError:
            if required: raise RuntimeError(f"{label} is missing")
            metadata = {"present": False, "anchor": anchor}
        else:
            metadata = {
                "present": True, "anchor": anchor,
                "device": info.st_dev, "inode": info.st_ino, "nlink": info.st_nlink,
                "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
                "atime_ns": info.st_atime_ns, "mtime_ns": info.st_mtime_ns,
                "flags": getattr(info, "st_flags", None),
                "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
            }
            with open(backup, "xb") as output:
                output.write(data); output.flush(); os.fsync(output.fileno())
            os.link(target, anchor, follow_symlinks=False)
            anchor_created = True
            target_after = os.lstat(target)
            anchor_after = os.lstat(anchor)
            if identity(target_after) != identity(info) or identity(anchor_after) != identity(info) or target_after.st_nlink != info.st_nlink + 1: raise RuntimeError(f"{label} recovery anchor did not retain the original inode")
            sync_parent(target)
        with open(metadata_path, "x", encoding="ascii") as output:
            json.dump(metadata, output, sort_keys=True); output.write("\n"); output.flush(); os.fsync(output.fileno())
    except BaseException:
        if anchor_created:
            try: os.unlink(anchor); sync_parent(target)
            except FileNotFoundError: pass
        raise
elif mode == "verify":
    metadata = read_metadata()
    if metadata.get("anchor") != anchor: raise RuntimeError(f"{label} recovery-anchor binding drifted")
    if not metadata["present"]:
        try: os.lstat(target)
        except FileNotFoundError: raise SystemExit(0)
        raise RuntimeError(f"{label} appeared after its absent snapshot")
    data = read_backup()
    expected = (metadata["device"], metadata["inode"])
    info, current = capture(target)
    anchor_info, anchor_data = capture(anchor)
    if identity(info) != expected or identity(anchor_info) != expected or current != data or anchor_data != data or not fields(info, metadata["nlink"] + 1): raise RuntimeError(f"{label} managed state drifted")
elif mode in ("repair", "finalize"):
    metadata = read_metadata()
    if metadata.get("anchor") != anchor: raise RuntimeError(f"{label} recovery-anchor binding drifted")
    if not metadata["present"]:
        try: info = os.lstat(target)
        except FileNotFoundError: raise SystemExit(0)
        if not stat.S_ISREG(info.st_mode): raise RuntimeError(f"refusing to remove nonregular evaluator-created {label}")
        descriptor = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor)
            if identity(opened) != identity(info): raise RuntimeError(f"evaluator-created {label} identity changed")
        finally: os.close(descriptor)
        if identity(os.lstat(target)) != identity(info): raise RuntimeError(f"evaluator-created {label} changed before removal")
        os.unlink(target); sync_parent(target)
    else:
        repair_present(mode == "finalize")
else: raise RuntimeError("unknown managed-state action")
'

ADOPT_GROUP_CODE='
import os, stat, sys
ready, pid_text, wrapper_text = sys.argv[1:]
pid, wrapper = int(pid_text), int(wrapper_text)
before = os.lstat(ready)
if not stat.S_ISREG(before.st_mode) or before.st_size > 32: raise SystemExit(2)
descriptor = os.open(ready, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    opened = os.fstat(descriptor)
    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
    raw = os.read(descriptor, 64)
finally: os.close(descriptor)
if raw != f"{pid}\n".encode("ascii") or pid <= 1 or pid == wrapper: raise SystemExit(2)
try: os.killpg(pid, 0)
except ProcessLookupError: raise SystemExit(3)
print(pid)
'

adopt_active_group() {
  [ -n "$ACTIVE_PID" ] && [ -n "$ACTIVE_READY" ] || return 1
  [ -f "$ACTIVE_READY" ] && [ ! -L "$ACTIVE_READY" ] || return 1
  adopted=$("$CORE_PYTHON" -I -c "$ADOPT_GROUP_CODE" "$ACTIVE_READY" "$ACTIVE_PID" "$WRAPPER_PGID" 2>/dev/null) || return 1
  [ "$adopted" = "$ACTIVE_PID" ] || return 1
  ACTIVE_PGID=$adopted
  return 0
}

terminate_active_group() {
  termination_rc=0
  [ -n "$ACTIVE_PID" ] || [ -n "$ACTIVE_PGID" ] || return 0
  if [ -z "$ACTIVE_PGID" ]; then adopt_active_group || true; fi
  termination_direct_pid_safe=0
  [ -n "$ACTIVE_PGID" ] || termination_direct_pid_safe=1
  termination_candidate=${ACTIVE_PGID:-$ACTIVE_PID}
  case "$termination_candidate" in ''|*[!0-9]*) return 1 ;; esac
  [ "$termination_candidate" -gt 1 ] && [ "$termination_candidate" != "$WRAPPER_PGID" ] || return 1
  termination_leader_reaped=${ACTIVE_LEADER_REAPED:-0}

  # ACTIVE_PID is an unreaped direct child until ACTIVE_LEADER_REAPED is set.
  # TRACKED_CODE makes that same PID the new-session PGID before publishing its
  # ready record.  Target both identities while registration is incomplete so
  # a signal cannot strand descendants on either side of the setsid boundary.
  kill -TERM -- "-$termination_candidate" 2>/dev/null || true
  if [ "$termination_direct_pid_safe" -eq 1 ] && [ "$termination_leader_reaped" -eq 0 ] && [ -n "$ACTIVE_PID" ]; then
    kill -TERM "$ACTIVE_PID" 2>/dev/null || true
  fi
  kill -TERM -- "-$termination_candidate" 2>/dev/null || true
  termination_attempt=0
  while [ "$termination_attempt" -lt 50 ]; do
    termination_group_alive=0
    termination_leader_alive=0
    kill -0 -- "-$termination_candidate" 2>/dev/null && termination_group_alive=1
    if [ "$termination_direct_pid_safe" -eq 1 ] && [ "$termination_leader_reaped" -eq 0 ] && [ -n "$ACTIVE_PID" ]; then
      kill -0 "$ACTIVE_PID" 2>/dev/null && termination_leader_alive=1
    fi
    [ "$termination_group_alive" -eq 1 ] || [ "$termination_leader_alive" -eq 1 ] || break
    kill -TERM -- "-$termination_candidate" 2>/dev/null || true
    if [ "$termination_leader_alive" -eq 1 ]; then kill -TERM "$ACTIVE_PID" 2>/dev/null || true; fi
    termination_attempt=$((termination_attempt + 1))
    sleep 0.02
  done
  if kill -0 -- "-$termination_candidate" 2>/dev/null; then
    kill -KILL -- "-$termination_candidate" 2>/dev/null || true
  fi
  if [ "$termination_leader_reaped" -eq 0 ] && [ -n "$ACTIVE_PID" ]; then
    if [ "$termination_direct_pid_safe" -eq 1 ]; then kill -KILL "$ACTIVE_PID" 2>/dev/null || true; fi
    kill -KILL -- "-$termination_candidate" 2>/dev/null || true
    wait "$ACTIVE_PID" 2>/dev/null || true
    termination_leader_reaped=1
  fi
  termination_attempt=0
  while kill -0 -- "-$termination_candidate" 2>/dev/null && [ "$termination_attempt" -lt 100 ]; do
    kill -KILL -- "-$termination_candidate" 2>/dev/null || true
    termination_attempt=$((termination_attempt + 1))
    sleep 0.02
  done
  kill -0 -- "-$termination_candidate" 2>/dev/null && termination_rc=1
  if [ "$termination_rc" -ne 0 ]; then
    return "$termination_rc"
  fi
  ACTIVE_PID=
  ACTIVE_PGID=
  ACTIVE_READY=
  ACTIVE_LEADER_REAPED=0
  return 0
}

restore_managed_state() {
  managed_action=${1:-repair}
  managed_rc=0
  if [ "$MANAGED_RESULTS_SNAPSHOTTED" -eq 1 ]; then
    "$CORE_PYTHON" -I -c "$STATE_CODE" "$managed_action" results.tsv "$LEDGER" "$W/ledger.bin" "$W/ledger.json" required "$LEDGER_ANCHOR" || managed_rc=1
  fi
  if [ "$MANAGED_SCORE_SNAPSHOTTED" -eq 1 ]; then
    "$CORE_PYTHON" -I -c "$STATE_CODE" "$managed_action" score.json "$SCORE" "$W/score.bin" "$W/score.json" optional "$SCORE_ANCHOR" || managed_rc=1
  fi
  if [ "$managed_rc" -ne 0 ]; then
    RECOVERY_REQUIRED=1
  elif [ "$managed_action" = finalize ]; then
    MANAGED_RESULTS_SNAPSHOTTED=0
    MANAGED_SCORE_SNAPSHOTTED=0
  fi
  return "$managed_rc"
}

verify_managed_state() {
  [ "$MANAGED_RESULTS_SNAPSHOTTED" -eq 1 ] && [ "$MANAGED_SCORE_SNAPSHOTTED" -eq 1 ] &&
    "$CORE_PYTHON" -I -c "$STATE_CODE" verify results.tsv "$LEDGER" "$W/ledger.bin" "$W/ledger.json" required "$LEDGER_ANCHOR" &&
    "$CORE_PYTHON" -I -c "$STATE_CODE" verify score.json "$SCORE" "$W/score.bin" "$W/score.json" optional "$SCORE_ANCHOR"
}

release_ledger_lock() {
  if [ "$LEDGER_LOCK_FD" = 198 ]; then
    exec 198>&-
    LEDGER_LOCK_FD=
  fi
}

release_progress_lock() {
  if [ "$PROGRESS_LOCK_FD" = 199 ]; then
    exec 199>&-
    PROGRESS_LOCK_FD=
  fi
}

verify_ledger_lock() {
  [ "$QUALIFY_ONLY" -eq 0 ] || return 0
  "$CORE_PYTHON" -I -c "$LOCK_VERIFY_CODE" ledger "$LEDGER" "$LEDGER_LOCK_FD" "$LEDGER_LOCK_ID" yes || die "wrapper-owned results.tsv lock is unavailable or drifted"
}

verify_ledger_lock_descriptor() {
  [ "$QUALIFY_ONLY" -eq 0 ] || return 0
  "$CORE_PYTHON" -I -c "$LOCK_VERIFY_CODE" ledger "$LEDGER" "$LEDGER_LOCK_FD" "$LEDGER_LOCK_ID" no || die "wrapper-owned results.tsv lock descriptor is unavailable"
}

verify_progress_lock() {
  [ "$QUALIFY_ONLY" -eq 0 ] || return 0
  "$CORE_PYTHON" -I -c "$LOCK_VERIFY_CODE" progress "$PROGRESS_DIR/.controller.lock" "$PROGRESS_LOCK_FD" "$PROGRESS_LOCK_ID" yes || die "wrapper-owned P4 progress lock is unavailable or drifted"
}

ROLLBACK_RECEIPT_CODE='
import os, stat, sys
path, identity = sys.argv[1:]
device, inode = map(int, identity.split(":"))
info = os.lstat(path)
if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (device, inode): raise SystemExit(2)
os.unlink(path)
directory = os.open(os.path.dirname(path), os.O_RDONLY)
try: os.fsync(directory)
finally: os.close(directory)
'

rollback_published_receipt() {
  [ "$RECEIPT_PUBLISHED" -eq 1 ] || return 0
  "$CORE_PYTHON" -I -c "$ROLLBACK_RECEIPT_CODE" "$RECEIPT" "$RECEIPT_ID" || return 1
  RECEIPT_PUBLISHED=0
  return 0
}

adopt_published_receipt() {
  [ "$RECEIPT_PUBLISHED" -eq 0 ] || return 0
  [ -n "$RECEIPT_ID_READY" ] && [ -f "$RECEIPT_ID_READY" ] && [ ! -L "$RECEIPT_ID_READY" ] || return 1
  [ -e "$RECEIPT" ] || [ -L "$RECEIPT" ] || return 1
  if [ -n "$RECEIPT_AUTH_LINE" ]; then
    adopted_receipt_id=$("$CORE_PYTHON" -I -c "$P3_RECEIPT_BIND_CODE" \
      "$RECEIPT_AUTH_LINE" "$RECEIPT" "$RECEIPT_ID_READY" 2>/dev/null) || return 1
    RECEIPT_ID=$adopted_receipt_id
    RECEIPT_PUBLISHED=1
    return 0
  fi
  [ "$RECEIPT_AUTH_REQUIRED" -eq 0 ] || return 1
  adopted_receipt_id=$("$CORE_PYTHON" -I -c '
import hashlib, os, re, stat, sys
marker_path, receipt_path = sys.argv[1:]
flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
marker_before = os.lstat(marker_path)
receipt_before = os.lstat(receipt_path)
marker_fd = os.open(marker_path, flags)
receipt_fd = os.open(receipt_path, flags)
def signature(info):
    return (info.st_dev, info.st_ino, info.st_nlink, stat.S_IMODE(info.st_mode), info.st_uid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
try:
    marker_opened = os.fstat(marker_fd)
    receipt_opened = os.fstat(receipt_fd)
    if not stat.S_ISREG(marker_opened.st_mode) or marker_opened.st_nlink != 1 or stat.S_IMODE(marker_opened.st_mode) != 0o600 or marker_opened.st_uid != os.geteuid() or not 0 < marker_opened.st_size <= 128: raise SystemExit(2)
    if not stat.S_ISREG(receipt_opened.st_mode) or receipt_opened.st_nlink != 1 or stat.S_IMODE(receipt_opened.st_mode) != 0o600 or receipt_opened.st_uid != os.geteuid() or not 0 < receipt_opened.st_size <= 1024 * 1024: raise SystemExit(2)
    if signature(marker_opened) != signature(marker_before) or signature(receipt_opened) != signature(receipt_before): raise SystemExit(2)
    raw = os.pread(marker_fd, 129, 0)
    receipt_digest = hashlib.sha256()
    offset = 0
    while True:
        chunk = os.pread(receipt_fd, 1024 * 1024, offset)
        if not chunk: break
        receipt_digest.update(chunk)
        offset += len(chunk)
    if offset != receipt_opened.st_size: raise SystemExit(2)
    if signature(os.fstat(marker_fd)) != signature(marker_opened) or signature(os.lstat(marker_path)) != signature(marker_opened): raise SystemExit(2)
    if signature(os.fstat(receipt_fd)) != signature(receipt_opened) or signature(os.lstat(receipt_path)) != signature(receipt_opened): raise SystemExit(2)
finally:
    os.close(receipt_fd)
    os.close(marker_fd)
if not raw.endswith(b"\n") or raw.count(b"\n") != 1: raise SystemExit(2)
try: value = raw.decode("ascii", errors="strict").removesuffix("\n")
except UnicodeDecodeError: raise SystemExit(2)
if re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", value) is None: raise SystemExit(2)
if value != f"{receipt_opened.st_dev}:{receipt_opened.st_ino}": raise SystemExit(2)
print(value)
' "$RECEIPT_ID_READY" "$RECEIPT" 2>/dev/null) || return 1
  RECEIPT_ID=$adopted_receipt_id
  RECEIPT_PUBLISHED=1
  return 0
}

capture_receipt_auth_output() {
  [ -z "$RECEIPT_AUTH_LINE" ] || return 0
  [ "$RECEIPT_AUTH_MEMFD_FD" = 196 ] || return 1
  capture_deferred_signals=0
  if [ "${CLEANUP_ACTIVE:-0}" -eq 0 ]; then
    begin_shutdown_deferral || return 2
    capture_deferred_signals=1
  fi
  capture_rc=0
  captured_auth_line=$("$CORE_PYTHON" -I -c "$P3_AUTH_MEMFD_CODE" \
    capture "$RECEIPT_AUTH_MEMFD_FD") || capture_rc=$?
  if [ "$capture_rc" -eq 0 ] && [ -n "$captured_auth_line" ]; then
    RECEIPT_AUTH_LINE=$captured_auth_line
  else
    [ "$capture_rc" -ne 0 ] || capture_rc=1
  fi
  if [ "$capture_rc" -eq 0 ]; then
    if exec 196>&-; then
      RECEIPT_AUTH_MEMFD_FD=
    else
      capture_rc=2
    fi
  fi
  [ "$capture_deferred_signals" -eq 0 ] || finish_shutdown_deferral
  return "$capture_rc"
}

capture_p4_bind_auth_output() {
  [ -z "$P4_BIND_AUTH_LINE" ] || return 0
  [ "$RECEIPT_AUTH_MEMFD_FD" = 196 ] || return 1
  capture_deferred_signals=0
  if [ "${CLEANUP_ACTIVE:-0}" -eq 0 ]; then
    begin_shutdown_deferral || return 2
    capture_deferred_signals=1
  fi
  capture_rc=0
  captured_bind_line=$("$CORE_PYTHON" -I -c "$P3_AUTH_MEMFD_CODE" capture "$RECEIPT_AUTH_MEMFD_FD") || capture_rc=$?
  if [ "$capture_rc" -eq 0 ] && [ -n "$captured_bind_line" ]; then
    P4_BIND_AUTH_LINE=$captured_bind_line
  else
    [ "$capture_rc" -ne 0 ] || capture_rc=1
  fi
  if [ "$capture_rc" -eq 0 ]; then
    if exec 196>&-; then
      RECEIPT_AUTH_MEMFD_FD=
    else
      capture_rc=2
    fi
  fi
  [ "$capture_deferred_signals" -eq 0 ] || finish_shutdown_deferral
  return "$capture_rc"
}

receipt_identity_evidence_present() {
  if [ -n "$RECEIPT" ] && { [ -e "$RECEIPT" ] || [ -L "$RECEIPT" ]; }; then return 0; fi
  if [ -n "$RECEIPT_ID_READY" ] && { [ -e "$RECEIPT_ID_READY" ] || [ -L "$RECEIPT_ID_READY" ]; }; then return 0; fi
  return 1
}

cleanup() {
  rc=$?
  cleanup_failed=0
  trap - EXIT
  trap '' HUP INT TERM
  CLEANUP_ACTIVE=1
  if ! terminate_active_group; then
    cleanup_failed=1
    RECOVERY_REQUIRED=1
  fi
  receipt_auth_failed=0
  if [ "$RECEIPT_AUTH_REQUIRED" -eq 1 ] && receipt_identity_evidence_present; then
    capture_receipt_auth_output || receipt_auth_failed=1
    if [ "$receipt_auth_failed" -eq 0 ]; then
      adopt_published_receipt || receipt_auth_failed=1
    fi
    if [ "$receipt_auth_failed" -ne 0 ]; then
      printf '%s\n' 'hunt.sh: receipt authentication/adoption failed; preserving committed identity evidence' >&2
      rc=2
      cleanup_failed=1
      RECOVERY_REQUIRED=1
    fi
  else
    capture_receipt_auth_output || true
    adopt_published_receipt || true
  fi
  if ! restore_managed_state finalize; then
    printf '%s\n' 'hunt.sh: failed to restore exact evaluator results.tsv/score.json state' >&2
    rc=2
    cleanup_failed=1
  fi
  if [ "$RECEIPT_PUBLISHED" -eq 1 ] && { [ "$rc" -ne 0 ] || [ "$cleanup_failed" -ne 0 ]; }; then
    if ! rollback_published_receipt; then
      printf '%s\n' 'hunt.sh: failed to roll back receipt after an unsuccessful EXIT cleanup' >&2
      rc=2
      cleanup_failed=1
      RECOVERY_REQUIRED=1
    fi
  fi
  if [ "$WORKSPACE_READY" -eq 1 ] && [ "$RECOVERY_REQUIRED" -eq 1 ]; then
    printf 'hunt.sh: recovery evidence preserved at %s (anchors: %s %s)\n' "$W" "$LEDGER_ANCHOR" "$SCORE_ANCHOR" >&2
  elif [ "$WORKSPACE_READY" -eq 1 ]; then
    case "$W" in
      "$TMP_BASE"/pingpong-hunt.*)
        if [ -f "$W/.pingpong-hunt-owned" ]; then
          if "$CORE_PYTHON" -I -c '
import os, stat, sys
info = os.lstat(sys.argv[1])
if not stat.S_ISDIR(info.st_mode) or f"{info.st_dev}:{info.st_ino}" != sys.argv[2]: raise SystemExit(2)
' "$W" "$W_ID"; then
            if ! /usr/bin/find "$W" -type d -exec /bin/chmod 700 {} +; then rc=2; cleanup_failed=1; fi
            if ! /usr/bin/find "$W" -depth -delete; then rc=2; cleanup_failed=1; fi
          else
            printf '%s\n' 'hunt.sh: private-workspace identity changed; refusing cleanup' >&2
            rc=2
            cleanup_failed=1
          fi
        else
          printf '%s\n' 'hunt.sh: refusing cleanup without private-workspace sentinel' >&2
          rc=2
        fi
        ;;
      *)
        printf '%s\n' 'hunt.sh: refusing cleanup of an unvalidated path' >&2
        rc=2
        cleanup_failed=1
        ;;
    esac
  fi
  release_ledger_lock
  release_progress_lock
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
W_ID=$("$CORE_PYTHON" -I -c '
import os, stat, sys
info = os.lstat(sys.argv[1])
if not stat.S_ISDIR(info.st_mode): raise SystemExit(2)
print(f"{info.st_dev}:{info.st_ino}")
' "$W") || die "failed to bind private-workspace identity"
WORKSPACE_READY=1
LEDGER_ANCHOR="$REPO/.pingpong-hunt-managed.$W_ID.results.tsv"
SCORE_ANCHOR="$REPO/.pingpong-hunt-managed.$W_ID.score.json"
RECEIPT_ID_READY="$W/receipt.identity"

hash_file() {
  digest=$("$CORE_PYTHON" -I -c '
import hashlib, os, stat, sys
path = sys.argv[1]
before = os.lstat(path)
if not stat.S_ISREG(before.st_mode): raise SystemExit(2)
descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    opened = os.fstat(descriptor)
    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
    digest = hashlib.sha256()
    while True:
        chunk = os.read(descriptor, 1024 * 1024)
        if not chunk: break
        digest.update(chunk)
finally: os.close(descriptor)
after = os.lstat(path)
if (after.st_dev, after.st_ino, after.st_size) != (opened.st_dev, opened.st_ino, opened.st_size): raise SystemExit(2)
print(digest.hexdigest())
' "$1")
  case "$digest" in ''|*[!0-9a-f]*) die "failed to hash $1" ;; esac
  [ "${#digest}" -eq 64 ] || die "noncanonical SHA-256 for $1"
  printf '%s\n' "$digest"
}

check_hash() {
  actual=$(hash_file "$1")
  [ "$actual" = "$2" ] || die "$3 SHA-256 drifted: $actual"
}

check_size() {
  actual=$(/usr/bin/wc -c < "$1" | /usr/bin/tr -d '[:space:]')
  [ "$actual" = "$2" ] || die "$3 size drifted: $actual"
}

git_exact() {
  "$CORE_ENV" -i "PATH=$CORE_PATH" "HOME=/nonexistent" "LANG=C" "LC_ALL=C" "TZ=UTC" \
    "GIT_CONFIG_GLOBAL=/dev/null" "GIT_CONFIG_NOSYSTEM=1" "GIT_OPTIONAL_LOCKS=0" "GIT_NO_REPLACE_OBJECTS=1" \
    "$CORE_GIT" --no-replace-objects --no-optional-locks -c core.fsmonitor=false -c core.untrackedCache=false \
    -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null -c core.excludesFile=/dev/null "$@"
}

PREFILTER_COMMIT=$(git_exact -C "$SCRIPT_DIR" rev-parse 'HEAD^{commit}')
PREFILTER_TREE=$(git_exact -C "$SCRIPT_DIR" rev-parse 'HEAD^{tree}')
case "$PREFILTER_COMMIT:$PREFILTER_TREE" in *[!0-9a-f:]*) die "prefilter commit/tree are not full Git object identities" ;; esac
[ "${#PREFILTER_COMMIT}" -eq 40 ] && [ "${#PREFILTER_TREE}" -eq 40 ] || die "prefilter commit/tree must be full 40-character identities"
[ -z "$(git_exact -C "$SCRIPT_DIR" status --porcelain --untracked-files=all)" ] || die "prefilter worktree is not clean"

HEAD_COMMIT=$(git_exact -C "$REPO" rev-parse 'HEAD^{commit}')
HEAD_TREE=$(git_exact -C "$REPO" rev-parse 'HEAD^{tree}')
HEAD_PARENT_COMMIT=$(git_exact -C "$REPO" rev-parse 'HEAD^')
HEAD_PARENT_TREE=$(git_exact -C "$REPO" rev-parse 'HEAD^^{tree}')
case "$HEAD_COMMIT:$HEAD_TREE:$HEAD_PARENT_COMMIT:$HEAD_PARENT_TREE" in *[!0-9a-f:]*) die "challenge HEAD/tree/parent identities are not full Git object identities" ;; esac
[ "${#HEAD_COMMIT}" -eq 40 ] && [ "${#HEAD_TREE}" -eq 40 ] && [ "${#HEAD_PARENT_COMMIT}" -eq 40 ] && [ "${#HEAD_PARENT_TREE}" -eq 40 ] || die "challenge HEAD/tree/parent identities must be full 40-character identities"
[ "$HEAD_COMMIT" = "$SOURCE_COMMIT" ] || die "challenge HEAD $HEAD_COMMIT != $SOURCE_COMMIT"
[ "$HEAD_TREE" = "$SOURCE_TREE" ] || die "challenge tree $HEAD_TREE != $SOURCE_TREE"
[ "$HEAD_PARENT_COMMIT" = "$SOURCE_PARENT_COMMIT" ] || die "challenge parent $HEAD_PARENT_COMMIT != $SOURCE_PARENT_COMMIT"
[ "$HEAD_PARENT_TREE" = "$SOURCE_PARENT_TREE" ] || die "challenge parent tree $HEAD_PARENT_TREE != $SOURCE_PARENT_TREE"
[ ! -e "$REPO/.pingpong-filter-installing" ] && [ ! -L "$REPO/.pingpong-filter-installing" ] || die "incomplete installer marker exists"
git_exact -C "$REPO" diff --name-only -z > "$W/unstaged.z"
git_exact -C "$REPO" diff --cached --name-only -z > "$W/staged.z"
git_exact -C "$REPO" ls-files --others --exclude-standard -z > "$W/untracked.z"
"$CORE_PYTHON" -I -c '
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
check_hash "$REPO/src/bin/pingpong_filter.rs" "$RUST_FILTER_SHA256" "installed Rust filter"
check_hash "$REPO/src/bin/pingpong_binding.rs" "$BINDING_SHA256" "installed source binding"
[ -f "$REPO/rust-toolchain" ] && [ ! -L "$REPO/rust-toolchain" ] || die "challenge rust-toolchain must be a regular non-symlink file"
check_hash "$REPO/rust-toolchain" "$RUST_TOOLCHAIN_SHA256" "challenge rust-toolchain"

NONCES_32="$SCRIPT_DIR/tests/fixtures/7eae186-694-693-nonces.txt"
PARITY_32="$SCRIPT_DIR/tests/fixtures/7eae186-694-693-parity.tsv"
MANIFEST_32="$SCRIPT_DIR/tests/fixtures/7eae186-694-693-parity.manifest.json"
NONCES_256="$SCRIPT_DIR/tests/fixtures/7eae186-694-693-p3-nonces-256.txt"
check_hash "$NONCES_32" "$NONCES_SHA256" "sealed nonce fixture"
check_hash "$PARITY_32" "$PARITY_SHA256" "sealed parity fixture"
check_hash "$MANIFEST_32" "$MANIFEST_SHA256" "sealed parity manifest"
check_hash "$NONCES_256" "$P3_NONCES_SHA256" "sealed P3 nonce population"
"$CORE_PYTHON" -I -c '
import sys
small = [int(line) for line in open(sys.argv[1], encoding="ascii").read().splitlines()]
population = [int(line) for line in open(sys.argv[2], encoding="ascii").read().splitlines()]
if len(small) != 32 or len(set(small)) != 32: raise SystemExit(2)
if len(population) != 256 or len(set(population)) != 256: raise SystemExit(2)
if any(nonce < 0 or nonce >= 1 << 48 for nonce in population): raise SystemExit(2)
if not set(small).issubset(population): raise SystemExit(2)
' "$NONCES_32" "$NONCES_256" || die "sealed P3 nonce population is internally inconsistent"
if [ "$QUALIFY_ONLY" -eq 0 ] && [ "$P4_TEST_ONLY_SEAM" = disabled ]; then
  "$CORE_PYTHON" -I -c '
import sys
start, count = int(sys.argv[1]), int(sys.argv[2])
population = [int(line) for line in open(sys.argv[3], encoding="ascii").read().splitlines()]
if any(start <= nonce < start + count for nonce in population): raise SystemExit(2)
' "$FROM" "$CNT" "$NONCES_256" || die "P4 lease overlaps the sealed P3 parity population"
fi

cp -p "$OPS_BIN" "$W/ops.bin"
cp -p "$CHECKPOINT" "$W/checkpoint.ppfsckp2"
OPS_SNAPSHOT="$W/ops.bin"
CHECKPOINT_SNAPSHOT="$W/checkpoint.ppfsckp2"
check_size "$OPS_SNAPSHOT" "$OPS_SIZE" "exact ops artifact"
check_hash "$OPS_SNAPSHOT" "$OPS_SHA256" "exact ops artifact"
check_size "$CHECKPOINT_SNAPSHOT" "$CHECKPOINT_SIZE" "sealed checkpoint"
check_hash "$CHECKPOINT_SNAPSHOT" "$CHECKPOINT_SHA256" "sealed checkpoint"

LEDGER=
SCORE=
if [ "$QUALIFY_ONLY" -eq 0 ]; then
  LEDGER="$REPO/results.tsv"
  [ -f "$LEDGER" ] && [ ! -L "$LEDGER" ] || die "evaluator results.tsv must be a regular non-symlink file"
  SCORE="$REPO/score.json"
  if [ -e "$SCORE" ] || [ -L "$SCORE" ]; then
    [ -f "$SCORE" ] && [ ! -L "$SCORE" ] || die "evaluator score.json must be absent or a regular non-symlink file"
  fi
fi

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

CARGO_HOME_BOUND=$(cd "$CARGO_HOME_INPUT" && pwd -P) || die "--cargo-home must be an existing directory"
RUSTUP_HOME_BOUND=$(cd "$RUSTUP_HOME_INPUT" && pwd -P) || die "--rustup-home must be an existing directory"
PRIVATE_HOME="$W/home"
mkdir "$PRIVATE_HOME"
chmod 700 "$PRIVATE_HOME"
EXACT_ENV=("$CORE_ENV" -i "PATH=$CORE_PATH" "HOME=$PRIVATE_HOME" "LANG=C" "LC_ALL=C" "TZ=UTC" "RUST_BACKTRACE=0" "SUB4_PP_ROUNDS=694" "SUB4_PP_ROUNDS_MUL=693")
for infra_name in CUDA_VISIBLE_DEVICES NVIDIA_VISIBLE_DEVICES CUDA_DEVICE_ORDER; do
  eval "infra_value=\${$infra_name-}"
  if [ -n "$infra_value" ]; then EXACT_ENV+=("$infra_name=$infra_value"); fi
done
if [ -n "$CARGO_HOME_BOUND" ]; then EXACT_ENV+=("CARGO_HOME=$CARGO_HOME_BOUND"); fi
if [ -n "$RUSTUP_HOME_BOUND" ]; then EXACT_ENV+=("RUSTUP_HOME=$RUSTUP_HOME_BOUND"); fi
WRAPPER_PGID=$("$CORE_PYTHON" -I -c 'import os; print(os.getpgrp())') || die "failed to bind wrapper process group"
case "$WRAPPER_PGID" in ''|*[!0-9]*) die "wrapper process group is noncanonical" ;; esac
[ "$WRAPPER_PGID" -gt 1 ] || die "wrapper process group is unsafe"

TRACKED_CODE='
import os, stat, sys
ready, cwd, *command = sys.argv[1:]
if not command: raise SystemExit(2)
os.setsid()
if os.getpid() != os.getpgrp(): raise SystemExit(2)
if cwd.startswith("bound:"):
    try: _, expected_dev, expected_ino, path = cwd.split(":", 3)
    except ValueError: raise SystemExit(2)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != (int(expected_dev), int(expected_ino)): raise SystemExit(2)
        os.fchdir(descriptor)
    finally: os.close(descriptor)
elif cwd != "-": os.chdir(cwd)
descriptor = os.open(ready, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="ascii") as output:
    output.write(f"{os.getpgrp()}\n")
    output.flush()
    os.fsync(output.fileno())
os.execvp(command[0], command)
'

SHUTDOWN_DEFERRAL_ACTIVE=0
SHUTDOWN_DEFERRED_STATUS=
SHUTDOWN_SAVED_HUP_TRAP=
SHUTDOWN_SAVED_INT_TRAP=
SHUTDOWN_SAVED_TERM_TRAP=

record_deferred_shutdown() {
  [ -n "$SHUTDOWN_DEFERRED_STATUS" ] || SHUTDOWN_DEFERRED_STATUS=$1
}

begin_shutdown_deferral() {
  [ "$SHUTDOWN_DEFERRAL_ACTIVE" -eq 0 ] || return 2
  SHUTDOWN_SAVED_HUP_TRAP=$(trap -p HUP)
  SHUTDOWN_SAVED_INT_TRAP=$(trap -p INT)
  SHUTDOWN_SAVED_TERM_TRAP=$(trap -p TERM)
  [ -n "$SHUTDOWN_SAVED_HUP_TRAP" ] && [ -n "$SHUTDOWN_SAVED_INT_TRAP" ] && [ -n "$SHUTDOWN_SAVED_TERM_TRAP" ] || return 2
  SHUTDOWN_DEFERRED_STATUS=
  trap 'record_deferred_shutdown 129' HUP
  trap 'record_deferred_shutdown 130' INT
  trap 'record_deferred_shutdown 143' TERM
  SHUTDOWN_DEFERRAL_ACTIVE=1
  return 0
}

finish_shutdown_deferral() {
  [ "$SHUTDOWN_DEFERRAL_ACTIVE" -eq 1 ] || return 2
  shutdown_pending=$SHUTDOWN_DEFERRED_STATUS
  shutdown_drain_failed=0
  if [ -n "$shutdown_pending" ] && { [ -n "$ACTIVE_PID" ] || [ -n "$ACTIVE_PGID" ]; }; then
    terminate_active_group || shutdown_drain_failed=1
  fi
  eval "$SHUTDOWN_SAVED_HUP_TRAP"
  eval "$SHUTDOWN_SAVED_INT_TRAP"
  eval "$SHUTDOWN_SAVED_TERM_TRAP"
  [ -n "$SHUTDOWN_DEFERRED_STATUS" ] && shutdown_pending=$SHUTDOWN_DEFERRED_STATUS
  SHUTDOWN_DEFERRAL_ACTIVE=0
  SHUTDOWN_SAVED_HUP_TRAP=
  SHUTDOWN_SAVED_INT_TRAP=
  SHUTDOWN_SAVED_TERM_TRAP=
  SHUTDOWN_DEFERRED_STATUS=
  if [ "$shutdown_drain_failed" -ne 0 ]; then
    RECOVERY_REQUIRED=1
    exit 2
  fi
  [ -z "$shutdown_pending" ] || exit "$shutdown_pending"
  return 0
}

abort_tracked_registration() {
  terminate_active_group || true
  finish_shutdown_deferral || true
  return 2
}

run_tracked() {
  tracked_stdout=$1
  tracked_stderr=$2
  tracked_cwd=$3
  shift 3
  TRACKED_SEQUENCE=$((TRACKED_SEQUENCE + 1))
  tracked_ready="$W/tracked.$TRACKED_SEQUENCE.ready"
  ACTIVE_READY=$tracked_ready
  begin_shutdown_deferral || return 2
  "$CORE_PYTHON" -I -c "$TRACKED_CODE" "$tracked_ready" "$tracked_cwd" "$@" > "$tracked_stdout" 2> "$tracked_stderr" &
  ACTIVE_PID=$!
  ACTIVE_PGID=
  ACTIVE_LEADER_REAPED=0
  tracked_attempt=0
  while [ ! -f "$tracked_ready" ]; do
    kill -0 "$ACTIVE_PID" 2>/dev/null || break
    tracked_attempt=$((tracked_attempt + 1))
    [ "$tracked_attempt" -lt 400 ] || break
    sleep 0.01
  done
  if [ ! -f "$tracked_ready" ]; then
    if kill -0 "$ACTIVE_PID" 2>/dev/null; then
      abort_tracked_registration
      return $?
    fi
    if wait "$ACTIVE_PID"; then tracked_rc=0; else tracked_rc=$?; fi
    ACTIVE_LEADER_REAPED=1
    ACTIVE_PID=
    ACTIVE_PGID=
    ACTIVE_READY=
    ACTIVE_LEADER_REAPED=0
    finish_shutdown_deferral
    return "$tracked_rc"
  fi
  tracked_pgid=$(/usr/bin/tr -d '[:space:]' < "$tracked_ready")
  case "$tracked_pgid" in ''|*[!0-9]*) abort_tracked_registration; return $? ;; esac
  [ "$tracked_pgid" -gt 1 ] || { abort_tracked_registration; return $?; }
  [ "$tracked_pgid" != "$WRAPPER_PGID" ] || { abort_tracked_registration; return $?; }
  [ "$tracked_pgid" = "$ACTIVE_PID" ] || { abort_tracked_registration; return $?; }
  ACTIVE_PGID=$tracked_pgid
  finish_shutdown_deferral
  if wait "$ACTIVE_PID"; then tracked_rc=0; else tracked_rc=$?; fi
  ACTIVE_LEADER_REAPED=1
  if kill -0 -- "-$ACTIVE_PGID" 2>/dev/null; then
    printf '%s\n' 'hunt.sh: tracked leader exited with a surviving same-group descendant; draining and rejecting command' >&2
    if terminate_active_group; then
      [ ! -e "$tracked_ready" ] || unlink "$tracked_ready" || return 2
    fi
    return 2
  fi
  ACTIVE_PID=
  ACTIVE_PGID=
  ACTIVE_READY=
  ACTIVE_LEADER_REAPED=0
  unlink "$tracked_ready" || return 2
  return "$tracked_rc"
}

run_tracked_auth_memfd() {
  auth_tracked_stderr=$1
  auth_tracked_cwd=$2
  shift 2
  [ "$RECEIPT_AUTH_MEMFD_FD" = 196 ] && [ -z "$RECEIPT_AUTH_LINE" ] || return 2
  TRACKED_SEQUENCE=$((TRACKED_SEQUENCE + 1))
  auth_tracked_ready="$W/tracked.$TRACKED_SEQUENCE.ready"
  ACTIVE_READY=$auth_tracked_ready
  begin_shutdown_deferral || return 2
  "$CORE_PYTHON" -I -c "$TRACKED_CODE" \
    "$auth_tracked_ready" "$auth_tracked_cwd" "$@" >&196 2> "$auth_tracked_stderr" &
  ACTIVE_PID=$!
  ACTIVE_PGID=
  ACTIVE_LEADER_REAPED=0
  auth_tracked_attempt=0
  while [ ! -f "$auth_tracked_ready" ]; do
    kill -0 "$ACTIVE_PID" 2>/dev/null || break
    auth_tracked_attempt=$((auth_tracked_attempt + 1))
    [ "$auth_tracked_attempt" -lt 400 ] || break
    sleep 0.01
  done
  if [ ! -f "$auth_tracked_ready" ]; then
    if kill -0 "$ACTIVE_PID" 2>/dev/null; then
      abort_tracked_registration
      return $?
    fi
    if wait "$ACTIVE_PID"; then auth_tracked_rc=0; else auth_tracked_rc=$?; fi
    ACTIVE_LEADER_REAPED=1
    ACTIVE_PID=
    ACTIVE_PGID=
    ACTIVE_READY=
    ACTIVE_LEADER_REAPED=0
    finish_shutdown_deferral
    return "$auth_tracked_rc"
  fi
  auth_tracked_pgid=$(/usr/bin/tr -d '[:space:]' < "$auth_tracked_ready")
  case "$auth_tracked_pgid" in ''|*[!0-9]*) abort_tracked_registration; return $? ;; esac
  [ "$auth_tracked_pgid" -gt 1 ] || { abort_tracked_registration; return $?; }
  [ "$auth_tracked_pgid" != "$WRAPPER_PGID" ] || { abort_tracked_registration; return $?; }
  [ "$auth_tracked_pgid" = "$ACTIVE_PID" ] || { abort_tracked_registration; return $?; }
  ACTIVE_PGID=$auth_tracked_pgid
  finish_shutdown_deferral
  if wait "$ACTIVE_PID"; then auth_tracked_rc=0; else auth_tracked_rc=$?; fi
  ACTIVE_LEADER_REAPED=1
  if kill -0 -- "-$ACTIVE_PGID" 2>/dev/null; then
    printf '%s\n' 'hunt.sh: authenticated-memfd leader exited with a surviving same-group descendant; draining and rejecting command' >&2
    if terminate_active_group; then
      [ ! -e "$auth_tracked_ready" ] || unlink "$auth_tracked_ready" || return 2
    fi
    return 2
  fi
  ACTIVE_PID=
  ACTIVE_PGID=
  ACTIVE_READY=
  ACTIVE_LEADER_REAPED=0
  unlink "$auth_tracked_ready" || return 2
  return "$auth_tracked_rc"
}

HOST_IDENTITY_CODE='
import hashlib, json, os, re, stat, sys
machine_id_name, output_name = sys.argv[1:]
before = os.lstat(machine_id_name)
if not stat.S_ISREG(before.st_mode) or before.st_nlink < 1 or before.st_size <= 0 or before.st_size > 4096:
    raise SystemExit(2)
descriptor = os.open(machine_id_name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    opened = os.fstat(descriptor)
    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
    raw = os.read(descriptor, 4097)
finally: os.close(descriptor)
after = os.lstat(machine_id_name)
if (after.st_dev, after.st_ino, after.st_size) != (opened.st_dev, opened.st_ino, len(raw)): raise SystemExit(2)
try: machine_id_text = raw.decode("ascii")
except UnicodeDecodeError: raise SystemExit(2)
if machine_id_text.endswith("\n"): machine_id_text = machine_id_text[:-1]
machine_id = machine_id_text.lower()
if re.fullmatch(r"[0-9a-f]{32}", machine_id) is None or machine_id in {"0" * 32, "f" * 32}: raise SystemExit(2)
hostname = os.uname().nodename
try: hostname.encode("ascii")
except UnicodeEncodeError: raise SystemExit(2)
if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", hostname) is None: raise SystemExit(2)
machine_sha = hashlib.sha256(b"Q1263-machine-id-v1\0" + machine_id.encode("ascii")).hexdigest()
hostname_sha = hashlib.sha256(b"Q1263-hostname-v1\0" + hostname.encode("ascii")).hexdigest()
fingerprint = hashlib.sha256(b"Q1263-physical-host-v1\0" + machine_id.encode("ascii") + b"\0" + hostname.encode("ascii")).hexdigest()
document = {
    "method": "q1263-linux-machine-id-hostname-sha256-v1",
    "machine_id_sha256": machine_sha,
    "hostname_sha256": hostname_sha,
    "fingerprint_sha256": fingerprint,
}
with open(output_name, "x", encoding="ascii", newline="\n") as output:
    json.dump(document, output, sort_keys=True, indent=2, allow_nan=False)
    output.write("\n")
'
capture_host_identity() {
  "$CORE_PYTHON" -I -c "$HOST_IDENTITY_CODE" "$HOST_MACHINE_ID_PATH" "$1"
}
HOST_VERIFY_SEQUENCE=0
verify_host_identity() {
  HOST_VERIFY_SEQUENCE=$((HOST_VERIFY_SEQUENCE + 1))
  host_verify_name="$W/host-identity.verify.$HOST_VERIFY_SEQUENCE.json"
  capture_host_identity "$host_verify_name" || die "physical host identity became unavailable or noncanonical"
  cmp -s "$W/host-identity.json" "$host_verify_name" || die "physical host identity drifted during the run"
}
capture_host_identity "$W/host-identity.json" || die "physical host identity is unavailable or noncanonical"
HOST_MACHINE_ID_SHA256=$("$CORE_PYTHON" -I -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="ascii"))["machine_id_sha256"])' "$W/host-identity.json")
HOST_FINGERPRINT_SHA256=$("$CORE_PYTHON" -I -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="ascii"))["fingerprint_sha256"])' "$W/host-identity.json")

run_git_archive() {
  archive_stdout=$1
  archive_stderr=$2
  archive_repo=$3
  archive_commit=$4
  shift 4
  run_tracked "$archive_stdout" "$archive_stderr" "$archive_repo" \
    "$CORE_ENV" -i "PATH=$CORE_PATH" "HOME=/nonexistent" "LANG=C" "LC_ALL=C" "TZ=UTC" \
    "GIT_CONFIG_GLOBAL=/dev/null" "GIT_CONFIG_NOSYSTEM=1" "GIT_OPTIONAL_LOCKS=0" "GIT_NO_REPLACE_OBJECTS=1" \
    "$CORE_GIT" --no-replace-objects --no-optional-locks -c core.fsmonitor=false -c core.untrackedCache=false \
    -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null -c core.excludesFile=/dev/null \
    -c tar.umask=0022 archive --format=tar "$archive_commit" "$@"
}

EVAL_RUNTIME_OVERLAY_CODE='
import base64, hashlib, json, os, stat, sys

source_name, output_name, identity_name, expected_source, expected_output, helper_sha = sys.argv[1:]
if any(len(value) != 64 or any(character not in "0123456789abcdef" for character in value) for value in (expected_source, expected_output, helper_sha)):
    raise SystemExit(2)
if os.path.lexists(output_name) or os.path.lexists(identity_name): raise SystemExit(2)

def read_regular(path, maximum):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_size <= 0 or before.st_size > maximum: raise SystemExit(2)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
    finally: os.close(descriptor)
    data = b"".join(chunks)
    after = os.lstat(path)
    if (after.st_dev, after.st_ino, after.st_size) != (opened.st_dev, opened.st_ino, len(data)): raise SystemExit(2)
    return data

def write_new(path, payload, mode):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        remaining = memoryview(payload)
        while remaining:
            written = os.write(descriptor, remaining)
            if written <= 0: raise SystemExit(2)
            remaining = remaining[written:]
        os.fsync(descriptor)
    finally: os.close(descriptor)

source = read_regular(source_name, 1024 * 1024)
if hashlib.sha256(source).hexdigest() != expected_source: raise SystemExit(2)
replacements = [
    ("dXNlIHN0ZDo6dGltZTo6e1N5c3RlbVRpbWUsIFVOSVhfRVBPQ0h9Ow==", "dXNlIHN0ZDo6dGltZTo6e1N5c3RlbVRpbWUsIFVOSVhfRVBPQ0h9OwoKbW9kIHBpbmdwb25nX2V2YWxfcnVudGltZTsKdXNlIHBpbmdwb25nX2V2YWxfcnVudGltZTo6e3BhcnNlX3J1bnRpbWVfYXJncywgcmVzdWx0c19wYXRoLCBzY29yZV9wYXRofTs="),
    ("Zm4gcGFyc2Vfbm90ZSgpIC0+IFN0cmluZyB7CiAgICBsZXQgbXV0IGFyZ3MgPSBzdGQ6OmVudjo6YXJncygpLnNraXAoMSk7CiAgICBsZXQgbXV0IG5vdGUgPSBTdHJpbmc6Om5ldygpOwogICAgd2hpbGUgbGV0IFNvbWUoYSkgPSBhcmdzLm5leHQoKSB7CiAgICAgICAgaWYgYSA9PSAiLS1ub3RlIiB7CiAgICAgICAgICAgIGlmIGxldCBTb21lKHYpID0gYXJncy5uZXh0KCkgewogICAgICAgICAgICAgICAgbm90ZSA9IHY7CiAgICAgICAgICAgIH0KICAgICAgICB9IGVsc2UgaWYgbGV0IFNvbWUocmVzdCkgPSBhLnN0cmlwX3ByZWZpeCgiLS1ub3RlPSIpIHsKICAgICAgICAgICAgbm90ZSA9IHJlc3QudG9fc3RyaW5nKCk7CiAgICAgICAgfQogICAgfQogICAgbm90ZS5yZXBsYWNlKCdcdCcsICIgIikucmVwbGFjZSgnXG4nLCAiICIpCn0KCg==", ""),
    ("ICAgIGxldCBwYXRoID0gY29uY2F0IShlbnYhKCJDQVJHT19NQU5JRkVTVF9ESVIiKSwgIi9yZXN1bHRzLnRzdiIpOw==", "ICAgIGxldCBwYXRoID0gcmVzdWx0c19wYXRoKCk7"),
    ("ICAgIGxldCBwYXRoID0gY29uY2F0IShlbnYhKCJDQVJHT19NQU5JRkVTVF9ESVIiKSwgIi9zY29yZS5qc29uIik7", "ICAgIGxldCBwYXRoID0gc2NvcmVfcGF0aCgpOw=="),
    ("ICAgIGxldCBub3RlID0gcGFyc2Vfbm90ZSgpOw==", "ICAgIGxldCBub3RlID0gcGFyc2VfcnVudGltZV9hcmdzKCkudW53cmFwX29yX2Vsc2UofGVycm9yfCB7CiAgICAgICAgZXByaW50bG4hKCJldmFsX2NpcmN1aXQ6IHtlcnJvcn0iKTsKICAgICAgICBzdGQ6OnByb2Nlc3M6OmV4aXQoMik7CiAgICB9KTs="),
]
for encoded_old, encoded_new in replacements:
    old = base64.b64decode(encoded_old, validate=True)
    new = base64.b64decode(encoded_new, validate=True)
    if source.count(old) != 1: raise SystemExit(2)
    source = source.replace(old, new, 1)
if b"CARGO_MANIFEST_DIR" in source or hashlib.sha256(source).hexdigest() != expected_output: raise SystemExit(2)
document = {
    "schema": "pingpong-eval-runtime-overlay-v1",
    "method": "exact-literal-runtime-path-overlay-v1",
    "path": "src/bin/eval_circuit.rs",
    "original_sha256": expected_source,
    "transformed_sha256": expected_output,
    "helper_path": "src/bin/pingpong_eval_runtime.rs",
    "helper_sha256": helper_sha,
    "arguments": {"results": "--results-path", "score": "--score-path"},
    "evidence_classification": "wrapper_overlay_local_confirmation_only",
}
identity = (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
try:
    write_new(output_name, source, 0o400)
    write_new(identity_name, identity, 0o600)
except BaseException:
    for path in (identity_name, output_name):
        try: os.unlink(path)
        except FileNotFoundError: pass
    raise
'

SOURCE_SNAPSHOT_LAUNCH_CODE='
import os, stat, sys

python, snapshot_code, archive_name, *arguments = sys.argv[1:]
if not os.path.isabs(python) or not os.path.isabs(archive_name): raise SystemExit(2)
before = os.lstat(archive_name)
if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1: raise SystemExit(2)
descriptor = os.open(archive_name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
opened = os.fstat(descriptor)
if (
    opened.st_dev, opened.st_ino, opened.st_nlink, stat.S_IMODE(opened.st_mode),
    opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns,
) != (
    before.st_dev, before.st_ino, 1, stat.S_IMODE(before.st_mode),
    before.st_size, before.st_mtime_ns, before.st_ctime_ns,
): raise SystemExit(2)
os.set_inheritable(descriptor, True)
os.execve(
    python,
    [python, "-I", "-c", snapshot_code, archive_name, str(descriptor), *arguments],
    os.environ,
)
'

SOURCE_SNAPSHOT_CODE='
import hashlib, io, json, os, pathlib, stat, subprocess, sys, tarfile

(archive_name, archive_fd_text, repository, git_binary, root, manifest_name, kind, commit, tree, required_text, transformation_name, *overlay_args) = sys.argv[1:]
if kind not in {"challenge", "prefilter"} or len(overlay_args) % 3: raise SystemExit(2)
if os.path.lexists(root) or os.path.lexists(manifest_name): raise SystemExit(2)
if len(commit) != 40 or len(tree) != 40 or any(c not in "0123456789abcdef" for c in commit + tree): raise SystemExit(2)
try: archive_fd = int(archive_fd_text)
except ValueError: raise SystemExit(2)
if archive_fd < 3 or not os.path.isabs(repository) or not os.path.isabs(git_binary): raise SystemExit(2)

def read_regular(path, maximum):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size < 0 or before.st_size > maximum: raise SystemExit(2)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino, opened.st_nlink, stat.S_IMODE(opened.st_mode), opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (before.st_dev, before.st_ino, 1, stat.S_IMODE(before.st_mode), before.st_size, before.st_mtime_ns, before.st_ctime_ns): raise SystemExit(2)
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
    finally: os.close(descriptor)
    data = b"".join(chunks)
    after = os.lstat(path)
    if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (opened.st_dev, opened.st_ino, 1, stat.S_IMODE(opened.st_mode), len(data), opened.st_mtime_ns, opened.st_ctime_ns): raise SystemExit(2)
    return data

def read_archive(descriptor, path, maximum):
    before = os.lstat(path)
    opened = os.fstat(descriptor)
    identity = (before.st_dev, before.st_ino, before.st_nlink, stat.S_IMODE(before.st_mode), before.st_size, before.st_mtime_ns, before.st_ctime_ns)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size < 0 or before.st_size > maximum: raise SystemExit(2)
    if (opened.st_dev, opened.st_ino, opened.st_nlink, stat.S_IMODE(opened.st_mode), opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != identity: raise SystemExit(2)
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks = []
    remaining = before.st_size
    while remaining:
        chunk = os.read(descriptor, min(1024 * 1024, remaining))
        if not chunk: raise SystemExit(2)
        chunks.append(chunk); remaining -= len(chunk)
    if os.read(descriptor, 1): raise SystemExit(2)
    after = os.lstat(path)
    reopened = os.fstat(descriptor)
    if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_size, after.st_mtime_ns, after.st_ctime_ns) != identity: raise SystemExit(2)
    if (reopened.st_dev, reopened.st_ino, reopened.st_nlink, stat.S_IMODE(reopened.st_mode), reopened.st_size, reopened.st_mtime_ns, reopened.st_ctime_ns) != identity: raise SystemExit(2)
    return b"".join(chunks)

def git_output(*arguments):
    environment = {
        "PATH": "/bin:/usr/bin", "HOME": "/nonexistent", "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
    }
    command = [
        git_binary, "--no-replace-objects", "--no-optional-locks",
        "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
        "-c", "core.hooksPath=/dev/null", "-c", "core.attributesFile=/dev/null",
        "-c", "core.excludesFile=/dev/null", "-C", repository, *arguments,
    ]
    result = subprocess.run(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0 or result.stderr: raise SystemExit(2)
    return result.stdout

def ascii_line(data):
    try: text = data.decode("ascii")
    except UnicodeDecodeError: raise SystemExit(2)
    if not text.endswith("\n") or "\n" in text[:-1]: raise SystemExit(2)
    return text[:-1]

def write_all(descriptor, data):
    remaining = memoryview(data)
    while remaining:
        written = os.write(descriptor, remaining)
        if written <= 0: raise SystemExit(2)
        remaining = remaining[written:]

def canonical_rel(raw):
    if not raw or "\0" in raw or "\\" in raw or raw.startswith("/"): raise SystemExit(2)
    raw = raw[:-1] if raw.endswith("/") else raw
    parts = raw.split("/")
    if not raw or any(part in ("", ".", "..") for part in parts): raise SystemExit(2)
    if str(pathlib.PurePosixPath(*parts)) != raw: raise SystemExit(2)
    raw.encode("ascii")
    return raw

def ensure_parents(relative):
    current = root
    for part in relative.split("/")[:-1]:
        current = os.path.join(current, part)
        try: info = os.lstat(current)
        except FileNotFoundError: os.mkdir(current, 0o700); info = os.lstat(current)
        if not stat.S_ISDIR(info.st_mode): raise SystemExit(2)

required = set() if required_text == "-" else set(required_text.split(","))
if any(canonical_rel(relative) != relative for relative in required): raise SystemExit(2)
if ascii_line(git_output("rev-parse", commit + "^{commit}")) != commit: raise SystemExit(2)
if ascii_line(git_output("rev-parse", commit + "^{tree}")) != tree: raise SystemExit(2)
ls_tree_arguments = ["ls-tree", "-r", "-z", "--full-tree", commit]
if required: ls_tree_arguments.extend(["--", *sorted(required)])
tree_output = git_output(*ls_tree_arguments)
tree_files = {}
for record in tree_output.split(b"\0"):
    if not record: continue
    try:
        metadata, encoded_path = record.split(b"\t", 1)
        mode, object_type, object_id = metadata.decode("ascii").split(" ")
        relative = canonical_rel(encoded_path.decode("ascii"))
    except (UnicodeDecodeError, ValueError): raise SystemExit(2)
    if relative in tree_files or object_type != "blob" or mode not in {"100644", "100755"} or len(object_id) != 40 or any(c not in "0123456789abcdef" for c in object_id): raise SystemExit(2)
    tree_files[relative] = (0o755 if mode == "100755" else 0o644, object_id)
if not tree_files or (required and set(tree_files) != required): raise SystemExit(2)
allowed_directories = {
    "/".join(relative.split("/")[:depth])
    for relative in tree_files
    for depth in range(1, len(relative.split("/")))
}

archive = read_archive(archive_fd, archive_name, 512 * 1024 * 1024)
archive_sha = hashlib.sha256(archive).hexdigest()
os.mkdir(root, 0o700)
seen = set()
archive_files = set()
with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as source_archive:
    members = source_archive.getmembers()
    if not members or len(members) > 100000: raise SystemExit(2)
    for member in members:
        relative = canonical_rel(member.name)
        if relative in seen: raise SystemExit(2)
        seen.add(relative)
        target = os.path.join(root, *relative.split("/"))
        if member.isdir():
            if member.mode != 0o755 or relative not in allowed_directories: raise SystemExit(2)
            ensure_parents(relative + "/child")
            try: os.mkdir(target, 0o700)
            except FileExistsError:
                if not stat.S_ISDIR(os.lstat(target).st_mode): raise SystemExit(2)
            continue
        if not member.isfile() or member.mode not in (0o644, 0o755) or member.size < 0 or member.size > 128 * 1024 * 1024: raise SystemExit(2)
        ensure_parents(relative)
        extracted = source_archive.extractfile(member)
        if extracted is None: raise SystemExit(2)
        data = extracted.read(member.size + 1)
        if len(data) != member.size: raise SystemExit(2)
        expected_tree_file = tree_files.get(relative)
        if expected_tree_file is None or member.mode != expected_tree_file[0]: raise SystemExit(2)
        git_blob = hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()
        if git_blob != expected_tree_file[1]: raise SystemExit(2)
        archive_files.add(relative)
        mode = 0o500 if member.mode == 0o755 else 0o400
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
        try:
            write_all(descriptor, data)
            os.fsync(descriptor)
        finally: os.close(descriptor)
if archive_files != set(tree_files): raise SystemExit(2)

overlay_expected = {
    "challenge": {
        "Cargo.toml", "Cargo.lock", "src/bin/pingpong_filter.rs", "src/bin/pingpong_binding.rs",
        "src/bin/eval_circuit.rs", "src/bin/pingpong_eval_runtime.rs",
    },
    "prefilter": set(),
}[kind]
overlays = {}
for offset in range(0, len(overlay_args), 3):
    relative, source_name, expected_sha = overlay_args[offset:offset + 3]
    relative = canonical_rel(relative)
    if relative in overlays or len(expected_sha) != 64 or any(c not in "0123456789abcdef" for c in expected_sha): raise SystemExit(2)
    data = read_regular(source_name, 128 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != expected_sha: raise SystemExit(2)
    ensure_parents(relative)
    target = os.path.join(root, *relative.split("/"))
    if os.path.lexists(target):
        if not stat.S_ISREG(os.lstat(target).st_mode): raise SystemExit(2)
        os.unlink(target)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o400)
    try:
        write_all(descriptor, data)
        os.fsync(descriptor)
    finally: os.close(descriptor)
    overlays[relative] = expected_sha
if set(overlays) != overlay_expected: raise SystemExit(2)

runtime_overlay = None
if transformation_name != "-":
    transformation_data = read_regular(transformation_name, 64 * 1024)
    try: runtime_overlay = json.loads(transformation_data.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError): raise SystemExit(2)
    if transformation_data != (json.dumps(runtime_overlay, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii"): raise SystemExit(2)
if kind == "challenge":
    if type(runtime_overlay) is not dict or set(runtime_overlay) != {"schema", "method", "path", "original_sha256", "transformed_sha256", "helper_path", "helper_sha256", "arguments", "evidence_classification"}: raise SystemExit(2)
    if runtime_overlay["schema"] != "pingpong-eval-runtime-overlay-v1" or runtime_overlay["method"] != "exact-literal-runtime-path-overlay-v1" or runtime_overlay["path"] != "src/bin/eval_circuit.rs" or runtime_overlay["helper_path"] != "src/bin/pingpong_eval_runtime.rs": raise SystemExit(2)
    if runtime_overlay["arguments"] != {"results": "--results-path", "score": "--score-path"} or runtime_overlay["evidence_classification"] != "wrapper_overlay_local_confirmation_only": raise SystemExit(2)
    if overlays[runtime_overlay["path"]] != runtime_overlay["transformed_sha256"] or overlays[runtime_overlay["helper_path"]] != runtime_overlay["helper_sha256"]: raise SystemExit(2)
elif runtime_overlay is not None: raise SystemExit(2)
runtime_paths = set() if runtime_overlay is None else {runtime_overlay["path"], runtime_overlay["helper_path"]}

files = []
directory_names = []
for current, directories, names in os.walk(root, topdown=True, followlinks=False):
    directories.sort(); names.sort()
    directory_names.append(current)
    for directory in directories:
        if not stat.S_ISDIR(os.lstat(os.path.join(current, directory)).st_mode): raise SystemExit(2)
    for name in names:
        path = os.path.join(current, name)
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) not in (0o400, 0o500): raise SystemExit(2)
        relative = os.path.relpath(path, root).replace(os.sep, "/")
        data = read_regular(path, 128 * 1024 * 1024)
        files.append({
            "path": relative, "mode": format(stat.S_IMODE(info.st_mode), "04o"),
            "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "provenance": "runtime-path-overlay" if relative in runtime_paths else ("installer-overlay" if relative in overlays else "exact-git-tree"),
        })
if required and {item["path"] for item in files} != required: raise SystemExit(2)
if any(item["path"] in {".cargo/config", ".cargo/config.toml"} for item in files): raise SystemExit(2)
for directory in sorted(directory_names, key=len, reverse=True): os.chmod(directory, 0o500)
document = {
    "schema": "pingpong-private-source-snapshot-v2", "method": "exact-git-tree-plus-authorized-overlays-v2",
    "kind": kind, "commit": commit, "tree": tree, "archive_sha256": archive_sha,
    "overlays": dict(sorted(overlays.items())), "runtime_path_overlay": runtime_overlay, "file_count": len(files),
    "total_size": sum(item["size"] for item in files), "files": files,
}
payload = (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
descriptor = os.open(manifest_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    write_all(descriptor, payload); os.fsync(descriptor)
finally: os.close(descriptor)
'

SOURCE_SNAPSHOT_VERIFY_CODE='
import hashlib, json, os, stat, sys
root, manifest_name, expected_sha, kind, commit, tree = sys.argv[1:]
data = open(manifest_name, "rb").read()
if hashlib.sha256(data).hexdigest() != expected_sha: raise SystemExit(2)
try: document = json.loads(data.decode("ascii"))
except (UnicodeDecodeError, json.JSONDecodeError): raise SystemExit(2)
if data != (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii"): raise SystemExit(2)
if type(document) is not dict or set(document) != {"schema", "method", "kind", "commit", "tree", "archive_sha256", "overlays", "runtime_path_overlay", "file_count", "total_size", "files"}: raise SystemExit(2)
if document["schema"] != "pingpong-private-source-snapshot-v2" or document["method"] != "exact-git-tree-plus-authorized-overlays-v2" or document["kind"] != kind or document["commit"] != commit or document["tree"] != tree: raise SystemExit(2)
if not stat.S_ISDIR(os.lstat(root).st_mode) or stat.S_IMODE(os.lstat(root).st_mode) != 0o500: raise SystemExit(2)
actual = []
for current, directories, names in os.walk(root, topdown=True, followlinks=False):
    directories.sort(); names.sort()
    for directory in directories:
        info = os.lstat(os.path.join(current, directory))
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o500: raise SystemExit(2)
    for name in names:
        path = os.path.join(current, name)
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) not in (0o400, 0o500): raise SystemExit(2)
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor); digest = hashlib.sha256(); size = 0
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk: break
                digest.update(chunk); size += len(chunk)
        finally: os.close(descriptor)
        after = os.lstat(path)
        if (after.st_dev, after.st_ino, after.st_size) != (opened.st_dev, opened.st_ino, size): raise SystemExit(2)
        relative = os.path.relpath(path, root).replace(os.sep, "/")
        runtime = document["runtime_path_overlay"]
        runtime_paths = set() if runtime is None else {runtime["path"], runtime["helper_path"]}
        provenance = "runtime-path-overlay" if relative in runtime_paths else ("installer-overlay" if relative in document["overlays"] else "exact-git-tree")
        actual.append({"path": relative, "mode": format(stat.S_IMODE(info.st_mode), "04o"), "size": size, "sha256": digest.hexdigest(), "provenance": provenance})
if actual != document["files"] or len(actual) != document["file_count"] or sum(item["size"] for item in actual) != document["total_size"]: raise SystemExit(2)
'

SOURCE_BUILD_IDENTITY_CODE='
import hashlib, json, os, pathlib, stat, subprocess, sys

action, identity_name, expected_sha, challenge_manifest, challenge_manifest_sha, prefilter_manifest, prefilter_manifest_sha, challenge_repository, challenge_commit, challenge_tree, prefilter_repository, prefilter_commit, prefilter_tree, git_binary, *roots = sys.argv[1:]
if action not in {"capture", "verify"} or len(roots) != 2 or any(not os.path.isabs(path) for path in [identity_name, challenge_manifest, prefilter_manifest, challenge_repository, prefilter_repository, git_binary, *roots]): raise SystemExit(2)
if any(len(value) != 64 or any(character not in "0123456789abcdef" for character in value) for value in (challenge_manifest_sha, prefilter_manifest_sha)): raise SystemExit(2)
if any(len(value) != 40 or any(character not in "0123456789abcdef" for character in value) for value in (challenge_commit, challenge_tree, prefilter_commit, prefilter_tree)): raise SystemExit(2)

authorized_overlays = {
    "challenge": {
        "Cargo.toml": "2d58635bb729a3bb7e04cf1cf4ce1fda28096b98dcc23754520c645d32290b8a",
        "Cargo.lock": "a898022e584c7bba293bc5c459c7a02bcd88c498e9b2013c1498ee66df5ab7e2",
        "src/bin/pingpong_filter.rs": "081577fd1aa4df8cba97998d115b30383337724d2b11794abb460c2851658c90",
        "src/bin/pingpong_binding.rs": "641fa1c1692c6990b09e806c85924d16bba1d343d2bbeba091a5b2e2b910d922",
        "src/bin/eval_circuit.rs": "f9b8837c0e251b5531d3b0aa4838748fe64e16577f56ffffbf28412454917ebf",
        "src/bin/pingpong_eval_runtime.rs": "0f984c23d9a3fc8b154fcce8cf69d052f60560f2bf3b2092cd2b1649f4acc743",
    },
    "prefilter": {},
}
overlay_provenance = {
    "Cargo.toml": "installer-overlay", "Cargo.lock": "installer-overlay",
    "src/bin/pingpong_filter.rs": "installer-overlay", "src/bin/pingpong_binding.rs": "installer-overlay",
    "src/bin/eval_circuit.rs": "runtime-path-overlay", "src/bin/pingpong_eval_runtime.rs": "runtime-path-overlay",
}
prefilter_required = {"gpu_filter/build.sh", "gpu_filter/pingpong_filter.cu"}

def metadata(info):
    return {
        "dev": info.st_dev, "ino": info.st_ino, "nlink": info.st_nlink,
        "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid, "size": info.st_size,
        "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
    }

def file_row(path, label):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) not in {0o400, 0o500} or before.st_size < 0 or before.st_size > 128 * 1024 * 1024: raise SystemExit(2)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if metadata(opened) != metadata(before): raise SystemExit(2)
        digest = hashlib.sha256(); git_digest = hashlib.sha1(b"blob " + str(opened.st_size).encode("ascii") + b"\0"); size = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            digest.update(chunk); git_digest.update(chunk); size += len(chunk)
    finally: os.close(descriptor)
    after = os.lstat(path)
    if metadata(after) != metadata(opened) or size != opened.st_size: raise SystemExit(2)
    return {"path": label, "kind": "file", **metadata(opened), "sha256": digest.hexdigest(), "git_blob_sha1": git_digest.hexdigest()}

def canonical(document):
    return (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")

def canonical_rel(raw):
    if type(raw) is not str or not raw or "\0" in raw or "\\" in raw or raw.startswith("/"): raise SystemExit(2)
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts) or str(pathlib.PurePosixPath(*parts)) != raw: raise SystemExit(2)
    raw.encode("ascii")
    return raw

def git_output(repository, *arguments):
    environment = {
        "PATH": "/bin:/usr/bin", "HOME": "/nonexistent", "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
    }
    command = [
        git_binary, "--no-replace-objects", "--no-optional-locks",
        "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
        "-c", "core.hooksPath=/dev/null", "-c", "core.attributesFile=/dev/null",
        "-c", "core.excludesFile=/dev/null", "-C", repository, *arguments,
    ]
    result = subprocess.run(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0 or result.stderr: raise SystemExit(2)
    return result.stdout

def ascii_line(data):
    try: text = data.decode("ascii")
    except UnicodeDecodeError: raise SystemExit(2)
    if not text.endswith("\n") or "\n" in text[:-1]: raise SystemExit(2)
    return text[:-1]

def git_tree(repository, commit, tree, required):
    if ascii_line(git_output(repository, "rev-parse", commit + "^{commit}")) != commit or ascii_line(git_output(repository, "rev-parse", commit + "^{tree}")) != tree: raise SystemExit(2)
    arguments = ["ls-tree", "-r", "-z", "--full-tree", commit]
    if required is not None: arguments.extend(["--", *sorted(required)])
    result = {}
    for record in git_output(repository, *arguments).split(b"\0"):
        if not record: continue
        try:
            metadata_text, encoded_path = record.split(b"\t", 1)
            mode, object_type, object_id = metadata_text.decode("ascii").split(" ")
            relative = canonical_rel(encoded_path.decode("ascii"))
        except (UnicodeDecodeError, ValueError): raise SystemExit(2)
        if relative in result or object_type != "blob" or mode not in {"100644", "100755"} or len(object_id) != 40 or any(character not in "0123456789abcdef" for character in object_id): raise SystemExit(2)
        result[relative] = {"mode": 0o500 if mode == "100755" else 0o400, "git_blob_sha1": object_id}
    if not result or (required is not None and set(result) != required): raise SystemExit(2)
    return result

git_trees = {
    "challenge": git_tree(challenge_repository, challenge_commit, challenge_tree, None),
    "prefilter": git_tree(prefilter_repository, prefilter_commit, prefilter_tree, prefilter_required),
}
source_authority = {}
for label in ("challenge", "prefilter"):
    expected_paths = set(git_trees[label]) | set(authorized_overlays[label])
    for relative in expected_paths:
        key = label + "/" + relative
        if relative in authorized_overlays[label]:
            source_authority[key] = {"mode": 0o400, "sha256": authorized_overlays[label][relative], "provenance": overlay_provenance[relative]}
        else:
            source_authority[key] = {**git_trees[label][relative], "provenance": "exact-git-tree"}
bound_commits = {"challenge": (challenge_commit, challenge_tree), "prefilter": (prefilter_commit, prefilter_tree)}

def read_manifest(path, expected_sha, kind, label):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size <= 0 or before.st_size > 16 * 1024 * 1024: raise SystemExit(2)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if metadata(opened) != metadata(before): raise SystemExit(2)
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
    finally: os.close(descriptor)
    data = b"".join(chunks)
    after = os.lstat(path)
    if metadata(after) != metadata(opened) or len(data) != opened.st_size or hashlib.sha256(data).hexdigest() != expected_sha: raise SystemExit(2)
    try: document = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError): raise SystemExit(2)
    if data != canonical(document) or type(document) is not dict or set(document) != {"schema", "method", "kind", "commit", "tree", "archive_sha256", "overlays", "runtime_path_overlay", "file_count", "total_size", "files"}: raise SystemExit(2)
    if document["schema"] != "pingpong-private-source-snapshot-v2" or document["method"] != "exact-git-tree-plus-authorized-overlays-v2" or document["kind"] != kind or (document["commit"], document["tree"]) != bound_commits[label] or document["overlays"] != authorized_overlays[label] or type(document["files"]) is not list or type(document["file_count"]) is not int or document["file_count"] != len(document["files"]): raise SystemExit(2)
    if type(document["archive_sha256"]) is not str or len(document["archive_sha256"]) != 64 or any(character not in "0123456789abcdef" for character in document["archive_sha256"]): raise SystemExit(2)
    runtime_overlay = document["runtime_path_overlay"]
    if kind == "challenge":
        if type(runtime_overlay) is not dict or set(runtime_overlay) != {"schema", "method", "path", "original_sha256", "transformed_sha256", "helper_path", "helper_sha256", "arguments", "evidence_classification"}: raise SystemExit(2)
        if runtime_overlay != {
            "schema": "pingpong-eval-runtime-overlay-v1", "method": "exact-literal-runtime-path-overlay-v1",
            "path": "src/bin/eval_circuit.rs", "original_sha256": "b35314bc47a5f8eecbf60459e6c76c9b43aa034eeb9b7ec3421655d74f9e890b",
            "transformed_sha256": "f9b8837c0e251b5531d3b0aa4838748fe64e16577f56ffffbf28412454917ebf",
            "helper_path": "src/bin/pingpong_eval_runtime.rs", "helper_sha256": "0f984c23d9a3fc8b154fcce8cf69d052f60560f2bf3b2092cd2b1649f4acc743",
            "arguments": {"results": "--results-path", "score": "--score-path"},
            "evidence_classification": "wrapper_overlay_local_confirmation_only",
        }: raise SystemExit(2)
    elif runtime_overlay is not None: raise SystemExit(2)
    expected = {}
    for item in document["files"]:
        if type(item) is not dict or set(item) != {"path", "mode", "size", "sha256", "provenance"}: raise SystemExit(2)
        relative = canonical_rel(item["path"])
        if item["mode"] not in {"0400", "0500"}: raise SystemExit(2)
        if type(item["size"]) is not int or item["size"] < 0 or type(item["sha256"]) is not str or len(item["sha256"]) != 64 or any(character not in "0123456789abcdef" for character in item["sha256"]): raise SystemExit(2)
        bound_path = label + "/" + relative
        if bound_path in expected: raise SystemExit(2)
        authority = source_authority.get(bound_path)
        if authority is None or item["provenance"] != authority["provenance"] or int(item["mode"], 8) != authority["mode"]: raise SystemExit(2)
        if "sha256" in authority and item["sha256"] != authority["sha256"]: raise SystemExit(2)
        expected[bound_path] = {"mode": int(item["mode"], 8), "size": item["size"], "sha256": item["sha256"]}
    if set(expected) != {path for path in source_authority if path.startswith(label + "/")} or type(document["total_size"]) is not int or sum(item["size"] for item in document["files"]) != document["total_size"]: raise SystemExit(2)
    return expected

manifest_files = {}
for manifest_path, manifest_sha, kind, label in (
    (challenge_manifest, challenge_manifest_sha, "challenge", "challenge"),
    (prefilter_manifest, prefilter_manifest_sha, "prefilter", "prefilter"),
):
    for path, identity in read_manifest(manifest_path, manifest_sha, kind, label).items():
        if path in manifest_files: raise SystemExit(2)
        manifest_files[path] = identity

def snapshot():
    rows = []
    source_parent = os.path.dirname(roots[0])
    if source_parent != os.path.dirname(roots[1]) or sorted(os.listdir(source_parent)) != sorted(os.path.basename(root) for root in roots): raise SystemExit(2)
    parent_before = os.lstat(source_parent)
    if not stat.S_ISDIR(parent_before.st_mode) or stat.S_IMODE(parent_before.st_mode) != 0o700: raise SystemExit(2)
    for root_index, root in enumerate(roots):
        root_label = "challenge" if root_index == 0 else "prefilter"
        root_info = os.lstat(root)
        if not stat.S_ISDIR(root_info.st_mode) or stat.S_IMODE(root_info.st_mode) != 0o500: raise SystemExit(2)
        directories_seen = []
        for current, directories, names in os.walk(root, topdown=True, followlinks=False):
            directories.sort(); names.sort()
            relative_directory = os.path.relpath(current, root)
            label = root_label if relative_directory == "." else root_label + "/" + relative_directory.replace(os.sep, "/")
            info = os.lstat(current)
            if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o500: raise SystemExit(2)
            directories_seen.append((current, label, metadata(info)))
            for directory in directories:
                child = os.path.join(current, directory)
                if not stat.S_ISDIR(os.lstat(child).st_mode): raise SystemExit(2)
            for name in names:
                path = os.path.join(current, name)
                relative = os.path.relpath(path, root).replace(os.sep, "/")
                rows.append(file_row(path, root_label + "/" + relative))
        for path, label, bound in directories_seen:
            current = os.lstat(path)
            if metadata(current) != bound: raise SystemExit(2)
            rows.append({"path": label, "kind": "directory", "entries": sorted(os.listdir(path)), **bound, "sha256": None})
    parent_after = os.lstat(source_parent)
    if metadata(parent_after) != metadata(parent_before) or sorted(os.listdir(source_parent)) != sorted(os.path.basename(root) for root in roots): raise SystemExit(2)
    rows.append({"path": ".", "kind": "directory", "entries": sorted(os.listdir(source_parent)), **metadata(parent_before), "sha256": None})
    rows.sort(key=lambda row: row["path"])
    if not rows or len({row["path"] for row in rows}) != len(rows): raise SystemExit(2)
    actual_files = {row["path"]: {"mode": row["mode"], "size": row["size"], "sha256": row["sha256"]} for row in rows if row["kind"] == "file"}
    if actual_files != manifest_files: raise SystemExit(2)
    file_rows = {row["path"]: row for row in rows if row["kind"] == "file"}
    if set(file_rows) != set(source_authority): raise SystemExit(2)
    for path, authority in source_authority.items():
        row = file_rows[path]
        if row["mode"] != authority["mode"]: raise SystemExit(2)
        if "sha256" in authority:
            if row["sha256"] != authority["sha256"]: raise SystemExit(2)
        elif row["git_blob_sha1"] != authority["git_blob_sha1"]: raise SystemExit(2)
    return {"schema": "pingpong-private-build-input-identity-v1", "roots": ["challenge", "prefilter"], "rows": rows}

if action == "capture":
    if expected_sha != "-" or os.path.lexists(identity_name): raise SystemExit(2)
    captured = snapshot()
    payload = canonical(captured)
    descriptor = os.open(identity_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        remaining = memoryview(payload)
        while remaining:
            written = os.write(descriptor, remaining)
            if written <= 0: raise SystemExit(2)
            remaining = remaining[written:]
        os.fsync(descriptor)
    finally: os.close(descriptor)
    roots_by_path = {row["path"]: row for row in captured["rows"] if row["kind"] == "directory"}
    if set(["challenge", "prefilter"]) - set(roots_by_path): raise SystemExit(2)
    print(
        hashlib.sha256(payload).hexdigest(),
        roots_by_path["challenge"]["dev"], roots_by_path["challenge"]["ino"],
        roots_by_path["prefilter"]["dev"], roots_by_path["prefilter"]["ino"],
    )
else:
    if len(expected_sha) != 64 or any(c not in "0123456789abcdef" for c in expected_sha): raise SystemExit(2)
    before = os.lstat(identity_name)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size <= 0 or before.st_size > 16 * 1024 * 1024: raise SystemExit(2)
    descriptor = os.open(identity_name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if metadata(opened) != metadata(before): raise SystemExit(2)
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
    finally: os.close(descriptor)
    data = b"".join(chunks)
    after = os.lstat(identity_name)
    if metadata(after) != metadata(opened) or len(data) != opened.st_size or hashlib.sha256(data).hexdigest() != expected_sha: raise SystemExit(2)
    try: expected = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError): raise SystemExit(2)
    if data != canonical(expected) or expected != snapshot(): raise SystemExit(2)
'

PRIVATE_SOURCE_PARENT="$W/private-source-inputs"
mkdir "$PRIVATE_SOURCE_PARENT"
chmod 700 "$PRIVATE_SOURCE_PARENT"
CHALLENGE_BUILD_SOURCE="$PRIVATE_SOURCE_PARENT/challenge"
PREFILTER_BUILD_SOURCE="$PRIVATE_SOURCE_PARENT/prefilter"
check_hash "$SCRIPT_DIR/overlays/pingpong_eval_runtime.rs" "$EVAL_RUNTIME_HELPER_SHA256" "evaluator runtime-path helper"
run_tracked "$W/eval-overlay.out" "$W/eval-overlay.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$EVAL_RUNTIME_OVERLAY_CODE" \
  "$REPO/src/bin/eval_circuit.rs" "$W/eval_circuit.runtime-overlay.rs" "$W/eval-runtime-overlay.json" \
  "$EVAL_SOURCE_ORIGINAL_SHA256" "$EVAL_RUNTIME_OVERLAY_SHA256" "$EVAL_RUNTIME_HELPER_SHA256" || die "failed to derive exact evaluator runtime-path overlay"
[ ! -s "$W/eval-overlay.out" ] && [ ! -s "$W/eval-overlay.err" ] || die "evaluator runtime-path overlay emitted unexpected diagnostics"
check_hash "$W/eval-runtime-overlay.json" "$EVAL_RUNTIME_OVERLAY_IDENTITY_SHA256" "evaluator runtime-path overlay identity"
run_git_archive "$W/challenge-source.tar" "$W/challenge-archive.err" "$REPO" "$SOURCE_COMMIT" || die "failed to archive the exact challenge source commit"
[ ! -s "$W/challenge-archive.err" ] || die "exact challenge source archive emitted unexpected diagnostics"
run_tracked "$W/challenge-snapshot.out" "$W/challenge-snapshot.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$SOURCE_SNAPSHOT_LAUNCH_CODE" \
  "$CORE_PYTHON" "$SOURCE_SNAPSHOT_CODE" "$W/challenge-source.tar" "$REPO" "$CORE_GIT" "$CHALLENGE_BUILD_SOURCE" "$W/challenge-source.manifest.json" challenge "$SOURCE_COMMIT" "$SOURCE_TREE" - "$W/eval-runtime-overlay.json" \
  Cargo.toml "$REPO/Cargo.toml" 2d58635bb729a3bb7e04cf1cf4ce1fda28096b98dcc23754520c645d32290b8a \
  Cargo.lock "$REPO/Cargo.lock" a898022e584c7bba293bc5c459c7a02bcd88c498e9b2013c1498ee66df5ab7e2 \
  src/bin/pingpong_filter.rs "$REPO/src/bin/pingpong_filter.rs" "$RUST_FILTER_SHA256" \
  src/bin/pingpong_binding.rs "$REPO/src/bin/pingpong_binding.rs" "$BINDING_SHA256" \
  src/bin/eval_circuit.rs "$W/eval_circuit.runtime-overlay.rs" "$EVAL_RUNTIME_OVERLAY_SHA256" \
  src/bin/pingpong_eval_runtime.rs "$SCRIPT_DIR/overlays/pingpong_eval_runtime.rs" "$EVAL_RUNTIME_HELPER_SHA256" || die "failed to materialize immutable private challenge source"
[ ! -s "$W/challenge-snapshot.out" ] && [ ! -s "$W/challenge-snapshot.err" ] || die "private challenge source materialization emitted unexpected diagnostics"

run_git_archive "$W/prefilter-source.tar" "$W/prefilter-archive.err" "$SCRIPT_DIR" "$PREFILTER_COMMIT" -- gpu_filter/build.sh gpu_filter/pingpong_filter.cu || die "BLOCKED_LOCAL_NVCC: failed to archive the exact prefilter GPU source commit"
[ ! -s "$W/prefilter-archive.err" ] || die "BLOCKED_LOCAL_NVCC: exact prefilter source archive emitted unexpected diagnostics"
run_tracked "$W/prefilter-snapshot.out" "$W/prefilter-snapshot.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$SOURCE_SNAPSHOT_LAUNCH_CODE" \
  "$CORE_PYTHON" "$SOURCE_SNAPSHOT_CODE" "$W/prefilter-source.tar" "$SCRIPT_DIR" "$CORE_GIT" "$PREFILTER_BUILD_SOURCE" "$W/prefilter-source.manifest.json" prefilter "$PREFILTER_COMMIT" "$PREFILTER_TREE" gpu_filter/build.sh,gpu_filter/pingpong_filter.cu - || die "BLOCKED_LOCAL_NVCC: failed to materialize immutable private prefilter source"
[ ! -s "$W/prefilter-snapshot.out" ] && [ ! -s "$W/prefilter-snapshot.err" ] || die "BLOCKED_LOCAL_NVCC: private prefilter source materialization emitted unexpected diagnostics"
CHALLENGE_SOURCE_MANIFEST_SHA256=$(hash_file "$W/challenge-source.manifest.json")
PREFILTER_SOURCE_MANIFEST_SHA256=$(hash_file "$W/prefilter-source.manifest.json")
verify_source_snapshots() {
  "$CORE_PYTHON" -I -c "$SOURCE_SNAPSHOT_VERIFY_CODE" "$CHALLENGE_BUILD_SOURCE" "$W/challenge-source.manifest.json" "$CHALLENGE_SOURCE_MANIFEST_SHA256" challenge "$SOURCE_COMMIT" "$SOURCE_TREE" || die "private challenge source snapshot drifted"
  "$CORE_PYTHON" -I -c "$SOURCE_SNAPSHOT_VERIFY_CODE" "$PREFILTER_BUILD_SOURCE" "$W/prefilter-source.manifest.json" "$PREFILTER_SOURCE_MANIFEST_SHA256" prefilter "$PREFILTER_COMMIT" "$PREFILTER_TREE" || die "private prefilter source snapshot drifted"
}
verify_source_snapshots

P3_RECEIPT_SHA256=
P3_CPU_ROWS_SHA256=
P3_GPU_ROWS_SHA256=
P3_PROVIDER=
P3_INSTANCE=
P3_GPU_UUID=
P3_MACHINE_ID_SHA256=
P3_HOST_FINGERPRINT_SHA256=
PROGRESS_MANIFEST_SHA256=
PROGRESS_FINAL_RECEIPT_SHA=
PROGRESS_CHUNK_COUNT=0
PROGRESS_STATE=
PROGRESS_SURVIVORS=
PROGRESS_INSTANCES=
PROGRESS_FINAL_STATE_SHA256=
PROGRESS_FINAL_SURVIVORS_SHA256=
PROGRESS_FINAL_INSTANCES_SHA256=
P4_SAMPLE_EFFECTIVE=0
P4_SAMPLE_SEED_SHA256=
P4_SAMPLE_NONCES_SHA256=
P4_SAMPLE_CPU_SHA256=
P4_SAMPLE_GPU_SHA256=
P4_POSTRUN_BUNDLE_PATH=
P4_POSTRUN_BUNDLE_SHA256=
if [ "$QUALIFY_ONLY" -eq 0 ]; then
  P4_PROVIDER_INSTANCE="$PROVIDER:$INSTANCE"
  P3_LOCAL_RECEIPT="$W/p3-v3.receipt.json"
  P3_LOCAL_IDENTITY="$W/p3-v3.local.identity.json"
  "$CORE_PYTHON" -I -c "$P4_P3_RECEIPT_BIND_CODE" capture "$P3_RECEIPT" "$P3_RECEIPT_EXPECTED_SHA256" "$P3_RECEIPT_EXPECTED_SIZE" "$P3_LOCAL_RECEIPT" "$P3_LOCAL_IDENTITY" || die "P3 transferred receipt failed local inode custody capture"
  P3_FD_RUNNER="$SCRIPT_DIR/tools/q1263_fd_runner.py"
  [ -f "$P3_FD_RUNNER" ] && [ ! -L "$P3_FD_RUNNER" ] || die "P3 v3 descriptor runner entry is unavailable"
  [ "$RECEIPT_AUTH_MEMFD_FD" = 196 ] || die "P3 v3 authenticated-output memfd is unavailable"
  "$CORE_PYTHON" -I -c "$P3_AUTH_MEMFD_CODE" preflight "$RECEIPT_AUTH_MEMFD_FD" || die "P3 v3 authenticated-output memfd preflight failed"
  p4_bind_runner_rc=0
  run_tracked_auth_memfd "$W/p3-v3-bind-runner.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$P3_RUNNER_BOOTSTRAP_CODE" \
    "$P3_FD_RUNNER" "$P3_FD_RUNNER_SHA256" p4-consume-p3 \
    --p3-receipt "$P3_LOCAL_RECEIPT" --p3-receipt-sha256 "$P3_RECEIPT_EXPECTED_SHA256" --p3-receipt-size "$P3_RECEIPT_EXPECTED_SIZE" \
    --p4-provider-instance "$P4_PROVIDER_INSTANCE" || p4_bind_runner_rc=$?
  if [ "$p4_bind_runner_rc" -ne 0 ]; then
    capture_p4_bind_auth_output || true
    die "HARD_NACK_P4_P3_BIND: sealed P3 v3 consumer did not bind local custody"
  fi
  capture_p4_bind_auth_output || die "HARD_NACK_P4_P3_BIND: sealed P3 v3 attestation output was empty or malformed"
  [ ! -s "$W/p3-v3-bind-runner.err" ] || die "P3 v3 consumer emitted unexpected diagnostics"
  P4_BIND_ATTESTATION="$W/p3-v3.attestation.json"
  run_tracked "$W/p3-v3-attestation.out" "$W/p3-v3-attestation.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$P4_BIND_ATTESTATION_CODE" \
    capture "$P4_BIND_AUTH_LINE" "$P4_BIND_ATTESTATION" - "$P3_RECEIPT_EXPECTED_SHA256" "$P3_RECEIPT_EXPECTED_SIZE" f961e0f0efb513644334a031163a6ba7c32ff5bd6bd14b7e47e3ac519a33fb04 "$P4_PROVIDER_INSTANCE" "$HOST_MACHINE_ID_SHA256" "$HOST_FINGERPRINT_SHA256" || die "P3 v3 sealed attestation is malformed or unauthorized"
  [ ! -s "$W/p3-v3-attestation.err" ] || die "P3 v3 attestation parsing emitted unexpected diagnostics"
  read -r P3_PROVIDER_INSTANCE P3_GPU_UUID P3_MACHINE_ID_SHA256 P3_HOST_FINGERPRINT_SHA256 P3_CPU_BINARY_SIZE P3_CPU_BINARY_SHA256 P3_GPU_BINARY_SIZE P3_GPU_BINARY_SHA256 P3_PARITY_ROWS_SIZE P3_CPU_ROWS_SHA256 P3_GPU_ROWS_SHA256 P4_BIND_ATTESTATION_SHA256 P4_BIND_ATTESTATION_SIZE < "$W/p3-v3-attestation.out" || die "P3 v3 attestation extraction is incomplete"
  P3_PROVIDER=$P3_PROVIDER_INSTANCE
  P3_INSTANCE=$P3_PROVIDER_INSTANCE
  P3_RECEIPT_SHA256=$P3_RECEIPT_EXPECTED_SHA256
  "$CORE_PYTHON" -I -c "$P4_P3_RECEIPT_BIND_CODE" verify "$P3_LOCAL_RECEIPT" "$P3_RECEIPT_EXPECTED_SHA256" "$P3_RECEIPT_EXPECTED_SIZE" "$P3_LOCAL_IDENTITY" || die "P3 local receipt custody drifted after attestation capture"
  verify_p3_v3_local_binding() {
    "$CORE_PYTHON" -I -c "$P4_P3_RECEIPT_BIND_CODE" verify "$P3_LOCAL_RECEIPT" "$P3_RECEIPT_EXPECTED_SHA256" "$P3_RECEIPT_EXPECTED_SIZE" "$P3_LOCAL_IDENTITY" || die "P3 local receipt custody drifted at $1"
    [ "$(hash_file "$P4_BIND_ATTESTATION")" = "$P4_BIND_ATTESTATION_SHA256" ] || die "P3 v3 attestation hash drifted at $1"
    run_tracked "$W/$1.out" "$W/$1.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$P4_BIND_ATTESTATION_CODE" \
      verify "$P4_BIND_ATTESTATION" - "$P4_BIND_ATTESTATION_SHA256" "$P3_RECEIPT_EXPECTED_SHA256" "$P3_RECEIPT_EXPECTED_SIZE" f961e0f0efb513644334a031163a6ba7c32ff5bd6bd14b7e47e3ac519a33fb04 "$P4_PROVIDER_INSTANCE" "$HOST_MACHINE_ID_SHA256" "$HOST_FINGERPRINT_SHA256" || die "P3 v3 attestation verification failed at $1"
    [ ! -s "$W/$1.err" ] || die "P3 v3 attestation verification emitted diagnostics at $1"
    read -r verified_provider_instance verified_gpu_uuid verified_machine_sha verified_host_sha verified_cpu_size verified_cpu_sha verified_gpu_size verified_gpu_sha verified_rows_size verified_cpu_rows_sha verified_gpu_rows_sha verified_attestation_sha verified_attestation_size < "$W/$1.out" || die "P3 v3 attestation verification extraction is incomplete at $1"
    [ "$verified_provider_instance:$verified_gpu_uuid:$verified_machine_sha:$verified_host_sha:$verified_cpu_size:$verified_cpu_sha:$verified_gpu_size:$verified_gpu_sha:$verified_rows_size:$verified_cpu_rows_sha:$verified_gpu_rows_sha:$verified_attestation_sha:$verified_attestation_size" = "$P3_PROVIDER_INSTANCE:$P3_GPU_UUID:$P3_MACHINE_ID_SHA256:$P3_HOST_FINGERPRINT_SHA256:$P3_CPU_BINARY_SIZE:$P3_CPU_BINARY_SHA256:$P3_GPU_BINARY_SIZE:$P3_GPU_BINARY_SHA256:$P3_PARITY_ROWS_SIZE:$P3_CPU_ROWS_SHA256:$P3_GPU_ROWS_SHA256:$P4_BIND_ATTESTATION_SHA256:$P4_BIND_ATTESTATION_SIZE" ] || die "P3 v3 attestation values drifted at $1"
  }
  P3_RETIRED_V2_VALIDATOR_CODE='
import datetime, hashlib, json, os, re, stat, sys
from decimal import Decimal, InvalidOperation
from zoneinfo import ZoneInfo
(path, source_commit, source_tree, source_parent_commit, source_parent_tree,
 candidate_nonce, authority_namespace, ops_name, ops_size, checkpoint_name, prefilter_commit, prefilter_tree,
 ops_sha, checkpoint_sha, population_sha, rust_toolchain_sha, challenge_manifest_sha,
 prefilter_manifest_sha, p4_instance, current_machine_sha, current_host_fingerprint, output_name) = sys.argv[1:]
before = os.lstat(path)
if not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1 or before.st_size <= 0 or before.st_size > 1024 * 1024: raise SystemExit(2)
descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    opened = os.fstat(descriptor)
    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
    chunks = []
    while True:
        chunk = os.read(descriptor, 1024 * 1024)
        if not chunk: break
        chunks.append(chunk)
finally: os.close(descriptor)
data = b"".join(chunks)
after = os.lstat(path)
if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_size) != (opened.st_dev, opened.st_ino, 1, 0o600, len(data)): raise SystemExit(2)
def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError("duplicate JSON key")
        result[key] = value
    return result
def reject_constant(_): raise ValueError("non-finite JSON number")
try:
    document = json.loads(data.decode("ascii"), object_pairs_hook=unique_object, parse_constant=reject_constant)
    canonical = (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
except (UnicodeDecodeError, UnicodeEncodeError, ValueError, json.JSONDecodeError): raise SystemExit(2)
if data != canonical or type(document) is not dict: raise SystemExit(2)
def exact_keys(value, keys):
    if type(value) is not dict or set(value) != set(keys): raise SystemExit(2)
def is_sha(value): return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
def is_absolute(value): return type(value) is str and os.path.isabs(value) and not any(c in value for c in "\r\n\0")
top_keys = {
    "schema", "terminal", "decision", "source_commit", "source_tree", "source_parent_commit", "source_parent_tree",
    "candidate_nonce", "authority_namespace", "prefilter_commit", "prefilter_tree",
    "geometry", "arithmetic", "ops", "checkpoint", "binaries", "runtime_build", "range",
    "started_utc", "finished_utc", "started_zurich", "finished_zurich", "utc_calendar_date", "zurich_calendar_date",
    "utc_calendar_dates", "zurich_calendar_dates", "elapsed_seconds", "provider", "instance", "authorized_spend_cap_usd",
    "cpu_canary_sha256", "gpu_canary_sha256", "parity_population", "gpu_qualification", "physical_host",
    "screen_performed", "screen_is_validator", "qualification_is_validator", "submit", "no_submit_ack", "receipt_publication",
    "evidence_classification", "candidate_admission_authority", "official_untouched_9024_replay_required", "independent_reproduction_required",
}
exact_keys(document, top_keys)
expected = {
    "schema": "pingpong-hunt-p3-receipt-v2", "terminal": "P3_DEVICE_PARITY_QUALIFIED", "decision": "ADMIT_P4",
    "source_commit": source_commit, "source_tree": source_tree,
    "source_parent_commit": source_parent_commit, "source_parent_tree": source_parent_tree,
    "candidate_nonce": int(candidate_nonce), "authority_namespace": authority_namespace,
    "prefilter_commit": prefilter_commit, "prefilter_tree": prefilter_tree,
    "range": None,
    "screen_performed": False, "screen_is_validator": False, "qualification_is_validator": False,
    "submit": "CLOSED", "no_submit_ack": "yes",
    "evidence_classification": "discovery_only_local_diagnostic",
    "candidate_admission_authority": False,
    "official_untouched_9024_replay_required": True,
    "independent_reproduction_required": True,
}
if any(document.get(key) != value or type(document.get(key)) is not type(value) for key, value in expected.items()): raise SystemExit(2)
if document.get("receipt_publication") != "same_directory_create_new": raise SystemExit(2)
for key in ("provider", "instance"):
    value = document.get(key)
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", value) is None: raise SystemExit(2)
if document["instance"] == p4_instance: raise SystemExit(2)
physical = document.get("physical_host")
exact_keys(physical, {"method", "gpu_uuid", "machine_id_sha256", "hostname_sha256", "fingerprint_sha256"})
if physical["method"] != "q1263-linux-machine-id-hostname-sha256-v1" or type(physical["gpu_uuid"]) is not str or re.fullmatch(r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", physical["gpu_uuid"]) is None: raise SystemExit(2)
if any(not is_sha(physical[key]) for key in ("machine_id_sha256", "hostname_sha256", "fingerprint_sha256")): raise SystemExit(2)
if physical["machine_id_sha256"] == current_machine_sha or physical["fingerprint_sha256"] == current_host_fingerprint: raise SystemExit(2)
try: spend = Decimal(document.get("authorized_spend_cap_usd"))
except (InvalidOperation, TypeError): raise SystemExit(2)
spend_text = document.get("authorized_spend_cap_usd")
if type(spend_text) is not str or re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.[0-9]{1,2})?", spend_text) is None or ("." in spend_text and spend_text.endswith("0")) or spend > Decimal("5"): raise SystemExit(2)
if document.get("geometry") != {"rounds_div": 694, "rounds_mul": 693, "qubits": 1263} or any(type(value) is not int for value in document["geometry"].values()): raise SystemExit(2)
if document.get("arithmetic") != {"fold_div": 54, "fold_mul": 53, "endpoint_div": 54, "endpoint_mul": 53, "round1": 58, "seed": 66} or any(type(value) is not int for value in document["arithmetic"].values()): raise SystemExit(2)
ops = document.get("ops")
exact_keys(ops, {"name", "path", "sha256", "size", "count"})
if re.fullmatch(r"[1-9][0-9]*", ops_size) is None: raise SystemExit(2)
if ops["name"] != ops_name or not is_absolute(ops["path"]) or ops["sha256"] != ops_sha or type(ops["size"]) is not int or ops["size"] != int(ops_size) or type(ops["count"]) is not int or ops["count"] != 12550038: raise SystemExit(2)
checkpoint = document.get("checkpoint")
exact_keys(checkpoint, {"name", "path", "sha256", "size", "schema"})
if checkpoint["name"] != checkpoint_name or not is_absolute(checkpoint["path"]) or checkpoint["sha256"] != checkpoint_sha or type(checkpoint["size"]) is not int or checkpoint["size"] != 8086 or checkpoint["schema"] != "PPFSCKP2": raise SystemExit(2)
binaries = document.get("binaries")
exact_keys(binaries, {"pingpong_filter", "pingpong_gpu"})
exact_keys(binaries["pingpong_filter"], {"path", "sha256", "origin"})
exact_keys(binaries["pingpong_gpu"], {"path", "sha256", "origin", "architecture"})
if binaries["pingpong_filter"]["path"] != "private-cargo-target/release/pingpong_filter" or binaries["pingpong_filter"]["origin"] != "fresh_private_cargo_build" or not is_sha(binaries["pingpong_filter"]["sha256"]): raise SystemExit(2)
if binaries["pingpong_gpu"]["path"] != "private-gpu-build/sm_89/pingpong_gpu" or binaries["pingpong_gpu"]["origin"] != "fresh_private_cuda_build" or binaries["pingpong_gpu"]["architecture"] != "sm_89" or not is_sha(binaries["pingpong_gpu"]["sha256"]): raise SystemExit(2)
population = document.get("parity_population")
exact_keys(population, {"path", "count", "sha256", "cpu_rows_sha256", "gpu_rows_sha256"})
if population["path"] != "tests/fixtures/7eae186-694-693-p3-nonces-256.txt": raise SystemExit(2)
if type(population.get("count")) is not int or population["count"] != 256: raise SystemExit(2)
if population.get("sha256") != population_sha: raise SystemExit(2)
cpu_sha = population.get("cpu_rows_sha256")
gpu_sha = population.get("gpu_rows_sha256")
if not is_sha(cpu_sha) or cpu_sha != gpu_sha: raise SystemExit(2)
if not is_sha(document.get("cpu_canary_sha256")) or document.get("cpu_canary_sha256") != document.get("gpu_canary_sha256"): raise SystemExit(2)
qualification = document.get("gpu_qualification")
exact_keys(qualification, {"device", "selftest", "selftest_stdout_sha256", "selftest_stderr_sha256", "sass_architecture"})
exact_keys(qualification["device"], {"index", "name", "sms", "architecture", "gpu_uuid"})
device = qualification["device"]
if type(device["index"]) is not int or device["index"] != 0 or type(device["sms"]) is not int or device["sms"] != 128 or device["name"] != "NVIDIA GeForce RTX 4090" or device["architecture"] != "sm_89" or device["gpu_uuid"] != physical["gpu_uuid"]: raise SystemExit(2)
if qualification["selftest"] != "gx_gy_ok" or qualification["sass_architecture"] != "sm_89" or not is_sha(qualification["selftest_stdout_sha256"]) or not is_sha(qualification["selftest_stderr_sha256"]): raise SystemExit(2)
runtime = document.get("runtime_build")
exact_keys(runtime, {"rust_toolchain", "rust_channel", "rust_toolchain_file_sha256", "rustc_sysroot", "rust_host", "environment", "core_helpers", "toolchains", "cargo", "cuda", "source_snapshots", "eval_runtime_overlay"})
if runtime["rust_channel"] != "1.93.0" or runtime["rust_toolchain_file_sha256"] != rust_toolchain_sha or runtime["rust_host"] != "x86_64-unknown-linux-gnu" or not re.fullmatch(r"1\.93\.0-[A-Za-z0-9._-]+", runtime["rust_toolchain"]) or not is_absolute(runtime["rustc_sysroot"]): raise SystemExit(2)
environment = runtime["environment"]
exact_keys(environment, {"PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", "CUDA_VISIBLE_DEVICES", "NVIDIA_VISIBLE_DEVICES", "CUDA_DEVICE_ORDER"})
if environment["HOME"] != "<private-workspace>/home" or environment["PATH"] != "/bin:/usr/bin" or any(type(value) is not str for value in environment.values()): raise SystemExit(2)
helpers = runtime["core_helpers"]
exact_keys(helpers, {"bash", "env", "python3", "git"})
for name, logical in {"bash": "/bin/bash", "env": "/usr/bin/env", "python3": "/usr/bin/python3", "git": "/usr/bin/git"}.items():
    helper = helpers[name]
    exact_keys(helper, {"logical_path", "resolved_path", "sha256"})
    if helper["logical_path"] != logical or not is_absolute(helper["resolved_path"]) or not is_sha(helper["sha256"]): raise SystemExit(2)
tool_names = {"rustup", "cargo", "rustc", "nvcc", "cuobjdump", "host_compiler", "cc", "ar", "ld"}
toolchains = runtime["toolchains"]
exact_keys(toolchains, tool_names)
for name, tool in toolchains.items():
    exact_keys(tool, {"logical_path", "resolved_path", "sha256", "version"})
    if not is_absolute(tool["logical_path"]) or not is_absolute(tool["resolved_path"]) or not is_sha(tool["sha256"]) or type(tool["version"]) is not str or not tool["version"] or len(tool["version"].encode()) > 4096: raise SystemExit(2)
if not toolchains["cargo"]["version"].startswith("cargo 1.93.0") or not toolchains["rustc"]["version"].startswith("rustc 1.93.0") or "host: x86_64-unknown-linux-gnu" not in toolchains["rustc"]["version"]: raise SystemExit(2)
snapshots = runtime["source_snapshots"]
exact_keys(snapshots, {"method", "challenge", "prefilter"})
if snapshots["method"] != "exact-git-tree-plus-authorized-overlays-v2": raise SystemExit(2)
challenge_snapshot = snapshots["challenge"]
prefilter_snapshot = snapshots["prefilter"]
exact_keys(challenge_snapshot, {"commit", "tree", "manifest_sha256", "overlays", "runtime_path_overlay"})
exact_keys(prefilter_snapshot, {"commit", "tree", "manifest_sha256", "overlays", "runtime_path_overlay"})
expected_overlays = {
    "Cargo.toml": "2d58635bb729a3bb7e04cf1cf4ce1fda28096b98dcc23754520c645d32290b8a",
    "Cargo.lock": "a898022e584c7bba293bc5c459c7a02bcd88c498e9b2013c1498ee66df5ab7e2",
    "src/bin/pingpong_filter.rs": "081577fd1aa4df8cba97998d115b30383337724d2b11794abb460c2851658c90",
    "src/bin/pingpong_binding.rs": "641fa1c1692c6990b09e806c85924d16bba1d343d2bbeba091a5b2e2b910d922",
    "src/bin/eval_circuit.rs": "f9b8837c0e251b5531d3b0aa4838748fe64e16577f56ffffbf28412454917ebf",
    "src/bin/pingpong_eval_runtime.rs": "0f984c23d9a3fc8b154fcce8cf69d052f60560f2bf3b2092cd2b1649f4acc743",
}
expected_runtime_overlay = {"schema": "pingpong-eval-runtime-overlay-v1", "method": "exact-literal-runtime-path-overlay-v1", "path": "src/bin/eval_circuit.rs", "original_sha256": "b35314bc47a5f8eecbf60459e6c76c9b43aa034eeb9b7ec3421655d74f9e890b", "transformed_sha256": "f9b8837c0e251b5531d3b0aa4838748fe64e16577f56ffffbf28412454917ebf", "helper_path": "src/bin/pingpong_eval_runtime.rs", "helper_sha256": "0f984c23d9a3fc8b154fcce8cf69d052f60560f2bf3b2092cd2b1649f4acc743", "arguments": {"results": "--results-path", "score": "--score-path"}, "evidence_classification": "wrapper_overlay_local_confirmation_only"}
if challenge_snapshot != {"commit": source_commit, "tree": source_tree, "manifest_sha256": challenge_manifest_sha, "overlays": expected_overlays, "runtime_path_overlay": expected_runtime_overlay}: raise SystemExit(2)
if prefilter_snapshot != {"commit": prefilter_commit, "tree": prefilter_tree, "manifest_sha256": prefilter_manifest_sha, "overlays": {}, "runtime_path_overlay": None}: raise SystemExit(2)
expected_runtime_overlay_with_identity = dict(expected_runtime_overlay)
expected_runtime_overlay_with_identity["identity_sha256"] = "94ef3c4ca8a8a7f49569a15c85b0474d0a77108aa2fd80f04f801be67d97d1b7"
if runtime["eval_runtime_overlay"] != expected_runtime_overlay_with_identity: raise SystemExit(2)
cargo = runtime["cargo"]
exact_keys(cargo, {"cwd", "argv", "environment", "stdout_sha256", "stderr_sha256"})
expected_argv = ["cargo", "build", "--release", "--locked", "--offline", "--manifest-path", "Cargo.toml", "--target-dir", "<private-workspace>/cargo-target", "--bin", "pingpong_filter"]
if cargo["cwd"] != "<private-challenge-source>" or cargo["argv"] != expected_argv or not is_sha(cargo["stdout_sha256"]) or not is_sha(cargo["stderr_sha256"]): raise SystemExit(2)
exact_keys(cargo["environment"], {"RUSTC", "CC", "CXX", "AR", "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "CARGO_ENCODED_RUSTFLAGS"})
expected_cargo_env = {"RUSTC": toolchains["rustc"]["resolved_path"], "CC": toolchains["cc"]["resolved_path"], "CXX": toolchains["host_compiler"]["resolved_path"], "AR": toolchains["ar"]["resolved_path"], "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": toolchains["cc"]["resolved_path"], "CARGO_ENCODED_RUSTFLAGS": "--remap-path-prefix=<private-workspace>=/pingpong/private-workspace"}
if cargo["environment"] != expected_cargo_env: raise SystemExit(2)
cuda = runtime["cuda"]
exact_keys(cuda, {"argv", "environment", "stdout_sha256", "stderr_sha256", "sass"})
if cuda["argv"] != ["/bin/bash", "--noprofile", "--norc", "<private-prefilter-source>/gpu_filter/build.sh"] or not is_sha(cuda["stdout_sha256"]) or not is_sha(cuda["stderr_sha256"]): raise SystemExit(2)
exact_keys(cuda["environment"], {"ARCH", "OUT", "HOST_COMPILER", "NVCC_BIN", "NVCC_EXTRA", "NVCC_PREPEND_FLAGS", "NVCC_APPEND_FLAGS", "NVCC_CCBIN"})
if cuda["environment"] != {"ARCH": "sm_89", "OUT": "<private-workspace>/bin/pingpong_gpu", "HOST_COMPILER": toolchains["host_compiler"]["resolved_path"], "NVCC_BIN": toolchains["nvcc"]["resolved_path"], "NVCC_EXTRA": "unset", "NVCC_PREPEND_FLAGS": "unset", "NVCC_APPEND_FLAGS": "unset", "NVCC_CCBIN": "unset"}: raise SystemExit(2)
exact_keys(cuda["sass"], {"architecture", "cuobjdump_list_elf_sha256"})
if cuda["sass"]["architecture"] != "sm_89" or not is_sha(cuda["sass"]["cuobjdump_list_elf_sha256"]): raise SystemExit(2)
def parse_utc(value):
    if type(value) is not str or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value) is None: raise SystemExit(2)
    parsed = datetime.datetime.fromisoformat(value[:-1] + "+00:00")
    if parsed.isoformat(timespec="seconds").replace("+00:00", "Z") != value: raise SystemExit(2)
    return parsed
started_utc = parse_utc(document["started_utc"])
finished_utc = parse_utc(document["finished_utc"])
if finished_utc < started_utc: raise SystemExit(2)
elapsed = int((finished_utc - started_utc).total_seconds())
if type(document["elapsed_seconds"]) is not int or document["elapsed_seconds"] != elapsed: raise SystemExit(2)
zurich = ZoneInfo("Europe/Zurich")
started_zurich = started_utc.astimezone(zurich)
finished_zurich = finished_utc.astimezone(zurich)
if document["started_zurich"] != started_zurich.isoformat(timespec="seconds") or document["finished_zurich"] != finished_zurich.isoformat(timespec="seconds"): raise SystemExit(2)
if document["utc_calendar_date"] != finished_utc.date().isoformat() or document["zurich_calendar_date"] != finished_zurich.date().isoformat(): raise SystemExit(2)
if document["utc_calendar_dates"] != sorted({started_utc.date().isoformat(), finished_utc.date().isoformat()}): raise SystemExit(2)
if document["zurich_calendar_dates"] != sorted({started_zurich.date().isoformat(), finished_zurich.date().isoformat()}): raise SystemExit(2)
with open(output_name, "x", encoding="ascii", newline="\n") as output:
    output.write("{} {} {} {} {} {} {} {}\n".format(hashlib.sha256(data).hexdigest(), cpu_sha, gpu_sha, document["provider"], document["instance"], physical["gpu_uuid"], physical["machine_id_sha256"], physical["fingerprint_sha256"]))
'
  retired_p3_v2_verifier() {
    p3_verify_label=$1
    p3_verify_identity=$2
    run_tracked "$W/$p3_verify_label.out" "$W/$p3_verify_label.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$P3_RETIRED_V2_VALIDATOR_CODE" "$P3_RECEIPT" "$SOURCE_COMMIT" "$SOURCE_TREE" "$SOURCE_PARENT_COMMIT" "$SOURCE_PARENT_TREE" "$CANDIDATE_NONCE" "$AUTHORITY_NAMESPACE" "$OPS_NAME" "$OPS_SIZE" "$CHECKPOINT_NAME" "$PREFILTER_COMMIT" "$PREFILTER_TREE" "$OPS_SHA256" "$CHECKPOINT_SHA256" "$P3_NONCES_SHA256" "$RUST_TOOLCHAIN_SHA256" "$CHALLENGE_SOURCE_MANIFEST_SHA256" "$PREFILTER_SOURCE_MANIFEST_SHA256" "$INSTANCE" "$HOST_MACHINE_ID_SHA256" "$HOST_FINGERPRINT_SHA256" "$p3_verify_identity" || die "--p3-receipt failed strict qualification verification"
    [ ! -s "$W/$p3_verify_label.out" ] && [ ! -s "$W/$p3_verify_label.err" ] || die "--p3-receipt verification emitted unexpected output"
  }
fi

GPU_BUILD_SCRIPT="$PREFILTER_BUILD_SOURCE/gpu_filter/build.sh"
GPU_SOURCE="$PREFILTER_BUILD_SOURCE/gpu_filter/pingpong_filter.cu"
[ -f "$GPU_BUILD_SCRIPT" ] && [ -x "$GPU_BUILD_SCRIPT" ] && [ ! -L "$GPU_BUILD_SCRIPT" ] || die "BLOCKED_LOCAL_NVCC: GPU build script is absent or nonregular"
[ -f "$GPU_SOURCE" ] && [ ! -L "$GPU_SOURCE" ] || die "BLOCKED_LOCAL_NVCC: CUDA source is absent or nonregular"
mkdir "$W/bin"

CARGO_CONFIG_CODE='
import os, sys
repo = os.path.abspath(sys.argv[1])
cargo_home = os.path.abspath(sys.argv[2]) if sys.argv[2] else ""
candidates = []
current = repo
while True:
    candidates.extend((os.path.join(current, ".cargo", "config"), os.path.join(current, ".cargo", "config.toml")))
    parent = os.path.dirname(current)
    if parent == current: break
    current = parent
if cargo_home:
    candidates.extend((os.path.join(cargo_home, "config"), os.path.join(cargo_home, "config.toml")))
for candidate in dict.fromkeys(candidates):
    if os.path.lexists(candidate):
        print(candidate)
        raise SystemExit(2)
'
if ! "$CORE_PYTHON" -I -c "$CARGO_CONFIG_CODE" "$REPO" "$CARGO_HOME_BOUND" > "$W/cargo-config-live.pre"; then
  die "Cargo config is forbidden in the live challenge ancestor chain or CARGO_HOME: $(head -1 "$W/cargo-config-live.pre")"
fi
if ! "$CORE_PYTHON" -I -c "$CARGO_CONFIG_CODE" "$CHALLENGE_BUILD_SOURCE" "$CARGO_HOME_BOUND" > "$W/cargo-config.pre"; then
  die "Cargo config is forbidden in the challenge ancestor chain or CARGO_HOME: $(head -1 "$W/cargo-config.pre")"
fi

TOOL_IDENTITY_CODE='
import hashlib, os, shutil, stat, sys

def identity(path):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or not os.access(path, os.X_OK):
        raise RuntimeError("toolchain executable is nonregular or nonexecutable")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise RuntimeError("toolchain executable identity changed while opening")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            digest.update(chunk)
    finally: os.close(descriptor)
    return digest.hexdigest()

def write(logical, resolved, digest, logical_name, resolved_name, digest_name):
    if any(character in logical + resolved for character in "\r\n\0"):
        raise RuntimeError("toolchain path contains a forbidden character")
    for output_name, value in ((logical_name, logical), (resolved_name, resolved), (digest_name, digest)):
        with open(output_name, "x", encoding="utf-8", newline="\n") as output:
            output.write(value + "\n")

mode = sys.argv[1]
if mode == "resolve":
    name, path_value, logical_name, resolved_name, digest_name = sys.argv[2:]
    logical = shutil.which(name, path=path_value)
    if logical is None: raise RuntimeError(f"{name} not found in exact PATH")
    logical = os.path.abspath(logical)
    resolved = os.path.realpath(logical)
    write(logical, resolved, identity(resolved), logical_name, resolved_name, digest_name)
elif mode == "bind":
    path, logical_name, resolved_name, digest_name = sys.argv[2:]
    logical = os.path.abspath(path)
    if not os.path.isabs(path): raise RuntimeError("rustup component path is not absolute")
    resolved = os.path.realpath(logical)
    write(logical, resolved, identity(resolved), logical_name, resolved_name, digest_name)
elif mode == "verify":
    logical, resolved, expected = sys.argv[2:]
    if os.path.realpath(logical) != resolved:
        raise RuntimeError("toolchain logical path changed target")
    if identity(resolved) != expected: raise RuntimeError("toolchain executable SHA-256 drifted")
else:
    raise RuntimeError("unknown toolchain identity action")
'
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$CORE_BASH" "$W/helper-bash.logical" "$W/helper-bash.resolved" "$W/helper-bash.sha256" || die "failed to bind fixed Bash helper"
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$CORE_ENV" "$W/helper-env.logical" "$W/helper-env.resolved" "$W/helper-env.sha256" || die "failed to bind fixed env helper"
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$CORE_PYTHON" "$W/helper-python3.logical" "$W/helper-python3.resolved" "$W/helper-python3.sha256" || die "failed to bind fixed Python helper"
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$CORE_GIT" "$W/helper-git.logical" "$W/helper-git.resolved" "$W/helper-git.sha256" || die "failed to bind fixed Git helper"
HELPER_BASH_RESOLVED=$(< "$W/helper-bash.resolved")
HELPER_BASH_SHA256=$(< "$W/helper-bash.sha256")
HELPER_ENV_RESOLVED=$(< "$W/helper-env.resolved")
HELPER_ENV_SHA256=$(< "$W/helper-env.sha256")
HELPER_PYTHON_RESOLVED=$(< "$W/helper-python3.resolved")
HELPER_PYTHON_SHA256=$(< "$W/helper-python3.sha256")
HELPER_GIT_RESOLVED=$(< "$W/helper-git.resolved")
HELPER_GIT_SHA256=$(< "$W/helper-git.sha256")
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$RUSTUP_INPUT" "$W/rustup.logical" "$W/rustup.resolved" "$W/rustup.sha256" || die "failed to bind explicit rustup executable identity"
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$NVCC_INPUT" "$W/nvcc.logical" "$W/nvcc.resolved" "$W/nvcc.sha256" || die "failed to bind explicit nvcc executable identity"
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$CUOBJDUMP_INPUT" "$W/cuobjdump.logical" "$W/cuobjdump.resolved" "$W/cuobjdump.sha256" || die "failed to bind explicit cuobjdump executable identity"
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$HOST_COMPILER_INPUT" "$W/host-compiler.logical" "$W/host-compiler.resolved" "$W/host-compiler.sha256" || die "failed to bind explicit CUDA host compiler identity"
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$CC_INPUT" "$W/cc.logical" "$W/cc.resolved" "$W/cc.sha256" || die "failed to bind explicit native cc identity"
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$AR_INPUT" "$W/ar.logical" "$W/ar.resolved" "$W/ar.sha256" || die "failed to bind explicit native ar identity"
RUSTUP_COMMAND=$(< "$W/rustup.logical")
NVCC_COMMAND=$(< "$W/nvcc.logical")
CUOBJDUMP_COMMAND=$(< "$W/cuobjdump.logical")
RUSTUP_RESOLVED=$(< "$W/rustup.resolved")
NVCC_RESOLVED=$(< "$W/nvcc.resolved")
CUOBJDUMP_RESOLVED=$(< "$W/cuobjdump.resolved")
RUSTUP_TOOL_SHA256=$(< "$W/rustup.sha256")
NVCC_TOOL_SHA256=$(< "$W/nvcc.sha256")
CUOBJDUMP_TOOL_SHA256=$(< "$W/cuobjdump.sha256")
HOST_COMPILER_COMMAND=$(< "$W/host-compiler.logical")
HOST_COMPILER_RESOLVED=$(< "$W/host-compiler.resolved")
HOST_COMPILER_TOOL_SHA256=$(< "$W/host-compiler.sha256")
CC_COMMAND=$(< "$W/cc.logical")
CC_RESOLVED=$(< "$W/cc.resolved")
CC_TOOL_SHA256=$(< "$W/cc.sha256")
AR_COMMAND=$(< "$W/ar.logical")
AR_RESOLVED=$(< "$W/ar.resolved")
AR_TOOL_SHA256=$(< "$W/ar.sha256")

run_tracked "$W/rustup-active.out" "$W/rustup-active.err" "$CHALLENGE_BUILD_SOURCE" "${EXACT_ENV[@]}" "$RUSTUP_RESOLVED" show active-toolchain || die "failed to resolve the challenge Rust toolchain"
[ ! -s "$W/rustup-active.err" ] || die "challenge rustup selection emitted unexpected stderr"
"$CORE_PYTHON" -I -c '
import os, re, sys
output_name, config_name, channel, result_name = sys.argv[1:]
lines = open(output_name, encoding="utf-8", errors="strict").read().splitlines()
if len(lines) != 1: raise SystemExit(2)
match = re.fullmatch(r"([^ ]+) \(overridden by (.+)\)", lines[0])
if match is None: raise SystemExit(2)
toolchain, quoted_override = match.groups()
if len(quoted_override) < 3 or quoted_override[0] != quoted_override[-1] or quoted_override[0] not in (chr(34), chr(39)): raise SystemExit(2)
override = quoted_override[1:-1]
if toolchain != channel and not toolchain.startswith(channel + "-"): raise SystemExit(2)
if os.path.realpath(override) != os.path.realpath(config_name): raise SystemExit(2)
with open(result_name, "x", encoding="ascii", newline="\n") as output: output.write(toolchain + "\n")
' "$W/rustup-active.out" "$CHALLENGE_BUILD_SOURCE/rust-toolchain" "$RUST_CHANNEL" "$W/rust-toolchain.name" || die "challenge rust-toolchain did not select the exact pinned $RUST_CHANNEL override"
RUST_TOOLCHAIN=$(< "$W/rust-toolchain.name")
for component in cargo rustc; do
  run_tracked "$W/$component-which.out" "$W/$component-which.err" "$CHALLENGE_BUILD_SOURCE" "${EXACT_ENV[@]}" "$RUSTUP_RESOLVED" which --toolchain "$RUST_TOOLCHAIN" "$component" || die "rustup could not resolve the pinned $component component"
  [ ! -s "$W/$component-which.err" ] || die "rustup $component component resolution emitted unexpected stderr"
  component_path=$("$CORE_PYTHON" -I -c '
import os, sys
lines = open(sys.argv[1], encoding="utf-8", errors="strict").read().splitlines()
if len(lines) != 1 or not os.path.isabs(lines[0]) or any(c in lines[0] for c in "\r\n\0"): raise SystemExit(2)
print(lines[0])
' "$W/$component-which.out") || die "rustup returned a noncanonical $component component path"
  "$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$component_path" "$W/$component.logical" "$W/$component.resolved" "$W/$component.sha256" || die "failed to bind the actual rustup $component component"
done
CARGO_COMMAND=$(< "$W/cargo.logical")
RUSTC_COMMAND=$(< "$W/rustc.logical")
CARGO_RESOLVED=$(< "$W/cargo.resolved")
RUSTC_RESOLVED=$(< "$W/rustc.resolved")
CARGO_TOOL_SHA256=$(< "$W/cargo.sha256")
RUSTC_TOOL_SHA256=$(< "$W/rustc.sha256")

run_tracked "$W/rustup-version.out" "$W/rustup-version.err" "$CHALLENGE_BUILD_SOURCE" "${EXACT_ENV[@]}" "$RUSTUP_RESOLVED" --version || die "failed to capture rustup version"
run_tracked "$W/cargo-version.out" "$W/cargo-version.err" "$CHALLENGE_BUILD_SOURCE" "${EXACT_ENV[@]}" "$CARGO_RESOLVED" --version || die "failed to capture cargo component version"
run_tracked "$W/rustc-version.out" "$W/rustc-version.err" "$CHALLENGE_BUILD_SOURCE" "${EXACT_ENV[@]}" "$RUSTC_RESOLVED" --version --verbose || die "failed to capture rustc component version"
run_tracked "$W/rustc-sysroot.out" "$W/rustc-sysroot.err" "$CHALLENGE_BUILD_SOURCE" "${EXACT_ENV[@]}" "$RUSTC_RESOLVED" --print sysroot || die "failed to capture rustc sysroot"
run_tracked "$W/cc-ld.out" "$W/cc-ld.err" - "${EXACT_ENV[@]}" "$CC_RESOLVED" -print-prog-name=ld || die "failed to resolve the native linker selected by cc"
[ -s "$W/cc-ld.out" ] && [ ! -s "$W/cc-ld.err" ] || die "cc linker selection output is noncanonical"
LD_COMPONENT=$("$CORE_PYTHON" -I -c '
import os, shutil, sys
lines = open(sys.argv[1], encoding="utf-8", errors="strict").read().splitlines()
if len(lines) != 1 or not lines[0] or any(c in lines[0] for c in "\r\n\0"): raise SystemExit(2)
if os.path.isabs(lines[0]):
    candidate = lines[0]
else:
    sibling = os.path.join(os.path.dirname(os.path.realpath(sys.argv[2])), lines[0])
    candidate = sibling if os.path.isfile(sibling) and os.access(sibling, os.X_OK) else shutil.which(lines[0], path=sys.argv[3])
if candidate is None: raise SystemExit(2)
print(os.path.abspath(candidate))
' "$W/cc-ld.out" "$CC_RESOLVED" "$CORE_PATH") || die "cc returned an unresolvable native linker"
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" bind "$LD_COMPONENT" "$W/ld.logical" "$W/ld.resolved" "$W/ld.sha256" || die "failed to bind the native linker selected by cc"
LD_COMMAND=$(< "$W/ld.logical")
LD_RESOLVED=$(< "$W/ld.resolved")
LD_TOOL_SHA256=$(< "$W/ld.sha256")
run_tracked "$W/nvcc-version.out" "$W/nvcc-version.err" - "${EXACT_ENV[@]}" "$NVCC_RESOLVED" --version || die "BLOCKED_LOCAL_NVCC: failed to capture nvcc toolchain version"
run_tracked "$W/cuobjdump-version.out" "$W/cuobjdump-version.err" - "${EXACT_ENV[@]}" "$CUOBJDUMP_RESOLVED" --version || die "BLOCKED_LOCAL_NVCC: failed to capture cuobjdump toolchain version"
run_tracked "$W/host-compiler-version.out" "$W/host-compiler-version.err" - "${EXACT_ENV[@]}" "$HOST_COMPILER_RESOLVED" --version || die "BLOCKED_LOCAL_NVCC: failed to capture CUDA host compiler version"
run_tracked "$W/cc-version.out" "$W/cc-version.err" - "${EXACT_ENV[@]}" "$CC_RESOLVED" --version || die "failed to capture native cc version"
run_tracked "$W/ar-version.out" "$W/ar-version.err" - "${EXACT_ENV[@]}" "$AR_RESOLVED" --version || die "failed to capture native ar version"
run_tracked "$W/ld-version.out" "$W/ld-version.err" - "${EXACT_ENV[@]}" "$LD_RESOLVED" --version || die "failed to capture native ld version"
for toolchain in cargo rustc nvcc cuobjdump host-compiler cc ar ld; do
  [ -s "$W/$toolchain-version.out" ] && [ ! -s "$W/$toolchain-version.err" ] || die "$toolchain toolchain version output is noncanonical"
  [ "$(/usr/bin/wc -c < "$W/$toolchain-version.out" | /usr/bin/tr -d '[:space:]')" -le 4096 ] || die "$toolchain toolchain version output is too large"
done
[ -s "$W/rustup-version.out" ] || die "rustup version output is noncanonical"
[ "$(/usr/bin/wc -c < "$W/rustup-version.out" | /usr/bin/tr -d '[:space:]')" -le 4096 ] || die "rustup version output is too large"
RUSTUP_VERSION_SHA256=$(hash_file "$W/rustup-version.out")
CARGO_VERSION_SHA256=$(hash_file "$W/cargo-version.out")
RUSTC_VERSION_SHA256=$(hash_file "$W/rustc-version.out")
NVCC_VERSION_SHA256=$(hash_file "$W/nvcc-version.out")
CUOBJDUMP_VERSION_SHA256=$(hash_file "$W/cuobjdump-version.out")
HOST_COMPILER_VERSION_SHA256=$(hash_file "$W/host-compiler-version.out")
CC_VERSION_SHA256=$(hash_file "$W/cc-version.out")
AR_VERSION_SHA256=$(hash_file "$W/ar-version.out")
LD_VERSION_SHA256=$(hash_file "$W/ld-version.out")
[ -s "$W/rustc-sysroot.out" ] && [ ! -s "$W/rustc-sysroot.err" ] || die "rustc sysroot output is noncanonical"
RUST_SYSROOT=$("$CORE_PYTHON" -I -c '
import os, sys
lines = open(sys.argv[1], encoding="utf-8", errors="strict").read().splitlines()
if len(lines) != 1 or not os.path.isabs(lines[0]) or not os.path.isdir(lines[0]): raise SystemExit(2)
print(os.path.realpath(lines[0]))
' "$W/rustc-sysroot.out") || die "rustc sysroot is not one canonical existing absolute directory"
grep -Eq "^cargo ${RUST_CHANNEL//./\\.}([ (]|$)" "$W/cargo-version.out" || die "cargo component version is not pinned to $RUST_CHANNEL"
grep -Eq "^rustc ${RUST_CHANNEL//./\\.}([ (]|$)" "$W/rustc-version.out" || die "rustc component version is not pinned to $RUST_CHANNEL"
RUST_HOST=$(awk -F ': ' '$1 == "host" {print $2}' "$W/rustc-version.out")
[ "$RUST_HOST" = x86_64-unknown-linux-gnu ] && [ "$(grep -c '^host: ' "$W/rustc-version.out")" -eq 1 ] || die "private Rust build is restricted to the x86_64-unknown-linux-gnu provider host"

BOUND_PATH=$CORE_PATH
EXACT_ENV=("$CORE_ENV" -i "PATH=$BOUND_PATH" "HOME=$PRIVATE_HOME" "LANG=C" "LC_ALL=C" "TZ=UTC" "RUST_BACKTRACE=0" "SUB4_PP_ROUNDS=694" "SUB4_PP_ROUNDS_MUL=693")
PRIVATE_WORKSPACE_REAL=$(cd "$W" && pwd -P) || die "private workspace cannot be canonicalized for Rust path remapping"
RUST_PATH_REMAP="--remap-path-prefix=$PRIVATE_WORKSPACE_REAL=/pingpong/private-workspace"
for infra_name in CUDA_VISIBLE_DEVICES NVIDIA_VISIBLE_DEVICES CUDA_DEVICE_ORDER; do
  eval "infra_value=\${$infra_name-}"
  if [ -n "$infra_value" ]; then EXACT_ENV+=("$infra_name=$infra_value"); fi
done
if [ -n "$CARGO_HOME_BOUND" ]; then EXACT_ENV+=("CARGO_HOME=$CARGO_HOME_BOUND"); fi
if [ -n "$RUSTUP_HOME_BOUND" ]; then EXACT_ENV+=("RUSTUP_HOME=$RUSTUP_HOME_BOUND"); fi

verify_tool_identity() {
  toolchain_name=$1
  logical=$2
  resolved=$3
  expected=$4
  phase=$5
  "$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" verify "$logical" "$resolved" "$expected" || die "$toolchain_name toolchain identity drifted $phase private build"
}
verify_tool_identity rustup "$RUSTUP_COMMAND" "$RUSTUP_RESOLVED" "$RUSTUP_TOOL_SHA256" before
verify_tool_identity cargo "$CARGO_COMMAND" "$CARGO_RESOLVED" "$CARGO_TOOL_SHA256" before
verify_tool_identity rustc "$RUSTC_COMMAND" "$RUSTC_RESOLVED" "$RUSTC_TOOL_SHA256" before
verify_tool_identity nvcc "$NVCC_COMMAND" "$NVCC_RESOLVED" "$NVCC_TOOL_SHA256" before
verify_tool_identity cuobjdump "$CUOBJDUMP_COMMAND" "$CUOBJDUMP_RESOLVED" "$CUOBJDUMP_TOOL_SHA256" before
verify_tool_identity host-compiler "$HOST_COMPILER_COMMAND" "$HOST_COMPILER_RESOLVED" "$HOST_COMPILER_TOOL_SHA256" before
verify_tool_identity cc "$CC_COMMAND" "$CC_RESOLVED" "$CC_TOOL_SHA256" before
verify_tool_identity ar "$AR_COMMAND" "$AR_RESOLVED" "$AR_TOOL_SHA256" before
verify_tool_identity ld "$LD_COMMAND" "$LD_RESOLVED" "$LD_TOOL_SHA256" before
verify_tool_identity helper-bash "$CORE_BASH" "$HELPER_BASH_RESOLVED" "$HELPER_BASH_SHA256" before
verify_tool_identity helper-env "$CORE_ENV" "$HELPER_ENV_RESOLVED" "$HELPER_ENV_SHA256" before
verify_tool_identity helper-python3 "$CORE_PYTHON" "$HELPER_PYTHON_RESOLVED" "$HELPER_PYTHON_SHA256" before
verify_tool_identity helper-git "$CORE_GIT" "$HELPER_GIT_RESOLVED" "$HELPER_GIT_SHA256" before
run_tracked "$W/build-input-capture.out" "$W/build-input-capture.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$SOURCE_BUILD_IDENTITY_CODE" \
  capture "$W/private-build-input.identity.json" - \
  "$W/challenge-source.manifest.json" "$CHALLENGE_SOURCE_MANIFEST_SHA256" "$W/prefilter-source.manifest.json" "$PREFILTER_SOURCE_MANIFEST_SHA256" \
  "$REPO" "$SOURCE_COMMIT" "$SOURCE_TREE" "$SCRIPT_DIR" "$PREFILTER_COMMIT" "$PREFILTER_TREE" "$CORE_GIT" \
  "$CHALLENGE_BUILD_SOURCE" "$PREFILTER_BUILD_SOURCE" || die "failed to capture exact private build-input identities"
[ ! -s "$W/build-input-capture.err" ] || die "private build-input capture emitted stderr"
read -r PRIVATE_BUILD_INPUT_IDENTITY_SHA256 CHALLENGE_SOURCE_DEV CHALLENGE_SOURCE_INO PREFILTER_SOURCE_DEV PREFILTER_SOURCE_INO < "$W/build-input-capture.out"
case "$PRIVATE_BUILD_INPUT_IDENTITY_SHA256" in *[!0-9a-f]*|'') die "private build-input identity SHA-256 is noncanonical" ;; esac
[ "${#PRIVATE_BUILD_INPUT_IDENTITY_SHA256}" -eq 64 ] || die "private build-input identity SHA-256 length is noncanonical"
case "$CHALLENGE_SOURCE_DEV:$CHALLENGE_SOURCE_INO:$PREFILTER_SOURCE_DEV:$PREFILTER_SOURCE_INO" in *[!0-9:]*) die "private build-input root identity is noncanonical" ;; esac
verify_private_build_inputs() {
  build_input_phase=$1
  run_tracked "$W/build-input-$build_input_phase.out" "$W/build-input-$build_input_phase.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$SOURCE_BUILD_IDENTITY_CODE" \
    verify "$W/private-build-input.identity.json" "$PRIVATE_BUILD_INPUT_IDENTITY_SHA256" \
    "$W/challenge-source.manifest.json" "$CHALLENGE_SOURCE_MANIFEST_SHA256" "$W/prefilter-source.manifest.json" "$PREFILTER_SOURCE_MANIFEST_SHA256" \
    "$REPO" "$SOURCE_COMMIT" "$SOURCE_TREE" "$SCRIPT_DIR" "$PREFILTER_COMMIT" "$PREFILTER_TREE" "$CORE_GIT" \
    "$CHALLENGE_BUILD_SOURCE" "$PREFILTER_BUILD_SOURCE" || die "private build inputs drifted $build_input_phase compiler execution"
  [ ! -s "$W/build-input-$build_input_phase.out" ] && [ ! -s "$W/build-input-$build_input_phase.err" ] || die "private build-input verification emitted output"
}
CARGO_BUILD_COMMAND=("$CARGO_RESOLVED" build --release --locked --offline --manifest-path Cargo.toml --target-dir "$W/cargo-target")
if [ "$QUALIFY_ONLY" -eq 1 ]; then
  CARGO_BUILD_COMMAND+=(--bin pingpong_filter)
else
  CARGO_BUILD_COMMAND+=(--bin build_circuit --bin eval_circuit --bin pingpong_filter)
fi
run_tracked "$W/cargo-build.out" "$W/cargo-build.err" "bound:$CHALLENGE_SOURCE_DEV:$CHALLENGE_SOURCE_INO:$CHALLENGE_BUILD_SOURCE" "${EXACT_ENV[@]}" "RUSTC=$RUSTC_RESOLVED" "CC=$CC_RESOLVED" "CXX=$HOST_COMPILER_RESOLVED" "AR=$AR_RESOLVED" "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$CC_RESOLVED" "CARGO_ENCODED_RUSTFLAGS=$RUST_PATH_REMAP" "${CARGO_BUILD_COMMAND[@]}" || die "fresh private Rust runtime build failed"
verify_private_build_inputs after-cargo
PRIVATE_BIN="$W/cargo-target/release"
FLT=$(pick_executable "$PRIVATE_BIN/pingpong_filter")
BUILD=
EVAL=
if [ "$QUALIFY_ONLY" -eq 0 ]; then
  BUILD=$(pick_executable "$PRIVATE_BIN/build_circuit")
  EVAL=$(pick_executable "$PRIVATE_BIN/eval_circuit")
fi
GPU_BUILD_COMMAND=("$CORE_BASH" --noprofile --norc gpu_filter/build.sh)
"$CORE_PYTHON" -I -c "$TOOL_IDENTITY_CODE" verify "$NVCC_COMMAND" "$NVCC_RESOLVED" "$NVCC_TOOL_SHA256" || die "nvcc toolchain identity drifted before private build"
run_tracked "$W/gpu-build.out" "$W/gpu-build.err" "bound:$PREFILTER_SOURCE_DEV:$PREFILTER_SOURCE_INO:$PREFILTER_BUILD_SOURCE" "${EXACT_ENV[@]}" "ARCH=sm_89" "OUT=$W/bin/pingpong_gpu" "HOST_COMPILER=$HOST_COMPILER_RESOLVED" "NVCC_BIN=$NVCC_RESOLVED" "${GPU_BUILD_COMMAND[@]}" || die "BLOCKED_LOCAL_NVCC: fresh private GPU runtime build failed"
verify_private_build_inputs after-gpu
[ ! -s "$W/gpu-build.out" ] || ! LC_ALL=C grep -Eiq 'warning|unsupported' "$W/gpu-build.out" || die "fresh private GPU build reported a warning/unsupported boundary"
[ ! -s "$W/gpu-build.err" ] || ! LC_ALL=C grep -Eiq 'warning|unsupported' "$W/gpu-build.err" || die "fresh private GPU build reported a warning/unsupported boundary"
verify_tool_identity rustup "$RUSTUP_COMMAND" "$RUSTUP_RESOLVED" "$RUSTUP_TOOL_SHA256" during
verify_tool_identity cargo "$CARGO_COMMAND" "$CARGO_RESOLVED" "$CARGO_TOOL_SHA256" during
verify_tool_identity rustc "$RUSTC_COMMAND" "$RUSTC_RESOLVED" "$RUSTC_TOOL_SHA256" during
verify_tool_identity nvcc "$NVCC_COMMAND" "$NVCC_RESOLVED" "$NVCC_TOOL_SHA256" during
verify_tool_identity cuobjdump "$CUOBJDUMP_COMMAND" "$CUOBJDUMP_RESOLVED" "$CUOBJDUMP_TOOL_SHA256" during
verify_tool_identity host-compiler "$HOST_COMPILER_COMMAND" "$HOST_COMPILER_RESOLVED" "$HOST_COMPILER_TOOL_SHA256" during
verify_tool_identity cc "$CC_COMMAND" "$CC_RESOLVED" "$CC_TOOL_SHA256" during
verify_tool_identity ar "$AR_COMMAND" "$AR_RESOLVED" "$AR_TOOL_SHA256" during
verify_tool_identity ld "$LD_COMMAND" "$LD_RESOLVED" "$LD_TOOL_SHA256" during
verify_tool_identity helper-bash "$CORE_BASH" "$HELPER_BASH_RESOLVED" "$HELPER_BASH_SHA256" during
verify_tool_identity helper-env "$CORE_ENV" "$HELPER_ENV_RESOLVED" "$HELPER_ENV_SHA256" during
verify_tool_identity helper-python3 "$CORE_PYTHON" "$HELPER_PYTHON_RESOLVED" "$HELPER_PYTHON_SHA256" during
verify_tool_identity helper-git "$CORE_GIT" "$HELPER_GIT_RESOLVED" "$HELPER_GIT_SHA256" during
verify_source_snapshots
[ ! -s "$W/cargo-config.pre" ] || die "Cargo config preflight output is noncanonical"
[ ! -s "$W/cargo-config-live.pre" ] || die "live Cargo config preflight output is noncanonical"
if ! "$CORE_PYTHON" -I -c "$CARGO_CONFIG_CODE" "$CHALLENGE_BUILD_SOURCE" "$CARGO_HOME_BOUND" > "$W/cargo-config.post"; then
  die "Cargo config appeared during private build: $(head -1 "$W/cargo-config.post")"
fi
if ! "$CORE_PYTHON" -I -c "$CARGO_CONFIG_CODE" "$REPO" "$CARGO_HOME_BOUND" > "$W/cargo-config-live.post"; then
  die "Cargo config appeared in the live challenge ancestor chain during private build: $(head -1 "$W/cargo-config-live.post")"
fi
[ -z "$(git_exact -C "$SCRIPT_DIR" status --porcelain --untracked-files=all)" ] || die "prefilter worktree drifted during private build"
GPU=$(pick_executable "$W/bin/pingpong_gpu")
run_tracked "$W/gpu-sass.out" "$W/gpu-sass.err" - "${EXACT_ENV[@]}" "$CUOBJDUMP_RESOLVED" --list-elf "$GPU" || die "BLOCKED_LOCAL_NVCC: failed to inspect private GPU SASS architecture"
[ -s "$W/gpu-sass.out" ] && [ ! -s "$W/gpu-sass.err" ] || die "private GPU SASS inspection output is noncanonical"
"$CORE_PYTHON" -I -c '
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="strict").read()
architectures = set(re.findall(r"sm_([0-9]{2})", text))
if architectures != {"89"}: raise SystemExit(2)
' "$W/gpu-sass.out" || die "private GPU binary is not bound exclusively to sm_89 SASS"
FLT_SHA256=$(hash_file "$FLT")
BUILD_SHA256=
EVAL_SHA256=
if [ "$QUALIFY_ONLY" -eq 0 ]; then
  BUILD_SHA256=$(hash_file "$BUILD")
  EVAL_SHA256=$(hash_file "$EVAL")
fi
GPU_SHA256=$(hash_file "$GPU")
CARGO_BUILD_STDOUT_SHA256=$(hash_file "$W/cargo-build.out")
CARGO_BUILD_STDERR_SHA256=$(hash_file "$W/cargo-build.err")
GPU_BUILD_STDOUT_SHA256=$(hash_file "$W/gpu-build.out")
GPU_BUILD_STDERR_SHA256=$(hash_file "$W/gpu-build.err")
GPU_SASS_SHA256=$(hash_file "$W/gpu-sass.out")

if [ "$QUALIFY_ONLY" -eq 1 ] && [ "$P4_TEST_ONLY_SEAM" = disabled ]; then
  for required in P3_SPENT_USD P3_TEARDOWN_RESERVE_USD P3_DEADLINE_EPOCH P3_ESTIMATED_SECONDS P3_TEARDOWN_RESERVE_SECONDS P3_LIVE_NEGATIVE_CONTROL_LOG P3_ORIGINAL_CUSTODY_MANIFEST P3_CUSTODY_MANIFEST; do
    eval "required_value=\${$required}"
    [ -n "$required_value" ] || die "future P3 descriptor runner requires all custody, budget, and deadline arguments"
  done
  for custody_path in "$P3_LIVE_NEGATIVE_CONTROL_LOG" "$P3_ORIGINAL_CUSTODY_MANIFEST" "$P3_CUSTODY_MANIFEST"; do
    case "$custody_path" in /*) ;; *) die "P3 custody paths must be absolute" ;; esac
    [ -f "$custody_path" ] && [ ! -L "$custody_path" ] || die "P3 custody path must name a regular non-symlink file"
  done
  P3_FD_RUNNER="$SCRIPT_DIR/tools/q1263_fd_runner.py"
  [ -f "$P3_FD_RUNNER" ] && [ ! -L "$P3_FD_RUNNER" ] || die "Q1263 descriptor runner entry is unavailable"
  mkdir "$W/p3-output"
  chmod 700 "$W/p3-output"
  RECEIPT_ID_READY="$W/p3-output/receipt.identity"
  RECEIPT_AUTH_OUTPUT="$W/p3-runner.out"
  RECEIPT_AUTH_REQUIRED=1
  [ "$RECEIPT_AUTH_MEMFD_FD" = 196 ] || die "HARD_NACK_P3: clean-launch authenticated-output memfd is unavailable"
  "$CORE_PYTHON" -I -c "$P3_AUTH_MEMFD_CODE" \
    preflight "$RECEIPT_AUTH_MEMFD_FD" || die "HARD_NACK_P3: authenticated-output memfd preflight failed"
  P3_VISIBILITY_ARGS=()
  if [ -n "${CUDA_VISIBLE_DEVICES-}" ]; then P3_VISIBILITY_ARGS+=(--cuda-visible-devices "$CUDA_VISIBLE_DEVICES"); fi
  if [ -n "${NVIDIA_VISIBLE_DEVICES-}" ]; then P3_VISIBILITY_ARGS+=(--nvidia-visible-devices "$NVIDIA_VISIBLE_DEVICES"); fi
  if [ -n "${CUDA_DEVICE_ORDER-}" ]; then P3_VISIBILITY_ARGS+=(--cuda-device-order "$CUDA_DEVICE_ORDER"); fi
  p3_runner_rc=0
  run_tracked_auth_memfd "$W/p3-runner.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$P3_RUNNER_BOOTSTRAP_CODE" \
    "$P3_FD_RUNNER" "$P3_FD_RUNNER_SHA256" p3 \
    --cpu-binary "$FLT" --cpu-sha256 "$FLT_SHA256" \
    --gpu-binary "$GPU" --gpu-sha256 "$GPU_SHA256" \
    --cuobjdump "$CUOBJDUMP_RESOLVED" --cuobjdump-sha256 "$CUOBJDUMP_TOOL_SHA256" \
    --ops "$OPS_SNAPSHOT" --checkpoint "$CHECKPOINT_SNAPSHOT" \
    --control-nonces "$NONCES_32" --p3-nonces "$NONCES_256" \
    --control-parity "$PARITY_32" --control-manifest "$MANIFEST_32" \
    --live-negative-control-log "$P3_LIVE_NEGATIVE_CONTROL_LOG" \
    --original-custody-manifest "$P3_ORIGINAL_CUSTODY_MANIFEST" \
    --custody-manifest "$P3_CUSTODY_MANIFEST" \
    --install-marker "$REPO/.pingpong-filter-installing" \
    --output-dir "$W/p3-output" --receipt "$RECEIPT" \
    --provider-instance "$PROVIDER:$INSTANCE" --machine-id "$HOST_MACHINE_ID_PATH" \
    --path "$BOUND_PATH" --home "$PRIVATE_HOME" --jobs 12 \
    --spent-usd "$P3_SPENT_USD" --projected-usd "$SPEND_CAP_USD" \
    --teardown-reserve-usd "$P3_TEARDOWN_RESERVE_USD" --daily-cap-usd 500 \
    --deadline-epoch "$P3_DEADLINE_EPOCH" --estimated-seconds "$P3_ESTIMATED_SECONDS" \
    --teardown-reserve-seconds "$P3_TEARDOWN_RESERVE_SECONDS" \
    "${P3_VISIBILITY_ARGS[@]}" || p3_runner_rc=$?
  if [ "$p3_runner_rc" -ne 0 ]; then
    capture_receipt_auth_output || true
    die "HARD_NACK_P3: descriptor runner did not qualify the exact P3 population"
  fi
  capture_receipt_auth_output || die "HARD_NACK_P3: descriptor runner authenticated output pipe was empty or malformed"
  (umask 077; set -o noclobber; printf '%s\n' "$RECEIPT_AUTH_LINE" > "$RECEIPT_AUTH_OUTPUT") || die "HARD_NACK_P3: descriptor runner output log could not be published create-new"
  [ ! -s "$W/p3-runner.err" ] || die "Q1263 descriptor runner emitted unexpected diagnostics"
  P3_BOUND_RECEIPT_ID=$("$CORE_PYTHON" -I -c "$P3_RECEIPT_BIND_CODE" \
    "$RECEIPT_AUTH_LINE" "$RECEIPT" "$RECEIPT_ID_READY") || die "Q1263 descriptor runner terminal receipt or identity marker is malformed or drifted"
  RECEIPT_ID=$P3_BOUND_RECEIPT_ID
  RECEIPT_PUBLISHED=1
  P3_BOUNDARY_RECEIPT_ID=$("$CORE_PYTHON" -I -c "$P3_RECEIPT_BIND_CODE" \
    "$RECEIPT_AUTH_LINE" "$RECEIPT" "$RECEIPT_ID_READY") || die "Q1263 descriptor runner terminal receipt drifted at adoption boundary"
  [ "$P3_BOUNDARY_RECEIPT_ID" = "$RECEIPT_ID" ] || die "Q1263 descriptor runner receipt identity changed at adoption boundary"
  printf '%s\n' 'guard: future P3 routed solely through sealed q1263_fd_runner.py custody'
  printf 'receipt: %s\n' "$RECEIPT"
  exit 0
fi

if [ "$QUALIFY_ONLY" -eq 0 ]; then
  verify_ledger_lock
  verify_progress_lock
  MANAGED_RESULTS_SNAPSHOTTED=1
  "$CORE_PYTHON" -I -c "$STATE_CODE" snapshot results.tsv "$LEDGER" "$W/ledger.bin" "$W/ledger.json" required "$LEDGER_ANCHOR" || die "failed to snapshot evaluator results.tsv"
  verify_ledger_lock
  MANAGED_SCORE_SNAPSHOTTED=1
  "$CORE_PYTHON" -I -c "$STATE_CODE" snapshot score.json "$SCORE" "$W/score.bin" "$W/score.json" optional "$SCORE_ANCHOR" || die "failed to snapshot evaluator score.json"
  verify_ledger_lock
fi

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
"$CORE_PYTHON" -I -c "$EXPECTED_CODE" "$NONCES_32" "$PARITY_32" "$W/cpu32.sealed" || die "sealed 32-row fixture is internally inconsistent"

validate_rows() {
  "$CORE_PYTHON" -I -c '
import sys
expected = [int(line) for line in open(sys.argv[1], encoding="ascii").read().splitlines()]
if len(expected) != len(set(expected)): raise SystemExit(2)
expected_set = set(expected)
actual = {}
for number, raw in enumerate(open(sys.argv[2], "rb"), 1):
    try: line = raw.decode("ascii")
    except UnicodeDecodeError: raise SystemExit(2)
    fields = line.rstrip("\n").split(" ")
    if len(fields) != 2 or any(not item.isdecimal() for item in fields) or raw != f"{int(fields[0])} {int(fields[1])}\n".encode(): raise SystemExit(2)
    nonce, count = map(int, fields)
    if nonce not in expected_set or nonce in actual: raise SystemExit(2)
    actual[nonce] = count
if set(actual) != expected_set: raise SystemExit(2)
with open(sys.argv[3], "x", encoding="ascii", newline="\n") as output:
    for nonce in sorted(expected): output.write(f"{nonce} {actual[nonce]}\n")
' "$1" "$2" "$3"
}

run_tracked "$W/cpu-inspect.out" "$W/cpu-inspect.err" - "${EXACT_ENV[@]}" "$FLT" --install-marker "$REPO/.pingpong-filter-installing" --ops-bin "$OPS_SNAPSHOT" --inspect-checkpoint "$CHECKPOINT_SNAPSHOT" || die "CPU checkpoint inspection failed"
[ ! -s "$W/cpu-inspect.err" ] && [ "$(grep -Fxc 'checkpoint=ok' "$W/cpu-inspect.out" || true)" = 1 ] || die "CPU checkpoint inspection output is noncanonical"
run_tracked "$W/cpu-selftest.out" "$W/cpu-selftest.err" - "${EXACT_ENV[@]}" "$FLT" --install-marker "$REPO/.pingpong-filter-installing" --ops-bin "$OPS_SNAPSHOT" --selftest || die "CPU selftest failed"
[ ! -s "$W/cpu-selftest.out" ] || die "CPU selftest emitted unexpected stdout"
if [ ! -s "$W/cpu-selftest.err" ] || ! grep -Eq 'OK$' "$W/cpu-selftest.err"; then
  die "CPU selftest omitted its success diagnostics"
fi
if grep -Fq 'MISMATCH' "$W/cpu-selftest.err"; then die "CPU selftest reported a mismatch"; fi
run_tracked "$W/cpu32.raw" "$W/cpu32.err" - "${EXACT_ENV[@]}" "$FLT" --install-marker "$REPO/.pingpong-filter-installing" --ops-bin "$OPS_SNAPSHOT" --nonces "$NONCES_32" --jobs 12 || die "sealed CPU 32-row recheck failed"
[ ! -s "$W/cpu32.err" ] || die "sealed CPU 32-row recheck emitted stderr"
validate_rows "$NONCES_32" "$W/cpu32.raw" "$W/cpu32.actual" || die "sealed CPU 32-row output is malformed"
cmp -s "$W/cpu32.sealed" "$W/cpu32.actual" || die "sealed CPU 32-row counts drifted"

run_tracked "$W/gpu-inspect.out" "$W/gpu-inspect.err" - "${EXACT_ENV[@]}" "$GPU" --inspect-checkpoint "$CHECKPOINT_SNAPSHOT" || die "GPU checkpoint inspection failed"
[ ! -s "$W/gpu-inspect.err" ] && [ "$(grep -Fxc 'checkpoint=ok' "$W/gpu-inspect.out" || true)" = 1 ] || die "GPU checkpoint inspection output is noncanonical"
run_tracked "$W/gpu-selftest.out" "$W/gpu-selftest.err" - "${EXACT_ENV[@]}" "$GPU" --checkpoint "$CHECKPOINT_SNAPSHOT" --selftest --verbose || die "GPU checkpoint-bound selftest failed"
[ ! -s "$W/gpu-selftest.out" ] || die "GPU checkpoint-bound selftest emitted unexpected stdout"
"$CORE_PYTHON" -I -c '
import json, re, sys
lines = open(sys.argv[1], encoding="utf-8", errors="strict").read().splitlines()
devices = []
uuids = []
for line in lines:
    match = re.fullmatch(r"device ([0-9]+): (.+), ([1-9][0-9]*) SMs, sm_([0-9]{2})", line)
    if match: devices.append(match.groups())
    uuid_match = re.fullmatch(r"device UUID: (GPU-[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})", line)
    if uuid_match: uuids.append(uuid_match.group(1).lower().replace("gpu-", "GPU-", 1))
if len(devices) != 1 or len(uuids) != 1: raise SystemExit(2)
index, name, sms, architecture = devices[0]
if index != "0" or name != "NVIDIA GeForce RTX 4090" or sms != "128" or architecture != "89": raise SystemExit(2)
if lines.count("gx OK") != 1 or lines.count("gy OK") != 1 or any("MISMATCH" in line for line in lines): raise SystemExit(2)
with open(sys.argv[2], "x", encoding="ascii", newline="\n") as output:
    json.dump({"index": int(index), "name": name, "sms": int(sms), "architecture": "sm_89", "gpu_uuid": uuids[0]}, output, sort_keys=True, indent=2, allow_nan=False)
    output.write("\n")
' "$W/gpu-selftest.err" "$W/gpu-device.json" || die "GPU selftest did not prove one RTX 4090/sm_89 device with gx/gy success"
CURRENT_GPU_UUID=$("$CORE_PYTHON" -I -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="ascii"))["gpu_uuid"])' "$W/gpu-device.json")
if [ "$QUALIFY_ONLY" -eq 0 ] && [ "$CURRENT_GPU_UUID" = "$P3_GPU_UUID" ]; then
  die "P4 physical GPU UUID matches the P3 qualification host"
fi
"$CORE_PYTHON" -I -c '
import json, sys
host = json.load(open(sys.argv[1], encoding="ascii"))
device = json.load(open(sys.argv[2], encoding="ascii"))
if type(host) is not dict or set(host) != {"method", "machine_id_sha256", "hostname_sha256", "fingerprint_sha256"}: raise SystemExit(2)
document = dict(host)
document["gpu_uuid"] = device["gpu_uuid"]
with open(sys.argv[3], "x", encoding="ascii", newline="\n") as output:
    json.dump(document, output, sort_keys=True, indent=2, allow_nan=False); output.write("\n")
' "$W/host-identity.json" "$W/gpu-device.json" "$W/physical-host.json" || die "failed to bind physical GPU/host identity"
if [ "$QUALIFY_ONLY" -eq 0 ]; then
  PRODUCER_RUNTIME_CODE='
import hashlib, json, os, re, sys
(workspace, output_name, filter_sha, build_sha, eval_sha, gpu_sha,
 challenge_manifest_sha, prefilter_manifest_sha, cargo_stdout_sha, cargo_stderr_sha,
 gpu_stdout_sha, gpu_stderr_sha, gpu_sass_sha, physical_name, eval_overlay_name, eval_overlay_identity_sha) = sys.argv[1:]
def is_sha(value): return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
if any(not is_sha(value) for value in (filter_sha, build_sha, eval_sha, gpu_sha, challenge_manifest_sha, prefilter_manifest_sha, cargo_stdout_sha, cargo_stderr_sha, gpu_stdout_sha, gpu_stderr_sha, gpu_sass_sha, eval_overlay_identity_sha)): raise SystemExit(2)
def one_line(name):
    data = open(os.path.join(workspace, name), "rb").read()
    if not data.endswith(b"\n") or data.count(b"\n") != 1 or len(data) > 16384: raise SystemExit(2)
    return data[:-1].decode("utf-8", errors="strict")
def version(name):
    data = open(os.path.join(workspace, name), "rb").read()
    if not data or len(data) > 4096 or b"\0" in data: raise SystemExit(2)
    return data.decode("utf-8", errors="strict").strip()
tools = {}
for output_name_key, file_key in (("rustup", "rustup"), ("cargo", "cargo"), ("rustc", "rustc"), ("nvcc", "nvcc"), ("cuobjdump", "cuobjdump"), ("host_compiler", "host-compiler"), ("cc", "cc"), ("ar", "ar"), ("ld", "ld")):
    logical = one_line(file_key + ".logical")
    resolved = one_line(file_key + ".resolved")
    digest = one_line(file_key + ".sha256")
    if not os.path.isabs(logical) or not os.path.isabs(resolved) or not is_sha(digest): raise SystemExit(2)
    tools[output_name_key] = {"logical_path": logical, "resolved_path": resolved, "sha256": digest, "version": version(file_key + "-version.out")}
physical = json.load(open(physical_name, encoding="ascii"))
if type(physical) is not dict or set(physical) != {"method", "gpu_uuid", "machine_id_sha256", "hostname_sha256", "fingerprint_sha256"}: raise SystemExit(2)
eval_overlay_data = open(eval_overlay_name, "rb").read()
if hashlib.sha256(eval_overlay_data).hexdigest() != eval_overlay_identity_sha: raise SystemExit(2)
try: eval_overlay = json.loads(eval_overlay_data.decode("ascii"))
except (UnicodeDecodeError, json.JSONDecodeError): raise SystemExit(2)
if eval_overlay_data != (json.dumps(eval_overlay, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii"): raise SystemExit(2)
eval_overlay = dict(eval_overlay)
eval_overlay["identity_sha256"] = eval_overlay_identity_sha
document = {
    "schema": "pingpong-p4-producer-runtime-v1",
    "binaries": {
        "pingpong_filter_sha256": filter_sha, "build_circuit_sha256": build_sha,
        "eval_circuit_sha256": eval_sha, "pingpong_gpu_sha256": gpu_sha,
    },
    "source_snapshots": {
        "challenge_manifest_sha256": challenge_manifest_sha,
        "prefilter_manifest_sha256": prefilter_manifest_sha,
    },
    "eval_runtime_overlay": eval_overlay,
    "build_evidence": {
        "cargo_stdout_sha256": cargo_stdout_sha, "cargo_stderr_sha256": cargo_stderr_sha,
        "cuda_stdout_sha256": gpu_stdout_sha, "cuda_stderr_sha256": gpu_stderr_sha,
        "cuda_sass_sha256": gpu_sass_sha,
    },
    "toolchains": tools,
    "physical_host": physical,
}
with open(output_name, "x", encoding="ascii", newline="\n") as output:
    json.dump(document, output, sort_keys=True, indent=2, allow_nan=False); output.write("\n")
'
  "$CORE_PYTHON" -I -c "$PRODUCER_RUNTIME_CODE" "$W" "$W/producer-runtime.json" "$FLT_SHA256" "$BUILD_SHA256" "$EVAL_SHA256" "$GPU_SHA256" \
    "$CHALLENGE_SOURCE_MANIFEST_SHA256" "$PREFILTER_SOURCE_MANIFEST_SHA256" "$CARGO_BUILD_STDOUT_SHA256" "$CARGO_BUILD_STDERR_SHA256" \
    "$GPU_BUILD_STDOUT_SHA256" "$GPU_BUILD_STDERR_SHA256" "$GPU_SASS_SHA256" "$W/physical-host.json" "$W/eval-runtime-overlay.json" "$EVAL_RUNTIME_OVERLAY_IDENTITY_SHA256" || die "failed to bind producer runtime provenance"
fi
: > "$W/gpu32.raw"
gpu_row=0
while read -r nonce _; do
  gpu_row=$((gpu_row + 1))
  run_tracked "$W/gpu32.$gpu_row.out" "$W/gpu32.$gpu_row.err" - "${EXACT_ENV[@]}" "$GPU" --checkpoint "$CHECKPOINT_SNAPSHOT" --from "$nonce" --to "$nonce" || die "GPU exact 32-row canary failed at nonce $nonce"
  [ ! -s "$W/gpu32.$gpu_row.err" ] || die "GPU exact 32-row canary emitted stderr at nonce $nonce"
  while IFS= read -r gpu_line; do printf '%s\n' "$gpu_line" >> "$W/gpu32.raw"; done < "$W/gpu32.$gpu_row.out"
done < "$W/cpu32.sealed"
validate_rows "$NONCES_32" "$W/gpu32.raw" "$W/gpu32.actual" || die "GPU exact 32-row canary output is malformed"
cmp -s "$W/cpu32.sealed" "$W/gpu32.actual" || die "GPU/CPU parity failed on the sealed 32-row population"
printf '%s\n' 'guard: CPU sealed fixture == GPU on the exact 32-row population'

run_tracked "$W/cpu256.raw" "$W/cpu256.err" - "${EXACT_ENV[@]}" "$FLT" --install-marker "$REPO/.pingpong-filter-installing" --ops-bin "$OPS_SNAPSHOT" --nonces "$NONCES_256" --jobs 12 || die "CPU exact P3 256-row population failed"
[ ! -s "$W/cpu256.err" ] || die "CPU exact P3 256-row population emitted stderr"
validate_rows "$NONCES_256" "$W/cpu256.raw" "$W/cpu256.actual" || die "CPU exact P3 256-row output is malformed"
GPU_POPULATION_CODE='
import os, subprocess, sys
gpu, checkpoint, population_name, output_name = sys.argv[1:]
raw_nonces = open(population_name, encoding="ascii").read().splitlines()
if len(raw_nonces) != 256 or len(set(raw_nonces)) != 256: raise SystemExit(2)
with open(output_name, "x", encoding="ascii", newline="\n") as output:
    for raw_nonce in raw_nonces:
        if not raw_nonce.isdecimal() or str(int(raw_nonce)) != raw_nonce: raise SystemExit(2)
        nonce = int(raw_nonce)
        if nonce >= 1 << 48: raise SystemExit(2)
        completed = subprocess.run(
            [gpu, "--checkpoint", checkpoint, "--from", raw_nonce, "--to", raw_nonce],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if completed.returncode != 0 or completed.stderr:
            os.write(2, completed.stderr[:65536])
            raise SystemExit(2)
        output.write(completed.stdout.decode("ascii", errors="strict"))
'
run_tracked "$W/gpu256-helper.out" "$W/gpu256-helper.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$GPU_POPULATION_CODE" "$GPU" "$CHECKPOINT_SNAPSHOT" "$NONCES_256" "$W/gpu256.raw" || die "GPU exact P3 256-row population failed"
[ ! -s "$W/gpu256-helper.out" ] && [ ! -s "$W/gpu256-helper.err" ] || die "GPU exact P3 256-row population emitted unexpected diagnostics"
validate_rows "$NONCES_256" "$W/gpu256.raw" "$W/gpu256.actual" || die "GPU exact P3 256-row output is malformed"
CPU256_SHA256=$(hash_file "$W/cpu256.actual")
GPU256_SHA256=$(hash_file "$W/gpu256.actual")
[ "$CPU256_SHA256" = "$GPU256_SHA256" ] || die "GPU/CPU parity failed on the exact P3 256-row population"
if [ "$QUALIFY_ONLY" -eq 0 ]; then
  [ "$CPU256_SHA256" = "$P3_CPU_ROWS_SHA256" ] && [ "$GPU256_SHA256" = "$P3_GPU_ROWS_SHA256" ] || die "fresh P4 256-row parity does not match the verified P3 qualification receipt"
fi
printf '%s\n' 'guard: CPU == GPU on the exact P3 256-row population'

if [ "$QUALIFY_ONLY" -eq 0 ]; then
PROGRESS_RESUME_CODE='
import hashlib, json, os, re, stat, sys

(progress, lock_identity, state_name, survivors_name, instances_name, source_commit, source_tree,
 source_parent_commit, source_parent_tree, candidate_nonce, authority_namespace, ops_name, checkpoint_name,
 prefilter_commit, prefilter_tree, ops_sha, checkpoint_sha, p3_sha, p3_instance,
 p3_gpu_uuid, p3_machine_sha, p3_host_fingerprint,
 cpu_sha, gpu_sha, spend_cap, start_text, count_text, chunk_max_text) = sys.argv[1:]
start = int(start_text)
count = int(count_text)
chunk_max = int(chunk_max_text)
end_exclusive = start + count

def exact_keys(value, keys):
    if type(value) is not dict or set(value) != set(keys): raise SystemExit(2)
def is_int(value): return type(value) is int
def is_sha(value): return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
def fsync_dir(path):
    descriptor = os.open(path, os.O_RDONLY)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)
def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError("duplicate JSON key")
        result[key] = value
    return result
def reject_constant(_): raise ValueError("nonfinite JSON")
def canonical_payload(document):
    return (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
def load_regular(path, maximum=16 * 1024 * 1024):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1 or before.st_size <= 0 or before.st_size > maximum: raise SystemExit(2)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
    finally: os.close(descriptor)
    data = b"".join(chunks)
    after = os.lstat(path)
    if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_size) != (opened.st_dev, opened.st_ino, 1, 0o600, len(data)): raise SystemExit(2)
    try:
        document = json.loads(data.decode("ascii"), object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError): raise SystemExit(2)
    if type(document) is not dict or data != canonical_payload(document): raise SystemExit(2)
    return document, hashlib.sha256(data).hexdigest()
def write_all(descriptor, payload):
    remaining = memoryview(payload)
    while remaining:
        written = os.write(descriptor, remaining)
        if written <= 0: raise SystemExit(2)
        remaining = remaining[written:]
def write_new(path, payload, mode=0o600):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        write_all(descriptor, payload)
        os.fsync(descriptor)
    finally: os.close(descriptor)
    fsync_dir(os.path.dirname(path))
def read_initialization_file(path, expected_links, maximum):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600 or before.st_uid != os.getuid() or before.st_nlink not in expected_links or before.st_size < 0 or before.st_size > maximum: raise SystemExit(2)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
    finally: os.close(descriptor)
    data = b"".join(chunks)
    after = os.lstat(path)
    if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_uid, after.st_size) != (opened.st_dev, opened.st_ino, opened.st_nlink, 0o600, opened.st_uid, len(data)): raise SystemExit(2)
    return data, after

progress_info = os.lstat(progress)
if not stat.S_ISDIR(progress_info.st_mode) or stat.S_IMODE(progress_info.st_mode) != 0o700 or progress_info.st_uid != os.getuid(): raise SystemExit(2)
manifest_name = os.path.join(progress, "manifest.json")
chunks_dir = os.path.join(progress, "chunks")
acks_dir = os.path.join(progress, "acks")
bundles_dir = os.path.join(progress, "bundles")
postrun_dir = os.path.join(progress, "postrun")
expected_manifest = {
    "schema": "pingpong-p4-progress-manifest-v2",
    "protocol_domain": "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-v1",
    "source_commit": source_commit,
    "source_tree": source_tree,
    "source_parent_commit": source_parent_commit,
    "source_parent_tree": source_parent_tree,
    "candidate_nonce": int(candidate_nonce),
    "authority_namespace": authority_namespace,
    "prefilter_commit": prefilter_commit,
    "prefilter_tree": prefilter_tree,
    "ops_name": ops_name,
    "ops_sha256": ops_sha,
    "checkpoint_name": checkpoint_name,
    "checkpoint_sha256": checkpoint_sha,
    "geometry": {"rounds_div": 694, "rounds_mul": 693, "qubits": 1263},
    "qualification": {
        "p3_receipt_sha256": p3_sha, "p3_instance": p3_instance,
        "p3_gpu_uuid": p3_gpu_uuid, "p3_machine_id_sha256": p3_machine_sha,
        "p3_host_fingerprint_sha256": p3_host_fingerprint,
    },
    "cpu_binary_sha256": cpu_sha,
    "gpu_binary_sha256": gpu_sha,
    "range": {"from": start, "count": count, "to_exclusive": end_exclusive, "to_inclusive": end_exclusive - 1},
    "chunking": {
        "max_count": chunk_max,
        "chunks": [
            {
                "index": index, "from": cursor, "count": min(chunk_max, end_exclusive - cursor),
                "to_exclusive": min(cursor + chunk_max, end_exclusive),
                "to_inclusive": min(cursor + chunk_max, end_exclusive) - 1,
            }
            for index, cursor in enumerate(range(start, end_exclusive, chunk_max))
        ],
    },
    "authorized_spend_cap_usd": spend_cap,
    "sampling": {"domain": "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-postrun-v1", "count": 64},
    "ack_required_before_next_chunk": True,
    "screen_is_validator": False,
    "submit": "CLOSED",
    "no_submit_ack": "yes",
}
lock_name = os.path.join(progress, ".controller.lock")
lock_info = os.lstat(lock_name)
if not stat.S_ISREG(lock_info.st_mode) or stat.S_IMODE(lock_info.st_mode) != 0o600 or lock_info.st_uid != os.getuid() or lock_info.st_nlink != 1 or f"{lock_info.st_dev}:{lock_info.st_ino}" != lock_identity: raise SystemExit(2)
manifest_payload = canonical_payload(expected_manifest)
manifest_payload_sha = hashlib.sha256(manifest_payload).hexdigest()
initializing_name = os.path.join(progress, ".initializing-v1")
manifest_stage_name = os.path.join(progress, ".manifest.json.initializing")
entries = set(os.listdir(progress))
if not os.path.lexists(manifest_name) and entries == {".controller.lock"}:
    descriptor = os.open(initializing_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)
    fsync_dir(progress)
    entries.add(".initializing-v1")
if ".initializing-v1" in entries:
    marker_data, _ = read_initialization_file(initializing_name, {1}, 0)
    if marker_data: raise SystemExit(2)
    allowed = {".controller.lock", ".initializing-v1", ".manifest.json.initializing", "manifest.json", "chunks", "acks", "bundles", "postrun"}
    if not entries <= allowed: raise SystemExit(2)
    for directory in (chunks_dir, acks_dir, bundles_dir, postrun_dir):
        if os.path.lexists(directory):
            info = os.lstat(directory)
            if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid() or os.listdir(directory): raise SystemExit(2)
        else:
            os.mkdir(directory, 0o700)
            fsync_dir(progress)
    if os.path.lexists(manifest_stage_name):
        stage_data, stage_info = read_initialization_file(manifest_stage_name, {1, 2}, len(manifest_payload))
        if os.path.lexists(manifest_name):
            final_data, final_info = read_initialization_file(manifest_name, {2}, len(manifest_payload))
            if (stage_info.st_dev, stage_info.st_ino) != (final_info.st_dev, final_info.st_ino) or stage_data != manifest_payload or final_data != manifest_payload: raise SystemExit(2)
        else:
            if stage_info.st_nlink != 1 or not manifest_payload.startswith(stage_data): raise SystemExit(2)
        os.unlink(manifest_stage_name)
        fsync_dir(progress)
    if os.path.lexists(manifest_name):
        _, recovered_manifest_sha = load_regular(manifest_name)
        if recovered_manifest_sha != manifest_payload_sha: raise SystemExit(2)
    else:
        descriptor = os.open(manifest_stage_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            write_all(descriptor, manifest_payload)
            os.fsync(descriptor)
            stage_info = os.fstat(descriptor)
        finally: os.close(descriptor)
        os.link(manifest_stage_name, manifest_name)
        fsync_dir(progress)
        final_data, final_info = read_initialization_file(manifest_name, {2}, len(manifest_payload))
        if (stage_info.st_dev, stage_info.st_ino) != (final_info.st_dev, final_info.st_ino) or final_data != manifest_payload: raise SystemExit(2)
        os.unlink(manifest_stage_name)
        fsync_dir(progress)
    os.unlink(initializing_name)
    fsync_dir(progress)
if set(os.listdir(progress)) != {".controller.lock", "manifest.json", "chunks", "acks", "bundles", "postrun"}: raise SystemExit(2)
for directory in (chunks_dir, acks_dir, bundles_dir, postrun_dir):
    info = os.lstat(directory)
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid(): raise SystemExit(2)
manifest, manifest_sha = load_regular(manifest_name)
if manifest_sha != manifest_payload_sha: raise SystemExit(2)
chunk_plan = expected_manifest["chunking"]["chunks"]

chunk_names = sorted(os.listdir(chunks_dir))
if any(re.fullmatch(r"[0-9]{12}\.json", name) is None for name in chunk_names): raise SystemExit(2)
if chunk_names != [f"{index:012d}.json" for index in range(len(chunk_names))]: raise SystemExit(2)
if len(chunk_names) > len(chunk_plan): raise SystemExit(2)
ack_names = set(os.listdir(acks_dir))
if any(re.fullmatch(r"[0-9]{12}\.ack\.json", name) is None for name in ack_names): raise SystemExit(2)
if any(re.fullmatch(r"[0-9]+\.tar", name) is None for name in os.listdir(bundles_dir)): raise SystemExit(2)
if any(name != "postrun-parity.tar" for name in os.listdir(postrun_dir)): raise SystemExit(2)

cursor = start
previous_sha = None
all_survivors = []
instances = []
pending = None
pending_ack_visible = False
for index, filename in enumerate(chunk_names):
    document, receipt_sha = load_regular(os.path.join(chunks_dir, filename))
    exact_keys(document, {
        "schema", "terminal", "protocol", "manifest_sha256", "index", "half_open_range",
        "row_count", "row_count_sha256", "screen_stdout_sha256", "screen_stderr_sha256",
        "survivor_count", "survivors", "previous_receipt_sha256", "provider", "instance",
        "physical_host", "started_utc", "finished_utc", "elapsed_ns", "screen_is_validator", "submit", "no_submit_ack",
    })
    expected_fixed = {
        "schema": "pingpong-p4-chunk-receipt-v1", "terminal": "P4_CHUNK_SCREEN_COMPLETE",
        "protocol": "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-v1", "manifest_sha256": manifest_sha,
        "screen_is_validator": False, "submit": "CLOSED", "no_submit_ack": "yes",
    }
    if any(document.get(key) != value or type(document.get(key)) is not type(value) for key, value in expected_fixed.items()): raise SystemExit(2)
    if not is_int(document["index"]) or document["index"] != index: raise SystemExit(2)
    bounds = document["half_open_range"]
    exact_keys(bounds, {"from", "to_exclusive"})
    plan = chunk_plan[index]
    if not is_int(bounds["from"]) or not is_int(bounds["to_exclusive"]) or bounds["from"] != cursor or bounds != {"from": plan["from"], "to_exclusive": plan["to_exclusive"]}: raise SystemExit(2)
    rows = bounds["to_exclusive"] - bounds["from"]
    if rows <= 0 or rows > chunk_max or rows != plan["count"] or bounds["to_exclusive"] > end_exclusive or not is_int(document["row_count"]) or document["row_count"] != rows: raise SystemExit(2)
    if document["previous_receipt_sha256"] != previous_sha: raise SystemExit(2)
    for key in ("row_count_sha256", "screen_stdout_sha256", "screen_stderr_sha256"):
        if not is_sha(document[key]): raise SystemExit(2)
    if document["row_count_sha256"] != document["screen_stdout_sha256"]: raise SystemExit(2)
    survivors = document["survivors"]
    if type(survivors) is not list or any(not is_int(nonce) for nonce in survivors) or survivors != sorted(set(survivors)) or any(nonce < bounds["from"] or nonce >= bounds["to_exclusive"] for nonce in survivors): raise SystemExit(2)
    if not is_int(document["survivor_count"]) or document["survivor_count"] != len(survivors): raise SystemExit(2)
    for key in ("provider", "instance"):
        if type(document[key]) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", document[key]) is None: raise SystemExit(2)
    if document["instance"] == p3_instance: raise SystemExit(2)
    physical = document["physical_host"]
    exact_keys(physical, {"method", "gpu_uuid", "machine_id_sha256", "hostname_sha256", "fingerprint_sha256"})
    if physical["method"] != "q1263-linux-machine-id-hostname-sha256-v1" or type(physical["gpu_uuid"]) is not str or re.fullmatch(r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", physical["gpu_uuid"]) is None: raise SystemExit(2)
    if any(not is_sha(physical[key]) for key in ("machine_id_sha256", "hostname_sha256", "fingerprint_sha256")): raise SystemExit(2)
    if physical["gpu_uuid"] == p3_gpu_uuid or physical["machine_id_sha256"] == p3_machine_sha or physical["fingerprint_sha256"] == p3_host_fingerprint: raise SystemExit(2)
    for key in ("started_utc", "finished_utc"):
        if type(document[key]) is not str or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", document[key]) is None: raise SystemExit(2)
    if not is_int(document["elapsed_ns"]) or document["elapsed_ns"] < 0: raise SystemExit(2)
    ack_filename = f"{index:012d}.ack.json"
    if ack_filename in ack_names:
        ack_path = os.path.join(acks_dir, ack_filename)
        ack_info = os.lstat(ack_path)
        if not stat.S_ISREG(ack_info.st_mode) or stat.S_IMODE(ack_info.st_mode) != 0o600 or ack_info.st_size <= 0 or ack_info.st_size > 1024 * 1024: raise SystemExit(2)
        if ack_info.st_nlink == 2:
            if index != len(chunk_names) - 1: raise SystemExit(2)
            pending = (index, receipt_sha)
            pending_ack_visible = True
        elif ack_info.st_nlink == 1:
            ack, _ = load_regular(ack_path, 1024 * 1024)
            exact_keys(ack, {"schema", "manifest_sha256", "chunk_index", "chunk_receipt_sha256", "decision", "retrieval", "controller", "submit"})
            if ack.get("schema") != "pingpong-p4-controller-ack-v1" or ack.get("manifest_sha256") != manifest_sha or not is_int(ack.get("chunk_index")) or ack.get("chunk_index") != index or ack.get("chunk_receipt_sha256") != receipt_sha or ack.get("decision") != "CONTINUE" or ack.get("retrieval") != "RETRIEVED_AND_VERIFIED" or type(ack.get("controller")) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", ack["controller"]) is None or ack.get("submit") != "CLOSED": raise SystemExit(2)
        else: raise SystemExit(2)
    else:
        if index != len(chunk_names) - 1: raise SystemExit(2)
        pending = (index, receipt_sha)
    cursor = bounds["to_exclusive"]
    previous_sha = receipt_sha
    all_survivors.extend(survivors)
    instances.append({"index": index, "provider": document["provider"], "instance": document["instance"], "physical_host": physical, "receipt_sha256": receipt_sha})
expected_acks = {f"{index:012d}.ack.json" for index in range(len(chunk_names)) if pending is None or index != pending[0] or pending_ack_visible}
if ack_names != expected_acks: raise SystemExit(2)
if len(all_survivors) != len(set(all_survivors)): raise SystemExit(2)
state = {
    "status": "PENDING_ACK" if pending is not None else "READY",
    "next_index": len(chunk_names), "cursor": cursor,
    "previous_receipt_sha256": previous_sha, "manifest_sha256": manifest_sha,
    "pending_index": None if pending is None else pending[0],
    "pending_receipt_sha256": None if pending is None else pending[1],
    "completed_chunk_count": len(chunk_names),
}
write_new(state_name, canonical_payload(state))
with open(survivors_name, "x", encoding="ascii", newline="\n") as output:
    for nonce in sorted(all_survivors): output.write(f"{nonce}\n")
with open(instances_name, "x", encoding="ascii", newline="\n") as output:
    json.dump(instances, output, sort_keys=True, indent=2, allow_nan=False)
    output.write("\n")
'

SCREEN_VALIDATOR='
import sys
start, count = int(sys.argv[1]), int(sys.argv[2])
raw_name, counts_name, survivors_name = sys.argv[3:6]
expected = start
seen = 0
with open(counts_name, "x", encoding="ascii", newline="\n") as counts, open(survivors_name, "x", encoding="ascii", newline="\n") as survivors:
    for raw in open(raw_name, "rb"):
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
CHUNK_RECEIPT_CODE='
import datetime, hashlib, json, os, re, signal, stat, sys, tempfile

def interrupted(*_): raise SystemExit(143)
for signal_number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM): signal.signal(signal_number, interrupted)

(progress, state_name, index_text, start_text, count_text, provider, instance, p3_instance,
 p3_gpu_uuid, p3_machine_sha, p3_host_fingerprint, physical_name,
 manifest_sha, previous_sha_text, raw_name, stderr_name, survivors_name, started_ns_text, finished_ns_text) = sys.argv[1:]
index = int(index_text)
start = int(start_text)
count = int(count_text)
started_ns = int(started_ns_text)
finished_ns = int(finished_ns_text)
previous_sha = None if previous_sha_text == "-" else previous_sha_text
if re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", provider) is None or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", instance) is None or instance == p3_instance: raise SystemExit(2)
if count <= 0 or finished_ns < started_ns or re.fullmatch(r"[0-9a-f]{64}", manifest_sha) is None or (previous_sha is not None and re.fullmatch(r"[0-9a-f]{64}", previous_sha) is None): raise SystemExit(2)
physical_data = open(physical_name, "rb").read()
try: physical = json.loads(physical_data.decode("ascii"))
except (UnicodeDecodeError, json.JSONDecodeError): raise SystemExit(2)
if physical_data != (json.dumps(physical, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii") or type(physical) is not dict or set(physical) != {"method", "gpu_uuid", "machine_id_sha256", "hostname_sha256", "fingerprint_sha256"}: raise SystemExit(2)
if physical["method"] != "q1263-linux-machine-id-hostname-sha256-v1" or re.fullmatch(r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", physical["gpu_uuid"]) is None or any(re.fullmatch(r"[0-9a-f]{64}", physical[key]) is None for key in ("machine_id_sha256", "hostname_sha256", "fingerprint_sha256")): raise SystemExit(2)
if physical["gpu_uuid"] == p3_gpu_uuid or physical["machine_id_sha256"] == p3_machine_sha or physical["fingerprint_sha256"] == p3_host_fingerprint: raise SystemExit(2)
def hash_regular(path):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode): raise SystemExit(2)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            digest.update(chunk)
    finally: os.close(descriptor)
    after = os.lstat(path)
    if (after.st_dev, after.st_ino, after.st_size) != (opened.st_dev, opened.st_ino, opened.st_size): raise SystemExit(2)
    return digest.hexdigest()
survivors = [int(line) for line in open(survivors_name, encoding="ascii").read().splitlines()]
if survivors != sorted(set(survivors)) or any(nonce < start or nonce >= start + count for nonce in survivors): raise SystemExit(2)
raw_sha = hash_regular(raw_name)
stderr_sha = hash_regular(stderr_name)
document = {
    "schema": "pingpong-p4-chunk-receipt-v1", "terminal": "P4_CHUNK_SCREEN_COMPLETE",
    "protocol": "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-v1", "manifest_sha256": manifest_sha, "index": index,
    "half_open_range": {"from": start, "to_exclusive": start + count}, "row_count": count,
    "row_count_sha256": raw_sha, "screen_stdout_sha256": raw_sha, "screen_stderr_sha256": stderr_sha,
    "survivor_count": len(survivors), "survivors": survivors,
    "previous_receipt_sha256": previous_sha, "provider": provider, "instance": instance, "physical_host": physical,
    "started_utc": datetime.datetime.fromtimestamp(started_ns // 1_000_000_000, datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    "finished_utc": datetime.datetime.fromtimestamp(finished_ns // 1_000_000_000, datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    "elapsed_ns": finished_ns - started_ns, "screen_is_validator": False, "submit": "CLOSED", "no_submit_ack": "yes",
}
payload = (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
chunks_dir = os.path.join(progress, "chunks")
path = os.path.join(chunks_dir, f"{index:012d}.json")
descriptor, stage = tempfile.mkstemp(prefix=f".{index:012d}.", suffix=".tmp", dir=chunks_dir)
stage_identity = None
published = False
try:
    os.fchmod(descriptor, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        descriptor = -1
        output.write(payload)
        output.flush()
        os.fsync(output.fileno())
        info = os.fstat(output.fileno())
        stage_identity = (info.st_dev, info.st_ino)
    os.link(stage, path)
    published = True
    directory = os.open(chunks_dir, os.O_RDONLY)
    try: os.fsync(directory)
    finally: os.close(directory)
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != stage_identity: raise SystemExit(2)
    os.unlink(stage)
    stage = None
    directory = os.open(chunks_dir, os.O_RDONLY)
    try: os.fsync(directory)
    finally: os.close(directory)
    receipt_sha = hashlib.sha256(payload).hexdigest()
    state = {"path": path, "sha256": receipt_sha, "index": index}
    state_payload = (json.dumps(state, sort_keys=True, indent=2) + "\n").encode("ascii")
    out = os.open(state_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(out, state_payload)
        os.fsync(out)
    finally: os.close(out)
except BaseException:
    if published:
        try:
            final_info = os.lstat(path)
            if stage_identity is not None and (final_info.st_dev, final_info.st_ino) == stage_identity:
                os.unlink(path)
                directory = os.open(chunks_dir, os.O_RDONLY)
                try: os.fsync(directory)
                finally: os.close(directory)
        except FileNotFoundError: pass
    raise
finally:
    if descriptor >= 0: os.close(descriptor)
    if stage is not None:
        try: os.unlink(stage)
        except FileNotFoundError: pass
'

ACK_WAIT_CODE='
import json, os, re, stat, sys, time
progress, manifest_sha, index_text, receipt_sha, timeout_text = sys.argv[1:]
index = int(index_text)
deadline = time.monotonic() + int(timeout_text)
path = os.path.join(progress, "acks", f"{index:012d}.ack.json")
def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError("duplicate")
        result[key] = value
    return result
while True:
    try: before = os.lstat(path)
    except FileNotFoundError:
        if time.monotonic() >= deadline: raise SystemExit(3)
        time.sleep(0.1)
        continue
    if not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size <= 0 or before.st_size > 1024 * 1024: raise SystemExit(2)
    if before.st_nlink == 1: break
    if before.st_nlink < 1 or time.monotonic() >= deadline: raise SystemExit(2)
    time.sleep(0.05)
descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    opened = os.fstat(descriptor)
    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
    data = os.read(descriptor, 1024 * 1024 + 1)
finally: os.close(descriptor)
after = os.lstat(path)
if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_size) != (opened.st_dev, opened.st_ino, 1, 0o600, len(data)): raise SystemExit(2)
try: document = json.loads(data.decode("ascii"), object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))
except (UnicodeDecodeError, ValueError, json.JSONDecodeError): raise SystemExit(2)
canonical = (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
if data != canonical or type(document) is not dict or set(document) != {"schema", "manifest_sha256", "chunk_index", "chunk_receipt_sha256", "decision", "retrieval", "controller", "submit"}: raise SystemExit(2)
if document.get("schema") != "pingpong-p4-controller-ack-v1" or document.get("manifest_sha256") != manifest_sha or type(document.get("chunk_index")) is not int or document.get("chunk_index") != index or document.get("chunk_receipt_sha256") != receipt_sha or document.get("decision") != "CONTINUE" or document.get("retrieval") != "RETRIEVED_AND_VERIFIED" or type(document.get("controller")) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", document["controller"]) is None or document.get("submit") != "CLOSED": raise SystemExit(2)
'

verify_progress_lock

progress_serial=0
resume_progress() {
  verify_progress_lock
  progress_serial=$((progress_serial + 1))
  PROGRESS_STATE="$W/progress-state.$progress_serial.json"
  PROGRESS_SURVIVORS="$W/progress-survivors.$progress_serial.txt"
  PROGRESS_INSTANCES="$W/progress-instances.$progress_serial.json"
  run_tracked "$W/progress-resume.$progress_serial.out" "$W/progress-resume.$progress_serial.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$PROGRESS_RESUME_CODE" \
    "$PROGRESS_DIR" "$PROGRESS_LOCK_ID" "$PROGRESS_STATE" "$PROGRESS_SURVIVORS" "$PROGRESS_INSTANCES" \
    "$SOURCE_COMMIT" "$SOURCE_TREE" "$SOURCE_PARENT_COMMIT" "$SOURCE_PARENT_TREE" "$CANDIDATE_NONCE" "$AUTHORITY_NAMESPACE" "$OPS_NAME" "$CHECKPOINT_NAME" \
    "$PREFILTER_COMMIT" "$PREFILTER_TREE" "$OPS_SHA256" "$CHECKPOINT_SHA256" \
    "$P3_RECEIPT_SHA256" "$P3_INSTANCE" "$P3_GPU_UUID" "$P3_MACHINE_ID_SHA256" "$P3_HOST_FINGERPRINT_SHA256" \
    "$FLT_SHA256" "$GPU_SHA256" "$SPEND_CAP_USD" "$FROM" "$CNT" "$P4_CHUNK_MAX" || die "P4 durable progress chain is corrupt or noncanonical"
  [ ! -s "$W/progress-resume.$progress_serial.out" ] && [ ! -s "$W/progress-resume.$progress_serial.err" ] || die "P4 progress verification emitted unexpected diagnostics"
  verify_progress_lock
  progress_values=$("$CORE_PYTHON" -I -c '
import json, sys
d = json.load(open(sys.argv[1], encoding="ascii"))
def value(name):
    item = d[name]
    return "-" if item is None else str(item)
print(*(value(name) for name in ("status", "next_index", "cursor", "previous_receipt_sha256", "manifest_sha256", "pending_index", "pending_receipt_sha256", "completed_chunk_count")))
' "$PROGRESS_STATE") || die "P4 progress state output is noncanonical"
  read -r PROGRESS_STATUS PROGRESS_INDEX PROGRESS_CURSOR PROGRESS_PREVIOUS PROGRESS_MANIFEST_SHA PROGRESS_PENDING_INDEX PROGRESS_PENDING_SHA PROGRESS_CHUNK_COUNT <<< "$progress_values"
}

wait_for_chunk_ack() {
  ack_index=$1
  ack_sha=$2
  verify_progress_lock
  if ! run_tracked "$W/ack-$ack_index.out" "$W/ack-$ack_index.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$ACK_WAIT_CODE" "$PROGRESS_DIR" "$PROGRESS_MANIFEST_SHA" "$ack_index" "$ack_sha" "$P4_ACK_TIMEOUT_SECONDS"; then
    die "P4 controller acknowledgement was lost or noncanonical for chunk $ack_index; resume only after its exact receipt is acknowledged"
  fi
  [ ! -s "$W/ack-$ack_index.out" ] && [ ! -s "$W/ack-$ack_index.err" ] || die "P4 controller acknowledgement emitted unexpected diagnostics"
  verify_progress_lock
}

SCREEN_START=$(date +%s)
resume_progress
if [ "$PROGRESS_STATUS" = PENDING_ACK ]; then
  wait_for_chunk_ack "$PROGRESS_PENDING_INDEX" "$PROGRESS_PENDING_SHA"
  resume_progress
fi
[ "$PROGRESS_STATUS" = READY ] || die "P4 durable progress did not reach a resumable state"
while [ "$PROGRESS_CURSOR" -lt "$((FROM + CNT))" ]; do
  chunk_remaining=$((FROM + CNT - PROGRESS_CURSOR))
  chunk_count=$P4_CHUNK_MAX
  if [ "$chunk_remaining" -lt "$chunk_count" ]; then chunk_count=$chunk_remaining; fi
  chunk_to=$((PROGRESS_CURSOR + chunk_count - 1))
  screen_chunk_index=$PROGRESS_INDEX
  screen_chunk_from=$PROGRESS_CURSOR
  screen_chunk_previous=$PROGRESS_PREVIOUS
  chunk_prefix="$W/chunk.$screen_chunk_index"
  chunk_started_ns=$("$CORE_PYTHON" -I -c 'import time; print(time.time_ns())')
  run_tracked "$chunk_prefix.raw" "$chunk_prefix.err" - "${EXACT_ENV[@]}" "$GPU" --checkpoint "$CHECKPOINT_SNAPSHOT" --from "$PROGRESS_CURSOR" --to "$chunk_to" --screen --batch 524288 --window 512 || die "GPU screen failed for P4 chunk $PROGRESS_INDEX"
  [ ! -s "$chunk_prefix.err" ] || die "GPU screen emitted stderr for P4 chunk $PROGRESS_INDEX"
  run_tracked "$chunk_prefix.validation.out" "$chunk_prefix.validation.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$SCREEN_VALIDATOR" "$PROGRESS_CURSOR" "$chunk_count" "$chunk_prefix.raw" "$chunk_prefix.counts" "$chunk_prefix.survivors" || die "GPU screen emitted a malformed/inexact P4 chunk $PROGRESS_INDEX"
  [ ! -s "$chunk_prefix.validation.out" ] && [ ! -s "$chunk_prefix.validation.err" ] || die "GPU screen validator emitted unexpected diagnostics for chunk $PROGRESS_INDEX"
  chunk_finished_ns=$("$CORE_PYTHON" -I -c 'import time; print(time.time_ns())')
  resume_progress
  [ "$PROGRESS_STATUS" = READY ] && [ "$PROGRESS_INDEX" = "$screen_chunk_index" ] && [ "$PROGRESS_CURSOR" = "$screen_chunk_from" ] && [ "$PROGRESS_PREVIOUS" = "$screen_chunk_previous" ] || die "P4 progress chain drifted while screening chunk $screen_chunk_index"
  verify_host_identity
  verify_progress_lock
  run_tracked "$chunk_prefix.publish.out" "$chunk_prefix.publish.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$CHUNK_RECEIPT_CODE" \
    "$PROGRESS_DIR" "$chunk_prefix.published.json" "$screen_chunk_index" "$screen_chunk_from" "$chunk_count" "$PROVIDER" "$INSTANCE" "$P3_INSTANCE" \
    "$P3_GPU_UUID" "$P3_MACHINE_ID_SHA256" "$P3_HOST_FINGERPRINT_SHA256" "$W/physical-host.json" \
    "$PROGRESS_MANIFEST_SHA" "$screen_chunk_previous" "$chunk_prefix.counts" "$chunk_prefix.err" "$chunk_prefix.survivors" "$chunk_started_ns" "$chunk_finished_ns" || die "failed to atomically publish P4 chunk receipt $screen_chunk_index"
  [ ! -s "$chunk_prefix.publish.out" ] && [ ! -s "$chunk_prefix.publish.err" ] || die "P4 chunk publication emitted unexpected diagnostics"
  verify_progress_lock
  chunk_receipt_sha=$("$CORE_PYTHON" -I -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="ascii"))["sha256"])' "$chunk_prefix.published.json") || die "P4 chunk receipt identity is noncanonical"
  wait_for_chunk_ack "$screen_chunk_index" "$chunk_receipt_sha"
  resume_progress
  [ "$PROGRESS_STATUS" = READY ] || die "P4 durable progress did not verify after acknowledged chunk $screen_chunk_index"
done
[ "$PROGRESS_CURSOR" = "$((FROM + CNT))" ] || die "P4 progress ended at a noncanonical cursor"
cp -p "$PROGRESS_SURVIVORS" "$W/survivors.txt"
cp -p "$PROGRESS_INSTANCES" "$W/chunk-instances.json"
PROGRESS_FINAL_RECEIPT_SHA=$PROGRESS_PREVIOUS
PROGRESS_MANIFEST_SHA256=$PROGRESS_MANIFEST_SHA
PROGRESS_FINAL_STATE_SHA256=$(hash_file "$PROGRESS_STATE")
PROGRESS_FINAL_SURVIVORS_SHA256=$(hash_file "$PROGRESS_SURVIVORS")
PROGRESS_FINAL_INSTANCES_SHA256=$(hash_file "$PROGRESS_INSTANCES")
SCREEN_FINISH=$(date +%s)
NS=$(/usr/bin/wc -l < "$W/survivors.txt" | /usr/bin/tr -d '[:space:]')
printf 'screen: %s survivors / %s exact durable rows in %ss across %s acknowledged chunks\n' "$NS" "$CNT" "$((SCREEN_FINISH - SCREEN_START))" "$PROGRESS_CHUNK_COUNT"

P4_SAMPLE_EFFECTIVE=$P4_SAMPLE_SIZE
if [ "$P4_TEST_ONLY_SEAM" = synthetic-harness-v1 ] && [ "$CNT" -lt "$P4_SAMPLE_EFFECTIVE" ]; then P4_SAMPLE_EFFECTIVE=$CNT; fi
[ "$P4_SAMPLE_EFFECTIVE" -gt 0 ] && [ "$P4_SAMPLE_EFFECTIVE" -le "$CNT" ] || die "P4 post-run sample size is incompatible with the sealed range"
P4_SAMPLE_CODE='
import hashlib, os, sys
p3_sha, source_commit, source_tree, ops_sha, checkpoint_sha, start_text, count_text, sample_text, seed_name, nonces_name = sys.argv[1:]
start = int(start_text)
count = int(count_text)
sample_count = int(sample_text)
seed = (
    "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-postrun-v1\n"
    f"p3_receipt_sha256={p3_sha}\n"
    f"source_commit={source_commit}\n"
    f"source_tree={source_tree}\n"
    f"ops_sha256={ops_sha}\n"
    f"checkpoint_sha256={checkpoint_sha}\n"
    f"from={start}\n"
    f"count={count}\n"
).encode("ascii")
if sample_count <= 0 or sample_count > count: raise SystemExit(2)
cutoff = ((1 << 64) // count) * count
shake = hashlib.shake_256(seed)
accepted = set()
block = 0
while len(accepted) < sample_count:
    stream = shake.digest((block + 1) * 8)
    value = int.from_bytes(stream[block * 8:(block + 1) * 8], "big")
    block += 1
    if value >= cutoff: continue
    accepted.add(start + value % count)
    if block > 10_000_000: raise SystemExit(2)
with open(seed_name, "xb") as output:
    output.write(seed)
    output.flush()
    os.fsync(output.fileno())
with open(nonces_name, "x", encoding="ascii", newline="\n") as output:
    for nonce in sorted(accepted): output.write(f"{nonce}\n")
'
run_tracked "$W/postrun-sample-generate.out" "$W/postrun-sample-generate.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$P4_SAMPLE_CODE" \
  "$P3_RECEIPT_SHA256" "$SOURCE_COMMIT" "$SOURCE_TREE" "$OPS_SHA256" "$CHECKPOINT_SHA256" "$FROM" "$CNT" "$P4_SAMPLE_EFFECTIVE" "$W/postrun-seed.txt" "$W/postrun-nonces.txt" || die "P4 post-run sample derivation failed"
[ ! -s "$W/postrun-sample-generate.out" ] && [ ! -s "$W/postrun-sample-generate.err" ] || die "P4 post-run sample derivation emitted unexpected diagnostics"
run_tracked "$W/postrun-cpu.raw" "$W/postrun-cpu.err" - "${EXACT_ENV[@]}" "$FLT" --install-marker "$REPO/.pingpong-filter-installing" --ops-bin "$OPS_SNAPSHOT" --nonces "$W/postrun-nonces.txt" --jobs 12 || die "P4 post-run CPU sample failed"
[ ! -s "$W/postrun-cpu.err" ] || die "P4 post-run CPU sample emitted stderr"
validate_rows "$W/postrun-nonces.txt" "$W/postrun-cpu.raw" "$W/postrun-cpu.actual" || die "P4 post-run CPU sample output is malformed"
GPU_SAMPLE_CODE='
import os, subprocess, sys
gpu, checkpoint, population_name, output_name, expected_text = sys.argv[1:]
raw_nonces = open(population_name, encoding="ascii").read().splitlines()
if len(raw_nonces) != int(expected_text) or len(set(raw_nonces)) != len(raw_nonces): raise SystemExit(2)
with open(output_name, "x", encoding="ascii", newline="\n") as output:
    for raw_nonce in raw_nonces:
        if not raw_nonce.isdecimal() or str(int(raw_nonce)) != raw_nonce: raise SystemExit(2)
        completed = subprocess.run([gpu, "--checkpoint", checkpoint, "--from", raw_nonce, "--to", raw_nonce], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if completed.returncode != 0 or completed.stderr:
            os.write(2, completed.stderr[:65536])
            raise SystemExit(2)
        output.write(completed.stdout.decode("ascii", errors="strict"))
'
run_tracked "$W/postrun-gpu-helper.out" "$W/postrun-gpu-helper.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$GPU_SAMPLE_CODE" "$GPU" "$CHECKPOINT_SNAPSHOT" "$W/postrun-nonces.txt" "$W/postrun-gpu.raw" "$P4_SAMPLE_EFFECTIVE" || die "P4 post-run GPU sample failed"
[ ! -s "$W/postrun-gpu-helper.out" ] && [ ! -s "$W/postrun-gpu-helper.err" ] || die "P4 post-run GPU sample emitted unexpected diagnostics"
validate_rows "$W/postrun-nonces.txt" "$W/postrun-gpu.raw" "$W/postrun-gpu.actual" || die "P4 post-run GPU sample output is malformed"
cmp -s "$W/postrun-cpu.actual" "$W/postrun-gpu.actual" || die "P4 post-run exact CPU/GPU parity failed"
P4_SAMPLE_SEED_SHA256=$(hash_file "$W/postrun-seed.txt")
P4_SAMPLE_NONCES_SHA256=$(hash_file "$W/postrun-nonces.txt")
P4_SAMPLE_CPU_SHA256=$(hash_file "$W/postrun-cpu.actual")
P4_SAMPLE_GPU_SHA256=$(hash_file "$W/postrun-gpu.actual")
[ "$P4_SAMPLE_CPU_SHA256" = "$P4_SAMPLE_GPU_SHA256" ] || die "P4 post-run row identities disagree"
POSTRUN_EVIDENCE_CODE='
import hashlib, io, json, os, signal, stat, sys, tarfile, tempfile
def interrupted(*_): raise SystemExit(143)
for signal_number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM): signal.signal(signal_number, interrupted)
(progress, state_name, p3_sha, source_commit, source_tree, source_parent_commit, source_parent_tree,
 candidate_nonce, authority_namespace, ops_name, checkpoint_name, ops_sha, checkpoint_sha,
 start_text, count_text, sample_text, seed_name, nonces_name, cpu_name, gpu_name) = sys.argv[1:]
final_path = os.path.join(progress, "postrun", "postrun-parity.tar")
source_paths = {"cpu-rows.tsv": cpu_name, "gpu-rows.tsv": gpu_name, "nonces.txt": nonces_name, "seed-input.txt": seed_name}
def read_regular(path, sealed=False):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_size > 16 * 1024 * 1024: raise SystemExit(2)
    if sealed and (stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1 or before.st_size <= 0): raise SystemExit(2)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
        data = b""
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            data += chunk
    finally: os.close(descriptor)
    after = os.lstat(path)
    if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_size) != (opened.st_dev, opened.st_ino, opened.st_nlink, stat.S_IMODE(opened.st_mode), len(data)): raise SystemExit(2)
    if sealed and (opened.st_nlink != 1 or stat.S_IMODE(opened.st_mode) != 0o600): raise SystemExit(2)
    return data
contents = {name: read_regular(path) for name, path in source_paths.items()}
files = {name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in contents.items()}
manifest = {
    "schema": "pingpong-p4-postrun-parity-evidence-v2", "domain": "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-postrun-v1",
    "p3_receipt_sha256": p3_sha, "source_commit": source_commit, "source_tree": source_tree,
    "source_parent_commit": source_parent_commit, "source_parent_tree": source_parent_tree,
    "candidate_nonce": int(candidate_nonce), "authority_namespace": authority_namespace,
    "ops_name": ops_name, "ops_sha256": ops_sha,
    "checkpoint_name": checkpoint_name, "checkpoint_sha256": checkpoint_sha,
    "range": {"from": int(start_text), "count": int(count_text)}, "sample_count": int(sample_text),
    "files": files, "exact_cpu_gpu_match": files["cpu-rows.tsv"]["sha256"] == files["gpu-rows.tsv"]["sha256"],
    "is_validator": False, "submit": "CLOSED", "no_submit_ack": "yes",
}
if not manifest["exact_cpu_gpu_match"]: raise SystemExit(2)
canonical_manifest = (json.dumps(manifest, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
contents["manifest.json"] = canonical_manifest
def verify(path):
    archive_bytes = read_regular(path, sealed=True)
    archive_sha = hashlib.sha256(archive_bytes).hexdigest()
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as archive:
        members = archive.getmembers()
        if [member.name for member in members] != sorted(contents): raise SystemExit(2)
        for member in members:
            if not member.isfile() or member.mode != 0o400 or member.uid != 0 or member.gid != 0 or member.mtime != 0 or member.uname or member.gname: raise SystemExit(2)
            source = archive.extractfile(member)
            if source is None or source.read() != contents[member.name]: raise SystemExit(2)
    return archive_sha
if os.path.lexists(final_path):
    final_sha = verify(final_path)
else:
    directory_name = os.path.dirname(final_path)
    descriptor, stage = tempfile.mkstemp(prefix=".postrun-parity.", suffix=".tmp", dir=directory_name)
    os.close(descriptor)
    stage_identity = None
    published = False
    try:
        os.chmod(stage, 0o600)
        with tarfile.open(stage, "w", format=tarfile.GNU_FORMAT) as archive:
            for name in sorted(contents):
                data = contents[name]
                info = tarfile.TarInfo(name)
                info.size = len(data); info.mode = 0o400; info.uid = 0; info.gid = 0
                info.uname = ""; info.gname = ""; info.mtime = 0
                archive.addfile(info, io.BytesIO(data))
        descriptor = os.open(stage, os.O_RDONLY)
        try:
            os.fsync(descriptor)
            info = os.fstat(descriptor)
            stage_identity = (info.st_dev, info.st_ino)
        finally: os.close(descriptor)
        verify(stage)
        os.link(stage, final_path)
        published = True
        directory = os.open(directory_name, os.O_RDONLY)
        try: os.fsync(directory)
        finally: os.close(directory)
        info = os.lstat(final_path)
        if (info.st_dev, info.st_ino) != stage_identity: raise SystemExit(2)
        os.unlink(stage); stage = None
        directory = os.open(directory_name, os.O_RDONLY)
        try: os.fsync(directory)
        finally: os.close(directory)
        final_sha = verify(final_path)
    except BaseException:
        if published:
            try:
                info = os.lstat(final_path)
                if stage_identity is not None and (info.st_dev, info.st_ino) == stage_identity:
                    os.unlink(final_path)
                    directory = os.open(os.path.dirname(final_path), os.O_RDONLY)
                    try: os.fsync(directory)
                    finally: os.close(directory)
            except FileNotFoundError: pass
        raise
    finally:
        if stage is not None:
            try: os.unlink(stage)
            except FileNotFoundError: pass
state = {"path": final_path, "sha256": final_sha}
descriptor = os.open(state_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    payload = (json.dumps(state, sort_keys=True, indent=2) + "\n").encode("ascii")
    os.write(descriptor, payload); os.fsync(descriptor)
finally: os.close(descriptor)
'
verify_progress_lock
run_tracked "$W/postrun-evidence.out" "$W/postrun-evidence.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$POSTRUN_EVIDENCE_CODE" \
  "$PROGRESS_DIR" "$W/postrun-evidence.state.json" "$P3_RECEIPT_SHA256" "$SOURCE_COMMIT" "$SOURCE_TREE" "$SOURCE_PARENT_COMMIT" "$SOURCE_PARENT_TREE" "$CANDIDATE_NONCE" "$AUTHORITY_NAMESPACE" "$OPS_NAME" "$CHECKPOINT_NAME" "$OPS_SHA256" "$CHECKPOINT_SHA256" \
  "$FROM" "$CNT" "$P4_SAMPLE_EFFECTIVE" "$W/postrun-seed.txt" "$W/postrun-nonces.txt" "$W/postrun-cpu.actual" "$W/postrun-gpu.actual" || die "failed to publish immutable P4 post-run parity evidence"
[ ! -s "$W/postrun-evidence.out" ] && [ ! -s "$W/postrun-evidence.err" ] || die "P4 post-run evidence publication emitted unexpected diagnostics"
verify_progress_lock
read -r P4_POSTRUN_BUNDLE_PATH P4_POSTRUN_BUNDLE_SHA256 < <("$CORE_PYTHON" -I -c 'import json,sys; d=json.load(open(sys.argv[1],encoding="ascii")); print(d["path"], d["sha256"])' "$W/postrun-evidence.state.json") || die "P4 post-run evidence identity is noncanonical"
P4_POSTRUN_STATE_SHA256=$(hash_file "$W/postrun-evidence.state.json")
printf '%s\n' 'guard: CPU == GPU on the deterministic P4 post-run sample'

: > "$W/trusted.tsv"
if [ "$NS" -gt 0 ]; then
  run_tracked "$W/phase.raw" "$W/phase.err" - "${EXACT_ENV[@]}" "PF_PHASE=1" "$FLT" --install-marker "$REPO/.pingpong-filter-installing" --ops-bin "$OPS_SNAPSHOT" --nonces "$W/survivors.txt" --jobs 12 || die "phase-ranking pass failed"
  [ ! -s "$W/phase.err" ] || die "phase-ranking pass emitted stderr"
  run_tracked "$W/phase-validation.out" "$W/phase-validation.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c '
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
  [ ! -s "$W/phase-validation.out" ] && [ ! -s "$W/phase-validation.err" ] || die "phase-ranking validator emitted unexpected diagnostics"
  [ "$(/usr/bin/wc -l < "$W/order.txt" | /usr/bin/tr -d '[:space:]')" = "$NS" ] || die "phase ranking rejected a survivor"

  CANDIDATE_PARSE_CODE='
import re, sys
stdout_name, nonce_text, output_name = sys.argv[1:]
nonce = int(nonce_text)
lines = open(stdout_name, encoding="ascii").read().splitlines()
def unique(prefix):
    values = [line[len(prefix):] for line in lines if line.startswith(prefix)]
    if len(values) != 1: raise SystemExit(2)
    return values[0]
if lines.count("candidate_artifact=ok") != 1: raise SystemExit(2)
if unique("candidate_nonce=") != str(nonce): raise SystemExit(2)
size = unique("candidate_ops_size=")
digest = unique("candidate_ops_sha256=")
if re.fullmatch(r"[1-9][0-9]*", size) is None: raise SystemExit(2)
if re.fullmatch(r"[0-9a-f]{64}", digest) is None: raise SystemExit(2)
with open(output_name, "x", encoding="ascii", newline="\n") as output:
    output.write(f"{size} {digest}\n")
'

  EVAL_PARSE_CODE='
import os, re, sys
before_name, after_name, stdout_name, stderr_name, returncode, nonce_text, artifact_size, artifact_sha, output_name, ledger_row_name = sys.argv[1:]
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
    (qubits, r"1263"), (n_ops, r"12550038"), (correct, r"(?:OK|FAIL)"),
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
    output.write(f"{nonce}\t{classical}\t{phase}\t{ancilla}\t{avg_t}\t{correct}\t{artifact_size}\t{artifact_sha}\n")
with open(ledger_row_name, "xb") as output:
    output.write(appended)
    output.flush()
    os.fsync(output.fileno())
'

  BUNDLE_CODE='
import hashlib, io, json, os, re, signal, stat, struct, sys, tarfile, tempfile

def interrupted(*_): raise SystemExit(143)
for signal_number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM): signal.signal(signal_number, interrupted)

(mode, progress, nonce_text, source_commit, source_tree, prefilter_commit, prefilter_tree,
 p3_sha, p3_instance, p3_gpu_uuid, p3_machine_sha, p3_host_fingerprint,
 challenge_snapshot_sha, prefilter_snapshot_sha,
 progress_manifest_sha, chain_tail_sha, provider, instance, state_name, *source_names) = sys.argv[1:]
nonce = int(nonce_text)
if re.fullmatch(r"[0-9]+", nonce_text) is None or str(nonce) != nonce_text or nonce > (1 << 48) - 1: raise SystemExit(2)
bundle_dir = os.path.join(progress, "bundles")
bundle_path = os.path.join(bundle_dir, f"{nonce}.tar")
member_names = (
    "ops.bin", "build.stdout", "build.stderr", "candidate.stdout", "candidate.stderr",
    "evaluator.stdout", "evaluator.stderr", "ledger-row.tsv", "trusted-row.tsv",
    "producer-runtime.json",
)
def canonical(document): return (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
def safe_bytes(path, maximum=128 * 1024 * 1024, sealed=False):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_size > maximum: raise SystemExit(2)
    if sealed and (stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1 or before.st_size <= 0): raise SystemExit(2)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
    finally: os.close(descriptor)
    data = b"".join(chunks)
    after = os.lstat(path)
    if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_size) != (opened.st_dev, opened.st_ino, opened.st_nlink, stat.S_IMODE(opened.st_mode), len(data)): raise SystemExit(2)
    if sealed and (opened.st_nlink != 1 or stat.S_IMODE(opened.st_mode) != 0o600): raise SystemExit(2)
    return data
def parse_trusted(data):
    try: line = data.decode("ascii")
    except UnicodeDecodeError: raise SystemExit(2)
    if not line.endswith("\n") or line.count("\n") != 1: raise SystemExit(2)
    fields = line[:-1].split("\t")
    if len(fields) != 8: raise SystemExit(2)
    integer_values = []
    for field in fields[:4]:
        if re.fullmatch(r"[0-9]+", field) is None: raise SystemExit(2)
        value = int(field)
        if str(value) != field: raise SystemExit(2)
        integer_values.append(value)
    if integer_values[0] != nonce or integer_values[0] > (1 << 48) - 1: raise SystemExit(2)
    integer_part, separator, fractional_part = fields[4].partition(".")
    if separator != "." or re.fullmatch(r"[0-9]+", integer_part) is None or str(int(integer_part)) != integer_part or re.fullmatch(r"[0-9]{3}", fractional_part) is None: raise SystemExit(2)
    if fields[5] not in {"OK", "FAIL"}: raise SystemExit(2)
    if fields[5] != ("OK" if integer_values[1:4] == [0, 0, 0] else "FAIL"): raise SystemExit(2)
    if re.fullmatch(r"[1-9][0-9]*", fields[6]) is None or str(int(fields[6])) != fields[6] or not 1 <= int(fields[6]) <= 64 * 1024 * 1024: raise SystemExit(2)
    if re.fullmatch(r"[0-9a-f]{64}", fields[7]) is None: raise SystemExit(2)
    return fields, line
def parse_producer(data):
    try: producer = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError): raise SystemExit(2)
    if data != canonical(producer) or type(producer) is not dict or set(producer) != {"schema", "binaries", "source_snapshots", "build_evidence", "toolchains", "physical_host", "eval_runtime_overlay"}: raise SystemExit(2)
    if producer["schema"] != "pingpong-p4-producer-runtime-v1": raise SystemExit(2)
    is_sha = lambda value: type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
    binaries = producer["binaries"]
    if type(binaries) is not dict or set(binaries) != {"pingpong_filter_sha256", "build_circuit_sha256", "eval_circuit_sha256", "pingpong_gpu_sha256"} or any(not is_sha(value) for value in binaries.values()): raise SystemExit(2)
    snapshots = producer["source_snapshots"]
    if snapshots != {"challenge_manifest_sha256": challenge_snapshot_sha, "prefilter_manifest_sha256": prefilter_snapshot_sha}: raise SystemExit(2)
    overlay = producer["eval_runtime_overlay"]
    expected_overlay = {"schema": "pingpong-eval-runtime-overlay-v1", "method": "exact-literal-runtime-path-overlay-v1", "path": "src/bin/eval_circuit.rs", "original_sha256": "b35314bc47a5f8eecbf60459e6c76c9b43aa034eeb9b7ec3421655d74f9e890b", "transformed_sha256": "f9b8837c0e251b5531d3b0aa4838748fe64e16577f56ffffbf28412454917ebf", "helper_path": "src/bin/pingpong_eval_runtime.rs", "helper_sha256": "0f984c23d9a3fc8b154fcce8cf69d052f60560f2bf3b2092cd2b1649f4acc743", "arguments": {"results": "--results-path", "score": "--score-path"}, "evidence_classification": "wrapper_overlay_local_confirmation_only", "identity_sha256": "94ef3c4ca8a8a7f49569a15c85b0474d0a77108aa2fd80f04f801be67d97d1b7"}
    if overlay != expected_overlay or type(overlay) is not dict: raise SystemExit(2)
    evidence = producer["build_evidence"]
    if type(evidence) is not dict or set(evidence) != {"cargo_stdout_sha256", "cargo_stderr_sha256", "cuda_stdout_sha256", "cuda_stderr_sha256", "cuda_sass_sha256"} or any(not is_sha(value) for value in evidence.values()): raise SystemExit(2)
    tools = producer["toolchains"]
    if type(tools) is not dict or set(tools) != {"rustup", "cargo", "rustc", "nvcc", "cuobjdump", "host_compiler", "cc", "ar", "ld"}: raise SystemExit(2)
    for tool in tools.values():
        if type(tool) is not dict or set(tool) != {"logical_path", "resolved_path", "sha256", "version"} or not os.path.isabs(tool["logical_path"]) or not os.path.isabs(tool["resolved_path"]) or not is_sha(tool["sha256"]) or type(tool["version"]) is not str or not tool["version"] or len(tool["version"].encode()) > 4096: raise SystemExit(2)
    physical = producer["physical_host"]
    if type(physical) is not dict or set(physical) != {"method", "gpu_uuid", "machine_id_sha256", "hostname_sha256", "fingerprint_sha256"} or physical["method"] != "q1263-linux-machine-id-hostname-sha256-v1": raise SystemExit(2)
    if type(physical["gpu_uuid"]) is not str or re.fullmatch(r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", physical["gpu_uuid"]) is None or any(not is_sha(physical[key]) for key in ("machine_id_sha256", "hostname_sha256", "fingerprint_sha256")): raise SystemExit(2)
    if physical["gpu_uuid"] == p3_gpu_uuid or physical["machine_id_sha256"] == p3_machine_sha or physical["fingerprint_sha256"] == p3_host_fingerprint: raise SystemExit(2)
    return producer
def expected_manifest(files, trusted, producer, worker_provider, worker_instance):
    return {
        "schema": "pingpong-p4-survivor-bundle-v1",
        "terminal": "WRAPPER_OVERLAY_LOCAL_EVALUATOR_CONFIRMATION",
        "source_commit": source_commit, "source_tree": source_tree,
        "prefilter_commit": prefilter_commit, "prefilter_tree": prefilter_tree,
        "p3_receipt_sha256": p3_sha, "progress_manifest_sha256": progress_manifest_sha,
        "screen_chain_tail_sha256": chain_tail_sha, "provider": worker_provider, "instance": worker_instance,
        "nonce": nonce,
        "trusted_result": {
            "classical": int(trusted[1]), "phase": int(trusted[2]), "ancilla": int(trusted[3]),
            "avg_t": trusted[4], "status": trusted[5], "candidate_ops_size": int(trusted[6]),
            "candidate_ops_sha256": trusted[7],
        },
        "producer_runtime": producer,
        "files": files,
        "evidence_classification": "wrapper_overlay_local_evaluator_confirmation_only",
        "official_evaluator_replay_required": True,
        "is_validator": False, "submit": "CLOSED", "no_submit_ack": "yes",
    }
def verify_archive(path):
    bundle_bytes = safe_bytes(path, 256 * 1024 * 1024, sealed=True)
    bundle_sha = hashlib.sha256(bundle_bytes).hexdigest()
    with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:") as archive:
        members = archive.getmembers()
        expected_names = sorted((*member_names, "manifest.json"))
        if [member.name for member in members] != expected_names: raise SystemExit(2)
        contents = {}
        for member in members:
            if not member.isfile() or member.mode != 0o400 or member.uid != 0 or member.gid != 0 or member.mtime != 0 or member.uname or member.gname: raise SystemExit(2)
            source = archive.extractfile(member)
            if source is None: raise SystemExit(2)
            contents[member.name] = source.read()
            if len(contents[member.name]) != member.size: raise SystemExit(2)
    try: manifest = json.loads(contents["manifest.json"].decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError): raise SystemExit(2)
    if contents["manifest.json"] != canonical(manifest): raise SystemExit(2)
    trusted, trusted_line = parse_trusted(contents["trusted-row.tsv"])
    producer = parse_producer(contents["producer-runtime.json"])
    files = {name: {"size": len(contents[name]), "sha256": hashlib.sha256(contents[name]).hexdigest()} for name in member_names}
    worker_provider = manifest.get("provider")
    worker_instance = manifest.get("instance")
    if type(worker_provider) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", worker_provider) is None or type(worker_instance) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", worker_instance) is None or worker_instance == p3_instance: raise SystemExit(2)
    expected = expected_manifest(files, trusted, producer, worker_provider, worker_instance)
    if contents["manifest.json"] != canonical(expected): raise SystemExit(2)
    if files["ops.bin"] != {"size": int(trusted[6]), "sha256": trusted[7]}: raise SystemExit(2)
    if len(contents["ops.bin"]) < 16 or contents["ops.bin"][:8] != b"QECCOPSZ" or struct.unpack("<Q", contents["ops.bin"][8:16])[0] != 12550038: raise SystemExit(2)
    ledger = contents["ledger-row.tsv"]
    if not ledger.endswith(b"\n") or ledger.count(b"\n") != 1: raise SystemExit(2)
    try: ledger_fields = ledger[:-1].decode("ascii").split("\t")
    except UnicodeDecodeError: raise SystemExit(2)
    if len(ledger_fields) != 8: raise SystemExit(2)
    timestamp, commit, avg_t, avg_cliff, qubits, n_ops, correct, note = ledger_fields
    if re.fullmatch(r"[0-9]{1,20}", timestamp) is None or re.fullmatch(r"(?:[0-9a-f]{7,40}|nogit)", commit) is None or avg_t != trusted[4] or re.fullmatch(r"[0-9]+\.[0-9]{3}", avg_cliff) is None or qubits != "1263" or n_ops != "12550038" or correct != trusted[5]: raise SystemExit(2)
    prefix = f"pingpong-hunt-{nonce}"
    if (correct == "OK" and note != prefix) or (correct == "FAIL" and (not note.startswith(prefix + " | ") or len(note) <= len(prefix) + 3)): raise SystemExit(2)
    return bundle_sha, trusted_line
def write_state(bundle_sha, trusted_line):
    state = {"path": bundle_path, "sha256": bundle_sha, "trusted_line": trusted_line.rstrip("\n") + "\t" + bundle_path + "\t" + bundle_sha}
    descriptor = os.open(state_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        payload = canonical(state)
        os.write(descriptor, payload)
        os.fsync(descriptor)
    finally: os.close(descriptor)
if mode == "verify":
    if source_names: raise SystemExit(2)
    bundle_sha, trusted_line = verify_archive(bundle_path)
    write_state(bundle_sha, trusted_line)
elif mode == "publish":
    if len(source_names) != len(member_names) or os.path.lexists(bundle_path): raise SystemExit(2)
    if re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", provider) is None or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", instance) is None or instance == p3_instance: raise SystemExit(2)
    contents = {name: safe_bytes(path) for name, path in zip(member_names, source_names)}
    trusted, trusted_line = parse_trusted(contents["trusted-row.tsv"])
    producer = parse_producer(contents["producer-runtime.json"])
    files = {name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in contents.items()}
    if files["ops.bin"] != {"size": int(trusted[6]), "sha256": trusted[7]}: raise SystemExit(2)
    manifest = expected_manifest(files, trusted, producer, provider, instance)
    contents["manifest.json"] = canonical(manifest)
    descriptor, stage = tempfile.mkstemp(prefix=f".{nonce}.", suffix=".tmp", dir=bundle_dir)
    os.close(descriptor)
    stage_identity = None
    published = False
    try:
        os.chmod(stage, 0o600)
        with tarfile.open(stage, "w", format=tarfile.GNU_FORMAT) as archive:
            for name in sorted(contents):
                data = contents[name]
                info = tarfile.TarInfo(name)
                info.size = len(data); info.mode = 0o400; info.uid = 0; info.gid = 0
                info.uname = ""; info.gname = ""; info.mtime = 0
                archive.addfile(info, io.BytesIO(data))
        descriptor = os.open(stage, os.O_RDONLY)
        try:
            os.fsync(descriptor)
            info = os.fstat(descriptor)
            stage_identity = (info.st_dev, info.st_ino)
        finally: os.close(descriptor)
        staged_sha, staged_line = verify_archive(stage)
        os.link(stage, bundle_path)
        published = True
        directory = os.open(bundle_dir, os.O_RDONLY)
        try: os.fsync(directory)
        finally: os.close(directory)
        final_info = os.lstat(bundle_path)
        if (final_info.st_dev, final_info.st_ino) != stage_identity: raise SystemExit(2)
        os.unlink(stage)
        stage = None
        directory = os.open(bundle_dir, os.O_RDONLY)
        try: os.fsync(directory)
        finally: os.close(directory)
        final_sha, final_line = verify_archive(bundle_path)
        if (final_sha, final_line) != (staged_sha, staged_line): raise SystemExit(2)
        write_state(final_sha, final_line)
    except BaseException:
        if published:
            try:
                final_info = os.lstat(bundle_path)
                if stage_identity is not None and (final_info.st_dev, final_info.st_ino) == stage_identity:
                    os.unlink(bundle_path)
                    directory = os.open(bundle_dir, os.O_RDONLY)
                    try: os.fsync(directory)
                    finally: os.close(directory)
            except FileNotFoundError: pass
        raise
    finally:
        if stage is not None:
            try: os.unlink(stage)
            except FileNotFoundError: pass
else: raise SystemExit(2)
'

  mkdir "$W/confirms"
  while read -r nonce; do
    case "$nonce" in ''|*[!0-9]*) die "phase order contains a malformed nonce" ;; esac
    confirm_dir="$W/confirms/$nonce"
    mkdir "$confirm_dir"
    bundle_path="$PROGRESS_DIR/bundles/$nonce.tar"
    if [ -e "$bundle_path" ] || [ -L "$bundle_path" ]; then
      [ -f "$bundle_path" ] && [ ! -L "$bundle_path" ] || die "existing survivor bundle is nonregular for nonce $nonce"
      verify_progress_lock
      run_tracked "$confirm_dir/bundle-verify.out" "$confirm_dir/bundle-verify.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$BUNDLE_CODE" \
        verify "$PROGRESS_DIR" "$nonce" "$SOURCE_COMMIT" "$SOURCE_TREE" "$PREFILTER_COMMIT" "$PREFILTER_TREE" "$P3_RECEIPT_SHA256" "$P3_INSTANCE" "$P3_GPU_UUID" "$P3_MACHINE_ID_SHA256" "$P3_HOST_FINGERPRINT_SHA256" "$CHALLENGE_SOURCE_MANIFEST_SHA256" "$PREFILTER_SOURCE_MANIFEST_SHA256" \
        "$PROGRESS_MANIFEST_SHA256" "$PROGRESS_FINAL_RECEIPT_SHA" - - "$confirm_dir/bundle.state.json" || die "existing survivor bundle failed strict verification for nonce $nonce"
      [ ! -s "$confirm_dir/bundle-verify.out" ] && [ ! -s "$confirm_dir/bundle-verify.err" ] || die "survivor bundle verification emitted unexpected diagnostics for nonce $nonce"
      verify_progress_lock
      bundle_line=$("$CORE_PYTHON" -I -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="ascii"))["trusted_line"])' "$confirm_dir/bundle.state.json") || die "survivor bundle state is noncanonical for nonce $nonce"
      printf '%s\n' "$bundle_line" >> "$W/trusted.tsv"
      continue
    fi
    if run_tracked "$confirm_dir/build.out" "$confirm_dir/build.err" "$confirm_dir" "${EXACT_ENV[@]}" "SUB4_PINGPONG_TAIL_NONCE=$nonce" "$BUILD"; then build_rc=0; else build_rc=$?; fi
    if [ "$build_rc" -ne 0 ]; then
      die "trusted builder failed for nonce $nonce"
    fi
    [ ! -s "$confirm_dir/build.err" ] || die "trusted builder emitted stderr for nonce $nonce"
    [ "$(grep -Ec "^emitted ops[[:space:]]*:[[:space:]]*${OPS_COUNT}$" "$confirm_dir/build.out" || true)" = 1 ] || die "trusted builder omitted the exact operation count for nonce $nonce"
    [ "$(grep -Fxc '=== build_circuit OK ===' "$confirm_dir/build.out" || true)" = 1 ] || die "trusted builder omitted its success marker for nonce $nonce"
    [ -f "$confirm_dir/ops.bin" ] && [ ! -L "$confirm_dir/ops.bin" ] || die "rebuilt artifact is absent or nonregular for nonce $nonce"
    run_tracked "$confirm_dir/candidate.out" "$confirm_dir/candidate.err" - "${EXACT_ENV[@]}" "$FLT" --install-marker "$REPO/.pingpong-filter-installing" --ops-bin "$OPS_SNAPSHOT" --inspect-checkpoint "$CHECKPOINT_SNAPSHOT" --inspect-candidate-artifact "$confirm_dir/ops.bin" --candidate-nonce "$nonce" || die "rebuilt artifact authentication failed for nonce $nonce"
    [ ! -s "$confirm_dir/candidate.err" ] || die "rebuilt artifact authentication emitted stderr for nonce $nonce"
    "$CORE_PYTHON" -I -c "$CANDIDATE_PARSE_CODE" "$confirm_dir/candidate.out" "$nonce" "$confirm_dir/candidate.identity" || die "rebuilt artifact identity output was noncanonical for nonce $nonce"
    read -r candidate_size candidate_sha < "$confirm_dir/candidate.identity"
    check_size "$confirm_dir/ops.bin" "$candidate_size" "rebuilt nonce-$nonce artifact"
    check_hash "$confirm_dir/ops.bin" "$candidate_sha" "rebuilt nonce-$nonce artifact"
    verify_ledger_lock
    verify_managed_state || die "results.tsv/score.json drifted before trusted evaluator nonce $nonce"
    check_size "$confirm_dir/ops.bin" "$candidate_size" "pre-evaluator nonce-$nonce artifact"
    check_hash "$confirm_dir/ops.bin" "$candidate_sha" "pre-evaluator nonce-$nonce artifact"
    if run_tracked "$confirm_dir/eval.out" "$confirm_dir/eval.err" "$confirm_dir" "${EXACT_ENV[@]}" "SUB4_PINGPONG_TAIL_NONCE=$nonce" "$EVAL" --results-path "$LEDGER" --score-path "$SCORE" "--note=pingpong-hunt-$nonce"; then eval_rc=0; else eval_rc=$?; fi
    verify_ledger_lock_descriptor
    check_size "$confirm_dir/ops.bin" "$candidate_size" "post-evaluator nonce-$nonce artifact"
    check_hash "$confirm_dir/ops.bin" "$candidate_sha" "post-evaluator nonce-$nonce artifact"
    cp -p "$LEDGER" "$confirm_dir/ledger.post"
    restore_managed_state repair || die "failed to restore results.tsv/score.json after trusted evaluator nonce $nonce"
    verify_managed_state || die "restored results.tsv/score.json state failed verification after nonce $nonce"
    run_tracked "$confirm_dir/eval-parse.out" "$confirm_dir/eval-parse.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$EVAL_PARSE_CODE" "$W/ledger.bin" "$confirm_dir/ledger.post" "$confirm_dir/eval.out" "$confirm_dir/eval.err" "$eval_rc" "$nonce" "$candidate_size" "$candidate_sha" "$confirm_dir/trusted.tsv" "$confirm_dir/ledger-row.tsv" || die "trusted evaluator output was noncanonical for nonce $nonce"
    [ ! -s "$confirm_dir/eval-parse.out" ] && [ ! -s "$confirm_dir/eval-parse.err" ] || die "trusted evaluator parser emitted unexpected diagnostics for nonce $nonce"
    verify_host_identity
    verify_progress_lock
    run_tracked "$confirm_dir/bundle-publish.out" "$confirm_dir/bundle-publish.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$BUNDLE_CODE" \
      publish "$PROGRESS_DIR" "$nonce" "$SOURCE_COMMIT" "$SOURCE_TREE" "$PREFILTER_COMMIT" "$PREFILTER_TREE" "$P3_RECEIPT_SHA256" "$P3_INSTANCE" "$P3_GPU_UUID" "$P3_MACHINE_ID_SHA256" "$P3_HOST_FINGERPRINT_SHA256" "$CHALLENGE_SOURCE_MANIFEST_SHA256" "$PREFILTER_SOURCE_MANIFEST_SHA256" \
      "$PROGRESS_MANIFEST_SHA256" "$PROGRESS_FINAL_RECEIPT_SHA" "$PROVIDER" "$INSTANCE" "$confirm_dir/bundle.state.json" \
      "$confirm_dir/ops.bin" "$confirm_dir/build.out" "$confirm_dir/build.err" "$confirm_dir/candidate.out" "$confirm_dir/candidate.err" \
      "$confirm_dir/eval.out" "$confirm_dir/eval.err" "$confirm_dir/ledger-row.tsv" "$confirm_dir/trusted.tsv" "$W/producer-runtime.json" || die "failed to publish sealed local-diagnostic survivor bundle for nonce $nonce"
    [ ! -s "$confirm_dir/bundle-publish.out" ] && [ ! -s "$confirm_dir/bundle-publish.err" ] || die "survivor bundle publication emitted unexpected diagnostics for nonce $nonce"
    verify_progress_lock
    bundle_line=$("$CORE_PYTHON" -I -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="ascii"))["trusted_line"])' "$confirm_dir/bundle.state.json") || die "survivor bundle state is noncanonical for nonce $nonce"
    printf '%s\n' "$bundle_line" >> "$W/trusted.tsv"
    triple=$(awk -F '\t' 'NR == 1 {print $2 "/" $3 "/" $4}' "$confirm_dir/trusted.tsv")
    if [ "$triple" = "0/0/0" ]; then
      avg_t=$(awk -F '\t' 'NR == 1 {print $5}' "$confirm_dir/trusted.tsv")
      printf 'ISLAND %s q=1263 T=%s (trusted local evaluator confirmation; submit=CLOSED)\n' "$nonce" "$avg_t"
    fi
  done < "$W/order.txt"
fi

fi

CPU32_SHA256=$(hash_file "$W/cpu32.actual")
GPU32_SHA256=$(hash_file "$W/gpu32.actual")
if [ "$QUALIFY_ONLY" -eq 1 ]; then
  NS=0
  : > "$W/survivors.txt"
  : > "$W/trusted.tsv"
fi
GPU_SELFTEST_STDOUT_SHA256=$(hash_file "$W/gpu-selftest.out")
GPU_SELFTEST_STDERR_SHA256=$(hash_file "$W/gpu-selftest.err")
verify_tool_identity rustup "$RUSTUP_COMMAND" "$RUSTUP_RESOLVED" "$RUSTUP_TOOL_SHA256" immediately-before-receipt
verify_tool_identity cargo "$CARGO_COMMAND" "$CARGO_RESOLVED" "$CARGO_TOOL_SHA256" immediately-before-receipt
verify_tool_identity rustc "$RUSTC_COMMAND" "$RUSTC_RESOLVED" "$RUSTC_TOOL_SHA256" immediately-before-receipt
verify_tool_identity nvcc "$NVCC_COMMAND" "$NVCC_RESOLVED" "$NVCC_TOOL_SHA256" immediately-before-receipt
verify_tool_identity cuobjdump "$CUOBJDUMP_COMMAND" "$CUOBJDUMP_RESOLVED" "$CUOBJDUMP_TOOL_SHA256" immediately-before-receipt
verify_tool_identity host-compiler "$HOST_COMPILER_COMMAND" "$HOST_COMPILER_RESOLVED" "$HOST_COMPILER_TOOL_SHA256" immediately-before-receipt
verify_tool_identity cc "$CC_COMMAND" "$CC_RESOLVED" "$CC_TOOL_SHA256" immediately-before-receipt
verify_tool_identity ar "$AR_COMMAND" "$AR_RESOLVED" "$AR_TOOL_SHA256" immediately-before-receipt
verify_tool_identity ld "$LD_COMMAND" "$LD_RESOLVED" "$LD_TOOL_SHA256" immediately-before-receipt
verify_tool_identity helper-bash "$CORE_BASH" "$HELPER_BASH_RESOLVED" "$HELPER_BASH_SHA256" immediately-before-receipt
verify_tool_identity helper-env "$CORE_ENV" "$HELPER_ENV_RESOLVED" "$HELPER_ENV_SHA256" immediately-before-receipt
verify_tool_identity helper-python3 "$CORE_PYTHON" "$HELPER_PYTHON_RESOLVED" "$HELPER_PYTHON_SHA256" immediately-before-receipt
verify_tool_identity helper-git "$CORE_GIT" "$HELPER_GIT_RESOLVED" "$HELPER_GIT_SHA256" immediately-before-receipt
verify_source_snapshots
verify_host_identity
FINAL_HEAD_COMMIT=$(git_exact -C "$REPO" rev-parse 'HEAD^{commit}')
FINAL_HEAD_TREE=$(git_exact -C "$REPO" rev-parse 'HEAD^{tree}')
[ "$FINAL_HEAD_COMMIT" = "$SOURCE_COMMIT" ] && [ "$FINAL_HEAD_TREE" = "$SOURCE_TREE" ] || die "challenge source identity drifted before receipt publication"
check_hash "$REPO/Cargo.toml" 2d58635bb729a3bb7e04cf1cf4ce1fda28096b98dcc23754520c645d32290b8a "final installed Cargo.toml"
check_hash "$REPO/Cargo.lock" a898022e584c7bba293bc5c459c7a02bcd88c498e9b2013c1498ee66df5ab7e2 "final installed Cargo.lock"
check_hash "$REPO/src/bin/pingpong_filter.rs" "$RUST_FILTER_SHA256" "final installed Rust filter"
check_hash "$REPO/src/bin/pingpong_binding.rs" "$BINDING_SHA256" "final installed source binding"
[ -z "$(git_exact -C "$SCRIPT_DIR" status --porcelain --untracked-files=all)" ] || die "prefilter worktree drifted before receipt publication"
if [ "$QUALIFY_ONLY" -eq 0 ]; then
  verify_p3_v3_local_binding p3-final-verify
  P3_FINAL_IDENTITY_NAME="$P3_LOCAL_IDENTITY"
  P3_FINAL_IDENTITY_SHA256=$(hash_file "$P3_FINAL_IDENTITY_NAME")

  verify_progress_lock
  resume_progress
  [ "$PROGRESS_STATUS" = READY ] && [ "$PROGRESS_CURSOR" = "$((FROM + CNT))" ] && [ "$PROGRESS_PREVIOUS" = "$PROGRESS_FINAL_RECEIPT_SHA" ] && [ "$PROGRESS_MANIFEST_SHA" = "$PROGRESS_MANIFEST_SHA256" ] && [ "$PROGRESS_CHUNK_COUNT" -gt 0 ] || die "P4 chunk/ACK chain drifted before final receipt publication"
  [ "$(hash_file "$PROGRESS_STATE")" = "$PROGRESS_FINAL_STATE_SHA256" ] || die "P4 terminal progress state drifted before final receipt publication"
  [ "$(hash_file "$PROGRESS_SURVIVORS")" = "$PROGRESS_FINAL_SURVIVORS_SHA256" ] || die "P4 survivor chain drifted before final receipt publication"
  [ "$(hash_file "$PROGRESS_INSTANCES")" = "$PROGRESS_FINAL_INSTANCES_SHA256" ] || die "P4 chunk-instance chain drifted before final receipt publication"

  verify_progress_lock
  run_tracked "$W/postrun-final-verify.out" "$W/postrun-final-verify.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$POSTRUN_EVIDENCE_CODE" \
    "$PROGRESS_DIR" "$W/postrun-final.state.json" "$P3_RECEIPT_SHA256" "$SOURCE_COMMIT" "$SOURCE_TREE" "$SOURCE_PARENT_COMMIT" "$SOURCE_PARENT_TREE" "$CANDIDATE_NONCE" "$AUTHORITY_NAMESPACE" "$OPS_NAME" "$CHECKPOINT_NAME" "$OPS_SHA256" "$CHECKPOINT_SHA256" \
    "$FROM" "$CNT" "$P4_SAMPLE_EFFECTIVE" "$W/postrun-seed.txt" "$W/postrun-nonces.txt" "$W/postrun-cpu.actual" "$W/postrun-gpu.actual" || die "P4 post-run parity evidence drifted before final receipt publication"
  [ ! -s "$W/postrun-final-verify.out" ] && [ ! -s "$W/postrun-final-verify.err" ] || die "P4 post-run final verification emitted unexpected diagnostics"
  [ "$(hash_file "$W/postrun-final.state.json")" = "$P4_POSTRUN_STATE_SHA256" ] || die "P4 post-run parity evidence identity drifted before final receipt publication"
  verify_progress_lock
else
  P3_FINAL_IDENTITY_NAME=-
  P3_FINAL_IDENTITY_SHA256=$(printf %064d 0)
fi
TRUSTED_FINAL_SHA256=$(hash_file "$W/trusted.tsv")
SURVIVOR_FINAL_SHA256=$(hash_file "$W/survivors.txt")
GPU_DEVICE_FINAL_SHA256=$(hash_file "$W/gpu-device.json")
PHYSICAL_HOST_FINAL_SHA256=$(hash_file "$W/physical-host.json")
FINISH_EPOCH=$(date +%s)
RECEIPT_CODE='
import datetime, hashlib, io, json, os, re, signal, stat, struct, sys, tarfile, tempfile
from zoneinfo import ZoneInfo
def interrupted(signum, _frame): raise SystemExit(128 + signum)
for signal_number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
    signal.signal(signal_number, interrupted)
arguments = sys.argv[1:]
if len(arguments) % 2: raise SystemExit(2)
pairs = list(zip(arguments[::2], arguments[1::2]))
if any(not key.startswith("--") for key, _ in pairs) or len({key for key, _ in pairs}) != len(pairs): raise SystemExit(2)
p = {key[2:].replace("-", "_"): value for key, value in pairs}
required = {
    "path", "identity_name", "mode", "source_commit", "source_tree", "source_parent_commit", "source_parent_tree",
    "candidate_nonce", "authority_namespace", "prefilter_commit", "prefilter_tree",
    "ops_name", "ops_size", "ops_path", "ops_sha", "checkpoint_name", "checkpoint_path", "checkpoint_sha", "cpu_path", "cpu_sha", "gpu_path", "gpu_sha",
    "build_path", "build_sha", "eval_path", "eval_sha", "cargo_stdout_sha", "cargo_stderr_sha",
    "gpu_stdout_sha", "gpu_stderr_sha", "gpu_sass_sha", "rust_toolchain", "rust_channel", "rust_toolchain_sha",
    "rust_sysroot", "rust_host", "bounded_path", "cargo_home", "rustup_home", "cuda_visible", "nvidia_visible", "cuda_order",
    "start", "count", "end", "provider", "instance", "spend_cap", "started", "finished",
    "survivors", "cpu32_sha", "gpu32_sha", "cpu256_sha", "gpu256_sha", "population_path", "population_sha",
    "trusted_name", "trusted_sha", "survivor_name", "survivor_sha", "p3_path", "p3_sha", "p3_identity_name", "p3_identity_sha", "p3_provider", "p3_cpu_sha", "p3_gpu_sha", "gpu_device_name", "gpu_device_sha",
    "gpu_selftest_stdout_sha", "gpu_selftest_stderr_sha",
    "progress_path", "progress_manifest_sha", "progress_tail_sha", "progress_chunk_count", "progress_state_name", "progress_state_sha", "progress_survivors_name", "progress_survivors_sha", "chunk_instances_name", "chunk_instances_sha", "p3_instance", "p3_gpu_uuid", "p3_machine_sha", "p3_host_fingerprint",
    "postrun_sample_count", "postrun_seed_sha", "postrun_nonces_sha", "postrun_cpu_sha", "postrun_gpu_sha",
    "postrun_bundle_path", "postrun_bundle_sha",
    "challenge_source_manifest_sha", "prefilter_source_manifest_sha", "physical_host_name", "physical_host_sha", "eval_overlay_name", "eval_overlay_identity_sha",
}
tool_names = ("rustup", "cargo", "rustc", "nvcc", "cuobjdump", "host_compiler", "cc", "ar", "ld")
for tool in tool_names:
    required.update({f"{tool}_logical", f"{tool}_resolved", f"{tool}_sha", f"{tool}_version_name", f"{tool}_version_sha"})
helper_names = ("bash", "env", "python3", "git")
for helper in helper_names:
    required.update({f"helper_{helper}_logical", f"helper_{helper}_resolved", f"helper_{helper}_sha"})
if set(p) != required or p["mode"] not in ("p3", "p4"): raise SystemExit(2)
mode_p3 = p["mode"] == "p3"
if re.fullmatch(r"[1-9][0-9]*", p["ops_size"]) is None: raise SystemExit(2)
ops_size = int(p["ops_size"])
def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError("duplicate JSON key")
        result[key] = value
    return result
def reject_constant(_): raise ValueError("nonfinite JSON")
def canonical(document): return (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
def read_bound(path, expected_sha, maximum, *, sealed=False):
    if type(path) is not str or type(expected_sha) is not str or re.fullmatch(r"[0-9a-f]{64}", expected_sha) is None: raise SystemExit(2)
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size < 0 or before.st_size > maximum: raise SystemExit(2)
    if sealed and (stat.S_IMODE(before.st_mode) != 0o600 or before.st_size <= 0): raise SystemExit(2)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
    finally: os.close(descriptor)
    data = b"".join(chunks)
    after = os.lstat(path)
    if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_size) != (opened.st_dev, opened.st_ino, 1, stat.S_IMODE(opened.st_mode), len(data)): raise SystemExit(2)
    if hashlib.sha256(data).hexdigest() != expected_sha: raise SystemExit(2)
    return data
def strict_json(data):
    try: document = json.loads(data.decode("ascii"), object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (UnicodeDecodeError, UnicodeEncodeError, ValueError, json.JSONDecodeError): raise SystemExit(2)
    if canonical(document) != data: raise SystemExit(2)
    return document
started_dt = datetime.datetime.fromtimestamp(int(p["started"]), datetime.timezone.utc)
finished_dt = datetime.datetime.fromtimestamp(int(p["finished"]), datetime.timezone.utc)
if finished_dt < started_dt: raise SystemExit(2)
zurich = ZoneInfo("Europe/Zurich")
started_zurich = started_dt.astimezone(zurich)
finished_zurich = finished_dt.astimezone(zurich)
survivor_data = read_bound(p["survivor_name"], p["survivor_sha"], 16 * 1024 * 1024)
try: survivor_lines = survivor_data.decode("ascii").splitlines()
except UnicodeDecodeError: raise SystemExit(2)
if survivor_data and not survivor_data.endswith(b"\n"): raise SystemExit(2)
if any(re.fullmatch(r"[0-9]+", line) is None or str(int(line)) != line or int(line) > (1 << 48) - 1 for line in survivor_lines): raise SystemExit(2)
survivor_nonces = [int(line) for line in survivor_lines]
if len(survivor_nonces) != len(set(survivor_nonces)): raise SystemExit(2)
trusted_data = read_bound(p["trusted_name"], p["trusted_sha"], 64 * 1024 * 1024)
try: trusted_lines = trusted_data.decode("ascii").splitlines()
except UnicodeDecodeError: raise SystemExit(2)
if trusted_data and not trusted_data.endswith(b"\n"): raise SystemExit(2)
device = strict_json(read_bound(p["gpu_device_name"], p["gpu_device_sha"], 64 * 1024))
if type(device) is not dict or set(device) != {"index", "name", "sms", "architecture", "gpu_uuid"}: raise SystemExit(2)
if type(device["index"]) is not int or device["index"] != 0 or type(device["sms"]) is not int or device["sms"] != 128 or type(device["name"]) is not str or device["name"] != "NVIDIA GeForce RTX 4090" or type(device["architecture"]) is not str or device["architecture"] != "sm_89" or type(device["gpu_uuid"]) is not str or re.fullmatch(r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", device["gpu_uuid"]) is None: raise SystemExit(2)
physical_host = strict_json(read_bound(p["physical_host_name"], p["physical_host_sha"], 64 * 1024))
if type(physical_host) is not dict or set(physical_host) != {"method", "gpu_uuid", "machine_id_sha256", "hostname_sha256", "fingerprint_sha256"}: raise SystemExit(2)
if physical_host["method"] != "q1263-linux-machine-id-hostname-sha256-v1" or physical_host["gpu_uuid"] != device["gpu_uuid"] or any(type(physical_host[name]) is not str or re.fullmatch(r"[0-9a-f]{64}", physical_host[name]) is None for name in ("machine_id_sha256", "hostname_sha256", "fingerprint_sha256")): raise SystemExit(2)
trusted = []
def validate_trusted_fields(fields, expected_nonce=None):
    if len(fields) != 8: raise SystemExit(2)
    integers = []
    for field in fields[:4]:
        if re.fullmatch(r"[0-9]+", field) is None: raise SystemExit(2)
        value = int(field)
        if str(value) != field: raise SystemExit(2)
        integers.append(value)
    nonce, classical, phase, ancilla = integers
    if nonce > (1 << 48) - 1 or (expected_nonce is not None and nonce != expected_nonce): raise SystemExit(2)
    integer_part, separator, fractional_part = fields[4].partition(".")
    if separator != "." or re.fullmatch(r"[0-9]+", integer_part) is None or str(int(integer_part)) != integer_part or re.fullmatch(r"[0-9]{3}", fractional_part) is None: raise SystemExit(2)
    if fields[5] not in {"OK", "FAIL"} or fields[5] != ("OK" if (classical, phase, ancilla) == (0, 0, 0) else "FAIL"): raise SystemExit(2)
    if re.fullmatch(r"[1-9][0-9]*", fields[6]) is None: raise SystemExit(2)
    artifact_size = int(fields[6])
    if str(artifact_size) != fields[6] or not 1 <= artifact_size <= 64 * 1024 * 1024: raise SystemExit(2)
    if re.fullmatch(r"[0-9a-f]{64}", fields[7]) is None: raise SystemExit(2)
    return nonce, classical, phase, ancilla, fields[4], fields[5], artifact_size, fields[7]
def producer_from_bundle(bundle_path, expected_bundle_sha, expected_nonce):
    before = os.lstat(bundle_path)
    if not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1 or before.st_size <= 0 or before.st_size > 256 * 1024 * 1024: raise SystemExit(2)
    descriptor = os.open(bundle_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor); chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
    finally: os.close(descriptor)
    data = b"".join(chunks)
    after = os.lstat(bundle_path)
    if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_size) != (opened.st_dev, opened.st_ino, 1, 0o600, len(data)) or hashlib.sha256(data).hexdigest() != expected_bundle_sha: raise SystemExit(2)
    member_names = (
        "ops.bin", "build.stdout", "build.stderr", "candidate.stdout", "candidate.stderr",
        "evaluator.stdout", "evaluator.stderr", "ledger-row.tsv", "trusted-row.tsv",
        "producer-runtime.json",
    )
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        members = archive.getmembers()
        if [member.name for member in members] != sorted((*member_names, "manifest.json")): raise SystemExit(2)
        contents = {}
        for member in members:
            if not member.isfile() or member.mode != 0o400 or member.uid != 0 or member.gid != 0 or member.mtime != 0 or member.uname or member.gname: raise SystemExit(2)
            extracted = archive.extractfile(member)
            if extracted is None: raise SystemExit(2)
            contents[member.name] = extracted.read()
            if len(contents[member.name]) != member.size: raise SystemExit(2)
    manifest_data = contents["manifest.json"]
    producer_data = contents["producer-runtime.json"]
    trusted_row_data = contents["trusted-row.tsv"]
    manifest = strict_json(manifest_data)
    producer = strict_json(producer_data)
    if type(producer) is not dict or set(producer) != {"schema", "binaries", "source_snapshots", "build_evidence", "toolchains", "physical_host", "eval_runtime_overlay"} or producer.get("schema") != "pingpong-p4-producer-runtime-v1": raise SystemExit(2)
    is_sha = lambda value: type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
    binaries = producer["binaries"]
    if type(binaries) is not dict or set(binaries) != {"pingpong_filter_sha256", "build_circuit_sha256", "eval_circuit_sha256", "pingpong_gpu_sha256"} or any(not is_sha(value) for value in binaries.values()): raise SystemExit(2)
    if producer["source_snapshots"] != {"challenge_manifest_sha256": p["challenge_source_manifest_sha"], "prefilter_manifest_sha256": p["prefilter_source_manifest_sha"]}: raise SystemExit(2)
    expected_overlay = {"schema": "pingpong-eval-runtime-overlay-v1", "method": "exact-literal-runtime-path-overlay-v1", "path": "src/bin/eval_circuit.rs", "original_sha256": "b35314bc47a5f8eecbf60459e6c76c9b43aa034eeb9b7ec3421655d74f9e890b", "transformed_sha256": "f9b8837c0e251b5531d3b0aa4838748fe64e16577f56ffffbf28412454917ebf", "helper_path": "src/bin/pingpong_eval_runtime.rs", "helper_sha256": "0f984c23d9a3fc8b154fcce8cf69d052f60560f2bf3b2092cd2b1649f4acc743", "arguments": {"results": "--results-path", "score": "--score-path"}, "evidence_classification": "wrapper_overlay_local_confirmation_only", "identity_sha256": "94ef3c4ca8a8a7f49569a15c85b0474d0a77108aa2fd80f04f801be67d97d1b7"}
    if producer["eval_runtime_overlay"] != expected_overlay or type(producer["eval_runtime_overlay"]) is not dict: raise SystemExit(2)
    evidence = producer["build_evidence"]
    if type(evidence) is not dict or set(evidence) != {"cargo_stdout_sha256", "cargo_stderr_sha256", "cuda_stdout_sha256", "cuda_stderr_sha256", "cuda_sass_sha256"} or any(not is_sha(value) for value in evidence.values()): raise SystemExit(2)
    tools = producer["toolchains"]
    if type(tools) is not dict or set(tools) != {"rustup", "cargo", "rustc", "nvcc", "cuobjdump", "host_compiler", "cc", "ar", "ld"}: raise SystemExit(2)
    for tool in tools.values():
        if type(tool) is not dict or set(tool) != {"logical_path", "resolved_path", "sha256", "version"} or not os.path.isabs(tool["logical_path"]) or not os.path.isabs(tool["resolved_path"]) or not is_sha(tool["sha256"]) or type(tool["version"]) is not str or not tool["version"]: raise SystemExit(2)
    physical = producer["physical_host"]
    if type(physical) is not dict or set(physical) != {"method", "gpu_uuid", "machine_id_sha256", "hostname_sha256", "fingerprint_sha256"} or physical.get("method") != "q1263-linux-machine-id-hostname-sha256-v1": raise SystemExit(2)
    if re.fullmatch(r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", physical.get("gpu_uuid", "")) is None or any(not is_sha(physical.get(name)) for name in ("machine_id_sha256", "hostname_sha256", "fingerprint_sha256")): raise SystemExit(2)
    if physical["gpu_uuid"] == p["p3_gpu_uuid"] or physical["machine_id_sha256"] == p["p3_machine_sha"] or physical["fingerprint_sha256"] == p["p3_host_fingerprint"]: raise SystemExit(2)
    try: trusted_row = trusted_row_data.decode("ascii")
    except UnicodeDecodeError: raise SystemExit(2)
    if not trusted_row.endswith("\n") or trusted_row.count("\n") != 1: raise SystemExit(2)
    trusted_fields = trusted_row[:-1].split("\t")
    trusted_values = validate_trusted_fields(trusted_fields, expected_nonce)
    trusted_result = manifest.get("trusted_result")
    if type(trusted_result) is not dict or set(trusted_result) != {"classical", "phase", "ancilla", "avg_t", "status", "candidate_ops_size", "candidate_ops_sha256"}: raise SystemExit(2)
    for name in ("classical", "phase", "ancilla"):
        if type(trusted_result[name]) is not int or trusted_result[name] < 0: raise SystemExit(2)
    if type(trusted_result["candidate_ops_size"]) is not int or trusted_result["candidate_ops_size"] <= 0 or trusted_result["candidate_ops_size"] > 64 * 1024 * 1024: raise SystemExit(2)
    if type(trusted_result["avg_t"]) is not str or re.fullmatch(r"[0-9]+\.[0-9]{3}", trusted_result["avg_t"]) is None: raise SystemExit(2)
    if type(trusted_result["status"]) is not str or trusted_result["status"] not in {"OK", "FAIL"}: raise SystemExit(2)
    if type(trusted_result["candidate_ops_sha256"]) is not str or re.fullmatch(r"[0-9a-f]{64}", trusted_result["candidate_ops_sha256"]) is None: raise SystemExit(2)
    trusted_nonce, trusted_classical, trusted_phase, trusted_ancilla, trusted_avg, trusted_status, trusted_size, trusted_sha = trusted_values
    expected_result = {"classical": trusted_classical, "phase": trusted_phase, "ancilla": trusted_ancilla, "avg_t": trusted_avg, "status": trusted_status, "candidate_ops_size": trusted_size, "candidate_ops_sha256": trusted_sha}
    if trusted_result != expected_result: raise SystemExit(2)
    files = {name: {"size": len(contents[name]), "sha256": hashlib.sha256(contents[name]).hexdigest()} for name in member_names}
    worker_provider = manifest.get("provider")
    worker_instance = manifest.get("instance")
    if type(worker_provider) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", worker_provider) is None or type(worker_instance) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", worker_instance) is None or worker_instance == p["p3_instance"]: raise SystemExit(2)
    expected_manifest = {
        "schema": "pingpong-p4-survivor-bundle-v1",
        "terminal": "WRAPPER_OVERLAY_LOCAL_EVALUATOR_CONFIRMATION",
        "source_commit": p["source_commit"], "source_tree": p["source_tree"],
        "prefilter_commit": p["prefilter_commit"], "prefilter_tree": p["prefilter_tree"],
        "p3_receipt_sha256": p["p3_sha"], "progress_manifest_sha256": p["progress_manifest_sha"],
        "screen_chain_tail_sha256": p["progress_tail_sha"], "provider": worker_provider, "instance": worker_instance,
        "nonce": expected_nonce, "trusted_result": expected_result, "producer_runtime": producer,
        "files": files, "evidence_classification": "wrapper_overlay_local_evaluator_confirmation_only",
        "official_evaluator_replay_required": True, "is_validator": False, "submit": "CLOSED", "no_submit_ack": "yes",
    }
    if manifest_data != canonical(expected_manifest): raise SystemExit(2)
    if files["ops.bin"] != {"size": trusted_size, "sha256": trusted_sha}: raise SystemExit(2)
    if len(contents["ops.bin"]) < 16 or contents["ops.bin"][:8] != b"QECCOPSZ" or struct.unpack("<Q", contents["ops.bin"][8:16])[0] != 12550038: raise SystemExit(2)
    ledger_row = contents["ledger-row.tsv"]
    if not ledger_row.endswith(b"\n") or ledger_row.count(b"\n") != 1: raise SystemExit(2)
    try: ledger_fields = ledger_row[:-1].decode("ascii").split("\t")
    except UnicodeDecodeError: raise SystemExit(2)
    if len(ledger_fields) != 8: raise SystemExit(2)
    timestamp, commit, ledger_avg, avg_cliff, qubits, n_ops, correct, note = ledger_fields
    if re.fullmatch(r"[0-9]{1,20}", timestamp) is None or re.fullmatch(r"(?:[0-9a-f]{7,40}|nogit)", commit) is None or ledger_avg != trusted_avg or re.fullmatch(r"[0-9]+\.[0-9]{3}", avg_cliff) is None or qubits != "1263" or n_ops != "12550038" or correct != trusted_status: raise SystemExit(2)
    prefix = f"pingpong-hunt-{expected_nonce}"
    if (correct == "OK" and note != prefix) or (correct == "FAIL" and (not note.startswith(prefix + " | ") or len(note) <= len(prefix) + 3)): raise SystemExit(2)
    if worker_provider == p["provider"] and worker_instance == p["instance"] and producer["physical_host"] != physical_host: raise SystemExit(2)
    return producer, trusted_fields, trusted_result
for raw in trusted_lines:
    fields = raw.split("\t")
    if len(fields) != 10: raise SystemExit(2)
    nonce, classical, phase, ancilla, avg_t, status, artifact_size_value, artifact_sha = validate_trusted_fields(fields[:8])
    bundle_path, bundle_sha = fields[8:]
    if bundle_path != os.path.join(p["progress_path"], "bundles", f"{nonce}.tar") or re.fullmatch(r"[0-9a-f]{64}", bundle_sha) is None: raise SystemExit(2)
    producer_runtime, bundle_trusted_fields, bundle_trusted_result = producer_from_bundle(bundle_path, bundle_sha, nonce)
    outer_fields = fields[:8]
    expected_trusted_result = {"classical": classical, "phase": phase, "ancilla": ancilla, "avg_t": avg_t, "status": status, "candidate_ops_size": artifact_size_value, "candidate_ops_sha256": artifact_sha}
    if bundle_trusted_fields != outer_fields or bundle_trusted_result != expected_trusted_result: raise SystemExit(2)
    trusted.append({
        "nonce": nonce, "classical": classical, "phase": phase, "ancilla": ancilla,
        "avg_t": avg_t, "status": status,
        "candidate_ops_size": artifact_size_value, "candidate_ops_sha256": artifact_sha,
        "evidence_classification": "wrapper_overlay_local_evaluator_confirmation_only",
        "official_evaluator_replay_required": True,
        "evidence_bundle_path": bundle_path, "evidence_bundle_sha256": bundle_sha,
        "producer_runtime": producer_runtime,
        "is_validator": False,
    })
if sorted(item["nonce"] for item in trusted) != survivor_nonces or len(trusted) != int(p["survivors"]): raise SystemExit(2)
confirmation_order = [item["nonce"] for item in trusted]
trusted.sort(key=lambda item: item["nonce"])
def toolchain_version(name, expected_sha):
    data = read_bound(name, expected_sha, 4096)
    if not data or len(data) > 4096 or b"\0" in data: raise SystemExit(2)
    return data.decode("utf-8", errors="strict").strip()
def toolchain(name):
    return {
        "logical_path": p[f"{name}_logical"], "resolved_path": p[f"{name}_resolved"],
        "sha256": p[f"{name}_sha"], "version": toolchain_version(p[f"{name}_version_name"], p[f"{name}_version_sha"]),
    }
def helper(name):
    return {
        "logical_path": p[f"helper_{name}_logical"],
        "resolved_path": p[f"helper_{name}_resolved"],
        "sha256": p[f"helper_{name}_sha"],
    }
eval_overlay_data = read_bound(p["eval_overlay_name"], p["eval_overlay_identity_sha"], 64 * 1024)
if len(eval_overlay_data) > 64 * 1024 or hashlib.sha256(eval_overlay_data).hexdigest() != p["eval_overlay_identity_sha"]: raise SystemExit(2)
eval_runtime_overlay = strict_json(eval_overlay_data)
eval_runtime_overlay = dict(eval_runtime_overlay)
eval_runtime_overlay["identity_sha256"] = p["eval_overlay_identity_sha"]
expected_eval_overlay = {"schema": "pingpong-eval-runtime-overlay-v1", "method": "exact-literal-runtime-path-overlay-v1", "path": "src/bin/eval_circuit.rs", "original_sha256": "b35314bc47a5f8eecbf60459e6c76c9b43aa034eeb9b7ec3421655d74f9e890b", "transformed_sha256": "f9b8837c0e251b5531d3b0aa4838748fe64e16577f56ffffbf28412454917ebf", "helper_path": "src/bin/pingpong_eval_runtime.rs", "helper_sha256": "0f984c23d9a3fc8b154fcce8cf69d052f60560f2bf3b2092cd2b1649f4acc743", "arguments": {"results": "--results-path", "score": "--score-path"}, "evidence_classification": "wrapper_overlay_local_confirmation_only", "identity_sha256": "94ef3c4ca8a8a7f49569a15c85b0474d0a77108aa2fd80f04f801be67d97d1b7"}
if eval_runtime_overlay != expected_eval_overlay: raise SystemExit(2)
chunk_instances = []
if not mode_p3:
    if not os.path.isabs(p["progress_path"]) or any(len(p[name]) != 64 or any(c not in "0123456789abcdef" for c in p[name]) for name in ("progress_manifest_sha", "progress_tail_sha", "postrun_seed_sha", "postrun_nonces_sha", "postrun_cpu_sha", "postrun_gpu_sha")): raise SystemExit(2)
    if not p["progress_chunk_count"].isdecimal() or int(p["progress_chunk_count"]) <= 0 or not p["postrun_sample_count"].isdecimal() or int(p["postrun_sample_count"]) <= 0: raise SystemExit(2)
    progress_state = strict_json(read_bound(p["progress_state_name"], p["progress_state_sha"], 16 * 1024 * 1024))
    if type(progress_state) is not dict: raise SystemExit(2)
    progress_survivors_data = read_bound(p["progress_survivors_name"], p["progress_survivors_sha"], 16 * 1024 * 1024)
    if progress_survivors_data != survivor_data: raise SystemExit(2)
    chunk_instances = strict_json(read_bound(p["chunk_instances_name"], p["chunk_instances_sha"], 16 * 1024 * 1024))
    p3_data = read_bound(p["p3_path"], p["p3_sha"], 1024 * 1024, sealed=True)
    p3_document = strict_json(p3_data)
    p3_identity_data = read_bound(p["p3_identity_name"], p["p3_identity_sha"], 4096)
    try: p3_identity_fields = p3_identity_data.decode("ascii").splitlines()
    except UnicodeDecodeError: raise SystemExit(2)
    expected_p3_identity = " ".join((p["p3_sha"], p["p3_cpu_sha"], p["p3_gpu_sha"], p["p3_provider"], p["p3_instance"], p["p3_gpu_uuid"], p["p3_machine_sha"], p["p3_host_fingerprint"]))
    if p3_identity_fields != [expected_p3_identity]: raise SystemExit(2)
    if type(p3_document) is not dict or p3_document.get("schema") != "pingpong-hunt-p3-receipt-v2" or p3_document.get("terminal") != "P3_DEVICE_PARITY_QUALIFIED" or p3_document.get("decision") != "ADMIT_P4" or p3_document.get("source_commit") != p["source_commit"] or p3_document.get("source_tree") != p["source_tree"] or p3_document.get("source_parent_commit") != p["source_parent_commit"] or p3_document.get("source_parent_tree") != p["source_parent_tree"] or p3_document.get("candidate_nonce") != int(p["candidate_nonce"]) or p3_document.get("authority_namespace") != p["authority_namespace"] or p3_document.get("prefilter_commit") != p["prefilter_commit"] or p3_document.get("prefilter_tree") != p["prefilter_tree"] or p3_document.get("provider") != p["p3_provider"] or p3_document.get("instance") != p["p3_instance"]: raise SystemExit(2)
    if p3_document.get("ops", {}).get("name") != p["ops_name"] or p3_document.get("checkpoint", {}).get("name") != p["checkpoint_name"]: raise SystemExit(2)
    p3_population = p3_document.get("parity_population")
    if type(p3_population) is not dict or p3_population.get("cpu_rows_sha256") != p["p3_cpu_sha"] or p3_population.get("gpu_rows_sha256") != p["p3_gpu_sha"] or p["p3_cpu_sha"] != p["p3_gpu_sha"]: raise SystemExit(2)
    p3_physical = p3_document.get("physical_host")
    if type(p3_physical) is not dict or p3_physical.get("gpu_uuid") != p["p3_gpu_uuid"] or p3_physical.get("machine_id_sha256") != p["p3_machine_sha"] or p3_physical.get("fingerprint_sha256") != p["p3_host_fingerprint"]: raise SystemExit(2)
    manifest_name = os.path.join(p["progress_path"], "manifest.json")
    chunks_dir = os.path.join(p["progress_path"], "chunks")
    acks_dir = os.path.join(p["progress_path"], "acks")
    def read_sealed(path, maximum=16 * 1024 * 1024):
        before = os.lstat(path)
        if not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1 or before.st_size <= 0 or before.st_size > maximum: raise SystemExit(2)
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor)
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise SystemExit(2)
            chunks = []
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk: break
                chunks.append(chunk)
        finally: os.close(descriptor)
        data = b"".join(chunks)
        after = os.lstat(path)
        if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_size) != (opened.st_dev, opened.st_ino, 1, 0o600, len(data)): raise SystemExit(2)
        return data, hashlib.sha256(data).hexdigest()
    manifest_data, manifest_sha = read_sealed(manifest_name)
    if manifest_sha != p["progress_manifest_sha"]: raise SystemExit(2)
    manifest = strict_json(manifest_data)
    manifest_keys = {"schema", "protocol_domain", "source_commit", "source_tree", "source_parent_commit", "source_parent_tree", "candidate_nonce", "authority_namespace", "prefilter_commit", "prefilter_tree", "ops_name", "ops_sha256", "checkpoint_name", "checkpoint_sha256", "geometry", "qualification", "cpu_binary_sha256", "gpu_binary_sha256", "range", "chunking", "authorized_spend_cap_usd", "sampling", "ack_required_before_next_chunk", "screen_is_validator", "submit", "no_submit_ack"}
    if type(manifest) is not dict or set(manifest) != manifest_keys: raise SystemExit(2)
    fixed_manifest = {"schema": "pingpong-p4-progress-manifest-v2", "protocol_domain": "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-v1", "source_commit": p["source_commit"], "source_tree": p["source_tree"], "source_parent_commit": p["source_parent_commit"], "source_parent_tree": p["source_parent_tree"], "candidate_nonce": int(p["candidate_nonce"]), "authority_namespace": p["authority_namespace"], "prefilter_commit": p["prefilter_commit"], "prefilter_tree": p["prefilter_tree"], "ops_name": p["ops_name"], "ops_sha256": p["ops_sha"], "checkpoint_name": p["checkpoint_name"], "checkpoint_sha256": p["checkpoint_sha"], "geometry": {"rounds_div": 694, "rounds_mul": 693, "qubits": 1263}, "qualification": {"p3_receipt_sha256": p["p3_sha"], "p3_instance": p["p3_instance"], "p3_gpu_uuid": p["p3_gpu_uuid"], "p3_machine_id_sha256": p["p3_machine_sha"], "p3_host_fingerprint_sha256": p["p3_host_fingerprint"]}, "cpu_binary_sha256": p["cpu_sha"], "gpu_binary_sha256": p["gpu_sha"], "range": {"from": int(p["start"]), "count": int(p["count"]), "to_exclusive": int(p["end"]) + 1, "to_inclusive": int(p["end"])}, "authorized_spend_cap_usd": p["spend_cap"], "sampling": {"domain": "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-postrun-v1", "count": 64}, "ack_required_before_next_chunk": True, "screen_is_validator": False, "submit": "CLOSED", "no_submit_ack": "yes"}
    if any(manifest.get(key) != value or type(manifest.get(key)) is not type(value) for key, value in fixed_manifest.items()): raise SystemExit(2)
    chunking = manifest["chunking"]
    if type(chunking) is not dict or set(chunking) != {"max_count", "chunks"} or type(chunking["max_count"]) is not int or not 1 <= chunking["max_count"] <= (1 << 23) or type(chunking["chunks"]) is not list: raise SystemExit(2)
    expected_plans = []
    cursor = int(p["start"])
    while cursor <= int(p["end"]):
        to_exclusive = min(cursor + chunking["max_count"], int(p["end"]) + 1)
        expected_plans.append({"index": len(expected_plans), "from": cursor, "count": to_exclusive - cursor, "to_exclusive": to_exclusive, "to_inclusive": to_exclusive - 1})
        cursor = to_exclusive
    if chunking["chunks"] != expected_plans or len(expected_plans) != int(p["progress_chunk_count"]): raise SystemExit(2)
    for directory in (chunks_dir, acks_dir):
        info = os.lstat(directory)
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700: raise SystemExit(2)
    expected_chunk_names = [f"{index:012d}.json" for index in range(len(expected_plans))]
    expected_ack_names = [f"{index:012d}.ack.json" for index in range(len(expected_plans))]
    if sorted(os.listdir(chunks_dir)) != expected_chunk_names or sorted(os.listdir(acks_dir)) != expected_ack_names: raise SystemExit(2)
    chain_survivors = []
    chain_instances = []
    previous_sha = None
    for index, plan in enumerate(expected_plans):
        chunk_data, receipt_sha = read_sealed(os.path.join(chunks_dir, expected_chunk_names[index]), 1024 * 1024)
        chunk = strict_json(chunk_data)
        chunk_keys = {"schema", "terminal", "protocol", "manifest_sha256", "index", "half_open_range", "row_count", "row_count_sha256", "screen_stdout_sha256", "screen_stderr_sha256", "survivor_count", "survivors", "previous_receipt_sha256", "provider", "instance", "physical_host", "started_utc", "finished_utc", "elapsed_ns", "screen_is_validator", "submit", "no_submit_ack"}
        if type(chunk) is not dict or set(chunk) != chunk_keys: raise SystemExit(2)
        fixed_chunk = {"schema": "pingpong-p4-chunk-receipt-v1", "terminal": "P4_CHUNK_SCREEN_COMPLETE", "protocol": "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-v1", "manifest_sha256": manifest_sha, "index": index, "half_open_range": {"from": plan["from"], "to_exclusive": plan["to_exclusive"]}, "row_count": plan["count"], "previous_receipt_sha256": previous_sha, "screen_is_validator": False, "submit": "CLOSED", "no_submit_ack": "yes"}
        if any(chunk.get(key) != value or type(chunk.get(key)) is not type(value) for key, value in fixed_chunk.items()): raise SystemExit(2)
        if any(type(chunk[key]) is not str or re.fullmatch(r"[0-9a-f]{64}", chunk[key]) is None for key in ("row_count_sha256", "screen_stdout_sha256", "screen_stderr_sha256")) or chunk["row_count_sha256"] != chunk["screen_stdout_sha256"]: raise SystemExit(2)
        survivors = chunk["survivors"]
        if type(survivors) is not list or any(type(nonce) is not int for nonce in survivors) or survivors != sorted(set(survivors)) or any(nonce < plan["from"] or nonce >= plan["to_exclusive"] for nonce in survivors) or type(chunk["survivor_count"]) is not int or chunk["survivor_count"] != len(survivors): raise SystemExit(2)
        if type(chunk["provider"]) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", chunk["provider"]) is None or type(chunk["instance"]) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", chunk["instance"]) is None or chunk["instance"] == p["p3_instance"]: raise SystemExit(2)
        chunk_host = chunk["physical_host"]
        if type(chunk_host) is not dict or set(chunk_host) != {"method", "gpu_uuid", "machine_id_sha256", "hostname_sha256", "fingerprint_sha256"} or chunk_host.get("method") != "q1263-linux-machine-id-hostname-sha256-v1" or type(chunk_host.get("gpu_uuid")) is not str or re.fullmatch(r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", chunk_host["gpu_uuid"]) is None or any(type(chunk_host.get(key)) is not str or re.fullmatch(r"[0-9a-f]{64}", chunk_host[key]) is None for key in ("machine_id_sha256", "hostname_sha256", "fingerprint_sha256")): raise SystemExit(2)
        if chunk_host["gpu_uuid"] == p["p3_gpu_uuid"] or chunk_host["machine_id_sha256"] == p["p3_machine_sha"] or chunk_host["fingerprint_sha256"] == p["p3_host_fingerprint"]: raise SystemExit(2)
        if any(type(chunk[key]) is not str or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", chunk[key]) is None for key in ("started_utc", "finished_utc")) or type(chunk["elapsed_ns"]) is not int or chunk["elapsed_ns"] < 0: raise SystemExit(2)
        ack_data, _ = read_sealed(os.path.join(acks_dir, expected_ack_names[index]), 1024 * 1024)
        ack = strict_json(ack_data)
        expected_ack = {"schema": "pingpong-p4-controller-ack-v1", "manifest_sha256": manifest_sha, "chunk_index": index, "chunk_receipt_sha256": receipt_sha, "decision": "CONTINUE", "retrieval": "RETRIEVED_AND_VERIFIED", "controller": ack.get("controller"), "submit": "CLOSED"}
        if type(ack) is not dict or set(ack) != set(expected_ack) or type(ack.get("controller")) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", ack["controller"]) is None or canonical(ack) != canonical(expected_ack): raise SystemExit(2)
        chain_survivors.extend(survivors)
        chain_instances.append({"index": index, "provider": chunk["provider"], "instance": chunk["instance"], "physical_host": chunk_host, "receipt_sha256": receipt_sha})
        previous_sha = receipt_sha
    if len(chain_survivors) != len(set(chain_survivors)) or previous_sha != p["progress_tail_sha"]: raise SystemExit(2)
    expected_survivor_data = b"".join(f"{nonce}\n".encode("ascii") for nonce in sorted(chain_survivors))
    if progress_survivors_data != expected_survivor_data or chunk_instances != chain_instances: raise SystemExit(2)
    expected_state = {"status": "READY", "next_index": len(expected_plans), "cursor": int(p["end"]) + 1, "previous_receipt_sha256": previous_sha, "manifest_sha256": manifest_sha, "pending_index": None, "pending_receipt_sha256": None, "completed_chunk_count": len(expected_plans)}
    if canonical(progress_state) != canonical(expected_state): raise SystemExit(2)
    if sorted(os.listdir(chunks_dir)) != expected_chunk_names or sorted(os.listdir(acks_dir)) != expected_ack_names: raise SystemExit(2)
    if type(chunk_instances) is not list or len(chunk_instances) != int(p["progress_chunk_count"]): raise SystemExit(2)
    for expected_index, chunk in enumerate(chunk_instances):
        if type(chunk) is not dict or set(chunk) != {"index", "provider", "instance", "physical_host", "receipt_sha256"} or type(chunk["index"]) is not int or chunk["index"] != expected_index or type(chunk["provider"]) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", chunk["provider"]) is None or type(chunk["instance"]) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", chunk["instance"]) is None or chunk["instance"] == p["p3_instance"] or len(chunk["receipt_sha256"]) != 64 or any(c not in "0123456789abcdef" for c in chunk["receipt_sha256"]): raise SystemExit(2)
        chunk_host = chunk["physical_host"]
        if type(chunk_host) is not dict or set(chunk_host) != {"method", "gpu_uuid", "machine_id_sha256", "hostname_sha256", "fingerprint_sha256"} or chunk_host["method"] != "q1263-linux-machine-id-hostname-sha256-v1": raise SystemExit(2)
        if re.fullmatch(r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", chunk_host["gpu_uuid"]) is None or any(re.fullmatch(r"[0-9a-f]{64}", chunk_host[name]) is None for name in ("machine_id_sha256", "hostname_sha256", "fingerprint_sha256")): raise SystemExit(2)
        if chunk_host["gpu_uuid"] == p["p3_gpu_uuid"] or chunk_host["machine_id_sha256"] == p["p3_machine_sha"] or chunk_host["fingerprint_sha256"] == p["p3_host_fingerprint"]: raise SystemExit(2)
        if chunk["provider"] == p["provider"] and chunk["instance"] == p["instance"] and chunk_host != physical_host: raise SystemExit(2)
    if p["postrun_cpu_sha"] != p["postrun_gpu_sha"]: raise SystemExit(2)
    if not os.path.isabs(p["postrun_bundle_path"]) or not p["postrun_bundle_path"].startswith(p["progress_path"] + os.sep + "postrun" + os.sep) or len(p["postrun_bundle_sha"]) != 64 or any(c not in "0123456789abcdef" for c in p["postrun_bundle_sha"]): raise SystemExit(2)
    expected_postrun_path = os.path.join(p["progress_path"], "postrun", "postrun-parity.tar")
    if p["postrun_bundle_path"] != expected_postrun_path: raise SystemExit(2)
    before = os.lstat(expected_postrun_path)
    if not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1 or before.st_size <= 0 or before.st_size > 16 * 1024 * 1024: raise SystemExit(2)
    descriptor = os.open(expected_postrun_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor); chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
    finally: os.close(descriptor)
    postrun_bytes = b"".join(chunks)
    after = os.lstat(expected_postrun_path)
    if (after.st_dev, after.st_ino, after.st_nlink, stat.S_IMODE(after.st_mode), after.st_size) != (opened.st_dev, opened.st_ino, 1, 0o600, len(postrun_bytes)) or hashlib.sha256(postrun_bytes).hexdigest() != p["postrun_bundle_sha"]: raise SystemExit(2)
    with tarfile.open(fileobj=io.BytesIO(postrun_bytes), mode="r:") as archive:
        members = archive.getmembers()
        expected_names = ["cpu-rows.tsv", "gpu-rows.tsv", "manifest.json", "nonces.txt", "seed-input.txt"]
        if [member.name for member in members] != expected_names: raise SystemExit(2)
        postrun_contents = {}
        for member in members:
            if not member.isfile() or member.mode != 0o400 or member.uid != 0 or member.gid != 0 or member.mtime != 0 or member.uname or member.gname: raise SystemExit(2)
            extracted = archive.extractfile(member)
            if extracted is None: raise SystemExit(2)
            postrun_contents[member.name] = extracted.read()
            if len(postrun_contents[member.name]) != member.size: raise SystemExit(2)
    postrun_manifest = strict_json(postrun_contents["manifest.json"])
    postrun_files = {name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in postrun_contents.items() if name != "manifest.json"}
    expected_postrun_manifest = {"schema": "pingpong-p4-postrun-parity-evidence-v2", "domain": "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-postrun-v1", "p3_receipt_sha256": p["p3_sha"], "source_commit": p["source_commit"], "source_tree": p["source_tree"], "source_parent_commit": p["source_parent_commit"], "source_parent_tree": p["source_parent_tree"], "candidate_nonce": int(p["candidate_nonce"]), "authority_namespace": p["authority_namespace"], "ops_name": p["ops_name"], "ops_sha256": p["ops_sha"], "checkpoint_name": p["checkpoint_name"], "checkpoint_sha256": p["checkpoint_sha"], "range": {"from": int(p["start"]), "count": int(p["count"])}, "sample_count": int(p["postrun_sample_count"]), "files": postrun_files, "exact_cpu_gpu_match": True, "is_validator": False, "submit": "CLOSED", "no_submit_ack": "yes"}
    expected_postrun_bytes = (json.dumps(expected_postrun_manifest, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
    if postrun_contents["manifest.json"] != expected_postrun_bytes or postrun_contents["cpu-rows.tsv"] != postrun_contents["gpu-rows.tsv"]: raise SystemExit(2)
    if postrun_files["seed-input.txt"]["sha256"] != p["postrun_seed_sha"] or postrun_files["nonces.txt"]["sha256"] != p["postrun_nonces_sha"] or postrun_files["cpu-rows.tsv"]["sha256"] != p["postrun_cpu_sha"] or postrun_files["gpu-rows.tsv"]["sha256"] != p["postrun_gpu_sha"]: raise SystemExit(2)
binaries = {
    "pingpong_filter": {"path": p["cpu_path"], "sha256": p["cpu_sha"], "origin": "fresh_private_cargo_build"},
    "pingpong_gpu": {"path": p["gpu_path"], "sha256": p["gpu_sha"], "origin": "fresh_private_cuda_build", "architecture": "sm_89"},
}
if not mode_p3:
    binaries.update({
        "build_circuit": {"path": p["build_path"], "sha256": p["build_sha"], "origin": "fresh_private_cargo_build"},
        "eval_circuit": {"path": p["eval_path"], "sha256": p["eval_sha"], "origin": "fresh_private_cargo_build"},
    })
cargo_argv = ["cargo", "build", "--release", "--locked", "--offline", "--manifest-path", "Cargo.toml", "--target-dir", "<private-workspace>/cargo-target"]
cargo_argv += ["--bin", "pingpong_filter"] if mode_p3 else ["--bin", "build_circuit", "--bin", "eval_circuit", "--bin", "pingpong_filter"]
document = {
  "schema": "pingpong-hunt-p3-receipt-v2" if mode_p3 else "pingpong-hunt-p4-receipt-v2",
  "terminal": "P3_DEVICE_PARITY_QUALIFIED" if mode_p3 else ("P4_ACKNOWLEDGED_SCREEN_COMPLETE_NO_SURVIVORS" if not trusted else "P4_WRAPPER_OVERLAY_LOCAL_CONFIRMATIONS_COMPLETE"),
  "source_commit": p["source_commit"], "source_tree": p["source_tree"],
  "source_parent_commit": p["source_parent_commit"], "source_parent_tree": p["source_parent_tree"],
  "candidate_nonce": int(p["candidate_nonce"]), "authority_namespace": p["authority_namespace"],
  "prefilter_commit": p["prefilter_commit"], "prefilter_tree": p["prefilter_tree"],
  "geometry": {"rounds_div": 694, "rounds_mul": 693, "qubits": 1263},
  "arithmetic": {"fold_div": 54, "fold_mul": 53, "endpoint_div": 54, "endpoint_mul": 53, "round1": 58, "seed": 66},
  "ops": {"name": p["ops_name"], "path": p["ops_path"], "sha256": p["ops_sha"], "size": ops_size, "count": 12550038},
  "checkpoint": {"name": p["checkpoint_name"], "path": p["checkpoint_path"], "sha256": p["checkpoint_sha"], "size": 8086, "schema": "PPFSCKP2"},
  "physical_host": physical_host,
  "binaries": binaries,
  "runtime_build": {
    "rust_toolchain": p["rust_toolchain"], "rust_channel": p["rust_channel"],
    "rust_toolchain_file_sha256": p["rust_toolchain_sha"], "rustc_sysroot": p["rust_sysroot"], "rust_host": p["rust_host"],
    "environment": {"PATH": p["bounded_path"], "HOME": "<private-workspace>/home", "CARGO_HOME": p["cargo_home"] or "unset", "RUSTUP_HOME": p["rustup_home"] or "unset", "CUDA_VISIBLE_DEVICES": p["cuda_visible"] or "unset", "NVIDIA_VISIBLE_DEVICES": p["nvidia_visible"] or "unset", "CUDA_DEVICE_ORDER": p["cuda_order"] or "unset"},
    "core_helpers": {name: helper(name) for name in helper_names},
    "toolchains": {name: toolchain(name) for name in tool_names},
    "eval_runtime_overlay": eval_runtime_overlay,
    "source_snapshots": {
      "method": "exact-git-tree-plus-authorized-overlays-v2",
      "challenge": {
        "commit": p["source_commit"], "tree": p["source_tree"], "manifest_sha256": p["challenge_source_manifest_sha"],
        "overlays": {
          "Cargo.toml": "2d58635bb729a3bb7e04cf1cf4ce1fda28096b98dcc23754520c645d32290b8a",
          "Cargo.lock": "a898022e584c7bba293bc5c459c7a02bcd88c498e9b2013c1498ee66df5ab7e2",
          "src/bin/pingpong_filter.rs": "081577fd1aa4df8cba97998d115b30383337724d2b11794abb460c2851658c90",
          "src/bin/pingpong_binding.rs": "641fa1c1692c6990b09e806c85924d16bba1d343d2bbeba091a5b2e2b910d922",
          "src/bin/eval_circuit.rs": "f9b8837c0e251b5531d3b0aa4838748fe64e16577f56ffffbf28412454917ebf",
          "src/bin/pingpong_eval_runtime.rs": "0f984c23d9a3fc8b154fcce8cf69d052f60560f2bf3b2092cd2b1649f4acc743",
        },
        "runtime_path_overlay": {key: value for key, value in eval_runtime_overlay.items() if key != "identity_sha256"},
      },
      "prefilter": {"commit": p["prefilter_commit"], "tree": p["prefilter_tree"], "manifest_sha256": p["prefilter_source_manifest_sha"], "overlays": {}, "runtime_path_overlay": None},
    },
    "cargo": {
      "cwd": "<private-challenge-source>", "argv": cargo_argv,
      "environment": {"RUSTC": p["rustc_resolved"], "CC": p["cc_resolved"], "CXX": p["host_compiler_resolved"], "AR": p["ar_resolved"], "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": p["cc_resolved"], "CARGO_ENCODED_RUSTFLAGS": "--remap-path-prefix=<private-workspace>=/pingpong/private-workspace"},
      "stdout_sha256": p["cargo_stdout_sha"], "stderr_sha256": p["cargo_stderr_sha"],
    },
    "cuda": {
      "argv": ["/bin/bash", "--noprofile", "--norc", "<private-prefilter-source>/gpu_filter/build.sh"],
      "environment": {"ARCH": "sm_89", "OUT": "<private-workspace>/bin/pingpong_gpu", "HOST_COMPILER": p["host_compiler_resolved"], "NVCC_BIN": p["nvcc_resolved"], "NVCC_EXTRA": "unset", "NVCC_PREPEND_FLAGS": "unset", "NVCC_APPEND_FLAGS": "unset", "NVCC_CCBIN": "unset"},
      "stdout_sha256": p["gpu_stdout_sha"], "stderr_sha256": p["gpu_stderr_sha"],
      "sass": {"architecture": "sm_89", "cuobjdump_list_elf_sha256": p["gpu_sass_sha"]},
    },
  },
  "range": None if mode_p3 else {"from": int(p["start"]), "count": int(p["count"]), "to": int(p["end"])},
  "started_utc": started_dt.isoformat().replace("+00:00", "Z"),
  "finished_utc": finished_dt.isoformat().replace("+00:00", "Z"),
  "started_zurich": started_zurich.isoformat(),
  "finished_zurich": finished_zurich.isoformat(),
  "utc_calendar_date": finished_dt.date().isoformat(),
  "zurich_calendar_date": finished_zurich.date().isoformat(),
  "utc_calendar_dates": sorted({started_dt.date().isoformat(), finished_dt.date().isoformat()}),
  "zurich_calendar_dates": sorted({started_zurich.date().isoformat(), finished_zurich.date().isoformat()}),
  "elapsed_seconds": int(p["finished"]) - int(p["started"]),
  "provider": p["provider"], "instance": p["instance"], "authorized_spend_cap_usd": p["spend_cap"],
  "cpu_canary_sha256": p["cpu32_sha"], "gpu_canary_sha256": p["gpu32_sha"],
  "parity_population": {"path": p["population_path"], "count": 256, "sha256": p["population_sha"], "cpu_rows_sha256": p["cpu256_sha"], "gpu_rows_sha256": p["gpu256_sha"]},
  "gpu_qualification": {"device": device, "selftest": "gx_gy_ok", "selftest_stdout_sha256": p["gpu_selftest_stdout_sha"], "selftest_stderr_sha256": p["gpu_selftest_stderr_sha"], "sass_architecture": "sm_89"},
  "screen_performed": not mode_p3, "screen_is_validator": False, "qualification_is_validator": False,
  "submit": "CLOSED", "no_submit_ack": "yes",
  "evidence_classification": "discovery_only_local_diagnostic",
  "candidate_admission_authority": False,
  "official_untouched_9024_replay_required": True,
  "independent_reproduction_required": True,
  "receipt_publication": "same_directory_create_new",
}
if mode_p3: document["decision"] = "ADMIT_P4"
if not mode_p3:
    document.update({
        "qualification": {"receipt_path": p["p3_path"], "receipt_sha256": p["p3_sha"], "fresh_parity_matches": True},
        "survivor_count": int(p["survivors"]), "trusted_triples": trusted,
        "confirmation_evidence_classification": "wrapper_overlay_local_evaluator_confirmation_only",
        "official_evaluator_replay_required_before_candidate_admission": bool(trusted),
        "confirmation_order": confirmation_order, "confirmation_order_basis": "ascending_phase_rank_then_nonce",
        "progress": {
            "path": p["progress_path"], "manifest_sha256": p["progress_manifest_sha"],
            "acknowledged_chunk_count": int(p["progress_chunk_count"]), "chain_tail_receipt_sha256": p["progress_tail_sha"],
            "chunks": chunk_instances, "all_chunks_controller_acknowledged": True,
        },
        "postrun_parity": {
            "domain": "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693-P4-postrun-v1", "sample_count": int(p["postrun_sample_count"]),
            "seed_input_sha256": p["postrun_seed_sha"], "nonce_file_sha256": p["postrun_nonces_sha"],
            "cpu_rows_sha256": p["postrun_cpu_sha"], "gpu_rows_sha256": p["postrun_gpu_sha"], "exact_match": True,
            "evidence_bundle_path": p["postrun_bundle_path"], "evidence_bundle_sha256": p["postrun_bundle_sha"],
        },
        "provider_billing_evidence": {
            "status": "PENDING_SEPARATE_LIFECYCLE_RECEIPT", "observed_cost_usd": None,
            "authorized_spend_cap_usd": p["spend_cap"], "is_validator": False,
        },
    })
payload = (json.dumps(document, sort_keys=True, indent=2) + "\n").encode("ascii")
path = p["path"]
parent = os.path.dirname(path)
descriptor = -1
temporary = None
stage_identity = None
published = False
publication_complete = False
try:
    blocked_signals = {signal.SIGHUP, signal.SIGINT, signal.SIGTERM}
    previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, blocked_signals)
    try:
        descriptor, temporary = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", suffix=".tmp", dir=parent)
        stage_info = os.fstat(descriptor)
        stage_identity = (stage_info.st_dev, stage_info.st_ino)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
    os.fchmod(descriptor, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        descriptor = -1
        output.write(payload)
        output.flush()
        os.fsync(output.fileno())
    with open(p["identity_name"], "x", encoding="ascii", newline="\n") as identity:
        identity.write(f"{stage_identity[0]}:{stage_identity[1]}\n")
        identity.flush()
        os.fsync(identity.fileno())
    os.link(temporary, path)
    published = True
    directory = os.open(parent, os.O_RDONLY)
    try: os.fsync(directory)
    finally: os.close(directory)
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode): raise RuntimeError("published receipt is nonregular")
    if (before.st_dev, before.st_ino) != stage_identity: raise RuntimeError("published receipt does not retain staged identity")
    final_descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(final_descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino): raise RuntimeError("published receipt identity drifted")
        chunks = []
        while True:
            chunk = os.read(final_descriptor, 1024 * 1024)
            if not chunk: break
            chunks.append(chunk)
    finally: os.close(final_descriptor)
    if b"".join(chunks) != payload: raise RuntimeError("published receipt content drifted")
    os.unlink(temporary)
    temporary = None
    directory = os.open(parent, os.O_RDONLY)
    try: os.fsync(directory)
    finally: os.close(directory)
    publication_complete = True
except BaseException:
    if published and not publication_complete:
        try:
            final_info = os.lstat(path)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISREG(final_info.st_mode) and (final_info.st_dev, final_info.st_ino) == stage_identity:
                os.unlink(path)
                directory = os.open(parent, os.O_RDONLY)
                try: os.fsync(directory)
                finally: os.close(directory)
    raise
finally:
    if descriptor >= 0: os.close(descriptor)
    if temporary is not None:
        try:
            temporary_info = os.lstat(temporary)
        except FileNotFoundError:
            pass
        else:
            if stage_identity is None or not stat.S_ISREG(temporary_info.st_mode) or (temporary_info.st_dev, temporary_info.st_ino) != stage_identity:
                raise RuntimeError("receipt staging identity drifted during cleanup")
            os.unlink(temporary)
            directory = os.open(parent, os.O_RDONLY)
            try: os.fsync(directory)
            finally: os.close(directory)
'
RECEIPT_MODE=p4
if [ "$QUALIFY_ONLY" -eq 1 ]; then RECEIPT_MODE=p3; fi
run_tracked "$W/receipt.out" "$W/receipt.err" - "${EXACT_ENV[@]}" "$CORE_PYTHON" -I -c "$RECEIPT_CODE" \
  --path "$RECEIPT" --identity-name "$RECEIPT_ID_READY" --mode "$RECEIPT_MODE" \
  --source-commit "$SOURCE_COMMIT" --source-tree "$SOURCE_TREE" --source-parent-commit "$SOURCE_PARENT_COMMIT" --source-parent-tree "$SOURCE_PARENT_TREE" \
  --candidate-nonce "$CANDIDATE_NONCE" --authority-namespace "$AUTHORITY_NAMESPACE" --prefilter-commit "$PREFILTER_COMMIT" --prefilter-tree "$PREFILTER_TREE" \
  --challenge-source-manifest-sha "$CHALLENGE_SOURCE_MANIFEST_SHA256" --prefilter-source-manifest-sha "$PREFILTER_SOURCE_MANIFEST_SHA256" --physical-host-name "$W/physical-host.json" --physical-host-sha "$PHYSICAL_HOST_FINAL_SHA256" \
  --eval-overlay-name "$W/eval-runtime-overlay.json" --eval-overlay-identity-sha "$EVAL_RUNTIME_OVERLAY_IDENTITY_SHA256" \
  --ops-name "$OPS_NAME" --ops-size "$OPS_SIZE" --ops-path "$OPS_BIN" --ops-sha "$OPS_SHA256" --checkpoint-name "$CHECKPOINT_NAME" --checkpoint-path "$CHECKPOINT" --checkpoint-sha "$CHECKPOINT_SHA256" \
  --cpu-path private-cargo-target/release/pingpong_filter --cpu-sha "$FLT_SHA256" --gpu-path private-gpu-build/sm_89/pingpong_gpu --gpu-sha "$GPU_SHA256" \
  --build-path private-cargo-target/release/build_circuit --build-sha "$BUILD_SHA256" --eval-path private-cargo-target/release/eval_circuit --eval-sha "$EVAL_SHA256" \
  --cargo-stdout-sha "$CARGO_BUILD_STDOUT_SHA256" --cargo-stderr-sha "$CARGO_BUILD_STDERR_SHA256" --gpu-stdout-sha "$GPU_BUILD_STDOUT_SHA256" --gpu-stderr-sha "$GPU_BUILD_STDERR_SHA256" --gpu-sass-sha "$GPU_SASS_SHA256" \
  --rust-toolchain "$RUST_TOOLCHAIN" --rust-channel "$RUST_CHANNEL" --rust-toolchain-sha "$RUST_TOOLCHAIN_SHA256" --rust-sysroot "$RUST_SYSROOT" --rust-host "$RUST_HOST" \
  --bounded-path "$BOUND_PATH" --cargo-home "$CARGO_HOME_BOUND" --rustup-home "$RUSTUP_HOME_BOUND" --cuda-visible "${CUDA_VISIBLE_DEVICES-}" --nvidia-visible "${NVIDIA_VISIBLE_DEVICES-}" --cuda-order "${CUDA_DEVICE_ORDER-}" \
  --helper-bash-logical "$CORE_BASH" --helper-bash-resolved "$HELPER_BASH_RESOLVED" --helper-bash-sha "$HELPER_BASH_SHA256" \
  --helper-env-logical "$CORE_ENV" --helper-env-resolved "$HELPER_ENV_RESOLVED" --helper-env-sha "$HELPER_ENV_SHA256" \
  --helper-python3-logical "$CORE_PYTHON" --helper-python3-resolved "$HELPER_PYTHON_RESOLVED" --helper-python3-sha "$HELPER_PYTHON_SHA256" \
  --helper-git-logical "$CORE_GIT" --helper-git-resolved "$HELPER_GIT_RESOLVED" --helper-git-sha "$HELPER_GIT_SHA256" \
  --rustup-logical "$RUSTUP_COMMAND" --rustup-resolved "$RUSTUP_RESOLVED" --rustup-sha "$RUSTUP_TOOL_SHA256" --rustup-version-name "$W/rustup-version.out" --rustup-version-sha "$RUSTUP_VERSION_SHA256" \
  --cargo-logical "$CARGO_COMMAND" --cargo-resolved "$CARGO_RESOLVED" --cargo-sha "$CARGO_TOOL_SHA256" --cargo-version-name "$W/cargo-version.out" --cargo-version-sha "$CARGO_VERSION_SHA256" \
  --rustc-logical "$RUSTC_COMMAND" --rustc-resolved "$RUSTC_RESOLVED" --rustc-sha "$RUSTC_TOOL_SHA256" --rustc-version-name "$W/rustc-version.out" --rustc-version-sha "$RUSTC_VERSION_SHA256" \
  --nvcc-logical "$NVCC_COMMAND" --nvcc-resolved "$NVCC_RESOLVED" --nvcc-sha "$NVCC_TOOL_SHA256" --nvcc-version-name "$W/nvcc-version.out" --nvcc-version-sha "$NVCC_VERSION_SHA256" \
  --cuobjdump-logical "$CUOBJDUMP_COMMAND" --cuobjdump-resolved "$CUOBJDUMP_RESOLVED" --cuobjdump-sha "$CUOBJDUMP_TOOL_SHA256" --cuobjdump-version-name "$W/cuobjdump-version.out" --cuobjdump-version-sha "$CUOBJDUMP_VERSION_SHA256" \
  --host-compiler-logical "$HOST_COMPILER_COMMAND" --host-compiler-resolved "$HOST_COMPILER_RESOLVED" --host-compiler-sha "$HOST_COMPILER_TOOL_SHA256" --host-compiler-version-name "$W/host-compiler-version.out" --host-compiler-version-sha "$HOST_COMPILER_VERSION_SHA256" \
  --cc-logical "$CC_COMMAND" --cc-resolved "$CC_RESOLVED" --cc-sha "$CC_TOOL_SHA256" --cc-version-name "$W/cc-version.out" --cc-version-sha "$CC_VERSION_SHA256" \
  --ar-logical "$AR_COMMAND" --ar-resolved "$AR_RESOLVED" --ar-sha "$AR_TOOL_SHA256" --ar-version-name "$W/ar-version.out" --ar-version-sha "$AR_VERSION_SHA256" \
  --ld-logical "$LD_COMMAND" --ld-resolved "$LD_RESOLVED" --ld-sha "$LD_TOOL_SHA256" --ld-version-name "$W/ld-version.out" --ld-version-sha "$LD_VERSION_SHA256" \
  --start "$FROM" --count "$CNT" --end "$TO" --provider "$PROVIDER" --instance "$INSTANCE" --spend-cap "$SPEND_CAP_USD" --started "$START_EPOCH" --finished "$FINISH_EPOCH" \
  --survivors "$NS" --cpu32-sha "$CPU32_SHA256" --gpu32-sha "$GPU32_SHA256" --cpu256-sha "$CPU256_SHA256" --gpu256-sha "$GPU256_SHA256" \
  --population-path tests/fixtures/7eae186-694-693-p3-nonces-256.txt --population-sha "$P3_NONCES_SHA256" \
  --trusted-name "$W/trusted.tsv" --trusted-sha "$TRUSTED_FINAL_SHA256" --survivor-name "$W/survivors.txt" --survivor-sha "$SURVIVOR_FINAL_SHA256" --p3-path "$P3_RECEIPT" --p3-sha "$P3_RECEIPT_SHA256" --p3-identity-name "$P3_FINAL_IDENTITY_NAME" --p3-identity-sha "$P3_FINAL_IDENTITY_SHA256" --p3-provider "$P3_PROVIDER" --p3-cpu-sha "$P3_CPU_ROWS_SHA256" --p3-gpu-sha "$P3_GPU_ROWS_SHA256" \
  --progress-path "$PROGRESS_DIR" --progress-manifest-sha "$PROGRESS_MANIFEST_SHA256" --progress-tail-sha "$PROGRESS_FINAL_RECEIPT_SHA" --progress-chunk-count "$PROGRESS_CHUNK_COUNT" --progress-state-name "$PROGRESS_STATE" --progress-state-sha "$PROGRESS_FINAL_STATE_SHA256" --progress-survivors-name "$PROGRESS_SURVIVORS" --progress-survivors-sha "$PROGRESS_FINAL_SURVIVORS_SHA256" --chunk-instances-name "$PROGRESS_INSTANCES" --chunk-instances-sha "$PROGRESS_FINAL_INSTANCES_SHA256" --p3-instance "$P3_INSTANCE" --p3-gpu-uuid "$P3_GPU_UUID" --p3-machine-sha "$P3_MACHINE_ID_SHA256" --p3-host-fingerprint "$P3_HOST_FINGERPRINT_SHA256" \
  --postrun-sample-count "$P4_SAMPLE_EFFECTIVE" --postrun-seed-sha "$P4_SAMPLE_SEED_SHA256" --postrun-nonces-sha "$P4_SAMPLE_NONCES_SHA256" --postrun-cpu-sha "$P4_SAMPLE_CPU_SHA256" --postrun-gpu-sha "$P4_SAMPLE_GPU_SHA256" \
  --postrun-bundle-path "$P4_POSTRUN_BUNDLE_PATH" --postrun-bundle-sha "$P4_POSTRUN_BUNDLE_SHA256" \
  --gpu-device-name "$W/gpu-device.json" --gpu-device-sha "$GPU_DEVICE_FINAL_SHA256" --gpu-selftest-stdout-sha "$GPU_SELFTEST_STDOUT_SHA256" --gpu-selftest-stderr-sha "$GPU_SELFTEST_STDERR_SHA256" || die "failed to publish machine-readable run receipt"
[ ! -s "$W/receipt.out" ] && [ ! -s "$W/receipt.err" ] || die "receipt publication emitted unexpected diagnostics"
read -r RECEIPT_ID < "$RECEIPT_ID_READY"
case "$RECEIPT_ID" in ''|*[!0-9:]*) die "published receipt identity is noncanonical" ;; esac
RECEIPT_PUBLISHED=1
printf 'receipt: %s\n' "$RECEIPT"
