#!/bin/bash
# Build the CUDA prefilter.  RTX 4090 = sm_89.
#
# ALL ADMITTED COMPUTE RUNS ON THE LINUX GPU BOX.  Windows builds are rejected
# because their implicit MSVC environment is not covered by this receipt model.
set -e
PATH=/usr/bin:/bin
export PATH
cd "$(dirname "$0")"

if [ "${NVCC_PREPEND_FLAGS+x}" = x ] || [ "${NVCC_APPEND_FLAGS+x}" = x ] || [ "${NVCC_CCBIN+x}" = x ]; then
    echo "build.sh: inherited NVCC flag or host-compiler controls are forbidden" >&2
    exit 2
fi

if [ "${1:-}" = "--host-parser" ]; then
    CXX_BIN="${CXX:-}"
    case "$CXX_BIN" in
      /*) ;;
      *)
        echo "build.sh: --host-parser requires CXX as an absolute executable path" >&2
        exit 2
        ;;
    esac
    if [ ! -f "$CXX_BIN" ] || [ ! -x "$CXX_BIN" ] || [ -L "$CXX_BIN" ]; then
      echo "build.sh: --host-parser CXX must be a regular non-symlink executable" >&2
      exit 2
    fi
    HOST_OUT="${OUT:-pingpong_checkpoint_inspector}"
    "$CXX_BIN" -std=c++17 -O2 -Wall -Wextra -Werror \
        -DPPFS_CHECKPOINT_PARSER_ONLY -x c++ pingpong_filter.cu -o "$HOST_OUT"
    echo "built $HOST_OUT"
    exit 0
fi

ARCH="${ARCH:-sm_89}"
OUT="${OUT:-pingpong_gpu}"
[ "$ARCH" = sm_89 ] || {
    echo "build.sh: ARCH must be exactly sm_89" >&2
    exit 2
}
NVCC_FLAGS=(-std=c++17 "-arch=$ARCH" -O3 -lineinfo -Xptxas -v -Xptxas -O3)
NVCC_FLAGS_TEXT="${NVCC_FLAGS[*]}"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    echo "build.sh: Windows CUDA builds are outside the provenance-bound P3/P4 admission path" >&2
    exit 2
    ;;
  *)
    NVCC_BIN="${NVCC_BIN:-}"
    case "$NVCC_BIN" in
      /*) ;;
      *)
        echo "build.sh: NVCC_BIN must be an absolute executable path" >&2
        exit 2
        ;;
    esac
    if [ ! -f "$NVCC_BIN" ] || [ ! -x "$NVCC_BIN" ] || [ -L "$NVCC_BIN" ]; then
      echo "build.sh: NVCC_BIN must be a regular non-symlink executable" >&2
      exit 2
    fi
    HOST_COMPILER="${HOST_COMPILER:-}"
    case "$HOST_COMPILER" in
      /*) ;;
      *)
        echo "build.sh: HOST_COMPILER must be an absolute executable path" >&2
        exit 2
        ;;
    esac
    if [ ! -f "$HOST_COMPILER" ] || [ ! -x "$HOST_COMPILER" ] || [ -L "$HOST_COMPILER" ]; then
      echo "build.sh: HOST_COMPILER must be a regular non-symlink executable" >&2
      exit 2
    fi
    NVCC_FLAGS+=(-ccbin "$HOST_COMPILER")
    NVCC_FLAGS_TEXT="${NVCC_FLAGS[*]}"
    echo "$NVCC_BIN $NVCC_FLAGS_TEXT -o $OUT pingpong_filter.cu"
    "$NVCC_BIN" "${NVCC_FLAGS[@]}" -o "$OUT" pingpong_filter.cu
    echo "built $OUT"
    ;;
esac
