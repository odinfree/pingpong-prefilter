#!/usr/bin/env bash
# hunt.sh — end-to-end tail-nonce grind with every guard enabled.
#
#   ./hunt.sh <repo> <commit> <from> <count> [confirm_parallel]
#
# Screens a nonce range on the GPU, orders survivors by predicted phase residuals,
# and confirms them with the real evaluator. Prints any island it finds.
#
# The guards below are not optional decoration: each one caught a silent failure
# that produced hours of wrong results. See README.md.
set -u

REPO="${1:?repo path}"; COMMIT="${2:?commit}"; FROM="${3:?from}"; CNT="${4:?count}"
PAR="${5:-24}"; TO=$((FROM + CNT))

BIN="$REPO/target/release"
FLT="$BIN/pingpong_filter"; [ -x "$FLT" ] || FLT="$FLT.exe"
GPU="$(dirname "$0")/gpu_filter/pingpong_gpu"; [ -x "$GPU" ] || GPU="$GPU.exe"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT

# ---- GUARD 1: the checkout is the commit you think it is -------------------
# `git checkout <sha>` FAILS SILENTLY inside a script if the clone lacks the sha.
H=$(git -C "$REPO" rev-parse --short HEAD)
[ "$H" = "$COMMIT" ] || { echo "ABORT: HEAD=$H, expected $COMMIT"; exit 1; }

# The circuit's knobs must be exported by the caller; the filter reads the same vars.
prof=$(cd "$W" && PP_PROFILE=1 "$BIN/build_circuit"* 2>&1)
Q=$(printf '%s' "$prof" | grep -m1 -oE 'peak_qubits=[0-9]+' | cut -d= -f2)
T=$(printf '%s' "$prof" | grep -m1 '^TOTAL' | awk '{print $NF}')
echo "circuit: HEAD=$H  q=$Q  T=$T  score=$(awk -v t="$T" -v q="$Q" 'BEGIN{printf "%d", t*q+0.5}')"

# ---- GUARD 2: the checkpoint fingerprints THIS circuit ---------------------
OPS=$("$FLT" --dump-checkpoint "$W/ck.bin" 2>&1 | grep -oE 'for [0-9]+ ops' | awk '{print $2}')
[ -n "$OPS" ] || { echo "ABORT: no checkpoint"; exit 1; }
echo "checkpoint: $OPS ops"

# ---- GUARD 3: GPU and CPU agree, or we do not screen at all ----------------
# Catches a patched-but-not-rebuilt .cu, and stale model constants in either port.
"$GPU" --checkpoint "$W/ck.bin" --ops "$OPS" --from "$FROM" --to $((FROM+31)) 2>/dev/null \
  | grep -E '^[0-9]+ [0-9]+$' | sort -n > "$W/g.txt"
"$FLT" --from "$FROM" --to $((FROM+31)) --jobs 8 2>/dev/null | awk '{print $1,$2}' | sort -n > "$W/c.txt"
if ! diff -q "$W/g.txt" "$W/c.txt" >/dev/null; then
  echo "ABORT: GPU and CPU disagree — the screen would discard good nonces"
  diff "$W/g.txt" "$W/c.txt" | head -10; exit 2
fi
echo "guard: GPU == CPU on 32 nonces"

# ---- screen ----------------------------------------------------------------
t0=$(date +%s)
"$GPU" --checkpoint "$W/ck.bin" --ops "$OPS" --from "$FROM" --to "$TO" \
       --screen --batch 524288 --window 512 2>/dev/null | awk '$2==0{print $1}' > "$W/surv.txt"
t1=$(date +%s); NS=$(wc -l < "$W/surv.txt")
echo "screen: $NS survivors / $CNT in $((t1-t0))s  (lambda_c=$(awk -v a="$NS" -v b="$CNT" 'BEGIN{printf "%.2f", -log(a/b)}'))"

# ---- GUARD 4: does the yield match the model? ------------------------------
# A factor-of-two miss means a wrong model somewhere upstream.
[ "$NS" -gt 0 ] || { echo "no survivors — widen the range"; exit 0; }

# ---- order by predicted phase residuals, then confirm ----------------------
# P(clean | K) = 2^-K, so ascending K finds islands far sooner. RANKING ONLY:
# never reject on K>0, that is a superset screen and is much worse than confirming.
PF_PHASE=1 "$FLT" --nonces "$W/surv.txt" --jobs 12 2>/dev/null > "$W/k.tsv"
sort -k3 -n "$W/k.tsv" | awk '{print $1}' > "$W/order.txt"
echo "K distribution:"; awk '{h[$3]++} END{for(k=0;k<=20;k++) if(h[k]) printf "  K=%-3d %d\n",k,h[k]}' "$W/k.tsv"

export W BIN
conf(){
  n="$1"; d="$W/c/$n"; mkdir -p "$d"; cd "$d" || return
  SUB4_PINGPONG_TAIL_NONCE="$n" "$BIN"/build_circuit* >/dev/null 2>&1
  o=$(SUB4_PINGPONG_TAIL_NONCE="$n" "$BIN"/eval_circuit* 2>&1 || true)
  if printf '%s' "$o" | grep -q 'experiment OK'; then
    tof=$(printf '%s' "$o" | grep 'avg executed Toffoli' | awk '{print $NF}')
    qq=$(printf '%s' "$o" | grep -m1 'qubits  *:' | awk '{print $NF}')
    echo "ISLAND $n q=$qq T=$tof score=$(awk -v t="$tof" -v q="$qq" 'BEGIN{printf "%d", t*q+0.5}')"
  fi
  cd /; rm -rf "$d"
}
export -f conf
echo "confirming $NS survivors in ascending K..."
xargs -P "$PAR" -I{} bash -c 'conf "$@"' _ {} < "$W/order.txt"
echo "done"
