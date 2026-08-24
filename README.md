# `pingpong_filter`: exact-522 classical prefilter

This branch is a source-, artifact-, and checkpoint-bound classical prefilter for
one ECDSA.fail diagnostic only. Its local P0-P2 evidence is admitted. It has not
completed P3 GPU device compilation/parity, a P4 pilot, a paid hunt, candidate
validation, promotion, or submission.

`submit=CLOSED`. A screen is never a validator.

## Exact authority

| field | admitted value |
|---|---|
| challenge commit | `522d00296ab014b0f4d128915b53851516f17f4d` |
| challenge tree | `eab2326ce33549eceeb5c10aa64eae33f148b0ac` |
| effective geometry | divide `694`, multiply `693` |
| peak qubits | `1266` |
| generated binding SHA-256 | `82c6e68ef58a3420cda948da9c4125bfb2fadd757221d4d4299ad087cc2e3c12` |
| operation count | `12,553,305` |
| compressed `QECCOPSZ` size | `45,725,252` bytes |
| compressed `QECCOPSZ` SHA-256 | `a4995dc4be4b7b314853d379941141b3b5753110412c07e8a2bc5d097d218ed1` |
| checkpoint schema | `PPFSCKP2` |
| checkpoint size / payload | `8,086` / `8,070` bytes |
| checkpoint residual length | `83` bytes |
| checkpoint SHA-256 | `d8a7179adefae378ce27cfdd1355078378b5457e720c481764309934ac07d22e` |

The exact coefficient-replay fold widths are divide `54` and multiply `53`.
Both value-walk round-zero reverse paths use fold `54`; multiply fold `53` is
used only by multiply coefficient replay. The effective arithmetic domains are
divide endpoint `54`, multiply endpoint `53`, fused round one `58`, and seed
`66`. Flag and chunk compare widths are both `22`.

The checkpoint binds the full commit/tree, binding and operation-artifact
digests, `694/693` rounds, `54/53` folds, `54/53/58/66` domains, both width
arrays, SHAKE state, canonical residual bytes, and the 96-record tail. The CPU
inspector authenticates it independently against both the exact compressed
artifact and a fresh `point_add::build()` operation stream. The CUDA parser pins
the complete 8,086-byte checkpoint digest and consumes its geometry; CUDA no
longer owns a separate schedule formula.

## Local P0-P2 evidence

P0 source/model/artifact closure:

- generated exact-source binding: `cd7bcee0236f3613cfb3af9a7449d7b5eb799f86`;
- exact CPU model and installer: `fa8e6876eb5e6dbf17a2f9f09e4fcbcf0b13e83a`;
- exact artifact-derived checkpoint v2: `ca17320b36d36fbf3be7ea01c3950e4b09b9aa17`.

P1 host/static CUDA closure:

- checkpoint-owned CUDA implementation: `79454001fb2f61478f7b27432cd63a4e1c859bba`;
- overflow-safe exact 48-bit batch planner: `c7090f07dea6db5fe766d171bdb8fd6f12387266`;
- host-only parser compilation and static/device-path tests are admitted;
- local device compilation remains `BLOCKED_LOCAL_NVCC` because this Mac has no
  `nvcc`. This is a hard boundary, not a bypass.

P2 CPU/trusted-evaluator closure used a population fixed before collection:

- predeclared nonce fixture SHA-256:
  `cbc0eaa39a4369482483d03b1bf1a8db0f2b6453aa2eeccc2c839ba428253eee`;
- parity TSV SHA-256:
  `30b28bccbb50a31f1e71e1db2b285d7659caa11d27ab16682bcb9ec36c516df4`;
- manifest SHA-256:
  `4a23c7a5d63104e6ec68cc8fdef3bc56394e292ad6f019f454c371d162d15415`;
- two deterministic collections, 64 trusted evaluator executions total, and a
  32/32 exact CPU/evaluator join in each collection;
- all 32 fixed nonces were dirty; no candidate was produced;
- inherited nonce `82505456522172` reproduced trusted `17/12/0` and average
  T `908692.614`, as the required negative control.

The integrated Task-5 commits are `6b9fb52`, `182bf05`, `ea0e079`, and
`66257e9`. P0-P2 provider spend was `$0`.

## Install and build the CPU diagnostic

Use only a detached, exact-522 challenge checkout. The installer accepts the
exact commit/tree and exactly four installer-owned paths. It rejects unrelated
staged, unstaged, or untracked dirt, byte drift, and an incomplete publication
marker; publication and rollback cover all four files transactionally.

```bash
python3 tools/install_into_challenge.py \
  --challenge /absolute/path/to/exact-522-challenge \
  --binding generated/522d002-694-693-binding.rs

SUB4_PP_ROUNDS=694 SUB4_PP_ROUNDS_MUL=693 \
  cargo build --release --locked --offline --bin pingpong_filter \
  --manifest-path /absolute/path/to/exact-522-challenge/Cargo.toml

/absolute/path/to/exact-522-challenge/target/release/pingpong_filter \
  --print-binding
```

Inspect the pre-existing exact artifact and sealed checkpoint; do not create a
legacy checkpoint in the hunt path:

```bash
SUB4_PP_ROUNDS=694 SUB4_PP_ROUNDS_MUL=693 \
  /absolute/path/to/exact-522-challenge/target/release/pingpong_filter \
  --ops-bin /absolute/path/to/ops.bin \
  --inspect-checkpoint /absolute/path/to/exact.ppfsckp2

SUB4_PP_ROUNDS=694 SUB4_PP_ROUNDS_MUL=693 \
  /absolute/path/to/exact-522-challenge/target/release/pingpong_filter \
  --ops-bin /absolute/path/to/ops.bin --selftest
```

The host-only CUDA checkpoint parser is available without a GPU:

```bash
OUT=/absolute/output/checkpoint_inspector bash gpu_filter/build.sh --host-parser
```

The real P3 device build requires NVCC:

```bash
bash gpu_filter/build.sh
```

If NVCC is absent, `build.sh` exits `77` with `BLOCKED_LOCAL_NVCC`. The wrapper
also hard-blocks before screening when the GPU binary is absent.

## Fail-closed P3/P4 entrypoint

Run `hunt.sh` only from a clean, committed prefilter checkout after producing
the CUDA binary. The challenge checkout must remain at the exact source/tree
with only the four exact installer-owned paths. The operation artifact and
checkpoint are copied into a validated private workspace and rechecked by size
and full SHA-256 before use.

```bash
bash hunt.sh \
  --repo /absolute/path/to/exact-522-challenge \
  --ops-bin /absolute/path/to/ops.bin \
  --checkpoint /absolute/path/to/exact.ppfsckp2 \
  --from 0 \
  --count 1 \
  --provider runpod \
  --instance pod-or-instance-id \
  --spend-usd 0 \
  --receipt /absolute/new/path/run-receipt.json
```

The wrapper:

1. parses `from` and `count` as decimal unsigned integers, requires `count > 0`,
   computes inclusive `to = from + count - 1`, and rejects overflow or any
   nonce outside the exact 48-bit domain;
2. rejects inherited circuit-affecting environment variables and invokes every
   circuit path through a clean allowlisted environment containing only
   `SUB4_PP_ROUNDS=694`, `SUB4_PP_ROUNDS_MUL=693`, and the selected nonce where
   applicable;
3. requires CPU checkpoint inspection, the fatal CPU selftest, and a byte-exact
   match to the sealed 32-row CPU fixture before invoking the GPU;
4. requires GPU checkpoint inspection and exact GPU/CPU counts on that same
   predeclared 32-row population before any requested range;
5. validates exactly `count` ascending GPU rows. An empty survivor list is a
   successful bounded result;
6. uses phase `K` only to rank every survivor. It never rejects on `K`;
7. serializes trusted confirmations, verifies every rebuilt operation artifact,
   locks and restores `results.tsv` bytes and metadata after every evaluator,
   and terminates an active evaluator before trap-backed restoration;
8. atomically emits a JSON receipt binding source/tree, prefilter commit/tree,
   all binary/artifact/checkpoint hashes, inclusive range, UTC and Zurich dates,
   provider, instance, elapsed time, reported spend, survivor count, and every
   trusted `(classical, phase, ancilla)` triple.

The wrapper accepts no count-only operation fingerprint, mismatch override, or
legacy checkpoint-creation path. It contains no submission action. A reported
`0/0/0` is still only a locally trusted confirmation; the separately gated full
candidate validation and promotion flow remains mandatory.

## Current boundary and exact next action

- `ADMIT_PREFILTER_LOCAL`: P0-P2 evidence is source-bound and locally closed.
- `BLOCKED_LOCAL_NVCC`: no local CUDA device build or device parity has run.
- P3, P4, paid screening, full candidate validation, promotion, and submission
  are incomplete.
- `submit=CLOSED`.

The next action is P3 on an authorized GPU host: build `pingpong_gpu` with NVCC,
then run the wrapper on a minimal bounded range so its checkpoint inspection and
sealed 32-row exact parity gate execute before any pilot. Provider orchestration
must separately enforce the combined RunPod/Vast ceiling of USD 500 per
Europe/Zurich calendar day; the wrapper records spend but does not launch or
purchase compute.
