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

`tools/collect_parity_fixtures.py` is frozen to historical Q1266 evidence
reproduction: it retains the recorded `19be3f...` CPU source and `4953cd...`
executable authorities, whose CLI predates the mandatory install-marker
argument. It is not current-repair or Q1263 production authority. Rebinding it
requires a separate full two-pass recollection; changing hashes or adding the
new CLI argument alone is fail-closed and forbidden.

## Install and build the CPU diagnostic

Use only a fresh standalone disposable clone (a real contained `.git/`
directory, not a linked-worktree gitfile) of the exact-522 challenge. The
installer accepts the exact commit/tree and exactly four installer-owned
paths. It disables replacement objects and inherited Git authority, binds the
real worktree/Git directory/index, and rejects all unrelated staged, unstaged,
untracked, or ignored dirt, byte/mode/link drift, and an incomplete publication
marker. Publication is fail-closed rather than rollback-based: a durable marker
is written before the first replacement and removed last after all file,
directory, index, worktree, and HEAD checks. Any failure after publication
begins deliberately retains that marker and may leave partial diagnostic
files; discard and recreate the disposable clone instead of repairing or
reusing it.

```bash
python3 tools/install_into_challenge.py \
  --challenge /absolute/path/to/exact-522-challenge \
  --binding generated/522d002-694-693-binding.rs

SUB4_PP_ROUNDS=694 SUB4_PP_ROUNDS_MUL=693 \
  cargo build --release --locked --offline --bin pingpong_filter \
  --manifest-path /absolute/path/to/exact-522-challenge/Cargo.toml

/absolute/path/to/exact-522-challenge/target/release/pingpong_filter \
  --install-marker /absolute/path/to/exact-522-challenge/.pingpong-filter-installing \
  --print-binding
```

Inspect the pre-existing exact artifact and sealed checkpoint; do not create a
legacy checkpoint in the hunt path:

```bash
SUB4_PP_ROUNDS=694 SUB4_PP_ROUNDS_MUL=693 \
  /absolute/path/to/exact-522-challenge/target/release/pingpong_filter \
  --install-marker /absolute/path/to/exact-522-challenge/.pingpong-filter-installing \
  --ops-bin /absolute/path/to/ops.bin \
  --inspect-checkpoint /absolute/path/to/exact.ppfsckp2

SUB4_PP_ROUNDS=694 SUB4_PP_ROUNDS_MUL=693 \
  /absolute/path/to/exact-522-challenge/target/release/pingpong_filter \
  --install-marker /absolute/path/to/exact-522-challenge/.pingpong-filter-installing \
  --ops-bin /absolute/path/to/ops.bin --selftest
```

A rebuilt survivor has nonce-specific compressed bytes and must not be compared
to the inherited artifact's fixed size or digest. Authenticate its decoded
prefix and tail, then retain the emitted candidate identity:

```bash
SUB4_PP_ROUNDS=694 SUB4_PP_ROUNDS_MUL=693 \
  /absolute/path/to/exact-522-challenge/target/release/pingpong_filter \
  --install-marker /absolute/path/to/exact-522-challenge/.pingpong-filter-installing \
  --ops-bin /absolute/path/to/inherited-ops.bin \
  --inspect-checkpoint /absolute/path/to/exact.ppfsckp2 \
  --inspect-candidate-artifact /absolute/path/to/survivor-ops.bin \
  --candidate-nonce 10
```

The host-only CUDA checkpoint parser is available without a GPU:

```bash
CXX=/usr/bin/g++ OUT=/absolute/output/checkpoint_inspector /bin/bash gpu_filter/build.sh --host-parser
```

The real P3 device build requires NVCC and an explicitly selected host
compiler. Inherited NVCC prepend/append/ccbin controls are rejected, and the
device architecture is fixed to `sm_89`:

```bash
ARCH=sm_89 \
NVCC_BIN=/usr/local/cuda/bin/nvcc \
HOST_COMPILER=/usr/bin/g++ \
  /bin/bash --noprofile --norc gpu_filter/build.sh
```

If the required absolute `NVCC_BIN` is absent or invalid, `build.sh` exits `2`;
the wrapper reports that boundary as `BLOCKED_LOCAL_NVCC`. The wrapper
also hard-blocks before screening when the GPU binary is absent.

## Fail-closed P3/P4 entrypoint

Current provider status is **`HARD_NACK_PROVIDER`**: do not run `hunt.sh` for
P3/P4, allocate paid hardware for it, or treat its output as provider evidence.
The exact source-archive/build-input boundary is hardened, but two deterministic
falsifiers remain open: a built executable or live fixture/input can be swapped
between identity checks and invocation, and a validated row/output file can be
swapped before its downstream receipt consumer. Those I2/I3 boundaries require
held-FD execution/input snapshots and sealed validator handoffs. The commands
below document the intended protocol only and stay disabled in production by
the script's `PROVIDER_ADMISSION_STATUS=HARD_NACK_PROVIDER` gate.

Once that gate is closed in a separately reviewed revision, run `hunt.sh` only
from a clean, committed prefilter checkout on a Linux RTX 4090 host with CUDA.
The provider launcher is part of the admission
boundary: a shell cannot retroactively prove that `BASH_ENV` or loader state did
not execute before the script began, so launch through `/usr/bin/env -i` and
the absolute Bash path shown below. The wrapper then re-execs itself once with
an audited environment-name allowlist and a fixed `/bin:/usr/bin` core path.

The challenge checkout must remain at the exact source/tree with only the four
exact installer-owned paths. Before any compiler runs, the wrapper safely
extracts immutable private source snapshots from deterministic archives of the
exact challenge and prefilter commits. Every Git operation disables replace
objects and repository configuration; archive creation pins `tar.umask=0022`.
The archive is hashed once, retained in memory, and that exact byte string is
parsed, rejecting links, nonregular entries, noncanonical modes,
duplicate/escaping paths, and Cargo configuration. The four hash-pinned
installer files are overlaid onto the challenge snapshot. Before compilers can
use the result, build-input capture independently replays the literal Git
commit/tree and every `ls-tree` blob identity, then rechecks every actual
private file against either that blob identity or its exact authorized overlay
path and SHA-256. A self-consistent replacement of both the extracted tree and
its mutable manifest therefore cannot become build authority. P4 additionally
applies one exact-literal, hash-bound wrapper-only evaluator transformation and
adds its hash-bound runtime-path helper; both are recorded separately in the
source manifest. Deterministic
file/mode/SHA-256 manifests are verified before and after both builds and bound
into every receipt. The
operation artifact and checkpoint are copied into the validated private
workspace and rechecked by size and full SHA-256 before use. The wrapper builds
all Rust and CUDA executables afresh from those snapshots; it never trusts
pre-existing release binaries. Rust paths are remapped to the stable logical
prefix `/pingpong/private-workspace`, so a restart under a new random private
directory produces the same receipt-bound release bytes. Rustup,
Cargo/Rustup homes, NVCC, cuobjdump, the CUDA host compiler, `cc`, and `ar` are
explicit absolute CLI bindings. The selected real Cargo, rustc, native linker,
and every bound tool/component are resolved, hashed, versioned, reverified
after both private builds, and recorded in the receipt.

The evaluator transformation starts only from exact `eval_circuit.rs` SHA-256
`b35314bc47a5f8eecbf60459e6c76c9b43aa034eeb9b7ec3421655d74f9e890b`,
replaces each sealed literal exactly once, and requires explicit canonical
`--results-path` and `--score-path` arguments. The transformed source, helper,
and transformation identity are all SHA-256-bound in source, build, bundle,
and final receipts. These rows are labeled
`wrapper_overlay_local_evaluator_confirmation_only`; they are not final
candidate admission. Every survivor still requires later replay with the
untouched official evaluator under its separate admission gate.

P3 is qualification-only. It accepts no range and never screens, builds a
candidate artifact, invokes the evaluator, or touches evaluator ledger state:

```bash
/usr/bin/env -i \
  PATH=/usr/bin:/bin LANG=C LC_ALL=C TZ=UTC \
  CUDA_VISIBLE_DEVICES=0 NVIDIA_VISIBLE_DEVICES=0 CUDA_DEVICE_ORDER=PCI_BUS_ID \
  /bin/bash --noprofile --norc /absolute/path/to/pingpong-prefilter/hunt.sh \
  --repo /absolute/path/to/exact-522-challenge \
  --ops-bin /absolute/path/to/ops.bin \
  --checkpoint /absolute/path/to/exact.ppfsckp2 \
  --qualify-only \
  --rustup /root/.cargo/bin/rustup \
  --cargo-home /root/.cargo \
  --rustup-home /root/.rustup \
  --nvcc /usr/local/cuda/bin/nvcc \
  --cuobjdump /usr/local/cuda/bin/cuobjdump \
  --host-compiler /usr/bin/g++ \
  --cc /usr/bin/cc \
  --ar /usr/bin/ar \
  --provider runpod \
  --instance qualification-instance-id \
  --spend-cap-usd 5 \
  --receipt /absolute/new/path/p3-qualification.json
```

A separate P4 physical host requires that immutable P3 receipt. Instance
labels must differ for audit clarity, but labels are not trusted as
separation proof: the P3/P4 GPU UUID, domain-separated machine-id digest, and
machine-id/hostname host fingerprint must also differ. P4 verifies the receipt, rebuilds
fresh private binaries, repeats the complete device qualification, and accepts
only the sealed pilot lease `75477988409344..75478088409343` (100,000,000
nonces). Pre-create a durable progress directory with mode `0700`; it must live
outside the wrapper's temporary workspace and the final receipt must live
outside it:

```bash
/usr/bin/install -d -m 0700 /absolute/durable/p4-progress

/usr/bin/env -i \
  PATH=/usr/bin:/bin LANG=C LC_ALL=C TZ=UTC \
  CUDA_VISIBLE_DEVICES=0 NVIDIA_VISIBLE_DEVICES=0 CUDA_DEVICE_ORDER=PCI_BUS_ID \
  /bin/bash --noprofile --norc /absolute/path/to/pingpong-prefilter/hunt.sh \
  --repo /absolute/path/to/exact-522-challenge \
  --ops-bin /absolute/path/to/ops.bin \
  --checkpoint /absolute/path/to/exact.ppfsckp2 \
  --from 75477988409344 \
  --count 100000000 \
  --p3-receipt /absolute/path/to/p3-qualification.json \
  --progress-dir /absolute/durable/p4-progress \
  --rustup /root/.cargo/bin/rustup \
  --cargo-home /root/.cargo \
  --rustup-home /root/.rustup \
  --nvcc /usr/local/cuda/bin/nvcc \
  --cuobjdump /usr/local/cuda/bin/cuobjdump \
  --host-compiler /usr/bin/g++ \
  --cc /usr/bin/cc \
  --ar /usr/bin/ar \
  --provider runpod \
  --instance hunt-instance-id \
  --spend-cap-usd 25 \
  --receipt /absolute/new/path/p4-run.json
```

An external upload watcher must continuously retrieve every create-new chunk
receipt and then atomically publish the matching controller ACK at
`p4-progress/acks/NNNNNNNNNNNN.ack.json` (mode `0600`). The canonical ACK has
schema `pingpong-p4-controller-ack-v1`, the progress-manifest SHA-256, integer
chunk index, exact chunk-receipt SHA-256, `decision: CONTINUE`,
`retrieval: RETRIEVED_AND_VERIFIED`, a canonical controller ID, and
`submit: CLOSED`. The wrapper waits up to 900 seconds and will not screen the
next chunk until that exact ACK is present. A timeout exits safely with the
unacknowledged receipt intact; resume waits for and verifies its ACK without
rescanning the chunk. In this wrapper version, the controller ID and
`RETRIEVED_AND_VERIFIED` text are locally asserted workflow fields, not an
independent external-attestation or candidate-admission authority.

All P3/P4 receipts, chunk receipts, ACKs, post-run evidence, trusted rows, and
survivor bundles produced by this wrapper are discovery-only local diagnostic
evidence. They never authorize submission and must not be promoted as an
official artifact. `submit` remains `CLOSED`. Candidate admission requires a
fresh rebuild, an untouched official 9,024-shot evaluator replay, and an
independent reproduction under the separate live admission gate.

The wrapper:

1. requires exactly one mode: qualification forbids range, progress, and
   prior-receipt options; P4 requires the exact fixed `from`, literal count,
   immutable P3 receipt, and absolute durable progress directory. P3 spend
   authorization is capped at USD 5 and P4 at USD 25, using canonical decimal
   text. These are authorization caps, not claims of observed provider cost;
2. rejects inherited circuit, Rust, Cargo, native compiler, linker, package
   configuration, and NVCC controls. It binds the challenge-pinned Rust 1.93.0
   components plus `cc`, `ar`, `ld`, `g++`, NVCC, and cuobjdump by canonical
   path, version, and SHA-256, then builds in a private home under a bounded
   environment;
3. requires CPU checkpoint inspection, the fatal CPU selftest, and a byte-exact
   match to the sealed 32-row CPU fixture before invoking the GPU;
4. requires GPU checkpoint inspection, checkpoint-bound GPU selftest, device
   index 0 reported exactly as `NVIDIA GeForce RTX 4090`, 128 SMs, `sm_89`, and
   a canonical physical GPU UUID plus an exclusively `sm_89` SASS image before
   parity. The receipt also binds a locally derived machine-id/hostname
   fingerprint and rejects reuse of the P3 physical identity;
5. joins exact CPU/GPU counts on both the sealed 32-row control and the fixed
   256-row P3 population. The 256-row fixture is 3,721 bytes with SHA-256
   `558218012f4b52afd8a64be7f0c09aef6c85a64ee11ef1463685ce25558667df`;
6. publishes P3 only as `P3_DEVICE_PARITY_QUALIFIED` / `ADMIT_P4`, with
   `submit=CLOSED` and `no_submit_ack=yes`. Its strict parser requires equal
   CPU/GPU 32-row and 256-row hashes, canonical UTC/Europe-Zurich chronology,
   exact date arrays and elapsed time, and a P3 instance different from P4.
   Hunt mode never executes receipt-named binaries; it fresh-builds and
   requires its new 256-row CPU/GPU hashes to equal the P3 hashes before
   screening;
7. predeclares twelve contiguous chunks of at most 2^23 rows in a canonical
   immutable manifest. Create-new hash-chained receipts and controller ACKs
   prove an exact cursor with no overlap or gap. Resume rejects corruption,
   orphan files, identity drift, or a chunk instance equal to P3; a replacement
   P4 instance may continue the exact verified chain after fresh build and P3
   replay without rescanning completed chunks. Empty partial initialization is
   itself marker-backed, staged, fsynced, and exactly recoverable after a crash;
8. validates every GPU row in each chunk. An empty survivor list is a
   successful bounded result, and phase `K` only ranks survivors;
9. after all 100,000,000 rows and ACKs, derives 64 distinct without-replacement
   nonces from the actual pilot range using SHAKE256 domain
   `MC-522-P4-postrun-v1`, 8-byte big-endian rejection sampling, and bindings
   to the P3 receipt, source/tree, operation artifact, checkpoint, range start,
   and count. Exact CPU/GPU row equality is required and an immutable post-run
   evidence tar is receipt-bound. Immediately before the final receipt, the
   wrapper reopens the P3 receipt, replays the complete chunk/ACK chain, and
   reopens the post-run tar, requiring all three identities to match their
   earlier verified state;
10. serializes trusted confirmations and authenticates every nonce-varying
   operation artifact against the sealed checkpoint: the entire decoded prefix
   state must match, the 96-record tail may differ only in its nonce targets,
   and one bounded immutable byte snapshot supplies both its reported SHA-256
   and semantic decode;
11. publishes a create-new sealed local-diagnostic tar outside the temporary
   workspace for every survivor. Each bundle contains the candidate `ops.bin`, private build,
   artifact-inspection and evaluator stdout/stderr, the exact appended ledger
   row, trusted row, the producing binary/toolchain/source-snapshot/physical-host
   identities, canonical manifest, and all checksums. Reused bundles preserve
   their original producer provenance rather than inheriting a later worker's
   identities. This sealing is local diagnostic evidence, not an external
   immutability guarantee or admission-grade semantic attestation; a fresh
   rebuild, untouched official 9,024-shot evaluator replay, and independent
   reproduction remain mandatory before candidate admission. Incomplete publication is rolled back;
   completed evidence survives cleanup and resume;
12. re-execs through the lock acquirer so the top-level wrapper PID itself owns
   inherited descriptors for both the evaluator ledger and durable progress
   lock—there is no unsupervised pause child. It holds the evaluator lock while
   it restores and verifies exact `results.tsv`
   and `score.json` content, identity, hardlink, and metadata state after every
   evaluator, and terminates any active process group before trap-backed
   restoration;
13. publishes a same-directory, create-new JSON receipt only after a complete
   fsynced staging write. The receipt binds source/tree, prefilter commit/tree,
   private-build/toolchain and artifact identities, qualification evidence,
   exact P4 range and progress chain, per-chunk provider/instance identities,
   post-run parity, UTC and Zurich dates, authorized spend cap, survivor count,
   and every trusted `(classical, phase, ancilla)` triple plus its candidate
   bundle identity. Failed final cleanup rolls back the exact published receipt
   and fsyncs its directory. Actual cost remains pending a separately retrieved
   provider lifecycle/billing receipt after teardown. HUP, INT, and TERM are
   handled throughout receipt staging; an interrupted stage or just-linked
   receipt is removed only after inode verification and a parent-directory
   fsync.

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

The next action is P3 on an authorized RTX 4090 host: run `--qualify-only` so
its private native builds, checkpoint inspection, GPU selftest/SASS proof, and
sealed 32-row plus fixed 256-row exact parity gates execute without a screen.
Only a separate P4 host consuming that receipt may run a bounded pilot.
Provider orchestration must separately enforce the combined RunPod/Vast ceiling
of USD 500 per Europe/Zurich calendar day. The wrapper records only the
predeclared authorization cap (at most USD 5 for P3 and USD 25 for P4); actual
cost belongs in the separately retrieved provider lifecycle/billing receipt
after teardown. The wrapper does not launch or purchase compute.
