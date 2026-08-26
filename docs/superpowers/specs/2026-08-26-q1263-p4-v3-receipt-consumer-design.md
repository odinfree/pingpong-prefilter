# Q1263 P4 v3 Receipt Consumer Design

## Goal

Allow the P4 wrapper to consume the descriptor runner's
`q1263-p3-discovery-receipt-v3` without weakening custody, source binding,
host separation, binary provenance, or discovery-only authority.

The implementation prepares the P4 path only. It does not open the provider,
P4, validation, or submission gates.

## Frozen authority

- P3 integration base: commit
  `e6dd2ef3edc91448008c5447bcc849e9a09a7d98`, tree
  `ccf59d81fc1a53e55d71792702f4d12439fe9c79`.
- Challenge source: commit
  `64f9aaa510b338041bc15d54b32c97fc2f1f5442`, tree
  `ee4501ca7700ca90227d0ccb0ea109f9f0a4d2e7`.
- Candidate: commit
  `7eae1860027d9cc8b311d08d95c2b8b7f9ea0f89`, tree
  `35f7f7dda756748daaebd2e0f0bcf2d81fc473d2`, nonce
  `1200595782693`.
- `P4_HARD_NACK=1`, `submit=CLOSED`, and provider launch remain unchanged.

## Alternatives considered

### 1. Replace only the legacy schema string

Rejected. The v2 and v3 receipts have different nested authority, runtime,
budget, progress, host, and capture structures. A string swap would accept
data without validating the evidence that grants P4-only authority.

### 2. Translate v3 into a synthetic v2 sidecar

Rejected. Translation would create another mutable evidence object and a new
authority boundary. It would also encourage splitting the v3
`provider_instance`, whose value must remain opaque.

### 3. Descriptor-bound v3 consumer with a sealed attestation

Selected. Extend `tools/q1263_fd_runner.py` with a read-only P3 binding command.
It opens the controller-predeclared receipt by SHA-256 and size, copies it into
sealed Linux memfd custody through `FrozenFile.open`, calls `load_receipt` and
`validate_p3_receipt`, and emits one canonical attestation through the existing
sealed FD 196 output channel. `hunt.sh` consumes that attestation and retains
the original receipt's local inode identity for boundary rechecks.

## Command interface

Add a read-only runner subcommand:

```text
q1263_fd_runner.py p4-consume-p3 \
  --p3-receipt ABSOLUTE_PATH \
  --p3-receipt-sha256 LOWERCASE_SHA256 \
  --p3-receipt-size MINIMAL_POSITIVE_DECIMAL \
  --p4-provider-instance OPAQUE_IDENTIFIER
```

The command performs no build, screen, provider, validation, receipt
publication, or submission action. It fails closed on non-Linux hosts, an
unbound static authority, a noncanonical CLI value, custody drift, receipt
drift, invalid v3 evidence, or a P3/P4 match on provider instance, machine ID,
or host fingerprint. GPU distinctness is checked later, after the fresh P4 GPU
self-test identifies the physical UUID.

The read-only command always reads `/etc/machine-id`; it has no CLI override.
This prevents an operator from manufacturing pre-GPU host separation merely by
pointing the consumer at another 32-hex file.

`hunt.sh` adds required normal-hunt arguments:

```text
--p3-receipt-sha256 LOWERCASE_SHA256
--p3-receipt-size MINIMAL_POSITIVE_DECIMAL
```

Qualify-only mode rejects these arguments. Normal P4 mode requires them before
any receipt path is opened.

## Attestation

The runner emits one canonical, single-line JSON document through sealed FD
196 with this exact shape:

```json
{
  "authority_sha256": "<sha256>",
  "decision": "ADMIT_P4_PARITY_ONLY",
  "evidence_classification": "discovery_only",
  "is_validator": false,
  "p3_binaries": {
    "cpu": {"sha256": "<sha256>", "size": 1},
    "gpu": {"sha256": "<sha256>", "size": 1}
  },
  "p3_parity": {
    "count": 256,
    "cpu_rows_sha256": "<sha256>",
    "gpu_rows_sha256": "<sha256>",
    "rows_size": 1
  },
  "p3_physical_host": {
    "gpu_uuid": "GPU-00000000-0000-0000-0000-000000000000",
    "host_fingerprint_sha256": "<sha256>",
    "machine_id_sha256": "<sha256>",
    "provider_instance": "opaque:value"
  },
  "p3_receipt": {"sha256": "<sha256>", "size": 1},
  "p4_pre_gpu_host": {
    "host_fingerprint_sha256": "<sha256>",
    "machine_id_sha256": "<sha256>",
    "provider_instance": "opaque:value"
  },
  "schema": "q1263-p4-p3-binding-attestation-v1",
  "submit": "CLOSED",
  "terminal": "P3_RECEIPT_V3_BOUND"
}
```

The example numbers are shape examples, not accepted constants. Production
validation requires exact static authority, exact v3 receipt contents, exact
256-row parity evidence, equal P3 CPU/GPU parity row hashes, canonical host
records, and the controller-predeclared receipt identity.

The `provider_instance` field is carried as one bounded opaque string. No code
may split it on `:` or infer a provider name or instance ID from it.

## Custody and data flow

1. The controller derives the transferred receipt SHA-256 from the exact
   authenticated P3 terminal handoff produced by the hash-bound P3 runner, then
   predeclares that SHA-256 and byte size to P4. These two values are the only
   cross-host continuity identity. A hash supplied only by the transfer source
   or provider is not controller authority.
2. On the P4 host, `hunt.sh` opens the transferred path no-follow, requires a
   single-link mode-0600 regular file owned by the effective user, verifies
   SHA-256 and size while copying the bytes into a create-new mode-0600 custody
   file under the private workspace, and records that local copy's device/inode
   signature. The transferred pathname has no authority after this copy.
3. The hash-bound runner entry is copied to a sealed memfd by the existing
   bootstrap. The runner independently opens the same receipt with the
   predeclared SHA-256 and size; `FrozenFile.open` copies the authenticated bytes
   into sealed memfd custody on Linux.
4. `load_receipt` enforces strict canonical JSON and retained descriptor
   identity. `validate_p3_receipt` validates the complete v3 authority, budget,
   progress chain, runtime, GPU, control, parity, and discovery-only fields.
5. The runner computes the current machine/hostname identity itself and rejects
   equality with the P3 provider instance, machine ID, or host fingerprint. It
   emits the attestation through FD 196 and seals that memfd before exit. The
   wrapper stores it in dedicated `P4_BIND_AUTH_*` state. It must not reuse
   `RECEIPT_AUTH_LINE`, `RECEIPT_ID_READY`, receipt adoption, or receipt rollback
   state, because those names authorize the P3 producer's terminal publication.
   The runner has a separate attestation-commit flag. It blocks shutdown signals
   across final receipt revalidation, memfd sealing, and the commit-flag write;
   the signal handler treats success as committed only for the active handoff
   kind, never by pretending that a P3 receipt pair was released.
6. The wrapper strictly parses the canonical attestation, writes a mode-0600
   create-new local identity record, and rechecks the source receipt's exact
   device/inode, SHA-256, and size.
7. After fresh private P4 builds, the wrapper requires the P4 CPU and GPU binary
   byte sizes and SHA-256 values to equal the P3 attested binary values. This is the provenance
   bridge for the v3 receipt, which does not carry prefilter commit/tree fields.
8. The wrapper identifies the current GPU and rejects equality with the P3 GPU
   UUID. It then repeats the exact sealed 256-row CPU/GPU population and requires
   both fresh row sizes and hashes to equal the attested P3 row record.
9. No fixed-range P4 screen can begin before steps 1-8 pass.
10. Before final receipt publication, the wrapper reopens the private custody
    copy, requires the same local inode signature and predeclared SHA-256/size, and
    revalidates the stored canonical attestation. The final P4 evidence binds the
    v3 receipt hash, size, opaque provider instance, host fields, binary hashes,
   parity size/hashes, and local attestation identity.

## Failure and signal behavior

- Every consumer error maps to a nonzero fail-closed result and emits no success
  attestation.
- The read-only command does not publish a terminal receipt and therefore has
  no rollback or adoption authority.
- It runs under the existing tracked process-group launcher. The sealed FD 196
  capture remains one-shot and preserves the admitted signal-registration and
  cleanup behavior.
- The wrapper never executes a path named by the P3 receipt.
- Receipt replacement during the authenticated copy, symlink substitution,
  hard-link substitution, size/hash mismatch, duplicate JSON keys, noncanonical
  JSON, private custody-copy drift, or attestation mutation is rejected. The
  transferred path may disappear after the custody copy commits.

## Test strategy

### Runner unit tests

- RED then GREEN for the new parser and read-only command.
- Valid exact v3 receipt produces one canonical attestation.
- Wrong predeclared SHA-256 or size fails before validation.
- Unknown, malformed, stale-authority, forged-budget, forged-progress,
  mismatched parity, and authority-escalating receipts fail.
- Same opaque provider instance, machine ID, or host fingerprint fails.
- An opaque provider instance containing multiple `:` characters round-trips
  unchanged.
- Attestation binary hashes come only from validated v3 runtime evidence.
- No receipt or output file is published by the command.

### Wrapper tests

- Normal hunt requires SHA-256 and size together; qualify-only rejects them.
- The legacy v2 inline validator is not the P4 authority path.
- The hash-bound runner is invoked through the admitted bootstrap and sealed FD
  196 route.
- Receipt path substitution before or during the authenticated custody copy
  fails; deletion or replacement of the transferred path after the copy has no
  effect.
- Private custody-copy substitution after runner validation fails.
- Stored attestation mutation and noncanonical shape fail.
- Fresh P4 CPU/GPU binary mismatch with P3 attestation fails before parity or
  screen.
- P3 GPU UUID equality fails after the P4 self-test.
- Fresh P4 256-row CPU/GPU parity must match each other and the attested P3 hash.
- The opaque provider instance is never split.
- Final P4 evidence rebinds the exact v3 SHA-256, size, host, binary, and parity
  identities while retaining `submit=CLOSED`.
- Static tests retain `PROVIDER_HARD_NACK=1` and `P4_HARD_NACK=1` throughout
  this branch.

### Verification

- Run focused Python unit tests on macOS with bytecode generation disabled.
- Run the Linux-only custody and sealed-output tests in a network-disabled
  container with warnings treated as errors.
- Run the complete wrapper and runner test suites before requesting immutable
  review.
- Freeze commit, tree, runner, wrapper, test, and fixture hashes; require a clean
  worktree.

## File scope

- Modify `tools/q1263_fd_runner.py` for the read-only binding command and
  attestation constructor/validator.
- Modify `hunt.sh` for CLI arguments, local receipt custody, sealed runner
  invocation, binary/parity gates, and final v3 evidence binding.
- Modify `tests/test_q1263_fd_runner.py` and `tests/test_hunt_wrapper.py` for
  RED/GREEN and adversarial coverage.
- Modify `README.md` for the v3 transfer and P4 invocation contract.
- Do not modify challenge source, CUDA/Rust filter logic, provider tooling, or
  submission tooling.

## Admission boundary

Completion of this design only permits a separate immutable code review. A
later gate flip, provider launch, P4 screen, trusted 9,024 validation, and
submission each require their own evidence and authority. A P3 receipt grants
at most `ADMIT_P4_PARITY_ONLY`; it is never validator or submission evidence.
