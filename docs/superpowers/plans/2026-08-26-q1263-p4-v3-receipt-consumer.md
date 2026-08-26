# Q1263 P4 v3 Receipt Consumer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the legacy P4 consumer of `pingpong-hunt-p3-receipt-v2` with a descriptor-bound, sealed-output consumer of `q1263-p3-discovery-receipt-v3` while every execution and submission gate remains closed.

**Architecture:** A new read-only `p4-consume-p3` command in `tools/q1263_fd_runner.py` authenticates controller-predeclared receipt bytes, applies the existing complete v3 validator, proves early host separation, and emits a compact canonical attestation through sealed FD 196. `hunt.sh` captures that attestation in P4-only state, independently retains the local receipt inode, requires fresh P4 binary identity and 256-row parity to match the attested P3 evidence, and rebinds those identities at final publication.

**Tech Stack:** Python 3 standard library, Bash, `unittest`, Linux memfd sealing, Git worktrees, Docker for Linux-only tests.

## Global Constraints

- Base implementation commit is `e6dd2ef3edc91448008c5447bcc849e9a09a7d98`; design-only commits may precede implementation tasks.
- Challenge authority remains commit `64f9aaa510b338041bc15d54b32c97fc2f1f5442`, tree `ee4501ca7700ca90227d0ccb0ea109f9f0a4d2e7`.
- Candidate authority remains commit `7eae1860027d9cc8b311d08d95c2b8b7f9ea0f89`, tree `35f7f7dda756748daaebd2e0f0bcf2d81fc473d2`, nonce `1200595782693`.
- Keep `PROVIDER_HARD_NACK=1`, `P4_HARD_NACK=1`, `submit=CLOSED`, and all provider launch paths closed.
- The new command is read-only: it builds nothing, launches no filter, publishes no receipt, spends nothing, validates no candidate, and submits nothing.
- Treat `physical_host.provider_instance` as one opaque `_IDENTIFIER`; never call `split(":")`, `partition(":")`, or equivalent on it.
- Cross-host continuity is exactly controller-predeclared receipt SHA-256 plus byte size. Device/inode identities are local-host custody only.
- The controller predeclared SHA-256 must come from the authenticated terminal handoff of the exact hash-bound P3 runner, never from provider-supplied transfer metadata alone.
- The P4 consumer reads only fixed `/etc/machine-id`; it exposes no machine-id path override.
- No production code change may precede its focused failing test. For behavior already implemented in shared primitives, prove test sensitivity with a deliberately weakened disposable copy.
- Use `PYTHONDONTWRITEBYTECODE=1` for every test command and leave no cache artifacts.

---

### Task 1: Pure v3 binding attestation contract

**Files:**
- Modify: `tools/q1263_fd_runner.py:3828-4004`
- Test: `tests/test_q1263_fd_runner.py:1525-1833`

**Interfaces:**
- Consumes: `ReceiptEnvelope`, `validate_p3_receipt`, `bound_authority_document`, `HostIdentity`, and `PhysicalHost`.
- Produces: `make_p4_p3_binding_attestation(...) -> dict[str, object]` and `validate_p4_p3_binding_attestation(...) -> dict[str, object]`.

- [ ] **Step 1: Write focused failing tests for the exact attestation**

Add tests to `QualificationTests` which create a valid v3 P3 receipt with the existing test fixtures and call the wished-for API:

```python
def test_p4_binding_attestation_carries_only_validated_v3_evidence(self) -> None:
    authority = test_authority()
    receipt = self.valid_p3_receipt(
        p3_host=host("a", instance="p3:opaque:instance"),
    )
    envelope = runner.ReceiptEnvelope.from_document(receipt)
    attestation = runner.make_p4_p3_binding_attestation(
        authority=authority,
        p3_envelope=envelope,
        p4_provider_instance="p4:opaque:instance",
        p4_host_identity=runner.HostIdentity(
            machine_id_sha256="e" * 64,
            hostname_sha256="f" * 64,
            host_fingerprint_sha256="0" * 64,
        ),
    )
    self.assertEqual(attestation["schema"], "q1263-p4-p3-binding-attestation-v1")
    self.assertEqual(attestation["p3_receipt"], {"size": len(envelope.data), "sha256": envelope.sha256})
    self.assertEqual(attestation["p3_physical_host"]["provider_instance"], "p3:opaque:instance")
    self.assertEqual(attestation["p3_binaries"]["cpu"], {"size": 1, "sha256": SHA_A})
    self.assertEqual(attestation["p3_parity"]["count"], 256)
    self.assertEqual(attestation["p3_parity"]["rows_size"], 4096)
    self.assertEqual(attestation["decision"], "ADMIT_P4_PARITY_ONLY")
    self.assertEqual(attestation["submit"], "CLOSED")
    runner.validate_p4_p3_binding_attestation(attestation, expected_authority=authority)
```

Add `valid_p3_receipt(p3_host: PhysicalHost)` as a test-only helper which rebuilds the existing support progress with the same supplied host, so the receipt remains internally consistent. Also add separate tests which mutate every top-level authority field, each P3 binary digest, each parity digest, and each host field; require `ReceiptError` or `AdmissionError`. Add one test using `p3:opaque:with:many:colons` and assert byte-for-byte round trip. Do not derive provider or instance substrings.

- [ ] **Step 2: Run the new tests and verify RED**

Run:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests.test_q1263_fd_runner.QualificationTests.test_p4_binding_attestation_carries_only_validated_v3_evidence \
  tests.test_q1263_fd_runner.QualificationTests.test_p4_binding_attestation_rejects_mutation \
  tests.test_q1263_fd_runner.QualificationTests.test_p4_binding_attestation_preserves_opaque_provider_instance
```

Expected: `ERROR` because `make_p4_p3_binding_attestation` does not exist. Fix fixture typos until the only failure is the missing production API.

- [ ] **Step 3: Implement the minimal pure constructor and validator**

Add exact-key validation and build the document only from a successfully validated P3 receipt:

```python
def make_p4_p3_binding_attestation(
    *,
    authority: Mapping[str, object],
    p3_envelope: ReceiptEnvelope,
    p4_provider_instance: str,
    p4_host_identity: HostIdentity,
) -> dict[str, object]:
    p3_host = validate_p3_receipt(
        p3_envelope.document,
        expected_authority=authority,
    )
    if type(p4_provider_instance) is not str or _IDENTIFIER.fullmatch(p4_provider_instance) is None:
        raise AdmissionError("P4 provider instance is not a bounded opaque identifier")
    for label, p3_value, p4_value in (
        ("provider instance", p3_host.provider_instance, p4_provider_instance),
        ("machine-id", p3_host.machine_id_sha256, p4_host_identity.machine_id_sha256),
        ("host fingerprint", p3_host.host_fingerprint_sha256, p4_host_identity.host_fingerprint_sha256),
    ):
        if p3_value == p4_value:
            raise AdmissionError(f"P4 pre-GPU host is not distinct from P3 on {label}")
    runtime = p3_envelope.document["runtime"]
    parity = p3_envelope.document["parity"]
    return {
        "schema": "q1263-p4-p3-binding-attestation-v1",
        "terminal": "P3_RECEIPT_V3_BOUND",
        "authority_sha256": hashlib.sha256(canonical_json(dict(authority))).hexdigest(),
        "p3_receipt": {"size": len(p3_envelope.data), "sha256": p3_envelope.sha256},
        "p3_physical_host": p3_host.document(),
        "p4_pre_gpu_host": {
            "provider_instance": p4_provider_instance,
            "machine_id_sha256": p4_host_identity.machine_id_sha256,
            "host_fingerprint_sha256": p4_host_identity.host_fingerprint_sha256,
        },
        "p3_binaries": {
            name: {"size": runtime["binaries"][name]["size"], "sha256": runtime["binaries"][name]["sha256"]}
            for name in ("cpu", "gpu")
        },
        "p3_parity": {
            "count": P3_PARITY_COUNT,
            "rows_size": parity["cpu_capture"]["raw"]["size"],
            "cpu_rows_sha256": parity["cpu_capture"]["raw"]["sha256"],
            "gpu_rows_sha256": parity["gpu_capture"]["raw"]["sha256"],
        },
        "decision": "ADMIT_P4_PARITY_ONLY",
        "evidence_classification": "discovery_only",
        "is_validator": False,
        "submit": "CLOSED",
    }
```

Use the actual capture-document key names already returned by `CaptureResult.document()`; do not alter the capture schema to fit this sketch. `validate_p4_p3_binding_attestation` must require the exact top-level and nested key sets, exact authority digest, P3 receipt digest record, equal canonical parity hashes, canonical host records, and the four fixed authority-limiting fields.

- [ ] **Step 4: Run focused and neighboring tests GREEN**

Run the three new tests plus:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests.test_q1263_fd_runner.QualificationTests.test_p3_receipt_is_discovery_only_and_admits_only_p4 \
  tests.test_q1263_fd_runner.QualificationTests.test_p4_revalidates_held_p3_and_repeats_parity_on_a_distinct_host
```

Expected: all five pass with no warnings.

- [ ] **Step 5: Commit the pure contract**

```bash
git add tools/q1263_fd_runner.py tests/test_q1263_fd_runner.py
git commit -m "feat: define P4 v3 binding attestation"
```

---

### Task 2: Read-only descriptor consumer and sealed CLI output

**Files:**
- Modify: `tools/q1263_fd_runner.py:4902-5159`
- Test: `tests/test_q1263_fd_runner.py:77-507`

**Interfaces:**
- Consumes: Task 1's constructor/validator, `FrozenFile.open`, `load_receipt`, `capture_host_identity`, `_emit_sealed_terminal_output`.
- Produces: `consume_p3_for_p4(...) -> dict[str, object]`, parser command `p4-consume-p3`, `_run_p4_consume_p3_cli(...)`, and a command-specific committed-attestation success flag.

- [ ] **Step 1: Write RED tests for custody, CLI shape, and no publication**

Add tests that require these exact parser arguments:

```text
--p3-receipt
--p3-receipt-sha256
--p3-receipt-size
--p4-provider-instance
```

Test a valid mode-0600, single-link canonical v3 receipt; wrong digest; wrong size; symlink; hard link; malformed decimal; same provider instance; same fixed `/etc/machine-id` identity; an attempted `--machine-id` override; and a receipt replaced between `FrozenFile.open` and `load_receipt`. Patch `_emit_sealed_terminal_output` in the CLI unit test and assert its sole argument equals compact canonical JSON without a newline. Assert no file is created and the terminal publication/rollback helpers are not called. Add signal-boundary tests immediately before seal, after seal but before the attestation flag, and after the flag: precommit signals fail without success output, while a pending postcommit signal exits zero without requiring receipt-pair release.

- [ ] **Step 2: Verify RED**

Run:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests.test_q1263_fd_runner.AuthorityTests.test_p4_consume_parser_requires_predeclared_receipt_identity \
  tests.test_q1263_fd_runner.CustodyTests.test_p4_consume_rejects_receipt_custody_drift \
  tests.test_q1263_fd_runner.CustodyTests.test_p4_consume_is_read_only_and_emits_one_attestation
```

Expected: failures identify the missing parser command and API.

- [ ] **Step 3: Implement the read-only command**

Parse size with a dedicated minimal-positive-decimal helper. Open the receipt as:

```python
with FrozenFile.open(
    p3_receipt_path,
    expected_sha256=p3_receipt_sha256,
    expected_size=p3_receipt_size,
) as frozen:
    envelope = load_receipt(frozen)
    attestation = make_p4_p3_binding_attestation(
        authority=authority,
        p3_envelope=envelope,
        p4_provider_instance=p4_provider_instance,
        p4_host_identity=capture_host_identity("/etc/machine-id"),
    )
    frozen.revalidate()
return validate_p4_p3_binding_attestation(
    attestation,
    expected_authority=authority,
)
```

In `main`, dispatch `p4-consume-p3` before the intentionally closed `p4` branch. Add `_TERMINAL_ATTESTATION_COMMITTED`, reset it for every command, and extend the shutdown-success predicate so the active P3 producer still requires `_TERMINAL_PAIR_RELEASED` while the read-only consumer requires `_TERMINAL_ATTESTATION_COMMITTED`. Under `OwnedChildSignalGuard`, block shutdown signals across the final frozen-receipt revalidation, `_emit_sealed_terminal_output(canonical_json(attestation).decode("ascii").removesuffix("\n"))`, and setting `_TERMINAL_ATTESTATION_COMMITTED = True`; restore the mask only after the flag is visible. Require `_TERMINAL_OUTPUT_SEALED` and the command-specific commit flag before `os._exit(0)`. Never set `_TERMINAL_PAIR_RELEASED` in this command. Map failures to `HARD_NACK_P4_P3_BIND` on stderr.

- [ ] **Step 4: Verify GREEN on macOS and Linux**

Run focused macOS unit tests. Then run the exact Linux sealed-output test in a network-disabled container:

```bash
docker run --rm --init --network none \
  -v "$PWD:/work:ro" -w /work python:3.13-slim \
  /usr/local/bin/python -W error -m unittest -v \
  tests.test_q1263_fd_runner.CustodyTests.test_p4_consume_is_read_only_and_emits_one_attestation
```

Expected: macOS custody tests pass using regular held descriptors; the Linux test proves sealed memfd custody and exactly one sealed output record.

- [ ] **Step 5: Commit the runner command**

```bash
git add tools/q1263_fd_runner.py tests/test_q1263_fd_runner.py
git commit -m "feat: consume P3 v3 receipt for P4"
```

---

### Task 3: Wrapper arguments, local inode custody, and dedicated sealed capture

**Files:**
- Modify: `hunt.sh:4-447`
- Modify: `hunt.sh:2155-2374`
- Test: `tests/test_hunt_wrapper.py:1068-1832`
- Test: `tests/test_hunt_wrapper.py:4109-4454`

**Interfaces:**
- Consumes: Task 2's `p4-consume-p3` command and compact attestation.
- Produces: `P3_RECEIPT_EXPECTED_SHA256`, `P3_RECEIPT_EXPECTED_SIZE`, `P4_BIND_AUTH_LINE`, `P4_BIND_ATTESTATION`, `P4_BIND_ATTESTATION_SHA256`, and `P3_LOCAL_IDENTITY`.

- [ ] **Step 1: Write RED argument and state-isolation tests**

Add execution tests proving normal P4 rejects missing SHA, missing size, uppercase digest, nonminimal size, and qualify-only receipt identity arguments. Add a static test which requires `P4_BIND_AUTH_LINE` and forbids assigning the P4 attestation to `RECEIPT_AUTH_LINE`, `RECEIPT_ID_READY`, or `RECEIPT_PUBLISHED`.

- [ ] **Step 2: Write RED dynamic capture and replacement tests**

Extract the relevant shell functions into the established synthetic harness. Feed one canonical compact attestation through a fresh FD 196 memfd. Require successful capture to close FD 196, preserve empty P3 receipt-adoption state, create one mode-0600 attestation file, and record the exact hash. Replace the transferred receipt before or during the custody copy and require exit 2 without screen invocation; delete it after the private copy commits and require local verification to remain valid.

- [ ] **Step 3: Verify RED**

Run only the new argument, state-isolation, sealed-capture, and replacement tests. Expected failures must name the missing P4 SHA/size arguments or absent dedicated capture path, not fixture setup errors.

- [ ] **Step 4: Implement arguments and a local inode binder**

Extend usage, parsing, and mode checks. Add `P4_P3_RECEIPT_BIND_CODE` with two modes:

```text
capture TRANSFERRED_PATH EXPECTED_SHA EXPECTED_SIZE CUSTODY_OUTPUT IDENTITY_OUTPUT
verify  CUSTODY_PATH    EXPECTED_SHA EXPECTED_SIZE IDENTITY_INPUT
```

Both modes open no-follow, require one link, mode 0600, effective-user ownership, exact positive size, and exact SHA-256 while checking metadata before/open/after. `capture` copies the authenticated bytes into a create-new, fsynced mode-0600 file under `$W`, reopens and verifies that local file, then writes one canonical create-new mode-0600 JSON identity containing device, inode, size, SHA-256, uid, mode, mtime-ns, and ctime-ns. The runner consumes the private custody copy, never the transferred pathname. `verify` requires the same local signature and contents. Neither mode accepts inode continuity from another host.

- [ ] **Step 5: Replace the legacy v2 validator with sealed v3 consumption**

Remove `P3_VERIFY_CODE`. Before private builds, run the hash-bound runner through the existing `P3_RUNNER_BOOTSTRAP_CODE` and `run_tracked_auth_memfd`, but capture it with a new `capture_p4_bind_auth_output` function which writes only `P4_BIND_AUTH_LINE`. Strictly parse the compact canonical JSON into `$W/p3-v3.attestation.json`; verify exact keys, expected receipt hash/size, static authority digest, discovery-only decision, and P4 pre-GPU host identity. Extract only:

```text
P3_PROVIDER_INSTANCE
P3_GPU_UUID
P3_MACHINE_ID_SHA256
P3_HOST_FINGERPRINT_SHA256
P3_CPU_BINARY_SIZE
P3_CPU_BINARY_SHA256
P3_GPU_BINARY_SIZE
P3_GPU_BINARY_SHA256
P3_PARITY_ROWS_SIZE
P3_CPU_ROWS_SHA256
P3_GPU_ROWS_SHA256
```

Form current provider identity once as `P4_PROVIDER_INSTANCE="$PROVIDER:$INSTANCE"`; pass it as one quoted argument and never split the P3 value. Re-run local receipt `verify` immediately after attestation capture.

Define `verify_p3_v3_local_binding` in this task. It reruns the local inode binder in `verify` mode, requires the stored attestation hash, reparses the exact canonical attestation, and compares all extracted values. Replace the later legacy `verify_p3_receipt p3-final-verify` call with this function in the same commit, so Task 3 never leaves a dangling final-boundary call. Task 4 extends this already-working local boundary into the final receipt publisher.

- [ ] **Step 6: Update and bind the runner hash**

Set `P3_FD_RUNNER_SHA256` to the exact Task 2 runner file SHA-256 and update static tests to require equality with `tools/q1263_fd_runner.py`.

- [ ] **Step 7: Run focused GREEN tests and commit**

Run the new wrapper tests plus all admitted signal-registration, cleanup, and sealed-output tests. Run `bash -n hunt.sh` and `git diff --check`. Commit:

```bash
git add hunt.sh tests/test_hunt_wrapper.py
git commit -m "feat: bind P4 to sealed P3 v3 evidence"
```

---

### Task 4: Binary provenance, fresh parity, and final evidence rebind

**Files:**
- Modify: `hunt.sh:2688-2965`
- Modify: `hunt.sh:4079-4745`
- Test: `tests/test_hunt_wrapper.py:1786-1832`
- Test: `tests/test_hunt_wrapper.py:2859-3410`
- Test: `tests/test_hunt_wrapper.py:4079-4218`

**Interfaces:**
- Consumes: Task 3's attested receipt, host, binary, and parity values.
- Produces: P4-only pre-screen gates and final receipt fields bound to the v3 evidence.

- [ ] **Step 1: Write RED tests for binary and parity ordering**

Add tests that inject a valid P3 v3 attestation but change one current binary hash. Assert P4 exits before CPU/GPU parity and before the fixed-range screen. Add tests with equal fresh CPU/GPU rows that differ from the attested P3 row hash; assert exit before screen. Static ordering must be:

```text
P3 v3 bind
fresh build hashes equal P3 hashes
current GPU UUID differs from P3
fresh 256 CPU/GPU equality
fresh 256 hash equals P3 hash
fixed P4 screen
```

- [ ] **Step 2: Verify RED**

Run the new provenance and ordering tests. Expected: current code reaches a later seam because it does not compare current binary hashes with v3 attested values.

- [ ] **Step 3: Add the pre-screen gates**

Immediately after `FLT_SHA256` and `GPU_SHA256` are computed, obtain both binary sizes from the same held descriptors used for hashing and require size-plus-SHA equality with `P3_CPU_BINARY_SIZE`/`P3_CPU_BINARY_SHA256` and `P3_GPU_BINARY_SIZE`/`P3_GPU_BINARY_SHA256` in P4 mode. Preserve the existing GPU UUID distinctness check. Preserve the fresh 256-row CPU/GPU comparison, but require both output size and SHA-256 to equal the v3 attested P3 row record. No screen command may appear before all checks.

- [ ] **Step 4: Write RED final-boundary tests**

At each final boundary, replace the private P3 custody copy, local identity file, or attestation file; mutate expected size; replace the attestation with a self-consistent but unsealed forged file; or change only the opaque provider instance. Require final publication failure and preservation of `submit=CLOSED`. Delete or replace only the original transferred path after custody commits and require final publication to remain unaffected.

- [ ] **Step 5: Rebind final evidence to v3**

Before final publication:

1. run `P4_P3_RECEIPT_BIND_CODE verify` against the initial local identity;
2. require the attestation file hash to equal `P4_BIND_ATTESTATION_SHA256`;
3. parse and validate the exact compact attestation again;
4. compare its values with every in-memory P3 value and current binary/parity evidence;
5. pass receipt size, SHA-256, local identity record/hash, attestation record/hash, opaque provider instance, P3 host identities, binary hashes, and parity hashes into the final publisher.

Update the final P4 receipt schema to `pingpong-hunt-p4-receipt-v3`. Replace the legacy nested v2 P3 document checks with exact v3 receipt SHA-256/size plus the validated attestation contract. Keep the actual v3 receipt bytes in the final evidence bundle, but never execute a receipt-named path. Retain `screen_is_validator: false`, `qualification_is_validator: false`, `submit: "CLOSED"`, and the untouched-official-validation requirements.

- [ ] **Step 6: Run focused GREEN tests and commit**

Run all new provenance, parity, and final-boundary tests; existing P4 progress-chain tests; `bash -n`; and `git diff --check`. Commit:

```bash
git add hunt.sh tests/test_hunt_wrapper.py
git commit -m "feat: seal P4 provenance to P3 v3 receipt"
```

---

### Task 5: Documentation, complete verification, and immutable handoff

**Files:**
- Modify: `README.md:270-440`
- Modify: `docs/superpowers/specs/2026-08-26-q1263-p4-v3-receipt-consumer-design.md` only if implementation exposed a contradiction
- Test: `tests/test_q1263_fd_runner.py`
- Test: `tests/test_hunt_wrapper.py`

**Interfaces:**
- Consumes: all prior tasks.
- Produces: a clean frozen branch ready for independent immutable review, not a gate flip.

- [ ] **Step 1: Update the operator contract**

Document both controller-predeclared options, SHA+size cross-host continuity, fresh local inode custody, sealed FD 196 attestation, opaque provider identity, binary equality, 256-row repeat, final v3 evidence, and the unchanged P4/provider/submit hard gates. Remove legacy statements that instruct P4 to consume `pingpong-hunt-p3-receipt-v2`.

- [ ] **Step 2: Run the focused macOS suites**

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests.test_q1263_fd_runner.QualificationTests \
  tests.test_q1263_fd_runner.CustodyTests \
  tests.test_hunt_wrapper.HuntArgumentTests \
  tests.test_hunt_wrapper.HuntStaticContractTests
```

Expected: all applicable tests pass; Linux-only tests are explicit expected skips.

- [ ] **Step 3: Run the complete Linux suites with warnings as errors**

```bash
docker run --rm --init --network none \
  -v "$PWD:/work:ro" -w /work python:3.13-slim \
  /usr/local/bin/python -W error -m unittest -v \
  tests.test_q1263_fd_runner tests.test_hunt_wrapper
```

Expected: all tests pass with only explicitly justified platform/toolchain skips.

- [ ] **Step 4: Freeze evidence**

Run:

```bash
bash -n hunt.sh
git diff --check
git status --short
git rev-parse HEAD^{commit} HEAD^{tree}
shasum -a 256 hunt.sh tools/q1263_fd_runner.py \
  tests/test_hunt_wrapper.py tests/test_q1263_fd_runner.py README.md
```

Expected: clean worktree and one exact hash per listed file.

- [ ] **Step 5: Commit documentation and request immutable review**

```bash
git add README.md docs/superpowers/specs/2026-08-26-q1263-p4-v3-receipt-consumer-design.md
git commit -m "docs: bind P4 operator flow to P3 v3"
```

If the design file did not change, stage only `README.md`. Hand the exact commit, tree, parent chain, file hashes, test receipts, and diff scope to an independent read-only reviewer. Do not push, flip `P4_HARD_NACK`, launch a provider, validate a candidate, or submit from this plan.
