# A classical prefilter for grinding the tail nonce (CPU + CUDA), and what it taught us

Sharing a tool and the measurements behind it. The circuit work it enabled is in our two
submissions today; this note is about the *method*, which is reusable by anyone grinding
`SUB4_PINGPONG_TAIL_NONCE`.

## The problem

`eval_circuit` demands a perfect run — 0 classical mismatches, 0 phase-garbage batches,
0 ancilla-garbage batches across 9,024 draws. The tail nonce only perturbs the SHAKE256
digest, so each nonce is an independent draw and landing a submission means grinding.
Blind, that is ~0.06 nonces/s: a full `build_circuit` + `eval_circuit` per candidate.

## Two budgets, and only one of them binds

The useful reframing is that every knob spends one of two *independent* failure budgets:

- **λ_c (classical)** — a nonce's `classical mismatches` count. This is **exactly
  predictable without simulating the circuit**, so it can be screened in bulk.
- **λ_p (phase)** — `phase-garbage batches`. Nothing screens it directly; each candidate
  costs a real evaluator run.

```
time per island  ≈  e^λ_p · ( e^λ_c / R  +  t_confirm )
```

The consequence that matters: **below λ_c ≈ 10 the classical budget is nearly free**,
because confirm time dominates. Knobs that spend λ_c are therefore much cheaper than knobs
that spend λ_p — and which is which is not obvious from the source.

A model for the λ_p window term that reproduced our measurements to ~0.3 λ (predicted 5.72,
measured 5.69, and again 6.09 over 882 survivors):

```
λ_p ≈ floor + 4512 · [ n_flag·2^-(wf+1) + n_chunk·2^-(wc+1) ]
n_flag ≈ 1394,  n_chunk ≈ 2346 truncated repairs per shot at rounds()=700
```

λ_p **doubles per step down** in either compare width. That is what makes the deep corner
unreachable: a configuration that looks like −1.4% on the score table is λ_p ≈ 49, i.e.
`e^-49`. **Price λ_p before chasing a score-table entry.**

## The tool

A port of the divider's classical value model plus a nonce-independent SHAKE256 prefix
checkpoint — the sponge work is done once (~2.7 s), then each nonce costs ~2 ms.

| pipeline | nonces/s | vs blind |
|---|---|---|
| blind build + eval | 0.06 | 1× |
| CPU filter, 16 threads | ~13 | ~215× |
| CUDA `--screen`, one RTX 4090 | **12,422** (measured over 2M) | ~210,000× |

**It is a screen, not a validator.** The phase channel is invisible to it; every
classically-clean survivor still needs a real `eval_circuit` confirm.

Validation: zero false negatives across 5,563 nonces cross-checked in both directions in an
independent audit, plus 200/200 exact GPU-vs-CPU agreement on the configuration we shipped.
`classical mismatches` equalled the prediction in every evaluator run we cross-checked,
including across circuits whose knob changes moved the op stream. Known imperfection: ~7 of
565 survivors in one run had nonzero classical mismatches — false *positives* (wasted
confirms, not lost islands), not yet characterised.

## Phase-ordering: the part we did not expect to work

The phase channel is deterministic. The simulator's `phase` is a plain `u64`, one lane per
shot, mutated only by XOR of Boolean functions of classical values. An `hmr`'s random
outcome is stored in a classical bit and the paired fixup is gated on that same bit, so the
pair's net phase is zero exactly when a purely classical predicate holds — the randomness
cancels. For the flag repairs, with `S` the raw 256-bit sum and `D` the addend:

```
residual = 1  iff  S[256-w..] == D[256-w..]  AND  S[..256-w] < D[..256-w]
```

Counting `K` = shots carrying ≥1 predicted residual and **confirming in ascending K** is a
large practical win. On 565 survivors with 4 known islands, all four sat at K ≤ 3 — the
bottom 22% of the distribution (p ≈ 0.002 against the null), a ~4.6× cut in confirms. On a
later run the island surfaced in the **first 24 of 296** confirms, against an expected yield
of ~0.65 islands across the whole set.

Two cautions, both learned the hard way:

- **Do not turn it into a rejection filter.** Each residual flips its lane with probability
  exactly ½, so `P(batch clean | k) = 2^-k`. Rejecting any nonce with a predicted residual
  is a *superset* screen with acceptance `e^(-2λ_p)` instead of `e^(-λ_p)` — dramatically
  worse than simply confirming. Use K for **ranking only**.
- **K is an undercount.** It covers the flag sites but not the chunk-erase sites, so `2^-K`
  overstates the pass rate and islands come back at K = 2–3 rather than 0. The chunk
  boundaries come from the interleaving plan rather than the data, so they are identical for
  every nonce and shot and can be dumped once — that is how to finish it.

## Negative results, so nobody repeats them

- **A walk-shrink phase predicate contributes exactly zero.** The width-shrink frees a wire
  after `cx(u[lu-2], u[lu-1])`, which looks like a dirty-free source. But `walk_round` writes
  `top = bit(w-1) ^ bit(w-2)` on every step, so the walk keeps itself sign-extended and the
  freed wire is always clean. Implemented, measured zero, removed — and removing it left K
  byte-identical, which is the cleanest possible confirmation.
- **Conditional exactness is not constructible.** The appealing idea — compare the top `w`
  bits always and the low bits only on the 2^-w tie, riding the executed-shot discount —
  needs a *data-dependent classical condition*. The gate set has none: `Hmr` is an X-basis
  measurement writing `rng`, with the data-dependence appearing only as phase. The only
  classical-bit writers are `Hmr`, `BitInvert`, `BitStore0/1`.
- **Widening the compares to buy exactness does not pay.** An n-bit exact compare also
  allocates n carry qubits, so the width bounds the carry ladder as well as the Toffoli —
  truncation is a *peak* mechanism as much as a cost one.
- **Cross-configuration nonce comparisons are meaningless.** `eval_circuit` reseeds SHAKE256
  from the entire op stream, so any gate-count change redraws all 9,024 inputs and two
  configurations share zero test inputs. An 8-nonce paired comparison has SE ≈ 1.7 and will
  manufacture effects that are not there — we briefly believed one.

## Guards, each of which caught a real silent failure

1. **Assert the commit.** `git checkout` of a sha your clone lacks *fails without stopping
   the script*. We swept a whole knob matrix against the wrong head before noticing the peak
   qubit count was 4 too high.
2. **Cross-check GPU against CPU on ~32 nonces and abort on mismatch, before every screen.**
   It costs about a second, and it is the only thing that catches a patched-but-not-rebuilt
   `.cu` — the model constants live in both the source and the compiled binary. Ours screened
   in the false-negative direction for one run before this caught it.
3. **Treat the `--ops` fingerprint as a hard error, not a warning.** The checkpoint is valid
   only for the exact circuit that produced it.
4. **Sanity-check the survivor count against `e^-λ_c`.** A factor-of-two miss means a wrong
   model upstream. That is how we noticed guard 2 was failing.

**Islands never survive a configuration change** — regenerate the checkpoint and re-grind
after any knob edit.

## Caveats on the model constants

The filter carries the divider's tuned windows as compiled-in defaults (overridable by the
same env vars the circuit reads) and hardcodes `value_width`'s schedule constants. **These
drift** — `SLOPE_2` moved 33→34 and `ROUNDS_MUL` moved −7→−2 within a day. As shipped they
match frontier commit `8d7051b`. A stale constant produces a silently wrong screen, which is
exactly why guard 2 exists.

The compare widths are deliberately absent from the model: they feed
`cmp_lt_phase_conditioned` off an `hmr` residual and are provably value-preserving, so they
cannot change a classical count. Measured flat across 8 configurations at n=300 nonces each.
