# Track D — Invalid-curve / small-subgroup attack on an ECDH receiver

## D01 — Experiment protocol

**Scope families.** The lab separates four ECDH settings and this track exercises the first:

| Family | Role in M5 | Curve |
|---|---|---|
| toy | main experiment (recover a real scalar) | `toy-p256-shaped` — y²=x³+2x+54 over F₆₅₅₁₉, prime order 65357, cofactor 1 |
| P-256 | production receiver shape (structure mirrored by the toy) | secp256r1 — not run here (full-size DLP) |
| SECT (binary) | noted for taxonomy only | — |
| historical | adapter, deferred to M8 | library-specific |

The toy curve is structurally a P-256-shaped short-Weierstrass curve (prime order, cofactor 1) but small enough that point counting and residue recovery run in-process; results are *not* extrapolated to P-256. See [docs/adr/0007-track-d-oracle-model.md](../adr/0007-track-d-oracle-model.md).

**Attacker capability (what the oracle actually gives).** The attacker may send an arbitrary point `P` to the receiver and observe one bit: whether a guessed shared secret is accepted. The API does **not** return `d·P`. Concretely the receiver computes `S = d·P` and the attacker, for a candidate residue `a`, learns only whether `a·P == S`. For a point of small prime order `r` on an invalid curve, iterating `a ∈ [0, r)` reveals `d mod r`. The EC addition law uses only the coefficient `a`, so a point that lies on a *different* curve `E_{a,b'}` is processed with the same formulas — this is the invalid-curve flaw.

**Observables vs debug.** The only observable in a real experiment is accept/reject (`oracle_transcript.jsonl`). The scalar, the shared point, and `d mod r` are never written to the public run directory; the receiver's key lives in `truth/` (0700) and is read only by the independent evaluator. Residue values that appear in `candidate.json` are the solver's *own* deductions from accept/reject, not oracle output.

**Key reuse / authorization.** The receiver reuses one static ECDH key across envelopes (a realistic JWE ECDH-ES receiver). Recovering it is a confidentiality break on the envelope layer; it is **not** the wallet's signing key and grants no authority to move funds (see D05).

## D02–D04 — Generator, target, solver

- **D4 corpus** ([data/public-corpus/D4/points.json](../../data/public-corpus/D4/points.json)): valid controls (on-curve, correct subgroup), infinity, out-of-range, off-curve (wrong curve, large order), and subgroup points (small prime order on the smooth invalid curves b∈{1,6}). Each fixture carries the classification a reference checker (`classify_point`) must reproduce, so an over-rejecting fixed target is detectable against the valid controls.
- **Target** (`lab/track_d/target.py`): one static key `d` from the OS CSPRNG (not the run seed — EV04). The vulnerable oracle skips the on-curve check; the fixed oracle rejects any non-valid point *before* the scalar multiplication.
- **Solver** (`lab/track_d/solver/solve_d.py`): queries the oracle for each small-order point, records accepting residues, CRT-combines only primes with **exactly one** accepting residue, and reports a partial result (`d = null`) when coverage is insufficient or a prime is ambiguous. It never guesses a residue under ambiguity.

The available small primes {3, 7, 11, 37, 53} multiply to 452991 > 65357, so CRT pins `d` uniquely in [0, n).

## D05 — Before / after (vulnerable vs fixed)

Same input, same budget, same 111 oracle queries (sum of the subgroup orders):

| Receiver | Oracle queries | Residues recovered | Outcome (evaluator) |
|---|---|---|---|
| vulnerable (no point validation) | 111 | 5 of 5 | **recovered** — evaluator confirms `d·G == Q` and the truth fingerprint |
| fixed (validates on-curve + subgroup before `d·P`) | 111 | 0 of 5 | **not_recovered** — every invalid point rejected, no residue leaks |

Reproduce: `uv run python -m lab.track_d.experiments.run_d` (writes `runs/track-d/<ts>/comparison.json`). The evaluator is independent — it reads `Q` from the target's record in `truth/`, verifies `d·G == Q`, and matches the key fingerprint; the solver's claim alone is never trusted.

**Regression / over-rejection control.** The fixed receiver still accepts the valid controls (honest ECDH path in `test_track_d_oracle.py::test_both_accept_honest_valid_path`), so the fix blocks the attack without breaking legitimate key agreement.

**Application impact.** A recovered static ECDH receiver key lets an attacker derive the ECDH-ES shared secret and **decrypt JWE order envelopes** addressed to that key — a confidentiality break on the submission channel. It does **not** reveal the user's wallet signing key, so it cannot forge an EIP-712 order or move funds; authorization is unaffected. This separation is asserted in `run_d.compare(...)["impact"]` (`breaks=confidentiality_envelope`, `not=wallet_authorization`).

**Historical adapter.** Library-specific invalid-curve cases (advisory versions) are recorded separately under Track H / M8; they are not merged into these synthetic results.
