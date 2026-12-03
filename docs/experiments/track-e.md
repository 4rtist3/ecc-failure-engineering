# Track E — ECDSA nonce leakage → Hidden Number Problem

## E01 — Protocol and leak models

The attacker observes ECDSA signatures `(h, r, s)` plus a public **constraint** on the signing nonce `k`, and recovers the private key `d`. Five leak models are distinguished; M6 solves the first and uses the last as a baseline control:

| Model | Constraint on k | Solved by |
|---|---|---|
| **msb_zero** (chosen first) | top `b` bits of k are 0, so `0 ≤ k < 2^(bitlen(n)−b)` | HNP lattice (this track) |
| lsb_known | low bits of k known | declared only (future) |
| bounded | `k < B` general | declared only |
| bias | k statistically skewed | declared only |
| reuse | two signatures share k | baseline C (closed form) |

**Hash interpretation.** `z = SHA-256(msg)` truncated to `bitlen(n)` high bits (`e >> (256 − bitlen(n))`), matching ECDSA's leftmost-bits rule. **Scalar encoding** is big-endian mod n.

**Curve separation.** The application wallet signs with **secp256k1**; the historical PuTTY CVE (biased P-521 nonce) is a *separate* dataset — a P-521 recovery never signs an EVM order (E07). Each dataset is tagged with exactly one leak model; they do not share one embedding.

**Config schema (E).** `{curve, sample_count, params:{zero_msb_bits, block_size}}`; the key, nonces and the secret seed live only in `truth/` (EV04), so the public run seed never reveals the key.

## E02–E04 — Generator, solver, evaluator

- **Generator** (`lab/track_e/generator/`): profile `biased` emits D3 with `zero_msb_bits` high nonce bits zero; profile `secure` forces full-entropy nonces (the control). Public artifacts carry only `r, s, z, Q` and the bound.
- **Solver** (`lab/track_e/solver/solve_e.py`): builds the Boneh–Venkatesan / Howgrave-Graham–Smart lattice with a **Kannan embedding**, scaled by `n` to stay integral, dimension `m + 2` for `m` signatures; reduces with **LLL** (fpylll 0.6.4; BKZ dropped in Track E+, recentering makes LLL sufficient). Reports lattice dimension and bound bits.
- **Evaluator** (`lab/track_e/evaluator/`): independent — verifies `d·G == Q` (Q from truth), matches the key fingerprint, **and** signs a holdout message with the candidate and checks it verifies under Q (E04/EV09), so a candidate that only fits the training signatures cannot pass. Reference signing/verification is the generic `lab/common/ecdsa.py`.

## E05 — Sweep (success rate × bias/sample, 10 seeds, 95% Wilson CI)

| Curve | zero MSB bits | signatures | success | rate | 95% CI |
|---|---|---|---|---|---|
| toy32 | 8 | 6 | 10/10 | 1.00 | [0.72, 1.00] |
| toy32 | 8 | 4 | 0/10 | 0.00 | [0.00, 0.28] |
| toy32 | 6 | 8 | 10/10 | 1.00 | [0.72, 1.00] |

The grid is fixed **before** running (`run_e.GRID`); every trial is kept, including the too-few-signatures config (4 signatures for a 32-bit key with 8 leaked bits is below the ~⌈32/8⌉ threshold, so recovery fails). Reproduce: `uv run python -m lab.track_e.experiments.run_e` (writes `runs/track-e/<ts>/sweep.json`). Lattice: Kannan embedding, scale `n`, LLL (fpylll 0.6.4; see Track E+ ADR 0012). The secp256k1-scale recovery (60 signatures, 8-bit bias) runs as a `slow` test.

## E06 — Fixed signer (deterministic nonce)

A FIXED signer using deterministic RFC6979-style nonces (`k = HMAC-SHA256(d, msg) mod n`, full entropy) is re-tested with the attacker still assuming an 8-bit MSB bias: the lattice is built on a false bound and recovery **fails within budget** (`no_recovery_in_budget`). This is recorded as a budget limit, **not** as "the key was saved": patching the nonce prevents only *future* leakage — a key already exposed by biased signatures stays compromised (`old_key_still_exposed = True`). See `lab/track_e/experiments/fixed/`.

## E07 — Swap impact (crypto-level; on-chain is M4)

A secp256k1 key **genuinely recovered** via the HNP lattice is loaded into `eth_account` and used to sign a holdout EIP-712 `SwapOrder` redirecting funds to an attacker-chosen lab recipient; the Router's strict verifier (`recover_strict`) recovers the owner from the signature, so the order **would be accepted**. This demonstrates that nonce leakage on the wallet's own curve (secp256k1) is a full wallet compromise — unlike Track D, which only breaks envelope confidentiality. Only a genuinely recovered **secp256k1** key is used; a P-521 recovery never signs an EVM order. The on-chain execution and balance change depend on the DApp integration (U07) and are completed in M4 — labelled `integration_incomplete(M4/U07)`. See `tests/integration/lab-signer-swap/`.
