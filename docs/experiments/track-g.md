# Track G — Signature verifier policy and replay

## G01 — Signature taxonomy and policy

The corpus is built over one signing scheme (secp256k1 ECDSA, the EVM scheme the Router uses) and compared across verifier policies. Every fixture fixes the **same message bytes, scheme and curve** so differences reflect policy, not an accidental hash-vs-plaintext or scheme mismatch.

### Classes

| Class | Meaning | Example |
|---|---|---|
| `valid` | canonical signature, low-s, in range | a correct ECDSA `(r, s)` with `s ≤ n/2` |
| `malleable` | cryptographically valid but non-canonical | the high-s twin `s' = n − s` |
| `range` | out-of-range scalar | `r = 0`, `s = 0`, or `s ≥ n` |
| `encoding` | wrong serialization | raw65 where DER is expected, or extra bytes |
| `length` | truncated/padded signature bytes | 63- or 66-byte blob |
| `field` | a signed field was changed after signing | recipient / domain / nonce mutated, so the signature no longer matches the message |

### Verdict vocabulary

A verifier adapter returns exactly one of:

- `accept` — signature valid under this policy.
- `reject` — signature invalid under this policy (a *deliberate* rejection).
- `error` — the adapter crashed, timed out, or could not run. **Never** counted as a safe reject.
- `n_a` — the scheme/curve is not supported by this adapter (e.g. an Ed25519 verifier given a secp256k1 input). Not a forgery, not a rejection.

### Support matrix (policies vs scheme)

| Policy / verifier | secp256k1 ECDSA | Ed25519 |
|---|---|---|
| `strict_evm` (low-s enforced, `0<r,s<n`) | supported | `n_a` |
| `lax_evm` (high-s accepted) | supported | `n_a` |
| `ed25519` | `n_a` | supported |

The EVM on-chain policy is strict low-s plus replay protection by order nonce and orderHash (matching `SwapRouter`, M2). A difference between two libraries on the same bytes is a *policy* difference (e.g. low-s), not automatically a forgery — unsupported combinations are `n_a`, and a library crash is `error`, so neither inflates a bypass claim. See [docs/adr/0008-track-g-verifier-policy.md](../adr/0008-track-g-verifier-policy.md).

## G02–G03 — Mutations and adapters

See `lab/track_g/mutations/` (D5 fixtures, each with bytes/message/pubkey/provenance and an expected policy label) and `lab/track_g/adapters/` (normalized verifier bank producing the acceptance matrix).

## G04 — Replay / authorization

On-chain evidence lives in `contracts/test/trackg/Replay.t.sol` (4 tests, run with `forge test --match-path 'test/trackg/*'`). It records that a cryptographically well-formed signature does **not** create a second state change:

| Case | Crypto status | Business outcome | Router revert | Reserves / nonce |
|---|---|---|---|---|
| replay a spent order (same sig) | valid ECDSA | rejected | `InvalidNonce` | unchanged |
| malleable high-s twin of a fresh order | valid ECDSA (non-canonical) | rejected | `InvalidSignature` (strict low-s) | unchanged |
| recipient changed after signing | valid ECDSA over old digest | rejected | `InvalidSignature` | unchanged |
| wrong domain chainId | valid ECDSA, wrong domain | rejected | `InvalidSignature` | unchanged |

Crypto acceptance (a well-formed ECDSA signature) is therefore distinct from business acceptance (a state-changing swap): the Router gates on nonce, domain and strict low-s, so neither replay nor malleability yields a second swap. The backend idempotency layer (M3) blocks duplicate submission before the chain.

## G05 — Fixed policy and regression

Running the D5 corpus through the lax policy (before) and the strict EVM policy (fixed):

| Fixture | class | lax (before) | strict (fixed) |
|---|---|---|---|
| G-valid-0 | valid | accept | accept |
| G-malleable-0 | malleable | **accept** | reject |
| G-range-0 | range | reject | reject |
| G-field-0 | field | reject | reject |
| G-encoding-0 | encoding | reject | reject |
| G-length-0 | length | reject | reject |

The fix **closes** the malleable (high-s) gap and **regresses nothing** (`regressions == []`): the valid control still accepts. Replay is prevented separately by the order nonce / orderHash on-chain (G04). Reproduce: `uv run python -m lab.track_g.experiments.run_g` (writes `runs/track-g/<ts>/before_after.json`).
