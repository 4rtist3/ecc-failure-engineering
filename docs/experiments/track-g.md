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

(Filled after the on-chain evidence task — crypto acceptance vs business acceptance, state before/after.)

## G05 — Fixed policy and regression

(Filled after the fixed-policy task — before/after matrix and regression suite.)
