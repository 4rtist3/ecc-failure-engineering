"""D3 — signature/nonce corpus (Revised spec §12 D3).

Two **synthetic, class-level** sets:
  * P-521 with the PuTTY 9-bit zero-MSB bias (CVE-2024-31497 class, not a PuTTY binary);
  * toy32 with the same leak model for fast regression.
Truth isolation: the public artifact withholds the ground-truth VALUES (private key, nonces) and
carries only what a solver legitimately needs (pubkey Q, signatures, leak class); the evaluator
checks a claimed key by dG == Q. The generation seeds are NOT withheld: they are committed in this
file (`SETS`, and the control builders' default arguments), so these lab keys and nonces are
regenerable from source by anyone holding the repo. These are lab keys, never a real-world key.
Regeneration stays deterministic for the generator's own tests.
Each set carries key_id, curve, signer_version, nonce_class, leaked_bits_class, pubkey and
signatures (msg_hash, r, s, repeated_r).
"""

import argparse
import json
from pathlib import Path

import random

from lab.common.curves import load_d1
from lab.common.ec import mul
from lab.common.ecdsa import sign as ecdsa_sign, verify as ecdsa_verify
from lab.common.hashing import sha256_int, sha256_text
from lab.track_e.experiments.fixed.run_fixed import deterministic_signatures
from lab.track_e.hnp import biased_signatures

ROOT = Path(__file__).resolve().parents[2]
OUT_PATH = ROOT / "data" / "public-corpus" / "D3" / "biased-signatures.json"

#: How the spec's flat minimum-field row is stored (same convention as D6's `spec_field_mapping`).
SPEC_FIELD_MAPPING = (
    "Revised spec §12 D3 minimum fields: key_id, curve, msg_hash, r, s, nonce_class, repeated_r, "
    "leaked_bits_class, signer_version. One set carries many signatures, so the spec's flat row is split "
    "across two levels: key_id, curve, nonce_class, leaked_bits_class and signer_version live on `sets[]`; "
    "msg_hash, r, s and repeated_r live on `sets[].signatures[]`."
)

# (set_id, curve, count, zero_msb_bits, seed)
SETS = [
    ("D3-p521-msb9-80", "P-521", 80, 9, 20240415),
    ("D3-toy32-msb8-40", "toy32", 40, 8, 7),
]
# The two control sets (Revised spec D3 asks for a negative control; the nonce-reuse set is the
# algebraic positive one). D3-rfc6979-toy32-40 is the genuine negative control (no bias -> the HNP
# solver must not recover). D3-nonce-reuse-toy32-2 is a POSITIVE algebraic control: full nonce reuse
# recovers the key in closed form. The tuple therefore holds one of each and is not named "negative".
CONTROL_SETS = ("D3-rfc6979-toy32-40", "D3-nonce-reuse-toy32-2")

# What the artifact honestly withholds: the key/nonce VALUES. The seeds that regenerate them are
# committed in this file, so the emitted claim must never say the seed is unpublished.
GROUND_TRUTH = ("withheld (the private key and nonce VALUES are not in this artifact); the generation "
                "seed IS committed in lab/corpus/d3_signatures.py, so these lab keys are regenerable "
                "from source; verify a claimed key by dG == Q")


def _source_label(curve_name: str) -> str:
    """Provenance label per curve: a toy32 set must never claim to be a P-521 (PuTTY) case."""
    if curve_name == "P-521":
        return "synthetic (class-level PuTTY P-521 bias; not a historical PuTTY build)"
    return (f"synthetic (same msb_zero leak model on the lab {curve_name} curve; "
            "not a historical PuTTY build)")


def _key_id(Q) -> str:
    return "sha256:" + sha256_text(f"{Q[0]}:{Q[1]}")[:32]


def build_set(set_id: str, curve_name: str, count: int, zero_msb_bits: int, seed: int) -> dict:
    c = load_d1()[curve_name]
    d, Q, sigs = biased_signatures(c, count, zero_msb_bits, seed)
    # ground truth stays in memory only; `assert` sẽ biến mất dưới python -O nên tự kiểm này phải raise.
    if mul(c, d, c.G) != Q:
        raise RuntimeError("biased_signatures returned a key that does not match its public key")
    signatures = _sig_rows(sigs)
    return {
        "set_id": set_id,
        "source_type": "synthetic",
        "source_label": _source_label(curve_name),
        "curve": curve_name,
        "signer_version": "lab-biased-signer/1.0",
        "nonce_class": f"msb_zero_{zero_msb_bits}",
        "leaked_bits_class": f"msb_zero_{zero_msb_bits}",
        "count": len(signatures),
        "key_id": _key_id(Q),
        "pubkey": {"x": str(Q[0]), "y": str(Q[1])},
        "signatures": signatures,
        "ground_truth": GROUND_TRUTH,
    }


def _sig_rows(sigs) -> list[dict]:
    seen_r = set()
    signatures = []
    for h, r, s in sigs:
        repeated = r in seen_r
        seen_r.add(r)
        signatures.append({"msg_hash": f"{h:064x}", "r": str(r), "s": str(s), "repeated_r": repeated})
    return signatures


def build_rfc6979_control(set_id: str = CONTROL_SETS[0], curve_name: str = "toy32",
                          count: int = 40, seed: int = 101) -> dict:
    """Negative control: deterministic RFC 6979 nonces (full entropy, distinct messages).

    The HNP solver assumes an MSB bias; on these signatures that assumption is false, so the
    expected outcome is no recovery. No key or nonce value leaves the generator; the seed is a
    committed default argument, so this lab key is regenerable from source.
    """
    c = load_d1()[curve_name]
    d, Q, sigs = deterministic_signatures(c, count, seed)
    # ground truth stays in memory only; `assert` sẽ biến mất dưới python -O nên tự kiểm này phải raise.
    if mul(c, d, c.G) != Q:
        raise RuntimeError("deterministic_signatures returned a key that does not match its public key")
    return {
        "set_id": set_id,
        "source_type": "synthetic",
        "source_label": "synthetic negative control: RFC 6979 deterministic nonces (no nonce bias)",
        "curve": curve_name,
        "signer_version": "lab-rfc6979-signer/1.0",
        "nonce_class": "rfc6979_deterministic",
        "leaked_bits_class": "none",
        "control": "negative_no_bias_rfc6979",
        "expected_solver_outcome": "no_recovery (HNP msb_zero assumption is false)",
        "count": len(sigs),
        "key_id": _key_id(Q),
        "pubkey": {"x": str(Q[0]), "y": str(Q[1])},
        "signatures": _sig_rows(sigs),
        "ground_truth": GROUND_TRUTH,
    }


def build_nonce_reuse_control(set_id: str = CONTROL_SETS[1], curve_name: str = "toy32",
                              seed: int = 202) -> dict:
    """Positive (algebraic) control: two signatures over different messages reuse the same nonce k.

    Full reuse (not an MSB bias) is algebraically recoverable from the repeated r, so this is a
    successful closed-form recovery, not a negative control. The public set exposes only Q and the
    signatures (no key or nonce value); the seed is a committed default argument, so this lab key
    is regenerable from source, and a verifier can check the recovered key by dG == Q.
    """
    c = load_d1()[curve_name]
    rng = random.Random(seed)
    while True:
        d = 1 + rng.randrange(c.n - 1)
        k = 1 + rng.randrange(c.n - 1)
        h1 = sha256_int(b"D3-nonce-reuse-msg-0") % c.n
        h2 = sha256_int(b"D3-nonce-reuse-msg-1") % c.n
        try:
            r1, s1 = ecdsa_sign(c, d, h1, k)
            r2, s2 = ecdsa_sign(c, d, h2, k)
        except ValueError:
            continue  # degenerate (d, k): sign() refuses to return an invalid (r, s) — draw another pair
        break
    # r = x(k·G) mod n chỉ phụ thuộc k nên hai chữ ký cùng nonce luôn cùng r; nếu không thì tập "nonce
    # reuse" sai (repeated_r sẽ là False). Bất biến, nên raise chứ không assert (assert mất dưới python -O).
    if r1 != r2:
        raise RuntimeError("nonce-reuse control: the two signatures do not share r")
    Q = mul(c, d, c.G)
    if not (ecdsa_verify(c, Q, h1, r1, s1) and ecdsa_verify(c, Q, h2, r2, s2)):
        raise RuntimeError("nonce-reuse control: the signatures do not verify under the public key")
    return {
        "set_id": set_id,
        "source_type": "synthetic",
        "source_label": "synthetic positive control: nonce reuse across two messages (algebraic recovery, not an MSB bias)",
        "curve": curve_name,
        "signer_version": "lab-reuse-signer/1.0",
        "nonce_class": "reused_nonce",
        "leaked_bits_class": "full_nonce_reuse",
        "control": "positive_algebraic_nonce_reuse",
        "expected_solver_outcome": "algebraic recovery from repeated_r (not HNP)",
        "count": 2,
        "key_id": _key_id(Q),
        "pubkey": {"x": str(Q[0]), "y": str(Q[1])},
        "signatures": _sig_rows([(h1, r1, s1), (h2, r2, s2)]),
        "ground_truth": GROUND_TRUTH,
    }


def build_d3() -> dict:
    return {
        "schema_version": 1,
        "description": "D3: biased-nonce ECDSA signature corpus (Track E / CVE-2024-31497 class) with a negative control (RFC 6979 no-bias) and a positive algebraic control (nonce reuse).",
        "source_type": "synthetic",
        "spec_field_mapping": SPEC_FIELD_MAPPING,
        "sets": [build_set(*s) for s in SETS] + [build_rfc6979_control(), build_nonce_reuse_control()],
    }


def write_d3(out: Path = OUT_PATH) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_d3(), indent=2, ensure_ascii=False) + "\n")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT_PATH)
    args = ap.parse_args()
    print(write_d3(out=args.out))
