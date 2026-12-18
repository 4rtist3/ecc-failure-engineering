"""D3 — signature/nonce corpus (Revised spec §12 D3).

Two **synthetic, class-level** sets:
  * P-521 with the PuTTY 9-bit zero-MSB bias (CVE-2024-31497 class, not a PuTTY binary);
  * toy32 with the same leak model for fast regression.
Truth isolation: neither the ground truth (private key, nonces) NOR the key-generation seed that
regenerates it is written to the public artifact; `SETS` seeds are generator-side inputs only. The
public set carries what a solver legitimately needs (pubkey Q, signatures, leak class); the evaluator
checks a claimed key by dG == Q. Regeneration stays deterministic for the generator's own tests.
Each set carries key_id, curve, signer_version, nonce_class, leaked_bits_class, pubkey and
signatures (msg_hash, r, s, repeated_r).
"""

import argparse
import hashlib
import json
from pathlib import Path

import random

from lab.common.curves import load_d1
from lab.common.ec import mul
from lab.common.ecdsa import sign as ecdsa_sign, verify as ecdsa_verify
from lab.track_e.hnp import biased_signatures

ROOT = Path(__file__).resolve().parents[2]
OUT_PATH = ROOT / "data" / "public-corpus" / "D3" / "biased-signatures.json"

# (set_id, curve, count, zero_msb_bits, seed)
SETS = [
    ("D3-p521-msb9-80", "P-521", 80, 9, 20240415),
    ("D3-toy32-msb8-40", "toy32", 40, 8, 7),
]
# Negative controls (Revised spec D3: "đối chứng âm tính"): no bias and full nonce reuse.
NEGATIVE_CONTROLS = ("D3-rfc6979-toy32-40", "D3-nonce-reuse-toy32-2")


def _key_id(Q) -> str:
    return "sha256:" + hashlib.sha256(f"{Q[0]}:{Q[1]}".encode()).hexdigest()[:32]


def build_set(set_id: str, curve_name: str, count: int, zero_msb_bits: int, seed: int) -> dict:
    c = load_d1()[curve_name]
    d, Q, sigs = biased_signatures(c, count, zero_msb_bits, seed)
    assert mul(c, d, c.G) == Q  # ground truth stays in memory only
    seen_r = set()
    signatures = []
    for h, r, s in sigs:
        repeated = r in seen_r
        seen_r.add(r)
        signatures.append({
            "msg_hash": f"{h:064x}",
            "r": str(r),
            "s": str(s),
            "repeated_r": repeated,
        })
    return {
        "set_id": set_id,
        "source_type": "synthetic",
        "source_label": "synthetic (class-level PuTTY P-521 bias; not a historical PuTTY build)",
        "curve": curve_name,
        "signer_version": "lab-biased-signer/1.0",
        "nonce_class": f"msb_zero_{zero_msb_bits}",
        "leaked_bits_class": f"msb_zero_{zero_msb_bits}",
        "count": len(signatures),
        "key_id": _key_id(Q),
        "pubkey": {"x": str(Q[0]), "y": str(Q[1])},
        "signatures": signatures,
        "ground_truth": "withheld (key, nonces and generation seed are not published); verify a claimed key by dG == Q",
    }


def _sig_rows(sigs) -> list[dict]:
    seen_r = set()
    signatures = []
    for h, r, s in sigs:
        repeated = r in seen_r
        seen_r.add(r)
        signatures.append({"msg_hash": f"{h:064x}", "r": str(r), "s": str(s), "repeated_r": repeated})
    return signatures


def build_rfc6979_control(set_id: str = NEGATIVE_CONTROLS[0], curve_name: str = "toy32",
                          count: int = 40, seed: int = 101) -> dict:
    """Negative control: deterministic RFC 6979 nonces (full entropy, distinct messages).

    The HNP solver assumes an MSB bias; on these signatures that assumption is false, so the
    expected outcome is no recovery. No key/nonce/seed leaves the generator (truth withheld).
    """
    from lab.track_e.experiments.fixed.run_fixed import deterministic_signatures

    c = load_d1()[curve_name]
    d, Q, sigs = deterministic_signatures(c, count, seed)
    assert mul(c, d, c.G) == Q  # ground truth stays in memory only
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
        "ground_truth": "withheld (key, nonces and generation seed are not published); verify a claimed key by dG == Q",
    }


def build_nonce_reuse_control(set_id: str = NEGATIVE_CONTROLS[1], curve_name: str = "toy32",
                              seed: int = 202) -> dict:
    """Negative control: two signatures over different messages reuse the same nonce k.

    Full reuse (not an MSB bias) is algebraically recoverable from the repeated r; the public set
    exposes only Q and the signatures (no d, k or seed), and a verifier can check the recovered key by dG == Q.
    """
    c = load_d1()[curve_name]
    rng = random.Random(seed)
    while True:
        d = 1 + rng.randrange(c.n - 1)
        k = 1 + rng.randrange(c.n - 1)
        h1 = int.from_bytes(hashlib.sha256(b"D3-nonce-reuse-msg-0").digest(), "big") % c.n
        h2 = int.from_bytes(hashlib.sha256(b"D3-nonce-reuse-msg-1").digest(), "big") % c.n
        r1, s1 = ecdsa_sign(c, d, h1, k)
        r2, s2 = ecdsa_sign(c, d, h2, k)
        if r1 == r2 and s1 and s2 and r1:
            break
    Q = mul(c, d, c.G)
    assert ecdsa_verify(c, Q, h1, r1, s1) and ecdsa_verify(c, Q, h2, r2, s2)
    return {
        "set_id": set_id,
        "source_type": "synthetic",
        "source_label": "synthetic negative control: nonce reuse across two messages (not an MSB bias)",
        "curve": curve_name,
        "signer_version": "lab-reuse-signer/1.0",
        "nonce_class": "reused_nonce",
        "leaked_bits_class": "full_nonce_reuse",
        "control": "negative_full_nonce_reuse",
        "expected_solver_outcome": "algebraic recovery from repeated_r (not HNP)",
        "count": 2,
        "key_id": _key_id(Q),
        "pubkey": {"x": str(Q[0]), "y": str(Q[1])},
        "signatures": _sig_rows([(h1, r1, s1), (h2, r2, s2)]),
        "ground_truth": "withheld (key, nonces and generation seed are not published); verify a claimed key by dG == Q",
    }


def build_d3() -> dict:
    return {
        "schema_version": 1,
        "description": "D3: biased-nonce ECDSA signature corpus (Track E / CVE-2024-31497 class) with negative controls (RFC 6979 no-bias and nonce-reuse).",
        "source_type": "synthetic",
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
