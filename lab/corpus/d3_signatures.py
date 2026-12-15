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

from lab.common.curves import load_d1
from lab.common.ec import mul
from lab.track_e.hnp import biased_signatures

ROOT = Path(__file__).resolve().parents[2]
OUT_PATH = ROOT / "data" / "public-corpus" / "D3" / "biased-signatures.json"

# (set_id, curve, count, zero_msb_bits, seed)
SETS = [
    ("D3-p521-msb9-80", "P-521", 80, 9, 20240415),
    ("D3-toy32-msb8-40", "toy32", 40, 8, 7),
]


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


def build_d3() -> dict:
    return {
        "schema_version": 1,
        "description": "D3: biased-nonce ECDSA signature corpus (Track E / CVE-2024-31497 class).",
        "source_type": "synthetic",
        "sets": [build_set(*s) for s in SETS],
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
