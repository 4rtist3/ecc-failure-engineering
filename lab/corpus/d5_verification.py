"""D5 — verification corpus (Revised spec §12 D5).

Combines the Track G secp256k1/EVM mutation fixtures with two Ed25519 fixtures (a valid
signature and the non-canonical S+L variant from CVE-2026-33895's class). Every row carries
scheme, library/version, encoding_class, canonical, expected, actual and CVE tag, so the
accept/reject matrix is data — not prose.
"""

import argparse
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lab.track_g.adapters import ed25519_na, ed25519_strict, lax_evm, strict_evm
from lab.track_g.mutations.gen_mutations import generate

ROOT = Path(__file__).resolve().parents[2]
OUT_PATH = ROOT / "data" / "public-corpus" / "D5" / "verification.json"

_ED_SEED = hashlib.sha256(b"D5-ed25519-seed").digest()[:32]
_ED_MSG = b"ecclab D5 ed25519 message"


def _ed25519_fixtures() -> list[dict]:
    sk = Ed25519PrivateKey.from_private_bytes(_ED_SEED)
    pk = sk.public_key().public_bytes_raw()
    sig = sk.sign(_ED_MSG)
    L = (1 << 252) + 27742317777372353535851937790883648493  # Ed25519 group order
    s = int.from_bytes(sig[32:], "little")
    noncanon = sig[:32] + ((s + L) % (1 << 256)).to_bytes(32, "little")
    base = {"scheme": "ed25519", "message_hex": _ED_MSG.hex(), "pubkey_hex": pk.hex(),
            "library": "pyca/cryptography", "version": "reference"}
    return [
        {"id": "G-ed25519-valid-0", "class": "valid", "encoding_class": "raw64", "canonical": True,
         "sig_hex": sig.hex(), "expected_policy": "accept", "cve_tag": None,
         "provenance": "valid Ed25519 signature (reference keypair from committed seed)", **base},
        {"id": "G-ed25519-noncanon-0", "class": "non_canonical", "encoding_class": "raw64", "canonical": False,
         "sig_hex": noncanon.hex(), "expected_policy": "reject", "cve_tag": "CVE-2026-33895",
         "provenance": "S' = S + L (non-canonical scalar; node-forge <1.4.0 class)", **base},
    ]


def _encoding(f: dict) -> str:
    if "sig_bytes_hex" in f:
        return "der" if f.get("class") == "encoding" else "raw63"
    return "raw65"


def _canonical(f: dict) -> bool:
    return f.get("class") == "valid"


def build_d5() -> dict:
    fixtures = []
    for f in generate():
        row = {
            "id": f["id"], "class": f["class"], "scheme": f["scheme"],
            "message_hex": f["message_hex"], "pubkey": f.get("pubkey"),
            "encoding_class": _encoding(f), "canonical": _canonical(f),
            "expected_policy": f["expected_policy"],
            "cve_tag": "CVE-2026-33895" if f["class"] == "malleable" else None,
            "provenance": f["provenance"],
        }
        if "sig" in f:
            row["sig"] = f["sig"]
        if "sig_bytes_hex" in f:
            row["sig_bytes_hex"] = f["sig_bytes_hex"]
        fixtures.append(row)
    fixtures.extend(_ed25519_fixtures())
    rows = []
    for f in fixtures:
        if f["scheme"] == "ed25519":
            verdicts = {"ed25519_strict": ed25519_strict(f)}
        else:
            verdicts = {"strict": strict_evm(f), "lax": lax_evm(f), "ed25519_na": ed25519_na(f)}
        for adapter, actual in verdicts.items():
            rows.append({"fixture_id": f["id"], "class": f["class"], "scheme": f["scheme"],
                         "adapter": adapter, "expected": f["expected_policy"], "actual": actual})
    return {
        "schema_version": 1,
        "description": "D5: signature/verifier differential corpus (EVM strict/lax + Ed25519 canonical/non-canonical).",
        "source_type": "synthetic",
        "fixtures": fixtures,
        "matrix": rows,
    }


def write_d5(out: Path = OUT_PATH) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_d5(), indent=2, ensure_ascii=False) + "\n")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT_PATH)
    args = ap.parse_args()
    print(write_d5(out=args.out))
