"""Track E+ — D8 ctf-style corpus: ECDSA nonce-leak lattice challenge instances.

Each instance is a solvable challenge: public key Q, a set of signatures, and the PUBLIC leak
parameters (which bits are known and their values, or the linear relation A,C). The private key
d and the nonces are NEVER written — the solver must recover d and is checked with d·G == Q.

Every file also carries the same three provenance fields as the five `lab/corpus/d8_low_entropy.py`
instances (`source_type`, `source_label`, `ground_truth`): the key/nonce VALUES are withheld, the
generation seeds are not — they are committed below, so these lab keys are regenerable from source.
"""

import json
from pathlib import Path

from lab.common.curves import load_d1
from lab.common.provenance import D8_GROUND_TRUTH
from lab.track_e.leak_models import sign_lsb_known, sign_msb_known, sign_window
from lab.track_e.linear_nonce import sign_linear


def _sig_list(sigs):
    return [{"h": str(h), "r": str(r), "s": str(s)} for h, r, s in sigs]


def _pub(Q):
    return {"x": str(Q[0]), "y": str(Q[1])}


def _prov(model: str, seed: int) -> dict:
    """Provenance carried by every ctf-style file (same three fields as the d8_low_entropy files)."""
    return {
        "source_type": "ctf-style",
        "source_label": f"synthetic ctf-style challenge ({model}; lab/track_e/ctf_corpus.py, seed {seed})",
        "ground_truth": D8_GROUND_TRUTH.format(module="lab/track_e/ctf_corpus.py"),
    }


def build(out_dir: Path) -> list[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    c = load_d1()["secp256k1"]
    paths = []

    d1, Q1, sigs1, m1 = sign_msb_known(c, 48, known_bits=8, seed=101)
    paths.append(_write(out_dir / "msb_known.json", {
        "model": "msb_known", "curve": "secp256k1", "public_key": _pub(Q1),
        "known_bits": m1["known_bits"], "known_vals": [str(v) for v in m1["known_vals"]],
        "signatures": _sig_list(sigs1), **_prov("msb_known", 101)}))

    d2, Q2, sigs2, m2 = sign_lsb_known(c, 48, known_bits=8, seed=202)
    paths.append(_write(out_dir / "lsb_known.json", {
        "model": "lsb_known", "curve": "secp256k1", "public_key": _pub(Q2),
        "known_bits": m2["known_bits"], "known_vals": [str(v) for v in m2["known_vals"]],
        "signatures": _sig_list(sigs2), **_prov("lsb_known", 202)}))

    d3, Q3, sigs3, m3 = sign_window(c, 14, high_bits=122, low_bits=122, seed=303)
    paths.append(_write(out_dir / "window.json", {
        "model": "window", "curve": "secp256k1", "public_key": _pub(Q3),
        "high_bits": m3["high_bits"], "low_bits": m3["low_bits"],
        "high_vals": [str(v) for v in m3["high_vals"]], "low_vals": [str(v) for v in m3["low_vals"]],
        "signatures": _sig_list(sigs3), **_prov("window", 303)}))

    A, C = 6364136223846793005, 1442695040888963407
    d4, Q4, sigs4, m4 = sign_linear(c, A, C, seed=404)
    paths.append(_write(out_dir / "linear.json", {
        "model": "linear", "curve": "secp256k1", "public_key": _pub(Q4),
        "A": str(A), "C": str(C), "signatures": _sig_list(sigs4), **_prov("linear", 404)}))

    return paths


def _write(path: Path, obj: dict) -> Path:
    path.write_text(json.dumps(obj, indent=2) + "\n")
    return path


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    for p in build(root / "data" / "public-corpus" / "D8"):
        print(p)
