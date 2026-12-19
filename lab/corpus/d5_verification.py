"""D5 — verification corpus (Revised spec §12 D5).

Combines the Track G secp256k1/EVM mutation fixtures with two Ed25519 fixtures (a valid
signature and the non-canonical S+L variant from CVE-2026-33895's class). Every row carries
scheme, library/version, encoding_class, canonical, expected, actual and CVE tag, so the
accept/reject matrix is data — not prose. The CVE tag is set only where a real CVE reproduces
the behaviour (the Ed25519 non-canonical fixture); it stays null everywhere else.
"""

import argparse
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lab.common.hashing import sha256_bytes
from lab.track_g.adapters import (ed25519_na, ed25519_strict, jwt_es256_strict, jwt_es256_weak, lax_evm,
                                  strict_evm)
from lab.track_g.adapters.differential import (LIBRARIES, NA, bouncycastle_version, differential,
                                               NF_VERSION, openssl_version)
from lab.track_g.mutations.gen_mutations import generate

import cryptography

_CRYPTO_VERSION = cryptography.__version__
ROOT = Path(__file__).resolve().parents[2]
OUT_PATH = ROOT / "data" / "public-corpus" / "D5" / "verification.json"

_ED_SEED = sha256_bytes(b"D5-ed25519-seed")[:32]
_ED_MSG = b"ecclab D5 ed25519 message"

#: How the spec's flat minimum-field row is stored (same convention as D6's `spec_field_mapping`).
SPEC_FIELD_MAPPING = (
    "Revised spec §12 D5 minimum fields: scheme, library/version, encoding_class, canonical, expected, "
    "actual, CVE_tag. Every `matrix[]` row carries scheme, library, version, expected, actual and cve_tag "
    "(the spec's `library/version` is stored as `library` + `version`, and `CVE_tag` as `cve_tag`); "
    "encoding_class and canonical describe the FIXTURE rather than the row, so they live on `fixtures[]` and "
    "a reader joins `matrix[].fixture_id` -> `fixtures[].id`. `matrix[].library`/`version` name the "
    "adapter's own backing library; the five libraries under differential test are the keys of "
    "`library_verdicts` and the entries of `libraries[]`."
)


def _ed25519_fixtures() -> list[dict]:
    sk = Ed25519PrivateKey.from_private_bytes(_ED_SEED)
    pk = sk.public_key().public_bytes_raw()
    sig = sk.sign(_ED_MSG)
    L = (1 << 252) + 27742317777372353535851937790883648493  # Ed25519 group order
    s = int.from_bytes(sig[32:], "little")
    noncanon = sig[:32] + ((s + L) % (1 << 256)).to_bytes(32, "little")
    base = {"scheme": "ed25519", "message_hex": _ED_MSG.hex(), "pubkey_hex": pk.hex(),
            "library": "pyca/cryptography", "version": _CRYPTO_VERSION}
    return [
        {"id": "G-ed25519-valid-0", "class": "valid", "encoding_class": "raw64", "canonical": True,
         "sig_hex": sig.hex(), "expected_policy": "accept", "cve_tag": None,
         "provenance": "valid Ed25519 signature (reference keypair from committed seed)", **base},
        {"id": "G-ed25519-noncanon-0", "class": "non_canonical", "encoding_class": "raw64", "canonical": False,
         "sig_hex": noncanon.hex(), "expected_policy": "reject", "cve_tag": "CVE-2026-33895",
         "provenance": "S' = S + L (non-canonical scalar; node-forge <1.4.0 class)", **base},
    ]


_JWT_SEED = sha256_bytes(b"D5-jwt-es256-seed")
_JWT_NOW = 1_800_000_000  # fixed evaluation time so expiry cases are deterministic


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _jwt_fixtures() -> list[dict]:
    """ES256 access-token cases for the backend JWT verifier (SEC-V01 canonical-signature point)."""
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    sk = ec.derive_private_key(int.from_bytes(_JWT_SEED, "big") % (n - 1) + 1, ec.SECP256R1())
    pub = sk.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def token(alg: str, exp: int, *, high_s: bool = False) -> str:
        h = _b64u(json.dumps({"alg": alg, "typ": "JWT", "kid": "d5"}, separators=(",", ":")).encode())
        c = _b64u(json.dumps({"iss": "ecclab-api", "aud": "ecclab-dapp",
                              "sub": "0x70997970c51812dc3a010c7d01b50e0d17dc79c8", "exp": exp},
                             separators=(",", ":")).encode())
        r, s = utils.decode_dss_signature(
            sk.sign(f"{h}.{c}".encode(), ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
        if s > n >> 1:
            s = n - s  # canonical low-s baseline
        if high_s:
            s = n - s
        return f"{h}.{c}.{_b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"

    base = {"scheme": "jwt-es256", "pubkey_hex": pub.hex(), "now": _JWT_NOW, "encoding_class": "jws-raw64",
            "library": "pyca/cryptography", "version": _CRYPTO_VERSION}
    ok, bad = _JWT_NOW + 3600, _JWT_NOW - 3600
    return [
        {"id": "G-jwt-valid-0", "class": "valid", "canonical": True, "token": token("ES256", ok),
         "expected_policy": "accept", "cve_tag": None, "provenance": "valid ES256 token, canonical low-s", **base},
        {"id": "G-jwt-noncanon-0", "class": "non_canonical", "canonical": False,
         "token": token("ES256", ok, high_s=True), "expected_policy": "reject", "cve_tag": None,
         "provenance": "genuine signature malleated to (r, n-s); accepted only when SEC-V01 is OFF", **base},
        {"id": "G-jwt-algconf-0", "class": "alg_confusion", "canonical": False, "token": token("HS256", ok),
         "expected_policy": "reject", "cve_tag": None,
         "provenance": "header alg downgraded to HS256 (alg-confusion); pinned alg stays ON", **base},
        {"id": "G-jwt-expired-0", "class": "expired", "canonical": True, "token": token("ES256", bad),
         "expected_policy": "reject", "cve_tag": None,
         "provenance": "valid canonical signature but exp is in the past; exp check stays ON", **base},
    ]


def _encoding(f: dict) -> str:
    if "sig_bytes_hex" in f:
        return "der" if f.get("class") == "encoding" else "raw63"
    return "raw65"


def _canonical(f: dict) -> bool:
    return f.get("class") == "valid"


def build_d5_fixtures() -> list[dict]:
    fixtures = []
    for f in generate():
        row = {
            "id": f["id"], "class": f["class"], "scheme": f["scheme"],
            "message_hex": f["message_hex"], "pubkey": f.get("pubkey"),
            "encoding_class": _encoding(f), "canonical": _canonical(f),
            "expected_policy": f["expected_policy"],
            # No CVE tag on the secp256k1/EVM fixtures: CVE-2026-33895 is node-forge's Ed25519
            # missing S<L check and belongs only to G-ed25519-noncanon-0 (which is Ed25519, and
            # whose node-forge rows are real verdicts). secp256k1 high-s malleability is a class
            # of its own, not that CVE.
            "cve_tag": None,
            "provenance": f["provenance"],
            "library": "lab.common.secp256k1", "version": "reference",
        }
        if "sig" in f:
            row["sig"] = f["sig"]
        if "sig_bytes_hex" in f:
            row["sig_bytes_hex"] = f["sig_bytes_hex"]
        fixtures.append(row)
    fixtures.extend(_ed25519_fixtures())
    fixtures.extend(_jwt_fixtures())
    return fixtures


def _expected_for_adapter(adapter: str, scheme: str, cls: str, expected_policy: str) -> tuple[str, str]:
    """What this adapter is EXPECTED to return, given its own policy (not the strict policy applied to all).

    The fixture's `expected_policy` is the strict fixed-policy verdict. A lax/weak adapter deliberately accepts
    the class of input the strict policy rejects, and an adapter for another scheme returns `n_a`; recording
    that explicitly stops a correct differential result from reading like a test failure.
    """
    if adapter == "strict" and scheme == "secp256k1":
        return expected_policy, "strict_policy"
    if adapter == "lax" and scheme == "secp256k1":
        return ("accept", "lax_policy_accepts_high_s") if cls in {"valid", "malleable"} else (expected_policy, "lax_policy_rejects_malformed")
    if adapter == "ed25519_na" and scheme == "secp256k1":
        return "n_a", "unsupported_scheme_for_ed25519_adapter"
    if adapter == "ed25519_strict" and scheme == "ed25519":
        return expected_policy, "strict_policy"
    if adapter == "jwt_es256_strict" and scheme == "jwt-es256":
        return expected_policy, "strict_policy"
    if adapter == "jwt_es256_weak" and scheme == "jwt-es256":
        return ("accept", "weak_policy_accepts_high_s") if cls == "non_canonical" else (expected_policy, "weak_policy_keeps_other_checks")
    return expected_policy, "strict_policy"


def build_d5() -> dict:
    fixtures = build_d5_fixtures()
    rows = []
    for f in fixtures:
        if f["scheme"] == "ed25519":
            verdicts = {"ed25519_strict": ed25519_strict(f)}
        elif f["scheme"] == "jwt-es256":
            verdicts = {"jwt_es256_strict": jwt_es256_strict(f), "jwt_es256_weak": jwt_es256_weak(f)}
        else:
            verdicts = {"strict": strict_evm(f), "lax": lax_evm(f), "ed25519_na": ed25519_na(f)}
        cells = differential(f)  # same fixture through pyca / in-repo secp256k1 / OpenSSL / Bouncy Castle
        lib_verdicts = {lib: cells[lib]["verdict"] for lib in LIBRARIES}
        na_reasons = {lib: cells[lib]["reason"] for lib in LIBRARIES if cells[lib]["verdict"] == NA}
        errs = {lib: cells[lib]["reason"] for lib in LIBRARIES if cells[lib]["verdict"] == "error"}
        for adapter, actual in verdicts.items():
            expected, basis = _expected_for_adapter(adapter, f["scheme"], f["class"], f["expected_policy"])
            rows.append({"fixture_id": f["id"], "class": f["class"], "scheme": f["scheme"],
                         "cve_tag": f.get("cve_tag"),
                         "library": f["library"], "version": f["version"], "adapter": adapter,
                         "expected": expected, "expected_policy": f["expected_policy"], "expected_basis": basis,
                         "actual": actual, "match": actual == expected,
                         "library_verdicts": lib_verdicts, "library_na_reasons": na_reasons,
                         **({"library_error_reasons": errs} if errs else {})})
    return {
        "schema_version": 1,
        "description": "D5: signature/verifier differential corpus (EVM strict/lax + Ed25519 canonical/non-canonical + JWT ES256 valid/high-s/alg-confusion/expired).",
        "source_type": "synthetic",
        "libraries": [
            {"name": "pyca", "version": _CRYPTO_VERSION, "how_run": "in-process pyca/cryptography (bundled OpenSSL); ECDSA prehashed / Ed25519"},
            {"name": "secp256k1_ref", "version": "reference", "how_run": "in-process lab.common.secp256k1 (pure Python, secp256k1 ECDSA only)"},
            {"name": "openssl", "version": openssl_version() or "unavailable",
             "how_run": "`openssl pkeyutl -verify` / `openssl dgst -verify` CLI subprocess, library-level (no policy)"},
            {"name": "bouncycastle", "version": bouncycastle_version(),
             "how_run": "ecclab/bc image (deploy/docker/bc.Dockerfile, JDK 21 + bcprov); verdicts replayed from the committed run log "
                        "lab/track_g/adapters/bc/verdicts.json when docker is absent (refresh: scripts/d5_bc_refresh.sh)"},
            {"name": "node_forge", "version": f"node-forge {NF_VERSION}",
             "how_run": "node-forge@1.3.3 raw Ed25519 verify (pki.ed25519.verify; ECDSA/P-256 is N/A — this version has no ECDSA "
                        "verifier); verdicts replayed from the committed run log lab/track_g/adapters/node_forge/verdicts.json "
                        "(refresh: scripts/d5_node_forge_refresh.sh)"},
        ],
        "differential_note": "Each matrix row's `expected` is the expected verdict FOR THAT ADAPTER's policy (`expected_basis` says "
                             "which rule; `expected_policy` keeps the strict fixed-policy target). library_verdicts are RAW "
                             "library validity (no low-s/range/alg/exp policy); N/A = library does not support the scheme or is "
                             "unavailable (reason in library_na_reasons); error = library crashed, never folded into reject.",
        "spec_field_mapping": SPEC_FIELD_MAPPING,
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
