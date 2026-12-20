"""CVE-2019-9155 — the committed OpenPGP.js oracle logs, re-verified WITHOUT the library.

`evidence/cve/CVE-2019-9155/*.stdout.json` is the raw stdout of a real OpenPGP.js 4.2.0 (vulnerable) and
4.3.0 (fixed) build driven by `lab/cve/reproductions/assets/openpgp_invalid_curve.js`. Everything the
dossier claims about those two files is re-derived here with `lab.common.ec` — no OpenPGP.js, no Node, no
network — so a reader who does not trust the reproduction can still check its arithmetic:

* the forged point is recomputed from the deterministic label the log records, and must match;
* it lies on the ALTERED curve (same `a`, `b` recomputed from the point itself) and NOT on P-256;
* its order is exactly the prime `r` the log names (r·V = O, V ≠ O, r prime);
* the candidate list is exactly the deduplicated x-coordinates of j·V for j = 1..r−1, so the oracle can
  only ever answer `d mod r` up to sign;
* the oracle answer follows from the log's own candidates, and only the two shapes the asset can produce
  are accepted — one candidate decrypts, or every candidate fails BEFORE the key-wrap check (which for a
  point of order r means the shared secret d·V is the point at infinity, i.e. d ≡ 0 mod r);
* the fixed build is probed with the very same five points and refuses all of them.

The victim key is a throwaway generated inside each run and never written out, so the two logs carry
different fingerprints on purpose; what has to be identical between them is the five forged points.
"""

import hashlib
import json
import math
from pathlib import Path

from lab.common.ec import Curve, is_on_curve, mul
from lab.cve.reproductions import openpgp_js

ROOT = Path(__file__).resolve().parents[2]
LOGS = ROOT / "evidence" / "cve" / "CVE-2019-9155"

# FIPS 186-4 / SEC 2 §2.4.2 — NIST P-256 (secp256r1), the curve OpenPGP.js uses for `curve: 'p256'`.
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
P256 = Curve("P-256", P, A, B, G, N, 1)

#: The orders the asset probes, in the order it probes them (small primes, so CRT covers ~13.9 bits).
ORDERS = [3, 5, 7, 11, 13]

#: The error OpenPGP.js raises when an AES key-wrap does not authenticate — i.e. the shared secret WAS
#: computed and only the KEK was wrong. A failure that does NOT carry it happened before the wrap.
INTEGRITY = "Key Data Integrity failed"

#: What the patched build says when it is handed a point that is not on the declared curve.
FIXED_REFUSAL = "Invalid elliptic public key"


def _log(version: str) -> dict:
    return json.loads((LOGS / f"openpgp-{version}.stdout.json").read_text())


def _vuln() -> dict:
    return _log(openpgp_js.VULN_VERSION)


def _fixed() -> dict:
    return _log(openpgp_js.FIXED_VERSION)


def _point(hexstr: str) -> tuple[int, int]:
    raw = bytes.fromhex(hexstr)
    assert len(raw) == 65 and raw[0] == 4, "an uncompressed P-256 point is 0x04 || x(32) || y(32)"
    return int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:], "big")


def _altered(o: dict) -> Curve:
    """The curve the forged point actually lies on: same p and a as P-256, b read out of the log."""
    return Curve(f"altered-b{o['order']}", P, A, int(o["altered_b"], 16), (0, 0), 0, 1)


def _x_from_label(label: str, counter: int) -> int:
    """The asset's deterministic x: sha256(`label:counter`) reduced mod p (it is in the asset itself)."""
    return int(hashlib.sha256(f"{label}:{counter}".encode()).hexdigest(), 16) % P


def test_the_two_logs_are_the_pinned_builds():
    vuln, fixed = _vuln(), _fixed()
    assert vuln["openpgp_version"] == openpgp_js.VULN_VERSION
    assert fixed["openpgp_version"] == openpgp_js.FIXED_VERSION
    for log in (vuln, fixed):
        assert log["node_version"].startswith("v"), log["node_version"]
        # the victim key is a throwaway made inside the run: the log says so instead of implying a shared one
        assert log["victim"]["generated_in_run"] is True
        assert log["victim"]["curve"] == "p256"
        assert log["note"].strip()
        # the control is a legitimate ephemeral point wrapped by the attacker; if it does not decrypt the
        # forged-packet construction itself is broken and nothing the probes say may be claimed
        assert log["control_legit_point"]["decrypts"] is True
        assert log["control_legit_point"]["inner_error"] is None
        assert log["control_legit_point"]["keyFromPublic"]["accepted"] is True


def test_the_two_builds_are_the_bounds_the_dossier_states():
    """`VULN_VERSION`/`FIXED_VERSION` are module constants; this ties them to the dossier the report quotes.

    The module pins its builds instead of taking them from the caller (a caller-chosen version could name
    the patched build), so nothing else would notice if the dossier's bounds moved away from them.
    """
    dossier = json.loads((ROOT / "data" / "public-corpus" / "D7" / "CVE-2019-9155.json").read_text())
    assert dossier["affected"] == f"<={openpgp_js.VULN_VERSION}"
    assert dossier["fixed"] == openpgp_js.FIXED_VERSION
    assert dossier["attempt"]["version"] == openpgp_js.VULN_VERSION
    assert dossier["attempt"]["control_fixed"]["openpgp_version"] == openpgp_js.FIXED_VERSION


def test_every_forged_point_is_off_p256_and_of_exactly_the_named_prime_order():
    vuln, fixed = _vuln(), _fixed()
    assert [o["order"] for o in vuln["oracles"]] == ORDERS
    assert [o["order"] for o in fixed["oracles"]] == ORDERS
    for ov, of in zip(vuln["oracles"], fixed["oracles"]):
        r = ov["order"]
        assert all(r % d for d in range(2, r)), f"{r} is prime"
        # the before/after comparison probes the SAME point on both builds
        assert of["point"] == ov["point"] and of["altered_b"] == ov["altered_b"]
        assert of["point_label"] == ov["point_label"] == f"ecc-lab-order-{r}"

        x, y = _point(ov["point"])
        # the point is the asset's deterministic candidate for this label, not something read back
        assert x == _x_from_label(ov["point_label"], ov["x_search_counter"])
        # b' is defined by the point itself: b' = y² − x³ − a·x
        b_alt = int(ov["altered_b"], 16)
        assert b_alt == (y * y - x * x * x - A * x) % P
        assert b_alt != B, "the altered curve must not be P-256 itself"
        assert (4 * A ** 3 + 27 * b_alt * b_alt) % P != 0, "the altered curve must be non-singular"

        alt = _altered(ov)
        assert is_on_curve(alt, (x, y))
        assert not is_on_curve(P256, (x, y)), "the point must be OFF the declared curve"
        assert ov["on_declared_curve"] is False and of["on_declared_curve"] is False
        # r·V = O and V ≠ O, with r prime, so the order of V is exactly r
        assert mul(alt, r, (x, y)) is None
        assert mul(alt, r - 1, (x, y)) is not None


def test_the_candidate_list_is_the_deduplicated_x_coordinates_of_the_multiples():
    """x(j·V) = x((r−j)·V), so the oracle can only answer `d mod r` up to sign — and the log's candidate
    list is exactly those distinct x-coordinates, in ascending j."""
    for log in (_vuln(), _fixed()):
        for o in log["oracles"]:
            r, V = o["order"], _point(o["point"])
            alt = _altered(o)
            seen: dict[int, int] = {}
            for j in range(1, r):
                S = mul(alt, j, V)
                if S is not None:
                    seen.setdefault(S[0], j)
            assert [c["guess"] for c in o["candidates"]] == list(seen.values()), o["order"]
            assert len(seen) == (r - 1) // 2, "exactly one candidate per ± pair"


def test_the_vulnerable_build_leaks_exactly_one_residue_per_order():
    for o in _vuln()["oracles"]:
        r, cands = o["order"], o["candidates"]
        assert o["keyFromPublic"]["accepted"] is True, "4.2.0 does not validate the ephemeral point"
        accepted = [c for c in cands if c["decrypts"]]
        assert o["candidates_that_decrypted"] == [c["guess"] for c in accepted]
        assert o["oracle_answer_basis"].strip()
        if len(accepted) == 1:
            k = accepted[0]["guess"]
            # the shared secret is x(d·V) and the attacker wrapped under x(k·V): they agree exactly when
            # d ≡ ±k (mod r), which is what the log records as the answer pair
            assert o["oracle_answer"] == [k, (r - k) % r]
            assert o["true_residue"] in o["oracle_answer"]
            assert o["matches"] is True
            assert accepted[0]["inner_error"] is None
            # every OTHER guess reached the key-wrap check: the shared secret was computed, only the KEK
            # was wrong — which is what makes "did it decrypt?" a residue oracle and not an early failure
            for c in cands:
                if not c["decrypts"]:
                    assert INTEGRITY in (c["inner_error"] or ""), (r, c)
        elif not accepted:
            # every candidate failed BEFORE the key-wrap check, so the shared secret itself could not be
            # computed; for a point of prime order r that means d·V = O, i.e. d ≡ 0 (mod r)
            for c in cands:
                assert c["inner_error"] and INTEGRITY not in c["inner_error"], (r, c)
            assert o["true_residue"] == 0
            assert o["oracle_answer"] == [0]
            assert o["matches"] is True
        else:
            raise AssertionError(f"r={r}: {len(accepted)} candidates decrypted, which the dedup rules out")


def test_the_fixed_build_refuses_the_same_points_and_leaks_nothing():
    fixed = _fixed()
    for o in fixed["oracles"]:
        assert o["keyFromPublic"]["accepted"] is False
        assert o["keyFromPublic"]["error"] == FIXED_REFUSAL
        assert o["candidates_that_decrypted"] == []
        assert o["oracle_answer"] is None
        assert o["matches"] is False
        for c in o["candidates"]:
            assert c["decrypts"] is False
            assert c["inner_error"] == FIXED_REFUSAL


def test_the_summaries_are_derived_from_the_oracles():
    for log, vulnerable in ((_vuln(), True), (_fixed(), False)):
        oracles, s = log["oracles"], log["summary"]
        assert s["orders"] == [o["order"] for o in oracles]
        assert s["modulus_product"] == math.prod(s["orders"])
        assert s["all_matched"] is all(o["matches"] for o in oracles)
        assert s["every_order_leaked_a_residue"] is all(o["oracle_answer"] is not None for o in oracles)
        assert s["off_curve_points_accepted"] == sum(1 for o in oracles if o["keyFromPublic"]["accepted"])
        assert s["all_matched"] is vulnerable
        assert s["off_curve_points_accepted"] == (len(oracles) if vulnerable else 0)
    # the CRT modulus the five probes cover is ~13.9 bits of a 256-bit key: an oracle, not a recovery
    assert _vuln()["summary"]["modulus_product"] == 15015 < N


def test_interpret_agrees_with_what_the_two_logs_measured():
    assert openpgp_js.interpret(_vuln()) is True
    assert openpgp_js.interpret(_fixed()) is False
