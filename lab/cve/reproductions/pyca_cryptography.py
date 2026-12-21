"""CVE-2026-26007 — pyca/cryptography missing subgroup validation for SECT curves (Track D).

Three layers, all honest:

  * real build (vulnerable): install `cryptography==45.0.0` in an isolated uv environment and run
    `assets/pyca_sect_witness.py` on it. That script builds a REAL off-subgroup SECT witness — the
    order-2 point `(0,1)` of the Koblitz curves, which lies on the curve because `b = 1` — and measures
    whether the binary accepts it through `from_encoded_point`, `EllipticCurvePublicNumbers.public_key()`
    and `load_der_public_key`, whether ECDH against it is a parity oracle on the private key, and whether
    a forged ECDSA signature in the small subgroup verifies.
  * real build (fixed): the same probe on `cryptography==46.0.5`, the version the advisory names as the
    fix. This is the control; without it an "accept" would only say the probe ran. The wheel pins its own
    OpenSSL (3.4.1 on the vulnerable side, 3.5.5 on the fixed one), so the before/after pair changes TWO
    variables at once: the measurement shows that the 46.0.5 build refuses the witness, it does not isolate
    the refusal to pyca's patch. No `46.0.5` + OpenSSL 3.4.1 run exists.
  * class demo: the failure CLASS on Track-D receivers (one that validates subgroup membership, one that
    does not) run on a genuine small-order point of an invalid curve. It is kept because it is what ties
    this CVE to Track D, but it no longer carries the status — the real build does.

`interpret` answers the narrow question "does the real layer accept a small-order point?", which is what
the unit tests pin. `attempt["ok"]` is stricter: it also demands that BOTH stated impacts were measured
(key-bit leak and ECDSA forgery) AND were recorded on curves where the witness was actually accepted, that
the witness on every accepted curve was MEASURED to be on the curve, of small order and outside the
prime-order subgroup, that any order the document claims for the witness equals the order measured on
every accepted curve, and that the fixed build refuses the witness — so the dossier can never claim
`reproduced` on an acceptance probe alone.

On top of that, BOTH documents must be the document the probe writes: `assets/pyca_sect_witness.py`
DERIVES every field of `summary`, `small_order_point_accepted` and `witness.order` from the per-curve rows
it measured, and each row derives its own `acceptance.accepted`, `parity_oracle.leaks_parity` and
`forgery.forged` from the sub-measurements it recorded (the three load paths' verdicts, the odd/even ECDH
outcomes, the forgery outcome). The gate recomputes all of those from the rows and refuses the document
when they differ (`_document_matches_the_probe`, `_row_matches_the_probe`); `_row_matches_the_probe` also
enforces the two links that run BETWEEN a row's blocks — both impact probes build the peer key themselves, so
they block together, and a row no load path accepted records no impact at all — and
`_document_matches_the_probe` pins the document's shape — the probe's own top-level and `witness` keys, the
three curves in the order the asset iterates them, and the witness point the asset constructs.

Two limits of that gate are known and deliberate. It never re-derives a measurement: whether a measured
order is arithmetically possible on that curve, or whether a curve parameter is the right one for that
curve's field, stays the probe's own arithmetic — the gate only checks that every field the probe DERIVES
from another field agrees with it. And `openssl` is only required to be a non-empty string (the wheel pins
its own OpenSSL, so the two builds legitimately carry different ones); the two BUILDS are pinned in
`_reproduced` instead.

A row whose measured order is `null` — what the probe writes when the measured order exceeds its
`limit=8` — is accepted as a probe document, but `_witness_is_off_subgroup` still demands a measured
integer order on every accepted curve, so such a document can never carry `reproduced`.
"""

import json
import shutil
from pathlib import Path

from lab.cve.reproductions import default_runner

_ASSET = Path(__file__).parent / "assets" / "pyca_sect_witness.py"
VULN_VERSION = "45.0.0"   # < 46.0.5, vulnerable
FIXED_VERSION = "46.0.5"  # the advisory's fix: the control
COMPONENT = "pyca/cryptography"
#: The three Koblitz curves `assets/pyca_sect_witness.py` iterates (`KOBLITZ` there). A document carrying a
#: row for any other curve was not written by that probe; `lab/tests/test_cve_repro_logic.py` pins this
#: tuple against the asset's own source.
_PROBE_CURVES = ("SECT163K1", "SECT233K1", "SECT571K1")
#: The point `assets/pyca_sect_witness.py` constructs (`WITNESS = (0, 1)`) and prints as `"point": "(0,1)"`.
_WITNESS_POINT = "(0,1)"
#: The three public-key load paths `probe_acceptance` measures, and the verdicts `outcome()` can return.
_LOAD_PATHS = ("from_encoded_point", "public_numbers", "load_der")
_VERDICTS = ("accept", "reject", "not_built")
#: The only `forgery.outcome` string `probe_forgery` writes when it really forged a signature.
_FORGERY_ACCEPTED = "chữ ký giả được binary chấp nhận"
#: `(m, a, cofactor_sec2)` per curve: `m`/`a` are the asset's own `KOBLITZ` values and `cofactor_sec2` is
#: the SEC 2 constant the asset writes; `b` is 1 on all three. `lab/tests/test_cve_repro_logic.py` pins
#: the `m`/`a` pairs against the asset's source.
_PROBE_ROW_SCALARS = {"SECT163K1": (163, 1, 2), "SECT233K1": (233, 0, 4), "SECT571K1": (571, 0, 4)}
#: The keys `main()` writes at the top level of a real document, and inside `witness`.
_TOP_LEVEL_KEYS = frozenset({"version", "openssl", "sect_class_exists", "curve_supported", "api", "witness",
                             "curves", "small_order_point_accepted", "summary"})
_WITNESS_KEYS = frozenset({"point", "note", "order", "order_source"})


def interpret(observed: dict) -> bool:
    """Real-layer vulnerable iff the SECT curve is supported AND a small-order point is accepted.

    `small_order_point_accepted` is written by the real probe (`assets/pyca_sect_witness.py`); it is
    never inferred. A probe that could not build the witness leaves the field absent, so `interpret`
    stays False and nothing is claimed. Both fields must be the JSON booleans the probe writes: a string
    `"false"` or a `1` is not a measurement, so it is not read as one.
    """
    if not isinstance(observed, dict):
        return False
    return (observed.get("curve_supported") is True
            and observed.get("small_order_point_accepted") is True)


def _curve_names(value) -> list:
    """A measured list of curve names — a dict, a bare string, a tuple, a non-string entry or a list with
    a repeated name is not one.

    `accepted_curves`, `parity_oracle_curves` and `forged_curves` are written by the probe as JSON lists of
    curve names, so nothing else is read as one: iterating a dict would read its keys as if they were
    names, and a repeated name would print the same curve twice in the dossier's note.
    """
    if not isinstance(value, list) or not value:
        return []
    if not all(isinstance(name, str) for name in value) or len(set(value)) != len(value):
        return []
    return list(value)


def _control_refuses(fixed: dict) -> bool:
    """The control counts only when it really ran AND refused the witness on every curve it probed.

    A fixed-side document with no `summary` (a probe that never got as far as building the witness) or one
    from a build that does not support the SECT curves at all says nothing about the patch, so it must not
    be read as "the fixed build refuses". Neither may a control that accepted the witness, leaked a key
    bit or forged a signature on ANY curve: the before/after claim is that the patched build refuses the
    point and that neither impact survives, so a document recording an impact is not a refusing control.
    Whether the control document is internally consistent (rows vs summary) is a separate question,
    answered by `_document_matches_the_probe`.
    """
    if not isinstance(fixed, dict):
        return False
    f = fixed.get("summary")
    f = f if isinstance(f, dict) else {}
    if fixed.get("curve_supported") is not True or interpret(fixed):
        return False
    if not (f.get("any_accepted") is False and f.get("any_parity_leak") is False
            and f.get("any_forgery") is False):
        return False
    for key in ("accepted_curves", "parity_oracle_curves", "forged_curves"):
        if f.get(key) != []:
            return False
    rejected = f.get("rejected_curves")
    return isinstance(rejected, list) and tuple(rejected) == _PROBE_CURVES


def _witness_is_off_subgroup(observed: dict) -> bool:
    """The witness on EVERY accepted curve was measured on the curve, of small order, and outside the
    prime-order subgroup — the property the `reproduced` status and the reason text both stand on.

    Nothing here is typed by hand: `curve_params_selfcheck`, `witness_on_curve`, `subgroup_order_odd`,
    `witness_order_measured` and `witness_in_prime_order_subgroup` are written by the probe itself
    (`assets/pyca_sect_witness.py`), the last two by measuring `k·P == O` on the curve. A run whose
    witness was not measured that way can never carry `reproduced`.

    The order the document claims for the witness (`witness.order`, which the reason text prints) must
    equal the order MEASURED on every accepted curve, so the text can never name an order the data does
    not carry. What this gate does NOT do is re-derive the measurement: whether a measured order is
    arithmetically possible on that curve stays the probe's own `k·P == O` result.
    """
    if not isinstance(observed, dict):
        return False
    s = observed.get("summary")
    curves = observed.get("curves")
    witness = observed.get("witness")
    if not isinstance(s, dict) or not isinstance(curves, dict):
        return False
    accepted = _curve_names(s.get("accepted_curves"))
    if not accepted:
        return False
    claimed = witness.get("order") if isinstance(witness, dict) else None
    if claimed is not None and (not isinstance(claimed, int) or isinstance(claimed, bool)):
        return False
    for name in accepted:
        row = curves.get(name)
        if not isinstance(row, dict):
            return False
        order = row.get("witness_order_measured")
        if not (row.get("curve_params_selfcheck") is True
                and row.get("witness_on_curve") is True
                and row.get("subgroup_order_odd") is True
                and row.get("witness_in_prime_order_subgroup") is False
                and isinstance(order, int) and not isinstance(order, bool) and order >= 2):
            return False
        if claimed is not None and claimed != order:
            return False
    return True


def _impacts_are_on_accepted_curves(summary) -> bool:
    """Both stated impacts were measured, and on curves where the witness was accepted.

    `any_parity_leak` / `any_forgery` say that something leaked SOMEWHERE; `parity_oracle_curves` /
    `forged_curves` say WHERE. A document whose boolean is true while its list is empty, or whose list
    names a curve the witness was never accepted on, would let the dossier claim an impact the run never
    tied to the accepted witness — so the lists, not the booleans alone, carry the claim.
    """
    if not isinstance(summary, dict):
        return False
    accepted = _curve_names(summary.get("accepted_curves"))
    leak = _curve_names(summary.get("parity_oracle_curves"))
    forged = _curve_names(summary.get("forged_curves"))
    if not (accepted and leak and forged):
        return False
    return set(leak) <= set(accepted) and set(forged) <= set(accepted)


def _row_matches_the_probe(name: str, row) -> bool:
    """One per-curve row is what `assets/pyca_sect_witness.py` measured: every field it writes is present
    with the JSON type it writes, and the three booleans it DERIVES from its own sub-measurements agree
    with those sub-measurements.

    `acceptance.accepted` is `any(verdict == "accept")` over the three load paths; `parity_oracle.leaks_parity`
    is "the odd-scalar ECDH succeeded with an all-zero shared x AND the even-scalar ECDH failed" (and is
    false, with both scalars null, when the peer key could not be built at all); `forgery.forged` is true
    only for the one outcome string the probe writes when the binary accepted a forged signature. A row
    whose own numbers contradict each other — a refusal recorded as an acceptance, a leak recorded on a
    blocked probe, a forgery recorded on a run that found none — was not written by that probe.

    Two of those links run BETWEEN the row's blocks rather than inside one of them, and both follow from the
    asset: `probe_parity` and `probe_forgery` each build the peer key themselves with
    `EllipticCurvePublicKey.from_encoded_point`, so they block together, and when NO load path accepted the
    witness that call raises, so a refused row records a blocked parity probe and a blocked forgery and can
    record no impact at all.
    """
    if not isinstance(row, dict):
        return False
    m, a, cofactor = _PROBE_ROW_SCALARS.get(name, (None, None, None))
    for field in ("m", "a", "b", "cofactor_sec2"):
        value = row.get(field)
        if not isinstance(value, int) or isinstance(value, bool):
            return False
    if (row["m"], row["a"], row["cofactor_sec2"], row["b"]) != (m, a, cofactor, 1):
        return False
    for field in ("curve_params_selfcheck", "witness_on_curve", "subgroup_order_odd",
                  "witness_in_prime_order_subgroup"):
        if not isinstance(row.get(field), bool):
            return False
    order = row.get("witness_order_measured")
    if order is not None and (not isinstance(order, int) or isinstance(order, bool)):
        return False

    acceptance = row.get("acceptance")
    if not isinstance(acceptance, dict) or set(acceptance) != set(_LOAD_PATHS) | {"accepted"}:
        return False
    verdicts = []
    for path in _LOAD_PATHS:
        sub = acceptance.get(path)
        if not isinstance(sub, dict) or set(sub) != {"verdict", "error"}:
            return False
        verdict, error = sub["verdict"], sub["error"]
        if verdict not in _VERDICTS:
            return False
        if verdict == "accept":
            if error is not None:
                return False
        elif not isinstance(error, str) or not error:
            return False
        verdicts.append(verdict)
    if acceptance["accepted"] is not any(verdict == "accept" for verdict in verdicts):
        return False

    parity = row.get("parity_oracle")
    if not isinstance(parity, dict):
        return False
    if "blocked" in parity:
        if (set(parity) != {"odd_scalar", "even_scalar", "leaks_parity", "blocked"}
                or not isinstance(parity["blocked"], str) or not parity["blocked"]
                or parity["odd_scalar"] is not None or parity["even_scalar"] is not None
                or parity["leaks_parity"] is not False):
            return False
    else:
        if set(parity) != {"odd_scalar", "even_scalar", "leaks_parity"}:
            return False
        for label in ("odd_scalar", "even_scalar"):
            scalar = parity[label]
            if not isinstance(scalar, dict) or scalar.get("outcome") not in ("ok", "error"):
                return False
            if scalar["outcome"] == "ok":
                if set(scalar) != {"outcome", "shared_x_all_zero"} or not isinstance(
                        scalar["shared_x_all_zero"], bool):
                    return False
            elif set(scalar) != {"outcome", "error"} or not isinstance(scalar["error"], str):
                return False
        odd, even = parity["odd_scalar"], parity["even_scalar"]
        expected_leak = bool(odd["outcome"] == "ok" and odd["shared_x_all_zero"]
                             and even["outcome"] == "error")
        if parity["leaks_parity"] is not expected_leak:
            return False

    forgery = row.get("forgery")
    if not isinstance(forgery, dict) or set(forgery) - {"u2_even"} != {"forged", "tries", "outcome"}:
        return False
    tries, outcome = forgery["tries"], forgery["outcome"]
    if (not isinstance(tries, int) or isinstance(tries, bool) or tries < 0
            or not isinstance(outcome, str)):
        return False
    expected_forged = outcome == _FORGERY_ACCEPTED
    if forgery["forged"] is not expected_forged or ("u2_even" in forgery) is not expected_forged:
        return False
    if expected_forged and forgery["u2_even"] is not True:
        return False

    # both impact probes build the peer key themselves with `from_encoded_point`, so they block together…
    parity_blocked = "blocked" in parity
    forgery_blocked = (forgery["forged"] is False and tries == 0
                       and outcome.startswith("blocked: "))
    if parity_blocked is not forgery_blocked:
        return False
    # …and when no load path accepted the witness that call raises, so a refused row records no impact
    if acceptance["accepted"] is False and not parity_blocked:
        return False
    return True


def _document_matches_the_probe(doc) -> bool:
    """The document is the one `assets/pyca_sect_witness.py` writes: every derived field agrees with the
    per-curve rows it was derived from, and the shape is the probe's own.

    The probe builds `accepted_curves` / `rejected_curves` / `parity_oracle_curves` / `forged_curves` from
    the rows' `acceptance.accepted`, `parity_oracle.leaks_parity` and `forgery.forged`, the four `any_*` /
    `params_selfcheck_ok` booleans from those same rows, `small_order_point_accepted` from the accepted
    list, and `witness.order` from the set of measured orders (the single order when they all agree, `null`
    when they do not). A document whose rows and summary disagree — or whose rows carry a curve the probe
    never iterates, an unknown key, a non-boolean measurement or no measurement at all — was not produced
    by that probe, so it can never carry `reproduced`. `_row_matches_the_probe` checks each row against its
    own sub-measurements; this function checks the document against its rows.

    What this does NOT do is re-derive a measurement: whether a measured order is arithmetically possible
    on that curve stays the probe's own `k·P == O` result. A document carrying a top-level `error` key, or
    any key the probe does not write, is not a probe document either — the probe's own error report
    (`curve_supported_error`) is refused with the rest.
    """
    if not isinstance(doc, dict) or set(doc) != _TOP_LEVEL_KEYS:
        return False
    curves, summary, witness = doc["curves"], doc["summary"], doc["witness"]
    if not isinstance(curves, dict) or not isinstance(summary, dict) or not isinstance(witness, dict):
        return False
    if set(witness) != _WITNESS_KEYS or witness["point"] != _WITNESS_POINT:
        return False
    if not (isinstance(witness["note"], str) and isinstance(witness["order_source"], str)):
        return False
    for key in ("version", "openssl"):
        if not isinstance(doc[key], str) or not doc[key]:
            return False
    for key in ("sect_class_exists", "api"):
        if not isinstance(doc[key], bool):
            return False
    if doc["curve_supported"] is not True:
        return False
    if tuple(curves) != _PROBE_CURVES:
        return False
    rows = []
    for name, row in curves.items():
        if not _row_matches_the_probe(name, row):
            return False
        rows.append((name, row))

    def pick(block: str, field: str, value: bool) -> list:
        return [name for name, row in rows if row[block][field] is value]

    accepted = pick("acceptance", "accepted", True)
    derived = {
        "accepted_curves": accepted,
        "rejected_curves": pick("acceptance", "accepted", False),
        "parity_oracle_curves": pick("parity_oracle", "leaks_parity", True),
        "forged_curves": pick("forgery", "forged", True),
    }
    for key, expected in derived.items():
        if summary.get(key) != expected:
            return False
    booleans = {
        "any_accepted": bool(accepted),
        "any_parity_leak": bool(derived["parity_oracle_curves"]),
        "any_forgery": bool(derived["forged_curves"]),
        "params_selfcheck_ok": all(row["curve_params_selfcheck"] is True for _, row in rows),
    }
    for key, expected in booleans.items():
        if summary.get(key) is not expected:
            return False
    if doc["small_order_point_accepted"] is not bool(accepted):
        return False
    claimed = witness["order"]
    if claimed is not None and (not isinstance(claimed, int) or isinstance(claimed, bool)):
        return False
    orders = {row["witness_order_measured"] for _, row in rows}
    return claimed == (orders.pop() if len(orders) == 1 else None)


def _reproduced(observed: dict, fixed: dict) -> bool:
    """Everything the dossier's `reproduced` status stands on, read out of the two real runs."""
    s = observed.get("summary") if isinstance(observed, dict) else None
    s = s if isinstance(s, dict) else {}
    return bool(interpret(observed)
                and s.get("params_selfcheck_ok") is True   # the curve parameters the witness rests on were self-checked
                and s.get("any_parity_leak") is True       # impact 1: key-bit leak measured
                and s.get("any_forgery") is True           # impact 2: ECDSA forgery measured
                and _impacts_are_on_accepted_curves(s)     # …and both were recorded on curves that accepted the witness
                and _witness_is_off_subgroup(observed)     # the accepted witness really is a small-order off-subgroup point
                and _document_matches_the_probe(observed)  # …and the document is the one the probe wrote
                and observed.get("version") == VULN_VERSION  # …of the build the note names as vulnerable
                and _control_refuses(fixed)               # the fixed build ran and refuses the witness
                and _document_matches_the_probe(fixed)    # …and that control document is one the probe wrote
                and fixed.get("version") == FIXED_VERSION)  # …of the build the note names as the fix


def _witness_clause(observed: dict, accepted: list[str]) -> str:
    """What the run measured about the point it handed the binary — never a property typed by hand.

    The full sentence ("điểm bậc 2 (0,1) ngoài nhóm con bậc nguyên tố") is written ONLY when the probe
    measured all of it: an order shared by every accepted curve, the point it constructed, the point on
    the curve, and the point outside the prime-order subgroup. Otherwise the clause degrades to the
    parts that were measured, so a reason can never assert an order or an off-subgroup property that the
    data does not carry.
    """
    if not accepted:
        return "không nhận điểm chứng kiến trên đường cong nào"
    curves = observed.get("curves")
    curves = curves if isinstance(curves, dict) else {}
    rows = [row if isinstance(row, dict) else {} for row in (curves.get(name) for name in accepted)]
    witness = observed.get("witness")
    witness = witness if isinstance(witness, dict) else {}
    order, point = witness.get("order"), witness.get("point")
    on_curve = all(r.get("witness_on_curve") is True for r in rows)
    off_subgroup = all(r.get("witness_in_prime_order_subgroup") is False for r in rows)
    if order and point and on_curve and off_subgroup:
        return f"nhận điểm bậc {order} {point} ngoài nhóm con bậc nguyên tố trên {','.join(accepted)}"
    bits = [f"nhận điểm chứng kiến trên {','.join(accepted)}"]
    if order:
        bits.append(f"bậc đo được {order}")
    if point:
        bits.append(f"toạ độ {point}")
    if on_curve:
        bits.append("nằm trên đường cong")
    if off_subgroup:
        bits.append("ngoài nhóm con bậc nguyên tố")
    return ", ".join(bits)


def _reason(observed: dict, fixed: dict) -> str:
    """Evidence notes, read out of what the two runs measured (never typed by hand).

    Every clause is conditional on the data: a run that measured no parity leak, or no forgery, or whose
    fixed build did not refuse, says so instead of asserting the clause with an empty list in it. The
    version names are read back from the two documents too (`version` of each run), with the module
    constants as the fallback for a document that does not carry one.
    """
    observed = observed if isinstance(observed, dict) else {}
    fixed = fixed if isinstance(fixed, dict) else {}
    s = observed.get("summary")
    s = s if isinstance(s, dict) else {}
    f = fixed.get("summary")
    f = f if isinstance(f, dict) else {}
    accepted = _curve_names(s.get("accepted_curves"))
    leak = ",".join(_curve_names(s.get("parity_oracle_curves")))
    forged = ",".join(_curve_names(s.get("forged_curves")))
    refusal = None
    control_curves = fixed.get("curves")
    for curve in (control_curves.values() if isinstance(control_curves, dict) else ()):
        if not isinstance(curve, dict):
            continue
        acceptance = curve.get("acceptance")
        acceptance = acceptance if isinstance(acceptance, dict) else {}
        encoded = acceptance.get("from_encoded_point")
        err = (encoded if isinstance(encoded, dict) else {}).get("error")
        if err:
            refusal = err
            break
    vuln = observed.get("version") or VULN_VERSION
    patched = fixed.get("version") or FIXED_VERSION
    parts = [f"pyca/cryptography {vuln} ({observed.get('openssl', '?')})"]
    parts.append(_witness_clause(observed, accepted))
    parts.append(f"ECDH lộ chẵn/lẻ khoá riêng ({leak})" if leak
                 else "không đo được oracle chẵn/lẻ trên khoá riêng")
    parts.append(f"chữ ký ECDSA giả được binary chấp nhận ({forged})" if forged
                 else "không tìm được chữ ký ECDSA giả được chấp nhận")
    if f.get("any_accepted"):
        parts.append(f"{patched} vẫn nhận điểm chứng kiến")
    elif _control_refuses(fixed):
        parts.append(f"{patched} từ chối với `{refusal}`" if refusal
                     else f"{patched} không nhận điểm chứng kiến")
    else:
        parts.append(f"{patched} không cho một control dùng được (probe không chạy tới bước đo)")
    return "; ".join(parts)


def _no_json_constant(name: str):
    """`NaN` / `Infinity` are not JSON and are not a measurement: refuse the document instead of parsing it."""
    raise ValueError(f"JSON constant {name} is not a probe measurement")


def _run_version(workdir: Path, version: str, runner, raw_log_dir: Path | None = None) -> dict:
    d = workdir / version.replace(".", "_")
    d.mkdir(parents=True, exist_ok=True)
    shutil.copy(_ASSET, d / _ASSET.name)
    raw_path = (raw_log_dir / f"pyca-cryptography-{version}.stdout.json"
                if raw_log_dir is not None else None)
    if raw_path is not None and raw_path.exists():
        raw_path.unlink()  # a file left by an earlier run must never survive this one
    res = runner(["uv", "run", "--isolated", "--with", f"cryptography=={version}",
                  "python", _ASSET.name], cwd=d)
    out = (getattr(res, "stdout", "") or "").strip()
    # Nothing is written unless the stdout IS the probe's own document: `evidence/extract_evidence.py::
    # index_cve_raw_logs()` indexes EVERY `*.stdout.json` under `evidence/cve/` by hashing it, without
    # validating its content, so a one-byte file, a traceback, an arbitrary object or the probe's own error
    # report (`curve_supported_error`) would become a `cve-raw-log` entry. The probe promises exactly one
    # JSON line on stdout (`assets/pyca_sect_witness.py`), so the stdout is parsed FIRST, then checked
    # against the gate that says "this is the document the probe writes", and only then written.
    if not out:
        return {"error": "probe produced no JSON", "reason": (getattr(res, "stderr", "") or "")[:400]}
    try:
        parsed = json.loads(out, parse_constant=_no_json_constant)
    except ValueError as exc:
        return {"error": "probe stdout is not JSON", "reason": f"{type(exc).__name__}: {exc}"[:400]}
    if len(out.splitlines()) != 1 or not isinstance(parsed, dict) or "error" in parsed:
        return {"error": "probe stdout is not a probe document",
                "reason": "stdout phải là đúng một dòng JSON object không mang khoá `error`"[:400]}
    if raw_path is not None and _document_matches_the_probe(parsed):
        # the probe's own stdout IS the evidence; the dossier only parses it
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        raw_path.write_text(out + "\n")
    return parsed


def _class_demo() -> dict:
    """Run BOTH real Track-D receivers on a genuine small-order point; derive class_ok from their answers.

    The scalar is a synthetic constant for the toy receiver — it is never written to the dossier and
    never a production key. The verdict is the two receivers' own accept/reject decisions, not a
    restatement of the definition of the check.
    """
    from lab.common.invalid_curve import small_order_points
    from lab.track_d.oracle import EcdhOracle

    pts = small_order_points(60)
    if not pts:
        return {"class_ok": False, "reason": "no small-order points generated"}
    P, order, _curve = pts[0]
    d = 0x5EEDC0DE  # synthetic static scalar of the toy receiver; guess is its residue mod `order`
    guess = d % order
    unchecked = EcdhOracle(d, validate=False)  # the missing-subgroup-check receiver
    checked = EcdhOracle(d, validate=True)     # the fixed receiver
    unchecked_accepts = unchecked.query(P, guess)
    checked_accepts = checked.query(P, guess)
    # The failure class is shown iff the check-less receiver answers AND the checked one refuses.
    return {"class_ok": unchecked_accepts and not checked_accepts,
            "unchecked_accepts": unchecked_accepts,
            "checked_accepts": checked_accepts,
            "checked_rejects": not checked_accepts,
            "small_order": order,
            "point": [P[0], P[1]],
            "receivers": [repr(unchecked), repr(checked)]}


def attempt(workdir: Path, runner=default_runner, raw_log_dir: Path | None = None) -> dict:
    """Measure the vulnerable build and the fixed control on a real off-subgroup SECT witness.

    The vulnerable build is always VULN_VERSION: a caller-chosen version could name the patched build and
    collapse the before/after comparison this attempt exists to make. A broken control returns an error
    attempt rather than an `ok` one — without the control there is no before/after to claim.
    """
    try:
        workdir = Path(workdir)

        def written() -> list:
            """The raw logs this attempt actually wrote — listed on every return, so an attempt that
            failed still says which evidence files it left behind."""
            return (sorted(str(p) for p in raw_log_dir.glob("pyca-cryptography-*.stdout.json"))
                    if raw_log_dir else [])

        observed = _run_version(workdir, VULN_VERSION, runner, raw_log_dir)
        if "error" in observed:
            return {"tier": "real_build", "component": COMPONENT, "version": VULN_VERSION,
                    "error": observed["error"], "reason": observed.get("reason", "probe error"),
                    "raw_logs": written()}
        fixed = _run_version(workdir, FIXED_VERSION, runner, raw_log_dir)
        if "error" in fixed:
            return {"tier": "real_build", "component": COMPONENT, "version": VULN_VERSION,
                    "error": fixed["error"], "reason": fixed.get("reason", "probe error"),
                    "raw_logs": written()}
        return {"tier": "real_build", "component": COMPONENT, "version": VULN_VERSION,
                "observed": observed, "control_fixed": fixed, "class_demo": _class_demo(),
                "ok": _reproduced(observed, fixed), "reason": _reason(observed, fixed),
                "raw_logs": written()}
    except Exception as e:  # noqa: BLE001 — any toolchain failure is blocked, never reproduced
        return {"tier": "real_build", "component": COMPONENT, "version": VULN_VERSION,
                "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    import sys

    wd = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("runtime/cve/pyca")
    print(json.dumps(attempt(wd), indent=2))
