"""Pure-logic tests for CVE reproductions: no network, no Docker. The `interpret` functions
decide whether observed behavior is the vulnerability; `attempt(runner=...)` is exercised
with an injected runner that raises, to prove failures become `blocked`, never `reproduced`.
"""

from lab.cve.reproductions import go_jose, node_forge


def _raising_runner(*a, **k):
    raise RuntimeError("no network / docker")


# ---- node-forge (CVE-2026-33895): Ed25519 accepts S >= L ----
def test_node_forge_interpret_vuln():
    assert node_forge.interpret({"valid_accepts": True, "s_plus_l_accepts": True}) is True


def test_node_forge_interpret_patched():
    assert node_forge.interpret({"valid_accepts": True, "s_plus_l_accepts": False}) is False


def test_node_forge_attempt_blocked_on_runner_error(tmp_path):
    out = node_forge.attempt(tmp_path, runner=_raising_runner)
    assert out.get("error")
    assert out.get("ok") is not True


# ---- go-jose (CVE-2016-9121): ECDH-ES accepts off-curve point ----
def test_go_jose_interpret_vuln():
    # vulnerable: the invalid (off-curve) point was NOT rejected
    assert go_jose.interpret({"invalid_point_rejected": False}) is True


def test_go_jose_interpret_patched():
    assert go_jose.interpret({"invalid_point_rejected": True}) is False


def test_go_jose_attempt_blocked_on_runner_error(tmp_path):
    out = go_jose.attempt(tmp_path, runner=_raising_runner)
    assert out.get("error")
    assert out.get("ok") is not True


from lab.cve.reproductions import bouncy_castle, pyca_cryptography


# ---- Bouncy Castle (CVE-2015-7940): invalid-curve ECDH ----
def test_bouncy_interpret_vuln():
    assert bouncy_castle.interpret({"invalid_accepted": True}) is True


def test_bouncy_interpret_patched():
    assert bouncy_castle.interpret({"invalid_accepted": False}) is False


def test_bouncy_attempt_blocked_on_runner_error(tmp_path):
    out = bouncy_castle.attempt(tmp_path, runner=_raising_runner)
    assert out.get("error")
    assert out.get("ok") is not True


# ---- pyca/cryptography (CVE-2026-26007): SECT missing subgroup check ----
def test_pyca_interpret_vuln():
    assert pyca_cryptography.interpret({"curve_supported": True, "small_order_point_accepted": True}) is True


def test_pyca_interpret_patched():
    assert pyca_cryptography.interpret({"curve_supported": True, "small_order_point_accepted": False}) is False


def test_pyca_interpret_unsupported_curve_not_vuln():
    # If the SECT curve isn't supported at all, we cannot claim the vulnerability.
    assert pyca_cryptography.interpret({"curve_supported": False, "small_order_point_accepted": False}) is False


def test_pyca_attempt_blocked_on_runner_error(tmp_path):
    out = pyca_cryptography.attempt(tmp_path, runner=_raising_runner)
    assert out.get("error")
    assert out.get("ok") is not True


def _pyca_row(name, *, accepted: bool, order=2):
    """One per-curve row exactly as `assets/pyca_sect_witness.py` writes it — no sub-field left out.

    The accepted side is the vulnerable build's own shape (three `accept` verdicts, an odd-scalar ECDH
    that succeeded with an all-zero shared x, an even-scalar ECDH that failed, a forged signature); the
    refused side is the control's own shape (`reject` / `reject` / `not_built`, a blocked parity probe
    with both scalars null, a blocked forgery). Every boolean in the row is what those sub-measurements
    derive to, so a fixture that flips one without the other is a row the probe never wrote.
    """
    m, a, cofactor = pyca_cryptography._PROBE_ROW_SCALARS[name]
    err = "ValueError: Invalid EC key (key out of range, infinity, etc.)"
    verdict = "accept" if accepted else "reject"
    row = {"m": m, "a": a, "b": 1, "cofactor_sec2": cofactor,
           "curve_params_selfcheck": True, "witness_on_curve": True, "subgroup_order_odd": True,
           "witness_order_measured": order, "witness_in_prime_order_subgroup": False,
           "acceptance": {path: {"verdict": verdict, "error": None if accepted else err}
                          for path in pyca_cryptography._LOAD_PATHS},
           "parity_oracle": {}, "forgery": {}}
    row["acceptance"]["accepted"] = accepted
    if accepted:
        row["parity_oracle"] = {"odd_scalar": {"outcome": "ok", "shared_x_all_zero": True},
                                "even_scalar": {"outcome": "error",
                                                "error": "ValueError: Error computing shared key."},
                                "leaks_parity": True}
        row["forgery"] = {"forged": True, "tries": 2,
                          "outcome": pyca_cryptography._FORGERY_ACCEPTED, "u2_even": True}
    else:
        row["acceptance"]["load_der"] = {"verdict": "not_built", "error": err}
        row["parity_oracle"] = {"odd_scalar": None, "even_scalar": None, "leaks_parity": False,
                                "blocked": err}
        row["forgery"] = {"forged": False, "tries": 0, "outcome": f"blocked: {err}"}
    return row


def _pyca_doc(version, openssl, *, accepted: bool, **over):
    """A whole probe document: the rows, and the `summary` / `witness` / top-level fields derived from them."""
    names = list(pyca_cryptography._PROBE_CURVES)
    curves = {n: _pyca_row(n, accepted=accepted) for n in names}
    doc = {"version": version, "openssl": openssl, "sect_class_exists": True, "curve_supported": True,
           "api": True,
           "witness": {"point": "(0,1)",
                       "note": "điểm tự nghịch đảo (x = 0) trên đường cong Koblitz (b = 1)",
                       "order": 2,
                       "order_source": "đo bằng `k·P == O` trên chính đường cong (k = 1..8)"},
           "curves": curves,
           "small_order_point_accepted": accepted,
           "summary": {"accepted_curves": names if accepted else [],
                       "rejected_curves": [] if accepted else names,
                       "parity_oracle_curves": names if accepted else [],
                       "forged_curves": names if accepted else [],
                       "params_selfcheck_ok": True, "any_accepted": accepted,
                       "any_parity_leak": accepted, "any_forgery": accepted}}
    doc.update(over)
    return doc


def _pyca_observed(**over):
    """A vulnerable-side document shaped like the committed raw log, with every witness field MEASURED.

    The per-curve fields are what `assets/pyca_sect_witness.py` writes (the last two by measuring
    `k·P == O` on the curve), and `summary` is exactly what the probe DERIVES from those rows, so a fixture
    that leaves one out — or that lets a row and the summary disagree — is a document the probe never wrote.
    """
    doc = _pyca_doc("45.0.0", "OpenSSL 3.4.1 11 Feb 2025", accepted=True)
    doc.update(over)
    return doc


def _pyca_fixed(**over):
    """The control side: the fixed build ran, supports the SECT curves, and refuses the witness.

    Same shape as `_pyca_observed`, with every row refusing and every derived field agreeing with the rows.
    """
    doc = _pyca_doc("46.0.5", "OpenSSL 3.5.5 27 Jan 2026", accepted=False)
    doc.update(over)
    return doc


def test_pyca_reproduced_needs_both_impacts_and_a_refusing_control():
    """`interpret` only says the witness was accepted; `reproduced` also demands BOTH stated impacts and a
    fixed build that refuses the witness — otherwise the dossier would claim more than was measured."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    assert pyca_cryptography._reproduced(observed, refused) is True
    for missing in ("params_selfcheck_ok", "any_parity_leak", "any_forgery"):
        thin = {**observed, "summary": {**observed["summary"], missing: False}}
        assert pyca_cryptography._reproduced(thin, refused) is False, missing
    # a control that still accepts the witness cannot carry a before/after claim
    assert pyca_cryptography._reproduced(observed, {"curve_supported": True,
                                                    "small_order_point_accepted": True,
                                                    "summary": {"any_accepted": True}}) is False
    # a control that never measured anything is not a refusing control: a probe that stopped before
    # building the witness, or a build without the SECT curves, says nothing about the patch
    assert pyca_cryptography._reproduced(observed, {"curve_supported": True,
                                                    "small_order_point_accepted": False}) is False
    assert pyca_cryptography._reproduced(observed, {"curve_supported": False,
                                                    "summary": {"any_accepted": False}}) is False
    # and nothing at all is never a reproduction
    assert pyca_cryptography._reproduced({}, {}) is False


def test_pyca_reproduced_needs_a_measured_off_subgroup_witness():
    """The status stands on the property the CVE is about: the accepted point was MEASURED on the curve, of
    small order, and outside the prime-order subgroup. A probe that did not measure it can never be
    `reproduced`, even when both impacts and a refusing control are present."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    assert pyca_cryptography._witness_is_off_subgroup(observed) is True
    assert pyca_cryptography._reproduced(observed, refused) is True
    for field, wrong in (("curve_params_selfcheck", False), ("witness_on_curve", False),
                         ("subgroup_order_odd", False), ("witness_order_measured", 1),
                         ("witness_order_measured", None), ("witness_in_prime_order_subgroup", True)):
        curves = {n: {**row, field: wrong} for n, row in observed["curves"].items()}
        thin = {**observed, "curves": curves}
        assert pyca_cryptography._witness_is_off_subgroup(thin) is False, field
        assert pyca_cryptography._reproduced(thin, refused) is False, field
    # the claim covers EVERY accepted curve, so one curve measured inside the subgroup is enough to fail
    curves = dict(observed["curves"])
    curves["SECT571K1"] = {**curves["SECT571K1"], "witness_in_prime_order_subgroup": True}
    assert pyca_cryptography._reproduced({**observed, "curves": curves}, refused) is False
    # a document that names accepted curves but carries no per-curve rows at all
    assert pyca_cryptography._reproduced({**observed, "curves": {}}, refused) is False
    # a bool is not a measured order
    curves = {n: {**row, "witness_order_measured": True} for n, row in observed["curves"].items()}
    assert pyca_cryptography._witness_is_off_subgroup({**observed, "curves": curves}) is False


def test_pyca_reason_only_asserts_measured_witness_properties():
    """The reason string IS the dossier's evidence note, so it may not assert an order or an off-subgroup
    property that the run did not measure."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    reason = pyca_cryptography._reason(observed, refused)
    assert "nhận điểm bậc 2 (0,1) ngoài nhóm con bậc nguyên tố trên SECT163K1,SECT233K1,SECT571K1" in reason
    # a witness the probe measured INSIDE the prime-order subgroup must not be described as outside it
    inside = {**observed, "curves": {n: {**r, "witness_in_prime_order_subgroup": True}
                                     for n, r in observed["curves"].items()}}
    assert "ngoài nhóm con bậc nguyên tố" not in pyca_cryptography._reason(inside, refused)
    # no measured order: the note must not name one
    no_order = {**observed, "witness": {"point": "(0,1)"}}
    assert "bậc 2" not in pyca_cryptography._reason(no_order, refused)
    # nothing accepted at all
    none_accepted = {**observed, "summary": {**observed["summary"], "accepted_curves": []}}
    assert "không nhận điểm chứng kiến trên đường cong nào" in pyca_cryptography._reason(none_accepted, refused)


def test_pyca_reason_reads_the_build_versions_from_the_runs():
    """The note names the builds the two documents came from, not the module constants."""
    observed = _pyca_observed(version="45.0.1")
    fixed = _pyca_fixed(version="46.0.6")
    reason = pyca_cryptography._reason(observed, fixed)
    assert "pyca/cryptography 45.0.1 (OpenSSL 3.4.1 11 Feb 2025)" in reason
    assert "46.0.6 từ chối" in reason
    assert "45.0.0" not in reason and "46.0.5" not in reason
    # a document that carries no version still falls back to the pinned builds
    bare = {k: v for k, v in observed.items() if k != "version"}
    assert "pyca/cryptography 45.0.0" in pyca_cryptography._reason(bare, fixed)


def _probe_line(doc) -> str:
    """The probe's own stdout: exactly one line of JSON (`assets/pyca_sect_witness.py`)."""
    import json

    return json.dumps(doc, ensure_ascii=False) + "\n"


def test_pyca_writes_no_raw_log_when_the_probe_printed_nothing(tmp_path):
    """A probe that printed nothing must leave no `*.stdout.json` behind: a later full extraction indexes
    every such file under `evidence/cve/` by hashing it, without validating its content."""
    class _Empty:
        returncode = 1
        stdout = ""
        stderr = "boom"

    class _Ok:
        returncode = 0
        stderr = ""

        def __init__(self, stdout):
            self.stdout = stdout

    raw = tmp_path / "raw"
    out = pyca_cryptography._run_version(tmp_path, "45.0.0", lambda *a, **k: _Empty(), raw)
    assert out["error"] == "probe produced no JSON"
    assert not raw.exists() or not any(raw.iterdir())
    doc = _pyca_fixed()
    line = _probe_line(doc)
    out = pyca_cryptography._run_version(tmp_path, "46.0.5", lambda *a, **k: _Ok(line), raw)
    assert out == doc
    assert (raw / "pyca-cryptography-46.0.5.stdout.json").read_text() == line


def test_pyca_reproduced_needs_impacts_recorded_on_accepted_curves():
    """`any_parity_leak` / `any_forgery` say an impact happened SOMEWHERE; the lists say WHERE. A boolean
    that is true while its list is empty, or a list naming a curve the witness was never accepted on, must
    not carry `reproduced`."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    assert pyca_cryptography._impacts_are_on_accepted_curves(observed["summary"]) is True
    empty = {**observed["summary"], "parity_oracle_curves": [], "forged_curves": []}
    assert pyca_cryptography._impacts_are_on_accepted_curves(empty) is False
    assert pyca_cryptography._reproduced({**observed, "summary": empty}, refused) is False
    # and the note then degrades instead of naming a curve that leaked nothing
    assert "không đo được oracle chẵn/lẻ" in pyca_cryptography._reason({**observed, "summary": empty}, refused)
    # an impact recorded on a curve that never accepted the witness
    other = {**observed["summary"], "accepted_curves": ["SECT163K1"],
             "parity_oracle_curves": ["SECT571K1"], "forged_curves": ["SECT571K1"]}
    assert pyca_cryptography._impacts_are_on_accepted_curves(other) is False
    assert pyca_cryptography._reproduced({**observed, "summary": other}, refused) is False
    # a dict, a bare string, a number or a list of numbers is not a measured list of curve names. The dict
    # carries the SAME three names, so only the shape check can refuse it.
    names = observed["summary"]["accepted_curves"]
    for wrong in ({n: 1 for n in names}, "SECT163K1", None, [163]):
        summary = {**observed["summary"], "accepted_curves": wrong}
        assert pyca_cryptography._impacts_are_on_accepted_curves(summary) is False, wrong
        assert pyca_cryptography._witness_is_off_subgroup({**observed, "summary": summary}) is False, wrong
        assert pyca_cryptography._reproduced({**observed, "summary": summary}, refused) is False, wrong
    for key in ("parity_oracle_curves", "forged_curves"):
        summary = {**observed["summary"], key: {n: 1 for n in names}}
        assert pyca_cryptography._impacts_are_on_accepted_curves(summary) is False, key
        assert pyca_cryptography._reproduced({**observed, "summary": summary}, refused) is False, key


def test_pyca_witness_order_claim_must_match_every_measured_order():
    """The reason text prints `witness.order`; the gate only lets it through when that order is the one
    MEASURED on every accepted curve."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    curves = {n: {**row, "witness_order_measured": 4} for n, row in observed["curves"].items()}
    lying = {**observed, "curves": curves}
    assert pyca_cryptography._witness_is_off_subgroup(lying) is False
    assert pyca_cryptography._reproduced(lying, refused) is False
    # a float, a bool or a string is not a measured order — neither as the claim nor per curve
    for wrong in (2.0, True, "2"):
        claimed = {**observed, "witness": {**observed["witness"], "order": wrong}}
        assert pyca_cryptography._witness_is_off_subgroup(claimed) is False, wrong
        assert pyca_cryptography._reproduced(claimed, refused) is False, wrong
    measured = {n: {**row, "witness_order_measured": 2.0} for n, row in observed["curves"].items()}
    assert pyca_cryptography._witness_is_off_subgroup({**observed, "curves": measured}) is False
    # no claimed order at all: the gate passes and the note degrades instead of naming one
    bare = {**observed, "witness": {"point": "(0,1)"}}
    assert pyca_cryptography._witness_is_off_subgroup(bare) is True
    assert "bậc 2" not in pyca_cryptography._reason(bare, refused)


def test_pyca_reason_does_not_describe_a_witness_that_is_not_on_the_curve():
    """The full witness sentence is written only when the point was measured ON the curve."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    off = {**observed, "curves": {n: {**row, "witness_on_curve": False}
                                  for n, row in observed["curves"].items()}}
    reason = pyca_cryptography._reason(off, refused)
    assert "ngoài nhóm con bậc nguyên tố trên" not in reason
    assert "nằm trên đường cong" not in reason
    assert pyca_cryptography._reproduced(off, refused) is False


def test_pyca_control_must_not_accept_the_witness():
    """A control whose summary says "nothing accepted" while the probe still accepted the point is not a
    refusing control."""
    observed = _pyca_observed()
    still_accepting = _pyca_fixed(small_order_point_accepted=True)
    assert still_accepting["summary"]["any_accepted"] is False
    assert pyca_cryptography._control_refuses(still_accepting) is False
    assert pyca_cryptography._reproduced(observed, still_accepting) is False


def test_pyca_reason_does_not_claim_a_refusal_the_control_never_made():
    """The note may only say "từ chối" when the control really refused; a control that never measured
    anything gets the degraded clause instead."""
    observed = _pyca_observed()
    unusable = {"version": "46.0.5", "curve_supported": False}
    assert "không cho một control dùng được" in pyca_cryptography._reason(observed, unusable)
    accepting = _pyca_fixed(small_order_point_accepted=True, summary={"any_accepted": True})
    assert "vẫn nhận điểm chứng kiến" in pyca_cryptography._reason(observed, accepting)
    assert "từ chối" in pyca_cryptography._reason(observed, _pyca_fixed())


def test_pyca_writes_no_raw_log_when_the_probe_printed_something_that_is_not_json(tmp_path):
    """A probe that printed a traceback instead of JSON must leave no `*.stdout.json` behind either: the
    later full extraction indexes every such file by hashing it, without validating its content."""
    class _Traceback:
        returncode = 1
        stdout = "Traceback (most recent call last):\n  boom\n"
        stderr = "boom"

    class _Ok:
        returncode = 0
        stderr = ""

        def __init__(self, stdout):
            self.stdout = stdout

    raw = tmp_path / "raw"
    out = pyca_cryptography._run_version(tmp_path, "45.0.0", lambda *a, **k: _Traceback(), raw)
    assert out["error"] == "probe stdout is not JSON"
    assert not raw.exists() or not any(raw.iterdir())
    doc = _pyca_fixed()
    line = _probe_line(doc)
    out = pyca_cryptography._run_version(tmp_path, "46.0.5", lambda *a, **k: _Ok(line), raw)
    assert out == doc
    assert (raw / "pyca-cryptography-46.0.5.stdout.json").read_text() == line


def test_pyca_summary_must_be_derived_from_the_per_curve_rows():
    """`assets/pyca_sect_witness.py` derives every `summary` field from the rows it measured, so a document
    whose rows and summary disagree was not written by that probe and can never carry `reproduced`."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    assert pyca_cryptography._document_matches_the_probe(observed) is True
    assert pyca_cryptography._document_matches_the_probe(refused) is True
    assert pyca_cryptography._reproduced(observed, refused) is True

    def rows(**blocks):
        curves = {}
        for name, row in observed["curves"].items():
            new = dict(row)
            for block, fields in blocks.items():
                new[block] = {**row[block], **fields} if block in row else fields
            curves[name] = new
        return {**observed, "curves": curves}

    # the rows say the binary refused everything while the summary still claims acceptance, leak and forgery
    lying = rows(acceptance={"accepted": False}, parity_oracle={"leaks_parity": False},
                 forgery={"forged": False})
    assert pyca_cryptography._document_matches_the_probe(lying) is False
    assert pyca_cryptography._reproduced(lying, refused) is False
    # the rows carry no measurement at all
    bare = {**observed, "curves": {n: {k: v for k, v in row.items()
                                      if k not in ("acceptance", "parity_oracle", "forgery")}
                                   for n, row in observed["curves"].items()}}
    assert pyca_cryptography._document_matches_the_probe(bare) is False
    assert pyca_cryptography._reproduced(bare, refused) is False
    # a measurement that is not a JSON boolean
    text = rows(acceptance={"accepted": "true"})
    assert pyca_cryptography._document_matches_the_probe(text) is False
    assert pyca_cryptography._reproduced(text, refused) is False
    # a derived field that does not match the rows
    for key, wrong in (("rejected_curves", ["SECT163K1"]), ("any_forgery", False),
                       ("params_selfcheck_ok", False), ("any_accepted", False)):
        summary = {**observed["summary"], key: wrong}
        doc = {**observed, "summary": summary}
        assert pyca_cryptography._document_matches_the_probe(doc) is False, key
        assert pyca_cryptography._reproduced(doc, refused) is False, key
    # a row for a curve the probe never iterates
    extra = {**observed, "curves": {**observed["curves"],
                                    "SECT999K1": dict(observed["curves"]["SECT163K1"])}}
    assert pyca_cryptography._document_matches_the_probe(extra) is False
    assert pyca_cryptography._reproduced(extra, refused) is False
    # …and the same three shapes on the CONTROL side: no rows at all, a row that accepted the witness while
    # the summary says nothing was accepted, and a document that is an error report
    no_rows = {k: v for k, v in refused.items() if k != "curves"}
    assert pyca_cryptography._reproduced(observed, no_rows) is False
    control_accepted = {**refused, "curves": {**refused["curves"], "SECT163K1": {
        **refused["curves"]["SECT163K1"],
        "acceptance": {**refused["curves"]["SECT163K1"]["acceptance"], "accepted": True}}}}
    assert pyca_cryptography._reproduced(observed, control_accepted) is False
    assert pyca_cryptography._reproduced(observed, {**refused, "error": "probe died"}) is False
    # three more shapes the probe could write but that must not carry `reproduced`. The rows are the ones the
    # probe measured on a curve it REJECTED, so no other gate looks at them:
    # (a) a rejected row whose parameter self-check failed while the summary claims every self-check passed
    selfcheck = {**refused, "curves": {**refused["curves"], "SECT571K1": {
        **refused["curves"]["SECT571K1"], "curve_params_selfcheck": False}}}
    assert pyca_cryptography._document_matches_the_probe(selfcheck) is False
    assert pyca_cryptography._reproduced(observed, selfcheck) is False
    # (b) a rejected row that measured a different order: the probe would then write `order: null`, so a
    #     document claiming an order was not written by it
    orders = {**refused, "curves": {**refused["curves"], "SECT571K1": {
        **refused["curves"]["SECT571K1"], "witness_order_measured": 4}}}
    assert pyca_cryptography._document_matches_the_probe(orders) is False
    assert pyca_cryptography._reproduced(observed, orders) is False
    # (c) a row for a curve the probe never iterates, refused and listed as refused by the summary
    unknown = {**refused,
               "curves": {**refused["curves"], "SECT999K1": dict(refused["curves"]["SECT163K1"])},
               "summary": {**refused["summary"],
                           "rejected_curves": list(refused["summary"]["rejected_curves"]) + ["SECT999K1"]}}
    assert pyca_cryptography._document_matches_the_probe(unknown) is False
    assert pyca_cryptography._reproduced(observed, unknown) is False
    # (d) `small_order_point_accepted` that contradicts the rows (nothing was accepted)
    assert pyca_cryptography._document_matches_the_probe(
        {**refused, "small_order_point_accepted": True}) is False


def test_pyca_impacts_must_be_on_curves_that_accepted_the_witness():
    """`any_parity_leak` / `any_forgery` say an impact happened SOMEWHERE; the lists say WHERE. A list that
    names a curve the witness was never accepted on must not carry `reproduced`.

    Since the row gate landed, the probe cannot even write such a document — a curve it refused has a
    blocked parity probe and a blocked forgery — so the summary gate is pinned on hand-built summaries, and
    `_reproduced` is asked to refuse the whole document as well."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    names = observed["summary"]["accepted_curves"]
    assert pyca_cryptography._impacts_are_on_accepted_curves(observed["summary"]) is True
    for leaked, forged in ((names[-1], names[-1]), (names[-1], names[0]), (names[0], names[-1])):
        summary = {**observed["summary"], "accepted_curves": names[:-1],
                   "rejected_curves": [names[-1]],
                   "parity_oracle_curves": leaked, "forged_curves": forged}
        assert pyca_cryptography._impacts_are_on_accepted_curves(summary) is False, (leaked, forged)
        assert pyca_cryptography._reproduced({**observed, "summary": summary}, refused) is False
    # one level down: a row whose own load-path verdicts all refuse while its boolean still says "accepted"
    name = names[-1]
    row = {**observed["curves"][name],
           "acceptance": {**observed["curves"][name]["acceptance"], "accepted": False}}
    doc = {**observed, "curves": {**observed["curves"], name: row},
           "summary": {**observed["summary"], "accepted_curves": names[:-1],
                       "rejected_curves": [name]}}
    assert pyca_cryptography._document_matches_the_probe(doc) is False
    assert pyca_cryptography._reproduced(doc, refused) is False


def test_pyca_booleans_must_be_the_json_booleans_the_probe_writes():
    """A string `"false"` or a `1` is not a measurement: only the JSON booleans the probe writes count."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    for key in ("curve_supported", "small_order_point_accepted"):
        for wrong in ("true", "false", 1, 0):
            doc = {**observed, key: wrong}
            assert pyca_cryptography.interpret(doc) is False, (key, wrong)
            assert pyca_cryptography._reproduced(doc, refused) is False, (key, wrong)
    for key in ("params_selfcheck_ok", "any_parity_leak", "any_forgery"):
        for wrong in ("true", "false", 1, 0):
            doc = {**observed, "summary": {**observed["summary"], key: wrong}}
            assert pyca_cryptography._reproduced(doc, refused) is False, (key, wrong)
    # the control side is read the same way
    assert pyca_cryptography._control_refuses({**refused, "curve_supported": "true"}) is False
    assert pyca_cryptography._reproduced(observed, {**refused, "curve_supported": "true"}) is False


def test_pyca_curve_lists_must_be_json_lists_without_repeats():
    """The probe writes JSON lists of curve names; a tuple, a repeated name or a shorter list is not one."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    names = observed["summary"]["accepted_curves"]
    for wrong in (tuple(names), set(names), names + ["SECT163K1"]):
        doc = {**observed, "summary": {**observed["summary"], "accepted_curves": wrong}}
        assert pyca_cryptography._impacts_are_on_accepted_curves(doc["summary"]) is False, wrong
        assert pyca_cryptography._witness_is_off_subgroup(doc) is False, wrong
        assert pyca_cryptography._reproduced(doc, refused) is False, wrong
    # a shorter accepted list still names rows that were measured, but it is not what the probe derived
    short = {**observed, "summary": {**observed["summary"], "accepted_curves": names[:2]}}
    assert pyca_cryptography._impacts_are_on_accepted_curves(short["summary"]) is False
    assert pyca_cryptography._document_matches_the_probe(short) is False
    assert pyca_cryptography._reproduced(short, refused) is False
    # a repeated name in an impact list would print the same curve twice in the note
    doc = {**observed, "summary": {**observed["summary"],
                                   "parity_oracle_curves": names + ["SECT163K1"]}}
    assert pyca_cryptography._impacts_are_on_accepted_curves(doc["summary"]) is False
    assert pyca_cryptography._reproduced(doc, refused) is False


def test_pyca_witness_block_must_be_the_one_the_probe_writes():
    """The note reads `witness.order` / `witness.point`, so a witness block that is not the probe's own
    mapping must not reach `reproduced` — and must never make the note raise. The block the probe writes
    carries exactly `point` / `note` / `order` / `order_source`, and the point is the one it constructs."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    for wrong in ("(0,1)", [1, 2], None, 7):
        doc = {**observed, "witness": wrong}
        assert pyca_cryptography._reproduced(doc, refused) is False, wrong
        pyca_cryptography._reason(doc, refused)  # must not raise
    # the probe always writes `order` (the single measured order, or null when they differ)
    no_order = {**observed, "witness": {"point": "(0,1)"}}
    assert pyca_cryptography._document_matches_the_probe(no_order) is False
    assert pyca_cryptography._reproduced(no_order, refused) is False
    assert "bậc 2" not in pyca_cryptography._reason(no_order, refused)
    # a witness block with the probe's keys but another point, another note, or one key too many
    for field, wrong in (("point", "(12345, 67890)"), ("note", 7), ("order_source", None)):
        doc = {**observed, "witness": {**observed["witness"], field: wrong}}
        assert pyca_cryptography._document_matches_the_probe(doc) is False, field
        assert pyca_cryptography._reproduced(doc, refused) is False, field
    extra = {**observed, "witness": {**observed["witness"], "order_source_typo": "x"}}
    assert pyca_cryptography._document_matches_the_probe(extra) is False
    assert pyca_cryptography._reproduced(extra, refused) is False


def test_pyca_claimed_order_must_match_every_measured_order_not_just_one():
    """A claim that matches one curve's measured order and not another's must not reach `reproduced` — and
    a document whose measured orders differ is only a probe document when it claims no order at all."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    for other in pyca_cryptography._PROBE_CURVES:
        curves = {n: {**row, "witness_order_measured": (4 if n == other else 2)}
                  for n, row in observed["curves"].items()}
        lying = {**observed, "curves": curves}
        assert pyca_cryptography._witness_is_off_subgroup(lying) is False, other
        assert pyca_cryptography._reproduced(lying, refused) is False, other
    # what the probe itself writes when the measured orders differ: `order` is null and the note names none
    curves = {n: {**row, "witness_order_measured": (4 if n == "SECT233K1" else 2)}
              for n, row in observed["curves"].items()}
    honest = {**observed, "curves": curves, "witness": {**observed["witness"], "order": None}}
    assert pyca_cryptography._document_matches_the_probe(honest) is True
    assert pyca_cryptography._reproduced(honest, refused) is True
    reason = pyca_cryptography._reason(honest, refused)
    assert "bậc 2" not in reason and "bậc đo được" not in reason


def test_pyca_row_measurements_must_be_strict():
    """Only the JSON booleans and integers the probe writes count as a measurement; an order of 1 is the
    point at infinity, not a witness."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    for field, wrong in (("witness_in_prime_order_subgroup", None),
                         ("witness_in_prime_order_subgroup", 0),
                         ("curve_params_selfcheck", 1),
                         ("witness_on_curve", "true"),
                         ("subgroup_order_odd", "true")):
        curves = {n: {**row, field: wrong} for n, row in observed["curves"].items()}
        doc = {**observed, "curves": curves}
        assert pyca_cryptography._witness_is_off_subgroup(doc) is False, field
        assert pyca_cryptography._reproduced(doc, refused) is False, field
    curves = {n: {**row, "witness_order_measured": 1} for n, row in observed["curves"].items()}
    one = {**observed, "curves": curves, "witness": {**observed["witness"], "order": 1}}
    assert pyca_cryptography._document_matches_the_probe(one) is True  # the probe could write this shape
    assert pyca_cryptography._witness_is_off_subgroup(one) is False
    assert pyca_cryptography._reproduced(one, refused) is False


def test_pyca_document_measurements_must_be_the_json_types_the_probe_writes():
    """A document can be self-consistent AND still not be one the probe wrote, because a measurement may
    carry the wrong JSON type: an `accepted` of `1`, a self-check of `1`, a measured order of `2.0` or
    `true`, a claimed order of `2.0`. Each of these is derived consistently from its own rows, so only the
    type check tells them apart from a probe document."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    names = list(pyca_cryptography._PROBE_CURVES)

    def rows(field, value, block=None):
        out = {}
        for name, row in observed["curves"].items():
            new = dict(row)
            if block:
                new[block] = {**row[block], field: value}
            else:
                new[field] = value
            out[name] = new
        return out

    # `acceptance.accepted` is the integer 1 on every curve, and the summary is what such rows derive to
    one = {**observed, "curves": rows("accepted", 1, block="acceptance"),
           "small_order_point_accepted": False,
           "summary": {"accepted_curves": [], "rejected_curves": [],
                       "parity_oracle_curves": names, "forged_curves": names,
                       "params_selfcheck_ok": True, "any_accepted": False,
                       "any_parity_leak": True, "any_forgery": True}}
    assert pyca_cryptography._document_matches_the_probe(one) is False
    assert pyca_cryptography._reproduced(one, refused) is False

    # `curve_params_selfcheck` is the integer 1 on every curve, and the summary says the self-check failed
    selfcheck = {**observed, "curves": rows("curve_params_selfcheck", 1),
                 "summary": {**observed["summary"], "params_selfcheck_ok": False}}
    assert pyca_cryptography._document_matches_the_probe(selfcheck) is False
    assert pyca_cryptography._reproduced(selfcheck, refused) is False

    # the measured order is a float, and the claim is the integer that equals it
    measured_float = {**observed, "curves": rows("witness_order_measured", 2.0)}
    assert pyca_cryptography._document_matches_the_probe(measured_float) is False
    assert pyca_cryptography._reproduced(measured_float, refused) is False

    # the measured order is the boolean `true`, and the claim is the integer that equals it
    measured_bool = {**observed, "curves": rows("witness_order_measured", True),
                     "witness": {**observed["witness"], "order": 1}}
    assert pyca_cryptography._document_matches_the_probe(measured_bool) is False
    assert pyca_cryptography._reproduced(measured_bool, refused) is False

    # the claim is a float, and the measured order is the integer that equals it
    claimed_float = {**observed, "witness": {**observed["witness"], "order": 2.0}}
    assert pyca_cryptography._document_matches_the_probe(claimed_float) is False
    assert pyca_cryptography._reproduced(claimed_float, refused) is False


def test_pyca_writes_no_raw_log_unless_stdout_is_the_probe_document(tmp_path):
    """The raw log must be the very document the dossier parses: exactly one line, a JSON object, not an
    error report — and, on top of that, a document the probe itself writes. A traceback followed by JSON,
    two JSON lines, a bare list or scalar, an object carrying `error`, an object carrying `NaN`, `{}`, an
    arbitrary object, the probe's own `curve_supported_error` report and a 200 kB object must all leave no
    `*.stdout.json` behind; a file left by an earlier run must not survive a later failed one."""
    class _Out:
        returncode = 0
        stderr = ""

        def __init__(self, stdout):
            self.stdout = stdout

    raw = tmp_path / "raw"
    for stdout in ('Traceback (most recent call last):\n  boom\n{"curve_supported": true}\n',
                   '{"curve_supported": true}\n{"curve_supported": false}\n',
                   '[1, 2, 3]\n', '"hello"\n', '42\n', 'null\n', 'true\n', '{"error": "boom"}\n',
                   '{"curve_supported": true, "x": NaN}\n'):
        out = pyca_cryptography._run_version(tmp_path, "45.0.0", lambda *a, **k: _Out(stdout), raw)
        assert out.get("error"), stdout
        assert not raw.exists() or not any(raw.iterdir()), stdout

    # these parse, so they are returned for the dossier to judge — but they are not the probe's document,
    # so they must never become a `cve-raw-log` entry
    error_report = _pyca_observed()
    del error_report["curves"], error_report["summary"], error_report["small_order_point_accepted"]
    error_report["curve_supported"] = False
    error_report["curve_supported_error"] = "AttributeError: module 'cryptography' has no attribute 'SECT163K1'"
    for stdout in ('{}\n', '{"foo": 1}\n', _probe_line(error_report),
                   '{"curve_supported": true, "pad": "' + "x" * 200_000 + '"}\n'):
        out = pyca_cryptography._run_version(tmp_path, "45.0.0", lambda *a, **k: _Out(stdout), raw)
        assert "error" not in out, stdout[:60]
        assert not raw.exists() or not any(raw.iterdir()), stdout[:60]

    doc = _pyca_fixed()
    line = _probe_line(doc)
    out = pyca_cryptography._run_version(tmp_path, "46.0.5", lambda *a, **k: _Out(line), raw)
    assert out == doc
    assert (raw / "pyca-cryptography-46.0.5.stdout.json").read_text() == line
    # a later run that prints garbage must not leave the earlier file behind as if it were this run's
    out = pyca_cryptography._run_version(tmp_path, "46.0.5", lambda *a, **k: _Out("boom\n"), raw)
    assert out["error"] == "probe stdout is not JSON"
    assert not any(raw.iterdir())


def test_pyca_probe_curves_match_the_asset():
    """The gate refuses a row for a curve the probe never iterates, and refuses a document whose curves are
    not the asset's own three in the asset's own order, so the tuple it allows — and the `(m, a)` it pins
    per curve — must be read out of the asset's `KOBLITZ` block, in order."""
    import re

    source = pyca_cryptography._ASSET.read_text(encoding="utf-8")
    block = source.split("KOBLITZ = {", 1)[1].split("}", 1)[0]
    found = re.findall(r'"(SECT\d+K1)": \((\d+), (\d+),', block)
    names = tuple(pyca_cryptography._PROBE_CURVES)
    assert len(names) == 3
    assert tuple(name for name, _, _ in found) == names, found
    assert block.count('"SECT') == len(names)
    for name, m, a in found:
        assert pyca_cryptography._PROBE_ROW_SCALARS[name][:2] == (int(m), int(a)), name
    # the witness point the gate pins is the point the asset constructs
    assert pyca_cryptography._WITNESS_POINT == "(0,1)"
    assert "WITNESS = (0, 1)" in source


def test_pyca_rows_must_derive_their_own_booleans():
    """Each row's three booleans are derived by the probe from that row's OWN sub-measurements, so a row
    whose boolean contradicts them is not a row the probe wrote — on the vulnerable side and on the control
    side alike."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    name = "SECT571K1"
    key_error = "ValueError: Invalid EC key (key out of range, infinity, etc.)"

    def vuln(**blocks):
        row = dict(observed["curves"][name])
        for block, fields in blocks.items():
            row[block] = {**row[block], **fields}
        return {**observed, "curves": {**observed["curves"], name: row}}

    # (a) all three load paths refuse, but the row still says the witness was accepted
    a = vuln(acceptance={**{path: {"verdict": "reject", "error": key_error}
                           for path in pyca_cryptography._LOAD_PATHS}, "accepted": True})
    assert pyca_cryptography._row_matches_the_probe(name, a["curves"][name]) is False
    assert pyca_cryptography._document_matches_the_probe(a) is False
    assert pyca_cryptography._reproduced(a, refused) is False
    # (b) the odd-scalar ECDH failed and the even-scalar one succeeded, but the row still claims a leak
    b = vuln(parity_oracle={"odd_scalar": {"outcome": "error",
                                           "error": "ValueError: Error computing shared key."},
                            "even_scalar": {"outcome": "ok", "shared_x_all_zero": False},
                            "leaks_parity": True})
    assert pyca_cryptography._row_matches_the_probe(name, b["curves"][name]) is False
    assert pyca_cryptography._document_matches_the_probe(b) is False
    assert pyca_cryptography._reproduced(b, refused) is False
    # (c) the forgery run found nothing, but the row still claims a forged signature
    c = vuln(forgery={"forged": True, "tries": 200,
                      "outcome": "không tìm được chữ ký giả trong 200 lần thử"})
    assert pyca_cryptography._row_matches_the_probe(name, c["curves"][name]) is False
    assert pyca_cryptography._document_matches_the_probe(c) is False
    assert pyca_cryptography._reproduced(c, refused) is False
    # (d) the control row accepted the witness on all three load paths while saying it refused
    row = {**refused["curves"][name],
           "acceptance": {**{path: {"verdict": "accept", "error": None}
                             for path in pyca_cryptography._LOAD_PATHS}, "accepted": False}}
    d = {**refused, "curves": {**refused["curves"], name: row}}
    assert pyca_cryptography._row_matches_the_probe(name, row) is False
    assert pyca_cryptography._document_matches_the_probe(d) is False
    assert pyca_cryptography._reproduced(observed, d) is False
    # a forged row that does not carry the probe's `u2_even` marker, and a blocked probe that still claims
    # a leak, are refused as well
    e_row = dict(observed["curves"][name])
    e_row["forgery"] = {"forged": True, "tries": 2,
                        "outcome": pyca_cryptography._FORGERY_ACCEPTED}
    e = {**observed, "curves": {**observed["curves"], name: e_row}}
    assert pyca_cryptography._row_matches_the_probe(name, e_row) is False
    assert pyca_cryptography._reproduced(e, refused) is False
    f = vuln(parity_oracle={"odd_scalar": None, "even_scalar": None, "leaks_parity": True,
                            "blocked": key_error})
    assert pyca_cryptography._row_matches_the_probe(name, f["curves"][name]) is False
    assert pyca_cryptography._reproduced(f, refused) is False
    # a row carrying another curve's field parameters is not this curve's row
    g_row = {**observed["curves"][name], "m": 163, "a": 1, "cofactor_sec2": 2}
    assert pyca_cryptography._row_matches_the_probe(name, g_row) is False
    assert pyca_cryptography._reproduced({**observed, "curves": {**observed["curves"], name: g_row}},
                                         refused) is False


def test_pyca_acceptance_block_must_carry_exactly_the_probe_keys():
    """`probe_acceptance` writes the three load paths plus the `accepted` it derives from them, and each load
    path writes exactly `verdict` and `error`. A block with a key the probe never writes, or missing one it
    always writes, is not that block — and the gate has to answer `False` for it rather than raise."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    name = "SECT163K1"

    def variants(row):
        acceptance = row["acceptance"]
        base = {path: dict(acceptance[path]) for path in pyca_cryptography._LOAD_PATHS}
        base["accepted"] = acceptance["accepted"]
        return {
            "khoá lạ ở khối": {**base, "note": "probe không viết khoá này"},
            "thiếu một đường nạp": {k: v for k, v in base.items() if k != "load_der"},
            "thiếu accepted": {k: v for k, v in base.items() if k != "accepted"},
            "khoá lạ trong một đường nạp": {**base, "load_der": {**base["load_der"], "note": "x"}},
            "không phải object": [base[path] for path in pyca_cryptography._LOAD_PATHS],
        }

    for document, other in ((observed, refused), (refused, observed)):
        for label, acceptance in variants(document["curves"][name]).items():
            row = {**document["curves"][name], "acceptance": acceptance}
            doc = {**document, "curves": {**document["curves"], name: row}}
            assert pyca_cryptography._row_matches_the_probe(name, row) is False, label
            assert pyca_cryptography._document_matches_the_probe(doc) is False, label
            assert pyca_cryptography._reproduced(doc, other) is False, label


def test_pyca_a_refused_row_can_record_no_impact():
    """`probe_parity` and `probe_forgery` each build the peer key themselves with `from_encoded_point`, so the
    two impact probes block together, and a row whose load paths all refused records no impact at all.

    A row that records a real leak and a real forgery on a curve it refused is self-consistent block by block —
    only the link BETWEEN the blocks is not what the probe writes — and the summary it derives would name an
    impact on a curve the witness was never accepted on. That is the case the row gate exists for: the document
    gate alone would read such a document as one the probe wrote."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    name = "SECT233K1"
    accepted_row = observed["curves"][name]
    refused_row = refused["curves"][name]
    names = list(pyca_cryptography._PROBE_CURVES)

    # every block is one the probe writes; only the combination is not
    row = {**refused_row, "parity_oracle": dict(accepted_row["parity_oracle"]),
           "forgery": dict(accepted_row["forgery"])}
    assert pyca_cryptography._row_matches_the_probe(name, row) is False
    summary = {**observed["summary"], "accepted_curves": [n for n in names if n != name],
               "rejected_curves": [name]}
    doc = {**observed, "curves": {**observed["curves"], name: row}, "summary": summary}
    # that summary is exactly the one the rows derive, so only the row rule refuses the document
    assert pyca_cryptography._impacts_are_on_accepted_curves(summary) is False
    assert pyca_cryptography._document_matches_the_probe(doc) is False
    assert pyca_cryptography._reproduced(doc, refused) is False

    # the two impact probes block together: one blocked and one run is not a row the probe writes either
    half = {**refused_row, "parity_oracle": dict(accepted_row["parity_oracle"])}
    assert pyca_cryptography._row_matches_the_probe(name, half) is False
    other = {**accepted_row, "forgery": dict(refused_row["forgery"])}
    assert pyca_cryptography._row_matches_the_probe(name, other) is False
    assert pyca_cryptography._document_matches_the_probe(
        {**observed, "curves": {**observed["curves"], name: other}}) is False


def test_pyca_control_side_must_carry_no_impact_and_strict_rows():
    """The before/after claim is that the patched build refuses the point AND that neither impact survives,
    so a control that recorded a leak or a forgery on any curve is not a refusing control; and its rows are
    read with the same strictness as the vulnerable side's."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    assert pyca_cryptography._control_refuses(refused) is True
    for key, value in (("any_parity_leak", True), ("any_forgery", True)):
        doc = {**refused, "summary": {**refused["summary"], key: value}}
        assert pyca_cryptography._control_refuses(doc) is False, key
        assert pyca_cryptography._reproduced(observed, doc) is False, key
    for key in ("accepted_curves", "parity_oracle_curves", "forged_curves"):
        doc = {**refused, "summary": {**refused["summary"], key: ["SECT163K1"]}}
        assert pyca_cryptography._control_refuses(doc) is False, key
        assert pyca_cryptography._reproduced(observed, doc) is False, key
    # a control that refused on only two of the three curves is not the pair either
    two = {**refused, "summary": {**refused["summary"],
                                  "rejected_curves": ["SECT163K1", "SECT233K1"]}}
    assert pyca_cryptography._control_refuses(two) is False
    assert pyca_cryptography._reproduced(observed, two) is False
    # the control's own row measurements must be JSON booleans too
    for field, wrong in (("witness_on_curve", "true"), ("subgroup_order_odd", "true"),
                         ("witness_in_prime_order_subgroup", 0), ("witness_on_curve", None)):
        curves = {n: {**row, field: wrong} for n, row in refused["curves"].items()}
        doc = {**refused, "curves": curves}
        assert pyca_cryptography._document_matches_the_probe(doc) is False, field
        assert pyca_cryptography._reproduced(observed, doc) is False, field
    thin = {n: {k: v for k, v in row.items()
                if k not in ("witness_on_curve", "subgroup_order_odd",
                             "witness_in_prime_order_subgroup")}
            for n, row in refused["curves"].items()}
    assert pyca_cryptography._document_matches_the_probe({**refused, "curves": thin}) is False
    assert pyca_cryptography._reproduced(observed, {**refused, "curves": thin}) is False
    # a control row whose acceptance block carries only the boolean is not a row the probe wrote
    bare = {n: {**row, "acceptance": {"accepted": False}} for n, row in refused["curves"].items()}
    assert pyca_cryptography._document_matches_the_probe({**refused, "curves": bare}) is False
    assert pyca_cryptography._reproduced(observed, {**refused, "curves": bare}) is False


def test_pyca_null_measured_orders_are_a_probe_document_but_never_reproduced():
    """`measured_order` returns None when the order exceeds its `limit=8`, and the probe then writes
    `witness.order: null`. That IS a document the probe writes, so the shape gate accepts it — but a claim
    that rests on a SMALL-order witness still needs a measured order on every accepted curve."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    null_rows = {n: {**row, "witness_order_measured": None} for n, row in observed["curves"].items()}
    doc = {**observed, "curves": null_rows, "witness": {**observed["witness"], "order": None}}
    assert pyca_cryptography._document_matches_the_probe(doc) is True
    assert pyca_cryptography._witness_is_off_subgroup(doc) is False
    assert pyca_cryptography._reproduced(doc, refused) is False
    # a document that claims an order while every row measured none is not a probe document
    claiming = {**observed, "curves": null_rows}
    assert pyca_cryptography._document_matches_the_probe(claiming) is False
    assert pyca_cryptography._reproduced(claiming, refused) is False


def test_pyca_document_shape_must_be_the_probes_own():
    """The probe iterates the asset's three curves in order and writes a fixed set of keys, so a document
    that reorders or drops a curve, carries a key the probe never writes, or leaves a free-text field empty
    was not written by it — and the note may only name the two pinned builds under `reproduced`."""
    observed, refused = _pyca_observed(), _pyca_fixed()
    names = list(pyca_cryptography._PROBE_CURVES)
    reordered = {**observed, "curves": {n: observed["curves"][n]
                                        for n in (names[2], names[0], names[1])}}
    assert pyca_cryptography._document_matches_the_probe(reordered) is False
    assert pyca_cryptography._reproduced(reordered, refused) is False
    one = {**observed, "curves": {names[0]: observed["curves"][names[0]]}}
    assert pyca_cryptography._document_matches_the_probe(one) is False
    assert pyca_cryptography._reproduced(one, refused) is False
    # …and the same two documents with the summary those very rows derive, so that ONLY the shape check can
    # refuse them: a one-curve document, and one whose curves are iterated in another order
    for order in ((names[0],), (names[2], names[0], names[1])):
        doc = {**observed, "curves": {n: observed["curves"][n] for n in order},
               "summary": {**observed["summary"], "accepted_curves": list(order),
                           "rejected_curves": [], "parity_oracle_curves": list(order),
                           "forged_curves": list(order)}}
        assert pyca_cryptography._impacts_are_on_accepted_curves(doc["summary"]) is True
        assert pyca_cryptography._document_matches_the_probe(doc) is False, order
        assert pyca_cryptography._reproduced(doc, refused) is False, order
        control = {**refused, "curves": {n: refused["curves"][n] for n in order},
                   "summary": {**refused["summary"], "accepted_curves": [],
                               "rejected_curves": list(order)}}
        assert pyca_cryptography._document_matches_the_probe(control) is False, order
        assert pyca_cryptography._reproduced(observed, control) is False, order
    # a row for a curve the probe never iterates is refused by the field parameters the gate pins per curve
    unknown = {**observed, "curves": {**observed["curves"],
                                      "SECT999K1": dict(observed["curves"][names[0]])}}
    assert pyca_cryptography._document_matches_the_probe(unknown) is False
    assert pyca_cryptography._reproduced(unknown, refused) is False
    for extra in ({"note": "x"}, {"curve_supported_error": "x"}, {"error": "x"}):
        doc = {**observed, **extra}
        assert pyca_cryptography._document_matches_the_probe(doc) is False, extra
        assert pyca_cryptography._reproduced(doc, refused) is False, extra
    for key, wrong in (("version", ""), ("openssl", 7), ("sect_class_exists", "true"), ("api", 1)):
        doc = {**observed, key: wrong}
        assert pyca_cryptography._document_matches_the_probe(doc) is False, key
        assert pyca_cryptography._reproduced(doc, refused) is False, key
    # the note prints each document's own `version`; under `reproduced` it may only print the pinned builds
    for version in ("99.9.9", "46.0.5", None):
        assert pyca_cryptography._reproduced({**observed, "version": version}, refused) is False, version
    for version in ("99.9.9", "45.0.0", None):
        assert pyca_cryptography._reproduced(observed, {**refused, "version": version}) is False, version


def test_pyca_attempt_lists_the_raw_logs_it_wrote_even_when_the_control_dies(tmp_path):
    """An attempt whose control died still wrote the vulnerable side's raw log; the error attempt must say
    which evidence files it left behind instead of leaving them unlisted."""
    class _Res:
        returncode = 0
        stderr = ""

        def __init__(self, stdout):
            self.stdout = stdout

    raw = tmp_path / "raw"
    doc = _pyca_observed()
    line = _probe_line(doc)

    def runner(cmd, cwd=None):
        version = cmd[cmd.index("--with") + 1]
        return _Res(line) if version.endswith("45.0.0") else _Res("boom\n")

    out = pyca_cryptography.attempt(tmp_path, runner=runner, raw_log_dir=raw)
    assert out.get("error") == "probe stdout is not JSON"
    assert out["raw_logs"] == [str(raw / "pyca-cryptography-45.0.0.stdout.json")]
    assert (raw / "pyca-cryptography-45.0.0.stdout.json").read_text() == line


def test_pyca_committed_raw_logs_still_match_the_probe_and_the_dossier():
    """The two committed raw logs are the evidence the dossier rests on: the gate must still read them as
    the probe's own documents, and the note it derives must still be the one the dossier carries."""
    import hashlib
    import json
    import pathlib

    root = pathlib.Path(__file__).resolve().parents[2]
    vuln = root / "evidence/cve/CVE-2026-26007/pyca-cryptography-45.0.0.stdout.json"
    fixed = root / "evidence/cve/CVE-2026-26007/pyca-cryptography-46.0.5.stdout.json"
    dossier = root / "data/public-corpus/D7/CVE-2026-26007.json"
    assert vuln.is_file() and fixed.is_file() and dossier.is_file()
    observed = json.loads(vuln.read_text(encoding="utf-8"))
    control = json.loads(fixed.read_text(encoding="utf-8"))
    assert pyca_cryptography._document_matches_the_probe(observed) is True
    assert pyca_cryptography._document_matches_the_probe(control) is True
    assert pyca_cryptography._reproduced(observed, control) is True
    reason = pyca_cryptography._reason(observed, control)
    d = json.loads(dossier.read_text(encoding="utf-8"))
    assert d["status"] == "reproduced"
    assert reason == d["attempt"]["reason"] == d["evidence"]["notes"]
    assert len(reason) == 355
    assert hashlib.sha256(reason.encode("utf-8")).hexdigest() == (
        "91eb0a6ac45f51e2d2bfdeaa0b6b89db8fa477a5b7fad0c425521e7ec84672bc")


def test_pyca_pins_the_vulnerable_and_fixed_builds():
    """The before/after pair is fixed in the module: a caller-chosen version could name the patched build
    and collapse the comparison the attempt exists to make."""
    assert pyca_cryptography.VULN_VERSION == "45.0.0"
    assert pyca_cryptography.FIXED_VERSION == "46.0.5"
    assert pyca_cryptography._ASSET.is_file(), "thiếu asset witness off-subgroup"


from lab.cve.dossier import make_dossier
from lab.cve.catalog import CATALOG
from lab.cve.reproductions import openssl_timing, putty_p521


def _meta_for(cve):
    return next(m for m in CATALOG if m.cve == cve)


def test_putty_summarize_logic():
    assert putty_p521.summarize(42, 42) is True
    assert putty_p521.summarize(None, 42) is False
    assert putty_p521.summarize(7, 42) is False


def test_putty_class_caps_at_partially_reproduced():
    # Even a successful class-level recovery must not reach "reproduced".
    meta = _meta_for("CVE-2024-31497")
    d = make_dossier(
        meta,
        attempt={"tier": "class_synthetic", "ok": True},
        evidence={"kind": "class_synthetic", "notes": "P-521 9-bit nonce bias recovered via HNP (synthetic)"},
    )
    assert d["status"] == "partially_reproduced"


def test_openssl_matches_committed_detection_record():
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    rec = json.loads((root / "data/public-corpus/D6/openssl-cve-2024-13176-timing.json").read_text())["record"]
    out = openssl_timing.attempt()
    # A real OpenSSL pair was timed at detection level (null result); the dossier must reflect that
    # measurement instead of claiming "not measured", yet it must not claim the CVE was reproduced.
    assert out["tier"] == "real_build" and out["ok"] is False
    assert out["host_suitable_for_cve_timing"] is rec["host_suitable_for_cve_timing"]
    assert out["measurement"]["record"] == "data/public-corpus/D6/openssl-cve-2024-13176-timing.json"
    assert out["measurement"]["detectable"] is False
    assert out["measurement"]["key_extraction_attempted"] is False
    meta = _meta_for("CVE-2024-13176")
    d = make_dossier(meta, attempt=out, evidence={"kind": "real_build", "notes": out["reason"]})
    assert d["status"] == "blocked"


def test_openssl_reason_names_the_library_once_and_prints_the_record_unit():
    """The reason is quoted verbatim in the report's D7 table, so its wording is a committed artifact.

    It used to read `real OpenSSL OpenSSL 3.0.15 …` (the record's own string already names the library)
    and to print the medians in milliseconds with a decimal separator. `5,158 ms` is 5.158 ms under the
    report's Vietnamese convention and 5 158 ms under any other, so the medians now print in the unit the
    record stores, grouped with plain spaces, and the test reads the two values out of the record.
    """
    import json
    from pathlib import Path

    from lab.cve.reproductions.openssl_timing import _build_label, _ns

    assert _build_label({"openssl": "OpenSSL 3.0.15 3 Sep 2024"}) == "OpenSSL 3.0.15 3 Sep 2024"
    assert _build_label({"openssl": "3.0.15"}) == "OpenSSL 3.0.15"
    assert _build_label({}) == "OpenSSL ?"
    assert _ns(5157560) == "5 157 560" and _ns(None) == "?" and _ns("x") == "?"

    record = json.loads((Path(__file__).resolve().parents[2] / "data" / "public-corpus" / "D6"
                         / "openssl-cve-2024-13176-timing.json").read_text())["record"]
    reason = openssl_timing.attempt()["reason"]
    assert "OpenSSL OpenSSL" not in reason
    medians = reason.split("median ", 1)[1].split(", detectable", 1)[0]
    assert medians == (f"{_ns(record['builds']['vuln']['median_ns'])} ns vs "
                       f"{_ns(record['builds']['patched']['median_ns'])} ns"), medians
    assert "." not in medians and "," not in medians, medians
    # 14C-8: `detectable=false` on its own reads as "the gap is below the counter's resolution", and the
    # record says the opposite — the gap is larger than one tick, the p10/p90 ranges simply overlap. Both
    # facts belong in the sentence the report's §6.0.1 table quotes, and both are read from the record.
    diff = record["difference"]
    tick = record["builds"]["vuln"]["tick_resolution_ns"]
    exceeds = bool(diff["exceeds_tick"])
    assert f"exceeds_tick={str(exceeds).lower()}" in reason
    assert f"p10_p90_disjoint={str(bool(diff['p10_p90_disjoint'])).lower()}" in reason
    assert f"({_ns(diff['median_diff_ns'])} ns {'>' if exceeds else '<='} {_ns(tick)} ns/tick)" in reason
    # `run_h._evidence_for` cuts `evidence.notes` at 400 characters and marks the cut with an ellipsis, so a
    # longer reason would leave the dossier quoting a different string than the report table does.
    assert len(reason) <= 400, len(reason)


def test_openssl_without_record_stays_literature_only(tmp_path):
    from lab.track_f.environment import describe_timing_host

    out = openssl_timing.attempt(record_path=tmp_path / "missing.json")
    assert out["tier"] == "literature_only" and out["ok"] is False
    assert out["host_suitable_for_cve_timing"] is describe_timing_host()["host_suitable_for_cve_timing"]
    meta = _meta_for("CVE-2024-13176")
    d = make_dossier(meta, attempt=out, evidence={"kind": "none", "notes": out["reason"]})
    assert d["status"] == "literature_only"


# ---- pyca class demo must be a real measurement, not a hardcoded boolean ----
def test_pyca_receivers_decide_differently_on_a_small_order_point():
    """The two REAL Track-D receivers, run on a genuine small-order point, must disagree.

    This is the property the class demo derives its verdict from. It used to be asserted against a
    helper that never looked at the point (and so could not fail); now it is the receivers themselves.
    """
    from lab.common.invalid_curve import small_order_points
    from lab.track_d.oracle import EcdhOracle

    P, order, _curve = small_order_points(60)[0]
    d = 0x5EEDC0DE
    assert EcdhOracle(d, validate=False).query(P, d % order) is True   # no subgroup check -> answers
    assert EcdhOracle(d, validate=True).query(P, d % order) is False   # subgroup check -> refuses


def test_pyca_class_demo_is_derived():
    from lab.common.invalid_curve import TARGET, classify_point

    demo = pyca_cryptography._class_demo()
    assert demo["class_ok"] is True
    # derived from both arms running on a genuinely small-order point
    assert demo["unchecked_accepts"] is True
    assert demo["checked_accepts"] is False
    assert demo["checked_rejects"] is True
    # the point really is a small-order point of an invalid curve, not a point of the target group
    assert demo["small_order"] > 1
    assert classify_point(TARGET, tuple(demo["point"])) == "invalid_subgroup"


def test_putty_interpret_is_the_bias_decision_not_the_lattice():
    assert putty_p521.interpret({"p521_bias_enforced_by_construction": True}) is True
    # a lattice miss is bonus evidence, never a failed reproduction of the class
    assert putty_p521.interpret({"p521_bias_enforced_by_construction": True, "p521_recovered": False}) is True
    assert putty_p521.interpret({"p521_bias_enforced_by_construction": False, "p521_recovered": True}) is False
    assert putty_p521.interpret({}) is False


def test_openssl_interpret_needs_a_detectable_difference_and_a_recovered_key():
    assert openssl_timing.interpret({"detectable": True, "key_recovered": True}) is True
    assert openssl_timing.interpret({"detectable": True, "key_recovered": False}) is False  # detection only
    assert openssl_timing.interpret({"detectable": False, "key_recovered": True}) is False
    assert openssl_timing.interpret({}) is False


def test_every_reproduction_module_exposes_the_package_contract():
    """`lab/cve/reproductions/__init__.py` promises a pure `interpret(observed)->bool` and an
    `attempt(...)` per module; a new module that skips the decision function must fail here."""
    import importlib
    import pkgutil

    import lab.cve.reproductions as pkg

    names = [m.name for m in pkgutil.iter_modules(pkg.__path__) if not m.name.startswith("_")]
    assert names, "no reproduction module found"
    for name in names:
        mod = importlib.import_module(f"{pkg.__name__}.{name}")
        assert callable(getattr(mod, "interpret", None)), f"{name} has no interpret(observed)"
        assert callable(getattr(mod, "attempt", None)), f"{name} has no attempt(...)"


from lab.cve.reproductions import openpgp_js


# ---- OpenPGP.js (CVE-2019-9155): ECDH decryption accepts an off-curve ephemeral point ----
def test_openpgp_interpret_vuln():
    # every probe leaked the run's own residue, and the control decrypted: the oracle is real
    assert openpgp_js.interpret({"control_legit_point": {"decrypts": True},
                                 "oracles": [{"matches": True}, {"matches": True}]}) is True


def test_openpgp_interpret_needs_the_control_first():
    # a forged-packet construction that cannot decrypt a legitimate point proves nothing at all
    assert openpgp_js.interpret({"control_legit_point": {"decrypts": False},
                                 "oracles": [{"matches": True}]}) is False


def test_openpgp_interpret_patched():
    assert openpgp_js.interpret({"control_legit_point": {"decrypts": True},
                                 "oracles": [{"matches": False}, {"matches": False}]}) is False
    # an empty probe list is not a leak either: no order was tried, so nothing may be claimed
    assert openpgp_js.interpret({"control_legit_point": {"decrypts": True}, "oracles": []}) is False
    assert openpgp_js.interpret({}) is False


def test_openpgp_attempt_blocked_on_runner_error(tmp_path):
    out = openpgp_js.attempt(tmp_path, runner=_raising_runner)
    assert out.get("error")
    assert out.get("ok") is not True


def test_openpgp_attempt_can_never_reach_reproduced(tmp_path):
    """The oracle is measured; the whole key is never recovered — so `ok` always comes with `partial`.

    That pair is the only thing standing between a successful oracle and a dossier that would claim the
    private key was recovered, so it is pinned on a fake toolchain instead of being read off the commit.
    """
    import json

    class _Res:
        returncode = 0
        stderr = ""
        stdout = json.dumps({"control_legit_point": {"decrypts": True},
                             "oracles": [{"matches": True}],
                             "summary": {"orders": [3], "all_matched": True}})

    out = openpgp_js.attempt(tmp_path, runner=lambda *a, **k: _Res())
    assert out["tier"] == "real_build" and out["ok"] is True and out["partial"] is True
    assert out["raw_logs"] == [], "no raw log directory was given, so nothing may be claimed as evidence"
    d = make_dossier(_meta_for("CVE-2019-9155"), attempt=out,
                     evidence={"kind": "real_build", "notes": out["reason"]})
    assert d["status"] == "partially_reproduced"
