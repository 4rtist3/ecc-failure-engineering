"""The `bdd-predicate` cross-check driver is honest when it cannot run, hands the tool the lab's own instance,
and never lets a private scalar reach its artifact.

`scripts/tests/external_crosscheck_bdd.py` is the only thing in the repo that runs the second external Track E
tool the proposal names (`bdd-predicate`; the first, `BreakingECDSAwithLLL`, has its own driver and its own
test). Four claims of its docstring carry the whole result:

* a host without the clone — or a `--tool-dir` that is not a clone — reports
  `external_status="unavailable"` and exits 0 instead of pretending;
* the `klen h sig key` rows it writes are exactly the instance `lab.track_e.hnp.biased_signatures` signs, so
  the external tool is handed the same HNP the lab solves;
* the artifact carries fingerprints only, and the tool's stdout/stderr tails are REDACTED — `ecdsa_cli.py`
  prints the recovered key on stdout, so a tail stored verbatim would publish it. This is checked
  BEHAVIOURALLY (a row is produced with a fake tool that prints a key, then the whole serialized row is
  scanned), not by grepping the source: the first version of this driver leaked exactly that way while its
  source-grep test stayed green;
* `agree_with_lab` is concordance, not confirmation — `both_verified` is the number of times the two sides
  actually recovered the same key.

None of these needs the network or the clone; the redaction tests fake the subprocess instead. A fifth test
pins "script không gọi mạng" to the set of modules the driver is allowed to import.

Two of the four claims are pinned from both sides, because a review of wave 15 showed that the first version
of this file could be mutated without turning red. The redaction claim covers stdout AND stderr (a tool that
prints the key on stderr must not leak it either), and the concordance claim is derived rather than asserted:
one case has only the lab recovering, one case has neither side recovering, so hard-coding `agree_with_lab`
breaks the suite.

What this file does NOT pin, and why: `redact()` only recognises `0x` + 32 or more hex digits and the
`Secret key:` label, so a decimal or prefix-less hex scalar would pass it. The driver's `script_sha256` is
recorded inside the artifacts of the committed run, so widening `redact()` would break that provenance unless
both grids were re-run; the limitation is documented in `docs/report/verification/external-crosscheck-bdd-
2026-12-21.txt` instead, and no committed artifact contains such a scalar.
"""

import argparse
import ast
import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "tests" / "external_crosscheck_bdd.py"

#: Every module the driver may import. `subprocess` runs the external tool; `external_crosscheck` is the
#: wave-13 driver in the same directory (the two share `tool_commit`). Nothing in this set can open a
#: socket, so "the script does not call the network" is a checked property rather than a promise.
ALLOWED_IMPORTS = {
    "__future__", "argparse", "datetime", "hashlib", "json", "pathlib", "platform", "re", "subprocess", "sys",
    "tempfile", "time",
    "external_crosscheck",
    "lab.common.curves", "lab.common.ec", "lab.common.hashing", "lab.track_e.hnp", "lab.track_e.lattice",
    # imported inside `main` only to confirm the LAB solver can run in this process
    "fpylll",
}

#: Anything that looks like a scalar: `0x` followed by 32+ hex digits. The fingerprints are 64 hex digits
#: WITHOUT the `0x`, so they do not match and stay readable.
_SCALAR = re.compile(r"0x[0-9a-fA-F]{32,}")


def _script():
    """The driver, loaded by path: it lives under `scripts/`, which is not an importable package."""
    spec = importlib.util.spec_from_file_location("external_crosscheck_bdd", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(module, argv, tmp_path):
    """Run the driver with `--out` inside `tmp_path`; return (exit code, parsed JSON)."""
    out = tmp_path / "result.json"
    code = module.main([*argv, "--out", str(out)])
    return code, json.loads(out.read_text(encoding="utf-8"))


def _fake_proc(stdout: str, stderr: str = "", returncode: int = 0):
    class _Proc:
        pass

    proc = _Proc()
    proc.returncode, proc.stdout, proc.stderr = returncode, stdout, stderr
    return proc


def _one_case(module, tmp_path, monkeypatch, stdout):
    """One `run_case` on secp256k1 / 8 zero MSB bits / 48 signatures, with the tool's stdout faked."""
    from lab.common.curves import load_d1

    curve = load_d1()["secp256k1"]
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: _fake_proc(stdout))
    cfg = {"curve": "secp256k1", "zero_msb_bits": 8, "count": 48}
    return module.run_case(curve, cfg, 1, tmp_path, tmp_path, "python", 60.0, "bkz-enum")


def test_a_host_without_the_clone_reports_unavailable_and_exits_zero(tmp_path):
    module = _script()
    code, doc = _run(module, [], tmp_path)
    assert code == 0
    assert doc["external_status"] == "unavailable"
    assert doc["reason"]
    assert "rows" not in doc and "summary" not in doc
    assert doc["external_tool"]["name"] == "bdd-predicate"
    assert doc["external_tool"]["commit"] is None
    assert doc["failures_kept"] is True
    # the model limit is part of the unavailable document too: a reader who never ran the tool still learns
    # that only `msb_zero` is expressible, instead of discovering it only in a successful run
    assert "msb_zero" in doc["model_limit"]
    # the producing scripts are named by hash, so a quoted number can be traced to the code that made it
    assert doc["script_sha256"] and doc["runner_sha256"]


def test_a_tool_dir_without_the_clone_reports_unavailable(tmp_path):
    module = _script()
    code, doc = _run(module, ["--tool-dir", str(tmp_path / "not-a-clone")], tmp_path)
    assert code == 0
    assert doc["external_status"] == "unavailable"
    assert "ecdsa_cli.py" in doc["reason"]
    assert doc["external_tool"]["tool_dir"].endswith("not-a-clone")


def test_the_driver_imports_nothing_that_can_open_a_socket():
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
    assert imported <= ALLOWED_IMPORTS, f"unexpected imports: {sorted(imported - ALLOWED_IMPORTS)}"


def test_an_unsupported_solver_is_refused_before_a_grid_is_run(tmp_path):
    """`bkz-sieve` needs G6K, which cannot be built here: refusing it up front beats 40 `tool_error` rows."""
    module = _script()
    with pytest.raises(SystemExit) as exc:
        module.main(["--solver", "bkz-sieve", "--out", str(tmp_path / "result.json")])
    assert exc.value.code == 2
    assert not (tmp_path / "result.json").exists()


@pytest.mark.parametrize("spec", ["secp256k1:0:48", "secp256k1:-1:48", "secp256k1:8:1", "secp256k1:8:0"])
def test_degenerate_configs_are_refused(spec):
    """`bits < 1` hands the tool a model it cannot express and `count < 2` an empty lattice."""
    module = _script()
    with pytest.raises(argparse.ArgumentTypeError):
        module.parse_config(spec)


def test_the_written_input_is_the_instance_the_lab_signs(tmp_path):
    """Every row is `klen h r‖s pubx‖puby`, and the hidden value it encodes really is the lab's nonce.

    The HNP is re-derived here from the ECDSA equation instead of through `lab.track_e.lattice`, so the check
    does not need `fpylll` and does not restate the driver's own arithmetic.
    """
    module = _script()
    from lab.common.curves import TOY17
    from lab.track_e.hnp import biased_signatures

    c = TOY17
    bits = 2
    d, Q, sigs = biased_signatures(c, 3, bits, seed=7)
    klen = c.n.bit_length() - bits
    baselen = (c.n.bit_length() + 7) // 8
    path = tmp_path / "rows.txt"
    module.write_input(path, c, sigs, Q, klen)

    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(sigs)
    for line, (h, r, s) in zip(lines, sigs):
        fields = line.split(" ")
        assert len(fields) == 4
        assert fields[0] == str(klen)
        w = baselen * 2
        # `h` is one coordinate-wide field; `sig` is r‖s and `key` is pubx‖puby, so each is two of them
        assert len(fields[1]) == w, "băm phải dài đúng baselen*2 ký tự hex"
        assert len(fields[2]) == 2 * w and len(fields[3]) == 2 * w, "sig = r‖s, key = pubx‖puby"
        assert not fields[3].startswith("04"), "toạ độ không được mang tiền tố điểm không nén"
        assert int(fields[1], 16) == h
        assert int(fields[2][:w], 16) == r and int(fields[2][w:], 16) == s
        assert (int(fields[3][:w], 16), int(fields[3][w:], 16)) == Q
        # the nonce the row hides lies in [0, 2^klen), which is exactly what the tool's lattice assumes
        t = r * pow(s, -1, c.n) % c.n
        a = h * pow(s, -1, c.n) % c.n
        assert (a + t * d) % c.n < (1 << klen)


def test_the_summary_never_counts_a_non_verified_outcome_as_a_success():
    module = _script()

    def row(outcome, lab_ok, agree):
        return {"config": {"curve": "secp256k1", "zero_msb_bits": 8, "count": 48},
                "external": {"outcome": outcome},
                "lab": {"verified_dG_eq_Q": lab_ok},
                "agree_with_lab": agree}

    summary = module.summarise([
        row("verified_match", True, True),
        row("wrong_key", True, False),
        row("no_candidate", False, True),
        row("timeout", False, True),
        row("tool_error", False, True),
    ])["secp256k1:msb_zero:bits=8:N=48"]
    assert summary["trials"] == 5
    assert summary["verified_match"] == 1
    # a wrong key, a missing candidate, a timeout and a tool error are four different things and none of them
    # is a recovery; only `verified_match` reaches the success counter
    assert (summary["wrong_key"], summary["no_candidate"], summary["timeout"], summary["tool_error"]) == (1, 1, 1, 1)
    # the lab side is counted on its own verdict, and agreement only where the two booleans are equal
    assert summary["lab_recovered"] == 2
    assert summary["agree_evaluated"] == 5
    assert summary["agree_with_lab"] == 4
    assert summary["external_rate"] == 0.2
    # concordance is not confirmation: four rows "agree", but only one row has both sides recovering the key
    assert summary["both_verified"] == 1
    assert summary["both_failed"] == 3
    assert summary["external_only"] == 0
    assert summary["lab_only"] == 1


def test_a_row_whose_comparison_is_undefined_is_not_counted_as_agreement():
    """`invalid_instance` and the OSError `tool_error` carry `agree_with_lab = None`."""
    module = _script()
    rows = [{"config": {"curve": "secp256k1", "zero_msb_bits": 8, "count": 48},
             "external": {"outcome": "invalid_instance"},
             "lab": {"verified_dG_eq_Q": False},
             "agree_with_lab": None}]
    summary = module.summarise(rows)["secp256k1:msb_zero:bits=8:N=48"]
    assert summary["trials"] == 1
    assert summary["agree_evaluated"] == 0
    assert summary["agree_with_lab"] == 0


def test_no_private_scalar_reaches_the_artifact(tmp_path, monkeypatch):
    """The tool prints `Success. Secret key: 0x…` on stdout; the stored tail must not carry it."""
    module = _script()
    secret = "0x" + "ab" * 32
    row = _one_case(module, tmp_path, monkeypatch, f"Using: 48 sigs...\nSuccess. Secret key: {secret}\n")

    text = json.dumps(row, ensure_ascii=False)
    assert not _SCALAR.search(text), "khoá riêng của công cụ ngoài lọt vào artifact"
    assert "<redacted>" in row["external"]["stdout_tail"]
    # the printed candidate does not verify against the public key, so it is a wrong key, never a success
    assert row["external"]["n_candidates"] == 1
    assert row["external"]["outcome"] == "wrong_key"
    assert row["external"]["verified_fingerprint"] is None
    # and the lab side keeps publishing a fingerprint only
    assert "candidate_fingerprint" in row["lab"] and "candidate" not in row["lab"]


def test_a_printed_zero_is_not_a_wrong_key(tmp_path, monkeypatch):
    """`hex(False)` is `0x0`: the tool printing it returned no key at all."""
    module = _script()
    row = _one_case(module, tmp_path, monkeypatch, "Success. Secret key: 0x0\n")
    assert row["external"]["n_candidates"] == 0
    assert row["external"]["outcome"] == "no_candidate"


def test_a_timeout_is_never_counted_even_when_a_key_was_printed(tmp_path, monkeypatch):
    module = _script()
    from lab.common.curves import load_d1

    curve = load_d1()["secp256k1"]
    secret = "0x" + "cd" * 32

    def boom(*_args, **_kwds):
        raise module.subprocess.TimeoutExpired(cmd=["fake"], timeout=1.0,
                                               output=f"Success. Secret key: {secret}\n", stderr="")

    monkeypatch.setattr(module.subprocess, "run", boom)
    cfg = {"curve": "secp256k1", "zero_msb_bits": 8, "count": 48}
    row = module.run_case(curve, cfg, 1, tmp_path, tmp_path, "python", 60.0, "bkz-enum")

    assert row["external"]["outcome"] == "timeout"
    assert "note" in row["external"]
    assert not _SCALAR.search(json.dumps(row, ensure_ascii=False))


def test_redact_also_covers_a_hex_scalar_printed_without_the_label():
    module = _script()
    text = "candidate 0x" + "ef" * 32 + " rejected"
    assert module.redact(text) == "candidate <redacted> rejected"
    assert module.redact("Success. Secret key: 0x1") == "Success. Secret key: <redacted>"


def test_a_key_printed_on_stderr_is_redacted_too(tmp_path, monkeypatch):
    """The stored stderr tail goes through `redact()` as well, not only stdout.

    A review of wave 15 turned the stdout redaction off in a copy of the driver and this suite stayed green;
    this test closes that hole for the second stream.
    """
    module = _script()
    from lab.common.curves import load_d1

    curve = load_d1()["secp256k1"]
    secret = "0x" + "ab" * 32
    monkeypatch.setattr(module.subprocess, "run",
                        lambda *a, **k: _fake_proc("no key on stdout\n", f"warning\nSecret key: {secret}\n"))
    cfg = {"curve": "secp256k1", "zero_msb_bits": 8, "count": 48}
    row = module.run_case(curve, cfg, 1, tmp_path, tmp_path, "python", 60.0, "bkz-enum")

    # nothing was printed on stdout, so the tool returned no candidate at all
    assert row["external"]["outcome"] == "no_candidate"
    assert row["external"]["n_candidates"] == 0
    assert "<redacted>" in row["external"]["stderr_tail"]
    assert not _SCALAR.search(json.dumps(row, ensure_ascii=False)), "khoá in trên stderr lọt vào artifact"


def test_agree_with_lab_is_derived_from_both_verdicts(tmp_path, monkeypatch):
    """`agree_with_lab` is concordance: it must follow each side's own verdict, never a constant.

    Case 1: the tool returns a key that does not verify while the lab recovers the real one — the two sides
    disagree. Case 2: a configuration the lab cannot solve and a tool that returns nothing — both fail, and
    that counts as agreement even though `both_verified` is 0. A driver that hard-codes the flag, or that
    computes it from the external side alone, fails one of the two.
    """
    module = _script()
    from lab.common.curves import load_d1

    curves = load_d1()

    monkeypatch.setattr(module.subprocess, "run",
                        lambda *a, **k: _fake_proc("Success. Secret key: 0x" + "11" * 32 + "\n"))
    row = module.run_case(curves["secp256k1"], {"curve": "secp256k1", "zero_msb_bits": 8, "count": 48},
                          1, tmp_path, tmp_path, "python", 60.0, "bkz-enum")
    assert row["external"]["outcome"] == "wrong_key"
    assert row["lab"]["verified_dG_eq_Q"] is True
    assert row["agree_with_lab"] is False

    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: _fake_proc("no candidate\n"))
    row2 = module.run_case(curves["secp256k1"], {"curve": "secp256k1", "zero_msb_bits": 4, "count": 20},
                           1, tmp_path, tmp_path, "python", 60.0, "bkz-enum")
    assert row2["external"]["outcome"] == "no_candidate"
    assert row2["lab"]["verified_dG_eq_Q"] is False
    assert row2["agree_with_lab"] is True

    summary = module.summarise([row, row2])
    only_lab = summary["secp256k1:msb_zero:bits=8:N=48"]
    assert (only_lab["lab_only"], only_lab["both_verified"], only_lab["agree_with_lab"]) == (1, 0, 0)
    neither = summary["secp256k1:msb_zero:bits=4:N=20"]
    assert (neither["both_failed"], neither["both_verified"], neither["agree_with_lab"]) == (1, 0, 1)
