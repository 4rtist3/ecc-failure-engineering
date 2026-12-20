"""The external cross-check driver is honest when it cannot run, and its CSV rows are the lab's own HNP instance.

`scripts/tests/external_crosscheck.py` is the only thing in the repo that runs the external Track E tool the
proposal names (BreakingECDSAwithLLL), and it runs it outside the lab image. Two claims of its docstring carry
the whole result and had no test: a host without the clone or without `fpylll` reports
`external_status="unavailable"` and exits 0 instead of pretending, and the `tx,R,S,Z,pub` rows it writes are
exactly the instance `hnp_from_window` builds, so the external tool is handed the same HNP the lab solves.
Neither claim needs the network or the clone, so both are checked here; the third test pins the docstring's
"script không gọi mạng" to the set of modules the driver is allowed to import.
"""

import ast
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "tests" / "external_crosscheck.py"

#: Every module the driver may import. `subprocess` runs the external tool; nothing in this set can open a
#: socket, so "the script does not call the network" is a checked property rather than a promise.
ALLOWED_IMPORTS = {
    "__future__", "argparse", "datetime", "json", "os", "pathlib", "platform", "subprocess", "sys", "tempfile",
    "time", "fpylll",
    "lab.common.curves", "lab.common.ec", "lab.common.hashing", "lab.track_e.leak_models",
}


def _script():
    """The driver, loaded by path: it lives under `scripts/`, which is not an importable package."""
    spec = importlib.util.spec_from_file_location("external_crosscheck", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(module, argv, tmp_path):
    """Run the driver with `--out` inside `tmp_path`; return (exit code, parsed JSON)."""
    out = tmp_path / "result.json"
    code = module.main([*argv, "--out", str(out)])
    return code, json.loads(out.read_text(encoding="utf-8"))


def test_a_host_without_the_clone_reports_unavailable_and_exits_zero(tmp_path):
    module = _script()
    code, doc = _run(module, [], tmp_path)
    assert code == 0
    assert doc["external_status"] == "unavailable"
    assert doc["reason"]
    assert "rows" not in doc and "summary" not in doc
    assert doc["external_tool"]["name"] == "BreakingECDSAwithLLL"
    assert doc["external_tool"]["commit"] is None
    assert doc["failures_kept"] is True


def test_a_tool_dir_without_the_clone_reports_unavailable(tmp_path):
    module = _script()
    code, doc = _run(module, ["--tool-dir", str(tmp_path / "not-a-clone")], tmp_path)
    assert code == 0
    assert doc["external_status"] == "unavailable"
    assert "__main__.py" in doc["reason"]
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


def _assert_rows_are_the_instance(module, c, sigs, high_vals, high_bits, low_vals, low_bits, d):
    """The driver's rows and the lab's `(t, a, B)` must describe the same HNP instance."""
    from lab.track_e.leak_models import hnp_from_window

    t, a, B = hnp_from_window(c, sigs, high_vals, high_bits, low_vals, low_bits)
    rows = module.encode_rows(c, sigs, high_vals, high_bits, low_vals, low_bits)
    assert len(rows) == len(sigs)
    for i, (r, s, z) in enumerate(rows):
        # What the external tool computes from the CSV: t_i = R'/S', a_i = Z'/S' (mod n).
        assert r * pow(s, -1, c.n) % c.n == t[i]
        assert z * pow(s, -1, c.n) % c.n == a[i]
        # And the instance really is an HNP for the true key: the hidden value lies in [0, B).
        assert (a[i] + t[i] * d) % c.n < B
    return rows, B


def test_the_encoded_csv_rows_are_the_instance_the_lab_solves(tmp_path):
    pytest.importorskip("fpylll", reason="lab.track_e.leak_models imports the lattice solver at module level")
    module = _script()
    from lab.common.curves import TOY17
    from lab.track_e.leak_models import sign_msb_known

    c = TOY17
    d, _Q, sigs, meta = sign_msb_known(c, 3, 2, seed=7)
    lows = [0] * len(sigs)
    rows, B = _assert_rows_are_the_instance(module, c, sigs, meta["known_vals"], meta["known_bits"], lows, 0, d)
    assert B == 1 << (c.n.bit_length() - meta["known_bits"])
    # With no low window there is nothing to divide out: R' and S' are the raw signature values, only Z' moves.
    assert all(row[0] == sig[1] and row[1] == sig[2] for row, sig in zip(rows, sigs))

    csv_path = tmp_path / "rows.csv"
    module.write_csv(csv_path, rows)
    lines = csv_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(sigs)
    for line, (r, s, z) in zip(lines, rows):
        tx, rr, ss, zz, pub = line.split(",")
        assert (tx, pub) == ("1111", "0000")
        assert (len(rr), len(ss), len(zz)) == (64, 64, 64)
        assert (int(rr, 16), int(ss, 16), int(zz, 16)) == (r, s, z)


def test_the_lsb_window_is_encoded_the_same_way():
    pytest.importorskip("fpylll", reason="lab.track_e.leak_models imports the lattice solver at module level")
    module = _script()
    from lab.common.curves import TOY17
    from lab.track_e.leak_models import sign_lsb_known

    c = TOY17
    d, _Q, sigs, meta = sign_lsb_known(c, 3, 2, seed=11)
    highs = [0] * len(sigs)
    rows, B = _assert_rows_are_the_instance(module, c, sigs, highs, 0, meta["known_vals"], meta["known_bits"], d)
    assert B == 1 << (c.n.bit_length() - meta["known_bits"])
    # The low window is divided out, so the encoded R is not the raw signature value any more.
    assert all(row[0] != sig[1] for row, sig in zip(rows, sigs))
    assert all(row[1] == sig[2] for row, sig in zip(rows, sigs))
