"""REQ-15 (nửa tĩnh): không solver nào chạm được ground truth qua import hay qua định danh.

Bộ dò nằm ở `lab/tests/truth_isolation.py`. Đối chứng âm là `lab/tests/fakes/solver_cheat_truth.py` (solver
gian lận chỉ sửa tệp truth) — nó PHẢI làm bộ dò báo động, nếu không thì bộ dò vô dụng.

Ranh giới tầng chạy (solver là subprocess không thấy thư mục truth) chỉ có ở track A và D và được kiểm bởi
`lab/tests/test_review_fixes.py`; xem docs/experiments/truth-isolation.md.
"""

from __future__ import annotations

import ast

import pytest

from lab.tests import truth_isolation as ti

#: Mọi module thuộc gói `solver/` và mọi `solve_*.py` dưới `lab/baselines`. Đối chiếu với cây nguồn ở
#: `test_every_solver_module_in_the_tree_is_audited` — thêm solver mới mà không thêm vào đây sẽ làm test đỏ.
AUDITED_MODULES = frozenset(
    {
        "lab.baselines.ecdlp.solve_bsgs",
        "lab.baselines.ecdlp.solve_exhaustive",
        "lab.baselines.ecdlp.solve_rho",
        "lab.track_d.solver.orders",
        "lab.track_d.solver.solve_d",
        "lab.track_d.solver.solve_d_p256",
        "lab.track_e.solver.solve_e",
    }
)


def test_every_solver_module_in_the_tree_is_audited():
    assert ti.solver_package_modules() == AUDITED_MODULES


def test_every_solver_registered_with_the_runner_is_audited():
    assert ti.discover_solver_entries() <= AUDITED_MODULES


@pytest.mark.parametrize("entry", sorted(AUDITED_MODULES))
def test_solver_import_closure_touches_no_ground_truth(entry):
    assert ti.check_solver(entry) == []


def test_p256_solver_does_not_import_the_receiver_that_holds_the_key():
    """Hồi quy: solver P-256 từng import `P256` từ chính module cài đặt receiver (giữ khoá `d`)."""
    closure = ti.solver_closure("lab.track_d.solver.solve_d_p256")
    assert "lab.track_d.p256_receiver" not in closure
    assert "lab.track_d.p256_curve" in closure


def test_cheating_solver_fake_trips_the_detector():
    violations = ti.check_solver("lab.tests.fakes.solver_cheat_truth")
    assert {"name", "literal"} <= {v.kind for v in violations}
    assert any(v.detail == "import key_fingerprint" for v in violations)


def test_detector_flags_an_import_of_an_oracle_module():
    tree = ast.parse("from lab.track_d.p256_receiver import P256\n")
    violations = ti.import_violations(tree, "synthetic", ti.truth_bearing_modules())
    assert [v.detail for v in violations] == ["lab.track_d.p256_receiver"]


def test_detector_flags_truth_identifiers_and_paths():
    src = (
        "def cheat(run_dir, truth_dir):\n"
        "    secret = (truth_dir / 'private_key').read_text()\n"
        "    return secret\n"
    )
    found = {(v.kind, v.detail) for v in ti.identifier_violations(ast.parse(src), "synthetic")}
    assert ("name", "arg truth_dir") in found
    assert ("name", "truth_dir") in found
    assert ("literal", "private_key") in found


def test_docstrings_may_explain_the_rule_without_tripping_it():
    src = '"""Ghi chú: solver không được đọc truth_dir hay private_key."""\nX = 1\n'
    assert ti.identifier_violations(ast.parse(src), "synthetic") == []


def test_truth_bearing_set_covers_targets_harness_and_oracles():
    truth = ti.truth_bearing_modules()
    for module in (
        "lab.track_d.target",
        "lab.track_d.oracle",
        "lab.track_d.p256_receiver",
        "lab.baselines.ecdlp.target",
        "lab.track_e.generator.target",
        "lab.common.runner",
        "lab.common.oracle_runner",
        "lab.evaluator.key_recovery",
        "lab.track_f.translator",
    ):
        assert module in truth, module
    # `hashing` chỉ ĐỊNH NGHĨA hàm fingerprint (không giữ truth) nên không thuộc tập này.
    assert "lab.common.hashing" not in truth
    # `lab/tests/**` là nơi đặt đối chứng âm, không phải module sở hữu truth của một run.
    assert not any(m.startswith("lab.tests.") for m in truth)


def test_oracle_module_list_still_resolves_to_files():
    for module in ti.ORACLE_MODULES:
        assert ti.module_path(module) is not None, module
