"""Track D nhánh P-256 (mục 1.a.5) — CRT thật trên receiver P-256 thật.

Các test ở đây chỉ dùng file mới của nhánh P-256 (`lab/track_d/p256_*.py`,
`lab/track_d/solver/solve_d_p256.py`, `lab/track_d/experiments/run_d_p256.py`) và điểm bậc nhỏ đã cache
trong `lab/track_d/p256_small_order_points.json`; không sửa gì của Track D cũ.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from lab.common.ec import Curve, is_on_curve, mul
from lab.common.invalid_curve import TARGET, small_order_points
from lab.common.numtheory import crt
from lab.track_d.p256_points import (
    CACHE_PATH,
    DEFAULT_ORDERS,
    DivPoly,
    arith_curve,
    known_order_curves,
    load_points,
    points_as_tuples,
    search_order,
    verify_entry,
    verify_known_orders,
)
from lab.track_d.p256_receiver import P256, P256EcdhOracle
from lab.track_d.solver.solve_d_p256 import collect_residues, summarize

D_TEST = 0x2F6E0B1C9A5D473E8B1F60A2C3D4E5F60718293A4B5C6D7E8F90123456789ABC


# ---------------------------------------------------------------- điểm bậc nhỏ
def test_cached_points_have_the_declared_orders():
    entries = load_points()
    assert [int(e["order"]) for e in entries] == list(DEFAULT_ORDERS)
    for e in entries:
        assert verify_entry(e), f"bậc {e['order']} không đúng hoặc điểm nằm trên P-256"
        P = (int(e["x"]), int(e["y"]))
        assert P != (0, 0) and P[0] != 0  # x = 0 trùng cách backend mã hoá điểm vô cực
        assert mul(arith_curve(int(e["b_prime"])), int(e["order"]), P) is None


def test_attack_points_are_off_p256():
    for P, r in points_as_tuples():
        assert is_on_curve(P256, P) is False, f"điểm bậc {r} không được nằm trên P-256"


def test_known_order_curves_have_the_claimed_group_order():
    rng = random.Random(20261218)
    checked = verify_known_orders(rng)
    assert len(checked) == 2
    assert all(c["order_times_Q_is_infinity"] for c in checked)
    # bậc đã biết: p+1 (siêu kỳ dị, j=1728) và 2(p+1)-n (twist của P-256, cùng a = -3)
    orders = {k["order"] for k in known_order_curves()}
    assert orders == {P256.p + 1, 2 * (P256.p + 1) - P256.n}
    assert known_order_curves()[1]["b_prime"] == (-P256.b) % P256.p


def test_division_polynomials_agree_with_the_group_law():
    """Đa thức chia phải triệt tiêu đúng trên điểm bậc r và không triệt tiêu ở điểm khác."""
    dp = DivPoly(TARGET.p, TARGET.a)
    pts = small_order_points(200)
    for P, r, _ in pts:
        x0, y = P
        Y = y * y % TARGET.p
        assert dp.eval(dp.table(x0, r)[r][0], Y) == 0, f"psi_{r} phải bằng 0 tại điểm bậc {r}"
        for n in (3, 5, 7):
            if n != r:
                assert dp.eval(dp.table(x0, n)[n][0], Y) != 0
        # 2P cũng là điểm bậc r
        c = Curve("x", TARGET.p, TARGET.a, (y * y - x0 ** 3 - TARGET.a * x0) % TARGET.p, (0, 0), 0, 1)
        Q = mul(c, 2, P)
        assert dp.eval(dp.table(Q[0], r)[r][0], Q[1] * Q[1] % TARGET.p) == 0
    # điểm ngẫu nhiên trên đường cong bậc nguyên tố không có torsion nhỏ ⇒ psi_n ≠ 0
    rng = random.Random(7)
    for _ in range(5):
        Q = mul(TARGET, rng.randrange(1, TARGET.n), TARGET.G)
        for n in (3, 5, 7):
            assert dp.eval(dp.table(Q[0], n)[n][0], Q[1] * Q[1] % TARGET.p) != 0


def test_search_finds_a_real_point_of_prime_order():
    res = search_order(11, random.Random(20261218))
    assert res is not None
    assert verify_entry(res) and res["order"] == 11
    assert res["b_prime"] != str(P256.b)


def test_naive_random_search_finds_nothing():
    """Cách "chọn ngẫu nhiên (b', x, y) rồi thử r·P = O" có xác suất ≈ 1/p, không phải 1/r²."""
    rng = random.Random(1)
    hits = 0
    for _ in range(2000):
        x = rng.randrange(1, P256.p)
        y = rng.randrange(1, P256.p)
        c = arith_curve((y * y - x * x * x - P256.a * x) % P256.p)
        if mul(c, 3, (x, y)) is None:
            hits += 1
    assert hits == 0


def test_cache_holds_only_public_provenance():
    payload = json.loads(CACHE_PATH.read_text())
    assert set(payload) == {"curve", "known_order_curves", "note", "points"}
    allowed = {"order", "x", "y", "b_prime", "curve_order", "method", "trials", "verified"}
    for e in payload["points"]:
        assert set(e) <= allowed, f"trường lạ trong cache: {set(e) - allowed}"
        assert e["verified"] is True
    text = CACHE_PATH.read_text()
    for forbidden in ("private_key", "key_fingerprint", "\"d\":", "scalar"):
        assert forbidden not in text


# ---------------------------------------------------------------- oracle / receiver
def test_vulnerable_oracle_leaks_exactly_d_mod_r():
    orc = P256EcdhOracle(D_TEST, validate=False)
    for P, r in points_as_tuples()[:6]:  # bậc 2, 3, 5, 7, 11, 13
        hits = [g for g in range(r) if orc.query(P, g)]
        assert hits == [D_TEST % r], f"bậc {r}: {hits} != [{D_TEST % r}]"
    assert orc.queries == sum(r for _, r in points_as_tuples()[:6]) > 0


def test_shared_point_is_computed_once_per_point():
    """d·P chỉ phụ thuộc (d, P): hỏi lại cùng một điểm không nhân vô hướng lại.

    `scalar_ops` đếm phép nhân thật, nên lần thứ hai trên cùng một điểm chỉ tốn phép nhân của giá
    trị đoán — và đáp án phải y hệt lần đầu (bộ nhớ không được đổi kết quả). Giá trị đoán 0 không
    được đếm (`mul(c, 0, P)` trả về điểm vô cực mà không chạy phép toán điểm nào).
    """
    orc = P256EcdhOracle(D_TEST, validate=False)
    P, r = points_as_tuples()[1]
    first = [orc.query(P, g) for g in range(r)]
    assert orc.scalar_ops == r  # 1 lần d·P + (r-1) phép nhân của các giá trị đoán khác 0
    assert [orc.query(P, g) for g in range(r)] == first
    assert orc.scalar_ops == 2 * r - 1  # không nhân lại d·P
    Q, _ = points_as_tuples()[2]
    orc.query(Q, 0)
    assert orc.scalar_ops == 2 * r  # điểm mới: thêm d·Q, còn giá trị đoán 0 thì không tốn gì


def test_a_zero_guess_costs_no_scalar_multiplication():
    """Số phép nhân báo cáo phải khớp công việc thật: `mul(c, 0, P)` không chạy phép nhân nào."""
    orc = P256EcdhOracle(D_TEST, validate=False)
    P, _ = points_as_tuples()[1]
    orc.query(P, 0)
    assert orc.scalar_ops == 1  # chỉ d·P
    orc.query(P, 1)
    assert orc.scalar_ops == 2  # thêm phép nhân của giá trị đoán 1
    assert orc.queries == 2


def test_fixed_oracle_rejects_every_small_order_point_before_any_scalar_op():
    orc = P256EcdhOracle(D_TEST, validate=True)
    for P, r in points_as_tuples():
        assert all(orc.query(P, g) is False for g in range(r))
    assert orc.queries > 0
    assert orc.scalar_ops == 0  # không phép nhân vô hướng nào chạy cho điểm invalid


def test_x_only_oracle_is_ambiguous_for_odd_orders():
    orc = P256EcdhOracle(D_TEST, validate=False, x_only=True)
    for P, r in points_as_tuples()[:6]:
        hits = [g for g in range(r) if orc.query(P, g)]
        if r == 2:
            assert hits == [D_TEST % 2]  # -d ≡ d (mod 2) nên không mơ hồ
        else:
            assert hits == sorted({D_TEST % r, (-D_TEST) % r}), f"bậc {r}: {hits}"
            assert len(hits) == 2


def test_honest_path_works_on_both_receivers():
    Pv = mul(P256, 5, P256.G)
    for validate in (True, False):
        orc = P256EcdhOracle(D_TEST, validate=validate)
        assert orc.query(Pv, D_TEST) is True
        assert orc.query(Pv, D_TEST + 1) is False
        assert orc.query(Pv, P256.n - D_TEST) is False  # so sánh cả điểm: -d không accept


def test_oracle_never_reveals_the_scalar():
    orc = P256EcdhOracle(D_TEST, validate=False, x_only=True)
    assert str(D_TEST) not in repr(orc)
    assert str(D_TEST) not in json.dumps(orc.metrics())
    assert orc.metrics()["scalar_ops"] == 0
    orc.query(points_as_tuples()[0][0], 0)
    assert orc.metrics()["scalar_ops"] == 1  # chỉ d·P; giá trị đoán 0 không nhân gì
    assert set(orc.metrics()) == {"curve", "validate", "x_only", "queries", "scalar_ops"}


def test_infinity_is_not_a_reachable_input():
    for validate in (True, False):
        orc = P256EcdhOracle(D_TEST, validate=validate)
        assert orc.query(None, 1) is False
    try:
        P256EcdhOracle(0, validate=False)
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("khoá không dương phải bị từ chối như p256Multiply")


# ---------------------------------------------------------------- CRT
def test_crt_result_matches_numtheory_crt():
    orc = P256EcdhOracle(D_TEST, validate=False)
    pts = points_as_tuples()[:8]
    residues = collect_residues(orc.query, pts)
    out = summarize(residues)
    good = {r: hits[0] for r, hits in residues.items() if len(hits) == 1}
    value, modulus = crt([good[r] for r in sorted(good)], [r for r in sorted(good)])
    assert out["detail"]["d_mod_modulus"] == str(value)
    assert out["detail"]["modulus_covered"] == str(modulus)
    assert value == D_TEST % modulus
    assert out["d"] is None  # modulus ≪ n ⇒ không bao giờ báo khoá
    assert out["detail"]["ambiguous"] == []
    assert out["metrics"]["candidates"] == len(good)


def test_solver_reports_partial_under_ambiguity_and_never_guesses():
    orc = P256EcdhOracle(D_TEST, validate=False, x_only=True)
    residues = collect_residues(orc.query, points_as_tuples()[:6])
    out = summarize(residues)
    assert out["d"] is None
    assert set(out["detail"]["ambiguous"]) == {3, 5, 7, 11, 13}
    assert out["detail"]["rejected"] == []
    assert out["metrics"]["candidates"] == 1  # chỉ bậc 2 không mơ hồ
    assert out["detail"]["modulus_covered"] == "2"


def test_solver_marks_rejected_points_separately_from_ambiguous():
    """Receiver đã vá: không guess nào accept ⇒ `rejected`, KHÔNG phải `ambiguous`."""
    orc = P256EcdhOracle(D_TEST, validate=True)
    residues = collect_residues(orc.query, points_as_tuples()[:4])
    out = summarize(residues)
    assert out["d"] is None
    assert out["detail"]["ambiguous"] == []
    assert out["detail"]["rejected"] == sorted(residues)
    assert out["metrics"]["candidates"] == 0
    assert out["detail"]["modulus_covered"] == "1"
    assert out["detail"]["d_mod_modulus"] is None
    assert out["detail"]["modulus_covered_bits"] == 0.0


def test_summary_states_the_honest_bit_range():
    out = summarize({2: [0], 3: [1]})
    detail = out["detail"]
    assert detail["key_bits"] == 256
    assert detail["modulus_covered_bits"] < 3
    assert detail["key_bits_remaining"] > 253
    assert "modulus ≥ n" in detail["full_recovery_requires"]


# ---------------------------------------------------------------- chạy thật end-to-end
def test_run_p256_writes_the_artifact(tmp_path: Path):
    from lab.track_d.experiments.run_d_p256 import run_p256

    out = run_p256(tmp_path / "runs", tmp_path / "truth", seed=1, budget=600.0, max_queries=100000)
    art = Path(out["artifact"])
    assert art.name == "p256_crt.json" and art.exists()
    data = json.loads(art.read_text())
    assert data["curve"]["name"] == "P-256" and data["curve"]["n_bits"] == 256

    vuln = data["receivers"]["vulnerable_full_point"]
    xonly = data["receivers"]["vulnerable_x_only"]
    fixed = data["receivers"]["fixed"]

    assert vuln["oracle_queries"] == sum(DEFAULT_ORDERS) > 0
    assert vuln["residues_recovered"] == len(DEFAULT_ORDERS)
    assert vuln["ambiguous"] == [] and vuln["rejected"] == []
    assert vuln["d"] is None  # chưa đủ modulus ⇒ không bịa khoá
    assert 0 < vuln["modulus_covered_bits"] < 256
    assert vuln["key_bits"] == 256
    assert vuln["key_bits_remaining"] == round(256 - vuln["modulus_covered_bits"], 3)

    # x-only: bậc lẻ mơ hồ ±d, TRỪ khi d ≡ 0 (mod r) (khi đó ±d trùng nhau ⇒ đúng một hit)
    d_x = int((tmp_path / "truth" / xonly["run_id"] / "private_key").read_text())
    expected_ambiguous = sorted(r for r in DEFAULT_ORDERS if r != 2 and d_x % r != 0)
    assert xonly["ambiguous"] == expected_ambiguous
    assert xonly["rejected"] == []
    assert xonly["residues_recovered"] == len(DEFAULT_ORDERS) - len(expected_ambiguous)
    assert xonly["d"] is None
    cand_x = json.loads((Path(xonly["run_dir"]) / "candidate.json").read_text())
    for r_str, hits in cand_x["detail"]["residues"].items():
        r = int(r_str)
        assert sorted(hits) == sorted({d_x % r, (-d_x) % r}), f"bậc {r}: {hits}"

    assert fixed["oracle_queries"] > 0
    assert fixed["residues_recovered"] == 0
    assert fixed["ambiguous"] == []
    assert fixed["rejected"] == sorted(DEFAULT_ORDERS)
    assert fixed["outcome"] == "not_recovered"

    # residue thu được phải đúng là d mod r với khoá thật của run (đọc từ truth)
    d = int((tmp_path / "truth" / vuln["run_id"] / "private_key").read_text())
    cand = json.loads((Path(vuln["run_dir"]) / "candidate.json").read_text())
    for r_str, hits in cand["detail"]["residues"].items():
        assert hits == [d % int(r_str)]
    assert int(cand["detail"]["d_mod_modulus"]) == d % int(cand["detail"]["modulus_covered"])
    assert data["honest_scope"]["full_key_recovered"] is False
    assert "KHÔNG phải bằng chứng phá được P-256" in data["honest_scope"]["statement"]


def test_main_cli_writes_into_the_given_roots(tmp_path: Path, capsys):
    """The `__main__` block used to hard-code the repo roots; `main()` takes them like every other run."""
    from lab.track_d.experiments.run_d_p256 import main

    # one oracle query per receiver: enough to exercise the whole path (broker, solver subprocess,
    # evaluator, artifact) without re-running the 680-query attack the test above already covers.
    assert main(["--runs-root", str(tmp_path / "runs"), "--truth-root", str(tmp_path / "truth"),
                 "--max-queries", "1"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert set(printed["receivers"]) == {"vulnerable_full_point", "vulnerable_x_only", "fixed"}
    assert "attack_points" not in printed  # the CLI prints the receivers, not the point list
    art = Path(printed["artifact"])
    assert art.exists() and art.parent.parent == tmp_path / "runs" / "track-d"
    data = json.loads(art.read_text())
    assert data["honest_scope"]["full_key_recovered"] is False
    assert data["honest_scope"]["d"] is None
    for side in data["receivers"].values():
        assert side["oracle_queries"] == 1
        assert side["d"] is None


def test_a_run_without_a_candidate_reports_nothing_recovered(tmp_path: Path, monkeypatch):
    """A solver that writes no candidate.json is legitimate (`read_candidate` -> {}): the run must record
    "nothing recovered" instead of raising KeyError on `metrics.candidates` / `d`."""
    import lab.track_d.experiments.run_d_p256 as run_d_p256
    from lab.common.runner import RunResult

    run_dir = tmp_path / "runs" / "D-nocand"
    run_dir.mkdir(parents=True)
    (run_dir / "metrics.json").write_text(json.dumps({"oracle_queries": 7}))
    (run_dir / "evaluation.json").write_text(json.dumps({"outcome": "not_recovered", "ok": False, "detail": {}}))

    def fake_run(cfg, adapter, oracle_factory, evaluator, *, runs_root, truth_root, max_queries):
        return RunResult("D-nocand", "completed", "not_recovered", run_dir)

    monkeypatch.setattr(run_d_p256, "run_oracle_experiment", fake_run)
    side = run_d_p256._run("fixed", "fixed", True, False, tmp_path / "runs", tmp_path / "truth",
                           seed=1, budget=1.0, max_queries=1)
    assert side["residues_recovered"] == 0 and side["d"] is None
    assert side["outcome"] == "not_recovered" and side["oracle_queries"] == 7
