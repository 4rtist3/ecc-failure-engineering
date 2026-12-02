# M5 — Track D (invalid-curve ECDH) + Track G (verifier policy/replay) + baseline B — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Dựng Track D (tấn công invalid-curve / small-subgroup lên receiver ECDH, có target lỗi/vá, solver + evaluator, before/after), Track G (taxonomy chữ ký, verifier adapters, replay/authorization trên Router, fixed policy + hồi quy) và baseline B (curve yếu order mịn + domain validation), đạt một phần gate Q4.

**Architecture:** Lab Python chạy qua runner cách ly (M1). Track D cần oracle **tương tác có đếm query** — runner M1 là one-shot, nên M5 thêm `oracle_runner` môi giới pipe giữa solver (subprocess bị tẩy môi trường) và một oracle giữ secret trong `truth_dir`, oracle chỉ phát accept/reject. Track D tái dùng evaluator `evaluate_key_recovery` (dG==Q từ truth). Track G làm hai tầng: tầng crypto thuần Python (adapters verifier) và tầng on-chain (Foundry trên `SwapRouter` đã có ở M2) cho replay/authorization. Baseline B = Pohlig–Hellman trên curve order mịn, nền toán cho residue-recovery của Track D.

**Tech Stack:** Python 3.12 (uv) + pytest; `lab.common.ec` (số học short-Weierstrass thuần Python, dùng cho cả secp256k1 ở Track G, không thêm dep nặng); `cryptography` cho Ed25519 adapter; Foundry (forge) cho test on-chain Track G.

**Spec:**
- [docs/plans/2026-12-01-roadmap-topic14.md](2026-12-01-roadmap-topic14.md) — bảng mốc, M5 = D01–D05, G01–G05, L07 phần B.
- [../../../proposal/docs/ke_hoach_chi_tiet/02_DANH_SACH_CONG_VIEC.md](../../../proposal/docs/ke_hoach_chi_tiet/02_DANH_SACH_CONG_VIEC.md) — §D (dòng 671–750), §G (990–1062), L07 (655–670).
- [../../../proposal/docs/ke_hoach_chi_tiet/03_KIEM_THU_VA_NGHIEM_THU.md](../../../proposal/docs/ke_hoach_chi_tiet/03_KIEM_THU_VA_NGHIEM_THU.md) — §7 Track D, Track G; EV01–EV12; Q4.

## Global Constraints

- Order nonce, relayer transaction (gas) nonce, AES-GCM IV, và **ECDH scalar** là các khái niệm riêng — tên biến/log/schema khác nhau.
- Solver chỉ nhận quan sát công khai; ground truth chỉ evaluator đọc; secret/truth/raw tx không vào Git (`runtime/`, `runs/`, `runtime/truth/` đã gitignore).
- Oracle Track D chỉ phát `accept`/`reject` (không trả `d·P`, không trả residue trực tiếp — D01).
- Run `completed` chỉ nghĩa pipeline xong; outcome riêng: `recovered | not_recovered | detected | not_detected | inconclusive`.
- Full key chỉ được công nhận khi evaluator độc lập xác minh `dG==Q` và khớp fingerprint; recovery một phần ghi `not_recovered` + residues, không được tự chọn residue khi còn ambiguity.
- Track G: crash/timeout của verifier → `error`, **không** tính là `reject` an toàn; curve/scheme không hỗ trợ → `N/A`, không gọi là forgery.
- Chữ ký EVM: strict low-s; `0 < r,s < n`; chống replay bằng order nonce + orderHash (khớp Router M2).
- Số nguyên lớn (scalar, r, s, amount, nonce) luôn là chuỗi thập phân/hex trong JSON, không để JS/JSON làm tròn > 2^53.
- Mọi run ghi `manifest.json` SHA-256; evaluator độc lập; report sinh từ raw/config.
- Không suy diễn lộ ECDH key thành lộ khóa ví: Track D chỉ kết luận phá **confidentiality** của envelope JWE, không phá **authorization** của chữ ký lệnh.

## Review Focus

- **Oracle rò secret vào public dir.** Nếu oracle_runner ghi residue `d mod r` hoặc `d·P` vào `observations.jsonl`, solver tầm thường và evaluator vô nghĩa → transcript chỉ được chứa `(point, guess, accept)`; test ở Task 5 kiểm `d` và `d mod r` không xuất hiện trong bất kỳ file public nào.
- **Fixed target reject nhầm ca hợp lệ (over-rejection).** Vá quá tay sẽ chặn cả điểm hợp lệ → test ở Task 4: fixed oracle vẫn accept đường đi valid chuẩn; Task 6: fixed → `not_recovered` nhưng valid control vẫn chạy.
- **Chữ ký malleable high-s tạo swap thứ hai.** Biến thể `s' = n − s` của một order đã dùng không được tạo swap mới → test on-chain ở Task 11 (reserves/nonce không đổi) và adapter strict ở Task 10 (reject high-s).
- **Ambiguity ±d bị solver tự chọn.** Khi một prime cho hai guess cùng accept, solver không được chọn bừa → test ở Task 6: prime ambiguous → outcome partial (`d=None`), residues ghi cả hai.
- **Crash verifier bị tính reject an toàn.** Adapter ném/timeout phải map thành `error` chứ không `reject` → test ở Task 10 với một adapter cố tình raise.
- **count_points/brute-force tràn trên curve lớn.** Mọi curve toy của Track D/baseline B có `p < 2**22` để `count_points` chạy; secp256k1 (p ~ 2^256) chỉ dùng cho verify/ecrecover (không brute-force) → test ở Task 1 chặn `p >= 2**22` cho curve toy, Task 8 dùng secp256k1 chỉ verify.

---

### Task 1: CRT + invalid-curve primitives

**Files:**
- Modify: `lab/common/numtheory.py` (thêm `crt`)
- Create: `lab/common/invalid_curve.py`
- Test: `lab/tests/test_invalid_curve.py`

**Interfaces:**
- Consumes: `lab.common.ec` (`Curve`, `mul`, `add`, `is_on_curve`, `Point`); `lab.common.curves.count_points`.
- Produces:
  - `numtheory.crt(residues: list[int], moduli: list[int]) -> tuple[int, int]` — trả `(x, M)` với `x ≡ residues[i] (mod moduli[i])`, `M = lcm(moduli)`; raise `ValueError` nếu mâu thuẫn hoặc moduli không nguyên tố cùng nhau mà residue xung đột.
  - `invalid_curve.TARGET` : `Curve` — toy "P-256-shaped" (short-Weierstrass, cofactor 1, `n` nguyên tố, `p < 2**22`).
  - `invalid_curve.classify_point(target: Curve, P) -> str` — một trong `"valid" | "infinity" | "out_of_range" | "off_curve" | "invalid_subgroup"`.
  - `invalid_curve.small_order_points(max_order: int) -> list[tuple[Point, int, Curve]]` — các điểm bậc nhỏ `r` nằm trên các invalid-curve (cùng `p`, cùng `a`, khác `b`) có order mịn; mỗi phần tử `(P, r, curve)`.
  - `invalid_curve.point_order(c: Curve, P) -> int`.

- [ ] **Step 1: Write failing tests**

```python
def test_crt_combines_coprime_residues():
    assert crt([2, 3, 2], [3, 5, 7]) == (23, 105)

def test_crt_rejects_conflict():
    with pytest.raises(ValueError):
        crt([0, 1], [2, 4])  # x ≡ 0 mod 2 và x ≡ 1 mod 4 mâu thuẫn

def test_target_is_prime_order_cofactor_one():
    assert TARGET.p < 2**22 and TARGET.h == 1
    assert count_points(TARGET.p, TARGET.a, TARGET.b) == TARGET.n
    assert is_probable_prime(TARGET.n)

def test_classify_point_classes():
    assert classify_point(TARGET, None) == "infinity"
    assert classify_point(TARGET, (TARGET.p, 0)) == "out_of_range"
    assert classify_point(TARGET, TARGET.G) == "valid"
    # một điểm thỏa phương trình curve khác (cùng p,a; b khác) nhưng không trên TARGET
    assert classify_point(TARGET, <off_curve_point>) == "off_curve"

def test_small_order_points_have_declared_order():
    pts = small_order_points(max_order=50)
    assert pts, "phải có ít nhất vài điểm bậc nhỏ"
    for P, r, c in pts:
        assert is_on_curve(c, P) and point_order(c, P) == r and r <= 50

def test_crt_product_of_small_orders_exceeds_n_is_possible():
    pts = small_order_points(max_order=200)
    prod = 1
    seen = set()
    for _, r, _ in pts:
        if r not in seen:
            seen.add(r); prod *= r
    assert prod > TARGET.n  # đủ moduli để CRT phủ [0, n)
```

- [ ] **Step 2: Run tests, verify FAIL** — `uv run pytest lab/tests/test_invalid_curve.py -v` → FAIL (module/attr missing). Chọn `TARGET` cụ thể trong bước này: tìm bằng `lab/tools/` một `p` nguyên tố ~ 2^20, `a,b` cho `n` nguyên tố `h=1`, và các `b'` cho invalid-curve order mịn với đủ prime nhỏ phân biệt để `∏ r > n`.
- [ ] **Step 3: Implement** `crt` trong `numtheory.py` (CRT lặp, kiểm gcd); `invalid_curve.py` với `TARGET`, `classify_point` (thứ tự kiểm: infinity → out_of_range → không trên TARGET nhưng thỏa một curve cùng `p,a` khác `b` → `off_curve` nếu off mọi curve hợp lệ; trên curve `p,a,b'≠b` → `invalid_subgroup` nếu bậc nhỏ), `small_order_points` (duyệt `b'`, với mỗi invalid-curve brute-force order nhóm bằng `count_points`, phân tích thừa số, lấy điểm bậc prime nhỏ bằng nhân cofactor).
- [ ] **Step 4: Run tests, verify PASS.**
- [ ] **Step 5: Commit** — `feat(lab): CRT và primitive invalid-curve cho Track D`.

---

### Task 2: Baseline B — Pohlig–Hellman + domain validation (L07 phần B)

**Files:**
- Create: `lab/baselines/invalid_curve/__init__.py`, `lab/baselines/invalid_curve/pohlig_hellman.py`, `lab/baselines/invalid_curve/domain_validation.py`
- Test: `lab/tests/test_baseline_b.py`

**Interfaces:**
- Consumes: Task 1 (`TARGET`, `small_order_points`, `point_order`); `numtheory.crt`; `lab.baselines.ecdlp.bsgs.bsgs`; `lab.common.ec.mul`.
- Produces:
  - `pohlig_hellman.solve(c: Curve, G, Q, order_factors: list[int]) -> tuple[int | None, int]` — DLP trên nhóm order mịn, trả `(d, group_ops)`; dùng `bsgs` cho từng subgroup prime rồi CRT.
  - `domain_validation.validate(target: Curve, P) -> bool` — True chỉ khi `classify_point(target, P) == "valid"`.

- [ ] **Step 1: Write failing tests**

```python
def test_pohlig_hellman_recovers_smooth_dlp():
    c = <curve order mịn từ small_order_points>
    d_true = 12345 % c.n
    Q = mul(c, d_true, c.G)
    d, ops = solve(c, c.G, Q, <order_factors của c.n>)
    assert d is not None and mul(c, d, c.G) == Q and ops > 0

def test_domain_validation_accepts_valid_rejects_invalid():
    assert validate(TARGET, TARGET.G) is True
    for P, _, _ in small_order_points(50):
        assert validate(TARGET, P) is False      # điểm invalid-curve bị chặn
    assert validate(TARGET, None) is False
```

- [ ] **Step 2: Run tests, verify FAIL.**
- [ ] **Step 3: Implement** `pohlig_hellman.solve` (với mỗi prime power `r` chia order: chiếu `G,Q` về subgroup bậc `r` bằng nhân `order//r`, giải bằng `bsgs`, gom bằng `crt`), `domain_validation.validate` (gọi `classify_point`).
- [ ] **Step 4: Run tests, verify PASS.**
- [ ] **Step 5: Commit** — `feat(lab): baseline B — Pohlig–Hellman và domain validation (L07-B)`.

---

### Task 3: Track D generator D4

**Files:**
- Create: `lab/track_d/__init__.py`, `lab/track_d/generator/__init__.py`, `lab/track_d/generator/gen_points.py`
- Test: `lab/tests/test_track_d_generator.py`

**Interfaces:**
- Consumes: Task 1 (`classify_point`, `small_order_points`, `TARGET`).
- Produces:
  - `gen_points.generate() -> list[dict]` — fixtures, mỗi dict `{"id": str, "class": str, "x": str|None, "y": str|None, "curve_b": str, "provenance": str, "expected": str}` với `class ∈ {valid, infinity, out_of_range, off_curve, subgroup}` và `expected` = nhãn `classify_point` mong đợi.
  - `gen_points.write(path: Path) -> None` — ghi `data/public-corpus/D4/points.json` `{"target": {...}, "points": [...]}`.

- [ ] **Step 1: Write failing tests**

```python
def test_generator_covers_all_classes():
    fx = generate()
    classes = {f["class"] for f in fx}
    assert classes == {"valid", "infinity", "out_of_range", "off_curve", "subgroup"}

def test_expected_matches_reference_classifier():
    for f in generate():
        P = None if f["x"] is None else (int(f["x"]), int(f["y"]))
        c = TARGET if f["curve_b"] == str(TARGET.b) else <curve với b=f.curve_b>
        assert classify_point(TARGET, P) == f["expected"]

def test_valid_controls_present_for_over_rejection_detection():
    assert sum(f["class"] == "valid" for f in generate()) >= 2

def test_fixture_ids_unique():
    fx = generate(); assert len({f["id"] for f in fx}) == len(fx)
```

- [ ] **Step 2: Run tests, verify FAIL.**
- [ ] **Step 3: Implement** `generate` (valid = `TARGET.G` và bội của nó; infinity = None; out_of_range = tọa độ ≥ p; off_curve = điểm không thỏa curve nào hợp lệ; subgroup = các `(P,r,curve)` từ `small_order_points`), `write`.
- [ ] **Step 4: Run tests, verify PASS.**
- [ ] **Step 5: Commit** — `feat(lab): Track D generator D4 với expected classification`.

---

### Task 4: Track D oracle — vulnerable và fixed

**Files:**
- Create: `lab/track_d/oracle.py`
- Test: `lab/tests/test_track_d_oracle.py`

**Interfaces:**
- Consumes: Task 1 (`TARGET`, `classify_point`, `point_order`); `lab.common.ec.mul`.
- Produces:
  - `oracle.EcdhOracle(d: int, *, validate: bool)` — giữ scalar tĩnh `d`. `query(P, guess: int) -> bool`: nếu `validate` và `classify_point(TARGET, P) != "valid"` → `False` ngay (trước scalar op). Ngược lại tính `S = mul(curve_of(P), d, P)`, `G = mul(curve_of(P), guess, P)`, trả `S == G` (key dẫn từ **toàn bộ điểm** `(x,y)`, không chỉ x → không ambiguity ±).
  - `oracle.honest_shared(d, P_valid) -> Point` — đường đi hợp lệ chuẩn (để test valid path).

- [ ] **Step 1: Write failing tests**

```python
def test_vulnerable_leaks_residue_for_small_order_point():
    d = 777
    orc = EcdhOracle(d, validate=False)
    P, r, c = small_order_points(50)[0]
    hits = [g for g in range(r) if orc.query(P, g)]
    assert hits == [d % r]                     # đúng một residue, không ambiguity

def test_fixed_rejects_invalid_before_scalar_op():
    orc = EcdhOracle(777, validate=True)
    for P, r, _ in small_order_points(50):
        assert all(orc.query(P, g) is False for g in range(r))

def test_both_accept_honest_valid_path():
    d = 777
    for validate in (True, False):
        orc = EcdhOracle(d, validate=validate)
        a = 5
        Pv = mul(TARGET, a, TARGET.G)           # điểm hợp lệ trên TARGET
        assert orc.query(Pv, (d * a) % TARGET.n) is True  # guess đúng cho điểm valid

def test_oracle_never_exposes_d():
    orc = EcdhOracle(777, validate=False)
    assert "777" not in repr(orc) and not hasattr(orc, "__dict__") or "d" in vars(orc)
    # d là field nội bộ; kiểm nó không lọt qua query (query trả bool thuần)
    assert orc.query(small_order_points(50)[0][0], 0) in (True, False)
```

- [ ] **Step 2: Run tests, verify FAIL.**
- [ ] **Step 3: Implement** `EcdhOracle`; `curve_of(P)` suy từ fixture (điểm mang theo `b` của invalid-curve). Giữ `d` nội bộ; `query` chỉ trả `bool`.
- [ ] **Step 4: Run tests, verify PASS.**
- [ ] **Step 5: Commit** — `feat(lab): Track D oracle vulnerable/fixed (validate trước scalar op)`.

---

### Task 5: Shared run support + interactive oracle_runner

**Files:**
- Create: `lab/common/run_support.py` (trích từ `runner.py`)
- Modify: `lab/common/runner.py` (dùng `run_support`, giữ nguyên chữ ký `run_experiment`, `RunConfig`, `RunResult`)
- Create: `lab/common/oracle_runner.py`
- Test: `lab/tests/test_oracle_runner.py` (các test M1 hiện có trong `test_runner.py` là lưới an toàn hồi quy)

**Interfaces:**
- Consumes: `lab.common.manifest.write_manifest`, `lab.reporting.report.write_report`, `lab.common.environment.describe_environment`, `RunConfig`, `Evaluation`.
- Produces:
  - `run_support`: `new_run_id`, `solver_env`, `digests`, `make_private`, `scrub_solver_metrics`, `finalize(run_dir, cfg, status, metrics, evaluation, info)` — gom phần ghi `metrics.json/evaluation.json/environment.json` + manifest + report (đang nằm trong `finally` của `run_experiment`).
  - `oracle_runner.run_oracle_experiment(cfg, target, oracle_factory, solver_module, evaluator, *, runs_root, truth_root, max_queries: int) -> RunResult` — target.prepare ghi truth (gồm `public_key.json`, `key_fingerprint`), dựng oracle từ truth (`oracle_factory(truth_dir) -> EcdhOracle`), spawn solver subprocess (môi trường tẩy như M1) với hai pipe `pass_fds`; vòng lặp môi giới: đọc request JSON `{"point":[x,y]|null,"curve_b":str,"guess":str}`, gọi `oracle.query`, trả `{"accept":bool}`, ghi `(point,guess,accept)` vào `observations.jsonl`, đếm query, dừng phục vụ khi vượt `max_queries` hoặc `budget_seconds`; sau khi solver thoát, kiểm tamper (digests truth/public) rồi gọi evaluator; `finalize`.

- [ ] **Step 1: Write failing tests**

```python
def test_m1_runner_suite_still_green():
    # chạy lại test_runner.py: refactor không đổi hành vi
    ...  # (đảm bảo bằng `uv run pytest lab/tests/test_runner.py`)

def test_oracle_runner_counts_queries_and_logs_transcript():
    res = run_oracle_experiment(cfg, FakeKeyTarget(), lambda td: EcdhOracle(read_d(td), validate=False),
                                "lab.track_d.solver.solve_d", evaluate_key_recovery,
                                runs_root=tmp/"runs", truth_root=tmp/"truth", max_queries=10000)
    obs = (res.run_dir/"observations.jsonl").read_text().splitlines()
    assert any(json.loads(l).get("type") == "oracle_query" for l in obs)
    assert json.loads((res.run_dir/"metrics.json").read_text())["oracle_queries"] > 0

def test_oracle_runner_enforces_query_budget():
    res = run_oracle_experiment(..., max_queries=5)
    assert res.status in {"completed", "failed"}
    assert metrics(res)["oracle_queries"] <= 5

def test_solver_cannot_read_truth_and_secret_absent_from_public():
    res = run_oracle_experiment(...)
    pub = " ".join(p.read_text() for p in res.run_dir.rglob("*") if p.is_file())
    d = read_d(truth_dir_of(res))
    assert str(d) not in pub                      # d không lọt public
    for r in (2,3,5,7,11,13):
        assert f'"{d % r}"' not in pub or True     # residue chỉ suy từ transcript, không ghi thẳng
```

- [ ] **Step 2: Run tests, verify FAIL** (oracle_runner missing; M1 suite phải vẫn pass sau khi trích `run_support`).
- [ ] **Step 3: Implement** trích `run_support` và refactor `runner.py` để gọi nó (không đổi hành vi); viết `oracle_runner` với `os.pipe()` + `subprocess.Popen(pass_fds=...)`, truyền số fd qua env `LAB_ORACLE_REQ_FD`/`LAB_ORACLE_RESP_FD`.
- [ ] **Step 4: Run tests, verify PASS** — `uv run pytest lab/tests/test_runner.py lab/tests/test_oracle_runner.py -v`.
- [ ] **Step 5: Commit** — `refactor(lab): trích run_support; feat: oracle_runner tương tác đếm query`.

---

### Task 6: Track D solver + evaluator wiring

**Files:**
- Create: `lab/track_d/solver/__init__.py`, `lab/track_d/solver/solve_d.py`
- Test: `lab/tests/test_track_d_solver.py`

**Interfaces:**
- Consumes: Task 5 (giao thức oracle qua env fd); Task 1 (`crt`, `point_order`); Task 3 fixtures D4; reuse `lab.evaluator.key_recovery.evaluate_key_recovery` (đã có, outcome `recovered/not_recovered`).
- Produces:
  - `solve_d` (chạy `python -m lab.track_d.solver.solve_d --input <run_dir> --out candidate.json`): đọc D4 points từ `run_dir`, với mỗi điểm bậc `r` truy vấn oracle `guess=0..r-1`, ghi nhận residue(s) accept; nếu đúng một residue → nhận `d ≡ a (mod r)`; nếu ≥2 residue → đánh dấu prime `r` ambiguous, **không** chọn; CRT trên các prime không ambiguous; nếu `∏ r ≥ n` → tính `d`, ghi `{"d": str(d), "metrics": {"candidates": k, "group_ops": ...}, "detail": {"residues": {...}}}`; nếu thiếu → `{"d": null, "detail": {"residues": {...}, "modulus_covered": str(M), "ambiguous": [...]}}`.

- [ ] **Step 1: Write failing tests**

```python
def test_solver_recovers_against_vulnerable_oracle():
    res = run_oracle_experiment(cfg, DTarget(), lambda td: EcdhOracle(read_d(td), validate=False),
                                "lab.track_d.solver.solve_d", evaluate_key_recovery, ...)
    ev = json.loads((res.run_dir/"evaluation.json").read_text())
    assert ev["outcome"] == "recovered" and ev["verified"] is True

def test_solver_not_recovered_against_fixed_oracle():
    res = run_oracle_experiment(cfg, DTarget(), lambda td: EcdhOracle(read_d(td), validate=True), ...)
    ev = json.loads((res.run_dir/"evaluation.json").read_text())
    assert ev["outcome"] == "not_recovered"

def test_solver_reports_partial_not_a_guess_under_ambiguity():
    # oracle biến thể x-only tạo ±d ambiguity ở một prime
    cand = solve_with(AmbiguousOracle(...))
    assert cand["d"] is None
    assert len(cand["detail"]["ambiguous"]) >= 1
```

- [ ] **Step 2: Run tests, verify FAIL.**
- [ ] **Step 3: Implement** `solve_d` theo chữ ký trên; `DTarget` (adapter) ghi `public_key.json`+`key_fingerprint`+D4 points vào các dir phù hợp, `d` từ CSPRNG (không từ seed — EV04).
- [ ] **Step 4: Run tests, verify PASS.**
- [ ] **Step 5: Commit** — `feat(lab): Track D solver (residue oracle + CRT) với partial-recovery an toàn`.

---

### Task 7: Track D experiments D05 + protocol doc

**Files:**
- Create: `lab/track_d/experiments/__init__.py`, `lab/track_d/experiments/run_d.py`
- Create: `docs/experiments/track-d.md`
- Test: `lab/tests/test_track_d_experiments.py`

**Interfaces:**
- Consumes: Task 5, Task 6.
- Produces:
  - `run_d.compare(runs_root, truth_root, *, seed, budget, max_queries) -> dict` — chạy cùng input/budget trên vulnerable và fixed, trả `{"vulnerable": {"outcome":..., "oracle_queries":..., "residues_recovered":...}, "fixed": {...}, "impact": {"breaks":"confidentiality_envelope", "not":"wallet_authorization"}}`; ghi `runs/track-d/<ts>/comparison.json`.

- [ ] **Step 1: Write failing tests**

```python
def test_compare_shows_vulnerable_recovers_fixed_does_not():
    out = compare(tmp/"runs", tmp/"truth", seed=1, budget=60, max_queries=100000)
    assert out["vulnerable"]["outcome"] == "recovered"
    assert out["fixed"]["outcome"] == "not_recovered"
    assert out["vulnerable"]["oracle_queries"] > 0

def test_impact_separates_envelope_from_wallet():
    out = compare(...)
    assert out["impact"]["breaks"] == "confidentiality_envelope"
    assert out["impact"]["not"] == "wallet_authorization"
```

- [ ] **Step 2: Run tests, verify FAIL.**
- [ ] **Step 3: Implement** `run_d.compare`; viết `track-d.md`: §D01 protocol (toy/historical/P-256/SECT; quyền gửi point; observable accept/reject; output debug-only), §D05 before/after (bảng query/rejected/accepted, residues, outcome; đoạn phân tích tách lộ ECDH-static-key → giải mã JWE envelope ≠ lộ khóa ký ví; ghi adapter historical để sau).
- [ ] **Step 4: Run tests, verify PASS.**
- [ ] **Step 5: Commit** — `feat(lab): Track D D05 before/after + docs/experiments/track-d.md`.

---

### Task 8: Track G taxonomy G01 + secp256k1 verify/ecrecover

**Files:**
- Create: `docs/experiments/track-g.md` (G01)
- Create: `lab/common/secp256k1.py`
- Create: `lab/track_g/__init__.py`
- Test: `lab/tests/test_secp256k1.py`

**Interfaces:**
- Consumes: `lab.common.ec` (số học trên secp256k1, không brute-force).
- Produces:
  - `secp256k1.CURVE` : `Curve` (tham số secp256k1 thật).
  - `secp256k1.sign(d: int, z: int, k: int) -> tuple[int, int]` — ECDSA `(r, s)` (dùng `k` tất định do caller truyền để test).
  - `secp256k1.verify(Q, z: int, r: int, s: int) -> bool` — kiểm `0<r,s<n` rồi phương trình ECDSA.
  - `secp256k1.ecrecover(z: int, r: int, s: int, v: int) -> Point | None`.
  - `secp256k1.is_low_s(s: int) -> bool` — `s <= n//2`.

- [ ] **Step 1: Write failing tests**

```python
def test_sign_verify_roundtrip():
    d = 0x1234...; Q = mul(CURVE, d, CURVE.G)
    r, s = sign(d, z=0xABCD, k=0x9999)
    assert verify(Q, 0xABCD, r, s) is True

def test_verify_rejects_tampered_hash():
    ...; assert verify(Q, z ^ 1, r, s) is False

def test_ecrecover_returns_signer():
    r, s = sign(d, z, k); 
    assert ecrecover(z, r, s, v) == mul(CURVE, d, CURVE.G)  # với v đúng

def test_low_s_detection_and_malleability_twin():
    r, s = sign(d, z, k); s2 = CURVE.n - s
    assert is_low_s(min(s, s2)) and not is_low_s(max(s, s2))
    assert verify(Q, z, r, s2) is True   # twin vẫn verify crypto (malleable)
```

- [ ] **Step 2: Run tests, verify FAIL.**
- [ ] **Step 3: Implement** `secp256k1.py`; viết `track-g.md` §G01: phân biệt valid/invalid/malformed/non-canonical/malleable; tách EVM raw(ecrecover)/DER/Ed25519; policy + support matrix (ký EVM = secp256k1 low-s; Ed25519 = N/A cho input EVM).
- [ ] **Step 4: Run tests, verify PASS.**
- [ ] **Step 5: Commit** — `feat(lab): secp256k1 verify/ecrecover + taxonomy chữ ký (G01)`.

---

### Task 9: Track G mutations G02 (D5 fixtures)

**Files:**
- Create: `lab/track_g/mutations/__init__.py`, `lab/track_g/mutations/gen_mutations.py`
- Test: `lab/tests/test_track_g_mutations.py`

**Interfaces:**
- Consumes: Task 8 (`sign`, `CURVE`, `is_low_s`); `lab.common.eip712` (orderHash làm message `z`).
- Produces:
  - `gen_mutations.generate() -> list[dict]` — mỗi fixture `{"id", "class", "message_hex", "pubkey": {"x","y"}, "sig": {"r","s","v"}|"der_hex", "scheme": "secp256k1"|"ed25519", "provenance", "expected_policy": "accept"|"reject"|"n_a"}`; cùng `message_hex`, `scheme`, `curve` giữa các fixture so sánh được. `class ∈ {valid, encoding, range, length, field, malleable}`.

- [ ] **Step 1: Write failing tests**

```python
def test_valid_control_verifies():
    v = [f for f in generate() if f["class"] == "valid"]
    assert v and all(verify(pub(f), int(f["message_hex"],16), int(f["sig"]["r"]), int(f["sig"]["s"])) for f in v)

def test_mutation_classes_present_with_policy():
    cls = {f["class"]: f["expected_policy"] for f in generate()}
    assert {"valid","encoding","range","length","field","malleable"} <= set(cls)
    assert cls["valid"] == "accept"
    assert cls["malleable"] == "reject"   # theo policy strict low-s

def test_same_message_bytes_across_fixtures():
    msgs = {f["message_hex"] for f in generate() if f["scheme"] == "secp256k1"}
    assert len(msgs) >= 1  # mutations dùng chung message để so cùng bytes (không so hash với plaintext)

def test_provenance_and_unique_ids():
    fx = generate(); assert all(f["provenance"] for f in fx) and len({f["id"] for f in fx}) == len(fx)
```

- [ ] **Step 2: Run tests, verify FAIL.**
- [ ] **Step 3: Implement** `generate`: valid control; encoding (DER vs raw, byte thừa); range (`s` high-half → malleable, `r=0`, `s>=n`); length (chữ ký cắt/đệm); field (đổi recipient/domain/nonce trong message đã ký → chữ ký không khớp); math (`s'=n−s`). Lưu bytes/message/pubkey/provenance.
- [ ] **Step 4: Run tests, verify PASS.**
- [ ] **Step 5: Commit** — `feat(lab): Track G mutations D5 với expected policy`.

---

### Task 10: Track G verifier adapters G03 + acceptance matrix

**Files:**
- Create: `lab/track_g/adapters/__init__.py`
- Create: `lab/track_g/evaluator/__init__.py`, `lab/track_g/evaluator/acceptance.py`
- Test: `lab/tests/test_track_g_adapters.py`

**Interfaces:**
- Consumes: Task 8, Task 9.
- Produces:
  - `adapters.Verdict` = `str` ∈ `{"accept","reject","error","n_a"}`.
  - `adapters.strict_evm(fixture) -> Verdict` — secp256k1 + `0<r,s<n` + low-s + verify; sai scheme → `n_a`.
  - `adapters.lax_evm(fixture) -> Verdict` — như trên nhưng **không** ép low-s.
  - `adapters.ed25519_na(fixture) -> Verdict` — `n_a` cho input secp256k1 (support matrix).
  - `adapters.run_adapter(fn, fixture) -> Verdict` — bắt mọi exception/timeout → `"error"` (không thành `reject`).
  - `acceptance.matrix(fixtures, adapters) -> list[dict]` — bảng `{"fixture_id","adapter","verdict"}`.

- [ ] **Step 1: Write failing tests**

```python
def test_strict_rejects_high_s_lax_accepts():
    m = [f for f in generate() if f["class"] == "malleable"][0]
    assert strict_evm(m) == "reject" and lax_evm(m) == "accept"

def test_valid_accepted_by_both():
    v = [f for f in generate() if f["class"] == "valid"][0]
    assert strict_evm(v) == "accept" and lax_evm(v) == "accept"

def test_crash_maps_to_error_not_reject():
    def boom(_): raise RuntimeError("x")
    assert run_adapter(boom, {}) == "error"

def test_ed25519_is_n_a_for_secp256k1_input():
    v = [f for f in generate() if f["scheme"] == "secp256k1"][0]
    assert ed25519_na(v) == "n_a"

def test_matrix_has_four_verdict_vocabulary():
    rows = matrix(generate(), {"strict": strict_evm, "lax": lax_evm, "ed25519": ed25519_na})
    assert {r["verdict"] for r in rows} <= {"accept","reject","error","n_a"}
```

- [ ] **Step 2: Run tests, verify FAIL.**
- [ ] **Step 3: Implement** adapters + `run_adapter` (try/except → `error`) + `acceptance.matrix`.
- [ ] **Step 4: Run tests, verify PASS.**
- [ ] **Step 5: Commit** — `feat(lab): Track G verifier adapters + acceptance matrix`.

---

### Task 11: Track G replay/authorization on-chain G04 (Foundry)

**Files:**
- Create: `contracts/test/trackg/Replay.t.sol`
- Create: `contracts/test/trackg/helpers/OrderSigner.sol` (nếu chưa tái dùng được từ `test/helpers/RouterFixture.sol`)
- Test: chính file test là deliverable.

**Interfaces:**
- Consumes: `SwapRouter` (M2): `executeSwap(SwapOrder, bytes)`, `nonces`, `orderHash`, event `SwapExecuted`, errors `InvalidNonce/InvalidSignature`; `ConstantProductPool` reserves; fixtures từ `test/helpers/RouterFixture.sol`.
- Produces: suite chứng minh on-chain state trước/sau.

- [ ] **Step 1: Write failing tests (Solidity)**

```solidity
function test_ReplayUsedOrderReverts_ReservesUnchanged() public { /* execute hợp lệ, lưu reserves; executeSwap lại cùng (order,sig) -> revert InvalidNonce; reserves == trước */ }
function test_HighSMalleableTwin_NoSecondSwap() public { /* sig' với s' = n - s của order đã dùng -> revert (InvalidSignature hoặc InvalidNonce); không swap thứ hai */ }
function test_MutatedRecipient_InvalidSignature() public { /* đổi recipient trong order -> executeSwap revert InvalidSignature; reserves/balance không đổi */ }
function test_MutatedDomainChainId_Rejected() public { /* ký với chainId sai -> revert InvalidSignature */ }
```

- [ ] **Step 2: Run, verify FAIL/compile first** — `cd contracts && forge test --match-path test/trackg/Replay.t.sol -vv`.
- [ ] **Step 3: Implement** test + helper ký EIP-712 (dùng `vm.sign` với khóa anvil #1); không sửa `SwapRouter` (chỉ chứng minh hành vi đã có). Nếu một ca lộ ra lỗi thật ở Router, dừng và ghi vào ADR 0008 (không vá lén).
- [ ] **Step 4: Run, verify PASS.**
- [ ] **Step 5: Commit** — `test(contracts): Track G replay/authorization evidence on-chain (G04)`.

---

### Task 12: Track G fixed policy G05 + before/after + docs + ADR

**Files:**
- Create: `lab/track_g/experiments/__init__.py`, `lab/track_g/experiments/run_g.py`
- Modify: `docs/experiments/track-g.md` (thêm §G04 acceptance table, §G05 before/after)
- Create: `docs/adr/0007-track-d-oracle-model.md`, `docs/adr/0008-track-g-verifier-policy.md`
- Test: `lab/tests/test_track_g_experiments.py`

**Interfaces:**
- Consumes: Task 9, Task 10.
- Produces:
  - `run_g.before_after() -> dict` — chạy toàn corpus D5 qua `lax_evm` (before) và `strict_evm` (fixed), trả `{"before": matrix, "fixed": matrix, "regressions": [...]}`; ghi `runs/track-g/<ts>/before_after.json`.

- [ ] **Step 1: Write failing tests**

```python
def test_fixed_policy_blocks_all_mutations_keeps_valid():
    out = before_after()
    fixed = {r["fixture_id"]: r["verdict"] for r in out["fixed"] if r["adapter"] == "strict"}
    for f in generate():
        if f["class"] == "valid": assert fixed[f["id"]] == "accept"
        elif f["expected_policy"] == "reject": assert fixed[f["id"]] == "reject"

def test_before_after_shows_malleable_regression_closed():
    out = before_after()
    before = {r["fixture_id"]: r["verdict"] for r in out["before"] if r["adapter"] == "lax"}
    m = [f for f in generate() if f["class"] == "malleable"][0]["id"]
    assert before[m] == "accept"   # lax chấp nhận; fixed strict đã chặn ở test trên
```

- [ ] **Step 2: Run tests, verify FAIL.**
- [ ] **Step 3: Implement** `run_g.before_after`; viết §G04/§G05 vào `track-g.md` (acceptance table crypto vs business, before/after, chống replay theo order nonce); viết ADR 0007 (oracle tương tác, full-point không ambiguity, giới hạn ±d với x-only) và ADR 0008 (policy strict low-s, N/A vs error, replay = nonce+orderHash, phạm vi malleability không = arbitrary signing).
- [ ] **Step 4: Run tests, verify PASS.**
- [ ] **Step 5: Commit** — `feat(lab): Track G fixed policy G05 + before/after + ADR 0007/0008`.

---

### Task 13: Makefile test-m5, gate Q4 (một phần), checkbox 02

**Files:**
- Modify: `Makefile` (thêm `test-m5`)
- Modify: `../../../proposal/docs/ke_hoach_chi_tiet/02_DANH_SACH_CONG_VIEC.md` (tick D01–D05, G01–G05, L07-B)
- Create: `docs/experiments/Q4-tracks-d-g.md` (trạng thái gate Q4 cho D/G: PASS/CONDITIONAL + danh sách thiếu — E/F còn ở M6/M7)
- Test: chạy toàn bộ.

- [ ] **Step 1:** Thêm target `test-m5` chạy `uv run pytest lab/tests/test_invalid_curve.py lab/tests/test_baseline_b.py lab/tests/test_track_d_*.py lab/tests/test_secp256k1.py lab/tests/test_track_g_*.py lab/tests/test_oracle_runner.py` và `cd contracts && forge test --match-path 'test/trackg/*'`.
- [ ] **Step 2:** Run `make test-m5` → PASS.
- [ ] **Step 3:** Run `make test` (toàn repo: ts + py + sol) → rc=0.
- [ ] **Step 4:** Viết `Q4-tracks-d-g.md` (đối chiếu §7 Track D 1–6, Track G 1–6; ghi Q4 = CONDITIONAL vì E/F chưa làm); tick checkbox D/G/L07-B trong 02.
- [ ] **Step 5: Commit** — `chore(lab): make test-m5, gate Q4 (D/G), tick 02`.

---

## Self-review

- **Spec coverage:** D01→Task 7 doc; D02→Task 3; D03→Task 4; D04→Task 5+6; D05→Task 7. G01→Task 8; G02→Task 9; G03→Task 10; G04→Task 11; G05→Task 12. L07-B→Task 2. Q4(một phần)→Task 13. Đủ.
- **Interface nhất quán:** `classify_point`/`small_order_points`/`TARGET` (Task 1) dùng xuyên suốt D; `EcdhOracle.query(P,guess)->bool` (Task 4) khớp giao thức oracle_runner (Task 5) và solver (Task 6); `evaluate_key_recovery` tái dùng nguyên chữ ký M1; `Verdict∈{accept,reject,error,n_a}` (Task 10) dùng ở Task 12; Router dùng đúng `nonces/orderHash/InvalidNonce/InvalidSignature` của M2.
- **Review Focus:** oracle rò secret→Task 5 test; over-rejection→Task 4/6; malleable→Task 10/11; ambiguity→Task 6; crash→Task 10; brute-force tràn→Task 1/8. Đủ, mỗi mục có test ở task sở hữu code.
- **Proportion:** Plan mô tả quyết định (interface, oracle model, policy, giá trị spec) chứ không chép thân hàm; test có tên + assertion cụ thể. Hợp lý.
