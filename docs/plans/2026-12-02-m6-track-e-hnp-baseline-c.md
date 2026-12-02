# M6 — Track E (ECDSA nonce leakage → HNP) + baseline C — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Dựng Track E (khôi phục khóa ECDSA từ nonce rò qua Hidden Number Problem / lattice), có generator chữ ký kiểm soát bias, HNP solver (fpylll LLL/BKZ), evaluator đối chiếu độc lập, sweep cỡ mẫu × bias với khoảng tin cậy, vá signer (nonce tất định) và minh họa tác động swap; cùng baseline C (nonce reuse). Đạt một phần gate Q4.

**Architecture:** Track E dùng **runner one-shot M1** (`lab.common.runner.run_experiment`) — generator (adapter) ghi chữ ký công khai + public key vào `runs/`, truth (khóa `d`) vào `truth/`; solver là subprocess bị tẩy môi trường, đọc chữ ký offline, dựng lattice Kannan-embedding (Boneh–Venkatesan / HGS form) và khôi phục `d`; evaluator độc lập xác minh `dG==Q` + ký message holdout. Không cần oracle tương tác (khác Track D). Lattice qua `fpylll` (nâng từ spike `lab/spikes/hnp_smoke.py`, đã chạy được). Baseline C khôi phục `d` dạng đóng từ hai chữ ký dùng chung nonce.

**Tech Stack:** Python 3.12 (uv) + pytest; `fpylll` (LLL/BKZ); `lab.common.ec`/`secp256k1`; `eth_account`/`eth_abi` (ký EIP-712 cho E07); khoảng tin cậy Wilson tự cài (không thêm numpy/scipy — chưa cài).

**Spec:**
- [docs/plans/2026-12-01-roadmap-topic14.md](2026-12-01-roadmap-topic14.md) — M6 = E01–E07, L07 phần C.
- [../../../proposal/docs/ke_hoach_chi_tiet/02_DANH_SACH_CONG_VIEC.md](../../../proposal/docs/ke_hoach_chi_tiet/02_DANH_SACH_CONG_VIEC.md) — §E (dòng 753–871), L07 (655).
- [../../../proposal/docs/ke_hoach_chi_tiet/03_KIEM_THU_VA_NGHIEM_THU.md](../../../proposal/docs/ke_hoach_chi_tiet/03_KIEM_THU_VA_NGHIEM_THU.md) — §7 Track E (1–7), EV01–EV12, Q4.

## Global Constraints

- Order nonce, gas nonce, AES-GCM IV, ECDH scalar, **ECDSA signing nonce k** là các khái niệm riêng — tên biến/log/schema khác nhau.
- Solver chỉ nhận chữ ký + ràng buộc công khai; **không** đọc `k`, `d`, hay seed tái tạo nonce. Truth chỉ evaluator đọc.
- Full key chỉ công nhận khi evaluator độc lập xác minh `dG==Q` và ký được message **holdout** (không chỉ khớp training). Candidate sai → evaluator loại.
- Mỗi dataset gắn một leak model rõ (known-MSB / known-LSB / bounded / bias / reuse); không mặc định mọi model cùng embedding (E01).
- Ghi đủ: hash interpretation, curve, bias/bound, lattice dimension/scaling/embedding, phiên bản LLL/BKZ (fpylll) — vào metadata run.
- Sweep: grid sample × bias × budget và quy tắc tuning **chốt trước** khi chạy đánh giá; giữ cả trial timeout/không recovery; success rate kèm khoảng tin cậy 95%.
- Vá nonce (tất định) chỉ chặn rò **tương lai**; **không** cứu được khóa đã lộ — ghi đúng giới hạn, không tuyên bố "khóa được cứu nhờ vá nonce".
- E07 chỉ dùng key secp256k1 synthetic **thực sự recovered**; không dùng P-521 ký EVM; chỉ gọi "wallet compromise" khi có bằng chứng đúng curve + order mới. Số nguyên lớn luôn là chuỗi thập phân trong JSON.
- Run `completed` ≠ recovered; outcome riêng. Mọi run ghi `manifest.json` SHA-256; secret/truth không vào Git.

## Review Focus

- **Solver đọc được nonce/seed/khóa qua input công khai.** Generator phải để `k`/`d`/seed trong truth, chỉ xuất `r,s,z,Q` + bound → test ở Task 3 (quét observations/config không chứa `k`, `d`).
- **"Recovered" chỉ khớp training, không phải khóa thật.** Evaluator phải ký message holdout mới (ngoài tập training) → test ở Task 5 (candidate đúng ký được holdout; candidate sai bị loại dù khớp vài chữ ký).
- **Secure control bị tuyên bố recovered.** Nonce đủ entropy (không bias) phải → `not_recovered` → test ở Task 4.
- **Vá nonce bị hiểu là cứu khóa đã lộ.** Fixed re-test chỉ chặn rò mới; khóa cũ vẫn lộ → test/doc ở Task 7 ghi rõ.
- **Sweep chỉ chọn seed thành công / chỉnh hyperparameter trên holdout.** Grid chốt trước, giữ mọi trial kể cả fail → test ở Task 6 (có config thất bại trong kết quả).
- **E07 dùng sai curve.** Chỉ key secp256k1 recovered mới ký order; P-521 không ký EVM → test ở Task 8 (chữ ký order recover về đúng address của key đã khôi phục).

---

### Task 1: HNP core + leak models + Wilson CI

**Files:**
- Create: `lab/track_e/__init__.py`, `lab/track_e/hnp.py`
- Create: `lab/common/stats.py`
- Test: `lab/tests/test_hnp_core.py`, `lab/tests/test_stats.py`

**Interfaces:**
- Consumes: `lab.common.ec` (`Curve`, `mul`); `fpylll` (`IntegerMatrix`, `LLL`, `BKZ`).
- Produces:
  - `hnp.LEAK_MODELS: dict[str, ...]` — ít nhất `"msb_zero"` (top `bits` bit của k = 0, bound `B = 2**(n.bit_length()-bits)`).
  - `hnp.biased_signatures(c, count, zero_msb_bits, seed) -> tuple[int, Point, list[tuple[int,int,int]]]` — `(d, Q, [(h,r,s)])`, nonce có `zero_msb_bits` bit cao = 0 (nâng từ spike).
  - `hnp.recover_msb(c, Q, sigs, zero_msb_bits, block_size=20) -> tuple[int|None, dict]` — trả `(d|None, meta)` với `meta = {"lattice_dim", "bound_bits", "block_size", "reductions"}` (Kannan embedding như spike; scan cả LLL rồi BKZ).
  - `stats.wilson_interval(successes, trials, z=1.96) -> tuple[float, float]` — khoảng tin cậy nhị thức (thuần Python).

- [ ] **Step 1: Write failing tests**

```python
# test_hnp_core.py
def test_biased_signatures_verify_and_have_bias():
    c = load_d1()["toy32"]
    d, Q, sigs = biased_signatures(c, count=10, zero_msb_bits=8, seed=1)
    assert mul(c, d, c.G) == Q
    for h, r, s in sigs:
        assert 0 < r < c.n and 0 < s < c.n
        # chữ ký verify: s^{-1}(hG + rQ).x % n == r
        w = pow(s, -1, c.n); X = add(c, mul(c, h*w % c.n, c.G), mul(c, r*w % c.n, Q))
        assert X[0] % c.n == r

def test_recover_msb_on_small_curve():
    c = load_d1()["toy32"]
    d, Q, sigs = biased_signatures(c, count=15, zero_msb_bits=8, seed=1)
    found, meta = recover_msb(c, Q, sigs, zero_msb_bits=8)
    assert found == d and meta["lattice_dim"] == 17  # m+2

def test_recover_fails_with_too_few_signatures():
    c = load_d1()["toy32"]
    _, Q, sigs = biased_signatures(c, count=3, zero_msb_bits=8, seed=2)
    found, _ = recover_msb(c, Q, sigs, zero_msb_bits=8)
    assert found is None
```

```python
# test_stats.py
def test_wilson_interval_known_values():
    lo, hi = wilson_interval(8, 10)
    assert 0.0 <= lo < 0.8 < hi <= 1.0
    assert wilson_interval(0, 10)[0] == 0.0 or wilson_interval(0, 10)[0] >= 0.0

def test_wilson_full_success_upper_is_one_ish():
    lo, hi = wilson_interval(10, 10)
    assert hi <= 1.0 and lo > 0.6
```

- [ ] **Step 2: Run tests, verify FAIL** — `uv run pytest lab/tests/test_hnp_core.py lab/tests/test_stats.py -v`.
- [ ] **Step 3: Implement** `hnp.py` (chuyển `biased_signatures`/`recover_key_hnp` từ spike, đổi tên `recover_msb`, trả thêm `meta`; `LEAK_MODELS["msb_zero"]` giữ công thức bound), `stats.wilson_interval`.
- [ ] **Step 4: Run tests, verify PASS.**
- [ ] **Step 5: Commit** — `feat(lab): HNP core (LLL/BKZ) + leak model MSB + Wilson CI`.

---

### Task 2: Baseline C — nonce reuse (L07 phần C)

**Files:**
- Create: `lab/baselines/nonce_reuse/__init__.py`, `lab/baselines/nonce_reuse/recover.py`
- Test: `lab/tests/test_baseline_c.py`

**Interfaces:**
- Consumes: `lab.common.ec` (`mul`).
- Produces:
  - `recover.from_reused_nonce(c, h1, r1, s1, h2, r2, s2) -> int | None` — khôi phục `d` dạng đóng khi hai chữ ký dùng chung `k` (`r1 == r2`): `k = (h1−h2)/(s1−s2)`, `d = (s1·k − h1)/r1`. Trả None nếu `r1 != r2` hoặc mẫu số không khả nghịch.

- [ ] **Step 1: Write failing tests**

```python
def test_recover_from_reused_nonce():
    c = load_d1()["toy32"]; n = c.n
    d = 12345 % n; Q = mul(c, d, c.G); k = 6789 % n
    r = mul(c, k, c.G)[0] % n
    s1 = pow(k,-1,n)*(111 + r*d) % n
    s2 = pow(k,-1,n)*(222 + r*d) % n
    rec = from_reused_nonce(c, 111, r, s1, 222, r, s2)
    assert rec == d and mul(c, rec, c.G) == Q

def test_distinct_nonce_not_recoverable_by_reuse():
    # r1 != r2 (nonce khác) → phương pháp reuse không áp dụng
    assert from_reused_nonce(c, 111, r1, s1, 222, r2, s2) is None
```

- [ ] **Step 2: Run, verify FAIL. Step 3: Implement `from_reused_nonce`. Step 4: PASS. Step 5: Commit** — `feat(lab): baseline C — nonce-reuse key recovery (L07-C)`.

---

### Task 3: Track E generator (D3 + secure control)

**Files:**
- Create: `lab/track_e/generator/__init__.py`, `lab/track_e/generator/target.py`
- Test: `lab/tests/test_track_e_generator.py`

**Interfaces:**
- Consumes: Task 1 (`biased_signatures`); `lab.common.adapter.AdapterInfo`; `lab.common.curves.load_d1`.
- Produces:
  - `target.EcdsaNonceTarget(profile: str)` — adapter. `profile ∈ {"biased","secure"}`. `prepare` ghi `private_key`, `key_fingerprint`, `public_key.json` vào truth (khóa + nonce + seed chỉ ở truth). `execute` ghi `observations.jsonl`: một dòng `{"type":"public_key",...}` và `count` dòng `{"type":"signature","h","r","s"}` (chuỗi thập phân); `collect` trả `{"leak_model","zero_msb_bits","bound_bits","count"}`. profile `secure` dùng nonce đủ entropy (không bias).

- [ ] **Step 1: Write failing tests**

```python
def test_biased_profile_signatures_and_constraints(tmp_path):
    t = EcdsaNonceTarget("biased")
    t.prepare({"curve":"toy32","sample_count":15,"params":{"zero_msb_bits":8},"seed":1}, truth)
    t.execute(run_dir)
    obs = [json.loads(l) for l in (run_dir/"observations.jsonl").read_text().splitlines()]
    assert sum(o["type"]=="signature" for o in obs) == 15
    assert t.collect()["leak_model"] == "msb_zero"

def test_truth_holds_key_public_has_no_nonce_or_key(tmp_path):
    # observations/config không chứa d, k, seed
    pub = (run_dir/"observations.jsonl").read_text()
    assert str(truth_d) not in pub
    assert "private_key" in [p.name for p in truth.iterdir()]

def test_secure_profile_marks_no_exploitable_bias():
    assert EcdsaNonceTarget("secure").collect_after_prepare(...)["zero_msb_bits"] == 0
```

- [ ] **Step 2–5:** FAIL → implement `EcdsaNonceTarget` (biased dùng `biased_signatures`; secure dùng nonce full-range) → PASS → Commit `feat(lab): Track E generator (D3 biased + secure control)`.

---

### Task 4: Track E solver (lattice subprocess)

**Files:**
- Create: `lab/track_e/solver/__init__.py`, `lab/track_e/solver/solve_e.py`
- Test: `lab/tests/test_track_e_solver.py`

**Interfaces:**
- Consumes: Task 1 (`recover_msb`); `lab.common.runner.run_experiment`; Task 3 target; `lab.evaluator.key_recovery.evaluate_key_recovery` (curve secp256k1/toy đã có trong registry qua `load_d1`).
- Produces:
  - `solve_e` (`python -m lab.track_e.solver.solve_e --input <run_dir> --out candidate.json`): đọc `observations.jsonl` (public key + signatures) và `config.json` (curve, `params.zero_msb_bits`, `params.block_size`), gọi `recover_msb`, ghi `{"d": str|null, "metrics":{"lattice_dim","candidates"}, "detail":{"block_size","bound_bits"}}`.

- [ ] **Step 1: Write failing tests**

```python
def test_solver_recovers_biased_via_runner(tmp_path):
    cfg = RunConfig("E","biased","synthetic","toy32",1,15,60.0,"lab.track_e.solver.solve_e",
                    {"zero_msb_bits":8})
    res = run_experiment(cfg, EcdsaNonceTarget("biased"), evaluate_key_recovery,
                         runs_root=..., truth_root=...)
    ev = json.loads((res.run_dir/"evaluation.json").read_text())
    assert ev["outcome"] == "recovered" and ev["verified"] is True
    assert json.loads((res.run_dir/"metrics.json").read_text())["solver"]["lattice_dim"] == 17

def test_solver_not_recovered_on_secure_control(tmp_path):
    cfg = RunConfig("E","secure","synthetic","toy32",1,15,30.0,"lab.track_e.solver.solve_e",
                    {"zero_msb_bits":0})
    res = run_experiment(cfg, EcdsaNonceTarget("secure"), evaluate_key_recovery, ...)
    assert json.loads((res.run_dir/"evaluation.json").read_text())["outcome"] in {"not_recovered","inconclusive"}
```

- [ ] **Step 2–5:** FAIL → implement `solve_e` (reads sigs, builds lattice via `recover_msb`, reports `lattice_dim`/`candidates` — both in SOLVER_METRIC_KEYS) → PASS → Commit `feat(lab): Track E HNP solver (lattice subprocess)`.

---

### Task 5: Track E evaluator (holdout cross-check)

**Files:**
- Create: `lab/track_e/evaluator/__init__.py`, `lab/track_e/evaluator/hnp_eval.py`
- Test: `lab/tests/test_track_e_evaluator.py`

**Interfaces:**
- Consumes: `lab.evaluator.types.Evaluation`; `lab.common.secp256k1` / `lab.common.ec`; truth `public_key.json` + `key_fingerprint`.
- Produces:
  - `hnp_eval.evaluate_hnp(public_dir, truth_dir, cfg) -> Evaluation` — xác minh `dG==Q` (Q từ truth), khớp fingerprint, **và** ký một message holdout cố định bằng candidate `d` rồi verify bằng `Q` (chứng minh là khóa thật, không chỉ khớp training). Candidate sai → `not_recovered`; thiếu/không hợp lệ → `inconclusive`.

- [ ] **Step 1: Write failing tests**

```python
def test_evaluator_confirms_recovered_key(tmp_path):
    # candidate d đúng → recovered và holdout ký verify được
    ev = evaluate_hnp(public_dir, truth_dir, cfg)
    assert ev.outcome == "recovered" and ev.verified

def test_evaluator_rejects_wrong_candidate(tmp_path):
    # candidate d sai (dù khớp vài chữ ký training) → not_recovered
    assert evaluate_hnp(public_dir_with_wrong_d, truth_dir, cfg).outcome == "not_recovered"
```

- [ ] **Step 2–5:** FAIL → implement `evaluate_hnp` → PASS → Commit `feat(lab): Track E evaluator với kiểm holdout`.

Lưu ý: dùng `evaluate_hnp` trong các run của Task 6/7 thay cho `evaluate_key_recovery` (holdout là yêu cầu E04).

---

### Task 6: Sweep E05 (grid + CI, giữ cả thất bại)

**Files:**
- Create: `lab/track_e/experiments/__init__.py`, `lab/track_e/experiments/run_e.py`
- Test: `lab/tests/test_track_e_experiments.py`

**Interfaces:**
- Consumes: Task 1 (`biased_signatures`, `recover_msb`), Task 1 (`wilson_interval`).
- Produces:
  - `run_e.GRID` — cấu hình chốt trước (list các `{"curve","zero_msb_bits","count"}`), gồm ít nhất một cấu hình **dễ** (recover) và một **khó/thất bại** (ít chữ ký → không recover).
  - `run_e.sweep(seeds: list[int]) -> list[dict]` — mỗi điểm grid chạy mọi seed, trả `{"config":..., "trials","successes","success_rate","ci_low","ci_high","failures_kept": True}`. Giữ mọi trial (kể cả không recover). Ghi `runs/track-e/<ts>/sweep.json`.

- [ ] **Step 1: Write failing tests**

```python
def test_sweep_reports_rate_and_ci_including_failures():
    rows = sweep(seeds=[1,2,3,4,5])
    assert any(r["success_rate"] == 1.0 for r in rows)      # cấu hình dễ
    assert any(r["success_rate"] < 1.0 for r in rows)       # cấu hình khó giữ lại
    for r in rows:
        assert r["ci_low"] <= r["success_rate"] <= r["ci_high"]
        assert r["trials"] == 5
```

- [ ] **Step 2–5:** FAIL → implement `GRID` + `sweep` (toy32/toy28 để nhanh; cấu hình khó = count quá nhỏ) → PASS → Commit `feat(lab): Track E sweep E05 (success rate + Wilson CI)`.

---

### Task 7: Fixed signer E06 (nonce tất định)

**Files:**
- Create: `lab/track_e/experiments/fixed/__init__.py`, `lab/track_e/experiments/fixed/run_fixed.py`
- Test: `lab/tests/test_track_e_fixed.py`

**Interfaces:**
- Consumes: Task 1, Task 5.
- Produces:
  - `run_fixed.deterministic_signatures(c, count, seed) -> (d, Q, sigs)` — nonce RFC6979-style (HMAC-SHA256 tất định từ `d` + message, **không** bias).
  - `run_fixed.retest(count, zero_msb_bits, budget) -> dict` — chạy solver HNP trên corpus tất định; trả `{"outcome","note": "no_recovery_in_budget", "old_key_still_exposed": True}`.

- [ ] **Step 1: Write failing tests**

```python
def test_deterministic_signatures_have_no_msb_bias():
    d, Q, sigs = deterministic_signatures(load_d1()["toy32"], 30, seed=1)
    # nonce trải đều toàn dải: solver MSB không recover trong budget
    out = retest(count=30, zero_msb_bits=8, budget=10.0)
    assert out["outcome"] in {"not_recovered","inconclusive"}

def test_fix_does_not_rescue_already_leaked_key():
    out = retest(count=30, zero_msb_bits=8, budget=10.0)
    assert out["old_key_still_exposed"] is True   # vá nonce chỉ chặn rò mới
```

- [ ] **Step 2–5:** FAIL → implement → PASS → Commit `feat(lab): Track E E06 fixed signer (nonce tất định) + re-test`.

---

### Task 8: E07 — tác động swap (crypto-level; on-chain để M4)

**Files:**
- Create: `tests/integration/lab-signer-swap/__init__.py`, `tests/integration/lab-signer-swap/test_recovered_key_signs_order.py`
- Test: chính file test là deliverable.

**Interfaces:**
- Consumes: Task 1 (recover secp256k1 — chạy thật, marker `slow`), `lab.common.eip712.swap_order_digest`, `eth_account.Account`.
- Produces: bằng chứng rằng khóa secp256k1 **recovered** ký được order holdout hợp lệ, recover về đúng address của khóa.

- [ ] **Step 1: Write failing test** (`@pytest.mark.slow` vì recover secp256k1)

```python
@pytest.mark.slow
def test_recovered_secp256k1_key_signs_holdout_order():
    c = load_d1()["secp256k1"]
    d, Q, sigs = biased_signatures(c, count=60, zero_msb_bits=8, seed=2026)
    found, _ = recover_msb(c, Q, sigs, zero_msb_bits=8)
    assert found == d
    acct = Account.from_key(found.to_bytes(32,"big"))
    digest = swap_order_digest(DOMAIN, HOLDOUT_ORDER_with_recipient=acct.address_other)
    signed = Account._sign_hash(digest, found)  # hoặc eth_account tương ứng
    assert Account._recover_hash(digest, signature=signed.signature) == acct.address
    # Nhãn: thực thi on-chain + balances là M4 (U07) — ghi integration-incomplete.
```

- [ ] **Step 2–5:** FAIL → implement (ký digest EIP-712 bằng khóa recovered, recover về address) → PASS → Commit `test(integration): E07 — recovered secp256k1 key ký order holdout (on-chain để M4)`.

Ruling (ledger khi thực thi): E07 phụ thuộc U07 (DApp, M4 chưa làm). Minh họa ở mức crypto (khóa recovered → chữ ký order hợp lệ, recover đúng address); phần thực thi Router + balances đánh nhãn "integration-incomplete", hoàn tất ở M4. Đúng cho phép của spec ("Receipt gắn run E **hoặc** nhãn chưa hoàn thành tích hợp").

---

### Task 9: Docs track-e.md (E01) + ADR 0009

**Files:**
- Create: `docs/experiments/track-e.md`, `docs/adr/0009-track-e-hnp.md`
- Test: không (doc); nội dung đối chiếu 03 §7 Track E.

- [ ] **Step 1:** Viết `track-e.md`:
  - §E01 protocol: 5 leak model (known MSB, known LSB, bounded, bias, reuse), chọn **msb_zero** làm model đầu; hash truncation (`e >> (256−bitlen(n))`); scalar encoding; tách **PuTTY P-521** (Track E CVE historical) khỏi **app secp256k1**; config schema E.
  - §E05 kết quả: bảng success rate × (count, bias) với CI 95%, kể cả cấu hình thất bại; lattice dim/scaling/embedding; phiên bản fpylll.
  - §E06: fixed signer tất định → không recover trong budget; ghi rõ **không** cứu khóa đã lộ.
  - §E07: khóa recovered ký order; on-chain để M4.
- [ ] **Step 2:** Viết ADR 0009 (chọn Kannan embedding / BV-HGS; msb_zero trước; holdout bắt buộc; vá nonce chỉ chặn rò mới; E07 crypto-level ở M6).
- [ ] **Step 3: Commit** — `docs(lab): track-e.md (E01/E05/E06) + ADR 0009`.

---

### Task 10: Makefile test-m6, gate Q4 (cập nhật), tick 02

**Files:**
- Modify: `Makefile` (thêm `test-m6`)
- Modify: `docs/experiments/Q4-tracks-d-g.md` → đổi tên/ bổ sung thành Q4 cho D/E/G, hoặc tạo `Q4-track-e.md`
- Modify: `../../../proposal/docs/ke_hoach_chi_tiet/02_DANH_SACH_CONG_VIEC.md` (tick E01–E07, L07-C)

- [ ] **Step 1:** Thêm target `test-m6` chạy `uv run pytest -q lab/tests/test_hnp_core.py lab/tests/test_stats.py lab/tests/test_baseline_c.py lab/tests/test_track_e_*.py` (nhanh, loại slow).
- [ ] **Step 2:** `make test-m6` → PASS; `make test` → rc=0.
- [ ] **Step 3:** `make test-slow` chạy E07 + HNP secp256k1 → PASS (ghi thời gian).
- [ ] **Step 4:** Viết gate `Q4-track-e.md` (đối chiếu §7 Track E 1–7; Q4 vẫn CONDITIONAL vì F ở M7); tick E01–E07, L07-C trong 02.
- [ ] **Step 5: Commit** — `chore(lab): make test-m6, gate Q4 (Track E), tick 02`.

---

## Self-review

- **Spec coverage:** E01→Task 9; E02→Task 3; E03→Task 1+4; E04→Task 5; E05→Task 6; E06→Task 7; E07→Task 8; L07-C→Task 2. Q4 (một phần)→Task 10. Đủ.
- **Interface nhất quán:** `biased_signatures`/`recover_msb` (Task 1) dùng ở 3,4,6,7,8; `EcdsaNonceTarget` (Task 3) dùng ở 4; `evaluate_hnp` (Task 5) thay `evaluate_key_recovery` ở 6/7; `wilson_interval` (Task 1) ở 6; `from_reused_nonce` (Task 2) độc lập. Solver report `lattice_dim`/`candidates` nằm trong `SOLVER_METRIC_KEYS` (đã có). RunConfig/run_experiment dùng đúng chữ ký M1.
- **Review Focus:** nonce/seed rò→Task 3; holdout→Task 5; secure control→Task 4; vá nonce≠cứu khóa→Task 7; sweep giữ fail→Task 6; E07 đúng curve→Task 8. Đủ.
- **Proportion:** plan mô tả quyết định (leak model, embedding, holdout, CI thuần Python, phạm vi E07) + tên test/assertion; không chép thân hàm lattice (nâng từ spike). Hợp lý.
