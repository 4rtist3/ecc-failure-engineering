# M7 — Track F (timing side-channel) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Dựng khung đo timing side-channel đầy đủ phương pháp (host chuẩn hóa, native probe, positive/negative controls, thống kê effect/CI, leak translator nối HNP, re-test fixed), chạy trên **control synthetic**, báo hai mức độc lập (leakage detection và key recovery), và **đánh nhãn trung thực rằng chưa đo CVE thực** vì host không đạt (Apple M1 arm64, không phải Linux x86_64). Đạt một phần gate Q4.

**Architecture:** Native probe bằng C (`clang`, `mach_absolute_time`), đo một vùng thao tác xác định với hai biến thể target: **vulnerable** (rẽ nhánh phụ thuộc bit bí mật → chênh thời gian ~µs) và **constant-time** (cùng khối lượng). Collector Python biên dịch + chạy probe, parse D6 traces. Phân tích thống kê thuần Python (effect size, bootstrap CI, Mann–Whitney U, FP/FN trên holdout) — không numpy/scipy. Translator kiểm **đại lượng rò thực sự là MSB của nonce k** trước khi map sang model `msb_zero` và nối HNP solver của M6 (`lab.track_e`); nếu không hợp lệ thì dừng ở detection. Tất cả nhãn synthetic; real-CVE measurement đánh dấu chưa hoàn thành (giới hạn host).

**Tech Stack:** C (clang -O2, `mach_absolute_time`); Python 3.12 (uv) + pytest; `lab.common` (stats, environment); nối `lab.track_e.hnp` (M6). SageMath/OpenSSL historical builds **không** dùng ở M7 (để M8).

**Spec:**
- [docs/plans/2026-12-01-roadmap-topic14.md](2026-12-01-roadmap-topic14.md) — M7 = F01–F07; host Linux x86_64 là điều kiện lý tưởng, M1 là phương án dự phòng có ghi giới hạn.
- [../../../proposal/docs/ke_hoach_chi_tiet/02_DANH_SACH_CONG_VIEC.md](../../../proposal/docs/ke_hoach_chi_tiet/02_DANH_SACH_CONG_VIEC.md) — §F (dòng 872–990).
- [../../../proposal/docs/ke_hoach_chi_tiet/03_KIEM_THU_VA_NGHIEM_THU.md](../../../proposal/docs/ke_hoach_chi_tiet/03_KIEM_THU_VA_NGHIEM_THU.md) — §7 Track F (1–7), Q4.

## Global Constraints

- **Host không đạt chuẩn CVE timing**: Apple M1 arm64 macOS, timer `mach_absolute_time` độ phân giải ~41.67 ns/tick (timebase 125/3). `environment.json` ghi rõ `host_suitable_for_cve_timing=false` và lý do; host khác = experiment khác.
- Không ghi tick thành cycles/ns khi chưa chuyển đổi (dùng timebase numer/denom); mọi số ns đã quy đổi.
- Positive control phải có tín hiệu **lớn hơn nhiều** độ phân giải timer (~µs) mới coi là đo được; delay/tín hiệu giả **không** được gọi là tái hiện CVE.
- Vùng đo không chứa HTTP/block/IO; log/export nằm **ngoài** vùng timed; output buffer, ghi sau khi đo.
- Báo **effect size + CI**, không thay bằng p-value; kết quả yếu/âm kèm **giới hạn độ nhạy**; không suy "hết leakage" từ p>0.05.
- Translator: kiểm đại lượng rò thực là k / k⁻¹ / biến khác; **không** mặc định inverse-leak là MSB của k; chỉ nối solver khi model hợp lệ trên holdout; nếu không, dừng ở detection, ghi "chưa key recovery".
- Báo **hai mức tách biệt**: leakage detection và key recovery. Synthetic và real measurement tách rõ; real-CVE đánh dấu chưa hoàn thành.
- Không loại trial xấu sau khi thấy kết quả mà không ghi; exclusion rules chốt trước và lưu. Ground truth (bit/nonce/khóa) chỉ ở truth, solver/analysis công khai không đọc.
- Evidence JSON/JSONL + manifest SHA-256; secret/truth không vào Git.

## Review Focus

- **Gọi tín hiệu giả là CVE.** Positive control nhãn synthetic, không tuyên bố tái hiện CVE thực → test ở Task 3 + doc Task 8.
- **Đo vùng có IO/log.** Vùng timed chỉ chứa thao tác target, không IO → test ở Task 2 (trace không đổi khi tắt buffering ngoài vùng; một trace ↔ một op).
- **p-value thay effect/CI.** Kết luận dựa effect+CI, p phụ → test ở Task 5 (null case p>0.05 vẫn báo giới hạn độ nhạy, không gọi "không rò").
- **Translator giả định inverse = MSB k.** Kiểm đại lượng rò trước khi map; leak sai model → gate từ chối → test ở Task 6.
- **Fixed build suy "hết leakage".** Constant-time → not_detected trong budget kèm giới hạn độ nhạy, không tuyên bố tuyệt đối → test ở Task 7.
- **Tick chưa quy đổi ns.** environment ghi timebase, mọi ns đã nhân numer/denom → test ở Task 1.

---

### Task 1: F01 — host chuẩn hóa + calibration

**Files:**
- Create: `lab/track_f/__init__.py`, `lab/track_f/environment.py`
- Test: `lab/tests/test_track_f_env.py`

**Interfaces:**
- Produces:
  - `environment.timer_info() -> dict` — `{"timer":"mach_absolute_time","timebase_numer","timebase_denom","resolution_ns"}` (resolution_ns = numer/denom, ~41.67 trên M1).
  - `environment.describe_timing_host() -> dict` — `{host: {os, machine, cpu}, compiler, timer:…, host_suitable_for_cve_timing: bool, reason}`. `host_suitable…` = False khi machine không phải x86_64 Linux.
  - `environment.write_environment(path)`.

- [ ] **Step 1: Write failing tests**

```python
def test_timer_info_converts_ticks_to_ns():
    t = timer_info()
    assert t["timer"] == "mach_absolute_time"
    assert abs(t["resolution_ns"] - t["timebase_numer"] / t["timebase_denom"]) < 1e-9
    assert t["resolution_ns"] > 1  # ticks đã quy đổi ns, không để thô

def test_host_marked_unsuitable_on_arm_mac():
    d = describe_timing_host()
    assert d["host_suitable_for_cve_timing"] is False
    assert "arm64" in d["host"]["machine"].lower() or "x86_64" not in d["host"]["machine"].lower()
    assert d["reason"]
```

- [ ] **Step 2–5:** FAIL → implement (đọc timebase qua ctypes gọi `mach_timebase_info`, hoặc chạy một C calibration nhỏ; host qua `platform`) → PASS → Commit `feat(lab): Track F F01 — host chuẩn hóa + timer calibration`.

---

### Task 2: F02 — native probe (C) + collector

**Files:**
- Create: `lab/track_f/probe/probe.c`, `lab/track_f/collector.py`
- Test: `lab/tests/test_track_f_collector.py`

**Interfaces:**
- Consumes: `clang`; Task 1.
- Produces:
  - `probe.c` (CLI): `probe <target:vuln|ct> <scale> <trials> <bits_hex>` — với mỗi bit trong `bits_hex`, đo `trials` lần thao tác target, in JSONL mỗi dòng `{"trace_id","bit","ns"}` (ns = min-estimate đã quy đổi). Vùng timed chỉ chứa target; không IO trong vùng; buffer rồi in sau.
  - `collector.compile_probe(src, out) -> Path` — biên dịch `clang -O2`.
  - `collector.collect(target, scale, trials, bits, truth_dir=None) -> list[dict]` — chạy probe, parse traces; `bits` (chuỗi 0/1) là nhãn class (synthetic). Metadata (timer_unit, target, scale, build) kèm theo.

- [ ] **Step 1: Write failing tests**

```python
def test_collector_compiles_and_runs_probe(tmp_path):
    rows = collect("vuln", scale=2000, trials=50, bits="0101")
    assert len(rows) == 4
    assert all("ns" in r and "bit" in r and r["ns"] > 0 for r in rows)

def test_one_trace_per_operation_and_timer_unit():
    rows = collect("vuln", scale=1000, trials=30, bits="01")
    assert {r["bit"] for r in rows} == {0, 1}
    # timer unit ns, không phải tick thô
    assert all(r["ns"] > 40 for r in rows)  # ít nhất ~1 tick
```

- [ ] **Step 2–5:** FAIL → implement probe.c (như prototype: vuln rẽ theo bit, min-estimate, timebase quy đổi) + collector (compile vào `runtime/`, chạy, parse) → PASS → Commit `feat(lab): Track F F02 — native probe C + collector`.

---

### Task 3: F03 — positive/negative controls + resolution check

**Files:**
- Create: `lab/track_f/controls.py`
- Test: `lab/tests/test_track_f_controls.py`

**Interfaces:**
- Consumes: Task 2.
- Produces:
  - `controls.run_controls(trials, scale) -> dict` — chạy target `vuln` (positive) và `ct` (negative) với bit 0 và 1; trả `{"positive":{"median0","median1","separation_ns"}, "negative":{...}, "resolution_ns", "sensitive": bool}`. `sensitive` = positive separation >> resolution.

- [ ] **Step 1: Write failing tests**

```python
def test_positive_control_shows_separation_above_resolution():
    r = run_controls(trials=100, scale=3000)
    assert r["positive"]["separation_ns"] > 10 * r["resolution_ns"]  # tín hiệu µs >> 42ns
    assert r["sensitive"] is True

def test_negative_control_has_no_meaningful_separation():
    r = run_controls(trials=100, scale=3000)
    assert r["negative"]["separation_ns"] < r["positive"]["separation_ns"] / 5
```

- [ ] **Step 2–5:** FAIL → implement → PASS → Commit `feat(lab): Track F F03 — controls + kiểm độ nhạy/resolution`.

---

### Task 4: F04 — thu dữ liệu (interleave, freeze, raw)

**Files:**
- Create: `lab/track_f/experiments/__init__.py`, `lab/track_f/experiments/collect_run.py`
- Test: `lab/tests/test_track_f_collect_run.py`

**Interfaces:**
- Consumes: Task 2, Task 1.
- Produces:
  - `collect_run.collect_dataset(target, n_per_class, scale, seed, truth_dir) -> dict` — sinh chuỗi bit ngẫu nhiên (từ CSPRNG, lưu truth), **đan xen** thứ tự đo hai class để giảm drift, giữ raw traces, đánh dấu trial lỗi (ns<=0). Ghi `collection_manifest` `{build, host, time, source, target, order:"interleaved", exclusions:[]}`.

- [ ] **Step 1: Write failing tests**

```python
def test_collection_manifest_has_provenance(tmp_path):
    out = collect_dataset("vuln", n_per_class=40, scale=2000, seed=1, truth_dir=tmp_path)
    m = out["collection_manifest"]
    assert all(k in m for k in ("build", "host", "time", "source", "order"))
    assert m["order"] == "interleaved"

def test_raw_traces_kept_and_errors_flagged(tmp_path):
    out = collect_dataset("vuln", n_per_class=40, scale=2000, seed=1, truth_dir=tmp_path)
    assert len(out["traces"]) == 80
    assert out["n_excluded"] == sum(1 for t in out["traces"] if t.get("error"))
```

- [ ] **Step 2–5:** FAIL → implement → PASS → Commit `feat(lab): Track F F04 — thu dữ liệu interleaved + manifest`.

---

### Task 5: F05 — phân tích thống kê leakage

**Files:**
- Modify: `lab/common/stats.py` (thêm `bootstrap_ci`, `mann_whitney_u`)
- Create: `lab/track_f/analysis.py`
- Test: `lab/tests/test_stats_f.py`, `lab/tests/test_track_f_analysis.py`

**Interfaces:**
- Produces:
  - `stats.bootstrap_ci(sample, stat, iters, seed) -> (lo, hi)` — CI 95% bằng bootstrap percentile.
  - `stats.mann_whitney_u(a, b) -> (u, p)` — kiểm nonparametric (xấp xỉ chuẩn cho p).
  - `analysis.analyze(traces) -> dict` — tách theo class, effect size (chênh median + chuẩn hóa theo MAD), bootstrap CI của chênh median, Mann–Whitney p, và `fp_fn(holdout)` phân loại trên tập độc lập. `detected: bool` dựa **effect + CI** (CI của chênh không chứa 0 và effect > ngưỡng), p phụ. Null case: ghi `sensitivity_limit_ns`.

- [ ] **Step 1: Write failing tests**

```python
def test_bootstrap_ci_brackets_mean():
    lo, hi = bootstrap_ci([10,11,9,10,12,8,10], stat="mean", iters=500, seed=1)
    assert lo < 10 < hi

def test_mann_whitney_separates_disjoint_samples():
    _, p = mann_whitney_u([1,2,3,4], [100,101,102,103])
    assert p < 0.05

def test_analysis_detects_positive_rejects_negative():
    pos = analyze(<traces vuln, 2 class tách>)
    assert pos["detected"] is True and pos["ci_median_diff"][0] > 0
    neg = analyze(<traces ct>)
    assert neg["detected"] is False and "sensitivity_limit_ns" in neg
```

- [ ] **Step 2–5:** FAIL → implement → PASS → Commit `feat(lab): Track F F05 — effect/CI/Mann–Whitney + FP/FN`.

---

### Task 6: F06 — leak translator + cổng nối HNP

**Files:**
- Create: `lab/track_f/translator.py`
- Test: `lab/tests/test_track_f_translator.py`

**Interfaces:**
- Consumes: Task 5; `lab.track_e.hnp` (M6: `biased_signatures`/`recover_msb`); `lab.common.curves`.
- Produces:
  - `translator.identify_leak(traces, truth) -> dict` — xác định đại lượng rò (ở M7: "nonce_msb" khi timing tách theo bit cao của k) và `validated: bool` (khớp truth trên holdout ≥ ngưỡng).
  - `translator.to_constraint_and_recover(c, leak, budget) -> dict` — chỉ khi `validated`: dựng biased signatures theo model `msb_zero`, chạy `recover_msb`, trả `{"key_recovery":"recovered"|"not_recovered"}`. Nếu leak không khớp k-MSB (ví dụ map sai sang inverse) → trả `{"gated": True, "stage":"detection_only"}`, **không** chạy solver.

- [ ] **Step 1: Write failing tests**

```python
def test_valid_msb_leak_gates_open_and_recovers():
    leak = identify_leak(<traces rò theo MSB của k>, truth)
    assert leak["validated"] and leak["quantity"] == "nonce_msb"
    out = to_constraint_and_recover(c, leak, budget=60)
    assert out["key_recovery"] == "recovered"

def test_mismatched_leak_is_gated_at_detection():
    leak = {"quantity": "inverse_k", "validated": False}
    out = to_constraint_and_recover(c, leak, budget=60)
    assert out["gated"] is True and out["stage"] == "detection_only"
```

- [ ] **Step 2–5:** FAIL → implement (validation bằng cách so dự đoán bit từ timing với truth trên holdout; chỉ map `nonce_msb` đã validated) → PASS → Commit `feat(lab): Track F F06 — translator + gate HNP (không giả định inverse=MSB)`.

---

### Task 7: F07 — re-test fixed + kết luận hai mức

**Files:**
- Create: `lab/track_f/experiments/fixed/__init__.py`, `lab/track_f/experiments/fixed/run_fixed.py`
- Test: `lab/tests/test_track_f_fixed.py`

**Interfaces:**
- Consumes: Task 3, Task 5.
- Produces:
  - `run_fixed.retest(trials, scale) -> dict` — chạy target constant-time cùng host/budget, phân tích; trả `{"leakage_detection":"not_detected", "key_recovery":"not_attempted", "sensitivity_limit_ns":…, "note":"p>0.05 không kết luận hết leakage"}`. Báo hai mức tách biệt; nhãn synthetic.

- [ ] **Step 1: Write failing tests**

```python
def test_fixed_build_not_detected_with_sensitivity_limit():
    out = retest(trials=100, scale=3000)
    assert out["leakage_detection"] == "not_detected"
    assert out["key_recovery"] == "not_attempted"
    assert out["sensitivity_limit_ns"] > 0

def test_reports_two_levels_separately():
    out = retest(trials=100, scale=3000)
    assert "leakage_detection" in out and "key_recovery" in out
```

- [ ] **Step 2–5:** FAIL → implement → PASS → Commit `feat(lab): Track F F07 — fixed re-test + kết luận hai mức`.

---

### Task 8: Docs track-f.md (F01–F07) + ADR 0010

**Files:**
- Create: `docs/experiments/track-f.md`, `docs/adr/0010-track-f-timing.md`
- Test: không (doc); đối chiếu 03 §7 Track F.

- [ ] **Step 1:** Viết `track-f.md`:
  - §F01: host (M1 arm64), timer `mach_absolute_time` 41.67 ns/tick, `host_suitable_for_cve_timing=false` + lý do; overhead/warmup.
  - §F02–F03: probe native, vuln vs constant-time; positive control tách ~µs >> 42ns, negative không tách; chứng minh độ nhạy.
  - §F04–F05: thu interleaved, effect size + CI (bootstrap) + Mann–Whitney, FP/FN; null case ghi giới hạn độ nhạy.
  - §F06: translator xác minh đại lượng rò (nonce_msb) rồi mới nối HNP (M6); leak sai model → dừng ở detection.
  - §F07: fixed constant-time → not_detected; **hai mức** detection vs recovery; **chưa đo CVE thực** (host) — ghi rõ phần đo thực chưa hoàn thành, corpus ngoài để M8.
- [ ] **Step 2:** ADR 0010 (timer mach_absolute_time + giới hạn M1; tín hiệu synthetic >> resolution; effect/CI trước p; translator gate; hai mức kết quả; real-CVE để khi có host Linux).
- [ ] **Step 3: Commit** — `docs(lab): track-f.md (F01–F07) + ADR 0010`.

---

### Task 9: Makefile test-m7, gate Q4 (Track F), tick 02

**Files:**
- Modify: `Makefile` (thêm `test-m7`)
- Create: `docs/experiments/Q4-track-f.md`
- Modify: `../../../proposal/docs/ke_hoach_chi_tiet/02_DANH_SACH_CONG_VIEC.md` (tick F01–F07)

- [ ] **Step 1:** `test-m7` = `uv run pytest -q lab/tests/test_track_f_*.py lab/tests/test_stats_f.py` (biên dịch probe trong test; marker slow nếu chậm).
- [ ] **Step 2:** `make test-m7` → PASS; `make test` → rc=0.
- [ ] **Step 3:** Viết `Q4-track-f.md` (đối chiếu §7 Track F 1–7; ghi rõ **đo thực chưa hoàn thành** vì host, phương pháp + controls + hai mức đạt trên synthetic; Q4 giờ đủ D/E/F/G ở mức phương pháp, phần đo thực F để host Linux); tick F01–F07 trong 02.
- [ ] **Step 4: Commit** — `chore(lab): make test-m7, gate Q4 (Track F), tick 02`.

---

## Self-review

- **Spec coverage:** F01→Task 1; F02→Task 2; F03→Task 3; F04→Task 4; F05→Task 5; F06→Task 6; F07→Task 7; Q4(một phần)→Task 9. Đủ.
- **Interface nhất quán:** `collect` (T2) dùng ở T3/T4; `analyze`/`bootstrap_ci`/`mann_whitney_u` (T5) ở T6/T7; `identify_leak`/`to_constraint_and_recover` (T6) nối `lab.track_e.hnp` (M6). environment (T1) ghi timer cho mọi run.
- **Review Focus:** tín hiệu giả≠CVE→T3/doc; IO ngoài vùng timed→T2; effect/CI>p→T5; translator kiểm đại lượng→T6; fixed≠"hết leakage"→T7; tick quy đổi ns→T1. Đủ.
- **Proportion:** plan mô tả quyết định (timer M1 + giới hạn, target vuln/ct, thống kê thuần Python, gate translator, hai mức, nhãn real-CVE chưa hoàn thành) + tên test/assertion; không chép thân probe (đã prototype). Hợp lý.
