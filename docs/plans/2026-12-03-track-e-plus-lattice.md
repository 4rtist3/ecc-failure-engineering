# Track E+ — Lattice attacks (kiểu CTF) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mở rộng Track E từ một model `msb_zero` sang bộ tấn công lattice/HNP chuẩn CTF: **recentering** (giảm một nửa yêu cầu bias → khôi phục P-521 thật), **MSB-known / LSB-known / known-window** (giá trị bất kỳ, không chỉ "=0"), và **linear nonce relation** (closed-form, đánh nhãn rõ là đại số). Đưa vào sweep E05 (CI 95%), corpus `ctf-style` (D8), và chạy lại PuTTY P-521 bằng recentering để có bằng chứng khôi phục khóa P-521 thật.

**Architecture:** Một solver HNP tổng quát có recentering (`lattice.py`), dùng lại cho mọi leak model qua các hàm transform sinh `(t_i, a_i, B)` từ chữ ký (`leak_models.py`). `recover_msb` cũ delegate sang solver mới (giữ test M6 xanh). Linear-relation tách riêng (`linear_nonce.py`, closed-form). Mọi thứ Python thuần + fpylll, chữ ký sinh plain-Python nên bias đúng như khai báo; evaluator độc lập xác minh `dG == Q`.

**Tech Stack:** Python 3.12 (uv, `lab`), fpylll (LLL/BKZ), hashlib. Không numpy/scipy.

**Spec:** Mở rộng `docs/plans/2026-12-02-m6-track-e-hnp-baseline-c.md` (Track E HNP) và `docs/adr/0009-track-e-hnp.md`. Mục tiêu học thuật: phủ các lớp lỗi nonce ECDSA giải được bằng lattice thường gặp trong CTF. Spike đã xác nhận: recentered LLL khôi phục P-521 (9-bit bias, 70 sig) trong ~1.5s.

## Global Constraints

- **Trung thực:** chữ ký là **synthetic** (ta tự tạo bias) — không phải binary thật. Linear-relation là **closed-form đại số**, KHÔNG gọi là lattice. Mọi khôi phục phải qua evaluator độc lập `dG == Q`; không tin giá trị do caller khẳng định.
- **Không regress M6:** `recover_msb(c, Q, sigs, zero_msb_bits)` giữ nguyên chữ ký + hành vi (delegate sang solver mới); test M6 phải xanh.
- **PuTTY vẫn `partially_reproduced`:** chữ ký synthetic/class-level → guard M8 chặn ở partially; recentering chỉ **nâng chất lượng bằng chứng** (khôi phục P-521 thật), không đổi trạng thái.
- **Sweep giữ mọi trial** kể cả thất bại/too-few; CI 95% Wilson; cấu hình chốt trước.
- fpylll có thể không hội tụ ở bias biên → solver có BKZ fallback + verify `dG==Q`; thất bại trả `None`, không đoán.

## Review Focus

- **Recovery sai nhưng báo thành công:** solver trả d không thoả `dG==Q` → mọi solver phải verify trên đường cong trước khi trả (Task 1 test: d sai → None).
- **Transform LSB/MSB sai modulo:** nhầm inverse `2^w` hoặc offset → khôi phục sai; Task 2 test mỗi model khôi phục đúng trên toy **và** một curve thật (secp256k1).
- **Regress msb_zero/M6:** solver mới phá `recover_msb` cũ → Task 1 chạy lại test M6 (`test_hnp_*`) xanh.
- **Linear-relation nhận nhầm là lattice / sai khi A,C sai:** Task 3 test nhãn "algebraic" và trả None/sai khi quan hệ sai.
- **Bias biên không recentering vẫn kẹt:** Task 1 test một case mà LLL-không-recenter trước đây fail nay recentered pass (P-521 marked slow).

---

### Task 1: Solver HNP tổng quát + recentering

**Files:**
- Create: `lab/track_e/lattice.py`
- Modify: `lab/track_e/hnp.py` (recover_msb delegate; cập nhật LEAK_MODELS)
- Test: `lab/tests/test_lattice.py`

**Interfaces:**
- Produces: `recover_hnp(c: Curve, Q: Point, t: list[int], a: list[int], B: int, recenter: bool = True, block_size: int = 20) -> tuple[int|None, dict]` — xây lattice (recentered: tâm `B/2`, bound `B/2`), LLL rồi BKZ fallback, scan, **verify `mul(c,d,c.G)==Q`** mới trả d; meta gồm `recentered`, `lattice_dim`, `reductions`. `hnp_from_msb(c, sigs, zero_msb_bits) -> (t, a, B)`.
- Consumes: `lab.common.ec.mul`.
- `hnp.recover_msb` gọi `recover_hnp(c, Q, *hnp_from_msb(c, sigs, bits))` (giữ chữ ký cũ).

- [ ] **Step 1: Viết test** `test_recover_msb_still_works` (toy32, 8-bit, 6 sig → đúng d); `test_recenter_recovers_marginal` (P-521 9-bit, 70 sig, seed cố định → đúng d; marker `slow`); `test_too_few_returns_none` (4 sig → None); `test_wrong_candidate_rejected` (ép a sai → verify chặn, None).
- [ ] **Step 2: Chạy** `uv run pytest lab/tests/test_lattice.py -q` — FAIL.
- [ ] **Step 3: Implement** `lattice.py`; sửa `hnp.recover_msb` delegate; cập nhật `LEAK_MODELS` (đánh dấu msb/lsb/window = solved).
- [ ] **Step 4: Chạy** test_lattice + `uv run pytest lab/tests/ -k "hnp or track_e" -q` (M6 không regress) — PASS.
- [ ] **Step 5: Commit** `feat(lab): general recentered HNP solver (Track E+)`.

### Task 2: Leak models MSB-known / LSB-known / known-window

**Files:**
- Create: `lab/track_e/leak_models.py`
- Test: `lab/tests/test_leak_models.py`

**Interfaces:**
- Produces (signers trả `(d, Q, sigs, meta)` với meta chứa tham số leak đã biết; **không** lộ k):
  - `sign_msb_known(c, count, known_bits, seed)` — top `known_bits` của nonce = giá trị ngẫu-nhiên-nhưng-ghi-lại per-sig.
  - `sign_lsb_known(c, count, known_bits, seed)` — low `known_bits` của nonce = giá trị ghi lại per-sig.
  - `sign_window(c, count, high_bits, low_bits, seed)` — biết cả cao lẫn thấp.
- Transforms → `(t, a, B)` cho `recover_hnp`:
  - `hnp_from_msb_known(c, sigs, known_vals, known_bits)` (offset `c_i = V_i·2^(bitlen(n)-known_bits)`; `a_i -= c_i`).
  - `hnp_from_lsb_known(c, sigs, known_vals, known_bits)` (`inv=pow(2^w,-1,n)`; `t_i*=inv`, `a_i=(a_i-u_i)*inv`).
  - `hnp_from_window(...)`.
- Solvers tiện: `recover_msb_known(c,Q,sigs,known_vals,known_bits)` v.v. gọi transform + `recover_hnp`.

- [ ] **Step 1: Viết test** cho mỗi model: `test_msb_known_recovers` (toy32 + secp256k1), `test_lsb_known_recovers`, `test_window_recovers`; `test_lsb_wrong_known_fails` (đưa known sai → None). Dùng số bit/sig đủ (vd secp256k1 lsb 248-bit known → ~ như 8-bit bias).
- [ ] **Step 2: Chạy** — FAIL.
- [ ] **Step 3: Implement** `leak_models.py`.
- [ ] **Step 4: Chạy** — PASS.
- [ ] **Step 5: Commit** `feat(lab): MSB/LSB/window known-bits leak models (Track E+)`.

### Task 3: Linear nonce relation (closed-form, nhãn algebraic)

**Files:**
- Create: `lab/track_e/linear_nonce.py`
- Test: `lab/tests/test_linear_nonce.py`

**Interfaces:**
- Produces: `sign_linear(c, A, C, seed) -> (d, Q, [sig0, sig1], meta)` — nonce `k1 = (A·k0 + C) mod n` (vd LCG tham số đã biết); `recover_linear(c, Q, sig0, sig1, A, C) -> (d|None, meta)` — **đại số**: `d = (A·a0 + C − a1)·inv(t1 − A·t0) mod n`, verify `dG==Q`. meta ghi `method="algebraic (not lattice)"`.
- Consumes: `lab.common.ecdsa` hoặc `hnp` để tính `a_i,t_i`.

- [ ] **Step 1: Viết test** `test_linear_recovers` (secp256k1, A,C ngẫu nhiên đã biết → đúng d); `test_linear_wrong_params_fail` (A sai → verify chặn → None); `test_meta_marks_algebraic`.
- [ ] **Step 2: Chạy** — FAIL.
- [ ] **Step 3: Implement** `linear_nonce.py`.
- [ ] **Step 4: Chạy** — PASS.
- [ ] **Step 5: Commit** `feat(lab): linear nonce-relation recovery (algebraic, Track E+)`.

### Task 4: Sweep E05 mở rộng + corpus D8 ctf-style + PuTTY P-521 recentered

**Files:**
- Modify: `lab/track_e/experiments/run_e.py` (thêm model mới + một curve thật vào GRID)
- Modify: `lab/cve/reproductions/putty_p521.py` (dùng recover_hnp recentered → khôi phục P-521 thật)
- Modify: `lab/corpus/registry.py`, `packages/schemas/corpus/corpus-registry.schema.json` (cho phép `^D[1-8]$`, thêm D8 ctf-style)
- Create: `lab/track_e/ctf_corpus.py` (sinh `data/public-corpus/D8/` các instance challenge: msb/lsb/window/linear với lời giải kỳ vọng)
- Test: `lab/tests/test_eplus_integration.py`; cập nhật `lab/tests/test_corpus_registry.py` (D1–D8)

**Interfaces:**
- Produces: `ctf_corpus.build(out_dir) -> list[Path]` (mỗi file: model, params công khai, public key, KHÔNG chứa d); GRID sweep thêm `{model, curve, params, count}` cho msb_known/lsb_known trên toy + secp256k1; `putty_p521.attempt` mới: sinh P-521 9-bit bias → `recover_hnp` recentered → `p521_full_recovery: recovered=True`, giữ tier class_synthetic (status partially).
- Consumes: Task 1–3.

- [ ] **Step 1: Viết test** `test_sweep_includes_new_models` (sweep trả hàng cho msb_known/lsb_known, có CI); `test_putty_recovers_p521_recentered` (attempt trả `observed.p521_recovered==True`, status vẫn partially, marker slow); `test_registry_has_d8_ctf_style` (D1–D8, D8 label ctf-style); `test_ctf_corpus_has_no_secret` (file instance không chứa d).
- [ ] **Step 2: Chạy** — FAIL.
- [ ] **Step 3: Implement** mở rộng sweep, `ctf_corpus.py`, cập nhật registry+schema (D8), cập nhật putty_p521; regenerate `data/public-corpus/D7/CVE-2024-31497.json` + `registry.json` + D8.
- [ ] **Step 4: Chạy** test + regenerate; verify dossier PuTTY `status==partially_reproduced` với evidence P-521 recovered.
- [ ] **Step 5: Commit** `feat(lab): E05 sweep + D8 ctf corpus + PuTTY P-521 recentered recovery (Track E+)`.

### Task 5: Docs + Makefile + requirements

**Files:**
- Create: `docs/adr/0012-track-e-plus-lattice.md`, `docs/experiments/track-e-plus.md`
- Modify: `docs/experiments/Q4-track-e.md` (bổ sung model mới), `docs/requirements/requirements-map.md` (ghi mở rộng Track E), `Makefile` (+`test-eplus`), `lab/track_e/hnp.py` LEAK_MODELS
- Test: `make test-eplus` rồi `make test`.

**Interfaces:**
- Produces: `test-eplus` chạy `uv run pytest lab/tests/test_lattice.py lab/tests/test_leak_models.py lab/tests/test_linear_nonce.py lab/tests/test_eplus_integration.py -q`.

- [ ] **Step 1:** `track-e-plus.md` — bảng: model | kỹ thuật | curve | số sig/bias tối thiểu | kết quả (từ sweep thật). Ghi rõ linear = đại số; PuTTY P-521 nay khôi phục thật nhưng vẫn class-level/partially.
- [ ] **Step 2:** `ADR 0012` — quyết định: recentering làm mặc định; leak models tổng quát qua một solver; linear tách đại số; corpus D8 ctf-style; không đổi trạng thái PuTTY (trung thực).
- [ ] **Step 3:** cập nhật Q4-track-e, requirements-map, Makefile `test-eplus`.
- [ ] **Step 4: Chạy** `make test-eplus` rồi `make test` — rc=0.
- [ ] **Step 5: Commit** `docs(track-e+): ADR 0012, experiment doc, Q4, test-eplus`.
