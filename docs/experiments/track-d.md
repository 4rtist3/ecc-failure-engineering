# Track D — Invalid-curve / small-subgroup attack on an ECDH receiver

## D01 — Experiment protocol

**Scope families.** The lab separates four ECDH settings; D01–D05 exercise the first, D06 the second as a receiver model:

| Family | Role in M5 | Curve |
|---|---|---|
| toy | main experiment (recover a real scalar) | `toy-p256-shaped` — y²=x³+2x+54 over F₆₅₅₁₉, prime order 65357, cofactor 1 |
| P-256 | production receiver shape (structure mirrored by the toy) | secp256r1 — **run in D06** on a receiver model (`lab/track_d/p256_receiver.py`, artifact `runs/track-d/20261219T033549Z/p256_crt.json`); the full-size DLP is **not** solved, `d = null` in every run |
| SECT (binary) | noted for taxonomy only | — |
| historical | adapter, deferred to M8 | library-specific |

The toy curve is structurally a P-256-shaped short-Weierstrass curve (prime order, cofactor 1) but small enough that point counting and residue recovery run in-process; results are *not* extrapolated to P-256. See [docs/adr/0007-track-d-oracle-model.md](../adr/0007-track-d-oracle-model.md).

**Attacker capability (what the oracle actually gives).** The attacker may send an arbitrary point `P` to the receiver and observe one bit: whether a guessed shared secret is accepted. The API does **not** return `d·P`. Concretely the receiver computes `S = d·P` and the attacker, for a candidate residue `a`, learns only whether `a·P == S`. For a point of small prime order `r` on an invalid curve, iterating `a ∈ [0, r)` reveals `d mod r`. The EC addition law uses only the coefficient `a`, so a point that lies on a *different* curve `E_{a,b'}` is processed with the same formulas — this is the invalid-curve flaw.

**Observables vs debug.** The only observable in a real experiment is accept/reject (`oracle_transcript.jsonl`). The scalar, the shared point, and `d mod r` are never written to the public run directory; the receiver's key lives in `truth/` (0700) and is read only by the independent evaluator. Residue values that appear in `candidate.json` are the solver's *own* deductions from accept/reject, not oracle output.

**Key reuse / authorization.** The receiver reuses one static ECDH key across envelopes (a realistic JWE ECDH-ES receiver). Recovering it is a confidentiality break on the envelope layer; it is **not** the wallet's signing key and grants no authority to move funds (see D05).

## D02–D04 — Generator, target, solver

- **D4 corpus** ([data/public-corpus/D4/points.json](../../data/public-corpus/D4/points.json)): valid controls (on-curve, correct subgroup), infinity, out-of-range, off-curve (wrong curve, large order), and subgroup points (small prime order on the smooth invalid curves b∈{1,6}). Each fixture carries the classification a reference checker (`classify_point`) must reproduce, so an over-rejecting fixed target is detectable against the valid controls. **This file is a classification corpus, not the solver's input:** its fixtures carry `class` / `expected` / `validator_result` and deliberately no `order` field. The attack points of a run are written by `DTarget.execute()` into that run's own `points.json` as `{x, y, order}` (from `small_order_points(200)`), and the solver reads only that file — so a D4 fixture can never be mistaken for an oracle query.
- **Target** (`lab/track_d/target.py`): one static key `d` from the OS CSPRNG (not the run seed — EV04). The vulnerable oracle skips the on-curve check; the fixed oracle rejects any non-valid point *before* the scalar multiplication.
- **Solver** (`lab/track_d/solver/solve_d.py`): queries the oracle for each small-order point and records accepting residues; CRT combines only the primes with **exactly one** accepting residue, and reports a partial result (`d = null`) when coverage is insufficient. It never guesses a residue under ambiguity.
- **One order policy for every Track D solver** (`lab/track_d/solver/orders.py`, shared by the toy solver and the P-256 subprocess solver): exactly one accepting guess → the order is **pinned** (`d mod r` goes into the CRT); two or more → **ambiguous** (an x-only receiver cannot tell `+d` from `-d`, and the solver never guesses); none → **rejected** (the receiver validated the point and refused it). A repeated order is a hard `ValueError`, never a silent overwrite or skip, because two residues modulo the same `r` cannot be combined. When the oracle budget runs out mid-collection, the orders already finished are kept and the interrupted order is dropped whole.

The available small primes {3, 7, 11, 37, 53} multiply to 452991 > 65357, so CRT pins `d` uniquely in [0, n).

## D05 — Before / after (vulnerable vs fixed)

Same input, same budget, same 111 oracle queries (sum of the subgroup orders):

| Receiver | Oracle queries | Residues recovered | Outcome (evaluator) |
|---|---|---|---|
| vulnerable (no point validation) | 111 | 5 of 5 | **recovered** — evaluator confirms `d·G == Q` and the truth fingerprint |
| fixed (validates on-curve + subgroup before `d·P`) | 111 | 0 of 5 | **not_recovered** — every invalid point rejected (`rejected = {3, 7, 11, 37, 53}`, `ambiguous = ∅`), no residue leaks |

Reproduce: `uv run python -m lab.track_d.experiments.run_d` (writes `runs/track-d/<ts>/comparison.json`). The evaluator is independent — it reads `Q` from the target's record in `truth/`, verifies `d·G == Q`, and matches the key fingerprint; the solver's claim alone is never trusted.

**Regression / over-rejection control.** The fixed receiver still accepts the valid controls (honest ECDH path in `test_track_d_oracle.py::test_both_accept_honest_valid_path`), so the fix blocks the attack without breaking legitimate key agreement.

**Application impact.** A recovered static ECDH receiver key lets an attacker derive the ECDH-ES shared secret and **decrypt JWE order envelopes** addressed to that key — a confidentiality break on the submission channel. It does **not** reveal the user's wallet signing key, so it cannot forge an EIP-712 order or move funds; authorization is unaffected. This separation is asserted in `run_d.compare(...)["impact"]` (`breaks=confidentiality_envelope`, `not=wallet_authorization`).

**Historical adapter.** Library-specific invalid-curve cases (advisory versions) are recorded separately under Track H / M8; they are not merged into these synthetic results.

## D06 — Nhánh P-256: CRT trên receiver P-256 thật (mục 1.a.5)

> Bổ sung 18/12/2026 theo [ADR 0014](../adr/0014-track-d-real-p256-crt.md). Nhánh này **không** thay
> thế nhánh toy ở D01–D05: nó dùng chung hạ tầng oracle (broker giữ khoá, solver là subprocess bị tẩy
> môi trường, evaluator độc lập) nhưng chạy trên receiver **P-256 thật** (cùng trường `p` 256-bit,
> cùng `a = -3`).

**Receiver.** `lab/track_d/p256_receiver.py` mô phỏng `services/backend/src/envelope/{p256,decrypt}.ts`:
`p256Multiply` dùng công thức Jacobian chỉ với `a = -3` (không dùng `b`) nên mọi điểm `(x, y)` được
xử lý trên `E_{a,b'}` với `b' = y² − x³ − a·x`; `p256EcdhX` chỉ trả về toạ độ x và mã hoá điểm vô cực
thành 32 byte 0. `validate=True` tương ứng receiver nghiêm ngặt (gọi `isOnP256` trước khi nhân),
`validate=False` tương ứng `legacyOpen` (SEC-C01 tắt). Đây là mô hình do repo tự viết (số học affine
`lab/common/ec.py`), **không** phải thư viện sản xuất và **không** phải backend chạy thật.

**Điểm tấn công** (`lab/track_d/p256_small_order_points.json`, 19 điểm bậc nguyên tố, chỉ dữ liệu công khai):

| Nguồn | Bậc |
|---|---|
| cofactor clearing trên `E_{a,-b}` (quadratic twist của P-256, `#E = 2(p+1) − n`) | 3, 5, 13, 179 |
| cofactor clearing trên `E_{a,0}` (j = 1728, siêu kỳ dị vì `p ≡ 3 mod 4`, `#E = p + 1`) | 7 |
| điểm `(x, 0)` với `b' = −x³ − a·x`, `x ≠ 0` | 2 |
| đa thức chia `ψ_r(x0; a, Y − c) = 0` theo `Y = y²`, nghiệm trong F_p | 11, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61 |

Dò lại toàn bộ cache mất 1831.6 s trong container (đo 19/12/2026, log
`docs/report/verification/p256-cache-search-2026-12-19.txt`; bản dò lại khớp từng byte với cache đã commit); test chỉ đọc
cache, không dò lại. Cách "chọn ngẫu nhiên `(b', x, y)` rồi thử `r·P = O`" không khả thi: xác suất mỗi
phép thử là ≈ O(1)/p, không phải 1/r² (đo: 0 hit / 2000 phép thử với r = 3).

**Kết quả đo (19/12/2026, artifact `runs/track-d/20261219T033549Z/p256_crt.json`)** — cùng 19 điểm, cùng
680 truy vấn oracle (tổng các bậc):

| Receiver | Truy vấn | Residue ghim được | Bậc mơ hồ | Bậc bị từ chối | Modulus phủ | Bit phủ / 256 | `d` |
|---|---|---|---|---|---|---|---|
| `vulnerable_full_point` (so sánh cả điểm) | 680 | 19 / 19 | 0 | 0 | 20994620263333847806005330 | 84.118 | `null` |
| `vulnerable_x_only` (đúng hình dạng backend) | 680 | 1 / 19 | 18 | 0 | 2 | 1.0 | `null` |
| `fixed` (SEC-C01 bật) | 680 | 0 / 19 | 0 | 19 | 1 | 0 | `null` |

Bản tóm tắt đã biên tập của artifact này (số đếm, `d = null`, không residue) được commit ở `evidence/track-d/20261219T033549Z/p256_crt_summary.json`, và bảng ở mục 4.1.4 của báo cáo được sinh từ chính file đó; artifact nguyên bản giữ `d mod M` nên vẫn chỉ nằm trong `runs/` (bị `.gitignore`).

Cả ba run đều `status = completed`, `outcome = not_recovered` (evaluator độc lập đọc `Q` từ `truth/`).
Bản vá chặn hoàn toàn: 680 truy vấn, 0 residue, và không phép nhân vô hướng nào chạy cho điểm invalid
(`scalar_ops = 0`), trong khi đường đi ECDH trung thực vẫn chạy.

**Kiểm chứng residue.** Với khoá thật của từng run (đọc từ `runtime/truth/<run_id>/private_key`):
`vulnerable_full_point` cho đúng `d mod r` ở cả 19 bậc và `d mod M` khớp CRT; `vulnerable_x_only` cho
đúng `{d mod r, −d mod r}` ở mọi bậc — bậc 2 không mơ hồ vì `−d ≡ d (mod 2)`, còn 18 bậc lẻ đều mơ hồ
nên solver **không đoán** (chỉ ghim được 1 bit). Ở run này khoá `d` của `vulnerable_x_only` **chẵn**
(residue ghim được ở bậc 2 là `0`) và không chia hết bậc lẻ nào trong 18 bậc còn lại; nếu `d ≡ 0 (mod r)`
với `r` lẻ thì `±d` trùng nhau và bậc đó cũng trở thành residue ghim được. Khoá của
`vulnerable_full_point` chẵn và chia hết cho 2, 3, 5 — điều đó không đổi kết luận vì so sánh cả điểm
không bao giờ mơ hồ.

**Phạm vi trung thực.** Tích 19 bậc nhỏ là `M ≈ 2^84.118` ≪ `n ≈ 2^256`: biết `d mod M`, còn lại
≈ 2^171.882 ứng viên trong `[0, n)`. Khôi phục đầy đủ `d` đòi hỏi modulus ≥ n, tức phải có điểm bậc lớn
hơn rất nhiều so với những gì tìm được. Vì vậy `d = null` ở mọi run và đây **không** phải bằng chứng
phá được P-256; kết quả chỉ chứng minh lỗi invalid-curve rò từng residue trên **mô hình receiver P-256 do repo tự
viết** (`lab/track_d/p256_receiver.py`, không phải backend sản phẩm hay thư viện sản xuất) và
bản vá chặn hoàn toàn.

**Tái lập.** `sudo -n docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab python -m
lab.track_d.experiments.run_d_p256` (ghi `runs/track-d/<ts>/p256_crt.json`); kiểm thử:
`… ecclab/lab pytest -q -p no:cacheprovider lab/tests/test_track_d_p256.py` (20 test).

## D07 — Sweep Q: tỉ lệ thành công theo ngân sách truy vấn (REQ-25)

Câu hỏi: một cuộc tấn công invalid-curve cần bao nhiêu truy vấn oracle thì thành công?

**Thiết kế (chốt trước khi chạy).** `lab/track_d/experiments/run_d.py` định nghĩa
`Q_GRID = [20, 40, 60, 80, 100, 111, 140, 200]` — lưới bao quanh con số 111 (tổng các bậc nhóm con
3 + 7 + 11 + 37 + 53) ở cả hai phía, không tinh chỉnh sau khi thấy kết quả. Mỗi ô chạy 10 seed công khai
(`1..10`), mỗi trial chạy **bản lỗi** `D_missing_validation` với đúng `Q` truy vấn và ngân sách thời gian
120 s (so với 60 s của `compare`). Bản vá không được đo ở đây: nó không bao giờ khôi phục được khoá, nên
sweep này nói về chi phí truy vấn của bản lỗi, không phải về hiệu quả của bản vá.

**Bằng chứng.** Chỉ bảng tổng hợp `sweep_q.json` là evidence (`runs/track-d/<ts>/sweep_q.json` →
`evidence/track-d/<ts>/sweep_q.json`); các run từng trial là scratch (`runtime/d-sweep-q`, bị xoá sau khi
chạy) vì chúng chứa `candidate.json` với scalar thu được. Mỗi ô ghi `trials`, `recovered`, `rate` và
khoảng tin cậy Wilson 95% (`ci_low`, `ci_high`); mọi trial đều được giữ, kể cả thất bại.

**Tái lập.**

```bash
sudo -n docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab \
  python -m lab.track_d.experiments.run_d --sweep-q --seeds 10
sudo -n docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab \
  python -m lab.reporting.charts      # → docs/report/figures/track-d-success-vs-q.png
```

Bảng kết quả được sinh vào báo cáo (mục 4.1.5) trực tiếp từ artifact đã commit, nên số trong báo cáo không
thể lệch khỏi `evidence/track-d/*/sweep_q.json`.
