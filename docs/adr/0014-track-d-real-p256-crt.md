# ADR 0014 — Track D nhánh P-256: CRT thật trên receiver P-256 (mở rộng ADR 0007)

**Status:** Accepted (2026-12-18)

**Context:** ADR 0007 chốt mô hình oracle tương tác cho Track D nhưng ghi rõ giới hạn: "Toy curve
`p < 2^22`; kết quả không ngoại suy sang P-256/SECT". Bản review độc lập (mục 1.a.5, bảng item 5)
nêu: "Track D: CRT đầy đủ trên receiver P-256 thật hoặc mở rộng ADR 0007 — hiện Track D dùng đường
cong toy 'P-256-shaped'; CRT đầy đủ trên P-256 chưa làm". Cần một nhánh chạy trên receiver P-256
thật (cùng trường `p` 256-bit, cùng `a = -3`) thay vì chỉ oracle toy, kèm giới hạn nói rõ.

**Decision:**

1. **Receiver P-256** (`lab/track_d/p256_receiver.py`) — mô hình do repo tự viết, mô phỏng
   `services/backend/src/envelope/{p256,decrypt}.ts`:
   - `p256Multiply` dùng công thức Jacobian chỉ với `a = -3`, không dùng `b` ⇒ điểm `(x, y)` bất kỳ
     được xử lý trên `E_{a,b'}` với `b' = y² − x³ − a·x` (chính là lỗi invalid-curve).
   - `p256EcdhX` chỉ trả về toạ độ x và mã hoá điểm vô cực thành 32 byte 0 ⇒ `x_only=True` so sánh
     đúng giá trị đó (mơ hồ ±d; và một điểm có `x = 0` có thể sinh thêm nhánh giả `g ≡ 0 (mod r)` khi
     `d ≡ ±1 (mod r)` — lý do `p256_points` tránh điểm `x = 0`).
   - Giữ nguyên giao diện `query(P, guess) -> bool` của `EcdhOracle` (ADR 0007). `validate=True`
     tương ứng receiver nghiêm ngặt (`decrypt.ts` gọi `isOnP256` trước khi nhân), `validate=False`
     tương ứng `legacyOpen` (SEC-C01 tắt). `scalar_ops` đếm để chứng minh bản vá không nhân vô
     hướng điểm invalid.
   - Đây KHÔNG phải thư viện sản xuất và KHÔNG phải `services/backend` chạy thật.

2. **Điểm bậc nhỏ thật** (`lab/track_d/p256_points.py` + cache `p256_small_order_points.json`):
   - Hai đường cong trong cùng họ `E_{a,b'}` có bậc nhóm tính được tường minh, không cần đếm điểm:
     `E_{a,0}` (j = 1728, `p ≡ 3 mod 4` ⇒ siêu kỳ dị ⇒ `#E = p + 1`) và `E_{a,-b}` (chính là quadratic
     twist của P-256 với tham số `d = -1` ⇒ `#E = 2(p+1) − n`). Cả hai được kiểm chứng bằng phép
     nhân vô hướng trên điểm ngẫu nhiên (`verify_known_orders`).
   - Cofactor clearing `(N/r)·Q` cho các bậc nguyên tố chia bậc nhóm: 3, 5, 13, 179 trên twist và 7
     trên `E_{a,0}`. Bậc 2 dựng trực tiếp: điểm `(x, 0)` với `b' = −x³ − a·x`, `x ≠ 0` (trên `E_{a,0}`
     điểm bậc 2 hữu tỷ duy nhất là `(0,0)` vì 3 không phải thặng dư bậc hai mod p, mà `x = 0` lại
     trùng quy ước mã hoá điểm vô cực của backend).
   - Các bậc còn lại (11, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61) tìm bằng **đa thức chia**:
     cố định `x0`, điều kiện `r·P = O` thành `ψ_r(x0; a, Y − c) = 0` với `Y = y²`, `c = x0³ + a·x0`
     (bậc `(r²−1)/6` theo Y); nghiệm trong F_p được giữ lại nếu là thặng dư bậc hai, rồi xác minh
     bằng `lab.common.ec.mul`. Chuẩn hoá `ψ_4 = 4y·B₄` (hệ số 4 là bắt buộc) đã được kiểm chứng một
     lần trên TOÀN BỘ tập điểm của một đường cong toy (326 335 phép kiểm, 0 sai lệch); test trong
     repo (`test_division_polynomials_agree_with_the_group_law`) chỉ kiểm một tập con vì phép kiểm
     toàn bộ quá chậm cho bộ test.
   - Cache chỉ chứa dữ liệu công khai (`b'`, `x`, `y`, bậc, cách tìm, số lần thử) — không có khoá.
   - Ghi nhận trung thực: cách "chọn ngẫu nhiên `(b', x, y)` rồi thử `r·P = O`" KHÔNG khả thi — xác
     suất mỗi phép thử là ≈ O(1)/p (đo: 0 hit / 2000 phép thử với r = 3), KHÔNG phải 1/r²: với mỗi
     `b'` cố định, xác suất một điểm ngẫu nhiên rơi vào phần r-torsion là ≈ r/#E ≈ r/p, và xác suất
     `r | #E_{a,b'}` là ≈ 1/r.

3. **Solver + experiment** (`lab/track_d/solver/solve_d_p256.py`,
   `lab/track_d/experiments/run_d_p256.py`) tái dùng nguyên hạ tầng ADR 0007: broker
   `lab/common/oracle_runner.py` giữ khoá, solver là subprocess bị tẩy môi trường và chỉ nhận
   `{"accept": bool}`; evaluator độc lập `evaluate_key_recovery` đọc `Q` từ `truth/`. Ba receiver:
   `vulnerable_full_point` (so sánh cả điểm), `vulnerable_x_only` (đúng hình dạng backend),
   `fixed` (bản vá SEC-C01). Kết quả ghi `runs/track-d/<ts>/p256_crt.json`.
   Solver phân loại từng bậc thành `residues` (đúng một hit ⇒ ghim `d mod r`), `ambiguous` (≥ 2 hit,
   không bao giờ đoán) và `rejected` (0 hit — receiver đã vá).

4. **Phạm vi trung thực (bắt buộc):** tích 19 bậc nhỏ là
   `M = 20994620263333847806005330 ≈ 2^84.118` ≪ `n ≈ 2^256` ⇒ `d = null`, còn ≈ 2^171.9 ứng viên;
   khôi phục đầy đủ đòi hỏi modulus ≥ n. Đây KHÔNG phải bằng chứng phá được P-256.

**Consequences:**
- 680 truy vấn oracle cho mỗi receiver (tổng các bậc), mỗi truy vấn là 2 phép nhân vô hướng 256-bit
  trong broker ⇒ thí nghiệm chạy được trong vài chục giây, không cần nâng cấp hạ tầng.
- Đo thật 19/12/2026 (`runs/track-d/20261219T033549Z/p256_crt.json`): `vulnerable_full_point` ghim
  19/19 residue (phủ 84.118 bit), `vulnerable_x_only` chỉ 1/19 (18 bậc lẻ mơ hồ ±d, solver không đoán),
  `fixed` 0/19 với 19 bậc bị từ chối; cả ba run `status = completed`, `outcome = not_recovered`,
  `d = null`.
- Bản vá chặn hoàn toàn: 0 residue rò, `scalar_ops = 0` (không phép nhân nào chạy cho điểm invalid),
  nhưng vẫn nhận điểm hợp lệ trên P-256 (đường đi ECDH trung thực).
- Nhánh P-256 KHÔNG thay thế nhánh toy của ADR 0007; cả hai cùng tồn tại, dùng chung runner,
  evaluator và quy ước artifact.
- Dò lại cache (`python -m lab.track_d.p256_points`) mất 1831.6 s trong container vì đa thức chia bậc
  lớn, nên cache JSON được commit kèm; test chỉ đọc cache, không dò lại. Đo lại 19/12/2026
  (`docs/report/verification/p256-cache-search-2026-12-19.txt`): bản dò lại khớp từng byte với cache đã commit.
