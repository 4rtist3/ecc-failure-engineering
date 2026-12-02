# ADR 0007 — Mô hình oracle tương tác cho Track D

**Status:** Accepted (2026-12-02)

**Context:** Tấn công invalid-curve cần truy vấn thích ứng một oracle giữ khóa ECDH tĩnh `d`. Runner M1 là one-shot (adapter ghi quan sát công khai → solver đọc offline), không phù hợp cho oracle. Nếu ghi residue `d mod r` hay `d·P` vào thư mục công khai thì solver tầm thường và evaluator vô nghĩa.

**Decision:**
- Thêm `lab/common/oracle_runner.py`: broker giữ oracle (dựng từ `truth_dir`), spawn solver là subprocess bị tẩy môi trường (như M1), môi giới kênh request/response qua hai pipe kế thừa. Solver chỉ nhận `{"accept": bool}`; `d` không bao giờ rời broker.
- Oracle đếm query, ép query budget và time budget; transcript `(point, guess, accept)` ghi `oracle_transcript.jsonl` (loại khỏi tamper digest, như log).
- Khóa từ **toàn bộ điểm** `(x, y)` → chỉ `guess ≡ d (mod r)` accept, không ambiguity ±. Biến thể `x_only` tạo ambiguity ±d để kiểm solver báo partial thay vì đoán.
- Tái dùng `evaluate_key_recovery` (đọc Q từ truth, xác minh `dG==Q` + fingerprint); dùng chung `run_support` với runner one-shot.

**Consequences:** Pipe đồng bộ ping-pong (solver chặn chờ response) nên không cần thread; không phục vụ truy vấn song song. Toy curve `p < 2^22`; kết quả không ngoại suy sang P-256/SECT. Giới hạn ±d chỉ minh họa ở biến thể x_only.
