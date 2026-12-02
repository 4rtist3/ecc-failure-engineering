# Baseline A — ECDLP trên curve toy (L07 phần A)

**Mục đích:** Kiểm pipeline target → solver → evaluator → manifest và đo đường cong chi phí generic `O(√n)`. Đây là baseline toán học, không phải tấn công vào curve chuẩn.

**Cấu hình:** curve `toy16`, `toy20`, `toy24` từ D1 (prime order, h = 1); solver BSGS và Pollard rho (phân hoạch 3 nhánh, Floyd); 20 trial mỗi ô; khóa sinh bằng CSPRNG trong target, seed công khai chỉ điều khiển solver; ngân sách 300 s/run. Host: Apple M1, macOS, Python 3.12.16.

Lệnh: `uv run python -m lab.cli sweep-a --bits 16,20,24 --trials 20`
Dữ liệu: [data/baseline-a-20261202T032300Z.csv](data/baseline-a-20261202T032300Z.csv) (run dir tương ứng nằm dưới `runs/`, không đưa lên Git).

| bits p | solver | recovered | median group ops | tỷ số so với cỡ trước |
|---|---|---|---|---|
| 16 | BSGS | 20/20 | 418.5 | — |
| 20 | BSGS | 20/20 | 1208.5 | 2.89 |
| 24 | BSGS | 20/20 | 4924.5 | 4.07 |
| 16 | rho | 20/20 | 816 | — |
| 20 | rho | 20/20 | 2688 | 3.29 |
| 24 | rho | 20/20 | 12817.5 | 4.77 |

**Kết luận:** Mỗi khi `p` tăng 4 bit, số phép nhóm tăng khoảng 3–5 lần, phù hợp với `√16 = 4` của thuật toán generic. Mọi candidate đều được evaluator xác minh độc lập (`d·G = Q` và fingerprint).

**Giới hạn:**
- Không ngoại suy sang P-256/secp256k1/P-521 (≈ 2^128 phép nhóm).
- `toy16` có `n ≈ 2^15.8` nên tỷ số 16→20 lệch khỏi 4; thời gian solver (~0.08 s) bị chi phối bởi khởi động Python, vì vậy so sánh bằng group ops, không bằng giây.
- 20 trial/ô chưa đủ để công bố khoảng tin cậy; sweep chính thức cho báo cáo dùng nhiều trial hơn ở M9.
