# Track E — Ablation (khử biến) cho chuỗi tấn công lattice

## 1. Ablation là gì, và vì sao nó đáp ứng hàng "Statistics" của §14

Ablation (khử biến) là phép đo trong đó **mọi thứ được giữ cố định** — đường cong, mô hình rò rỉ, số chữ ký,
dữ liệu sinh ra từ cùng một seed, cách kiểm chứng — và chỉ **gỡ đúng một thành phần** của chuỗi tấn công, rồi
đo lại tỉ lệ thành công. Khác với sweep (đổi tham số đầu vào) và khác với control âm (đổi dữ liệu), ablation
hỏi một câu khác: *thành phần nào của chính pipeline quyết định kết quả?*

Bản đề cương `docs/spec/Topic_14_ECC_Cryptanalysis_Work_Factor_Invalid_Curve_CVE_Revised.docx`, §14
("Undergraduate vs Graduate Scope"), hàng **Statistics**, cột **Cao học** ghi:

> "Confidence intervals/distributions, CPU cycles, leakage statistics, **ablation** and cross-version evaluation."

Đồ án đã có bốn trong năm mục: khoảng tin cậy Wilson và phân bố (sweep E05, sweep theo `N` trên P-521), CPU
cycles (hồ sơ thời gian lattice), thống kê rò rỉ (cỡ hiệu ứng, p-value, holdout ở Track F) và đánh giá chéo
phiên bản (D5 + chu kỳ fixed/vulnerable). Tài liệu này bổ sung mục còn thiếu — **ablation** — bằng số đo thật.

## 2. Chuỗi tấn công được đo

Mỗi lần thử chạy bốn bước tách rời được:

1. **Dựng lattice** — cơ sở CVP của HNP `k_i = a_i + t_i·d (mod n)`, `0 <= k_i < B`, đúng công thức
   `lab/track_e/crosscheck.py::independent_recover`; `S` là hằng số tỉ lệ nguyên giữ cho toạ độ cuối
   (`B` cho mỗi đơn vị của `d`) cùng thứ nguyên với các toạ độ còn lại.
2. **Rút gọn LLL** — `fpylll.LLL.reduction`, chính lời gọi mà `lab/track_e/lattice.py::recover_hnp` dùng.
3. **Làm tròn Babai CVP** — nearest-plane trên cơ sở đã rút gọn, với GSO chính xác (`fractions.Fraction`)
   để không mất chữ số trên modulus 256 bit.
4. **Kiểm chứng** — `d·G == Q`, tính độc lập với solver: solver chỉ trả ứng viên, không tự nhận là đúng.

Quan hệ với solver sản xuất, nói thẳng: `lab/track_e/lattice.py::recover_hnp` (đường đi sản xuất của Track E)
dùng **nhúng Kannan** và đọc ứng viên thẳng từ hàng cơ sở, không có bước Babai CVP tường minh. Bước 3 ở đây là
cùng bài toán ở dạng CVP. Vì vậy lần chạy còn chạy thêm `recover_hnp` trên **cùng** dữ liệu và ghi vào trường
`production_crosscheck`, để mốc `full` có đối chiếu với solver sản xuất chứ không tự nhận là "pipeline đầy đủ".

## 3. Bảng kết quả

Bảng dưới đây **không gõ tay**: nó là đúng đầu ra của `lab.track_e.ablation.ablation_table()`, đọc từ tệp kết
quả `docs/experiments/data/track-e-ablation-2026-12-20.json`. Hai lệnh sinh và kiểm:

```
python -m lab.track_e.ablation
pytest -q -p no:cacheprovider lab/tests/test_track_e_ablation.py
```

| Biến thể | Thành phần bị gỡ | trials | successes | success_rate | CI 95% (Wilson) | Thời gian (s) |
|---|---|---|---|---|---|---|
| `full` | không gỡ thành phần nào (pipeline đầy đủ — mốc so sánh) | 10 | 10 | 1.00 | [0.7225, 1.0000] | 13.79 |
| `no_cvp` | bước làm tròn Babai CVP (nearest-plane) trên cơ sở LLL | 10 | 0 | 0.00 | [0.0000, 0.2775] | 1.72 |
| `no_lll` | bước rút gọn LLL (dùng cơ sở thô) | 10 | 0 | 0.00 | [0.0000, 0.2775] | 1.94 |
| `wrong_scale` | hằng số tỉ lệ S của lattice (nhân đôi: S = 2n) | 10 | 10 | 1.00 | [0.7225, 1.0000] | 13.36 |
| `wrong_scale_dropped` | hằng số tỉ lệ S của lattice (bỏ hẳn: S = 1) | 10 | 0 | 0.00 | [0.0000, 0.2775] | 3.13 |
| `wrong_bound` | sai số bit chưa biết (giả định biết 4 bit, thật là 8) | 10 | 0 | 0.00 | [0.0000, 0.2775] | 32.41 |
| `half_signatures` | một nửa số chữ ký (N/2) | 10 | 0 | 0.00 | [0.0000, 0.2775] | 4.10 |

Nguồn: `docs/experiments/data/track-e-ablation-2026-12-20.json` (sinh bởi `python -m lab.track_e.ablation`, chạy lúc `2026-12-20T03:04:06+00:00`). Cấu hình: đường cong `secp256k1`, mô hình rò rỉ `msb_known`, 8 bit nonce đã biết, 40 chữ ký, 10 seed, lattice chiều 41. `seconds` là tổng thời gian bước giải qua mọi lần chạy, không gồm bước kiểm chứng `d·G == Q`.
Ghi chú: dữ liệu tổng hợp trong phòng lab; KHÔNG phải bằng chứng tái hiện CVE.
Đối chiếu trên cùng dữ liệu: `lab.track_e.lattice.recover_hnp (nhúng Kannan + LLL, có recentering)` thu hồi được 10/10 lần.

Khoảng tin cậy là Wilson 95% từ `lab.common.stats.wilson_interval` — đúng hàm mà sweep Track E
(`lab/track_e/experiments/run_e.py`) dùng, làm tròn 4 chữ số như sweep đó. **Mọi** lần thất bại đều được giữ
(`failures_kept = true`) và ghi theo từng seed trong `rows` của từng biến thể; không ca nào bị loại.

## 4. Nhận định (đọc từ bảng trên)

* **`full` = 10/10** — ở cấu hình này (secp256k1, 8 bit nonce đã biết, 40 chữ ký, 320 bit rò rỉ trên modulus
  256 bit) chuỗi tấn công đầy đủ luôn thu hồi được khoá, và trùng với solver sản xuất (`production_crosscheck`
  cũng 10/10). Đây là mốc so sánh.
* **`no_lll` = 0/10** — bỏ rút gọn thì cơ sở thô không chứa vector khoá ở dạng đọc được; đây là thành phần
  quyết định. Nó cũng nhanh hơn nhiều (1,94 s so với 13,79 s) vì LLL là phần nặng của cả lần chạy.
* **`no_cvp` = 0/10** — bỏ bước làm tròn Babai, chỉ dùng cơ sở LLL (ứng viên là vector cơ sở đơn lẻ gần target
  nhất, không có tổ hợp nguyên), thì không lần nào thu hồi được khoá. Vector khoá là một tổ hợp nguyên của cơ
  sở, không phải một hàng cơ sở, nên thiếu bước làm tròn thì ứng viên không bao giờ đúng.
* **`wrong_bound` = 0/10** — khai báo chỉ 4 bit đã biết trong khi thật là 8 bit làm biên `B` tăng gấp 16 lần;
  cùng 40 chữ ký không còn đủ thông tin. Biến thể này cũng chậm nhất (32,41 s) vì lattice có toạ độ cuối lớn
  hơn hẳn.
* **`half_signatures` = 0/10** — 20 chữ ký chỉ mang 160 bit rò rỉ, dưới ngưỡng 256 bit của modulus; kết quả
  này khớp với control âm 24 chữ ký của sweep E05.
* **`wrong_scale` = 10/10, `wrong_scale_dropped` = 0/10** — đây là kết quả trung thực và đáng chú ý nhất: nhân
  đôi hằng số tỉ lệ **không** làm hỏng cuộc tấn công ở cấu hình này, nhưng bỏ hẳn hằng số tỉ lệ thì hỏng hoàn
  toàn. Nói cách khác, hằng số tỉ lệ là thành phần cần thiết nhưng có một khoảng dung sai quanh giá trị đúng;
  bảng vì vậy giữ cả hai biến thể (một biến thể "liều thấp" không đổi kết quả và một biến thể "liều cao" phá
  hẳn) thay vì chỉ giữ biến thể có kết quả đẹp.

## 5. Giới hạn

* **Dữ liệu tổng hợp.** Chữ ký do chính bộ ký của lab sinh ra với độ thiên lệch đúng như khai báo; đây không
  phải bằng chứng tái hiện CVE nào. Tệp kết quả ghi rõ điều đó ở trường `note`.
* **Tham số rẻ để chạy trong ngân sách.** Cấu hình chính dùng 40 chữ ký trên secp256k1 (lattice chiều 41), đủ
  để `full` thành công 10/10 nhưng không đủ để phân biệt các biến thể "hỏng một phần". Với 10 seed, CI Wilson
  của một biến thể 0/10 là [0, 0,2775] — đủ để kết luận "hỏng", nhưng **không** đủ để kết luận một biến thể
  có tỉ lệ thành công khác 0 một cách tinh tế.
* **Một cấu hình, một đường cong.** Ablation ở đây chỉ đo trên secp256k1 + `msb_known`. Các mô hình rò rỉ khác
  (`lsb_known`, `window`) và các đường cong khác (P-256, P-521) chưa được khử biến.
* **Cấu hình rẻ dùng để tái lập.** `cheap_reference` (toy32, 6 chữ ký, 3 seed) được ghi kèm `expected` để test
  chạy lại và so khớp; nó chạy trong vài phần trăm giây nên **không** cần đánh dấu `slow`.
* **Bước 3 là cài đặt riêng của module ablation.** Cơ sở CVP và phép làm tròn Babai được viết lại trong
  `lab/track_e/ablation.py` theo đúng công thức của `lab/track_e/crosscheck.py`, vì hàm đó gắn chặt với LLL số
  hữu tỉ (quá chậm ở chiều 41). Sự tương đương với solver sản xuất được kiểm bằng `production_crosscheck`, không
  phải bằng lời.
