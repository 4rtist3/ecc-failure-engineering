### 5.1 Baseline A — ECDLP trên đường cong toy

#### 5.1.1 Mục đích và cấu hình

Baseline A không phải là một cuộc tấn công vào đường cong chuẩn; nó là **phép kiểm tra toàn bộ đường ống** target → solver → evaluator → manifest, đồng thời đo lại đường cong chi phí tổng quát `O(√n)`.

Cấu hình: ba đường cong `toy16`, `toy20`, `toy24` lấy từ corpus D1 (đều có bậc nguyên tố và `h = 1`); hai solver là BSGS và Pollard rho (phân hoạch ba nhánh, phát hiện chu trình Floyd); 20 trial cho mỗi ô; khoá được sinh bằng bộ sinh số ngẫu nhiên mật mã trong target, còn seed công khai chỉ điều khiển solver; ngân sách 300 giây mỗi run. Host đo là Apple M1 chạy macOS với Python 3.12.16. Dữ liệu thô nằm ở `docs/experiments/data/baseline-a-20261202T032300Z.csv`; thư mục run tương ứng nằm dưới `runs/` và không được đưa lên Git.

#### 5.1.2 Kết quả

| Số bit của p | Solver | Khôi phục | Median số phép nhóm | Tỉ số so với cỡ trước |
|---|---|---|---|---|
| 16 | BSGS | 20/20 | 418,5 | — |
| 20 | BSGS | 20/20 | 1208,5 | 2,89 |
| 24 | BSGS | 20/20 | 4924,5 | 4,07 |
| 16 | rho | 20/20 | 816 | — |
| 20 | rho | 20/20 | 2688 | 3,29 |
| 24 | rho | 20/20 | 12817,5 | 4,77 |

Kết luận: mỗi khi `p` tăng 4 bit, số phép nhóm tăng khoảng 3–5 lần, phù hợp với hệ số `√16 = 4` của thuật toán tổng quát. Mọi ứng viên đều được evaluator xác minh độc lập bằng `d·G = Q` và fingerprint khoá.

Ba giới hạn của baseline A cần được nêu rõ. Thứ nhất, kết quả **không ngoại suy** sang P-256, secp256k1 hay P-521, nơi ECDLP tổng quát cần khoảng `2^128` phép nhóm. Thứ hai, `toy16` có `n ≈ 2^15,8`, nên tỉ số 16→20 lệch khỏi 4; thời gian chạy solver (~0,08 s) bị chi phối bởi chi phí khởi động Python, vì vậy việc so sánh được làm bằng **số phép nhóm**, không bằng giây. Thứ ba, 20 trial mỗi ô chưa đủ để công bố khoảng tin cậy; một sweep chính thức cho báo cáo cần nhiều trial hơn.

#### 5.1.3 Corpus D2: bốn cột đo được trong container

Corpus D2 (`data/public-corpus/D2/ecdlp-benchmarks.json`) lưu lại 120 dòng trial (6 ô × 20 trial) từ đúng lần chạy baseline A, kèm 6 dòng tổng hợp và metadata đo. Trong phiên 18/12/2026 (ghi trong `docs/experiments/corpus.md`), corpus này được bổ sung bốn cột đo.

**Cột `cpu_cycles` đã đo được.** Trước đây cột này `null` vì `perf_event_open(CPU_CYCLES)` bị từ chối (`errno 1 EPERM`, `kernel.perf_event_paranoid = 4`). Container đo của lần tái sinh 18/12/2026 chạy bằng `--user 0:0 --cap-add PERFMON`: Docker không cấp capability hiệu dụng cho user không phải root (thử `--user 1001:1001 --cap-add PERFMON` vẫn nhận `errno 13 EACCES`), nên bộ đếm chỉ mở được khi tiến trình là root trong container. Bộ đếm là `perf_event_open(PERF_COUNT_HW_CPU_CYCLES)` trên chính thread gọi solver của tiến trình con cô lập, với `exclude_kernel | exclude_hv`; `measurement.cpu_cycles_counter` ghi đủ `type`, `scope` và `requires`.

Hai kiểm tra chéo cho thấy đây là chu kỳ CPU thật chứ không phải bộ đếm thời gian. Tỉ số `cpu_cycles / cpu_seconds` của cả 120 dòng nằm trong 2,66–2,98 GHz (median 2,93 GHz), và tỉ số `timer_ticks / cpu_cycles` có median 0,008489, tức 25 MHz ÷ 0,008489 ≈ 2,945 GHz — xấp xỉ tần số suy ra từ chính tỉ số `cpu_cycles / cpu_seconds` (median 2,930 GHz), hai cách ước lượng lệch nhau ≈ 0,52 %. Đây là phép kiểm tra xấp xỉ giữa hai bộ đếm độc lập đo quanh cùng một lời gọi solver, không phải một đẳng thức. Nếu container đo không có `CAP_PERFMON`, đoạn mã **không** ước lượng: cột quay về `null` kèm lý do `EPERM` nguyên văn, và `null` vẫn có nghĩa là **chưa đo**, không phải bằng 0. Trường `measurement.cpu_cycles` ở mức corpus vẫn `null`, kèm lý do tường minh: corpus không định nghĩa một con số chu kỳ tổng hợp — các giá trị đo nằm ở từng dòng và ở `summary.median_cpu_cycles`.

**Bốn cột được đo thật cho đúng 120 ô**, mỗi ô trong **một tiến trình Python riêng** (`lab/corpus/d2_benchmark.py --measure-cell`), vì `ru_maxrss` là mốc cao nhất của cả tiến trình nên không thể quy cho từng ô nếu chạy chung:

- `cpu_cycles` — `perf_event_open(PERF_COUNT_HW_CPU_CYCLES)` quanh lời gọi solver (thread gọi, loại trừ thời gian kernel và hypervisor), đo trong container có `CAP_PERFMON`;
- `cpu_seconds` — `resource.getrusage(RUSAGE_SELF)` (user + sys) quanh lời gọi solver, kèm `cpu_user_seconds` và `cpu_sys_seconds`;
- `memory_bytes` — `ru_maxrss` (peak RSS) của tiến trình solver cô lập sau lời gọi solver, với `memory_baseline_bytes` là cùng mốc đó **ngay trước** lời gọi;
- `timer_ticks` — `cntvct_el0` ở 25 MHz quanh lời gọi solver; metadata ghi rõ đây là bộ đếm thời gian tần số cố định, **không phải** chu kỳ CPU (`is_cpu_cycles = false`).

| curve | thuật toán | median `operations` (lịch sử) | median `cpu_cycles` (đo 18/12) | median `cpu_seconds` | median `timer_ticks` | `container_success_rate` |
|---|---|---|---|---|---|---|
| toy16 | BSGS | 418,5 | 1 585 446,5 | 0,0005655 | 13 807 | 1,0 |
| toy16 | rho | 816,0 | 4 845 052,5 | 0,0016675 | 41 355 | 1,0 |
| toy20 | BSGS | 1 208,5 | 5 563 518,5 | 0,0019170 | 47 648 | 1,0 |
| toy20 | rho | 2 688,0 | 14 472 636 | 0,0049165 | 122 549,5 | 1,0 |
| toy24 | BSGS | 4 924,5 | 24 463 976 | 0,0083145 | 207 149 | 1,0 |
| toy24 | rho | 12 817,5 | 88 163 628,5 | 0,0296665 | 741 490,5 | 1,0 |

Bốn giới hạn của các cột mới cần được nói thẳng. Thứ nhất, `memory_bytes` nằm trong khoảng 26 423 296 – 26 722 304 byte và **bằng đúng `memory_baseline_bytes` ở cả 120 dòng** (chênh lệch lớn nhất bằng 0): trên các đường cong toy này, BSGS và rho không đẩy mốc RSS của tiến trình lên trên mức interpreter cộng phần import `lab`. Đây là phép đo trung thực của *peak RSS của tiến trình solver*, **không** phải của riêng phần cấp phát của thuật toán; muốn tách phần đó thì phải đo bằng `tracemalloc` trong một lượt chạy riêng, và việc này chưa làm. Thứ hai, `operations` và `wall_time_s` **không** bị đo lại — chúng là lần chạy baseline A đã commit trên Apple M1; `container_operations` là số phép toán nhóm của lần chạy lại trong container trên một khoá khác (`sha256("D2|curve|algorithm|trial")`), nên hai con số khác nhau là đúng. Thứ ba, `cpu_cycles`, `cpu_seconds`, `timer_ticks` và `memory_bytes` thay đổi giữa các lần chạy: chúng là phép đo, không phải vector tái lập bit-for-bit. Thứ tư, `cpu_cycles` là chu kỳ của **host aarch64 này** (PMU của ARM), không phải của x86_64, và container đo của lần tái sinh này chạy bằng root kèm `CAP_PERFMON` — khác với container không đặc quyền dùng cho phần còn lại của lab; lệnh và log thô nằm ở `docs/report/verification/d2-cpu-cycles-2026-12-18.txt`.

Metadata cũng ghi rõ những điều dễ bị hiểu sai:

- Bộ đếm dùng trong các dòng lịch sử là **đồng hồ thời gian thực đơn điệu của Python** (giây), không phải bộ đếm chu kỳ CPU.
- Solver vét cạn (`lab/baselines/ecdlp/exhaustive.py`) **tồn tại** và được khai báo trong `solver_implementations`, nhưng **không** thuộc 120 dòng lịch sử; nó chỉ dùng cho kiểm thử hồi quy cực nhỏ.
- Các đường cong chuẩn (P-256, secp256k1) **cố ý không được benchmark**: ECDLP tổng quát trên chúng cần khoảng `2^128` phép nhóm, và không tồn tại phiên bản "cỡ nhỏ" trung thực nào của một đường cong chuẩn — một dòng như vậy chỉ có thể là phép tính không thể chạy, hoặc một đường cong toy đội tên đường cong chuẩn.

Một điểm trung thực khác: `operations` và `wall_time_s` đến từ Apple M1, còn `cpu_seconds`, `timer_ticks`, `memory_bytes` đến từ container Linux aarch64; các thí nghiệm Track F cũng đo trên host Linux aarch64 nhưng với probe và workload khác. Báo cáo không so sánh thời gian giữa các host khác nhau.

### 5.2 Baseline B — Pohlig–Hellman trên đường cong bậc mịn

Baseline B minh hoạ trường hợp đường cong có cấu trúc: bậc nhóm mịn cho phép phân rã ECDLP thành nhiều bài toán con nhỏ.

Đường cong dùng là `y² = x³ + 2x + 6` trên `F_65519`, có bậc `65296 = 2⁴·7·11·53` và điểm sinh `(1, 3)`. Thuật toán Pohlig–Hellman đưa bài toán về một bài toán logarit rời rạc nhỏ trong mỗi nhân tử luỹ thừa nguyên tố (thông qua việc nhân điểm sinh với cofactor tương ứng), giải từng bài toán con bằng BSGS, rồi ghép các đồng dư bằng CRT. Kết quả được xác minh độc lập bằng `d·G = Q`.

Điểm đáng chú ý của baseline B đối với đề tài là **control kiểm tra miền**: cùng một đường cong, một receiver đã vá thực hiện bước kiểm tra điểm trước khi nhân vô hướng và từ chối mọi điểm không hợp lệ. Baseline B vì vậy đóng vai trò cầu nối giữa toán học (Pohlig–Hellman) và lớp lỗi cài đặt (invalid-curve) của Track D: cùng một hiện tượng, nhìn từ hai phía.

Cần phân biệt rõ con số trong bảng work factor và con số trong thí nghiệm. Hàng B của bảng `W_eff` dùng tham số đại diện có nhân tử nguyên tố lớn nhất là 257, trong khi đường cong thật của baseline B có nhân tử lớn nhất là 53. Bảng minh hoạ cách tính `W_curve`; thí nghiệm minh hoạ cơ chế trên một ca cụ thể.

### 5.3 Baseline C — tái sử dụng nonce ECDSA

Baseline C là trường hợp đơn giản nhất và cũng là trường hợp nguy hiểm nhất trong thực tế: hai chữ ký ECDSA dùng chung một nonce `k`.

Từ `s₁ = k⁻¹(z₁ + r·d)` và `s₂ = k⁻¹(z₂ + r·d)` với cùng `r`, trừ vế theo vế ta được `k = (z₁ − z₂)·(s₁ − s₂)⁻¹ mod n`, và do đó `d = r⁻¹·(s₁·k − z₁) mod n`. Không có tìm kiếm, không có lattice, không có thống kê: đây là một công thức đóng, và `W_nonce = 0` trong mô hình work factor.

Baseline C cũng kiểm tra trường hợp đối chứng: với hai chữ ký dùng nonce **khác nhau**, công thức không áp dụng được và không có kết quả nào được báo cáo. Điều này quan trọng vì nó định nghĩa chính xác điều kiện kích hoạt của lỗi: chỉ cần một lần trùng nonce là khoá coi như đã lộ.

Trong taxonomy của Track E, mô hình tái sử dụng nonce được tách riêng khỏi bốn mô hình rò rỉ từng phần, vì nó thuộc về đại số chứ không thuộc về lattice.

### 5.4 Ý nghĩa của các baseline đối với các track

Ba baseline đóng bốn vai trò khác nhau trong cấu trúc của đồ án.

**Kiểm chứng đường ống.** Baseline A là lần đầu tiên toàn bộ dây chuyền target → solver → evaluator → manifest chạy trọn vẹn, với khoá sinh bằng bộ sinh số ngẫu nhiên mật mã trong target, seed công khai chỉ điều khiển solver, và evaluator xác minh bằng toán. Nếu dây chuyền này sai, mọi kết quả về sau đều vô nghĩa.

**Kiểm chứng lý thuyết.** Baseline A đo lại đường cong `O(√n)` và thấy hệ số tăng 3–5 lần cho mỗi 4 bit, đúng với `√16 = 4`. Đây là một kiểm tra rằng phép đếm phép nhóm phản ánh đúng thuật toán.

**Đối chứng âm và đối chứng dương.** Baseline C cung cấp một ca "lỗi rõ ràng" (`W = 0`), còn baseline B cung cấp một ca "đường cong yếu" (`W_curve` nhỏ). Cả hai đều đối lập với các ca trên đường cong chuẩn, nơi `W_ECDLP` ở mức 128 bit.

**Neo cho việc diễn giải.** Khi đọc kết quả của bốn track, ba baseline cho một thang đo trực quan: từ công thức đóng (C), tới phân rã nhóm con (B), tới tìm kiếm tổng quát (A), rồi tới các lớp lỗi cài đặt (D/E/F/G). Mỗi bước trên thang đo này ứng với một thành phần khác nhau trong mô hình `W_eff`.

Điều các baseline **không** làm được cũng cần được nói rõ: chúng không cung cấp bằng chứng nào về độ an toàn của đường cong chuẩn, không cung cấp số đo nào về thời gian thực thi có ý nghĩa vật lý, và không thay thế được các thí nghiệm trên target thật. Chúng là điều kiện cần, không phải điều kiện đủ.
