# Corpus công khai D1–D8 — phép đo và trạng thái (18/12/2026)

> Bản ghi của phiên 18/12/2026 (nhánh `polish-2026-12-18`), bổ sung mục 6 ngày 19/12/2026 và mục 1 ngày 20/12/2026
> (instance `window` của D8 được tái sinh ở đợt 14). Tài liệu này nói về
> **D8 (low-entropy/PRNG)**, **D6 (timestamp + đo xen kẽ)**, **D2 (`cpu_cycles`/`cpu_seconds`/`memory_bytes`)**
> và **D1 (tái sinh hai bước)**; các corpus còn lại giữ nguyên như `docs/spec/README.md` mô tả.

Mọi số dưới đây là số **đo thật trong container `ecclab/lab`** (Linux aarch64,
`Linux-7.0.0-1013-oracle-aarch64-with-glibc2.36`, Python 3.12.16, `gcc (Debian 12.2.0-14+deb12u1) 12.2.0`).
Không có số nào được ước lượng hay suy ra từ số khác.

---

## 1. D8 — bộ low-entropy / PRNG (mục 1.b của đánh giá độc lập)

`data/public-corpus/D8/` trước phiên này chỉ có bốn challenge ctf-style do `lab/track_e/ctf_corpus.py`
sinh (`msb_known`, `lsb_known`, `window`, `linear`). Ba file đó **không bị sửa** (shape và số chữ ký giữ
nguyên: 48, 48 và 2 chữ ký). Riêng `window.json` đã được **tái sinh ngày 20/12/2026** (đợt 14): cửa sổ bit
đổi từ 122+122 (244/256 bit đã biết) sang **112+112** (224/256 bit, còn 32 bit chưa biết) để phép rò rỉ có
nghĩa hơn với 14 chữ ký; số chữ ký vẫn là 14 và `data/public-corpus/registry.json` được tái sinh theo
`generated_at` mới.

Phiên này thêm năm instance do `lab/corpus/d8_low_entropy.py` sinh, cùng đường cong `secp256k1`, cùng
quy ước `h/r/s` dạng chuỗi thập phân:

| File | Mô hình | Chữ ký | `nonce_bits` | Kỳ vọng | Kiểm chứng |
|---|---|---|---|---|---|
| `prng_lcg_public.json` | nonce = **trạng thái 64 bit** của LCG có tham số công khai (`A`, `C`, `2^64`) | 12 | 64 | thu hồi được | `recover_msb_known(known_bits=192)` → `dG == Q` (lattice dim 14) |
| `prng_mt19937.json` | nonce = **một từ 32 bit** của MT19937 (`random.Random`) | 8 | 32 | thu hồi được | `recover_msb_known(known_bits=224)` → `dG == Q` (lattice dim 10) |
| `truncated_nonce.json` | nonce = **32 bit thấp** của một nonce đầy đủ | 8 | 32 | thu hồi được | `recover_msb_known(known_bits=224)` → `dG == Q` (lattice dim 10) |
| `prng_mt19937_full_width.json` | PRNG yếu (MT19937) nhưng đầu ra **đủ 256 bit** | 12 | 256 | **không thu hồi** | solver trả `None`, kể cả khi giả định sai bound 32 bit |
| `csprng_rfc6979.json` | nonce RFC 6979 (HMAC_DRBG) — bản cài đặt đúng | 12 | 256 | **không thu hồi** | solver trả `None`, kể cả khi giả định sai bound 32 bit |

Điểm cần nói rõ:

- **Nguyên nhân gốc khác nhau, mô hình HNP thì giống nhau.** Cả ba instance dương đều quy về
  `0 <= k_i < 2^w`, tức `bitlen(n) - w` bit cao bằng 0 — đúng bài toán mà
  `lab/track_e/leak_models.recover_msb_known` (LLL, có recentering) giải. Không có solver mới nào được viết.
- **Không công bố bí mật.** Mỗi file chỉ có: `public_key`, `signatures`, `nonce_bits`, mô tả công khai của
  bộ sinh (`prng.kind/A/C/modulus/output`), `expected_solver_outcome`, `ground_truth`. Khóa `d`, các nonce và
  seed sinh dữ liệu **không** được ghi; `lab/tests/test_corpus_d8.py` tái sinh truth trong bộ nhớ rồi khẳng
  định không giá trị nào trong file trùng với `d`, với bất kỳ nonce nào, hay với seed.
- **Hai đối chứng âm tính** trả lời câu hỏi "PRNG yếu thôi thì có đủ không?": không. `prng_mt19937_full_width`
  dùng đúng bộ sinh yếu đó nhưng đầu ra đủ 256 bit, và `csprng_rfc6979` là bản cài đặt đúng; cả hai đều không
  thu hồi được khóa.
- Việc khôi phục **state** của MT19937 là một đường tấn công khác và **không** được tuyên bố ở đây.
- Kích thước file: 4 446 / 3 198 / 3 190 / 4 365 / 4 340 byte (theo thứ tự bảng trên).

Tái sinh: `python -m lab.corpus.d8_low_entropy` (trong container `ecclab/lab`).

---

## 2. D6 — timestamp gán tại thời điểm đo + đo vuln/patched xen kẽ (L12)

`lab/corpus/d6_probe.c` và `lab/corpus/d6_timing.py` đã đổi theo hai điểm của đánh giá độc lập:

1. **Timestamp thuộc bản ghi đo.** `timestamp_ns` do chính probe đọc `clock_gettime(CLOCK_MONOTONIC)`
   **ngay trước** phép đo mà nó gắn nhãn (nằm ngoài vùng đo để không làm dài `wall_time_ns`). Trước đây
   trường này được gán bằng `time.time_ns()` **lúc ghi file**, tức mọi dòng của một lần chạy dài có cùng
   một mốc tường. Giờ nó là ns đơn điệu kể từ lúc boot, **không phải** epoch.
2. **Đo xen kẽ theo từng cặp.** Trước đây probe chạy hai lần tuần tự (toàn bộ `vuln`, rồi toàn bộ `ct`),
   nên nhiễu nền/thermal dồn về một phía. Nay **một tiến trình** đo cả hai target: mỗi trial đo `vuln` và `ct`
   sát nhau, và **target nào đo trước đổi luân phiên theo trial** (trial chẵn: `vuln,ct`; trial lẻ: `ct,vuln`);
   trong một target, `bit0` rồi `bit1`. Bố cục ghi trong `timing-metadata.json` (`order`, `interleave`).

Số liệu của lần tái sinh 18/12/2026 (`data/public-corpus/D6/timing-traces.jsonl`, `timing-metadata.json`):

| Trường | Giá trị |
|---|---|
| Tổng số vết | 100 000 = 25 000 vòng (cặp) × 4 bản ghi (target × bit) |
| Số vòng interleave | 25 000 (`interleave.rounds`) |
| Kích thước file | 22 675 456 byte (21,6 MiB — dưới ngân sách ~25 MB) |
| `measure_span_ns` | 2 269 462 531 ns (≈ 2,27 s cho cả 100 000 vết) |
| Median `wall_time_ns` | `vuln_bit0` 40 · `vuln_bit1` 26 680 · `ct_bit0` 26 681 · `ct_bit1` 26 680 |
| Median `cpu_cycles` (`cntvct_el0`, 25 MHz) | `vuln_bit0` 1 · `vuln_bit1` 668 · `ct_bit0` 668 · `ct_bit1` 668 |
| Checksum workload | `vuln` `06c5b05f5289df20`, `ct` `0169ce27b3860a90` — **trùng với corpus trước**, tức workload không đổi; thứ tự đo, timestamp, host và toolchain đều đổi (xem lưu ý dưới bảng) |

Lưu ý khi so với bản đã commit trước phiên này (`git show 6c331aa:data/public-corpus/D6/timing-metadata.json`):
median của các lớp dài ở đó là **33 360 ns** (`vuln_bit1` = `ct_bit0` = `ct_bit1`), còn lần tái sinh này là
**26 680–26 681 ns**; `vuln_bit0` vẫn là 40 ns. Theo cùng bộ đếm `cntvct_el0` 25 MHz, median `cpu_cycles` của ba lớp
dài giảm từ **834 tick** xuống **668 tick**. Metadata cũng khác ở ba trường môi trường: `host`
`…-aarch64-with-glibc2.39` → `…-aarch64-with-glibc2.36`, `python` `3.12.3` → `3.12.16`, `compiler`
`gcc (conda-forge gcc 15.3.0-7) 15.3.0` → `gcc (Debian 12.2.0-14+deb12u1) 12.2.0`; bản mới có thêm `measure_span_ns`,
`interleave`, `cpu_cycles_unit`, `cpu_cycles_vs_d2`, `timestamp_source` và `spec_field_mapping` mà bản cũ không có.
Chỉ `checksum` là trùng, nên lượng công việc là như nhau — tài liệu này **không** gán nguyên nhân cho chênh lệch thời
gian đó; các khác biệt đo được là: khác lần chạy, khác host và toolchain, và trước đây hai target chạy ở hai tiến
trình riêng còn giờ chung một tiến trình.

`host_suitable_for_cve_timing` vẫn là `false`: đây là workload stand-in tổng hợp, không phải phép đo CVE.
Record OpenSSL thật (`data/public-corpus/D6/openssl-cve-2024-13176-timing.json`) **không** bị chạm tới trong
phiên này; nó vẫn là kết quả null (`detectable=false`) của lần đo 16/12/2026.

Tái sinh: `python -m lab.corpus.d6_timing` (trong container; ~5 s).

---

## 3. D2 — `cpu_cycles` / `cpu_seconds` / `memory_bytes` (mục 1.a.3)

`data/public-corpus/D2/ecdlp-benchmarks.json` có 120 dòng (121 dòng của CSV gồm cả header).

**`cpu_cycles` đã đo được** — bộ đếm `perf_event_open(PERF_COUNT_HW_CPU_CYCLES)` trên chính thread gọi solver
của tiến trình con cô lập (`exclude_kernel | exclude_hv`), mở được khi container đo chạy bằng
`--user 0:0 --cap-add PERFMON`:

> `{"type": "perf_event_open(PERF_COUNT_HW_CPU_CYCLES)", "scope": "calling thread of the isolated child,
> exclude_kernel|exclude_hv", "requires": "CAP_PERFMON or CAP_SYS_ADMIN when kernel.perf_event_paranoid >= 2"}`

Container mặc định (không đặc quyền) vẫn bị từ chối và khi đó cột quay về `null` kèm lý do nguyên văn
(`perf_event_open(CPU_CYCLES) refused: errno 1 (EPERM: Operation not permitted);
kernel.perf_event_paranoid=4; no CPU-cycle counter in this container`) — không ước lượng, không điền 0.
`measurement.cpu_cycles` ở mức corpus vẫn `null` vì corpus không định nghĩa số chu kỳ tổng hợp; giá trị đo nằm ở
từng dòng và ở `summary.median_cpu_cycles`.

Kiểm tra chéo (hai bộ đếm độc lập quanh cùng một lời gọi solver): `cpu_cycles / cpu_seconds` của 120 dòng nằm
trong 2,66–2,98 GHz (median 2,93 GHz); `timer_ticks / cpu_cycles` có median 0,00849 ≈ 25 MHz / 2,95 GHz.

**Bốn trường đo được thật đã được đo** cho đúng 120 ô (curve × algorithm × trial), mỗi ô trong **một tiến
trình Python riêng** (`lab/corpus/d2_benchmark.py --measure-cell`), vì `ru_maxrss` là mốc cao nhất của cả tiến
trình nên không thể quy cho từng ô nếu chạy chung:

- `cpu_cycles` — `perf_event_open(PERF_COUNT_HW_CPU_CYCLES)` quanh lời gọi solver (container đo có
  `CAP_PERFMON`).
- `cpu_seconds` — `resource.getrusage(RUSAGE_SELF)` (user + sys) quanh lời gọi solver; kèm `cpu_user_seconds`
  và `cpu_sys_seconds`.
- `memory_bytes` — `ru_maxrss` (peak RSS) của tiến trình solver cô lập, sau lời gọi solver;
  `memory_baseline_bytes` là cùng mốc đó **ngay trước** lời gọi.
- `timer_ticks` — `cntvct_el0` 25 MHz quanh lời gọi solver (bộ đếm thời gian tần số cố định, **không phải**
  chu kỳ CPU; `timer_ticks_counter.is_cpu_cycles = false`).

| curve | thuật toán | median `operations` (lịch sử) | median `cpu_cycles` (đo 18/12) | median `cpu_seconds` (đo 18/12) | median `timer_ticks` | `container_success_rate` |
|---|---|---|---|---|---|---|
| toy16 | bsgs | 418,5 | 1 585 446,5 | 0,0005655 | 13 807 | 1,0 |
| toy16 | rho | 816,0 | 4 845 052,5 | 0,0016675 | 41 355 | 1,0 |
| toy20 | bsgs | 1 208,5 | 5 563 518,5 | 0,0019170 | 47 648 | 1,0 |
| toy20 | rho | 2 688,0 | 14 472 636 | 0,0049165 | 122 549,5 | 1,0 |
| toy24 | bsgs | 4 924,5 | 24 463 976 | 0,0083145 | 207 149 | 1,0 |
| toy24 | rho | 12 817,5 | 88 163 628,5 | 0,0296665 | 741 490,5 | 1,0 |

Giới hạn cần nói thẳng:

- `memory_bytes` nằm trong 26 423 296 – 26 722 304 byte và **bằng đúng `memory_baseline_bytes` ở cả 120 dòng**
  (chênh lệch lớn nhất = 0). Nói cách khác: trên các đường cong toy này, BSGS/rho không đẩy mốc RSS của tiến
  trình lên trên mức interpreter + import `lab`. Đây là phép đo trung thực của *peak RSS của tiến trình
  solver*, không phải của riêng cấp phát của thuật toán; muốn tách phần cấp phát của thuật toán thì phải đo
  bằng `tracemalloc` trong một lượt chạy riêng (chưa làm).
- `operations` và `wall_time_s` **không** bị đo lại: chúng là lần chạy baseline-A đã commit (Apple M1).
  `container_operations` là số phép toán nhóm của lần chạy lại trong container, trên khóa khác
  (`sha256("D2|curve|algorithm|trial")`), nên hai con số khác nhau là đúng.
- `cpu_cycles`/`cpu_seconds`/`timer_ticks`/`memory_bytes` thay đổi giữa các lần chạy — chúng là phép đo, không
  phải vector tái lập bit-for-bit.
- `cpu_cycles` là chu kỳ của host aarch64 này (PMU của ARM), không phải của x86_64; container đo của lần tái
  sinh này chạy bằng root kèm `CAP_PERFMON`, khác với container không đặc quyền dùng cho phần còn lại của lab.
  Lệnh và log thô: `docs/report/verification/d2-cpu-cycles-2026-12-18.txt`.

**Vì sao không thêm dòng cho đường cong chuẩn.** ECDLP tổng quát trên P-256/secp256k1 cần ~2^128 phép toán
nhóm, không khả thi trong corpus này; và không tồn tại phiên bản "cỡ nhỏ" trung thực của một đường cong
chuẩn — một dòng như vậy chỉ có thể là phép tính không thể chạy, hoặc một đường cong toy đội tên đường cong
chuẩn. Vì vậy `measurement.source_scope` giữ nguyên phát biểu "standard curves … intentionally not benchmarked";
solver exhaustive (`lab/baselines/ecdlp/exhaustive.py`) vẫn được khai báo trong `solver_implementations` nhưng
không thuộc 120 dòng lịch sử.

Tái sinh: `make corpus-d2-perf` — target đã commit chạy đúng lệnh `sudo -n docker run --rm --user 0:0 --cap-add PERFMON -v "$PWD":/w -w /w ecclab/lab python -m lab.corpus.d2_benchmark`
(~42 s cho 120 tiến trình con), rồi `python -m lab.corpus.registry` để cập nhật `sha256`/`size` của D2. Không có
`CAP_PERFMON` thì cột `cpu_cycles` quay về `null` kèm lý do `EPERM` — không ước lượng.

---

## 4. Registry

`data/public-corpus/registry.json` được tái sinh **trong container** sau khi mọi thay đổi corpus xong:

```
python -m lab.corpus.registry
```

D8 giờ có 9 artifact (4 ctf-style + 5 low-entropy/PRNG). `lab/tests/test_corpus_registry.py` so registry đã
commit với bản dựng lại, nên bước này là bắt buộc sau mỗi thay đổi corpus.

---

## 5. Kiểm chứng của phiên này

```
pytest -q -p no:cacheprovider lab/tests/test_corpus_registry.py lab/tests/test_corpus_d1_d6.py \
       lab/tests/test_track_e_experiments.py lab/tests/test_corpus_d8.py
```

Không chạy lại các test ngoài phạm vi corpus. Trong **phiên tái sinh corpus** (`45eb7f4`) các tài liệu dùng chung
(`docs/spec/README.md`, `docs/report/*`, `docs/experiments/acceptance.md`) không được sửa, nên những câu nói về D2/D6
trong đó có thể đã cũ **ở thời điểm đó**; các commit sau đó đã cập nhật lại chúng, và ví dụ cũ "`cpu_cycles`/
`memory_bytes` vẫn `null` ở cả 121 dòng" không còn đúng (cả 120 dòng `trials` của D2 đều có giá trị đo).

---

## 6. D1 — tái sinh là **hai bước** (19/12/2026)

`data/public-corpus/D1/curves.json` không được sinh bởi một lệnh duy nhất:

```
python -m lab.tools.gen_toy_curves --bits 16,20,24,28,32 --seed 2026   # bước 1
python -m lab.corpus.d1_enrich                                          # bước 2
```

- **Bước 1** (`lab/tools/gen_toy_curves.py`) sinh các đường cong toy bậc nguyên tố (tìm bậc bằng BSGS trên
  khoảng Hasse; với `p < 2^20` còn đối chiếu bằng đếm brute-force nên nhãn `generator` là
  `bsgs-hasse+brute`, còn lại là `bsgs-hasse`) cộng ba đường cong chuẩn `P-256`, `secp256k1`, `P-521`, và ghi
  thẳng `D1_PATH` — tệp lúc này **chưa** có trường nào của Revised spec §12 D1.
- **Bước 2** (`lab/corpus/d1_enrich.py`) thêm bốn đường cong dạy học (`unsafe-smooth20`, `unsafe-anomalous13`,
  `unsafe-singular14`, `unsafe-supersingular14` — chỉ phân loại, không hiện thực tấn công) và mọi trường dẫn
  xuất: `#E`, `subgroup_n`, `cofactor_h`, `largest_prime_factor`, `category`, `discriminant_ok`,
  `generator_on_curve`, `n_prime`, `generic_security_bits`, `anomalous`, `embedding_degree`.

Chạy **một mình** bước 1 sẽ để lại corpus thiếu cả bốn đường cong dạy học lẫn các trường bắt buộc, nên tài liệu
này ghi rõ cả hai lệnh. Ngày 19/12/2026 cả hai bước đã được chạy lại trong container `ecclab/lab`: tệp thu được
**trùng byte** với bản đã commit (`sha256` `01967ead8c508186…`, 11 126 byte). Tính chất đó được khoá bằng
`lab/tests/test_corpus_d1_d6.py::test_d1_is_rebuilt_byte_for_byte_by_the_documented_two_step_pipeline`
(bước 1 dựng vào thư mục tạm, bước 2 làm giàu, rồi so với tệp đã commit), còn
`test_d1_toy_curves_are_regenerated_by_the_committed_generator` giữ riêng nhãn `generator` của từng đường cong
toy. D1 là corpus **dữ liệu**, nên "tái lập" ở đây là bit-for-bit — khác với D2 và D6 là corpus phép đo.
