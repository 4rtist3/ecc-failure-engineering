# Track F — Timing side-channel

## Giới hạn host (đọc trước)

Đề bài yêu cầu host **Linux x86_64** có pin core và tắt turbo để đo trung thực tín hiệu timing
~300 ns của CVE. Host dùng để đo ở đây là **Linux aarch64** (`Linux 7.0.0-1013-oracle`, ARM), bộ
đếm thô `clock_gettime(CLOCK_MONOTONIC)` với độ phân giải **đo được 40,00 ns**, không pin core,
không tắt turbo ⇒ `host_suitable_for_cve_timing = false`.

Vì vậy phương pháp được thiết lập đầy đủ trên **đối chứng tổng hợp** (synthetic) và trên **âm tính
đối chứng P-256 thật**, còn phép đo CVE trung thực trên x86_64 (mục 1.a.7 của
`docs/report/independent-review.md`) **chưa đo** — không có số liệu nào cho nó trong tài liệu này.
Bản ghi OpenSSL 3.0.15/3.0.16 đo ở mức detection (null) được trình bày riêng ở mục cuối.

## Đo cái gì, không đo cái gì (phạm vi trung thực)

| Tuyên bố | Trạng thái |
|---|---|
| Ký ECDSA thật của OpenSSL 3.0.15 (vulnerable) và 3.0.16 (patched), CVE-2024-13176 | **Đo ở mức detection** (`lab/track_f/openssl_adapter.py`, bản build từ `deploy/docker/openssl.Dockerfile`, P-521): null, `detectable=false` — xem mục cuối |
| Bộ đếm | `clock_gettime(CLOCK_MONOTONIC)` (do chính probe báo cáo), độ phân giải đo được 40 ns — cùng mức tick 25 MHz mà bản ghi D6 ghi là `arm_cntvct_el0`; thô, **KHÔNG phải RDTSC**, không phải bộ đếm chu kỳ |
| `host_suitable_for_cve_timing` | **false** (host ARM, không pin core/turbo) |
| Mức | **detection**: hai phân phối thời gian ký có khác nhau không? |
| Trích khóa / khôi phục HNP từ timing OpenSSL thật | **Không làm, không tuyên bố** (`key_extraction_attempted=false`, `key_recovered=false`) |
| Timing CVE ~300 ns trung thực trên Linux x86_64, pin core, tắt turbo | **Chưa đo** — còn mở (mục 1.a.7) |

## Bằng chứng đo ngày 18/12/2026

Artifact: `runs/track-f/20261218T091340Z/` (`collection.json`, `analysis.json`,
`collection_ct.json`, `analysis_ct.json`, `fixed_retest.json`, `holdout.json`, `probe.json`,
`environment.json`, `p256_control.json`). Thư mục `runs/` nằm trong `.gitignore`, nhưng **8/9 file đó
đã được commit** tại `evidence/track-f/20261218T091340Z/` (`kind = track-f-evidence`, 8 mục trong
`evidence/index.json`): 6 file nguyên byte, `probe.json` và `p256_control.json` được viết lại đường dẫn tuyệt đối;
riêng `environment.json` không được sao chép (không `environment.json` nào nằm trong `evidence/` — xem §2 của
`evidence/README.md`). Tái lập bằng một lệnh (trong container `ecclab/lab`):

```
python -m lab.track_f.experiments.evidence_run --extra-probe-json /w/runtime/track_f/host-native-probe.json
```

`--extra-probe-json` là **tuỳ chọn**: nó chỉ đính kèm thêm kết quả của probe được biên dịch bằng gcc
của chính host (ngoài container). File đó được tạo bằng
`gcc -O2 -o runtime/track_f/probe-host-native lab/track_f/probe/probe.c && ./runtime/track_f/probe-host-native timer`
rồi bọc output vào JSON (`{"built_by": ..., "compiler": ..., "command": ..., "output": <output>}`); bỏ
tham số thì `probe.json` chỉ còn probe biên dịch trong container. `runtime/` cũng bị `.gitignore`.

Raw trace **không** được ghi vào `runs/` (chúng chứa bit lớp = truth); truth nằm ở `runtime/truth/`.
Mọi số dưới đây đọc được từ artifact trên.

### F01 — Native probe + hiệu chuẩn timer trên host này

| Trường | Giá trị đo được | Nguồn |
|---|---|---|
| Nguồn probe | `lab/track_f/probe/probe.c` (trường `probe_source`) | `probe.json` |
| Binary đã biên dịch | `runtime/track_f/probe` — `probe_sha256` là sha256 của **binary** (`probe_binary`), không phải của `probe.c`, nên đổi mỗi lần biên dịch lại và không được trích dẫn như hash của mã nguồn | `probe.json` |
| Trình biên dịch (pipeline lab) | `gcc (Debian 12.2.0-14+deb12u1) 12.2.0` (trong container `ecclab/lab`) | `probe.json` |
| Backend timer | `clock_gettime(CLOCK_MONOTONIC)` — **không phải RDTSC** (`timer_backend_is_rdtsc=false`) | `probe.json` |
| Độ phân giải đo được | **40,00 ns** ("measured in C: median of smallest observed increments") | `probe.json` |
| Host | `Linux 7.0.0-1013-oracle`, `aarch64` | `environment.json` |
| `host_suitable_for_cve_timing` | **false** — "not Linux x86_64; timer resolution ~40.00 ns, no core pinning/turbo control" | `probe.json`, `environment.json` |
| Lượng tử hoá của trace | 400 trace, min 1960 ns, max 4000 ns, gcd 40 ns, **400/400 giá trị là bội số của tick 40 ns** | `probe.json` (`quantization`) |
| Probe biên dịch bằng gcc của host (13.3.0), chạy ngoài container | cùng backend `clock_gettime(CLOCK_MONOTONIC)`, cùng **40,00 ns** | `probe.json` (`host_native_probe`) |

`quantization` ghi lại **tỉ lệ đo được** (`fraction_multiples_of_tick`) chứ không giả định 1.0: bộ
đếm thô thể hiện rõ trong dữ liệu, nhưng đây là số đo của lần chạy này, không phải một đảm bảo.

Probe chỉ đo vùng target trong C; ước lượng min qua các lần lặp trong giảm nhiễu scheduler; IO/log
nằm ngoài vùng đo.

### F02–F03 — Đối chứng tổng hợp (synthetic)

Hai target tổng hợp trong `lab/track_f/probe/probe.c`: **vuln** (công việc phụ thuộc bit bí mật —
một nhánh rẽ phụ thuộc dữ liệu) và **ct** (constant-time, cùng công việc). Đo trên 400 trace mỗi
target (`scale=1000`, `trials=50`, seed 1):

| Đối chứng | median bit=0 | median bit=1 | chênh | so với độ phân giải | Nguồn |
|---|---|---|---|---|---|
| dương (vuln) | 1960 ns | 3960 ns | **2000 ns** | 50× độ phân giải 40 ns ⇒ phát hiện được | `analysis.json` |
| âm (ct) | 3960 ns | 3960 ns | **0 ns** | không tách được | `analysis_ct.json` |

Tín hiệu dương ở cỡ µs, cao hơn hẳn độ phân giải timer, chứng minh phương pháp đủ nhạy cho câu hỏi
đang xét. Đây là tín hiệu hiệu chuẩn **tổng hợp**, **không phải** tái hiện CVE.

### F04–F05 — Thu thập + thống kê

Thu thập (`experiments/collect_run.py`) dùng thứ tự lớp **cân bằng trộn tất định theo seed**
(`order=interleaved`, `order_detail="balanced classes shuffled deterministically from seed"`) để
khử trôi chậm mà không tạo mẫu luân phiên cố định, giữ mọi raw trace, và chốt quy tắc loại trừ
(`ns<=0`) trước khi chạy; manifest ghi build/host/time/source/order. Phân tích (`analysis.py`)
quyết định phát hiện bằng **effect size + CI trước**, p-value sau (n = 200/lớp, scale 1000):

| Target | effect size | CI của chênh median | Mann–Whitney p | detected | Nguồn |
|---|---|---|---|---|---|
| vuln | 2,0 | [2000, 2000] ns (loại 0) | 1,55e-77 | **có** | `analysis.json` |
| ct | 0 | [0, 0] ns | 0,866 | **không** (giới hạn nhạy 40 ns) | `analysis_ct.json` |

Kết quả null (ct) được báo cáo kèm giới hạn nhạy; **không** kết luận "không rò" từ p>0.05.

### Held-out FP/FN (mục 1.b)

FP/FN và accuracy dưới đây **không phải in-sample**: `lab/track_f/holdout.py` chia theo thứ tự thu
thập — nửa đầu là **train** (học ngưỡng), nửa sau là **holdout** (chấm điểm). Nhãn của nửa holdout
không bao giờ được đưa cho bộ học ngưỡng (`holdout_labels_used_for_threshold: false`), và có test
lật toàn bộ nhãn holdout để kiểm ngưỡng **không đổi** (`lab/tests/test_track_f_holdout.py`).

| Target | Chế độ ngưỡng | Ngưỡng | n train / holdout | Lớp ở holdout | FP | FN | Accuracy (CI 95 %) | Đạt ngưỡng 0,9 |
|---|---|---|---|---|---|---|---|---|
| vuln | không nhãn (2-cluster, chiều cố định) | 2960 ns | 200 / 200 | 103 / 97 | **0,0** | **0,0** | **1,0** ([0,981; 1,0]) | có |
| vuln | nhãn train (trung vị 2 lớp) | 2960 ns | 200 / 200 | 103 / 97 | 0,0 | 0,0 | 1,0 | có |
| ct | không nhãn | 3940 ns | 200 / 200 | 103 / 97 | 0,990 | 0,010 | **0,485** ([0,417; 0,554]) | không |
| ct | nhãn train | 3960 ns | 200 / 200 | 103 / 97 | 0,990 | 0,010 | 0,485 | không |

Nguồn: `holdout.json`, `analysis.json`, `analysis_ct.json` (18/12/2026).

Đọc bảng null (ct) đúng cách: hai lớp của target hằng số-thời-gian có cùng median (3960 ns,
CI [0, 0]) nên ngưỡng rơi vào đúng một cụm và bộ phân loại dự đoán bit 1 cho **198/200** trace của
holdout (`tp=96, fp=102, tn=1, fn=1`) ⇒ FP ≈ 1, FN ≈ 0 và accuracy ≈ tỉ lệ lớp (0,485). Đó là hành
vi thoái hoá của một kênh không có tín hiệu, **không** phải cảnh báo giả: verdict phát hiện là
`not_detected` và cổng HNP vẫn đóng.

### F06 — Translator + cổng HNP

Kênh được nối end-to-end trên dữ liệu tổng hợp: mỗi chữ ký ECDSA được sinh với MSB nonce bằng bit
lớp, và probe rò bit đó. `identify_leak` học ngưỡng trên nửa đầu **không nhãn**, chiều cố định theo
giả thuyết rò (chậm hơn ⇒ bit 1), rồi **xác minh trên holdout** (≥0,9) trước khi coi là `nonce_msb`.
Trên artifact 18/12: vuln ⇒ `quantity=nonce_msb`, `validated=true`, `holdout_accuracy=1.0`,
ngưỡng 2960 ns, 200 train / 200 holdout; ct ⇒ `unverified`, `validated=false`,
`holdout_accuracy=0.485` ⇒ cổng đóng. `to_constraint_and_recover` chỉ chọn những chữ ký **dự đoán
từ timing** là có dải đỉnh bằng 0 để đưa vào lattice HNP M6 (`lab.track_e.recover_msb`), nên khôi
phục khóa tiêu thụ chính quan sát timing (`timing_threaded=true`). Mọi thứ ở đây là **tổng hợp** —
tín hiệu timing là một nhánh đã hiệu chuẩn, không phải kênh CVE thật. Xem
[docs/adr/0010-track-f-timing.md](../adr/0010-track-f-timing.md).

### F07 — Re-test bản fixed + kết luận hai mức

Bản constant-time được đo lại trên cùng host/ngân sách và báo cáo **hai mức độc lập**
(`fixed_retest.json`):

| Mức | Kết quả |
|---|---|
| phát hiện rò | `not_detected` (giới hạn nhạy 40 ns) |
| khôi phục khóa | `not_attempted` (cổng đóng, không có leak được xác minh) |

`p>0.05` không chứng minh không có rò; kết quả bị chặn bởi độ phân giải timer và số lần thử. Tổng
hợp và đo thật được giữ tách biệt.

### Âm tính đối chứng trên backend P-256 (mục 1.b)

Cùng pipeline đo (thứ tự lớp cân bằng trộn theo seed, ước lượng min qua `trials` lần lặp, đồng hồ
ns, `analysis.analyze` + bộ phân loại held-out), nhưng target là **phép nhân vô hướng thật k·G trên
P-256** (đường cong lấy từ `lab/common/curves.py::load_d1()`), với nonce do pipeline chọn nên **bit
lớp chính là MSB nonce**. Vùng đo chỉ gồm phép nhân vô hướng; phần ghép `r`, `s` và hashing nằm
ngoài vùng đo. Backend: libcrypto **OpenSSL 3.0.22** của container (không phải build CVE 3.0.15/3.0.16
— đây là âm tính đối chứng cho pipeline, không phải tái hiện CVE).

* `ct` — `EC_POINT_mul` của OpenSSL (nhân vô hướng constant-time): implementation P-256 **đúng**.
* `nct` — double-and-add cổ điển dựng từ `EC_POINT_dbl`/`EC_POINT_add`, rẽ nhánh theo bit nonce:
  implementation **không** constant-time, chỉ dùng làm tham chiếu để chứng minh cùng pipeline vẫn
  phát hiện được chênh timing thật trên số học P-256.

Đo 200 trace mỗi ô (`n_per_class=100`, `trials=30`, seed 1):

| Phân phối nonce | Backend | median lớp 0 / lớp 1 | chênh | CI chênh median | p | detected | Holdout: acc (CI 95 %) / FP / FN | Cổng |
|---|---|---|---|---|---|---|---|---|
| bit lớp = **đúng MSB nonce** (`zero_msb_bits=1`) | `ct` (đúng) | 107 201 / 107 201 ns | 0 ns | [−39,0; 39,5] | 0,476 | **không** (giới hạn nhạy 78,5 ns) | 0,50 ([0,404; 0,596]) / 0,469 / 0,529 | `unverified` |
| bit lớp = đúng MSB nonce | `nct` (naive) | 494 983,5 / 498 363 ns | 3 379,5 ns | [−239,5; 7 761,0] | 0,0134 | **không** (giới hạn nhạy 8 000,5 ns) | 0,55 ([0,452; 0,644]) / 0,510 / 0,392 | `unverified` |
| lớp 0 = nonce có 128 bit đỉnh bằng 0 | `ct` (đúng) | 107 200 / 107 201 ns | 1 ns | [0,0; 1,0] | 0,121 | **không** (giới hạn nhạy 40 ns) | 0,54 ([0,443; 0,634]) / 0,694 / 0,235 | `unverified` |
| lớp 0 = nonce có 128 bit đỉnh bằng 0 | `nct` (naive) | 247 581,5 / 496 343,5 ns | 248 762 ns | [245 281,0; 252 922,5] | 2,56e-34 | **có** | 1,0 ([0,963; 1,0]) / 0,0 / 0,0 | `nonce_msb` (validated) |

Nguồn: `p256_control.json` (18/12/2026).

Kết luận đọc được từ bảng:

* **Implementation P-256 đúng (constant-time) không cho tín hiệu phân biệt** trên cùng pipeline, kể
  cả khi hai lớp nonce khác nhau tới 128 bit độ dài — đây chính là âm tính đối chứng.
* Cùng pipeline đó **vẫn phát hiện** chênh timing thật trên số học P-256 khi implementation không
  constant-time (`nct`, 128 bit): chênh median 248 762 ns, CI loại 0, p = 2,56e-34, holdout accuracy
  1,0, FP/FN = 0,0/0,0 ⇒ kết quả null ở dòng `ct` không phải do pipeline mất nhạy.
* Ở mức một bit MSB, implementation naive **cũng** không bị phát hiện (chênh median 3 379,5 ns nhưng
  CI [−239,5; 7 761,0] chứa 0; giới hạn nhạy 8 000,5 ns): nhiễu số bit bật của nonce lấn át chênh
  một bit. Đây là kết quả null trung thực của pipeline ở cỡ mẫu này, không phải bằng chứng
  implementation naive "không rò".

Kiểm tra tính đúng của backend (cùng artifact): 200/200 điểm `x(k·G)` khớp `lab/common/ec.py::mul`
(affine, độc lập với libcrypto), hai backend cho cùng điểm trên mọi nonce, và 6/6 chữ ký ECDSA ghép
từ `r` **đo được** xác minh hợp lệ. Nonce là bí mật của thí nghiệm nên **không** nằm trong artifact
(chỉ có `nonces_sha256`); chúng nằm ở `runtime/truth/track-f-p256/`.

## Đo thật trên OpenSSL 3.0.15 / 3.0.16 (D6, mức detection)

Bản ghi đã commit `data/public-corpus/D6/openssl-cve-2024-13176-timing.json` (sinh bởi
`make track-f-openssl` trong image `ecclab/openssl`, hai build từ tarball pin sha256) đo ký ECDSA
P-521 trên **OpenSSL 3.0.15 (vulnerable)** và **3.0.16 (patched)**, 3000 chữ ký mỗi build, bộ đếm
`arm_cntvct_el0` 25 MHz (40 ns/tick), `host_suitable_for_cve_timing=false`:

* median 5 157 560 ns (vuln) so với 5 152 320 ns (patched) ⇒ chênh 5 240 ns (0,10 %);
* `exceeds_tick=true` nhưng `p10_p90_disjoint=false` ⇒ **`detectable=false`** (kết quả null);
* `key_extraction_attempted=false`, `key_recovered=false`.

**Tái đo 18/12/2026 (kiểm chứng lệnh sinh record, không ghi đè artifact đã commit).** Chạy lại đúng lệnh
`python -m lab.track_f.openssl_record --iters 3000` trong image `ecclab/openssl` với `--out` trỏ ra
`runtime/track_f/` (thư mục bị `.gitignore`): median 5 226 220 ns (vuln) so với 5 211 820 ns (patched),
chênh 14 400 ns (0,276 %), `detectable=false`, `host_suitable_for_cve_timing=false`. Kết luận **tái lập**
(kết quả null, không phát hiện được); median tuyệt đối dịch ~1,3 % so với bản commit vì host đo dùng chung
CPU — đó chính là lý do record giữ `detectable=false` thay vì một ngưỡng phát hiện. Bản commit
`data/public-corpus/D6/openssl-cve-2024-13176-timing.json` (16/12/2026) được **giữ nguyên** để mọi số trích
dẫn trong tài liệu khớp artifact; lần tái đo này chỉ chứng minh lệnh sinh record chạy lại được.

Vì vậy ở đây **không** tuyên bố CVE-2024-13176 quan sát được hay không quan sát được trên host này.
Dossier `D7/CVE-2024-13176.json` phản ánh trung thực: trạng thái **`blocked`** (đã đo build thật,
null ở mức detection, host không phù hợp, không trích khóa).

**`make cycle TRACK=F` KHÔNG phải phép đo này.** Vòng lặp cycle (`run_track` F) đo **probe tổng hợp**
(`lab/track_f/probe/probe.c`, target `vuln` ↔ `ct`, không có số học EC) để vulnerable → fixed →
re-attack đóng lại bằng cùng một tấn công; manifest ghi đúng như vậy (`build: lab/track_f/probe/probe.c …`,
`curve: none (synthetic timing target…)`).

## Còn mở

* **Mục 1.a.7 — Track F trên x86_64 có pin core: chưa đo.** Host hiện tại là aarch64
  (`host_suitable_for_cve_timing=false`, độ phân giải đo được 40,00 ns). Cần runner/VM x86_64 với
  `taskset` + tắt turbo và ghi record mới vào D6; không có số liệu nào ở đây thay cho nó.
* Trích khóa từ timing OpenSSL thật: không làm, không tuyên bố.
* Spike M1 trước đây (Apple M1, `mach_absolute_time`): số của lần đo cũ **không có artifact trong
  repo** (không commit) nên không kiểm chứng lại được; tài liệu này không dùng lại các số đó — mọi
  số ở trên là đo lại trên host aarch64 ngày 18/12/2026.
* Bằng chứng `runs/track-f/**` chỉ có trên host đo (`.gitignore`); bản sao đã biên tập của run
  `20261218T091340Z` (8 file, không gồm `environment.json`) nằm ở `evidence/track-f/20261218T091340Z/` —
  xem mục D4 của `docs/report/independent-review.md`.
