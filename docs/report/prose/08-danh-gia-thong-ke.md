### 8.1 Cách đọc các con số trong báo cáo

Chương này không thêm thí nghiệm mới; nó đặt mọi con số của các chương trước vào một khung đọc thống nhất, và nói rõ chỗ nào khung đó **không** đủ để kết luận.

Báo cáo dùng ba loại số, và người đọc cần biết mình đang đọc loại nào:

- **Số đo** — đọc được từ artifact: median thời gian, số truy vấn oracle, số phép toán nhóm, tỉ lệ thành công, độ chính xác trên holdout. Đây là loại số duy nhất được dùng để kết luận.
- **Số mô hình** — ước lượng từ tham số đại diện, ví dụ bảng `W_eff` ở chương 2. Bảng đó ghi rõ nó là *model estimate*, không phải số đo.
- **Số trích dẫn từ đề bài** — các mốc công bố (PuTTY, Minerva, TPM-FAIL). Chúng đã được đối chiếu với bản gốc ngày 20/12/2026 (mục 10.8) nhưng vẫn **không** được dùng làm mục tiêu phải đạt.

Bốn quy tắc thống kê được áp dụng xuyên suốt:

1. **Lưới tham số chốt trước khi chạy.** Sweep của Track E dùng `run_e.GRID` cố định; việc tinh chỉnh và tập holdout được tách riêng.
2. **Giữ mọi trial, kể cả thất bại.** Tỉ lệ thành công luôn đi kèm số trial và khoảng tin cậy Wilson 95%; các cấu hình quá ít dữ liệu (ví dụ 8-bit/4 chữ ký) được giữ lại với tỉ lệ 0,0 chứ không bị xoá.
3. **Quyết định bằng cỡ hiệu ứng và khoảng tin cậy trước, p-value sau.** Mọi bảng phân tích đều ghi `ci_also_reported_not_only_p = true`.
4. **Kết quả null luôn đi kèm giới hạn nhạy.** `p > 0,05` không được dịch thành "không có rò rỉ"; nó chỉ nói rằng ở cỡ mẫu và độ phân giải này, không phân biệt được.

### 8.2 Tổng hợp run và bản bằng chứng trong `evidence/`

Bảng tổng hợp run ở đầu chương 4 (track, tổng run, phân bố theo status) được sinh từ `evidence/run-index.json` — phép chiếu **đã commit** của mọi `runs/**/manifest.json` trên host đo, kể cả `failed` và `timed_out` — nên bảng tái lập được từ một bản clone sạch, nơi `runs/` không tồn tại (dashboard đọc `runs/` sống và chỉ quay về index này khi thiếu `runs/`). Bản bằng chứng trong `evidence/` chỉ giữ phần chọn lọc: 12 manifest gồm bốn vòng lặp `cycle` và hai run phía của mỗi track, cộng các artifact độc lập (sweep N, sweep Q, lưới E05, hồ sơ lattice, bộ bằng chứng Track F, stdout thô của các CVE reproduction). Vì vậy hai con số khác nhau là đúng và không mâu thuẫn: index là toàn bộ lịch sử run, `evidence/` là bản biên tập của bốn vòng lặp mới nhất.

Bốn vòng lặp trong `evidence/cycles/*/cycle.json` cho cùng một verdict `fixed_verified`, và mỗi vòng ghi `attack_unchanged = true` cùng `parameter_changed` là đường dẫn tệp hồ sơ trước/sau:

| Track | Trước (hồ sơ lỗi) | Sau (hồ sơ `fixed`) | Verdict |
|---|---|---|---|
| D | `D_missing_validation` → `recovered`, 111 truy vấn, 5/5 residue | `fixed` → `blocked`, 111 truy vấn, 0/5 residue, `rejected = {3, 7, 11, 37, 53}` | `fixed_verified` |
| E | `E_nonce_bias` → `recovered`, 10/10 seed | `fixed` → `blocked`, 0/10 seed | `fixed_verified` |
| F | `F_vulnerable_build` → `detected` | `fixed` → `not_detected` | `fixed_verified` |
| G | `G_weak_policy` → `accepted_invalid` | `fixed` → `enforced` | `fixed_verified` |

Điểm quan trọng của bảng này không phải là bốn chữ `fixed_verified`, mà là ở chỗ **tấn công giữ nguyên** ở cả hai lần: cùng solver, cùng corpus, cùng seed, cùng ngân sách; khác biệt duy nhất là tệp tham số. Đó mới là điều biến một vòng lặp thành bằng chứng nhân quả thay vì hai lần chạy độc lập.

### 8.3 Thống kê theo từng track

**Track D.** Vòng lặp trong `evidence/` cho 111 truy vấn oracle ở cả hai phía. Bản lỗi khôi phục 5/5 residue nhóm con (bậc 3, 7, 11, 37, 53; tích 452 991 > 65 357 nên ghép CRT trên modulus vượt bậc nhóm), bản vá khôi phục 0/5 và ghi đủ năm bậc đó vào tập `rejected` (tập `ambiguous` rỗng) — tức bản vá không "che" kết quả, nó vẫn trả lời nhưng trả lời từ chối. Cách phân loại là một chính sách duy nhất cho mọi solver của Track D (`lab/track_d/solver/orders.py`): đúng một guess được chấp nhận thì bậc đó được **ghim** (`pinned`), hai guess trở lên thì **mơ hồ** (`ambiguous`, không bao giờ đoán), không guess nào thì bị **từ chối** (`rejected`). Số truy vấn không đổi giữa hai lần chạy, nên chi phí của việc vá là bằng không về mặt truy vấn.

**Track E.** Vòng lặp trong `evidence/` (`evidence/track-e/*/sweep.json`) dùng 10 seed, 6 chữ ký, 8 bit cao của nonce bằng 0, đường cong `toy32`: bản lỗi khôi phục 10/10 (`success_rate = 1,0`), bản vá 0/10. Cả hai tệp ghi `failures_kept = true` và `claims_rejected = 0`, nghĩa là không có lời khai nào của solver bị evaluator bác bỏ. Với 10/10, khoảng tin cậy Wilson 95% là [0,72; 1,0] — đủ để nói "cấu hình này luôn thành công trong 10 lần thử", nhưng **không** đủ để nói tỉ lệ thành công thật là 1,0. Các cấu hình rộng hơn của sweep (8-bit/4 chữ ký: 0,0 [0; 0,28]; 6-bit/8 chữ ký: 1,0; secp256k1 với 24 và 40 chữ ký) được trình bày ở mục 4.2 và đều giữ lại cả thất bại. Phép đo khử biến (ablation) trên chính chuỗi tấn công lattice — giữ cố định dữ liệu, seed và ngân sách, chỉ gỡ đúng một thành phần — nằm ở mục 4.2.6; nó trả lời câu hỏi mà sweep không trả lời được: thành phần nào của pipeline quyết định kết quả.

**Track F.** Có hai đợt đo trong ngày 19/12/2026 và báo cáo giữ cả hai. Vòng lặp trong `evidence/` (`make cycle TRACK=F`, `evidence/track-f/*/analysis.json`): `vuln` median 2000 ns so với 3960 ns, chênh 1960 ns, CI [1960; 1960], p ≈ 9,6·10⁻⁷⁹, cỡ hiệu ứng 1,96, FP/FN = 0,0/0,0 ở ngưỡng 2980 ns (holdout 200/200, accuracy 1,0, CI [0,981; 1,0]); `ct` chênh 0 ns, p ≈ 0,36, `detected = false`, giới hạn nhạy 40 ns. Đợt đo bằng chứng (`lab.track_f.experiments.evidence_run`, `evidence/track-f/20261219T034715Z/`, xem `docs/experiments/track-f.md`): `vuln` median 1960 ns so với 3960 ns, chênh 2000 ns, CI [2000; 2000], p = 1,19·10⁻⁸², cỡ hiệu ứng 2,0; `ct` chênh 0 ns, p = 0,390. Đợt sau bổ sung những thứ vòng lặp không có: **âm tính đối chứng trên số học P-256 thật** (mục 4.3.5), probe hiệu chuẩn timer (mục 4.3.1) và bảng holdout ở cả bốn ô (mục 4.3.3). Cả hai đợt đều trên host aarch64, không ghim nhân, `host_suitable_for_cve_timing = false`.

Một chi tiết của bản vá trong vòng lặp của `evidence/` cần được đọc đúng: `analysis.json` của target `ct` ghi `false_positive_rate = 0,981` và `false_negative_rate = 0,021` tại ngưỡng 3960 ns (holdout accuracy 0,485, CI [0,417; 0,554]). Ngưỡng đó trùng với median của **cả hai** lớp, nên bộ phân loại dự đoán bit 1 cho gần như mọi vết; đây là hành vi thoái hoá của một kênh không có tín hiệu, không phải chỉ số chất lượng. Verdict phát hiện vẫn là `not_detected`. Đợt đo bằng chứng tách bạch điều này rõ hơn: khối `holdout` (ngưỡng 3940 ns, chế độ **không nhãn**) báo cáo accuracy kèm CI Wilson 95 % ([0,422; 0,559]), còn khối `fp_fn` (ngưỡng 3960 ns chọn trên tập train **có nhãn**) chỉ có FPR/FNR/accuracy và **không** kèm CI — nên không có CI nào cho cả hai chế độ ngưỡng.

**Track G.** Vòng lặp trong `evidence/` (`evidence/track-g/*/before_after.json`) dùng sáu fixture thuộc sáu lớp gốc: dưới chính sách `low_s=False, range=True` có đúng một fixture không chuẩn được chấp nhận (`accepted_invalid = ["G-malleable-0"]`), dưới chính sách `low_s=True, range=True` không còn fixture nào lọt, và `regressions = []` — tức bản vá không làm hỏng fixture hợp lệ. Ma trận D5 mở rộng (28 dòng, ba sơ đồ, năm thư viện) khớp ở mọi dòng (`match = true`); tám dòng có `expected` khác `expected_policy`, và đó chính là các dòng minh hoạ khoảng cách giữa chính sách hiện tại và chính sách sau khi vá.

**Baseline A/B/C.** Baseline A dùng 20 trial mỗi ô, và tài liệu `docs/experiments/baseline-a.md` tự ghi rõ 20 trial **chưa đủ** để công bố khoảng tin cậy; báo cáo này giữ nguyên giới hạn đó thay vì tính CI trên 20 mẫu rồi gọi nó là kết luận. Baseline B và C là kiểm chứng toán học (Pohlig–Hellman trên bậc mịn 65 296 = 16·7·11·53; công thức đóng cho nonce dùng lại), nên ở đó vấn đề không phải thống kê mà là evaluator xác minh độc lập.

### 8.4 Trạng thái nghiệm thu theo gate

`docs/experiments/acceptance.md` gộp sáu gate Q1–Q6 (các tệp `Q*.md` riêng lẻ đã bị xoá, nội dung giữ nguyên). Trạng thái tại thời điểm viết:

| Gate | Ngày | Trạng thái | Phần còn lại |
|---|---|---|---|
| Q1 — Chain | 02/12/2026 | **PASS** | Ngoài phạm vi: token fee-on-transfer/rebasing, huỷ order, nhiều pool |
| Q2 — Backend + DApp | 02/12/2026 | **PASS** | UI10/UI11 (dashboard lab) thuộc M9 |
| Q3 — Corpus & tái lập | 03/12/2026 | **PASS** (phần corpus/registry của M8) | Văn bản gate viết khi registry phủ D1–D7; nay phủ D1–D8 |
| Q4 — Bốn track | 02–03/12/2026 | **CONDITIONAL** | Track D, E, G đạt; Track F đạt ở mức phương pháp, phần đo CVE thực trên x86_64 chưa hoàn thành |
| Q5 — CVE historical | 03/12/2026 | **CONDITIONAL** | Đo timing ~300 ns trên x86_64; witness SECT cho pyca; build OpenPGP.js |
| Q6 — Bàn giao | 03/12/2026 | **CONDITIONAL** | Code bàn giao và văn xuôi mười chương đạt; slide và video demo là phần của tác giả |

Hai lưu ý về cách đọc bảng. Thứ nhất, số test trong từng gate là **ảnh chụp tại ngày của gate đó**, không phải tổng hiện tại. Thứ hai, Q4 ở trạng thái CONDITIONAL không phải vì thiếu bằng chứng cho D/E/G mà vì một hạng mục cụ thể — phép đo timing chuẩn trên host x86_64 — chưa thực hiện được; đợt 18–19/12/2026 đã thu hẹp khoảng trống đó bằng holdout và âm tính đối chứng P-256, nhưng không thay thế được nó.

### 8.5 Kiểm chứng gần nhất

**Phiên 19/12/2026 — các lần đo có log thô đã commit** (host Linux aarch64 có Docker + Foundry + gcc; các lệnh `make test-*` chạy trong image `ecclab/*`). Bộ canh báo cáo, bộ fast, bộ slow, hai test on-chain và `make test-ts-c` được chạy lại trên cây `d8a0cfc` (đợt rà soát thứ chín; mục 8 của `docs/report/verification/final-tree-guard-2026-12-19.txt`, kèm hash của cây đó) — bảng dưới đây trích lần chạy ấy. Đợt thứ mười sửa mã và corpus và thêm hai test — một trong `lab/tests/test_thesis.py` (thuộc cả bộ canh lẫn bộ fast), một trong `lab/tests/test_cve_dossier.py` (chỉ bộ fast); đợt thứ mười một thêm hai test nữa trong `lab/tests/test_cve_dossier.py`; đợt thứ mười hai sửa tiếp mã, văn xuôi và bộ canh — nên số test của các bộ ấy trên cây này không còn là số trong bảng dưới đây, và lần chạy lại chính các bộ ấy trên cây đã commit sinh ra tệp này (kèm số test đo được) nằm ở mục 10 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này), sau khi báo cáo được viết nên không trích vào đây được; lần chạy của đợt mười một trên cây `b40bf9f` nằm ở mục 9 của tệp log canh. Các bộ còn lại giữ số của lần đo cuối có log thô đã commit trên cây mã `3a86616` (sau đó là hai commit mã `0894981`, `de9473e` và commit đóng đợt tám `03afaeb`) vì đợt này không đụng tới đầu vào của chúng; các lần chạy lại trước đó trong phiên (`617f636`, `c4700ee`, `de9473e`, `3313ad0`, `03afaeb`, `be2f052`) nằm ở mục 6–7 của cùng tệp log và giữ nguyên số của chúng; bộ bằng chứng `evidence/` đã trích xuất lại trên `45eb7f4` và tài liệu đã tái sinh; so với lần đo trước (commit `5232844`) corpus chỉ đổi ở D2/D3/D5 cộng `registry.json` — D3/D5 được sinh lại bằng chính writer đã commit để thêm `spec_field_mapping` (chạy lại hai writer cho tệp trùng byte với tệp đã commit, log ở `docs/report/verification/corpus-regeneration-2026-12-19.txt`), D2 chỉ chèn `spec_field_mapping` tại chỗ vì D2 không bao giờ được sinh lại, còn `registry.json` đổi `generated_at` cùng `sha256`/`size` của ba tệp kia). Log thô: mục 8 của `docs/report/verification/final-tree-guard-2026-12-19.txt` cho các hàng Python, on-chain, TS và bộ test corpus chạy riêng; `docs/report/verification/final-measurement-2026-12-19.txt` cho các hàng còn lại:

| Bộ | Lệnh | Kết quả |
|---|---|---|
| Python fast | `pytest -q lab/tests` | **648 passed / 1 skipped / 5 deselected** (165,25 s) — skip = đo OpenSSL cần image `ecclab/openssl` |
| Python slow | `pytest -q -m slow lab/tests tests/integration` | **6 passed / 2 skipped / 649 deselected** (241,34 s) |
| 2 test on-chain (chạy riêng) | `pytest -m slow tests/integration/lab-signer-swap/test_onchain_impact.py` trong `ecclab/lab`, mount thêm Foundry của host | **2 passed** (4,30 s) |
| forge | `make test-sol-c` (image, forge 1.5.1) · `forge test` (native, Foundry 1.11.0) | **53 test pass** · **48 test pass** — cùng một tập 53 test (47 `test_*` + 6 `invariant_*`, 9 suite) theo `forge test --list` |
| TS | `make test-ts-c` | DApp **195 test / 32 tệp** + typecheck, backend unit **95 test / 11 tệp** + typecheck, `packages/crypto-vectors` **14 test** · `packages/schemas` **25 test** |
| Backend live | `make test-backend` (anvil + Postgres) | **191 test / 25 tệp** (95 unit + 96 live) |
| Smoke | `make smoke` | `SMOKE OK` |
| Vòng lặp đề bài | `make cycle TRACK=D\|E\|F\|G` | **4/4 `fixed_verified`**, `attack_unchanged = true` — số của bốn run lúc 03:31 ngày 19/12 trên commit `2b6c806` (`runs/cycles/*-20261219T03*`, bản biên tập `evidence/cycles/*-20261219T03*`); **lần đo m7 không chạy lại `make cycle`** |
| Bộ bằng chứng | `evidence/extract_evidence.py` | {{EVIDENCE_COUNTS}} trong `evidence/index.json`; {{EVIDENCE_PROVENANCE}} — không run nào chạy lại sau đó |
| Stack sống | `make verify-images` trên stack `ecclab-standard` đang chạy | `image provenance OK` (4/4 image) |

Hai con số cần đọc đúng. Thứ nhất, `forge` báo 53 trong image `ecclab/foundry` (forge 1.5.1, đếm từng invariant) và 48 với Foundry 1.11.0 native (gộp cả chiến dịch invariant thành một test) vì **cách đếm invariant**, không phải vì test bị bỏ: `forge test --list` cho cùng 53 test (47 `test_*` + 6 `invariant_*`, 9 suite) ở cả hai nơi. Thứ hai, bộ slow còn 2 test `tests/integration/lab-signer-swap/test_onchain_impact.py` bị skip trong `make test-py-c`: image `ecclab/lab` không có `anvil`/`forge`/`cast`, nên fixture `lab_chain` không tự dựng được chain và skip với lý do cụ thể — đó là skip do môi trường, không phải test đã xanh. Hai test ấy **đã chạy thật** trong cùng image khi mount toolchain Foundry của host: **2 passed** trên một anvil do fixture tự dựng (deploy + seed bằng `scripts/chain/reset.sh`, teardown sau phiên; **không** phải chain của stack `ecclab-standard`), lệnh và log thô ở mục 8 của `docs/report/verification/final-tree-guard-2026-12-19.txt` (lần chạy trên `d8a0cfc`; log của lần chạy trên `3a86616` là `docs/report/verification/onchain-impact-2026-12-19.txt`). Bộ test corpus (`test_corpus_registry.py`, `test_corpus_d1_d6.py`, `test_track_e_experiments.py`, `test_corpus_d8.py`) nằm trong 648 test fast ở trên; chạy riêng đúng theo lệnh ghi trong `docs/experiments/corpus.md` thì cho **49 passed / 1 deselected**. Báo cáo này được sinh lại trong cùng container và hai tệp test canh nó (`lab/tests/test_thesis.py`, `lab/tests/test_no_dangling_refs.py`) được chạy trên chính cây đã commit sinh ra tệp này; log của lần chạy ấy (cùng lần chạy lại của bộ fast trên cùng cây) là mục 10 của `docs/report/verification/final-tree-guard-2026-12-19.txt` (do commit đóng đợt thêm vào sau commit sinh ra tệp này).

Thời gian trong bảng là wall-clock nên dao động vài giây giữa các lần chạy trên cùng một cây. Bảng chỉ ghi **lần đo có log thô đã commit**; những lần đo khác trong phiên — kể cả khi chúng cho số gần giống — không được trích dẫn ở đây vì không có log để kiểm lại. Hai hàng không phải lần đo nào: hàng "Bộ bằng chứng" được sinh từ `evidence/index.json` và tự ghi `git_commit`/`extracted_at` của lần trích xuất, còn hàng "Vòng lặp đề bài" lấy số từ bốn run `make cycle` lúc 03:31 ngày 19/12 trên commit `2b6c806` (manifest và `cycle.json` của chúng nằm trong `evidence/cycles/*-20261219T03*`) vì lần đo m7 **không** chạy lại `make cycle`.

**Phiên 18/12/2026** — *snapshot lịch sử, không còn là số hiện hành*: Python fast 542 passed / 1 skipped / 5 deselected (152,13 s), slow 6 passed / 2 skipped; forge 49 (image) · 47 (native) trên tập 49 test cũ (46 unit + 3 invariant); DApp 147 test / 29 tệp; backend unit 89 / 11 tệp và live 180 / 25 tệp; `make smoke` SMOKE OK; 4/4 `fixed_verified`; bộ bằng chứng 36 tệp. Từ phiên 19/12 tập test forge có thêm 3 invariant và 1 unit test, và bộ bằng chứng có 46 mục trong `evidence/index.json`; từ đợt 14 (20/12/2026) bộ bằng chứng có 48 mục — hai stdout thô OpenPGP.js được lập chỉ mục tăng dần tại chỗ bằng chính hàm `index_cve_raw_logs()` của extractor (khoá `incremental_reindex`), còn `git_commit`/`extracted_at` của lần trích xuất giữ nguyên.

**Phiên 17/12/2026 (host không có C compiler, không Docker/forge)** — *snapshot lịch sử, không còn là số hiện hành*: `pytest -q lab/tests -m "not slow"` cho 434 passed / 15 failed / 2 skipped / 5 deselected (15 test hỏng thuộc Track F vì thiếu trình biên dịch C); backend unit 86/86 (11 tệp); DApp 139/139 (28 tệp). Tài liệu cũ ghi `357/48/97/96` đã lỗi thời và không được dùng.

Cần nói rõ ranh giới: các con số trên là **ảnh chụp theo phiên**, không phải bảo đảm. Chúng cho biết trạng thái tại thời điểm đo, và một thay đổi corpus hay một host khác sẽ cho con số khác.

### 8.6 So sánh với mốc công bố: đọc thế nào cho đúng

Bảng **so sánh với mốc công bố** nằm ở chương 4 (sinh từ `MILESTONES` trong generator). Ba quy tắc đọc bảng đó:

1. **Cột số lượng đã công bố là số trích từ bản đề xuất** (`docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx`; bản đề bài Revised không có các con số này), đã được đối chiếu với bản gốc ngày 20/12/2026 (mục 10.8). Không dùng chúng làm mục tiêu.
2. **Chỉ so sánh khi cùng mô hình rò rỉ và cùng ngưỡng đo.** PuTTY là P-521 với 9 bit thiên lệch; sweep mới nhất của đồ án (mục 4.2.5) cũng là P-521 với 9 bit cao bằng 0, nhưng dùng bộ ký **tổng hợp** của lab chứ không phải bản dựng PuTTY, nên chỉ so sánh được về **cỡ độ** của ngưỡng; sweep cũ là `toy32` với 8 bit và 6 chữ ký, còn `D3-p521-msb9-80` là 80 chữ ký **tổng hợp** ở mức lớp lỗi. Vì vậy đồ án **không tái hiện PuTTY**; nó chỉ minh hoạ cùng một cơ chế.
3. **Với timing, so chiều hướng chứ không so số tuyệt đối.** Trên bộ dữ liệu TPM-FAIL, Minerva giảm số chữ ký cần thiết từ khoảng 40 000 xuống khoảng 900 — đó là **hai phương pháp tấn công trên cùng một bộ dữ liệu**, không phải trước/sau khi vá constant-time, và chính bản đề xuất ghi rằng hai con số ấy lấy từ bản tóm tắt tìm kiếm; đối chiếu bản gốc ngày 20/12/2026 cho thấy cả hai khớp, và con số 900 nằm trong bài Minerva chứ không nằm trong bản arXiv của TPM-FAIL. Track F của đồ án so sánh rò rỉ trước/sau trên **cùng một runner**, với cỡ mẫu 200 mỗi lớp và bộ đếm thô 40 ns. Các con số không cùng thang đo, và báo cáo không đặt chúng cạnh nhau như thể là một.

### 8.7 Những gì thống kê chưa chứng minh được

Danh sách này được giữ ở đây để người đọc không phải tự tìm:

- **Sweep theo số chữ ký `N` đã có** (mục 4.2.5) nhưng nó **không** xác định được một ngưỡng `N` tới hạn: với 10 seed, CI Wilson 95 % của `N = 68` (`[0,0179; 0,4042]`) và `N = 72` (`[0,3968; 0,8922]`) còn chồng nhau, nên báo cáo chỉ nêu "vùng chuyển tiếp nằm giữa `N = 64` và `N = 76`" chứ không kết luận ngưỡng. Đường cong đo trên P-521 với 9 bit cao bằng 0, không phải trên bộ ký của mốc công bố.
- **Bảng thời gian giải lattice, số chiều và `δ`** theo từng mô hình đã có (mục 4.2.5), nhưng **chưa có đối chiếu độc lập cho chính các cột ấy** (ví dụ bằng SageMath): mọi con số của bảng đến từ `fpylll` và bộ ký của lab. Phép đối chiếu bằng công cụ ngoài ở mục 10.10 (BreakingECDSAwithLLL) chỉ kiểm **ứng viên khoá** trên 40 ca của lưới chính và 2 ca E05, không đo lại thời gian, số chiều hay `δ`; công cụ thứ hai mà bản đề xuất nêu tên (bdd-predicate) chưa được thử. Ngoài ra `δ` đo được mô tả vector cấu trúc `±n·beff·e_m` chứ không phải chất lượng LLL, nên không so sánh được với con số ~1,02 của lattice ngẫu nhiên.
- **Phép đo chuẩn ~300 ns trên x86_64 có ghim nhân** chưa thực hiện (mục 4.3.6 và mục 6.4); kết quả null ở OpenSSL là null **của phép đo mức phát hiện trên host aarch64**, không phải bằng chứng rằng CVE-2024-13176 không quan sát được.
- **Ghép CRT trên receiver P-256 thật đã chạy** (mục 4.1.4) nhưng mới phủ 84,118 bit trên 256: `d = null` ở cả ba receiver, còn ≈ 2^171,882 ứng viên, và khôi phục đầy đủ đòi hỏi modulus ≥ `n`. Bản x-only chỉ ghim được 1/19 bậc vì 18 bậc lẻ cho tập `{d mod r, −d mod r}`.
- **Witness off-subgroup thật trên binary pyca (SECT)** chưa có (chương 6); bản dựng OpenPGP.js thì đã có từ đợt 14 và dừng ở oracle residue (mục 6.5).
- **Sweep Q của Track D** (mục 4.1.5) chỉ có mười trial mỗi ô, nên một ô 0/10 hay 10/10 vẫn mang khoảng tin cậy rộng; bảng chỉ khoanh được khoảng chuyển tiếp mà ghi chú sinh kèm bảng nêu ra, không xác định được ngưỡng bên trong khoảng đó. Bản vá không được đo trong sweep này (nó không bao giờ khôi phục được khoá), nên sweep nói về chi phí truy vấn của **bản lỗi**, không phải về hiệu quả của bản vá.
- **Baseline A với 20 trial mỗi ô** chưa đủ để công bố khoảng tin cậy, theo chính tài liệu của baseline đó.
- **Cách ly solver của Track E/F/G** là trong cùng tiến trình (giới hạn L4, mục 7.3); evaluator vẫn xác minh bằng toán, nhưng đây không phải sandbox.

Hai hạng mục (phép đo x86_64 và witness SECT trên binary pyca) có marker `<!-- PENDING:... -->` tại đúng chỗ chúng thuộc về trong văn xuôi, và phụ lục liệt kê đầy đủ; sáu hạng mục còn lại là giới hạn phương pháp chứ không phải con số còn thiếu, nên không có marker.
