### 7.1 Registry: nhãn, băm và phạm vi của corpus

Bảng registry ở đầu chương đến từ `data/public-corpus/registry.json`, được tái sinh trong container ngày 18/12/2026 (`generated_at = 2026-12-18T09:12:06Z`) bằng `python -m lab.corpus.registry`. Registry có tám mục, phủ `{{CORPUS_RANGE}}`, và **24 artifact**. Mỗi mục ghi `id`, `label`, `source_type`, `description` và danh sách artifact; mỗi artifact ghi `artifact_id`, `relative_path`, `sha256`, `size`, `media_type`. Nhờ đó, một người đọc có thể kiểm tra bất kỳ tệp nào trong corpus bằng `sha256sum` mà không cần tin lời báo cáo.

Nhãn chỉ có ba giá trị và được kiểm bằng enum của schema: `synthetic` (D1–D6), `historical` (D7) và `ctf-style` (D8). Sự phân biệt này quan trọng hơn vẻ ngoài của nó. `historical` nghĩa là dữ liệu gắn với một lỗ hổng đã công bố và có provenance truy được tới advisory gốc; `synthetic` nghĩa là dữ liệu do chính repo sinh ra để minh hoạ một cơ chế; `ctf-style` nghĩa là bài toán có dạng thử thách, có ground truth bị giữ lại. Không có mục nào được gắn nhãn là dữ liệu thật của một sản phẩm thật.

Có hai điểm lệch giữa bảng registry hiện tại và văn bản nghiệm thu cũ, và báo cáo ghi lại thay vì làm cho chúng khớp giả tạo. Thứ nhất, gate Q3 trong `docs/experiments/acceptance.md` được viết ngày 03/12/2026 khi registry mới phủ D1–D7 (test `test_registry_has_all_seven`); nay registry phủ D1–D8. Thứ hai, nhãn của D5 đã được sửa từ `ctf-style` thành `synthetic` trong phiên 17/12/2026, và D8 được thêm nhãn `ctf-style`. Cả hai thay đổi đều được ghi trong chính `acceptance.md`; không có nhãn nào bị sửa âm thầm.

### 7.2 Từng corpus một

**D1 — tham số đường cong (`curves.json`).** Mười hai đường cong: năm đường cong toy bậc nguyên tố (`toy16`, `toy20`, `toy24`, `toy28`, `toy32`), ba đường cong chuẩn (P-256, secp256k1, P-521) và bốn đường cong "unsafe" dùng để giảng dạy (bậc mịn, dị thường, kỳ dị, siêu đẳng). Mỗi bản ghi có `p`, `a`, `b`, `Gx`, `Gy`, `n`, `h` ở dạng chuỗi thập phân, cùng các cờ `discriminant_ok`, `generator_on_curve`, `n_prime`, `generic_security_bits`. Đây là nơi duy nhất trong corpus chứa tham số đường cong chuẩn, và nó chỉ chứa **tham số** — không có phép đo nào trên các đường cong chuẩn.

**D2 — benchmark ECDLP (`ecdlp-benchmarks.json`).** 120 dòng trial (6 ô × 20 trial) của baseline A cộng 6 dòng tổng hợp, kèm metadata đo. Bốn cột `cpu_cycles`, `cpu_seconds`, `memory_bytes`, `timer_ticks` được đo thật trong phiên 18/12/2026; `cpu_cycles` cần container đo có `CAP_PERFMON`, nếu không thì `null` kèm lý do `EPERM`. Chi tiết nằm ở mục 5.1.3.

**D3 — chữ ký thiên lệch (`biased-signatures.json`).** Bốn tập: `D3-p521-msb9-80` (80 chữ ký P-521, 9 bit cao của nonce bằng 0, nhãn `synthetic` ở mức lớp lỗi PuTTY chứ không phải bản dựng PuTTY), `D3-toy32-msb8-40`, và hai đối chứng âm `D3-rfc6979-toy32-40` (nonce RFC 6979, không thiên lệch) cùng `D3-nonce-reuse-toy32-2` (dùng lại nonce). Mỗi tập ghi `key_id`, khoá công khai, `nonce_class`, `leaked_bits_class` và số lượng.

**D4 — điểm invalid-curve (`points.json`).** Mười điểm trên đường cong toy `y² = x³ + 2x + 54` trên `F_65519` (bậc 65357): hai điểm hợp lệ, năm điểm thuộc nhóm con bậc nhỏ, điểm vô cực, một điểm ngoài miền toạ độ và một điểm nằm ngoài đường cong. Mỗi điểm có ba nhãn kết quả tách biệt (`validator_result`, `protocol_result`, `vulnerable_behavior`) — chi tiết ở mục 4.1.2.

**D5 — ma trận xác minh (`verification.json`).** Mười hai fixture trên ba sơ đồ (secp256k1, Ed25519, JWT ES256), 28 dòng ma trận, sáu adapter, năm thư viện; mọi dòng đều `match = true`. Chi tiết ở mục 4.4.

**D6 — vết thời gian (ba artifact).** `timing-traces.jsonl` (100 000 vết, 22 675 456 byte ≈ 21,6 MiB), `timing-metadata.json`, và `openssl-cve-2024-13176-timing.json` — bản ghi phép đo mức phát hiện trên hai bản dựng OpenSSL thật. Ba tệp này có ba vai trò khác nhau và không nên gộp làm một: tệp vết là dữ liệu tổng hợp, metadata mô tả cách đo, còn bản ghi OpenSSL là phép đo trên phần mềm thật với kết quả null.

**D7 — hồ sơ CVE (bảy tệp).** Bảy dossier `CVE-*.json` cộng `summary.json`. Phân bố trạng thái là 2 `reproduced`, 3 `partially_reproduced`, 1 `literature_only`, 1 `blocked`; `summary.json` ghi `generated_from = committed`, nghĩa là bảng tổng hợp được sinh từ chính các dossier đã commit chứ không phải từ một con số gõ tay.

**D8 — thử thách lattice và bộ sinh yếu (chín tệp).** Bốn tệp ctf-style do `lab/track_e/ctf_corpus.py` sinh (`msb_known` 48 chữ ký, `lsb_known` 48, `window` 14, `linear` 2) và năm tệp do `lab/corpus/d8_low_entropy.py` sinh trong phiên 18/12/2026: ba tệp dương (`prng_lcg_public` 12 chữ ký, `prng_mt19937` 8, `truncated_nonce` 8) và hai đối chứng âm (`prng_mt19937_full_width`, `csprng_rfc6979`, đều 12 chữ ký, `nonce_bits = 256`). Mỗi tệp chỉ chứa `public_key`, `signatures`, `nonce_bits`, mô tả công khai của bộ sinh, `expected_solver_outcome` và `ground_truth`; khoá `d`, các nonce và seed sinh dữ liệu **không** được ghi vào tệp. Chi tiết ở mục 4.2.4.

### 7.3 Cách ly ground truth

Corpus công khai chỉ là một nửa của bài toán tái lập; nửa còn lại là việc giữ ground truth ngoài tầm tay của solver. Cơ chế đang dùng được mô tả trong `docs/experiments/truth-isolation.md`:

- Ground truth nằm ở `runtime/truth/<run_id>/`, là thư mục anh em của `runs/`; chỉ adapter ghi, chỉ evaluator đọc. Thư mục được `chmod 0700`, tệp `0600`.
- Solver chạy như một tiến trình con với `cwd = runs/<run_id>/` và môi trường chỉ gồm `PATH`, `PYTHONPATH`, `PYTHONHASHSEED`; mọi biến khác — kể cả biến chứa đường dẫn tới truth — bị loại bỏ.
- Runner băm các tệp truth ngay sau `prepare()` và các input công khai ngay trước khi chạy solver, giữ digest trong bộ nhớ. Nếu solver sửa hay xoá input công khai, hoặc sửa/thêm tệp truth, run bị đánh `failed` với `outcome = inconclusive` và `detail.reason = "inputs modified by solver"`.
- Evaluator lấy khoá công khai `Q` và đường cong từ thư mục truth, **không** từ thư mục công khai, và luôn xác minh candidate bằng toán (`d·G = Q`), không tin báo cáo của solver.
- Số liệu do solver tự khai chỉ được giữ trong một danh sách cho phép (`group_ops`, `steps`, `lattice_dim`, `bkz_block_size`, `candidates`), đặt dưới `metrics.solver`, và không được ghi đè số đo của runner hay adapter.

Hai test canh hai bất biến quan trọng nhất: `test_truth_not_in_public` và `test_solver_env_scrubbed` trong `lab/tests/test_runner.py`.

Giới hạn của cơ chế này phải nói thẳng. Đây **không** phải sandbox hệ điều hành: một solver cố ý gian lận vẫn đọc được tệp truth nếu biết đường dẫn tuyệt đối, vì nó chạy cùng user. Cách ly bằng container hoặc user riêng vẫn là hạng mục mở. Nghiêm trọng hơn ở phạm vi track: cơ chế tiến trình con + scrub môi trường + digest áp dụng cho các track chạy qua runner (A và D), còn các thí nghiệm Track E, F, G gọi solver và translator **trong cùng tiến trình** lab, nên không có ranh giới tiến trình giữa solver và ground truth. Bù lại, ground truth không được ghi vào artifact công khai và evaluator luôn kiểm tra bằng toán. Đây là giới hạn đã biết (mục L4 của `docs/report/independent-review.md`), không phải một cơ chế bảo mật.

### 7.4 Tái sinh corpus và ý nghĩa của chữ "tái lập"

Mỗi corpus có một lệnh tái sinh riêng, đều chạy trong container `ecclab/lab` (Linux aarch64, `Linux-7.0.0-1013-oracle-aarch64-with-glibc2.36`, Python 3.12.16, `gcc (Debian 12.2.0-14+deb12u1) 12.2.0`):

| Corpus | Lệnh | Ghi chú |
|---|---|---|
| D2 | `python -m lab.corpus.d2_benchmark` | ~52 s cho 120 tiến trình con |
| D6 | `python -m lab.corpus.d6_timing` | ~5 s |
| D8 (phần mới) | `python -m lab.corpus.d8_low_entropy` | sinh 5 tệp low-entropy/PRNG |
| Registry | `python -m lab.corpus.registry` | bắt buộc sau mỗi thay đổi corpus |

`lab/tests/test_corpus_registry.py` dựng lại registry rồi so với bản đã commit, nên bước tái sinh registry là bắt buộc chứ không phải thói quen. Phiên 18/12/2026 đã chạy đúng bốn lệnh trên; bản ghi chi tiết nằm trong `docs/experiments/corpus.md`.

Chữ "tái lập" ở đây cần được đọc đúng. Với các corpus **dữ liệu** (D1, D3, D4, D5, D7, D8), tái lập nghĩa là sinh lại được cùng cấu trúc, cùng nhãn, cùng ràng buộc, và — với các tệp đã commit — cùng băm SHA-256. Với các corpus **phép đo** (D2, D6), tái lập nghĩa là chạy lại được cùng quy trình đo trên cùng loại host, chứ **không** phải bit-for-bit. Bản ghi phiên 18/12 nêu rõ: `cpu_seconds`, `timer_ticks`, `memory_bytes` của D2 thay đổi giữa các lần chạy; và ở D6, median của ba lớp dài đã đổi từ 33 360 ns sang 26 680–26 681 ns trong khi checksum workload trùng hệt. Nguyên nhân của chênh lệch thời gian đó không được gán, và báo cáo này cũng không gán.

Một hệ quả thực hành: bảng số trong báo cáo được sinh từ artifact đã commit, nên nếu corpus được tái sinh, báo cáo phải được sinh lại. Đó chính là lý do `python -m lab.reporting.thesis` là bước cuối của mọi phiên làm việc, và là lý do chương này liệt kê lệnh thay vì chỉ liệt kê kết quả.

### 7.5 Sao lưu, khôi phục và clean-rebuild

Bằng chứng và corpus cần một quy trình sao lưu có kiểm chứng, vì "có file backup" không đồng nghĩa với "khôi phục được".

`scripts/ops/backup.sh` đóng gói `runs/` và `data/public-corpus/` thành một tarball `.tar.gz` bằng `uv run python -m lab.ops.backup`, đặt trong `runtime/backup/` với tên theo dấu thời gian UTC; nếu Postgres của lab đang chạy ở `127.0.0.1:55432` thì script kèm thêm một bản `pg_dump`, và nếu `pg_dump` thất bại thì script xoá bản SQL, giữ tarball và báo lỗi thay vì để lại một bản dump dở dang.

`scripts/ops/restore.sh` gọi `lab.ops.backup.restore` vào một thư mục đích. Phần lõi `lab/ops/backup.py` làm ba việc: `digest_tree` tính SHA-256 cho mọi tệp dưới một gốc theo đường dẫn tương đối đã sắp xếp (bỏ qua symlink); `backup` thêm các đường dẫn vào tarball với tên tương đối so với gốc repo; `restore` duyệt từng thành viên và **bỏ qua** mọi thành viên có tên tuyệt đối hoặc chứa thành phần `..`, dùng thêm bộ lọc `data` của thư viện chuẩn để chặn liên kết thoát gốc, và tiếp tục sau khi bỏ qua một thành viên bị từ chối thay vì huỷ cả lần khôi phục. Nhờ vậy một kho lưu trữ bị can thiệp không thể ghi ra ngoài thư mục đích, và cũng không làm hỏng phần còn lại của bản khôi phục. Gate Q6 trong `docs/experiments/acceptance.md` ghi kết quả kiểm: SHA-256 của toàn cây sau khi khôi phục khớp trước khi sao lưu, kể cả tệp rỗng.

`scripts/ops/clean-rebuild.sh` là bài tập tái dựng từ cây sạch: xoá `node_modules`, `runtime`, `.venv` (chỉ những thứ bị `.gitignore`), cài lại bằng `pnpm install --frozen-lockfile` và `uv sync`, rồi chạy `make test`. Script tuyên bố rõ nó phá huỷ **chỉ** các artifact sinh ra hoặc bị bỏ qua, không đụng tới tệp đã theo dõi, và nó được viết cho mục đích kiểm tra bàn giao chứ không phải để chạy hàng ngày.

### 7.6 Hồ sơ triển khai và CI

Hệ thống có sáu hồ sơ triển khai (`standard`, `fixed`, `D_missing_validation`, `E_nonce_bias`, `F_vulnerable_build`, `G_weak_policy`), mỗi hồ sơ là một tệp tham số trong `deploy/profiles/` nạp qua `SWAP_PROFILE`; không còn tệp `deploy/compose/profiles.yml`. Lỗi chỉ được bật qua hồ sơ do người vận hành chọn lúc dựng môi trường, và ứng dụng web không có nút bật hay tắt lỗi — có test canh đúng điều đó (`test_ops_config.py::test_dapp_has_no_fault_toggle`).

CI (`docs/ops/ci.md`, `.github/workflows/ci.yml`) có bốn job và mỗi job có `timeout-minutes`:

| Job | Kiểm cái gì |
|---|---|
| `containers` | Bản sao của `make test` nhưng bind-mount từng thư mục cần thiết thay vì cả repo |
| `lab` | Toolchain trên host: `make db-up`, `make test-host`, `make test-backend`, `make test-chain`, rồi `pytest -m slow lab/tests tests/integration` |
| `compose-smoke` | Dựng stack compose thật: `make lab-up PROFILE=standard` → healthcheck qua edge HTTPS → `make seed-demo` → `make smoke` → `make lab-switch PROFILE=fixed` → dọn dẹp |
| `ops` | Kiểm tra tĩnh: parse compose cho sáu hồ sơ, chỉ `edge` publish cổng, mạng nội bộ, hardening từng service |

Job `containers` cố ý **không** mount `runtime/`, `runs/`, `node_modules`, `.venv`, `deploy/certs`, `.env*`; hai thư mục đầu trong container là thư mục rỗng lấy từ `$RUNNER_TEMP`, nên container test vừa không thấy bí mật, vừa không ghi bằng chứng vào checkout. Job `lab` có một bước chặn skip: nếu log chứa `live lab chain unavailable` hoặc `deployments manifest missing` thì job fail — trước đó `tests/integration` luôn bị bỏ qua trong CI mà không ai biết.

Ranh giới trung thực của CI cũng được ghi lại, và báo cáo này nhắc lại vì nó quyết định số nào trong báo cáo **không** đến từ CI: Track F không đo được timing OpenSSL thật (cần image `ecclab/openssl` và core đã ghim; runner GitHub là VM chia sẻ và không phải x86_64 lab); `make cycle`, `make run-track`, `make report`, `make dashboard` chưa có trong CI; `make test-backend-smoke` và `make test-dapp-e2e` chưa có; bốn hồ sơ lỗi chỉ được parse chứ không được dựng stack thật; CI không ghim image theo digest.

### 7.7 Bằng chứng trong repo: `evidence/`

Trước phiên 18/12/2026, bằng chứng chạy thật chỉ tồn tại trên host đo: `runs/` bị `.gitignore` (dòng 11) vì hai lý do — manifest và `cycle.json` ghi đường dẫn **tuyệt đối** của host, và run oracle đơn lẻ của Track D (`runs/D-*/`) chứa `candidate.json` với khoá riêng mà solver thu được. Nay repo có thêm `evidence/`: bản đã biên tập của `runs/`, chỉ gồm manifest và artifact công khai, đường dẫn tương đối, **không** có ground truth. `runs/` nguyên bản vẫn bị bỏ qua.

Trạng thái git được ghi chính xác: `evidence/` đi kèm repo ở commit **sau** commit đã sinh ra nó, và `evidence/index.json` ghi `git_commit` của commit sinh bộ bằng chứng (không phải của commit chứa nó) — nhờ vậy người đọc biết bằng chứng khớp với mã nào. Bảng chi tiết từng tệp nằm ở mục 10.1 và được generator sinh trực tiếp từ `index.json`.

`evidence/extract_evidence.py` (chỉ dùng thư viện chuẩn, dùng `jsonschema` nếu có để kiểm manifest theo schema) áp dụng sáu quy tắc và dừng ngay bằng `SystemExit` khi một quy tắc bị vi phạm — không bao giờ "sửa cho qua":

1. Chọn vòng lặp (cycle) mới nhất theo tên của mỗi track D/E/F/G cộng đúng hai run phía của nó.
2. Chỉ sao chép tệp JSON mà manifest của run đó liệt kê, trong danh sách cho phép `ALLOWED_ARTIFACTS` (`cycle.json`, `sweep.json`, `sweep_n.json`, `analysis.json`, `collection.json`, `comparison.json`, `before_after.json`), cộng chính `manifest.json`; không sao chép thư mục con, không sao chép `runs/D-*/`, không sao chép `truth/`.
3. Viết lại đường dẫn: `artifacts[].relative_path` thành tương đối so với thư mục run; `before.manifest` / `after.manifest` trong `cycle.json` thành tương đối so với thư mục cycle và trỏ tới bản sao trong `evidence/`; **mọi** đường dẫn tuyệt đối còn lại trỏ vào repo trong payload (ví dụ `run_dir` mà `comparison.json` của Track D ghi cho run oracle) thành tương đối so với gốc repo, kèm **đường dẫn trường** đã sửa trong `rewritten`. Tệp không có gì để sửa được sao chép **nguyên byte**. Trường `git_commit` của manifest **không** bị sửa: bản sao giữ nguyên commit mà run nguồn ghi lúc chạy.
4. Quét bản sao: không chuỗi nào là đường dẫn tuyệt đối, không khoá bí mật nào lọt qua.
5. Ghi `evidence/index.json` với nguồn, SHA-256 gốc, SHA-256 bản sao, thời điểm trích xuất, commit **trích xuất** (`git_commit`) và commit mà **runner** ghi lúc chạy (`source_runs_git_commit` kèm cơ sở `source_runs_git_commit_basis`).
6. Với artifact **độc lập** — tệp không thuộc run nào nên không có `artifacts[]` để dựa vào (`sweep_n.json`, `lattice_profile.json`, và bộ bằng chứng Track F `TRACK_F_EVIDENCE_FILES`) — chỉ sao chép khi tên tệp nằm trong danh sách cho phép riêng; đường dẫn tuyệt đối trỏ vào repo được viết lại thành tương đối và **ghi đường dẫn trường** đã sửa vào `rewritten` (không ghi giá trị cũ, để chính index không chứa đường dẫn máy đo); tệp không có gì để sửa được sao chép **nguyên byte**.

Sáu quy tắc đó cũng được viết thành `evidence/README.md`, để người đọc không phải suy ra từ mã. {{EVIDENCE_SUMMARY}} Mỗi mục ghi `path`, `kind`, `source`, `source_sha256`, `source_size`, `sha256`, `size` và danh sách trường đã được viết lại; các mục manifest ghi thêm `run_id`, `track`, `profile`, `outcome`, `created_at`.

Hai điều cần nói thẳng về phạm vi. Thứ nhất, `p256_crt.json` của nhánh P-256 (mục 4.1.4) **không** nằm trong `evidence/`: nó chứa `d mod M` mà kẻ tấn công thu được, nên chỉ số liệu tổng hợp được ghi trong báo cáo và `docs/experiments/track-d.md` §D06. Thứ hai, bộ bằng chứng ghi **hai** commit khác nhau và không được lẫn: `git_commit` của index là commit của **lần trích xuất**, còn `source_runs_git_commit` — cùng `git_commit` trong từng bản sao `manifest.json` — là commit mà **runner** thấy lúc chạy. Script **không** đóng dấu commit trích xuất đè lên manifest của run, nên manifest trong `evidence/` vẫn nói đúng run được sinh ở commit nào; `lab/tests/test_manifest.py` đối chiếu bản sao với manifest nguồn trong `runs/` khi thư mục này có mặt. Trong bộ bằng chứng hiện tại hai giá trị **khác nhau** (cả hai được in ngay phía trên, sinh từ `evidence/index.json`): bốn vòng lặp được sinh lúc 10:16 khi công việc 18/12 còn chưa commit, nên runner ghi commit mà cây làm việc đang đứng lúc đó — tức là commit **trước** commit trích xuất. Mã **sinh run** không đổi sau lần chạy cuối: sau 10:16 không tệp nào trong `deploy/`, `contracts/`, `services/`, `apps/`, `packages/`, `scripts/`, corpus hay `lab/` (ngoài `lab/tests/test_manifest.py` — test canh chính bộ bằng chứng) bị sửa; thay đổi duy nhất chạm tới bộ bằng chứng là `evidence/extract_evidence.py` (bỏ việc đóng dấu commit lên manifest) cộng test canh nó, cùng `Makefile` (chỉ recipe `lab-up`: bỏ `--build` ở bước `up` và tự kiểm `verify-images` — không đụng tới `cycle` hay `run-track`), tài liệu, `report.md` và `data/public-corpus/registry.json` được tái sinh (trường duy nhất khác là `generated_at`). Việc `source_runs_git_commit` trước đây ghi `"unknown"` là do `lab/common/environment.py` bỏ qua `$GIT_COMMIT` mà `make` đã truyền vào container, nên mọi run sinh trong container ghi `git_commit: "unknown"` vào `environment.json` trong khi manifest của chính run đó ghi commit thật; nay hàm đọc biến môi trường trước, rồi mới hỏi `git`, rồi mới `"unknown"` — có test khoá lại.

### 7.8 Giới hạn của corpus

Corpus này được dựng để trả lời các câu hỏi về **cơ chế**, và giới hạn của nó là giới hạn của chính các câu hỏi đó:

- **Không có dữ liệu thật của sản phẩm thật.** D1–D6 và D8 là dữ liệu do repo sinh; chỉ D7 gắn với lỗ hổng đã công bố, và ngay cả ở D7, ba trong bảy hồ sơ chỉ tái lập ở mức lớp lỗi chứ không phải binary gốc.
- **D6 không phải phép đo CVE.** Workload là bản đứng thay tổng hợp cho phép nhân vô hướng (`work_scale = 20000`), `host_suitable_for_cve_timing = false`; bản ghi OpenSSL thật là một phép đo mức phát hiện với kết quả null.
- **D2 không có đường cong chuẩn.** ECDLP tổng quát trên P-256 hay secp256k1 cần khoảng `2^128` phép nhóm; một dòng "cỡ nhỏ" cho đường cong chuẩn chỉ có thể là phép tính không thể chạy hoặc một đường cong toy đội tên đường cong chuẩn.
- **Hai đối chứng âm ở D8 không phủ mọi bộ sinh yếu.** Chúng cho thấy "PRNG yếu nhưng đầu ra đủ 256 bit" và "nonce RFC 6979" không thu hồi được khoá; chúng không phủ việc khôi phục **trạng thái** của MT19937, vốn là một đường tấn công khác và không được tuyên bố ở đây.
- **Tái lập không đồng nghĩa với tái tạo bit-for-bit** đối với các corpus phép đo, như đã nêu ở mục 7.4.
