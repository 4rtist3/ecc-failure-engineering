# Bộ bằng chứng lab đã biên tập (REQ-31)

Thư mục này là bản sao **đã biên tập** của các run thật nằm trong `runs/` (thư mục bị `.gitignore`), để bằng
chứng lab đi kèm repo và gắn với một commit. Mọi file ở đây đều do `evidence/extract_evidence.py` sinh và không
có số nào được gõ tay, nhưng có **hai nguồn**: (a) bản sao đã biên tập từ `runs/` (ẩn đường dẫn tuyệt đối của
host, bỏ `environment.json`), và (b) stdout thô của các CVE reproduction trong `evidence/cve/`, được script **lập
chỉ mục tại chỗ** chứ không sao chép từ `runs/` (xem §1 và §5.4). `evidence/index.json` liệt kê **đúng** từng
file đã commit kèm sha256, nguồn và những gì đã được viết lại.

## 1. Bằng chứng được trích xuất từ run nào

| Thư mục trong `evidence/` | Run nguồn (`runs/`) | Nội dung | Sinh ngày |
|---|---|---|---|
| `cycles/D-20261219T033130Z/` | `runs/cycles/D-20261219T033130Z/` | `cycle.json` + manifest | 19/12/2026 |
| `cycles/E-20261219T033132Z/` | `runs/cycles/E-20261219T033132Z/` | `cycle.json` + manifest | 19/12/2026 |
| `cycles/F-20261219T033134Z/` | `runs/cycles/F-20261219T033134Z/` | `cycle.json` + manifest | 19/12/2026 |
| `cycles/G-20261219T033136Z/` | `runs/cycles/G-20261219T033136Z/` | `cycle.json` + manifest | 19/12/2026 |
| `track-d/20261219T033129Z/`, `track-d/20261219T033130Z/` | hai phía của cycle D | `comparison.json` + manifest | 19/12/2026 |
| `track-e/20261219T033132Z/`, `track-e/20261219T033132Z-2/` | hai phía của cycle E | `sweep.json` + manifest | 19/12/2026 |
| `track-f/20261219T033133Z/`, `track-f/20261219T033134Z/` | hai phía của cycle F | `analysis.json`, `collection.json` + manifest | 19/12/2026 |
| `track-g/20261219T033136Z/`, `track-g/20261219T033136Z-2/` | hai phía của cycle G | `before_after.json` + manifest | 19/12/2026 |
| `track-e/20261219T034636Z/` | `runs/track-e/20261219T034636Z/` | `sweep_n.json` (sweep N P-521 × 10 seed) | 19/12/2026 |
| `track-e/20261219T034702Z/` | `runs/track-e/20261219T034702Z/` | `lattice_profile.json` (số chiều / thời gian / δ) | 19/12/2026 |
| `track-f/20261219T034715Z/` | `runs/track-f/20261219T034715Z/` | 8 file: holdout FP/FN, đối chứng P-256, probe | 19/12/2026 |
| `track-d/20261219T033546Z/` | `runs/track-d/20261219T033546Z/` | `sweep_q.json` (sweep Q Track D × 10 seed) | 19/12/2026 |
| `track-e/20261219T033612Z/` | `runs/track-e/20261219T033612Z/` | `sweep.json` (lưới E05 Track E, 7 cấu hình × 10 seed) | 19/12/2026 |
| `track-d/20261219T033549Z/` | `runs/track-d/20261219T033549Z/` | `p256_crt_summary.json` (bản tóm tắt đã biên tập của `p256_crt.json`, không residue) | 19/12/2026 |
| `cve/CVE-2015-7940/`, `cve/CVE-2016-9121/`, `cve/CVE-2026-26007/`, `cve/CVE-2026-33895/` | — (không sao chép từ `runs/`) | 7 file `*.stdout.json`: stdout thô của bản dựng thật (CVE reproduction) | 18/12/2026 |

Cả bốn vòng lặp 19/12 đều có verdict `fixed_verified` (tấn công thành công ở bản lỗi, bị chặn ở bản vá) và
`attack_unchanged = true`.
Quy tắc chọn (khớp chuỗi `selection` của `index.json`): **cycle mới nhất theo tên của mỗi track** + đúng hai
run phía của nó; ngoài ra là sweep N P-521, sweep Q Track D, lưới E05 Track E, hồ sơ lattice, bộ bằng chứng
Track F mới nhất và bản tóm tắt đã biên tập của lần chạy CRT P-256 mới nhất, cùng stdout thô của các CVE reproduction.

## 2. Commit

- `index.json` ghi `git_commit` = commit của **lần trích xuất** (đọc bằng `git rev-parse HEAD`). Container
  `ecclab/lab` chỉ mount worktree (`.git` của worktree trỏ tới đường dẫn host mà container không thấy) nên giá
  trị này được truyền vào qua `GIT_COMMIT`; nếu không có env và không giải được git thì ghi `"unknown"` — không
  bao giờ bịa.
- `index.json` ghi thêm `source_runs_git_commit` = commit mà **runner ghi lúc chạy**, lấy từ `environment.json`
  của run oracle Track D (file đó không được sao chép vào bộ bằng chứng), kèm `source_runs_git_commit_basis`.
- Các artifact độc lập (`sweep_n.json`, `lattice_profile.json`, `sweep_q.json`, lưới E05 `sweep.json`, 8 file
  Track F, 7 file `cve/*.stdout.json`) có `manifest: null` nên **không** đóng góp `git_commit` nào; các artifact
  độc lập của lab (`track-d/20261219T033546Z`, `track-e/20261219T033612Z`, `track-e/20261219T034636Z`,
  `track-e/20261219T034702Z`, `track-f/20261219T034715Z`) được sinh lúc 03:35–03:47 ngày 19/12, tức **sau**
  bốn vòng lặp 03:31. Riêng 7 file `cve/*.stdout.json` là của phiên 18/12 (CVE reproduction **không** chạy lại).
- **Bản sao `manifest.json` giữ nguyên `git_commit` của run nguồn** — không đóng dấu đè bằng commit trích xuất;
  `lab/tests/test_manifest.py` đối chiếu bản sao với manifest nguồn trong `runs/` khi thư mục này có mặt. Nhờ vậy
  manifest trong `evidence/` nói đúng run được sinh ở commit nào, còn `index.json` nói bộ bằng chứng được trích
  xuất ở commit nào. Chỉ khi run nguồn **không** ghi commit thì script mới gắn commit trích xuất, và khi đó
  `git_commit` được khai báo trong `rewritten`.
- Trong bộ hiện tại hai giá trị **khác nhau** và cả hai đều đọc được từ `index.json`:
  `source_runs_git_commit = 2b6c806f2f6e7e8b99de9fafbd7b27209c3af20d` (commit mà **runner** thấy lúc chạy) và
  `git_commit = 45eb7f42a047babd09204f9ffdc8594ff835c393` (commit của **lần trích xuất** này). Bộ bằng chứng đã
  được **trích xuất lại** trên cây `45eb7f4` — commit sửa lỗi sau đợt rà soát độc lập thứ ba — nhưng **không run nào được
  chạy lại**: `45eb7f4` không đổi hành vi của bất kỳ run đã ghi nào (xem §8).
- Nói rõ để không bị hiểu sai: `git_commit` của index là commit **mà bộ bằng chứng gắn vào**, do người chạy
  truyền qua `GIT_COMMIT` (container không giải được `.git` của worktree nên không tự kiểm chứng được) — nó
  không phải bằng chứng máy đo đã tự xác minh một checkout sạch. Commit `2b6c806` mà runner ghi được tạo lúc
  03:31:22 ngày 19/12, **trước** run đầu tiên (03:31:30), và không file mã nguồn nào bị sửa cho tới khi bốn vòng
  lặp cùng các artifact độc lập đã xong; commit `45eb7f4` mà lần trích xuất này gắn đến **sau** đó.

## 3. Vì sao không commit `runs/` nguyên bản

1. **Đường dẫn tuyệt đối của host**: `cycle.json` ghi `before.manifest` / `after.manifest` dạng đường dẫn
   tuyệt đối trỏ vào `runs/track-…/manifest.json`; `artifacts[].relative_path` lại tính theo gốc repo
   (`runs/…`) chứ không theo thư mục run. Bản sao ở đây dùng đường dẫn tương đối nên chạy được trên máy khác.
2. **Truth / bí mật**: run oracle đơn lẻ của Track D (`runs/D-*/candidate.json`) chứa khoá riêng mà solver thu
   được ở phía lỗi (ví dụ `"d": "20353"`); `runtime/truth/` chứa `private_key` của lab và truth của Track F
   (`class_bits`, `nonces-*.hex`). Không file nào trong số đó được sao chép.
3. **Không phải bằng chứng công khai**: `runs/switch/*.sql`, `*.tar.gz` là dump cơ sở dữ liệu; `runs/D-*/` còn có
   `stdout.log`, `stderr.log`, `oracle_transcript.jsonl`, `observations.jsonl`.
4. `.gitignore` vẫn chặn `runs/`; ngoại lệ duy nhất là `!evidence/`.

## 4. Đã biên tập gì (và không sửa gì)

Đã viết lại:

- `artifacts[].relative_path`: `runs/<track>/<stamp>/<file>` → `<file>` (tương đối so với thư mục run).
- `cycle.json`: `before.manifest` / `after.manifest` từ đường dẫn tuyệt đối → `../../track-x/<stamp>/manifest.json`
  (trỏ tới chính bản sao trong `evidence/`).
- `sha256` / `size` của artifact: tính lại sau khi viết lại. `git_commit` của manifest **không** bị sửa (bản sao
  giữ nguyên commit mà run nguồn ghi lúc chạy — xem mục 2).
- `p256_crt.json` → `p256_crt_summary.json`: đây không phải bản sao mà là **phép chiếu theo danh sách trường cho
  phép** (xem §5.5) — mọi trường ngoài danh sách, kể cả residue `d mod M`, đều bị bỏ.
- **Mọi** đường dẫn tuyệt đối trỏ vào repo trong payload (không chỉ `cycle.json`): ví dụ `run_dir` mà
  `comparison.json` của Track D ghi cho run oracle (đường dẫn tuyệt đối → `runs/D-…`), hay `probe_binary` /
  `timer.calibrated_by` của artifact Track F độc lập (→ `runtime/track_f/probe`,
  `runtime/track_f/p256_nonce_bench`). Mỗi lần sửa được ghi trong `rewritten` của `index.json` dưới
  dạng **đường dẫn trường** (không ghi giá trị cũ, để chính index không chứa đường dẫn máy đo).

Không sửa: số đo, verdict, `run_id`, `created_at`, `fault_params`, `controls`, `outcome`. File không có gì để viết
lại (`sweep.json`, `analysis.json`, `collection.json`, `before_after.json`, `sweep_n.json`,
`lattice_profile.json`) là bản sao **nguyên byte**: `source_sha256 == sha256` trong `index.json`.

## 5. Các artifact độc lập (sweep + stdout CVE)

### 5.1 Sweep N P-521 (`track-e/20261219T034636Z/sweep_n.json`)

P-521, `zero_msb_bits = 9`, seed 1..10, 11 giá trị N (bao gồm đủ lưới {24, 32, 40, 48, 56, 64, 80} mà bản đánh
giá độc lập yêu cầu, thêm 60/68/72/76):

| N | recovered / 10 | rate | CI 95 % (Wilson) |
|---:|---:|---:|---|
| 24 | 0 | 0.0 | [0.0, 0.2775] |
| 32 | 0 | 0.0 | [0.0, 0.2775] |
| 40 | 0 | 0.0 | [0.0, 0.2775] |
| 48 | 0 | 0.0 | [0.0, 0.2775] |
| 56 | 0 | 0.0 | [0.0, 0.2775] |
| 60 | 0 | 0.0 | [0.0, 0.2775] |
| 64 | 0 | 0.0 | [0.0, 0.2775] |
| 68 | 1 | 0.1 | [0.0179, 0.4042] |
| 72 | 7 | 0.7 | [0.3968, 0.8922] |
| 76 | 10 | 1.0 | [0.7225, 1.0] |
| 80 | 10 | 1.0 | [0.7225, 1.0] |

Tỷ lệ bằng 0 ở mọi N ≤ 64, khác 0 từ N = 68 và đạt 1.0 từ N = 76 (số đo, không diễn giải thêm). Quy ước dùng chung
cho cả báo cáo: hai hàng có `0 < tỉ lệ < 1` là `N ∈ {68, 72}`; **khoảng chuyển tiếp** là giữa `N = 64` (hàng 0/10
cuối cùng) và `N = 76` (hàng 10/10 đầu tiên). Hình `docs/report/figures/track-e-success-vs-n.png` được sinh từ đúng
file này bởi `python -m lab.reporting.charts`.

### 5.2 Sweep Q Track D (`track-d/20261219T033546Z/sweep_q.json`)

Lưới `Q_GRID` của `lab/track_d/experiments/run_d.py`, seed công khai 1..10, chỉ chạy **bản lỗi**
`D_missing_validation` (bản vá không bao giờ khôi phục được khoá nên không đo ở đây):

| Q | recovered / 10 | rate | CI 95 % (Wilson) |
|---:|---:|---:|---|
| 20 | 0 | 0.0 | [0.0, 0.2775] |
| 40 | 0 | 0.0 | [0.0, 0.2775] |
| 60 | 0 | 0.0 | [0.0, 0.2775] |
| 80 | 0 | 0.0 | [0.0, 0.2775] |
| 100 | 0 | 0.0 | [0.0, 0.2775] |
| 111 | 10 | 1.0 | [0.7225, 1.0] |
| 140 | 10 | 1.0 | [0.7225, 1.0] |
| 200 | 10 | 1.0 | [0.7225, 1.0] |

### 5.3 Lưới E05 Track E (`track-e/20261219T033612Z/sweep.json`)

Đúng 7 cấu hình của `run_e.GRID`, seed 1..10, `failures_kept = true` ở mọi dòng:

| Model | Curve | Leaked bits | count | successes / 10 | `success_rate` | CI 95 % (Wilson) |
|---|---|---:|---:|---:|---:|---|
| msb_zero | toy32 | `zero_msb_bits = 8` | 6 | 10 | 1.0 | [0.7225, 1.0] |
| msb_zero | toy32 | `zero_msb_bits = 8` | 4 | 0 | 0.0 | [0.0, 0.2775] |
| msb_zero | toy32 | `zero_msb_bits = 6` | 8 | 10 | 1.0 | [0.7225, 1.0] |
| msb_known | secp256k1 | `known_bits = 8` | 24 | 0 | 0.0 | [0.0, 0.2775] |
| msb_known | secp256k1 | `known_bits = 8` | 40 | 10 | 1.0 | [0.7225, 1.0] |
| lsb_known | secp256k1 | `known_bits = 8` | 24 | 0 | 0.0 | [0.0, 0.2775] |
| lsb_known | secp256k1 | `known_bits = 8` | 40 | 10 | 1.0 | [0.7225, 1.0] |

### 5.4 `cve/` — stdout thô của bản dựng thật

Bảy file `*.stdout.json` (`kind = cve-raw-log`), **không** phải bản sao từ `runs/` mà là stdout thô của các
bản dựng thật trong lúc tái hiện CVE; `source` của chúng trong `index.json` trỏ chính vào `evidence/cve/…`:

| CVE | File |
|---|---|
| CVE-2015-7940 | `bcprov-1.50.stdout.json`, `bcprov-1.51.stdout.json` |
| CVE-2016-9121 | `go-jose-1.0.3.stdout.json`, `go-jose-1.0.4.stdout.json` |
| CVE-2026-26007 | `pyca-cryptography-45.0.0.stdout.json` |
| CVE-2026-33895 | `node-forge-1.3.3.stdout.json`, `node-forge-1.4.0.stdout.json` |

### 5.5 Bản tóm tắt CRT P-256 (`track-d/20261219T033549Z/p256_crt_summary.json`)

`runs/track-d/20261219T033549Z/p256_crt.json` giữ `d mod M` mà kẻ tấn công thu được ở từng bậc, nên nó **không**
được sao chép vào `evidence/`. Script ghi một bản tóm tắt đã biên tập lấy theo **danh sách trường cho phép**
(`P256_CRT_RECEIVER_FIELDS` cho từng receiver, `P256_CRT_SCOPE_FIELDS` cho `honest_scope`): số truy vấn oracle, số
residue ghim được, các bậc mơ hồ và bị từ chối, số bit modulus phủ, `d = null`, `outcome`, cùng 19 bậc tấn công và
chuỗi `redaction` ghi rõ nguồn. Bản tóm tắt không chứa residue nào và vẫn đi qua `scan()` như mọi file khác. Bảng
CRT ở mục 4.1.4 của báo cáo được sinh từ chính file này, nên một bản clone sạch tái dựng được bảng đó.

## 6. Cách tái lập

```bash
# 1) vòng lặp tấn công → đổi parameter → tấn công lại (E cần fpylll, F cần gcc: có trong image ecclab/lab)
sudo -n docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab \
  python -m lab.cycle --track D          # lặp lại với --track E | F | G

# 2) sweep N P-521 + sweep Q Track D + hình
sudo -n docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab \
  python -m lab.track_e.experiments.run_e --sweep-n --seeds 10 --ns 24,32,40,48,56,60,64,68,72,76,80
sudo -n docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab \
  python -m lab.track_d.experiments.run_d --sweep-q --seeds 10
sudo -n docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab \
  python -m lab.reporting.charts

# 3) trích xuất bộ bằng chứng (truyền GIT_COMMIT vì container không giải được .git của worktree)
sudo -n docker run --rm --init --user 1001:1001 -e GIT_COMMIT="$(git rev-parse HEAD)" \
  -v "$PWD":/w -w /w ecclab/lab python evidence/extract_evidence.py

# 4) kiểm tra bộ bằng chứng đã commit
sudo -n docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab \
  python -m pytest -q -p no:cacheprovider lab/tests/test_manifest.py
```

Script dừng ngay (không "sửa cho qua") khi một bản sao còn đường dẫn tuyệt đối, chứa khoá bí mật
(`private_key`, `d`, `k`, `nonce_values`, …) hoặc manifest không qua `run-manifest.schema.json`.

## 7. Kiểm tra

`lab/tests/test_manifest.py::test_committed_evidence_bundle_is_self_consistent` giữ bộ bằng chứng đúng với những
gì đã commit: `index.json` liệt kê đúng mọi file, sha256/size khớp, mọi manifest qua schema và `verify_manifest`
trả về `[]`, không đường dẫn tuyệt đối, không khoá bí mật, `cycle.json` trỏ tới bản sao có thật.

## 8. Giới hạn đã biết

- Các cycle cũ hơn (16/12 và trước đó) **không** có trong bộ bằng chứng: quy tắc chọn lấy cycle mới nhất theo
  tên của mỗi track. Trong đó 8 cycle 16/12 (lúc 08:48–08:55 và 12:00) còn nhãn chung chung
  `curve: "secp256k1/P-256"`, `build: "lab-1.0"` (đã đọc trực tiếp 8 file đó); chúng vẫn nằm trong `runs/` trên
  host đo.
- Metadata của run phản ánh code **lúc chạy**, không phải code hiện tại: ví dụ manifest Track E của các run 16/12
  ghi `seed_policy: "solver_only"` trong khi `lab/run_track.py` hiện nay ghi `key_and_solver`. Số liệu lịch sử không
  được sửa lại cho khớp.
- `sweep_n.json`, `lattice_profile.json` và 8 file Track F là artifact **độc lập**: chúng không phải run theo
  `deploy/profiles/*.yaml` nên không có run manifest (thêm `profile` vào đó sẽ là nhãn sai). Chúng được liệt kê
  trong `index.json` với sha256 và `manifest: null`.
- Bốn vòng lặp (03:31) và các artifact độc lập của lab (03:35–03:47) được sinh ngày 19/12/2026, **sau** các
  thay đổi mã của phiên polish (commit `2b6c806`), nên bộ bằng chứng này khớp cây mã đã sinh ra nó. Riêng 7 file
  `cve/*.stdout.json` được sinh lúc 22:25 ngày 18/12 bằng mã `raw_log_dir` nay đã nằm trong `2b6c806`; các CVE
  reproduction **không** được chạy lại trong phiên 19/12.
- `git_commit` của index (commit **trích xuất**) và `source_runs_git_commit` (commit mà **runner** ghi lúc chạy)
  **khác nhau** trong bộ hiện tại: `45eb7f4…` và `2b6c806…`. Bộ bằng chứng được trích xuất lại lúc 07:09 UTC ngày
  19/12 trên cây `45eb7f4` mà **không chạy lại run nào** — khác với bộ 18/12 trước đó, nơi bốn vòng lặp được sinh
  lúc 10:16 khi công việc trong ngày còn chưa commit nên runner ghi commit cha.
- **Vì sao không chạy lại run sau `d756ad1`** (commit sửa 19 điểm của đợt rà soát độc lập, xem `git show d756ad1`):
  mọi thay đổi chạm tới mã sinh run đều không thể ảnh hưởng tới một run đã ghi. `lab/common/oracle_runner.py`
  (dòng trống không còn là EOF; deadline kiểm tra trước **mọi** dòng) — kênh request chỉ được ghi bởi
  `lab/track_d/oracle_client.py` (đúng một `json.dumps(...) + "\n"` mỗi truy vấn rồi `readline()` chặn) và bởi
  test fake, nên không dòng nào bị đệm sau dòng khác; nhánh deadline chưa từng được đi vào (36 manifest Track D
  trong `runs/` và 3 trong `evidence/` đều `completed`, không run nào `timed_out`; 18 file `metrics.json` có
  `solver_seconds` đạt đỉnh 8,12 s so với ngân sách 60 s hoặc 300 s). `lab/tools/gen_toy_curves.py` tái sinh
  **đúng bằng** D1 đã commit (nhãn + tham số); `lab/corpus/d2_benchmark.py` giữ nguyên mọi median của D2 đã
  commit (6 nhóm, 120 dòng, 0 sai lệch); `lab/cve/run_h.py` chọn đúng log thô của bản lỗi như D7 đã commit (có
  test ghim); và `lab/cycle.py::_attack_identity` chỉ chạy khi một vòng lặp được thực thi. Nếu sau này một run
  mới được sinh trên `d756ad1` trở đi, `source_runs_git_commit` sẽ đổi theo và hai giá trị lại trùng nhau.
- **Vì sao không chạy lại run sau `45eb7f4`** (commit sửa 21 điểm của đợt rà soát độc lập thứ ba, xem `git show 45eb7f4`):
  lập luận vẫn như trên. `lab/common/oracle_runner.py` chỉ ghi thêm bộ đếm trong `finally` (một run hỏng vẫn ghi
  số truy vấn đã phục vụ) và neo deadline vào `t0`; `lab/corpus/d2_benchmark.py` tách `summarize_groups` và chỉ
  lấy median trên các dòng **đã đo** (giữ nguyên mọi median của D2 đã commit — có test ghim); `lab/tools/gen_toy_curves.py`
  tách `build_toy_curves(bits, seed)` (tái sinh đúng bằng D1 đã commit — có test ghim từng byte); `lab/cycle.py`
  chỉ sửa docstring; `lab/track_e/experiments/run_e.py` mở rộng `P521_N_GRID` về đúng 11 giá trị mà sweep đã commit
  chạy. Không thay đổi nào trong số đó có thể ảnh hưởng tới một run đã ghi, nên `source_runs_git_commit` vẫn là
  `2b6c806…`.
- **Vì sao không chạy lại run sau `792ce68`** (commit sửa test quét khoá bí mật, xem `git show 792ce68`): commit này chỉ đổi
  `lab/tests/test_ecdlp.py` và thêm một log kiểm chứng — không đụng tới `lab/`, corpus hay bằng chứng — nên không run
  nào cần chạy lại và `source_runs_git_commit` vẫn là `2b6c806…`.
- **Vì sao không chạy lại run sau `dd88b8d`** (commit siết phép quét khoá bí mật, xem `git show dd88b8d`): commit này cũng chỉ đổi
  `lab/tests/test_ecdlp.py` (khử trùng lặp dạng khoá, thêm dạng `0X…`/hex hoa, tách token trên dấu gạch dưới, sửa docstring) — không
  đụng tới `lab/`, corpus hay bằng chứng — nên không run nào cần chạy lại và `source_runs_git_commit` vẫn là `2b6c806…`.
- **Bộ bằng chứng 18/12 đã cũ hơn cây mã** (mã sinh run đổi sau lần chạy đó:
  `lab/track_d/experiments/run_d.py` (thêm `Q_GRID`, `--sweep-q`, `--truth-root`, `--scratch-root`),
  `lab/track_d/experiments/run_d_p256.py` (`main()` nhận `--runs-root`/`--truth-root`),
  `lab/cve/reproductions/*` (thêm `raw_log_dir`), `lab/cve/run_h.py` (`--attempts-from`),
  `lab/cycle.py` (đo `attack_unchanged` thay vì ghi hằng số `true`), `lab/run_track.py` (`created_at` dạng giây),
  `lab/common/manifest.py` (ghi `git_commit` cho cả run đơn lẻ) và `lab/track_d/solver/orders.py` (một chính sách
  phân loại cho cả hai solver)). Chính vì vậy bước (1) rồi (3) ở mục 6 đã được **chạy lại** ngày 19/12; bảng đối
  chiếu đầy đủ nằm ở mục 7.7 của báo cáo (`docs/report/prose/07-corpus-tai-lap.md`).
