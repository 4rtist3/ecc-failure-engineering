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
| `cycles/D-20261218T101604Z/` | `runs/cycles/D-20261218T101604Z/` | `cycle.json` + manifest | 18/12/2026 |
| `cycles/E-20261218T101606Z/` | `runs/cycles/E-20261218T101606Z/` | `cycle.json` + manifest | 18/12/2026 |
| `cycles/F-20261218T101608Z/` | `runs/cycles/F-20261218T101608Z/` | `cycle.json` + manifest | 18/12/2026 |
| `cycles/G-20261218T101610Z/` | `runs/cycles/G-20261218T101610Z/` | `cycle.json` + manifest | 18/12/2026 |
| `track-d/20261218T101603Z/`, `track-d/20261218T101604Z/` | hai phía của cycle D | `comparison.json` + manifest | 18/12/2026 |
| `track-e/20261218T101606Z/`, `track-e/20261218T101606Z-2/` | hai phía của cycle E | `sweep.json` + manifest | 18/12/2026 |
| `track-f/20261218T101607Z/`, `track-f/20261218T101608Z/` | hai phía của cycle F | `analysis.json`, `collection.json` + manifest | 18/12/2026 |
| `track-g/20261218T101610Z/`, `track-g/20261218T101610Z-2/` | hai phía của cycle G | `before_after.json` + manifest | 18/12/2026 |
| `track-e/20261218T091003Z/` | `runs/track-e/20261218T091003Z/` | `sweep_n.json` (sweep N P-521 × 10 seed) | 18/12/2026 |
| `track-e/20261218T094523Z/` | `runs/track-e/20261218T094523Z/` | `lattice_profile.json` (số chiều / thời gian / δ) | 18/12/2026 |
| `track-f/20261218T091340Z/` | `runs/track-f/20261218T091340Z/` | 8 file: holdout FP/FN, đối chứng P-256, probe | 18/12/2026 |
| `track-d/20261218T222138Z/` | `runs/track-d/20261218T222138Z/` | `sweep_q.json` (sweep Q Track D × 10 seed) | 18/12/2026 |
| `track-e/20261218T222034Z/` | `runs/track-e/20261218T222034Z/` | `sweep.json` (lưới E05 Track E, 7 cấu hình × 10 seed) | 18/12/2026 |
| `cve/CVE-2015-7940/`, `cve/CVE-2016-9121/`, `cve/CVE-2026-26007/`, `cve/CVE-2026-33895/` | — (không sao chép từ `runs/`) | 7 file `*.stdout.json`: stdout thô của bản dựng thật (CVE reproduction) | 18/12/2026 |

Cả bốn vòng lặp 18/12 đều có verdict `fixed_verified` (tấn công thành công ở bản lỗi, bị chặn ở bản vá) và
`attack_unchanged = true`.
Quy tắc chọn (khớp chuỗi `selection` của `index.json`): **cycle mới nhất theo tên của mỗi track** + đúng hai
run phía của nó; ngoài ra là sweep N P-521, sweep Q Track D, lưới E05 Track E, hồ sơ lattice và bộ bằng chứng
Track F mới nhất, cùng stdout thô của các CVE reproduction.

## 2. Commit

- `index.json` ghi `git_commit` = commit của **lần trích xuất** (đọc bằng `git rev-parse HEAD`). Container
  `ecclab/lab` chỉ mount worktree (`.git` của worktree trỏ tới đường dẫn host mà container không thấy) nên giá
  trị này được truyền vào qua `GIT_COMMIT`; nếu không có env và không giải được git thì ghi `"unknown"` — không
  bao giờ bịa.
- `index.json` ghi thêm `source_runs_git_commit` = commit mà **runner ghi lúc chạy**, lấy từ `environment.json`
  của run oracle Track D (file đó không được sao chép vào bộ bằng chứng), kèm `source_runs_git_commit_basis`.
- Các artifact độc lập (`sweep_n.json`, `lattice_profile.json`, `sweep_q.json`, lưới E05 `sweep.json`, 8 file
  Track F, 7 file `cve/*.stdout.json`) có `manifest: null` nên **không** đóng góp `git_commit` nào; hai sweep mới
  nhất (`track-d/20261218T222138Z`, `track-e/20261218T222034Z`) được sinh lúc 22:20–22:21 ngày 18/12, tức **sau**
  bốn vòng lặp 10:16.
- **Bản sao `manifest.json` giữ nguyên `git_commit` của run nguồn** — không đóng dấu đè bằng commit trích xuất;
  `lab/tests/test_manifest.py` đối chiếu bản sao với manifest nguồn trong `runs/` khi thư mục này có mặt. Nhờ vậy
  manifest trong `evidence/` nói đúng run được sinh ở commit nào, còn `index.json` nói bộ bằng chứng được trích
  xuất ở commit nào. Chỉ khi run nguồn **không** ghi commit thì script mới gắn commit trích xuất, và khi đó
  `git_commit` được khai báo trong `rewritten`.
- Trong bộ hiện tại hai giá trị **khác nhau** và cả hai đều đọc được từ `index.json`: bốn vòng lặp được sinh lúc
  10:16 ngày 18/12 khi công việc trong ngày còn chưa commit, nên runner ghi commit cha của commit trích xuất.
- Nói rõ để không bị hiểu sai: `git_commit` của index là commit **mà bộ bằng chứng gắn vào**, không phải lời cam
  kết rằng các run là kết quả của một checkout sạch của commit đó. Working tree dirty trong suốt quá trình (kiểm
  bằng `git status --porcelain`).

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
- **Mọi** đường dẫn tuyệt đối trỏ vào repo trong payload (không chỉ `cycle.json`): ví dụ `run_dir` mà
  `comparison.json` của Track D ghi cho run oracle (đường dẫn tuyệt đối → `runs/D-…`), hay `probe_binary` /
  `timer.calibrated_by` của artifact Track F độc lập (→ `runtime/track_f/probe`,
  `runtime/track_f/p256_nonce_bench`). Mỗi lần sửa được ghi trong `rewritten` của `index.json` dưới
  dạng **đường dẫn trường** (không ghi giá trị cũ, để chính index không chứa đường dẫn máy đo).

Không sửa: số đo, verdict, `run_id`, `created_at`, `fault_params`, `controls`, `outcome`. File không có gì để viết
lại (`sweep.json`, `analysis.json`, `collection.json`, `before_after.json`, `sweep_n.json`,
`lattice_profile.json`) là bản sao **nguyên byte**: `source_sha256 == sha256` trong `index.json`.

## 5. Các artifact độc lập (sweep + stdout CVE)

### 5.1 Sweep N P-521 (`track-e/20261218T091003Z/sweep_n.json`)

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

Tỷ lệ bằng 0 ở mọi N ≤ 64, khác 0 từ N = 68 và đạt 1.0 từ N = 76: đường cong cắt 0 → 1 quanh ngưỡng 68–76 chữ ký
(số đo, không diễn giải thêm). Hình `docs/report/figures/track-e-success-vs-n.png` được sinh từ đúng file này bởi
`python -m lab.reporting.charts`.

### 5.2 Sweep Q Track D (`track-d/20261218T222138Z/sweep_q.json`)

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

### 5.3 Lưới E05 Track E (`track-e/20261218T222034Z/sweep.json`)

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
- Bốn vòng lặp (10:16) và các artifact độc lập (09:10–09:45, 22:20–22:25) đều được sinh trong ngày 18/12/2026,
  **trước** các thay đổi mã của phiên polish — xem bullet cuối.
- `git_commit` của index (commit **trích xuất**) và `source_runs_git_commit` (commit mà **runner** ghi lúc chạy)
  **khác nhau**: bốn vòng lặp được sinh lúc 10:16 khi công việc 18/12 còn chưa commit, nên runner ghi commit cha.
- **Mã sinh run đã đổi sau lần chạy cuối**, nên bộ bằng chứng này cũ hơn cây mã hiện tại:
  `lab/track_d/experiments/run_d.py` (thêm `Q_GRID`, `--sweep-q`, `--truth-root`, `--scratch-root`),
  `lab/track_d/experiments/run_d_p256.py` (`main()` nhận `--runs-root`/`--truth-root`),
  `lab/cve/reproductions/*` (thêm `raw_log_dir`), `lab/cve/run_h.py` (`--attempts-from`),
  `lab/cycle.py` (đo `attack_unchanged` thay vì ghi hằng số `true`), `lab/run_track.py` (`created_at` dạng giây),
  `lab/common/manifest.py` (ghi `git_commit` cho cả run đơn lẻ) và `lab/track_d/solver/orders.py` (một chính sách
  phân loại cho cả hai solver). Hệ quả: cùng profile, seed và ngân sách **không** kéo theo cùng artifact, nên
  bước (1) rồi (3) ở mục 6 phải chạy lại trước khi công bố; bảng đối chiếu đầy đủ nằm ở mục 7.7 của báo cáo
  (`docs/report/prose/07-corpus-tai-lap.md`).
