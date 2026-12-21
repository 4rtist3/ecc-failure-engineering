# docs/report — bàn giao (handoff)

Các deliverable M9. **Quan trọng — trung thực:** phần code sinh `report.md` dựng **khung + bảng số
thật** từ artifact (`runs/`, `data/public-corpus/`, `evidence/`). **Văn xuôi mười chương đã được viết**
(`docs/report/prose/NN-*.md`, viết 18/12/2026, cập nhật 19/12 và 20/12/2026) và được ghép vào `report.md` khi chạy `lab.reporting.thesis`;
các marker `PENDING` còn lại chỉ đánh dấu những con số **chưa đo được** (xem mục 10.2 của báo cáo).
**Slide thực và video demo vẫn là của tác giả** — `slides-outline.md` và `demo-script.md` là khung.

## Sinh lại (từ artifact thật)
- Báo cáo portfolio: `uv run python -m lab.reporting.portfolio` → `docs/report/portfolio.md`
- Khung luận văn: `uv run python -m lab.reporting.thesis` → `docs/report/report.md`
- So sánh vulnerable/fixed: `uv run python -m lab.reporting.before_after`
- Dashboard chỉ đọc: `uv run python -m lab.reporting.dashboard` → `runtime/dashboard/index.html`
  (thẻ tóm tắt theo status/track/kết quả tấn công, lọc + sắp xếp cột bằng vanilla JS, `<details>` mỗi run,
  thư viện hình lazy-load, chế độ tối, stylesheet in ấn; tắt JavaScript vẫn hiện đủ mọi run — không nút nào chạy run).
- Sơ đồ Lựa chọn 2 (kiến trúc + luồng lệnh swap): `python -m lab.reporting.architecture` → `docs/report/figures/*.png|svg`.
- Mô hình tổng quát đồ án (chín bước × bốn track, `W_eff`, vòng lặp bằng chứng): `python -m lab.reporting.model_overview`
  → `docs/report/figures/model-overview.png|svg`; giải thích hình ở `docs/report/model-overview.md`.
- Bản gộp để nộp (Word + PDF, ảnh nhúng, bảng rộng ở trang ngang): nguồn là `security-architecture.md`;
  cài tool xuất `uv pip install --python <venv>/bin/python python-docx reportlab` rồi
  `python scripts/docs/export_security_doc.py` → file `.docx`/`.pdf` cùng tên trong `docs/report/` (sinh khi cần, không commit).
- Bộ hồi quy CTF (sáu cấu hình P§8.2, chỉ đọc, không ghi tệp): `python -m lab.track_e.ctf_benchmarks`
- Bảng ablation chuỗi tấn công lattice của Track E (chạy lại thí nghiệm, cần `fpylll`): `python -m lab.track_e.ablation --out <tệp mới>`
  — không truyền `--out` thì nó ghi đè tệp đã commit `docs/experiments/data/track-e-ablation-2026-12-20.json`.
- Bản gộp của **chính `report.md`** (Word + PDF, ảnh nhúng, bảng rộng ở trang ngang, **đo số trang thật của PDF**):
  `python scripts/docs/export_report.py` → `.docx`/`.pdf` trong `/tmp/opencode/w13-e` (sinh khi cần, không commit);
  thêm `--split-heading '## 10. Phụ lục: bằng chứng'` để đo riêng số trang thân bài và phụ lục, và
  `--body-pt/--margin-cm/--wide-cols` để đo ở định dạng khác. Số đo và các định dạng đã đo ghi ở
  `docs/report/verification/report-export-w14-2026-12-20.txt` (số hiện hành là PHẦN C của tệp ấy); hai lần đo trước,
  trên những cây cũ hơn, ở `docs/report/verification/report-export-2026-12-20.txt`; cách đọc chúng ghi ở mục "Độ dài
  báo cáo" bên dưới.

> Các entry point lab (`make cycle`, `make run-track`, `make report`, `make dashboard`) chạy Python **trong image
> `ecclab/lab`** — cùng môi trường sinh artifact đã commit (`fpylll`/`cysignals` cần toolchain C nên `uv run` trên
> host không phải lúc nào cũng dùng được). `HOST_PY=1 make cycle …` chạy lại đúng lệnh đó bằng toolchain host.
> `make lab-up` ghi content digest (image id) của từng image lab vào `runtime/image-pins.env` và truyền vào
> `lab-runner`; `make verify-images` đối chiếu digest đó với container **đang chạy** (ảnh build lại sau lần `lab-up`
> gần nhất sẽ báo `DRIFT` thay vì âm thầm ghi manifest cho một image khác).

**Độ dài báo cáo (đo 20/12/2026):** `report.md` có **45 167 từ** (phần đầu đề 129 từ; thân chính chương 1–9: 38 839
từ; phụ lục chương 10: 6 199 từ), 576 khối, 366 dòng bảng và 10 hình. Số trang **phụ thuộc định dạng nộp**, nên báo
cáo không tự nhận một con số trang; số trang PDF **đo được** bằng `scripts/docs/export_report.py` là 90 trang ở định
dạng mặc định của bộ xuất, 74 trang khi chỉ bảng từ 7 cột trở lên sang trang ngang, 107 trang ở thân bài 11 pt/lề
2 cm, và 57 trang ở định dạng dày đặc (thân bài 9 pt, lề 1,5 cm, không bảng nào sang trang ngang, ≈ 792 từ/trang) —
tức chỉ định dạng dày đặc nằm trong dải 40–60 trang của đề bài, còn định dạng mặc định, biến thể `--wide-cols 7`, biến
thể thân bài 11 pt/lề 2 cm thì vượt cận trên. Tách tại tiêu đề phụ lục thì bốn định dạng ấy cho 79+12, 64+10, 92+15 và
49+9 trang (thân bài + phụ lục; hai tệp con được dàn trang độc lập nên tổng của chúng không cần bằng số trang gộp).
Lệnh nguyên văn, số trang riêng của thân bài và của phụ lục, và những gì phép đo không cho biết nằm ở
`docs/report/verification/report-export-w14-2026-12-20.txt` — số hiện hành là PHẦN C của tệp ấy, đo trên chính
`report.md` mà commit S4 commit (sha256 `4e478c92…`); hai lần đo trước đó, trên những cây cũ hơn, nằm ở
`docs/report/verification/report-export-2026-12-20.txt`. Ngưỡng của dải 40–60 trang ứng với đúng số từ này: mật độ
trang phải nằm trong khoảng **753–1129 từ/trang** (45 167/60 = 752,78 và 45 167/40 = 1129,18); ở định dạng luận văn
13pt/giãn dòng 1,5 (≈ 330 từ/trang) báo cáo dài **≈ 137 trang** — khi đó phải cắt bớt hoặc tách bảng bằng chứng ra
phụ lục riêng. Cách đếm: `len(md.split())` cho tổng số từ, cắt tại tiêu đề `## 10. Phụ lục: bằng chứng` cho phần phụ
lục, và đếm mọi dòng bắt đầu bằng `|` cho số dòng bảng (kể cả dòng tiêu đề và dòng phân cách).

## Vòng lặp đề bài (mục tiêu gốc)
- Xem lỗi đang bật ở đâu: `cat deploy/profiles/D_missing_validation.yaml` (một file parameter cho mỗi profile; sáu profile: standard, fixed, D_missing_validation, E_nonce_bias, F_vulnerable_build, G_weak_policy).
- Chạy cả vòng: `make cycle TRACK=D` (hoặc E/F/G) → `runs/cycles/<track>-<ts>/cycle.json`, verdict
  `fixed_verified` = tấn công thành công ở bản lỗi và bị chặn sau khi đổi parameter.
- Đưa bằng chứng vào báo cáo/DApp: `uv run python -m lab.reporting.thesis`, `make dashboard`
  (bundle `apps/dapp/public/lab/` được **mount** vào `edge` ở `/usr/share/nginx/html/lab`, nên vòng lặp mới hiện
  trong tab “Kết quả lab” mà không cần build lại `ecclab/edge`).
- In một vòng lặp: `make report RUN_ID=<tên thư mục trong runs/cycles/>` (manifest + `cycle.json` trước/sau).
- Bằng chứng **commit**: `evidence/` chứa bản đã biên tập của `runs/` (manifest + artifact công khai,
  đường dẫn tương đối, **không** có truth); `runs/` nguyên bản vẫn bị `.gitignore`. Bản đánh giá độc lập gọi hạng
  mục này là REQ-31; trong `docs/requirements/requirements-map.md` yêu cầu về raw log/bằng chứng là REQ-30, còn REQ-31
  là mục tiêu gốc của vòng lặp.
- Kiểm chứng gần nhất (**20/12/2026**, host Linux/aarch64 có Docker + Foundry + gcc; đợt rà soát độc lập thứ mười
  bốn). Mọi bộ dưới đây được chạy lại ĐẦY ĐỦ trên **cây `72cf1ed`** (commit S2 của đợt), log thô
  `docs/report/verification/w14-battery-2026-12-20.txt`; cây làm việc sạch trước và sau toàn bộ lần chạy
  (`TREE_STATUS_LINES=0`, `TREE_STATUS_AFTER=0`). Lần chạy trên cây đóng của đợt nằm ở mục 12 của tệp log canh (do commit đóng đợt thêm vào).
  Python `make test-py-c` → bộ canh báo cáo **51 passed** (5,57 s), fast **792 passed / 1 skipped / 7 deselected**
  (223,89 s; skip duy nhất là `lab/tests/test_track_f_collector.py:46`, cần image `ecclab/openssl`) và slow
  **8 passed / 2 skipped / 793 deselected** (270,47 s; 2 skip = hai test on-chain — chạy riêng với toolchain Foundry
  của host thì **2 passed**, 5,14 s, bọc `bash -c` là bắt buộc); forge `make test-sol-c` **60 test pass** (image,
  forge 1.5.1, đếm từng invariant) và `forge test` native **55 test pass** (Foundry 1.11.0, gộp chiến dịch invariant
  thành một test) — cùng một tập 60 test (54 `test_*` + 6 `invariant_*`, 9 suite) theo `forge test --list`, chỉ khác
  cách đếm invariant; `make test-ts-c` → DApp **250 test / 39 tệp** + 1 skip (`src/bundle.test.ts`, chạy thật trên
  bản build thì **251/251**) + typecheck, backend unit (`vitest.nolive.config.ts`) **98 test / 12 tệp** + typecheck,
  `packages/crypto-vectors` **14 test** · `packages/schemas` **25 test**; `make test-backend` (anvil + Postgres thật)
  **196 test / 26 tệp** (98 unit + 98 live), 45,62 s; `make smoke` → `SMOKE OK`; stack `ecclab-standard` dựng thật
  (`make lab-up PROFILE=standard` → `make test-stack-e2e` `STACK E2E OK` → `make verify-images` `image provenance
  OK` → `make lab-down`, mọi lệnh thoát 0); khoan clean-rebuild trên bản clone sạch của `72cf1ed` → `DRILL_EXIT=0`,
  dòng cuối `clean-rebuild OK` (log `docs/report/verification/clean-rebuild-drill-w14-2026-12-20.txt`). Bằng chứng
  `runs/` (manifest, `cycle.json`, log phiên) chỉ nằm trên host đo và bị `.gitignore`; bản biên tập đã commit là
  `evidence/` (**49 mục** trong `evidence/index.json`: 46 của lần trích xuất (trong đó stdout thô
  pyca/cryptography 45.0.0 được ghi lại ở đợt 15) + 2 stdout thô OpenPGP.js của đợt 14 + 1 stdout thô
  pyca/cryptography 46.0.5 của đợt 15; cả bốn tệp stdout thô ấy được lập chỉ mục lại tại chỗ, khoá
  `incremental_reindex`), còn repo chứa artifact công khai (corpus, dossier, figure, báo cáo sinh lại được). Bộ bằng chứng
  KHÔNG trích xuất lại toàn bộ trong đợt này (worktree không có `runs/`), nên bốn run `make cycle` lúc 03:31 ngày
  19/12 vẫn là nguồn của hàng "Vòng lặp đề bài". Ảnh chụp 19/12/2026 (cây `d8a0cfc`: fast 648/1/5, slow 6/2/649,
  forge 48·53, DApp 195·32, backend 95·191) là lịch sử — giữ nguyên ở khối 2026-12-19 của
  `docs/requirements/requirements-map.md`; các ảnh chụp cũ hơn (`434/15 fail`, `86/86`, `139/139`, `357/48/97/96`
  và khối 18/12/2026) đã lỗi thời — xem `docs/experiments/acceptance.md` để biết gate nào chỉ code-complete.

## Files
- `report.md` — luận văn (10 chương): bảng số sinh từ artifact + văn xuôi từ `prose/` (sinh, không sửa tay).
- `prose/NN-*.md` — văn xuôi từng chương (nguồn của `report.md`; chỉ dùng token dữ liệu, không gõ số tay).
- `responsible-use.md` — phạm vi sử dụng có trách nhiệm (chỉ lab cục bộ, không hệ thống thật).
- `figures/` — chart sinh từ artifact.
- `portfolio.md` — tổng hợp run/CVE/corpus.
- `slides-outline.md` — outline slide (tác giả dựng slide thật).
- `demo-script.md` — kịch bản demo chạy thật (các lệnh có thật trong repo).
- `security-architecture.md` — bài Lựa chọn 2 (kiến trúc, thành phần bảo mật, rủi ro & giảm thiểu);
  bản gộp `.docx`/`.pdf` được sinh từ file này, không lưu trong repo.
- `verification/` — log kiểm chứng đã commit (18–20/12/2026): đo lại mọi bộ kiểm thử
  (`final-measurement-2026-12-19.txt`), chạy lại bộ canh + bộ fast trên cây tài liệu đã commit kèm phép thử mutation
  của guard (`final-tree-guard-2026-12-19.txt`), chứng minh hai test hợp đồng không rỗng
  (`mutation-check-2026-12-19.txt`), tái sinh corpus trùng byte (`corpus-regeneration-2026-12-19.txt`), hai test
  on-chain (`onchain-impact-2026-12-18.txt` và `onchain-impact-2026-12-19.txt`), phần dư của phép quét khoá
  (`secret-scan-coincidence-2026-12-19.txt`), đo lại chi phí dò cache P-256 (`p256-cache-search-2026-12-19.txt`), đối
  chiếu lại bảy hồ sơ CVE với NVD/OSV (`cve-reference-check-2026-12-19.txt`) và chu kỳ CPU của corpus D2
  (`d2-cpu-cycles-2026-12-18.txt`); đối chiếu tên tài liệu tham khảo với DBLP/IACR
  (`dblp-iacr-reference-check-2026-12-20.txt`), đối chiếu mốc ~60 chữ ký của PuTTY và mệnh đề "dưới 1 bit"
  của LadderLeak (`putty-ladderleak-reference-check-2026-12-20.txt`), đo số trang PDF của `report.md`
  (`report-export-2026-12-20.txt`, và lần đo lại của đợt mười bốn `report-export-w14-2026-12-20.txt`) và đối chiếu
  solver Track E bằng công cụ ngoài (`external-crosscheck-2026-12-20.txt`).
- `verification/` — log của **đợt rà soát thứ mười bốn** (20/12/2026): chạy đầy đủ mọi bộ kiểm thử trên cây `72cf1ed`
  (`w14-battery-2026-12-20.txt`), khoan clean-rebuild trên bản clone sạch (`clean-rebuild-drill-w14-2026-12-20.txt`,
  cùng lần khoan đầu dừng ở `uv sync` `clean-rebuild-drill-failed-2026-12-20.txt` và
  tiền đề CPython 3.12 của uv `uv-sync-python-baseline-2026-12-20.txt`), phần dư của
  phép quét khoá (`secret-scan-coincidence-w14-2026-12-20.txt`), tái sinh corpus sau
  khi sửa hồ sơ CVE-2024-13176 (`corpus-regeneration-w14-2026-12-20.txt`) và đo sáu
  hình dạng guard đã nới trên cây S4 `560ef81` (`guard-shapes-w14-2026-12-20.txt`).
- `verification/` — log của **đợt mười lăm** (21/12/2026): đối chiếu solver Track E bằng công cụ ngoài thứ hai mà bản đề xuất nêu tên, bdd-predicate (`external-crosscheck-bdd-2026-12-21.txt` cùng thư mục artifact `external-crosscheck-bdd-2026-12-21/`), log lần dựng G6K thất bại và thăm dò toolchain giải thích vì sao chỉ hai solver fpylll-only chạy được (`g6k-build-2026-12-21.txt`), và bản sinh lại của `cve-reference-check-2026-12-19.txt` sau khi hồ sơ CVE-2026-26007 chuyển sang `reproduced`.
- Kịch bản demo theo profile (6 profile, control tắt, bằng chứng, giới hạn) ở `docs/demo/demo-15-20.md`.

## Hạ tầng bàn giao
- Compose profiles: `deploy/profiles/*.yaml` (sáu profile: standard, fixed, D_missing_validation, E_nonce_bias, F_vulnerable_build, G_weak_policy) nạp qua `SWAP_PROFILE`; không có file `deploy/compose/profiles.yml`.
- CI: `.github/workflows/ci.yml` (chạy `make test`).
- Backup/restore: `scripts/ops/backup.sh`, `restore.sh`; clean-rebuild: `scripts/ops/clean-rebuild.sh`.
- Gate tổng: `docs/experiments/acceptance.md` (mục Q6).
