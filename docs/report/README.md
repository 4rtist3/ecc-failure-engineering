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
  `docs/report/verification/report-export-2026-12-20.txt`; cách đọc chúng ghi ở mục "Độ dài báo cáo" bên dưới.

> Các entry point lab (`make cycle`, `make run-track`, `make report`, `make dashboard`) chạy Python **trong image
> `ecclab/lab`** — cùng môi trường sinh artifact đã commit (`fpylll`/`cysignals` cần toolchain C nên `uv run` trên
> host không phải lúc nào cũng dùng được). `HOST_PY=1 make cycle …` chạy lại đúng lệnh đó bằng toolchain host.
> `make lab-up` ghi content digest (image id) của từng image lab vào `runtime/image-pins.env` và truyền vào
> `lab-runner`; `make verify-images` đối chiếu digest đó với container **đang chạy** (ảnh build lại sau lần `lab-up`
> gần nhất sẽ báo `DRIFT` thay vì âm thầm ghi manifest cho một image khác).

**Độ dài báo cáo (đo 20/12/2026):** `report.md` có **44 566 từ** (phần đầu đề 129 từ; thân chính chương 1–9: 38 258
từ; phụ lục chương 10: 6 179 từ), 364 dòng bảng và 10 hình. Số trang **phụ thuộc định dạng nộp**, nên báo cáo không tự
nhận một con số trang; số trang PDF **đo được** bằng `scripts/docs/export_report.py` là 89 trang ở định dạng mặc định
của bộ xuất, 73 trang khi chỉ bảng từ 7 cột trở lên sang trang ngang, 106 trang ở thân bài 11 pt/lề 2 cm, và 56 trang
ở định dạng dày đặc (thân bài 9 pt, lề 1,5 cm, không bảng nào sang trang ngang, ≈ 796 từ/trang) — tức chỉ định dạng
dày đặc nằm trong dải 40–60 trang của đề bài, còn định dạng mặc định, biến thể `--wide-cols 7`, biến thể thân bài 11
pt/lề 2 cm thì vượt cận trên. Lệnh nguyên văn, số trang riêng của thân bài và của phụ lục, và những gì phép đo không
cho biết nằm ở `docs/report/verification/report-export-w14-2026-12-20.txt`; hai lần đo trước đó, trên những cây cũ
hơn, nằm ở `docs/report/verification/report-export-2026-12-20.txt`. Ngưỡng của dải 40–60 trang ứng với đúng số từ này:
mật độ trang phải nằm trong khoảng **743–1114 từ/trang** (44 566/60 = 742,77 và 44 566/40 = 1114,15); ở định dạng luận
văn 13pt/giãn dòng 1,5 (≈ 330 từ/trang) báo cáo dài **≈ 135 trang** — khi đó phải cắt bớt hoặc tách bảng bằng chứng ra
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
- Kiểm chứng gần nhất (**19/12/2026**, host Linux/aarch64 có Docker + Foundry + gcc). Bộ canh báo cáo, bộ fast, bộ
  slow, hai test on-chain và `make test-ts-c` được chạy lại trên **cây `d8a0cfc`** (đợt rà soát độc lập thứ chín;
  mục 8 của `docs/report/verification/final-tree-guard-2026-12-19.txt`, kèm hash của cây đó) — đó là nguồn của các con số
  dưới đây, và `make test-ts-c` chạy lại vì đợt ấy sửa `packages/schemas/cve/cve-dossier.schema.json`. Lần chạy mới nhất
  là mục 11 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này): đợt rà soát thứ mười ba sửa mã,
  thêm bộ hồi quy CTF, bảng ablation và phép đối chiếu ngoài, tái sinh `report.md` rồi chạy lại chính các bộ ấy trên
  cây đã commit sinh ra `report.md`; số test của cây hiện hành so với các con số ấy được ghi trong chính mục ấy. Các bộ còn lại giữ số của lần đo cuối có log thô
  đã commit (`docs/report/verification/final-measurement-2026-12-19.txt`, cây mã `3a86616` — commit bỏ hai dạng hex
  không tiền tố của phép quét khoá và siết guard tham chiếu sau đợt rà soát độc lập thứ năm; sau đó còn hai commit mã
  `0894981` chỉ sửa `lab/tests/test_no_dangling_refs.py`, `de9473e` của đợt rà soát thứ bảy, cùng commit đóng đợt tám
  `03afaeb`) vì đợt này không đụng tới đầu vào của chúng; các lần chạy lại trước đó trong phiên — `617f636`,
  `c4700ee`, `de9473e` (mục 6 của tệp log canh), `3313ad0`, `03afaeb` (mục 7) và `be2f052` — commit chỉ thêm chính
  mục 7 ấy — vẫn giữ nguyên số của chúng; bộ bằng chứng `evidence/` đã trích xuất lại trên `45eb7f4` và tài liệu đã
  tái sinh. Python
  `make test-py-c` → fast **648 passed / 1 skipped / 5 deselected** (165,25 s; skip = đo OpenSSL cần image
  `ecclab/openssl`) và slow **6 passed / 2 skipped / 649 deselected** (241,34 s; 2 skip =
  `tests/integration/lab-signer-swap/test_onchain_impact.py` vì image `ecclab/lab` không có `anvil`/`forge`/`cast` —
  chạy riêng trong cùng image với toolchain Foundry của host thì **2 passed** (4,30 s), lệnh + log thô ở mục 8
  của `docs/report/verification/final-tree-guard-2026-12-19.txt`); forge `make test-sol-c` **53 test pass** (image, forge
  1.5.1, đếm từng invariant) và `forge test` native **48 test pass** (Foundry 1.11.0, gộp chiến dịch invariant thành một
  test) — cùng một tập 53 test (47 `test_*` + 6 `invariant_*`, 9 suite) theo `forge test --list`, chỉ khác cách đếm
  invariant; `make test-ts-c` → DApp **195 test / 32 tệp** + typecheck, backend unit (`vitest.nolive.config.ts`) **95
  test / 11 tệp** + typecheck, `packages/crypto-vectors` **14 test** · `packages/schemas` **25 test**; `make
  test-backend` (anvil + Postgres thật) **191 test / 25 tệp** (95 unit + 96 live); `make smoke` → `SMOKE OK`; `make
  cycle TRACK=D|E|F|G` → 4/4 `fixed_verified` (bốn run lúc 03:31 ngày 19/12 trên commit `2b6c806` — lần đo m7 không chạy
  lại `make cycle`); `make verify-images` trên stack `ecclab-standard` đang chạy (9 container: 8 đang chạy + `deployer`
  one-shot `Exited (0)`) → `image provenance OK`. Bằng chứng `runs/` (manifest, `cycle.json`, log phiên) chỉ nằm trên
  host đo và bị `.gitignore`; bản biên tập đã commit là `evidence/` (**48 mục** trong `evidence/index.json`: 46 của
  lần trích xuất + 2 stdout thô OpenPGP.js lập chỉ mục tăng dần), còn repo
  chứa artifact công khai (corpus, dossier, figure, báo cáo sinh lại được). Ảnh chụp cũ `434/15 fail`, `86/86`,
  `139/139`, `357/48/97/96` và khối 18/12/2026 (fast `542/1`, forge `49·47`, DApp `147·29`, backend `89·11` + `180·25`,
  evidence 36 tệp) đã lỗi thời — xem `docs/experiments/acceptance.md` để biết gate nào chỉ code-complete.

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
- Kịch bản demo theo profile (6 profile, control tắt, bằng chứng, giới hạn) ở `docs/demo/demo-15-20.md`.

## Hạ tầng bàn giao
- Compose profiles: `deploy/profiles/*.yaml` (sáu profile: standard, fixed, D_missing_validation, E_nonce_bias, F_vulnerable_build, G_weak_policy) nạp qua `SWAP_PROFILE`; không có file `deploy/compose/profiles.yml`.
- CI: `.github/workflows/ci.yml` (chạy `make test`).
- Backup/restore: `scripts/ops/backup.sh`, `restore.sh`; clean-rebuild: `scripts/ops/clean-rebuild.sh`.
- Gate tổng: `docs/experiments/acceptance.md` (mục Q6).
