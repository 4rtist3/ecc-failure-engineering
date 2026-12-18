# docs/report — bàn giao (handoff)

Các deliverable M9. **Quan trọng — trung thực:** phần code sinh `report.md` dựng **khung + bảng số
thật** từ artifact (`runs/`, `data/public-corpus/`, `evidence/`). **Văn xuôi mười chương đã được viết**
(`docs/report/prose/NN-*.md`, 18/12/2026) và được ghép vào `report.md` khi chạy `lab.reporting.thesis`;
các marker `PENDING` còn lại chỉ đánh dấu những con số **chưa đo được** (xem mục 10.2 của báo cáo).
**Slide thực và video demo vẫn là của tác giả** — `slides-outline.md` và `demo-script.md` là khung.

## Sinh lại (từ artifact thật)
- Báo cáo portfolio: `uv run python -m lab.reporting.portfolio` → `docs/report/portfolio.md`
- Khung luận văn: `uv run python -m lab.reporting.thesis` → `docs/report/report.md`
- So sánh vulnerable/fixed: `uv run python -m lab.reporting.before_after`
- Dashboard chỉ đọc: `uv run python -m lab.reporting.dashboard` → `runtime/dashboard/index.html`
- Sơ đồ Lựa chọn 2 (kiến trúc + luồng lệnh swap): `python -m lab.reporting.architecture` → `docs/report/figures/*.png|svg`.
- Bản gộp để nộp (Word + PDF, ảnh nhúng, bảng rộng ở trang ngang): nguồn là `security-architecture.md`;
  cài tool xuất `uv pip install --python <venv>/bin/python python-docx reportlab` rồi
  `python scripts/docs/export_security_doc.py` → file `.docx`/`.pdf` cùng tên trong `docs/report/` (sinh khi cần, không commit).

> Các entry point lab (`make cycle`, `make run-track`, `make report`, `make dashboard`) chạy Python **trong image
> `ecclab/lab`** — cùng môi trường sinh artifact đã commit (`fpylll`/`cysignals` cần toolchain C nên `uv run` trên
> host không phải lúc nào cũng dùng được). `HOST_PY=1 make cycle …` chạy lại đúng lệnh đó bằng toolchain host.
> `make lab-up` ghi content digest (image id) của từng image lab vào `runtime/image-pins.env` và truyền vào
> `lab-runner`; `make verify-images` đối chiếu digest đó với container **đang chạy** (ảnh build lại sau lần `lab-up`
> gần nhất sẽ báo `DRIFT` thay vì âm thầm ghi manifest cho một image khác).

**Độ dài báo cáo (đo 18/12/2026):** `report.md` có **34 327 từ** (thân chính chương 1–9: 31 513 từ; phụ lục chương 10:
2 769 từ), 287 dòng bảng và 8 hình. Số trang **phụ thuộc định dạng nộp**, nên báo cáo không tự nhận một con số trang:
ở định dạng kỹ thuật dày đặc (A4, 11pt, giãn dòng đơn, lề 2 cm, ≈ 650 từ/trang) báo cáo dài **≈ 52–55 trang**, tức nằm
trong dải 40–60 trang của đề bài; ở định dạng luận văn 13pt/giãn dòng 1,5 (≈ 330 từ/trang) thì dài **≈ 100 trang** —
khi đó phải cắt bớt hoặc tách bảng bằng chứng ra phụ lục riêng.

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
- Kiểm chứng gần nhất (**18/12/2026**, host Linux/aarch64 có Docker + Foundry + gcc; số hiện hành):
  Python `make test-py-c` → fast **542 passed / 1 skipped / 5 deselected** (152,13 s; skip = đo OpenSSL cần image
  `ecclab/openssl`) và slow **6 passed / 2 skipped / 543 deselected** (212,08 s; 2 skip =
  `tests/integration/lab-signer-swap/test_onchain_impact.py` vì image `ecclab/lab` không có `anvil`/`forge`/`cast` —
  chạy riêng trong cùng image với toolchain Foundry của host thì **2 passed**, lệnh + log thô ở
  `docs/report/verification/onchain-impact-2026-12-18.txt`); forge `make test-sol-c` **49 passed** (image, forge 1.5.1) và `forge test` native
  **47 passed** (Foundry 1.11.0) — cùng một tập 49 test (46 unit + 3 invariant, 9 suite) theo `forge test --list`,
  chỉ khác cách đếm invariant; `make test-ts-c` → DApp **147 test / 29 tệp** + typecheck, backend unit
  (`vitest.nolive.config.ts`) **89 test / 11 tệp** + typecheck, `packages/crypto-vectors` **14 test** ·
  `packages/schemas` **25 test**; `make test-backend` (anvil + Postgres thật)
  **180 test / 25 tệp**; `make smoke` → `SMOKE OK`; `make cycle TRACK=D|E|F|G` → 4/4 `fixed_verified`;
  `make lab-up` + `make verify-images` → 9 container, chỉ `edge` publish `127.0.0.1:8443`, `image provenance OK`.
  Bằng chứng `runs/` (manifest, `cycle.json`, log phiên) chỉ nằm trên host đo và bị `.gitignore`; bản biên tập
  đã commit là `evidence/` (36 tệp, `evidence/index.json`), còn repo chứa artifact công khai (corpus, dossier,
  figure, báo cáo sinh lại được). Ảnh chụp cũ `434/15 fail`, `86/86`, `139/139` và `357/48/97/96` đã lỗi thời —
  xem `docs/experiments/acceptance.md` để biết gate nào chỉ code-complete.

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
- Kịch bản demo theo profile (6 profile, control tắt, bằng chứng, giới hạn) ở `docs/demo/demo-15-20.md`.

## Hạ tầng bàn giao
- Compose profiles: `deploy/profiles/*.yaml` (sáu profile: standard, fixed, D_missing_validation, E_nonce_bias, F_vulnerable_build, G_weak_policy) nạp qua `SWAP_PROFILE`; không có file `deploy/compose/profiles.yml`.
- CI: `.github/workflows/ci.yml` (chạy `make test`).
- Backup/restore: `scripts/ops/backup.sh`, `restore.sh`; clean-rebuild: `scripts/ops/clean-rebuild.sh`.
- Gate tổng: `docs/experiments/acceptance.md` (mục Q6).
