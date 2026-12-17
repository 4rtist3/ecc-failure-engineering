# Đánh giá độc lập tài liệu và mã nguồn (17/12/2026)

<!-- export:skip -->Bản ghi một lần của phiên kiểm thử chéo; không phải một chương của báo cáo.

**Đối tượng:** repo tại `6d976a9` (nhánh `revised-alignment` = `main`, sau vòng gia cố W1, CI xanh).
**Phương pháp:** năm lần đọc riêng biệt, mỗi lần trong bối cảnh trống (không xem lại kết quả của lần khác):
khoảng cách so với spec, tài liệu, mã ứng dụng (backend/contracts/DApp), lab + triển khai + vận hành + CI, và một
bảng sự thật hệ thống (compose → profile → control → API → bảng DB → DApp). Các lần đọc này **chỉ đọc**: không ghi
file, không chạy docker/make/sudo/pnpm/uv/forge/anvil. Mọi phát hiện mức Cao trở xuống trong mục 3–4 được chủ phiên
tự kiểm lại bằng cách đọc đúng dòng được dẫn (cột "Tự kiểm"); phát hiện chưa tự kiểm được ghi rõ. Không có sửa lỗi
ứng dụng nào trong phiên này — chỉ sửa tài liệu và công cụ báo cáo (commit `228e8d7`…`3f04bdf`).

Cột **Tự kiểm**: ✓ = chủ phiên đã đọc lại dòng được dẫn và xác nhận; ◐ = xác nhận một phần (ví dụ số liệu đúng nhưng
chưa tái lập toàn bộ luận điểm); — = báo cáo của lần đọc, chưa tự kiểm.

---

## 1. Còn làm được gì theo spec (xếp theo ưu tiên)

Spec lấy từ `docs/spec/Topic_14_…_Revised.docx` (bản Revised) và `Proposal_Master_…_Format_v2.docx` (bản Master);
map yêu cầu ở `docs/requirements/requirements-map.md`.

### (a) Spec yêu cầu nhưng repo chưa có

| # | Yêu cầu | Hiện trạng | Việc cần làm |
|---|---|---|---|
| 1 | REQ-31: bằng chứng lab gắn với commit | `runs/` nằm trong `.gitignore`; 0 file được track; chỉ 8 `cycle.json` ngày 16/12 nằm trên host, không trong repo | Commit bộ bằng chứng (manifest + `cycle.json` + `analysis.json`, không có truth) tại commit hiện hành, hoặc ghi rõ trong báo cáo rằng bằng chứng chỉ tồn tại trên host đo |
| 2 | Thống kê Track E: sweep theo N quanh ngưỡng ~60 chữ ký + hình | Không có `sweep_n.json` nào được commit; `thesis.py` vẫn có caption cho `track-e-success-vs-n.png` nhưng generator không sinh ra | Chạy sweep N ∈ {24, 32, 40, 48, 56, 64, 80} × 10 seed, commit kết quả, sinh hình |
| 3 | Corpus D2: solver đầy đủ + `cpu_cycles`/`memory` + dòng cho đường cong chuẩn | `lab/baselines/ecdlp/` chỉ có `bsgs.py`, `rho.py`; D2 có 121 dòng với `cpu_cycles`/`memory_bytes` = `null` (perf `EPERM`) | Thêm solver exhaustive (Pollard rho/BSGS đã có — cần khai báo đúng), đo trong container có `perf_event_open`, thêm P-256/secp256k1 ở cỡ nhỏ |
| 4 | Master spec IV-D: bộ quy tắc X25519 | Không có ở đâu trong repo (chỉ hit trong `.venv` Cryptodome) | Thêm rule/adapter X25519 hoặc ADR "ngoài phạm vi" có lý do |
| 5 | Track D: CRT đầy đủ trên receiver P-256 thật hoặc mở rộng ADR 0007 | Track D dùng đường cong toy "P-256-shaped"; CRT đầy đủ trên P-256 chưa làm | Chạy CRT nhiều bậc nhỏ trên bản receiver thật (không chỉ oracle toy) hoặc ghi giới hạn vào ADR 0007 |
| 6 | Test cycle cho Track E và F | `lab/tests/test_run_track.py` chỉ tham số hoá cho D, G | Thêm case E, F vào test parametrize |
| 7 | Track F trên x86_64 có pin core | Đo trên aarch64 (`cntvct_el0`, 40 ns/tick); OpenSSL pair `detectable=false` | Đo lại trên runner/VM x86_64 với `taskset` + tắt turbo, ghi record mới vào D6 |
| 8 | D5: thêm node-forge + `cve_tag` | D5 có 4 thư viện (pyca, OpenSSL, Bouncy Castle, reference) | Thêm adapter node-forge và cột `cve_tag` |
| 9 | D7: đối chiếu CVE-2024-13176 với record D6 | Dossier OpenSSL `literature_only` trong khi D6 có record đo thật | Đồng nhất trạng thái (dossier ↔ D6 record) |
| 10 | Văn xuôi báo cáo 40–60 trang | `docs/report/report.md` là khung, các đoạn "tác giả hoàn thiện" còn trống | Viết chương theo khung đã sinh |

### (b) Củng cố tốt nghiệp (không bắt buộc bởi spec nhưng làm tăng độ tin cậy)

- Track E: ghi thời gian lattice / số chiều / δ theo từng model; đối chiếu khóa tìm được với công cụ ngoài (sage/fpylll độc lập).
- D8: thêm bộ low-entropy/PRNG; D3: thêm bộ RFC 6979 + nonce-reuse để có "đối chứng âm tính".
- Track F: held-out FP/FN (hiện ngưỡng lấy từ cùng tập đo — xem M4 mục 4); âm tính đối chứng trên backend P-256.
- Cô lập truth: chạy evaluator trong container riêng (hiện E/F/G gọi solver in-process — xem L4 mục 4).

### (c) Tuỳ chọn

`data/public-corpus/README.md`, `embedding_degree` cho D4, export RDF của ontology, bảng so sánh với công bố, D2 ≥ 100 trial.

---

## 2. Sơ đồ hệ thống hoàn chỉnh

`docs/report/figures/system-topology.{png,svg}`, sinh bởi `lab/reporting/topology.py`, nhúng tại
`docs/report/security-architecture.md` (Hình 2). Panel A **không vẽ tay**: đọc đúng ba file compose mà `Makefile`
đưa cho `docker compose` (`db.yml`, `stack.yml`, `edge.yml`), vẽ ma trận 9 container × 5 mạng, cổng publish, tệp secret
và bind mount của từng container. Panel B là topology dev/E2E trên host (T2) — nơi duy nhất ví trong trình duyệt tới
được chain, vì chain của stack compose không publish cổng. Panel C là đường ống bằng chứng profile → `lab-switch` →
stack → cycle → `runs/` → dashboard → DApp.

`lab/tests/test_topology_figure.py` (7 test) giữ sơ đồ đúng với code: compose đổi mà sơ đồ không đổi → đỏ; mọi trích
dẫn `(tệp, token)` ở panel B/C được grep lại; chữ tràn hộp → đỏ. Bảng "control ↔ điểm thực thi" (mục a.4 của cùng tài
liệu) là dữ liệu trong `lab/reporting/control_map.py`, `lab/tests/test_control_map.py` (4 test) kiểm tra trích dẫn, kiểm
tra mỗi profile lỗi tắt đúng một control, và khớp bảng trong tài liệu với `render_markdown()`.

Hai hệ quả của sơ đồ này mà tài liệu cũ ghi sai (đã sửa): `lab-runner` nối mạng `front` (không phải `edge`) nhưng
không track nào gọi HTTP tới api — năng lực chưa dùng; trong stack, chain là container và DB không publish cổng
(`127.0.0.1:55432` chỉ có ở bản dev `db.dev.yml`).

---

## 3. Phát hiện về tài liệu

| # | Mức | Vị trí | Vấn đề | Xử lý | Tự kiểm |
|---|---|---|---|---|---|
| D1 | Cao | `docs/report/report.md`, `portfolio.md`, `figures/cve-status.png`, `corpus-coverage.png` | Bản sinh cũ: 6 CVE / 1 `literature_only`; dữ liệu là 7 / 2 | Đã sửa: generator lấy số từ D7/registry, sinh lại | ✓ |
| D2 | Cao | `security-architecture.md` ("Còn mở" 7, chú thích `ro*`, ô "Tiết lộ qua web/mạng") | Mô tả vấn đề "relayer mount cả thư mục secret" đã được sửa từ `e385fa5`; mâu thuẫn với chính tài liệu | Đã sửa: chuyển sang "Đã đóng", trích guard test | ✓ |
| D3 | Cao | `security-architecture.md` (rủi ro F) | "chênh median 1,84 ns" không có trong artifact nào | Đã sửa: số đo thật 2 000 vs 3 960 ns, CI `[1960, 1960]`, n = 200/200 (`runs/track-f/20261216T120421Z`) | ✓ |
| D4 | Cao | `README.md`, `security-architecture.md` | Bằng chứng cycle theo profile từng track không được commit; `runs/` không track | **Chưa sửa** — cần quyết định commit bằng chứng (mục 1.a.1) | ✓ |
| D5 | Cao | `security-architecture.md` a.1 (bảng vùng, ASCII) | Chain "chạy trên host, ngoài compose", DB "chỉ loopback 55432" — đúng với T2, sai với T1 | Đã sửa theo compose | ✓ |
| D6 | Trung bình | `report.md:113`, `docs/experiments/track-f.md:104`, `docs/index.html:311` | "chưa đo trên host" trong khi D6 có record OpenSSL aarch64 (null result) | Chưa sửa | ◐ |
| D7 | Trung bình | `figures/track-d-queries.png` | Biểu đồ một cột (đọc một `comparison.json` một phía) | Đã sửa: gộp hai phía của cycle, vẽ truy vấn + số residue | ✓ |
| D8 | Trung bình | `report.md`, `slides-outline.md`, `track-h.md` | "D1–D7" (đúng là D1–D8); D5 gán nhãn `ctf-style` (đúng là `synthetic`) | Sửa một phần (generator); văn bản tay chưa sửa | ◐ |
| D9 | Trung bình | Nhiều file (`README.md` report, `requirements-map.md`, `index.html`, `acceptance.md`) | Số test cũ và không thống nhất (357/362/419/429…) | Chưa sửa — nên quy về một lần đo có ngày | ◐ |
| D10 | Trung bình | `docs/experiments/track-e-plus.md:32-33` | "248-bit known, 10 sig → 1.00": tham số đảo, không tái lập được với grid hiện tại (N = 24/40) | Chưa sửa | — |
| D11 | Trung bình | `docs/experiments/track-f.md:44-56` | Số M1 (4375/8791/4416 ns) không có artifact | Chưa sửa — gắn nhãn "phiên M1, không commit" hoặc thay bằng số đã commit | — |
| D12 | Trung bình | `security-architecture.md` "Bằng chứng" | Script E2E JWT 15 kiểm tra và log phiên 16/12 không lưu trong repo | Chưa sửa — commit script + log đã lọc bí mật | — |
| D13 | Trung bình | `docs/report/README.md:23-24`, `docs/experiments/acceptance.md:244`, `docs/spec/README.md` | Trạng thái "chưa chạy lab-up", đường dẫn `deploy/compose/profiles.yml` không tồn tại, đoạn khoảng cách D2/D6/CVE-2019-9155 lỗi thời | Sửa `docs/spec/README.md`; hai file kia chưa | ✓ / — |
| D14 | Thấp | `report.md:169` (`Q*.md` đã xoá), `adr/0001` (`lab/cve-adapters/`), `adr/0009` (chưa ghi bị ADR 0012 thay một phần), `acceptance.md` (số test từng gate) | Tham chiếu treo / lỗi thời | Chưa sửa | — |
| D15 | Thấp | `README.md:29/:32`, `demo-script.md:29` | `lab-runner` ở `edge`; chỉ `app`/`rpc` internal; "1 literature_only" | Đã sửa | ✓ |

Tài liệu được kiểm và **không** thấy vấn đề substantive: `track-d.md`, `track-e.md`, `track-g.md`, `baseline-a.md`,
`truth-isolation.md`, `threat-model.md`, `responsible-use.md`, `demo-15-20.md`, ADR 0002–0008/0011/0012.

---

## 4. Phát hiện về mã nguồn

### 4.1 Ứng dụng (backend, contracts, DApp)

| # | Mức | Vị trí | Vấn đề | Đề xuất | Tự kiểm |
|---|---|---|---|---|---|
| H1 | Cao | `services/backend/src/indexer/scan.ts` (`catch(() => null)`, `rollback`) | Lỗi RPC tạm thời bị coi như chain reset → rollback từ chối mọi order không rejected và fail mọi job | Chỉ rollback khi genesis/block hash thật sự đổi; lỗi mạng → retry, giữ trạng thái | ✓ |
| M1 | Trung bình | `deploy/compose/stack.yml` (`lab-runner` ở `front`), `api/app.ts` (`trustProxy` một hop) | `lab-runner` gọi thẳng `api:8080` vượt nginx và rate limit (limiter khoá theo XFF) | Bỏ `front` khỏi `lab-runner` (không track nào dùng) hoặc khoá theo IP socket | ✓ |
| M2 | Trung bình | `services/backend/src/auth/challenge.ts` | `/auth/challenge` ghi đè challenge chưa hết hạn của cùng địa chỉ | Trả challenge còn hạn thay vì ghi đè | ✓ |
| M3 | Trung bình | `services/backend/package.json` | Không có script `typecheck`/`tsc` ở đâu | Thêm `tsc --noEmit` vào CI | ✓ |
| M4 | Trung bình | relayer | Tx cũ bị gửi lại vô hạn, không bump phí | Giới hạn số lần thử, bump fee | ✓ |
| L1 | Thấp | `contracts/test/Smoke.t.sol` | `assertTrue(true)` — test rỗng | Viết test thật hoặc xoá | ✓ |
| L2 | Thấp | `apps/dapp/src/SwapFlow.tsx` | Ký `minAmountOut = 1` khi minOut làm tròn về 0 | Từ chối ký khi minOut = 0 | ✓ |
| L3 | Thấp | `services/backend/src/config.ts` | `secretsDir` không phụ thuộc profile | Gắn theo profile | ✓ |
| L4 | Thấp | `deploy/nginx/edge.conf` | CSP `script-src 'unsafe-inline'` dù DApp build không có inline script; thiếu `frame-ancestors`, `base-uri`, `object-src` | Bỏ `unsafe-inline` khỏi `script-src`, thêm ba directive | ✓ |
| L5–L11 | Thấp | backend/DApp | Semantics resubmit; image runtime cài devDeps và chạy `tsx`; mọi service dùng role chủ DB; JWT không kiểm `typ`; code chết (`publicKeyOf`, `MemoryChallengeStore`, `replaces_id`); order rejected không prune; `ANVIL_DEV_SECRET` nằm trong bundle khi bật `VITE_DEV_WALLET` | Xem mục 5 | ✓ |

Phần được kiểm và thấy vững: OZ low-s, CEI, EIP-712 nhất quán, JWT pin alg/kid/iss/aud/exp, kiểm tra envelope, insert
idempotent, lock + genesis guard của relayer, secret mount theo service, edge publish loopback.

### 4.2 Lab, triển khai, vận hành, CI

| # | Mức | Vị trí | Vấn đề | Đề xuất | Tự kiểm |
|---|---|---|---|---|---|
| H2 | Cao | `lab/run_track.py`, `lab/cycle.py` so với `packages/schemas/run/run-manifest.schema.json` | Mọi manifest tổng hợp do `run-track`/`cycle` ghi **không qua schema** (`additionalProperties: false`, enum `outcome` lệch, `profile: "cycle"` không trong enum); test assert trên các field vi phạm và không validate | Mở rộng schema hoặc sinh đúng shape; `validate("run-manifest", …)` trong writer và test | ✓ |
| H3 | Cao | `lab/run_track.py:99-110`, `lab/cycle.py:40-45` | Kết quả `inconclusive` của solver (timeout, crash, input bị sửa) bị gộp vào `blocked`/`not_recovered` → `fixed_verified` dù tấn công chưa chạy xong ở bản vá | Truyền `status` xuống; verdict `inconclusive` khi phía sau không `completed` | ✓ |
| H4 | Cao | `lab/run_track.py:67` | `seed_policy: "solver_only"` cho mọi track, nhưng Track E/F suy cả khóa lẫn nonce từ `random.Random(seed)` (enum có sẵn `key_and_solver`); `budget_seconds: 60` ghi cho F/G dù không có budget; `status` luôn `completed` | Ghi theo hành vi thật của từng track | ✓ |
| M5 | Trung bình | `lab/track_e/experiments/run_e.py:68`, `deploy/profiles/fixed.yaml` | Bản "fixed" ký nonce ngẫu nhiên đều (MT) chứ không phải RFC 6979 như profile khai | Dùng signer RFC 6979 đã có hoặc sửa tên trường | — |
| M6 | Trung bình | `lab/track_f/experiments/collect_run.py`, `translator.py:47-65` | Docstring nói bit từ CSPRNG, code dùng mẫu cố định `"01"*n`; ngưỡng "attacker" suy từ nhãn ground truth trên toàn bộ trace | Sửa docstring; ngưỡng từ trace không nhãn | — |
| M7 | Trung bình | `scripts/ops/lab-switch.sh:12-31` | State cũ stale → bỏ qua vòng dò stack đang chạy (hai stack cạnh nhau, không export); không có `flock` | Stale thì chạy tiếp vòng dò; thêm lock | ✓ |
| M8 | Trung bình | `Makefile:38,54-58`, `pyproject.toml`, `.github/workflows/ci.yml` | Test chạy trong container mount cả repo (`runtime/secrets` đọc được); `tests/integration` luôn bị skip trong CI; `lab-up`/`lab-switch`/`cycle`/`dashboard` không chạy trong CI | Mount từng thư mục; chạy integration trong job `lab`; thêm smoke compose | ✓ |
| M9 | Trung bình | `deploy/compose/stack.yml`, `edge.yml` | "Không container nào ra Internet" chỉ dựa trên tắt masquerade của mạng `edge` (routing side-effect, không phải policy); không `cap_drop`/`read_only`/`no-new-privileges`; `deployer` chạy `0:0` | Phát biểu chính xác ("không egress IPv4 được route") hoặc internal + proxy; thêm hardening | ✓ |
| M10 | Trung bình | `lab/run_track.py:43-50`, `lab/cycle.py:58` | Run dir tìm lại theo mtime (`_latest_dir`) thay vì được trả về; hai helper root khác nhau | Trả `run_dir` từ experiment | — |
| M11 | Trung bình | `data/public-corpus/D5/verification.json` | `expected` là kỳ vọng strict ghi cho mọi adapter → 8/28 dòng đọc như thất bại dù đúng thiết kế | Thêm cột kỳ vọng theo adapter | — |
| L12–L22 | Thấp | `lab/track_f/*`, `scripts/e2e/dapp.sh`, `scripts/ops/{restore,backup}.sh`, `scripts/chain/*`, `stack.yml` (tmpfs uid 1000), `edge.yml` (chưa kiểm cert), `.dockerignore` (23 MB context), `test_stats.py`, `truth-isolation.md` | Timestamp D6 gán sau khi đo; `host_suitable_for_cve_timing` chỉ dựa `uname`; đo vuln/patched tuần tự một lần; `kill -9` theo port/pattern; nội suy shell vào Python; `pg_dump || true`; pid file không kiểm `comm`; `docker` không dùng `$DOCKER`; tmpfs cứng uid 1000; ảnh pin tag không digest; test Wilson chỉ assert bất đẳng thức; cô lập truth chỉ áp dụng Track D/A | — | — |

Phần được kiểm và thấy vững: toán Track D (tính lại p, bậc, điểm bậc nhỏ, tích 452 991 ≥ n), thống kê Wilson/Mann–Whitney,
harness vi phân Track G; runner integrity (digest trước/sau solver, `inconclusive` khi bị sửa), nhãn null trung thực,
registry test chặn hash cũ, mặc định loopback của edge, `restore()` an toàn traversal.

**Không có phát hiện Mức nghiêm trọng**: không lộ bí mật, không có verifier bug khai thác được, không có số đo bịa.

---

## 5. Đề xuất vòng gia cố tiếp theo (chờ quyết định)

Theo thứ tự lợi ích/rủi ro:

1. **H1** (indexer rollback khi lỗi RPC) — ảnh hưởng đúng nhau của trạng thái order khi anvil chậm; sửa nhỏ, thêm test.
2. **H3 + H4** (verdict `inconclusive`, `seed_policy`/`budget` theo track) — tính trung thực của manifest; sửa trong `run_track.py`/`cycle.py` + test.
3. **H2** (manifest qua schema) — chọn hướng: mở rộng schema hay sinh shape chuẩn; thêm validate vào writer và CI.
4. **M1** (bỏ `front` khỏi `lab-runner`) — một dòng compose + test drift.
5. **M2, M3, L1, L2, L4** — mỗi cái ≤ 30 dòng, có test.
6. **Commit bằng chứng** `runs/cycles/*` + manifest tại commit hiện hành (mục 1.a.1) — quyết định của người thực hiện.

Các mục 4.2 M5–M11 và L12–L22 nên gộp vào một vòng "honesty của lab" riêng.

---

## 6. Chưa kiểm chứng trong phiên này

- Số test backend/DApp (vitest không chạy ở các lần đọc); chỉ đếm tĩnh ≈ 151 backend, ≈ 135 DApp.
- Hành vi Docker thật sau các chú thích compose (publish trên mạng internal, masquerade-off, tmpfs `uid=`).
- Nội dung dossier D7 so với advisory công khai; ranh giới phiên bản CVE-2024-13176.
- Verdict Bouncy Castle không chạy lại; chỉ kiểm cache đã commit.
- `lab/cve/*`, `lab/tools/*`, một phần `lab/baselines/*`, `lab/reporting/{dashboard,before_after}.py` chỉ ở mức grep.
