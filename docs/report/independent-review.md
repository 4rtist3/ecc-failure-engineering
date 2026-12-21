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

> Bảng này là **ảnh chụp của phiên đánh giá 17/12/2026** và được giữ nguyên làm bản ghi lịch sử. Trạng thái sau khi
> xử lý (18/12/2026, đo lại 19/12/2026) nằm ở **mục 8**: mục 1 (REQ-31), 2 (sweep `N` + hình), 4 (X25519),
> 5 (CRT trên P-256 thật), 6 (test cycle E/F), 9 (đồng bộ D7 ↔ D6) và 10 (văn xuôi) đã được xử lý; mục 3
> (`cpu_cycles`), 7 (x86_64 pin core) và 8 (D5 `cve_tag` đã có, node-forge chỉ Ed25519) được ghi lại phạm vi
> trung thực trong mục 8.5. Số đo hiện hành nằm ở §8.7.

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
| D4 | Cao | `README.md`, `security-architecture.md` | Bằng chứng cycle theo profile từng track không được commit; `runs/` không track | **Còn mở (bằng chứng host-only)**: 17/12/2026 đã ghi rõ trong `docs/report/README.md` + `security-architecture.md` rằng `runs/`/log phiên chỉ nằm trên host đo, bị `.gitignore`, không commit; chưa commit `runs/cycles/*` | ✓ |
| D5 | Cao | `security-architecture.md` a.1 (bảng vùng, ASCII) | Chain "chạy trên host, ngoài compose", DB "chỉ loopback 55432" — đúng với T2, sai với T1 | Đã sửa theo compose | ✓ |
| D6 | Trung bình | `report.md:113`, `docs/experiments/track-f.md:104`, `docs/index.html:311` | "chưa đo trên host" trong khi D6 có record OpenSSL aarch64 (null result) | Đã sửa 17/12/2026: báo cáo/index/track-f ghi rõ record OpenSSL aarch64 null (D6), host ~300 ns còn thiếu; `docs/spec/README` ghi D6 là workload stand-in synthetic | ✓ |
| D7 | Trung bình | `figures/track-d-queries.png` | Biểu đồ một cột (đọc một `comparison.json` một phía) | Đã sửa: gộp hai phía của cycle, vẽ truy vấn + số residue | ✓ |
| D8 | Trung bình | `report.md`, `slides-outline.md`, `track-h.md` | "D1–D7" (đúng là D1–D8); D5 gán nhãn `ctf-style` (đúng là `synthetic`) | Đã sửa 17/12/2026: văn bản tay dùng D1–D8; `acceptance.md` sửa D5=`synthetic`, D8=`ctf-style`; D5 matrix thêm `cve_tag`. Bộ low-entropy/PRNG D8 (gợi ý tuỳ chọn) vẫn để mở, đã ghi rõ | ✓ |
| D9 | Trung bình | Nhiều file (`README.md` report, `requirements-map.md`, `index.html`, `acceptance.md`) | Số test cũ và không thống nhất (357/362/419/429…) | Đã sửa 17/12/2026: thống nhất số đo 17/12 (Python 434 pass/15 fail do thiếu compiler/2 skip; backend unit 86/86; DApp 139/139) trong `docs/report/README.md`, `requirements-map.md`, `security-architecture.md`; số trong gate cũ giữ kèm ghi chú snapshot. **Đo lại 18/12/2026 trên host có đủ công cụ và thống nhất lại lần nữa** (Python fast 542 passed / 1 skipped; forge 47 native · 49 container; backend unit 89 + live 180; DApp 147) — xem §8.6. **Đo lại 19/12/2026 trên cây `3a86616`** (lần đo m7; cùng số với lần đo m6 trên `dd88b8d`: Python fast 644 passed / 1 skipped; forge 48 native · 53 container; backend unit 95 + live 191; DApp 195) — số hiện hành, xem §8.7 | ✓ |
| D10 | Trung bình | `docs/experiments/track-e-plus.md:32-33` | "248-bit known, 10 sig → 1.00": tham số đảo, không tái lập được với grid hiện tại (N = 24/40) | Đã sửa 17/12/2026: bảng khớp `GRID` (8 bit known = 248 bit ẩn; 24 sig 0.00, 40 sig 1.00; CI seeds 1..10) | ✓ |
| D11 | Trung bình | `docs/experiments/track-f.md:44-56` | Số M1 (4375/8791/4416 ns) không có artifact | Đã sửa 17/12/2026: `track-f.md` ghi rõ M1 không commit; `acceptance.md` thay 4416 ns bằng 1960 ns có artifact 16/12/2026 | ✓ |
| D12 | Trung bình | `security-architecture.md` "Bằng chứng" | Script E2E JWT 15 kiểm tra và log phiên 16/12 không lưu trong repo | **Còn mở**: chưa có script/log trong repo; 17/12/2026 đã ghi rõ trong bảng bằng chứng đây là phiên 16/12 với script tạm không lưu | ✓ |
| D13 | Trung bình | `docs/report/README.md:23-24`, `docs/experiments/acceptance.md:244`, `docs/spec/README.md` | Trạng thái "chưa chạy lab-up", đường dẫn `deploy/compose/profiles.yml` không tồn tại, đoạn khoảng cách D2/D6/CVE-2019-9155 lỗi thời | Đã sửa 17/12/2026: `spec/README` cập nhật D2/D6/CVE-2019-9155; `report/README` nói rõ Docker không khả dụng + không có `profiles.yml`; `acceptance.md` ghi chú số test snapshot | ✓ |
| D14 | Thấp | `report.md:169` (`Q*.md` đã xoá), `adr/0001` (`lab/cve-adapters/`), `adr/0009` (chưa ghi bị ADR 0012 thay một phần), `acceptance.md` (số test từng gate) | Tham chiếu treo / lỗi thời | Đã sửa 17/12/2026: `thesis.py` dẫn `acceptance.md` (sinh lại report); ADR 0001 dẫn `deploy/docker` + adapter paths; ADR 0009 ghi ADR 0012 bổ sung; `acceptance.md` ghi chú số test lịch sử | ✓ |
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
| L2 | Thấp | `apps/dapp/src/swap/SwapFlow.tsx` | Ký `minAmountOut = 1` khi minOut làm tròn về 0 | Từ chối ký khi minOut = 0 | ✓ |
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


---

## 7. Cập nhật xử lý (17/12/2026, working tree nhánh `revised-alignment`, chưa commit)

Các mục dưới đây đã được sửa và kiểm lại bằng test cục bộ trong phiên 17/12/2026.

**Đã sửa (ứng dụng)**
- **H1:** indexer chỉ rollback khi `BlockNotFoundError`/hash mismatch; rollback scope `relay_jobs` theo `orders.chain_id` và xóa lease; thêm `test/unit/indexer.test.ts`.
- **M1:** `lab-runner` bỏ mạng `front` (chỉ `lab + rpc`); CI assertion cập nhật.
- **M2:** `/auth/challenge` không ghi đè challenge còn hạn (memory trả lại; Postgres upsert atomic có điều kiện hết hạn); test auth cập nhật.
- **M3:** thêm script `typecheck` cho backend; `deploy/docker/ts-tests.sh` chạy `tsc --noEmit`; đã chạy pass cục bộ.
- **L2:** DApp từ chối ký khi `minAmountOut` làm tròn về 0 (không mặc định `1n`); thêm test.
- **L4:** CSP bỏ `'unsafe-inline'` khỏi `script-src`, thêm `frame-ancestors 'none'`, `base-uri 'self'`, `object-src 'none'`; test giữ.
- **M9:** hardening container (`read_only`, `no-new-privileges`, `cap_drop: [ALL]`, tmpfs, deployer non-root); egress ghi đúng là thuộc tính định tuyến; test giữ.

**Đã sửa (lab/corpus/manifest)**
- **H2:** mở rộng `run-manifest.schema.json` theo field writer thực sự ghi, thêm fixture `run-manifest__aggregate_cycle.json`, writer gọi `validate("run-manifest", …)` và raise khi sai schema.
- **H3:** truyền `status` solver; verdict `inconclusive` khi một phía không `completed`; thêm bản dịch verdict VI.
- **H4:** Track E/F fixed dùng RFC 6979 (`deterministic_signatures`), chỉ Track E biased dùng biased signer; metadata seed policy/budget/status theo hành vi thật.
- **M5:** profile `fixed` dùng signer RFC 6979 (không còn nonce MT).
- **M6:** Track F shuffle cân bằng theo seed; translator học ngưỡng từ nửa đầu timing không nhãn (1-D two-cluster), chiều cố định theo giả thuyết rò, kiểm holdout accuracy trên truth bits; `_predict_msb` không đọc `bit`.
- **M9/M10/M11:** xem trên; M10 experiment trả `run_dir` tường minh (bỏ `_latest_dir` theo mtime), dùng chung `_repo_root`; M11 `expected` theo policy từng adapter kèm `expected_policy`/`expected_basis`/`match`.
- **D2:** thêm solver exhaustive (`lab/baselines/ecdlp/exhaustive.py`), ghi rõ phạm vi BSGS/rho + toy curves + lý do `cpu_cycles`/`memory` null; đường cong chuẩn ghi rõ không benchmark.
- **D3:** thêm hai negative control (RFC 6979 không bias; nonce reuse) vào corpus; `d` và nonce không nằm trong artifact, còn **seed thì có**: các seed được commit ngay trong `lab/corpus/d3_signatures.py`, và `ground_truth` của D3 ghi đúng điều đó (`lab/tests/test_corpus_labels.py` canh).
- **D4:** thêm trường `point_class`.
- **D5:** thêm adapter node-forge 1.3.3 (chỉ Ed25519 — bản này không có verifier ECDSA nên ECDSA là N/A trung thực, không phải lỗi), cache verdict có log tái lập (`scripts/d5_node_forge_refresh.sh`), thêm `cve_tag` vào fixture + matrix.
- **D6:** metadata/docs ghi rõ workload stand-in synthetic; record OpenSSL thật 3.0.15/3.0.16 detection-level (null) giữ riêng; D7 dossier OpenSSL = `blocked` đồng bộ với D6 (không còn `literature_only`).
- **Low:** `restore.sh` truyền đường dẫn qua argv (không nội suy shell vào Python); `backup.sh` không nuốt lỗi `pg_dump`; `lab-switch.sh` không nội suy `profile` vào `bash -c`; `chain/lib.sh` dùng `$DOCKER`; tmpfs uid/gid theo người gọi qua `UID`/`GID` trong `compose.env`; `.dockerignore` loại bớt `docs/data/contracts/lib/lab/tests/tests/ontology/db`; test Wilson kiểm giá trị chính xác; `host_suitable_for_cve_timing` thêm ngưỡng resolution đo được (không chỉ `uname`); `truth-isolation.md` ghi rõ phạm vi từng track.

**Kết quả kiểm chứng cục bộ 17/12/2026 (Linux/aarch64, không C compiler, không Docker/forge)** — *snapshot lịch sử; số hiện hành ở §8.6*
- Python fast: 434 passed / 15 failed / 2 skipped / 5 deselected — 15 fail đều do thiếu C compiler cho Track F.
- Backend unit (`vitest.nolive.config.ts`): 86/86 pass (11 file); `tsc --noEmit` pass.
- DApp: 139/139 pass (28 file); `tsc --noEmit` pass.
- Không chạy lại được: Docker compose stack, backend live (anvil+Postgres), forge, Track F native probe, OpenSSL record.

**Còn mở (chưa sửa trong phiên này)**
- Commit bằng chứng `runs/cycles/*`/log phiên (D4/D12) — hiện ghi rõ là host-only.
- Track E sweep N P-521 + hình từ `sweep_n.json` (mục 1.a.2).
- X25519 (Master IV-D) và CRT đầy đủ trên receiver P-256 thật (mục 1.a.4–1.a.5), Track F x86_64 pinned core (1.a.7), văn xuôi 40–60 trang (1.a.10).
- D8 low-entropy/PRNG (tuỳ chọn); D6 timestamp gán trong lúc đo, đo vuln/patched lặp/interleave; pin image theo digest; `kill -9` theo pattern trong `scripts/e2e/dapp.sh`; cô lập truth bằng container cho E/F/G; L1 `Smoke.t.sol` rỗng, L3 `secretsDir` chưa theo profile, L5–L11; M4 retry/bump phí relayer; M8 chạy integration/compose smoke trong CI.
- Các mục chỉ chạy được khi có Docker/forge/anvil/compiler vẫn chưa được xác nhận ở host này.

---

## 8. Cập nhật xử lý (18/12/2026 → 19/12/2026)

> **Trạng thái commit.** Mục 8.1–8.6 mô tả phiên 18/12/2026 (khi đó còn là working tree của nhánh `revised-alignment`);
> toàn bộ phần sửa của phiên đó **đã được commit** thành `2b6c806` trên nhánh `polish-2026-12-18` (nhánh
> `revised-alignment` vẫn giữ `05d97b0`). Phiên 19/12/2026 đi theo chuỗi commit `2b6c806` → `d756ad1` → `5232844` →
> `45eb7f4` → `792ce68` → `0753512` → `dd88b8d` → `0494c8c` → `c4e7d80` → `3a86616` → `68c10a6` (tài liệu đóng đợt rà
> soát độc lập thứ năm) → `c0bf0b9` (mục 4 của `docs/report/verification/final-tree-guard-2026-12-19.txt`) → `0894981`
> (mã của đợt rà soát độc lập thứ sáu, §8.13) → `725e2b1` (tài liệu đóng đợt thứ sáu) → `617f636` (mục 5 của tệp log
> canh) → `c4700ee` (một câu ở §8.13) → `de9473e` (commit đóng đợt rà soát độc lập thứ bảy, §8.14; hash của nó ghi ở mục
> 6 của tệp log canh, được thêm sau khi commit ấy đã tồn tại) → `3313ad0` (commit chỉ thêm mục 6 vào tệp log canh) →
> commit đóng đợt rà soát độc lập thứ tám (§8.15; hash của nó ghi ở mục 7 của tệp log canh, được thêm sau khi commit ấy
> đã tồn tại); mô tả từng commit ở §8.7–§8.15. Bộ bằng chứng được **trích xuất lại** trên `45eb7f4` mà không chạy lại
> run nào, tài liệu cập nhật theo bộ bằng chứng đó và toàn bộ bộ kiểm thử được đo lại (lần đo m7) — số hiện hành ở §8.7,
> còn §8.6 là snapshot lịch sử.

Phiên 18/12/2026 chạy trên host Linux **aarch64** có **Docker, Foundry 1.11.0 và gcc** — khác hẳn phiên 17/12
(không Docker/forge/compiler). Những mục ở §7 ghi "chưa chạy được vì thiếu công cụ" đã được chạy thật ở đây;
những mục vẫn không làm được thì ghi rõ là giới hạn, không suy ra số.

### 8.1 Hạ tầng: stack compose chạy thật

- `make lab-up PROFILE=standard` dựng đủ **9 container** (`edge`, `api`, `relayer`, `indexer`, `db`, `chain`,
  `lab-runner`, `dashboard`, `deployer` one-shot). Topology đo trên container đang chạy: **chỉ `edge`** publish
  `127.0.0.1:8443`; `lab-runner` chỉ ở `lab`+`rpc` (M1 đã xác nhận trên stack sống); `db` chỉ `app`;
  `chain` chỉ `rpc`; `indexer`/`relayer` ở `app`+`rpc`; `dashboard` chỉ `lab`. DB dev `ecclab-db-1` tách riêng
  ở `127.0.0.1:55432`.
- Qua edge thật: `GET /` 200, `/api/config` trả manifest deploy thật, `/api/health/ready` →
  `{"ready":true,"problems":[]}`, `/api/auth/challenge` hoạt động, CSP có `frame-ancestors 'none'`.
- **Deployer blocker đã sửa** (đây là lỗi chặn cả stack): `deploy/compose/stack.yml` tạo `$$W/deployments`
  trước khi chạy forge scripts và `cp $$W/deployments/31337.json $$M` sau `Seed.s.sol`;
  `deploy/docker/foundry.Dockerfile` thêm `chmod -R a+rwX /w` để uid 1001 ghi được volume `deployments`.
  Deployer chạy lại là idempotent (`already deployed: 0x5FbDB231…`).
- **E2E DApp trên stack thật**: `tests/e2e/dapp-swap.ts` chạy trong `ecclab/backend:test` trên mạng
  `ecclab-standard_rpc`/`_front` với `BACKEND_URL=http://api:8080`, `RPC_URL=http://chain:8545` →
  `DAPP E2E OK — status=confirmed, amountOut=3987761, recipient delta matches` (18/12/2026).
- **Bundle lab trong DApp**: `deploy/compose/edge.yml` mount `../../apps/dapp/public/lab` →
  `/usr/share/nginx/html/lab` (`:ro`); `make lab-up` tạo và chown thư mục trước khi compose mount. `make dashboard`
  sinh `lab-runs.json` + hình; `https://127.0.0.1:8443/lab/lab-runs.json` trả JSON thật (DApp fetch đúng URL đó),
  `https://127.0.0.1:8443/lab/figures/cve-status.png` trả 200.
- **Provenance image (L12 "pin tag không digest")**: `make lab-up` ghi content digest (image id) vào
  `runtime/image-pins.env` và truyền qua env file (vì `sudo docker` xoá môi trường); `make verify-images` đối chiếu
  digest đó với container **đang chạy** → `image provenance OK` cho api/relayer/indexer/lab-runner. Build lại sau
  lần `lab-up` gần nhất sẽ báo `DRIFT` thay vì âm thầm ghi manifest cho một image khác.
- **L7 (role DB tối thiểu quyền)**: `deploy/postgres/init-roles.sql` (mount thành `02-roles.sql`, chạy sau
  `01-profiles.sql`) tạo `ecclab_api` (role duy nhất được DDL), `ecclab_relayer`, `ecclab_indexer` (chỉ DML);
  `deploy/compose/stack.yml` đổi ba `DATABASE_URL` sang đúng role. Script chạy lại được trên volume cũ (chuyển
  ownership bảng sang `ecclab_api`). Đã áp cho volume đang chạy và kiểm bằng `pg_stat_activity`: api/relayer/indexer
  kết nối đúng role, stack healthy, e2e DApp vẫn `OK`. Guard mới trong `lab/tests/test_ops_config.py`
  (`test_db_clients_use_least_privilege_roles`) khoá cả ba URL + script init + thứ tự mount.

### 8.2 Ứng dụng (M4, L1, L3, L5–L11) — đã sửa, có test

- **M4:** `reconcile` không gửi lại cùng raw tx; tx mất có nonce còn trống được thay bằng attempt **mới** ký cùng
  nonce với phí **+25 %**, lưu `replaces_id` + `rebroadcasts`; quá `MAX_REBROADCASTS = 3` → attempt `dropped`, order
  `rejected` ("sign a new order"). Migration `0004` thêm `rebroadcasts`, `gas_price`.
- **L1:** xoá `contracts/test/Smoke.t.sol` (test rỗng `assertTrue(true)`, không nơi nào tham chiếu).
- **L3:** `secretsDir` mặc định `runtime/secrets/<profile>`; `SECRETS_DIR` rỗng cũng fallback về thư mục profile.
- **L5:** gửi lại order đã `rejected` trả **409 `ORDER_ALREADY_REJECTED`** thay vì 202 giả; DApp không hiện
  "submitted"/nút retry cho lần từ chối kết thúc.
- **L6:** stage `prod-deps` trong `services/backend/Dockerfile` — runtime image chỉ cài dependency production
  (`NODE_ENV=production` là thật), `tsx` chuyển sang `dependencies`.
- **L8:** xác minh JWT từ chối token có `typ` khác `JWT` (kiểm sau `alg`).
- **L9:** `publicKeyOf`/`MemoryChallengeStore` chuyển khỏi `src/` vào `test/helpers/`.
- **L10:** `src/db/prune.ts` xoá order `rejected` cũ hơn 7 ngày (một transaction, 200 bản ghi/lượt), gọi mỗi giờ
  từ vòng lặp relayer.
- **L11:** `ANVIL_DEV_SECRET` tách sang `apps/dapp/src/anvilDevKey.ts`, nạp bằng `await import()` ở đúng một call
  site ký ⇒ chunk riêng, không nằm trong entry bundle (`src/bundle.test.ts` kiểm trên `dist`).

### 8.3 CI + vận hành (M8, M7, L12–L22) — đã sửa

- `.github/workflows/ci.yml` viết lại thành **4 job**: `containers` (mount hẹp từng thư mục, **không** mount
  `runtime/`, `runs/`, `deploy/certs`, `.env*`, `.git`), `lab` (thêm `-m slow` + bước **chặn skip**), `compose-smoke`
  (dựng stack thật → healthcheck qua edge → `seed-demo` → `smoke` → dọn dẹp), `ops` (assert mạng/cổng/hardening;
  sửa assertion sai `lab-runner networks ["front","lab","rpc"]` → `["lab","rpc"]`). Mô tả đầy đủ ở `docs/ops/ci.md`.
- `scripts/e2e/dapp.sh` không còn `kill -9` theo port/pattern: chỉ dừng pid **do chính script ghi** và chỉ khi
  cmdline vẫn khớp `src/main/(api|relayer|indexer).ts`; cổng bị tiến trình lạ chiếm ⇒ báo lỗi và thoát.
- `scripts/ops/lab-switch.sh`: state file cũ không còn bỏ qua bước dò stack; thêm khoá `flock -n`.
- `scripts/chain/up.sh`: chỉ tin pidfile khi `ps -o comm=` khớp `*anvil*`; `scripts/chain/lib.sh` fallback `sudo docker`.
- Đã chạy `bash -n` + `shellcheck -S warning` (0 cảnh báo trên file sửa), guard test 42 passed, `forge test`
  **49 test pass** với mount hẹp. **Chưa chạy được ở đây:** job `compose-smoke` trên runner GitHub (không có runner).

### 8.4 Lab, corpus, X25519, Track F

- **Corpus (D8/D6/D2)** — chi tiết ở `docs/experiments/corpus.md`:
  - D8 = **9 artifact** (4 challenge ctf-style + 5 low-entropy/PRNG), trong đó **hai đối chứng âm tính**
    (PRNG yếu nhưng đầu ra đủ 256 bit; nonce RFC 6979) — cả hai đều không thu hồi được khoá.
  - D6: 100 000 vết đo **xen kẽ theo từng cặp** trong một tiến trình, `timestamp_ns` gán **ngay trước** phép đo
    (đơn điệu kể từ boot, không phải epoch); `timing-traces.jsonl` 22 675 456 B; median 40 / 26 680 / 26 681 / 26 680 ns.
    Workload vẫn là **stand-in tổng hợp** (nhãn `synthetic`), không phải đo CVE.
  - D2: `cpu_cycles` (`perf_event_open(PERF_COUNT_HW_CPU_CYCLES)`, container đo `--user 0:0 --cap-add PERFMON`),
    `cpu_seconds`, `memory_bytes` (peak RSS của **tiến trình solver cô lập**, không phải cấp phát của thuật toán)
    và `timer_ticks` (`cntvct_el0`, **không** phải chu kỳ CPU) đã đo thật cho cả 120 dòng; không có `CAP_PERFMON`
    thì `cpu_cycles` quay về `null` kèm lý do `perf_event_open` bị `EPERM` — không điền 0, không ước lượng.
  - Registry tái sinh trong container; `test_corpus_registry.py` so bản commit với bản dựng lại.
- **X25519 (mục 1.a.4)**: `lab/common/x25519_rules.py` + `docs/adr/0013-x25519-validation-rules.md` +
  `docs/experiments/x25519.md` + **24 test**. Bảy giá trị `u` bậc thấp đều cho shared secret toàn zero (21/21),
  byte-match 20/20 với `cryptography` 50.0.2, vector RFC 7748 §5.2/§6.1 khớp.
  - **Quyết định (ghi lại để không bị hiểu là bỏ sót):** X25519 **không** được trộn vào corpus D4. D4 là corpus
    invalid-curve **Weierstrass**, còn ADR 0013 cấm trộn kiểm tra Weierstrass với X25519; bộ quy tắc + ADR + test
    đáp ứng mục 1.a.4 mà không phá tính nhất quán của corpus.
- **Track D (mục 1.a.5 — CRT trên receiver P-256 thật)** — chi tiết ở `docs/experiments/track-d.md` §D06 và
  `docs/adr/0014-track-d-real-p256-crt.md`:
  - 19 điểm bậc nguyên tố **thật** trên các đường cong invalid cùng trường `p` và cùng `a = -3` của P-256
    (`lab/track_d/p256_points.py`, cache JSON commit kèm vì dò lại mất 1831,6 s — log
    `docs/report/verification/p256-cache-search-2026-12-19.txt`); 680 truy vấn oracle cho mỗi receiver;
    solver là subprocess chỉ nhận `{"accept": bool}`.
  - Kết quả (đo 18/12/2026, đo lại 19/12/2026 — `runs/track-d/20261219T033549Z/p256_crt.json`):
    `vulnerable_full_point` ghim **19/19** residue (modulus `20994620263333847806005330` ≈ 2^84,118),
    `vulnerable_x_only` — đúng hình dạng backend, chỉ so toạ độ x — ghim **1/19** (18 bậc lẻ mơ hồ `±d`, solver
    **không đoán**), `fixed` **0/19** với 19 bậc bị từ chối. Cả ba run `status = completed`,
    `outcome = not_recovered`, `d = null`, 680 truy vấn oracle mỗi receiver. Bản vá không chạy phép nhân vô hướng nào
    cho điểm invalid (`scalar_ops = 0` trong `P256EcdhOracle.metrics()` — bộ đếm của oracle, được khoá bằng
    `lab/tests/test_track_d_p256.py`; `p256_crt.json` không ghi trường này nên con số **không** lấy từ artifact).
  - Số đo đã kiểm lại độc lập với khoá thật của từng run: mọi hit của bản full-point đúng bằng `d mod r`, tập hit của
    bản x-only đúng bằng `{d mod r, −d mod r}`, và `d mod M` khớp giá trị CRT trong artifact.
  - **Phạm vi trung thực:** `M ≈ 2^84,118 ≪ n ≈ 2^256` nên còn ≈ 2^171,882 ứng viên; đây **không** phải bằng chứng phá
    được P-256, và receiver là mô hình do repo tự viết (không phải thư viện sản phẩm hay `services/backend` chạy thật).
- **Track E (mục 1.a.2 — sweep theo `N` + hình, và bảng lattice/δ)** — chi tiết ở `docs/experiments/track-e.md` §E08:
  - **Sweep `N`** (đo 18/12/2026, đo lại 19/12/2026 — `evidence/track-e/20261219T034636Z/sweep_n.json`; P-521,
    `zero_msb_bits = 9`, 10 seed mỗi `N`): 0/10 ở mọi `N ≤ 64`, 1/10 ở `N = 68`,
    7/10 ở `N = 72`, 10/10 ở `N = 76` và `N = 80` (CI Wilson 95 %). Vùng chuyển tiếp `N ∈ [64, 76]` **cùng cỡ**
    với mốc ~60 chữ ký của đề bài nhưng **không đồng nhất** với nó (bộ ký/độ thiên lệch khác).
  - **Hình** `docs/report/figures/track-e-success-vs-n.png` nay được `lab/reporting/charts.py` sinh từ đúng
    `sweep_n.json` mới nhất (trước đây generator giữ caption mà không có file hình).
  - **Hồ sơ lattice theo mô hình rò rỉ** (`lab/track_e/experiments/lattice_profile.py`, đo lại 19/12/2026 —
    `evidence/track-e/20261219T034702Z/lattice_profile.json`): 9 dòng (secp256k1 / P-256 / P-521 × `msb_zero`,
    `msb_known`, `lsb_known`, `window`), gồm số chiều, thời gian giải, `δ` tham số LLL (đọc từ `LLL.DEFAULT_DELTA`)
    và hệ số Hermite gốc **đo được** của cơ sở đã rút gọn; dòng cuối là ca thất bại có chủ đích (20 chữ ký / 4 bit)
    với các trường khoá `null`. Cột mô hình rò rỉ trong bảng của báo cáo đọc từ trường `leak_params` của chính
    artifact (ví dụ `window` = `{"high_bits": 4, "low_bits": 4}`), không gõ tay. Công thức `det(L) = n^(2m+1)·beff²` được kiểm bằng
    định thức Bareiss trên đường cong toy; test khoá lại việc vector cơ sở ngắn nhất là vector cấu trúc
    `±n·beff·e_m` chứ không phải vector khoá.
- **Bằng chứng gắn commit (mục 1 của bảng (a))**: `evidence/extract_evidence.py` nay trích thêm (a) `sweep_n.json` và
  `lattice_profile.json` mới nhất, (b) **8 file bằng chứng Track F** (`holdout.json`, `p256_control.json`,
  `analysis*.json`, `collection*.json`, `fixed_retest.json`, `probe.json`) của run mới nhất (19/12:
  `evidence/track-f/20261219T034715Z/`) — run này không có `manifest.json` nên trước đây không vào được `evidence/`. Đường dẫn tuyệt đối trỏ vào repo được viết lại thành
  tương đối (ghi trong `rewritten`), file không có gì để sửa được sao chép nguyên byte, và mọi bản sao vẫn phải
  qua bước quét khoá bí mật/đường dẫn tuyệt đối. `evidence/README.md` — tệp mà script dẫn chiếu nhưng chưa tồn tại —
  đã được viết, nêu đúng 6 quy tắc của script.
  - *Quy tắc 3 được mở rộng khi chạy lại vòng lặp:* writer hiện nay ghi thêm `run_dir` (đường dẫn tuyệt đối của
    run oracle) vào `comparison.json` của Track D, nên bản sao nguyên byte sẽ bị bước quét chặn. Script nay viết lại
    **mọi** đường dẫn tuyệt đối trỏ vào repo trong mọi payload (không chỉ `cycle.json`), vẫn ghi đường dẫn trường vào
    `rewritten`, và tệp không có gì để sửa vẫn được sao chép nguyên byte.
  - *`environment.json` ghi commit thật:* `lab/common/environment.py` trước đây bỏ qua `$GIT_COMMIT` mà `make` truyền
    vào container nên mọi run sinh trong container ghi `git_commit: "unknown"` (manifest của cùng run thì ghi commit
    thật). Đã sửa + thêm test; nhờ vậy `source_runs_git_commit` của index là commit thật thay vì `"unknown"`.
  - *Bản sao manifest không còn bị đóng dấu commit:* script trước đây ghi đè `git_commit` của manifest bằng commit
    của lần trích xuất, nên bản sao trong `evidence/` nói sai rằng run được sinh ở commit trích xuất và tự mâu thuẫn
    với `source_runs_git_commit` của chính index. Nay bản sao **giữ nguyên** commit của run nguồn (chỉ gắn commit
    trích xuất khi run nguồn không ghi commit, và khai báo việc đó trong `rewritten`);
    `lab/tests/test_manifest.py` đối chiếu bản sao với manifest nguồn trong `runs/` khi thư mục này có mặt.
  - *Ghi chú đánh số:* bản đánh giá này gọi hạng mục bằng chứng là "REQ-31"; trong
    `docs/requirements/requirements-map.md`, REQ-31 là **mục tiêu gốc** (vòng lặp tấn công → đổi parameter → tấn công
    lại), còn yêu cầu về raw log/bằng chứng trước–sau vá là **REQ-30**. Bộ bằng chứng `evidence/` phục vụ REQ-30 và
    được dẫn chiếu từ REQ-31; không sửa lại số của bản đánh giá gốc.
- **Track F (mục 1.b)** — chi tiết ở `docs/experiments/track-f.md`:
  - Held-out FP/FN (tách theo thứ tự thu thập, 200 train / 200 holdout; đo lại 19/12/2026 —
    `evidence/track-f/20261219T034715Z/holdout.json`): `vuln` ngưỡng 2960 ns → FP 0,0 / FN 0,0 / accuracy 1,0
    (Wilson CI [0,981; 1,0]; 97 TP / 103 TN / 0 FP / 0 FN) ⇒ đạt ngưỡng 0,9 nên mới được nối HNP; `ct` ngưỡng
    3940 ns → FP 0,981 / FN 0,010 / accuracy 0,49 (CI [0,422; 0,559]; 96 TP / 101 FP / 2 TN / 1 FN) ⇒ **không** đạt,
    cổng HNP để `unverified`.
  - **Âm tính đối chứng trên backend P-256 thật** (OpenSSL 3.0.22, 200 trace/ô, 30 trial; `ct` = `EC_POINT_mul`,
    `nct` = double-and-add; đo lại 19/12/2026 — `evidence/track-f/20261219T034715Z/p256_control.json`): nonce MSB →
    `ct` chênh 0 ns (CI [−1; 1] ns, p 0,786), `nct` chênh 3 259,5 ns nhưng CI [−180; 7 919,5] chứa 0 ⇒ **không**
    kết luận được; nonce 128 bit đỉnh → `ct` chênh 0 ns (CI [0; 20,5] ns, p 0,0553), `nct` chênh 248 662 ns
    (CI [245 462,5; 252 961,0]), p 2,56e-34, holdout accuracy 1,0 (CI [0,963; 1,0]) ⇒ **phát hiện được**
    (pipeline không mất nhạy).
  - `fixed_retest`: `not_detected` (giới hạn nhạy 40 ns), `key_recovery=not_attempted`.
  - **Giới hạn không khắc phục được ở đây:** phép đo ~300 ns trên **x86_64 pin core** (mục 1.a.7) **chưa đo**;
    host là aarch64, `host_suitable_for_cve_timing=false`, `clock_gettime(CLOCK_MONOTONIC)` độ phân giải đo được
    40,00 ns, không pin core, không tắt turbo. Không có số nào được ghi thay cho nó.
  - Record OpenSSL 3.0.15/3.0.16 (D6, mức detection) **tái đo 18/12** bằng đúng lệnh sinh record: vẫn
    `detectable=false` (median 5 226 220 vs 5 211 820 ns, 0,276 %); bản commit 16/12 (5 157 560 vs 5 152 320 ns)
    được giữ nguyên để mọi trích dẫn khớp artifact.

### 8.5 Vẫn còn mở (ghi trung thực, không tính là xong)

- **Cô lập truth bằng container cho E/F/G**: chưa làm. Các experiment E/F/G vẫn gọi solver/translator in-process;
  bảo đảm thực sự là evaluator kiểm bằng toán (`d·G = Q`, verify holdout) — xem `docs/experiments/truth-isolation.md`.
- **`make test` trên máy dev vẫn mount cả repo** (kể cả `runtime/secrets`): CI dùng mount hẹp read-only
  (`docs/ops/ci.md`); đề xuất thu hẹp mount trong Makefile để lại cho vòng sau.
- **Job `compose-smoke` chưa chạy trên runner GitHub**; trình tự đã đối chiếu với Makefile/compose và stack đã
  chạy thật trên host này.
- **Track F x86_64 pinned core** (1.a.7) — không đo được trên aarch64.
- **Track D trên P-256 mới phủ 84,118 / 256 bit** (mục 1.a.5): `d = null` ở cả ba receiver; khôi phục đầy đủ đòi hỏi
  tích các bậc nhỏ ≥ `n`, tức thêm rất nhiều bậc và thêm thời gian dò điểm (ADR 0014).
- **Đối chiếu độc lập với công cụ ngoài (ví dụ SageMath) cho lattice Track E**: chưa làm; mọi số trong bảng
  hồ sơ lattice đến từ `fpylll` và bộ ký của lab.
- **Số test forge khác nhau theo bộ đếm**: image `ecclab/foundry` báo 53 (đếm từng invariant trong 6 invariant),
  Foundry 1.11.0 native báo 48 (gộp cả chiến dịch invariant thành 1) — cùng một tập 53 test
  (47 `test_*` + 6 `invariant_*`, 9 suite) theo `forge test --list`, không phải test bị bỏ.


### 8.6 Kiểm chứng cuối cùng (18/12/2026) — *snapshot lịch sử*

> **Khối này là ảnh chụp của phiên 18/12/2026, giữ nguyên để đối chiếu; số hiện hành là §8.7 (19/12/2026).**

Toàn bộ bộ kiểm thử được chạy lại trên cây làm việc cuối cùng (host Linux aarch64 có Docker + Foundry 1.11.0 + gcc;
các lệnh `make test-*` chạy trong image `ecclab/*`). Số ở §7 là snapshot của phiên 17/12 và không còn hiện hành.

| Bộ | Lệnh | Kết quả |
|---|---|---|
| Python fast | `make test-py-c` → `pytest -q lab/tests` | **542 passed / 1 skipped / 5 deselected** (152,13 s) — skip = đo OpenSSL cần image `ecclab/openssl` |
| Python slow | `make test-py-c` → `pytest -q -m slow lab/tests tests/integration` | **6 passed / 2 skipped / 543 deselected** (212,08 s) — 2 skip = `tests/integration/lab-signer-swap/test_onchain_impact.py`: image `ecclab/lab` không có `anvil`/`forge`/`cast` để fixture `lab_chain` tự dựng chain |
| 2 test on-chain (chạy riêng) | cùng image `ecclab/lab`, mount thêm Foundry của host | **2 passed** (3,44 s) trên anvil do fixture tự dựng (không phải chain của stack); log ở `docs/report/verification/onchain-impact-2026-12-18.txt` |
| forge | `make test-sol-c` (forge 1.5.1) · `forge test` (native 1.11.0) | **49 passed** · **47 passed** — cùng tập 49 test (46 unit + 3 invariant, 9 suite) theo `forge test --list` |
| TS | `make test-ts-c` | DApp **147 test / 29 tệp** + typecheck; backend unit **89 test / 11 tệp** + typecheck; `packages/crypto-vectors` **14 test** · `packages/schemas` **25 test** |
| Backend live | `make test-backend` (anvil + Postgres thật) | **180 test / 25 tệp** |
| Smoke | `make smoke` | `SMOKE OK router=0x5FbDB2315678afecb367f032d93F642f64180aa3 pool=0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9` |
| Vòng lặp đề bài | `make cycle TRACK=D\|E\|F\|G` | **4/4 `fixed_verified`**, `attack_unchanged = true` |
| Stack sống | `make lab-up` + `make verify-images` | 9 container, chỉ `edge` publish `127.0.0.1:8443`, `/api/health/ready` → `{"ready":true,"problems":[]}`, `image provenance OK` |
| Bộ bằng chứng | `evidence/extract_evidence.py` | 36 tệp; `index.json` không chứa đường dẫn tuyệt đối hay khoá bí mật |

- **Hai skip của bộ slow** là `tests/integration/lab-signer-swap/test_onchain_impact.py` — skip do môi trường (image
  `ecclab/lab` không có `anvil`/`forge`/`cast` để fixture `lab_chain` tự dựng chain), không phải test đã xanh; chạy
  riêng trong cùng image với toolchain Foundry của host mount vào thì **2 passed**, lệnh + log thô ở
  `docs/report/verification/onchain-impact-2026-12-18.txt`.
- **47 vs 49** là khác biệt cách đếm invariant (xem §8.5), không phải test bị bỏ.
- **Provenance của image:** `make lab-up` trước đây ghi pin rồi mới build lại image `ecclab/backend` ở bước `up -d --build`
  (ba service dùng chung một image; mỗi lần build cho một image id khác), nên pin mô tả image không chạy và
  `make verify-images` báo `DRIFT` cho `api`/`relayer`/`indexer`. Đã sửa: `up` không build lại, và `lab-up` tự gọi
  `verify-images` trước khi in `up`. Số trong bảng là của lần `make lab-up` cuối cùng, sau khi sửa.
- **Chưa chạy:** job `compose-smoke` trên runner GitHub; đây vẫn là hạng mục mở duy nhất của hạ tầng CI.

### 8.7 Kiểm chứng cuối cùng (19/12/2026) — số hiện hành

Phiên 19/12/2026 gồm chuỗi commit `2b6c806` (sinh lại bộ bằng chứng trên cây mã đó) → `d756ad1` (sửa 19 điểm của đợt rà
soát độc lập thứ hai, §8.8) → `5232844` (trích xuất lại bộ bằng chứng trên `d756ad1` và cập nhật số liệu) → `45eb7f4`
(sửa 21 điểm của đợt rà soát độc lập thứ ba, §8.9) → `792ce68` (sửa một test quét khoá bí mật bị đỏ giả, §8.10) →
`0753512` (commit bộ bằng chứng đã trích xuất cùng số liệu của lần đo m5) → `dd88b8d` (siết phép quét ấy sau đợt rà soát
độc lập thứ tư, §8.11) → `0494c8c` (tài liệu và số liệu của lần đo m6) → `c4e7d80` (chỉ thêm tệp log
`final-tree-guard-2026-12-19.txt`) → `3a86616` (bỏ hai dạng hex không tiền tố của phép quét khoá và siết guard tham
chiếu sau đợt rà soát độc lập thứ năm, §8.12) → `68c10a6` (tài liệu đóng đợt ấy) → `c0bf0b9` (mục 4 của tệp log canh) →
`0894981` (mã của đợt rà soát độc lập thứ sáu, §8.13), nối tiếp bởi commit tài liệu đóng đợt ấy (hash của nó ghi ở mục 5
của `docs/report/verification/final-tree-guard-2026-12-19.txt`). Bộ bằng chứng được **trích xuất lại** trên `45eb7f4` mà
không chạy lại run nào; toàn bộ bộ kiểm thử được đo lại (lần đo m7) trên cây mã `3a86616` — bộ bằng chứng trích xuất
trên `45eb7f4` và tài liệu đã tái sinh — trên host Linux aarch64, Docker, Foundry 1.11.0 native, image `ecclab/foundry`
với forge 1.5.1, gcc. Commit mã duy nhất sau lần đo ấy là `0894981`, chỉ sửa `lab/tests/test_no_dangling_refs.py`. Các
lệnh `make test-*` chạy trong image `ecclab/*`; `forge test` native và `make test-backend` (anvil + Postgres thật) chạy
trên host. Log thô của lần đo cuối: `docs/report/verification/final-measurement-2026-12-19.txt`; log của lần chạy lại bộ
canh báo cáo + bộ fast trên cây đã commit: `docs/report/verification/final-tree-guard-2026-12-19.txt`.

| Bộ | Lệnh | Kết quả |
|---|---|---|
| Python fast | `make test-py-c` → `pytest -q lab/tests` | **644 passed / 1 skipped / 5 deselected** (164,05 s) — skip = đo OpenSSL cần image `ecclab/openssl` |
| Python slow | `make test-py-c` → `pytest -q -m slow lab/tests tests/integration` | **6 passed / 2 skipped / 645 deselected** (247,53 s) — 2 skip = `tests/integration/lab-signer-swap/test_onchain_impact.py` (image `ecclab/lab` không có `anvil`/`forge`/`cast` để fixture `lab_chain` tự dựng chain) |
| 2 test on-chain (chạy riêng) | cùng image `ecclab/lab`, mount thêm Foundry của host | **2 passed** (3,32 s) trên anvil do fixture tự dựng; lệnh + log thô ở `docs/report/verification/onchain-impact-2026-12-19.txt` |
| forge | `make test-sol-c` (forge 1.5.1) · `forge test` (native 1.11.0) | **53 test pass** · **48 test pass** — cùng tập 53 test (47 `test_*` + 6 `invariant_*`, 9 suite) theo `forge test --list` |
| TS | `make test-ts-c` | DApp **195 test / 32 tệp** + typecheck; backend unit (`vitest.nolive.config.ts`) **95 test / 11 tệp** + typecheck; `packages/crypto-vectors` **14 test** · `packages/schemas` **25 test** |
| Backend live | `make test-backend` (anvil + Postgres thật) | **191 test / 25 tệp** (95 unit + 96 live) |
| Smoke | `make smoke` | `SMOKE OK router=0x5FbDB2315678afecb367f032d93F642f64180aa3 pool=0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9` |
| Vòng lặp đề bài | `make cycle TRACK=D\|E\|F\|G` | **4/4 `fixed_verified`**, `attack_unchanged = true` — số của bốn run lúc 03:31 ngày 19/12 trên commit `2b6c806` (`runs/cycles/*-20261219T03*`, bản biên tập `evidence/cycles/*-20261219T03*`); **lần đo m7 không chạy lại `make cycle`** |
| Bộ bằng chứng | `evidence/extract_evidence.py` | **46 mục** trong `evidence/index.json` (`git_commit = 45eb7f4` — lần trích xuất, `source_runs_git_commit = 2b6c806` — commit mà runner ghi lúc chạy, `extracted_at 2026-12-19T07:09:30Z`, `schema_validated = true`); ngoài 46 mục đó thư mục chỉ còn `README.md`, `extract_evidence.py`, `index.json`, `run-index.json` |
| Stack sống | `make verify-images` (không dựng lại stack) | 9 container của `ecclab-standard` (8 đang chạy + `deployer` one-shot `Exited (0)`), `image provenance OK` cho api/relayer/indexer/lab-runner |

- **Những gì phiên 19/12 không chạy lại** (ghi rõ để không suy ra số): bảy bản dựng CVE trong `evidence/cve/` vẫn là của
  phiên 18/12 (mtime 22:25–22:26 UTC 18/12) và chỉ được `extract_evidence.py` đánh chỉ mục lại tại chỗ; D2 (`cpu_cycles`
  đo bằng `perf_event_open`) không sinh lại; stack `ecclab-standard` **không** dựng lại bằng `make lab-up` (container đã
  chạy 22–25 giờ) — chỉ `make verify-images` và `make smoke` chạy lại; **`make cycle` không chạy lại** — bốn run
  `fixed_verified` là của lần chạy 03:31 ngày 19/12 trên commit `2b6c806` (manifest của chúng ghi
  `git_commit = 2b6c806`), nên hàng "Vòng lặp đề bài" trong bảng trên không phải số của lần đo m7.
- **Bộ kiểm thử chỉ tăng so với 18/12**: Python fast 542 → 644, forge 47 (native) · 49 (image) → 48 (native) · 53
  (image), DApp 147 → 195, backend unit 89 → 95, backend live 180 → 191; `git diff --diff-filter=D 05d97b0..3a86616`
  trên các thư mục test không có tệp nào bị xoá. Các con số 18/12 vẫn nằm ở §8.6 để đối chiếu.
- **48 vs 53** là khác biệt cách đếm invariant (xem §8.5), không phải test bị bỏ; so với 18/12 (46 unit + 3 invariant)
  phiên này thêm 1 unit + 3 invariant.
- **Hồ sơ lattice** (`evidence/track-e/20261219T034702Z/lattice_profile.json`): 9 dòng, mỗi dòng một lần giải thật;
  cột mô hình rò rỉ đọc từ trường `leak_params` của chính artifact, dòng cuối là ca thất bại có chủ đích
  (20 chữ ký / 4 bit, không thu hồi được khoá, trường khoá `null`).
- **Còn mở:** job `compose-smoke` trên runner GitHub; phép đo Track F trên x86_64 pin core; 3 marker `PENDING` còn
  lại của báo cáo (`track-f-x86-64-pinned`, `cve-2026-26007-sect-witness`, `cve-2019-9155-build`); cô lập truth bằng
  container cho E/F/G; đối chiếu độc lập với công cụ ngoài (ví dụ SageMath) cho lattice Track E.

### 8.8 Đợt rà soát độc lập thứ hai (19/12/2026) — commit `d756ad1`

Sau khi `2b6c806` đóng phiên 19/12, một đợt rà soát độc lập **chỉ đọc** đã chạy lại trên `05d97b0..2b6c806`: mã nguồn
cho 0 BLOCKER / 2 MAJOR / 9 MINOR / 9 NIT, bộ bằng chứng và vệ sinh git cho 0 BLOCKER / 1 MAJOR / 1 MINOR / 3 NIT.
Mọi phát hiện đều được kiểm lại trên mã trước khi sửa. Phần lớn các sửa đổi đi kèm một test sẽ đỏ nếu thiếu nó; sáu
ngoại lệ — ba sửa đổi chưa có test đỏ (#3, #4, #15) và ba sửa đổi chỉ là chú thích/docstring (#11 `scan.ts`, #13
`limits.ts`, #19 `useOrderPoll.ts`) — được ghi ở phần **Hiệu chỉnh** cuối mục này:

- **MAJOR (mã)** — `lab/tests/test_portfolio.py` không còn so cả chỉ mục đã commit với toàn bộ lần quét `runs/` trực
  tiếp (cách đó hỏng ngay trên máy đo khi có thêm một run); nay mọi dòng đã commit mà run còn trên đĩa phải khớp
  dòng trực tiếp, và một chỉ mục không mô tả run nào trên đĩa vẫn bị từ chối.
- **MAJOR (mã)** — `lab/common/oracle_runner.py`: một dòng trống từ solver không còn là EOF. `_read_line` chỉ trả về
  sentinel `CLOSED` khi kênh kết thúc mà không còn gì đệm; `b""` vẫn là dòng rỗng nên `json.loads` từ chối và run hỏng
  to tiếng, thay vì một solver thoát 0 kèm file candidate lại được coi là run hoàn chỉnh.
- **MINOR/NIT (mã)** — nhãn `bsgs-hasse+brute` trong `lab/tools/gen_toy_curves.py` lại tới được (nó nằm sau lệnh
  `raise`); `SwapFlow.replaySigned` kiểm lại `walletProblem()` trước khi POST; `make corpus-d2-perf` đưa phép đo D2
  vào đúng container `--user 0:0 --cap-add PERFMON` mà tài liệu mô tả; `useTx`/`tx` chỉ dùng `receipt: "none"` khi
  người dùng từ chối rõ ràng; `lab/cve/run_h.py` chọn log thô của bản lỗi theo phiên bản và báo lỗi khi mơ hồ;
  `lifecycle.pollOrder` có chân trời (`MAX_POLL_ATTEMPTS = 200`) và `useOrderPoll` lộ `stalled`; deadline được kiểm
  trước **mọi** dòng; `lab/cycle.py` nêu rõ `ValueError` khi manifest phía thiếu `seed`/`seed_policy`/`budget_seconds`;
  `swap/session.ts` giới hạn `MAX_SESSONS = 8` với thế hệ không bao giờ tái dùng; `d2_benchmark` lấy median
  `cpu_cycles` trên các dòng đo được; `reconcile.settleAttempt` chỉ ghi `transaction_attempts` khi order thật sự
  chuyển; `useOrderPoll` đặt lại trạng thái trước khi trả về sớm; `wagmi.labSignerPolicy` xoá `inflight` khi bị từ
  chối; `scan.ts`/`limits.ts` sửa chú thích và docstring cho đúng sự thật; `lab/tests/test_thesis.py` ghim số quy tắc
  trích xuất mà báo cáo in ra (`_evidence_rules == "8"`).
- **Một phát hiện là dương tính giả** (đã kiểm trên `05d97b0`): truy vấn `existing` trong `worker.ts` vốn đã nằm trên
  đường chung, commit A chỉ đưa nó lên trước nhánh giới hạn retry để nhánh đó dùng lại — không thêm round-trip,
  không sửa mã.
- **Bộ bằng chứng** — MAJOR: chương 7 từng viết cả bốn vòng lặp đều ghi `seed_policy = key_and_solver`, trong khi
  manifest 19/12 ghi Track E `key_and_solver` còn D/F/G `solver_only` (đã sửa). MINOR: hai tệp
  `docs/report/verification/*-2026-12-19.txt` được sáu tài liệu trích dẫn nhưng chưa được commit (đã commit). NIT:
  số thứ tự §9.4 nhảy 6 → 8 (đã sửa); `docs/experiments/track-f.md` ghi "seed 1" trong khi `collection.json` không
  ghi seed (đã ghi rõ, còn `p256_control.json` thì có `seed = 1`); `run_id` của mười hai manifest là id **tổng hợp**
  của thư mục artifact chứ không phải `run_id` của run oracle đã sinh ra nó (đã giải thích ở phụ lục).

**Không run nào được chạy lại.** Bộ bằng chứng được trích xuất lại trên cây `d756ad1`: 407 file trong `runs/` giữ
nguyên sha256, và diff của bộ bằng chứng chỉ gồm `git_commit` + `extracted_at` của `evidence/index.json` cùng
`git_commit` của `evidence/run-index.json`. Lý do từng thay đổi chạm tới mã sinh run đều không thể ảnh hưởng tới một
run đã ghi nằm ở `evidence/README.md` §8.

**Hiệu chỉnh (19/12/2026, đợt rà soát thứ ba).** Thông điệp của commit `d756ad1` viết "mọi sửa đổi đều có một test
đỏ nếu thiếu nó" — điều đó **không đúng** tại thời điểm commit đó, và thông điệp commit là lịch sử nên không được
viết lại; sự thật được ghi ở đây:

- Ba sửa đổi khi đó **không** có test đỏ: #3 (nhãn `generator` của `lab/tools/gen_toy_curves.py` — không test nào
  chạy generator), #4 (`SwapFlow.replaySigned` — test replay duy nhất bấm nút khi ví vẫn đang kết nối) và #15
  (median `cpu_cycles` của `d2_benchmark`). Cả ba đã được bổ sung test ở đợt thứ ba (mục 8.9), và mỗi test đó đã
  được **chạy đỏ** trên bản hoàn lại của sửa đổi rồi xanh lại trên bản sửa.
- Ba sửa đổi là **chú thích/docstring** (#11 `scan.ts`, #13 `limits.ts`, #19 `useOrderPoll.ts`) — không thể có test
  đỏ.
- Sửa đổi #15 là **phòng vệ, không phải sửa lỗi**: `measure_cell` chạy tiến trình con với
  `check=True`, nên một nhóm không bao giờ trộn dòng đo được với dòng không đo được; trên mọi đầu vào tới được, biểu
  thức mới và cũ cho cùng kết quả (đã kiểm lại trên 120 dòng đã commit). Nó chỉ khác đi nếu sau này `measure_cell`
  cho phép đo từng phần.

### 8.9 Đợt rà soát độc lập thứ ba (19/12/2026) — trên `5232844`

Sau commit `5232844`, hai agent rà soát **chỉ đọc** chạy song song trên `05d97b0..5232844` (289 tệp, +9991 / −2503):
một cho mã nguồn, một cho tài liệu, spec và bộ bằng chứng. Cả hai không chạy lệnh nào ghi vào repo — không test, không
container, không `make` — nên mọi kết luận "test sẽ đỏ nếu thiếu sửa đổi" của chúng là **đọc mã**, không phải quan sát.
Phần sửa do phiên này làm. Sáu lần hoàn lại sửa đổi (bảy test đỏ) đã được **chạy đỏ** rồi xanh lại, mỗi lần khôi
phục tệp nguyên trạng và đối chiếu `sha256`; chúng được đánh dấu "(đỏ: …)" dưới đây. Hai phép thử D1 và D2 đã được
**chạy lại** ở cuối phiên để xác nhận đúng số test đỏ (nhãn `generator`: 2 đỏ; median trên mọi dòng: 1 đỏ, còn
`test_d2_summary_is_recomputed_from_the_committed_trials` vẫn xanh vì trên dữ liệu đã commit hai công thức cho cùng kết
quả). Ba test mới còn lại
(`test_d2_summary_is_recomputed_from_the_committed_trials`, `test_d2_d3_d5_record_their_spec_field_mapping` và bước
`chown` trong `test_d2_cycle_measurement_has_a_committed_entry_point`) **không** được chạy đỏ: chúng ghim dữ liệu và
cấu hình đã commit, không bắt một lỗi đã biết.

Kết quả: mã nguồn 0 BLOCKER / 1 MAJOR / 5 MINOR / 4 NIT; tài liệu + bộ bằng chứng 0 BLOCKER / 2 MAJOR / 6 MINOR /
3 NIT.

**Mã nguồn**

- **MAJOR — thông điệp commit `d756ad1` nói quá** ("mọi sửa đổi đều có test đỏ"): sai cho 3/19 sửa đổi (#3, #4, #15)
  và không thể đúng cho 3 sửa đổi chỉ là chú thích (#11, #13, #19). Đã xử lý bằng tài liệu (phần **Hiệu chỉnh** ở mục
  8.8 — thông điệp commit là lịch sử nên không viết lại) và bằng các test mới: nhãn `generator` của D1 được ghim bởi
  cả `test_d1_toy_curves_are_regenerated_by_the_committed_generator` lẫn
  `test_d1_is_rebuilt_byte_for_byte_by_the_documented_two_step_pipeline`; `SwapFlow.replaySigned` bởi ca `a replay
  probe with the wallet disconnected never POSTs the signed order` trong `App.swapSession.test.tsx`; median
  `cpu_cycles` bởi `test_d2_medians_skip_rows_that_were_not_measured`.
- **MINOR — `lab/common/oracle_runner.py`**: một run hỏng vì dòng request sai định dạng không ghi `oracle_queries` /
  `solver_seconds` (bộ đếm chỉ nằm trên đường thành công, nên manifest của một run hỏng nói dối về lưu lượng oracle đã
  phục vụ). Đã sửa: `_broker` nhận `counters` và ghi số truy vấn trong `finally`; thời gian trôi qua được ghi trước
  khi lỗi được ném lại. Test `test_a_failed_run_still_records_the_queries_it_served` (đỏ: `oracle_queries` về 0).
- **MINOR — median `cpu_cycles` của `d2_benchmark` là no-op** (mục 8.8). Đã giữ nó như phòng vệ, sửa chú thích cho đúng
  sự thật, tách phần tổng hợp thành hàm thuần `summarize_groups(rows)` và thêm hai test:
  `test_d2_medians_skip_rows_that_were_not_measured` (đỏ khi `median_cpu_seconds` lấy median trên **mọi** dòng của
  nhóm như bản `d756ad1` từng làm: `KeyError: 'cpu_seconds'`) và `test_d2_summary_is_recomputed_from_the_committed_trials`
  (tính lại toàn bộ `summary` từ 120 dòng đã commit).
- **MINOR — `useOrderPoll.refresh()`** xoá cờ `stalled` mà không kiểm lại thế hệ, nên một câu trả lời muộn của order cũ
  có thể xoá cảnh báo "chưa settle" của order hiện tại. Đã sửa (bắt `expected = generation.current`, chỉ xoá khi thế hệ
  chưa đổi). Test `a refresh that lands after the hash changed cannot clear the new order's stalled flag` (đỏ:
  `stalled` bị xoá).
- **MINOR — `make corpus-d2-perf`** chạy `--user 0:0` và để lại tệp corpus **được theo dõi** thuộc quyền root. Đã sửa:
  recipe chown trả `data/public-corpus/D2` và `runtime/d2` về người gọi; `test_ops_config.py` ghim luôn bước chown.
- **MINOR — `lab/cycle.py::_attack_unchanged`**: các nhánh `None` không tới được từ `run_cycle` và docstring cũ hứa hẹn
  điều không còn đúng. Đã sửa docstring (nói rõ `run_cycle` từ chối trước; các nhánh `None` chỉ bảo vệ lời gọi trực
  tiếp mà `test_ops_config.py` ghim).
- **NIT — `reconcile.giveUp`** đánh dấu mọi attempt là `dropped` *trước* khi biết order có chuyển trạng thái hay không.
  Đã sửa theo đúng hình dạng của `settleAttempt` (chuyển trạng thái trước, không ghi gì nếu order không chuyển). Test
  `a spent gas nonce on an order that is no longer settleable leaves every attempt untouched` (đỏ:
  `UPDATE transaction_attempts` vẫn chạy).
- **NIT — `PoolInvariant.t.sol`**: invariant "fuzzed swaps reach the pool" có thể không bao giờ được khẳng định vì không
  có gì ghim cỡ chiến dịch. Đã sửa: `contracts/foundry.toml` ghim `[invariant] runs = 256 / depth = 500 /
  fail_on_revert = false` (đúng giá trị mặc định của forge, nên việc ghim không đổi run nào), `setUp` giới hạn fuzzer
  vào **ba** mutator bằng `targetSelector`, ngưỡng 100 thành hằng `SWAP_ATTEMPTS_REQUIRED` (binomial(500, 1/3): xác
  suất dưới 100 lần gọi `swap` ≈ 1,4·10⁻¹¹). Chiến dịch chạy lại: 256 run × 500 call, cả sáu invariant xanh (số lần
  gọi từng selector thay đổi theo seed fuzz của forge).
- **NIT — `oracle_runner`**: deadline được neo trong `_broker` còn `solver_seconds` đo từ `t0` (trước khi spawn solver).
  Đã sửa: `deadline = t0 + budget_seconds`, nên ngân sách bị ép buộc và ngân sách được ghi là cùng một đại lượng
  (không có test đỏ riêng; các test deadline sẵn có vẫn xanh).
- **NIT — `Faucet.tsx`**: `shortError(state.message)` áp lên chuỗi đã được `useTx` định dạng. Đã bỏ lần áp thứ hai.

**Tài liệu, spec và bộ bằng chứng**

- **MAJOR — §10.3 ghi "8 passed"** trong khi hai tệp canh báo cáo có 15 test (12 + 3) tại `5232844`, và con số đã sai từ
  trước phạm vi rà soát. Đã thay bằng token `{{GUARD_TESTS}}` do generator đếm từ chính hai tệp test; token tự đổi
  theo tệp test (sau đợt này có thêm `test_evidence_provenance_is_generated_not_typed`, tức 16 = 13 + 3).
- **MAJOR — §10.3 nói "không con số nào là hằng số gõ tay"** trong khi còn ba con số gõ tay không có artifact đã commit.
  Đã viết lại: bảng và token sinh tự động thì không có hằng số gõ tay; văn xuôi thì gõ tay nhưng mỗi con số phải kèm
  nguồn đọc lại được — artifact đã commit, bảng sinh tự động ngay trên đó, hoặc một log trong
  `docs/report/verification/`.
- **MINOR — bảng CRT P-256 ở §4.1.4** chỉ dựng lại được từ `runs/` (bị `.gitignore`). Đã thêm `p256_crt_summary()` vào
  `evidence/extract_evidence.py` — danh sách trường **cho phép**, không phải danh sách chặn; `d = null`; không có
  residue `d mod M` — và bảng trong văn xuôi nay là token `{{P256_CRT_TABLE}}`.
- **MINOR — D5 thiếu `encoding_class`/`canonical` trên từng dòng `matrix[]`** (spec §12 đòi tám trường tối thiểu; hai
  trường đó chỉ nằm trên `fixtures[]`, và `matrix[].library`/`version` là thư viện của adapter chứ không phải năm thư
  viện dưới phép thử sai khác). Đã chọn phương án **ghi lại cách đọc** thay vì phi chuẩn hoá: `spec_field_mapping`
  (chuỗi, theo đúng quy ước của D6) nói rõ hai trường đó mô tả fixture, nằm ở `fixtures[]`, cách nối
  `matrix[].fixture_id → fixtures[].id`, và năm thư viện dưới phép thử là khoá của `library_verdicts` cùng `libraries[]`.
  D5 được tái sinh bằng chính writer đã commit.
- **MINOR — D2 và D3 đổi tên hoặc tách trường spec mà không ghi lại** (`wall_time → wall_time_s`, `memory →
  memory_bytes`; D3 tách `sets[]` / `sets[].signatures[]`). Đã thêm `spec_field_mapping` cho cả hai: D2 chỉ **chèn
  khoá** (không tái sinh — D2 không bao giờ được tái sinh), D3 tái sinh bằng writer đã commit.
  `test_d2_d3_d5_record_their_spec_field_mapping` ghim cả ba tệp.
- **MINOR — D1 là đường ống hai bước** mà không tài liệu nào nói tới, và §7.4 không có dòng D1. Đã thêm mục 6 cho
  `docs/experiments/corpus.md`, dòng D1 cho §7.4 và `test_d1_is_rebuilt_byte_for_byte_by_the_documented_two_step_pipeline`.
- **MINOR — §8.5 trích hai lần đo timing** trên cùng một cây nhưng chỉ có một log. Đã rút còn đúng lần đo có log.
- **MINOR — chi phí dò cache điểm bậc nhỏ P-256 ("1927,3 s")** được khẳng định ở ba tài liệu mà không có log hay artifact
  nào đứng sau. Đã đo lại trong container: 1831,6 s, và bản dò lại khớp từng byte với cache đã commit — ghi ở
  `docs/report/verification/p256-cache-search-2026-12-19.txt`; ba nơi kia (cùng §4.1.4) nay trỏ về log đó.
- **NIT — `evidence/README.md` §5.1** tóm tắt khoảng chuyển tiếp khác với báo cáo. Đã ghi quy ước một lần (hai hàng
  `0 < tỉ lệ < 1` là `N ∈ {68, 72}`; khoảng chuyển tiếp nằm giữa `N = 64` và `N = 76`).
- **NIT — `P521_N_GRID`** chỉ có 7 giá trị trong khi sweep đã commit chạy 11 giá trị. Đã mở rộng hằng số về đúng 11 giá
  trị đã commit, nên `--sweep-n` không `--ns` tái sinh đúng artifact.
- **NIT — `evidence/__pycache__/`** nằm trên đĩa (bị `.gitignore`, không commit). Đã xoá.

**Bổ sung ngoài đợt rà soát.** Ô bằng chứng ở §8.5 từng gõ tay số mục và `git_commit` / `source_runs_git_commit` của
`evidence/index.json` — đúng loại con số lệch mà chính đợt này vừa bắt được ở §10.3. Nay ô đó là hai token
`{{EVIDENCE_COUNTS}}` và `{{EVIDENCE_PROVENANCE}}` sinh từ chính index, ghim bởi
`test_evidence_provenance_is_generated_not_typed`; ba tài liệu còn lại ngoài báo cáo (`security-architecture.md`,
`independent-review.md` §8.7, `requirements-map.md`, `docs/report/README.md`) vẫn ghi tay và được cập nhật mỗi lần
trích xuất lại.

**Chưa kiểm trong đợt này.** Hai agent không đọc dòng-dòng `lab/reporting/*`, `lab/track_e|f|g`, `lab/ops`,
`scripts/ops`, `packages/*` và phần lớn ~2000 dòng test được thêm trong phạm vi; chúng cũng không chạy suite nào.

**Trích xuất lại bộ bằng chứng sau đợt này.** `evidence/extract_evidence.py` chạy lại trên cây `45eb7f4` (container
`ecclab/lab`, `GIT_COMMIT` truyền vào vì worktree không giải được `.git`): 45 → 46 mục, thêm `evidence/track-d/20261219T033549Z/p256_crt_summary.json`
(`kind = p256-crt-summary`) — bản tóm tắt đã biên tập của `runs/track-d/20261219T033549Z/p256_crt.json`, lấy theo danh sách trường cho phép nên
không có residue nào và `d = null`. `source_runs_git_commit` vẫn là `2b6c806…` vì **không run nào được chạy lại**; `scan()` không báo vi phạm và
`lab/tests/test_manifest.py` cùng `lab/tests/test_portfolio.py` xanh trên bộ mới. Bảng CRT ở §4.1.4 của báo cáo nay dựng lại được từ
một bản clone sạch.

### 8.10 Test quét khoá bí mật bị đỏ giả (19/12/2026) — `792ce68`, siết lại ở `dd88b8d`, rút gọn ở `3a86616`
Sau khi áp số liệu của §8.7, bộ fast được chạy lại để xác nhận số lượng test không đổi và **đỏ một test**:
`lab/tests/test_ecdlp.py::test_no_secret_in_published_artifacts_20bit` hỏng ở dòng `assert d > 10**4`. Đây không phải rò
rỉ khoá mà là **test đỏ giả**: khoá bí mật của run Track A lấy từ CSPRNG của OS (EV04) trên bậc toy20 = 583 417, nên
khoảng 1,72 % số lần rút cho khoá ≤ 10 000 và chính ngưỡng kích thước ấy làm test đỏ; phép so khớp chuỗi con thô còn báo
trúng giả khi chữ số của khoá nằm trong một số khác, dấu thời gian hoặc digest (0,13 % với khoá > 10 000). Tổng cộng ≈
1,85 % mỗi lần chạy — đo bằng Monte Carlo trên 12 run thật, xem
`docs/report/verification/secret-scan-coincidence-2026-12-19.txt`.

- **Sửa (`792ce68`):** phép quét chuyển sang **so khớp theo token** (`_published_secret_hits`): chỉ coi là rò rỉ khi một
  dạng của khoá xuất hiện như một giá trị độc lập. Ngưỡng kích thước được thay bằng phép kiểm tra tất định `1 <= d < n`;
  `test_target_writes_truth_only_to_truth_dir` dùng chung phép quét; thêm
  `test_secret_scan_flags_values_but_not_digits_inside_other_numbers` ghim ngữ nghĩa.
- **Siết lại (`dd88b8d`, §8.11):** `_secret_forms` khử trùng lặp và thêm hai dạng `0X…` và hex hoa không tiền tố (tối đa
  năm dạng); token tách thêm trên dấu gạch dưới nên `leaked_key_12345` bị bắt; docstring nói đúng cơ chế dư còn lại.
- **Rút gọn (`3a86616`, §8.12):** hai dạng hex **không tiền tố** bị bỏ, chỉ còn **ba dạng** (thập phân, `0x…`, `0X…`):
  một chuỗi hex không tiền tố toàn chữ số không phân biệt được với một con số thường, còn một chữ cái hex không phân
  biệt được với một định danh, nên cả hai tự làm test đỏ (ví dụ khoá `d = 10` luôn trúng token `A` của `track = "A"`).
  Docstring nói đúng phần dư, và test ghim thêm `_secret_forms(255) == ("255", "0xff", "0XFF")` cùng
  `_published_secret_hits('{"track": "A"}', 10) == []`.
- **Đo lại trên `3a86616`:** xác suất đỏ giả còn ≈ 0,0033 % (thấp hơn ≈ 555× so với cách cũ); 40 vòng lặp liên tiếp của
  hai test ngẫu nhiên không vòng nào đỏ (log tổng hợp trong tệp kiểm chứng); với khoá bị ép `d = 5`, cách quét cũ báo
  trúng giả ở 4 trong năm artifact còn cách mới không báo gì; kiểm tra khoá thật của 12 run cho **0/12** khoá bị phép
  quét hiện hành báo trúng (mục 2 của tệp kiểm chứng). Trong phép đo Monte Carlo, cách quét **cũ** báo trúng 1 khoá thật
  trong 12 run — đúng với tỉ lệ ≈ 0,2901 % không gian khoá mà nó báo đỏ mỗi run (xác suất có ít nhất một lần trúng trong
  12 run ≈ 3,4 %), nên nhãn `(must be 0)` trong script đo là sai và tệp kiểm chứng ghi rõ điều đó.
- **Phần dư:** khoá trùng với một giá trị metadata số của chính artifact (`budget_seconds: 60`, `n_bits: 20`, một chữ
  số) — không phải chữ số nằm trong số lớn; danh sách 24 giá trị của run đầu tiên nằm trong tệp kiểm chứng. Trên một run
  thật, phép liệt kê đầy đủ cho 24 khoá đỏ trên toàn bộ không gian khoá (0,0041 %), trùng khít với 24 token số nguyên
  độc lập của artifact; với năm dạng của `dd88b8d` con số ấy là 42 khoá (0,0072 %), tức 18 khoá chỉ đỏ vì một dạng hex
  không tiền tố.
- **Hệ quả:** `dd88b8d` và `3a86616` không thêm test mới — bộ fast vẫn là 644 test như lần đo trước — nhưng **toàn bộ bộ
  kiểm thử được đo lại** trên cây `3a86616` (§8.7, log `docs/report/verification/final-measurement-2026-12-19.txt`);
  không tệp mã lab, corpus, bằng chứng hay run nào thay đổi.

### 8.11 Đợt rà soát độc lập thứ tư (19/12/2026) — trên `45eb7f4..0753512`

Sau commit `0753512` (bộ bằng chứng đã trích xuất + số liệu của lần đo m5), một agent rà soát **chỉ đọc** chạy lại trên
`git diff 45eb7f4..0753512` (hai commit `792ce68` và `0753512`) và đọc cả log thô của lần đo trên host. Kết quả: 2 MAJOR /
3 MINOR / 4 NIT, không có BLOCKER. Mọi phát hiện đều được kiểm lại trước khi sửa; phần sửa nằm ở `dd88b8d` (mã) và ở
commit tài liệu ngay sau đó.

- **MAJOR — lần chạy lại sau khi tái sinh báo cáo không có log.** `final-measurement-2026-12-19.txt` viết "bộ canh báo cáo …
  và bộ fast … được chạy lại sau đó trên cây cuối cùng" trong khi mốc thời gian cho thấy tệp log ấy được viết **trước** khi
  `report.md` tái sinh, và §10.3 của báo cáo trỏ vào đúng tệp đó. Đã sửa: lần đo m6 ghi cây đo ở cả hai đầu (`m6.log`),
  câu "được chạy lại sau đó" được thay bằng lời chỉ tới `final-tree-guard-2026-12-19.txt`, và lần chạy lại bộ canh + bộ
  fast trên cây đã commit (sau khi `report.md` tái sinh) có log riêng.
- **MAJOR — `requirements-map.md` tự mâu thuẫn.** REQ-04/05/06/08 vẫn ghi số của lần đo trước (backend unit 93, tổng 189,
  DApp 184) trong khi REQ-10 và khối "trạng thái hiện hành" ghi số của lần đo m5 (95 / 191 / 195). Đã sửa cả bốn dòng theo
  số đọc từ log, đồng thời tách rõ "phần live" của `make test-backend` (14 tệp, 96 test) khỏi tổng
  (25 tệp, 191 test) để hai cách gọi không còn lẫn nhau.
- **MINOR — cùng tài liệu nói phiên 19/12 gồm "hai commit" và "năm commit".** Đã bỏ con số đếm ở cả hai chỗ, thay bằng
  danh sách hash.
- **MINOR — kết quả "40 lần chạy lại, 0 lần đỏ" không có log** (dòng đó là hằng số trong script sinh tệp kiểm
  chứng). Đã chạy lại vòng lặp trên cây `dd88b8d`, ghi log từng vòng và tổng hợp bằng script (mục 3 của tệp kiểm chứng).
- **MINOR — cơ chế dư bị mô tả sai.** "Một token độc lập là rò rỉ" không đúng: một giá trị metadata hợp lệ cũng là token
  độc lập. Đã đo danh sách giá trị metadata của run đầu tiên (24 giá trị < n) và viết lại docstring cùng mục 5
  của tệp kiểm chứng.
- **NIT — `_secret_forms` phát trùng dạng với khoá một chữ số** (`('5', '0x5', '5')`), **NIT — token `\w+` không tách trên
  dấu gạch dưới** (`leaked_key_12345` lọt), **NIT — thiếu dạng `0X…`/hex hoa**: cả ba sửa trong `dd88b8d`; test ghim thêm
  ba khẳng định, số test không đổi.
- **NIT — prose 08 nói "các tệp corpus khác giữ nguyên byte"** trong khi `registry.json` cũng đổi, và nửa còn lại của câu
  (D3/D5 tái sinh bằng writer đã commit) không kiểm chứng được từ diff. Đã sửa câu văn và thêm
  `docs/report/verification/corpus-regeneration-2026-12-19.txt` (chạy lại hai writer, trùng byte với tệp đã commit).
- **NIT — `docs/experiments/corpus.md` §5** nói các tài liệu dùng chung "không được sửa trong phiên này" trong khi các
  commit sau đó đã sửa chúng. Đã ghi rõ mệnh đề đó chỉ áp dụng cho phiên tái sinh corpus (`45eb7f4`).
- **Đã kiểm lại và không sửa:** mọi con số của lần đo m5 đều khớp log thô; khối độ dài báo cáo khớp cách đếm đã ghi;
  `report.md` và `portfolio.md` trùng byte với bản dựng mới; bộ bằng chứng tự nhất quán (46 mục, sha256/size khớp đĩa,
  không secret, không đường dẫn tuyệt đối); `p256_crt_summary.json` tái sinh trùng byte từ extractor đã commit và không
  có `d` hay residue nào; số quy tắc trích xuất vẫn là 8; không marker `PENDING` nào bị đóng âm thầm.

### 8.12 Đợt rà soát độc lập thứ năm (19/12/2026) — trên `0753512..c4e7d80`

Sau commit `c4e7d80`, một agent rà soát **chỉ đọc** chạy lại trên `git diff 0753512..c4e7d80` (ba commit `dd88b8d`,
`0494c8c`, `c4e7d80`) và đọc cả log thô của lần đo m6 trên host. Kết quả: 2 MAJOR / 3 MINOR / 1 NIT, không có BLOCKER;
kết luận của bản rà soát là nộp được sau khi sửa hai MAJOR. Mọi phát hiện đều được kiểm lại trước khi sửa; phần sửa nằm
ở `3a86616` (mã) và ở commit tài liệu ngay sau đó, kèm lần đo lại m7 (§8.7).

- **MAJOR — hàng "Vòng lặp đề bài" được trình bày như số của lần đo m6 trong khi nó được đo 5 giờ trước trên cây khác.**
  Bốn run `make cycle` là `evidence/cycles/{D,E,F,G}-20261219T0331{30,32,34,36}Z`, manifest của chúng ghi
  `git_commit = 2b6c806`, và `m6.sh` không có bước `make cycle`; số thì đúng (4/4 `fixed_verified`,
  `attack_unchanged = true`), chỉ có cách ghi là sai. Đã sửa bằng **ghi lại nguồn**, không chạy lại: hàng đó trong cả ba
  bảng (§8.7, §8.5 của báo cáo, bảng bằng chứng của `security-architecture.md`) và trong khối "trạng thái hiện hành" của
  `requirements-map.md` nay nói rõ số của bốn run 03:31 trên `2b6c806`, và danh sách "không chạy lại" có thêm
  `make cycle`.
- **MAJOR — tệp log G nói "không tham chiếu treo" trên cây đã commit trong khi chính cây đo chứa tham chiếu treo.**
  Trong cây `0494c8c`, `docs/report/verification/final-tree-guard-2026-12-19.txt` được trỏ tới 9 lần trong 5 tệp đã
  commit — 8 lần bằng đường dẫn đầy đủ, 1 lần bằng tên tệp trần trong chính tệp này (`git grep` trên chính cây đo; bản
  rà soát đếm 8 lần trong 4 tệp vì bỏ sót một lần trong `prose/08-danh-gia-thong-ke.md`), trong khi tệp ấy chỉ được thêm
  ở `c4e7d80`; guard `test_no_dangling_refs.py` lúc đó không kiểm sự tồn tại của tệp được trỏ tới nên không thể thấy lớp
  lỗi này. Đã sửa: tệp log G nêu đúng con số đó, và từ `3a86616` `test_no_dangling_doc_references` kiểm thêm rằng mọi
  `docs/report/verification/<tệp>` mà một tệp văn bản trỏ tới phải có trên đĩa — đã thử bằng mutation: một tệp tạm trỏ
  tới một log không tồn tại làm đúng test ấy đỏ, xoá tệp tạm thì cả bộ canh xanh lại (log thô của phép thử trên cây đã
  commit ở mục 4 của tệp log ấy).
- **MINOR — "hash của chúng ghi trong `final-tree-guard-2026-12-19.txt`" trong khi tệp log ở `c4e7d80` chỉ chứa một
  trong hai hash ấy** (`0494c8c…` và `dd88b8d`; hash thứ hai là `c4e7d80`, tức chính commit thêm tệp nên không thể nằm
  trong đó). Đã sửa: các đoạn mở đầu liệt kê hash của từng commit, bản dựng lại của tệp log ghi rõ commit G là
  `c4e7d80`, còn hash của commit tài liệu đóng đợt được ghi ở mục 4 của tệp log ấy.
- **MINOR — dạng hex hoa không tiền tố làm khoá `d = 10` đỏ tất định** (token `A` luôn có trong artifact vì
  `track = "A"` và `run_id` bắt đầu bằng `A-`), phần dư được mô tả không bao quát trường hợp đó, và không test nào ghim
  dạng mới. Đã sửa ở `3a86616`: `_secret_forms` chỉ còn ba dạng (thập phân, `0x…`, `0X…`), docstring nói đúng phần dư,
  và test ghim thêm `_secret_forms(255) == ("255", "0xff", "0XFF")` cùng
  `_published_secret_hits('{"track": "A"}', 10) == []`; xác suất đỏ giả đo lại ở §8.10.
- **MINOR — REQ-10 ghi "9 container đang chạy"** trong khi cùng tệp và §8.7 ghi 8 đang chạy + `deployer` one-shot. Đã
  sửa thành "9 container (8 đang chạy + `deployer` one-shot `Exited (0)`)"; lần đo m7 ghi lại danh sách container thô
  nên con số nay có log.
- **NIT — hai dòng văn bị lệch độ dài** (`final-tree-guard-2026-12-19.txt:7` dài hơn hẳn các dòng khác, và
  `independent-review.md:442` ngắt giữa mệnh đề). Đã xuống dòng lại.
- **Đã kiểm lại và không sửa:** mọi con số của lần đo m6 đều khớp log thô; tệp log trùng hợp là bản dựng lại trung thực;
  hai writer corpus D3/D5 tái sinh trùng byte với tệp đã commit; độ dài báo cáo là số đo chứ không phải số nhớ; ba
  marker `PENDING` vẫn mở; phạm vi không đổi; `portfolio.md` và `figures/` không bị đụng tới; không có số nào bị bịa.

### 8.13 Đợt rà soát độc lập thứ sáu (19/12/2026) — trên `c4e7d80..c0bf0b9`

Sau commit `c0bf0b9`, một agent rà soát **chỉ đọc** chạy lại trên `git diff c4e7d80..c0bf0b9` (ba commit `3a86616`,
`68c10a6`, `c0bf0b9`), đọc log thô của lần đo m7 và của lần chạy lại trên `68c10a6`, và tự chạy lại bộ fast trên cây
`c0bf0b9` (cùng số lượng test với các lần đo đã commit). Kết quả: 0 BLOCKER / 0 MAJOR / 2 MINOR / 6 NIT; kết luận của
bản rà soát là nộp được. Mọi phát hiện đều được kiểm lại trước khi sửa; phần sửa nằm ở `0894981` (mã) và ở commit tài
liệu ngay sau đó, kèm lần chạy lại bộ canh + bộ fast trên cây đã commit (mục 5 của
`docs/report/verification/final-tree-guard-2026-12-19.txt`).

- **MINOR — hàng D9 của bảng §7 vẫn ghi cây `dd88b8d` là cây của số hiện hành** trong khi §8.7 (mà chính hàng ấy trỏ
  tới) ghi `3a86616`. Số của hai lần đo giống nhau, chỉ có cách ghi là sai. Đã sửa thành `3a86616` (lần đo m7), kèm ghi
  chú cùng số với lần đo m6 trên `dd88b8d`.
- **MINOR — commit message của `3a86616` ghi đợt rà soát thứ năm có 2 NIT trong khi bản rà soát ấy chỉ có 1** (NIT duy
  nhất là hai dòng văn lệch độ dài). Lịch sử git không sửa lại được — commit ấy đã được đo và log của nó ghi hash cây
  `3a86616` — nên `68c10a6` và §8.12 ghi lại đúng con số, và mục này nhắc thêm để người đọc lịch sử thấy ngay.
- **NIT — câu "Ngoại lệ duy nhất" ở §8.5 không đúng tuyệt đối**: hàng "Bộ bằng chứng" cũng không phải lần đo nào (nó
  sinh từ `evidence/index.json` và tự ghi `git_commit`/`extracted_at`). Đã sửa câu ấy thành hai hàng.
- **NIT — con số 9 lần tham chiếu treo đếm cả một lần bằng tên tệp trần** trong khi câu trích đường dẫn đầy đủ; đã ghi
  rõ 8 + 1 ở tệp log canh và ở §8.12. Hệ quả của nó là một lỗ hổng thật: guard chỉ bắt dạng đường dẫn đầy đủ, nên dạng
  tên trần vẫn lọt. Đã sửa ở `0894981`: mọi tên tệp dạng `<tên>-YYYY-MM-DD.(txt|log|json|md)` mà một tệp văn bản nhắc
  tới phải tồn tại đâu đó trong cây (dạng glob `*-2026-12-19.txt` không phải tham chiếu), kèm ba ghim trong chính test
  `test_no_dangling_doc_references`.
- **NIT — các điểm mù của phép kiểm tồn tại chưa được ghi lại**: bốn tiền tố miễn trừ, các thư mục sinh/vendored trong
  `SKIP_DIRS`, tệp trên 2 MB, tệp không giải mã được UTF-8. Đã ghi trong docstring của `_tracked_text_files()`; danh
  sách đầy đủ sau lần sửa của đợt thứ bảy (kể cả `pnpm-lock.yaml`, các thư mục cắt theo đường dẫn và các dạng tên mà
  regex cố ý không bắt) nằm ở §8.14.
- **NIT — `final-measurement-2026-12-19.txt` nói "trích nguyên văn" trong khi khối 6 và 7 đã được gộp và gắn nhãn lại**;
  mọi con số vẫn có trong log thô. Đã sửa câu dẫn; không dòng nào trong các khối trích thay đổi.
- **NIT — hai bước 17 và 18 được mô tả là chạy "ngay sau bước 16"** trong khi `m7.sh` kết thúc lúc 09:36:22 và hai bước
  ấy chạy riêng lúc 09:38:28 và 09:43:50 (mỗi log tự ghi hash cây và trạng thái sạch ở cả hai đầu). Đã sửa câu dẫn.
- **NIT — `mutation-check-2026-12-19.txt` không được tệp nào trong cây trỏ tới**; đã thêm mô tả thư mục `verification/`
  vào `docs/report/README.md`.
- **Đã kiểm lại và không sửa:** hai MAJOR của đợt thứ năm vẫn đóng (hàng `make cycle` ghi đúng nguồn 03:31 trên
  `2b6c806` ở cả bốn nơi; tệp log canh nêu đúng con số tham chiếu treo); 42 → 24 khoá đỏ phân rã đúng từng khoá; mọi con
  số trong tài liệu truy được tới log thô hoặc artifact đã commit; độ dài báo cáo đo lại khớp; ba marker `PENDING` vẫn
  mở; phạm vi không đổi; `portfolio.md` và `figures/` không bị đụng tới; số quy tắc của extractor vẫn là 8; ánh xạ log
  D7 không đổi.

### 8.14 Đợt rà soát độc lập thứ bảy (19/12/2026) — trên `c0bf0b9..c4700ee`

Sau commit `c4700ee`, hai agent rà soát **chỉ đọc** chạy độc lập: 7-A trên `git diff c0bf0b9..c4700ee` (bốn commit
`0894981`, `725e2b1`, `617f636`, `c4700ee`) và 7-B trên toàn bộ cây mã lẫn tài liệu. Kết quả: 7-A **0 BLOCKER / 0 MAJOR
/ 5 MINOR / 4 NIT**, 7-B **0 BLOCKER / 0 MAJOR / 5 MINOR / 8 NIT**; cả hai đều kết luận là nộp được (7-B kèm điều kiện
sửa năm MINOR, và năm MINOR ấy đã được sửa ở đợt này), và mọi phát hiện đều được kiểm lại trước khi sửa. 7-A chạy bộ
fast đúng một lần trong chính repo (chỉ đọc, `git status` sạch trước và sau); 7-B không chạy pytest trong repo mà chỉ
chạy trong bản sao riêng (tái sinh báo cáo, bộ canh báo cáo, ba tệp test và một phép thử điểm mù). Log của cả hai lần
chạy ấy **không** được commit, nên mục này không trích số đo nào từ chúng; bằng chứng đo của đợt này nằm ở mục 6 của
`docs/report/verification/final-tree-guard-2026-12-19.txt`.

- **MINOR (7-A1, 7-B4) — commit message của `c4700ee` nêu một test không tồn tại.** Nó ghi các ghim nằm trong
  `test_dated_artifact_regex_is_pinned`, trong khi test thật là `test_no_dangling_doc_references`. Lịch sử git không sửa
  lại được — commit ấy đã tồn tại và đã được đo — nên §8.13 nay nêu đúng tên test, còn lỗi ấy được ghi lại ở đây.

- **MINOR (7-A2, 7-B3) — “bộ canh + bộ fast được chạy lại trên cây đã commit cuối cùng” không còn trỏ tới HEAD, và lần
  chạy mà `c4700ee` nhắc tới không có log.** Đã chạy lại bộ canh và bộ fast trên chính cây `c4700ee` (cây sạch ở cả hai
  đầu) và ghi ở mục 6 của tệp log canh, cùng với lần chạy trên `617f636` vốn chưa được ghi; bảy câu trong tài liệu (năm
  tệp nguồn và bản `report.md` sinh lại) nay nêu thẳng cây `c4700ee` và mục 6 thay vì cụm “cây đã commit cuối cùng”.

- **MINOR (7-A3, 7-B NIT-5) — `SKIP_DIRS` che 63 tệp đã track** (31 tệp nguồn DApp viết tay dưới `apps/dapp/src/lib/`,
  27 tệp corpus `data/public-corpus/`, 1 tệp `docs/experiments/data/`, 2 tệp `contracts/lib/`, 1 tệp `scripts/lib`, 1
  tệp `runs/.gitkeep`) và khiến `_existing_names()` báo một tệp có thật là “không tồn tại”. Đã sửa: hai lần duyệt dùng
  **cùng một bộ lọc**, cắt theo đường dẫn (`contracts/lib/`, `runs/`) chứ không theo tên thư mục, nên `data/`,
  `apps/dapp/src/lib/`, `scripts/lib` và `docs/experiments/data` được đọc lại; ba tệp dưới `contracts/lib/` và `runs/`
  vẫn bị cắt có chủ đích, nên câu “quét mọi tệp văn bản trong repo” ở mục 5.3 của tệp log canh chỉ đúng từ lần sửa này
  trở đi — danh sách điểm mù ở dưới mới là chính xác.

- **MINOR (7-A4) — các ghim chỉ bảo vệ regex, không bảo vệ đường thực thi.** Thay thân `_missing_dated_artifacts()` bằng
  `return []` thì cả bộ canh vẫn xanh. Đã thêm ghim cho chính đường thực thi (đầu vào tổng hợp, không đọc đĩa), cho dạng
  tên có lookahead `.bak`, cho lời gọi không tham số (monkeypatch cả hai lần duyệt) và một ghim nối một tên có thật với
  `_existing_names()`; hai phép thử mutation (tắt hẳn quy tắc, bỏ lookahead) đều đỏ — ghi ở mục 6 của tệp log canh.

- **MINOR (7-A5) — không test nào giữ `portfolio.md` trùng byte với bản dựng mới**, dù mục 3 và mục 5.3 của tệp log canh
  viết vậy. Đã thêm `build_document()` (chỉ dựng văn bản, không sinh lại hình) vào `lab/reporting/portfolio.py` và một
  assert trong `test_build_report_sections_no_secret_and_committed_portfolio_is_current`; hai câu ở mục 3 và 5.3 của tệp
  log canh mô tả trạng thái **trước** lần sửa này, còn từ commit này trở đi câu ấy mới đúng.

- **MINOR (7-B1) — câu “mỗi dossier `real_build` trỏ tới stdout thô trong `evidence/cve/<cve>/`” sai với
  `CVE-2024-13176`.** Dossier ấy (`status = blocked`) trỏ tới `data/public-corpus/D6/openssl-cve-2024-13176-timing.json`
  — bản ghi phép đo mức phát hiện, không phải stdout thô. Đã sửa §7.2 thành “ba trong bốn dossier” kèm ngoại lệ.

- **MINOR (7-B2) — bảng hồ sơ lattice là markdown gõ tay** trong khi câu dẫn nói nó lấy từ artifact. Đã thêm token
  `LATTICE_PROFILE_TABLE` vào `lab/reporting/thesis.py` (hàm `_lattice_profile_table`, đọc
  `evidence/track-e/20261219T034702Z/lattice_profile.json`) và bỏ bảng gõ tay; bảng sinh ra trùng từng byte với bảng cũ
  (11 cột, 9 dòng), và 7-B đã đối chiếu lại từng ô của bảng cũ với artifact (khớp hết).

- **MINOR (7-B5) — §2.3 nói “bốn nhóm nhãn” rồi liệt kê ba** (5 toy + 3 chuẩn + 4 teaching = 12 đường cong). Đã sửa
  thành “ba nhóm nhãn”.

- **NIT (7-B1) — X25519 “24 test item”.** Tệp có 24 hàm `def test_` nhưng pytest collect **25** item
  (`test_rfc7748_section_5_2_vectors` tham số hoá theo `RFC_5_2`; đã chạy `25 tests collected`). Đã ghi “24 hàm test, 25
  item khi collect” ở `docs/experiments/x25519.md` và §3.7.

- **NIT (7-B2) — số từ trong đầu đề `report.md` không nhóm nghìn.** Token `REPORT_WORDS` nay in dạng nhóm nghìn
  (`_group_int`) và bộ đếm lặp tới điểm bất động, vì số nhóm là hai token nên tổng số từ tự tăng một;
  `test_reported_word_count_is_the_real_word_count` đọc được cả hai dạng.

- **NIT (7-B3) — bảng `W_eff` trỏ tới `runs/`** trong khi §1.7 nói mọi con số đọc được từ `evidence/`. Đã đổi thành
  `evidence/` và `data/public-corpus/`.

- **NIT (7-B4) — “bậc chính 65268”.** `65268 = 2²·3²·7²·37` là **bậc nhóm** của đường cong `b' = 1`, không phải bậc
  nguyên tố, và điểm `(61610, 45872)` có bậc 3 (7-B tự đếm lại `#E(b=1)` và bậc của điểm). Đã sửa §6.3.

- **NIT (7-B6) — “con số cũ không còn xuất hiện trong repo”.** `1927,3 s` vẫn còn ở chính tệp log ấy và ở §8.9, nơi nó
  được ghi lại như phát hiện. Đã sửa thành “không còn được khẳng định ở đâu”.

- **NIT (7-B7) — “bảng sweep” mơ hồ.** Đã ghi rõ “lưới E05 (mục 4.2.3, `evidence/track-e/20261219T033612Z/sweep.json`)”,
  vì sweep N mới nhất cho kết quả ngược ở `N = 40`.

- **NIT (7-B8) — `tier = class_synthetic` thiếu đường dẫn.** Khoá này nằm ở `attempt.tier` (cùng giá trị ở
  `evidence.kind`). Đã sửa §7.8.

**Điểm mù của `test_no_dangling_refs.py` sau lần sửa này.** Những gì guard **không** đọc: bốn tiền tố miễn trừ
(`docs/superpowers/`, `.superpowers/`, `lab/tests/`, `services/backend/test/`), mọi đường dẫn chứa `pnpm-lock`, các thư
mục trong `NON_REPO_DIRS` và `GENERATED_DIRS` (`.git`, `node_modules`, `runtime`, `.venv`, `__pycache__`, `out`,
`cache`, `dist`, `build`, `broadcast`, `.pytest_cache`, `.ruff_cache`), hai đường dẫn sinh `contracts/lib/` và `runs/`,
tệp trên 2 MB và tệp không giải mã được UTF-8. Guard đọc **tệp trên đĩa**, không phải `git ls-files`: tệp chưa track
cũng được quét và được tính là “tồn tại”. Dạng tên có ngày mà regex **cố ý không bắt**: ngày trần (`2026-12-19.txt`),
gạch dưới thay cho gạch ngang trước ngày (`run_2026-12-19.txt`), năm không bắt đầu bằng `20` (`zz-1999-12-19.txt`),
tháng hoặc ngày chỉ một chữ số (`zz-2026-1-9.txt`), ngày không đứng ngay trước phần mở rộng
(`2026-12-19-final-tree-guard.txt`), glob không có ký tự tên trước ngày (`*-2026-12-19.txt`), phần mở rộng khác hoặc bị
nối thêm (`.csv`, `.jsonl`, `.png`, `.yaml`, `.gz`, `.bak`, `.txtx`, `.txt-1`) và phần mở rộng viết hoa (`.TXT`); ngược
lại regex **bắt** cả ngày không hợp lệ (tháng 13, ngày 45), đường dẫn URL kết thúc bằng một tên như vậy, và tên bị theo
sau bởi một chữ cái sau dấu phân cách. Thông báo lỗi nay ghi kèm số dòng.

- **Đã kiểm lại và không sửa:** số quy tắc của extractor vẫn là 8; ánh xạ log D7 không đổi; ba marker `PENDING` vẫn mở;
  `docs/report/portfolio.md` và `docs/report/figures/` không bị đụng tới; không con số nào bị bịa: mọi con số trong mục
  này hoặc đọc được từ artifact và tệp test đã commit, hoặc là số lượng phát hiện của chính hai bản rà soát (hai báo cáo
  ấy không commit; mục này chỉ tóm tắt).

### 8.15 Đợt rà soát độc lập thứ tám (19/12/2026) — trên `c4700ee..3313ad0`

Sau commit `3313ad0` (commit chỉ thêm mục 6 vào tệp log canh), hai agent rà soát **chỉ đọc** chạy độc lập: 8-A trên `git
diff c4700ee..3313ad0` (hai commit `de9473e` và `3313ad0`) và 8-B trên toàn bộ cây mã lẫn tài liệu, đối chiếu với hai
tệp `.docx` của đề bài do chính 8-B trích xuất. Kết quả: 8-A **0 BLOCKER / 1 MAJOR / 2 MINOR / 3 NIT**, 8-B **0 BLOCKER
/ 0 MAJOR / 5 MINOR / 3 NIT**. Kết luận: 8-A cho rằng phần đóng đợt bảy đúng về bản chất nhưng còn một lỗ hổng thật đúng
loại lỗi mà nó sinh ra để đóng; 8-B cho rằng nộp được kèm năm MINOR. Cả hai chạy trong bản sao riêng và đều chạy bộ canh
báo cáo lẫn bộ fast trong bản sao ấy; log của chúng **không** được commit, nên mục này không trích số đo nào từ chúng —
bằng chứng đo của đợt này nằm ở mục 7 của `docs/report/verification/final-tree-guard-2026-12-19.txt`. Mọi phát hiện đều
được kiểm lại trên cây trước khi sửa.

- **MAJOR (8-A1) — lỗ hổng lớp E7 chỉ được đóng một nửa.** Ba mutation một dòng (thêm `or True` vào điều kiện bỏ qua của
  `_tracked_text_files()`, thay thân `_missing_verification_refs()` bằng `return []`, thêm `"docs/report/"` vào
  `EXEMPT_PREFIXES`) làm chết cả ba quy tắc trong khi bộ canh vẫn xanh, vì ghim dây nối chỉ monkeypatch chính lần duyệt
  nên không chứng minh được lần duyệt thật còn sinh ra tệp. Đã sửa: ghim chính lần duyệt thật (`len(read) > 400`, năm
  tệp bắt buộc có mặt, và không đường dẫn nào bị cắt được lọt vào); `_missing_verification_refs()` và `_hits()` nhận
  tham số `files` và được ghim trên đầu vào tổng hợp; `_hits(OLD_PROFILE, …)` được ghim ở test thứ hai; ghim dây nối nay
  phủ cả ba quy tắc. Bảy phép thử của đợt này (một tệp thử nghiệm chưa track và sáu mutation một dòng) đều đỏ — ghi ở
  mục 7 của tệp log canh, trong đó tên của tệp thử nghiệm và của ghim tổng hợp được che phần ngày bằng `XX`.

- **MINOR (8-A2) — docstring của guard nói ngược với mã.** Nó nói hai lần duyệt chạy trên cùng một phần cây với “một bộ
  lọc, không phải hai”, trong khi lần duyệt READ còn bỏ bốn tiền tố miễn trừ, đường dẫn chứa `pnpm-lock`, tệp trên 2 MB
  và tệp không giải mã được UTF-8 (142 tệp tồn tại nhưng không bao giờ được đọc). Mã thì đúng — một tên nằm trên đĩa thì
  có tồn tại — nên chỉ sửa docstring: nay nó nói hai lần duyệt chạy trên cùng phần cây **đã cắt** (`_pruned` là bộ lọc
  chung) và liệt kê bốn điểm khác biệt có chủ đích.

- **MINOR (8-A3) — `_lattice_profile_table` kiểm tra có khoá nhưng không kiểm `null`.** Một dòng có `"seconds": null`
  lọt qua cổng hợp lệ rồi ném `TypeError` ra khỏi `build_thesis()` thay vì rơi về thông báo “chưa có …”. Đã sửa: cổng
  hợp lệ nay đòi mọi cột số là số hoặc `null`, và mọi ô đi qua `_fixed_or_dash` / `_cell` nên `null` hiện `—`; bảng sinh
  ra vẫn trùng từng byte với bảng cũ (11 cột, 9 dòng).

- **NIT (8-A5) — `build_document()` không phát hiện được một hình lẽ ra phải biến mất.** Nó đọc đúng các PNG đang nằm
  trong `docs/report/figures/`, còn `write_report()` gọi `write_charts()` trước khi ghi; nếu một artifact đầu vào biến
  mất thì hình sinh ra khác đi trong khi test vẫn so với các PNG đã commit. Đây là giới hạn của bảo đảm trùng byte (hình
  đã commit), không phải lỗi; ghi lại, không sửa.

- **NIT (8-A6) — `write_report()` và assert đọc `portfolio.md` thiếu `encoding="utf-8"`.** Đã sửa cả hai chỗ. Trên stack
  hỗ trợ thì không chạy tới được (CPython 3.12 bật UTF-8 mode dưới `LC_ALL=C`), nhưng nay mọi lần đọc/ghi trong phần mã
  đã đổi đều tường minh.

- **MINOR (8-B1, trùng 8-A4) — che `XX` ở mục 6.5 của tệp log canh chưa trọn.** Mục 6.5 nói phần ngày tháng của hai tên
  ấy được che bằng `XX`, nhưng dòng 502 còn sót dạng rút gọn mà pytest in ra (đuôi ngày bị cắt, ghi thành
  `...XX-XX-XX.txt` trong mục này). Dạng ấy không khớp `DATED_ARTIFACT` nên cây vẫn xanh, nhưng câu của mục 6.5 mạnh hơn
  thực tế. Mục 6 không sửa lại (mục đã đo, không bao giờ sửa); từ mục 7 trở đi tệp log canh che **cả** tên đầy đủ lẫn
  đuôi ngày bị cắt.

- **MINOR (8-B2) — bảy câu “cây đóng đợt này” lại cũ ở HEAD, và `3313ad0` chưa có lần chạy nào được commit.** Đã sửa:
  bảy câu (năm tệp nguồn và bản `report.md` sinh lại) nay nêu thẳng `617f636`, `c4700ee`, `de9473e`, `3313ad0` và cây
  đóng đợt tám, kèm mục 6 và mục 7 của tệp log canh; lần chạy trên `3313ad0` và lần chạy trên cây đóng đợt tám được ghi
  ở mục 7.

- **MINOR (8-B3) — con trỏ `runs/` còn sót ở §4.3.5.** Câu nguồn của bảng đối chứng P-256 nói artifact nằm trong
  `runs/`, trong khi §1.7 nói mọi con số đọc được mà không cần `runs/`. Đã sửa: câu ấy nay nêu
  `evidence/track-f/20261219T034715Z/` (bản biên tập đi kèm repo) và `runs/track-f/20261219T034715Z/` (bản gốc trên host
  đo), giống hệt câu cùng kiểu ở §4.3.3.

- **MINOR (8-B4) — §8.14 trích sai mục và nói quá.** Câu ở §8.14 nói cụm “quét mọi tệp văn bản trong repo” nằm ở mục 5.3
  của tệp log canh và “chỉ đúng từ lần sửa này trở đi”; thực ra cụm ấy còn nằm ở mục 3 của cùng tệp, và câu ấy chưa bao
  giờ đúng hoàn toàn — guard vẫn không đọc bốn tiền tố miễn trừ, đường dẫn chứa `pnpm-lock`, hai đường dẫn sinh
  `contracts/lib/` và `runs/`, tệp trên 2 MB và tệp không giải mã được UTF-8. §8.14 không sửa lại (mục đã đóng); đính
  chính nằm ở đây, còn danh sách điểm mù ở cuối §8.14 vẫn là bản chính xác.

- **MINOR (8-B5) — báo cáo chưa có mục tài liệu tham khảo, chín nguồn của đề bài chưa được nhắc tới.** Đã thêm `### 10.7
  Tài liệu tham khảo`: 19 nguồn của mục 19 bản Revised, kèm URL mà chính đề bài ghi, cột “dùng ở đâu trong báo cáo này”
  được đối chiếu lại từng dòng với `report.md` đã tái sinh, và đoạn ghi ngày truy xuất. Nguồn chưa dùng vẫn nằm trong
  bảng và được ghi rõ là không dùng. Ngoài ra CVE-2024-1544 (nguồn [13], được đề bài nhắc ở cả mục 19 lẫn thân đề bài)
  nay được nhắc ở §4.2.1 như con đường thứ hai dẫn tới `k` thiên lệch, kèm câu nói rõ đồ án không dựng, không đo và
  không tái hiện nó.

- **NIT (8-B1) — §8.14 chỉ gắn nhãn tám NIT của 7-B.** Bốn NIT của 7-A (số 6–9) đã được xử lý nhưng không gắn nhãn: NIT
  6 (`pnpm-lock` thiếu trong danh sách điểm mù) → đoạn điểm mù của §8.14; NIT 7 (bảy câu cũ) → mục MINOR (7-A2, 7-B3);
  NIT 8 (dạng regex chưa được mô tả, thông báo lỗi chưa kèm số dòng) → đoạn điểm mù và câu “Thông báo lỗi nay ghi kèm số
  dòng”; NIT 9 (guard duyệt đĩa, không phải `git ls-files`) → câu “Guard đọc tệp trên đĩa”.

- **NIT (8-B2) — bốn tài liệu dùng ba cách đếm khác nhau cho cùng ba phép thử.** Cách đọc đúng: phép thử 1 là một tệp
  tạm chưa track (không phải mutation của guard), phép thử 2 và 3 mới là hai mutation, nên tiêu đề “Ba phép thử
  mutation” của mục 6.5 lệch một đơn vị so với chính thân mục ấy. Mục 6 không sửa lại; từ mục 7 trở đi số phép thử được
  ghi kèm loại của từng phép thử.

- **NIT (8-B3) — chưa có tài liệu nào ánh xạ mục 13 “Security Testing and Evaluation” của bản Revised.** Đã thêm bảng
  đối chiếu sáu chiều (Cryptanalytic complexity, Exploit effort, System impact, Mitigation, Operational correctness,
  Negative controls) vào `docs/spec/checklist.md` dưới “## Ghi chú”, mỗi chiều kèm nơi hiện thực và tệp test kiểm nó.

- **Đối chiếu lại bảy hồ sơ CVE (19/12/2026).** Mục 19 của bản Revised yêu cầu ghi ngày truy xuất cùng phiên bản
  affected/fixed chính xác. Đã truy xuất bảy bản ghi NVD (API 2.0), đối chiếu với `data/public-corpus/D7/*.json` và ghi
  ở `docs/report/verification/cve-reference-check-2026-12-19.txt`: sáu hồ sơ khớp ranh giới phiên bản, kể cả bảy khoảng
  của CVE-2024-13176; CVE-2019-9155 còn bất đồng — NVD chỉ nêu `≤ 4.2.0` mà không nêu bản vá, OSV `GHSA-77jf-fjjf-xcww`
  ghi `fixed 4.3.0`, npm có 4.2.1 và 4.2.2 trước 4.3.0 — nên corpus **giữ nguyên** `fixed = 4.2.1` và báo cáo ghi cả hai
  cách đọc; CVE-2026-33895 có cận dưới `0.7.4` không có trong bản ghi NVD. Bốn hồ sơ dùng `CWE-20` trong khi NVD gán CWE
  khác — khác phân loại, không khác phiên bản. Việc đối chiếu do chính tác giả làm trong đợt này, **không** phải một bên
  thứ ba độc lập, và không dựng lại bản nào.

- **Commit message của `de9473e` nói “three files” trong khi năm tệp lab thay đổi.** Lịch sử git không sửa lại được;
  đính chính ở đây: `de9473e` đổi `lab/tests/test_no_dangling_refs.py`, `lab/reporting/portfolio.py`,
  `lab/tests/test_portfolio.py`, `lab/reporting/thesis.py` và `lab/tests/test_thesis.py`.

- **Độ dài báo cáo sau khi tái sinh.** `report.md` dài 38 777 từ (đầu đề 117 + thân chính chương 1–9: 34 909 + phụ lục
  chương 10: 3 751), 335 dòng bảng và 9 hình; ở định dạng dày đặc ≈ 60 trang — đúng cận trên của dải 40–60 trang của đề
  bài — và ở định dạng luận văn ≈ 118 trang. Số đo được cập nhật ở `docs/report/README.md` và
  `docs/experiments/acceptance.md`.

- **Đã kiểm lại và không đổi:** bộ canh vẫn 44 test (không thêm hàm test nào; `test_no_dangling_refs.py` vẫn có đúng ba
  `def test_`); bộ fast vẫn 644 passed / 1 skipped / 5 deselected; số quy tắc của extractor vẫn là 8;
  `docs/report/portfolio.md` và `docs/report/figures/` không bị đụng tới; `evidence/` và `data/` không đổi; ba marker
  `PENDING` vẫn mở; bảng lattice sinh ra vẫn trùng từng byte với bảng cũ.

- **Những gì đợt này không sửa hoặc không kiểm được.** Mục 6 của tệp log canh giữ nguyên, kể cả đoạn che `XX` chưa trọn;
  `runs/` bị `.gitignore` nên bản gốc đứng sau bảng đối chứng P-256 không kiểm lại được (chỉ bản `evidence/` được đối
  chiếu); bảy phản hồi thô của NVD không commit (nằm ngoài repo, tệp log ghi sha256 của từng phản hồi); hai bản rà soát
  8-A và 8-B chạy trong bản sao riêng và log của chúng không commit; CI `compose-smoke` vẫn chưa bao giờ chạy trên
  runner GitHub thật; phép đo Track F x86_64 ghim lõi vẫn không làm được trên host aarch64.


### 8.16 Đợt rà soát độc lập thứ chín (19/12/2026) — trên `be2f052` và các sửa đổi của đợt chín

Sau commit `be2f052` (commit chỉ thêm mục 7 vào tệp log canh), hai agent rà soát **chỉ đọc** chạy độc lập: 9-A trên
phần đóng đợt tám (`03afaeb` cộng `be2f052`) và trên chính tệp guard, 9-B trên `git diff c4700ee..be2f052` cộng một
lượt quét toàn cây đối chiếu với hai tệp `.docx` của đề bài do chính 9-B trích xuất. Kết quả: 9-A **0 BLOCKER / 1
MAJOR / 4 MINOR / 5 NIT**, 9-B **0 BLOCKER / 2 MAJOR / 3 MINOR / 1 NIT**. Kết luận: 9-A cho rằng lỗ hổng lớp E7 mà đợt
tám tuyên bố đã đóng vẫn còn mở; 9-B cho rằng nộp được sau khi sửa hai MAJOR nằm trong chính các artifact bằng chứng
của đợt tám. Cả hai chạy trong bản sao riêng và log của chúng **không** được commit, nên mục này không trích số đo nào
từ chúng — bằng chứng đo của đợt này (bộ canh báo cáo, bộ fast, bộ slow, hai test on-chain, `make test-ts-c`, bộ canh
thử đột biến và ba phép thử §10.7) nằm ở mục 8 của `docs/report/verification/final-tree-guard-2026-12-19.txt`, đo trên
chính cây đóng đợt chín. Mọi phát hiện đều được kiểm lại trên cây trước khi sửa.

- **Đính chính §8.15.** Ba câu ở §8.15 nay không còn đúng, và §8.15 không bao giờ được sửa lại: “bảy phản hồi thô của
  NVD không commit (nằm ngoài repo, tệp log ghi sha256 của từng phản hồi)” — nay bảy phản hồi ấy đã nằm trong repo ở
  `docs/report/verification/nvd-2026-12-19/` và tệp log ghi cả hash thô lẫn hash chuẩn hoá; “bộ canh vẫn 44 test” —
  nay bộ canh báo cáo có 46 test; “bộ fast vẫn 644 passed / 1 skipped / 5 deselected” — nay bộ fast có thêm bốn test.

- **MAJOR (9-A M-1) — lỗ hổng lớp E7 vẫn mở.** 9-A đo được 17 trong 31 mutation một dòng làm chết ít nhất một quy tắc
  trong khi bộ canh 44 test vẫn xanh (số này là của bản rà soát 9-A, không commit): ghim của đợt tám là một ngưỡng
  kích thước (`len(read) > 400`) và các ghim tổng hợp chỉ dùng một tệp với vi phạm ở dòng 1, nên miễn trừ cả một cây
  con lớn vẫn lọt qua. Đã sửa: (a) ghim **giá trị** của năm bộ lọc (`EXEMPT_PREFIXES`, `NON_REPO_DIRS`,
  `GENERATED_DIRS`, `GENERATED_PATHS`, `SKIP_DIRS`); (b) ghim **độ phủ** của lần duyệt đọc bằng đường dẫn —
  `REQUIRED_READ_PATHS` (11 tệp, mỗi cây con một tệp) cộng một khẳng định rằng cả tám thư mục cấp một (`apps`, `data`,
  `docs`, `evidence`, `lab`, `packages`, `scripts`, `services`) đều có tệp được đọc; (c) mọi quy tắc được ghim trên
  đầu vào tổng hợp **hai tệp** với vi phạm ở **dòng 5**, một tệp nằm dưới `docs/`; (d) ghim riêng cho hai họ tên
  (`final-*` của quy tắc verification, `.log` của quy tắc tên dạng ngày) và cho trường hợp một tệp chỉ tồn tại dưới
  `runs/`; (e) bộ canh thử đột biến `scripts/tests/guard_mutation_harness.py` (34 mutation, 36 lần chạy đối chứng;
  chạy bằng `python3 scripts/tests/guard_mutation_harness.py` trên cây sạch) đo lại chính cây đóng đợt chín.

- **MAJOR (9-B MAJOR-1) — tệp log đối chiếu CVE hứa tái lập từng byte mà chính hash nó ghi lại phủ định.** 9-B tải
  lại cả bảy bản ghi NVD và thấy 7/7 hash không tái lập được, vì phản hồi của API 2.0 chứa trường `timestamp` đổi theo
  từng request. Đã sửa: commit bảy phản hồi thô vào `docs/report/verification/nvd-2026-12-19/`, đưa bộ sinh log vào
  repo (`scripts/docs/gen_cve_reference_log.py`), và mỗi khối CVE nay ghi **hai** hash — của phản hồi thô và của phản
  hồi sau khi bỏ `timestamp` (chuẩn hoá bằng `json.dumps(..., sort_keys=True, separators=(',', ':'))`, ổn định qua các
  lần tải lại).

- **MAJOR (9-B MAJOR-2) — hồ sơ D7 `CVE-2019-9155` nói sai về OSV và chứa một suy luận chưa khai báo.** Đã sửa: thêm
  kênh `provenance.inference` vào `packages/schemas/cve/cve-dossier.schema.json`, `lab/cve/dossier.py` và
  `lab/cve/catalog.py`; thêm URL cố vấn OSV vào `provenance.sources`; sửa câu `attempt.reason` và `evidence.notes`
  (OSV ghi khoảng `introduced 0 → fixed 4.3.0`, nên theo OSV bản bị ảnh hưởng cuối cùng là 4.2.2); `fixed = 4.2.1`
  được giữ nguyên nhưng nay khai báo là suy luận của người viết. Test mới
  `test_inferred_values_are_declared_instead_of_read_as_sourced` giữ ràng buộc ấy.

- **MINOR (9-A m-1) — `be2f052` không có lần chạy nào được commit, trong khi `prose/10` nói lần chạy cuối của phiên
  nằm trong tệp log canh.** Đã sửa: mục 8 của tệp log canh ghi lần chạy trên `be2f052` và lần chạy trên cây đóng đợt
  chín; câu ở `docs/report/prose/10-phu-luc.md` nay nêu mục 8 và nói rõ cây đo là commit ngay trước commit chỉ thêm
  mục 8.

- **MINOR (9-A m-2) — cổng kiểm bảng lattice không được test nào ghim và không kiểm `recovered`, `curve`, `model`.**
  Đã sửa: `_lattice_verdict()` chỉ nhận `bool` (ném `TypeError` cho mọi kiểu khác, kể cả `None`), `_row_ok()` kiểm
  kiểu của `curve`, `model` và của mọi cột số, còn `null` hiện `—`; test mới
  `test_lattice_verdict_is_type_checked_and_null_renders_a_dash` ghim cả bốn hàm của bảng ấy. Bảng sinh ra vẫn trùng
  từng byte với bảng cũ.

- **MINOR (9-A m-3, trùng 9-B MINOR-3) — tệp log đối chiếu CVE ghi thiếu CWE của CVE-2015-7940.** Đã sửa: bộ sinh log
  đọc **mọi** giá trị weakness mà NVD gán (`CWE-200, CWE-310`), bảng CWE suy ra từ chính dữ liệu, và tệp log được sinh
  lại (185 dòng, không dòng nào quá 120 cột).

- **MINOR (9-A m-4) — `docs/spec/checklist.md` §13 trỏ tới `runtime/image-pins.env`, một tệp bị gitignore mà test
  được nêu ngay bên cạnh không kiểm.** Đã sửa: ô tương ứng nay nói tệp ghim do host sinh ra và bị gitignore;
  `lab/tests/test_ops_config.py` có thêm
  `test_image_pin_contract_is_in_the_makefile_and_the_pin_file_stays_generated`.

- **MINOR (9-B MINOR-1) — sáu chỗ vẫn viết “trên cây đóng đợt tám” mà không nêu hash, và bộ fast chưa từng chạy trên
  HEAD.** Đã sửa: các câu ở `docs/report/README.md`, `docs/report/prose/08-danh-gia-thong-ke.md`,
  `docs/requirements/requirements-map.md` và `docs/report/security-architecture.md` nêu thẳng `3a86616`, `0894981`,
  `de9473e`, `03afaeb`, `be2f052` và cây đóng đợt chín; bộ fast (cùng bộ slow, hai test on-chain và `make test-ts-c`)
  chạy trên cây đóng đợt chín.

- **MINOR (9-B MINOR-2) — cột “dùng ở đâu” của §10.7 là văn xuôi viết tay, không có kiểm tự động.** Đã sửa: thêm
  `test_reference_table_usage_claims_match_the_report` vào `lab/tests/test_thesis.py` (19 dòng; hai bất biến: dòng ghi
  “không dùng” thì token vắng ngoài §10.7, dòng nêu mục thì token có mặt trong ít nhất một mục được nêu) và bộ ba phép
  thử `scripts/tests/reference_table_probes.py` chứng minh test ấy đỏ khi từng claim bị phá. Giới hạn đã ghi trong
  docstring: test không đòi token có mặt ở **mọi** mục mà dòng nêu, cũng không kiểm vị trí trong mục.

- **NIT (9-B NIT-1) — ước lượng số trang cách cận trên của dải đề bài chưa tới 0,4 trang.** Đã sửa:
  `docs/report/README.md` và `docs/experiments/acceptance.md` nay nêu ngưỡng mật độ trang (650–974 từ/trang ứng với 38
  975 từ ở cây `d8a0cfc`) thay vì chỉ một con số trang làm tròn.

- **NIT (9-A n-1) — hai dòng log được xuống dòng ở mục 7.5 mang tiền tố pytest không có trong log thô.** Không sửa
  (mục 7 là log đã đo, không bao giờ sửa); đính chính ở đây và ở mục 8 của tệp log canh: câu “nội dung không đổi” của
  mục 7.5 đúng với phần nội dung nhưng không đúng với tiền tố nối tiếp của hai dòng ấy.

- **NIT (9-A n-2) — còn 13 lời gọi `read_text()`/`write_text()` không chỉ định encoding trong hai mô-đun đã đổi.** Đã
  sửa cả 13 (8 trong `lab/reporting/thesis.py`, 5 trong `lab/reporting/portfolio.py`); `report.md` và `portfolio.md`
  sinh lại vẫn trùng byte với bản trước khi sửa. Còn lại: `lab/cve/run_h.py` và các tệp test vẫn dùng encoding mặc
  định của nền tảng (vô hại trên CPython 3.12 với UTF-8 mode).

- **NIT (9-A n-3) — §8.15 dùng cùng mã `8-B1`/`8-B2`/`8-B3` cho cả một MINOR lẫn một NIT.** Không sửa (§8.15 đã
  đóng); mục này dùng đúng cách đánh số của chính hai bản rà soát.

- **NIT (9-A n-4) — ba mutation không bị bắt mà cũng không làm chết quy tắc nào.** Mutation dừng sau hit đầu tiên nay
  bị ghim hai hit bắt; ba mutation còn lại chỉ làm yếu một ghim và cả bốn quy tắc vẫn báo đỏ ở mọi phép thử, nên bộ
  canh thử ghi chúng là `undetected-but-silent`, không phải escape.

- **NIT (9-A n-5) — `docs/report/prose/02-co-so-ly-thuyet.md` nói “ba nhóm nhãn” trong khi `category` có sáu giá
  trị.** Đã sửa: câu ấy nay nói ba nhóm là theo nguồn (`source`) và nói rõ `category` có sáu giá trị vì bốn đường cong
  teaching được tách theo lý do không an toàn.

- **Đối chiếu `runs/` ↔ `evidence/` (9-B nêu là không kiểm được).** Đã đối chiếu trên host: cả 46 mục của
  `evidence/index.json` đều có tệp nguồn trong `runs/`, và `source_sha256` cùng `source_size` của từng mục trùng với
  tệp nguồn ấy (46/46). Trong `runs/track-f/20261219T034715Z/`, tám tệp dùng chung với
  `evidence/track-f/20261219T034715Z/` trùng nhau sau khi bỏ tiền tố `/w/`: sáu tệp trùng hẳn từng byte, còn
  `p256_control.json` và `probe.json` chỉ khác ở `calibrated_by` và `probe_binary`; `environment.json` không có mục
  nào trong `evidence/index.json`. Bản `evidence/track-d/20261219T033549Z/p256_crt_summary.json` là bản rút gọn có chủ
  đích của `runs/track-d/20261219T033549Z/p256_crt.json`: `attack_orders` (19 số) trùng đúng thứ tự 19 `order` của
  `attack_points` (các trường `b_prime` và `method` bị bỏ), `curve` rút còn `name` và `n_bits`, `run_dir` của cả ba
  receiver bỏ tiền tố `/w/`, và `d_mod_modulus` bị bỏ ở cả ba receiver — nó chỉ còn xuất hiện trong chuỗi ghi chú
  `redaction`.

- **Độ dài báo cáo sau khi tái sinh.** `report.md` dài 38 975 từ (đầu đề 117 + thân chính chương 1–9: 35 042 + phụ lục
  chương 10: 3 816), 335 dòng bảng và 9 hình; ở định dạng dày đặc ≈ 60 trang (59,96 ở 650 từ/trang) — đúng cận trên
  của dải 40–60 trang của đề bài — và ở định dạng luận văn ≈ 118 trang. Số đo được cập nhật ở `docs/report/README.md`
  và `docs/experiments/acceptance.md`; các con số trên là của cây `d8a0cfc`, còn số hiện hành ghi ở gạch đầu dòng cuối
  của mục này.

- **Đã kiểm lại và không đổi:** bộ canh báo cáo còn 46 test (thêm hai test của `lab/tests/test_thesis.py`;
  `lab/tests/test_no_dangling_refs.py` vẫn có đúng ba `def test_`); bộ fast có thêm bốn test (hai ở `test_thesis.py`,
  một ở `test_ops_config.py`, một ở `test_cve_dossier.py`); số quy tắc của extractor vẫn là 8;
  `docs/report/portfolio.md` và `docs/report/figures/` không bị đụng tới; `evidence/` không đổi; `data/` chỉ đổi ở hồ
  sơ D7 `CVE-2019-9155` và ở `registry.json` (hash, kích thước và `generated_at`); ba marker `PENDING` vẫn mở.

- **Những gì đợt này không sửa hoặc không kiểm được.** Job `compose-smoke` vẫn chưa bao giờ chạy trên runner GitHub
  thật; phép đo Track F x86_64 ghim lõi vẫn không làm được trên host aarch64; hai bản rà soát 9-A và 9-B chạy trong
  bản sao riêng, log của chúng không commit; `runs/` vẫn bị `.gitignore` (đã đối chiếu với `evidence/` ở mục trên);
  `lab/cve/run_h.py` và các tệp test còn dùng encoding mặc định; mục 7.5 của tệp log canh giữ nguyên, kể cả tiền tố
  nối tiếp đã nêu.

- **Commit đóng đợt chín (sau `d8a0cfc`).** Commit này thêm mục 8 vào
  `docs/report/verification/final-tree-guard-2026-12-19.txt` (log của lần chạy trên `d8a0cfc`: bộ canh báo cáo, bộ
  fast, bộ slow, hai test on-chain, bộ TS, bộ test corpus, bộ canh thử đột biến và ba phép thử §10.7), làm mới các con
  số đo đã gõ tay trong `docs/report/prose/08-danh-gia-thong-ke.md`, `docs/report/README.md`,
  `docs/report/security-architecture.md` và `docs/requirements/requirements-map.md` theo đúng log thô ấy, rồi tái sinh
  `report.md` và ghi gạch đầu dòng này; không tệp mã nào đổi. Sau khi tái sinh, `report.md` dài **38 953 từ** (đầu đề
  117 + thân chính chương 1–9: 35 020 + phụ lục chương 10: 3 816), 335 dòng bảng và 9 hình — ngắn hơn 22 từ so với cây
  `d8a0cfc`, vì mục 8.5 nêu cả hai tệp log ở câu đầu và không lặp lại ở câu cuối — nên ở định dạng dày đặc còn 59,93
  trang và ngưỡng mật độ trang còn 650–973 từ/trang; các con số ấy đã được cập nhật trong `docs/report/README.md`,
  `docs/experiments/acceptance.md` và ở chính mục này. Cây này không có lần chạy nào được commit trong repo: mục 8 ghi
  lần chạy trên `d8a0cfc`, đúng quy ước mà mục 7 đã dùng cho `be2f052`.

### 8.17 Đợt rà soát độc lập thứ mười (19/12/2026) — trên `cd9a179` và các sửa đổi của đợt mười

Sau commit `cd9a179` (commit đóng đợt chín), hai agent rà soát **chỉ đọc** chạy độc lập: 10-A trên phần đóng đợt
chín (`d8a0cfc` cộng `cd9a179`), đối chiếu từng dòng của mục 8 với log thô trên host; 10-B trên toàn nhánh
`61bb18a..cd9a179`, đối chiếu hai tệp `.docx` của đề bài với báo cáo, truy vết mọi số đo, kiểm lại
`evidence/index.json` và quét mã đã đổi. Kết quả: 10-A **0 BLOCKER / 1 MAJOR / 3 MINOR / 4 NIT**, 10-B
**0 BLOCKER / 2 MAJOR / 6 MINOR / 7 NIT**. Cả hai kết luận cây chưa nộp được nguyên trạng: 10-A vì một nhãn sai
làm hỏng đường truy ngược số liệu → log; 10-B vì hai khẳng định sai nằm trong chính văn bản (một trong nhật ký
rà soát, một trong bản báo cáo được nộp). Log của hai bản rà soát **không** được commit (chúng nằm ngoài repo),
nên mục này không trích số đo nào từ chúng; bằng chứng đo của cây mang các sửa đổi ấy là
mục 9 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này), đo trên chính cây đã commit sinh
ra `report.md`. Mọi phát hiện đều được kiểm lại trên cây trước khi sửa.

- **Đính chính §8.16 (10-B MAJOR-1) — câu “cả 46 mục … đều có tệp nguồn trong `runs/` … (46/46)” là sai.**
  §8.16 không bao giờ được sửa lại, nên đính chính nằm ở đây: chỉ **39** mục có `source` trong `runs/`
  (`source_sha256` và `source_size` khớp 39/39); bảy mục `cve-raw-log` tự nguồn — `source` của chúng chính là
  tệp stdout thô trong `evidence/cve/` (quy tắc 8 của `evidence/extract_evidence.py`), nên `source_sha256` trùng
  `sha256` và `source_size` trùng `size`. Điều vẫn đúng cho cả 46 mục là tệp đã commit khớp `sha256` và `size`
  của chính nó (46/46). Ngoặc đơn “`source_sha256` (tệp gốc trong `runs/`)” ở `docs/report/prose/10-phu-luc.md`
  (10-B MINOR-1) vì thế cũng được sửa.

- **Đính chính §8.16 (10-B NIT-4) — danh sách “còn lại: `lab/cve/run_h.py` và các tệp test” là thiếu.** Ngoài
  hai mô-đun đã sửa (`lab/reporting/thesis.py` và `lab/reporting/portfolio.py`, nay không còn lời gọi nào thiếu
  encoding), còn nhiều mô-đun **không phải test** dùng encoding mặc định của nền tảng:
  `lab/reporting/charts.py`, `lab/reporting/before_after.py`, `lab/reporting/dashboard.py`,
  `lab/reporting/report.py`, `lab/cve/reproductions/*`, `scripts/docs/gen_cve_reference_log.py`,
  `scripts/docs/export_security_doc.py`, `evidence/extract_evidence.py`, cùng các mô-đun `lab/common`,
  `lab/corpus`, `lab/track_d`, `lab/track_e`, `lab/track_f`, `lab/track_g`. Không sửa trong đợt này: vô hại
  trên CPython 3.12 với UTF-8 mode, và đụng tới đường ghi artifact của các bản đo đã commit.

- **MAJOR (10-A MAJOR-1) — `docs/requirements/requirements-map.md:19` gán các số `644 / 164,05 s` và
  `6+2 / 247,53 s` cho “lần đo m6 trên `3a86616`”, trong khi log thô ghi đó là lần đo m7 (m6 nằm trên
  `dd88b8d`).** Đã sửa: ô REQ-10 nay ghi “lần đo m7 trên `3a86616`”.

- **MAJOR (10-B MAJOR-2) — bản `report.md` được nộp khẳng định bộ canh đã chạy trên chính nó, trong khi nó được
  tái sinh sau lần chạy ấy.** Đã sửa bằng cách đổi quy ước đóng đợt: `report.md` được tái sinh **trước**, commit
  cùng với mã và văn xuôi, rồi bộ canh báo cáo và bộ fast được chạy lại trên chính cây đã commit sinh ra nó.
  Văn xuôi ở `docs/report/prose/08-danh-gia-thong-ke.md` và `docs/report/prose/10-phu-luc.md` vì thế không còn
  nói “lần chạy trên cây trước đó” cho bản báo cáo hiện hành; bảng ở mục 8.5 vẫn trích lần chạy trên `d8a0cfc`
  nhưng được gắn nhãn, và
  mục 9 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này) giữ lần chạy mới nhất. Hệ quả cần
  nói thẳng: cây của commit đóng tự nó không có lần chạy nào được commit, vì commit ấy chỉ thêm chính tệp log.

- **MINOR (10-B MINOR-2) — bộ canh thử đột biến có thể báo “0 escape” một cách rỗng.** Đã sửa
  `scripts/tests/guard_mutation_harness.py`: một lần chạy chỉ được tính là đỏ khi chính test của guard đỏ vì
  `AssertionError` (`is_assertion_red()`, `state()`); mọi lần chạy đỏ vì lý do khác (thiếu docker, thiếu image,
  lỗi thu thập, đỏ ở tệp test khác) là `broken`, không phải bắt được; 36 lần chạy đối chứng phải đỏ thật; và
  script thoát mã khác 0 khi có escape, có `broken`, hoặc có đối chứng không đỏ.

- **MINOR (10-B MINOR-3) — ba phép thử §10.7 không thể báo lỗi.** Đã sửa `scripts/tests/reference_table_probes.py`:
  một phép thử chỉ được tính là đỏ khi `test_reference_table_usage_claims_match_the_report` là test hỏng duy
  nhất và thông điệp khẳng định nêu đúng token mà phép thử đã phá (`is_red()`); script in `NOT RED` và thoát mã
  khác 0 khi có phép thử không đỏ.

- **MINOR (10-B MINOR-4) — `_p256_crt_table` không kiểm khoá hay kiểu, khác hẳn bảng anh em.** Đã sửa
  `lab/reporting/thesis.py`: `_P256_REQUIRED`, `_P256_NUMERIC` và `_p256_receiver_ok()` áp dụng hợp đồng của
  `_lattice_profile_table` (đủ khoá, cột số là số thật và không phải `bool`, hai danh sách residue là `list`) và
  **chặt hơn** ở hai chỗ — không nhận `null` ở cột số (bảng này không có cột hiển thị `—`) và buộc `d` là `None`
  — nên một bản tóm tắt hỏng rơi về thông báo “chưa có …” thay vì ném `KeyError` ra khỏi `build_thesis()`. Cột `d`
  không còn in giá trị: một bản tóm tắt còn giữ `d` làm **cả bảng** rơi về thông báo ấy, và bảng chỉ in `null`
  (10-B NIT-6). Test mới `test_p256_crt_table_rejects_a_malformed_or_unredacted_summary` ghim các lớp từ chối ấy —
  thiếu khoá, sai kiểu, còn giữ `d`, thiếu receiver, danh sách order rỗng.

- **MINOR (10-B MINOR-5) — docstring của `lab/cve/catalog.py` hứa một quy tắc CWE mà bốn hồ sơ không theo.** Đã
  sửa: docstring nay nói `cwe` là lớp điểm yếu mà **báo cáo** gán cho mục ấy, và `note` ghi lại những gì bản
  ghi NVD liệt kê cùng nguồn gán; bốn mục `CWE-20` (CVE-2015-7940, CVE-2016-9121, CVE-2019-9155, CVE-2026-26007)
  có `note`, và note của CVE-2024-13176 nêu rõ nguồn gán là OpenSSL CNA. Test mới
  `test_every_cwe_divergence_from_the_nvd_record_carries_a_note` đọc bảy phản hồi NVD đã commit và đòi `note`
  cho mọi mục có `cwe` không nằm trong bản ghi ấy.

- **MINOR (10-B MINOR-6) — `fixed = "4.2.1"` của CVE-2019-9155 bị chính nguồn mà hồ sơ trích dẫn phủ định.** Đã
  sửa: `fixed = "4.3.0"` (giá trị mà advisory OSV `GHSA-77jf-fjjf-xcww` ghi), `inference` bị bỏ nên không mục
  nào còn khai báo suy luận, và `note` nói rõ hai trường phiên bản đến từ hai nguồn: NVD chỉ nêu
  `versionEndIncluding 4.2.0` và không nêu bản vá (danh sách tham chiếu của nó trỏ tới thẻ phát hành `v4.3.0`),
  OSV ghi `fixed 4.3.0`, còn npm phát hành 4.2.1 và 4.2.2 ở giữa — hai bản ấy bị ảnh hưởng theo OSV nhưng nằm
  ngoài cận của NVD. Hai phản hồi thô được commit làm bằng chứng ở `docs/report/verification/osv-2026-12-19/`
  và `docs/report/verification/npm-2026-12-19/`; năm hồ sơ D7, `registry.json` và tệp log đối chiếu được sinh
  lại (tệp log đối chiếu dài 208 dòng, không dòng nào quá 120 cột). Cơ chế `inference` vẫn được test bằng một
  mục giả lập, nên nó không mất đi cùng giá trị đã bị phủ định.

- **Đính chính §8.15 và §8.16 (11-A NIT-5) — hai câu ở `:980` và `:1045` vẫn viết ở thời hiện tại rằng corpus
  “giữ nguyên” `fixed = 4.2.1`.** Hai mục ấy đã đóng nên không sửa; đính chính nằm ở đây: từ đợt mười corpus giữ
  `fixed = "4.3.0"` (MINOR 10-B MINOR-6 ở trên), còn `4.2.1` và `4.2.2` chỉ là hai bản npm nằm giữa hai nguồn.

- **MINOR (10-A MINOR-1) — mục 8.3 che phần ngày của hai chuỗi probe mà không công bố.** Mục 8 là log đã đo và
  không bao giờ được sửa; đính chính nằm ở
  mục 9 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này): hai dòng `pin:` của M11 và M12
  ghi phần ngày là `XX`, còn 32 dòng `pin:` kia khớp nguyên văn `results.json` sau khi gộp khoảng trắng.

- **MINOR (10-A MINOR-2) — hàng V05 của `docs/experiments/acceptance.md` còn số độ dài cũ `38 777`.** Đã sửa:
  hàng ấy nay ghi số đo hiện hành, cùng số với khối độ dài bên dưới trong cùng tệp.

- **MINOR (10-A MINOR-3) — đoạn “Hai con số cần đọc đúng” ở `prose/08` vẫn trỏ về log on-chain của lần chạy
  trước.** Đã sửa: đoạn ấy trỏ về mục 8 của tệp log canh cho lần chạy trên `d8a0cfc` và gắn nhãn
  `onchain-impact-2026-12-19.txt` là log của lần chạy trên `3a86616`.

- **NIT (10-A NIT-1…NIT-4) — bốn lệch nhỏ trong mục 8 của tệp log canh.** Không sửa (mục 8 đã đóng); đính chính ở
  mục 9 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này): (1) bốn dòng TS dài ở dòng 1396,
  1398, 1401 và 1409 mất ba khoảng trắng đầu dòng do chính bộ ghép xuống dòng, nên câu “nội dung không đổi” của
  mục 8.2 đúng ở mức token chứ không đúng ở mức byte; (2) cửa sổ
  thời gian 15:28:49–15:36:45 của mục 8.2 không bao gồm lần chạy corpus lúc 15:37:19 được trình bày ngay trong
  cùng mục; (3) tệp log canh kết thúc bằng một dòng trống; (4) hai khối dòng tổng kết ở mục 8.3 và 8.4 được
  viết lại thành hai dòng `sha256` cho dễ đọc, không phải nguyên văn log thô (giá trị thì đúng).

- **NIT (10-B NIT-1, NIT-2, NIT-3) — `import json` thừa trong `_registry_table`, ghi tệp guard đột biến trước
  khi `compile()`, và khẳng định đếm `reproduced` quá lỏng.** Đã sửa cả ba: bỏ import thừa; `compile()` chạy
  trước khi ghi; `test_thesis_embeds_real_counts` nay so từng hàng trạng thái của bảng CVE với
  `data/public-corpus/D7/summary.json` dưới dạng ô trọn vẹn, vì vế `or "reproduced | 2"` cũ khớp cả văn xuôi phụ
  lục (câu “bảng trạng thái có `reproduced | 2`”), nên test có thể xanh ngay cả khi bảng trạng thái không còn
  trong báo cáo.

- **NIT (10-B NIT-5) — một tệp đang được theo dõi nằm trong thư mục bị `.gitignore`.** Đã sửa: bỏ theo dõi
  `.superpowers/sdd/2026-12-15-revised-alignment/task-2-report.md`; tệp vẫn nằm trên đĩa và không nơi nào trong
  repo tham chiếu tới nó.

- **NIT (10-B NIT-7) — kết quả solver trên D8 chỉ nằm ở test, không có artifact trong `evidence/`.** Không sửa
  trong đợt này, và đây là hạn chế có chủ đích: thêm một artifact sẽ đổi số mục của `evidence/index.json` (46)
  và các quy tắc của extractor, trong khi khẳng định vẫn kiểm được qua `lab/tests/test_corpus_d8.py` và bộ fast.

- **Tự phát hiện khi chạy kiểm tra trước commit (đợt mười) — một test còn ghim giá trị cũ.** Bộ fast đỏ ở
  `test_cve_2019_9155_dossier_exists` (`lab/tests/test_corpus_d1_d6.py`) vì test còn đòi `fixed = 4.2.1` sau khi
  hồ sơ đổi sang giá trị OSV `4.3.0`. Đã sửa test cho khớp hồ sơ, và ghim thêm việc `provenance.note` phải nêu
  khoảng trống 4.2.1/4.2.2 giữa hai nguồn. Bảng H01 trong `docs/experiments/track-h.md` cũng còn ghi
  `4.2.1 (một số advisory ghi 4.3.0)` nên được làm mới theo hồ sơ.

- **Tự phát hiện khi chạy kiểm tra trước commit (đợt mười) — bộ canh thử đột biến báo bốn đối chứng “không đỏ”
  trên một cây khoẻ.** Sau khi siết `is_assertion_red()` (MINOR-2 ở trên), bốn đối chứng của thư mục `evidence/`
  bị xếp `not red` và script thoát mã khác 0: cắm một tệp probe vào `evidence/` làm hỏng cả test của guard lẫn
  `test_committed_evidence_bundle_is_self_consistent` của `lab/tests/test_manifest.py` (test này đòi
  `evidence/index.json` liệt kê đúng những gì được commit), nên điều kiện “mọi test hỏng đều thuộc guard” không
  bao giờ đúng ở thư mục ấy. Đã sửa bằng `COLLATERAL`: chỉ những test mà chính probe làm hỏng theo cấu trúc mới
  được phép hỏng cùng guard, mọi thứ khác vẫn là `broken`; docstring của script cũng sửa cú pháp `--ids` không
  tồn tại. Số đo của lần chạy lại nằm ở
  mục 9 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này).

- **Độ dài báo cáo sau khi tái sinh (đợt mười).** `report.md` dài **39 083 từ** (đầu đề 117 + thân chính chương
  1–9: 35 126 + phụ lục chương 10: 3 840), 335 dòng bảng và 9 hình — dài hơn 130 từ so với cây `cd9a179`
  (38 953), vì đợt này thêm các câu dẫn về mục 8 và về
  mục 9 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này). Ở định dạng dày đặc còn ≈ 60
  trang (59,94 ở 652 từ/trang) và ngưỡng mật độ trang còn 652–977 từ/trang; các con số ấy đã được cập nhật trong
  `docs/report/README.md` và `docs/experiments/acceptance.md`, và đợt mười một cập nhật lại chúng theo cây hiện
  hành (§8.18).

- **Đã kiểm lại và không đổi:** `data/public-corpus/D7/summary.json` trùng byte với bản đã commit (số lượng vẫn
  là 2 `reproduced` / 3 `partially_reproduced` / 1 `literature_only` / 1 `blocked` trên bảy CVE); `evidence/`
  không đổi (46 mục; 39 mục có nguồn `runs/` khớp băm và kích thước, bảy mục `cve-raw-log` tự nguồn); ba marker
  `PENDING` vẫn mở; `docs/report/portfolio.md` và `docs/report/figures/` không bị đụng tới.

- **Những gì đợt này không sửa hoặc không kiểm được.** Job `compose-smoke` vẫn chưa bao giờ chạy trên runner
  GitHub thật; phép đo Track F x86_64 ghim lõi vẫn không làm được trên host aarch64; hai bản rà soát 10-A và
  10-B chạy ngoài repo nên log của chúng không commit; các mô-đun nêu ở đính chính NIT-4 vẫn dùng encoding mặc
  định; artifact D8 vẫn không có (NIT-7).

- **Commit của đợt mười.** Commit này sửa mã (`lab/cve/catalog.py`, `lab/cve/run_h.py`,
  `lab/reporting/thesis.py`, `lab/tests/test_thesis.py`, `lab/tests/test_cve_dossier.py`,
  `lab/tests/test_corpus_d1_d6.py`, `scripts/docs/gen_cve_reference_log.py`,
  `scripts/tests/guard_mutation_harness.py`, `scripts/tests/reference_table_probes.py`), sinh lại năm hồ sơ D7,
  `registry.json` và tệp log đối chiếu, thêm hai thư mục bằng chứng OSV và npm, sửa văn xuôi ba chương, tái sinh
  `report.md`, làm mới các con số gõ tay trong `docs/report/README.md`, `docs/report/security-architecture.md`,
  `docs/requirements/requirements-map.md`, `docs/experiments/acceptance.md` và bảng H01 của
  `docs/experiments/track-h.md`, bỏ theo dõi một tệp rác quy trình, rồi ghi chính mục này. Cây này có thêm hai
  test ở bộ fast và một test ở bộ canh báo cáo so với cây `d8a0cfc`. Bộ canh báo cáo và bộ fast được chạy lại trên
  chính cây đã commit sinh ra `report.md`; log của lần chạy ấy là
  mục 9 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này), được thêm ở commit đóng ngay
  sau đó cùng một gạch đầu dòng nói rằng cây đóng tự nó không có lần chạy nào được commit.

### 8.18 Đợt rà soát độc lập thứ mười một (19/12/2026) — trên `cd9a179` và các sửa đổi của đợt mười một

Sau commit `cd9a179` (commit đóng đợt chín), hai agent rà soát **chỉ đọc** chạy độc lập trên cây mang các sửa đổi của
đợt mười (chưa commit): 11-A trên toàn repo (trừ `contracts/out`, `node_modules`, `.superpowers`), 11-B trên chính
cây bẩn ấy (HEAD `cd9a179` cộng các sửa đổi chưa commit) và chạy pytest trên một bản sao `cp -a`. Kết quả: 11-A
**0 BLOCKER / 3 MAJOR / 5 MINOR / 8 NIT**, 11-B **0 BLOCKER / 3 MAJOR / 5 MINOR / 5 NIT**. Cả hai kết luận cây chưa
nộp được nguyên trạng. Hai MAJOR trùng nhau giữa hai bản: tệp log canh không có mục 9 (nó kết thúc ở §8.5) và hai thư
mục bằng chứng OSV/npm chưa được theo dõi; MAJOR thứ ba của mỗi bản là riêng của bản ấy (11-A: docstring `cwe` cùng
§3.4 của báo cáo nói sai; 11-B: cận dưới `0.7.4` của CVE-2026-33895 không nguồn nào trong bằng chứng đã commit nêu).
Log của hai bản rà soát **không** được commit (chúng nằm ngoài repo), nên mục này không trích số đo nào từ chúng; bằng
chứng đo của cây mang các sửa đổi ấy là mục 9 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này),
đo trên chính cây đã commit sinh ra `report.md`. Mọi phát hiện đều được kiểm lại trên cây trước khi sửa.

- **MAJOR (11-A MAJOR-1, 11-B M1) — mười hai chỗ khẳng định tệp log canh có mục 9 trong khi tệp ấy kết thúc ở
  §8.5.** Đây là lần thứ hai liên tiếp cùng một lỗi (10-B MAJOR-2 → 11-A MAJOR-1), và lần này nó lan tới cả ba
  đính chính mà chính §8.17 hứa ở mục ấy. Đã sửa bằng hai việc. Thứ nhất, `lab/tests/test_no_dangling_refs.py` có
  thêm một quy tắc mới: mọi câu dạng “mục N của <tệp log kiểm chứng>” trong một tệp văn bản phải trỏ tới một tiêu đề
  `## N.` / `### N.M` có thật trong tệp log ấy. Quy tắc nhận ba cách nêu tệp (đường dẫn trong dấu nháy, biệt danh
  riêng của tệp log canh, và biệt danh “tệp log ấy”/“cùng tệp” được giải về đường dẫn gần nhất phía trên trong cùng
  tệp), cho phép câu tham chiếu ngắt đúng một dòng và đứng sau dấu `>` của khối trích, coi một mục con (“mục 8.5”) là
  một mục, từ chối mọi thành phần `..`, và chỉ tha cho một mục chưa có khi chính dòng mang tham chiếu ghi rõ nó sẽ
  được thêm ở commit đóng. Quy tắc còn được siết thêm trong chính đợt này, sau khi tôi tự thấy nó có thể bị lách:
  cùng một câu ấy viết bằng `§9`, bằng một dấu nháy đóng ngay sau số, bằng một dấu nháy mở trước tệp log hay bằng
  một giới từ khác (trong / trên / tại / ở) đều là cùng một khẳng định, nên tất cả đều bị thấy; một dòng trống vẫn
  kết thúc câu. Mười hai chỗ ấy được viết lại thành một câu hứa ở thì hiện tại mang đúng dấu ấy, mỗi chỗ nằm trên
  một dòng vật lý; cả cây hiện có 19 dòng mang dấu ấy, kể cả hai câu của chính mục này.

- **MAJOR (11-A MAJOR-2, 11-B M3) — bằng chứng OSV/npm mà cây gọi là “đã commit” đang chưa được theo dõi, và không
  quy tắc nào giữ được tham chiếu vào thư mục con.** Đã sửa: `VERIFICATION_REF` khớp cả đường dẫn có thư mục con
  (thêm `/` vào lớp ký tự và thêm đuôi `html`) và từ chối mọi thành phần `..`; test mới
  `test_the_quoted_values_are_in_the_committed_evidence` đọc thẳng bốn phản hồi thô (OSV, npm, CERT/CC, GHSA) và đòi
  đúng những giá trị mà hồ sơ và `note` của nó trích; và bốn thư mục `osv-`, `npm-`, `cert-`, `ghsa-2026-12-19/`
  được `git add` trong chính commit này. Hệ quả cần nói thẳng: `git` không chạy được bên trong container, nên
  “mọi tệp dưới `docs/report/verification/` đều được git theo dõi” không thể là một test container; việc ấy được
  kiểm trên host ở lần đo của commit đóng.

- **MAJOR (11-A MAJOR-3) — docstring `cwe` của `lab/cve/catalog.py` sai cho 2/7 hồ sơ và §3.4 in mã CWE khác với
  hồ sơ.** Đã sửa: docstring nay nói `cwe` là giá trị mà hồ sơ giữ — của NVD ở những mục báo cáo theo phân loại của
  NVD, và phân loại riêng của báo cáo (`CWE-20`) ở bốn mục còn lại; `prose/03` in ở Lớp 3 và Lớp 4 cả hai mã (của
  phân loại và của hồ sơ), Lớp 2 có thêm dòng `CWE-20`, và câu dẫn của §3.4 nói rõ quy ước ấy. Câu “docstring nay
  nói `cwe` là lớp điểm yếu mà báo cáo gán” ở mục MINOR (10-B MINOR-5) của §8.17 mô tả đúng việc của đợt mười nhưng
  không còn đúng với mã hiện hành.

- **MAJOR (11-B M2) — cận dưới `0.7.4` của CVE-2026-33895 không nguồn nào trong bằng chứng đã commit nêu.** Đã sửa
  bằng bằng chứng chứ không phải bằng cách khai báo suy luận: phản hồi thô của CERT/CC VU#725167 và của advisory
  GHSA-q67f-28xg-22rw được commit, `note` của hồ sơ nêu đúng câu “0.7.4 through 1.3.3 for Ed25519” cùng
  `vulnerable_version_range` `< 1.4.0` và `first_patched_version` `1.4.0`, và `provenance.sources` có thêm URL
  advisory. `inference` vì thế vẫn rỗng ở cả bảy mục, và điều ấy vẫn được ghim bằng test.

- **MINOR (11-A MINOR-1) — §8.17 nêu sai lý do sửa `test_thesis_embeds_real_counts`.** Đã sửa ngay trong §8.17: vế
  `or "reproduced | 2"` cũ khớp cả văn xuôi phụ lục, nên test có thể xanh ngay cả khi bảng trạng thái biến mất.

- **MINOR (11-A MINOR-2, 11-B m1) — `note` chỉ được ghim về sự tồn tại.** Đã sửa: test đọc bảy phản hồi NVD và đòi
  `note` nêu đủ mọi mã CWE mà bản ghi liệt kê, loại (`Primary`/`Secondary`) của từng nhóm điểm yếu và nguồn gán;
  test cũng không còn bỏ qua những mục mà `cwe` trùng đúng giá trị NVD. Test ấy là bản viết lại của
  `test_every_cwe_divergence_from_the_nvd_record_carries_a_note` mà §8.17 ghi cho đợt mười: nó đổi tên và siết lại,
  nên tên cũ trong §8.17 không còn tồn tại trong cây.

- **MINOR (11-A MINOR-3) — không test nào ghim hồ sơ D7 đã commit với `catalog.py`.** Đã thêm
  `test_committed_dossiers_match_the_catalog`, so `cwe`, `affected`, `fixed`, `provenance.note` và
  `provenance.sources` của từng tệp trong `data/public-corpus/D7/` với catalog.

- **MINOR (11-A MINOR-4) — `_p256_receiver_ok()` không “cùng hợp đồng” với `_lattice_profile_table`.** Đã sửa
  docstring và câu tương ứng của §8.17: hợp đồng của bảng P-256 **chặt hơn** (không nhận `null` ở cột số, vì bảng
  này không có cột in `—`).

- **MINOR (11-A MINOR-5, 11-B m5) — bộ canh thử đột biến in “controls not red: 0” ngay cả khi không đối chứng nào
  chạy, và in “0 escape” cho một lần chạy chưa hoàn tất.** Đã sửa: lần chạy tập con in `controls: SKIPPED`, lần
  chạy không đủ số mutation in `INCOMPLETE` và thoát mã khác 0, và docstring nói đúng điều đó.

- **MINOR (11-B m2) — note của CVE-2026-26007 dễ bị đọc là bản ghi NVD liệt kê sản phẩm Red Hat trong cấu hình
  CPE.** Đã viết lại: cấu hình CPE chỉ liệt kê `cpe:2.3:a:cryptography.io:cryptography`, còn nguồn
  `0b0ca135-0b70-47e7-9f44-1890c2a1c46c` đóng góp khối `affected` 73 mục (đều vendor Red Hat) và 23 tham chiếu Red
  Hat. Tôi tự đếm lại cả hai con số trên phản hồi NVD đã commit trước khi viết.

- **MINOR (11-B m3) — sáu URL nguồn không phải NVD không có phản hồi thô và không nằm trong tham chiếu của bản ghi
  NVD.** Đã sửa: hai trong sáu URL ấy (CERT/CC VU#725167 và advisory GHSA-q67f-28xg-22rw) nay có phản hồi thô được
  commit; danh sách “không kiểm” của tệp log đối chiếu liệt kê bốn URL còn lại; và khối OSV nói rõ URL
  `https://github.com/advisories/GHSA-77jf-fjjf-xcww` được dẫn xuất từ trường `id` của bản ghi OSV chứ không xuất
  hiện nguyên văn trong phản hồi.

- **MINOR (11-B m4) — bộ canh thử đột biến bỏ qua dòng `ERROR` của pytest.** Đã sửa: `run()` đọc cả `FAILED` lẫn
  `ERROR`, và một lần chạy có `ERROR` là `broken` bất kể nó còn nói gì.

- **NIT (11-A NIT-1, NIT-2, NIT-8; 11-B n1) — ba điểm yếu của hai script tự kiểm.** Đã sửa: việc chấm đỏ đọc khối
  traceback của chính test mong đợi chứ không phải dòng `E` đầu tiên của cả lần chạy; `extra` của M17 và M25 bị bỏ
  vì nó là mã chết (cả hai mutation đều bị ghim bắt trước khi probe chạy); và `reference_table_probes.py` khớp token
  trên toàn bộ khối `E` thay vì 220 ký tự đầu của dòng đầu tiên.

- **NIT (11-A NIT-3, NIT-4, NIT-7) — ba test còn lỏng.** Đã sửa: thêm ca sai kiểu cho `oracle_queries`; pin bảng
  trạng thái CVE được định vị bằng tiêu đề bảng thay vì tìm từng ô; và test `note` đòi thư mục NVD chứa đúng bảy tệp.

- **NIT (11-A NIT-5, NIT-6) — hai câu của §8.17.** Đã thêm gạch đầu dòng đính chính §8.15 và §8.16 cho
  `fixed = 4.2.1` (NIT-5), và sửa câu “bị bỏ qua” thành “cả bảng rơi về thông báo” (NIT-6).

- **NIT (11-B n2, n3, n4, n5) — bốn điểm nhỏ.** Đã sửa: hai `note` của CVE-2024-31497 và CVE-2024-13176 không còn
  mô tả một bất đồng không tồn tại; tệp log đối chiếu không còn in “trùng NVD” cho CVE-2024-13176 mà nêu nguồn gán
  (OpenSSL CNA, Secondary); đầu đề báo cáo và `docs/report/README.md` dùng cùng một cách đếm từ (`len(md.split())`);
  và cột `d` của bảng §4.1.4 đổi tiêu đề thành “`d` (đã biên tập, luôn `null`)”.

- **Bộ canh thử đột biến sau đợt này.** Quy tắc mục-log có mười phép thử đột biến riêng (A01–A10): sáu phép thử tấn
  công chính quy tắc (A01–A06) và bốn phép thử tấn công phần siết thêm (A07–A10, mỗi phép thử bỏ đúng một dung
  thức). Bộ canh vì thế có **45 mutation** và **45 lần chạy đối chứng** (9 thư mục × 5 quy tắc). Trước khi commit, mỗi
  phép thử mới được kiểm rằng mẫu của nó xuất hiện đúng một lần trong tệp canh, rằng bản đột biến biên dịch được, và
  rằng nó thật sự làm mất hình dạng mà probe của nó cấy vào — nếu không, phép thử ấy chỉ là một dòng chữ.

- **Độ dài báo cáo sau khi tái sinh (đợt mười một).** `report.md` dài **39 239 từ** (đầu đề 124 + thân chính chương
  1–9: 35 263 + phụ lục chương 10: 3 852), 335 dòng bảng và 9 hình — dài hơn 286 từ so với cây `cd9a179` (38 953 từ),
  trong đó 156 từ là của riêng đợt mười một, đo bằng diff với bản chụp cây đợt mười mà 11-B đã sao (39 083 từ): §3.4
  +107 từ (các mã CWE và câu dẫn), §8.5 +25, §10.3 +12, §4.1 +5 và đầu đề +7; phần còn lại thuộc các sửa đổi của đợt
  mười vốn chưa được commit. Ở định dạng dày đặc (652 từ/trang) báo cáo dài 60,18 trang, tức vượt cận trên của dải
  40–60 trang 0,18 trang; ngưỡng mật độ trang còn 654–980 từ/trang. Các con số ấy đã được cập nhật trong
  `docs/report/README.md` và `docs/experiments/acceptance.md`.

- **Tái sinh ổn định.** `report.md` và tệp log đối chiếu đều được sinh lại hai lần liên tiếp và cho cùng một tệp byte
  (`report.md` 39 239 từ; tệp log đối chiếu 258 dòng, 22 716 byte tức 20 573 ký tự, dòng dài nhất 118 cột), nên cây
  đã commit không phụ thuộc vào thứ tự sinh. Trong chính đợt này `gen_cve_reference_log.py` cũng được sửa: nó in
  `len(text)` (số ký tự) mà gọi con số ấy là byte, nên bản nháp đầu tiên của mục này đã chép nhầm; nay nó in cả hai.

- **Đã kiểm lại và không đổi:** `data/public-corpus/D7/summary.json` trùng byte với bản đã commit (vẫn là 2
  `reproduced` / 3 `partially_reproduced` / 1 `literature_only` / 1 `blocked`); `evidence/` không đổi (46 mục,
  `git_commit` vẫn là `45eb7f4`); ba marker `PENDING` có tên vẫn mở; `docs/report/portfolio.md` và
  `docs/report/figures/` không bị đụng tới; và các mục đã đóng của chính tệp này (dòng 1–1144) trùng byte với
  `cd9a179`, dòng 1145 là dòng trống mà đợt mười thêm vào để ngăn cách §8.16 với §8.17.

- **Những gì đợt này không sửa hoặc không kiểm được.** Job `compose-smoke` vẫn chưa bao giờ chạy trên runner GitHub
  thật; phép đo Track F x86_64 ghim lõi vẫn không làm được trên host aarch64; kết quả solver trên D8 vẫn chỉ nằm ở
  test (10-B NIT-7); hai bản rà soát 11-A và 11-B chạy ngoài repo nên log của chúng không commit; và mười chỗ của
  §8.17 (61 dòng, đo bằng diff với bản chụp cây mà 11-B đã sao) là toàn bộ phần của đợt mười bị đụng tới trong đợt
  này — các câu trỏ tới mục 9, lý do sửa test, hai câu về P-256, gạch đầu dòng đính chính §8.15/§8.16.

- **Commit của đợt mười một.** Commit này chứa cả các sửa đổi của đợt mười (mà §8.17 ghi, và cho tới lúc này chưa
  được commit) lẫn của đợt mười một: mã (`lab/cve/catalog.py`, `lab/cve/run_h.py`, `lab/reporting/thesis.py`,
  `lab/tests/test_corpus_d1_d6.py`, `lab/tests/test_cve_dossier.py`, `lab/tests/test_no_dangling_refs.py`,
  `lab/tests/test_thesis.py`, `scripts/docs/gen_cve_reference_log.py`, `scripts/tests/guard_mutation_harness.py`,
  `scripts/tests/reference_table_probes.py`), bảy hồ sơ D7 và `registry.json` được sinh lại, tệp log đối chiếu được
  sinh lại, bốn thư mục bằng chứng OSV/npm/CERT/GHSA được thêm, bốn chương văn xuôi (`prose/03`, `prose/06`,
  `prose/08`, `prose/10`) được sửa, `report.md` được tái sinh, các con số gõ tay được làm mới trong
  `docs/report/README.md`, `docs/report/security-architecture.md`, `docs/requirements/requirements-map.md`,
  `docs/experiments/acceptance.md` và `docs/experiments/track-h.md`, và chính mục này. Cây này có thêm bốn test so
  với cây `cd9a179`:
  `test_p256_crt_table_rejects_a_malformed_or_unredacted_summary` (đợt mười, thuộc cả bộ canh lẫn bộ fast),
  `test_every_note_names_what_the_nvd_record_lists` (đợt mười, đổi tên ở đợt mười một),
  `test_committed_dossiers_match_the_catalog` và `test_the_quoted_values_are_in_the_committed_evidence` (đợt mười
  một); bộ canh báo cáo vẫn gồm 47 test (16 + 3 + 14 + 6 + 8). Bộ canh báo cáo và bộ fast được chạy lại trên chính
  cây đã commit sinh ra `report.md`; log của lần chạy ấy là
  mục 9 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này), được thêm ở commit đóng ngay sau
  đó cùng một gạch đầu dòng nói rằng cây đóng tự nó không có lần chạy nào được commit.
- **Commit đóng đợt mười một.** Ở chính commit này, mục 9 của tệp log canh được nối vào: nó chép nguyên văn hai tệp
  log thô của lần chạy trên cây `b40bf9f` (bộ canh báo cáo 47 test, bộ fast 652 test, bộ corpus 49 test, bộ canh
  thử đột biến 45 mutation không escape, ba phép thử §10.7 đỏ cả ba) cùng bảy đính chính của mục 8. Cây đóng này tự
  nó không có lần chạy nào được commit: nó chỉ thêm mục 9 ấy và chính gạch đầu dòng này vào một cây đã đo, nên
  `report.md` không được tái sinh ở đây. Mười chín dòng mang dấu ấn của mục 8 vẫn nguyên, vì mục 8 là hồ sơ đã
  đóng; dấu ấn ấy không còn cần thiết, vì mục 9 nay đã có thật.

### 8.19 Đợt rà soát độc lập thứ mười hai (19/12/2026) — trên `b40bf9f`

Sau commit `b40bf9f` (commit sinh ra `report.md` của đợt mười một), hai agent rà soát **chỉ đọc** chạy độc lập trên
hai bản chụp `git archive` của chính commit ấy. 12-A đối chiếu từng con số của báo cáo với tệp đã commit, tái
sinh `report.md` và tệp log đối chiếu CVE, rồi chạy lại bộ fast, bộ canh thử đột biến và ba phép thử §10.7 trên
bản sao riêng. 12-B rà soát năm quy tắc của guard, bộ canh thử đột biến, `lab/cve/catalog.py`, tệp log đối chiếu
CVE và `lab/reporting/thesis.py`, quét 242 tệp `.py` bằng một bộ quét AST tự viết, và viết thêm mười hai mutation
của riêng họ (X01–X12) để đo bề mặt tấn công của guard. Kết quả: 12-A **0 BLOCKER / 0 MAJOR / 5 MINOR / 6 NIT**,
12-B **0 BLOCKER / 6 MAJOR / 13 MINOR / 3 NIT**. Cả hai kết luận cây chưa nộp được nguyên trạng, nhưng vì hai lý do
khác hẳn nhau: 12-A vì năm chỗ văn xuôi nói quá hoặc nói thiếu so với cái repo chứa; 12-B vì sáu chỗ mà một thứ
được trình bày như bằng chứng lại không mang thông tin mà nó được dùng để chứng minh. Log của hai bản rà soát
**không** được commit (chúng nằm ngoài repo), nên mục này không trích số đo nào từ chúng; bằng chứng đo của cây
mang các sửa đổi ấy là mục 10 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này), đo trên
chính cây đã commit sinh ra `report.md`. Mọi phát hiện đều được kiểm lại trên cây trước khi sửa.

- **Đính chính §8.18 (12-A MINOR-4) — §8.18 không nêu phân bố verdict của bộ canh thử đột biến.** Lần chạy đợt
  mười một trên cây `b40bf9f` (mục 9 của tệp log canh) cho **42 `caught-by-pin` + 3 `undetected-but-silent`**
  (M22, M23, M24 — cả ba là mutation làm yếu chính pin tự bảo vệ của guard trong khi mọi quy tắc vẫn bắn), **0
  escape**, **0 broken**, và **45/45 lần chạy đối chứng đỏ** (9 thư mục × 5 quy tắc). M25 đọc `caught-by-pin` trên
  cây repo, vì `contracts/lib/` có submodule nên pin “a pruned path leaked in” đỏ; 12-A đo **41/4** vì bản chụp
  `git archive` của họ không có submodule, nên `contracts/lib/` rỗng và pin ấy không thể đỏ. Đó là chênh lệch của
  môi trường đo, không phải của mã: cùng một harness, cùng một tệp guard. Bài học cho lần đo của đợt này là bằng
  chứng của bộ canh thử đột biến phải đến từ một lần chạy trên chính cây repo, không phải trên một bản chụp.

- **Đính chính §8.18 (12-A MINOR-3) — câu “mỗi phép thử mới … thật sự làm mất hình dạng mà probe của nó cấy vào”
  không đúng với A05.** A05 không khai báo probe riêng nên dùng probe mặc định, mà probe mặc định không chứa
  thành phần `..` — đúng cái nhánh mà A05 tắt. Đã sửa: A05 nay khai báo `pa=PROBE_ANCHOR_DOTDOT`, một tham chiếu
  tới một mục có thật đi qua đường dẫn `docs/report/verification/../verification/…`, và cùng mutation ấy bỏ luôn
  nhánh từ chối `..` của `_missing_verification_refs`. **Nói thẳng phần còn lại:** probe của A05 vẫn không chạy
  khi pin tổng hợp còn nguyên, vì harness chỉ cấy probe khi lần chạy sạch xanh; verdict của A05 vì thế vẫn là
  `caught-by-pin`, và probe chỉ là bằng chứng dự phòng cho trường hợp pin ấy bị gỡ. Đây không phải là lỗi của
  probe mà là của thứ tự đo, và nó đúng với mọi mutation bị pin bắt.

- **Đính chính §8.18 (12-B MINOR-12) — tệp log canh ghi 34 mutation + 36 lần chạy đối chứng trong khi harness có
  45/45.** Ở mục 8.3 của tệp log canh (và ở dòng 1212), trạng thái được ghi lại là của commit `c4700ee`, tức
  trước khi đợt mười một thêm `N04` và `A01`–`A10`; mục 9 của tệp log canh ghi lần chạy 45 mutation trên cây
  `b40bf9f`; còn mục 10 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này) ghi lần
  chạy của bộ canh thử đột biến sau đợt này. Mục 8 không bị sửa vì nó là hồ sơ đã đóng.

- **MAJOR (12-B MAJOR-1) — `generated_from` là hằng số; nhánh `"committed"` không thể tới được.** Đã sửa:
  `lab/cve/run_h.py` giữ một biến `source` riêng cho từng chế độ (`captured` khi gộp bằng `--attempts-from`, `live`
  khi chạy thật, `committed` khi đọc lại dossier đã commit) thay vì suy từ `attempts`, nên giá trị ghi vào
  `summary.json` nay phân biệt được ba trường hợp.

- **MAJOR (12-B MAJOR-2) — `--out` kiêm luôn thư mục đầu vào, nên một lần chạy “thành công” dựng lại cả bảy
  dossier thành `literature_only`.** Đã sửa: đầu vào luôn là `data/public-corpus/D7` của repo, và khi một dossier
  đã commit không đọc được thì `run()` **từ chối** bằng
  `SystemExit("committed dossier missing: … — refusing to synthesise literature_only")` thay vì im lặng ghi bảy
  dossier rỗng với `generated_from = captured`.

- **MAJOR (12-B MAJOR-3) — `test_thesis_marks_author_prose` không thể đỏ.** Đã viết lại. Test cũ assert cụm “tác
  giả hoàn thiện”, cụm ấy đã có sẵn trong đầu đề của `report.md`, nên xoá hẳn hằng `_AUTHOR` cũng không làm test
  đỏ. Test mới assert marker **vắng** khỏi báo cáo đã commit (cả mười chương đều có văn xuôi), rồi monkeypatch
  `lab.reporting.thesis._load_prose` để bỏ chương 4 và đòi marker xuất hiện **đúng một lần** và nằm trên **một
  dòng riêng**. Đề xuất nguyên văn của 12-B (`md.count(_AUTHOR) >= 1`) không áp dụng được: vì cả mười tệp văn
  xuôi đều tồn tại nên marker không bao giờ xuất hiện trong báo cáo, và một assert đòi nó có mặt sẽ là một test
  không thể xanh.

- **MAJOR (12-B MAJOR-4) — `verdict()` gán `caught-by-pin` cho một assertion đỏ không liên quan.** Đã sửa **một
  phần**. `is_assertion_red()`, `state()` và `verdict()` nay nhận `preexisting=` — tập test đã đỏ ở lần chạy
  nguyên bản — và chỉ đếm những test đỏ **mới**; một lần chạy mà mọi test đỏ đều đã đỏ sẵn đọc là
  `unresolved-red-baseline`, không bao giờ là “bắt được”, và script thoát mã khác 0. **Phần chưa làm:** `verdict()`
  không truyền `expect_test` cho lần chạy sạch, nên một assertion đỏ của guard thuộc một quy tắc khác vẫn được
  tính là `caught-by-pin`; 12-B đo được đúng ca ấy bằng cách cấy thêm một vi phạm của quy tắc `profile` vào cây.
  Giảm thiểu hiện có là baseline nguyên bản, không phải gán nguyên nhân theo từng quy tắc; verdict
  `caught-by-unrelated-pin` mà 12-B đề nghị chưa được làm.

- **MAJOR (12-B MAJOR-5) — không mutation nào tấn công dạng “bỏ một thư mục con trong vòng lặp của một quy tắc”;
  ba trong mười hai mutation bổ sung của 12-B thoát.** Đã sửa bằng pin, không chỉ bằng mutation: `_PIN_DIRS` gồm
  mười một thư mục và **mỗi** quy tắc có một tệp tổng hợp trong **mọi** thư mục ấy, nên một vòng lặp bỏ qua một
  thư mục con làm pin đỏ bất kể thư mục ấy là gì. Ba mutation mới X19–X21 tấn công đúng dạng ấy ở ba quy tắc khác
  nhau (`_hits()` bỏ `evidence/`, `_missing_verification_refs()` bỏ `data/`, `_missing_log_sections()` bỏ
  `scripts/`); quy tắc dated dùng chính pin ấy nên không cần mutation riêng.

- **MAJOR (12-B MAJOR-6) — mỗi quy tắc chỉ có một probe cố định, nên gỡ một nhánh khác của cùng một regex là vô
  hình; và docstring của harness định nghĩa sai `undetected-but-silent`.** Đã sửa cả hai: mỗi nhánh của mỗi regex
  nhiều nhánh có probe riêng (`PROBE_HITS_PDF`, `_DOCX`, `_DOTTED`, `_PROPOSAL`, `_Q`; `PROBE_PROFILE_FLAG`,
  `_YAML`, `_WORD`, `_LIST`; `PROBE_DATED_JSON`; `PROBE_VERIF_JSONL`, `_HTML`, `_SUFFIXED`, `_ABSOLUTE`;
  `PROBE_ANCHOR_NEAREST`, `_DOTDOT`, `_SPLIT`), mười bảy mutation X01–X17 gỡ đúng một nhánh mỗi cái, và docstring
  nói rõ `undetected-but-silent` là “lần chạy sạch xanh và mọi probe được cấy vẫn đỏ”.

- **MINOR (12-A MINOR-1) — §8.5 nói bộ fast của cây này nhiều hơn bảng hai test, thực tế là bốn.** Đã sửa: câu ấy
  nay kể từng đợt (đợt mười thêm hai test — một trong `test_thesis.py` thuộc cả bộ canh lẫn bộ fast, một trong
  `test_cve_dossier.py` chỉ thuộc bộ fast; đợt mười một thêm hai test nữa trong `test_cve_dossier.py`; đợt mười
  hai sửa tiếp mã, văn xuôi và bộ canh) và nói thẳng rằng số test của các bộ ấy trên cây này không còn là số
  trong bảng. Vế “bộ canh nhiều hơn một so với bảng” — vốn so với một bảng không có hàng bộ canh — đã bị bỏ. Câu
  ấy không gõ con số nào của lần đo trên cây này, vì lần đo ấy xảy ra sau khi báo cáo được viết.

- **MINOR (12-A MINOR-2) — §8.7 khẳng định “mỗi hạng mục có marker `PENDING`”, thực tế chỉ 2/8 hạng mục có.** Đã
  sửa: “Hai hạng mục (phép đo x86_64 và witness/bản dựng) có marker …; sáu hạng mục còn lại là giới hạn phương
  pháp chứ không phải con số còn thiếu, nên không có marker.”

- **MINOR (12-A MINOR-5) — `note` của CVE-2024-13176 khẳng định điều không kiểm được từ dữ liệu đã commit.** Đã
  bỏ mệnh đề “the vendor advisory names the 3.0-3.4 fixes”: không có bản thô nào của advisory OpenSSL trong repo,
  nên `note` chỉ còn nói bảy khoảng phiên bản và bảy bản vá là khoảng có cấu trúc của NVD.

- **MINOR (12-B MINOR-1) — §10.7 chỉ kiểm 15 trong 76 khẳng định, và bỏ sót ba vị trí gọi bằng văn xuôi.** Đã
  sửa: `_PHRASE_BLOCKS` ánh xạ `bảng mốc công bố` → `### 4.0.2`, `bảng đầu chương 6` → `### 6.0.1` (chỉ bảng so
  sánh vulnerable/fixed, không phải cả chương 6) và `Kết luận` → `## 9.`; cụm bị cắt khỏi claim **trước** khi
  đọc số, nên `bảng đầu chương 6` không còn nới thành cả chương; hàng một định danh dùng `all()`, hàng nhiều token
  ([17], [18], [19]) dùng `any()` với điều kiện thiếu ít hơn số khối; và “không dùng” được kiểm là vắng mặt khỏi
  thân báo cáo trước khi giải khối nào.

- **MINOR (12-B MINOR-2, MINOR-3) — `VERIFICATION_REF` không có lookahead nên `.jsonl` và `.txt.bak` lọt, và `//`
  cho phép một đường dẫn tuyệt đối thoát khỏi repo.** Đã sửa: regex lấy **trọn** tên (kể cả `jsonl` và đuôi nối
  thêm) với lookahead chặn việc dừng ở phần mở rộng đầu tiên, và `_missing_verification_refs()` báo mọi tên có
  thành phần rỗng hoặc `..` bất kể tệp có tồn tại phía trên hay không.

- **MINOR (12-B MINOR-4, MINOR-5) — `OLD_PROFILE` bỏ sót sáu dạng, `DELETED_PATHS` bỏ sót bốn dạng.** Đã viết lại
  cả hai danh sách: mỗi nhánh mang cờ không phân biệt hoa thường có phạm vi riêng (`(?i:…)`, không bao giờ là cờ
  toàn cục, vì `_hits()` nối cả danh sách thành một biểu thức), và không nhánh nào bị nhánh khác bao phủ nên gỡ
  bất kỳ nhánh nào cũng thật sự mất một dạng. `OLD_PROFILE` còn năm nhánh: dạng gán (khoá `profile` theo sau bởi
  dấu hai chấm hoặc dấu bằng rồi tới tên profile cũ, có hoặc không có dấu nháy), tên tệp yaml của profile ấy, tên
  profile cũ đứng ngay sau chữ `profile`, thứ tự đảo (tên profile cũ đứng trước chữ `profile`) và danh sách liệt
  kê tên profile chuẩn cùng tên profile cũ ngăn cách bằng dấu phẩy hoặc gạch chéo. `DELETED_PATHS` cũng còn năm
  nhánh: tên thư mục kế hoạch đã bị thay thế, viết có hoặc không có gạch chéo cuối và không khớp tên có gạch nối
  đi sau; bản xuất nhị phân của tài liệu kiến trúc (`security-architecture`) với đuôi `.pdf` hoặc `.docx`, không
  phải nguồn `.md`; module spike viết dạng đường dẫn hay dạng import chấm; bản sao `.docx` của đề bài; và các tệp
  `\bQ\d-[A-Za-z0-9-]+\.md` (hai nhánh cũ gộp thành một, bỏ danh sách hậu tố đóng). Hai dạng **cố ý không thêm** —
  xem gạch đầu dòng riêng. `Plans/old.md` vẫn không khớp vì đó là một tên tệp khác hẳn, không phải một dạng viết
  của cùng một thứ.

- **MINOR (12-B MINOR-8) — comment “a fifth smaller” trong `gen_cve_reference_log.py` sai số (thực tế 9,43 %).**
  Đã sửa: script in tỉ lệ đo được ngay cạnh hai con số, nên không còn con số ước lượng nào trong comment. Tệp log
  đối chiếu không đổi byte.

- **MINOR (12-B MINOR-9) — không test nào tái sinh hay ghim `cve-reference-check-2026-12-19.txt`, và các giá trị
  trong `VERDICTS` lặp lại giá trị mà chính script suy ra.** Đã thêm `lab/tests/test_cve_reference_log.py` (ba
  test): tệp log đã commit phải trùng byte với `render()`, không dòng nào quá 120 cột, và **mọi** giá trị mà
  `VERDICTS` trích dẫn phải có trong phản hồi thô mà verdict ấy dẫn; generator có thêm `check_verdict_sources()`
  và test đòi hai con số ấy bằng nhau, nên cổng của script bao phủ đúng cái test thấy.

- **MINOR (12-B MINOR-10) — sáu khẳng định định lượng trong `note` của `catalog.py` không được test nào ghim.**
  Đã thêm `test_the_structural_claims_the_notes_make_are_read_from_the_nvd_responses`, đọc lại từng con số (73
  mục `affectedData`, 23 tham chiếu Red Hat, các khoảng phiên bản, hai câu trích CERT) từ phản hồi NVD đã commit.

- **MINOR (12-B MINOR-11) — `CVE-2026-26007` là `class_synthetic` nhưng vẫn mang `evidence.relative_path`, và test
  bỏ qua mọi dossier không phải `real_build`.** Đã sửa: `test_committed_dossiers_point_at_real_evidence` nay kiểm
  **mọi** dossier có `relative_path` (tệp tồn tại và khác 0 byte), không chỉ `real_build`.

- **MINOR (12-B MINOR-13) — bốn import thừa trong các tệp test đang đóng vai trò pin.** Đã xoá `sha256_file`,
  `timing` và `subprocess`; `discriminant_ok` nay được **gọi thật** để đối chiếu trường JSON `discriminant_ok` với
  hàm tính toán, thay vì chỉ đọc trường ấy.

- **NIT (12-A NIT-1) — từ bị lặp “real OpenSSL OpenSSL 3.0.15”.** Đã sửa: `_build_label()` chỉ thêm tên thư viện
  khi chuỗi phiên bản của bản ghi chưa nêu nó.

- **NIT (12-A NIT-2) — cùng một con số viết hai kiểu (`~40.000` và `40 000`).** Đã sửa hai chỗ `~40.000` thành
  `~40 000`. Chuỗi median thì **cố ý không theo đề xuất** — xem gạch đầu dòng riêng.

- **NIT (12-A NIT-3, NIT-4) — hai câu lệch.** §8.7 nay ghi “mục 4.3.6 và mục 6.4” như phụ lục; §3.4 Lớp 1 nêu đủ
  ba hồ sơ giữ `CWE-20` (`CVE-2015-7940`, `CVE-2016-9121`, `CVE-2019-9155`) thay vì một, và nói rằng NVD ghi khác
  ở cả ba.

- **NIT (12-A NIT-5) — cấu trúc tiêu đề không đồng nhất.** Đã sửa: mọi `##` mang số chương (`## 1.` … `## 10.`),
  năm `###` trước đây không số nay là `### 2.10`, `### 4.0.1`, `### 4.0.2`, `### 6.0.1`, `### 8.0`, và tiêu đề
  chương 6 thành `## 6. CVE lịch sử (7 CVE)`. Nhãn `CVE historical` được giữ ở những chỗ nó là tên một
  gate/track/ADR/mục portfolio/demo/slide chứ không phải tiêu đề chương; `lab/reporting/portfolio.py` và
  `docs/report/portfolio.md` không bị đổi tên hay đánh số lại.

- **NIT (12-A NIT-6) — miễn trừ `CLOSING_COMMIT_MARK` là vô điều kiện.** Đã siết: dấu phải nằm trên **đúng dòng**
  mang tham chiếu, tệp log phải là `final-tree-guard-2026-12-19.txt`, và số mục phải là mục kế tiếp mà tệp log
  ấy cho phép (`_next_section`). Hai mutation mới A11 và A12 tấn công chính hai điều kiện sau, mỗi cái với probe
  là câu mà chính sự siết ấy giữ ngoài.

- **NIT (12-B NIT-1) — `_GAP` không có mutation nào.** Đã thêm X22 (nới `_GAP` cho hai lần xuống dòng) và X23
  (siết `_GAP` về không lần xuống dòng). X22 **không khai báo probe** vì nó chỉ thêm báo cáo chứ không làm câm
  hình dạng nào; bằng chứng của nó là pin dòng trống. X23 khai báo probe tham chiếu cắt dòng.

- **NIT (12-B NIT-2) — kiểm tra “cây bẩn” của harness chỉ đọc stdout, nên trên một cây không phải git nó lặng lẽ
  cho qua.** Đã sửa: `git status` và `git rev-parse` được kiểm `returncode`, và script thoát với thông báo rõ khi
  một trong hai lệnh hỏng.

- **NIT (12-B NIT-3) — ba biến/tham số không dùng.** Đã sửa: `r2` được dùng thật trong assert nonce dùng chung;
  `tmp_path` bị bỏ khỏi `test_d6_builder_python_fallback_has_no_cycles`; `_evidence_for()` bỏ tham số `cve` (hàm
  chưa bao giờ đọc nó). Bỏ tham số làm hỏng một lời gọi hai đối số trong `lab/tests/test_eplus_integration.py` —
  tệp nằm ngoài bộ canh lẫn bộ corpus nên chỉ bộ fast bắt được; lời gọi ấy đã sửa thành `_evidence_for(att)`.

- **Hai chỗ cố ý không mở rộng.** `security-architecture.md` không được thêm vào `DELETED_PATHS` vì bản Markdown
  ấy **tồn tại** và được nêu ở 25 chỗ trong 9 tệp của walk; thêm nó sẽ làm cây đã commit đỏ ngay lập tức. Dạng
  trích dẫn `` the `vulnerable` profile `` không được thêm vào `OLD_PROFILE` vì một lý do khác: tệp log canh là
  hồ sơ đã đóng và nó trích nguyên văn thông điệp assertion của chính guard, thông điệp ấy chứa đúng chuỗi ấy,
  nên nhánh mới sẽ làm cây đã commit đỏ. Cả hai được đo trước khi quyết định (mở rộng `OLD_PROFILE` bắt được
  14/14 dạng thử, trong khi cây giữ nguyên chỉ bắt 13/14), rồi thu lại; chúng nằm trong danh sách điểm mù ở gạch
  đầu dòng kế.

- **Điểm mù của quy tắc mục-log (12-B MINOR-6 và MINOR-7).** Quy tắc chỉ khớp khi chữ `mục` viết thường, đứng
  liền số, và đi kèm một trong năm giới từ `của|trong|trên|tại|ở`; nó **không** thấy chữ hoa `Mục`, một lần
  xuống dòng giữa `mục` và số, giới từ `vào`, dải en-dash `mục 6–7`, danh sách phối hợp `mục 3 và mục 5.3`, hay
  sở chỉ `mục 7 ấy`. Đợt này **không** mở rộng quy tắc: mở rộng làm tăng số khẳng định mà guard phải phán quyết
  mà không có pin nào chứng minh phần mở rộng ấy đúng, trong khi cả 15 ca đo được trên cây này đều là khẳng định
  đúng. Đo lại bằng chính walk của guard trên cây này, **trước khi mục này được thêm vào**: 583 tệp được đọc,
  70 khẳng định khớp `LOG_SECTION_REF`, và **15** ca “mục N” nêu tệp log trong 70 ký tự kế tiếp mà quy tắc không
  khớp — trùng đúng con số 12-B đo trên bản chụp của họ, và cả 15 ca đều trỏ tới một mục có thật. Sau khi chính
  mục này được thêm vào, walk đọc 583 tệp, khớp **77** khẳng định và vẫn còn đúng **15** ca: bảy tham chiếu
  mục-log mà chính mục này viết đều dùng dạng quy tắc nhìn thấy — bốn tới mục 10, hai tới mục 9 và một tới
  mục 8.3 — nên nó không thêm ca mù nào. §8.14 không bị sửa (hồ sơ đã đóng); docstring của guard trỏ người đọc
  tới chính mục này.

- **Chuỗi median của D7: cố ý lệch đề xuất của 12-A NIT-2.** 12-A đề nghị đổi `5.158 ms vs 5.152 ms` thành
  `5,158 ms vs 5,152 ms`. Chuỗi ấy là `attempt.reason` của dossier, được trích nguyên văn vào bảng D7 của báo
  cáo, nên nó là một artifact đã commit chứ không phải văn xuôi. `_ns()` nay in đúng đơn vị mà bản ghi lưu, với
  cách nhóm nghìn bằng khoảng trắng của báo cáo: `median 5 157 560 ns vs 5 152 320 ns`. Viết theo mili-giây với
  dấu phẩy thập phân sẽ đặt hai quy ước vào cùng một câu tiếng Anh (`5,158 ms` là 5,158 ms theo quy ước tiếng
  Việt của báo cáo và 5 158 ms theo quy ước kia), nên độ lệch là có chủ đích và được ghi trong docstring của hàm.

- **Bộ canh thử đột biến sau đợt này.** Bộ canh có **70 mutation** và **11 thư mục** mà mutation nhắm tới; các lần
  chạy đối chứng là hợp của ma trận 11 thư mục × 5 probe mặc định và mọi probe riêng mà bảng mutation khai báo.
  Mười bảy mutation mới X01–X17 gỡ đúng một nhánh regex hoặc đổi cách resolve nickname; X18–X21 tấn công dạng
  “bỏ một thư mục con”; X22–X23 tấn công `_GAP` ở cả hai chiều. Hai mutation (X16 và X22) **không khai báo probe**
  vì chúng chỉ thêm báo cáo chứ không làm câm hình dạng nào — bằng chứng của chúng là pin, và verdict của chúng
  vì thế không bao giờ là `ESCAPE`. Kết quả đo của bộ canh này trên cây đã commit nằm ở
  mục 10 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này); `results.json` thô không
  commit được vì nó chứa đường dẫn của máy đo.

- **Độ dài báo cáo sau khi tái sinh (đợt mười hai).** `report.md` dài **39 410 từ** (đầu đề 124 + thân chính
  chương 1–9: 35 433 + phụ lục chương 10: 3 853), 335 dòng bảng và 9 hình — dài hơn 171 từ so với cây `b40bf9f`
  (39 239 từ): chương 2 +5, chương 3 +12, chương 4 +5, chương 6 +5, chương 7 +60, chương 8 +73, và 11 từ nằm ở
  chính các tiêu đề chương (mỗi tiêu đề `##` thêm một số thứ tự, chương 6 thêm hai vì `CVE historical` thành
  `CVE lịch sử`). Ở định dạng dày đặc (652 từ/trang) báo cáo dài 60,44 trang, tức vượt cận trên của dải 40–60
  trang 0,44 trang; ngưỡng mật độ trang còn 657–985 từ/trang. Các con số ấy đã được cập nhật trong
  `docs/report/README.md` và `docs/experiments/acceptance.md`.

- **Tái sinh ổn định.** `report.md` và tệp log đối chiếu CVE đều được sinh lại và cho cùng một tệp byte với bản
  đang nằm trong cây (`report.md` 39 410 từ, 251 669 byte, 1 517 dòng; tệp log đối chiếu 258 dòng, 22 716 byte
  tức 20 573 ký tự, dòng dài nhất dưới 120 cột). Bảy dossier D7 và `summary.json` được dựng lại từ chính tệp
  attempt đã capture cộng với `openssl_timing.attempt()` và trùng byte với cả tám tệp trong
  `data/public-corpus/D7/`; chỉ `registry.json` đổi `generated_at`, đúng như một trường dấu thời gian phải làm.

- **Đã kiểm lại và không đổi:** `data/public-corpus/D7/summary.json` vẫn là 2 `reproduced` / 3
  `partially_reproduced` / 1 `literature_only` / 1 `blocked`; `evidence/` không đổi (46 mục, `git_commit` vẫn là
  `45eb7f4`, `source_runs_git_commit` vẫn là `2b6c806`); ba marker `PENDING` có tên vẫn mở;
  `docs/report/portfolio.md` và `docs/report/figures/` không bị đụng tới; và các mục đã đóng của chính tệp này
  (dòng 1–1465) trùng byte với `2eb5bf2`.

- **Những gì đợt này không sửa hoặc không kiểm được.** Job `compose-smoke` vẫn chưa bao giờ chạy trên runner
  GitHub thật; phép đo Track F x86_64 ghim lõi vẫn không làm được trên host aarch64; kết quả solver trên D8 vẫn
  chỉ nằm ở test (10-B NIT-7); hai bản rà soát 12-A và 12-B chạy ngoài repo nên log của chúng không commit;
  12-A không kiểm được `make smoke`, `make verify-images`, `make cycle`, bộ forge/TS/backend-live, nội dung hai
  submodule `contracts/lib/*`, và không đọc trực tiếp cây làm việc của repo thật; 12-B không kiểm được nội dung
  bốn URL nguồn không phải NVD, các bảng hình ảnh nhúng trong tệp `.docx` của đề bài, và hành vi của guard trên
  cây git thật (bản chụp của họ không phải git repo). Đợt này cũng không sửa những thứ 12-B nêu mà cần một
  quyết định thiết kế: verdict `caught-by-unrelated-pin` (12-B MAJOR-4) và việc commit `results.json` thô của
  bộ canh thử đột biến (12-B MINOR-12).

- **Commit của đợt mười hai.** Commit này chứa mã (`lab/cve/catalog.py`, `lab/cve/reproductions/openssl_timing.py`,
  `lab/cve/run_h.py`, `lab/reporting/thesis.py`, `lab/tests/test_corpus_d1_d6.py`,
  `lab/tests/test_corpus_registry.py`, `lab/tests/test_cve_dossier.py`, `lab/tests/test_cve_reference_log.py`,
  `lab/tests/test_cve_repro_logic.py`, `lab/tests/test_cve_run_h.py`, `lab/tests/test_eplus_integration.py`,
  `lab/tests/test_no_dangling_refs.py`,
  `lab/tests/test_thesis.py`, `lab/tests/test_work_factor.py`, `scripts/docs/gen_cve_reference_log.py`,
  `scripts/tests/guard_mutation_harness.py`, `evidence/extract_evidence.py`), hai hồ sơ D7 và `registry.json`
  được sinh lại, sáu chương văn xuôi (`prose/02`, `prose/03`, `prose/04`, `prose/06`, `prose/07`, `prose/08`)
  được sửa, `report.md` được tái sinh, các con số gõ tay được làm mới trong `docs/report/README.md`,
  `docs/report/security-architecture.md`, `docs/requirements/requirements-map.md`,
  `docs/experiments/acceptance.md`, `docs/experiments/track-h.md` và `docs/adr/0010-track-f-timing.md`, và chính
  mục này. So với cây `2eb5bf2`, cây này thêm tám test và không bớt test nào: ba trong
  `lab/tests/test_cve_reference_log.py` (tệp mới), ba trong `lab/tests/test_cve_dossier.py`, một trong
  `lab/tests/test_cve_repro_logic.py` và một trong `lab/tests/test_cve_run_h.py`.
  Bộ canh báo cáo và bộ fast được chạy lại trên chính cây đã commit sinh ra `report.md`; log của lần chạy ấy là
  mục 10 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này), được thêm ở commit đóng ngay
  sau đó cùng một gạch đầu dòng nói rằng cây đóng tự nó không có lần chạy nào được commit.

- **Cây đóng của đợt mười hai không có lần chạy nào của chính nó.** Lần chạy đo của đợt này nằm ở
  mục 10 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này),
  được đo trên cây `c5b2230` — chính cây sinh ra `report.md` của đợt này — chứ không phải trên cây đóng: bộ
  canh báo cáo, bộ fast, bộ slow, hai test on-chain, bộ TS, bộ corpus, bộ canh thử đột biến và ba phép thử
  §10.7 đều chạy trên `c5b2230`. Cây đóng chỉ thêm phần 10 vào tệp log canh và chính gạch đầu dòng này, nên
  nó không có lần chạy nào được commit; lần chạy trên nó là việc của đợt sau.

### 8.20 Đợt rà soát độc lập thứ mười ba (20/12/2026) — trên `87155fc`

Sau commit `87155fc` (commit đóng đợt mười hai), ba agent rà soát **chỉ đọc** chạy độc lập trên chính cây đó. 13-A đối
chiếu từng con số của báo cáo, của tệp log canh và của hai tệp tài liệu tự đánh giá với tệp đã commit (tái lập độ dài báo
cáo, bảy đính chính của §10.2, phân bố verdict của bộ canh thử đột biến, số test, hash của artifact). 13-B rà soát mã,
test, bộ canh thử đột biến, `lab/cve/run_h.py`, `lab/reporting/thesis.py` và CI. 13-C đối chiếu từng yêu cầu của hai bản đề
bài với tệp, dữ liệu và artifact thật (33 hàng yêu cầu, tự tính lại hash của 25 artifact registry và 46 mục evidence). Kết
quả: 13-A **0 BLOCKER / 0 MAJOR / 2 MINOR / 3 NIT**; 13-B **0 MAJOR / 7 MINOR / 8 NIT**; 13-C **3 MAJOR / 8 MINOR–NIT**.
Log của ba bản rà soát **không** được commit (chúng nằm ngoài repo), nên mục này không trích số đo nào từ chúng; bằng chứng
đo của cây mang các sửa đổi ấy là mục 11 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này), đo trên
chính cây đã commit sinh ra `report.md`.

- **Ba MAJOR của 13-C là ba khoảng trống của đề bài, và đợt này đóng cả ba.** [13C-1] `requirements-map.md` ghi REQ-21
  `done` trong khi hai công cụ đối chiếu ngoài (bdd-predicate và BreakingECDSAwithLLL) không chạy được trong lab
  (`external_status = "unavailable"`): hàng ấy đã hạ thành `partial`; đợt này chạy thật **một** trong hai công cụ ấy ngoài
  lab (mục 10.10 của báo cáo, log `docs/report/verification/external-crosscheck-2026-12-20.txt`, script
  `scripts/tests/external_crosscheck.py`) và ghi lại đúng phần còn thiếu (bdd-predicate). [13C-2] bộ hồi quy
  `ctf-benchmarks/` theo sáu cấu hình CTF của P§8.2 chưa tồn tại và không có ghi chú sai lệch: đợt này dựng thư mục ấy
  (sáu cấu hình JSON, `lab/track_e/ctf_benchmarks.py`, test và tài liệu `docs/experiments/ctf-benchmarks.md`). [13C-3] yêu
  cầu đối chiếu ba tài liệu (†) trên DBLP/IACR chưa làm: đợt này làm và commit log
  `docs/report/verification/dblp-iacr-reference-check-2026-12-20.txt`, thêm mục 10.8 vào phụ lục và sửa hai chỗ văn xuôi
  nói rằng các con số mốc công bố "chưa được kiểm chứng". Ba tài liệu (†) thuộc danh mục của **bản đề xuất**, không phải 19
  nguồn của bản Revised, nên chúng có mục riêng ở 10.8 thay vì thêm hàng vào bảng 10.7 (bảng ấy được test đối chiếu từng
  hàng với nội dung báo cáo).

- **[13C-4] MINOR — `docs/spec/README.md:44` dẫn một test không tồn tại.** Đã thêm
  `test_makefile_exposes_7_11_contract` vào `lab/tests/test_ops_config.py` (kiểm đúng sáu lệnh `make` mà §7.11 nêu), nên
  dòng dẫn ấy nay đúng.

- **[13C-5] MINOR — V05/REQ-29 ghi `done` cho "báo cáo 40–60 trang" trong khi chính hàng ấy cho thấy báo cáo vượt cận trên.**
  Đã đổi thành `partial`. Đợt này thêm đường xuất `scripts/docs/export_report.py` (Word + PDF, ảnh nhúng, bảng rộng ở trang
  ngang) và đo số trang thật của PDF; số đo ấy nằm ở `docs/report/README.md` cùng cách quy đổi, vì báo cáo không tự nhận
  con số trang. Mục 10.9 của báo cáo giải thích phép đo và những gì nó không cho biết.

- **[13C-6] MINOR — checklist mục 10 dẫn `cpu_cycles` của D6 làm bằng chứng cho "CPU cycles … reported".** Đã ghi rõ trong
  chính hàng ấy rằng cột `cpu_cycles` của D6 là tick `cntvct_el0` (metadata của D6 ghi "not core cycles"), còn D2 mới là
  `perf_event_open(PERF_COUNT_HW_CPU_CYCLES)`.

- **[13C-7] MINOR — REQ-15 ghi `done` cho "ground truth chỉ evaluator đọc" mà không nêu phạm vi.** Đã ghi rõ ranh giới tiến
  trình chỉ áp dụng cho track A và D; E/F/G gọi solver trong cùng tiến trình và bù bằng kiểm chứng toán học.

- **[13C-8] MINOR — REQ-30 ghi `done` kèm "runs/ (failed/timed_out giữ nguyên)" nhưng không có run nào ở trạng thái đó.**
  Đã ghi rõ: 90 run trong `evidence/run-index.json` đều `completed`, thất bại chỉ được giữ ở mức dòng sweep
  (`failures_kept = true`), và `runs/` bị `.gitignore` nên bản clone sạch chỉ có `evidence/`.

- **[13C-9] MINOR — checklist mục 12 ghi `met` cho phạm vi cao học trong khi Revised §14 còn yêu cầu ablation.** Đợt này thêm
  thí nghiệm ablation cho chuỗi tấn công lattice của Track E (`lab/track_e/ablation.py`, kết quả ở
  `docs/experiments/data/track-e-ablation-2026-12-20.json`, bảng ở mục 4.2.6) và cập nhật hàng ấy.

- **[13C-10] và [13C-11] NIT — REQ-10.** Đã tách rõ trong hàng: job `compose-smoke` chưa từng chạy trên runner GitHub, và cấu
  trúc thư mục thực tế khác tên trong P§7.1 (kèm ánh xạ tên).

- **Hai MINOR + ba NIT của 13-A.** [13A-1] (REQ-26 vẫn viết số TPM-FAIL theo kiểu dấu chấm ngăn nghìn) — đã đổi sang
  `~40 000`; §8.19 nói "đã sửa hai chỗ", đúng ra là ba chỗ. [13A-2] (docstring của `test_cve_dossier.py` mô tả sai chính
  test vừa sửa) — đã viết lại thành "need not" và nêu `CVE-2026-26007` là ví dụ ngược lại. [13A-3] (dòng 2263 của tệp log
  canh chép nhầm chú thích script của mục 9), [13A-4] (`independent-review.md:1694` nói "chỉ `registry.json` đổi
  `generated_at`" trong khi diff có 5 dòng) và [13A-5] (`independent-review.md:1697` nói "`evidence/` không đổi" quá rộng) —
  đính chính tại đây, vì các dòng ấy thuộc phần đã đóng của hai tệp: mục 10 do appender của **mục 10** thêm vào (không phải
  của mục 9); `registry.json` đổi `generated_at` cộng `sha256`/`size` của hai dossier D7 đã sửa (2889 → 2982 byte và
  2773 → 2807 byte); `evidence/index.json` và 46 mục không đổi, còn `evidence/extract_evidence.py` chỉ bỏ một
  `import subprocess` thừa.

- **Bảy MINOR + tám NIT của 13-B.** Đã sửa: [13B-7] (nhánh "probe bị bỏ qua" không bao giờ chạy tới — xoá, thay bằng chú
  thích), [13B-8] (dòng tổng kết của harness không đếm `undetected-but-silent` — nay in thêm số và danh sách id), [13B-11]
  (`run_h.py` ghi registry vào repo kể cả khi `--out` trỏ đi nơi khác — `build_registry`/`write_registry` nhận thêm tham số
  `corpus_root` tương thích ngược, registry mô tả đúng cây `out`), [13B-12] (chế độ `committed` hạ cấp im lặng khi dossier
  thiếu khoá `attempt` — nay `SystemExit`), [13B-13] (lọc phiên bản bằng so sánh chuỗi — đổi sang tuple số nguyên), [13B-14]
  (`_split_head` chỉ khớp `### N.0 ` có dấu cách — nới regex, và thêm các khẳng định thứ tự cho chương 4 và 6
  vào test `test_thesis_marks_author_prose` sẵn có, vì một test cấp cao mới sẽ đổi số test mà chính báo cáo in ra), [13B-15] (CI không chạy
  harness hay ba probe §10.7 — thêm hai target `make guard-mutation` và `make reference-probes`; **không** sửa
  `.github/workflows/ci.yml`, vì job `containers` mount từng thư mục ở chế độ chỉ đọc nên harness không thể ghi và ta không
  kiểm được CI trên nhánh này).

- **Tám phát hiện của 13-B còn lại là giới hạn đã ghi, không sửa trong đợt này** (quyết định của đợt này là giữ nguyên
  regex của bộ canh; mở rộng chúng cần thêm violation tổng hợp và thêm mutation của harness):
  [13B-1] quy tắc mục-log chưa thấy ba dạng đảo/đồng vị (nêu tệp log trước rồi mới tới số mục; dạng "§N, log `<đường
  dẫn>`"; phối hợp với nickname) — sáu ca trong `independent-review.md` hiện đều trỏ tới mục có thật;
  [13B-2] lookahead chặn dấu chấm câu đứng ngay sau tên nên tham chiếu viết cuối câu không được thấy (cây đã commit có 0
  dòng dạng này); [13B-3] nhánh module spike không có ranh giới cuối (ví dụ `lab/spike` + `s` + `foo` viết tách, vì viết liền
  thì chính bộ canh báo mục này); [13B-4] quy tắc tệp theo gate
  và glob của `test_deleted_files_stay_deleted` chỉ phủ gate một chữ số (lịch sử git mới có Q1–Q6); [13B-5] `OLD_PROFILE`
  không thấy dạng danh sách có ngoặc vuông, khoá `profile_name:` và câu "profile named …"; [13B-6] guard tự ghi vào cây
  (decoy dưới `runs/`) và đọc cứng `final-measurement-2026-12-19.txt`; [13B-9] mutation và probe của harness được ghi thẳng
  vào cây làm việc, chỉ `finally` khôi phục; [13B-10] `verdict()` vẫn không truyền `expect_test` cho lần chạy sạch (đã ghi
  từ §8.19).

- **Giao diện.** Đợt này nâng cấp cả hai mặt giao diện mà không đổi hợp đồng nào. **DApp** (`apps/dapp/**`): thêm liên kết
  bỏ qua điều hướng, vùng `<main id="main" tabIndex={-1}>`, điều hướng bàn phím mũi tên/Home/End, vùng view `aria-live`,
  nút chế độ sáng/tối (`localStorage` khoá `ecclab.theme`, `try/catch`, `aria-pressed`), `Spinner` và khung xương; thêm bốn
  tệp test a11y, `styles.test.ts` và hai tệp test của theme (`theme/ThemeToggle.test.tsx`,
  `theme/theme.test.ts`). Mọi hợp đồng cũ vẫn xanh: đúng một `<select aria-label="lọc theo profile"` và không
  `fetch(` trong `LabResults.tsx`, không `XMLHttpRequest`/`axios`/`sendBeacon` trong `apps/dapp/src`, không POST mới (hai
  POST sẵn có nằm ở `auth/useSession.ts` và `lib/submit.ts`, không nằm trong diff), khoá dev của anvil vẫn là chunk tải lười.
  **Dashboard lab** (`lab/reporting/dashboard.py`): thêm thẻ tóm tắt, lọc và sắp xếp cột bằng vanilla JS, `<details>` cho
  từng run, thư viện hình tải lười, chế độ tối và stylesheet in ấn; bản dựng lại từ `evidence/run-index.json` là tất định
  (123 329 ký tự) và chứa 8 nút, 3 `<select>`, 90 `<details>`, 181 `<tr>`, 90 `<td class="s-completed">`, 4 thẻ tóm tắt,
  1 `<noscript>` và **0** `<form>`/`fetch(`/`XMLHttpRequest`/`sendBeacon`/`WebSocket`/`<iframe`/URL ngoài — tức vẫn chỉ đọc.
  `lab/reporting/portfolio.py` không bị sửa.

- **Sơ đồ mô hình tổng quát.** `lab/reporting/model_overview.py` sinh `docs/report/figures/model-overview.png|svg`
  (4284×2796 px, 624 510 byte; SVG 48 061 byte) cùng `docs/report/model-overview.md`. Hình là **sơ đồ dẫn xuất**, không ai
  gõ tay: nó ghép chín bước × bốn track, hộp `W_eff`, dòng corpus → run → cycle → dossier và luồng pipeline, được kiểm bằng
  `lab/tests/test_model_overview.py` (8 test). Hình hiện ở mục 8.0 của báo cáo (danh sách hình sinh từ `docs/report/figures/*.png`,
  nay là 10 hình) và được giải thích ở mục 1.5.

- **Những gì đợt này không sửa hoặc không kiểm được.** Bốn thứ không kiểm lại được trên cây này vẫn giữ nguyên như §8.19 đã
  ghi: đoạn log bốn dòng của phép quét trùng hợp, kết quả M1/M2 của log kiểm đột biến, host macOS của Baseline A và lần
  chạy cô lập stack sống ngày 18/12. 13-C liệt kê chín khoảng trống không đóng được trên máy này: Track F trên x86_64 có
  core ghim và RDTSC, witness SECT thật cho pyca, build/oracle OpenPGP.js cho CVE-2019-9155, phủ CRT 256 bit đầy đủ cho
  P-256, cô lập truth ở mức container cho E/F/G, chạy script clean-rebuild, kiểm chứng bên thứ ba cho bảy hồ sơ CVE, slide
  và video demo, và định dạng nộp 40–60 trang cuối cùng. Phép đối chiếu bằng công cụ ngoài chạy ngoài lab (image tạm, bản
  clone công cụ, cần mạng) nên không nằm trong CI, và bdd-predicate vẫn chưa chạy. Job `compose-smoke` vẫn chưa từng chạy
  trên runner GitHub vì nhánh chưa có pull request. Log của ba bản rà soát 13-A/13-B/13-C không được commit.

- **Commit của đợt mười ba.** Commit `03090faafb61b4475bdd6e06e03eeef4da1ffea2` chứa mã (`lab/corpus/registry.py`, `lab/cve/run_h.py`,
  `lab/reporting/dashboard.py`, `lab/reporting/model_overview.py`, `lab/reporting/thesis.py`,
  `lab/tests/test_ctf_benchmarks.py`, `lab/tests/test_cve_dossier.py`, `lab/tests/test_cve_run_h.py`,
  `lab/tests/test_dashboard.py`, `lab/tests/test_external_crosscheck.py`, `lab/tests/test_model_overview.py`,
  `lab/tests/test_ops_config.py`, `lab/tests/test_thesis.py`, `lab/tests/test_track_e_ablation.py`,
  `lab/track_e/ablation.py`, `lab/track_e/ctf_benchmarks.py`, `scripts/docs/export_report.py`,
  `scripts/tests/external_crosscheck.py`, `scripts/tests/guard_mutation_harness.py`, `apps/dapp/src/**`), sáu cấu hình
  `ctf-benchmarks/` cùng tài liệu của chúng, dữ liệu ablation, sơ đồ mô hình tổng quát, ba tệp log kiểm chứng mới,
  `Makefile` và `.github/workflows/ci.yml`, bốn chương văn xuôi được sửa (`prose/01`, `prose/04`, `prose/08`,
  `prose/10`), `report.md` và `portfolio.md` được tái sinh, các con số gõ tay được làm mới trong
  `docs/report/README.md`, `docs/report/slides-outline.md`, `docs/requirements/requirements-map.md`,
  `docs/experiments/acceptance.md` và `docs/spec/checklist.md`, và chính mục này.
  So với cây `87155fc`, cây này thêm `46` test ở bộ fast; bộ canh báo cáo giữ nguyên 47 test.

- **Cây đóng của đợt mười ba không có lần chạy nào của chính nó.** Lần chạy đo của đợt này nằm ở
  mục 11 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này),
  được đo trên cây `03090fa` — chính cây sinh ra `report.md` của đợt này — chứ không phải trên cây đóng: bộ canh báo
  cáo, bộ fast, bộ slow, hai test on-chain, bộ TS, bộ corpus, bộ canh thử đột biến và ba phép thử §10.7 đều chạy trên
  `03090fa`. Cây đóng chỉ thêm phần 11 vào tệp log canh, mục 8.20 này và chính gạch đầu dòng này, nên nó không có lần
  chạy nào được commit; lần chạy trên nó là việc của đợt sau.

### 8.21 Đợt rà soát độc lập thứ mười bốn (20/12/2026) — trên `221b146`

Sau commit `221b146` (commit đóng đợt mười ba), ba agent rà soát **chỉ đọc** chạy độc lập trên chính cây đó. 14-A đối
chiếu từng con số của báo cáo, của tệp log canh và của các bảng tự đánh giá với tệp đã commit (độ phủ hai bản đặc tả
48 mục: 41 VERIFIED · 2 OVERSTATED · 1 MISSING · 4 không kiểm tĩnh được; bảng REQ 31 mục: 28 VERIFIED · 3 OVERSTATED;
checklist 18/18). 14-B rà soát mã, test, bộ canh thử đột biến và CI. 14-C đối chiếu từng yêu cầu của hai bản đề bài với
tệp, dữ liệu và artifact thật, rồi đối chiếu lại trạng thái trên cây `487aad2`. Kết quả: 14-A **4 MAJOR / 6 MINOR /
3 NIT** (13 phát hiện); 14-B **7 MAJOR / 120 MINOR / 99 NIT** (226 phát hiện); 14-C **2 MAJOR / 7 MINOR / 8 NIT** (17
phát hiện) cộng ba retraction. Tám agent sửa mã (fix-f, fix-be, fix-sol, fix-e, fix-misc, add-corpus, add-rep,
add-cve) phụ trách 195 phát hiện của 14-B; 31 phát hiện còn lại do chính các commit "Đợt 14 (mã)" xử lý. Ba bản rà
soát và tám báo cáo sửa **không** được commit (chúng nằm ngoài repo), nên mục này chỉ nêu tổng số và trạng thái của
chúng; mọi số đo dẫn ở đây đều nằm trong các tệp log đã commit, liệt kê ở gạch đầu dòng "Commit của đợt mười bốn".

- **Mười ba phát hiện của 14-A đều đã đóng.** Tám phát hiện đã sửa trong w14: [14A-1] (hai dòng đầu của
  `requirements-map.md` nêu rõ chỉ có hai tệp đề bài trong repo) — nhưng còn sót một câu "Trạng thái mặc định:
  `planned`" trong khi cả tệp không còn hàng nào dùng `planned`; câu ấy đã bỏ ở commit tài liệu này; [14A-2] (khối
  39 410 từ của `acceptance.md` được dán nhãn ảnh chụp lịch sử của commit `c5b2230`); [14A-5] và [14A-6] (sai lệch
  "3 vs 6 profile" và thiếu `lab/signers/` cùng SageMath được ghi trong bảng); [14A-8] (REQ-21 nói rõ cấu hình biên
  128 bit đã biết với N=3, nơi công cụ ngoài chỉ đúng 3/5 trong khi solver nội bộ đúng 5/5); [14A-9] (REQ-22 dẫn
  `evidence/track-f/20261219T034715Z/` thay vì thư mục `runs/` bị `.gitignore`); [14A-10] (REQ-26 dẫn hai tệp log đối
  chiếu mốc công bố); [14A-12] (mã `OPS11`–`OPS15` được ghi là nhãn của tài liệu nguồn chưa commit). [14A-11] (thiếu
  bảng ánh xạ cho §14 "Undergraduate vs Graduate Scope") đóng bằng commit S1 `d30ca21`, thêm bảng sáu hàng ngay dưới
  bảng §13 của `docs/spec/checklist.md`. Bốn phát hiện còn lại đóng bằng commit tài liệu này: [14A-3] (số test "hiện
  hành" đã cũ — bảng REQ, `docs/report/README.md` và `docs/experiments/acceptance.md` nay trỏ về lần chạy 20/12 trên
  cây `72cf1ed`), [14A-4] (REQ-28 ghi `done` trong khi gate chỉ `code-complete` — REQ-28 và V04 nay cùng là `done` vì
  khoan clean-rebuild đã chạy trọn vẹn trên bản clone sạch, còn V03 thành `partial` vì job `compose-smoke` chưa chạy
  trên runner), [14A-7] (driver sinh ra số đo không phải driver đang commit — `README.md` của thư mục
  `external-crosscheck-2026-12-20/` nay có mục nêu đúng ba khác biệt đo được) và [14A-13] (log `.txt` vẫn nói JSON thô
  nằm ngoài repo trong khi `README.md` nói đã commit — câu thứ hai đã đổi). Ba hàng REQ mà rà soát A gọi là OVERSTATED
  cũng đóng: REQ-27 đã là `partial` từ w14, REQ-09 viết lại theo đúng câu thay thế của rà soát A, REQ-28 như trên.

- **226 phát hiện của 14-B: 212 đã sửa, 11 hoãn có lý do, 1 không phải lỗi, 1 sửa một phần, 1 ghi thành giới hạn đã
  biết.** Tám báo cáo sửa phụ trách 195 phát hiện: fix-f 17 (13 sửa · 4 hoãn), fix-be 36 (34 · 2), fix-sol 25 (24 · 1),
  fix-e 22 (21 · 1 không phải lỗi), fix-misc 15 (15 · 0), add-corpus 32 (30 · 2), add-rep 33 (32 · 1) và add-cve 15
  (12 · 1 một phần · 2). [14B-179] hoãn trong add-rep nhưng đã sửa sau đó bằng commit `4fd2e6d`. Ba mươi mốt phát
  hiện không có hàng trong báo cáo sửa: ba mươi do chính các commit "Đợt 14 (mã)" xử lý — `20ec505` (14B-1…7,
  14B-70…77, 14B-102, 14B-135, 14B-138), `398d7df` (14B-84, 14B-85, 14B-86, 14B-87, 14B-95, 14B-140, 14B-141,
  14B-144, 14B-145) và `7585e49` (14B-142, 14B-143, 14B-146) — và [14B-83] (bốn lời gọi container phía host bind-mount
  cả worktree, phơi `runtime/secrets/**` và `deploy/certs/edge.key`) **không sửa**: `Makefile` ghi nó thành giới hạn đã
  biết. Mười một phát hiện hoãn, mỗi cái vì nó sẽ làm lệch bằng chứng đã commit hoặc nằm ngoài phạm vi được phép sửa:
  [14B-23] (nhãn `"order": "interleaved"` nằm trong bốn artifact đã commit và được trích nguyên văn ở bốn chỗ trong tài
  liệu), [14B-26] (đổi quy trình đo sẽ đổi số của record D6 đã commit), [14B-32] (đổi công thức cỡ hiệu ứng sẽ đổi
  `effect_size` của năm tệp artifact Track F), [14B-62] (xoá `createSession` sẽ xoá ba test của nó), [14B-63] (bước
  build nằm trong `.github/**`), [14B-104] (giá trị `build` nằm trong bốn artifact đã commit), [14B-134] (nửa tmpfs đã
  sửa, phần `chmod -R a+rwX` của `foundry.Dockerfile` hoãn), [14B-147] (`build_d2` chưa có test nào gọi, ngoài phạm vi
  được phép sửa), [14B-187] (đếm thêm phép nhân sẽ đổi `group_ops` đã commit), [14B-199] và [14B-200] (nói rõ trong hồ
  sơ D7 hoặc đổi tên `real_layer_vulnerable` sẽ làm lệch hồ sơ D7 đã commit và câu `reason` được trích nguyên văn trong
  báo cáo).

- **Sáu phát hiện phát sinh trong chính đợt sửa, ngoài 226 của 14-B.** Commit `423c61a` sửa ba lỗi của công thức
  `verify-images` mà chính commit `20ec505` sinh ra: khoá pin ghép `<prefix><SERVICE>` thiếu dấu gạch dưới nên mọi tra
  cứu `sed` trượt và cả tám service báo "no recorded digest"; `sed` trên tệp pin vắng mặt dưới `set -e` làm công thức
  thoát 2 mà không in một dòng nào; và không có test nào khép vòng tên digest (hai test mới
  `test_verify_images_recipe_resolves_every_pin_key` và `test_image_digest_names_reach_the_run_manifest`, kèm ba đối
  chứng âm, cả ba tệp khôi phục nguyên trạng). Commit S1 `d30ca21` sửa ba phát hiện nữa: câu về `provenance.inference`
  của chương 10, câu phụ thuộc giá trị `fixed` trong `scripts/docs/gen_cve_reference_log.py`, và `_without_footer` của
  `scripts/docs/export_report.py` nuốt các tham chiếu số trang trong thân bài. Ba phát hiện của `423c61a` không mang mã
  nào, ba phát hiện của S1 mang mã 14B-230…232 trong thông điệp commit — cả sáu đều không có hàng nào trong ba bản rà
  soát (bản rà soát B dừng ở 14B-226), nên ở đây chúng được gọi bằng nội dung và commit.

- **Mười bảy phát hiện của 14-C: 14 FIXED · 3 PARTIAL · 0 OPEN trên cây `487aad2`, và ba PARTIAL đã đóng.** [14C-8] (ô
  "ghi chú" của hàng CVE-2024-13176 trong bảng tổng hợp chương 6 không nhắc `exceeds_tick`, trong khi hai vị trí khác
  đã sửa) đóng bằng commit S4 `560ef81`, sửa chuỗi `reason` ở nguồn `lab/cve/reproductions/openssl_timing.py` rồi sinh
  lại hồ sơ D7, registry và `report.md`. [14C-7] (`docs/report/README.md` còn số 648/195 và câu "mục 11") và [14C-12]
  (`docs/experiments/track-e.md:27` chưa nhắc quy ước `N+1` của công cụ ngoài) đóng bằng commit tài liệu này. Ba
  retraction: R1 mất hiệu lực (câu "bảy mục `cve-raw-log`" trong khi index có 9 — S4 viết lại thành câu không gõ tay
  con số nào), R2 vẫn đúng nhưng đối chứng phụ của nó đã lỗi thời (`docs/spec/checklist.md:25` ghi "3 marker `PENDING`"
  trong khi phụ lục 10.2 chỉ còn 2 — commit tài liệu này sửa thành 2 và nêu tên hai marker), R3 câu gốc "2,95 GHz" đã
  bị viết lại từ w14 (chuỗi ấy chỉ còn ở `docs/experiments/corpus.md:115` và
  `docs/report/verification/d2-cpu-cycles-2026-12-18.txt:67`).

- **Sáu hình dạng mới của bộ canh tham chiếu (`398d7df`) và phép đo trên cây `560ef81`.** Sáu hình dạng: tiền tố
  `docs/report/verification/` không phân biệt hoa thường; một tham chiếu được phép vắt qua đúng một dấu xuống dòng; tham
  chiếu hình thư mục phải tồn tại LÀ thư mục; tên có ngày viết kèm tiền tố phải giải được đúng tại tiền tố; tập đuôi tệp
  `txt|log|json|md|jsonl|csv|html|png` không phân biệt hoa thường; và khoá `profile` viết trong ngoặc kép là tên profile
  cũ. Phép đo (log `docs/report/verification/guard-shapes-w14-2026-12-20.txt`, 17:59:54Z → 17:59:59Z, mã thoát 0, stderr
  rỗng; tệp log được chuyển ra ngoài cây trong lúc đo vì bộ canh đọc cả tệp chưa track; sha256 của script đo
  `10c8042e…` và của đầu ra thô `bec90f24…`) cho: hai lần đi bộ đọc **634** tệp và coi **686** tên là tồn tại; hình dạng 1
  = 0; hình dạng 2 = 0 tham chiếu tệp và 0 tham chiếu thư mục vắt qua dòng; hình dạng 3 = 21 tham chiếu thư mục (0 bị bỏ
  qua vì một tham chiếu tệp bắt đầu ở đó) và 144 tham chiếu tệp, `missing verification refs` rỗng; hình dạng 4 = 146 tên
  có ngày kèm tiền tố (cả 146 giải được đúng tại tiền tố), 35 tên trần, 1 tên rơi về quy tắc tên trần; hình dạng 5 = đuôi
  `json` 11 lần và `txt` 171 lần, 0 đuôi có chữ hoa, không tên nào chỉ bộ đuôi mới bắt được, `missing dated artifacts`
  rỗng; hình dạng 6 = 253 lần khoá `profile` viết trong ngoặc kép, 0 lần trúng phương án mới, `old-profile hits` rỗng.
  Ba quy tắc còn lại trên cùng cây (`deleted-path hits`, `missing log sections`, `wrong mutation claims`) đều rỗng.
  Lần đo lại trên cây đóng nằm ở mục 12 của tệp log canh (do commit đóng đợt thêm vào).

- **Hai hình dạng bộ canh vẫn cố ý không bắt, và quy tắc đối chiếu con số với harness.** Cùng lần đo ấy, bộ canh vẫn mù
  đúng hai tên: một tên dạng gạch dưới trước ngày (`run_2026-12-19.txt`) và một tên dạng ngày trần (`2026-12-19.txt`), cả
  hai nằm ở `docs/report/independent-review.md:880`–`:881`, nơi chính bản ghi đã đóng (§8.19) trích chúng làm ví dụ — bắt
  thêm sẽ làm đỏ một bản ghi không bao giờ sửa nữa. Quy tắc mới của đợt này so con số `N mutation` và `N thư mục` trong
  tài liệu sống với chính `scripts/tests/guard_mutation_harness.py` (parse bằng `ast`, không import, vì import sẽ gọi
  `_docker_argv()`); harness hiện khai báo **85 mutation trên 11 thư mục** (đợt mười ba là 70 trên 11, đợt này thêm 15
  mutation Y01…Y15), và các bản ghi đóng (`docs/report/verification/**`, `docs/report/independent-review.md`) được miễn trừ
  vì chúng ghi lại số của chính đợt đo chúng. [14B-85] được làm hai phần trong ba: tiền tố không phân biệt hoa thường và
  quét trên văn bản đã nối; phần chuẩn hoá `//` bị từ chối có chủ đích, vì `Path` ghép `//nvd-…` thành đường dẫn tuyệt
  đối và hai pin đang tập luyện chính sự từ chối ấy (dấu `/` cuối tên được xử lý bằng quy tắc tham chiếu hình thư mục).

- **Hai guard khoá bí mật của Track A và D đỏ giả vì quét chuỗi con thô, đã sửa ở S3b `487aad2`.** Trên cây S3 `1d5f31f`,
  bộ fast đỏ đúng một lần ở `lab/tests/test_review_fixes.py::test_solver_metrics_allowlisted_and_namespaced`
  (1 failed, 791 passed, 1 skipped, 7 deselected, 225,01 s). Dòng 54 của `lab/tests/test_review_fixes.py` ở cây ấy là
  `assert truth_d not in (res.run_dir / name).read_text(), name`. Vòng lặp 300 lần trên chính hàm test ấy cho
  `iterations=300 failures=2 rate=0.0067`, histogram độ dài khoá `{2: 2, 3: 4, 4: 41, 5: 253}`, và hai lần đỏ là
  `(73, 'report.md', '549', '# Run report A-20261220T154913Z-73879c…')` cùng
  `(180, 'report.md', '54937', '# Run report A-20261220T154937Z-b5d358…')` — tức chữ số của khoá nằm bên trong `run_id`,
  mà `run_id` mang ngày và giờ. Lần đo tỉ lệ trên cây chưa sửa: Track A 1 000 run 0 đỏ, Track D 300 run 1 đỏ (run thứ 47,
  khoá `61220` là chuỗi con của chính ngày hôm đó `20261220`); tập khoá đỏ của phép quét thô là 54–65 khoá trên 57 526
  (Track A), 62–67 trên 65 356 (Track D) và 85–95 khi `environment.json` ghi commit thật 40 hex, còn phép quét theo token
  trên cùng văn bản chỉ còn 9 khoá (A) và 8 khoá (D) — đúng bằng các giá trị artifact tự công bố. Ba lần đỏ trong 2 000
  run (2 của A, 1 của D) khớp xác suất ≈ 0,1 % mỗi run. Cách sửa: `lab/tests/secret_scan.py` (mới, 91 dòng) định nghĩa
  bề mặt mà solver ảnh hưởng được (`metrics.json` với `solver_seconds` bị che, `evaluation.json`, hai mục `## Metrics` và
  `## Evaluation` của `report.md`) và phép dò theo token; hai guard chuyển sang pin cấu trúc mọi ô runner tự ghi, quét
  token và cho phép khoá trùng một giá trị runner tự công bố; guard Track A chạy bốn sub-run (khoá CSPRNG, 5, 16, 31337)
  với đối chứng dương và đối chứng âm. Sau khi sửa: 300 run Track A và 100 run Track D đều 0 đỏ, bề mặt 644 byte (A) và
  746 byte (D), số test của bộ fast không đổi (792). Giới hạn còn lại, ghi trong log: bề mặt mới hẹp hơn ba artifact
  (`## Run`, `## Environment`, `## Limitations` không được quét; `stdout.log`/`stderr.log` nằm ngoài bề mặt theo thiết kế),
  khoá dính liền chữ (`privkey12345`) vẫn không bị bắt, mặt nạ `solver_seconds` chỉ đúng khi `report.md` có đúng một dòng
  `| solver_seconds |` (điều ấy được ghim), và "0 lần đỏ" ở lần đo sau không phải bằng chứng xác suất bằng 0 mà là tập
  khoá đỏ rỗng. Hai phép quét thô còn lại trong repo **không** sửa, chỉ đo: `lab/tests/test_track_e_generator.py`
  (1 405–1 570 khoá đỏ trên không gian 3 930 323 867 khoá, ≈ 3,99e-07 mỗi run, khoá thật bị báo trúng 0/20) và
  `lab/tests/test_report.py` (quét ba hình dạng hẹp không bao giờ xuất hiện, nên chỉ có thể bỏ sót). Log đầy đủ:
  `docs/report/verification/secret-scan-coincidence-w14-2026-12-20.txt`.

- **Những gì đợt này không sửa hoặc không kiểm được.** Bốn thứ đã ghi từ §8.19 vẫn giữ nguyên: đoạn log bốn dòng của phép
  quét trùng hợp 19/12, kết quả M1/M2 của log kiểm đột biến, host macOS của Baseline A và lần chạy cô lập stack sống
  ngày 18/12. Log trùng hợp của đợt này có thêm hai giới hạn riêng: lần đỏ đầu tiên của nó không có log pytest đầy đủ
  (lệnh chỉ in đuôi), và lệnh của vòng lặp 300 lần không được lưu — chỉ còn stdout của nó. Ngoài ra: phép đo timing chuẩn
  của Track F trên host x86_64 có core ghim vẫn là `PENDING:track-f-x86-64-pinned`; witness SECT thật cho pyca vẫn là
  `PENDING:cve-2026-26007-sect-witness` (cần bản dựng OpenSSL có SECT và GF(2^m)); job `compose-smoke` chưa từng chạy trên
  runner GitHub vì nhánh chưa có pull request; bdd-predicate và SageMath vẫn không chạy được ở đây; slide và video demo vẫn
  là deliverable của tác giả. Bộ bằng chứng `evidence/` **không** được trích xuất lại toàn bộ (worktree này không có
  `runs/`), nên `evidence/index.json` giữ `git_commit = 45eb7f4`, `source_runs_git_commit = 2b6c806` và khoá
  `incremental_reindex`; hàng chu kỳ CPU vì thế vẫn mang số của 19/12. Phép đối chiếu bằng công cụ ngoài chỉ chạy trong
  image tạm nên không nằm trong CI, và việc các tệp bằng chứng có được git theo dõi hay không chỉ kiểm được từ phía host.
  Chưa kiểm chứng lại được từ phiên này: bản ghi thô `m7`, khuyến cáo của nhà cung cấp OpenSSL cho CVE-2024-13176, kiểm
  chứng bên thứ ba cho bảy hồ sơ CVE, thời gian hoàn tất E05 của công cụ ngoài, các cấu hình P-256 và P-521 cùng `--bkz`,
  mã hoá CSV (mới tự kiểm), và đúng những byte mà lần chạy 40 hàng nạp vào.

- **Commit của đợt mười bốn.** Ba mươi commit (tám merge) từ `221b146` đến `560ef81`: tám merge của tám nhánh sửa
  (`w14-fix-f`, `w14-fix-e`, `w14-fix-be`, `w14-add-corpus`, `w14-add-cve`, `w14-add-rep`, `w14-fix-sol`, `w14-fix-misc`)
  và hai mươi hai commit không phải merge — `3d31d0e` (e2e trong mạng compose, tự chữa khoá receiver, guard cô lập
  solver), `e4f5f1f` (log đối chiếu mốc ~60 chữ ký của PuTTY và LadderLeak), `20ec505`, `195f686`, `4c9f009`, `bc10600`,
  `4432e22`, `c1f0b74`, `6c1a68b`, `0f90e06`, `7db3adb`, `423c61a`, `3821aff` (JSON thô của phép đối chiếu Track E đã che
  khoá, driver đo đạc, bản ghi OpenSSL 18/12), `398d7df`, `7585e49`, `4fd2e6d`, `e938690` (hai hồi quy sau merge), rồi năm
  commit phiên S1 `d30ca21`, S2 `72cf1ed`, S3 `1d5f31f`, S3b `487aad2` và S4 `560ef81`. Đợt này thêm mười một tệp mới
  trong `docs/report/verification/` (tám tệp log, hai tệp JSON thô của phép đối chiếu ngoài và `README.md` của thư mục
  ấy), viết lại tại chỗ `cve-reference-check-2026-12-19.txt` (sai lệch (c)) và `report-export-w14-2026-12-20.txt` (sai
  lệch (d), rồi thêm PHẦN C — sai lệch (f)); commit tài liệu này thêm `guard-shapes-w14-2026-12-20.txt` và sửa câu thứ hai
  của `external-crosscheck-2026-12-20.txt` (sai lệch (e)). So với cây `221b146`, bộ canh báo cáo đi từ 47 lên 51 test
  (cả bốn test mới nằm trong `lab/tests/test_manifest.py`), và bộ fast đi từ 706 lên 792 test.

- **Cây đóng của đợt mười bốn không có lần chạy nào của chính nó.** Lần chạy đầy đủ mọi bộ kiểm thử của đợt này nằm ở
  `docs/report/verification/w14-battery-2026-12-20.txt`, đo trên cây `72cf1ed` (commit S2 — commit mã cuối cùng trước các
  commit văn xuôi S3, S3b, S4); ba bộ được chạy lại trên chính nội dung của S4 `560ef81` (bộ canh báo cáo 51 passed
  5,61 s, bộ corpus 54 passed / 1 deselected 25,86 s, bộ fast 792 passed / 1 skipped / 7 deselected 223,56 s). Cây đóng chỉ
  thêm phần tài liệu của đợt, nên nó không có lần chạy nào được commit; lần chạy trên nó — bộ canh báo cáo, bộ fast, bộ
  canh thử đột biến và phép đo lại sáu hình dạng — nằm ở mục 12 của tệp log canh (do commit đóng đợt thêm vào).

### 8.22 Đợt rà soát thứ mười bốn, phần đóng (20/12/2026) — trên `a40c566`

§8.21 được commit ở `27ea560`, khi cây đóng của đợt còn chưa có commit mã nào sau S4 `560ef81`. Phần đóng của đợt mười
bốn thêm hai commit mã — `5b409a4` và `a40c566` — và một lần chạy đo trên cây `a40c566`, ghi ở mục 12 của tệp log
canh. Mục này ghi hai commit ấy, lần chạy ấy và một đính chính cho §8.21. `report.md` không được sinh lại ở phần đóng
này. Đợt mười bốn vì thế có 33 commit từ `221b146` đến `a40c566`, trong đó 8 là merge.

- **Đính chính gạch đầu dòng cuối của §8.21.** §8.21 viết: "Cây đóng chỉ thêm phần tài liệu của đợt, nên nó không có
  lần chạy nào được commit". Câu ấy đúng với cây `27ea560` mà §8.21 được viết trên, nhưng không còn đúng với cây đóng
  của đợt: cây đóng còn mang hai commit mã `5b409a4` và `a40c566`, và nó có một lần chạy được commit — mục 12 của tệp
  log canh, đo trên `a40c566`, chính là cây sinh ra `report.md` của đợt. Commit tài liệu `e12cdf4` chỉ thêm mục 12 vào
  tệp log canh, mục 8.22 này và tệp log đo trên clone sạch
  `docs/report/verification/guard-shapes-w14-clean-clone-2026-12-20.txt`, nên trong chính commit ấy không thể có lần
  chạy nào đo chính nó: ba lần đo trên clone sạch nằm ở tệp log ấy và đo ba cây trước đó.

- **Hai commit mã của phần đóng, cả hai do chính lần chạy đóng đợt phát hiện.** Không commit nào mang mã phát hiện của
  ba bản rà soát (bản rà soát B dừng ở 14B-226), nên ở đây chúng được gọi bằng nội dung và commit.
  - `5b409a4` — bộ canh thử đột biến. Lần chạy đóng đợt đầu tiên, trên cây tài liệu `27ea560`, dừng ở bộ canh thử đột
    biến với `controls: 115  not red: 2` (thoát mã 1): hai control của M03 và M06 cắm probe `claim` vào
    `docs/report/verification`, nơi quy tắc đối chiếu con số không bao giờ đọc vì đó là bản ghi đóng, nên probe ấy
    không thể đỏ. Commit bỏ probe ấy khỏi hai mutation đó (hai mutation vẫn còn `hits`, `verif`, `dated`, `anchor`,
    `profile`); số mutation không đổi (85 → 85) và số thư mục vẫn là 11, còn số control đi từ 115 xuống 113.
  - `a40c566` — một test backend không còn phụ thuộc thứ tự tệp. Lần chạy đóng đợt trên cây `5b409a4` hỏng đúng một
    test, `simulation_revert_rejects_without_broadcast`, với `Test Files 1 failed | 25 passed (26)`,
    `Tests 1 failed | 195 passed (196)` (thoát mã 2):
    `expected 'simulation: ERC20InsufficientBalance' to match /ERC20InsufficientAllowance/`. Bộ pin của S2 `72cf1ed`
    chạy cùng nội dung test ấy lại xanh, và `git diff --stat 72cf1ed..5b409a4 -- services/backend/test` rỗng, nên
    nguyên nhân không phải nội dung mà là thứ tự tệp: `services/backend/vitest.config.ts` đặt `fileParallelism: false`
    (các tệp chạy nối tiếp), còn vitest 3.2.7 xếp hàng tệp theo thời lượng ghi trong bộ nhớ đệm kết quả không theo
    git. Bốn lần chạy trên cùng cây chưa sửa cho bốn kết quả theo đúng thứ tự tệp: relayer đứng thứ 7, sau indexer thứ
    3 và faults-live thứ 4 → hỏng (`Start at 19:47:37`); đứng thứ 1, trước faults-live thứ 5 → xanh
    (`Start at 19:55:15`); đứng thứ 7 → hỏng lại (`Start at 20:04:20`); đứng thứ 13, sau indexer thứ 11 → xanh
    (`Start at 20:05:49`). Lần chạy chẩn đoán thêm một test tạm `ZZ_diagnose_state` vào chính `test/relayer.test.ts`
    (tệp ấy có 8 test thay vì 7, assertion hỏng nằm ở dòng 35 thay vì 34, và test tạm ấy đã được gỡ lại trước lần chạy
    bộ nhớ đệm lạnh); test tạm in trạng thái chuỗi ngay trước khi mô phỏng: `head` = 38, `allowance(#3 → Router)` =
    2000000000000000000, `balanceOf(#3)` = 0, và lỗi giải mã thành `ERC20InsufficientBalance` với `sender` =
    `0x90F79bf6EB2c4f870365E785982E1f101E93b906`, `balance` = `0`, `needed` = `1000000000000000000` — OpenZeppelin 5.1
    kiểm allowance trước balance, nên allowance `2e18` ≥ `amountIn` 1000000000000000000 qua được và lỗi đổi sang
    balance. Cách sửa: test tự đặt trạng thái (`dripFromFaucet` rồi `approveRouter(fx.cfg, OTHER_PK, 0n)`), nên nó
    đúng với mọi thứ tự tệp; 4 thứ tự gieo sẵn đều xanh (26 tệp / 196 test, cả bốn lần đều thoát mã 0) và lần chạy
    đóng đợt chạy lại bộ ấy ở thứ tự gieo sẵn B lẫn với bộ nhớ đệm lạnh. Log thô và toàn bộ diff: mục 12.3 của tệp log
    canh.

- **Lần chạy đóng đợt trên `a40c566`** (2026-12-20T20:13:08Z → 2026-12-20T20:41:31Z và 2026-12-20T20:41:31Z →
  2026-12-20T20:48:34Z; mục 12.1 của tệp log canh): `report.md` dựng lại trùng byte (sha256
  `4e478c920abfdf32a03b9a0ecfeb437b0cfddaf8211b57c29c6c7ff8729b7f3b`, 45167 từ); bộ canh báo cáo 51 passed in 5.79s;
  bộ fast 792 passed, 1 skipped, 7 deselected in 222.94s (0:03:42); phép đo sáu hình dạng (trong worktree
  `ecc-ra-w14`, có năm tệp chưa theo git) đọc 636 tệp và coi 688 tên là tồn tại, không hình dạng nào và không quy tắc
  nào báo gì; bộ canh thử đột biến 85 mutation, 0 escape, 0 broken, 0 unresolved, undetected-but-silent: 3 ['M22',
  'M23', 'M24'], 0 caught-by-unrelated-pin, 113 control với 0 control không đỏ; `make smoke` in `SMOKE OK` với router
  `0x5FbDB2315678afecb367f032d93F642f64180aa3`; bộ backend 26 tệp / 196 test ở thứ tự gieo sẵn B và 26 tệp / 196 test
  với bộ nhớ đệm lạnh; bốn bộ TS 2/25, 2/14, 39/250 (+1 skipped), 12/98 (tổng cộng 55 tệp test và 387 test); bộ corpus
  54 passed, 1 deselected in 26.11s; bộ slow 8 passed, 2 skipped, 793 deselected in 275.06s (0:04:35); bộ on-chain 2
  passed in 3.27s; cây sạch và hai tệp sha256 của guard và harness như trước khi chạy.

- **Ba lần chạy bị thay thế, không lần nào được ghi là đạt** (mục 12.2 của tệp log canh). Lần đầu, trên cây tài liệu
  `27ea560`, hỏng hai chỗ độc lập: hai control không đỏ của bộ canh thử đột biến, và `make smoke` thoát mã 2 vì kịch
  bản không đặt `/home/ubuntu/.foundry/bin` lên `PATH`. Lần thứ hai chạy đúng nhưng đo cây chưa có `5b409a4`. Lần thứ
  ba đo đúng cây `5b409a4` nhưng hỏng bộ backend. Chỉ lần chạy trên `a40c566` được dùng làm số đo của đợt.

- **Số tệp của phép đo sáu hình dạng: 634/686 → 636/688.** §8.21 trích lần đo trên cây S4 `560ef81`. Lần đo trên cây
  đóng đọc nhiều hơn đúng hai tệp và coi nhiều hơn đúng hai tên: commit tài liệu `27ea560` thêm tệp log
  `docs/report/verification/guard-shapes-w14-2026-12-20.txt`, và bộ đọc của guard đọc cả tệp chưa theo git nên
  manifest chuỗi `deployments/31337.json` mà lần chạy sống để lại cũng được đếm. Đo lại chính cây đóng khi vắng
  manifest cho 635/687 — đúng một tệp và một tên ít hơn, và đúng bằng lần đo trên cây tài liệu `27ea560` (635/687),
  nên chênh lệch được giải thích trọn vẹn và manifest không thêm một hit nào: mọi con số hình dạng của hai lần đo ấy
  trùng nhau. Các hình dạng 3–6 tăng theo cùng nguyên nhân: shape 3 21 → 23 thư mục và 144 → 162 tham chiếu tệp; shape
  4 prefixed 146 → 165, bare 35 → 46; shape 5 json 11 → 12, txt 171 → 200; shape 6 253 → 254 lần xuất hiện. Số đo
  tuyệt đối ấy phụ thuộc môi trường: bộ đọc đi bộ mọi tệp văn bản trên đĩa, theo git hay không (trừ bốn
  `EXEMPT_PREFIXES`, `pnpm-lock`, `SKIP_DIRS`, `GENERATED_PATHS`), nên worktree `ecc-ra-w14` có thêm những tệp chưa
  theo git mà bản clone sạch không có — bốn tệp ở hai lần đo đầu, năm tệp ở lần đo trên cây đóng (tệp con trỏ `.git`,
  `deploy/certs/edge.crt`, `deploy/certs/edge.key`, `apps/dapp/public/lab/lab-runs.json` với 90 khoá profile viết
  trong ngoặc kép, và manifest chuỗi `deployments/31337.json`). Đo lại đúng ba cây ấy trên bản clone sạch (chỉ tệp
  theo git; bản ghi thô `docs/report/verification/guard-shapes-w14-clean-clone-2026-12-20.txt`) cho 630/682 → 631/683
  → 631/683 và shape 6 163 → 164 → 164; mọi dòng còn lại của đầu ra trùng khít từng dòng với worktree, và chênh lệch
  shape 6 đúng bằng 90 lần khoá profile của bản tổng hợp ấy. Manifest chuỗi được `scripts/chain/reset.sh` ghi lại lúc
  2026-12-20T20:48:31Z, trong khối on-chain của lần chạy 2 (2026-12-20T20:48:28Z → 2026-12-20T20:48:34Z), tức sau cả
  ba lần đo, nên số đóng góp bằng 0 của nó không suy ra từ nội dung hiện tại mà từ chính phép đo. Chi tiết: mục 12.4
  của tệp log canh.

- **Những gì phần đóng không làm.** Bộ forge và stack compose không chạy lại trên cây đóng, nên số của chúng vẫn là số
  của pin S2 `72cf1ed` (mục 12.4 của tệp log canh): bộ forge 9 suite / 60 test trong image (115,41 s) và 9 suite / 55
  test khi chạy native (40,27 s); stack sống LABUP 14:43:50Z → LABDOWN 14:44:26Z, `TREE_STATUS_AFTER=0`, đối chứng âm
  `GATE_AFTER_STOP_EXIT=1` / `GATE_AFTER_START_EXIT=0`. Bằng chứng `evidence/` không được trích xuất lại, và các giới
  hạn đã ghi ở §8.21 (Track F x86_64, witness SECT, job `compose-smoke` trên runner, bdd-predicate, SageMath, slide và
  video) giữ nguyên.

### 8.23 Đợt rà soát thứ mười bốn, phần sửa sau bản rà soát độc lập D (21/12/2026) — trên `e12cdf4`

Sau commit tài liệu đóng đợt `e12cdf4`, bốn bản rà soát độc lập D1, D2, D3 và D4 được chạy trên những bản clone sạch,
chỉ đọc, mỗi bản một clone riêng: D1 và D2 trên chính commit ấy, D3 trên bốn tệp ứng viên của đợt sửa sau D1, D4 trên
bản ứng viên của chính commit sửa này. Báo cáo của chúng nằm ngoài repo, ở `/tmp/opencode/w14/review-D1-report.md`,
`/tmp/opencode/w14/review-D2-report.md`, `/tmp/opencode/w14/review-D3-report.md` và
`/tmp/opencode/w14/review-D4-report.md`. D1 đối chiếu mục 12 của tệp log canh và mục 8.22 với log thô; D2 đối chiếu
§8.21, sáu tệp tài liệu của đợt Z, ba tệp log đã bị sửa tại chỗ và tính nhất quán giữa chúng; D3 đối chiếu chính đợt
sửa sau D1 với log thô, tự dựng lại các kịch bản sinh ra nó và đo lại mọi phép đo của nó; D4 đối chiếu bản ứng viên
của commit sửa này với log thô, với ba báo cáo trước và với lịch sử git, và đo lại mọi phép đo của nó. Mục này ghi kết
quả của bốn bản rà soát ấy và những gì đợt sửa sau đó đã làm; trong các kết quả kiểm mà chính đợt sửa chạy sau khi
sửa, nó chỉ trích những con số đo trên chính cây mang nó, trong đó có delta của sáu hình dạng — lý do phải đọc các con
số của mục 12.4 theo đúng cây mà chúng ghi; các kết quả khác của đợt sửa (ví dụ bộ canh, dựng lại `report.md`, bộ
fast) không được trích ở đây.

- **D1: đạt có điều kiện.** Không lỗi CAO, hai lỗi VỪA (F1, F2) và ba lỗi THẤP (F3, F4, F5); F1 và F2 phải được sửa
  trước khi đóng. D1 tự kiểm lại mọi con số kiểm được của mục 12 và mục 8.22 — chúng khớp với log thô hoặc với phép đo
  lại của chính D1 — và báo cáo rằng cả 40 khối được chép của mục 12 tái tạo lại đúng từng byte, tệp log đo trên clone
  sạch tái tạo lại đúng từng byte, hai kịch bản sinh mục 12 và mục 8.22 sinh lại đúng từng byte phần đã commit, cả ba
  tệp qua được chính bộ canh (51 test) và không vi phạm quy tắc nào của guard, và trong 2390 dòng mà `e12cdf4` thêm
  vào (đo trên chính cây `e12cdf4`) không dòng nào quá 118 cột (cột rộng nhất 118) và không dòng nào chứa tab. Đợt sửa
  phân loại lại 40 khối ấy theo nguồn thật của chúng — 29 khối từ log thô, 4 khối từ nhật ký thứ tự, 2 khối từ hai
  kịch bản đóng đợt và 5 khối là đầu ra của lệnh `git`, `stat` và `cat` trên tệp trong repo — nên nói rằng cả 40 khối
  đến từ log thô là không đúng. Bản đã sửa có 46 khối, phân loại theo cùng cách ấy: 35 khối từ log thô, 4 khối từ nhật
  ký thứ tự, 2 khối từ hai kịch bản đóng đợt và 5 khối từ lệnh `git`, `stat` và `cat` trên tệp trong repo. D1 cũng ghi
  bốn chỗ là suy luận chứ không phải phép đo: sự vắng mặt của manifest chuỗi ở hai lần đo đầu (suy từ chênh lệch
  worktree/clone +4/+4 và thời điểm sửa), số đóng góp bằng 0 của manifest (suy từ phép đo, không từ nội dung hiện tại
  của nó), câu "biến số duy nhất … là thứ tự tệp" ở mục 12.3 của tệp log canh, và việc không kiểm được `14B-226` của
  bản rà soát B.
  - **F1 (VỪA)** — cửa sổ của lần chạy 3 ở mục 12.2 của tệp log canh được viết là
    `2026-12-20T19:19:54Z → 2026-12-20T19:48:22Z`, trong khi lần chạy ấy gồm hai kịch bản: `close-w14c.sh` kết thúc
    lúc 2026-12-20T19:48:22Z và `close-w14d.sh` chạy tiếp đến 2026-12-20T19:53:34Z. Khối `### after` được chép ở mục
    ấy là của `close-w14c.sh`, còn các khối `### tree`, `### after` và `### done` của `close-w14d.sh` không được chép,
    nên mốc kết thúc không có khối nào trong repo chứng minh.
  - **F2 (VỪA)** — mục 12.4 của tệp log canh và tệp log đo trên clone sạch dùng số của khối `### shapes` của lần chạy
    1, và mốc bắt đầu của lần chạy ấy lấy từ khối `### tree`, trong khi câu mở đầu của mục 12 nói rằng những khối
    không được chép thì số của chúng không được dùng ở đâu. Số ấy đúng — D1 đo lại — nhưng nguồn của chúng không nằm
    trong repo.
  - **F3 (THẤP)** — "thứ tự khắc nghiệt nhất" không phải một thứ tự đã đo: bốn thứ tự gieo sẵn đều xanh sau khi sửa,
    và thứ tự của lần chạy đóng đợt chính là thứ tự gieo sẵn B.
  - **F4 (THẤP)** — hai loại tên bị che ở mục 12.4 của tệp log canh không cùng tính bắt buộc: theo phép đo của D1, bỏ
    che tên probe thì bộ canh đỏ, còn bỏ che mọi đuôi tên bị pytest cắt thì bộ canh vẫn xanh.
  - **F5 (THẤP)** — mục 11 của tệp log canh nêu quy ước che nhưng không che tên nào; các ví dụ thật nằm ở mục 5.4 và
    6.5 (chỉ tên đầy đủ) và mục 7.5 (cả tên đầy đủ lẫn đuôi bị cắt).

- **D2: đạt có điều kiện.** Một lỗi CAO, hai lỗi VỪA và bốn lỗi THẤP. D2 chạy lại bộ canh báo cáo cộng hai tệp CVE (62
  test) và hai tệp ops/dashboard (74 test), dựng lại `report.md`, xuất bản bốn định dạng, đo lại sáu hình dạng trên
  bốn bản clone sạch và trên worktree, và chạy quy tắc của guard trên chín tệp (`check_any.py`, 0 hit).
  - **CAO-1** — commit đóng đợt nối thêm mục 12 vào bản ghi đo tay của tệp log canh (tệp dài 3714 dòng thành 5844
    dòng, +2130/−0) mà không khai ở sáu điểm sai lệch (a)–(f), trong khi mười một commit trước đó đã ghi vào chính tệp
    ấy (D2 chỉ liệt kê bảy commit đóng đợt). Đợt sửa đếm lại đủ mười một commit ấy và thêm điểm (g) khai việc nối thêm
    mục 12.
  - **VỪA-1** — 179 dòng mới vượt 118 cột ở tám tệp: 61 dòng chèn thuần, 13 dòng trong khối thay thế mà mọi dòng cũ
    đều không quá 118 cột, và 105 dòng trong khối thay thế đã có sẵn dòng cũ quá rộng. Đợt sửa xuống dòng 12 trong 26
    dòng mà D2 nêu — 10 dòng của `docs/requirements/requirements-map.md`, một dòng của
    `docs/experiments/acceptance.md` và một dòng của `docs/report/README.md` — và để lại 14 dòng: 11 hàng bảng
    Markdown (không thể xuống dòng trong bảng mà không tách bảng) và 3 dòng do bộ sinh `report.md` sinh ra (sửa chúng
    sẽ đổi sha256 của `report.md` và buộc đo lại bộ xuất bản). 48 dòng còn lại của nhóm chèn thuần nằm trong §8.21, là
    bản ghi đã đóng, nên không sửa; D2 đề nghị ghi đính chính ấy ở mục 8.22, và chính khối này là đính chính ấy — 48
    dòng đó vượt 118 cột và sẽ không được sửa; 105 dòng của nhóm thứ ba có độ rộng kế thừa từ bảng cũ. Chính đợt sửa
    thêm đúng một dòng vượt 118 cột, cũng thuộc nhóm thứ ba: hàng trạng thái của REQ-09 dài 1005 cột so với 942 cột
    của hàng cũ, là hàng bảng Markdown nên không xuống dòng được mà không tách bảng; tổng số dòng vượt 118 cột của sáu
    tệp giảm từ 510 xuống 498 (13 dòng hết vượt, 1 dòng mới vượt).
  - **VỪA-2** — ba mệnh đề ở các điểm (c), (d) và (f) nói rằng các bản ghi đo tay không bao giờ bị sửa, mâu thuẫn với
    chính điểm (e) và với lịch sử của tệp log canh. Đợt sửa đổi cả ba thành mệnh đề "không bị sửa nội dung đã đo".
  - **THẤP-1** — văn xuôi ở `docs/report/prose/10-phu-luc.md:40` (và dòng `report.md` sinh ra từ đó) vẫn mô tả cách
    đếm test canh là quét `def test_`, trong khi đợt 14 đã đổi sang đếm bằng cây cú pháp; con số 19 vẫn đúng. Để lại:
    sửa câu ấy rồi sinh lại `report.md` sẽ đổi sha256 của nó và buộc đo lại bộ xuất bản.
  - **THẤP-2** — dòng 134 của phần A trong tệp log xuất bản nói tệp `scripts/docs/export_report.py` chỉ đổi hàm
    `_without_footer`, trong khi đợt 14 có hai commit sửa tệp ấy (`bc10600` đổi `DEFAULT_OUTDIR`, `d30ca21` sửa đúng
    hàm ấy). Để lại: dòng ấy nằm trong phần A, vốn trùng từng byte với bản commit của S1, nên sửa nó là sửa một bản
    ghi đã đo; câu đúng là "commit S1 sửa đúng hàm `_without_footer`; trước đó trong cùng đợt `bc10600` đã đổi
    `DEFAULT_OUTDIR`".
  - **THẤP-3** — REQ-09 ghi trần `done` trong khi cột `V03` của cùng hàng là `partial`. Đợt sửa thêm ghi chú giới hạn.
  - **THẤP-4** — bộ xuất in phân rã khối cộng lại thành 577 trong khi tổng in là 576; tổng 576 là đúng (577 là 576
    khối thật cộng một sự kiện gộp bảng). Để lại: sửa `scripts/docs/export_report.py:255` và `:854` để in sự kiện gộp
    tách khỏi phân rã; `docs/report/README.md` chỉ trích tổng 576 nên tài liệu không sai.
  - D2 kiểm lại: `report.md` dựng lại trùng từng byte (sha256
    `4e478c920abfdf32a03b9a0ecfeb437b0cfddaf8211b57c29c6c7ff8729b7f3b`, 288 824 byte, 45167 từ, 576 khối, 366 dòng
    bảng, 10 hình, 90/74/107/57 trang), tệp DOCX đọc lại có 724 đoạn, 36 bảng, 10 ảnh, 122 tiêu đề và 41 section (20
    ngang), bộ xuất cho kết quả tất định khi chạy định dạng mặc định hai lần vào hai thư mục khác nhau (hai tệp PDF
    cùng 3 381 507 byte và khác đúng 68 byte, hai tệp DOCX cùng 2 896 247 byte và khác đúng 54 byte), §8.21 không bị
    sửa, và hai cây repo sạch ở `e12cdf4`.
  - D2 không kiểm được: số trang của tệp DOCX (máy không có `soffice`), sha256 của hai phản hồi HTTP thô (D2 tải lại:
    trang khuyến cáo PuTTY trùng từng byte, còn phản hồi NVD cùng kích thước nhưng khác sha256 vì trường `timestamp`
    đổi), phép đo 20 run của `report-scan-measure.py`, `evidence/index.json` so với `runs/`, bộ fast đầy đủ cùng các
    bộ sống (đề bài cấm), job `compose-smoke` trên runner GitHub (nhánh chưa có pull request), số đo tuyệt đối trên
    worktree (đo được và khớp, nhưng worktree có năm tệp chưa theo git nên không tái lập được trên bản clone sạch), và
    các mục mà §8.21 tự liệt kê là chưa kiểm chứng lại được.
  - Những mục để lại của D2 được ghi ở chính khối này và ở điểm (h) của `docs/requirements/requirements-map.md`, không
    phải bằng một lần sửa thứ tư ở mục 8.22: ba chỗ sửa ở mục 8.22 đã được D3 rà soát, và mục 8.22 là bản ghi của
    chính commit đóng đợt.

- **D3: đạt có điều kiện.** Không lỗi CAO, hai lỗi VỪA (D3-1, D3-2), sáu lỗi THẤP (D3-3 … D3-8) và hai ghi chú nhỏ. D3
  đối chiếu bốn tệp ứng viên của đợt sửa sau D1 với log thô, tự dựng lại các kịch bản sinh ra chúng và đo lại mọi phép
  đo của đợt sửa.
  - **D3-1 (VỪA)** — mục này nói nó không trích số đo nào của chính commit mang nó, trong khi nó trích delta của sáu
    hình dạng và số tệp bộ đọc thấy. Câu mở đầu và câu cuối của mục được viết lại.
  - **D3-2 (VỪA)** — mục này nói delta ấy do ba tệp tài liệu gây ra, trong khi một bản clone chỉ áp dụng ba tệp ấy cho
    delta +2/+2/+2/+1. Câu ấy được viết lại và delta được tách theo từng tệp.
  - **D3-3 (THẤP)** — điểm (g) của bản ứng viên nói `docs/report/independent-review.md` được sửa hai chỗ ở mục 8.22,
    trong khi diff có ba chỗ. Điểm (h) ghi ba chỗ, và gạch đầu dòng ở dưới nêu chỗ thứ ba.
  - **D3-4 (THẤP)** — cụm "mỗi bản một agent MiniMax" không kiểm được từ hai báo cáo D. Cụm ấy bị bỏ ở mục này và ở
    điểm (h).
  - **D3-5 (THẤP)** — mục này tóm tắt D1 là mọi khối được chép tái tạo lại đúng từng byte từ log thô, trong khi 5 khối
    trong 40 khối ấy là đầu ra của lệnh. Mục này phân loại lại 40 khối ấy theo nguồn thật của chúng.
  - **D3-6 (THẤP)** — ghi chú ở phần 6 của tệp log đo trên clone sạch chỉ nêu một đầu vào của kịch bản sinh ra nó và
    nói câu trích dẫn không có trong tệp ấy, trong khi cái không có là nguồn của câu ấy. Ghi chú được viết lại với đủ
    các đầu vào.
  - **D3-7 (THẤP)** — hai câu ở phần 4 và phần 6 của tệp log đo trên clone sạch nói mục 12 chỉ lấy từ hai tệp log thô,
    trong khi nó lấy từ sáu tệp log thô, bốn nhật ký thứ tự, hai kịch bản đóng đợt và năm khối đầu ra của lệnh. Cả hai
    câu được sửa.
  - **D3-8 (THẤP)** — khối `time-evidence` ở mục 12.3 chứa một dòng do người viết chèn vào giữa hai lệnh, nằm ngoài
    hai quy ước mà câu mở đầu của mục 12 khai báo. Câu mở đầu thêm quy ước thứ ba và một câu văn xuôi đứng trước khối;
    khối giữ nguyên từng byte.
  - Hai ghi chú nhỏ: một trong năm chỗ "thứ tự khắc nghiệt" ở bản commit không có chữ "nhất", và cụm "+4/+4" được dùng
    cho hai thứ khác nhau trong cùng mục. Cả hai được sửa ở mục này.
  - D3 đo lại: bộ canh 51 test xanh trên bản clone đã áp dụng; sáu hình dạng trên ba bản clone (bản clone của
    `e12cdf4`: 632 tệp / 684 tên, 185 / 186 / 222 / 169; thêm ba tệp của `e12cdf4`: 187 / 188 / 224 / 170; thêm bốn
    tệp ứng viên: 189 / 190 / 226 / 170, là cây ứng viên của D3 chứ không phải cây đã commit) và trên worktree (637 /
    689, 185 / 186 / 222 / 259); `report.md` và `portfolio.md` trùng sha256 với bản commit; bốn tệp ứng viên tái tạo
    lại được từng byte từ chính các kịch bản sinh ra chúng; 3714 dòng đầu của tệp log canh và 2028 dòng đầu của tệp rà
    soát trùng từng dòng với bản commit.
  - D3 không kiểm được: bộ fast mà đợt sửa tự chạy, danh tính tác nhân của D1 và D2, trạng thái sống của chuỗi và của
    compose trong các lần chạy, các bộ của pin S2, nội dung thật của năm tệp chưa theo git tại thời điểm đo, cách sinh
    ra chính các log thô nằm ngoài repo, và khối D2 của mục này cùng câu D2 trong điểm (g) (nằm ngoài phạm vi của D3).

- **D4: đạt có điều kiện.** Không lỗi CAO, hai lỗi VỪA và một ghi chú nhỏ. D4 rà soát độc lập bản ứng viên của commit
  sửa cuối cùng của đợt — sáu tệp đã áp dụng trên một bản clone sạch riêng, chỉ đọc trên mọi cây repo và chỉ ghi trong
  bản sao của chính nó — và tự đo lại mọi phép đo mà commit ấy khai, không tin số nào ghi sẵn. Tám phát hiện và hai
  ghi chú của D3 đều đã được sửa đúng và đủ; hai điểm (g) và (h) của bản đồ yêu cầu khớp với lịch sử git và với diff
  thật của sáu tệp; các khối chép nguyên văn của mục 12 khớp từng byte với nguồn của chúng. Hai lỗi VỪA mà D4 tìm thấy
  nằm ở chính mục này: con số commit trước đó đã ghi vào tệp log canh, và câu về độ rộng dòng của ba tệp; cùng một ghi
  chú về hàng D3. Đợt sửa sau D4 sửa cả ba chỗ ấy ngay trong commit này, và ghi bản rà soát thứ tư cùng ba phát hiện
  của nó vào câu mở đầu của mục này và vào điểm (h) của bản đồ yêu cầu.
  - D4 không kiểm được: bộ forge, bộ on-chain, stack compose và mọi lần chạy sống (đề bài cấm); mốc `stat` trong năm
    khối lệnh (không tái lập được trên clone); nội dung thật của năm tệp chưa theo git tại thời điểm đo; cách sinh ra
    chính sáu tệp log thô và bốn nhật ký thứ tự nằm ngoài repo; danh tính tác nhân của D1, D2 và D3; các mục D2 đã nêu
    là không kiểm được (số trang DOCX, sha256 của hai phản hồi HTTP thô, phép đo 20 run của `report-scan-measure.py`,
    `evidence/index.json` so với `runs/`); job `compose-smoke` trên runner GitHub; trạng thái sống của chuỗi và của
    compose; và toàn bộ nội dung thư mục ứng viên `/tmp/opencode/w14/fix2/out` (D4 chỉ đọc những tệp cần cho việc đối
    chiếu).

- **Những gì đợt sửa đã làm** (commit sửa đứng ngay sau `e12cdf4`, và chính nó mang mục này):
  - F1: cửa sổ của lần chạy 3 thành `2026-12-20T19:19:54Z → 2026-12-20T19:53:34Z`; khối `### done` của `close-w14c.sh`
    và các khối `### tree`, `### after`, `### done` của `close-w14d.sh` được chép nguyên văn, và văn xuôi nói rõ khối
    nào thuộc kịch bản nào.
  - F2: khối `### tree` và khối `### shapes` của lần chạy 1 được chép nguyên văn vào mục 12.2 của tệp log canh, và câu
    mở đầu của mục 12 nói rõ vì sao hai khối ấy được chép.
  - F3: cụm "thứ tự khắc nghiệt" — một trong năm chỗ ở bản commit không có chữ "nhất" — thành "thứ tự gieo sẵn B" ở cả
    năm chỗ văn xuôi, và kịch bản sinh mục 12 tự khẳng định thứ tự 26 tệp của lần chạy đóng đợt trùng từng tệp với thứ
    tự B trong nhật ký bốn lần chạy ở mục 12.3. Bình luận "harshest order" trong kịch bản `close-w14e.sh` được chép
    nguyên văn ở mục 12.1 thì giữ nguyên vì nó là khối trích dẫn, và mục 12.3 nói rõ đó là chữ của kịch bản chứ không
    phải kết quả của phép đo nào.
  - F4 và F5: mục 12.4 của tệp log canh tách hai loại tên bị che, nêu rõ loại nào bắt buộc và vì sao — biểu thức chính
    quy `DATED_ARTIFACT` đòi phần ngày đầy đủ đứng sau tên tệp — và dẫn đúng mục 5.4, 6.5, 7.5 và 11.
  - Chỗ sửa thứ ba của mục 8.22: hai câu ở dòng 2039–2041 của bản commit, nơi "Commit tài liệu này" và "trong chính
    commit này" được đổi thành "Commit tài liệu `e12cdf4`" và "trong chính commit ấy"; giữ nguyên thì hai câu ấy sai
    trong commit sửa.
  - Câu trích dẫn "đo trong worktree `ecc-ra-w14`, có bốn tệp chưa theo git và manifest chuỗi" không phải một câu có
    thật: ở `e12cdf4` nó chỉ xuất hiện trong chính hai chỗ trích dẫn ấy — mục 12.4 của tệp log canh trích tệp log đo
    trên clone sạch, và tệp log ấy trích lại mục 12.4. Đợt sửa thay cả hai bằng một mệnh đề trực tiếp nêu điều kiện
    đo; đây là phát hiện của chính đợt sửa, không phải của D1. Tệp log đo trên clone sạch được sinh lại tại chỗ từ
    chính những đầu ra đo đã lưu (không đo lại): bốn câu văn xuôi ở các phần 4, 5 và 6 đổi, mọi khối thô giữ nguyên
    từng byte, nó nêu đích danh commit `e12cdf4`, và nó thêm một ghi chú nói tệp ấy được ghép bởi kịch bản nằm ngoài
    repo và đã bị sửa tại chỗ.
  - CAO-1 và VỪA-2 của D2: `docs/requirements/requirements-map.md` thêm điểm (g) khai việc nối thêm mục 12, đổi ba
    mệnh đề sai ở các điểm (c), (d) và (f), thêm ghi chú giới hạn của REQ-09 và thêm điểm (h) khai chính đợt sửa này;
    10 dòng vượt 118 cột của chính tệp ấy được xuống dòng lại, cùng một dòng của `docs/experiments/acceptance.md` và
    một dòng của `docs/report/README.md`. Ghi chú giới hạn ấy làm hàng REQ-09 dài từ 942 lên 1005 cột, và đó là dòng
    vượt 118 cột duy nhất mà chính đợt sửa thêm vào (hàng bảng Markdown không xuống dòng được mà không tách bảng).
  - D3-6, D3-7 và D3-8: ghi chú ở phần 6 và hai câu ở phần 4 và phần 6 của tệp log đo trên clone sạch được viết lại,
    và mục 12 của tệp log canh thêm quy ước thứ ba cho dòng người viết chèn vào trong khối `time-evidence` cùng một
    câu văn xuôi đứng trước khối ấy.
  - D4-1, D4-2 và D4-3: mục này nêu con số commit đã ghi vào tệp log canh trước đó, và con số ấy được đổi từ bảy (danh
    sách thiếu của D2) thành mười một commit; câu về độ rộng dòng được thu hẹp về đúng 2390 dòng mà `e12cdf4` thêm vào
    (đo lại trên chính cây ấy); và hàng D3 được ghi rõ là cây ứng viên của D3 chứ không phải cây đã commit.
  - Đợt sửa không thêm và không xoá tệp nào, nên số tệp mà bộ đọc thấy vẫn là 637 trong worktree và 632 trên bản clone
    sạch. Nhưng nó thêm văn bản vào bốn tệp tài liệu — ba tệp của `e12cdf4` và `docs/requirements/requirements-map.md`
    — nên phép đo sáu hình dạng trên cây đã sửa khác với phép đo trên bản clone của `e12cdf4`: thêm 5 tham chiếu hình
    tệp ở shape 3, 5 tên có tiền tố ở shape 4, 5 tên đuôi `.txt` ở shape 5 và 1 lần khoá profile ở shape 6, mọi con số
    khác không đổi. Trong đó ba tệp của `e12cdf4` đóng góp +2/+2/+2/+1 và `docs/requirements/requirements-map.md` đóng
    góp +3/+3/+3/+0; hai tệp còn lại của đợt sửa — `docs/experiments/acceptance.md` và `docs/report/README.md` — chỉ
    được xuống dòng lại một dòng mỗi tệp, giữ nguyên từng từ, và phép đo trên một bản clone chỉ áp dụng hai tệp ấy cho
    thấy chúng không đóng góp hình dạng nào. Các con số ghi ở mục 12.4 và trong tệp log đo trên clone sạch vì thế vẫn
    là số của những cây mà chúng ghi, không phải của cây đã sửa. `report.md` không được sinh lại.

- **Những gì đợt sửa không làm.** Không lần chạy nào của đợt được chạy lại trong worktree `ecc-ra-w14`, và không log
  thô nào được đo lại. Năm phép kiểm sau khi sửa — bộ canh, phép đo sáu hình dạng, dựng lại `report.md` và
  `portfolio.md`, quy tắc của guard trên sáu tệp và bộ fast — được chạy trên một bản clone sạch dựng từ cây đã sửa
  trước khi commit; ngoài những con số đo trên chính cây mang nó đã nêu ở trên, trong đó có delta của sáu hình dạng và
  tổng số dòng vượt 118 cột của sáu tệp, là tổng của trường đếm mà phép kiểm quy tắc guard trên sáu tệp in theo từng
  tệp, kết quả của năm phép kiểm ấy không được ghi vào tệp nào của repo vì chúng đo chính commit này (thông điệp
  commit chỉ nhắc lại chúng). Bốn báo cáo D1, D2, D3 và D4 cũng nằm ngoài repo. Sai lệch có chủ ý của đợt sửa — sửa
  tại chỗ sáu tệp tài liệu, trong đó ba tệp của `e12cdf4`, và thêm hai điểm (g) và (h) vào
  `docs/requirements/requirements-map.md` — được ghi ở chính hai điểm ấy.

### 8.24 Đợt rà soát thứ mười lăm (21/12/2026) — trên cây `wave15-2026-12-21` chưa commit

Đợt mười lăm chạy sáu bản rà soát độc lập A, B, C, D, E và F trên bản sao chỉ đọc của cây làm việc (nhánh
`wave15-2026-12-21`, gốc `188d5bb`), mỗi bản một bản sao riêng; báo cáo của chúng nằm ngoài repo, ở
`/tmp/opencode/w15review/A-report.md`, `/tmp/opencode/w15review/B-report.md`, `/tmp/opencode/w15review/C-report.md`,
`/tmp/opencode/w15review/D-report.md`, `/tmp/opencode/w15review/E-report.md` và `/tmp/opencode/w15review/F-report.md`.
A đối chiếu tệp log đo và mục 10.11 của báo cáo với hai artifact, với bản clone và với truy nguồn; B rà toàn bộ diff
của đợt, tính nhất quán giữa các tài liệu, và chạy lại bộ canh cùng phép dựng lại báo cáo trên bản sao của nó; C đo
lại một phần lưới và tự xác minh khoá bằng hai thư viện độc lập; D rà phần đã sửa sau A, B và C; E rà phần đã sửa sau
D; F rà phần đã sửa sau E. Mục này ghi kết quả của sáu bản ấy và những gì đợt đã làm sau đó; nó không trích kết quả
của bộ canh, của bộ fast hay của phép dựng lại `report.md` trên chính cây mang nó.

- **A: đạt.** Không lỗi CAO, bốn lỗi VỪA, bảy lỗi THẤP. A tự tính lại mọi con số của tệp log đo và của mục 10.11 (0
  sai lệch), kiểm lại truy nguồn, xác nhận hai artifact trùng từng byte với bản chạy, sinh lại tệp log đúng từng byte
  và xác nhận bản clone không bị sửa. Bốn lỗi VỪA: nguyên nhân G6K không khớp log dựng; cơ chế "10 khoá khác nhau"
  viết sai; hai khẳng định trong docstring chưa được ghim; `redact()` chỉ che `0x` + từ 32 ký tự hex. Bảy lỗi THẤP:
  NIT-1, hàng REQ-21 nói công cụ ngoài dùng N−1 chữ ký cho cả hai công cụ; `--timeout` không có trong artifact; cách
  đếm ca `invalid_instance`; `parse_config` in traceback thay vì thoát mã 2; `AttributeError` ở `usvp.py:768`;
  `workdir` tuyệt đối; câu chữ "Sage/pari" là suy luận chứ không phải phép đo.
- **B: đạt có điều kiện.** Một lỗi CAO, ba lỗi VỪA, bốn lỗi THẤP; B không tìm thấy con số sai nào. B tự tính lại cả
  hai lưới (80 hàng, 0 vi phạm công thức `agree_with_lab`, hai khối `summary` khớp từng số, 16 khối theo cấu hình của
  tệp log khớp), băm lại 49 mục của `evidence/index.json` (0 sai lệch), xác nhận trạng thái `reproduced` được suy ra
  chứ không gõ tay, và tự dựng lại phép thăm dò `immintrin.h` trên host. Lỗi CAO (M-1): `docs/report/report.md` cũ so
  với `docs/report/prose/10-phu-luc.md`, nên báo cáo tự mâu thuẫn và cây đỏ ở chính bộ canh của nó
  (`test_committed_report_is_exactly_what_the_generator_produces`, `1 failed, 50 passed` trên bản chụp B5). Ba lỗi
  VỪA: m-1, hai artifact ghi đường dẫn tuyệt đối của máy chạy và không guard nào quét `docs/report/verification/`;
  m-2, control trước/sau đổi cả pyca lẫn OpenSSL đi kèm (3.4.1 → 3.5.5) nên phép đo không tách riêng được bản vá; m-3,
  `_reproduced` và `_reason` không kiểm bậc đo được cùng tính chất ngoài nhóm con của witness. Bốn lỗi THẤP: n-1, câu
  đếm "0 chuỗi hex dài" chỉ đúng với hex có tiền tố `0x` (đo được 99 và 94 chuỗi hex không tiền tố); n-2,
  `_run_version` ghi raw log trước khi kiểm đầu ra nên một probe không in gì có thể để lại một tệp một byte mà lần
  trích xuất sau sẽ lập chỉ mục; n-3, `_reason` gõ cứng phiên bản; n-4, cách tách 49 mục bằng chứng khác nhau giữa ba
  tài liệu.
- **C: đạt.** Không lỗi. C đo lại bốn ô `bkz-enum` (21 trường, 0 sai lệch, vân tay khớp, tệp vào trùng sha256), tự xác
  minh `d·G == Q` bằng `lab.common.ec` và bằng thư viện `ecdsa` của bên thứ ba, chạy lại một ô `tool_error` của
  `enum_pred` (cùng thông báo `SystemError`) và xác nhận việc che khoá là thật.
- **D: đạt có điều kiện.** Không lỗi CAO, năm lỗi VỪA, bốn lỗi THẤP. D tự dựng lại chuỗi `reason` (355 ký tự, trùng
  từng byte `attempt.reason` và `evidence.notes`), dựng 100 ca giả lập cho năm trường witness (100 bị từ chối) cùng 16
  ca bypass cấu trúc, chạy 13 đột biến trên `pyca_cryptography.py` (9 bắt được, 4 sống sót) và 5 đột biến trên driver
  bdd, tính lại 80 hàng artifact, băm lại hai artifact, quét 47 tệp thay đổi tìm khoá riêng, và chạy bộ canh cùng bộ
  nhanh trên bản sao của nó. Năm lỗi VỪA: V-1, mục 13.1 của tệp log canh đếm sai số tệp mới (9 thay vì 11, vì thư mục
  artifact chứa ba tệp) và số tệp sửa (34 thay vì 36, thiếu chính hai tệp mang mục 13 và 8.24); V-2, hai mục ghi A có
  sáu lỗi THẤP trong khi A có bảy, và gán sai nguồn của NIT-1; V-3, `_reproduced` cổng theo boolean còn `_reason` viết
  theo danh sách, nên boolean đúng cùng danh sách rỗng vẫn cho `reproduced`; V-4, bậc ghi trong `reason` lấy từ
  `witness.order` mà không đối chiếu bậc đo, và cổng chấp nhận mọi bậc nguyên từ 2 trở lên; V-5, hàng Q5 của bảng
  nghiệm thu vẫn liệt kê "witness SECT cho pyca" cùng "build OpenPGP.js" là phần còn lại. Bốn lỗi THẤP: T-1,
  `_run_version` vẫn ghi raw log trước khi parse nên một stdout là traceback vẫn để lại tệp được lập chỉ mục; T-2, bốn
  đột biến của D sống sót qua cả bộ kiểm pyca; T-3, `accepted_curves` không được kiểm kiểu; T-4, các bản ghi đã đóng
  vẫn nói "bdd-predicate chưa chạy".
- **E: đạt có điều kiện.** Không lỗi CAO, hai lỗi VỪA, tám lỗi THẤP. E xác nhận cả chín phát hiện của D đã được xử lý
  (V-3 và T-1 chỉ một nửa), chạy lại đủ 16 đột biến đã ghi (16/16 đỏ), tự viết 36 đột biến trên cùng tệp (10 bắt được,
  26 sống sót, 9 ca làm đổi `_reproduced`), dựng 53 tài liệu giả lập, tính lại 80 hàng artifact, băm lại hai artifact
  và 49 mục chỉ mục, quét 47 tệp thay đổi tìm khoá riêng, và chạy bộ canh cùng bộ nhanh trên bản sao của nó. Hai lỗi
  VỪA: V1, cổng tác động và cổng control chỉ đọc `summary` chứ không đọc hàng theo đường cong, nên một tài liệu có
  hàng và `summary` mâu thuẫn vẫn cho `reproduced` (năm ca đo được); V2, câu "không đột biến nào sống sót" chỉ đúng
  với 16 đột biến đã ghi. Tám lỗi THẤP: T1, T-1 của D chỉ đóng một nửa (traceback rồi JSON, JSON không phải object và
  hai dòng JSON vẫn ghi raw log); T2, boolean đọc bằng truthiness trong `interpret` và `_reproduced`; T3, `witness`
  không phải dict lọt cổng rồi làm `_reason` nổ; T4, `_curve_names` nhận tuple, không khử trùng lặp và hàng đường cong
  lạ lọt qua; T5, câu "mười bốn đột biến làm đỏ đúng một phép kiểm" không tái tạo được với cách viết theo nghĩa đen;
  T6, sổ sách phép kiểm thiếu hai; T7, tệp log đo không tái sinh được từ một checkout khác và câu của A về việc sinh
  lại tệp log không còn kiểm được trên cây hiện tại; T8, khi không khai bậc thì bậc đo giữa các đường cong được phép
  khác nhau.
- **F: đạt có điều kiện.** Không lỗi CAO, một lỗi VỪA, sáu lỗi THẤP. F rà phần đã sửa sau E trên bản sao chỉ đọc
  (`diff -rq` với cây cho 0 dòng khác), dựng lại mười một trong ba mươi chín đột biến đã ghi với tập phép kiểm đỏ
  trùng từng cái, tự tính lại 44 đường dẫn khác nhau và 203 lần xuất hiện của mỗi artifact, băm lại 49 mục của
  `evidence/index.json` cùng hai artifact và hai tệp lệnh, đo lại T7, và không phá được đột biến tương đương số 35
  trên ba corpus (11 236 + 11 236 + 250 000 cặp có thứ tự, 0 khác biệt). Lỗi VỪA: F1, cổng tính lại `summary` từ hàng
  nhưng không tính lại ba boolean mà chính hàng suy ra từ trường con của nó, nên bốn tài liệu tự mâu thuẫn ở mức hàng
  vẫn mang `reproduced` (hàng vulnerable ghi `accepted=True` với cả ba `verdict="reject"`; `leaks_parity=True` với
  `odd=error` và `even=ok`; `forged=True` với `outcome` "không tìm được chữ ký giả"; hàng control ghi `accepted=False`
  với cả ba `verdict="accept"`). Sáu lỗi THẤP: F2, phía control không được kiểm kiểu và không bị đòi không ghi nhận
  tác động; F3, cổng raw log vẫn ghi `{}`, object bất kỳ, object chứa `NaN`, object 200 012 byte và báo cáo lỗi
  `curve_supported_error` của chính probe, để tệp cũ sống sót qua một lần chạy hỏng và không liệt kê tệp đã ghi khi
  control chết; F4, bậc đo `null` trên mọi hàng bị từ chối (false negative chưa ghi); F5, tài liệu thiếu đường cong,
  đổi thứ tự `curves` và mang trường tự do đều qua cổng; F6, ba phép kiểm nói quá phạm vi thật và sổ sách T6 gán sai
  nguồn cho ít nhất hai trong mười phép kiểm thêm sau E; F7, fixture bỏ đúng những trường con khiến lớp F1 không thể
  bị bộ kiểm bắt.

Hai ghi chú về quy trình của B. Thứ nhất, cây bị sửa liên tục trong lúc B rà soát: B ghim mọi phát hiện vào bản chụp
B5 (12:25:01Z) và tự kiểm lại từ bốn bản sao mới; hai phát hiện ứng viên đã được tác giả sửa giữa chừng và được ghi là
đã sửa, không tính là phát hiện. Thứ hai, tiền đề của B rằng artifact của đợt 13 không chứa đường dẫn tuyệt đối nào là
không đúng: `run/result.json` có 43 và `e05/result.json` có 5, nhưng tất cả đều là đường dẫn trong container
(`/work/…`, `/usr/local/bin/python`); khác biệt thật của đợt 15 là đường dẫn thuộc máy chạy, nên nội dung phát hiện
không đổi.

Hai ghi chú về quy trình của D và E. Bản chụp của D được chép lúc 12:41:39Z, nên V-1 phản ánh đúng cây ở thời điểm ấy;
lần sửa số tệp của mục 13.1 đã được tác giả làm sau đó và được ghi ở đây là đã sửa. Bản chụp của E được chép lúc
khoảng 13:15Z và khớp repo ở 13:38Z; E cũng xác nhận không tệp nào của repo bị sửa trong phiên của nó. Cả D lẫn E đều
không rà được phần sửa sau bản chụp của chính mình — gồm cả lần sửa các phát hiện V1, V2 và T1–T8 của E.

Ghi chú về quy trình của F. Bản sao của F được chép từ cây sau khi các phát hiện của E đã được xử lý, và `git status`
cùng `diff -rq` cho thấy không tệp nào của repo bị sửa trong phiên của nó. F không chạy lại hai lưới bdd-predicate, bộ
canh, bộ nhanh, phép trích xuất bằng chứng hay phép dựng lại `report.md`; F chạy
`scripts/docs/gen_bdd_crosscheck_log.py` bằng python trên host chứ không trong container, và chỉ ghi ra thư mục
scratch của chính nó.

- **Những gì đợt đã làm sau sáu bản rà soát.**
  - M-1: sinh lại `report.md` và `portfolio.md` sau khi mọi sửa đổi văn xuôi đã xong.
  - Lỗi VỪA thứ nhất của A: thêm `docs/report/verification/g6k-build-2026-12-21.txt` (nguyên văn log dựng G6K dừng ở
    `aclocal-1.16: command not found`, trước khi biên dịch, cùng phép thăm dò toolchain), và dẫn tệp ấy ở tệp log đo,
    mục 10.11 và `docs/report/README.md`.
  - Lỗi VỪA thứ hai của A: viết lại cơ chế 10 khoá khác nhau theo `randrange(1, n)` rút
    `getrandbits((n-1).bit_length())`.
  - Lỗi VỪA thứ ba của A: thêm hai phép kiểm hành vi vào `lab/tests/test_external_crosscheck_bdd.py` và thử ba đột
    biến trên bản sao.
  - Lỗi VỪA thứ tư của A và n-1 của B: ghi phạm vi của `redact()` thành giới hạn đã biết, và sửa câu đếm để nói rõ
    loại nào bằng 0; tệp log đo và mục 10.11 giờ đếm thêm chuỗi hex không tiền tố (99 và 94, trong đó 98 và 93 chuỗi
    dài đúng 64 ký tự là vân tay `sha256`).
  - NIT-1 của A: sửa khối "Thiếu" của hàng REQ-21 trong `docs/requirements/requirements-map.md` để nói rõ công cụ thứ
    nhất dùng N−1 chữ ký còn bdd-predicate dùng đủ m chữ ký trong lattice m+1 chiều.
  - m-1 của B: đo đủ số đường dẫn tuyệt đối của hai artifact (mỗi tệp 44 đường dẫn khác nhau, 203 lần xuất hiện, chia
    theo loại) và ghi ở tệp log đo cùng mục 10.11, kèm lý do không che.
  - m-2 của B: ghi rõ ở mục 6.2.3 của báo cáo và trong docstring của `lab/cve/reproductions/pyca_cryptography.py` rằng
    control đổi hai biến cùng lúc và phép đo không tách riêng được bản vá.
  - m-3 của B: thêm `_witness_is_off_subgroup` và `_witness_clause` vào `lab/cve/reproductions/pyca_cryptography.py`,
    bốn phép kiểm mới vào `lab/tests/test_cve_repro_logic.py`, và bốn phép thử đột biến; chuỗi `reason` của hồ sơ đã
    commit vẫn trùng từng byte với chuỗi sinh lại từ hai tệp stdout thô.
  - n-2 của B và T-1 của D: `_run_version` giờ parse stdout trước, và chỉ một bản ghi parse được mới được ghi thành
    raw log; một probe không in gì, hoặc in traceback, không để lại tệp nào.
  - n-3 của B: `_reason` đọc phiên bản từ chính hai tài liệu, hằng của mô-đun chỉ là dự phòng.
  - n-4 của B: `docs/report/README.md` và `docs/report/security-architecture.md` giờ tách 49 mục cùng cách với khoá
    `incremental_reindex` của `evidence/index.json`.
  - Sáu lỗi THẤP còn lại của A: ghi vào tệp log đo và mục 10.11 của báo cáo; câu "Sage/pari" được đổi thành dẫn đúng
    đuôi stderr đã che.
  - V-1 của D: sửa mục 13.1 của tệp log canh thành mười một tệp mới và ba mươi sáu tệp sửa, và liệt kê đủ ba tệp của
    thư mục artifact.
  - V-2 của D: sửa số lỗi THẤP của A thành bảy trong cả mục 13.2 lẫn mục này, và chuyển việc sửa hàng REQ-21 từ "đợt
    tự sửa" sang NIT-1 của A.
  - V-3 của D: thêm `_impacts_are_on_accepted_curves` và `_curve_names`; `_reproduced` giờ đòi cả hai danh sách tác
    động không rỗng và chỉ gồm những đường cong đã nhận witness.
  - V-4 của D: cổng witness giờ đòi bậc khai trùng bậc đo trên mọi đường cong đã nhận, và từ chối bậc kiểu float hoặc
    bool; docstring của hàm nói rõ cổng không tự kiểm lại phép đo `k·P == O`.
  - V-5 của D: sửa hàng Q5 trong `docs/report/prose/08-danh-gia-thong-ke.md` và thêm một ghi chú ngày 21/12/2026 vào
    `docs/experiments/acceptance.md`.
  - T-2 của D: thêm sáu phép kiểm mới vào `lab/tests/test_cve_repro_logic.py`; cả bốn đột biến sống sót của D giờ đỏ
    (xem mục 13.3 của tệp log canh).
  - T-3 của D: `_curve_names` từ chối dict, chuỗi, số và danh sách không phải chuỗi.
  - V1 của E: thêm `_document_matches_the_probe`, tính lại từ hàng mọi trường mà probe suy ra và đòi trùng với tài
    liệu, cho cả hai phía; hàng phải thuộc ba đường cong mà probe duyệt và mọi phép đo phải là boolean hoặc số nguyên
    JSON; năm ca E nêu giờ đều trả `False`. F chỉ ra rằng hai câu sau cùng rộng hơn những gì cổng ấy kiểm ở thời điểm
    đó (F1 và F2); sau phần sửa của F thì câu ấy mới đúng.
  - V2 của E: thu hẹp câu "không đột biến nào sống sót" về đúng phạm vi của nó, và xử lý chín ca đột biến E nêu (gate
    tác động giao một phần, bỏ điều kiện `forged`, so bậc chỉ với đường cong đầu hoặc cuối, `is False` thành `not`,
    bậc đo 1, `accepted_curves` dạng set, `witness` không phải dict, `params_selfcheck_ok` không phải boolean).
  - T1 của E: `_run_version` chỉ ghi raw log khi stdout là đúng một dòng JSON object không mang khoá `error`.
  - T2 của E: `interpret`, `_reproduced` và `_control_refuses` đòi đúng boolean JSON.
  - T3 của E: cổng suy ra từ hàng đòi `witness` là dict có khoá `order`, và `_reason` không nổ với bất kỳ hình dạng
    nào.
  - T4 của E: `_curve_names` chỉ nhận list JSON gồm chuỗi không lặp; hàng phải thuộc `_PROBE_CURVES`, được ghim với
    khoá `KOBLITZ` của chính asset.
  - T5 của E: đo lại toàn bộ đột biến và ghi đúng số phép kiểm đỏ của từng cái ở mục 13.3.
  - T6 của E: sửa sổ sách phép kiểm (50 phép kiểm so với 28 ở gốc; hai phép kiểm trước đó chưa được gán nguồn; mười
    phép kiểm được thêm sau E). F chỉ ra rằng hai trong mười phép kiểm ấy
    (`test_pyca_claimed_order_must_match_every_measured_order_not_just_one` và
    `test_pyca_row_measurements_must_be_strict`) ghim các ca của V2 chứ không phải V1 hay T1–T4; sổ sách đã được sửa
    lại theo đúng nguồn của cả mười phép kiểm, và sau phần sửa của F tệp có 58 phép kiểm.
  - T7 của E: đo lại việc tái sinh tệp log (trùng từng byte từ đúng đường dẫn của cây, khác tám dòng từ một bản sao)
    và ghi thành giới hạn đã biết của generator; sửa câu của A về việc sinh lại tệp log cho đúng phạm vi.
  - T8 của E: ghim hành vi của chính probe (bậc đo khác nhau thì `order` là `null` và lời chú không nêu bậc) thành
    phép kiểm.
  - F1 của F: thêm `_row_matches_the_probe` vào `lab/cve/reproductions/pyca_cryptography.py`; hàng phải có đủ ba đường
    nạp với `verdict` thuộc `accept`/`reject`/`not_built` và `error` đúng kiểu, `acceptance.accepted` phải suy ra lại
    từ ba verdict ấy, `leaks_parity` từ hai phép đo ECDH (kể cả dạng bị chặn với hai scalar `null`), `forged` từ
    `outcome` của phép giả mạo cùng dấu `u2_even`; cổng hàng còn đòi hai phép thăm dò tác động chặn cùng nhau và một
    hàng bị từ chối không ghi nhận tác động nào. Bốn ca F1 nêu giờ trả `False`.
  - F2 của F: `_control_refuses` đòi `any_accepted`, `any_parity_leak` và `any_forgery` là `False`, ba danh sách tác
    động rỗng và `rejected_curves` đúng ba đường cong theo thứ tự của asset; hàng của control đi qua cùng cổng hàng.
  - F3 của F: `_run_version` xoá tệp cũ của phiên bản ấy trước khi chạy, từ chối hằng số JSON (`NaN`, `Infinity`) bằng
    `parse_constant`, và chỉ ghi khi tài liệu qua cổng; `attempt()` trả `raw_logs` trên mọi đường về không ngoại lệ.
  - F4 của F: hàng mang bậc đo `null` là tài liệu probe hợp lệ, nhưng `_witness_is_off_subgroup` vẫn đòi bậc đo nguyên
    trên mọi đường cong đã nhận, nên tài liệu ấy không bao giờ mang `reproduced`.
  - F5 của F: `_document_matches_the_probe` ghim tập khoá cấp cao và tập khoá `witness`, điểm witness `(0,1)`,
    `version` và `openssl` là chuỗi khác rỗng, `sect_class_exists` và `api` là boolean, `curve_supported` là `True` và
    `tuple(curves)` đúng ba đường cong theo thứ tự asset; `_reproduced` ghim thêm hai bản dựng.
  - F6 của F: sửa ba phép kiểm nói quá phạm vi thật và sửa sổ sách T6.
  - F7 của F: fixture dựng hàng đúng như probe viết; sáu phép kiểm mới được thêm (một cho lớp F1, một cho phía
    control, một cho bậc đo `null`, một cho hình dạng tài liệu, một cho `raw_logs` khi control chết, và một ghim hai
    raw log đã commit với hồ sơ D7).
  - Sau phần sửa của F, bản đo đột biến trên cây sau F chỉ ra ba chỗ hở của chính bộ kiểm: gate tác động không còn
    đổi kết luận trên bất kỳ tài liệu nào còn qua được cổng hàng (hai đột biến bỏ nó sống sót vì tương đương — xem mục
    13.3); cổng hình dạng chưa ghim một tài liệu thiếu hay đổi thứ tự đường cong mang `summary` nhất quán với chính
    các hàng ấy; và khối `acceptance` chưa bị ghim tập khoá, nên một khối mang khoá lạ vẫn qua cổng hàng (đột biến bỏ
    phép đòi tập khoá ấy sống sót, và nó không tương đương: cổng hàng trả `True` cho khối ấy). Đợt thêm hai mối liên
    hệ giữa các khối của hàng (hai phép thăm dò tác động chặn cùng nhau, và một hàng bị từ chối không ghi nhận tác
    động nào), thêm hai phép kiểm cho hàng bị từ chối ghi nhận tác động và cho tập khoá của khối `acceptance`, bổ sung
    phép kiểm hình dạng bằng các tài liệu có `summary` nhất quán, thêm một đột biến cho tập khoá của từng đường nạp,
    rồi đo lại toàn bộ các đột biến trên cây cuối (xem mục 13.3 của tệp log canh).
  - Ngoài sáu bản rà soát, đợt tự sửa một chỗ: mục 10.10 của báo cáo còn nói bdd-predicate chưa được thử (nay trỏ sang
    mục 10.11).

- **Những gì đợt không làm.** Không sửa `scripts/tests/external_crosscheck_bdd.py` và
  `scripts/tests/bdd_predicate_runner.py` sau khi hai lưới đã chạy, vì hai artifact ghi `script_sha256` và
  `runner_sha256` của chính bản mã đã sinh ra chúng; các giới hạn đã biết của driver được ghi lại thay vì vá. Hai
  artifact không được che đường dẫn, vì che sau lần chạy sẽ biến tệp đã commit thành một bản khác với bản đo. Không
  chạy lại bộ nào của compose, forge hay on-chain, không chạy lại hai lưới bdd-predicate, không trích xuất lại bằng
  chứng. REQ-21 vẫn là `partial` và `lab/track_e/crosscheck.py` vẫn trả `external_status="unavailable"`. Cổng witness
  không tự kiểm lại phép đo `k·P == O`: một tài liệu tự nhất quán với bậc đo 3 hay 2^64 vẫn qua cổng, và một tài liệu
  khai `order: null` với các bậc đo khác nhau vẫn qua cổng đúng như probe viết nó. Các bản ghi đã đóng nói
  "bdd-predicate chưa chạy" không được sửa. Sáu đột biến của E chỉ đổi câu chữ của `_reason` và mười một đột biến
  không đổi gì trên 53 tài liệu của E không được ghim riêng. Đột biến đọc ba boolean của `summary` bằng truthiness
  sống sót vì tương đương với mã hiện tại; nó được đo và giải thích ở mục 13.3 của tệp log canh. Hai đột biến bỏ gate
  tác động (một bỏ hẳn, một bỏ điều kiện `forged`) cũng sống sót vì tương đương với mã hiện tại: cổng hàng giờ đòi một
  hàng bị từ chối không ghi nhận tác động nào, nên gate tác động chỉ còn là lớp phòng thủ thứ hai và vẫn được giữ.

- **Những gì không kiểm được.** Việc hai lưới bdd-predicate đã chạy đúng như mô tả: lần chạy nằm ngoài repo, artifact
  tự nhất quán, `script_sha256` và `runner_sha256` khớp với hai tệp đã commit, và bản clone ở `9ff858b6…` sạch — nhưng
  không ai chạy lại được. Các con số của `make cycle` và của sweep E08 lấy từ bản chép trong `evidence/`, vì `runs/`
  bị `.gitignore` và vắng mặt. Phép đo ngược của G6K (có autotools thì dựng được hay không) không được thử. Danh tính
  máy đo ngoài trường `host` của artifact không kiểm được. Mọi thứ sau bản chụp B5 của B không nằm trong phạm vi rà
  soát của B, mọi thứ sau bản chụp 12:41:39Z của D không nằm trong phạm vi của D, và mọi thứ sau bản chụp 13:15Z của E
  không nằm trong phạm vi của E. D không đọc lại mã nguồn của bản clone, không kiểm được bản chạy đầu tiên (rò khoá)
  đã bị xoá, và không xuất DOCX/PDF; E không chạy lại hai lưới, không có định nghĩa gốc của 16 đột biến đã ghi (E viết
  lại từ câu chữ của mục 13.3), và chỉ thử hành vi traceback + JSON bằng runner giả chứ không bằng một lần `uv run`
  thật. F không chạy lại hai lưới, không đo lại 80 hàng artifact hay công thức `agree_with_lab`, không chạy bộ canh và
  bộ nhanh, không dựng lại `report.md`, không kiểm được liệu hai raw log đã commit có bị sửa tay hay không, chỉ đo
  hành vi của `_run_version` bằng runner giả, và không đo nhánh "sinh lại tệp log trùng từng byte khi chạy từ đường
  dẫn của cây" của T7.
