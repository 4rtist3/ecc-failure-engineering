# Plan 2026-12-07 — Vòng lặp đề bài, căn chỉnh repo với docx, bổ sung UI/báo cáo

Nguồn yêu cầu: `docs/spec/` (3 file docx + `README.md` đánh dấu docx nào là bản gốc của mục nào) và yêu cầu làm rõ
của chủ đề: **"xây dựng hệ thống có sẵn lỗi → tấn công → chỉnh parameter cho hết lỗi → tấn công lại, phải thất bại"**.

Trạng thái ngày 2026-12-08 (kiểm tra lần 3, có đủ công cụ trong `/tmp`): **toàn bộ stack sản phẩm đã chạy thật** —
`forge test` 48/48, vitest backend 97/97 trên anvil + Postgres thật, `make test-all` exit 0 (Python 357 · sol 48 · backend 97 ·
schemas 22 · crypto-vectors 6 · DApp 96), `test-slow` 5/5, vòng lặp đề bài `fixed_verified` ở **cả 4 track** qua `make cycle`.
Việc còn lại: `make lab-up` (cần docker daemon — máy này không có) và phần của tác giả (văn xuôi, slide, video).
Không commit gì — chủ đề tự review rồi commit.

Lần kiểm tra 1 ghi "Track E chờ môi trường". Chạy thật mới thấy E có **lỗi trong code** (không phải do môi trường):
xem mục "Lỗi tìm ra khi chạy thật" ở dưới.

Chú giải trạng thái (mục nào cũng phải có test hoặc artifact sinh được; không số tay):

| Trạng thái | Nghĩa |
|---|---|
| ✅ done | đã chạy thật ở môi trường soạn thảo, test/artifact xanh |
| 🟡 implemented | code + test có sẵn, **chưa chạy được** ở môi trường này (thiếu công cụ) |
| ⚠️ gap | chưa đáp ứng yêu cầu đề bài, cần làm thêm (ghi ở mục "Việc còn lại") |

## Môi trường kiểm chứng (để đọc trạng thái cho đúng)

Linux/aarch64, máy **không có sẵn** `make`, `forge`, `anvil`, C compiler, `fpylll`, docker daemon; mọi công cụ được dựng
trong `/tmp`, không cài lên hệ thống: make 4.4, gcc 15 (conda), foundry 1.10.1, **PostgreSQL 19** (compose dùng 16 — lệch phiên bản),
fpylll 0.6.4 (conda-forge). `pnpm` hệ thống cần `LD_LIBRARY_PATH` tới `libatomic`.
- Lần 1 (2026-12-07): máy trần `pytest` 295 passed / 21 failed + 4 error (thiếu C compiler, `fpylll`); bổ sung 2 công cụ → 331 passed.
- Lần 3 (2026-12-08), đủ công cụ: **Python 357 passed** (+4 slow), **forge 48/48**, **backend 97/97**, DApp 96/96, `make test-all` exit 0.
- Chưa chạy được ở đây: `make lab-up` / `db-up` / `seed-demo-docker` (docker socket: permission denied). `seed-demo`, `smoke`,
  `test-backend-smoke` chạy bằng anvil + Postgres ngoài docker đều OK.

---

## Phase 0 — Vòng lặp đề bài (mục tiêu gốc, ưu tiên cao nhất)

Ý tưởng: **mỗi profile là một file parameter**. Tấn công không bao giờ đọc file đó, nên khác biệt trước/sau
chỉ có thể đến từ việc đổi parameter.

| Việc | File | Nghiệm thu | Trạng thái |
|---|---|---|---|
| Parameter file cho mỗi profile: receiver / signer / verifier / timing + `disabled_controls` | `deploy/profiles/{standard,vulnerable,fixed}.yaml` | `test_faults.py` | ✅ |
| Loader suy ra control đang tắt từ giá trị, từ chối file khai sai | `lab/common/faults.py` | `test_faults.py` | ✅ |
| Target đọc parameter: receiver (D), signer (E), verifier (G), timing build (F) | `lab/track_d/experiments/run_d.py`, `lab/track_e/experiments/run_e.py`, `lab/track_g/experiments/run_g.py`, `lab/run_track.py` | `test_run_track.py`, test từng track | ✅ D, E, F, G |
| `make run-track TRACK=.. PROFILE=..`: một tấn công, manifest ghi `fault_params`, `controls.disabled`, `attack_succeeded` | `lab/run_track.py`, `Makefile` | `test_run_track.py` | ✅ (chạy thật qua `make`) |
| `make cycle TRACK=..`: vulnerable → fixed, **cùng tấn công**, chấm `fixed_verified / not_fixed / attack_never_worked` | `lab/cycle.py` | cycle D, E, F, G ra `fixed_verified` (chạy thật) | ✅ D, E, F, G (E đúng sau khi sửa lỗi) |
| Tab "Kết quả lab" của DApp hiện kết quả tấn công trước/sau | `lab/reporting/dashboard.py --bundle`, `apps/dapp/src/lab/LabResults.tsx` | `test_dashboard.py`, vitest | ✅ |
| Track F chạy được trên host Linux (đề bài yêu cầu x86_64) chứ không chỉ macOS | `lab/track_f/probe/probe.c`, `environment.py`, `collector.py` | `test_track_f_*.py` | ✅ (sửa: timer portable, bỏ hardcode `clang`, tự hiệu chuẩn, sửa lỗi profile `fixed` sập + ghi đè bằng chứng) |

### Lỗi tìm ra khi chạy thật (đã sửa, đều có test)

| Lỗi | Hệ quả nếu không sửa | Test bắt lỗi |
|---|---|---|
| Track E `run_profile` gán ngược `(khóa, meta)`, lỗi bị `except Exception` nuốt | bản lỗi bị ghi là "an toàn" → demo E ra `attack_never_worked` | `test_track_e_verification_uses_the_candidate_not_the_metadata` (không cần fpylll) + `test_track_e_real_loop_…` (cần fpylll) |
| Track F chỉ chạy macOS; vòng lặp F sập ở profile `fixed`, ghi đè bằng chứng | F không chạy trên host đề bài yêu cầu; mất bằng chứng | `test_track_f_*`, `test_track_f_loop_plumbing_without_a_compiler` |
| `_latest_dir` chỉ sort theo mtime | hai run cùng một tick thời gian → lấy nhầm run | sửa nhỏ, phủ bởi test cycle |
| `up.sh` để lại pid ma | `down.sh` kill nhầm tiến trình khác | `test_up_sh_failed_start_leaves_no_pid_or_rpc`, `test_down_sh_kills_only_a_real_anvil` |
| `apps/dapp/dist` không trong `.gitignore` | commit nhầm artifact sau khi build | — |

Lần kiểm tra 3 (2026-12-08) — khi stack sản phẩm chạy được lần đầu:

| Lỗi | Hệ quả nếu không sửa | Test bắt lỗi |
|---|---|---|
| **`lab/run_track.py` và `lab/cycle.py` tính sai gốc repo** (`parents[2]` tính từ dưới `lab/` = thư mục **cha** của repo) | `make cycle` ghi bằng chứng **và private key lab** ra ngoài đồ án; `make dashboard` không thấy gì | `test_repo_roots.py` (quét AST mọi `parents[N]` dưới `lab/`) |
| **`scripts/backend/smoke.sh` để sót api/indexer/relayer** — PID ghi là `npx`, tiến trình thật là tiến trình con; `kill` cha không giết con | relayer sót giữ advisory lock toàn DB → `OPS10_second_relayer_cannot_acquire_lock` fail **ngẫu nhiên** ở lần `make test-all` kế tiếp | `test_process_helpers.py` (`kill_tree`/`stop_tree`); tái hiện: smoke → 0 tiến trình sót, 0 listener 18080 → backend 97/97 lần 2 |
| `make dashboard` sập `KeyError: 'config'` khi có bằng chứng thật | chart E05 đọc `sweep.json` mới nhất, nhưng vòng lặp E cũng ghi một `sweep.json` dạng khác | `test_charts.py` (`_latest_matching` + `is_e05_sweep`) |
| DApp cột "control đã tắt" **luôn trống** | UI đọc `controls.disabled_control`, manifest ghi `controls.disabled`; test cũ dùng fixture sai key nên vẫn pass | `test_dashboard.py` (flatten `disabled_control`, suy luận `attack_succeeded`), `labRuns.test.ts` (fixture = manifest thật) |
| `make report RUN_ID=<id trong runs/cycles/*/>` luôn `run not found` (đúng như docs demo chỉ dẫn) | người demo không in được bằng chứng vòng lặp | `test_cli_report.py` (tìm theo tên thư mục **hoặc** `run_id`; từ chối id mơ hồ) |
| `cycle.py` để lại thư mục rỗng trong `runs/cycles/` mỗi lần chạy | rác trong bằng chứng | `test_run_track.py` (`paths.next_run_name`) |
| Makefile có 2 recipe `chain-up` (warning ở mọi lệnh) | noise, dễ giấu warning thật | `test_ops_config.py` |

## Phase 1 — Corpus đúng schema Revised

| Việc | Nghiệm thu | Trạng thái |
|---|---|---|
| D1–D7 bổ sung trường theo schema Revised; registry hash/size | `test_corpus_d1_d6.py`, test registry | ✅ |
| D2 = ECDLP benchmark corpus; D6 = timing trace corpus (synthetic, ghi rõ giới hạn) | test đủ trường, nhãn | ✅ về schema · ✅ D6: 100.000 vết đo thật, `cpu_cycles` đã đo (2026-12-08) · ⚠️ CPU cycles D2 = `null` (chưa đo) |
| D7 dossier 6 CVE đủ trường + schema | test dossier, schema validate | ✅ · ⚠️ CVE-2019-9155 (bản Revised) chưa có dossier |

## Phase 2 — Charts + W_eff

| Việc | Nghiệm thu | Trạng thái |
|---|---|---|
| Chart từ artifact (matplotlib Agg), nhúng vào báo cáo/dashboard | `test_charts.py`, `test_thesis.py` | ✅ |
| Mô hình `W_eff = min{...}` + bảng trong báo cáo | `test_work_factor.py` | ✅ |

## Phase 3 — Ontology, network zones, Makefile/demo

| Việc | File | Nghiệm thu | Trạng thái |
|---|---|---|---|
| Ontology thực thể/quan hệ/ràng buộc (7.7) | `ontology/system.yaml` | `test_ontology.py` | ✅ |
| Compose networks edge/app/rpc, chỉ edge publish, secret chỉ đọc với relayer, healthcheck | `deploy/compose/*.yml`, `deploy/nginx/edge.conf` | `docker compose config -q` × 3 profile, `test_ops_config.py` | ✅ về cấu hình · 🟡 chưa `up` được (không có docker daemon) |
| Backend đọc profile, expose profile; không có nút UI bật lỗi | `services/backend/src/api/routes/config.ts`, test `unit/config.test.ts` | vitest backend | ✅ 97/97 trên anvil + Postgres thật; `test-backend-smoke` order `confirmed` |
| Makefile 7.11 (`lab-up`, `seed-demo`, `smoke`, `run-track`, `report`, `reset-demo`, `cycle`, `dashboard`) | `Makefile` | `test_ops_config.py` parse hợp đồng | ✅ mọi target chạy thật trừ `lab-up`/`db-up`/`reset-demo` (cần docker); `doctor` exit 0 |
| `scripts/chain/up.sh` thất bại không để lại pid/rpc; `down.sh` chỉ kill tiến trình đúng là `anvil` | `scripts/chain/up.sh`, `down.sh` | `test_ops_config.py` (2 test hành vi, chạy thật đường thất bại) | ✅ (sửa: pid ma có thể khiến `down.sh` kill nhầm tiến trình khác) |
| Demo 15–20 phút theo 7.9–7.10 | `docs/demo/demo-15-20.md` | đủ 5 bước, bảng bằng chứng theo track, lệnh thật | ✅ (tài liệu) |

## Phase 4 — DApp UI

| Việc | Nghiệm thu | Trạng thái |
|---|---|---|
| Design system CSS, viewport/lang/favicon | build pass | ✅ |
| Faucet, balance, allowance, reserves, chainId | test component | ✅ |
| Sửa bug flip quote, error/loading, auto-poll, txHash | test: flip reset quote; poll cập nhật status | ✅ |
| History theo owner + tab Kết quả lab (chỉ đọc) | test render list, fetch `/lab-runs.json` | ✅ |
| Liquidity add/remove thật (approve 2 token, min/deadline, 25/50/100%) | test gọi đúng contract args | ✅ |
| UI v2 (2026-12-08): shell sidebar + thanh trạng thái + chip ví; trang **Tổng quan** (vòng lặp đề bài với verdict thật, luồng lệnh, bảng lỗi, hướng dẫn); tab Kết quả lab = dashboard (KPI, thẻ track trước/sau, bộ lọc, manifest mở rộng, chart chú thích); swap thẻ token + preset trượt giá + thanh tiến trình; dark/light, responsive | `App.test.tsx` (overview), `LabResults.test.tsx` (lọc, cặp trước/sau, mở rộng), `test_ops_config.py` (guard: không có công tắc profile; request duy nhất không GET là POST envelope) | ✅ 99 vitest, typecheck, build |
| **Sàn exchange hoàn chỉnh + kịch bản demo (2026-12-08):** 6 trang — Tổng quan · **Thị trường** (ticker giá/reserve/LP/phí, đường cong x·y=k vẽ từ reserve, bảng quote on-chain gọi `pool.quoteExactInput`, feed Swap/Mint/Burn qua `eth_getLogs`, không bịa nến/khối lượng 24h) · **Giao dịch** = trang trade 3 cột (khối lệnh · chart + PoolPanel · PoolTrades "Giao dịch gần nhất"), dưới là OrderHistory; bỏ liquidity sang trang riêng · **Thanh khoản** (vị thế LP: phần pool, lượng rút được + LiquidityFlow) · **Lịch sử lệnh** (vòng đời lệnh + OrderHistory) · Kết quả lab. **Kịch bản demo có sẵn**: nút "Kịch bản demo n/7" ở thanh trên → drawer 7 bước theo `demo-15-20.md`, mỗi bước có việc cần làm, lời dẫn, trang cần mở; cờ "xong" suy ra từ phiên thật (ví kết nối, balance/faucet, quote, 202, confirmed, bundle có run xuyên qua + `fixed_verified`) — không có nút nào tự set; thẻ Kịch bản ở trang Tổng quan | `poolMath.test.ts` (bắt lỗi `spotPrice` sai số decimals), `poolEvents.test.ts`, `Markets.test.tsx`, `PoolCurve`, `DemoGuide.test.tsx`, `App.test.tsx` (6 trang + drawer + tiến trình) | ✅ **126 vitest**, typecheck, build; Python 362. **Restyle 2026-12-08 theo exchange thật** (Binance light / Bybit dark): top nav + dải ticker, panel phẳng, bảng dày, vàng `#f0b90b`, xanh/đỏ mua/bán; `PoolTrades.test.tsx`, `pair.ts` (`usePair` dùng chung) |

## Phase 5 — Báo cáo & bàn giao

| Việc | Nghiệm thu | Trạng thái |
|---|---|---|
| Khung báo cáo: W_eff, chart, bảng CVE, vòng lặp đề bài, so sánh PuTTY/Minerva/TPM-FAIL | `test_thesis.py`; mọi số truy được artifact | ✅ khung + bảng · văn xuôi 40–60 trang do tác giả |
| Responsible-use note | `docs/report/responsible-use.md` | ✅ |
| Requirements map (31 REQ) + mapping docx → repo | `docs/requirements/requirements-map.md`, `docs/spec/README.md` | ✅ |
| CI + `make test` chạy cả backend | `.github/workflows/ci.yml`, `Makefile` | 🟡 `make test-all` xanh cục bộ; workflow chưa chạy trên GitHub ở đợt này (chưa commit) |

---

## Việc còn lại (không làm được trong repo này)

**Cần docker daemon — chủ đề chạy lại để biến 🟡 cuối cùng thành ✅:**
1. `make lab-up` → `seed-demo` → `smoke` qua compose; `make db-up`. Mọi thứ khác (forge, backend, các target `make`)
   đã chạy thật ở môi trường soạn thảo bằng anvil + Postgres ngoài docker.
2. Trên máy của bạn: cài đủ công cụ rồi chạy lại từ đầu, kể cả các mục đã ghi ✅ (chúng mới được chứng minh trên
   Linux/aarch64, chưa trên macOS/Windows của bạn):
   ```bash
   conda install -c conda-forge fpylll     # hoặc micromamba; Xcode CLT cho clang nếu chưa có
   make test test-slow
   make cycle TRACK=D                       # E, F, G tương tự
   ```
   Không có conda: `micromamba create -p /tmp/e-env -c conda-forge python=3.12 fpylll`, rồi thêm đường dẫn
   `…/site-packages` của môi trường đó vào venv bằng một file `.pth`. **Không** dùng `PYTHONPATH`: runner cố ý
   đặt lại biến này cho solver (đúng vậy, để solver không nhìn thấy gì ngoài repo).

**Cần làm thêm (⚠️ gap so với đề bài):**
3. Đo `cpu_cycles` cho D2 (ECDLP benchmark) thay vì để `null` — D6 đã xong (100.000 vết, `cntvct_el0`/`rdtsc`).
4. Dossier CVE-2019-9155 (bản Revised nói 7 CVE, đang có 6).
5. Đo timing CVE thực trên host Linux x86_64 (pin core, tắt turbo) — hiện chỉ có control synthetic.

**Của tác giả:** văn xuôi 40–60 trang, slide, video demo.

## Lệnh kiểm chứng nhanh

```bash
make test-all                           # TS + Python + forge + backend (cần anvil: bash scripts/chain/up.sh)
make test-slow                          # lattice thật: secp256k1, P-521
make cycle TRACK=D                      # E, F, G tương tự (E cần fpylll, F cần C compiler)
make dashboard && make report RUN_ID=<tên thư mục trong runs/cycles/>
```
