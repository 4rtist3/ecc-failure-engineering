# Requirements map — Topic 14

Nguồn tra cứu được trong repo: `docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx` (P§) và
`docs/spec/Topic_14_ECC_Cryptanalysis_Work_Factor_Invalid_Curve_CVE_Revised.docx` (§) — hai tệp đề bài duy nhất
có trong `docs/spec/` (xem `docs/spec/README.md`). Mã `S§`, `T§`, `EV*` và mã gói (`A0x`, `B0x`, `C0x`, …) là
**nhãn của các tài liệu nguồn chưa từng được commit** — không có tệp nào tương ứng trong repo (`git log --all`
không có chúng), nên không dùng làm bằng chứng; cột `Bằng chứng` mới là thứ kiểm được trong repo. Trong repo chỉ
có ba mã EV mang ngữ nghĩa riêng: `EV04` = khoá/nonce/seed sinh từ CSPRNG, chỉ nằm ở truth, seed công khai trong
`config.json` không dùng để sinh khoá (`docs/adr/0009-track-e-hnp.md`, `lab/track_e/generator/target.py`,
`lab/track_d/target.py`, `lab/baselines/ecdlp/target.py`, `packages/schemas/run/run-manifest.schema.json`);
`EV09` = xác nhận `recovered` bắt buộc có holdout (`docs/adr/0009-track-e-hnp.md`); `EV11` = nhãn nghiệm thu của
gate Q3 cho corpus/registry (`docs/experiments/acceptance.md`). Các mã `EV` còn lại không có định nghĩa trong repo.
Bảng chỉ dùng ba từ trạng thái — `done` (test/artifact chạy được ở đây), `implemented` (code + test có sẵn nhưng
chưa chạy được ở môi trường này), `partial` (mới làm được một phần); ngoại lệ ghi ngay trong ô, trong ngoặc.
Không hàng nào dùng `planned` — đó là trạng thái mặc định của bảng gốc (phần còn lại của phát hiện 14A-1 của đợt
rà soát thứ mười bốn), không phải trạng thái dùng trong bảng này. **`done` không đồng nghĩa với "gate PASS"**: nó
chỉ nói phần của mục đó
chạy được ở đây, còn trạng thái từng gate Q1–Q6 nằm riêng trong `docs/experiments/acceptance.md` (nhiều gate vẫn
`CONDITIONAL`, và một số mục `done` gắn với gate chưa PASS).
Bảng phủ đủ **REQ-01 … REQ-31** (31 mục, không còn ID bỏ trống); `REQ-30` là bộ bằng chứng đã biên tập,
`REQ-31` là mục tiêu gốc của vòng lặp (xem ghi chú ở cuối hai dòng đó).

| REQ | Yêu cầu | Nguồn | Gói | Ca kiểm thử | Trạng thái | Bằng chứng |
|---|---|---|---|---|---|---|
| REQ-01 | Swap EVM cục bộ: 2 ERC20 lab, Router, constant-product Pool, add/remove liquidity | P§2.1 Zone 3, P§7.4, S§4 | B01–B07 | SC01, SC13, SC15–SC19, SC22 | done | `forge test` — 9 suite, 54 unit test + 6 invariant (256 run, 128 000 call): **55 test pass** trên Foundry 1.11.0 (native; bản này gộp cả chiến dịch invariant thành 1 test) và **60 test pass** trong image `ecclab/foundry` (forge 1.5.1, đếm từng invariant) — cùng một tập test, đã đối chiếu bằng `forge test --list` (54 `test_*` + 6 `invariant_*` = 60; đo lại 20/12/2026, log `docs/report/verification/w14-battery-2026-12-20.txt` phần 5 và 6); `make smoke` SMOKE OK (đo lại 20/12/2026). Bộ invariant của Pool không còn "xanh rỗng": handler gieo một swap tất định trước chiến dịch, `invariant_SC21_campaign_is_not_vacuous` và `invariant_SC21_fuzzed_swaps_reach_the_pool` bắt buộc phải có swap thành công, `invariant_SC21_swap_outcomes_are_accounted` phân loại **đúng một lần** mỗi lời gọi `swap()`. Vì vậy cột `Reverts: 0` mà forge in ra chỉ nói về **lời gọi handler** (revert bên trong Pool được bắt và đếm riêng bằng `poolSwapReverts`/`poolAddReverts`/`poolRemoveReverts`), không còn là bằng chứng rằng Pool không bao giờ revert |
| REQ-02 | SwapOrder EIP-712 (8 trường, domain name/version/chainId/verifyingContract), strict low-s | P§7.4, S§3.1 | A06, B05 | SC04–SC07, SC12 | done | lab/tests/test_eip712_vectors.py, contracts/test/SwapOrderVectors.t.sol |
| REQ-03 | Router tự kiểm signer, domain, nonce theo owner, deadline, amountIn>0, pair, minAmountOut; revert nguyên tử | P§7.5, S§4.3 | B05, B06 | SC01–SC11, SC14, SC20, SC21 | done | `forge test` 55 test pass native · 60 test pass container (contracts/test/router, security — xem REQ-01); `SwapRouter.initialize` từ chối pool đang trỏ tới router khác (`PoolRouterMismatch`); replay bị chặn: `make smoke` SMOKE OK (đo lại 20/12/2026) |
| REQ-04 | Envelope JWE Compact ECDH-ES + A256GCM, P-256, allowlist, kid | P§2.1 Zone 2, S§3.2 | C03, C04 | API01–API06, API15 | done | services/backend/src/envelope, `test/unit/envelope.test.ts` + `envelope-legacy.test.ts`; nằm trong backend unit **98/98 (12 file)** và phần live của `make test-backend` **98/98 (14 file)** — 20/12/2026 |
| REQ-05 | Backend idempotent theo orderHash; state machine received→validated→submitted→confirmed/reverted/rejected/pending_unknown | P§7.5, S§5.1 | C05–C07 | API10, API14, OPS01–OPS06 | done | `make test-backend` (anvil + Postgres thật) → **196/196 (26 file = 98 unit + 98 live)**, 20/12/2026; gửi lại cùng một order trả về trạng thái đang có (`API14_resubmit_returns_existing_status`), gửi lại order đã `rejected` trả 409 chứ không phải 202 giả (`L5_resubmit_of_a_rejected_order_is_409_not_a_fake_202`); `make test-backend-smoke` order `confirmed`, có txHash |
| REQ-06 | Indexer dựng lại trạng thái từ event/receipt, checkpoint, dedupe | P§7.5, S§6 | C08, C09 | OPS07–OPS09, API11 | done | services/backend/src/indexer; `test/unit/indexer.test.ts` (unit, 98/98 · 12 file) + `test/indexer.test.ts` (phần live, 98/98 · 14 file) — 20/12/2026; `OPS10` (relayer thứ hai không lấy được lock) pass ổn định sau khi sửa `smoke.sh` để sót relayer |
| REQ-07 | Giới hạn tài nguyên, log không lộ secret, error response chuẩn | S§5 | C10 | API07, API08, API13 | done | `services/backend/src/api/app.ts` (`BODY_LIMIT_BYTES` = 16 KiB → 413 `INVALID_REQUEST`), `src/api/limits.ts` (rate limit theo IP → 429 `RATE_LIMITED`, có trần số IP được theo dõi), `src/api/errors.ts` (`sendError`: một hình dạng `{requestId, code, message}` cho mọi lỗi), `src/api/app.ts:51` (tắt log từng request: `logController: new LogController({ disableRequestLogging: true })`), `src/telemetry.ts` (`redactSecrets` cho mọi record log); `test/limits.test.ts` (API08 ×2, API13) + `test/orders.test.ts` (API07) — nằm trong phần live của `make test-backend` **98/98 (14 file)**, 20/12/2026 |
| REQ-08 | DApp: ví, faucet, quote, approve, ký, mã hóa, tiến trình, lịch sử, thanh khoản | P§7.4, S§7 | U01–U07 | UI01–UI09, UI12 | done | apps/dapp: **250 vitest / 39 file** + 1 skip (`src/bundle.test.ts`, chạy thật trên bản build thì **251/251**) + `tsc --noEmit` pass (20/12/2026, `make test-ts-c`). DApp là một **web exchange hoàn chỉnh**: Tổng quan (vòng lặp đề bài, kiến trúc, hướng dẫn, thẻ Kịch bản demo) · Thị trường (ticker từ reserve, đường cong x·y=k, bảng quote on-chain `quoteExactInput`, log Swap/Mint/Burn của pool) · **Giao dịch** — bố cục exchange 3 cột: khối lệnh (thẻ token, quote theo block, approve đúng lượng, ký EIP-712, envelope) · chart pool + giá lớn · "Giao dịch gần nhất" (log Swap, giá = ra/vào, đỏ/xanh theo chiều) · lịch sử lệnh full-width; thanh nav trên + dải ticker kiểu Binance/Bybit (light/dark, vàng thương hiệu) · Thanh khoản (vị thế LP + add/remove) · Lịch sử lệnh (vòng đời received→confirmed + danh sách của ví) · Kết quả lab (dashboard chỉ đọc). **Kịch bản demo có sẵn** trong UI: drawer 8 bước có lời dẫn và điều hướng (kể cả bước thử replay `SEC-L01`), tiến độ suy ra từ phiên thật |
| REQ-09 | Sáu profile (standard, fixed, D_missing_validation, E_nonce_bias, F_vulnerable_build, G_weak_policy) tách **state** (container, mạng và volume theo `COMPOSE_PROJECT_NAME=ecclab-<profile>`) và tách **thư mục secret** (`runtime/secrets/<profile>/`); **corpus `data/public-corpus/` dùng chung cho mọi profile**, và khoá relayer mặc định là cùng một khoá dev của anvil trừ khi `RELAYER_KEY` được đặt; không có nút bật lỗi cho người dùng | P§7.4, S§9 | A03, V03 | UI09, Q6 | done (kiểm bằng test cấu hình; chưa chạy compose-smoke trên runner) | deploy/profiles/*.yaml, deploy/compose, lab/tests/test_ops_config.py. Tab Kết quả lab của DApp nay hiện đúng control đang tắt (sửa lệch key `disabled_control`/`disabled` giữa manifest và UI — `test_dashboard.py`, `labRuns.test.ts`). Câu "Yêu cầu" của hàng này được viết lại theo phát hiện 14A-1/§2.1 của đợt rà soát thứ mười bốn: bản cũ nói "tách khóa, state, corpus", trong khi corpus thì dùng chung và khoá relayer mặc định dùng chung một giá trị dev |
| REQ-10 | Monorepo tái lập: DApp, contract, backend, adapter CVE, scripts, manifest phiên bản | P§5.2.2, P§7.1, S§2.1 | A04, V03 | Q6 | done (kiểm chứng 20/12/2026; CI compose-smoke chưa chạy trên runner) | **Đo lại 20/12/2026 trên cây `72cf1ed`** (commit S2 của đợt rà soát thứ mười bốn; log `docs/report/verification/w14-battery-2026-12-20.txt`): bộ canh báo cáo **51 passed** (5,57 s), fast **792 passed / 1 skipped / 7 deselected** (223,89 s), slow **8 passed / 2 skipped / 793 deselected** (270,47 s), hai test on-chain **2 passed** (5,14 s), forge **55 test** native · **60 test** container (9 suite; `forge test --list` 54 `test_*` + 6 `invariant_*` = 60), backend unit **98** (12 file) + `tsc --noEmit`, backend live **196** (26 file = 98 unit + 98 live), DApp **250** (39 file) + 1 skip + `tsc --noEmit`, `make smoke` SMOKE OK, stack `ecclab-standard` 9 container (8 đang chạy + `deployer` one-shot `Exited (0)`) + `make verify-images` OK; bộ test corpus chạy riêng **54 passed / 1 deselected** (26,14 s). Lần chạy trên cây đóng của đợt nằm ở mục 12 của tệp log canh (do commit đóng đợt thêm vào). **Phiên 19/12 dưới đây là ảnh chụp lịch sử, không còn là số hiện hành:** 19/12/2026 Linux/aarch64 (Docker + Foundry 1.11.0 + gcc), đo trên cây mã `3a86616` (sau đó còn hai commit mã `0894981` — chỉ sửa `lab/tests/test_no_dangling_refs.py` — và `de9473e` của đợt rà soát thứ bảy, cùng commit đóng đợt tám `03afaeb`; bộ canh + bộ fast chạy lại trên `617f636`, `c4700ee`, `de9473e` (mục 6 của `docs/report/verification/final-tree-guard-2026-12-19.txt`), trên `3313ad0` và trên `03afaeb` (mục 7 của cùng tệp), trên `be2f052` — commit chỉ thêm chính mục 7 ấy — và trên cây `d8a0cfc` (cả hai ở mục 8 của cùng tệp, kèm hash của cây đó)): Python fast **644 passed / 1 skipped / 5 deselected** (164,05 s), `test-slow` **6 passed / 2 skipped** (247,53 s) là số của lần đo m7 trên `3a86616`; trên cây `d8a0cfc` là fast **648 passed / 1 skipped / 5 deselected** (165,25 s), `test-slow` **6 passed / 2 skipped / 649 deselected** (241,34 s); đợt rà soát thứ mười và thứ mười một được commit cùng nhau trong `b40bf9f` (hai test mới ở bộ fast và một ở bộ canh của đợt mười, hai test mới ở bộ fast của đợt mười một) và được đo bằng một lần chạy duy nhất trên cây đã commit sinh ra `report.md` — mục 9 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra `report.md`); đợt rà soát thứ mười hai chạy lại lần nữa trên cây đã commit sinh ra `report.md` — mục 10 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra `report.md`), với tám test mới ở bộ fast; 2 skip = `tests/integration/lab-signer-swap/test_onchain_impact.py` vì image `ecclab/lab` thiếu toolchain Foundry — chạy riêng với toolchain của host thì **2 passed** (4,30 s), log ở mục 8 của `docs/report/verification/final-tree-guard-2026-12-19.txt` (lần chạy trên `3a86616`: `docs/report/verification/onchain-impact-2026-12-19.txt`); forge **48 test pass** native · **53 test pass** container (cùng tập 53 test: 47 `test_*` + 6 `invariant_*`); backend unit **95** (11 file) + `tsc --noEmit`, backend live **191** (25 file), DApp **195** (32 file) + `tsc --noEmit`; `make smoke` SMOKE OK; stack `ecclab-standard` 9 container (8 đang chạy + `deployer` one-shot `Exited (0)`) + `make verify-images` OK. Số 18/12 (`542/1`, forge `47·49`, DApp `147`, backend `89`/`180`) là snapshot lịch sử. **Chưa chạy:** job `compose-smoke` trên runner GitHub (không có runner). `.github/workflows/ci.yml` có 4 job. Số cũ `362/48/97/22/6/124` và `434/15 fail` không còn dùng. **Sai lệch cấu trúc P§7.1:** repo dùng `services/backend`, `lab/baselines` + `lab/track_*`, `lab/cve/reproductions`, `data/public-corpus/D1–D8` thay cho `services/api-relayer` + `services/indexer`, `lab/solvers`, `lab/timing`, `lab/cve-adapters`, `data/D1–D7`; thư mục `lab/signers/` mà P§7.1 liệt kê không tồn tại (signer nằm trong `lab/track_e/generator/` và `lab/track_f/`), và P§5.2.2 đòi "scripts SageMath/Python" trong khi repo không có script SageMath nào (dùng `fpylll`) — xem khối sai lệch cuối bảng |
| REQ-11 | Schema dùng chung order/envelope/run/evidence; uint256 dạng chuỗi | S§3.1, S§8 | A05 | API07, EV01 | done | `packages/schemas/{order,envelope,run,evidence,corpus,cve}/*.schema.json` kèm fixture hợp lệ/không hợp lệ; `lab/common/schemas.py` (`validate` + format checker `uint256`); `swap-order__amount_as_number`, `swap-order__overflow_2_256`, `swap-order__leading_zero` bị từ chối; bộ test `packages/schemas` |
| REQ-12 | Golden vector EIP-712 dùng chung client/backend/contract | S§3.1 | A06 | SC05–SC07, SC12 | done | Hai tệp vector, hai nguồn sinh khác nhau: `packages/crypto-vectors/eip712-swap-order.json` do `packages/crypto-vectors/scripts/generate.ts` sinh, đọc bởi `packages/crypto-vectors/test/verify.test.ts`, `contracts/test/SwapOrderVectors.t.sol`, `contracts/test/router/Router.t.sol`, `lab/tests/test_eip712_vectors.py`; `packages/crypto-vectors/pool-quotes.json` do `lab/tools/gen_pool_vectors.py` sinh (độc lập với mã contract), đọc bởi `contracts/test/pool/PoolQuoteVectors.t.sol`, `lab/tests/test_pool_vectors.py`. DApp và backend **không** đọc tệp JSON nào trong hai tệp này: chúng tự tính digest từ cùng bộ `ORDER_TYPES` và cùng domain, nên vector đóng vai trò mốc đối chiếu chéo giữa ba ngôn ngữ chứ không phải nguồn dữ liệu chạy thật |
| REQ-13 | Mỗi run có run_id, track, profile, source_type, curve, build, seed, sample_count, hash tệp | P§7.2, S§8 | L01 | EV01, EV02, EV07, EV08 | done | lab/run_track.py (run_id, track, profile, source_type, curve, build, seed, sample_count, hash); test_run_track.py |
| REQ-14 | Runner + adapter describe/prepare/execute/collect/cleanup; status và outcome tách nhau | S§8 | L02 | EV06 | done | `lab/common/adapter.py` (Protocol `Adapter`), `lab/common/runner.py` + `lab/common/oracle_runner.py` (dùng chung `lab/common/run_support.py`); `status ∈ {completed, failed, timed_out}` tách khỏi `outcome` (`recovered` / `inconclusive` / …), `metrics.status_history`; `test_runner.py`, `test_oracle_runner.py`, `test_manifest.py` |
| REQ-15 | Ground truth chỉ evaluator đọc; solver không đọc khóa/nonce | P§2.1 Zone 5, P§7.2, S§8 | L03 | EV03, EV04 | done (giới hạn: ranh giới tiến trình chỉ áp dụng cho track A và D) | docs/experiments/truth-isolation.md; test_runner (solver_peek/cheat_truth). Track E/F/G gọi solver trong cùng tiến trình — bù bằng kiểm chứng toán học (`d·G == Q`) chứ không phải bằng ranh giới tiến trình |
| REQ-16 | Evaluator độc lập xác minh candidate (dG = Q) | P§4 Track E, S§8 | L05 | EV05, EV09 | done | lab/evaluator/key_recovery.py; test_evaluator |
| REQ-17 | Report/metrics sinh từ raw + config | P§5.1, S§8 | L06 | EV10, EV12 | done | lab/reporting/*; test_report, test_thesis, test_dashboard |
| REQ-18 | Corpus D1–D7 tách nhãn historical / synthetic / ctf-style | P§5.2.3, P§7.2 | L04 | EV11 | done | data/public-corpus/D1–D8 + registry; test_corpus_registry, test_corpus_d1_d6 |
| REQ-19 | Baseline A (ECDLP toy), B (weak curve Pohlig–Hellman), C (nonce reuse) | P§1.1, P§7.4 | L07 | T§6 EV05 | done | lab/baselines/*; test_ecdlp, test_baseline_b, test_baseline_c |
| REQ-20 | Track D: invalid-curve / small-subgroup oracle, CRT, vulnerable vs fixed, Q-count vs success | P§4 Track D, P§5.1.2 | D01–D05 | T§7 Track D 1–6 | done | lab.cycle: D `recovered` → `blocked`; test_run_track.py, test_track_d_* . **Nhánh P-256 thật (đo 18/12/2026, đo lại 19/12/2026; ADR 0014, `docs/experiments/track-d.md` §D06):** 19 điểm bậc nguyên tố trên các đường cong invalid cùng `p` và `a = −3` của P-256, 680 truy vấn/receiver; full-point ghim 19/19 residue (`M ≈ 2^84,118`), x-only 1/19 (18 bậc lẻ mơ hồ `±d`), fixed 0/19; `d = null` ở cả ba run (còn ≈ 2^171,882 ứng viên — **không** phải bằng chứng phá P-256). **Sweep Q:** `run_d.Q_GRID = [20, 40, 60, 80, 100, 111, 140, 200]` chốt trước khi chạy, 10 seed, 120 s/trial → `evidence/track-d/*/sweep_q.json`, bảng ở mục 4.1.5 của báo cáo |
| REQ-21 | Track E: nonce bias/partial → HNP, LLL (+recentering, Track E+), cross-check bdd-predicate & BreakingECDSAwithLLL, CTF-style regression, sweep N×bias với CI | P§4 Track E, P§5.1.2 | E01–E07 | T§7 Track E 1–7 | partial | lab/track_e; 24/24 test Track E + 4 test slow (lattice thật secp256k1, P-521) pass khi có `fpylll`; bộ hồi quy `ctf-benchmarks/` (sáu cấu hình P§8.2, `lab/track_e/ctf_benchmarks.py`, 8 test nhanh + 2 test slow, mục 4.2.7 của báo cáo). Phạm vi: chữ ký synthetic trên lab curve, không phải binary PuTTY. **Đối chiếu ngoài:** adapter trong lab (`lab/track_e/crosscheck.py`) vẫn trả `external_status="unavailable"` vì hai công cụ ngoài không được vendor và lab chạy offline — đó là trạng thái của adapter, không phải là không có phép đối chiếu nào: đợt 13 chạy thật BreakingECDSAwithLLL ngoài lab (image tạm, bản clone ở commit `7cacc09e…`, `scripts/tests/external_crosscheck.py`, log `docs/report/verification/external-crosscheck-2026-12-20.txt`, mục 10.10 của báo cáo): lưới 8 cấu hình × 5 seed, công cụ ngoài khôi phục đúng 23/40 ca và khớp solver nội bộ ở cả bốn cấu hình đủ thông tin (20/20); ở cấu hình biên (128 bit đã biết, N=3) công cụ ngoài chỉ đúng 3/5 trong khi solver nội bộ đúng 5/5; 17 ca trả về ứng viên sai gồm 2 ca của cấu hình biên ấy và 15 ca của ba cấu hình N=2; solver nội bộ khôi phục 40/40. Đợt 15 chạy thật bdd-predicate ngoài lab (bản clone ở commit `9ff858b6…`, `scripts/tests/external_crosscheck_bdd.py` và `scripts/tests/bdd_predicate_runner.py`, log `docs/report/verification/external-crosscheck-bdd-2026-12-21.txt`, mục 10.11 của báo cáo): lưới 8 cấu hình × 5 seed cho mỗi solver fpylll-only, công cụ ngoài khôi phục đúng 31/40 ca với `bkz-enum` và 26/40 ca với `enum_pred`, không ca nào sai khoá; solver nội bộ khôi phục đúng 25/40 ca và hai bên cùng đúng 25 ca (lưới `bkz-enum`). **Thiếu:** phép đối chiếu ngoài không nằm trong CI (cần mạng, bản clone, Sage và `fpylll`); bdd-predicate chỉ biểu diễn được mô hình `msb_zero` và chỉ đối chiếu ở mức solver, không phải mức lattice; công cụ ngoài thứ nhất (BreakingECDSAwithLLL) không tương đương solver nội bộ ở ca thiếu chữ ký (nó dựng lattice theo hiệu nonce nên chỉ dùng N−1 chữ ký), còn bdd-predicate dùng đủ m chữ ký trong lattice m+1 chiều. Hàng này chỉ thành `done` khi cả hai công cụ ngoài chạy được trong lab |
| REQ-22 | Track F: đo timing local (RDTSC/perf hoặc timer ARM có ghi giới hạn), 100.000 vết khởi đầu, effect size, CI 95%, p-value, re-test fixed | P§1.3, P§4 Track F, P§5.1.1 | F01–F07 | T§7 Track F 1–7 | partial (thiếu host x86_64) | Bằng chứng 19/12/2026 (bản biên tập đã commit `evidence/track-f/20261219T034715Z/`; thư mục run gốc `runs/track-f/20261219T034715Z` bị `.gitignore` nên không có trong bản clone; `docs/experiments/track-f.md`): probe tổng hợp `vuln` median **1960 vs 3960 ns** (chênh 2000 ns = 50× độ phân giải 40 ns; effect 2,0; CI `[2000,2000]`; Mann–Whitney p = 1,19e-82) → `ct` chênh 0 ns, `not_detected`; **held-out** 200 train / 200 holdout (tách theo thứ tự thu thập): vuln FP 0,0 / FN 0,0 / accuracy 1,0 (Wilson `[0,981; 1,0]`), ct 0,981 / 0,010 / 0,49 (CI `[0,422; 0,559]`) ⇒ cổng HNP đóng; **âm tính đối chứng P-256** (libcrypto 3.0.22): `ct` không tách được (chênh 0 ns, p 0,786 ở 1 bit và p 0,0553 ở 128 bit), `nct` 128 bit tách được (chênh 248 662 ns, CI `[245 462,5; 252 961,0]`, p = 2,56e-34, holdout 1,0) ⇒ null ở `ct` không phải do pipeline mất nhạy. 49 test `lab/tests/test_track_f_*.py`: **48 pass + 1 skip** (skip = `test_track_f_collector.py:46` cần image `ecclab/openssl`; chạy bằng `make track-f-openssl`). D6: 100 000 vết workload stand-in tổng hợp + record OpenSSL thật 3.0.15/3.0.16 detection-level (3000 chữ ký/bản, `detectable=false`, D7 dossier `blocked`; tái đo 18/12 vẫn `detectable=false`). **Còn thiếu:** host Linux x86_64 pin core/tắt turbo cho ~300 ns, RDTSC và key extraction — `host_suitable_for_cve_timing=false` |
| REQ-23 | Track G: verifier differential node-forge/pyca/OpenSSL/Bouncy Castle, taxonomy, replay/authorization | P§4 Track G | G01–G05 | T§7 Track G 1–6, SC12 | done | lab.cycle: G `accepted_invalid` → `enforced`; test_track_g_* |
| REQ-24 | Bảy CVE (6 Proposal + CVE-2019-9155 Revised): 2015-7940, 2016-9121, 2024-31497, 2024-13176, 2026-26007, 2026-33895, 2019-9155 có provenance và trạng thái thực | P§3 + Revised §12 D7 | H01–H04 | Q5 | done | data/public-corpus/D7 (3 reproduced — gồm pyca từ đợt 15, 3 partially_reproduced — gồm OpenPGP.js, 0 literature_only, 1 blocked OpenSSL); test_cve_dossier, test_cve_run_h, test_corpus_d1_d6, test_cve_openpgp_oracle |
| REQ-25 | Thống kê: success rate theo N (E) và theo Q (D), CI 95%, p-value, đo trước/sau vá cùng ngân sách | P§1.3, P§5.1 | E05, F05, D04, V05 | T§8 | done | `test_track_e_experiments.py` (sweep + Wilson CI, giữ cả thất bại), `test_track_d_experiments.py`, `test_track_f_analysis.py`; trước/sau ở cả 4 track qua `lab.cycle`; sweep Q của Track D (`evidence/track-d/*/sweep_q.json`, mục 4.1.5) và sweep N của Track E (`evidence/track-e/*/sweep_n.json`, mục 4.2.5) đều kèm số trial và CI Wilson 95% |
| REQ-26 | So sánh với mốc công bố: PuTTY ~60 chữ ký, Minerva ~500/1200/2100, TPM-FAIL ~40 000 chữ ký (Minerva giảm còn ~900 chữ ký trên cùng bộ dữ liệu TPM-FAIL) | P§5.1.4 | E05, F05 | T§8 | done (trích dẫn) | docs/report/report.md mục 4.0.2; số trích từ **bản đề xuất** `docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx` (bản đề bài Revised không có các con số này); bản đề xuất ghi chúng lấy từ bản tóm tắt tìm kiếm nên đã đối chiếu bản gốc ngày 20/12/2026 — ba tài liệu (†) và các con số Minerva/TPM-FAIL ở `docs/report/verification/dblp-iacr-reference-check-2026-12-20.txt`, mốc ~60 chữ ký của PuTTY (advisory của nhà phát hành và NVD) cùng mệnh đề "dưới 1 bit" của LadderLeak (ePrint 2020/615 và Crossref) ở `docs/report/verification/putty-ladderleak-reference-check-2026-12-20.txt`, tất cả đều khớp; chúng vẫn **không phải** số đo của đồ án |
| REQ-27 | Dashboard chỉ đọc run/evidence, hiển thị cả run failed/timed_out, chặn path traversal | S§7 | V01, V02 | UI10, UI11 (nhãn của bảng nghiệm thu gốc; trong repo chỉ còn là chú thích ở `lab/reporting/safe_path.py` và `lab/tests/test_portfolio.py`, không có test nào mang tên ấy) | partial | `lab/reporting/dashboard.py` (`safe_path.resolve_artifact` từ chối `..`, đường dẫn tuyệt đối và symlink thoát gốc; liệt kê mọi status); `lab/tests/test_dashboard.py`; xem `docs/experiments/acceptance.md` (V01, V02). **Giới hạn:** hai phần đầu (chỉ đọc, chặn traversal) có bằng chứng thật; phần "hiển thị cả run failed/timed_out" mới chỉ được kiểm trên fixture tổng hợp trong `test_dashboard.py`, vì bộ bằng chứng `evidence/` không có run `failed` hay `timed_out` nào (xem REQ-30) |
| REQ-28 | Backup/restore, fault drill, clean rebuild | S§6, S§9 | V03, V04 | OPS10 (có test thật trong `services/backend/test/relayer.test.ts`), OPS11–OPS15 (nhãn của bảng nghiệm thu gốc, không xuất hiện trong bất kỳ tệp mã hay test nào của repo) | done | `lab/ops/backup.py` + `scripts/ops/{backup,restore}.sh`: round-trip SHA-256 khớp (kể cả file rỗng), restore bỏ qua entry traversal và symlink thoát gốc — `lab/tests/test_backup.py`; fault drill = `make cycle TRACK=D\|E\|F\|G` (4/4 `fixed_verified`); **clean rebuild đã chạy trọn vẹn 20/12/2026** trên bản clone sạch (`--no-local`) của commit S2 `72cf1ed`: `DRILL_EXIT=0`, dòng cuối `clean-rebuild OK`, clone vẫn sạch sau khi chạy (`STATUS_AFTER=0`), cả hai submodule chưa khởi tạo trước khi chạy, và mọi bộ mà `make test` gọi đều xanh (fast 792/1/7, slow 8/2/793, schemas 25, crypto-vectors 14, DApp 39 tệp / 250 + 1 skip, backend unit 12 tệp / 98; `forge test -q` chỉ dám nói thoát 0 vì `-q` không in số test) — log `docs/report/verification/clean-rebuild-drill-w14-2026-12-20.txt`. Lần khoan đầu trong ngày dừng ở `uv sync` và được commit nguyên văn làm âm tính đối chứng ở `docs/report/verification/clean-rebuild-drill-failed-2026-12-20.txt`; tiền đề của lần chạy là host phải có CPython 3.12 do uv quản lý (`uv python install 3.12`, đo ở `docs/report/verification/uv-sync-python-baseline-2026-12-20.txt`). **Khoảng trống còn lại không nằm ở REQ-28 mà ở CI:** job `compose-smoke` chưa chạy trên runner GitHub (xem REQ-10 và hàng V03 của `docs/experiments/acceptance.md`) |
| REQ-29 | Báo cáo 40–60 trang, slide, video demo | P§5.2.1, P§6 | V05, V06 | Q6 | partial (báo cáo: số trang PDF đã đo — chỉ định dạng dày đặc nằm trong dải 40–60 trang của đề bài, còn định dạng mặc định, biến thể `--wide-cols 7`, biến thể thân bài 11 pt/lề 2 cm thì vượt cận trên); slide/video: tác giả | `lab/reporting/thesis.py` + `docs/report/prose/01..10-*.md` → `docs/report/report.md` (sinh lại từ artifact, số từ tự đếm ở header — 45 167 từ —, `test_thesis.py` giữ báo cáo byte-identical với generator); số trang PDF đo được bằng `scripts/docs/export_report.py` (mục 10.9 của báo cáo, log `docs/report/verification/report-export-w14-2026-12-20.txt`, hai lần đo trước trên cây cũ hơn ở `docs/report/verification/report-export-2026-12-20.txt`): **90/74/107/57 trang** ở bốn định dạng (mặc định, `--wide-cols 7`, thân bài 11 pt/lề 2 cm, dày đặc), đo lại ở PHẦN C của log ấy trên chính `report.md` mà commit S4 commit (sha256 `4e478c92…`, 45 167 từ = 129 + 38 839 + 6 199, 576 khối, 366 dòng bảng, 10 hình); phần A của cùng log là bản đo 89/73/106/56 của commit S1 trên một tệp nguồn đã bị thay — số trang là hàm của định dạng nộp, số trang của DOCX không đo được; `docs/report/slides-outline.md` + `docs/report/demo-script.md` là khung — slide và video thật chưa làm |
| REQ-30 | Raw logs và bằng chứng trước/sau vá, kể cả thất bại/timeout | P§5.2.4 | L06, V05 | EV06, Q4 | done (giới hạn: không có run `failed`/`timed_out` nào trong bộ bằng chứng; `runs/` bị `.gitignore`) | `runs/` (giữ nguyên cả run thất bại/timeout — hiện 90 run trong `evidence/run-index.json` đều `completed`, thất bại chỉ được giữ ở mức dòng sweep `failures_kept`) **và** bộ bằng chứng đã biên tập `evidence/` do `evidence/extract_evidence.py` sinh (8 quy tắc, dừng khi vi phạm; `index.json` ghi sha256 nguồn + bản sao, không truth, không đường dẫn tuyệt đối; bảng chi tiết ở mục 10.1 của báo cáo); `test_dashboard`, `test_manifest.py::test_committed_evidence_bundle_is_self_consistent` |
| REQ-31 | **Mục tiêu gốc**: hệ thống có sẵn lỗi → tấn công → chỉnh parameter → cùng tấn công thất bại; một parameter file mỗi profile; tấn công không đọc parameter | P§7.10 (đích), xác nhận của chủ đề | L08 | test_faults, test_run_track (cycle D, E, F, G) | done (D, E, F, G) | `deploy/profiles/*.yaml`, `lab/common/faults.py`, `lab/cycle.py`, `make cycle`. **Cả 4 track chạy lại ngày 19/12/2026 qua `make cycle`, đều `fixed_verified`** (D `recovered`→`blocked`, E `recovered`→`blocked`, F `detected`→`not_detected`, G `accepted_invalid`→`enforced`; `attack_unchanged=true`; bằng chứng trong `runs/cycles/*-20261219T03*`, bản biên tập trong `evidence/cycles/*-20261219T03*`). Lỗi tìm ra khi chạy thật: (1) vòng lặp E gán ngược kết quả solver → bản lỗi bị tính là "không xác minh"; (2) `run_track.py`/`cycle.py` tính sai gốc repo → bằng chứng + private key lab ghi ra **ngoài** đồ án. Cả hai đã sửa, có test. *Ghi chú:* bản đánh giá độc lập gọi bộ bằng chứng `evidence/` là "REQ-31"; ở bảng này yêu cầu đó là **REQ-30** |

> **Ngày 2026-12-08 — trạng thái thật ở môi trường soạn thảo** (Linux/aarch64; mọi công cụ dựng trong `/tmp`, không cài lên hệ thống).
> *Snapshot lịch sử — giữ nguyên để đối chiếu, **không** còn là số hiện hành. Số hiện hành là khối 20/12/2026 bên dưới;
> riêng con số `forge 48` của khối này còn bị thay bằng cách đếm mới (48 native / 53 container — xem REQ-01).*
> - Lần 1 (12-07), máy trần: `pytest` 295 passed, 21 failed + 4 error (thiếu C compiler, `fpylll`); bổ sung 2 công cụ → 331 passed.
> - Lần 3 (12-08), đủ công cụ (make, gcc, foundry, Postgres, fpylll): `make test-all` **exit 0** — Python **357**, forge **48**,
>   backend **97**, schemas 22, crypto-vectors 6, DApp **96**; `make test-slow` 5/5; `make doctor` exit 0; vòng lặp **D/E/F/G**
>   `fixed_verified` qua `make cycle`; `make dashboard`, `make report` chạy với bằng chứng thật.
> - Lệch môi trường cần ghi khi báo cáo: **PostgreSQL 19** (compose dùng 16), **gcc** thay `clang`, CPU **aarch64** (đề bài nói x86_64 cho timing).
> - Chưa chạy ở đây: `make lab-up` / `db-up` / `reset-demo` (docker socket: permission denied); CI trên GitHub (chưa commit).
>
> **Lỗi tìm ra nhờ chạy thật (đã sửa, đều có test):**
> - **Track E — vòng lặp cho kết quả sai.** `run_profile` gán ngược cặp `(khóa, meta)` mà solver trả về, lỗi bị `except Exception`
>   nuốt → bản lỗi được ghi là "không xác minh" → verdict `attack_never_worked`. Test E lúc trước không chạy được ở máy soạn thảo
>   nên không ai thấy. Trước khi sửa: solver claim 10/10, xác minh 0/10. Sau: 10/10 và 10/10.
> - **Track F — chỉ chạy trên macOS** (`mach_absolute_time`, `clang` hardcode) dù đề bài yêu cầu Linux x86_64; vòng lặp F sập ở
>   profile `fixed` và ghi đè bằng chứng bản lỗi. Nay chạy Linux + macOS, probe tự hiệu chuẩn.
> - **`scripts/chain/up.sh`** để lại pid "ma" khi anvil khởi động thất bại → `down.sh` có thể kill nhầm tiến trình khác.
>
> Lần 3 (12-08) — khi stack sản phẩm (forge, backend, `make`) chạy được lần đầu:
> - **`lab/run_track.py` và `lab/cycle.py` tính sai gốc repo** (`parents[2]` từ dưới `lab/` = thư mục cha của repo) → `make cycle`
>   ghi bằng chứng **và private key lab** ra ngoài đồ án. Test: `test_repo_roots.py` quét AST mọi `parents[N]`.
> - **`scripts/backend/smoke.sh` để sót api/indexer/relayer** (kill `npx` cha, không kill tiến trình con) → relayer sót giữ advisory
>   lock → `OPS10` fail **ngẫu nhiên** ở lần `make test-all` kế tiếp. Test: `test_process_helpers.py`; tái hiện và hết lỗi.
> - `make dashboard` sập `KeyError: 'config'` với bằng chứng thật (chart E05 đọc nhầm `sweep.json`) — `test_charts.py`.
> - DApp cột "control đã tắt" luôn trống (UI và manifest dùng hai key khác nhau) — `test_dashboard.py`, `labRuns.test.ts`.
> - `make report RUN_ID=<id cycle>` luôn "run not found" đúng như docs chỉ dẫn — `test_cli_report.py`.
> - `cycle.py` để lại thư mục rỗng trong `runs/cycles/`; Makefile có 2 recipe `chain-up`.
>
> **Bài học quy nạp:** mọi test bị bỏ qua (thiếu công cụ, marker `slow`) là chỗ lỗi ẩn. Lần kiểm tra kế tiếp phải chạy đủ
> `pytest -m slow lab/tests tests/integration` trên máy có đủ công cụ, không chỉ nhìn con số "passed".

> **Ngày 2026-12-18 — snapshot lịch sử** (host Linux/aarch64 có Docker + Foundry + gcc; khối 12-08 ở trên là snapshot lịch sử, còn số hiện hành nằm ở khối 2026-12-20 bên dưới):
> - Python `make test-py-c`: fast **542 passed / 1 skipped / 5 deselected** (152,13 s) · slow **6 passed / 2 skipped / 543 deselected** (212,08 s).
> - forge: **49 passed** trong image `ecclab/foundry` (forge 1.5.1, đếm từng invariant) · **47 passed** với Foundry 1.11.0 native (gộp chiến dịch invariant thành 1) — cùng một tập 49 test (46 unit + 3 invariant, 9 suite) theo `forge test --list`.
> - TS `make test-ts-c`: DApp **147 test / 29 tệp** + typecheck · backend unit **89 test / 11 tệp** + typecheck · `packages/crypto-vectors` **14 test** · `packages/schemas` **25 test**.
> - Backend live `make test-backend` (anvil + Postgres thật): **180 test / 25 tệp**.
> - `make smoke` → `SMOKE OK`; `make cycle TRACK=D|E|F|G` → 4/4 `fixed_verified`; `make lab-up` 9 container healthy + `make verify-images` → `image provenance OK`.
> - Chưa chạy được ở đây: job `compose-smoke` trên runner GitHub (không có runner); 2 test `tests/integration/lab-signer-swap/test_onchain_impact.py` vẫn skip trong `make test-py-c` (image `ecclab/lab` không có `anvil`/`forge`/`cast`) — đã chạy riêng với toolchain Foundry của host: **2 passed**, log ở `docs/report/verification/onchain-impact-2026-12-18.txt`.

> **Ngày 2026-12-19 — snapshot lịch sử** (cùng host; số hiện hành là khối 2026-12-20 bên dưới).
> Bộ canh báo cáo, bộ fast, bộ slow, hai test on-chain và
> `make test-ts-c` được chạy lại trên **cây `d8a0cfc`** (đợt rà soát độc lập thứ chín; mục 8 của
> `docs/report/verification/final-tree-guard-2026-12-19.txt`, kèm hash của cây đó) — đó là nguồn của các con số dưới đây,
> và `make test-ts-c` chạy lại vì đợt ấy sửa `packages/schemas/cve/cve-dossier.schema.json`.
> Lần chạy mới nhất của đợt ấy là
> mục 11 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này): đợt rà soát thứ mười ba sửa mã,
> thêm bộ hồi quy CTF, bảng ablation và phép đối chiếu ngoài, tái sinh `report.md` rồi chạy lại chính các bộ ấy trên
> cây đã commit sinh ra `report.md`; số test của cây đóng đợt ấy so với các con số ấy được ghi trong chính mục ấy.
> Các bộ còn lại giữ số của lần đo cuối có log thô đã commit
> trên cây mã `3a86616` — commit bỏ hai dạng hex không tiền tố của phép quét khoá và siết guard tham chiếu sau đợt rà
> soát độc lập thứ năm; sau đó còn hai commit mã (`0894981` chỉ sửa `lab/tests/test_no_dangling_refs.py`, `de9473e`
> của đợt rà soát thứ bảy) cùng commit đóng đợt tám `03afaeb` — vì đợt này không đụng tới đầu vào của chúng; các lần
> chạy lại trước đó trong phiên — `617f636`, `c4700ee`, `de9473e` (mục 6 của tệp log canh), `3313ad0`, `03afaeb`
> (mục 7) và `be2f052` — commit chỉ thêm chính mục 7 ấy — vẫn giữ nguyên số của chúng; bộ bằng chứng `evidence/` đã
> trích xuất lại trên `45eb7f4` và tài liệu đã tái sinh; khối 2026-12-18 ở trên là snapshot lịch sử):
> - Python `make test-py-c`: fast **648 passed / 1 skipped / 5 deselected** (165,25 s) · slow **6 passed / 2 skipped /
>   649 deselected** (241,34 s).
> - forge: **53 test pass** trong image `ecclab/foundry` (forge 1.5.1, đếm từng invariant) · **48 test pass** với Foundry 1.11.0 native
>   (gộp chiến dịch invariant thành 1) — cùng một tập 53 test (47 `test_*` + 6 `invariant_*`, 9 suite) theo `forge test --list`.
> - TS `make test-ts-c`: DApp **195 test / 32 tệp** + typecheck · backend unit **95 test / 11 tệp** + typecheck ·
>   `packages/crypto-vectors` **14 test** · `packages/schemas` **25 test**.
> - Backend live `make test-backend` (anvil + Postgres thật): **191 test / 25 tệp** (95 unit + 96 live).
> - `make smoke` → `SMOKE OK`; `make cycle TRACK=D|E|F|G` → 4/4 `fixed_verified` (bốn run lúc 03:31 ngày 19/12 trên
>   commit `2b6c806` — lần đo m7 không chạy lại `make cycle`); `make verify-images` trên stack `ecclab-standard` (9
>   container: 8 đang chạy + `deployer` one-shot `Exited (0)`) → `image provenance OK`.
> - Bộ bằng chứng: `evidence/extract_evidence.py` → **49 mục** trong `evidence/index.json` (46 của lần trích xuất + 2 stdout thô OpenPGP.js lập chỉ mục tăng dần + 1 stdout thô pyca/cryptography 46.0.5 của đợt 15, xem khoá `incremental_reindex` và khối sai lệch đợt 14 ở cuối bảng); `git_commit = 45eb7f4` (lần trích xuất) và `source_runs_git_commit = 2b6c806` (commit mà runner ghi lúc chạy — không run nào được chạy lại sau đó, xem `evidence/README.md` §8).
> - Chưa chạy được ở đây: job `compose-smoke` trên runner GitHub (không có runner); 2 test
>   `tests/integration/lab-signer-swap/test_onchain_impact.py` vẫn skip trong `make test-py-c` (image `ecclab/lab` không có
>   `anvil`/`forge`/`cast`) — đã chạy riêng với toolchain Foundry của host: **2 passed**, log ở
>   `docs/report/verification/onchain-impact-2026-12-19.txt`.
>
> **Ngày 2026-12-20 — trạng thái hiện hành** (cùng host; đợt rà soát độc lập thứ mười bốn sửa mã, văn xuôi và bộ
> canh). Mọi con số dưới đây đến từ một lần chạy ĐẦY ĐỦ các bộ trên cây `72cf1ed` (commit S2 của đợt), log thô
> `docs/report/verification/w14-battery-2026-12-20.txt`; cây làm việc sạch trước và sau toàn bộ lần chạy
> (`TREE_STATUS_LINES=0`, `TREE_STATUS_AFTER=0`).
> Lần chạy trên cây đóng của đợt nằm ở mục 12 của tệp log canh (do commit đóng đợt thêm vào).
> - Python `make test-py-c`: bộ canh báo cáo **51 passed** (5,57 s) · fast **792 passed / 1 skipped / 7 deselected**
>   (223,89 s) · slow **8 passed / 2 skipped / 793 deselected** (270,47 s); skip duy nhất của bộ fast là
>   `lab/tests/test_track_f_collector.py:46` (cần image `ecclab/openssl`), hai skip của bộ slow là đúng hai test
>   on-chain — chạy riêng với toolchain Foundry của host thì **2 passed** (5,14 s; bọc `bash -c` là bắt buộc, không
>   có nó `anvil` không có trên PATH và pytest vẫn thoát 0).
> - forge: **60 test pass** trong image `ecclab/foundry` (forge 1.5.1, đếm từng invariant) · **55 test pass** với
>   Foundry 1.11.0 native (gộp chiến dịch invariant thành một test) — cùng một tập 60 test (54 `test_*` + 6
>   `invariant_*`, 9 suite) theo `forge test --list`, chỉ khác cách đếm invariant.
> - TS `make test-ts-c`: DApp **250 test / 39 tệp** + 1 skip (`src/bundle.test.ts`, chạy thật trên bản build thì
>   **251/251**) + typecheck · backend unit **98 test / 12 tệp** + typecheck · `packages/crypto-vectors` **14 test** ·
>   `packages/schemas` **25 test** — cộng lại 55 tệp test và 387 test pass (+ 1 skip của DApp).
> - Backend live `make test-backend` (anvil + Postgres thật): **196 test / 26 tệp** (98 unit + 98 live), 45,62 s.
> - `make smoke` → `SMOKE OK`; stack `ecclab-standard` dựng thật (`make lab-up` 14:43:50Z → `make test-stack-e2e`
>   `STACK E2E OK` → `make verify-images` → `image provenance OK` → `make lab-down`; mọi lệnh thoát 0), kèm âm tính
>   đối chứng của gate mới `scripts/ops/assert-stack-up.sh` (`GATE_AFTER_STOP_EXIT=1`, `GATE_AFTER_START_EXIT=0`).
> - Khoan clean-rebuild trên bản clone sạch của `72cf1ed`: `DRILL_EXIT=0`, dòng cuối `clean-rebuild OK` — log riêng
>   `docs/report/verification/clean-rebuild-drill-w14-2026-12-20.txt` (lần khoan đầu trong ngày dừng ở `uv sync` và
>   được giữ nguyên làm âm tính đối chứng ở `docs/report/verification/clean-rebuild-drill-failed-2026-12-20.txt`).
> - Bộ bằng chứng `evidence/` KHÔNG trích xuất lại toàn bộ (worktree này không có `runs/`): `evidence/index.json`
>   giữ `git_commit = 45eb7f4`, `source_runs_git_commit = 2b6c806` và khoá `incremental_reindex`; bốn run `make cycle`
>   lúc 03:31 ngày 19/12 vẫn là nguồn của hàng "Vòng lặp đề bài".
> - Chưa chạy được ở đây: job `compose-smoke` trên runner GitHub (không có runner); phép đo timing chuẩn của
>   Track F trên host x86_64 vẫn là `PENDING:track-f-x86-64-pinned`; số trang PDF của báo cáo đo ở log riêng.

> Trạng thái: `done` = test/artifact chạy được ở đây · `implemented` = code + test có sẵn nhưng chưa chạy được ở môi trường này ·
> `partial` = mới làm được một phần;
> bảng này không dùng `planned` và `done` **không** phải "gate PASS" (xem đầu bảng).
> **6 vs 7 CVE**: Proposal (cao học) nêu 6 CVE; Revised thêm
> CVE-2019-9155 — đã có dossier `data/public-corpus/D7/CVE-2019-9155.json` (`partially_reproduced`: bản dựng
> OpenPGP.js 4.2.0/4.3.0 + oracle residue, chưa khôi phục trọn khoá)
> và provenance trong `lab/cve/catalog.py`. **D2** = ECDLP benchmark corpus (Revised),
> không còn golden vectors. **D8** là corpus bổ sung ngoài D1–D7. **3 vs 6 profile**: P§7.4 nêu ba profile
> `standard`, `vulnerable`, `fixed`; repo dùng sáu profile `standard`, `fixed`, `D_missing_validation`,
> `E_nonce_bias`, `F_vulnerable_build`, `G_weak_policy` (`deploy/profiles/*.yaml`) — không có profile nào tên
> `vulnerable`, mỗi track có profile lỗi riêng (guard `lab/tests/test_no_dangling_refs.py` cấm tên ấy).
> **Thiếu so với P§7.1 và P§5.2.2**: không có thư mục `lab/signers/` (P§7.1 ghi `lab/signers/  # E/F secp256k1`)
> và không có script SageMath nào (P§5.2.2 đòi "scripts SageMath/Python"; lộ trình tuần 4–5 ghi Track E trên
> SageMath; repo dùng `fpylll` trong image `ecclab/lab`, xem `docs/experiments/A07-feasibility.md`).

> **Sai lệch có chủ ý của đợt 14 (ghi theo quy tắc 3 của `docs/spec/README.md`) — tám điểm:**
> (a) *Residue trong log thô CVE-2019-9155.* `evidence/cve/CVE-2019-9155/openpgp-4.2.0.stdout.json` và
> `evidence/cve/CVE-2019-9155/openpgp-4.3.0.stdout.json` công bố `oracle_answer` và `true_residue` của khoá dùng thử,
> trong khi bằng chứng `p256_crt` của Track D lược bỏ `d_mod_modulus`. Lý do: ở đây residue chính là kết quả đo của
> oracle — bỏ nó đi thì log không còn chứng minh được điều gì — còn khoá là khoá rác sinh trong lần chạy và không
> bao giờ được ghi ra (`victim.generated_in_run = true` và `note` của chính log nói rõ điều ấy). Cả ba bộ quét (khoá
> bí mật của `lab/tests/test_manifest.py`, `scan()` của `evidence/extract_evidence.py`, `HOST_PATH`) đều đọc hai tệp
> ấy, và `lab/tests/test_cve_openpgp_oracle.py` kiểm lại chúng độc lập từ nhãn của từng điểm.
> (b) *Lập chỉ mục tăng dần `evidence/index.json`.* Hai tệp stdout mới được lập chỉ mục **tại chỗ** bằng chính
> `index_cve_raw_logs()` của extractor (cùng hàm mà một lần trích xuất toàn bộ dùng cho loại mục này), chứ không
> trích xuất lại toàn bộ: worktree này không có `runs/`, và `main()` của extractor xoá các thư mục bằng chứng được
> quản lý rồi trích xuất lại từ `runs/`. Index tự ghi việc ấy ở khoá `incremental_reindex` (một lần trích xuất toàn bộ
> sau này sẽ bỏ khoá ấy vì nó không còn áp dụng), `git_commit`/`source_runs_git_commit`/`extracted_at` giữ nguyên, và
> `lab/tests/test_manifest.py::test_cve_raw_log_entries_are_what_the_extractor_computes` ghim rằng các mục
> `cve-raw-log` của index **bằng đúng** những gì `index_cve_raw_logs()` tính ra.
> (c) *Sinh lại tại chỗ log đối chiếu CVE.* `docs/report/verification/cve-reference-check-2026-12-19.txt` là tệp do
> `scripts/docs/gen_cve_reference_log.py` sinh từ chính các phản hồi thô đã commit (không phải bản ghi đo tay), và
> `lab/tests/test_cve_reference_log.py` ghim nó bằng đúng `render()`. Khi hồ sơ CVE-2019-9155 đổi trạng thái, bản
> commit không còn bằng `render()` nữa, nên đợt này sinh lại tệp ấy **tại chỗ** (như các đợt 9, 10 và 11 đã làm) và
> thêm mục đính chính 6 ngay trong tệp. Khác với các bản ghi đo tay trong `docs/report/verification/` — những tệp ấy
> không bị sửa nội dung đã đo, nên phép đo số trang của đợt này nằm ở tệp mới
> `docs/report/verification/report-export-w14-2026-12-20.txt` (đợt này sửa một câu mở đầu của một bản ghi đo tay, xem
> (e), nối thêm mục 12 vào tệp log canh, xem (g), và sửa tại chỗ vài câu văn xuôi của chính mục 12 cùng tệp log đo
> trên clone sạch, xem (h)). Nội dung đối chiếu không đổi: tập hợp 18 băm (bảy `sha256 phản hồi`, bảy `sha256 chuẩn
> hoá`, bốn băm OSV/npm/CERT/GHSA) và 7 ranh giới phiên bản đọc ra từ tệp trước và sau khi sinh lại là như nhau.
> (d) *Viết lại tại chỗ log đo xuất bản.* `docs/report/verification/report-export-w14-2026-12-20.txt` được commit S3
> viết lại **tại chỗ** thay vì tạo tệp mới: commit ấy sửa văn xuôi §8.5 rồi sinh lại `docs/report/report.md`, nên phép
> đo của commit S1 (`d30ca21`: sha256 `c320094a…`, 44 566 từ, 574 khối, số trang gộp 89/73/106/56) không còn mô tả tệp
> nguồn hiện hành, trong khi tên tệp log được `lab/reporting/thesis.py` ghi cứng vào đầu `report.md`. Tệp giữ nguyên
> văn phần A (bản đo của S1) và thêm phần B (đo lại trên `report.md` sha256 `68a8c3ab…`, 45 139 từ, 576 khối, số trang
> gộp 90/74/107/57) cùng mục đính chính ở đầu tệp; các bản ghi đo tay khác trong `docs/report/verification/` không bị
> sửa nội dung đã đo (xem (e), (g) và (h)).
> (e) *Sửa tại chỗ câu thứ hai trong phần mở đầu của log đối chiếu ngoài.*
> `docs/report/verification/external-crosscheck-2026-12-20.txt` là bản ghi đo tay đã commit từ đợt 13, nhưng câu thứ
> hai của phần mở đầu mâu thuẫn với chính thư mục nó nằm trong: log nói "Mọi đường dẫn /tmp/opencode/w13-f/... dưới
> đây nằm NGOÀI repo", trong khi `README.md` cạnh nó nói JSON thô đã che khoá đã được commit (phát hiện 14A-13). Đợt
> này sửa **tại chỗ** đúng câu thứ hai ấy — giữ nguyên câu đầu, thay câu thứ hai bằng mệnh đề nói rõ bản JSON thô đã
> che khoá nằm ở `docs/report/verification/external-crosscheck-2026-12-20/` (câu mới dài hơn 118 cột nên nó chiếm ba
> dòng 4–6 thay vì hai dòng 4–5) — và không đụng tới phần còn lại của tệp (phép đo, bảng tổng hợp và mọi con số giữ
> nguyên từng byte). Lý do: đây là sửa một mệnh đề sai về trạng thái repo, không phải sửa số đo; phần đo của tệp vẫn
> là bản ghi của đợt 13.
> (f) *Thêm PHẦN C vào log đo xuất bản đã bị viết lại.* Commit S4 sửa câu `reason` của hồ sơ CVE-2024-13176 và một câu
> ở phụ lục 10.1 rồi sinh lại `docs/report/report.md`, nên phép đo của commit S3 (phần B: `report.md` sha256
> `68a8c3ab…`, 45 139 từ, 576 khối, 90/74/107/57 trang) lại không còn mô tả tệp nguồn hiện hành. Vì tên tệp log được
> `lab/reporting/thesis.py` ghi cứng vào đầu `report.md`, đợt này **nối thêm PHẦN C** vào đúng tệp ấy (đo lại trên
> `report.md` sha256 `4e478c92…`, 45 167 từ, 576 khối, 90/74/107/57 trang, 251 dòng đầu của tệp giữ nguyên từng byte)
> thay vì tạo tệp mới; các bản ghi đo tay khác trong `docs/report/verification/` không bị sửa nội dung đã đo (xem (e),
> (g) và (h)).
> (g) *Nối thêm mục 12 vào bản ghi đo tay của tệp log canh.* Commit đóng đợt `e12cdf4` nối thêm mục 12 (2130 dòng
> thêm, không dòng nào bị xoá) vào `docs/report/verification/final-tree-guard-2026-12-19.txt` — bản ghi đo tay của các
> đợt rà soát trước — thay vì tạo tệp mới. Lý do: lần chạy trên cây đóng `a40c566` phải nằm trong một tệp đã commit,
> và tệp log canh là nơi mỗi đợt đóng ghi lần chạy của mình; mười một commit trước đó đã ghi vào chính tệp ấy (commit
> `c4e7d80` tạo tệp, tám commit chỉ thêm dòng, hai commit `68c10a6` và `725e2b1` có xoá dòng). Nội dung đã đo của mục
> 1–11 không bị sửa. Việc nối thêm này không được khai ở sáu điểm (a)–(f); bản rà soát độc lập D2 tìm thấy, và điểm
> này khai lại.
> (h) *Sửa tại chỗ sáu tệp tài liệu sau bản rà soát độc lập D.* Bốn bản rà soát độc lập D1, D2, D3 và D4 chạy trên
> những bản clone sạch (chỉ đọc, mỗi bản một clone riêng; báo cáo của chúng nằm ngoài repo): D1 và D2 đối chiếu phần
> tài liệu của `e12cdf4` với log thô, D3 đối chiếu đợt sửa sau D1 với log thô, D4 đối chiếu bản ứng viên của chính
> commit sửa này với log thô, với ba báo cáo trước và với lịch sử git. D1 tìm thấy hai lỗi VỪA (F1, F2) và ba lỗi THẤP
> (F3, F4, F5); D2 tìm thấy một lỗi CAO (việc nối thêm mục 12 vào tệp log canh không được khai ở sáu điểm (a)–(f)),
> hai lỗi VỪA (179 dòng mới vượt 118 cột, và ba mệnh đề nói rằng bản ghi đo tay không bao giờ bị sửa) cùng bốn lỗi
> THẤP. D3 rà soát bốn tệp ứng viên của đợt sửa sau D1 và tìm thấy hai lỗi VỪA (mục 8.23 tự nói nó không trích số đo
> nào của chính commit mang nó, trong khi nó trích delta của sáu hình dạng; và nói delta ấy do ba tệp gây ra, trong
> khi `docs/requirements/requirements-map.md` cũng góp phần) cùng sáu lỗi THẤP và hai ghi chú nhỏ; cả tám lỗi ấy và
> hai ghi chú đều đã được sửa. D4 rà soát bản ứng viên của chính commit sửa này và tìm thấy hai lỗi VỪA cùng một ghi
> chú nhỏ, cả ba đều nằm trong mục 8.23 mà chính commit ấy thêm vào (con số commit trước đó đã ghi vào tệp log canh,
> câu về độ rộng dòng của ba tệp, và hàng D3); cả ba chỗ ấy cũng đã được sửa ngay trong commit này. Đợt sửa sau đó sửa
> **tại chỗ** sáu tệp, thay vì tạo tệp mới: mục 12 của `docs/report/verification/final-tree-guard-2026-12-19.txt` được
> sinh lại từ chính các khối thô đã lưu (chép thêm sáu khối nguyên văn, sửa cửa sổ của lần chạy 3, thay cụm "thứ tự
> khắc nghiệt" bằng "thứ tự gieo sẵn B", tách hai loại tên bị che),
> `docs/report/verification/guard-shapes-w14-clean-clone-2026-12-20.txt` được sinh lại từ chính các đầu ra đo đã lưu
> (bốn câu văn xuôi ở các phần 4, 5 và 6 đổi và một ghi chú được thêm ở phần 6, mọi khối thô giữ nguyên từng byte), và
> `docs/report/independent-review.md` được sửa ba chỗ ở mục 8.22 rồi nối thêm mục 8.23 — đó là ba tệp mà commit đóng
> đợt `e12cdf4` đụng tới; ngoài ra chính tệp này được sửa ba mệnh đề sai ở các điểm (c), (d) và (f), thêm hai điểm (g)
> và (h), thêm ghi chú giới hạn của REQ-09, xuống dòng lại cả bốn điểm (c)–(f) — năm dòng vượt 118 cột nằm trong đó —
> và năm dòng khác vượt 118 cột, còn `docs/experiments/acceptance.md` và `docs/report/README.md` chỉ được xuống dòng
> một dòng mỗi tệp. Chính đợt sửa cũng thêm đúng một dòng vượt 118 cột: hàng trạng thái của REQ-09 dài 1005 cột, thay
> cho hàng cũ 942 cột, thuộc nhóm thứ ba trong cách phân loại của D2 vì hàng cũ đã quá rộng, và là hàng bảng Markdown
> nên không xuống dòng được mà không tách bảng. Tổng số dòng vượt 118 cột của sáu tệp vì thế giảm từ 510 xuống 498: 13
> dòng hết vượt và 1 dòng mới vượt. Lý do: đây là sửa những mệnh đề sai về chính bản ghi vừa commit — cửa sổ thời gian
> của lần chạy 3, nguồn của số đo hình dạng, một câu trích dẫn không tồn tại trong tệp log, ba mệnh đề nói rằng bản
> ghi đo tay không bao giờ bị sửa — chứ không phải sửa số đo. Không lần chạy nào của đợt đóng được chạy lại để sinh số
> mới (các phép kiểm sau khi sửa chạy trên một bản clone sạch dựng từ cây đã sửa), không tệp nào được thêm hay xoá,
> `report.md` không được sinh lại, và các bản ghi đo tay khác trong `docs/report/verification/` không bị sửa nội dung
> đã đo (xem (e), (g) và chính điểm này). Đợt sửa không thêm tệp nào nên số tệp bộ đọc thấy vẫn là 637 trong worktree
> và 632 trên bản clone sạch, nhưng văn bản thêm vào làm các con số của sáu hình dạng trên cây đã sửa khác với số của
> `e12cdf4`; mọi con số trong mục 12 và trong tệp log đo trên clone sạch vì thế phải được đọc theo đúng cây mà chúng
> ghi.

### Mục tiêu gốc (REQ-31) — cách vận hành

```bash
cat deploy/profiles/D_missing_validation.yaml      # lỗi đang bật ở đâu
make cycle TRACK=D                        # tấn công bản lỗi → đổi parameter → tấn công lại (D, E, F, G đều chạy thật: fixed_verified)
# TRACK=E cần fpylll; TRACK=F cần C compiler (clang/gcc/cc hoặc đặt $CC)
make run-track TRACK=G PROFILE=fixed      # một phía, cùng tấn công
make dashboard                            # bundle bằng chứng cho tab "Kết quả lab" của DApp
```
