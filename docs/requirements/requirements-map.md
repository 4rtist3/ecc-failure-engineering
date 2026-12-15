# Requirements map — Topic 14

Nguồn: `Proposal_Master_Topic14_ECC_Format_v2.docx` (P§), `01_DAC_TA_HE_THONG.md` (S§), gói việc `02_DANH_SACH_CONG_VIEC.md`, ca kiểm thử `03_KIEM_THU_VA_NGHIEM_THU.md` (T§ hoặc ID).
Trạng thái mặc định: `planned`. Chỉ đổi sang `met` khi ca kiểm thử liên kết PASS và có evidence.

| REQ | Yêu cầu | Nguồn | Gói | Ca kiểm thử | Trạng thái | Bằng chứng |
|---|---|---|---|---|---|---|
| REQ-01 | Swap EVM cục bộ: 2 ERC20 lab, Router, constant-product Pool, add/remove liquidity | P§2.1 Zone 3, P§7.4, S§4 | B01–B07 | SC01, SC13, SC15–SC19, SC22 | done | `forge test` **48/48** (10 suite, gồm invariant) trên foundry 1.10.1; `make smoke` SMOKE OK |
| REQ-02 | SwapOrder EIP-712 (8 trường, domain name/version/chainId/verifyingContract), strict low-s | P§7.4, S§3.1 | A06, B05 | SC04–SC07, SC12 | done | lab/tests/test_eip712_vectors.py, contracts/test/SwapOrderVectors.t.sol |
| REQ-03 | Router tự kiểm signer, domain, nonce theo owner, deadline, amountIn>0, pair, minAmountOut; revert nguyên tử | P§7.5, S§4.3 | B05, B06 | SC01–SC11, SC14, SC20, SC21 | done | `forge test` 48/48 (contracts/test/router, security); replay bị chặn: `make smoke` SMOKE OK |
| REQ-04 | Envelope JWE Compact ECDH-ES + A256GCM, P-256, allowlist, kid | P§2.1 Zone 2, S§3.2 | C03, C04 | API01–API06, API15 | done | services/backend/src/envelope, test/unit/envelope.test.ts; nằm trong 97/97 vitest backend |
| REQ-05 | Backend idempotent theo orderHash; state machine received→validated→submitted→confirmed/reverted/rejected/pending_unknown | P§7.5, S§5.1 | C05–C07 | API10, API14, OPS01–OPS06 | done | vitest backend **97/97** (14 file) trên anvil + Postgres; `make test-backend-smoke` order `confirmed`, có txHash |
| REQ-06 | Indexer dựng lại trạng thái từ event/receipt, checkpoint, dedupe | P§7.5, S§6 | C08, C09 | OPS07–OPS09, API11 | done | services/backend/src/indexer; test/indexer.test.ts trong 97/97; `OPS10` (relayer thứ hai không lấy được lock) pass ổn định sau khi sửa `smoke.sh` để sót relayer |
| REQ-08 | DApp: ví, faucet, quote, approve, ký, mã hóa, tiến trình, lịch sử, thanh khoản | P§7.4, S§7 | U01–U07 | UI01–UI09, UI12 | done | apps/dapp: **124 vitest** + typecheck + build. DApp là một **web exchange hoàn chỉnh**: Tổng quan (vòng lặp đề bài, kiến trúc, hướng dẫn, thẻ Kịch bản demo) · Thị trường (ticker từ reserve, đường cong x·y=k, bảng quote on-chain `quoteExactInput`, log Swap/Mint/Burn của pool) · **Giao dịch** — bố cục exchange 3 cột: khối lệnh (thẻ token, quote theo block, approve đúng lượng, ký EIP-712, envelope) · chart pool + giá lớn · "Giao dịch gần nhất" (log Swap, giá = ra/vào, đỏ/xanh theo chiều) · lịch sử lệnh full-width; thanh nav trên + dải ticker kiểu Binance/Bybit (light/dark, vàng thương hiệu) · Thanh khoản (vị thế LP + add/remove) · Lịch sử lệnh (vòng đời received→confirmed + danh sách của ví) · Kết quả lab (dashboard chỉ đọc). **Kịch bản demo có sẵn** trong UI: drawer 7 bước có lời dẫn và điều hướng, tiến độ suy ra từ phiên thật |
| REQ-09 | Sáu profile (standard, fixed, D_missing_validation, E_nonce_bias, F_vulnerable_build, G_weak_policy) tách khóa, state, corpus; không có nút bật lỗi cho người dùng | P§7.4, S§9 | A03, V03 | UI09, Q6 | done | deploy/profiles/*.yaml, deploy/compose, lab/tests/test_ops_config.py. Tab Kết quả lab của DApp nay hiện đúng control đang tắt (sửa lệch key `disabled_control`/`disabled` giữa manifest và UI — `test_dashboard.py`, `labRuns.test.ts`) |
| REQ-10 | Monorepo tái lập: DApp, contract, backend, adapter CVE, scripts, manifest phiên bản | P§5.2.2, P§7.1, S§2.1 | A04, V03 | Q6 | done | `make test-all` exit 0 (Python 362 · sol 48 · backend 97 · schemas 22 · crypto-vectors 6 · DApp 124), `make test-slow` 5/5, `make doctor` exit 0 — Linux/aarch64, Postgres 19, gcc; `.github/workflows/ci.yml` |
| REQ-13 | Mỗi run có run_id, track, profile, source_type, curve, build, seed, sample_count, hash tệp | P§7.2, S§8 | L01 | EV01, EV02, EV07, EV08 | done | lab/run_track.py (run_id, track, profile, source_type, curve, build, seed, sample_count, hash); test_run_track.py |
| REQ-15 | Ground truth chỉ evaluator đọc; solver không đọc khóa/nonce | P§2.1 Zone 5, P§7.2, S§8 | L03 | EV03, EV04 | done | docs/experiments/truth-isolation.md; test_runner (solver_peek/cheat_truth) |
| REQ-16 | Evaluator độc lập xác minh candidate (dG = Q) | P§4 Track E, S§8 | L05 | EV05, EV09 | done | lab/evaluator/key_recovery.py; test_evaluator |
| REQ-17 | Report/metrics sinh từ raw + config | P§5.1, S§8 | L06 | EV10, EV12 | done | lab/reporting/*; test_report, test_thesis, test_dashboard |
| REQ-18 | Corpus D1–D7 tách nhãn historical / synthetic / ctf-style | P§5.2.3, P§7.2 | L04 | EV11 | done | data/public-corpus/D1–D8 + registry; test_corpus_registry, test_corpus_d1_d6 |
| REQ-19 | Baseline A (ECDLP toy), B (weak curve Pohlig–Hellman), C (nonce reuse) | P§1.1, P§7.4 | L07 | T§6 EV05 | done | lab/baselines/*; test_ecdlp, test_baseline_b, test_baseline_c |
| REQ-20 | Track D: invalid-curve / small-subgroup oracle, CRT, vulnerable vs fixed, Q-count vs success | P§4 Track D, P§5.1.2 | D01–D05 | T§7 Track D 1–6 | done | lab.cycle: D `recovered` → `blocked`; test_run_track.py, test_track_d_* |
| REQ-21 | Track E: nonce bias/partial → HNP, LLL (+recentering, Track E+), cross-check bdd-predicate & BreakingECDSAwithLLL, CTF-style regression, sweep N×bias với CI | P§4 Track E, P§5.1.2 | E01–E07 | T§7 Track E 1–7 | done | lab/track_e; 24/24 test Track E + 4 test slow (lattice thật secp256k1, P-521) pass khi có `fpylll`. Phạm vi: chữ ký synthetic trên lab curve, không phải binary PuTTY |
| REQ-22 | Track F: đo timing local (RDTSC/perf hoặc timer ARM có ghi giới hạn), 100.000 vết khởi đầu, effect size, CI 95%, p-value, re-test fixed | P§1.3, P§4 Track F, P§5.1.1 | F01–F07 | T§7 Track F 1–7 | done (trừ host x86_64) | vòng lặp F chạy thật trên Linux/aarch64: `detected` (chênh median 1.840 ns, CI loại 0) → `not_detected` (chênh 0); 35/36 test Track F pass với compiler thật (1 còn lại cần fpylll). D6 nay có **100.000 vết đo thật** (probe C `lab/corpus/d6_probe.c`, `clock_gettime` + `cntvct_el0`/`rdtsc` → `cpu_cycles` không còn `null`; workload stand-in, không phải CVE). **Còn thiếu:** chưa đo trên host Linux x86_64 (máy kiểm chứng là aarch64; `cntvct_el0` là compteur tần số cố định, không phải chu kỳ lõi) |
| REQ-23 | Track G: verifier differential node-forge/pyca/OpenSSL/Bouncy Castle, taxonomy, replay/authorization | P§4 Track G | G01–G05 | T§7 Track G 1–6, SC12 | done | lab.cycle: G `accepted_invalid` → `enforced`; test_track_g_* |
| REQ-24 | Sáu CVE: 2015-7940, 2016-9121, 2024-31497, 2024-13176, 2026-26007, 2026-33895 có provenance và trạng thái thực | P§3 | H01–H04 | Q5 | done | data/public-corpus/D7; test_cve_dossier |
| REQ-25 | Thống kê: success rate theo N (E) và theo Q (D), CI 95%, p-value, đo trước/sau vá cùng ngân sách | P§1.3, P§5.1 | E05, F05, D04, V05 | T§8 | done | `test_track_e_experiments.py` (sweep + Wilson CI, giữ cả thất bại), `test_track_d_experiments.py`, `test_track_f_analysis.py`; trước/sau ở cả 4 track qua `lab.cycle` |
| REQ-26 | So sánh với mốc công bố: PuTTY ~60 chữ ký, Minerva ~500/1200/2100, TPM-FAIL ~40.000 → ~900 | P§5.1.4 | E05, F05 | T§8 | done (trích dẫn) | docs/report/report.md mục “So sánh với mốc công bố”; số lấy từ docx, không phải đo của đồ án |
| REQ-30 | Raw logs và bằng chứng trước/sau vá, kể cả thất bại/timeout | P§5.2.4 | L06, V05 | EV06, Q4 | done | runs/ (failed/timed_out giữ nguyên), test_dashboard |
| REQ-31 | **Mục tiêu gốc**: hệ thống có sẵn lỗi → tấn công → chỉnh parameter → cùng tấn công thất bại; một parameter file mỗi profile; tấn công không đọc parameter | P§7.10 (đích), xác nhận của chủ đề | L08 | test_faults, test_run_track (cycle D, E, F, G) | done (D, E, F, G) | `deploy/profiles/*.yaml`, `lab/common/faults.py`, `lab/cycle.py`, `make cycle`. **Cả 4 track chạy thật qua `make cycle`, đều `fixed_verified`** (Linux/aarch64, 2026-12-08; bằng chứng trong `runs/cycles/`). Lỗi tìm ra khi chạy thật: (1) vòng lặp E gán ngược kết quả solver → bản lỗi bị tính là "không xác minh"; (2) `run_track.py`/`cycle.py` tính sai gốc repo → bằng chứng + private key lab ghi ra **ngoài** đồ án. Cả hai đã sửa, có test |

> **Ngày 2026-12-08 — trạng thái thật ở môi trường soạn thảo** (Linux/aarch64; mọi công cụ dựng trong `/tmp`, không cài lên hệ thống).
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

> Trạng thái: `done` = test/artifact chạy được ở đây · `implemented` = code + test có sẵn nhưng chưa chạy được ở môi trường này ·
> `partial` = mới làm được một phần. **6 vs 7 CVE**: theo Proposal (6 CVE) về phạm vi; Revised thêm CVE-2019-9155 —
> ghi nhận trong `docs/spec/README.md`, chưa có dossier. **D2** = ECDLP benchmark corpus (Revised), không còn golden vectors.

### Mục tiêu gốc (REQ-31) — cách vận hành

```bash
cat deploy/profiles/D_missing_validation.yaml      # lỗi đang bật ở đâu
make cycle TRACK=D                        # tấn công bản lỗi → đổi parameter → tấn công lại (D, E, F, G đều chạy thật: fixed_verified)
# TRACK=E cần fpylll; TRACK=F cần C compiler (clang/gcc/cc hoặc đặt $CC)
make run-track TRACK=G PROFILE=fixed      # một phía, cùng tấn công
make dashboard                            # bundle bằng chứng cho tab "Kết quả lab" của DApp
```
