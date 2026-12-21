# Acceptance gates Q1–Q6

Các gate nghiệm thu theo mốc, gộp từ các file `Q*.md` riêng lẻ (đã xóa; nội dung giữ nguyên, tiêu đề hạ một cấp). Gate cho các track của bản căn chỉnh Revised nằm ở `docs/experiments/track-*.md` và `docs/superpowers/plans/`. Số test trong từng gate là ảnh chụp tại ngày của gate đó (lịch sử), không phải tổng hiện tại; con số kiểm chứng gần nhất nằm ở `docs/report/README.md` và `docs/requirements/requirements-map.md`, log thô của lần chạy đầy đủ gần nhất là `docs/report/verification/w14-battery-2026-12-20.txt`.

## Gate Q1 — Chain (M2)

Ngày: 2026-12-02. Commit: nhánh `m2`.

| Ca | Test | Trạng thái |
|---|---|---|
| SC01 | `Router.t.sol::test_SC01_happy_path` | PASS |
| SC02 | `RouterSecurity.t.sol::test_SC02_replay_same_order`, `test_replay_with_mutated_signature_bytes` | PASS |
| SC03 | `test_SC03_two_orders_same_nonce` | PASS |
| SC04 | `test_SC04_field_tamper` (8 trường) | PASS |
| SC05–SC07 | `test_SC05_wrong_chainid`, `test_SC06_wrong_verifying_contract`, `test_SC07_wrong_name_or_version` | PASS |
| SC08 | `test_SC08_deadline_boundaries` (deadline−1, =, +1) | PASS |
| SC09 | `test_SC09_zero_recipient_zero_amount_bad_pair` | PASS |
| SC10 | `test_SC10_insufficient_allowance_or_balance` (nonce không bị tiêu) | PASS |
| SC11 | `test_SC11_min_out_too_high` | PASS |
| SC12 | `test_SC12_high_s_bad_length_bad_v` | PASS |
| SC13 | `Pool.t.sol::test_SC13_swap_only_router` | PASS |
| SC14 | `test_SC14_stale_quote_protected_by_min_out` | PASS |
| SC15–SC16 | `PoolQuoteVectors.t.sol` (14 vector Python độc lập, lệch decimals 18/6, 1 wei, 2^111, gần uint112) | PASS |
| SC17–SC19 | `Pool.t.sol` add lần đầu/lần sau, remove một phần/toàn bộ, remove quá số dư / min quá cao | PASS |
| SC20 | `Reentrancy.t.sol` (3 đường re-entry) | PASS |
| SC21 | `PoolInvariant.t.sol` (256 runs × 500 calls: k không giảm qua swap, reserve ≤ balance, LP supply khớp) | PASS |
| SC22 | `LabToken.t.sol::test_SC22_non_minter_cannot_mint` | PASS |
| Tích hợp | `make test-chain`: reset anvil → deploy (Router tại `0x5FbDB2315678afecb367f032d93F642f64180aa3`) → seed → ký EIP-712 bằng `cast` → relayer gửi `executeSwap` → `SwapExecuted`, nonce = 1 → replay bị revert; chạy 2 lần liên tiếp | PASS |

Coverage dòng: Pool 100%, Router 94,6%, LabToken 100%, Faucet 100%, PoolMath 100%.

**Q1: PASS.** Ngoài phạm vi (ghi rõ): token fee-on-transfer/rebasing, hủy order, nhiều pool, finality/reorg (xử lý ở indexer M3).

## Gate Q2 (phần backend) — M3

Ngày: 2026-12-02. Nhánh `m3`. Chạy: `make db-up && make test-backend` (75 test, tự reset anvil) và `make test-backend-smoke` (api/relayer/indexer là 3 tiến trình riêng + CLI).

| Ca | Test | Trạng thái |
|---|---|---|
| API01 | `orders.test.ts::API01_valid_order_202_validated`, `unit/envelope.test.ts::API01_roundtrip` | PASS |
| API02–API04 | `unit/envelope.test.ts` (sửa từng segment; alg/enc/curve ngoài allowlist; segment sai, header lạ, `zip`, epk thiếu `y`, input không phải chuỗi) | PASS |
| API05–API06, API15 | `keys.test.ts` (kid lạ, cửa sổ xoay khóa, JWK công khai không có `d`, file khóa 0600) | PASS |
| API07 | `orders.test.ts::API07_bad_numbers_*` (số JSON, âm, float, 2^256, address sai) | PASS |
| API08 | `limits.test.ts` (body > 16 KiB → 413, vượt rate → 429) | PASS |
| API09 | `orders.test.ts::API09_bad_signature_ORDER_REJECTED_no_job` | PASS |
| API10, API14 | 20 JWE khác bytes cùng order → 1 order, 1 job; gửi lại trả trạng thái hiện có | PASS |
| API11 | `history.test.ts` (keyset ổn định khi chèn thêm, cùng mili giây) | PASS |
| API12 | `api.config.test.ts::API12_ready_fails_on_wrong_genesis` | PASS |
| API13 | `limits.test.ts::API13_logs_have_no_secrets` + quét log smoke | PASS |
| OPS01–OPS03, OPS10 | `relayer.test.ts` (kill trước claim / sau claim / sau persist; advisory lock) | PASS |
| OPS04–OPS06 | `reconcile.test.ts` (mất response sau broadcast, RPC sập khi poll, receipt revert) + rebroadcast khi tx bị rơi | PASS |
| OPS07–OPS09 | `indexer.test.ts` (lỗi giữa batch, quét lại, reset chain) | PASS |
| E2E | `e2e.test.ts` + `make test-backend-smoke` | PASS |

Chưa thuộc M3: OPS11–OPS15 (giới hạn evidence, restore, readiness/liveness trong Compose) → V03/V04; UI01–UI12 → M4.
Các mã `OPS11–OPS15` chỉ xuất hiện ở chính dòng này trong toàn repo — không có tệp nào định nghĩa chúng (chúng là nhãn
của danh sách ca kiểm thử trong tài liệu nguồn chưa từng được commit), nên không dùng làm bằng chứng; phần tương ứng
trong repo là `lab/ops/backup.py` cùng `scripts/ops/{backup,restore}.sh` (V04) và `healthcheck` của Docker trong
`deploy/compose/{db,stack}.yml` (V03) — không có test nào trong repo mang tên `OPS11`…`OPS15`.

**Q2 (phần backend): PASS.** Q2 đầy đủ cần DApp (M4).

## Gate Q2 (phần DApp) — M4

Ngày: 2026-12-02. Nhánh `m4`. Chạy: `make test-m4` (39 test unit+component vitest/jsdom + typecheck) và `make test-dapp-e2e` (U07 trên anvil+backend). Q2 PASS khi cả backend (M3) và DApp (M4) đạt.

| Ca | Test | Trạng thái |
|---|---|---|
| UI01 | `ConnectPanel.test.tsx` (chưa connect / sai chain → guide, chặn ký; đúng chain → hiện address+balance) | PASS |
| UI02 | `session.test.ts` (đổi account/chain hủy ký pending; cùng account giữ) | PASS |
| UI03 | `ReviewPanel.test.tsx` (user reject → rejected, không "submitted") | PASS |
| UI04 | `ReviewPanel.test.tsx` (allowance đủ → không re-approve, chỉ retry order) | PASS |
| UI05 | `HistoryPanel.test.tsx` + `SubmitPanel.test.tsx` (202/received/submitted không phải success; chỉ confirmed) | PASS |
| UI06 | `HistoryPanel.test.tsx` (refresh truy lại bằng hash, không tạo order mới); `lifecycle.test.ts` (pending_unknown không resubmit) | PASS |
| UI07 | `quote.test.ts` + `SwapForm.test.tsx` (response cũ out-of-order không ghi đè) | PASS |
| UI08 | `amount.test.ts` + `SwapForm.test.tsx` (decimal→base unit integer; chặn float/scientific/zero) | PASS |
| UI09 | `App.test.tsx` (shell + gate kết nối; luồng standard) | PASS |
| UI12 | `LiquidityPanel.test.tsx` (quote add theo tỉ lệ pool, fee/rounding, approve/receipt/error) | PASS |
| U04 | `envelope.test.ts` (JWE browser ECDH-ES/A256GCM typ ecclab-order+jwe), `order.test.ts` (digest khớp golden vector), `submit.test.ts` | PASS |
| U07 | `tests/e2e/dapp-swap.ts` — approve→sign→encrypt→relay→**confirmed**, balance recipient tăng đúng amountOut, idempotent, account-change hủy ký; từ clean deployment | PASS |

Lưu ý: UI10 (lab dashboard failed runs) và UI11 (artifact path traversal) thuộc lab dashboard read-only → M9, ngoài phạm vi M4.
Hai mã `UI10`/`UI11` là nhãn của danh sách ca kiểm thử trong tài liệu nguồn (repo không định nghĩa chúng, chỉ dùng làm
nhãn tham chiếu trong `lab/reporting/safe_path.py` và `lab/tests/test_portfolio.py`); phần tương ứng trong repo là
`lab/tests/test_dashboard.py` — `test_dashboard_lists_timed_out_run` cùng `test_dashboard_applies_the_failure_status_class`
(UI10) và `test_resolve_rejects_{dotdot,absolute,symlink_escape}` (UI11). Cả hai đều chạy trên **fixture tổng hợp**:
`evidence/run-index.json` có 90 run và **cả 90 đều `completed`**, nên repo không chứa run `failed` hay `timed_out` thật
nào (xem REQ-27 trong `docs/requirements/requirements-map.md`). Component test dùng @testing-library/react + jsdom; logic
test chạy môi trường node.

## Gate Q3 — Corpus & tái lập (M8)

Ngày: 2026-12-03. Nhánh `m8`. Registry: `data/public-corpus/registry.json`
(sinh bởi `lab/corpus/registry.py`).

### Nghiệm thu (REQ-18 / L04 / EV11)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | Registry phủ đủ D1–D8 | `test_registry_covers_d1_to_d8` | PASS |
| 2 | Mỗi corpus có nhãn ∈ {historical, synthetic, ctf-style} | `CORPUS_LABELS`, schema enum | PASS |
| 3 | SHA-256 + size mọi artifact có trên đĩa khớp | `test_every_artifact_hash_matches_disk` | PASS |
| 4 | Nhãn ngoài enum bị từ chối | `test_label_enum_rejects_unknown` + schema | PASS |
| 5 | D7 = bảy dossier historical, truy được provenance | `D7/*.json`, label historical | PASS |
| 6 | Tái lập: `run_h --live` sinh lại dossier + registry | `run_h.run(live)` | PASS |

### Phân nhãn corpus
- **synthetic:** D1 (toy curves), D2 (ECDLP benchmark), D3 (biased-nonce ECDSA + negative controls),
  D4 (invalid-curve points), D5 (verifier/signature differential), D6 (timing traces, workload stand-in).
- **ctf-style:** D8 (nonce-leak lattice challenges; bổ sung sau M8).
- **historical:** D7 (bảy hồ sơ CVE, gồm CVE-2019-9155 của bản Revised).

> Cập nhật 17/12/2026: nhãn D5 sửa từ `ctf-style` thành `synthetic`; D8 thêm nhãn `ctf-style`; D7 có 7 dossier.
>
> Cập nhật 18/12/2026 (xem `docs/experiments/corpus.md`):
> - **D8 = 9 artifact**: 4 challenge ctf-style (giữ nguyên) + 5 instance low-entropy/PRNG, trong đó **hai đối chứng
>   âm tính** (PRNG yếu nhưng đầu ra đủ 256 bit; nonce RFC 6979) — cả hai đều không thu hồi được khóa.
> - **D6**: 100 000 vết đo **xen kẽ theo từng cặp** trong một tiến trình (target đo trước đổi luân phiên theo trial),
>   `timestamp_ns` gán **ngay trước** phép đo (đơn điệu, không phải epoch); workload vẫn là stand-in tổng hợp.
> - **D2**: `cpu_cycles` (`perf_event_open(PERF_COUNT_HW_CPU_CYCLES)`, container đo `--user 0:0 --cap-add PERFMON`),
>   `cpu_seconds`, `memory_bytes` (peak RSS của tiến trình solver cô lập) và `timer_ticks` (`cntvct_el0`,
>   không phải chu kỳ CPU) đã đo thật cho cả 120 dòng; không có `CAP_PERFMON` thì `cpu_cycles` quay về `null`
>   kèm lý do `perf_event_open` bị `EPERM` — không điền 0, không ước lượng.
> - Registry tái sinh trong container sau mọi thay đổi (`python -m lab.corpus.registry`);
>   `test_corpus_registry.py` so bản commit với bản dựng lại.

### Q3 tổng
**PASS** cho phần corpus/registry của M8 (D1–D8 đủ nhãn, băm khớp, tái lập được).

## Gate Q4 (Track D + Track G) — M5

Ngày: 2026-12-02. Nhánh `m5`. Chạy: `make test-m5` (45 test Python cho D/G/baseline B + 4 test Foundry replay) và `make test` (toàn repo).

**Trạng thái Q4 tổng:** CONDITIONAL — Track D và Track G đạt; Track E (M6) và Track F (M7) chưa làm. Q4 chỉ PASS khi đủ cả bốn track. *(Đây là trạng thái tại 02/12/2026; xem các mục "Gate Q4 (Track E)", "Gate Q4 (Track F)" và "Trạng thái Q4 tổng" bên dưới cho trạng thái hiện hành.)*

### Nghiệm thu Track D (03 §7 Track D)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | D4 có valid controls + lớp invalid/subgroup theo từng curve | `test_track_d_generator.py`; `data/public-corpus/D4/points.json` | PASS |
| 2 | Target vulnerable cho observable đúng threat model; debug không cấp cho solver | `oracle_runner` chỉ phát accept/reject; truth 0700 | PASS |
| 3 | Ghi tổng query, ambiguity, số candidate, phạm vi suy ra | `metrics.oracle_queries`, `candidate.detail.residues/ambiguous/rejected` | PASS |
| 4 | Full key chỉ công nhận khi evaluator xác minh; partial ghi riêng | `evaluate_key_recovery` (dG==Q + fingerprint); solver báo `d=null` khi thiếu | PASS |
| 5 | Fixed chặn input sai trước sensitive op, valid vẫn chạy | `test_track_d_oracle.py` (fixed reject + honest path accept) | PASS |
| 6 | Tách ảnh hưởng confidentiality envelope vs quyền ký ví | `run_d.compare(...)["impact"]`; `docs/experiments/track-d.md` §D05 | PASS |

Run thật: vulnerable recover 5/5 residue trong 111 query → `recovered`; fixed → `not_recovered`.

### Nghiệm thu Track G (03 §7 Track G)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | Mọi adapter so cùng input bytes/message/scheme/curve | `gen_mutations.py` (cùng message_hex); `test_track_g_mutations.py` | PASS |
| 2 | Matrix accept/reject/error/n_a; error/crash không là reject | `adapters.run_adapter` (crash→error); `test_track_g_adapters.py` | PASS |
| 3 | Taxonomy tách malformed/non-canonical/malleable/invalid | `docs/experiments/track-g.md` §G01; 6 lớp fixture | PASS |
| 4 | Replay/authorization có bằng chứng state on-chain trước/sau | `contracts/test/trackg/Replay.t.sol` (4 test) | PASS |
| 5 | Fixed policy chặn ca sai, giữ valid, chống replay theo nonce | `run_g.before_after` (closed=malleable, regressions=[]); Router nonce | PASS |
| 6 | Không gọi biến thể chữ ký là ký thông điệp mới nếu không có bằng chứng | ADR 0008; bypass chỉ kết luận khi state đổi | PASS |

### Baseline B (L07 phần B)

Pohlig–Hellman trên curve order mịn (65296 = 16·7·11·53) recover DLP, xác minh `dG==Q` độc lập; domain validation chặn điểm invalid. `test_baseline_b.py` PASS.

### Còn thiếu cho Q4 đầy đủ

- Track E (HNP / nonce leak) — M6.
- Track F (timing) — M7, cần host Linux x86_64.

## Gate Q4 (Track E) — M6

Ngày: 2026-12-02. Nhánh `m6`. Chạy: `make test-m6` (24 test nhanh) + `make test-slow` (HNP secp256k1 + E07). Gate Q4 tổng vẫn **CONDITIONAL** (D, E, G đạt; Track F ở M7).

### Nghiệm thu Track E (03 §7 Track E)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | Generator tạo chữ ký verify được; evaluator kiểm constraints đúng model | `test_track_e_generator.py`, `test_hnp_core.py` (verify), `evaluate_hnp` | PASS |
| 2 | Ghi hash interpretation, curve, bias/bound, lattice dim/scaling/embedding, phiên bản LLL/BKZ | `track-e.md` §E01/E05; solver metrics `lattice_dim`; fpylll 0.6.4 | PASS |
| 3 | Baseline dễ, control secure, đối chiếu reference | sweep cấu hình dễ; secure control (bias giả định, nonce entropy); evaluator holdout | PASS |
| 4 | Grid sample/bias/budget và tuning chốt trước sweep | `run_e.GRID` cố định; tách tuning/holdout | PASS |
| 5 | Success rate nhiều trial kèm CI; giữ timeout/không recovery | `run_e.sweep` + Wilson CI; cấu hình thất bại giữ lại | PASS |
| 6 | Re-test signer fixed; không cam kết cứu khóa đã lộ | `run_fixed.retest` (`old_key_still_exposed=True`) | PASS |
| 7 | Demo swap chỉ dùng secp256k1 recovered; P-521 chỉ adapter | E07 crypto-level (recover_strict về owner); on-chain để M4 | PARTIAL — secp256k1 đạt; adapter P-521 (PuTTY CVE) để M8; on-chain để M4 |

### Baseline C (L07 phần C)

Khôi phục `d` dạng đóng từ hai chữ ký dùng chung nonce; nonce khác → không áp dụng. `test_baseline_c.py` PASS.

### Còn thiếu cho Q4 đầy đủ
- Track F (timing) — M7, cần host Linux x86_64.
- E07 thực thi on-chain + balances — M4 (phụ thuộc U07/DApp).
- Adapter P-521 (PuTTY CVE biased-nonce) — M8 (historical), mới minh họa secp256k1 ở M6.

### Track E+ (bổ sung, 2026-12-03)
Mở rộng lattice kiểu CTF: recentering (khôi phục P-521 9-bit thật), model msb_known/lsb_known/window
(một solver tổng quát), linear nonce relation (đại số). Sweep E05 thêm msb_known/lsb_known trên
secp256k1 (100%, CI 95%). Corpus D8 ctf-style. Xem `docs/experiments/track-e-plus.md`,
[ADR 0012](../adr/0012-track-e-plus-lattice.md). PuTTY P-521 nay khôi phục khóa thật nhưng vẫn
`partially_reproduced` (chữ ký synthetic, không phải binary).

## Gate Q4 (Track F) — M7

Ngày: 2026-12-03. Nhánh `m7`. Chạy: `make test-m7`. **Phần đo CVE thực chưa hoàn thành** vì host Apple M1 không đạt chuẩn (Linux x86_64); phương pháp + controls + hai mức đạt trên synthetic.

> Cập nhật 19/12/2026 (host Linux **aarch64**, không phải M1): bảng dưới dùng số đo của run `20261219T034715Z`, bản
> biên tập **đã commit** ở `evidence/track-f/20261219T034715Z/` (`analysis.json`, `analysis_ct.json`, `holdout.json`,
> `p256_control.json`, `probe.json`, `fixed_retest.json`, `collection.json`, `collection_ct.json`); bổ sung **held-out
> FP/FN** (mục 1.b) và **âm tính đối chứng P-256 thật** (hàng 8). Chi tiết đầy đủ: `docs/experiments/track-f.md`.
> Bản đo 18/12/2026 (`20261218T091340Z`) **không có bản commit** — nó chỉ nằm trong `runs/` bị `.gitignore`
> trên host đo nên không kiểm lại được từ repo; mọi số dưới đây là của đợt 19/12 và đọc được từ `evidence/`.

### Nghiệm thu Track F (03 §7 Track F)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | Metadata host/build/timer/unit + calibration | `environment.py` + `probe.json` của run 19/12: `timer = clock_gettime(CLOCK_MONOTONIC)`, `resolution_ns = 40,0` (đo bằng C), `host_suitable_for_cve_timing=false` | PASS |
| 2 | Positive/negative controls có nhãn; delay giả không tính target thực | `controls.py`; số đo 19/12/2026 (`evidence/track-f/20261219T034715Z/analysis.json` và `analysis_ct.json`): vuln median 1960/3960 ns (chênh 2000 ns = 50× độ phân giải 40 ns), ct 3960/3960 (chênh 0); nhãn synthetic | PASS |
| 3 | Trace thật trước/sau, cùng điều kiện, xử lý noise | `collect_run.py` interleaved + raw + exclusions; min-estimate | PASS (synthetic) |
| 4 | Effect size, CI, phân phối, holdout classification | `analysis.py` + `holdout.py`: effect 2,0, CI [2000, 2000], p 1,19e-82; **held-out** (200 train / 200 holdout, tách theo thứ tự thu thập): vuln FP 0,0 / FN 0,0 / accuracy 1,0 (Wilson CI [0,981; 1,0]); ct FP 0,981 / FN 0,010 / accuracy 0,49 (CI [0,422; 0,559]) → **không** đạt ngưỡng 0,9 | PASS |
| 5 | Translator chỉ tạo constraint khi kiểm chứng; inverse≠MSB | `translator.py` + `threshold.py` (ngưỡng học từ trace **không nhãn**; cổng HNP: vuln `nonce_msb` validated, ct `unverified`) | PASS |
| 6 | Hai mức: detection vs recovery; chưa recovery vẫn báo detection | `run_fixed.retest`: `not_detected` (giới hạn nhạy 40 ns), `key_recovery=not_attempted` | PASS |
| 7 | Nếu không có trace thật → ghi chưa hoàn thành đo thực | `track-f.md`/ADR 0010 ghi rõ real-CVE chưa hoàn thành (host) | PASS (đánh nhãn trung thực) |
| 8 | Âm tính đối chứng trên backend P-256 **thật** (mục 1.b, bổ sung 18/12/2026, đo lại 19/12/2026) | `p256_control.py` + `probe/p256_nonce_bench.c` (OpenSSL 3.0.22, 200 trace/ô, 30 trial; `ct` = `EC_POINT_mul`, `nct` = double-and-add): nonce MSB → `ct` chênh 0 ns (p 0,786), `nct` chênh 3 259,5 ns nhưng CI [−180,0; 7 919,5] chứa 0 → **không** kết luận được; nonce 128 bit đỉnh → `ct` chênh 0 ns (p 0,0553), `nct` chênh 248 662 ns, CI [245 462,5; 252 961,0], p 2,56e-34 → **phát hiện** | PASS |

### Còn thiếu cho Q4 đầy đủ
- **Đo CVE thực** (OpenSSL P-521 / build cụ thể) trên host Linux x86_64 — chưa hoàn thành ở M7; corpus/CVE historical ở M8.
- Phép đo ~300 ns trên host Linux x86_64 có **pin core + tắt turbo** (mục 1.a.7) — **chưa đo**; host đo hiện tại là
  Linux **aarch64** (`clock_gettime(CLOCK_MONOTONIC)`, độ phân giải đo được 40,00 ns, `host_suitable_for_cve_timing=false`).
  Không có số liệu thay thế nào được ghi cho phép đo này.

### Trạng thái Q4 tổng
Tracks **D, E, F, G** đã có report + controls + raw + re-test + giới hạn (ở mức phương pháp; F phần đo thực đánh nhãn chưa hoàn thành). Q4 = **CONDITIONAL** → chỉ còn phần đo timing thực của F (host Linux) để đạt đầy đủ.

## Gate Q5 — CVE historical (M8)

Ngày: 2026-12-03. Nhánh `m8`. Chạy: `make test-m8` (logic+dossier) và
`uv run python -m lab.cve.run_h --live` (bằng chứng thật). Đồ án môn mật mã học, cục bộ.

### Nghiệm thu (proposal §3 — bảy CVE: 6 Proposal + CVE-2019-9155 Revised, có provenance và trạng thái thực)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | Bảy CVE có provenance xác minh từ advisory gốc | `lab/cve/catalog.py` (NVD/CERT, go-jose 1.0.4 đính chính, OpenPGP.js CVE-2019-9155) | PASS |
| 2 | Trạng thái thực ∈ {reproduced, partially, literature_only, blocked}, suy ra chứ không khẳng định | `lab/cve/dossier.py` status guard + test | PASS |
| 3 | Không overclaim: class_synthetic ≤ partially; build thật partial ≤ partially | guard + `test_no_fake_reproduced` | PASS |
| 4 | Build thật ở đâu khả thi, log/bằng chứng giữ lại | node-forge/go-jose/Bouncy Castle/OpenPGP.js/pyca real_build; `D7/*.json` | PASS |
| 5 | Phần không đo/không build ghi rõ lý do | OpenSSL: đo detection-level thật (D6) nhưng null + host aarch64 không đủ chuẩn → `blocked`; OpenPGP.js: bản dựng thật 4.2.0/4.3.0 + oracle residue, không khôi phục trọn khoá → `partially_reproduced`; PuTTY class-level | PASS (đánh nhãn trung thực) |
| 6 | Before/after bản vá | node-forge 1.3.3/1.4.0; go-jose 1.0.3/1.0.4; BC 1.50/1.51; OpenPGP.js 4.2.0/4.3.0; pyca 45.0.0/46.0.5 | PASS |

### Phân bố trạng thái (từ `data/public-corpus/D7/summary.json`, cập nhật 21/12/2026)
| trạng thái | số CVE | CVE |
|---|---|---|
| reproduced | 3 | node-forge, Bouncy Castle, pyca |
| partially_reproduced | 3 | go-jose, PuTTY P-521, OpenPGP.js |
| literature_only | 0 | — (CVE-2019-9155 đã có bản dựng thật từ đợt 14) |
| blocked | 1 | OpenSSL timing (CVE-2024-13176) — đã đo detection-level null trong D6 |


### Còn mở
- Đo timing ~300 ns thật trên host Linux x86_64 pin core + tắt turbo (ADR 0010) — ngoài phạm vi host
  hiện tại; D6 đã có record detection-level aarch64 (null), dossier để `blocked`.
- ~~Witness off-subgroup SECT thật cho pyca~~ — **đã đóng 21/12/2026**: witness là điểm bậc 2 `(0,1)` trên ba đường cong Koblitz, đo trên `cryptography` 45.0.0 (nhận) và 46.0.5 (từ chối); không cần build OpenSSL riêng vì bánh xe đã đóng gói sẵn SECT + `GF(2^m)`.
- ~~OpenPGP.js CVE-2019-9155 chưa dựng build/oracle~~ — **đã đóng 20/12/2026**: bản dựng 4.2.0/4.3.0 + oracle residue,
  `partially_reproduced` (mục 6.5 của báo cáo); phần còn lại là ghép CRT tới khi tích các bậc đủ lớn.

### Q5 tổng
**CONDITIONAL → đạt mức phương pháp + bằng chứng thật nơi khả thi**; phần đo timing chuẩn x86_64 để host/nguồn lực sau.

## Gate Q6 — Bàn giao (M9)

Ngày: 2026-12-03. Nhánh `m9`. Chạy: `make test-m9` (25 test) + `make test` (toàn bộ). Đồ án môn
mật mã học, cục bộ. **Trung thực:** code bàn giao đã hoàn thành; văn xuôi 40–60 trang, slide thực
và video demo là **khung + dữ liệu thật**, tác giả hoàn thiện.

> Cập nhật 18/12/2026: văn xuôi mười chương đã được viết (`docs/report/prose/NN-*.md`) và `docs/report/report.md`
> được sinh lại từ văn xuôi + artifact; các marker `PENDING` còn lại chỉ là những hạng mục **chưa đo được**
> (phép đo x86_64 pin core, witness SECT, bản dựng OpenPGP.js). Slide và video vẫn là phần của
> tác giả. Cập nhật 21/12/2026: trong ba hạng mục ấy, witness SECT đã đóng ở đợt 15 (mục 6.2.3 của báo cáo) và
> bản dựng OpenPGP.js đã đóng ở đợt 14 (mục 6.5), nên marker `PENDING` chỉ còn phép đo x86_64 pin core. Ngày 19/12/2026 văn xuôi được cập nhật theo bộ bằng chứng mới (run id và số đo của phiên đó) và
> `report.md` sinh lại; số hiện hành luôn nằm ở `docs/report/README.md`.

### Nghiệm thu V01–V06 + L06

| Gói | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| L06 | Report/metrics sinh từ raw + config, không số tay | `lab/reporting/portfolio.py` + test no-secret | code-complete |
| V01 | Dashboard chỉ đọc run/evidence | `lab/reporting/dashboard.py` (HTML tĩnh) | code-complete |
| V02 | Hiện cả run failed/timed_out; chặn path traversal (UI10/UI11) | `safe_path.resolve_artifact` (từ chối `..`/tuyệt đối/symlink); dashboard liệt kê mọi status | code-complete |
| V03 | Compose profiles (nay: một bộ service chọn bằng `SWAP_PROFILE`, sáu profile); CI | `deploy/profiles/*.yaml` (sáu profile) + `deploy/compose/{db,stack,edge}.yml`; `.github/workflows/ci.yml` chạy `make test`; profile `standard` đã dựng thật 20/12/2026 (`make lab-up PROFILE=standard` → `make test-stack-e2e` → `make verify-images` → `make lab-down`, mọi lệnh thoát 0, log `docs/report/verification/w14-battery-2026-12-20.txt`) | **partial** — `standard` đã dựng thật; không log nào trong `docs/report/verification/` dựng thật một profile khác, và job `compose-smoke` của CI (cũng dùng `PROFILE=standard`) chưa chạy trên runner GitHub vì nhánh chưa có pull request |
| V04 | Backup/restore, fault drill, clean rebuild | `lab/ops/backup.py` (round-trip SHA-256, restore an toàn traversal); `scripts/ops/*.sh`; khoan clean-rebuild trên bản clone sạch của `72cf1ed` → `DRILL_EXIT=0`, dòng cuối `clean-rebuild OK` (`docs/report/verification/clean-rebuild-drill-w14-2026-12-20.txt`; lần khoan đầu dừng ở `uv sync` được giữ nguyên làm âm tính đối chứng ở `docs/report/verification/clean-rebuild-drill-failed-2026-12-20.txt`) | **done** — backup/restore, fault drill (4/4 `fixed_verified`) và clean rebuild đều đã chạy; tiền đề của lần khoan là host có CPython 3.12 do uv quản lý |
| V05 | Đo trước/sau vá; raw logs; báo cáo 40–60 trang | `before_after.py` (từ dossier); `thesis.py` + `docs/report/prose/*.md` (viết 18/12/2026, cập nhật 19/12 và 20/12/2026) | **partial** — văn xuôi mười chương đã viết, báo cáo sinh lại từ artifact; độ dài đo được **45 167 từ** và **số trang PDF thật** bằng `scripts/docs/export_report.py`: 90/74/107/57 trang ở bốn định dạng (mặc định, `--wide-cols 7`, thân bài 11 pt/lề 2 cm, dày đặc) — chỉ định dạng dày đặc nằm trong dải 40–60 trang của đề bài, còn định dạng mặc định, biến thể `--wide-cols 7`, biến thể thân bài 11 pt/lề 2 cm thì vượt cận trên, nên hạng mục này vẫn `partial`; lệnh và số đo nguyên văn ở `docs/report/verification/report-export-w14-2026-12-20.txt` (số hiện hành là PHẦN C của tệp ấy, đo trên chính `report.md` mà commit S4 commit; hai lần đo trước, trên cây cũ hơn, ở `docs/report/verification/report-export-2026-12-20.txt`), cách đọc ở `docs/report/README.md`. Số trang của DOCX không đo được (máy đo không có bộ dàn trang) |
| V06 | Slide, video demo | `slides-outline.md`, `demo-script.md` (lệnh thật) | khung; **slide/video: tác giả** |

### Bảo mật & trung thực đã kiểm
- **Path traversal:** resolver từ chối `..`, đường tuyệt đối, symlink thoát gốc (test đủ 3 ca).
- **Không lộ secret:** aggregator/thesis chỉ surface field whitelist; test no-secret.
- **Hiện mọi run:** dashboard/portfolio liệt kê cả failed/timed_out (test).
- **Không bịa số:** bảng báo cáo sinh từ artifact thật; CVE counts khớp `summary.json`.
- **Backup round-trip:** SHA-256 toàn cây sau restore khớp trước backup (gồm file rỗng); restore bỏ entry traversal.

### Phần tác giả hoàn thiện (không phải lỗ hổng kỹ thuật, là deliverable người viết)
- ~~Văn xuôi diễn giải 40–60 trang~~ — **đã viết 18/12/2026, cập nhật 19/12/2026** (`docs/report/prose/01..10-*.md`,
  `report.md` sinh lại; xem mục 10.2 của báo cáo cho các marker `PENDING` còn lại). Số từ **hiện hành** nằm ở hàng V05
  phía trên (đo trên `report.md` của cây đang commit); khối dưới đây là **ảnh chụp lịch sử của commit `c5b2230`** (đợt rà
  soát thứ mười hai, 19/12/2026 — kiểm lại được bằng `git show c5b2230:docs/report/report.md | wc -w` = 39 410), giữ lại
  để đọc cách tính ngưỡng: ở độ dài **39 410 từ** (thân chính 35 433 + phụ lục 3 853 + đầu đề 124), định dạng kỹ thuật
  dày đặc (≈ 652 từ/trang) cho **≈ 60 trang** (60,44), ngay tại cận trên của dải 40–60 và vượt cận ấy 0,44 trang nếu mật
  độ đúng 652 từ/trang; định dạng luận văn 13pt/giãn dòng 1,5 (≈ 330 từ/trang) cho **≈ 119 trang**, khi đó tác giả phải
  cắt bớt hoặc tách phụ lục bằng chứng. Ngưỡng ứng với đúng số từ ấy: mật độ trang phải nằm trong khoảng **657–985
  từ/trang** (39 410/60 = 656,83; 39 410/40 = 985,25) — dưới 657 từ/trang thì báo cáo vượt 60 trang; với số từ hiện hành
  thì ngưỡng ấy dịch lên (xem `docs/report/README.md`).
- Slide trình bày (outline đã có) và video demo (kịch bản lệnh thật đã có) — **vẫn là phần của tác giả**.

### Trạng thái Q6
**CONDITIONAL → code bàn giao đạt**; văn xuôi báo cáo đã hoàn thiện 18/12/2026 và được cập nhật 19/12/2026 cùng 20/12/2026, còn lại là slide và video demo
của tác giả — đã có kịch bản lệnh thật (`docs/report/demo-script.md`) và outline.
