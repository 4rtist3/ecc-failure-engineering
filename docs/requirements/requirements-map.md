# Requirements map — Topic 14

Nguồn: `Proposal_Master_Topic14_ECC_Format_v2.docx` (P§), `01_DAC_TA_HE_THONG.md` (S§), gói việc `02_DANH_SACH_CONG_VIEC.md`, ca kiểm thử `03_KIEM_THU_VA_NGHIEM_THU.md` (T§ hoặc ID).
Trạng thái mặc định: `planned`. Chỉ đổi sang `met` khi ca kiểm thử liên kết PASS và có evidence.

| REQ | Yêu cầu | Nguồn | Gói | Ca kiểm thử | Trạng thái |
|---|---|---|---|---|---|
| REQ-01 | Swap EVM cục bộ: 2 ERC20 lab, Router, constant-product Pool, add/remove liquidity | P§2.1 Zone 3, P§7.4, S§4 | B01–B07 | SC01, SC13, SC15–SC19, SC22 | planned |
| REQ-02 | SwapOrder EIP-712 (8 trường, domain name/version/chainId/verifyingContract), strict low-s | P§7.4, S§3.1 | A06, B05 | SC04–SC07, SC12 | planned |
| REQ-03 | Router tự kiểm signer, domain, nonce theo owner, deadline, amountIn>0, pair, minAmountOut; revert nguyên tử | P§7.5, S§4.3 | B05, B06 | SC01–SC11, SC14, SC20, SC21 | planned |
| REQ-04 | Envelope JWE Compact ECDH-ES + A256GCM, P-256, allowlist, kid | P§2.1 Zone 2, S§3.2 | C03, C04 | API01–API06, API15 | planned |
| REQ-05 | Backend idempotent theo orderHash; state machine received→validated→submitted→confirmed/reverted/rejected/pending_unknown | P§7.5, S§5.1 | C05–C07 | API10, API14, OPS01–OPS06 | planned |
| REQ-06 | Indexer dựng lại trạng thái từ event/receipt, checkpoint, dedupe | P§7.5, S§6 | C08, C09 | OPS07–OPS09, API11 | planned |
| REQ-07 | Giới hạn tài nguyên, log không lộ secret, error response chuẩn | S§5 | C10 | API07, API08, API13 | planned |
| REQ-08 | DApp: ví, faucet, quote, approve, ký, mã hóa, tiến trình, lịch sử, thanh khoản | P§7.4, S§7 | U01–U07 | UI01–UI09, UI12 | planned |
| REQ-09 | Ba profile standard / vulnerable / fixed tách khóa, state, corpus; không có nút bật lỗi cho người dùng | P§7.4, S§9 | A03, V03 | UI09, Q6 | done |
| REQ-10 | Monorepo tái lập: DApp, contract, backend, adapter CVE, scripts, manifest phiên bản | P§5.2.2, P§7.1, S§2.1 | A04, V03 | Q6 | done |
| REQ-11 | Schema dùng chung order/envelope/run/evidence; uint256 dạng chuỗi | S§3.1, S§8 | A05 | API07, EV01 | planned |
| REQ-12 | Golden vector EIP-712 dùng chung client/backend/contract | S§3.1 | A06 | SC05–SC07, SC12 | planned |
| REQ-13 | Mỗi run có run_id, track, profile, source_type, curve, build, seed, sample_count, hash tệp | P§7.2, S§8 | L01 | EV01, EV02, EV07, EV08 | planned |
| REQ-14 | Runner + adapter describe/prepare/execute/collect/cleanup; status và outcome tách nhau | S§8 | L02 | EV06 | planned |
| REQ-15 | Ground truth chỉ evaluator đọc; solver không đọc khóa/nonce | P§2.1 Zone 5, P§7.2, S§8 | L03 | EV03, EV04 | planned |
| REQ-16 | Evaluator độc lập xác minh candidate (dG = Q) | P§4 Track E, S§8 | L05 | EV05, EV09 | planned |
| REQ-17 | Report/metrics sinh từ raw + config | P§5.1, S§8 | L06 | EV10, EV12 | done |
| REQ-18 | Corpus D1–D7 tách nhãn historical / synthetic / ctf-style | P§5.2.3, P§7.2 | L04 | EV11 | done |
| REQ-19 | Baseline A (ECDLP toy), B (weak curve Pohlig–Hellman), C (nonce reuse) | P§1.1, P§7.4 | L07 | T§6 EV05 | planned |
| REQ-20 | Track D: invalid-curve / small-subgroup oracle, CRT, vulnerable vs fixed, Q-count vs success | P§4 Track D, P§5.1.2 | D01–D05 | T§7 Track D 1–6 | planned |
| REQ-21 | Track E: nonce bias/partial → HNP, LLL (+recentering, Track E+), cross-check bdd-predicate & BreakingECDSAwithLLL, CTF-style regression, sweep N×bias với CI | P§4 Track E, P§5.1.2 | E01–E07 | T§7 Track E 1–7 | planned |
| REQ-22 | Track F: đo timing local (RDTSC/perf hoặc timer ARM có ghi giới hạn), 100.000 vết khởi đầu, effect size, CI 95%, p-value, re-test fixed | P§1.3, P§4 Track F, P§5.1.1 | F01–F07 | T§7 Track F 1–7 | planned |
| REQ-23 | Track G: verifier differential node-forge/pyca/OpenSSL/Bouncy Castle, taxonomy, replay/authorization | P§4 Track G | G01–G05 | T§7 Track G 1–6, SC12 | planned |
| REQ-24 | Sáu CVE: 2015-7940, 2016-9121, 2024-31497, 2024-13176, 2026-26007, 2026-33895 có provenance và trạng thái thực | P§3 | H01–H04 | Q5 | done |
| REQ-25 | Thống kê: success rate theo N (E) và theo Q (D), CI 95%, p-value, đo trước/sau vá cùng ngân sách | P§1.3, P§5.1 | E05, F05, D04, V05 | T§8 | planned |
| REQ-26 | So sánh với mốc công bố: PuTTY ~60 chữ ký, Minerva ~500/1200/2100, TPM-FAIL ~40.000 → ~900 | P§5.1.4 | E05, F05 | T§8 | planned |
| REQ-27 | Dashboard chỉ đọc run/evidence, hiển thị cả run failed/timed_out, chặn path traversal | S§7 | V01, V02 | UI10, UI11 | done |
| REQ-28 | Backup/restore, fault drill, clean rebuild | S§6, S§9 | V03, V04 | OPS10–OPS15 | done |
| REQ-29 | Báo cáo 40–60 trang, slide, video demo | P§5.2.1, P§6 | V05, V06 | Q6 | done (khung; tác giả hoàn thiện văn xuôi/slide/video) |
| REQ-30 | Raw logs và bằng chứng trước/sau vá, kể cả thất bại/timeout | P§5.2.4 | L06, V05 | EV06, Q4 | done |

> **Track E+ (2026-12-03):** mở rộng lattice kiểu CTF — recentering, msb_known/lsb_known/window, linear nonce relation; sweep E05 + corpus D8 ctf-style. Xem docs/experiments/track-e-plus.md.
