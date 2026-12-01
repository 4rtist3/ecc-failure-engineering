# Roadmap xây dựng đồ án Topic 14 — ECC Failure Engineering

> **For agentic workers:** Đây là roadmap tổng. Mỗi mốc (M1–M9) có một plan TDD chi tiết riêng, viết ngay trước khi bắt đầu mốc đó (dùng superpowers:writing-plans), vì interface của mốc sau phụ thuộc vào code thật của mốc trước. Plan chi tiết của M1: [2026-12-01-m1-nen-tang-va-khung-thuc-nghiem.md](2026-12-01-m1-nen-tang-va-khung-thuc-nghiem.md).

**Goal:** Xây dựng đầy đủ phạm vi đã chốt: sàn swap EVM cục bộ (DApp → JWE → backend → relayer → Router/Pool → indexer) và lab ECC 4 track D/E/F/G + baseline A/B/C + 6 hồ sơ CVE, có corpus D1–D7, evaluator độc lập và báo cáo tái lập.

**Architecture:** Monorepo `ecc-failure-engineering/`. Phần sản phẩm bằng TypeScript + Solidity; phần lab bằng Python, mọi thí nghiệm chạy qua một runner chung ghi manifest/hash, solver không đọc ground truth. Hai nhánh (sản phẩm, lab) chỉ giao nhau ở: receiver JWE P-256 (target Track D), Router/EIP-712 (Track G), lab signer secp256k1 (Track E/F).

**Tech Stack:** pnpm workspaces + Node 22 LTS + TypeScript; Foundry (forge/anvil) cho contract; Fastify + viem + `jose` + PostgreSQL 16 (node-pg-migrate) cho backend; React + Vite + wagmi cho DApp; Python 3.12 (uv) + pytest + `cryptography` + `fpylll` + numpy/scipy cho lab; SageMath (Docker image) chỉ để đối chiếu; C (clang/gcc) cho timing probe; Docker Compose cho các vùng.

**Spec:** [../../../Proposal_Master_Topic14_ECC_Format_v2.docx](../../../Proposal_Master_Topic14_ECC_Format_v2.docx) (mục I–VII) và bộ đặc tả [../../ke_hoach_chi_tiet/](../../ke_hoach_chi_tiet/) — 01 đặc tả, 02 danh sách 72 gói (A01…V06), 03 ca kiểm thử SC/API/UI/EV/OPS và gate Q0–Q6, 04 trình tự.

## Global Constraints

- Phạm vi: đủ 72 gói của 02_DANH_SACH_CONG_VIEC; làm liên tục, không lịch tuần; một người thực hiện.
- Order nonce, relayer transaction (gas) nonce và AES-GCM IV là ba khái niệm riêng — tên biến, log, schema phải khác nhau.
- Chữ ký lệnh: EIP-712, strict low-s; Router tự kiểm owner, domain (name, version, chainId, verifyingContract), nonce, deadline, minAmountOut.
- Envelope: JWE Compact, `alg=ECDH-ES`, `enc=A256GCM`, curve P-256; không tự cài Concat KDF hoặc GCM.
- Private key ví không bao giờ đi qua backend; receiver key, gas key, lab signer key có purpose riêng.
- Solver chỉ nhận quan sát công khai; ground truth chỉ evaluator đọc.
- Run `completed` chỉ nghĩa pipeline xong; outcome riêng: `recovered | not_recovered | detected | not_detected | inconclusive`.
- Evidence: JSON/JSONL + `manifest.json` SHA-256; secret, ground truth, raw signed tx không vào Git.
- HTTP 202 ≠ swap thành công; receipt/event quyết định.
- Không có nút bật profile vulnerable trong DApp; profile do operator dựng.

## Quyết định cần chốt sớm (rủi ro lớn nhất)

1. **Host đo timing cho Track F.** Máy hiện tại là Apple M1 (arm64, macOS). Proposal yêu cầu host Linux phù hợp, Docker Desktop không thay thế được, và CVE-2024-13176 chủ yếu ảnh hưởng P-521 trên build OpenSSL cụ thể. Đề xuất: một máy Linux x86_64 (máy cũ hoặc VPS bare-metal/dedicated) có thể pin core, tắt turbo. Phương án dự phòng: đo trên M1 bằng `mach_absolute_time`/`cntvct_el0` và ghi rõ giới hạn độ phân giải (~41 ns) trong report. Chốt trong spike A07 (M1, Task 9).
2. **Toolchain còn thiếu trên máy:** Python 3.12 (đang 3.9.6), uv, PostgreSQL client, Go (build go-jose cũ), SageMath (dùng Docker). Node 25 hiện có → pin Node 22 LTS qua `.nvmrc`/volta. Foundry 1.1.0-dev, Docker 29, Java 25 đã có (Bouncy Castle cần JDK cũ hơn → chạy trong container).
3. **Build historical khả thi:** PuTTY 0.80 vs 0.81, OpenSSL trước/sau fix CVE-2024-13176, go-jose < 1.0.5 (CVE-2016-9121), Bouncy Castle < 1.51 (CVE-2015-7940), pyca/cryptography và node-forge theo advisory. Phiên bản chính xác xác minh từ advisory gốc ở A07/H02 — không suy từ proposal.

## Các mốc

| Mốc | Gói việc | Đầu ra kiểm được | Gate |
|---|---|---|---|
| **M1** Nền tảng & khung thực nghiệm | A01–A07, L01–L03, L05, L06 (tối thiểu), L07 phần A | Monorepo chạy `make test`; schema chung; golden vector EIP-712 khớp TS/Python/Solidity; runner → manifest → evaluator → report chạy với baseline ECDLP toy; spike log E/F/H | Q0, một phần Q3 |
| **M2** Chain & hợp đồng | B01–B07 | LabToken×2, ConstantProductPool, SwapRouter; SC01–SC22; script Deploy/Seed/Reset; deployment manifest | Q1 |
| **M3** Backend JWE → receipt | C01–C10 | CLI gửi JWE → receiver → validator → relay worker → Router → indexer → API history; API01–API15; OPS timeout/restart không tạo swap lần 2 | một phần Q2 |
| **M4** DApp | U01–U07 | Swap, approve, ký, mã hóa, tiến trình, lịch sử, thanh khoản; UI01–UI12; E2E | Q2 |
| **M5** Track D + Track G + baseline B | D01–D05, G01–G05, L07 phần B | D4 + oracle invalid-curve/subgroup (P-256 receiver bản lỗi/vá, SECT), Q-count vs success; D5 + ma trận verifier accept/reject/N/A; replay/authorization trên Router; before/after | một phần Q4 |
| **M6** Track E + baseline C | E01–E07, L07 phần C | Generator nonce leak, HNP solver (fpylll LLL/BKZ), cross-check với bdd-predicate/BreakingECDSAwithLLL, sweep N×bias với CI 95%, PuTTY 0.80/0.81, minh họa tác động swap | một phần Q4 |
| **M7** Track F | F01–F07 | Host chuẩn hóa, probe native, positive/negative controls, D6 traces, effect size/CI/p-value, leak translator → HNP (nếu đủ điều kiện), re-test fixed | Q4 |
| **M8** CVE historical & corpus | H01–H04, L04 | D7 sáu hồ sơ với trạng thái `reproduced / partially_reproduced / literature_only / blocked`; registry D1–D7 hoàn chỉnh | Q5, Q3 |
| **M9** Bàn giao | L06 (đầy đủ), V01–V06 | Dashboard chỉ đọc, so sánh vulnerable/fixed, Compose profiles + CI, backup/restore drill, báo cáo 40–60 trang, slide, video demo, clean rebuild | Q6 |

### Thứ tự và phụ thuộc

```text
M1 ──► M2 ──► M3 ──► M4
 │      │      │
 │      └──────┴──► M5 (G04 cần Router; D05 cần receiver C04)
 ├──► M6 (chỉ cần runner/evaluator của M1; E07 cần M2)
 ├──► M7 (cần host Linux đã chốt; F06 nối vào solver M6)
 └──► M8 (H01/H02 khởi động từ spike M1, gắn adapter khi M5–M7 có track)
M2..M8 ──► M9
```

Đề xuất thứ tự làm tuần tự cho một người: **M1 → M2 → M3 → M5 → M6 → M4 → M7 → M8 → M9**. Lý do: M5/M6 là phần chấm điểm nặng nhất và chỉ cần contract + receiver, nên làm trước DApp; M7 đứng sau vì phụ thuộc host đo và solver M6. H01/H02 (thu thập advisory, thử build) chạy xen kẽ ngay từ spike M1 vì build historical là rủi ro dài.

### Điều kiện dừng mỗi mốc

Mốc chỉ xong khi: (1) mọi test của các gói trong mốc chạy xanh bằng một lệnh `make test-<mốc>`; (2) checkbox gói trong 02 được đánh dấu kèm commit; (3) gate tương ứng ở 03 §9 có trạng thái PASS hoặc CONDITIONAL kèm danh sách thiếu; (4) plan chi tiết của mốc kế tiếp đã viết. Kết quả nghiên cứu âm (không khôi phục được khóa trong ngân sách) vẫn tính là xong nếu có raw data, controls và giới hạn.

## Review Focus (toàn dự án)

- Số nguyên lớn (amountIn, nonce, scalar) bị JSON/JS làm tròn ở > 2^53 → luôn là chuỗi thập phân trong schema; có test ở M1 Task 2.
- Chữ ký high-s hoặc bytes chữ ký đổi nhưng cùng order → không được tạo swap thứ hai; test ở M1 Task 3 (vector) và M2 (SC replay).
- Solver vô tình đọc ground truth qua đường dẫn/biến môi trường → runner cách ly; test ở M1 Task 7.
- RPC timeout sau broadcast → `pending_unknown`, không gửi order mới; test OPS ở M3.
- Đo timing trên môi trường không phù hợp (Docker Desktop, M1 không ghi giới hạn) → environment.json bắt buộc; test ở M7.
