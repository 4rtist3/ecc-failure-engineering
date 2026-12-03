# Báo cáo: ECC Cryptanalysis & Implementation Failure Engineering

**Khung báo cáo 40–60 trang** — cấu trúc + bảng số **thật** từ artifact. Văn xuôi diễn giải do tác giả hoàn thiện. Mọi số liệu truy được tới `runs/` và `data/public-corpus/`; không chứa private key.


## Mở đầu

Bối cảnh, mục tiêu, phạm vi (sàn swap EVM cục bộ + lab ECC 4 track + 6 CVE).

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Cơ sở lý thuyết ECC

Đường cong elliptic, ECDLP, ECDH, ECDSA, HNP.

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Mối đe doạ & thất bại triển khai

Phân loại thất bại triển khai: invalid-curve, small-subgroup, biased-nonce, timing, signature malleability.

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Bốn track tấn công (D/E/F/G)

Track D (invalid-curve/subgroup), E (HNP biased nonce), F (timing), G (verifier policy). Tổng hợp run theo track:

| track | tổng run | theo status |
|---|---|---|
| A | 122 | {'completed': 122} |
| D | 4 | {'completed': 4} |

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Baseline A/B/C

Baseline A (ECDLP toy), B (weak curve Pohlig–Hellman), C (nonce reuse).

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Sáu CVE historical

Sáu CVE historical với trạng thái thực và so sánh vulnerable/fixed:

| trạng thái | số CVE |
|---|---|
| literature_only | 1 |
| partially_reproduced | 3 |
| reproduced | 2 |

Tổng: 6 CVE.


### So sánh vulnerable/fixed

| CVE | thành phần | trạng thái | vulnerable | fixed | ghi chú |
|---|---|---|---|---|---|
| CVE-2015-7940 | bouncycastle (bcprov-jdk15) | reproduced | 1.50: nhận điểm off-curve, ECDH ra secret 251 bit | 1.51: từ chối (Invalid point) |  |
| CVE-2016-9121 | go-jose (gopkg.in/square/go-jose.v1) | partially_reproduced | 1.0.3: jose KHÔNG từ chối epk off-curve (stdlib_backstop) | 1.0.4: jose từ chối epk off-curve (not on declared curve) | 1.0.3 forward điểm → Go stdlib panic (không rò âm thầm) |
| CVE-2024-31497 | PuTTY | partially_reproduced | P-521 nonce 9-bit bias (65 sig); method HNP khôi phục khóa trên secp256k1=True | 0.81: nonce không thiên lệch → HNP không khai thác được | class-level trên P-521 thật; không build PuTTY binary |
| CVE-2024-13176 | OpenSSL | literature_only | n/a | n/a | không đo trên host này: cần Linux x86_64 pin core (ADR 0010) |
| CVE-2026-26007 | pyca/cryptography | partially_reproduced | receiver KHÔNG subgroup-check nhận điểm bậc nhỏ (class-level) | 46.0.5 / receiver có subgroup-check: từ chối điểm bậc nhỏ | class-level trên receiver Track D; không dựng witness SECT binary |
| CVE-2026-33895 | node-forge | reproduced | 1.3.3: nhận cả chữ ký hợp lệ và biến thể S+L | 1.4.0: từ chối biến thể S+L |  |

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Corpus & tái lập

Corpus D1–D7 (nhãn historical/synthetic/ctf-style), backup/restore, clean-rebuild, compose profiles, CI.

| id | nhãn | artifacts |
|---|---|---|
| D1 | synthetic | 1 |
| D2 | synthetic | 1 |
| D3 | synthetic | 0 |
| D4 | synthetic | 1 |
| D5 | ctf-style | 0 |
| D6 | synthetic | 0 |
| D7 | historical | 6 |

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Đánh giá & thống kê

Thống kê: success rate theo N/Q, CI 95%, p-value, đo trước/sau vá cùng ngân sách (xem các gate Q0–Q6). Tổng số run: 126.

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Kết luận

Đóng góp, giới hạn (host M1 cho timing thực; P-521 recovery compute-bound), hướng mở rộng.

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Phụ lục: bằng chứng

Chỉ mục bằng chứng: `runs/<run_id>/` (manifest+evidence), `data/public-corpus/D7/*.json`, `registry.json`, gate docs `docs/experiments/Q*.md`, ADR `docs/adr/`. Dashboard chỉ đọc: `lab.reporting.dashboard`.

> _[Phần văn xuôi: tác giả hoàn thiện]_
