# Báo cáo: ECC Cryptanalysis & Implementation Failure Engineering

**Khung báo cáo 40–60 trang** — cấu trúc + bảng số **thật** từ artifact. Văn xuôi diễn giải do tác giả hoàn thiện. Mọi số liệu truy được tới `runs/` và `data/public-corpus/`; không chứa private key.


## Mở đầu

Bối cảnh, mục tiêu, phạm vi (sàn swap EVM cục bộ + lab ECC 4 track + 7 CVE).

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Cơ sở lý thuyết ECC

Đường cong elliptic, ECDLP, ECDH, ECDSA, HNP.

> _[Phần văn xuôi: tác giả hoàn thiện]_

### Effective Work Factor (W_eff)


`W_eff = min{W_ECDLP, W_curve, W_nonce, W_oracle, W_side-channel, W_fault, W_verifier}`. Bảng dưới là **model estimate** từ tham số đại diện, không phải số đo; số đo nằm ở `runs/`.


| track | kịch bản | W_eff (bits) | thành phần giới hạn | ghi chú |
|---|---|---|---|---|
| A | Generic ECDLP on toy32 | 16.0 | W_ECDLP | 2^16 group ops |
| B | Pohlig–Hellman, smooth order | 4.0 | W_curve | largest factor 257 |
| C | ECDSA nonce reuse | 0.0 | W_nonce | closed form |
| D | Invalid-curve CRT oracle | 10.0 | W_oracle | residues 3·7·37 |
| E | HNP, 60 sigs × 9 bits | 0.0 | W_nonce | lattice dim 62 |
| F | Timing, 100k traces × 1 bit | 0.0 | W_side-channel | 100k trace budget |
| G | Verifier non-canonical acceptance | 0.0 | W_verifier | policy bypass |


## Mối đe doạ & thất bại triển khai

Phân loại thất bại triển khai: invalid-curve, small-subgroup, biased-nonce, timing, signature malleability.

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Bốn track tấn công (D/E/F/G)

Track D (invalid-curve/subgroup), E (HNP biased nonce), F (timing), G (verifier policy). Tổng hợp run theo track:

| track | tổng run | theo status |
|---|---|---|
| D | 15 | {'completed': 15} |
| E | 9 | {'completed': 9} |
| F | 9 | {'completed': 9} |
| G | 9 | {'completed': 9} |


### Vòng lặp đề bài: tấn công → đổi parameter → tấn công lại


Mỗi profile là **một file parameter** (`deploy/profiles/<profile>.yaml`). Tấn công giữ nguyên (solver, corpus, seed, ngân sách) ở cả hai lần; khác biệt chỉ đến từ parameter. `make cycle TRACK=D` chạy cả vòng và chấm: `fixed_verified` / `not_fixed` / `attack_never_worked`.


| track | run cycle | verdict |
|---|---|---|

| D | D-20261216T084830Z-0ed3fe | fixed_verified |
| D | D-20261216T120034Z-83eb8d | fixed_verified |
| D | D-20261216T120421Z-f2a2e4 | fixed_verified |
| E | E-20261216T084830Z-9396e4 | fixed_verified |
| E | E-20261216T120034Z-262c37 | fixed_verified |
| E | E-20261216T120421Z-1b735a | fixed_verified |
| F | F-20261216T085522Z-1df51c | fixed_verified |
| F | F-20261216T120035Z-13810b | fixed_verified |
| F | F-20261216T120422Z-32d092 | fixed_verified |
| G | G-20261216T084831Z-daf556 | fixed_verified |
| G | G-20261216T120036Z-2923b3 | fixed_verified |
| G | G-20261216T120423Z-8dc867 | fixed_verified |


### So sánh với mốc công bố

Số ở cột 3 **trích từ đề bài** (`docs/spec/Topic_14_..._Revised.docx`), chưa được kiểm chứng độc lập trong repo. Cột 4–5 nói rõ đồ án này có gì để so và không so được gì.

| mốc công bố | loại rò rỉ | số lượng đã công bố | trong đồ án này | có so sánh được không |
|---|---|---|---|---|
| PuTTY P-521 nonce bias (CVE-2024-31497) | ECDSA P-521, nonce bị bias khi ký | ~60 chữ ký có thể lộ khóa | D3: corpus chữ ký bias 9-bit trên P-521 (synthetic) + D7 dossier CVE-2024-31497 | Không đồng nhất: đồ án không tái hiện PuTTY; chỉ so sánh về **cỡ mẫu** của cơ chế bias nonce |
| Minerva (CVE-2019-14318 và các advisory liên quan) | Timing ECDSA/EdDSA trên smartcard, dịch vụ ký dùng chung | ~500 / 1200 / 2100 chữ ký (tùy cài đặt) | Track F: đo timing local, effect size + CI; D6 có nhãn synthetic | Chỉ so sánh khi cùng leak model và cùng ngưỡng đo; số công bố không dùng làm mục tiêu đạt được |
| TPM-FAIL | Timing trên TPM, tấn công từ mạng | ~40.000 vết → ~900 vết sau khi vá constant-time | Track F: so sánh leak trước/sau vá trên cùng runner | So sánh **chiều hướng** (số vết giảm sau vá), không so sánh số tuyệt đối |

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Baseline A/B/C

Baseline A (ECDLP toy), B (weak curve Pohlig–Hellman), C (nonce reuse).

> _[Phần văn xuôi: tác giả hoàn thiện]_

## 7 CVE historical

7 CVE historical với trạng thái thực và so sánh vulnerable/fixed:

| trạng thái | số CVE |
|---|---|
| literature_only | 2 |
| partially_reproduced | 3 |
| reproduced | 2 |

Tổng: 7 CVE.


### So sánh vulnerable/fixed

| CVE | thành phần | trạng thái | vulnerable | fixed | ghi chú |
|---|---|---|---|---|---|
| CVE-2015-7940 | bouncycastle (bcprov-jdk15) | reproduced | 1.50: nhận điểm off-curve, ECDH ra secret 251 bit | 1.51: từ chối (Invalid point) |  |
| CVE-2016-9121 | go-jose (gopkg.in/square/go-jose.v1) | partially_reproduced | 1.0.3: jose KHÔNG từ chối epk off-curve (stdlib_backstop) | 1.0.4: jose từ chối epk off-curve (not on declared curve) | 1.0.3 forward điểm → Go stdlib panic (không rò âm thầm) |
| CVE-2024-31497 | PuTTY | partially_reproduced | P-521 nonce 9-bit bias (80 sig); HNP recentered khôi phục khóa P-521=True | 0.81: nonce không thiên lệch → HNP không khai thác được | class-level trên P-521 thật; không build PuTTY binary |
| CVE-2024-13176 | OpenSSL | literature_only | n/a | n/a | không đo trên host này: cần Linux x86_64 pin core (ADR 0010) |
| CVE-2026-26007 | pyca/cryptography | partially_reproduced | receiver KHÔNG subgroup-check nhận điểm bậc nhỏ (class-level) | 46.0.5 / receiver có subgroup-check: từ chối điểm bậc nhỏ | class-level trên receiver Track D; không dựng witness SECT binary |
| CVE-2026-33895 | node-forge | reproduced | 1.3.3: nhận cả chữ ký hợp lệ và biến thể S+L | 1.4.0: từ chối biến thể S+L |  |
| CVE-2019-9155 | OpenPGP.js | literature_only | n/a | n/a | literature_only: chưa dựng build OpenPGP.js <=4.2.0 / 4.2.1 trong lab này |

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Corpus & tái lập

Corpus D1–D8 (nhãn historical/synthetic/ctf-style), backup/restore, clean-rebuild, compose profiles, CI.

| id | nhãn | artifacts |
|---|---|---|
| D1 | synthetic | 1 |
| D2 | synthetic | 1 |
| D3 | synthetic | 1 |
| D4 | synthetic | 1 |
| D5 | synthetic | 1 |
| D6 | synthetic | 3 |
| D7 | historical | 7 |
| D8 | ctf-style | 4 |

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Đánh giá & thống kê

Thống kê: success rate theo N/Q, CI 95%, p-value, đo trước/sau vá cùng ngân sách (xem các gate Q0–Q6). Tổng số run: 42.

### Biểu đồ từ artifact


![architecture-zones](figures/architecture-zones.png)

*architecture-zones*

![Baseline A — median group operations vs √n](figures/baseline-scaling.png)

*Baseline A — median group operations vs √n*

![Số artifact của corpus D1–D8](figures/corpus-coverage.png)

*Số artifact của corpus D1–D8*

![Trạng thái tái hiện 7 CVE (D7)](figures/cve-status.png)

*Trạng thái tái hiện 7 CVE (D7)*

![system-topology](figures/system-topology.png)

*system-topology*

![Track D — chi phí truy vấn trước/sau vá](figures/track-d-queries.png)

*Track D — chi phí truy vấn trước/sau vá*

![transaction-flow](figures/transaction-flow.png)

*transaction-flow*

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Kết luận

Đóng góp, giới hạn (host M1 cho timing thực; P-521 recovery compute-bound), hướng mở rộng.

> _[Phần văn xuôi: tác giả hoàn thiện]_

## Phụ lục: bằng chứng

Chỉ mục bằng chứng: `runs/<run_id>/` (manifest+evidence), `data/public-corpus/D7/*.json`, `registry.json`, gate docs `docs/experiments/Q*.md`, ADR `docs/adr/`. Dashboard chỉ đọc: `lab.reporting.dashboard`.

> _[Phần văn xuôi: tác giả hoàn thiện]_
