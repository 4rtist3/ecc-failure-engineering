# Track H — CVE historical & corpus (M8)

> Cập nhật 17/12/2026: đồng bộ dossier OpenSSL CVE-2024-13176 với record D6 (`blocked`, đo
> detection-level null, không phải `literature_only`); bổ sung CVE-2019-9155 vào bảng provenance
> và sửa phạm vi corpus thành D1–D8.
> Cập nhật 19/12/2026: `fixed` của CVE-2019-9155 theo giá trị OSV (`4.3.0`) thay vì `4.2.1`; xem
> mục 8.17 của `docs/report/independent-review.md`.

Đồ án môn mật mã học, chạy cục bộ, **không nhắm hệ thống thật**. Mỗi hồ sơ ghi rõ loại bằng chứng
và phần **không phải** binary gốc. Trạng thái được suy ra bởi status guard
([ADR 0011](../adr/0011-cve-reproduction-scope.md)), không do người viết khẳng định.

## H01 — Provenance (xác minh từ advisory gốc, không từ proposal)

| CVE | Thành phần (ngôn ngữ) | Affected | Fixed | Lớp lỗi | Track | Nguồn |
|---|---|---|---|---|---|---|
| CVE-2015-7940 | Bouncy Castle bcprov-jdk15 (Java) | ≤1.50 | 1.51 | invalid-curve ECDH → trích private key | D | NVD; RedHat 1276272 |
| CVE-2016-9121 | go-jose v1 (Go) | <1.0.4 | **1.0.4** | invalid-curve ECDH-ES (JWE) | D | NVD; GO-2020-0010 (c7581939) |
| CVE-2024-31497 | PuTTY (C) | 0.68–0.80 | 0.81 | nonce P-521 9 bit đầu=0 → key recovery ~60 sig | E | NVD; CERT-EU 2024-039 |
| CVE-2024-13176 | OpenSSL (C) | 1.0.2 < 1.0.2zl · 1.1.1 < 1.1.1zb · 3.0.0 < 3.0.16 · 3.1.0 < 3.1.8 · 3.2.0 < 3.2.4 · 3.3.0 < 3.3.3 · 3.4.0 < 3.4.1 | 1.0.2zl, 1.1.1zb, 3.0.16, 3.1.8, 3.2.4, 3.3.3, 3.4.1 | ECDSA timing ~300ns | F | NVD; OpenSSL secadv 20250120 |
| CVE-2026-26007 | pyca/cryptography (Py) | <46.0.5 | 46.0.5 | thiếu subgroup check SECT → small-subgroup | D | NVD; GHSA-r6ph-v2qm-q3c2 |
| CVE-2026-33895 | node-forge (JS) | 0.7.4–1.3.3 | 1.4.0 | Ed25519 nhận S≥L (non-canonical) | G | NVD; CERT/CC VU#725167 |
| CVE-2019-9155 | OpenPGP.js (JS) | ≤4.2.0 | 4.3.0 (OSV; npm phát hành 4.2.1 và 4.2.2 ở giữa) | invalid-curve ECDH + phản hồi giải mã → oracle khóa | D | NVD; OSV GHSA-77jf-fjjf-xcww |

> **Đính chính proposal:** go-jose vá ở **1.0.4** (advisory), không phải 1.0.5 (version đóng gói Debian).
> Proposal (cao học) nêu 6 CVE; bản Revised bổ sung **CVE-2019-9155** (đã có dossier `D7/CVE-2019-9155.json`).

## H02/H03 — Tái lập & trạng thái thực

| CVE | Tier | Bằng chứng (observed) | Trạng thái |
|---|---|---|---|
| CVE-2026-33895 node-forge | real_build (npm) | 1.3.3: valid **và** S+L đều verify; 1.4.0: S+L bị từ chối | reproduced |
| CVE-2015-7940 Bouncy Castle | real_build (jar 1.50/1.51 + JDK) | 1.50: điểm off-curve **được** ECDH chấp nhận (secret 251 bit); 1.51: "Invalid point" | reproduced |
| CVE-2016-9121 go-jose | real_build (container golang) | v1.0.3: epk off-curve **không** bị jose từ chối (forward → stdlib panic); v1.0.4: jose từ chối "not on declared curve" | partially_reproduced |
| CVE-2026-26007 pyca | real_build (uv, cryptography 45.0.0/46.0.5) | 45.0.0: nhận điểm bậc 2 `(0,1)` ngoài nhóm con trên cả ba đường cong Koblitz, ECDH lộ chẵn/lẻ khoá riêng và chữ ký ECDSA giả được chấp nhận; 46.0.5: từ chối ngay ở bước dựng khoá | reproduced |
| CVE-2024-31497 PuTTY P-521 | class_synthetic (Track E) | P-521 với 9 bit MSB nonce=0, khôi phục khóa d qua HNP recentered (80 chữ ký, real recovery) | partially_reproduced |
| CVE-2024-13176 OpenSSL | real_build (detection-level, D6) | OpenSSL 3.0.15 vs 3.0.16 (P-521, aarch64 `cntvct_el0`, 3000 chữ ký/bản): median 5 157 560 ns vs 5 152 320 ns, `detectable=false`; host không đạt chuẩn ~300 ns, chưa trích khóa | **blocked** |
| CVE-2019-9155 OpenPGP.js | real_build (npm 4.2.0/4.3.0) | 4.2.0: năm điểm off-curve bậc 3,5,7,11,13 được giải mã và lộ `d mod r` tới dấu (khớp khoá dùng thử sinh trong lần chạy); 4.3.0: từ chối mọi điểm off-curve (`Invalid elliptic public key`); chưa khôi phục trọn khoá | partially_reproduced |

Phân bố: **3 reproduced** (node-forge, Bouncy Castle, pyca), **3 partially_reproduced** (go-jose, PuTTY P-521, OpenPGP.js), **0 literature_only**, **1 blocked** (OpenSSL).

**Phần không phải binary gốc / không trọn vẹn:**
- go-jose: xác nhận **thiếu curve check** ở lớp thư viện + bản vá ở đúng ranh giới version; Go
  stdlib hiện đại chặn rò bí mật âm thầm (panic), nên **không** khai thác trọn vẹn → partial.
- PuTTY: dùng curve P-521 thật nhưng **chữ ký synthetic** (ta tự tạo bias), **không** build PuTTY.
- pyca: demo lớp lỗi trên receiver toy Track D vẫn được giữ trong hồ sơ, nhưng trạng thái `reproduced` đến từ bản dựng thật 45.0.0 đối chứng với 46.0.5.
- OpenSSL: **đã đo detection-level** trên cặp bản dựng thật (D6) nhưng kết quả **null** và host
  aarch64 không đủ điều kiện đo ~300 ns (cần Linux x86_64, pin core, tắt turbo); chưa thử trích khóa
  → `blocked`, không overclaim.
- OpenPGP.js: bản dựng thật 4.2.0/4.3.0 và oracle residue đã đo, nhưng **không** khôi phục trọn khoá (năm bậc chỉ
  ghép được `d mod 15 015`) → `partially_reproduced`.

## L04 — Registry corpus D1–D8

`data/public-corpus/registry.json` (sinh bởi `lab/corpus/registry.py`): D1 toy-curves (synthetic),
D2 ECDLP benchmark (synthetic), D3 biased-nonce ECDSA (synthetic), D4 invalid-curve points
(synthetic), D5 verifier mutations (synthetic), D6 timing traces (synthetic) + record OpenSSL
detection-level, D7 CVE dossiers (historical), D8 CTF corpus (ctf-style; bổ sung ngoài D1–D7 của
Revised). Mỗi artifact có trên đĩa được ghi SHA-256 + size.

## Chạy
- `make test-m8` — logic thuần + dossier (không mạng/Docker).
- `uv run python -m lab.cve.run_h --live --out data/public-corpus` — chạy tái lập thật, sinh
  `D7/<cve>.json`, `D7/summary.json`, `registry.json`.
