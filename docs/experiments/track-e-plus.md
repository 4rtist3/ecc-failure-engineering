# Track E+ — Lattice attacks (kiểu CTF)

Mở rộng Track E từ một model `msb_zero` sang bộ tấn công nonce ECDSA chuẩn CTF. Chữ ký **synthetic**
(bias đúng như khai báo), khôi phục qua lattice HNP tổng quát có **recentering**, verify `dG == Q`.

## Kỹ thuật lõi: recentering

Mô hình `k_i − B/2 ∈ [−B/2, B/2)` thu nhỏ mục tiêu CVP một nửa (≈ thêm 1 bit bias), đủ để **LLL đơn**
khôi phục các case biên. Số đo đã commit cho P-521 với 9-bit bias là **80 chữ ký, 4,79–4,90 giây**
(`evidence/track-e/20261219T034702Z/lattice_profile.json`), còn sweep theo `N` cho 10/10 ở `N = 76` và
`N = 80` (7/10 ở `N = 72`, 1/10 ở `N = 68`, 0/10 ở mọi `N ≤ 64`); không có lần đo nào ở `N = 75`. Mốc "~1,5 s" cùng ghi chú
"LLL không recentering thất bại, BKZ > 16 phút cũng không xong" chỉ nằm trong mã
(`lab/track_e/lattice.py`, `lab/tests/test_lattice.py`) — không có artifact đã commit để kiểm lại. BKZ đã
**bỏ**: recentering làm LLL là đủ cho mọi case ở đây, và fpylll BKZ segfault trên lattice modulus lớn
(256/521-bit).

## Model đã giải (một solver `recover_hnp`)

| Model | Rò gì | Transform → (t,a,B) |
|---|---|---|
| `msb_zero` | top bit = 0 | B = 2^(bitlen(n)−bits) |
| `msb_known` | top bit = giá trị V đã biết | offset c = V·2^(nb−high); a −= c |
| `lsb_known` | low bit = giá trị u đã biết | inv=2^w⁻¹; t·=inv, a=(a−u)·inv |
| `window` | biết cả cao lẫn thấp | kết hợp hai cái trên |
| `linear` | k₁ = A·k₀ + C (A,C biết) | **đại số** (không lattice), 2 chữ ký |

> `linear` là closed-form đại số (`d = (A·a₀ + C − a₁)·(t₁ − A·t₀)⁻¹`), **không** phải lattice — ghi nhãn rõ.

## E05 sweep (10 seed, Wilson 95%, giữ mọi trial)

| Model | Curve | Tham số (leak / N) | Rate | CI 95% |
|---|---|---|---|---|
| msb_zero | toy32 | 8-bit zero, 6 sig | 1.00 | [0.72, 1.0] |
| msb_zero | toy32 | 8-bit zero, **4 sig** (quá ít) | 0.00 | [0.0, 0.28] |
| msb_zero | toy32 | 6-bit zero, 8 sig | 1.00 | [0.72, 1.0] |
| msb_known | secp256k1 | **8-bit known** (248 bit ẩn), 24 sig | 0.00 | [0.0, 0.28] |
| msb_known | secp256k1 | **8-bit known** (248 bit ẩn), 40 sig | 1.00 | [0.72, 1.0] |
| lsb_known | secp256k1 | **8-bit known** (248 bit ẩn), 24 sig | 0.00 | [0.0, 0.28] |
| lsb_known | secp256k1 | **8-bit known** (248 bit ẩn), 40 sig | 1.00 | [0.72, 1.0] |

Bảng trên khớp đúng `GRID` trong `lab/track_e/experiments/run_e.py` (đo seeds 1..10): `known_bits = 8` là số bit
nonce **biết** (248/256 bit còn ẩn), không phải 248 bit biết; 24 chữ ký (192 bit rò < 256) là control âm, 40 chữ ký
(320 bit rò > 256) mới đủ. Config "quá ít chữ ký" cũng giữ lại làm control âm (0% như mong đợi).

## PuTTY P-521 (CVE-2024-31497) — cập nhật bằng chứng

Với recentering, reproduction nay **khôi phục khóa P-521 thật** trên curve thật (`p521_recovered=True`,
80 chữ ký, LLL). Trạng thái vẫn **`partially_reproduced`** — chữ ký là synthetic, không phải PuTTY binary;
guard M8 chặn class-level ở partially. Đây là nâng **chất lượng bằng chứng**, không đổi trạng thái (trung thực).

## Corpus D8 (ctf-style)

`data/public-corpus/D8/` — **9 artifact**: 4 instance challenge (msb_known, lsb_known, window, linear) và
5 instance low-entropy/PRNG do `lab/corpus/d8_low_entropy.py` sinh (18/12/2026), trong đó **hai đối chứng âm**
(`prng_mt19937_full_width`, `csprng_rfc6979`) không thu hồi được khoá. Mọi tệp chỉ chứa public key Q + chữ ký +
tham số leak công khai, **không** chứa `d` hay nonce. Solver phải khôi phục d và được verify `dG==Q`.

## Chạy
- `make test-eplus` (test-m9-style; test nặng P-521 đánh `slow`, mặc định bỏ qua).
- `uv run python -m lab.track_e.experiments.run_e` (sweep).
- `uv run python -m lab.track_e.ctf_corpus` (sinh D8).
