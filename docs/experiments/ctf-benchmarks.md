# ctf-benchmarks — bộ hồi quy theo §8.2 cho solver lattice/HNP (Track E)

Sáu cấu hình rò rỉ của các writeup CTF đã công bố (mục 8.2 của bản đề xuất
`docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx`) được dùng làm bộ test hồi quy cho solver:
`lab/track_e/ctf_benchmarks.py` sinh dữ liệu **tổng hợp** theo cùng cấu hình rò rỉ, gọi solver hiện có
và tự xác minh ứng viên bằng `d·G == Q` (không tin lời khai của solver). Dữ liệu này **không phải bằng
chứng tái hiện CVE**.

## Ánh xạ sáu cấu hình

| Cấu hình (`ctf-benchmarks/`) | Writeup | Mô hình rò rỉ dùng để sinh dữ liệu | Mức độ trung thực |
|---|---|---|---|
| `01-impeccable.json` | DownUnderCTF 2020 – impeccable [12] | `window`: mỗi nonce lộ cả bit cao lẫn bit thấp | `faithful` |
| `02-baby-crypto-revisited.json` | LINE CTF 2022 – Baby crypto revisited [13] | `msb_known` trên secp160r1: nonce 128 bit, biết 64 bit đầu | `faithful` |
| `03-sign-wars.json` | SECCON 2021 – Sign Wars [14] | `linear`: k_{i+1} = A·k_i + C với A, C công khai, 3 chữ ký | `approximation` |
| `04-google-ctf-2021.json` | Google CTF 2021 [15] | `low_entropy`: nonce entropy thấp, 2 chữ ký | `approximation` |
| `05-donjon.json` | Donjon CTF [16] | `msb_known` trên P-256: bit cao của nonce lộ từ kênh bên mô phỏng | `approximation` |
| `06-ctftime-31588.json` | Writeup ctftime #31588 [17] | `lsb_known`: 7 bit thấp của mỗi nonce, 200 chữ ký | `faithful` |

Tham số đầy đủ (curve, số chữ ký, số bit lộ, seed) nằm trong `parameters` của từng tệp JSON. Kết quả đo
(`recovered` / `not_recovered` và số giây) nằm trong `expected` của từng tệp JSON; tài liệu này không chép
lại con số kết quả.

## Ý nghĩa của `faithful` và `approximation`

- `faithful`: cấu hình rò rỉ (bit nào của nonce lộ, độ rộng nonce, số chữ ký và curve khi §8.2 nêu) đúng
  như mục §8.2 mô tả. Sơ đồ ký trong cả sáu cấu hình đều là ECDSA chuẩn.
- `approximation`: nguồn bit lộ hoặc quan hệ giữa các nonce được thay bằng mô hình đơn giản hơn; lý do
  được ghi trong `fidelity.reason` của từng tệp JSON.

## Những cấu hình là xấp xỉ và vì sao

- **03 — Sign Wars**: giữ đúng 3 chữ ký, nhưng quan hệ giữa các nonce là tuyến tính
  (k_{i+1} = A·k_i + C, A và C công khai) thay cho dự đoán đầu ra Mersenne Twister; bước khử số hạng hash
  chưa biết không được tái hiện (hash công khai trong instance). Vì vậy lời giải là đại số
  (`linear_nonce.recover_linear`), không phải lattice.
- **04 — Google CTF 2021**: giữ đúng hai thông điệp đã ký và nonce entropy thấp, nhưng độ rộng nonce được
  hạ xuống dưới 128 bit để hai chữ ký đủ thông tin cho LLL một cách ổn định; số đo khi chọn tham số ghi
  trong `fidelity.reason`. "Khôi phục khóa của một bên" (hai bên ký) không được mô hình hóa.
- **05 — Donjon**: bit nonce lộ từ kênh bên vật lý được mô phỏng bằng cách công bố bit cao của mỗi nonce
  (đúng giá trị, không nhiễu) thay cho power analysis thật trên tọa độ projective. Curve, số bit mỗi chữ
  ký và số chữ ký là lựa chọn của lab vì §8.2 không nêu.

Ghi chú cho các cấu hình `faithful`: cấu hình 01 dùng ECDSA chuẩn thay cho biến thể "gần giống ECDSA" của
bài; cấu hình 02 định nghĩa secp160r1 trong `lab/track_e/ctf_benchmarks.py` theo tham số chuẩn SEC 2 v2
vì curve này không có trong `load_d1()`; cấu hình 06 dùng 7 bit thấp vì §8.2 không nêu vị trí 7 bit lộ.

## Chạy

Từ thư mục gốc của worktree, trong image `ecclab/lab`:

```
docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab python -m lab.track_e.ctf_benchmarks
docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab pytest -q -p no:cacheprovider lab/tests/test_ctf_benchmarks.py
docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab pytest -q -p no:cacheprovider -m slow lab/tests/test_ctf_benchmarks.py
```

Lệnh đầu in bảng kết quả (id, cấu hình, kết quả, thời gian) và trả mã thoát khác 0 nếu một cấu hình
không khớp `expected`. Lệnh thứ hai chạy test nhanh (kiểm tra cấu trúc, đối chiếu sáu mục §8.2 với tệp
`.docx`, và chạy thật cấu hình rẻ nhất). Lệnh thứ ba chạy cả sáu cấu hình và khẳng định mọi `expected`
đều tái lập.
