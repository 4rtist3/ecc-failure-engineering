# ctf-benchmarks — bộ hồi quy cho solver lattice/HNP (Track E)

Sáu tệp JSON trong thư mục này là bộ test hồi quy của solver lattice/HNP theo §8.2 của bản đề xuất
`docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx`. Mỗi tệp mô tả một cấu hình rò rỉ của một writeup
CTF đã công bố; dữ liệu chạy là **tổng hợp**, sinh theo đúng cấu hình rò rỉ đó. Chúng **không được dùng
làm bằng chứng tái hiện CVE**.

Thư mục này chỉ chứa đúng sáu tệp cấu hình (`01-impeccable.json` … `06-ctftime-31588.json`) và tệp
`README.md` này. Bảng ánh xạ sáu cấu hình → writeup → mô hình rò rỉ → mức độ trung thực nằm trong
`docs/experiments/ctf-benchmarks.md`.

## Các trường của một tệp cấu hình

| Trường | Ý nghĩa |
|---|---|
| `id` | Tên tệp (không có đuôi `.json`) |
| `ctf` | `name`, `ref` (số tham chiếu [12]…[17]) và `writeup` (URL) của bài CTF |
| `technique`, `value` | Trích nguyên văn hai cột "Kịch bản và kỹ thuật" và "Giá trị làm test hồi quy" của §8.2 |
| `leak_model` | Mô hình rò rỉ dùng để sinh dữ liệu: `window`, `msb_known`, `lsb_known`, `linear`, `low_entropy` |
| `generator`, `solver` | Hàm sinh instance và solver hiện có được gọi |
| `curve` | Đường cong: `secp256k1`, `P-256` (registry D1) hoặc `secp160r1` (định nghĩa trong module) |
| `parameters` | Số chữ ký, số bit lộ, `seed` |
| `fidelity` | `level` (`faithful` hoặc `approximation`) và `reason` |
| `expected` | Kết quả **đo được thật**: `outcome` (`recovered` / `not_recovered`), `seconds`, `measured_with` |
| `provenance` | `data: synthetic` và câu nêu rõ dữ liệu là tổng hợp, không phải bằng chứng tái hiện CVE |

`faithful` nghĩa là cấu hình rò rỉ (bit nào của nonce lộ, độ rộng nonce, số chữ ký và curve khi §8.2 nêu)
đúng như mục §8.2 mô tả; `approximation` nghĩa là nguồn bit lộ hoặc quan hệ giữa các nonce đã được thay
bằng mô hình đơn giản hơn, và lý do được ghi trong `fidelity.reason`.

`expected.seconds` là thời gian của `solve_instance` (kể cả bước xác minh `d·G == Q`) trong một lần chạy
`python -m lab.track_e.ctf_benchmarks`; con số này dao động theo máy, nên test chỉ khẳng định `outcome`
và một trần thời gian rộng.

## Instance công khai

Instance không được commit. `lab/track_e/ctf_benchmarks.py::build_instance` sinh instance khi chạy và chỉ
ghi ra đĩa khi được cho `out_dir` (tên `<id>.instance.json`). Instance chỉ chứa public key, chữ ký và các
bit lộ — không có khóa riêng, nonce hay ground truth. `seed` nằm trong `parameters` nên mọi instance tái
sinh được từ nguồn, và một khóa ứng viên chỉ được coi là đúng khi `d·G == Q`.

## Chạy

Từ thư mục gốc của worktree, trong image `ecclab/lab`:

```
docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab python -m lab.track_e.ctf_benchmarks
docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab pytest -q -p no:cacheprovider lab/tests/test_ctf_benchmarks.py
docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w ecclab/lab pytest -q -p no:cacheprovider -m slow lab/tests/test_ctf_benchmarks.py
```
