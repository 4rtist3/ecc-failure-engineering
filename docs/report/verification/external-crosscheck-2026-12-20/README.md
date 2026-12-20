# JSON thô của phép đối chiếu solver Track E bằng công cụ ngoài (20/12/2026)

Hai tệp ở đây là đầu ra thô của `scripts/tests/external_crosscheck.py`, bổ sung cho log đã commit
`docs/report/verification/external-crosscheck-2026-12-20.txt` (log chỉ ghi bảng tổng hợp; trước đây JSON thô chưa
được commit — phát hiện 14A-13 của đợt rà soát thứ mười bốn).

| Tệp | Lần chạy | Số dòng | Driver sinh ra | sha256 bản gốc (trước khi che) | sha256 bản đã commit |
|---|---|---|---|---|---|
| `run/result.json` | lưới 8 cấu hình × 5 seed | 40 | bản trước khi sửa `scripts/tests/external_crosscheck_measured_2026-12-20.py` | `55e77976a22b370efa331c9f33aca8bdedeb11c4dcc5c042836a4cca71cc4d55` | `a41005bcdf6262d9ab2a00fdc3dec4a10849bea4744221bbb33540e397bebf68` |
| `e05/result.json` | hai cấu hình E05 (N=40, N=24), mỗi cấu hình 1 seed | 2 | bản đang commit `scripts/tests/external_crosscheck.py` | `c278a26a298742ef00781a194133e99065f9d85f0196f645810187b330d23895` | `1c94c4e1ca818b757bc1d062494993d1ff46ddfb3baa6a17485c0d76187b3321` |

## Che khoá

`rows[].lab.candidate` là khoá riêng đầy đủ (số thập phân) của instance tổng hợp do lab dựng, nên không được để
trong repo: cả 41 dòng có `candidate` được đặt về `null`. Trước khi che, cả 41 dòng đều thoả
`sha256(str(int(candidate))) == rows[].true_d_fingerprint`, nên `true_d_fingerprint` và
`external.verified_fingerprint` vẫn cho phép kiểm lại kết luận mà không lộ khoá. Ngoài trường ấy, hai tệp giữ
nguyên từng dòng so với bản gốc (đúng 40 + 1 dòng đổi, không dòng nào thêm hay bớt); các chuỗi số dài còn lại là
tham số `--order` của lệnh công cụ ngoài, và cả 42 dòng đều đúng bằng bậc đường cong công khai trong corpus D1 đã
commit.

CSV mà công cụ ngoài đọc (`rows[].csv`, đường dẫn trong container `/work/run` và `/work/e05`) không commit: chúng
tái sinh được từ cặp (cấu hình, seed) bằng chính driver.

## Vì sao hai lần chạy dùng hai bản driver khác nhau

Bản driver trước khi sửa ghi output của lần chạy hết giờ bằng `(exc.stderr or "")`, trong khi
`subprocess.TimeoutExpired` trả `bytes` kể cả khi đã yêu cầu `text=True` (đo trong image `ecclab/lab`, python
3.12.16: `TimeoutExpired stdout type: bytes | stderr type: bytes`; `json.dumps` của bản ấy ném
`TypeError: Object of type bytes is not JSON serializable`). `run/result.json` không có dòng timeout nào (40 dòng,
chỉ `verified_match` và `wrong_key`) nên bản trước khi sửa ghi được; `e05/result.json` có 2 dòng `timeout` nên chỉ
bản đã sửa ghi được — bản ấy được ghi vào cây làm việc lúc 03:49:34, tức 12 giây trước khi E05 bắt đầu
(`generated_at_utc` 03:49:46Z).

## Giới hạn của bản driver đo đạc

Bản trước khi sửa chỉ còn lại trên đĩa dưới hai ảnh chụp: 387 dòng lúc 03:10:42
(sha256 `218c96a72b9ce6a1aafaa1ccb78bc8e596587dcb010a9a1d117c719fcf2fa8aa`) và 388 dòng lúc 03:12:35
(sha256 `d72aa6f6fdf12ad1ac7d4c188841f2662660ae1323521dff6c05858d416e4cdb`, bản commit ở đây). Hai ảnh chụp
khác nhau đúng một dòng xuống hàng của chuỗi `help` của `--seeds`, không đổi hành vi. Lần chạy `run` bắt đầu lúc
03:09:26Z — trước cả hai ảnh chụp — nên nội dung byte chính xác đã nạp khi chạy không khôi phục được; bản commit
là ảnh chụp 388 dòng, và `configs`/`seeds` mặc định của nó trùng đúng `configs`/`seeds` ghi trong
`run/result.json`.
