# Threat model — Topic 14

Phạm vi: môi trường nghiên cứu cục bộ, không tài sản thật. Nguồn: proposal §2.1–§2.2, §7.5; đặc tả 01 §3.3, §9.

## 1. Vùng tin cậy

| Zone | Thành phần | Tin cậy | Ranh giới |
|---|---|---|---|
| Z1 Người dùng | DApp, ví EOA secp256k1 | Người dùng tin ví của mình; DApp không giữ private key | Chữ ký EIP-712 rời ví; approve là giao dịch riêng |
| Z2 Backend | API, receiver ECDH, order validator, relayer, indexer | Tin cậy một phần: đọc plaintext order, trả gas; không có quyền rút token | JWE kết thúc tại receiver; Router không tin backend |
| Z3 Chain | anvil, LabToken, Router, Pool | Nguồn sự thật về số dư và finality | Router tự xác minh mọi điều kiện ảnh hưởng token |
| Z4 Lab | Target vulnerable/fixed, adapter CVE, solver, runner | Target vulnerable cố ý không an toàn; chỉ operator bật | Target vulnerable là process/service riêng, không là tham số API standard |
| Z5 Lưu trữ | PostgreSQL, corpus, evidence, truth root | Truth root chỉ evaluator đọc | Solver chỉ đọc thư mục public của run |

## 2. Tài sản

| Tài sản | Zone | Hậu quả nếu lộ/sửa |
|---|---|---|
| Private key ví | Z1 | Kẻ tấn công ký order/giao dịch thay chủ ví |
| Static key receiver ECDH (kid) | Z2 | Giải mã envelope (confidentiality), không cho quyền ký ví |
| Gas key relayer | Z2 | Tiêu ETH lab, gửi giao dịch tùy ý từ relayer; không chuyển được token người dùng |
| Lab signer key | Z4 | Mục tiêu nghiên cứu E/F; coi là đã lộ sau run vulnerable |
| Order nonce theo owner | Z3 | Replay hoặc chặn order hợp lệ |
| Ground truth (d, k) | Z5 | Làm sai kết quả nghiên cứu (solver gian lận) |
| Evidence + manifest | Z5 | Kết luận không tái lập được |

## 3. Kẻ tấn công theo track

| Track | Năng lực giả định | Không giả định |
|---|---|---|
| D invalid-curve/subgroup | Gửi epk/public point tùy ý tới receiver dùng static key; quan sát phản hồi thành công/thất bại giải mã theo mô hình oracle đã mô tả | Đọc trực tiếp dP từ API; đọc bộ nhớ receiver |
| E nonce bias/partial | Thu chữ ký (r, s, hash) công khai của cùng một khóa; biết mô hình rò rỉ (ví dụ 9 bit cao bằng 0 với PuTTY P-521) | Biết nonce đầy đủ; biết seed sinh nonce |
| F timing | Chạy cùng host, đo thời gian ký local với timer đã hiệu chuẩn | Đo qua mạng hoặc qua thời gian xác nhận block; power/EM |
| G verifier | Biến đổi bytes chữ ký hợp lệ (S+L, high-s, DER không chuẩn), replay, đổi domain/recipient | Ký thông điệp mới mà không có khóa |
| Ứng dụng swap | Gửi lại order, đổi trường sau ký, quote cũ, token callback, gửi đồng thời | Kiểm soát node EVM; MEV/front-running (ngoài phạm vi) |

## 4. Ngoài phạm vi

Fault injection (W_fault), power/EM, HSM vật lý, MEV/front-running, bridge, nhiều pool, token fee-on-transfer/rebasing, tài sản thật, Kubernetes, forward secrecy cho envelope.

## 5. Quy tắc suy luận

- Lộ khóa receiver ảnh hưởng confidentiality envelope, không đồng nghĩa lộ khóa ví.
- Malleability không chứng minh ký được thông điệp mới; leakage detection không chứng minh key recovery.
- Không khôi phục được trong ngân sách không chứng minh implementation an toàn.
- Khóa đã lộ phải xoay; vá signer không làm khóa cũ bí mật trở lại.
