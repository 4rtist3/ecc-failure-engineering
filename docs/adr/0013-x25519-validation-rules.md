# ADR 0013 — Bộ quy tắc kiểm tra đầu vào cho X25519

**Status:** Accepted (2026-12-18)

**Context:** Master spec IV-D yêu cầu "X25519 cần quy tắc riêng, không áp nguyên kiểm tra phương
trình Weierstrass"; Topic_14 Revised §6 nhắc lại rằng RFC 7748 cho phép kiểm tra đầu ra toàn 0
bằng so sánh hằng số-thời-gian và cảnh báo không nên cấy nguyên bộ quy tắc validation Weierstrass
vào API X25519. Repo chưa có gì về X25519, trong khi `lab/common/invalid_curve.py` đã có sẵn bộ
kiểm tra Weierstrass (on-curve, bậc điểm, phân lớp `off_curve` / `invalid_subgroup`) rất dễ bị
nhân bản sang. X25519 là phép nhân vô hướng **Montgomery x-only** trên curve25519
(`v² = u³ + 486662·u² + u`, p = 2^255 − 19), cofactor curve 8 / twist 4 (RFC 7748 Phụ lục A.1)
nên điểm trên **twist** vẫn là đầu vào hợp lệ — kiểm tra phương trình đường cong hay bậc điểm ở
đây vừa thừa vừa sai (RFC 7748 §7 nói rõ không được giả định contributory behaviour).

**Decision:**
- **Mã hoá u:** đúng 32 byte little-endian; **mask bit cao nhất** của byte cuối (RFC 7748 §5).
  Giá trị không chuẩn (u ≥ p) **phải được chấp nhận** và xử lý như đã rút gọn modulo p — không
  "validate theo trường", không từ chối u ngoài [0, p).
- **Scalar:** luôn clamp (3 bit thấp = 0, bit 255 = 0, bit 254 = 1) trước khi nhân; một đường
  xử lý duy nhất cho mọi scalar, không có nhánh theo giá trị khoá.
- **Không kiểm tra đường cong, không kiểm bậc điểm:** X25519 không dùng `is_on_curve`,
  `classify_point`, `point_order` của `lab/common/invalid_curve.py` / `lab/common/ec.py`, và bộ
  lý do của `validate_u` chỉ gồm `ok | wrong_length | low_order` — không có lớp `off_curve` hay
  `invalid_subgroup`.
- **Hai lớp chặn u bậc thấp, độc lập nhau:** (a) blacklist 7 giá trị u bậc thấp đã biết
  (`0`, `1`, `325606250916557431795983626356110631294008115727848805560023387167927233504`,
  `39382357235489614581723060781553021112529911719440698176882885853963445705823`, `p−1`, `p`,
  `p+1`) so trên giá trị **đã mask**; (b) kiểm tra đầu ra toàn 0 bằng so sánh hằng số-thời-gian
  (`hmac.compare_digest`, tương đương cách OR-tích luỹ mà RFC 7748 §6.1 nêu). Lớp (b) là lớp
  quyết định vì RFC 7748 §6.1 cho phép và §7 ghi nhận nhiều cài đặt không thực hiện nó.
- **Lỗi đồng nhất, không phân biệt:** mọi từ chối của phía strict (sai độ dài, u bậc thấp, đầu ra
  toàn 0) ném cùng một `X25519Rejected` với cùng `REJECT_MESSAGE`, không kèm thuộc tính cho biết
  nguyên nhân. `validate_u(b) -> (ok, reason)` chỉ dành cho chẩn đoán nội bộ và test.
- **Bộ verdict theo Track G** (`accept | reject | error | n_a`, ADR 0008): phía strict → `reject`;
  phía legacy (không kiểm tra gì) → `accept` **kể cả khi secret toàn 0**; crash/sai định dạng ở
  phía legacy → `error`, không phải reject an toàn.

**Consequences:** `lab/common/x25519_rules.py` là tham chiếu thuần Python (không phụ thuộc fpylll),
ladder theo RFC 7748 §5, đối chiếu byte-for-byte với `cryptography` X25519. Bản này **không**
constant-time ở mức interpreter (số học bigint của CPython) nên không dùng để đo timing (ADR 0010)
và không dùng cho production; thứ duy nhất thật sự hằng số-thời-gian là phép so sánh all-zero.
Blacklist là lớp tối ưu, **không** thay thế lớp all-zero. Không thêm fixture vào
`packages/schemas/fixtures` và không ghi `data/public-corpus` — việc tích hợp corpus D4 + registry
để người điều phối làm. Bảng đo và kết luận nằm ở `docs/experiments/x25519.md`.

**Không áp dụng:**
- **Ed25519 verify** (vẫn dùng pyca/cryptography trong Track G; chữ ký Ed25519 có quy tắc
  canonical `S < L` riêng, không liên quan tới X25519).
- **Weierstrass P-256 / secp256k1 / SECT:** vẫn dùng `lab/common/invalid_curve.py` và
  `lab/common/ec.py` (Track D, baseline B). ADR này không thay đổi bất kỳ quy tắc nào ở đó.
- **X448:** chưa làm (cùng họ quy tắc, khác hằng số và độ dài).
- Không thay đổi `services/backend`, `contracts`, `apps/dapp`, `deploy/compose`.

**Dẫn chứng:** RFC 7748 §5 (mã hoá u/scalar, Montgomery ladder, vector §5.2), §6.1 (kiểm tra
all-zero và vector Diffie-Hellman), §7 (cofactor, contributory behaviour), Phụ lục A.1 (cofactor
curve 8 / twist 4); Topic_14 Revised §6; Master spec IV-D; `docs/experiments/x25519.md`;
`lab/tests/test_x25519_rules.py`.
