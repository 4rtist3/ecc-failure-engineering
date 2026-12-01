# ADR 0004 — Order nonce

**Status:** Accepted (2026-12-01)

**Context:** EIP-712 không tự chống replay. Cần phân biệt order nonce, gas nonce của relayer và IV của AES-GCM.

**Decision:** Router giữ `mapping(address => uint256) nonces`; order hợp lệ khi `order.nonce == nonces[owner]`; Router tăng nonce trước external call, revert hoàn tác. Tên trong code/log/schema: `orderNonce` (order), `gasNonce` (relayer tx), `iv` (JWE). Không có hủy order trong MVP: order còn khả năng thực hiện tới `deadline` nếu nonce chưa tiêu thụ.

**Consequences:** Một owner chỉ có một order đang chờ tại một thời điểm; order thứ hai cùng nonce bị Router từ chối sau khi order đầu thành công (SC03). Bitmap nonce là mở rộng ngoài MVP.
