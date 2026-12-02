# ADR 0008 — Chính sách verifier và phạm vi kết luận Track G

**Status:** Accepted (2026-12-02)

**Context:** So sánh nhiều verifier trên cùng corpus chữ ký dễ bị kết luận quá mức: coi khác biệt thư viện là forgery, coi crash là reject an toàn, hay coi malleability là ký thông điệp mới.

**Decision:**
- Từ vựng verdict: `accept | reject | error | n_a`. Crash/timeout → `error` (không phải reject an toàn); scheme/curve không hỗ trợ → `n_a` (không phải forgery).
- Policy strict EVM: secp256k1, `0 < r,s < n`, low-s canonical, chữ ký ràng buộc đúng message; chống replay bằng order nonce + orderHash (khớp `SwapRouter` M2).
- Mọi fixture so trên cùng message bytes, scheme, curve (tránh so hash với plaintext).
- Chỉ kết luận "bypass" khi trạng thái on-chain đổi trái phép (bằng chứng ở `contracts/test/trackg/Replay.t.sol`). Malleability high-s đơn thuần **không** phải ký thông điệp mới.

**Consequences:** Verifier secp256k1 thuần Python (chậm, không constant-time) chỉ dùng cho vài chữ ký. Corpus hiện chỉ secp256k1; Ed25519 minh họa qua verdict `n_a`. DER/độ-dài-sai bị strict policy xem là malformed → reject.
