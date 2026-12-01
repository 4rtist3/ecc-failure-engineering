# ADR 0003 — Envelope JWE

**Status:** Accepted (2026-12-01)

**Context:** Lệnh swap đi từ DApp tới backend qua kênh mã hóa ECDH; receiver là target của Track D. Không tự cài KDF/AEAD.

**Decision:** JWE Compact Serialization, `alg = ECDH-ES` (direct key agreement, Concat KDF theo RFC 7518 §4.6), `enc = A256GCM`, curve P-256, header bắt buộc `kid`, `epk`; `typ = "ecclab-order+jwe"`; không compression (`zip` bị từ chối). Thư viện `jose` (panva) cho cả client và receiver standard. Payload: `{schemaVersion: 1, order, signature}` theo `packages/schemas/envelope/order-payload.schema.json`.

**Consequences:** Receiver standard dựa vào kiểm tra điểm của thư viện; target vulnerable của Track D là service riêng bỏ kiểm tra này. Không tuyên bố forward secrecy (static receiver key) hoặc chống MEV.
