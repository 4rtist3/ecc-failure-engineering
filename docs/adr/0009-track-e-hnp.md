# ADR 0009 — Mô hình HNP và phạm vi Track E

**Status:** Accepted (2026-12-02)

**Context:** Khôi phục khóa ECDSA từ nonce rò là bài Hidden Number Problem, giải bằng rút gọn lattice. Cần chọn embedding, leak model đầu tiên, cách xác nhận "recovered" thật, và phạm vi demo tác động.

**Decision:**
- **Lattice:** Boneh–Venkatesan / Howgrave-Graham–Smart với **Kannan embedding**, scale `n` để nguyên, dim `m+2`; rút gọn **LLL rồi BKZ** (fpylll). Nâng từ spike M1 (đã gộp vào `lab/track_e/hnp.py`; `lab/tests/test_hnp_smoke.py` giữ làm smoke test).
- **Leak model đầu tiên:** `msb_zero` (top `b` bit của k = 0). Các model khác (lsb/bounded/bias) khai báo trong taxonomy, giải sau; `reuse` thuộc baseline C (dạng đóng, không lattice).
- **Xác nhận recovered bắt buộc holdout:** evaluator xác minh `dG==Q` **và** ký message holdout mới — không công nhận candidate chỉ khớp training (E04/EV09).
- **Vá nonce ≠ cứu khóa:** fixed signer tất định chỉ chặn rò tương lai; khóa đã lộ vẫn lộ (`old_key_still_exposed`).
- **E07 ở M6 là crypto-level:** khóa secp256k1 recovered ký order hợp lệ (recover về đúng owner); thực thi Router + balances để M4 (phụ thuộc U07). Chỉ dùng secp256k1, không P-521 ký EVM.
- **EV04:** khóa/nonce/seed sinh từ CSPRNG bí mật, chỉ ở truth; seed công khai trong `config.json` không dùng để sinh khóa (solver lattice tất định, cũng không dùng seed) nên không lộ khóa.

**Consequences:** Curve toy (toy32) cho test nhanh; secp256k1 (slow). Kết quả toy minh họa cơ chế, không ngoại suy mức bảo mật thật. CI dùng Wilson tự cài (không thêm numpy/scipy). Sweep giữ mọi trial kể cả thất bại; grid chốt trước.

**Cập nhật 17/12/2026:** leak model mở rộng (`msb_known`, `lsb_known`, `window`, `linear`), D8 và recentering LLL được ADR 0012 (`docs/adr/0012-track-e-plus-lattice.md`) bổ sung; các quyết định gốc của ADR này vẫn hiệu lực.
