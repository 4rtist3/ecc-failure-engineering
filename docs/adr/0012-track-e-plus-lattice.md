# ADR 0012 — Track E+ (lattice attacks kiểu CTF)

**Status:** Accepted (2026-12-03)

**Context:** Track E (M6) chỉ giải `msb_zero`; taxonomy tự khai lsb/bounded/bias "declared only".
PuTTY P-521 (M8) chỉ partially vì recovery compute-bound. Đề tài "implementation failure" nên phủ
các lớp lỗi nonce ECDSA giải được bằng lattice thường gặp trong CTF.

**Decision:**
- **Recentering là mặc định** trong solver HNP tổng quát `recover_hnp` — đủ để LLL khôi phục mọi case
  (gồm P-521 9-bit). **Bỏ BKZ**: không cần nữa và fpylll BKZ segfault trên modulus lớn (256/521-bit).
- **Một solver, nhiều model:** msb_known/lsb_known/window đều reduce về một window-transform → `recover_hnp`.
  `recover_msb` (M6) delegate với `recenter=False` để **byte-identical** (không regress).
- **Linear nonce relation tách riêng, nhãn "algebraic (not lattice)"** — closed-form 2 chữ ký.
- **Luôn verify `dG == Q`** trước khi trả d (không tin giá trị do caller/lattice khẳng định).
- **Corpus D8 ctf-style**: instance challenge công khai (không chứa d/nonce); schema mở rộng `^D[1-8]$`.
- **PuTTY P-521 vẫn `partially_reproduced`** dù nay khôi phục khóa thật — chữ ký synthetic, không phải
  binary; chỉ nâng chất lượng bằng chứng (trung thực, không đổi trạng thái).

**Consequences:** LLL-only giới hạn về lý thuyết (case cực khó mà chỉ BKZ giải được sẽ không khôi phục),
nhưng mọi case trong phạm vi đồ án khôi phục được và ổn định (không crash). Chữ ký synthetic nên không
ngoại suy sang cài đặt thật; D8 là bài tập/chứng minh lớp lỗi, không phải CVE.
