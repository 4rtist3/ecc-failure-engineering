# Responsible-use note

**Phạm vi.** Mọi mã tấn công trong repo chỉ nhắm vào **chain lab cục bộ** (anvil, chainId 31337),
token không có giá trị (`LBA`, `LBB`), khóa public dev của anvil và các target do repo tự dựng.
Không có target ngoài lab, không có tài sản thật, không thu thập dữ liệu người dùng.

**Ranh giới an toàn.**
- Lỗi chỉ bật qua `deploy/profiles/<profile>.yaml` do operator chọn lúc dựng môi trường. DApp không có
  nút đổi profile (test `test_dapp_has_no_fault_toggle`).
- Ground truth (khóa, nonce) nằm ở `runtime/truth/` (0700), chỉ evaluator đọc; solver nhận input đã lọc. Ranh giới
  này là **tiến trình con + scrub môi trường + digest**, và nó chỉ áp dụng cho các track chạy qua runner (A, D);
  thí nghiệm Track E, F, G gọi solver trong cùng tiến trình lab nên không có ranh giới tiến trình — xem
  `docs/experiments/truth-isolation.md` và mục 7.3 của báo cáo. Đây là giới hạn đã biết, không phải sandbox.
- Corpus ghi rõ nhãn `historical` / `synthetic` / `ctf-style`; D6 timing hiện là synthetic.
- CVE historical chỉ mô tả qua D7 dossier + adapter; không phát hành exploit cho sản phẩm thật.

**Không tuyên bố quá mức.** Track D chỉ phá tính bí mật của envelope, **không** lấy được khóa ví.
Track F có hai mức nghiệm thu: phát hiện leakage và khôi phục khóa — không gộp. Số công bố
(PuTTY ~60, Minerva, TPM-FAIL) là trích dẫn từ đề bài, không phải kết quả đo của đồ án.

**Nếu phát hiện lỗi thật trong thư viện ngoài phạm vi:** dừng thử nghiệm, không công khai, ghi tối thiểu
thông tin (phiên bản, điều kiện, tác động ước lượng, không kèm secret), báo người hướng dẫn và báo cáo
riêng tư cho nhà bảo trì theo quy trình disclosure của họ (thường 90 ngày) trước khi đưa vào báo cáo.

**Khóa và dữ liệu.** Khóa dùng một lần cho demo, xóa sau khi nghiệm thu; không commit secret, image chứa
secret hay volume. Secret file trên host không phải HSM/KMS.
