# Mô hình tổng quát của đồ án

![Mô hình tổng quát — xương sống chín bước × bốn track tấn công](figures/model-overview.png)

Hình trên là **mô hình tổng quát** của đồ án: nó nối bốn thứ mà các chương của báo cáo nói riêng rẽ — hệ thống
có tài sản gì, mối đe doạ nào nhắm vào tài sản ấy, track tấn công nào khai thác nó, và sau khi hệ thống có lỗi thì
công việc còn lại để khôi phục khoá (`W_eff`) là bao nhiêu. Hình được **sinh từ tệp trong repo**, không gõ tay:
mọi ô, mọi con số đều đọc từ nguồn ở bảng dưới, nên nó không thể lệch khỏi mã và bằng chứng.

## Bốn khối của hình

| Khối | Nội dung | Nguồn (đọc lúc sinh hình) |
|---|---|---|
| A. Ma trận bước × track | Chín bước của xương sống mô hình (System → Asset/Key → Threat → Requirement → Curve/Algorithm → Implementation → Evidence → Mitigation → Re-test) điền cho từng track D/E/F/G | `ontology/system.yaml` → `chain.steps`, `chain.tracks` |
| B. Thẻ đầu mỗi cột | Kịch bản, control bị tắt và nơi thi hành, profile và tham số thật sự đổi so với bản vá, thành phần `W_eff` bị kéo về gần 0, và **số đo trong lab** của track ấy | `lab/work_factor.py::track_table()`, `ontology/system.yaml` → `controls`, `profiles`, `deploy/profiles/*.yaml` (so với `fixed.yaml`) |
| C. `W_eff` | Công thức `W_eff = min(các thành phần)` và thành phần giới hạn của từng track | `lab/work_factor.py::track_table()` |
| D. Bằng chứng + vòng lặp | Số đếm corpus, run đã commit, run cycle và hồ sơ CVE; vòng lặp profile → `make lab-switch` → `make run-track`/`make cycle` → `evidence/run-index.json` → dashboard chỉ đọc → báo cáo | `evidence/run-index.json`, `data/public-corpus/registry.json`, `data/public-corpus/D7/summary.json`, `Makefile`, `lab/reporting/dashboard.py`, `lab/reporting/thesis.py` |

## Đọc hình thế nào

- **Cột dọc** là chín bước của mô hình; đi từ trên xuống là đi từ hệ thống tới lần kiểm thử lại sau khi vá.
- **Cột ngang** là bốn track tấn công. Mỗi cột chỉ khác nhau ở **một** control bị tắt và **một** tham số đổi so với
  `deploy/profiles/fixed.yaml` — đó chính là thông điệp của đề bài: cùng một hệ thống, một tham số đổi, kết quả tấn
  công đổi hẳn.
- **Ô “Re-test”** ở hàng cuối là lời hứa về bằng chứng: cùng tấn công, cùng corpus, cùng probe — sau khi vá thì thất bại.
- **Dòng `W_eff`** nhắc rằng các con số ở khối C là **ước lượng mô hình** trên tham số đại diện, không phải số đo; phần
  “đo trong lab” trong thẻ track mới là thứ đo được, và nó được trích nguyên văn từ `track_table()`.

## Tính trung thực của hình

- Không con số nào trên hình được gõ tay: `lab/tests/test_model_overview.py` dựng lại mô hình từ chính các tệp nguồn và
  so với những gì hình đọc (`test_evidence_counts_are_read_from_the_committed_artifacts`,
  `test_w_eff_components_come_from_the_model_not_from_the_figure`).
- Nhãn viết tay chỉ có hai loại: nghĩa tiếng Việt của chín bước (khoá là tên bước trong `chain.steps`, test khẳng định
  không thừa không thiếu) và sáu mắt của vòng lặp bằng chứng — mỗi mắt mang trích dẫn `(tệp, token)` mà test grep
  (`test_every_hand_written_loop_label_is_cited`).
- Hình không tự nhận số trang, không thêm kết luận nào ngoài dữ liệu, và không thay thế các hình chuyên biệt
  (`architecture-zones`, `system-topology`, `transaction-flow`): nó là bản đồ tổng quát, còn các hình kia là chi tiết.

## Sinh lại

```bash
python -m lab.reporting.model_overview     # ghi docs/report/figures/model-overview.{png,svg}
```

Lệnh dừng với mã khác 0 nếu có chữ tràn ra ngoài ô (`OVERFLOW`), và `lab/tests/test_model_overview.py` khẳng định danh
sách ấy rỗng.
