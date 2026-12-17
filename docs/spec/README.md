# docs/spec — tài liệu đề bài gốc (docx)

Nguồn yêu cầu chính thức của đồ án. Các file này là **đầu vào**, không sửa nội dung; mọi thay đổi
phạm vi cần ghi lại trong `docs/requirements/requirements-map.md` và ADR liên quan.

| File | Vai trò | Ghi chú |
|---|---|---|
| `Proposal_Master_Topic14_ECC_Format_v2.docx` | Đề xuất cao học (Master's Proposal): 5 vùng tin cậy, 6 CVE, Tracks D/E/F/G, phương pháp thống kê, deliverables, roadmap 7 tuần, kiến trúc 7.1–7.11 | Bản chuẩn để đối chiếu phạm vi cao học |
| `Topic_14_ECC_Cryptanalysis_Work_Factor_Invalid_Curve_CVE_Revised.docx` | Bản mô tả đề tài revised: W_eff, Tracks A–G, schema corpus D1–D7, metrics, checklist 17 mục, kế hoạch 12 tuần | Bổ sung/khác biệt: 7 CVE (thêm CVE-2019-9155), yêu cầu plots + CPU cycles + responsible-use note |

## Quy tắc ưu tiên khi hai bản khác nhau

1. **Phạm vi cao học (6 CVE, 4 track D/E/F/G, báo cáo 40–60 trang)**: theo `Proposal_Master_Topic14_ECC_Format_v2.docx`.
2. **Schema corpus, metrics, checklist nghiệm thu**: theo bản `Revised` (chi tiết hơn, có minimum fields).
3. Mọi khác biệt (ví dụ 6 vs 7 CVE, D2 = benchmark vs golden vectors) phải được ghi trong
   `requirements-map.md` kèm lý do chọn, không để hai tài liệu mâu thuẫn ngầm.

Bản sao không hậu tố `_Format_v2` (sha256 `9271fd37…`, trùng byte với `Format_v2`) đã bị xóa khỏi repo.

## Kiểm tra toàn vẹn

```bash
md5sum docs/spec/*.docx
# a1b3dd5dd9e06f2cb079ab650c2772b6  Proposal_Master_Topic14_ECC_Format_v2.docx
# d053ad698cd9158f743bb4e80508718b  Topic_14_ECC_Cryptanalysis_Work_Factor_Invalid_Curve_CVE_Revised.docx
```

## Ánh xạ đề bài → repo (cập nhật 2026-12-07)

| Yêu cầu trong docx | Nơi hiện thực | Nghiệm thu |
|---|---|---|
| 7.2 Corpus D1–D7 + quy tắc run (run_id, track, profile, source_type, seed, hash) | `data/public-corpus/D1–D8`, `lab/corpus/*`, `lab/run_track.py` | `lab/tests/test_corpus_d1_d6.py`, `test_run_track.py` |
| 7.4 DApp: ví, faucet, số dư, quote, approve, ký, gửi; Router/Pool swap + thanh khoản | `apps/dapp/src`, `contracts/src` | vitest + typecheck + build (số test hiện tại: xem CI); `contracts/test` |
| 7.4 Ba profile, không có nút bật lỗi cho người dùng | `deploy/profiles/*.yaml` (sáu profile), `lab/common/faults.py` | `test_faults.py`, `test_ops_config.py::test_dapp_has_no_fault_toggle` |
| 7.5 Bảng kết quả lab: chọn run, xem D–G trước/sau vá | tab “Kết quả lab (chỉ đọc)” (`apps/dapp/src/lab`), `lab/reporting/dashboard.py` | `LabResults.test.tsx`, `test_dashboard.py` |
| 7.6 Giao tiếp HTTPS, mạng edge/front/app/rpc/lab, chỉ edge publish | `deploy/compose/*.yml`, `deploy/nginx/edge.conf`, `lab/reporting/topology.py` | `test_ops_config.py` (zone, publish, secret ro), `test_topology_figure.py` |
| 7.7 Ontology thực thể/quan hệ/ràng buộc | `ontology/system.yaml` | `test_ontology.py` |
| 7.8 controlId ghi vào run manifest khi tắt control | `lab/run_track.py` (`fault_params.controls.disabled`) | `test_run_track.py` |
| 7.9–7.10 Demo 15–20 phút + bằng chứng theo track | `docs/demo/demo-15-20.md`, `lab/cycle.py` | cycle D, E, F, G: `fixed_verified` (chạy thật) |
| 7.11 `make lab-up / seed-demo / smoke / run-track / report / reset-demo` | `Makefile` | `test_ops_config.py::test_makefile_exposes_7_11_contract` |
| Revised: plots, W_eff, CPU cycles, responsible-use, checklist | `lab/reporting/charts.py`, `lab/work_factor.py`, `docs/report/figures/`, `docs/report/responsible-use.md` | `test_charts.py`, `test_work_factor.py` |

D6: đã bổ sung 100.000 vết đo thật (probe C, `cpu_cycles` = số đo CNTVCT/RDTSC trên host đo). Khoảng cách còn lại:
D2 (`ecdlp-benchmarks.json`) có `cpu_cycles` và `memory_bytes` đang là `null` ở cả 121 dòng — `perf_event_open` bị
`EPERM` trong container đo, ghi rõ lý do, không điền 0. CVE-2019-9155 (bản Revised) đã có dossier
(`D7/CVE-2019-9155.json`, trạng thái `literature_only`).
