# docs/spec — tài liệu đề bài gốc (docx)

Nguồn yêu cầu chính thức của đồ án. Các file này là **đầu vào**, không sửa nội dung; mọi thay đổi
phạm vi cần ghi lại trong `docs/requirements/requirements-map.md` và ADR liên quan.

| File | Vai trò | Ghi chú |
|---|---|---|
| `Proposal_Master_Topic14_ECC_Format_v2.docx` | Đề xuất cao học (Master's Proposal): 5 vùng tin cậy, 6 CVE, Tracks D/E/F/G, phương pháp thống kê, deliverables, roadmap 7 tuần, kiến trúc 7.1–7.11 | Bản chuẩn để đối chiếu phạm vi cao học |
| `Topic_14_ECC_Cryptanalysis_Work_Factor_Invalid_Curve_CVE_Revised.docx` | Bản mô tả đề tài revised: W_eff, Tracks A–G, schema corpus D1–D7, metrics, checklist 12 mục (mục 17 của tài liệu), kế hoạch 12 tuần | Bổ sung/khác biệt: 7 CVE (thêm CVE-2019-9155), yêu cầu plots + CPU cycles + responsible-use note |

## Quy tắc ưu tiên khi hai bản khác nhau

1. **Phạm vi cao học (6 CVE, 4 track D/E/F/G, báo cáo 40–60 trang)**: theo `Proposal_Master_Topic14_ECC_Format_v2.docx`.
2. **Schema corpus, metrics, checklist nghiệm thu**: theo bản `Revised` (chi tiết hơn, có minimum fields).
3. Mọi khác biệt (ví dụ 6 vs 7 CVE, D2 = benchmark vs golden vectors) phải được ghi trong
   `requirements-map.md` kèm lý do chọn, không để hai tài liệu mâu thuẫn ngầm.

Bảng đối chiếu **checklist nghiệm thu 12 mục** của bản Revised (mục 17) với hiện thực và test nằm ở
[`docs/spec/checklist.md`](checklist.md); nó không thay thế `docs/experiments/acceptance.md` (gate Q1–Q6)
hay `docs/requirements/requirements-map.md` (REQ-01…REQ-31).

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

D6: đã có 100.000 vết (probe C đo thật bằng `clock_gettime`/`CNTVCT_EL0`, nhưng workload là
**stand-in tổng hợp** cho phép nhân vô hướng — nhãn `synthetic`, không phải đo CVE; record OpenSSL thật 3.0.15/3.0.16
detection-level nằm riêng trong `D6/openssl-cve-2024-13176-timing.json`, kết quả null). Bản tái sinh 18/12/2026 đo
**xen kẽ theo từng cặp** trong một tiến trình (target đo trước đổi luân phiên theo trial) và gán `timestamp_ns`
**ngay trước** phép đo (đơn điệu kể từ boot, không phải epoch) — xem `docs/experiments/corpus.md` §2.
D2 (`ecdlp-benchmarks.json`, 120 dòng dữ liệu): có thêm solver exhaustive
(`lab/baselines/ecdlp/exhaustive.py`) và ghi rõ phạm vi BSGS/rho trên toy16/20/24; `cpu_cycles`
(`perf_event_open(PERF_COUNT_HW_CPU_CYCLES)`, container đo `--user 0:0 --cap-add PERFMON`), `cpu_seconds`,
`memory_bytes` (peak RSS của **tiến trình solver cô lập**, không phải riêng cấp phát của thuật toán) và
`timer_ticks` (`cntvct_el0`, **không** phải chu kỳ CPU) đã đo thật 18/12/2026; không có `CAP_PERFMON` thì
`cpu_cycles` quay về `null` kèm lý do `EPERM` ghi trong metadata — không điền 0; đường cong chuẩn không benchmark
vì bất khả thi — xem `docs/experiments/corpus.md` §3.
D8: 9 artifact (4 challenge ctf-style + 5 low-entropy/PRNG, trong đó **hai đối chứng âm tính**: PRNG yếu nhưng đầu
ra đủ 256 bit, và nonce RFC 6979) — xem `docs/experiments/corpus.md` §1.
CVE-2019-9155 (bản Revised) đã có dossier (`D7/CVE-2019-9155.json`, trạng thái `partially_reproduced`): bản dựng OpenPGP.js 4.2.0/4.3.0 và oracle residue, chưa khôi phục trọn khoá — xem mục 6.5 của báo cáo.
