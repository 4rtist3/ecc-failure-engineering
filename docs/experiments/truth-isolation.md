# Cách ly ground truth (L03)

**Cơ chế hiện tại (M1):**
- Ground truth nằm ở `runtime/truth/<run_id>/`, thư mục anh em của `runs/`; chỉ adapter ghi, chỉ evaluator đọc.
- Solver chạy như tiến trình con với `cwd = runs/<run_id>/`, env chỉ gồm `PATH`, `PYTHONPATH`, `PYTHONHASHSEED`; mọi biến khác (kể cả biến chứa đường dẫn truth) bị bỏ.
- Test: `test_truth_not_in_public`, `test_solver_env_scrubbed` (lab/tests/test_runner.py).

**Giới hạn:** Đây chưa phải sandbox hệ điều hành. Solver cố ý gian lận vẫn đọc được file nếu biết đường dẫn tuyệt đối của `runtime/truth`. Vì vậy:
1. Evaluator luôn xác minh candidate bằng toán (ví dụ `d·G = Q`), không tin báo cáo của solver.
2. Solver trong repo chỉ nhận `--input` là thư mục public; review code solver kiểm không có tham chiếu `runtime/truth`.
3. Lớp cách ly mạnh hơn (chạy solver trong container chỉ mount thư mục public, user khác quyền) để cho M9/V03 — đáp ứng đầy đủ EV03 "bị chặn bởi quyền/mount".
