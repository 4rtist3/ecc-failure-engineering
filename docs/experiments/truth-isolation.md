# Cách ly ground truth (L03)

**Cơ chế hiện tại (M1):**
- Ground truth nằm ở `runtime/truth/<run_id>/`, thư mục anh em của `runs/`; chỉ adapter ghi, chỉ evaluator đọc.
- Solver chạy như tiến trình con với `cwd = runs/<run_id>/`, env chỉ gồm `PATH`, `PYTHONPATH`, `PYTHONHASHSEED`; mọi biến khác (kể cả biến chứa đường dẫn truth) bị bỏ.
- Test: `test_truth_not_in_public`, `test_solver_env_scrubbed` (lab/tests/test_runner.py).

**Giới hạn:** Đây chưa phải sandbox hệ điều hành. Solver cố ý gian lận vẫn đọc được file nếu biết đường dẫn tuyệt đối của `runtime/truth`. Vì vậy:
1. Evaluator luôn xác minh candidate bằng toán (ví dụ `d·G = Q`), không tin báo cáo của solver.
2. Solver trong repo chỉ nhận `--input` là thư mục public; review code solver kiểm không có tham chiếu `runtime/truth`.
3. Lớp cách ly mạnh hơn (chạy solver trong container chỉ mount thư mục public, user khác quyền) **chưa được làm** — nó vẫn là hạng mục mở, nên EV03 "bị chặn bởi quyền/mount" chưa được đáp ứng đầy đủ. Phần bù hiện có là **bộ dò tĩnh** `lab/tests/truth_isolation.py`: nó duyệt mọi module thuộc gói `solver/` và mọi `solve_*.py` dưới `lab/baselines`, kiểm rằng không module nào import hay gọi tới định danh ground truth; test `lab/tests/test_solver_truth_isolation.py` chạy bộ dò ấy và đối chứng âm `lab/tests/fakes/solver_cheat_truth.py` (một solver gian lận chỉ sửa tệp truth — nó **phải** làm bộ dò báo động, nếu không thì bộ dò vô dụng).

## Cập nhật sau review M1 (2026-12-02)

Review phát hiện evaluator đọc Q từ `observations.jsonl` (solver ghi được) và fingerprint ở đường dẫn đoán được, nên một solver gian lận có thể được chấm `recovered`. Đã sửa:

- Target ghi `public_key.json` vào truth_dir; evaluator lấy Q và curve từ đó, không từ thư mục public.
- Runner băm các file truth ngay sau `prepare()` và các input public ngay trước khi chạy solver, giữ digest trong bộ nhớ; nếu solver sửa/xóa input public hoặc sửa/thêm file truth → run `failed`, outcome `inconclusive`, `detail.reason = "inputs modified by solver"`.
- truth_dir chmod 0700, file 0600.
- Metrics do solver báo chỉ giữ các khóa trong allowlist (`group_ops, steps, lattice_dim, bkz_block_size, candidates`), số hữu hạn, đặt dưới `metrics.solver`; không ghi đè số đo của runner/adapter.

Giới hạn còn lại: solver cùng user vẫn **đọc** được truth nếu biết đường dẫn (phát hiện được khi ghi, không chặn được khi đọc). Cách ly bằng container/user riêng **chưa làm**; từ đợt rà soát thứ mười bốn có thêm bộ dò tĩnh `lab/tests/truth_isolation.py` (kèm test và đối chứng âm nêu ở mục 3 phía trên) — nó chặn đường *import/gọi* tới ground truth trong mã solver, không chặn được đường đọc file.

## Cập nhật 17/12/2026 — phạm vi từng track

Cơ chế subprocess + scrub env + digest trong `lab/common/runner.py` áp dụng cho các track chạy qua runner
(A, D). Các experiment Track E/F/G (`lab/track_e`, `lab/track_f`, `lab/track_g`) gọi solver/translator **in-process**
trong tiến trình lab, nên không có ranh giới tiến trình giữa solver và ground truth; đổi lại ground truth không
được ghi vào artifact công khai và evaluator luôn kiểm tra bằng toán (`d·G = Q` hoặc `d` khớp khóa P-521 thật,
kèm verify holdout). Đây là giới hạn đã biết (L4 trong `docs/report/independent-review.md`), không phải sandbox;
container/user riêng cho từng solver vẫn để mở.
