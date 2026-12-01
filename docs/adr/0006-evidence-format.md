# ADR 0006 — Định dạng evidence

**Status:** Accepted (2026-12-01)

**Context:** Kết luận nghiên cứu phải truy được tới raw data; solver không được đọc ground truth.

**Decision:**
- Mỗi run: `runs/<run_id>/` gồm `manifest.json, observations.jsonl, metrics.json, evaluation.json, environment.json, stdout.log, stderr.log, report.md` (+ `candidate.json` của solver).
- `manifest.json` theo `packages/schemas/run/run-manifest.schema.json`, liệt kê mọi file khác với SHA-256 và size.
- Ground truth ở `runtime/truth/<run_id>/` (bị .gitignore), chỉ adapter ghi và evaluator đọc.
- `run_id = <track>-<YYYYMMDDTHHMMSSZ>-<6 hex>`; chạy lại luôn tạo run_id mới.
- Status (`created … cancelled`) tách khỏi outcome (`recovered, not_recovered, detected, not_detected, inconclusive`).

**Consequences:** Ký manifest là lớp bổ sung sau này, không thay access control. Report công khai chỉ chứa fingerprint/trạng thái xác minh, không chứa private key.
