# Artifact thô của lần đối chiếu `bdd-predicate` (đợt 15, ngày 2026-12-21)

Hai tệp ở đây là đầu ra thô của `scripts/tests/external_crosscheck_bdd.py`, đã che khoá riêng
(`redact()` trên đuôi stdout/stderr; ứng viên của lab chỉ ghi fingerprint). Tệp log diễn giải là
`docs/report/verification/external-crosscheck-bdd-2026-12-21.txt`.

| tệp | solver | ca | sha256 |
|---|---|---|---|
| `bkz-enum/result.json` | bkz-enum | 40 | `ab9af4c0246ab034fb434c4bc11a68913a83cae6024c0d7ae2f4718ff9d16bcc` |
| `enum_pred/result.json` | enum_pred | 40 | `c8e9e4ef7c639fa39b25c18874d69df1d8bcb95b52b0c636d9fbde7cbbb5a261` |

Driver: `scripts/tests/external_crosscheck_bdd.py` sha256 `3d4921cdbae7a7ffcea6fa5b143344f16622935af53519b3ee4dddfa63d22c3e`;
runner: `scripts/tests/bdd_predicate_runner.py` sha256 `6b165af0af19d776acb79e0c04017eb94f81003ca9a2509157ad333af054c8b4`.

Hai tệp trên là bản chép NGUYÊN BYTE của đầu ra `scripts/tests/external_crosscheck_bdd.py`: việc che
khoá diễn ra ngay trong driver khi ghi (`redact()` trên đuôi stdout/stderr), không có bước hậu kỳ nào,
nên sha256 ở trên cũng là sha256 của tệp mà lần chạy đã ghi.

Tệp vào mà công cụ ngoài đọc (`rows[].input`, dưới `/tmp`) không commit: chúng tái sinh được từ cặp
(cấu hình, seed) bằng chính driver. Bản clone của công cụ ngoài cũng nằm ngoài repo và không bị sửa
tệp nào.
