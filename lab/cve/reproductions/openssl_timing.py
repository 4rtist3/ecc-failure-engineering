"""CVE-2024-13176 — OpenSSL ECDSA timing side-channel (~300 ns). Maps to Track F.

What was measured: a committed detection-level record (`D6/openssl-cve-2024-13176-timing.json`)
timed real OpenSSL 3.0.15 (vulnerable) and 3.0.16 (patched) P-521 signing on an aarch64 host with
the ARM generic timer `cntvct_el0` (40 ns/tick). That host is NOT suitable for the ~300 ns CVE
timing (needs Linux x86_64, core pinning, turbo off), and the record found no detectable
difference (`detectable=false`); no key extraction was attempted. The honest dossier status is
therefore `blocked` (a real attempt that could not reproduce the vulnerability), never
`reproduced`/`partially_reproduced`.

If the committed D6 record is absent, this module reports `literature_only` with a reason that
describes the live host; it never claims a measurement it does not have.
"""

import json
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[3]
_RECORD = _REPO_ROOT / "data" / "public-corpus" / "D6" / "openssl-cve-2024-13176-timing.json"
_COMPONENT = "OpenSSL (ECDSA inversion timing)"


def interpret(observed: dict) -> bool:
    """Reproduced iff the measurement shows a detectable timing difference AND a recovered key.

    A detection-level difference alone is not CVE-2024-13176 (no key was extracted), and the
    committed record has neither — so this stays False and the dossier stays `blocked`.
    """
    return bool(observed.get("detectable")) and bool(observed.get("key_recovered"))


def _load_record(path: Path) -> dict | None:
    try:
        doc = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    rec = doc.get("record") or {}
    if rec.get("cve") != "CVE-2024-13176" or rec.get("level") != "detection":
        return None
    return doc


def _record_ref(path: Path) -> str | None:
    """Cách viết repo-relative của record đã đọc; None khi nó nằm ngoài repo này."""
    try:
        return path.resolve().relative_to(_REPO_ROOT).as_posix()
    except ValueError:
        return None


def _build_label(build: dict) -> str:
    """The record's own version string already names the library; add the name only when it does not.

    Prefixing unconditionally printed `real OpenSSL OpenSSL 3.0.15 3 Sep 2024`, which reads as two
    libraries and is quoted verbatim in the report's D7 table.
    """
    name = str(build.get("openssl", "?"))
    return name if name.lower().startswith("openssl") else f"OpenSSL {name}"


def _ns(value: object) -> str:
    """The record's own unit, with the report's plain-space thousands grouping.

    The reason is quoted verbatim in the report's D7 table, so its wording is a committed artifact.
    Printing milliseconds with a decimal separator put two conventions in one English sentence —
    `5,158 ms` is 5.158 ms under the report's Vietnamese convention and 5 158 ms under any other —
    so the medians print in the unit the record stores: no separator to misread, and exactly the
    digits the record carries.
    """
    try:
        return f"{round(float(value)):,}".replace(",", " ")
    except (TypeError, ValueError, OverflowError):
        return "?"


def _from_record(doc: dict, path: Path) -> dict:
    """Tóm tắt record phát hiện đã commit; cả hai con trỏ bằng chứng đến từ cùng một đường đã resolve."""
    rec = doc["record"]
    builds = rec.get("builds", {})
    diff = rec.get("difference", {})
    vuln, patched = builds.get("vuln", {}), builds.get("patched", {})
    suitable = bool(rec.get("host_suitable_for_cve_timing", False))
    # `detectable=false` on its own reads as "the gap is smaller than the counter's resolution", and the
    # record says the opposite: the gap is LARGER than one tick, the p10/p90 ranges simply overlap. Both
    # facts are read from the record (never typed), and the clause stays short enough that the whole
    # sentence fits the 400-character cap of `run_h._evidence_for` — a longer reason would leave the
    # dossier's `evidence.notes` cut with an ellipsis while `attempt.reason` kept the full text.
    exceeds = bool(diff.get("exceeds_tick"))
    tick_ns = vuln.get("tick_resolution_ns")
    if tick_ns is None:  # a tick of 0 is not "missing", so this is an explicit None check, not `or`
        tick_ns = patched.get("tick_resolution_ns")
    gap = ""
    if tick_ns is not None and diff.get("median_diff_ns") is not None:
        gap = f" ({_ns(diff['median_diff_ns'])} ns {'>' if exceeds else '<='} {_ns(tick_ns)} ns/tick)"
    resolution = (f"exceeds_tick={str(exceeds).lower()}{gap}, "
                  f"p10_p90_disjoint={str(bool(diff.get('p10_p90_disjoint'))).lower()}")
    reason = (
        f"real {_build_label(vuln)} vs {_build_label(patched)} timed at detection level "
        f"(counter {rec.get('counter_source', '?')}, {vuln.get('n', '?')} signatures/build): "
        f"median {_ns(vuln.get('median_ns'))} ns vs {_ns(patched.get('median_ns'))} ns, "
        f"detectable={str(bool(diff.get('detectable'))).lower()}; {resolution}; "
        f"host_suitable_for_cve_timing={str(suitable).lower()} "
        "(needs Linux x86_64, core pinning, turbo off); key extraction not attempted — blocked from reproduction."
    )
    # `attempt(record_path=...)` chỉ được phát con trỏ tới record nó thật sự đọc, nên cả `measurement.record`
    # lẫn `evidence_path` lấy cùng một `ref` suy ra từ `path` — hai giá trị này không thể lệch nhau.
    ref = _record_ref(path)
    measurement = {
        "level": rec.get("level"),
        "record": ref,
        "not_rdtsc": rec.get("not_rdtsc"),
        "counter_source": rec.get("counter_source"),
        "iters": vuln.get("n"),
        "vuln_median_ns": vuln.get("median_ns"),
        "patched_median_ns": patched.get("median_ns"),
        "median_diff_ns": diff.get("median_diff_ns"),
        "relative_diff": diff.get("relative_diff"),
        "detectable": diff.get("detectable"),
        "key_extraction_attempted": rec.get("key_extraction_attempted"),
        "key_recovered": rec.get("key_recovered"),
    }
    out = {
        "tier": "real_build",
        "component": _COMPONENT,
        "ok": interpret(measurement),
        "host_suitable_for_cve_timing": suitable,
        "measurement": measurement,
    }
    if ref is None:
        # Một record nằm ngoài repo này không thể được trích dẫn như bằng chứng đã commit: bỏ hẳn con trỏ
        # thay vì điền một đường dẫn không tồn tại trong cây.
        measurement.pop("record")
    else:
        out["evidence_path"] = ref
    out["reason"] = reason
    return out


def _without_record() -> dict:
    """Không có record D6 đã commit: báo `literature_only` với lý do mô tả host, không bịa phép đo."""
    from lab.track_f.environment import describe_timing_host

    host = describe_timing_host()
    suitable = bool(host.get("host_suitable_for_cve_timing", False))
    if suitable:
        reason = ("no committed D6 OpenSSL record: this host is Linux x86_64 but no measurement was run here "
                  "(needs core pinning and turbo off to time ~300 ns; ADR 0010).")
    else:
        reason = (f"no committed D6 OpenSSL record; host {host['host']['machine']} not suitable for ~300 ns "
                  "ECDSA timing (ADR 0010): needs Linux x86_64, core pinning, turbo off.")
    return {
        "tier": "literature_only",
        "component": _COMPONENT,
        "ok": False,   # no observation at all here — nothing to interpret
        "host_suitable_for_cve_timing": suitable,
        "reason": reason,
    }


def attempt(record_path: Path | None = None) -> dict:
    """Summarise the committed detection-level measurement (or literature_only if it is absent)."""
    path = Path(record_path) if record_path is not None else _RECORD
    tier = "literature_only"  # nhánh đang chạy; chỉ thành real_build khi đã đọc được record
    try:
        doc = _load_record(path)
        if doc is None:
            return _without_record()
        tier = "real_build"
        return _from_record(doc, path)
    except Exception as e:  # noqa: BLE001 — như năm module anh em: lỗi thành attempt blocked, không abort cả run
        return {"tier": tier, "component": _COMPONENT, "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    print(json.dumps(attempt(), indent=2))
