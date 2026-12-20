"""Surface what failed in a CI job without opening the log (public repository: the raw logs need admin rights).

    make test 2>&1 | tee /tmp/make-test.log          (step fails via pipefail)
    python3 -m lab.ops.ci_failures /tmp/make-test.log   (if: failure())

Prints `::error::` workflow commands for the failures it recognises — annotations are readable through the
Checks API — and writes them plus the tail of the log to the job summary ($GITHUB_STEP_SUMMARY). Exit code is
always 0: this module reports, it never decides.
"""

from __future__ import annotations

import os
import re
import sys

MAX_ANNOTATIONS = 8
MAX_SUMMARY_LINES = 80
TAIL_LINES = 150

# short test summary info (-q giữ các dòng FAILED/ERROR). Node id là các chuỗi không khoảng trắng cộng với
# nhóm tham số trong ngoặc vuông, nhóm này có thể chứa khoảng trắng và dấu gạch (`test_y[16 20]`); một `[`
# không khớp được nhánh ngoặc vuông thì id dừng ở đó, nên hai nhánh không thể thử cùng một cách (không quay lui).
PYTEST = re.compile(r"^(FAILED|ERROR) ((?:[^\s\[]|\[[^\]]*\])+)(?: - (.*))?$")
PYTEST_BLOCK = re.compile(r"^_+ (.+?) _+$")  # FAILURES section: "_______ test_name[param] _______", "_ ERROR collecting f.py _"
PYTEST_E = re.compile(r"^E\s+(.*)$")  # the lines pytest marks as the error itself
MAKE = re.compile(r"^make(?:\[\d+\])?: \*\*\* \[.*\] Error \d+")
VITEST = re.compile(r"^\s*FAIL\s+(.*)$")  # vitest summary: " FAIL  src/x.test.ts > describe > test"
MARKER = re.compile(r"^\s*[×✗]\s+(.*)$")  # vitest per-test list, uv/cargo: " × error: Failed to build ..."
INFRA = (  # lines that never appear in a green run, whatever the test frameworks said
    "Error response from daemon", "Permission denied", "Cannot open", "No such file", "No space left",
    "command not found", "error while ", "is unhealthy", "dependency failed to start",
    "ERR_PNPM_", "ELIFECYCLE", "gyp ERR!",
)
SOFT = (  # the details of a failure; only searched when no framework failure line was recognised
    "Traceback (most recent call last)", "ModuleNotFoundError", "ImportError",
    "AssertionError", "TypeError", "ReferenceError", "Interrupted:",
    "ERR_PNPM_", "ELIFECYCLE", "gyp ERR!", "error: ", "Error:",
)


def _escape(value: str) -> str:
    """Workflow-command escaping (::key=value::)."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _title(value: str) -> str:
    """Annotation titles are workflow-command properties: no `::` (ends the command) and no `,` (separates properties)."""
    return _escape(value.replace("::", ":").replace(",", ";")[:200])


_MD = re.compile(r"([\\`*\[\]()<>|!#])")


def _md(value: str) -> str:
    """Escape ký tự dựng cấu trúc Markdown/HTML: dòng tóm tắt ghi vào job summary công khai."""
    return _MD.sub(r"\\\1", value)


def pytest_details(lines: list[str]) -> list[tuple[str, str]]:
    """(test name, error lines) per failure block of pytest's FAILURES/ERRORS section. With `-q` in an 80-column
    log the short summary truncates the reason ("A..."), so the `E` lines are the readable reason."""
    out: list[tuple[str, str]] = []
    name: str | None = None
    errs: list[str] = []

    def flush() -> None:
        nonlocal name, errs
        if name is not None:  # khối không có dòng E vẫn được giữ, để parse còn báo nó
            out.append((name, " | ".join(errs)[:900]))
        name, errs = None, []

    for ln in lines:
        m = PYTEST_BLOCK.match(ln)
        if m:
            flush()
            name = m.group(1)
        elif name is not None:
            e = PYTEST_E.match(ln)
            if e:
                errs.append(e.group(1).strip())
            elif ln.startswith("=") and "short test summary" in ln:
                flush()
    flush()
    return out


def _same_test(block_name: str, summary_name: str) -> bool:
    """pytest names a failure block "TestX.test_y[param]" and the summary line "...py::TestX::test_y[param]";
    a collection error is "ERROR collecting path" vs the file path."""
    a, b = block_name.replace("::", "."), summary_name.replace("::", ".")
    return a == b or a.endswith("." + b) or a.endswith(" " + b)


def parse(lines: list[str]) -> list[tuple[str, str]]:
    """(title, message) per recognised failure, first seen first, in the order pytest -> make/vitest -> raw lines."""
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    details = pytest_details(lines)

    def add(title: str, message: str) -> None:
        key = (title, message)
        if key not in seen:
            seen.add(key)
            out.append((title, message))

    used: set[int] = set()
    for ln in lines:
        m = PYTEST.match(ln)
        if m:
            test_id, reason = m.group(2), (m.group(3) or "").strip()
            name = test_id.split("::", 1)[1] if "::" in test_id else test_id  # "TestX::test_y[param]" or "file.py"
            hit = next((i for i, (n, _) in enumerate(details) if i not in used and _same_test(n, name)), None)
            if hit is not None:
                used.add(hit)
            add(name, (details[hit][1] if hit is not None else "") or reason or f"{m.group(1)} (no reason line in the log)")
    for i, (n, d) in enumerate(details):  # a failure block without a summary line (interrupted run)
        if i not in used:
            add(n, d or "(no E line in the log)")
    for ln in lines:
        if MAKE.match(ln):
            add("make", ln.strip())
        m = VITEST.match(ln)
        if m:
            add("vitest", m.group(1).strip())
        m = MARKER.match(ln)
        if m:
            add("failed", m.group(1).strip())
    soft = not out  # nothing recognised: the raw detail lines are all we have
    for ln in lines:
        if any(h in ln for h in INFRA) or (soft and any(h in ln for h in SOFT)):
            add("log", ln.strip()[:300])
    return out


def report(lines: list[str], summary_path: str | None) -> list[str]:
    """Print the workflow commands, append to the job summary, return what was printed."""
    fails = parse(lines)
    printed = []
    if fails:
        headline = f"{len(fails)} recognised failure(s): " + "; ".join(f"{t}: {m[:100]}" for t, m in fails[:4])
        printed.append(f"::error title={_title(headline)}::see the other annotations and the job summary")
        for title, message in fails[:MAX_ANNOTATIONS]:
            printed.append(f"::error title={_title(title)}::{_escape(message[:900])}")
    else:
        printed.append("::error title=step failed, no recognised failure line::see the job summary (log tail)")
    for line in printed:
        print(line)
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write(f"## Failures ({len(fails)} recognised)\n\n")
            for title, message in fails[:MAX_SUMMARY_LINES]:
                f.write(f"- **{_md(title)}** — {_md(message)}\n")
            if len(fails) > MAX_SUMMARY_LINES:
                f.write(f"- … {len(fails) - MAX_SUMMARY_LINES} more\n")
            tail = "\n".join(lines[-TAIL_LINES:])
            # hàng rào dài hơn mọi chuỗi backtick trong chính đuôi log, nên log không đóng hàng rào sớm
            fence = "`" * max(3, max((len(m.group(0)) for m in re.finditer(r"`+", tail)), default=0) + 1)
            f.write(f"\n<details><summary>log tail</summary>\n\n{fence}\n{tail}\n{fence}\n\n</details>\n")
    return printed


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: python -m lab.ops.ci_failures <log>", file=sys.stderr)
        return 0
    try:
        with open(argv[0], encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError as e:  # the log was never written: an earlier step failed before `tee` ran
        print(f"::notice title=log not available::{_escape(str(e))} — an earlier step failed before this log was written")
        return 0
    report(lines, os.environ.get("GITHUB_STEP_SUMMARY"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
