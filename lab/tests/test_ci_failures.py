"""CI failures must be visible without log access (public repository: the raw logs need admin rights):
lab.ops.ci_failures turns the job log into annotations + a job summary. It only reports."""

import lab.ops.ci_failures as cf

LOG = [
    'docker run --rm --init --user 1001:1001 -v "/x":/w -w /w ecclab/lab pytest -q lab/tests',
    "....F..                                                                    [100%]",
    "____________________________ test_a __________________________________________",
    "    def test_a():",
    ">       assert 1 == 2",
    "E       AssertionError: assert 1 == 2",
    "___________________________ test_b[1] _________________________________________",
    ">       return 1 / 0",
    "E       ZeroDivisionError: division by zero",
    "_ ERROR collecting lab/tests/test_y.py _",
    "E   ImportError: boom",
    "=========================== short test summary info ============================",
    "FAILED lab/tests/test_x.py::test_a - A...",
    "FAILED lab/tests/test_x.py::test_b[1]",
    "ERROR lab/tests/test_y.py",
    "1 failed, 1 error",
    "make: *** [Makefile:64: test] Error 2",
    "Error response from daemon: no such image",
    "last line",
]


def test_pytest_make_and_daemon_lines_become_annotations(tmp_path, capsys):
    summary = tmp_path / "summary.md"
    out = cf.report(LOG, str(summary))
    errors = [l for l in out if l.startswith("::error")]
    # headline + one per recognised failure: pytest first, then make, then raw lines
    assert len(errors) == 1 + 5
    assert "::error title=5 recognised failure(s): " in errors[0]
    # `-q` truncates the summary reason to the 80-column log ("A..."): the E lines of the FAILURES section are used
    assert "::error title=test_a::AssertionError: assert 1 == 2" in errors
    assert "::error title=test_b[1]::ZeroDivisionError: division by zero" in errors
    assert sum("test_b" in l for l in errors[1:]) == 1  # the failure block and the summary line are ONE failure
    assert "::error title=lab/tests/test_y.py::ImportError: boom" in errors  # collection error: file id, then reason
    assert any(l.startswith("::error title=make::make: *** [Makefile:64: test] Error 2") for l in errors)
    assert any(l.startswith("::error title=log::Error response from daemon") for l in errors)
    text = summary.read_text()
    assert "## Failures (5 recognised)" in text and "- **test_a** — AssertionError: assert 1 == 2" in text
    assert "last line" in text and "<details>" in text  # the tail goes to the summary


def test_same_test_matches_block_and_summary_names():
    assert cf._same_test("TestX.test_y[param]", "TestX::test_y[param]") and cf._same_test("test_b[1]", "test_b[1]")
    assert cf._same_test("ERROR collecting lab/tests/test_y.py", "lab/tests/test_y.py")
    assert not cf._same_test("test_a", "test_b") and not cf._same_test("test_a[1]", "test_a[2]")


def test_pytest_details_come_from_the_failure_blocks():
    assert cf.pytest_details(["____ TestX.test_y ____", "    code", "E   assert 1 == 2", "E   +  where 1 = x"]) == [
        ("TestX.test_y", "assert 1 == 2 | +  where 1 = x")]
    assert cf.pytest_details(["no blocks", "E   stray"]) == []


def test_vitest_failures_and_dedup():
    fails = cf.parse([
        " FAIL  apps/dapp/src/wagmi.test.ts > LabResults > lists every run",
        "AssertionError: expected [ 1 ] to have a length of 2",
        " FAIL  apps/dapp/src/wagmi.test.ts > LabResults > lists every run",
        "AssertionError: expected [ 1 ] to have a length of 2",
    ])
    assert fails == [("vitest", "apps/dapp/src/wagmi.test.ts > LabResults > lists every run")]  # once; no detail noise


def test_detail_lines_only_when_nothing_was_recognised():
    assert cf.parse(["Traceback (most recent call last)", "AssertionError: boom"]) == [
        ("log", "Traceback (most recent call last)"), ("log", "AssertionError: boom")]
    assert cf.parse(["make: *** [Makefile:1: x] Error 1", "AssertionError: boom", "Cannot open: x"]) == [
        ("make", "make: *** [Makefile:1: x] Error 1"), ("log", "Cannot open: x")]  # infra lines always count


def test_nothing_recognised_still_reports_and_writes_no_summary(capsys):
    out = cf.report(["some output", ""], None)
    assert out == ["::error title=step failed, no recognised failure line::see the job summary (log tail)"]


def test_escaping_of_percent_and_commas():
    assert cf._escape("100% sure\nnext") == "100%25 sure%0Anext"
    assert cf._title("a::b, c") == "a:b; c"


def test_main_reads_the_log_and_never_fails(tmp_path, monkeypatch, capsys):
    log = tmp_path / "make-test.log"
    log.write_text("\n".join(LOG) + "\n")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert cf.main([str(log)]) == 0
    assert "::error title=test_a::" in capsys.readouterr().out
    assert cf.main([]) == 0 and "usage:" in capsys.readouterr().err
    # a missing log (an earlier step failed before tee ran) is a notice, never a second failure
    assert cf.main([str(tmp_path / "never-written.log")]) == 0
    out = capsys.readouterr().out
    assert out.startswith("::notice title=log not available::") and "::error" not in out


def test_toolchain_failure_lines_are_recognised():
    # uv (its "×" is not vitest's FAIL) and pnpm
    assert cf.parse(["Resolved 90 packages", "  × error: Failed to build `fpylll==0.6.4`", "  ╰─▶ [error] ... "]) == [
        ("failed", "error: Failed to build `fpylll==0.6.4`")]
    assert cf.parse(["Progress: resolved 621, done", ' ERR_PNPM_OUTDATED_LOCKFILE  Cannot install with "frozen-lockfile"']) == [
        ("log", 'ERR_PNPM_OUTDATED_LOCKFILE  Cannot install with "frozen-lockfile"')]
    assert cf.parse(["Progress: resolved 621, downloaded 614, done", "Done in 11s"]) == []  # a green log adds nothing
    assert cf.parse(["Progress: resolved 621, downloaded 614, done", "Done in 11s"]) == []  # a green log adds nothing
