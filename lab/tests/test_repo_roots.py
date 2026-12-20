"""Every module that derives the repo root from `__file__` must land on the real repo root.

Regression: `lab/run_track.py` and `lab/cycle.py` used `parents[2]` from directly under `lab/`, which is
the PARENT of the repo. `make cycle` then wrote evidence (and lab private keys) OUTSIDE the project, and
the dashboard, which scans `<repo>/runs`, saw none of it. Checked by parsing the source, so no module has
to be importable (some need fpylll / a compiler).
"""

import ast
import re

import pytest

from lab.common.environment import REPO_ROOT

ROOT_NAMES = {"ROOT", "REPO_ROOT"}
SRC = REPO_ROOT / "lab"
PATTERN = r"Path\(__file__\)\.resolve\(\)\.parents\[(\d+)\]"


def _repo_root_assignments() -> list[tuple[str, str, str]]:
    """(module, line, expression) of every `ROOT = ...` / `REPO_ROOT = ...` under lab/ (tests excluded).

    Both `ROOT = ...` and the annotated `ROOT: Path = ...` count: this guard exists to catch a root that lands
    outside the repo, and a spelling it cannot see is exactly how that bug would come back.
    """
    out = []
    for path in sorted(SRC.rglob("*.py")):
        if "tests" in path.relative_to(SRC).parts:
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
            else:
                continue
            if any(isinstance(t, ast.Name) and t.id in ROOT_NAMES for t in targets):
                out.append((path.relative_to(REPO_ROOT).as_posix(), str(node.lineno), ast.unparse(node.value)))
    return out


def test_the_definitions_this_test_exists_for_are_seen():
    modules = {m for m, _, _ in _repo_root_assignments()}
    assert {"lab/common/environment.py", "lab/run_track.py", "lab/cycle.py"} <= modules


@pytest.mark.parametrize("module,line,expr", _repo_root_assignments(), ids=lambda v: str(v))
def test_repo_root_literal_points_at_the_repo(module, line, expr):
    m = re.search(PATTERN, expr)
    if not m:
        # A re-export (`ROOT = REPO_ROOT`) has no level to count. Anything else that derives the root from
        # `__file__` MUST use the `parents[N]` spelling: returning silently here is how a wrong root slips past
        # the very guard that exists to catch it.
        assert "__file__" not in expr, (
            f"{module}:{line} derives the repo root from __file__ in a form this test cannot check: {expr!r}; "
            f"write it as Path(__file__).resolve().parents[N] so the depth can be verified"
        )
        return
    path = (REPO_ROOT / module).resolve()
    depth = int(m.group(1))
    assert depth < len(path.parents), f"{module}:{line} parents[{depth}] does not exist"
    assert path.parents[depth] == REPO_ROOT, (
        f"{module}:{line} counts {depth} level(s) up and lands on {path.parents[depth]} — that is OUTSIDE the repo "
        f"({REPO_ROOT}); evidence would be written outside the project"
    )


@pytest.mark.parametrize("modname", ["lab.cycle", "lab.run_track"])
def test_operator_entry_points_default_to_the_repo(modname):
    mod = pytest.importorskip(modname, reason=f"{modname} không import được trong môi trường này")
    assert mod.ROOT == REPO_ROOT
    assert (REPO_ROOT / "pyproject.toml").is_file() and (REPO_ROOT / "lab").is_dir()
    for opt in ("runs_root", "truth_root"):
        default = mod.build_parser().get_default(opt)
        assert default is not None and REPO_ROOT in default.resolve().parents, (opt, default)


def test_default_roots_follow_root(tmp_path, monkeypatch):
    """The default runs/truth roots derive from ROOT: move ROOT and they move with it."""
    import lab.cycle

    fake = tmp_path / "repo"
    (fake / "lab").mkdir(parents=True)
    monkeypatch.setattr(lab.cycle, "ROOT", fake)
    assert lab.cycle.build_parser().get_default("runs_root") == fake / "runs"
    assert lab.cycle.build_parser().get_default("truth_root") == fake / "runtime" / "truth"
