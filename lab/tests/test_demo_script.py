"""V06 — demo script lists only real commands; slides outline has content."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _commands(md: str) -> list[str]:
    cmds = []
    for line in md.splitlines():
        s = line.strip().lstrip("$ ").strip()
        if s.startswith("make ") or s.startswith("uv run "):
            cmds.append(s)
    return cmds


def test_demo_commands_are_real():
    md = (ROOT / "docs" / "report" / "demo-script.md").read_text()
    cmds = _commands(md)
    assert cmds, "no commands found in demo-script.md"
    makefile = (ROOT / "Makefile").read_text()
    targets = set(re.findall(r"^([a-zA-Z0-9_-]+):", makefile, re.M))
    for c in cmds:
        if c.startswith("make "):
            tgt = c.split()[1]
            assert tgt in targets, f"make target not in Makefile: {tgt}"
        elif "python -m " in c:
            mod = c.split("python -m ", 1)[1].split()[0]
            path = ROOT / (mod.replace(".", "/") + ".py")
            pkg = ROOT / mod.replace(".", "/") / "__init__.py"
            assert path.exists() or pkg.exists(), f"module not found: {mod}"


def test_slides_outline_nonempty_sections():
    md = (ROOT / "docs" / "report" / "slides-outline.md").read_text()
    # at least 8 slide headings
    headings = [l for l in md.splitlines() if re.match(r"^#{1,3}\s", l) or re.match(r"^\d+\.\s", l.strip())]
    assert len(headings) >= 8


PROFILES = ["standard", "fixed", "D_missing_validation", "E_nonce_bias", "F_vulnerable_build", "G_weak_policy"]


def test_demo_script_uses_lab_switch_profiles():
    md = (ROOT / "docs" / "demo" / "demo-15-20.md").read_text()
    assert "make lab-switch" in md
    for p in PROFILES:
        assert p in md, p
        assert (ROOT / "deploy" / "profiles" / f"{p}.yaml").exists()
    assert "JWT" in md and "/auth/token" in md
    assert "vulnerable.yaml" not in md and "--profile vulnerable" not in md
    makefile = (ROOT / "Makefile").read_text()
    targets = set(re.findall(r"^([a-zA-Z0-9_-]+):", makefile, re.M))
    for t in re.findall(r"make ([a-z][a-z0-9-]*)", md):
        assert t in targets, t
    for m in re.findall(r"PROFILE=(\w+)", md):
        assert m in PROFILES, m


def test_readme_make_targets_and_profiles_are_real():
    md = (ROOT / "README.md").read_text()
    targets = set(re.findall(r"^([a-zA-Z0-9_-]+):", (ROOT / "Makefile").read_text(), re.M))
    found = re.findall(r"make ([a-z][a-z0-9-]*)", md)
    assert found
    for t in found:
        assert t in targets, t
    for m in re.findall(r"PROFILE=(\w+)", md):
        assert m in PROFILES, m
    for p in PROFILES:
        assert p in md
    for z in ("Z1", "Z2", "Z3", "Z4", "Z5"):
        assert z in md
