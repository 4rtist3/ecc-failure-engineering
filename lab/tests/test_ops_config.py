"""V03 — docker compose profiles (standard/vulnerable/fixed) + CI runs `make test`."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_profiles_yaml_has_three_profiles():
    doc = yaml.safe_load((ROOT / "deploy" / "compose" / "profiles.yml").read_text())
    profiles = set()
    for svc in doc.get("services", {}).values():
        for p in svc.get("profiles", []):
            profiles.add(p)
    assert {"standard", "vulnerable", "fixed"} <= profiles


def test_ci_runs_make_test():
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    assert doc.get("jobs"), "CI has no jobs"
    all_runs = []
    for job in doc["jobs"].values():
        for step in job.get("steps", []):
            if "run" in step:
                all_runs.append(step["run"])
    blob = "\n".join(all_runs)
    assert "make test" in blob
