from lab.common.runner import RunConfig, run_experiment
from lab.evaluator.key_recovery import evaluate_key_recovery
from lab.tests.fakes.key_target import ToyKeyTarget

SECTIONS = ["## Run", "## Environment", "## Metrics", "## Evaluation", "## Limitations"]


def _run(tmp_path, seed=3):
    cfg = RunConfig("A", "standard", "synthetic", "toy17", seed, 1, 30.0, "lab.tests.fakes.solver_bruteforce", {})
    target = ToyKeyTarget(seed)
    res = run_experiment(cfg, target, evaluate_key_recovery, runs_root=tmp_path / "runs", truth_root=tmp_path / "truth")
    return res, target


def test_report_sections(tmp_path):
    res, _ = _run(tmp_path)
    text = (res.run_dir / "report.md").read_text()
    for s in SECTIONS:
        assert s in text
    assert "completed" in text and "recovered" in text
    assert res.run_id in text


def test_report_has_no_secret(tmp_path):
    for seed in range(5):
        res, target = _run(tmp_path, seed)
        d = target.d
        assert res.outcome == "recovered"
        for name in ("report.md", "evaluation.json", "metrics.json"):
            text = (res.run_dir / name).read_text()
            for form in (str(d), hex(d), format(d, "x")):
                assert f'"{form}"' not in text and f" {form}\n" not in text and f"`{form}`" not in text, (name, form)
