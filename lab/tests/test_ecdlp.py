import json
import random
import subprocess
import sys
from math import isqrt
from pathlib import Path

from lab.baselines.ecdlp.bsgs import bsgs
from lab.baselines.ecdlp.exhaustive import exhaustive
from lab.baselines.ecdlp.rho import pollard_rho
from lab.baselines.ecdlp.target import EcdlpToyTarget
from lab.common.curves import TOY17, load_d1
from lab.common.ec import mul
from lab.common.manifest import verify_manifest

D1 = load_d1()
REPO = Path(__file__).resolve().parents[2]


def test_bsgs_toy17_all_keys():
    for d in range(1, 19):
        found, ops = bsgs(TOY17, TOY17.G, mul(TOY17, d, TOY17.G), TOY17.n)
        assert found == d and ops > 0


def test_exhaustive_toy17_all_keys():
    for d in range(1, 19):
        found, ops = exhaustive(TOY17, TOY17.G, mul(TOY17, d, TOY17.G), TOY17.n)
        assert found == d and ops == d
    assert exhaustive(TOY17, TOY17.G, None, TOY17.n)[0] is None


def test_rho_toy17():
    ok = 0
    for d in range(1, 19):
        found, _ = pollard_rho(TOY17, TOY17.G, mul(TOY17, d, TOY17.G), TOY17.n, seed=d, max_steps=10_000)
        assert found in (d, None)
        ok += found == d
    assert ok / 18 >= 0.9


def test_rho_d1_20bit():
    c = D1["toy20"]
    rng = random.Random(20)
    for i in range(10):
        d = rng.randrange(1, c.n)
        found, ops = pollard_rho(c, c.G, mul(c, d, c.G), c.n, seed=i, max_steps=50 * isqrt(c.n))
        assert found == d
        assert ops <= 50 * isqrt(c.n)


def test_target_writes_truth_only_to_truth_dir(tmp_path):
    pub, truth = tmp_path / "pub", tmp_path / "truth"
    pub.mkdir()
    truth.mkdir()
    t = EcdlpToyTarget()
    t.prepare({"curve": "toy20", "seed": 5}, truth)
    t.execute(pub)
    d = (truth / "private_key").read_text().strip()
    assert (truth / "key_fingerprint").exists()
    obs = (pub / "observations.jsonl").read_text()
    assert d not in obs
    assert json.loads(obs.splitlines()[0])["type"] == "public_key"


def test_cli_end_to_end(tmp_path):
    out = subprocess.run(
        [sys.executable, "-m", "lab.cli", "run", "--track", "A", "--curve", "toy16", "--solver", "bsgs",
         "--seed", "1", "--budget", "30", "--runs-root", str(tmp_path / "runs"), "--truth-root", str(tmp_path / "truth")],
        cwd=REPO, capture_output=True, text=True, timeout=120,
    )
    assert out.returncode == 0, out.stderr
    run_id, status, outcome = out.stdout.split()
    run_dir = tmp_path / "runs" / run_id
    assert (status, outcome) == ("completed", "recovered")
    assert verify_manifest(run_dir) == []
    assert json.loads((run_dir / "metrics.json").read_text())["solver"]["group_ops"] > 0


def test_no_secret_in_published_artifacts_20bit(tmp_path):
    out = subprocess.run(
        [sys.executable, "-m", "lab.cli", "run", "--track", "A", "--curve", "toy20", "--solver", "rho",
         "--seed", "9", "--budget", "60", "--runs-root", str(tmp_path / "runs"), "--truth-root", str(tmp_path / "truth")],
        cwd=REPO, capture_output=True, text=True, timeout=120,
    )
    run_id = out.stdout.split()[0]
    d = int((tmp_path / "truth" / run_id / "private_key").read_text())
    assert d > 10**4
    for name in ("report.md", "evaluation.json", "metrics.json", "observations.jsonl", "manifest.json"):
        text = (tmp_path / "runs" / run_id / name).read_text()
        for form in (str(d), hex(d), format(d, "x")):
            assert form not in text, (name, form)
