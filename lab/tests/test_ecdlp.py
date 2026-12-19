import json
import random
import re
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


def _secret_forms(d: int) -> tuple[str, ...]:
    """Every textual form a private key could be published in (duplicates dropped, order kept).

    Decimal and `0x`-prefixed hex, in both cases. A bare hex value with no prefix (`3039`, `a`) is
    deliberately not a form: an all-digit one cannot be told apart from an ordinary number and a one-letter
    one from an identifier, so each would turn this guard red on its own (measured, see
    `docs/report/verification/secret-scan-coincidence-2026-12-19.txt`).
    """
    return tuple(dict.fromkeys((str(d), hex(d), hex(d).upper())))


def _published_secret_hits(text: str, d: int) -> list[str]:
    """The forms of `d` that occur in `text` as a standalone value; empty means nothing leaked.

    Token-level on purpose. The key comes from the OS CSPRNG (`EcdlpToyTarget.prepare`, EV04) and toy20's
    order is only 583 417, so a raw substring test goes red on its own in roughly 1,8 % of the runs: the
    digits of a short key sitting inside an unrelated number, timestamp or digest (measured, see
    `docs/report/verification/secret-scan-coincidence-2026-12-19.txt`). Splitting on every non-alphanumeric
    character keeps every way a value can be published — `"d": 12345`, `private_key=12345`,
    `leaked_key_12345`, `0x3039`, `0X3039` — and ignores digits that merely sit inside a longer token such
    as a group-operation count or a digest. What is left is a key that happens to equal an ordinary
    metadata value of the artifacts themselves (`budget_seconds: 60`, `n_bits: 20`, a single digit); the
    measured rate is in the log above. Two shapes are deliberately not detected: a key glued to letters
    with no separator (`privkey12345`) stays a single token, and a bare hex value with no `0x` prefix
    (`3039`) cannot be told apart from an ordinary number or identifier. No writer in this repo emits
    either shape (every published key is a JSON scalar or a `key=value` pair).
    """
    tokens = set(re.findall(r"[A-Za-z0-9]+", text))
    return [form for form in _secret_forms(d) if form in tokens]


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
    d = int((truth / "private_key").read_text())
    assert (truth / "key_fingerprint").exists()
    obs = (pub / "observations.jsonl").read_text()
    assert _published_secret_hits(obs, d) == []
    assert json.loads(obs.splitlines()[0])["type"] == "public_key"


def test_secret_scan_flags_values_but_not_digits_inside_other_numbers():
    """Token semantics: a coincidental digit run is not a published key, a value is."""
    d = 12345
    assert _published_secret_hits('{"d": 12345, "note": "d=12345"}', d) == ["12345"]
    assert _published_secret_hits('{"k": "0x3039"}', d) == ["0x3039"]
    assert _published_secret_hits('{"k": "0X3039"}', d) == ["0X3039"]
    assert _published_secret_hits('{"note": "leaked_key_12345"}', d) == ["12345"]
    assert _published_secret_hits('{"group_ops": 9912345, "sha256": "ab12345cd"}', d) == []
    assert _secret_forms(5) == ("5", "0x5", "0X5")  # a one-digit key: decimal, prefixed hex, prefixed hex upper
    assert _secret_forms(255) == ("255", "0xff", "0XFF")  # bare hex (`ff`) is not a form
    assert _published_secret_hits('{"hex": "3039"}', d) == []
    assert _published_secret_hits('{"track": "A"}', 10) == []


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
    assert 1 <= d < D1["toy20"].n
    for name in ("report.md", "evaluation.json", "metrics.json", "observations.jsonl", "manifest.json"):
        hits = _published_secret_hits((tmp_path / "runs" / run_id / name).read_text(), d)
        assert hits == [], (name, hits)
