"""Track E — the six section 8.2 CTF leak configurations are a regression suite for the lattice/HNP solver.

Fast tests (unmarked): `ctf-benchmarks/` holds exactly six configurations, each carries the required
fields, the six match the six rows of the section 8.2 table of the proposal (read from the .docx
itself), secp160r1 is a real curve, and the cheapest configuration is really run and reproduces its
`expected`.

Slow tests (`-m slow`): all six are really run and every `expected` reproduces, and every instance
written to disk is public-only.
"""

import json
import math
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

from lab.common.ec import is_on_curve, mul
from lab.common.environment import REPO_ROOT
from lab.track_e import ctf_benchmarks as cb
from lab.track_e.linear_nonce import sign_linear

BENCH_DIR = REPO_ROOT / "ctf-benchmarks"
SPEC = REPO_ROOT / "docs" / "spec" / "Proposal_Master_Topic14_ECC_Format_v2.docx"

#: A measured time drifts with the host, so only a blow-up counts as a regression: the bound is
#: `TIME_SLACK` times the recorded time plus `TIME_FLOOR` seconds.
TIME_SLACK, TIME_FLOOR = 5, 10

REQUIRED_FIELDS = {"id", "ctf", "technique", "value", "leak_model", "generator", "solver", "curve",
                   "parameters", "fidelity", "expected", "provenance"}
FORBIDDEN_INSTANCE_KEYS = {"d", "nonces", "private_key", "seed"}


def _cheapest() -> dict:
    """The configuration whose recorded solve time is the smallest (ties: the lowest id)."""
    return min(cb.BENCHMARKS, key=lambda c: (c["expected"]["seconds"], c["id"]))


def _assert_reproduces(cfg: dict, result: dict) -> None:
    expected = cfg["expected"]
    assert result["outcome"] == expected["outcome"], (
        f"{cfg['id']}: measured {result['outcome']!r}, expected {expected['outcome']!r}")
    bound = expected["seconds"] * TIME_SLACK + TIME_FLOOR
    assert result["seconds"] <= bound, (
        f"{cfg['id']}: solve took {result['seconds']:.3f}s, more than {bound:.1f}s "
        f"(recorded {expected['seconds']:.3f}s)")


def _decimal_ints(obj):
    """Every string in a JSON document that is a decimal integer, as an int."""
    if isinstance(obj, dict):
        for value in obj.values():
            yield from _decimal_ints(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from _decimal_ints(value)
    elif isinstance(obj, str) and obj.isascii() and obj.isdigit():
        yield int(obj)


def _assert_public_only(cfg: dict, on_disk: dict) -> None:
    """The published instance carries neither the private key nor a nonce, and its signatures are real."""
    public, truth = cb._generate(cfg)
    assert on_disk == public
    assert not FORBIDDEN_INSTANCE_KEYS & set(on_disk), cfg["id"]
    assert not {truth["d"], *truth["nonces"]} & set(_decimal_ints(on_disk)), cfg["id"]
    c = cb.curve_for(cfg["curve"])
    sigs = [(int(s["h"]), int(s["r"]), int(s["s"])) for s in on_disk["signatures"]]
    assert len(sigs) == cfg["parameters"]["signatures"]
    for (_h, r, _s), k in zip(sigs, truth["nonces"]):
        assert mul(c, k, c.G)[0] % c.n == r, cfg["id"]


def _docx_paragraphs(path: Path) -> list[str]:
    with zipfile.ZipFile(path) as z:
        root = ET.fromstring(z.read("word/document.xml"))
    word = root.tag.partition("}")[0] + "}"  # the WordprocessingML namespace of this document
    return ["".join(t.text or "" for t in p.iter(f"{word}t")) for p in root.iter(f"{word}p")]


def _section_8_2(paras: list[str]) -> list[str]:
    """The paragraphs of the section 8.2 table: from its heading to the heading of section 8.3."""
    starts = [i for i, t in enumerate(paras) if re.match(r"^8\.2\s", t)]
    ends = [i for i, t in enumerate(paras) if re.match(r"^8\.3\s", t)]
    assert starts and ends and starts[0] < ends[0], "the proposal has no section 8.2 followed by a section 8.3"
    return paras[starts[0]:ends[0]]


def _is_probable_prime(n: int) -> bool:
    """Miller–Rabin with the first 40 primes as bases: a composite passes with probability below 4^-40."""
    if n < 2:
        return False
    bases = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
             101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173)
    for q in bases:
        if n % q == 0:
            return n == q
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def test_directory_holds_exactly_six_configurations_and_a_readme():
    files = sorted(p.name for p in BENCH_DIR.iterdir())
    assert len(cb.BENCHMARKS) == 6
    assert files == sorted([f"{c['id']}.json" for c in cb.BENCHMARKS] + ["README.md"])
    assert [c["id"] for c in cb.BENCHMARKS] == sorted(c["id"] for c in cb.BENCHMARKS)


def test_every_configuration_carries_the_required_fields():
    for cfg in cb.BENCHMARKS:
        assert REQUIRED_FIELDS <= set(cfg), cfg["id"]
        assert {"name", "ref", "writeup"} <= set(cfg["ctf"]), cfg["id"]
        assert cfg["leak_model"] in cb.LEAK_MODELS, cfg["id"]
        assert cb.curve_for(cfg["curve"]).n > 0, cfg["id"]
        assert cfg["fidelity"]["level"] in {"faithful", "approximation"}, cfg["id"]
        assert cfg["fidelity"]["reason"].strip(), cfg["id"]
        assert cfg["expected"]["outcome"] in {"recovered", "not_recovered"}, cfg["id"]
        assert cfg["expected"]["seconds"] > 0 and cfg["expected"]["measured_with"].strip(), cfg["id"]
        assert isinstance(cfg["parameters"]["seed"], int), cfg["id"]
        assert isinstance(cfg["parameters"]["signatures"], int), cfg["id"]
        assert cfg["provenance"]["data"] == "synthetic", cfg["id"]
        statement = cfg["provenance"]["statement"].lower()
        assert "tổng hợp" in statement and "không phải bằng chứng tái hiện cve" in statement, cfg["id"]


def test_the_six_configurations_match_the_six_rows_of_section_8_2():
    paras = _docx_paragraphs(SPEC)
    region = _section_8_2(paras)
    rows = [(m.group(1), int(m.group(2))) for t in region if (m := re.fullmatch(r"(.+) \[(\d+)\]", t))]
    assert len(rows) == 6, f"section 8.2 lists {len(rows)} writeups, not six: {rows}"
    assert [c["ctf"]["ref"] for c in cb.BENCHMARKS] == [12, 13, 14, 15, 16, 17]
    assert {(c["ctf"]["name"], c["ctf"]["ref"]) for c in cb.BENCHMARKS} == set(rows)
    references = {int(m.group(1)): t for t in paras if (m := re.match(r"^\[(\d+)\] ", t))}
    for cfg in cb.BENCHMARKS:
        assert cfg["technique"] in region, cfg["id"]
        assert cfg["value"] in region, cfg["id"]
        assert cfg["ctf"]["writeup"] in references[cfg["ctf"]["ref"]], cfg["id"]


def test_secp160r1_has_prime_order_a_generator_on_the_curve_and_cofactor_one():
    c = cb.SECP160R1
    assert cb.curve_for("secp160r1") is c
    assert c.p == (1 << 160) - (1 << 31) - 1
    assert c.a == c.p - 3
    assert _is_probable_prime(c.n)
    assert is_on_curve(c, c.G)
    assert mul(c, c.n, c.G) is None  # n·G = O and n is prime, so the order of G is exactly n
    assert mul(c, c.n - 1, c.G) == (c.G[0], (-c.G[1]) % c.p)
    assert c.h == 1
    assert abs(c.n * c.h - (c.p + 1)) <= 2 * math.isqrt(c.p) + 1  # Hasse's bound for h = 1


def test_linear_chain_extends_the_existing_two_signature_signer():
    cfg = next(c for c in cb.BENCHMARKS if c["leak_model"] == "linear")
    c = cb.curve_for(cfg["curve"])
    A, C, seed = int(cfg["parameters"]["A"]), int(cfg["parameters"]["C"]), cfg["parameters"]["seed"]
    d2, Q2, sigs2, _ = sign_linear(c, A, C, seed=seed)
    d3, Q3, sigs3 = cb._sign_linear_chain(c, A, C, 3, seed)
    assert (d3, Q3, sigs3[:2]) == (d2, Q2, sigs2)
    k0 = (sigs3[0][0] + sigs3[0][1] * d3) * pow(sigs3[0][2], -1, c.n) % c.n
    k1 = (sigs3[1][0] + sigs3[1][1] * d3) * pow(sigs3[1][2], -1, c.n) % c.n
    k2 = (sigs3[2][0] + sigs3[2][1] * d3) * pow(sigs3[2][2], -1, c.n) % c.n
    assert (k1, k2) == ((A * k0 + C) % c.n, (A * k1 + C) % c.n)


def test_cheapest_configuration_reproduces_its_expected_outcome():
    cfg = _cheapest()
    _assert_reproduces(cfg, cb.solve_instance(cfg, cb.build_instance(cfg)))


def test_the_public_instance_of_the_cheapest_configuration_withholds_the_key_and_the_nonces(tmp_path):
    cfg = _cheapest()
    cb.build_instance(cfg, tmp_path)
    _assert_public_only(cfg, json.loads((tmp_path / f"{cfg['id']}.instance.json").read_text()))


def test_a_candidate_that_does_not_match_the_public_key_is_not_recovered():
    cfg = _cheapest()
    instance = cb.build_instance(cfg)
    other = mul(cb.curve_for(cfg["curve"]), 2, cb.curve_for(cfg["curve"]).G)
    instance["public_key"] = {"x": str(other[0]), "y": str(other[1])}
    assert cb.solve_instance(cfg, instance)["outcome"] == "not_recovered"


@pytest.mark.slow
def test_all_six_configurations_reproduce_their_expected_outcome():
    rows = cb.run_all()
    assert [row["id"] for row in rows] == [cfg["id"] for cfg in cb.BENCHMARKS]
    for cfg, row in zip(cb.BENCHMARKS, rows):
        assert row["matches"] is (row["outcome"] == cfg["expected"]["outcome"])
        _assert_reproduces(cfg, row)


@pytest.mark.slow
def test_every_written_instance_is_public_only(tmp_path):
    for cfg in cb.BENCHMARKS:
        cb.build_instance(cfg, tmp_path)
        _assert_public_only(cfg, json.loads((tmp_path / f"{cfg['id']}.instance.json").read_text()))
