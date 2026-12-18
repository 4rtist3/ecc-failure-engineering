"""The complete deployment diagram (docs/report/figures/system-topology.*) must match deploy/compose and every file it cites.

Panel A is not typed: it is the compose model itself. These tests pin that model to the operator contract
(Makefile `-f` list, networks, the single published port, the per-service secret mounts) and grep every
hand-written fact of panels B/C so the figure cannot outlive the code it describes.
"""

from __future__ import annotations

import re

import matplotlib

matplotlib.use("Agg")

from lab.reporting import topology  # noqa: E402


def test_compose_files_come_from_the_makefile():
    assert topology.compose_files_from_makefile() == ("db.yml", "stack.yml", "edge.yml")
    assert topology.load_stack().files == ("db.yml", "stack.yml", "edge.yml")


def test_matrix_model_is_the_compose_contract():
    st = topology.load_stack()
    assert [s.name for s in st.services] == list(topology.SVC_ORDER)
    assert [n.name for n in st.networks] == list(topology.NET_ORDER)
    # exactly one non-internal network, carrying the only published port, bound to the loopback by default
    assert [n.name for n in st.networks if not n.internal] == ["edge"]
    assert st.network("edge").masquerade is False
    assert all(n.internal for n in st.networks if n.name != "edge")
    assert [(s.name, p) for s in st.services for p in s.ports] == [("edge", "127.0.0.1:8443→8443")]
    # secrets: api reads/writes its two key dirs, relayer gets one read-only file, nobody else mounts any
    assert {s.name: sorted((topology.mount_name(h), m) for h, _, m in s.secrets) for s in st.services if s.secrets} == {
        "api": [("jwt", "rw"), ("receiver", "rw")],
        "relayer": [("relayer.key", "ro")],
    }
    # attachments
    assert set(st.service("edge").networks) == {"edge", "front"}
    assert set(st.service("api").networks) == {"front", "app", "rpc"}
    assert set(st.service("relayer").networks) == {"app", "rpc"}
    assert st.service("chain").networks == ("rpc",)
    assert st.service("db").networks == ("app",)
    assert set(st.service("lab-runner").networks) == {"lab", "rpc"}
    assert "front" not in st.service("lab-runner").networks  # cannot bypass edge nginx/rate-limit
    assert st.service("dashboard").networks == ("lab",)
    # the profile directory is read-only wherever it is mounted; lab-runner and dashboard read runs/ only if ro
    for s in st.services:
        for host, _, mode in s.mounts:
            if topology.mount_name(host) == "profiles":
                assert mode == "ro", (s.name, host)
    assert [m for m in st.service("dashboard").mounts if topology.mount_name(m[0]) == "runs"] == [("../../runs", "/w/runs", "ro")]


def test_dev_db_override_publishes_loopback_only():
    st = topology.load_stack(files=("db.yml", "db.dev.yml"))  # = make db-up
    assert [s.name for s in st.services] == ["db"]
    assert st.service("db").ports == ("127.0.0.1:55432→5432",)


def test_every_cited_fact_still_exists():
    root = topology.ROOT
    citations = [cite for _, cite in topology.TRAFFIC.values()]
    citations += [(p, t) for _, p, t in topology.T2_FACTS]
    citations += [(p, t) for _, _, p, t in topology.PIPELINE]
    missing = [(p, t) for p, t in citations if t not in (root / p).read_text(encoding="utf-8")]
    assert missing == []
    assert set(topology.TRAFFIC) == {n.name for n in topology.load_stack().networks}


def test_the_lab_never_calls_the_api_over_http():
    """The figure states that no track talks to api:8080: only the chain RPC client opens a socket in lab/."""
    files = [p for p in (topology.ROOT / "lab").rglob("*.py") if "tests" not in p.parts and "reporting" not in p.parts]
    users = [p.relative_to(topology.ROOT).as_posix() for p in files if re.search(r"urlopen|http\.client|\brequests\b|aiohttp", p.read_text())]
    assert users == ["lab/common/chain_rpc.py"]


def test_topology_figure_renders_without_overflow(tmp_path):
    topology.OVERFLOW.clear()
    written = topology.draw_topology(tmp_path)
    assert [p.name for p in written] == ["system-topology.png", "system-topology.svg"]
    assert all(p.stat().st_size > 10_000 for p in written)
    assert topology.OVERFLOW == [], "\n".join(topology.OVERFLOW)


def test_svg_shows_every_container_network_and_both_topologies(tmp_path):
    svg = next(p for p in topology.draw_topology(tmp_path) if p.suffix == ".svg").read_text()
    st = topology.load_stack()
    for s in st.services:
        assert s.name in svg, s.name
    for n in st.networks:
        assert n.name in svg, n.name
    for token in ("T2 dev/E2E", "18080", "55432", "8545", "make lab-switch", "lab-runs.json", "relayer.key", "127.0.0.1:8443→8443"):
        assert token in svg, token
    assert "vulnerable" not in svg
