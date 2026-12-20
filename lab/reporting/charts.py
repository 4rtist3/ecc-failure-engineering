"""Charts generated only from real artifacts (no hand-typed numbers).

Writes PNGs to docs/report/figures/ and runtime/dashboard/figures/. Every chart takes the
artifact data as an argument, so tests can exercise it with tiny fixtures and the report can be
regenerated from a clean clone.
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DOC_FIGURES = ROOT / "docs" / "report" / "figures"
DASH_FIGURES = ROOT / "runtime" / "dashboard" / "figures"

_PALETTE = ["#2563eb", "#dc2626", "#059669", "#d97706", "#7c3aed", "#0891b2"]


def _save(fig, out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(out, dpi=160, bbox_inches="tight")
    plt.close(fig)
    return out


def chart_baseline_scaling(d2: dict, out: Path) -> Path:
    """Median group operations vs subgroup bit-length; dashed line is the sqrt(n) reference."""
    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    ref = None
    for i, alg in enumerate(sorted({s["algorithm"] for s in d2["summary"]})):
        rows = sorted((s for s in d2["summary"] if s["algorithm"] == alg), key=lambda s: s["n_bits"])
        xs = [r["n_bits"] for r in rows]
        ys = [r["median_operations"] for r in rows]
        ax.plot(xs, ys, marker="o", label=f"{alg} (median ops)", color=_PALETTE[i % len(_PALETTE)])
        if ref is None:
            ref = (xs, ys)
    if ref:
        x0, y0 = ref[0][0], ref[1][0]
        ax.plot(ref[0], [y0 * 2 ** ((x - x0) / 2) for x in ref[0]], "--", color="#6b7280",
                label="sqrt(n) reference")
    ax.set_yscale("log")
    ax.set_xlabel("subgroup bit-length")
    ax.set_ylabel("group operations (log)")
    ax.set_title("Baseline A — ECDLP work factor vs toy curve size")
    ax.grid(alpha=0.25)
    ax.legend(fontsize=8)
    return _save(fig, out)


def chart_cve_status(d7: dict, out: Path) -> Path:
    fig, ax = plt.subplots(figsize=(5.6, 3.6))
    items = sorted(d7.items())
    ax.bar([k for k, _ in items], [v for _, v in items], color=_PALETTE[: len(items)])
    ax.set_ylabel("CVE count")
    ax.set_title("CVE reproduction status (D7)")
    ax.tick_params(axis="x", rotation=20)
    for i, (_, v) in enumerate(items):
        ax.text(i, v, str(v), ha="center", va="bottom", fontsize=9)
    return _save(fig, out)


def chart_corpus_coverage(registry: dict, out: Path) -> Path:
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    ids = [e["id"] for e in registry["entries"]]
    counts = [len(e.get("artifacts", [])) for e in registry["entries"]]
    ax.bar(ids, counts, color=_PALETTE[0])
    ax.set_ylabel("artifacts")
    ax.set_title("Corpus D1–D8 coverage")
    for i, c in enumerate(counts):
        ax.text(i, c, str(c), ha="center", va="bottom", fontsize=9)
    return _save(fig, out)


def chart_track_e_sweep(rows: list[dict], out: Path) -> Path:
    """Success rate with 95% Wilson CI, grouped by leak model/curve."""
    fig, ax = plt.subplots(figsize=(7.0, 4.2))
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        c = r["config"]
        key = (c.get("model", "?"), c.get("curve", "?"), c.get("zero_msb_bits", c.get("known_bits", "?")))
        groups.setdefault(key, []).append(r)
    for i, (key, rs) in enumerate(sorted(groups.items())):
        rs = sorted(rs, key=lambda r: r["config"]["count"])
        xs = [r["config"]["count"] for r in rs]
        ys = [r["success_rate"] for r in rs]
        lo = [max(0.0, r["success_rate"] - r["ci_low"]) for r in rs]
        hi = [max(0.0, r["ci_high"] - r["success_rate"]) for r in rs]
        ax.errorbar(xs, ys, yerr=[lo, hi], marker="o", capsize=3,
                    label=f"{key[0]} / {key[1]} / {key[2]} bits", color=_PALETTE[i % len(_PALETTE)])
    ax.set_ylim(-0.05, 1.05)
    ax.set_xlabel("signature sample size N")
    ax.set_ylabel("key recovery success rate")
    ax.set_title("Track E — E05 grid (toy32 / secp256k1 leak models): HNP success vs N (95% Wilson CI)", fontsize=9)
    ax.grid(alpha=0.25)
    ax.legend(fontsize=7)
    return _save(fig, out)


def chart_track_d_queries(comparison: dict, out: Path) -> Path:
    """Both sides of a Track D cycle: oracle queries spent and residues of d actually recovered.

    `comparison` is the merged {profile: side} dict built by `_track_d_sides` (fault profile first, then
    `fixed`). The query budget is the same on both sides by design, so the bar that carries the result is
    the residues: the vulnerable receiver leaks 5/5 residues for 111 queries, the fixed one 0/5 for the same 111.
    """
    labels = [k for k in comparison if k not in ("fixed", "impact")][:1] + ["fixed"]
    sides = [comparison.get(k, {}) or {} for k in labels]
    queries = [s.get("oracle_queries", 0) for s in sides]
    residues = [s.get("residues_recovered", 0) for s in sides]
    fig, ax = plt.subplots(figsize=(5.6, 3.8))
    xs, w = range(len(labels)), 0.38
    ax.bar([x - w / 2 for x in xs], queries, w, color=_PALETTE[1], label="oracle queries")
    ax.bar([x + w / 2 for x in xs], residues, w, color=_PALETTE[2], label="residues of d recovered")
    ax.set_xticks(list(xs))
    ax.set_xticklabels([f"{k}\n({s.get('outcome', '?')})" for k, s in zip(labels, sides)])
    ax.set_ylabel("count")
    ax.set_title("Track D — same query budget, before/after point validation")
    for x, q, r in zip(xs, queries, residues):
        ax.text(x - w / 2, q, str(q), ha="center", va="bottom", fontsize=9)
        ax.text(x + w / 2, r, str(r), ha="center", va="bottom", fontsize=9)
    ax.legend(fontsize=8, loc="center")
    ax.set_ylim(0, max(queries + residues + [1]) * 1.12)
    return _save(fig, out)


def _sources(root: Path) -> list[Path]:
    """Where run artifacts may live: the committed `evidence/` bundle first, then the live `runs/`.

    The report embeds these figures and may only cite what ships with the repo, so the committed copy
    wins; `runs/` is gitignored and may hold a newer sweep that no committed artifact backs (the same
    rule `thesis._track_d_q_sweep` follows). A clean clone only has `evidence/` — the same globs resolve
    there because `evidence/extract_evidence.py` keeps the `runs/` layout (`evidence/track-e/<ts>/sweep_n.json`, …).
    """
    return [p for p in (Path(root) / "evidence", Path(root) / "runs") if p.is_dir()]


def _first_match(sources: list[Path], pattern: str, accept) -> tuple[Path | None, object]:
    """Newest match in the first source that has one at all (the committed copy wins over live runs)."""
    for base in sources:
        path, data = _latest_matching(base, pattern, accept)
        if path is not None:
            return path, data
    return None, None


def _sides_from(runs: Path) -> dict:
    """{fault profile: side, "fixed": side} read from one source root (see `_track_d_sides`)."""
    sides: dict = {}
    _, cyc = _latest_matching(runs, "cycles/D-*/cycle.json", lambda d: isinstance(d, dict) and bool(d.get("before")) and bool(d.get("after")))
    if cyc:
        for key in ("before", "after"):
            path = runs / "track-d" / Path(cyc[key]["manifest"]).parent.name / "comparison.json"
            if path.exists():
                sides.update(json.loads(path.read_text()))
    if len(sides) < 2:
        for path in sorted(runs.glob("track-d/*/comparison.json"), reverse=True):
            try:
                data = json.loads(path.read_text())
            except (OSError, ValueError):
                continue
            for k, v in data.items():
                sides.setdefault(k, v)
            if len(sides) >= 2:
                break
    return sides


def _track_d_sides(sources: list[Path]) -> dict | None:
    """Both sides of the newest Track D cycle, from the first source that has both (`_sources` order).

    The cycle runner writes each side as a run directory of its own; older layouts kept both sides in one
    file, so `_sides_from` merges the newest comparison.json files until both sides are present. A source
    that only has one side never shadows a complete one further down the list.
    """
    partial: dict | None = None
    for runs in sources:
        sides = _sides_from(runs)
        if len(sides) >= 2:
            return sides
        partial = partial or sides
    return partial or None


def _rate_chart(rows: list[dict], key: str, xlabel: str, title: str, out: Path, color: str, xlog: bool = False) -> Path:
    """Success rate with 95% Wilson CI vs `key` for sweep rows {key, trials, recovered, rate, ci_low, ci_high}."""
    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    rs = sorted(rows, key=lambda r: r[key])
    xs = [r[key] for r in rs]
    ys = [r["rate"] for r in rs]
    lo = [max(0.0, r["rate"] - r["ci_low"]) for r in rs]
    hi = [max(0.0, r["ci_high"] - r["rate"]) for r in rs]
    ax.errorbar(xs, ys, yerr=[lo, hi], marker="o", capsize=3, color=color)
    if xlog:
        ax.set_xscale("log")
    ax.set_ylim(-0.05, 1.05)
    ax.set_xlabel(xlabel)
    ax.set_ylabel("key recovery success rate")
    ax.set_title(title)
    ax.grid(alpha=0.25)
    return _save(fig, out)


def chart_success_vs_n(rows: list[dict], out: Path) -> Path:
    return _rate_chart(rows, "N", "signature count N (P-521, 9 known nonce bits each; bound ~58)",
                       "Track E — HNP success vs N (95% Wilson CI)", out, _PALETTE[0])


def chart_success_vs_q(rows: list[dict], out: Path) -> Path:
    return _rate_chart(rows, "Q", "oracle query budget Q (log)", "Track D — invalid-curve success vs Q (95% Wilson CI)",
                       out, _PALETTE[1], xlog=True)


def _latest_matching(root: Path, pattern: str, accept) -> tuple[Path | None, object]:
    """Newest file matching `pattern` whose parsed JSON passes `accept` (unreadable files are skipped)."""
    for path in sorted(root.glob(pattern), reverse=True):
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if accept(data):
            return path, data
    return None, None


def is_e05_sweep(data) -> bool:
    """The E05 grid sweep: one row per (model, curve, bits, N) with a success rate. The Topic 14 loop
    also writes `sweep.json` under runs/track-e/ (one row per seed, no `config`): same name, different
    data — it is NOT a sweep and must not be fed to the success-vs-N chart."""
    rows = data.get("rows") if isinstance(data, dict) else None
    return (isinstance(rows, list) and bool(rows)
            and all(isinstance(r, dict) and isinstance(r.get("config"), dict) and "success_rate" in r for r in rows))


def write_charts(root: Path = ROOT, doc_dir: Path | None = None, dash_dir: Path | None = None,
                 doc: bool = True) -> list[Path]:
    """Write every chart to the dashboard copy and — unless `doc=False` — to the committed copy as well.

    `doc=False` is what the dashboard passes: a read-only view must never rewrite the 14 tracked PNGs in
    docs/report/figures. It used to write both copies, so `make dashboard` silently rewrote committed
    binaries, left the tree dirty, and guard-mutation / reference-probes then refused to run. The committed
    figures are regenerated on purpose by `make doc-figures` and by `lab.reporting.portfolio.write_report`.
    """
    root = Path(root)
    doc_dir = doc_dir or root / "docs" / "report" / "figures"
    dash_dir = dash_dir or root / "runtime" / "dashboard" / "figures"
    written: list[Path] = []
    bases = (doc_dir, dash_dir) if doc else (dash_dir,)

    def emit(name: str, fn, data) -> None:
        for base in bases:
            written.append(fn(data, base / name))

    d2 = json.loads((root / "data/public-corpus/D2/ecdlp-benchmarks.json").read_text())
    from lab.reporting.portfolio import cve_summary
    emit("baseline-scaling.png", chart_baseline_scaling, d2)
    emit("cve-status.png", chart_cve_status, cve_summary(root / "data/public-corpus/D7"))
    reg_path = root / "data/public-corpus/registry.json"
    if reg_path.exists():
        emit("corpus-coverage.png", chart_corpus_coverage, json.loads(reg_path.read_text()))
    sources = _sources(root)
    _, sweep_n = _first_match(sources, "track-e/*/sweep_n.json", lambda d: isinstance(d, dict) and bool(d.get("rows")))
    _, sweep = _first_match(sources, "track-e/*/sweep.json", is_e05_sweep)
    if sweep_n:  # the P-521 N-around-the-bound sweep owns this figure; else fall back to the E05 grid
        emit("track-e-success-vs-n.png", chart_success_vs_n, sweep_n["rows"])
    elif sweep:
        emit("track-e-success-vs-n.png", chart_track_e_sweep, sweep["rows"])
    _, sweep_q = _first_match(sources, "track-d/*/sweep_q.json", lambda d: isinstance(d, dict) and bool(d.get("rows")))
    if sweep_q:
        emit("track-d-success-vs-q.png", chart_success_vs_q, sweep_q["rows"])
    sides = _track_d_sides(sources)
    if sides:
        emit("track-d-queries.png", chart_track_d_queries, sides)
    return written


if __name__ == "__main__":
    for p in write_charts():
        print(p)
