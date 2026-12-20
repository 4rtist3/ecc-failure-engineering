"""Write the committed Track F OpenSSL timing record (CVE-2024-13176, detection level).

Run INSIDE the ecclab/openssl image (both builds baked under $ECCLAB_OPENSSL_ROOT):

    make track-f-openssl   ->  data/public-corpus/D6/openssl-cve-2024-13176-timing.json

The record is what docs/experiments/track-f.md quotes. It is a detection-level measurement with a coarse
counter (no RDTSC, no key extraction): a null result stays a null result, the writer never upgrades it.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import platform
from pathlib import Path

from lab.common.environment import REPO_ROOT
from lab.track_f import openssl_adapter
from lab.track_f.collector import collect_openssl_record

OUT = REPO_ROOT / "data/public-corpus/D6/openssl-cve-2024-13176-timing.json"


def write_record(iters: int, out: Path = OUT, *, stats: dict | None = None, host: dict | None = None) -> dict:
    """One labelled record; `stats`/`host` may be injected (tests), otherwise both builds are measured live.

    `real-measurement-detection-level` is reserved for a record whose two builds were measured by this
    writer. An injected `stats` block is not a measurement, so the record says so in its own label
    (`injected-stats-not-a-measurement`) and carries `stats_injected: true`; a live record keeps exactly
    the committed shape (same label, no `stats_injected` key) so the D6 artifact is unchanged.
    """
    if stats is None and not openssl_adapter.builds_available():
        raise SystemExit(
            f"needs both OpenSSL builds under {openssl_adapter.openssl_root()} -> run `make track-f-openssl` (ecclab/openssl image)")
    rec = collect_openssl_record(stats=stats, host=host, iters=iters)
    injected = stats is not None
    doc = {
        "schema_version": 1,
        "description": "Track F: ECDSA-sign timing on OpenSSL 3.0.15 (vulnerable) vs 3.0.16 (patched), CVE-2024-13176. "
                       "Detection level only: coarse counter, no RDTSC, no key extraction.",
        "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "generated_by": "make track-f-openssl (ecclab/openssl image, python -m lab.track_f.openssl_record)",
        "label": "injected-stats-not-a-measurement" if injected else "real-measurement-detection-level",
        "iters": iters,
        "machine": platform.machine(),
        "record": rec,
    }
    if injected:
        doc["stats_injected"] = True
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n")
    return doc


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="lab.track_f.openssl_record")
    ap.add_argument("--iters", type=int, default=3000, help="signatures timed per build")
    ap.add_argument("--out", type=Path, default=OUT)
    a = ap.parse_args(argv)
    doc = write_record(a.iters, a.out)
    rec = doc["record"]
    print(json.dumps({
        "out": str(a.out), "counter": rec["counter_source"], "host_suitable_for_cve_timing": rec["host_suitable_for_cve_timing"],
        "vuln": rec["builds"]["vuln"]["openssl"], "vuln_median_ns": round(rec["builds"]["vuln"]["median_ns"], 1),
        "patched": rec["builds"]["patched"]["openssl"], "patched_median_ns": round(rec["builds"]["patched"]["median_ns"], 1),
        "relative_diff": rec["difference"]["relative_diff"], "detectable": rec["difference"]["detectable"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
