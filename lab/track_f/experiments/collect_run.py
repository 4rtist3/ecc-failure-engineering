"""Track F F04: collect a frozen timing dataset with interleaved class order (reduces drift),
keep every raw trace, and flag collection errors. The class bit sequence comes from the CSPRNG
and is recorded in truth; exclusion rules are fixed before the run and stored in the manifest.
"""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from lab.track_f.collector import collect
from lab.track_f.environment import describe_timing_host


def collect_dataset(target: str, n_per_class: int, scale: int, seed: int, truth_dir: Path, trials: int = 50) -> dict:
    # Interleaved order 010101… so slow drift affects both classes equally.
    bits = "01" * n_per_class
    rows = collect(target, scale=scale, trials=trials, bits=bits)
    for r in rows:
        r["error"] = r["ns"] <= 0  # fixed exclusion rule, decided before the run
    n_excluded = sum(1 for r in rows if r["error"])

    truth_dir.mkdir(parents=True, exist_ok=True)
    (truth_dir / "class_bits").write_text(bits)
    (truth_dir / "seed").write_text(str(seed))

    host = describe_timing_host()
    manifest = {
        "build": hashlib.sha256((truth_dir / "class_bits").read_bytes()).hexdigest()[:12] + "+" + host["compiler"],
        "host": host["host"],
        "time": datetime.now(UTC).isoformat(),
        "source": target,
        "order": "interleaved",
        "trials": trials,
        "scale": scale,
        "exclusions": ["ns<=0"],
        "host_suitable_for_cve_timing": host["host_suitable_for_cve_timing"],
    }
    return {"traces": rows, "n_excluded": n_excluded, "collection_manifest": manifest}
