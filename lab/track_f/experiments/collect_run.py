"""Track F F04: collect a frozen timing dataset with a balanced, seeded-random class order
(cancels slow drift without a fixed alternating pattern), keep every raw trace, and flag collection
errors. The class bit sequence is a balanced shuffle derived deterministically from `seed` (not a
CSPRNG; the seed is public reproducibility provenance) and is recorded in truth; exclusion rules are
fixed before the run and stored in the manifest.
"""

import hashlib
import json
import random
from datetime import UTC, datetime
from pathlib import Path

from lab.track_f.collector import collect
from lab.track_f.environment import describe_timing_host


def _balanced_bits(n_per_class: int, seed: int) -> str:
    bits = ["0"] * n_per_class + ["1"] * n_per_class
    random.Random(seed).shuffle(bits)
    return "".join(bits)


def collect_dataset(target: str, n_per_class: int, scale: int, seed: int, truth_dir: Path, trials: int = 50) -> dict:
    bits = _balanced_bits(n_per_class, seed)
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
        "order_detail": "balanced classes shuffled deterministically from seed",
        "trials": trials,
        "scale": scale,
        "exclusions": ["ns<=0"],
        "host_suitable_for_cve_timing": host["host_suitable_for_cve_timing"],
    }
    return {"traces": rows, "n_excluded": n_excluded, "collection_manifest": manifest}
