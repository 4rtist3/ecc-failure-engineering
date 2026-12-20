"""Track F F04: collect a frozen timing dataset with a balanced, seeded-random class order
(cancels slow drift without a fixed alternating pattern), keep every raw trace, and flag collection
errors. The class bit sequence is a balanced shuffle derived deterministically from `seed` (not a
CSPRNG; the seed is public reproducibility provenance) and is recorded in truth; exclusion rules are
fixed before the run and stored in the manifest.
"""

import random
from datetime import UTC, datetime
from pathlib import Path

from lab.common.hashing import sha256_file
from lab.track_f.collector import collect
from lab.track_f.environment import describe_timing_host


def _balanced_bits(n_per_class: int, seed: int) -> str:
    bits = ["0"] * n_per_class + ["1"] * n_per_class
    random.Random(seed).shuffle(bits)
    return "".join(bits)


def flag_excluded(rows: list[dict]) -> int:
    """The fixed exclusion rule, decided before the run: a non-positive reading is a collection error.

    Shared with the F07 re-test (`fixed/run_fixed.py`) so the null side of a comparison cleans its
    traces exactly like the positive side.
    """
    for r in rows:
        r["error"] = r["ns"] <= 0
    return sum(1 for r in rows if r["error"])


def collect_aligned(target: str, *, scale: int, trials: int, bits: str) -> tuple[list[dict], int]:
    """Run the probe and refuse a result that does not line up 1:1 with the class-bit string.

    Truth labels are positional (`holdout` and `translator` index straight into the bit string), so a
    dropped, duplicated or reordered row would silently mislabel every later trace and quietly corrupt
    FP/FN. Same guard as `p256_control.collect_p256`; returns (rows, n_excluded).
    """
    rows = collect(target, scale=scale, trials=trials, bits=bits)
    if len(rows) != len(bits) or [int(r["bit"]) for r in rows] != [int(b) for b in bits]:
        raise RuntimeError(f"probe returned {len(rows)} rows for {len(bits)} class bits (or out of order): "
                           "labels are positional, so a dropped/duplicated row would mislabel every later trace")
    return rows, flag_excluded(rows)


def collect_dataset(target: str, n_per_class: int, scale: int, seed: int, truth_dir: Path, trials: int = 50) -> dict:
    bits = _balanced_bits(n_per_class, seed)
    rows, n_excluded = collect_aligned(target, scale=scale, trials=trials, bits=bits)

    truth_dir.mkdir(parents=True, exist_ok=True)
    (truth_dir / "class_bits").write_text(bits)
    (truth_dir / "seed").write_text(str(seed))

    host = describe_timing_host()
    manifest = {
        "build": sha256_file(truth_dir / "class_bits")[:12] + "+" + host["compiler"],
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
