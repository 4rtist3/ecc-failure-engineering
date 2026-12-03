"""Track E solver: recover the ECDSA key from MSB-biased signatures via the HNP lattice.

Reads the public signatures and public key from the run dir (never the nonce or the key), builds
the Boneh–Venkatesan / Kannan-embedding lattice, reduces with LLL (BKZ dropped in Track E+; recentering suffices), and writes a
candidate. Reports lattice metadata for reproducibility (dimension, block size, bound bits).
"""

import argparse
import json
from pathlib import Path

from lab.common.curves import load_d1
from lab.track_e.hnp import recover_msb


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    run_dir = Path(args.input)
    config = json.loads((run_dir / "config.json").read_text())
    obs = [json.loads(l) for l in (run_dir / "observations.jsonl").read_text().splitlines()]
    c = load_d1()[config["curve"]]
    pk = next(o for o in obs if o["type"] == "public_key")
    Q = (int(pk["Qx"]), int(pk["Qy"]))
    sigs = [(int(o["h"]), int(o["r"]), int(o["s"])) for o in obs if o["type"] == "signature"]
    bits = int(config.get("params", {}).get("zero_msb_bits", 0))
    block_size = int(config.get("params", {}).get("block_size", 20))

    d, meta = (None, {"lattice_dim": len(sigs) + 2, "bound_bits": 0}) if bits <= 0 \
        else recover_msb(c, Q, sigs, zero_msb_bits=bits, block_size=block_size)

    out = {
        "d": None if d is None else str(d),
        "metrics": {"lattice_dim": meta["lattice_dim"], "candidates": 0 if d is None else 1},
        "detail": {"block_size": block_size, "bound_bits": meta["bound_bits"], "reductions": meta.get("reductions")},
    }
    Path(args.out).write_text(json.dumps(out))


if __name__ == "__main__":
    main()
