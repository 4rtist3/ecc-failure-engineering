"""Track E generator: an ECDSA signer whose nonces carry (or don't) an MSB bias.

profile "biased" emits signatures with `zero_msb_bits` high nonce bits zero (the D3 attack
corpus); profile "secure" forces full-entropy nonces (the control that must NOT be recoverable).
The key, nonces and the secret seed come from the OS CSPRNG and live only in truth (EV04) — the
public run seed drives solver randomness only, so config.json never reveals the key.
"""

import json
import secrets
from pathlib import Path

from lab.common.adapter import AdapterInfo
from lab.common.curves import load_d1
from lab.common.hashing import key_fingerprint
from lab.track_e.hnp import biased_signatures


class EcdsaNonceTarget:
    def __init__(self, profile: str) -> None:
        # An explicit check, not `assert`: asserts vanish under `python -O`, and an unknown profile would
        # then silently behave like "biased" (line below keeps `bits` for every profile != "secure").
        if profile not in {"biased", "secure"}:
            raise ValueError(f"unknown Track E profile {profile!r}; expected 'biased' or 'secure'")
        self.profile = profile
        self.curve = None
        self.d = None
        self.Q = None
        self.sigs = None
        self.zero_msb_bits = 0

    def describe(self) -> AdapterInfo:
        return AdapterInfo("ecdsa", self.curve.name if self.curve else "unset", "synthetic", "lab-python", ["sign"])

    def prepare(self, config: dict, truth_dir: Path) -> None:
        self.curve = load_d1()[config["curve"]]
        count = int(config["sample_count"])
        bits = int(config.get("params", {}).get("zero_msb_bits", 0))
        self.zero_msb_bits = 0 if self.profile == "secure" else bits
        secret_seed = secrets.randbits(64)  # key/nonce entropy, never public (EV04)
        self.d, self.Q, self.sigs = biased_signatures(self.curve, count, self.zero_msb_bits, secret_seed)
        (truth_dir / "private_key").write_text(str(self.d))
        (truth_dir / "key_fingerprint").write_text(key_fingerprint(self.d))
        (truth_dir / "public_key.json").write_text(
            json.dumps({"curve": self.curve.name, "Qx": str(self.Q[0]), "Qy": str(self.Q[1])}))

    def execute(self, public_dir: Path) -> None:
        lines = [json.dumps({"type": "public_key", "curve": self.curve.name,
                             "Qx": str(self.Q[0]), "Qy": str(self.Q[1])})]
        lines += [json.dumps({"type": "signature", "h": str(h), "r": str(r), "s": str(s)}) for h, r, s in self.sigs]
        (public_dir / "observations.jsonl").write_text("\n".join(lines) + "\n")

    def collect(self) -> dict:
        return {
            "leak_model": "msb_zero" if self.zero_msb_bits > 0 else "none",
            "zero_msb_bits": self.zero_msb_bits,
            "bound_bits": (self.curve.n.bit_length() - self.zero_msb_bits),
            "count": len(self.sigs),
        }

    def cleanup(self) -> None:
        self.d = None
