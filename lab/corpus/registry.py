"""L04 — corpus registry D1–D8 with labels (historical/synthetic/ctf-style) and SHA-256.

Scans the known public-corpus directories, hashes every artifact on disk, assigns a label
from CORPUS_LABELS, and emits a registry validated by packages/schemas/corpus-registry.schema.
Every corpus D1–D8 now has at least one committed artifact file; an entry whose generator has
not been run yet would still carry its label and a source_type describing the generator.
"""

import datetime as _dt
import json
from pathlib import Path

from lab.common.hashing import sha256_file
from lab.common.schemas import validate

# id -> (label, source_type, description). Labels: historical | synthetic | ctf-style.
CORPUS_LABELS: dict[str, tuple[str, str, str]] = {
    "D1": ("synthetic", "generated-toy-curves", "Toy elliptic curves (ECDLP baselines, Track A)"),
    "D2": ("synthetic", "ecdlp-benchmarks", "ECDLP benchmark corpus (baseline A: exhaustive/BSGS vs Pollard rho)"),
    "D3": ("synthetic", "generated-biased-nonce-ecdsa", "Biased-nonce ECDSA signature sets (Track E HNP, CVE-2024-31497 class)"),
    "D4": ("synthetic", "generated-invalid-curve-points", "Invalid-curve / small-subgroup point-validation corpus (Track D)"),
    "D5": ("synthetic", "generated-verifier-mutations", "Signature/verifier differential corpus (Track G policy matrix)"),
    "D6": ("synthetic", "collected-timing-traces", "Timing trace corpus, 100 000 traces (Track F): native C probe, real wall time + hardware counter; vuln/ct interleaved pair by pair with the stamp taken at measurement time; synthetic workload standing in for a scalar multiplication, not a CVE measurement"),
    "D7": ("historical", "cve-dossiers", "Seven historical CVE dossiers with reproduction status"),
    "D8": ("ctf-style", "generated-lattice-challenges", "ECDSA nonce-leak lattice challenges (Track E+): MSB/LSB/window/linear plus low-entropy/weak-PRNG instances (LCG with public parameters, MT19937 32-bit word, truncated nonce) and two negative controls (full-width MT19937 output, RFC 6979)"),
}

_VALID_LABELS = {"historical", "synthetic", "ctf-style"}

#: Where the committed corpus lives inside the repository. Every path in `_ARTIFACTS` starts with it, so a
#: registry that describes ANOTHER corpus tree can drop it and name each artifact inside that tree.
CORPUS_DIR = "data/public-corpus"

# id -> list of candidate artifact relative paths (committed files, if present)
_ARTIFACTS: dict[str, list[str]] = {
    "D1": ["data/public-corpus/D1/curves.json"],
    "D2": ["data/public-corpus/D2/ecdlp-benchmarks.json"],
    "D3": ["data/public-corpus/D3/biased-signatures.json"],
    "D4": ["data/public-corpus/D4/points.json"],
    "D5": ["data/public-corpus/D5/verification.json"],
    "D6": ["data/public-corpus/D6/timing-traces.jsonl", "data/public-corpus/D6/timing-metadata.json",
           # real OpenSSL 3.0.15 vs 3.0.16 ECDSA-sign timing, detection level (make track-f-openssl)
           "data/public-corpus/D6/openssl-cve-2024-13176-timing.json"],
    "D7": [
        f"data/public-corpus/D7/{cve}.json"
        for cve in (
            "CVE-2015-7940",
            "CVE-2016-9121",
            "CVE-2024-31497",
            "CVE-2024-13176",
            "CVE-2026-26007",
            "CVE-2026-33895",
            "CVE-2019-9155",
        )
    ] + ["data/public-corpus/D7/summary.json"],
    "D8": [
        f"data/public-corpus/D8/{name}.json"
        for name in (
            # ctf-style nonce-leak challenges (lab/track_e/ctf_corpus.py)
            "msb_known", "lsb_known", "window", "linear",
            # low-entropy / weak-PRNG instances + negative controls (lab/corpus/d8_low_entropy.py)
            "prng_lcg_public", "prng_mt19937", "truncated_nonce",
            "prng_mt19937_full_width", "csprng_rfc6979",
        )
    ],
}


def _media_type(p: Path) -> str:
    if p.suffix == ".json":
        return "application/json"
    if p.suffix == ".jsonl":
        return "application/x-ndjson"
    return "application/octet-stream"


def build_registry(root: Path, labels: dict[str, tuple[str, str, str]] | None = None,
                   corpus_root: Path | None = None) -> dict:
    """The registry of the corpus tree `corpus_root` describes.

    `corpus_root` defaults to `<root>/data/public-corpus`, the committed corpus, so every existing call keeps
    describing the repository: each artifact is hashed from the file `root/<relative_path>` names and is
    itself named repo-relative (`data/public-corpus/D7/<cve>.json`), which is what the consumers of the
    committed registry resolve against `root`.

    A run that wrote its dossiers into another tree (`lab.cve.run_h` with `--out`) passes that tree instead.
    The hashes then come from the files THAT tree holds, and each artifact is named relative to it
    (`D7/<cve>.json`), because a registry written beside a fresh output describes that output — never the
    repository's committed corpus, which a `--out` elsewhere must not describe and must not overwrite.
    """
    labels = labels if labels is not None else CORPUS_LABELS
    corpus_root = Path(corpus_root) if corpus_root is not None else Path(root) / CORPUS_DIR
    # The repository's own corpus keeps the repo-relative spelling; any other tree is named from its own
    # root, so a reader of that registry finds the very file its hash was taken from.
    in_repo = corpus_root.resolve() == (Path(root) / CORPUS_DIR).resolve()
    entries = []
    for cid in sorted(labels):
        label, source_type, description = labels[cid]
        if label not in _VALID_LABELS:
            raise ValueError(f"invalid corpus label for {cid}: {label!r} (allowed {_VALID_LABELS})")
        artifacts = []
        for rel in _ARTIFACTS.get(cid, []):
            inside = rel[len(CORPUS_DIR) + 1:] if rel.startswith(CORPUS_DIR + "/") else rel
            p = corpus_root / inside
            if not p.exists():
                continue
            artifact_id = f"{cid}-{p.stem}"[:128]
            if any(a["artifact_id"] == artifact_id for a in artifacts):
                # two candidate paths with the same stem would make `artifact_id` ambiguous for every consumer
                # that keys artifacts by it; a silent duplicate is worse than a loud failure.
                raise ValueError(f"duplicate artifact_id {artifact_id!r} in corpus entry {cid}")
            artifacts.append(
                {
                    "artifact_id": artifact_id,
                    "relative_path": rel if in_repo else inside,
                    "sha256": sha256_file(p),
                    "size": p.stat().st_size,
                    "media_type": _media_type(p),
                }
            )
        entries.append(
            {
                "id": cid,
                "label": label,
                "source_type": source_type,
                "description": description,
                "artifacts": artifacts,
            }
        )
    return {
        "generated_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "entries": entries,
    }


def write_registry(root: Path, out: Path | None = None, corpus_root: Path | None = None) -> Path:
    """Write the registry to `out` (default `<root>/data/public-corpus/registry.json`) and return it.

    `corpus_root` is handed to `build_registry`: it names the corpus tree the registry describes and
    defaults to the repository's own committed corpus, so every existing call writes exactly what it did.

    The registry is validated against `packages/schemas/corpus/corpus-registry.schema.json` BEFORE it is
    written — the docstring of this module has always promised that, and a registry that no consumer can
    parse must never reach the disk.
    """
    registry = build_registry(root, corpus_root=corpus_root)
    errors = validate("corpus-registry", registry)
    if errors:
        raise ValueError(f"registry không khớp packages/schemas/corpus/corpus-registry.schema.json: {errors}")
    out = out if out is not None else root / "data/public-corpus/registry.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(registry, indent=2, ensure_ascii=False) + "\n")
    return out


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Regenerate data/public-corpus/registry.json from the files on disk.")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()
    print(write_registry(args.root, args.out))
