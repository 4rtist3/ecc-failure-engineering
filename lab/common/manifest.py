"""Run manifest: list every artifact of a run with SHA-256 and size; verify later."""

import json
import os
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from lab.common.environment import git_commit
from lab.common.hashing import sha256_file
from lab.common.schemas import validate

MANIFEST_NAME = "manifest.json"
_MEDIA = {".json": "application/json", ".jsonl": "application/x-ndjson", ".md": "text/markdown",
          ".log": "text/plain", ".csv": "text/csv", ".txt": "text/plain", ".png": "image/png"}
_ZERO = "0" * 64


@dataclass
class RunMeta:
    run_id: str
    track: str
    profile: str
    source_type: str
    curve: str
    build: str
    seed: int
    sample_count: int
    status: str
    outcome: str | None
    budget_seconds: float
    seed_policy: str


_DIGEST_PREFIX = "DOCKER_IMAGE_DIGEST_"


def image_digests(env: dict | None = None) -> dict[str, str]:
    """service -> image digest from DOCKER_IMAGE_DIGEST_<SERVICE> (the compose stack passes them in).

    `DOCKER_IMAGE_DIGEST_LAB_RUNNER` -> service "lab-runner". Empty values are skipped.
    """
    env = os.environ if env is None else env
    return {k[len(_DIGEST_PREFIX):].lower().replace("_", "-"): v.strip()
            for k, v in sorted(env.items()) if k.startswith(_DIGEST_PREFIX) and v.strip()}


def _inside(run_dir: Path, path: Path) -> bool:
    return path.resolve().is_relative_to(run_dir.resolve())


def _listed_files(run_dir: Path) -> list[Path]:
    return sorted(
        p for p in run_dir.rglob("*") if (p.is_file() or p.is_symlink()) and p.name != MANIFEST_NAME
    )


def write_manifest(run_dir: Path, meta: RunMeta) -> Path:
    artifacts = []
    for path in _listed_files(run_dir):
        rel = path.relative_to(run_dir).as_posix()
        safe = _inside(run_dir, path) and path.is_file()
        artifacts.append({
            "artifact_id": rel.replace("/", "."),
            "relative_path": rel,
            "sha256": sha256_file(path) if safe else _ZERO,
            "size": path.stat().st_size if safe else 0,
            "media_type": _MEDIA.get(path.suffix, "application/octet-stream"),
        })
    manifest = {**asdict(meta), "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                # same commit policy as the aggregate manifest, so a run directory is self-describing
                "git_commit": git_commit()[0],
                "artifacts": artifacts}
    if images := image_digests():  # additive: omitted when the stack passed no digests
        manifest["images"] = images
    out = run_dir / MANIFEST_NAME
    out.write_text(json.dumps(manifest, indent=2) + "\n")
    return out


def verify_manifest(run_dir: Path) -> list[str]:
    """Return problems found; an empty list means the run directory matches its manifest."""
    path = run_dir / MANIFEST_NAME
    if not path.is_file():
        return [f"missing manifest: {path}"]
    try:
        manifest = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        return [f"manifest is not JSON: {exc}"]
    errors = [f"schema: {e}" for e in validate("run-manifest", manifest)]
    listed = set()
    outside: set[str] = set()  # rel paths already reported as outside the run dir
    for art in manifest.get("artifacts", []):
        rel = str(art.get("relative_path", ""))
        target = run_dir / rel
        try:
            inside = not Path(rel).is_absolute() and _inside(run_dir, target)
        except ValueError:
            # A path the OS refuses to stat (a NUL byte, say) is neither inside nor outside the run dir — it is
            # not a usable path at all. `verify_manifest` answers with a list of problems, so it reports this
            # one instead of raising out of the middle of the loop.
            errors.append(f"{rel}: invalid path")
            continue
        if not inside:
            errors.append(f"{rel}: outside run dir")
            outside.add(rel)
            continue
        listed.add(target.resolve())
        if not target.is_file():
            errors.append(f"{rel}: missing")
            continue
        if sha256_file(target) != art.get("sha256") or target.stat().st_size != art.get("size"):
            errors.append(f"{rel}: hash or size mismatch")
    for p in _listed_files(run_dir):
        rel = p.relative_to(run_dir).as_posix()
        if not _inside(run_dir, p):
            if rel not in outside:  # exact path match: `a/b` is never silenced by an error about `a/bc`
                outside.add(rel)
                errors.append(f"{rel}: outside run dir")
        elif p.resolve() not in listed:
            errors.append(f"{rel}: unlisted file")
    return errors
