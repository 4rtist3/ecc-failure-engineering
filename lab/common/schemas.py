"""Validate data against the shared JSON schemas in packages/schemas."""

import json
from functools import cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

SCHEMA_ROOT = Path(__file__).resolve().parents[2] / "packages" / "schemas"
FILES = {
    "swap-order": "order/swap-order.schema.json",
    "order-payload": "envelope/order-payload.schema.json",
    "run-manifest": "run/run-manifest.schema.json",
    "evidence-artifact": "evidence/evidence-artifact.schema.json",
    "corpus-registry": "corpus/corpus-registry.schema.json",
    "cve-dossier": "cve/cve-dossier.schema.json",
}


_FORMATS = FormatChecker()


@_FORMATS.checks("uint256")
def _is_uint256(value: object) -> bool:
    if not isinstance(value, str) or not value.isascii() or not value.isdigit():
        return True  # type/pattern errors are reported by their own keywords
    return int(value) < 2**256


@cache
def _registry() -> tuple[Registry, dict[str, dict]]:
    schemas = {name: json.loads((SCHEMA_ROOT / rel).read_text()) for name, rel in FILES.items()}
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas.values())
    return registry, schemas


def validate(name: str, data: object) -> list[str]:
    """Return a list of error messages; empty means valid."""
    registry, schemas = _registry()
    if name not in schemas:
        raise KeyError(f"unknown schema: {name}")
    validator = Draft202012Validator(
        schemas[name], registry=registry, format_checker=_FORMATS
    )
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in validator.iter_errors(data)]
