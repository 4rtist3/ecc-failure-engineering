"""Build the Track G acceptance matrix: each fixture under each verifier adapter."""

from lab.track_g.adapters import run_adapter


def matrix(fixtures: list[dict], adapters: dict) -> list[dict]:
    rows = []
    for f in fixtures:
        for name, fn in adapters.items():
            rows.append({"fixture_id": f["id"], "class": f["class"], "adapter": name,
                         "verdict": run_adapter(fn, f)})
    return rows
