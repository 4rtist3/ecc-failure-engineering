"""One order policy for every Track D solver: one point per order, one classification of the answers.

Both the toy solver (`solve_d`) and the P-256 solver (`solve_d_p256`) ask the oracle for the guesses
0..r-1 of every small-order point and must classify the answers the same way:

    exactly one accepting guess → PINNED    (d mod r is known, goes into the CRT)
    two or more                 → AMBIGUOUS (an x-only receiver cannot tell +d from -d) — never guessed
    none                        → REJECTED  (the receiver validated the point and refused it)

The duplicate-order rule matters for the CRT: two points of the same order give two residues modulo
the same r, which cannot be combined, so a repeated order is a loud error instead of a silent
overwrite (toy solver) or a silent skip (P-256 subprocess path).
"""

from lab.track_d.oracle_client import OracleBudgetExceeded


def collect(query, points, *, stop: type[BaseException] | tuple[type[BaseException], ...] = OracleBudgetExceeded) -> dict[int, list[int]]:
    """`points`: iterable of `(P, r)`. Returns `{order: [accepting guesses]}`.

    `stop` ends the collection and keeps what was already collected, so a solver whose oracle budget
    ran out still reports its partial residues; pass `stop=()` for a caller that must see the
    exception itself. A repeated order raises ValueError.
    """
    residues: dict[int, list[int]] = {}
    try:
        for P, r in points:
            r = int(r)
            if r in residues:
                raise ValueError(f"duplicate order {r}: one point per order keeps the CRT moduli coprime")
            residues[r] = [g for g in range(r) if query(P, g)]
    except stop:
        pass
    return residues


def classify(residues: dict[int, list[int]]) -> tuple[dict[int, int], list[int], list[int]]:
    """Split `{order: hits}` into `(pinned {order: d mod order}, ambiguous [orders], rejected [orders])`."""
    pinned = {r: hits[0] for r, hits in sorted(residues.items()) if len(hits) == 1}
    ambiguous = sorted(r for r, hits in residues.items() if len(hits) > 1)
    rejected = sorted(r for r, hits in residues.items() if not hits)
    return pinned, ambiguous, rejected
