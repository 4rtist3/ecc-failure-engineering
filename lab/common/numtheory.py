"""Small number-theory helpers (deterministic, lab use)."""

import math
import random

_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def crt(residues: list[int], moduli: list[int]) -> tuple[int, int]:
    """Solve x ≡ residues[i] (mod moduli[i]). Return (x, M) with M = lcm(moduli).

    Works for non-coprime moduli as long as the residues agree on shared factors;
    raises ValueError on any contradiction.
    """
    if len(residues) != len(moduli):
        raise ValueError("residues and moduli must be the same length")
    x, m = 0, 1
    for r, n in zip(residues, moduli):
        if n <= 0:
            raise ValueError("moduli must be positive")
        g = math.gcd(m, n)
        if (r - x) % g != 0:
            raise ValueError(f"no solution: {x} (mod {m}) vs {r} (mod {n})")
        lcm = m // g * n
        # combine: find x' ≡ x (mod m) and ≡ r (mod n)
        diff = (r - x) // g
        step = m // g
        inv = pow(step % (n // g), -1, n // g) if n // g > 1 else 0
        x = (x + m * (diff * inv % (n // g))) % lcm
        m = lcm
    return x % m, m


def is_probable_prime(n: int, rounds: int = 32) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    rng = random.Random(n)  # deterministic witnesses per n
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True
