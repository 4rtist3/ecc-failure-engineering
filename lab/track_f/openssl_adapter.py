"""Track F: ECDSA-sign timing on a VULNERABLE vs a PATCHED OpenSSL build (CVE-2024-13176).

DETECTION LEVEL ONLY. CVE-2024-13176 is a timing side channel in ECDSA signing (3.0.15 vulnerable,
3.0.16 fixed). A real key-extraction needs a cycle-accurate counter (x86 RDTSC) on a pinned core and
many thousands of signatures fed to an HNP solver. Here we only time `EVP_DigestSign` per build with a
native C bench (`probe/ossl_sign_bench.c`) using the host's coarse counter (aarch64 `cntvct_el0` or
clock_gettime) and report whether the two builds' distributions differ. This is NOT RDTSC and
recovers NO key. The two builds come from deploy/docker/openssl.Dockerfile (`$ECCLAB_OPENSSL_ROOT`).
"""

import json
import os
import subprocess
from pathlib import Path
from statistics import median

from lab.track_f.environment import compiler_command

BENCH_SRC = Path(__file__).resolve().parent / "probe" / "ossl_sign_bench.c"
BUILDS = ("vuln", "patched")


def openssl_root() -> Path:
    return Path(os.environ.get("ECCLAB_OPENSSL_ROOT", "/opt"))


def builds_available(root: Path | None = None) -> bool:
    root = root or openssl_root()
    return all((root / f"openssl-{b}" / "lib" / "libcrypto.so").exists() or (root / f"openssl-{b}" / "lib" / "libcrypto.so.3").exists() for b in BUILDS)


def compile_bench(prefix: Path, out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    cmd = compiler_command().split() + [
        "-O2", f"-I{prefix}/include", "-o", str(out), str(BENCH_SRC),
        f"-L{prefix}/lib", f"-Wl,-rpath,{prefix}/lib", "-lcrypto",
    ]
    subprocess.run(cmd, check=True, capture_output=True, timeout=300)
    return out


def summarize(ticks: list[int], counter_hz: int) -> dict:
    """Median / p10 / p90 of the tick samples.

    An empty sample, a non-positive counter frequency or a non-positive tick is a FAILED measurement,
    not a zero: it raises instead of inventing a number that `detect_difference` would then compare.
    A build whose ticks are all 0 means the bench timed nothing (broken counter, or a build that failed
    to link); it used to come out as `median_ns == 0`, which leaves `relative_diff` undefined while
    `exceeds_tick` / `detectable` can still be true.
    """
    if not ticks:
        raise ValueError("summarize needs at least one tick sample")
    if counter_hz <= 0:
        raise ValueError(f"counter_hz must be positive, got {counter_hz}")
    if any(t <= 0 for t in ticks):
        raise ValueError(f"every tick sample must be positive (a non-positive tick is a failed measurement): "
                         f"min={min(ticks)} over {len(ticks)} samples")
    s = sorted(ticks)
    n = len(s)
    ns = 1e9 / counter_hz
    return {
        "n": n,
        "median_ticks": median(s),
        "p10_ticks": s[n // 10],          # n // 10 and (9n) // 10 are both <= n-1 for every n >= 1
        "p90_ticks": s[(9 * n) // 10],
        "median_ns": median(s) * ns,
        "tick_resolution_ns": ns,
    }


def measure_build(prefix: Path, iters: int, workdir: Path) -> dict:
    exe = compile_bench(prefix, workdir / f"bench-{prefix.name}")
    out = subprocess.run([str(exe), str(iters)], check=True, capture_output=True, text=True, timeout=600)
    raw = json.loads(out.stdout)
    st = summarize(raw["ticks"], raw["counter_hz"])
    st.update({"openssl": raw["openssl"], "counter": raw["counter"], "counter_hz": raw["counter_hz"]})
    return st


def measure_both(iters: int = 3000, root: Path | None = None, workdir: Path | None = None) -> dict:
    """{'vuln': stats, 'patched': stats}; raises if either build is missing (never fakes one)."""
    root = root or openssl_root()
    if not builds_available(root):
        raise FileNotFoundError(f"need both OpenSSL builds under {root} (build deploy/docker/openssl.Dockerfile)")
    workdir = workdir or Path(os.environ.get("TMPDIR", "/tmp")) / "track_f_ossl"
    return {b: measure_build(root / f"openssl-{b}", iters, workdir) for b in BUILDS}


def detect_difference(stats: dict) -> dict:
    """Detection-level comparison of the median sign time. `detectable` = the gap exceeds both the
    counter tick and the builds' own p10..p90 spread overlap-free test (conservative)."""
    v, p = stats["vuln"], stats["patched"]
    diff_ns = v["median_ns"] - p["median_ns"]
    tick = max(v["tick_resolution_ns"], p["tick_resolution_ns"])
    disjoint = v["p10_ticks"] * 1.0 > p["p90_ticks"] * v["counter_hz"] / p["counter_hz"] or \
        p["p10_ticks"] * 1.0 > v["p90_ticks"] * p["counter_hz"] / v["counter_hz"]
    # A zero median is a failed measurement (see `summarize`), never a detection: injected/cached stats
    # can still reach this function, so the verdict does not depend on that guard alone.
    measured = v["median_ns"] > 0 and p["median_ns"] > 0
    return {"median_diff_ns": diff_ns, "relative_diff": diff_ns / p["median_ns"] if p["median_ns"] else None,
            "exceeds_tick": abs(diff_ns) > tick, "p10_p90_disjoint": disjoint,
            "detectable": measured and abs(diff_ns) > tick and disjoint}
