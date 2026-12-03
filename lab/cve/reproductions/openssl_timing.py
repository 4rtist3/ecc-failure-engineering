"""CVE-2024-13176 — OpenSSL ECDSA timing side-channel (~300 ns). Maps to Track F.

LITERATURE ONLY: a faithful measurement needs a Linux x86_64 host with core pinning and turbo
disabled (ADR 0010); this project's host is Apple M1 arm64 with a 41.67 ns timer and no
pinning, so the ~300 ns signal is below what we can resolve. We do NOT measure it here. The
Track F methodology (controls, effect size/CI, HNP threading) is established on synthetic
controls in M7; the real OpenSSL measurement remains open for a suitable host.
"""

import json


def attempt() -> dict:
    """No measurement on this host; record the honest literature-only status with the reason."""
    from lab.track_f.environment import describe_timing_host

    host = describe_timing_host()
    return {
        "tier": "literature_only",
        "component": "OpenSSL (ECDSA inversion timing)",
        "ok": False,
        "host_suitable_for_cve_timing": host.get("host_suitable_for_cve_timing", False),
        "reason": ("host M1 arm64 not suitable for ~300 ns ECDSA timing (ADR 0010): "
                   "needs Linux x86_64, core pinning, turbo off. Not measured here."),
    }


if __name__ == "__main__":
    print(json.dumps(attempt(), indent=2))
