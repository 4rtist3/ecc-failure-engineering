"""CVE-2024-13176 — OpenSSL ECDSA timing side-channel (~300 ns). Maps to Track F.

LITERATURE ONLY: a faithful measurement needs a Linux x86_64 host with core pinning and turbo
disabled (ADR 0010). Nothing in this module pins a core or switches turbo off, so it does NOT
measure — whatever the host is (the author's arm64 machines, an x86_64 CI runner). The host flag
and the reason are reported from the live host, never assumed. The Track F methodology (controls,
effect size/CI, HNP threading) is established on synthetic controls in M7; the OpenSSL
vuln-vs-fixed timing pair that Track F did measure on an aarch64 host (no detectable difference)
is recorded by `make track-f-openssl` in data/public-corpus/D6/openssl-cve-2024-13176-timing.json.
"""

import json


def attempt() -> dict:
    """No measurement here; record the honest literature-only status with a reason that describes THIS host."""
    from lab.track_f.environment import describe_timing_host

    host = describe_timing_host()
    suitable = bool(host.get("host_suitable_for_cve_timing", False))
    if suitable:
        reason = ("not measured here: this host is Linux x86_64 but nothing in this module pins the core or "
                  "disables turbo, so a ~300 ns ECDSA timing would not be faithful (ADR 0010).")
    else:
        reason = (f"host {host['host']['machine']} not suitable for ~300 ns ECDSA timing (ADR 0010): "
                  "needs Linux x86_64, core pinning, turbo off. Not measured here.")
    return {
        "tier": "literature_only",
        "component": "OpenSSL (ECDSA inversion timing)",
        "ok": False,
        "host_suitable_for_cve_timing": suitable,
        "reason": reason,
    }


if __name__ == "__main__":
    print(json.dumps(attempt(), indent=2))
