"""H01 — the six CVE metadata entries with provenance verified from original advisories.

Affected/fixed versions are taken from NVD / CERT-EU / vendor advisories, NOT from the
proposal. Notably go-jose's fix is 1.0.4 (the proposal's 1.0.5 was a Debian packaging
version, not the upstream fix).
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class CveMeta:
    cve: str
    component: str
    language: str
    affected: str
    fixed: str
    vuln_class: str
    track: str  # D|E|F|G — the lab track whose failure class this CVE belongs to
    sources: tuple[str, ...]


CATALOG: list[CveMeta] = [
    CveMeta(
        cve="CVE-2015-7940",
        component="bouncycastle (bcprov-jdk15)",
        language="java",
        affected="<=1.50",
        fixed="1.51",
        vuln_class="invalid-curve ECDH: missing point-on-curve validation leaks EC private key",
        track="D",
        sources=(
            "https://nvd.nist.gov/vuln/detail/CVE-2015-7940",
            "https://bugzilla.redhat.com/show_bug.cgi?id=1276272",
        ),
    ),
    CveMeta(
        cve="CVE-2016-9121",
        component="go-jose (gopkg.in/square/go-jose.v1)",
        language="go",
        affected="<1.0.4",
        fixed="1.0.4",
        vuln_class="invalid-curve attack on ECDH-ES (JWE): no curve check on received public key",
        track="D",
        sources=(
            "https://nvd.nist.gov/vuln/detail/CVE-2016-9121",
            "https://go.googlesource.com/vulndb/+/a2c41878c4ef/data/reports/GO-2020-0010.yaml",
        ),
    ),
    CveMeta(
        cve="CVE-2024-31497",
        component="PuTTY",
        language="c",
        affected="0.68-0.80",
        fixed="0.81",
        vuln_class="biased ECDSA nonce on NIST P-521 (top 9 bits zero) -> key recovery via lattice (~60 sigs)",
        track="E",
        sources=(
            "https://nvd.nist.gov/vuln/detail/CVE-2024-31497",
            "https://cert.europa.eu/publications/security-advisories/2024-039/",
        ),
    ),
    CveMeta(
        cve="CVE-2024-13176",
        component="OpenSSL",
        language="c",
        affected="<3.0.16 / <3.1.8 / <3.2.4 / <3.3.3",
        fixed="3.0.16, 3.1.8, 3.2.4, 3.3.3, 3.4.1",
        vuln_class="timing side-channel in ECDSA signing (~300ns; leaks when top word of inverted nonce is zero)",
        track="F",
        sources=(
            "https://nvd.nist.gov/vuln/detail/CVE-2024-13176",
            "https://groups.google.com/a/openssl.org/g/openssl-announce/c/kV3rF1Zd9RU",
        ),
    ),
    CveMeta(
        cve="CVE-2026-26007",
        component="pyca/cryptography",
        language="python",
        affected="<46.0.5",
        fixed="46.0.5",
        vuln_class="missing subgroup validation for SECT (binary) curves -> small-subgroup / forged ECDSA",
        track="D",
        sources=(
            "https://nvd.nist.gov/vuln/detail/CVE-2026-26007",
            "https://github.com/pyca/cryptography/commit/0eebb9dbb6343d9bc1d91e5a2482ed4e054a6d8c",
        ),
    ),
    CveMeta(
        cve="CVE-2026-33895",
        component="node-forge",
        language="javascript",
        affected="0.7.4-1.3.3",
        fixed="1.4.0",
        vuln_class="Ed25519 verify accepts non-canonical scalar S >= L -> signature malleability",
        track="G",
        sources=(
            "https://nvd.nist.gov/vuln/detail/CVE-2026-33895",
            "https://kb.cert.org/vuls/id/725167",
        ),
    ),
]
