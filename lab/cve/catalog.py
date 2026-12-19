"""H01 — the seven CVE metadata entries with provenance verified from original advisories.

Affected/fixed versions are taken from NVD / CERT-EU / vendor advisories, NOT from the
proposal. Notably go-jose's fix is 1.0.4 (the proposal's 1.0.5 was a Debian packaging
version, not the upstream fix). Precondition/root-cause/impact follow the Revised spec §12 D7.
`cwe` is the weakness the PRIMARY source assigns (NVD where NVD has one); where the report's own
failure-class taxonomy uses a different CWE for the same class, `note` says so instead of leaving
the two to be read as a contradiction. `inference` marks a value that no source states, so it is
never read as a source claim.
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
    cwe: str
    precondition: str
    root_cause: str
    impact: str
    note: str = ""  # optional provenance note (carried into dossier.provenance.note)
    # Dossier fields whose value is the student's own reading rather than a claim of any source, as
    # (field, why). The Revised spec §12 (row D7) asks the corpus to distinguish CNA/NVD claims from
    # student inference; `make_dossier` carries these into `provenance.inference`.
    inference: tuple[tuple[str, str], ...] = ()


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
        cwe="CWE-20",
        precondition="Attacker can supply an ECDH public point to a Bouncy Castle <=1.50 receiver.",
        root_cause="No point-on-curve validation before scalar multiplication.",
        impact="Private-key recovery through an invalid-curve CRT oracle.",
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
        cwe="CWE-20",
        precondition="JWE with an attacker-controlled epk is processed by go-jose <1.0.4.",
        root_cause="ECDH-ES skips the same-curve check on the ephemeral public key.",
        impact="Decryption oracle leading to static ECDH key recovery.",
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
            "https://www.chiark.greenend.org.uk/~sgtatham/putty/wishlist/vuln-p521-bias.html",
        ),
        cwe="CWE-338",
        precondition="PuTTY 0.68-0.80 signs with a P-521 key; about 60 signatures are observable.",
        root_cause="Deterministic nonce generation leaves the top 9 bits of the 512-bit nonce zero.",
        impact="ECDSA private-key recovery via lattice HNP; affected keys must be replaced.",
        note="NVD (primary) assigns CWE-338 (cryptographic weak PRNG); the report's failure-class "
             "taxonomy uses CWE-330 (insufficiently random values) for the biased-nonce class. "
             "NVD's structured range is 0.68 to before 0.81.",
    ),
    CveMeta(
        cve="CVE-2024-13176",
        component="OpenSSL",
        language="c",
        affected="1.0.2-<1.0.2zl / 1.1.1-<1.1.1zb / 3.0.0-<3.0.16 / 3.1.0-<3.1.8 / "
                 "3.2.0-<3.2.4 / 3.3.0-<3.3.3 / 3.4.0-<3.4.1",
        fixed="1.0.2zl, 1.1.1zb, 3.0.16, 3.1.8, 3.2.4, 3.3.3, 3.4.1",
        vuln_class="timing side-channel in ECDSA signing (~300ns; leaks when top word of inverted nonce is zero)",
        track="F",
        sources=(
            "https://nvd.nist.gov/vuln/detail/CVE-2024-13176",
            "https://openssl-library.org/news/secadv/20250120.txt",
            "https://groups.google.com/a/openssl.org/g/openssl-announce/c/kV3rF1Zd9RU",
        ),
        cwe="CWE-385",
        precondition="Local timing measurement of OpenSSL ECDSA signing on an affected build, especially P-521.",
        root_cause="Signing time varies with the top word of the nonce inverse.",
        impact="Partial nonce leakage; key recovery with enough local measurements.",
        note="NVD assigns CWE-385 (covert timing channel); the report's failure-class taxonomy uses "
             "CWE-208 (observable timing discrepancy) for the same timing class. The seven affected "
             "branches are NVD's structured ranges; the vendor advisory names the 3.0-3.4 fixes.",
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
        cwe="CWE-20",
        precondition="A SECT public key outside the prime-order subgroup is accepted by pyca/cryptography <46.0.5.",
        root_cause="Missing prime-order subgroup validation for binary (SECT) curves.",
        impact="Small-subgroup attack leaks key bits; ECDSA can be forged in the small subgroup.",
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
        cwe="CWE-347",
        precondition="node-forge 0.7.4-1.3.3 verifies an Ed25519 signature with S >= L.",
        root_cause="Non-canonical scalar S is accepted.",
        impact="Signature malleability; replay/dedup policy bypass, not private-key recovery.",
    ),
    CveMeta(
        cve="CVE-2019-9155",
        component="OpenPGP.js",
        language="javascript",
        affected="<=4.2.0",
        fixed="4.2.1",
        vuln_class="invalid-curve attack on ECDH decryption: forged messages + decryption feedback form a key-recovery oracle",
        track="D",
        sources=(
            "https://nvd.nist.gov/vuln/detail/CVE-2019-9155",
            "https://github.com/advisories/GHSA-77jf-fjjf-xcww",
        ),
        cwe="CWE-20",
        precondition="Attacker can submit forged OpenPGP messages with off-curve ECDH points and observe whether decryption succeeds or fails.",
        root_cause="Forged messages plus decryption feedback enabled an invalid-curve attack (point not validated against the expected curve).",
        impact="Application feedback turns malformed-point handling into a practical adaptive oracle for recovering the ECDH private key.",
        # NVD states only `versionEndIncluding = 4.2.0` and names no fix; OSV records `fixed 4.3.0` and
        # npm ships 4.2.1 and 4.2.2 in between, so 4.2.1 is the next release after the NVD bound, not a
        # value any source gives.
        inference=(
            ("fixed", "next release after the NVD upper bound 4.2.0; OSV GHSA-77jf-fjjf-xcww records the "
                      "fix as 4.3.0 and npm also ships 4.2.2 in between"),
        ),
    ),
]
