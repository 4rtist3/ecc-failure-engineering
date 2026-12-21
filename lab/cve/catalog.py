"""H01 — the seven CVE metadata entries with provenance verified from original advisories.

Affected/fixed versions are taken from NVD / CERT-EU / vendor advisories, NOT from the
proposal. Notably go-jose's fix is 1.0.4 (the proposal's 1.0.5 was a Debian packaging
version, not the upstream fix). Precondition/root-cause/impact follow the Revised spec §12 D7.
`cwe` is the value the dossier keeps — NVD's where the report adopts NVD's class, the report's own
taxonomy (`CWE-20`) for the four entries whose failure class is input validation. Every entry's `note`
names every CWE value the NVD record lists, the type (`Primary`/`Secondary`) of each weakness group and
the source that attributed it, so the two classifications are never read as a contradiction —
`lab/tests/test_cve_dossier.py` checks that promise against the seven committed NVD responses,
and derives from the same responses every structural claim a note makes (branch counts, bounds, the size
of an `affected` block, the references of one source), so a note cannot drift from the record it cites.
`inference` marks a value that no source states, so it is never read as a source claim; no entry declares
one today, because the one field that used to be the student's own reading (CVE-2019-9155's `fixed`) now
carries the value its own cited advisory states, and the lower bound of CVE-2026-33895's `affected` is
now sourced from CERT/CC VU#725167.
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
        note="The NVD record lists CWE-200 and CWE-310 (both NVD Primary); the report's failure-class "
             "taxonomy uses CWE-20 (improper input validation) for the missing-point-validation class.",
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
        note="The NVD record lists CWE-326 (NVD Primary, inadequate encryption strength); the report's "
             "failure-class taxonomy uses CWE-20 (improper input validation) for the missing-curve-check class.",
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
        note="The dossier keeps the value the NVD record lists: CWE-338 (cryptographic weak PRNG), "
             "assigned by NVD as Primary and repeated by `134c704f-9b21-4f2e-91b3-4a467353bcc0` as "
             "Secondary. The report's own failure-class taxonomy (§3.4, Lớp 3) uses CWE-330 "
             "(insufficiently random values) for the biased-nonce class, so §3.4 prints both codes. "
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
        note="The dossier keeps the value the NVD record lists: CWE-385 (covert timing channel), "
             "attributed to the OpenSSL CNA as Secondary. The report's own failure-class taxonomy "
             "(§3.4, Lớp 4) uses CWE-208 (observable timing discrepancy) for the same timing class, so "
             "§3.4 prints both codes. The seven affected branches and the seven fixes are NVD's "
             "structured ranges: each match runs from `versionStartIncluding` to `versionEndExcluding`, "
             "and each fix is the upper bound of its branch.",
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
        impact="Small-subgroup attack on the SECT curves: an order-2 public key outside the prime-order "
               "subgroup is accepted, so ECDH leaks the parity of the private scalar and, for an odd scalar, "
               "yields the all-zero shared secret (a session key derived from it is fully known); ECDSA "
               "signatures can be forged under an attacker-chosen order-2 public key, not under the victim's.",
        note="The NVD record lists CWE-345 (Secondary, the GitHub advisory) and CWE-354 (Secondary, "
             "`0b0ca135-0b70-47e7-9f44-1890c2a1c46c`); the report's failure-class taxonomy uses CWE-20 "
             "(improper input validation) for the missing-subgroup-validation class. The record's CPE "
             "configuration carries one match only, "
             "`cpe:2.3:a:cryptography.io:cryptography:*:*:*:*:*:python:*:*` (< 46.0.5): the Red Hat "
             "products come from the `affected` block that `0b0ca135-0b70-47e7-9f44-1890c2a1c46c` "
             "contributes (73 entries, all vendor Red Hat) and from its 23 Red Hat references.",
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
            "https://github.com/digitalbazaar/forge/security/advisories/GHSA-q67f-28xg-22rw",
        ),
        cwe="CWE-347",
        precondition="node-forge 0.7.4-1.3.3 verifies an Ed25519 signature with S >= L.",
        root_cause="Non-canonical scalar S is accepted.",
        impact="Signature malleability; replay/dedup policy bypass, not private-key recovery.",
        # The NVD record carries only the upper bound (versionEndIncluding 1.3.3) and names no fix. The
        # lower bound and the fix come from two other sources, and `note` says which — both raw responses
        # are committed evidence: `docs/report/verification/cert-2026-12-19/VU-725167.html` (CERT/CC) and
        # `docs/report/verification/ghsa-2026-12-19/GHSA-q67f-28xg-22rw.json` (the repository advisory,
        # which the NVD record itself lists twice).
        note="The dossier keeps the value the NVD record lists: CWE-347, assigned twice as Secondary — by "
             "the GitHub advisory (`security-advisories@github.com`) and by "
             "`0b0ca135-0b70-47e7-9f44-1890c2a1c46c`. The record's CPE configuration carries only the "
             "upper bound (versionEndIncluding 1.3.3) and names no fix; the lower bound `0.7.4` and the fix "
             "`1.4.0` come from CERT/CC VU#725167 (\"0.7.4 through 1.3.3 for Ed25519\", resolved in v1.4.0 "
             "released 2026-04-05) and from the repository advisory GHSA-q67f-28xg-22rw (`< 1.4.0`, first "
             "patched version 1.4.0, CWE-347).",
    ),
    CveMeta(
        cve="CVE-2019-9155",
        component="OpenPGP.js",
        language="javascript",
        affected="<=4.2.0",
        fixed="4.3.0",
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
        # The two version fields come from two different sources, and `note` says so rather than blending
        # them: NVD states only `versionEndIncluding = 4.2.0` and names no fix, OSV records `fixed 4.3.0`,
        # and npm ships 4.2.1 and 4.2.2 in between — so those two releases are affected per OSV and outside
        # NVD's bound. Both raw responses are committed evidence, next to the seven NVD ones:
        # `docs/report/verification/osv-2026-12-19/GHSA-77jf-fjjf-xcww.json` and
        # `docs/report/verification/npm-2026-12-19/openpgp-packument.json`.
        note="The NVD record lists CWE-327 (NVD Primary); the report's failure-class taxonomy uses CWE-20 "
             "(improper input validation) for the invalid-curve class. Versions come from two sources: NVD "
             "states only versionEndIncluding 4.2.0 and names no fix (its reference list points at the "
             "v4.3.0 release tag), while OSV GHSA-77jf-fjjf-xcww records `fixed 4.3.0`; npm ships 4.2.1 and "
             "4.2.2 in between, so those two releases are affected per OSV and outside NVD's bound — "
             "`affected` keeps NVD's bound and `fixed` keeps OSV's value instead of closing the gap silently.",
    ),
]
