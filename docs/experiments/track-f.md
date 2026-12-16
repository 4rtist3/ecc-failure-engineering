# Track F — Timing side-channel

## Host limitation (read first)

The proposal requires a **Linux x86_64** host with core pinning and turbo disabled for faithful
CVE timing measurement. The original synthetic-control run was on **Apple M1 (arm64, macOS)**, timer `mach_absolute_time`
with resolution **41.67 ns/tick** (timebase 125/3). The OpenSSL adapter was run on an **aarch64 Linux** host with the ARM generic timer `cntvct_el0` at 25 MHz (**40 ns/tick**). Neither host had a core-pinning control, so
`environment.json` records `host_suitable_for_cve_timing=false`. We therefore run the **full
methodology on synthetic controls** and **do not** claim a real-CVE measurement; the real-host
measurement is left incomplete (a future Linux x86_64 host / M8 historical corpus). Every number
below is in ns (ticks converted via the timebase), labelled synthetic.

## What is and is not measured (honest scope)

| Claim | Status |
|---|---|
| Real OpenSSL ECDSA signing timed on a **vulnerable (3.0.15)** and a **patched (3.0.16)** build (CVE-2024-13176) | **Measured** (`lab/track_f/openssl_adapter.py`, builds from `deploy/docker/openssl.Dockerfile`, P-521) |
| Counter | ARM generic timer `cntvct_el0` (aarch64) or `clock_gettime`; coarse, **NOT RDTSC**, not a cycle counter |
| `host_suitable_for_cve_timing` | **false** (ARM host, no pinning/turbo control) |
| Level | **detection only**: do the two builds' sign-time distributions differ? |
| Key extraction / HNP recovery from real OpenSSL timings | **Not done, not claimed** (`key_extraction_attempted=false`, `key_recovered=false`) |

`collector.collect_openssl_record()` emits this as one labelled record (`level=detection`,
`not_rdtsc=true`, `counter_source`, `host_suitable_for_cve_timing=false`). A real reproduction needs an
x86_64 host with RDTSC, a pinned core and ~10^5+ signatures.

The record is committed and reproducible with one command: `make track-f-openssl` runs the adapter inside
the `ecclab/openssl` image (both builds from sha256-pinned tarballs) and writes
`data/public-corpus/D6/openssl-cve-2024-13176-timing.json` (label `real-measurement-detection-level`).

**`make cycle TRACK=F` is NOT this measurement.** The cycle loop (`run_track` F) times the **synthetic probe**
(`lab/track_f/probe/probe.c`, target `vuln` ↔ `ct`, no EC arithmetic) so that vulnerable → fixed → re-attack
closes with an identical attack; the run manifest says exactly that (`build: lab/track_f/probe/probe.c …`,
`curve: none (synthetic timing target…)`).

**Measured result (null):** on the real OpenSSL 3.0.15 (vulnerable) vs 3.0.16 (patched) P-521 signing builds, vuln ≈ patched — no detectable difference at this detection level (`detectable=false`: median 5.158 ms vs 5.152 ms per signature, 3000 signatures per build, a 0.10 % gap whose p10–p90 spreads overlap; aarch64 `cntvct_el0`, 40 ns/tick — record `data/public-corpus/D6/openssl-cve-2024-13176-timing.json`, 2026-12-16), so we claim neither that CVE-2024-13176 is nor is not observable here.

The "synthetic controls" below remain synthetic calibration, separate from this OpenSSL measurement.

## F01 — Standardized host + calibration

| Field | Value |
|---|---|
| Host | Darwin arm64 (Apple M1) |
| Timer | `mach_absolute_time`, 41.67 ns/tick |
| Compiler | Apple clang (`-O2`) |
| Suitable for CVE timing | **false** (not Linux x86_64; coarse timer; no pinning) |

The probe times only the target region in C; min-estimate over inner repeats reduces scheduler
noise; IO/log is outside the timed region.

## F02–F03 — Native probe + controls

Two synthetic targets: **vuln** (work depends on the secret bit — a data-dependent branch) and
**ct** (constant-time, same work). Controls (`lab/track_f/controls.py`):

| Control | median bit=0 | median bit=1 | separation | vs resolution |
|---|---|---|---|---|
| positive (vuln) | 4375 ns | 8791 ns | **4416 ns** | ~106× the 41.67 ns resolution → detectable |
| negative (ct) | — | — | **0 ns** | no separation |

The positive signal is ~µs, far above the timer resolution, proving the method is sensitive
enough for the question. This is a **synthetic** calibration signal, **not** a CVE reproduction.

## F04–F05 — Collection + statistics

Collection (`experiments/collect_run.py`) uses interleaved class order to cancel slow drift, keeps
every raw trace, and fixes the exclusion rule (`ns<=0`) before the run; the manifest carries
build/host/time/source. Analysis (`analysis.py`) decides detection by **effect size + CI first**,
p-value second:

| Target | effect size | CI of median diff | Mann–Whitney p | FP / FN | detected |
|---|---|---|---|---|---|
| vuln | 2.0 | [4375, 4458] ns (excludes 0) | ~1e-28 | 0.0 / 0.0 | **yes** |
| ct | ~0 | contains 0 | n.s. | — | **no** (sensitivity limit ≈ 42 ns) |

A null result (ct) is reported with its sensitivity limit; we do **not** conclude "no leakage"
from p>0.05.

## F06 — Leak translator + HNP gate

The channel is threaded end-to-end on synthetic data: each ECDSA signature is generated with its
nonce's top bit equal to a secret class bit, and the probe leaks that bit. `identify_leak`
**verifies** on a holdout (≥0.9) that the timing classifier predicts the **truth MSB** before
trusting the leak as `nonce_msb`. Then `to_constraint_and_recover` predicts each nonce's MSB **from
timing**, selects the signatures predicted to have a zero top band (the biased subset), and feeds
**only those** to the M6 HNP lattice (`lab.track_e.recover_msb`) — so the key recovery consumes the
timing observation, not a fresh unrelated set (`timing_threaded=true`). An unverified or inverse-k
leak never opens the gate (`detection_only`); the constant-time (unpredictable) traces fail
validation and stay gated. Everything is **synthetic** — the timing signal is a calibrated branch,
not a real CVE channel. See [docs/adr/0010-track-f-timing.md](../adr/0010-track-f-timing.md).

## F07 — Fixed re-test + two-level conclusion

The constant-time build re-tested on the same host/budget reports **two independent levels**:

| Level | Result |
|---|---|
| leakage detection | not_detected (sensitivity limit ≈ 42 ns) |
| key recovery | not_attempted (gate closed, no validated leak) |

`p>0.05` does not prove the absence of leakage; the result is bounded by the timer resolution and
trial count. Synthetic and real measurement are kept separate — **the real-CVE host measurement is
not done here** (host limitation); it remains open for a Linux x86_64 host.
