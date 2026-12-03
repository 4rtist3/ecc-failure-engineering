# Gate Q3 — Corpus & tái lập (M8)

Ngày: 2026-12-03. Nhánh `m8`. Registry: `data/public-corpus/registry.json`
(sinh bởi `lab/corpus/registry.py`).

## Nghiệm thu (REQ-18 / L04 / EV11)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | Registry phủ đủ D1–D7 | `test_registry_has_all_seven` | PASS |
| 2 | Mỗi corpus có nhãn ∈ {historical, synthetic, ctf-style} | `CORPUS_LABELS`, schema enum | PASS |
| 3 | SHA-256 + size mọi artifact có trên đĩa khớp | `test_sha256_matches_disk` | PASS |
| 4 | Nhãn ngoài enum bị từ chối | `test_label_enum_rejects_unknown` + schema | PASS |
| 5 | D7 = sáu dossier historical, truy được provenance | `D7/*.json`, label historical | PASS |
| 6 | Tái lập: `run_h --live` sinh lại dossier + registry | `run_h.run(live)` | PASS |

## Phân nhãn corpus
- **synthetic:** D1 (toy curves), D2 (golden EIP-712), D3 (biased-nonce ECDSA), D4 (invalid-curve
  points), D6 (timing traces).
- **ctf-style:** D5 (verifier/signature mutations).
- **historical:** D7 (sáu hồ sơ CVE).

## Q3 tổng
**PASS** cho phần corpus/registry của M8 (D1–D7 đủ nhãn, băm khớp, tái lập được).
