# Gate Q4 (Track D + Track G) — M5

Ngày: 2026-12-02. Nhánh `m5`. Chạy: `make test-m5` (45 test Python cho D/G/baseline B + 4 test Foundry replay) và `make test` (toàn repo).

**Trạng thái Q4 tổng:** CONDITIONAL — Track D và Track G đạt; Track E (M6) và Track F (M7) chưa làm. Q4 chỉ PASS khi đủ cả bốn track.

## Nghiệm thu Track D (03 §7 Track D)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | D4 có valid controls + lớp invalid/subgroup theo từng curve | `test_track_d_generator.py`; `data/public-corpus/D4/points.json` | PASS |
| 2 | Target vulnerable cho observable đúng threat model; debug không cấp cho solver | `oracle_runner` chỉ phát accept/reject; truth 0700 | PASS |
| 3 | Ghi tổng query, ambiguity, số candidate, phạm vi suy ra | `metrics.oracle_queries`, `candidate.detail.residues/ambiguous` | PASS |
| 4 | Full key chỉ công nhận khi evaluator xác minh; partial ghi riêng | `evaluate_key_recovery` (dG==Q + fingerprint); solver báo `d=null` khi thiếu | PASS |
| 5 | Fixed chặn input sai trước sensitive op, valid vẫn chạy | `test_track_d_oracle.py` (fixed reject + honest path accept) | PASS |
| 6 | Tách ảnh hưởng confidentiality envelope vs quyền ký ví | `run_d.compare(...)["impact"]`; `docs/experiments/track-d.md` §D05 | PASS |

Run thật: vulnerable recover 5/5 residue trong 111 query → `recovered`; fixed → `not_recovered`.

## Nghiệm thu Track G (03 §7 Track G)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | Mọi adapter so cùng input bytes/message/scheme/curve | `gen_mutations.py` (cùng message_hex); `test_track_g_mutations.py` | PASS |
| 2 | Matrix accept/reject/error/n_a; error/crash không là reject | `adapters.run_adapter` (crash→error); `test_track_g_adapters.py` | PASS |
| 3 | Taxonomy tách malformed/non-canonical/malleable/invalid | `docs/experiments/track-g.md` §G01; 6 lớp fixture | PASS |
| 4 | Replay/authorization có bằng chứng state on-chain trước/sau | `contracts/test/trackg/Replay.t.sol` (4 test) | PASS |
| 5 | Fixed policy chặn ca sai, giữ valid, chống replay theo nonce | `run_g.before_after` (closed=malleable, regressions=[]); Router nonce | PASS |
| 6 | Không gọi biến thể chữ ký là ký thông điệp mới nếu không có bằng chứng | ADR 0008; bypass chỉ kết luận khi state đổi | PASS |

## Baseline B (L07 phần B)

Pohlig–Hellman trên curve order mịn (65296 = 16·7·11·53) recover DLP, xác minh `dG==Q` độc lập; domain validation chặn điểm invalid. `test_baseline_b.py` PASS.

## Còn thiếu cho Q4 đầy đủ

- Track E (HNP / nonce leak) — M6.
- Track F (timing) — M7, cần host Linux x86_64.
