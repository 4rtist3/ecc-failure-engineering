# ecc-failure-engineering

Topic 14 — ECC Cryptanalysis, Work Factor, Invalid-Curve and CVE Failure Engineering (NT2205, cao học).
Một sàn swap Web3 cục bộ có chủ đích cài lỗi ECC theo từng profile; tấn công, đổi profile, tấn công lại.

Mọi thứ chạy trong Docker. `make test` chạy bộ test trong container (pytest + slow, forge, DApp vitest + typecheck, packages, backend unit); backend live (anvil + Postgres thật) nằm ở `make test-backend` — CI chạy cả hai. Kịch bản demo: `docs/demo/demo-15-20.md`.

Vận hành: user nên ở nhóm `docker` (`sudo usermod -aG docker $USER`, đăng nhập lại) — `make doctor` kiểm tra socket; nếu không, Makefile tự dùng `sudo docker` và vẫn giữ uid của người gọi. Edge chỉ publish trên loopback (`https://127.0.0.1:8443`); demo từ máy khác: `make lab-up EDGE_BIND=0.0.0.0`. Không container nào của stack ra được Internet: các mạng trừ `edge` đều internal; mạng `edge` là mạng không-internal duy nhất (Docker không publish port cho container chỉ gắn mạng internal), chỉ chứa nginx edge và tắt masquerade.

## 1. Kiến trúc: 5 vùng tin cậy

```
 Z1 Người dùng          Biên            Z2 Backend (tin cậy một phần)        Z3 Chuỗi
 DApp + ví EOA  --HTTPS-> edge nginx -> api ----------------------------+     chain (anvil) + deployer
 (secp256k1,     :8443     [edge,front]  [front,app,rpc]               |     Router / Pool / Token
  JWT login)     (cổng     /orders /quote /receiver-key /auth/*        +---> [rpc, internal]
                 duy nhất  relayer [app,rpc]  indexer [app,rpc]        |
                 publish)       |                                      |
                                v                                      |
 Z5 Lưu trữ  [app, internal]  Postgres (1 schema / profile), secret theo service, corpus, evidence, telemetry
 Z4 Lab      [lab]            lab-runner (tấn công, evaluator) + dashboard chỉ đọc; deploy/profiles/<p>.yaml
```

| Vùng | Thành phần (compose) | Mạng | Ghi chú |
|---|---|---|---|
| Z1 | DApp (React + wagmi), ví EOA | edge (từ ngoài) | Không giữ private key, không có nút bật/tắt lỗi |
| Z2 | `edge` (nginx), `api`, `relayer`, `indexer` | edge, front, app, rpc | api: JWE P-256, verifier lệnh, JWT ES256. Relayer chỉ đọc `relayer.key` (ro) |
| Z3 | `chain` (anvil), `deployer` (one-shot) | rpc (internal) | Router tự xác minh, không tin backend |
| Z4 | `lab-runner`, `dashboard` | lab (+rpc cho lab-runner; không nối front/edge) | Không mount secret; dashboard chỉ đọc evidence |
| Z5 | `db` (Postgres), corpus, evidence | app (internal) | Truth chỉ evaluator đọc; log JSON đã lọc secret |

`front`, `app`, `rpc`, `lab` là mạng internal; chỉ `edge` publish cổng (8443, loopback). Một stack tham số hóa bởi `PROFILE`
(`COMPOSE_PROJECT_NAME=ecclab-<profile>`): hai profile không bao giờ trộn. Sơ đồ chi tiết:
`docs/report/figures/architecture-zones.png` (sinh bởi `lab/reporting/architecture.py`); sơ đồ triển khai hoàn chỉnh
đọc trực tiếp từ compose (container × mạng, cổng, secret, topology dev/E2E trên host):
`docs/report/figures/system-topology.png` (sinh bởi `lab/reporting/topology.py`, test `lab/tests/test_topology_figure.py`).

Ba ngữ cảnh ECC thật: ví/lệnh swap (secp256k1, EIP-712) · kênh lệnh mã hóa (P-256 ECDH-ES/JWE) · token API (JWT ES256 qua `/auth/challenge` + `/auth/token`, chữ ký EIP-191 của ví).

## 2. Profile và control

Mỗi profile lỗi tắt đúng một control (`deploy/profiles/<profile>.yaml`; `disabled_controls` được kiểm chéo với tham số).

| Profile | Control tắt | Track |
|---|---|---|
| `standard`, `fixed` | không | — |
| `D_missing_validation` | `SEC-C01` | D |
| `E_nonce_bias` | `SEC-N01` | E |
| `F_vulnerable_build` | `SEC-F01` | F |
| `G_weak_policy` | `SEC-V01` | G |

Control không bao giờ tắt: `SEC-L01` (nonce/domain ở Router), `SEC-E01` (manifest + hash + tách ground truth), `SEC-S01` (secret mount theo service).

## 3. Bản đồ Revised → repo

Bản chuẩn: `docs/spec/Topic_14_ECC_Cryptanalysis_Work_Factor_Invalid_Curve_CVE_Revised.docx`. Cây thư mục không đổi theo §18, chỉ ánh xạ.

| Revised | Nội dung | Nằm ở |
|---|---|---|
| §1 chuỗi mô hình | System → Asset/Key → Threat → Requirement → Curve → Implementation → Evidence → Mitigation → Re-test | `ontology/system.yaml` (`chain`), tab "Kết quả lab" |
| §3 System context | sàn swap, ba ngữ cảnh ECC | `apps/`, `services/backend/`, `contracts/` |
| §4 Work factor | baseline ECDLP / invalid-curve / nonce reuse | `lab/baselines/`, `lab/work_factor.py` |
| §5 Unsafe curves | corpus D1 (curve dạy học), D2 (benchmark), D4 (điểm) | `data/public-corpus/D1`, `D2`, `D4` |
| §6 Invalid-curve | Track D | `lab/track_d/`, `docs/experiments/track-d.md` |
| §7 Nonce failures | Track E, HNP/lattice, RFC 6979, on-chain | `lab/track_e/`, `docs/experiments/track-e.md`, `track-e-plus.md` |
| §8 Side channel | Track F | `lab/track_f/`, `docs/experiments/track-f.md` |
| §9 Signature/token verify | Track G, JWT ES256 | `lab/track_g/`, `services/backend/src/auth/`, `docs/experiments/track-g.md` |
| §10 CVE matrix | 7 dossier CVE | `data/public-corpus/D7/`, `lab/cve/`, `docs/experiments/track-h.md` |
| §12 Corpus | D1–D8 | `data/public-corpus/`, `registry.json` |
| §13 Evaluation | manifest, truth isolation, độc lập cross-check | `lab/evaluator/`, `docs/experiments/truth-isolation.md` |
| §18 Repo structure | | bảng này |

CVE trong D7: CVE-2015-7940, CVE-2016-9121, CVE-2019-9155, CVE-2024-13176, CVE-2024-31497, CVE-2026-26007, CVE-2026-33895.

## 4. Track ↔ thành phần ↔ profile

| Track | Thành phần hệ thống | Profile lỗi | Control | Nhãn lỗi → `fixed` | Giới hạn trung thực |
|---|---|---|---|---|---|
| D | receiver ECDH trong `api` | `D_missing_validation` | `SEC-C01` | `recovered` → `blocked` | Toy curve P-256-shaped |
| E | signer ví lab | `E_nonce_bias` | `SEC-N01` | `recovered` → `blocked` | Lab secp256k1/toy; RFC 6979 là bản vá |
| F | scalar multiplication trong probe C (`lab/track_f/probe/probe.c`, target `vuln` ↔ `ct`) | `F_vulnerable_build` | `SEC-F01` | `detected` → `not_detected` | Vòng lặp dùng probe **tổng hợp** (không phải EC arithmetic). Cặp OpenSSL 3.0.15/3.0.16 (CVE-2024-13176) đo riêng bằng `openssl_adapter.py`: **không phát hiện được khác biệt** ở mức đo này (ARM `cntvct_el0`, không RDTSC) |
| G | verifier lệnh + JWT trong `api` | `G_weak_policy` | `SEC-V01` | `accepted_invalid` → `enforced` | Vi phân 4 thư viện (pyca, secp256k1, OpenSSL, Bouncy Castle) |

## 5. Lệnh

Tên lệnh theo Proposal §7.11. `PROFILE` ∈ `standard fixed D_missing_validation E_nonce_bias F_vulnerable_build G_weak_policy`; `TRACK` ∈ `D E F G`.

```bash
make doctor                               # kiểm tra toolchain
make images                               # build image lab/foundry/backend/edge
make test                                 # test trong container (pytest+slow, forge, DApp, packages, backend unit)
make test-backend                         # backend live: anvil + Postgres thật (ngoài make test; CI chạy cả hai)
make lab-up PROFILE=standard              # dựng stack; HTTPS edge https://127.0.0.1:8443 (loopback; EDGE_BIND=0.0.0.0 để demo từ máy khác)
make lab-switch PROFILE=D_missing_validation   # đổi profile tuần tự (xuất evidence, down, up, healthcheck)
make run-track TRACK=D PROFILE=D_missing_validation   # một tấn công vào một profile
make cycle TRACK=D                        # lỗi -> fixed, cùng tấn công, ra verdict
make report RUN_ID=<tên thư mục trong runs/cycles/>
make dashboard                            # dashboard chỉ đọc + bundle cho DApp
make lab-down                             # dừng stack; make reset-demo xóa volume (xuất evidence trước)
```

Chain/DB trên host cho phát triển: `make chain-up`, `make seed-demo`, `make smoke`, `make db-up`, `make test-backend-smoke`.
Giai đoạn kiểm thử: `make test-m5` … `make test-m9`.

Báo cáo sinh từ artifact thật: `uv run python -m lab.reporting.portfolio`, `lab.reporting.dashboard`,
`lab.reporting.architecture` (sơ đồ). CVE historical: `uv run python -m lab.cve.run_h --live`.

## 6. Tài liệu

- Demo 15–20 phút: `docs/demo/demo-15-20.md` · thiết kế bám Revised: `docs/superpowers/specs/2026-12-15-revised-alignment-design.md`
- Thực nghiệm: `docs/experiments/` (track-d/e/f/g/h, truth-isolation) · threat model: `docs/threat-model/` · ADR: `docs/adr/`
- Phạm vi sử dụng có trách nhiệm: `docs/report/responsible-use.md`. Mọi tấn công chỉ nhắm vào hệ thống lab cục bộ.
