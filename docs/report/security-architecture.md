# Lựa chọn 2 — Cấu hình/triển khai và các thành phần quan trọng về mặt bảo mật

<!-- export:skip -->**Bản gộp một file để nộp:** file Word/PDF (ảnh nhúng) được sinh từ tài liệu này bằng `scripts/docs/export_security_doc.py`; không lưu trong repo.

> Đồ án: *ECC Cryptanalysis & Implementation Failure Engineering* (Topic 14) — sàn swap EVM cục bộ
> (DApp → API backend → relayer → Router trên anvil) kèm lab nghiên cứu 4 track tấn công ECC (D/E/F/G).
> Mọi con số dưới đây là số đo thật; ngày đo, host và commit của từng lần đo ghi ở mục "Bằng chứng" cuối tài liệu.

---

## a) Phác thảo kiến trúc hệ thống và xác định các thành phần quan trọng về mặt bảo mật

### a.1) Sơ đồ kiến trúc (5 vùng tin cậy — `docs/threat-model/threat-model.md`)

![Kiến trúc triển khai — 5 vùng tin cậy](figures/architecture-zones.png)

*Hình 1 — Kiến trúc triển khai (sinh từ `lab/reporting/architecture.py`, bản vector: `figures/architecture-zones.svg`).*

**Đọc sơ đồ theo vùng:**

| Vùng | Thành phần | Vì sao tồn tại riêng | Điểm tin cậy / ranh giới |
|---|---|---|---|
| **Z1 Người dùng** | Ví EOA (secp256k1), DApp React + wagmi | Private key chỉ nằm trong ví; DApp là mã chạy trong trình duyệt, không đáng tin với khoá | Ví ký EIP-712; DApp chỉ **đọc** `/config`, `/receiver-key`, `/quote`, `/orders/:orderHash` rồi mã hoá JWE và gửi. DApp **không** có nút bật/tắt lỗi (REQ-09). Trình duyệt đọc chain và gửi giao dịch **đã ký sẵn** (approve ERC20, faucet, thanh khoản) qua cổng RPC của api (`POST /api/rpc`), vì chain của stack compose không publish cổng (Hình 2). Cổng chỉ chuyển tiếp danh sách method cho phép: không có `anvil_*`/`evm_*`, không có method bắt node ký; `eth_sendRawTransaction` chỉ tới contract của sàn và không kèm ETH (`services/backend/src/api/routes/rpc.ts`). Khi trình duyệt không có ví, image `ecclab/edge` dùng ví demo (khoá dev **công khai** của anvil #1) |
| **Biên (edge)** | nginx 1.27, cổng 8443 | Cô lập Internet với backend: TLS, CSP, giới hạn body | Cổng publish **duy nhất** của stack (cố định vào loopback; DB loopback `55432` chỉ mở ở bản dev `db.dev.yml`); `:8080` của api không được publish; mọi `/api/*` đi qua edge |
| **Z2 Backend** | api (Fastify), relayer, indexer | Xử lý order và trả phí gas thay người dùng — nhưng **không có quyền rút token** | *Tin cậy một phần*: api đọc plaintext order và giữ khoá receiver; relayer giữ khoá gas; Router **không tin** backend. Mỗi service khai báo mạng tường minh (`app`, `rpc`) |
| **Z3 Chuỗi** | anvil 31337, SwapRouter, Pool, LBA/LBB, Faucet | Nguồn sự thật về số dư, nonce đã tiêu, finality | Router tự xác minh lại **mọi** điều kiện ảnh hưởng token (signer, domain, nonce, deadline, pair, minAmountOut); revert nguyên tử. Trong stack compose, anvil là container `chain` (image `ecclab/foundry`) chỉ ở mạng `rpc`, các service nối `http://chain:8545`; ở T2 anvil chạy trên host (`make chain-up`, `127.0.0.1:8545`) |
| **Z5 Lưu trữ** | PostgreSQL, `runtime/secrets/<profile>/`, corpus/`runs/` | Tách dữ liệu và bí mật khỏi code; mỗi profile một schema, một thư mục secret | `db` là service compose trên mạng `app`, không publish cổng trong stack (bản dev publish `127.0.0.1:55432`); api đọc/ghi hai thư mục khoá `receiver/` + `jwt/` (rw), relayer chỉ được mount **một tệp** `relayer.key` (`:ro`), indexer không mount gì; truth root chỉ evaluator đọc |
| **Z4 Lab & cấu hình** | `deploy/profiles/<p>.yaml`, solver D/E/F/G, probe C, compose | Lỗi mật mã chỉ được bật ở **lúc deploy** qua profile, không phải tham số API; lab là tiến trình riêng | `disabled_controls` phải khớp tham số (kiểm chéo lúc khởi động); `SWAP_PROFILE` cố định theo service; không header/query nào đổi được |

**Đường mũi tên:** đen = luồng giao dịch ①–⑧; xanh (nét đứt) = phản hồi API; đỏ (nét đứt) = cấu hình profile — chỉ đi **một chiều** từ file YAML vào backend lúc deploy; xám (nét đứt) = ví/DApp đọc chain và gửi giao dịch đã ký, đi qua edge và cổng RPC của api.
**Viền đỏ + nhãn `SEC-xx`** = thành phần quan trọng về mặt bảo mật, được liệt kê ở mục a.3.

<details>
<summary>Bản ASCII của cùng sơ đồ (dùng khi không xem được ảnh)</summary>

```
 Z1 NGƯỜI DÙNG                    BIÊN (edge)                   Z2 BACKEND (mỗi profile 1 bộ)            Z3 CHUỒI
 ┌───────────────────┐          ┌──────────────────┐          ┌──────────────────────────────┐        ┌──────────────────┐
 │ DApp (React/wagmi)│  HTTPS   │ nginx 1.27 :8443 │          │ api (Fastify :8080)          │  JSON  │ anvil 31337      │
 │  • đọc /config,   │ ───────► │ TLS 1.2/1.3      │ ───────► │  • Receiver ECDH (SEC-C01)    │ ─────► │  • SwapRouter    │
 │    /quote         │          │ CSP, nosniff     │ /api/*   │  • Verifier (SEC-V01)         │  RPC   │  • Pool x·y=k    │
 │  • ví ký EIP-712  │ ◄─────── │ body ≤ 64 KB     │ ◄─────── │  • rate limit 30/10s         │ ◄───── │  • LBA/LBB ERC20 │
 │  • mã hoá JWE     │          │ chỉ edge         │          │  • idempotent theo orderHash │        │  • Faucet         │
 │    (ECDH-ES+GCM)  │          │ loopback được    │          ├──────────────────────────────┤        └────────▲─────────┘
 │  • POST /orders   │          │ publish cổng     │          │ relayer  ── khoá gas (#2)    │   ký/gửi tx      │
 └─────────┬─────────┘          └──────────────────┘          │  • lock singleton (OPS10)    │ ────────────────┘
           │ private key                  ▲                    │  • simulate trước broadcast   │        │ events
           │ KHÔNG rời ví                 │                    │  • kiểm tra genesis (API12)  │        ▼
           ▼                              │                    ├──────────────────────────────┤ ┌──────────────────┐
 ┌───────────────────┐                    │                    │ indexer                      │ │ indexer đọc log  │
 │ Ví (EOA secp256k1)│                    │                    │  • checkpoint + dedupe (OPS08)│ │ → cập nhật       │
 │ • injected (prod) │                    │                    │  • phát hiện chain reset     │ │ trạng thái order │
 │ • mock lab (dev)  │                    │                    │   (OPS09)                    │ └──────────────────┘
 └───────────────────┘                    │                    └──────────────┬───────────────┘
                                           │                                   │
 Z5 LƯU TRỮ                                │                    ┌──────────────▼───────────────┐
 ┌──────────────────────────────────────┐  │                    │ PostgreSQL · compose · app   │
 │ • runtime/secrets/<profile>/         │  │                    │  • 1 schema / profile        │
 │   relayer.key (0600, ro với relayer) │──┘  mount read-only   │  • key_metadata (kid, vòng   │
 │   receiver/<kid>.jwk (api ghi; rw)   │                         │    đời active→retiring→retired)│
 │ • corpus D1–D8, runs/ (evidence)      │                         └──────────────────────────────┘
 │ • truth root (chỉ evaluator đọc)     │
 └──────────────────────────────────────┘                         Z4 LAB (Python, tiến trình riêng)
                                                                ┌──────────────────────────────────────┐
 ┌──────────────────────────────────────────────────────────┐ │ run_track / cycle · solver D/E/F/G │
 │ Sáu profile; một bộ service chọn bằng SWAP_PROFILE,  │ │ probe C timing (SEC-F01)           │
 │ 1 schema DB, 1 thư mục secret, 1 file tham số duy nhất:  │ │ CVE adapter · evaluator            │
 │ deploy/profiles/{standard,fixed,D_…,E_…,F_…,G_…}.yaml   │ └──────────────────────────────────────┘
 │ (disabled_controls được kiểm chéo lúc khởi động; DApp    │
 │  KHÔNG có nút bật/tắt lỗi — REQ-09)                      │
 └──────────────────────────────────────────────────────────┘
```

</details>

**Sơ đồ triển khai hoàn chỉnh (đọc từ compose, không vẽ tay).** Hình 1 trình bày các vùng tin cậy; Hình 2 bổ sung
chi tiết triển khai mà chỉ file triển khai mới trả lời được: container nào nối mạng nào, cổng nào publish, ai mount
secret gì, và topology dev/E2E trên host (T2) khác stack compose (T1) ở chỗ nào. Panel A của Hình 2 được sinh
trực tiếp từ `deploy/compose/{db,stack,edge}.yml` (đúng danh sách `-f` của `Makefile`), nên khi compose đổi mà sơ đồ
không đổi thì test báo lỗi.

![Sơ đồ triển khai hoàn chỉnh](figures/system-topology.png)

*Hình 2 — Sơ đồ triển khai hoàn chỉnh (sinh từ compose bởi `lab/reporting/topology.py`; bản vector `figures/system-topology.svg`). A = ma trận container × mạng của stack T1 `ecclab-<profile>` (9 container, 5 mạng, một cổng publish); B = topology T2 dev/E2E trên host — nơi duy nhất ví trong trình duyệt tới được chain; C = đường ống bằng chứng từ profile tới tab "Kết quả lab" của DApp. Mỗi sự thật viết tay ở B/C mang một trích dẫn `(tệp, token)` được `lab/tests/test_topology_figure.py` kiểm tra còn tồn tại trong mã nguồn.*

### a.2) Luồng một lệnh swap — control bảo mật ở từng bước

![Luồng một lệnh swap](figures/transaction-flow.png)

*Hình 3 — Trình tự một lệnh swap (bản vector: `figures/transaction-flow.svg`).*

| Bước | Ai làm gì | Control áp dụng | Nếu **bỏ** control (đúng là những gì các profile lỗi `D_missing_validation`, `E_nonce_bias`, `G_weak_policy` làm) |
|---|---|---|---|
| ① | DApp đọc `/config` (chainId, router, pool, token, faults) và `/receiver-key` (JWK công khai) | Chỉ đọc; không tham số nào đổi được profile (REQ-09) | — |
| ② | Ví ký EIP-712 `SwapOrder` (8 trường + domain) | **SEC-N01**: nonce deterministic RFC 6979, không thiên lệch | Nonce `msb_zero` (8 bit cao = 0) → thu `(r, s, hash)` → HNP/lattice khôi phục private key ví (Track E, CVE-2024-31497) |
| ③ | DApp mã hoá JWE Compact (ECDH-ES + A256GCM, P-256) và `POST /orders` | Edge: TLS, body ≤ 64 KB; api: body ≤ 16 KB (413), rate limit 30 req/10 s (429) | Oracle bị gọi vô hạn / DoS |
| ④ | Receiver giải mã envelope | **SEC-C01**: kiểm tra `epk` nằm trên P-256 **trước** khi tính `Z = d·epk`; sai → `400 ENVELOPE_REJECTED` | Điểm off-curve bậc nhỏ `q` → trả về khác nhau khi đoán `d mod q` đúng/sai → oracle invalid-curve → CRT khôi phục `d` (Track D, CVE-2015-7940) |
| ⑤ | Verifier khôi phục signer từ chữ ký | **SEC-V01**: `low-s` theo profile (JWT ES256 cũng chuẩn hoá canonical); range `r, s` **luôn** được thực thi bởi primitive khôi phục nên không phải knob của profile; signer phải `== owner`; sai → `400 INVALID_REQUEST` / `422 ORDER_REJECTED` | Chấp nhận high-s → cùng order có chữ ký "khác" → griefing/chiếm `orderHash`; Router on-chain vẫn từ chối nên relayer ghi `rejected` (Track G) |
| ⑥ | api đọc `nonces(owner)` + timestamp on-chain, rồi **một transaction** chèn order (idempotent theo `orderHash`) + job → `202 validated` | `expired` / `nonce_mismatch` bị từ chối sớm; gửi trùng trả về bản ghi cũ (API14) | Gửi lại order đã tiêu / chi tiêu hai lần |
| ⑦ | Relayer claim job | Advisory lock singleton (OPS10), lease khi claim, kiểm tra genesis (API12) | Hai relayer gửi trùng; tx của chuỗi cũ phát lại lên chuỗi mới |
| ⑧ | `eth_call` mô phỏng `executeSwap` | Revert ⇒ đánh dấu `rejected`, **không** gửi tx | Mất phí gas cho giao dịch chắc chắn fail |
| ⑨ | Ký và gửi `executeSwap` | Khoá gas #2 — **một khoá một mục đích** (SEC-S01), mount `:ro`; lock giữ đến khi có receipt | Lộ khoá gas chỉ mất ETH lab, không đụng khoá receiver hay khoá ví |
| ⑩ | Router tự xác minh signer, domain, nonce theo owner, deadline, pair, `amountIn > 0`, `minAmountOut`; tiêu nonce; swap | Lớp phòng thủ cuối — backend **không được tin**; revert nguyên tử; low-s (SC12) | Replay (SC02), sửa field (SC04), sai chainId/contract (SC05–07), slippage (SC14) |
| 11–12 | Indexer đọc event `Swap` → cập nhật order `confirmed` | Checkpoint + dedupe (OPS08); phát hiện chain reset (OPS09) | Bản ghi trùng / trạng thái sai sau reset |

> Ghi chú về profile `G_weak_policy`: backend chấp nhận high-s ở ⑤ nhưng **Router on-chain vẫn từ chối** (OZ ECDSA) — nên tác động thật là griefing/DoS của order đó, không phải chi tiêu thay người dùng. Đây là điểm được ghi trung thực: xem mục Track G trong `docs/demo/demo-15-20.md`.

### a.3) Thành phần quan trọng về mặt bảo mật

| # | Thành phần | Vùng | Tài sản / điểm tin cậy bị chi phối | Control của đồ án | Vị trí mã nguồn chính |
|---|---|---|---|---|---|
| 1 | **Receiver ECDH** (khoá tĩnh P-256, `kid`, giải mã JWE) | Z2 | Khoá bí mật `d` của receiver → bí mật của mọi envelope | **SEC-C01** (kiểm tra điểm epk nằm trên P-256) | `services/backend/src/envelope/{decrypt,p256}.ts`, `keys/receiverKeys.ts` |
| 2 | **Bộ ký ECDSA của ví** (nonce `k` trên secp256k1) | Z1/Z4 | Private key ví | **SEC-N01** (nonce deterministic RFC 6979, không bias) | `packages/crypto-vectors/src/signer.ts`, `services/backend/src/cli/submit.ts`, `apps/dapp/src/wagmi.ts` |
| 3 | **Verifier chữ ký** (backend + Router on-chain) | Z2/Z3 | Tính bất khả phủ/sống còn của order | **SEC-V01** (backend: low-s theo profile cho lệnh + JWT; range `r, s` luôn bật) và **SEC-L01** (Router on-chain: ràng buộc nonce theo owner + domain, không bao giờ tắt) | `packages/crypto-vectors/src/policy.ts`, `services/backend/src/orders/validate.ts`, `contracts/src/SwapRouter.sol` (OZ ECDSA) |
| 4 | **Nhân vô hướng / bài toán ECDLP** (probe C) | Z4 | Khoá lab signer; mô hình timing | **SEC-F01** (bản dựng constant-time) | `lab/track_f/probe/`, `lab/corpus/d6_probe.c` |
| 5 | **Relayer** (khoá gas, ranh giới ký/gửi tx) | Z2 | ETH lab; tính đúng của trạng thái order | khoá một mục đích (SEC-S01), lock singleton (OPS10), genesis (API12), lease + simulate | `services/backend/src/relayer/{worker,rpc,reconcile}.ts` |
| 6 | **Quản lý khoá & bí mật** (một khoá một mục đích; vòng đời) | Z2/Z5 | `relayer.key`, `receiver/*.jwk` | SEC-S01; xoay khoá có cửa sổ overlap (API06); JWK công khai không có trường private (API15) | `services/backend/src/keys/`, `scripts/ops/seed-secrets.sh`, `.gitignore` |
| 7 | **Cấu hình triển khai** (profile YAML, compose, mạng) | Z4/Z5 | Việc lỗi có được bật hay không; ranh giới mạng | REQ-09/REQ-31: một file tham số/profile, kiểm chéo `disabled_controls`, DApp không có toggle | `deploy/profiles/*.yaml`, `services/backend/src/faults.ts`, `deploy/compose/*.yml`, `deploy/nginx/edge.conf` |
| 8 | **Cổng API** (giới hạn, CORS, header JWE) | Z2 | Khả năng dùng API làm oracle; tiết lộ thông tin | allowlist header, từ chối khoá trùng (I8), pin alg/enc/typ (API03), body ≤ 16 KB (API08), rate limit 30/10 s | `services/backend/src/envelope/decrypt.ts`, `api/{limits,cors,errors}.ts` |
| 9 | **Hợp đồng** Router/Pool/Token (bảo mật "đích") | Z3 | Số dư token, nonce theo owner | Router tự xác minh signer/domain/nonce/deadline/min-out; pool invariant | `contracts/src/`, `contracts/test/router/RouterSecurity.t.sol` |
| 10 | **Toàn vẹn bằng chứng lab** (truth, manifest) | Z5 | Kết luận nghiên cứu có tái lập được | REQ-15/16/17: solver không đọc truth; evaluator độc lập; manifest có hash | `lab/run_track.py`, `lab/evaluator/`, `docs/experiments/truth-isolation.md` |

### a.4) Mỗi control được thực thi ở đâu (bảng sinh từ `lab/reporting/control_map.py`)

<!-- control-map:start -->
| Control · kiểm soát gì | Profile tắt | Backend (`services/backend/src`) | Hợp đồng (`contracts/src`) | Lab (`lab/`) | DApp (`apps/dapp/src`) |
|---|---|---|---|---|---|
| **SEC-C01** — Receiver kiểm tra điểm epk nằm trên P-256 trước khi tính Z = d·epk (invalid-curve / small-subgroup) | `D_missing_validation` | bên strict: từ chối khi `!isOnP256(epk)` (`decrypt.ts`)<br>chọn strict/legacy theo profile (`service.ts`)<br>bên lỗi: `decryptEnvelopeLegacy` bỏ qua kiểm tra | — (lớp JWE ngoài chuỗi; Router không nhận epk) | target D: `EcdhOracle.query` chỉ nhận điểm hợp lệ khi `validate`<br>`validate` đọc từ profile, không từ lời gọi | — |
| **SEC-N01** — Nonce ký xác định / không thiên lệch (HNP cần nonce thiên lệch) | `E_nonce_bias` | backend không ký đơn hàng; chỉ công bố `faults.signer` qua `GET /config` | — (`ECDSA.tryRecover` không phụ thuộc cách chọn nonce) | signer thiên lệch `zero_msb_bits` đọc từ profile<br>tấn công: HNP → lattice → `recover_msb`, kiểm d·G == Q | ví dev ký theo chính sách nonce từ `/config` (`msb_zero` khi lỗi) |
| **SEC-F01** — Build constant-time (không nhánh theo bit bí mật) | `F_vulnerable_build` | — | — | `timing.build` → target probe: vuln = `target_vuln`, fixed = `target_ct`<br>probe C: nhánh theo bit<br>dò: CI bootstrap của hiệu số median loại 0 và > 2 tick | — |
| **SEC-V01** — Chính sách verifier: low-s theo profile cho đơn hàng và JWT; range r,s luôn được thực thi (không tắt được) | `G_weak_policy` | đơn hàng: `recoverWithPolicy(orderHash, sig, faults.verifier)`<br>JWT: từ chối high-s khi `canonicalSignature` | Router luôn strict: OZ `ECDSA.tryRecover` (low-s) | adapter EVM `enforce_low_s` theo profile; range luôn kiểm | — |
| **SEC-L01** — Nonce đơn hàng theo owner + domain EIP-712 ở Router | — không bao giờ | từ chối sớm khi nonce on-chain lệch | `nonces[owner]` tiêu trước mọi lời gọi ngoài<br>domain `ECCLabSwapRouter` / chainId / router | — | — |
| **SEC-E01** — Cô lập ground truth: manifest sha256, phát hiện can thiệp, thư mục truth 0700 | — không bao giờ | — | — | manifest + sha256 của mọi artifact<br>solver sửa input ⇒ `inconclusive`<br>truth root 0700 / tệp 0600 | — |
| **SEC-S01** — Bí mật mount theo service; relayer chỉ có một tệp khoá gas read-only | — không bao giờ | khoá gas không được group/world-readable<br>compose: relayer mount đúng 1 tệp `relayer.key:ro`; api chỉ `receiver/` + `jwt/`; indexer không có | — | — | — |

**Kiểm chéo profile ↔ giá trị (mỗi profile lỗi tắt đúng một control):**
- backend: `disabled_controls` khai báo phải khớp giá trị suy ra, nếu không tiến trình không khởi động
- lab: cùng kiểm tra trong `lab/common/faults.py`
<!-- control-map:end -->

Bảng trên là dữ liệu trong `lab/reporting/control_map.py`, không phải văn bản viết tay: mỗi ô mang một trích dẫn
`(tệp, token)` mà `lab/tests/test_control_map.py` kiểm tra còn tồn tại trong mã nguồn; test cũng khớp bảng trong tệp
này với `render_markdown()` và kiểm tra rằng mỗi profile lỗi tắt **đúng một** control như bảng khai báo. Chạy
`python -m lab.reporting.control_map` để đồng bộ lại sau khi đổi code. Lưu ý trung thực: SEC-N01/F01 không được thực
thi ở backend/hợp đồng — backend chỉ *công bố* `faults` qua `GET /config`; signer/probe bị tấn công nằm trong lab (và
ví dev của DApp ở Track E), đúng với mô hình "lab nghiên cứu, không phải sản phẩm mật mã thương mại".

---

## b) Phân tích rủi ro bảo mật và biện pháp giảm thiểu đã áp dụng / đề xuất

### b.1) Rủi ro mật mã triển khai (trọng tâm đồ án)

| Rủi ro | Mô hình tấn công | Tài sản / hậu quả | Đã áp dụng | Bằng chứng | Đề xuất thêm |
|---|---|---|---|---|---|
| **D — Invalid-curve / small-subgroup** lên receiver ECDH tĩnh (CVE-2015-7940, CVE-2026-26007) | Gửi `epk` không nằm trên P-256 có bậc nhỏ `q`; quan sát 400/202 (`ENVELOPE_REJECTED` vs vượt qua GCM) → học `d mod q` → CRT khôi phục `d` | Khoá receiver → giải mã mọi envelope chụp được (không có quyền ký ví) | **SEC-C01**: kiểm tra `isOnP256(x, y)` trước khi chạm khoá; chuẩn hoá khoá header JWE (I8, API03); `/receiver-key` chỉ trả JWK công khai (API15) | `test/unit/envelope-legacy.test.ts` (oracle cấp 2 chỉ hiện khi tắt control), `test/faults-live.test.ts` (`D_missing_validation`: 400 `INVALID_REQUEST` khi đoán đúng, `fixed`: luôn `ENVELOPE_REJECTED`) | Dùng thư viện chuẩn (jose/WebCrypto) cho đường mã hoá; thêm **subgroup check** (P-256 có bậc nguyên tố nên tương đương, nhưng cần kiểm chứng khi đổi đường cong); giới hạn tỷ lệ truy vấn theo `kid`; cân nhắc ECDH **tạm thời** (forward secrecy) thay khoá tĩnh |
| **E — Nonce ECDSA bị thiên lệch** (CVE-2024-31497 PuTTY) | Thu `(r, s, hash)` công khai; biết `k` có bit cao bằng 0 → HNP → LLL/BKZ khôi phục khoá ví | Private key ví → ký order/giao dịch thay chủ ví | **SEC-N01**: nonce RFC 6979 deterministic (không bias) | `packages/crypto-vectors/test/signer.test.ts` (bản lỗi: `k < 2^248` ở 24 chữ ký; bản chuẩn: khớp chữ ký viem), `test/faults-live.test.ts` | Không bao giờ tự viết bộ ký trong sản phẩm; dùng thư viện đã kiểm định (viem/@noble có audit); **khoá đã lộ phải xoay** (vá signer không làm khoá cũ bí mật trở lại) |
| **F — Kênh phụ thời gian** (Minerva, TPM-FAIL, CVE-2024-13176) | Cùng host, đo thời gian nhân vô hướng theo bit của scalar | Khoá lab signer | **SEC-F01**: bản dựng constant-time (double-and-add constant-time / ladder Montgomery) | `lab/track_f` — **snapshot của run 16/12/2026** (`runs/track-f/20261216T120421Z` + `…T120422Z`, chỉ có trên host đo, probe tổng hợp, độ phân giải 40 ns, n = 200/200 mỗi bên): bản lỗi `detected` — median **2 000 ns vs 3 960 ns** (chênh 1 960 ns, CI bootstrap `[1960, 1960]` loại 0, p ≈ 2,6·10⁻⁷⁷, FP/FN 0/0) → bản vá `not_detected` (chênh 0, p = 0,46, giới hạn cảm biến 40 ns). **Không phải số hiện hành** — số của run mới nhất đọc từ `evidence/track-f/20261219T034715Z/` (19/12/2026) và `docs/experiments/track-f.md`; 100.000 vết D6 (workload stand-in tổng hợp, đo bằng probe C); cặp OpenSSL thật: xem "Bằng chứng" | Đo trên host x86_64 pin core (hiện đo trên aarch64); thêm blinding khi ký; dùng triển khai constant-time đã audit |
| **G — Chữ ký không chuẩn / malleability** (CVE-2026-33895 node-forge) | Biến đổi `(r,s,v)` → `(r, n−s, v')` (high-s) hoặc DER không chuẩn; replay | Backend nhận chữ ký "khác" cho cùng order → griefing/khóa `orderHash` | **SEC-V01**: backend từ chối high-s (`ORDER_REJECTED` 422); Router on-chain (OZ ECDSA, cùng với SEC-L01 nonce/domain) cũng từ chối | `test/faults-live.test.ts` (`G_weak_policy`: 202, relayer → `rejected` on-chain; `fixed`: 422), `SC12_high_s_bad_length_bad_v`, `test_replay_with_mutated_signature_bytes` | Luôn chuẩn hoá chữ ký về một dạng duy nhất trước khi lưu; chặn sớm ở biên (đã làm ở `fixed`); theo dõi `sigHash` riêng khỏi `orderHash` |

### b.2) Rủi ro giao thức / logic

| Rủi ro | Hậu quả | Đã áp dụng | Bằng chứng | Đề xuất thêm |
|---|---|---|---|---|
| **Replay / gửi lại order** | Chi tiêu hai lần | Nonce theo owner tiêu một lần trên Router; backend idempotent theo `orderHash`; từ chối order đã ở trạng thái khác `received` | `test_SC02_replay_same_order`, `test_SC03_two_orders_same_nonce`, `API10_twenty_concurrent_same_order`, `API14_resubmit_returns_existing_status` | Ghi nhận `_orderHash` đã tiêu thụ để phát hiện replay sớm |
| **Đổi trường sau khi ký / sai domain** | Chuyển token đi chỗ khác | Router tự kiểm domain (chainId, verifyingContract, name/version), 8 trường order, deadline, minAmountOut | `SC04–SC07`, `SC08_deadline_boundaries`, `SC14_stale_quote_protected_by_min_out` | — |
| **Front-run / MEV** (ngoài phạm vi) | Slippage | Chỉ có `minAmountOut` | — | Ghi nhận trong `docs/threat-model` §4; có thể thêm deadline ngắn + private relay |
| **Relayer gửi lệnh sai / trùng / lên chuỗi sai** | Mất phí, trạng thái sai | Lock singleton (OPS10); kiểm tra genesis (API12); lease khi claim; `simulate` trước broadcast, revert → `rejected` không broadcast; reconcile không replay tx của genesis khác | `OPS01–OPS09`, `I2_old_transactions_are_never_replayed_on_a_reset_chain`, `simulation_revert_rejects_without_broadcast` | Ký gửi với nonce quản lý tập trung; cảnh báo khi `pending_unknown` tồn tại lâu |

### b.3) Rủi ro khoá bí mật / cấu hình / vận hành

| Rủi ro | Hậu quả | Đã áp dụng | Bằng chứng | Đề xuất thêm |
|---|---|---|---|---|
| **Lộ khoá gas / receiver** (trong image, git, log) | Tiêu ETH lab; giải mã envelope | Mỗi profile một thư mục secret (`runtime/secrets/<p>`, git-ignored), mount **chỉ đọc** với relayer; quyền `0600`; một khoá một mục đích (SEC-S01); log không chứa bí mật; `api` là dịch vụ duy nhất ghi secret | `test_relayer_key_is_read_only_and_secrets_stay_out_of_git`, `API13_logs_have_no_secrets`, `API15_public_jwk_has_no_private_fields` | Dùng khoá bí mật bên ngoài (Vault/KMS) cho môi trường thật; quét secret trong CI (gitleaks) |
| **Xoay khoá receiver** | Envelope cũ không giải được | Vòng đời `active → retiring (cửa sổ overlap) → retired`; key hết hạn bị thay khi khởi động | `API06_rotation_window`, `I7_expired_active_key_is_retired_and_replaced_on_startup` | Lịch xoay định kỳ + cảnh báo trước khi hết `retire_after` |
| **Lỗi bị bật nhầm trên môi trường "sạch"** | Hệ thống thật mang lỗi | Tên profile hợp lệ (`unknown profile rejected at startup`); `disabled_controls` phải khớp tham số (file không gian dối được); profile cố định lúc khởi động, không header/query nào đổi được; **DApp không có nút bật lỗi** (chỉ hiển thị read-only) | `test/unit/faults.test.ts`, `lab/tests/test_ops_config.py::test_dapp_has_no_fault_toggle`, `::test_live_faults_follow_deployed_profile_only` | Ký/checksum file profile (`imageDigest`, `sha256` trong manifest); `standard` là mặc định |
| **API bị lạm dụng làm oracle / DoS** | Rò rỉ bit khoá; cạn tài nguyên | Giới hạn body 16 KB (API08, 413); rate limit 30 yêu cầu/10 s cho `POST /orders` (429, không bypass bằng query string); lỗi công khai chỉ có `code/message/requestId`, không stack; CORS chỉ phản hồi origin loopback; nginx `client_max_body_size 64k` | `API08_body_too_large_413`, `API08_rate_limited_429`, `I1_rate_limit_not_bypassed_by_query_string`, `test/cors.test.ts` | Rate limit dùng store dùng chung (Redis) khi nhiều bản sao; rate limit theo `kid`; WAF ở biên |
| **Tiết lộ qua web / mạng** | XSS, MITM, truy cập trực tiếp DB/relayer | TLS 1.2/1.3 ở edge; CSP (`default-src 'self'`, `connect-src` giới hạn, `script-src 'self' blob:`, `frame-ancestors 'none'`, `base-uri 'self'`, `object-src 'none'`), `X-Content-Type-Options`, `Referrer-Policy`; trong stack chỉ edge (8443, loopback) được publish (DB loopback `127.0.0.1:55432` chỉ ở bản dev `db.dev.yml`); 5 mạng edge/front/app/rpc/lab (`front`, `app`, `rpc`, `lab` internal), service khai báo mạng tường minh (api: `front + app + rpc`; relayer/indexer: `app + rpc` — relayer cần `app` để nối Postgres, nơi nó giữ advisory lock; edge: `edge + front`; lab-runner: `lab + rpc`, **không** nối `front`/`edge`); guard: mọi service có `DATABASE_URL` phải chung ít nhất một mạng với `db` (khi vẽ sơ đồ phát hiện relayer chỉ ở `rpc` → không resolve được `db`); indexer **không được mount** thư mục secret (không có khoá gas); relayer được mount **đúng một tệp** `relayer.key` ở chế độ **chỉ đọc** (từ `e385fa5`; trước đó là cả thư mục `:ro`); mọi service có `cap_drop: [ALL]`, `no-new-privileges`, rootfs `read_only` + tmpfs tối thiểu, `deployer` không còn chạy `0:0` | `test_only_edge_and_loopback_db_are_published`, `test_network_zones_7_8`, `test_every_db_client_shares_a_network_with_db`, `test_lab_runner_cannot_bypass_edge_or_rate_limit`, `test_services_are_hardened_and_egress_claim_is_scoped`, `lab/tests/test_ops_config.py` (relayer mount đúng 1 tệp, không service nào mount cả thư mục secret), `lab/tests/test_topology_figure.py`, `deploy/nginx/edge.conf` | Chứng chỉ thật (hiện self-signed lab); nonce/hash thay `'unsafe-inline'` cho style nếu muốn siết thêm; mTLS giữa api và db; **tách mạng `db` riêng** để relayer không phải chia mạng `app` với api/edge chỉ để nối Postgres; kiểm chứng lại stack bằng Docker sau khi thêm hardening |
| **Nóng lỗi ẩn do test bị bỏ qua** | Lỗi chỉ phát hiện khi chạy thật | CI chạy `make test`; guard test kiến trúc; chạy đủ test slow | `.github/workflows/ci.yml`, `test_ci_runs_make_test` | Chạy CI trên x86_64 và arm64; dựng compose profile trong CI |

### b.4) Đánh giá tổng hợp

- **Đã đóng (có bằng chứng tự động):** SEC-C01 (validate điểm), SEC-N01 (nonce RFC 6979), SEC-V01 (verifier lệnh + JWT) và SEC-F01 (bản dựng constant-time) ở profile `standard`/`fixed`; ba control không bao giờ tắt: SEC-L01 (nonce/domain ở Router), SEC-E01 (manifest + hash + tách ground truth), SEC-S01 (secret mount theo service);
  replay/domain/nonce/min-out ở Router; lock/genesis/simulate ở relayer; giới hạn API; tách bí mật; zoning; relayer chỉ mount đúng một tệp `relayer.key` (từ `e385fa5`, guard `lab/tests/test_ops_config.py`).
  Vòng lặp đề bài chạy thật cho cả 4 track đều cho `fixed_verified` (chạy lại 19/12/2026, xem "Bằng chứng").
- **Còn mở (ghi nhận trung thực):**
  1. **Forward secrecy**: receiver dùng khoá ECDH tĩnh → nếu `d` lộ, mọi envelope đã chụp đều giải được.
  2. **Chứng chỉ self-signed**; CSP đã bỏ `'unsafe-inline'` khỏi `script-src` và thêm `frame-ancestors`/`base-uri`/`object-src` (17/12/2026); `style-src` vẫn cần `'unsafe-inline'` cho style inline của React.
  3. **Rate limit trong bộ nhớ** của một tiến trình — không dùng được khi chạy nhiều bản sao api.
  4. **MEV/front-running** ngoài phạm vi (ghi trong threat model §4).
  5. **Timing** mới đo trên aarch64; cần đo lại trên x86_64 pin core (ADR 0010). 18/12/2026 đã bổ sung âm tính đối chứng
     trên số học P-256 thật và bảng holdout (đo lại 19/12/2026 bằng cùng pipeline), nhưng **không** thay thế được
     host x86_64.
  6. **Stack compose**: 18/12/2026 đã dựng và chạy thật stack đã hardening trên host này (9 container, chỉ `edge`
     publish `127.0.0.1:8443`, `/api/health/ready` → `{"ready":true,"problems":[]}`, E2E DApp `OK`). Phần còn mở là
     **CI không dựng stack** (job `compose-smoke` chưa từng chạy trên runner GitHub) và các phép đo cô lập chi tiết
     (egress, DNS, tệp bí mật nhìn thấy được) **chưa được lặp lại đầy đủ** trên stack đã hardening.
  7. **Relayer phải nằm trên mạng `app`** để nối Postgres (db chỉ ở `app`): đã sửa từ `rpc` → `app + rpc`
     kèm guard test; đề xuất tách mạng `db` riêng để thu hẹp phạm vi kết nối của relayer.
  8. **Least-privilege ở cấp container** (17/12/2026): đã thêm `cap_drop: [ALL]` (kèm `cap_add` tối thiểu cho db/edge),
     `read_only`, `no-new-privileges`, tmpfs cho các đường ghi, và `deployer` chuyển sang `${UIDGID:-1000:1000}`.
     Phần này **đã được chạy lại bằng Docker ngày 18/12/2026** (stack 9 container healthy, `make verify-images` →
     `image provenance OK`); ngày 19/12/2026 `make verify-images` chạy lại trên chính stack đó (không dựng lại stack) và
     vẫn `image provenance OK`; các số đo cô lập chi tiết trong bảng dưới vẫn là của phiên 16/12 (trước hardening) và
     được đánh dấu như vậy.

### Bằng chứng (số đo thật, 2026-12-16) — *snapshot lịch sử*

> **Khối này là ảnh chụp của phiên 16/12/2026 và được giữ nguyên để đối chiếu.** Số hiện hành nằm ở khối
> **“Đo lại 19/12/2026”** bên dưới. Riêng dòng `forge test` ghi `48/48` là số của bộ đếm forge dùng ở phiên đó;
> khi đo lại 18/12 bằng Foundry 1.11.0 (native) và forge 1.5.1 (image `ecclab/foundry`) thì cùng một tập test cho
> **47** và **49**, và ở phiên 19/12 (tập test có thêm 1 unit + 3 invariant) cùng cách đếm đó cho **48** và **53** —
> xem ghi chú đếm ở khối 19/12.

Đo trên nhánh `revised-alignment` sau audit độc lập + sửa A–E (máy aarch64, Docker 29.1.3). Mọi số dưới đây lấy từ
log chạy thật của phiên đó, không lấy lại từ tài liệu cũ. Host = bộ lệnh tương đương `make test-host` +
`make test-backend` (anvil + Postgres thật; chạy bằng venv sẵn có thay cho `uv run`); Container = `make test`
(image `ecclab/*`, không cần anvil/Postgres).

| Bộ kiểm thử | Host | Container (`make test`) |
|---|---|---|
| `forge test` (Router/Pool/Token, 10 suite) | **48/48** | **48/48** |
| backend vitest — unit + live (api, orders, relayer, indexer, keys, limits, envelope, faults-live, JWT auth, history) | **169/169** (23 file) | unit (`vitest.nolive.config.ts`) **84/84**; live cố ý chỉ chạy ở host |
| DApp vitest + `tsc` | **139/139** | **139/139** + typecheck |
| `packages/crypto-vectors` · `packages/schemas` | **14/14 · 22/22** | xanh |
| Python `pytest -q lab/tests` | **429 passed, 1 skipped** — skip = đo OpenSSL cần image `ecclab/openssl` → `make track-f-openssl` | **429 passed, 1 skipped** (cùng lý do skip; 429 = 420 + 9 test của `lab.ops.ci_failures`, đo lại sau khi thêm) |
| Python `pytest -q -m slow lab/tests tests/integration` | **8 passed** | **6 passed, 2 skipped** — 2 skip = `tests/integration/lab-signer-swap/test_onchain_impact.py` cần anvil trên PATH (foundry nằm ở image `ecclab/foundry`, không có trong `ecclab/lab`) |

Đo lại ngày 17/12/2026 trên máy soạn thảo (Linux/aarch64, không có C compiler, Docker không khả dụng) — *snapshot lịch sử*:
`pytest -q lab/tests -m "not slow"` → **434 passed, 15 failed, 2 skipped, 5 deselected** — 15 lỗi đều là Track F cần
C compiler để dựng probe (không phải lỗi logic); backend unit `vitest --config vitest.nolive.config.ts` → **86/86**
(11 file, gồm test mới cho auth challenge + indexer rollback) và `tsc --noEmit` pass; DApp vitest → **139/139** (28 file)
+ `tsc --noEmit` pass. Không chạy lại được ở phiên này: backend live (anvil + Postgres), forge, `make lab-up`,
probe Track F thật. Lưu ý: bằng chứng `runs/` (manifest/cycle/log phiên, kể cả log JWT E2E 15/15) chỉ nằm trên host
đo và bị `.gitignore`; repo chứa artifact công khai tái sinh được (corpus, dossier, figure, báo cáo).

### Bằng chứng (đo lại 18/12/2026) — *snapshot lịch sử*

> **Khối này là ảnh chụp của phiên 18/12/2026, giữ nguyên để đối chiếu; số hiện hành là khối 19/12/2026 bên dưới.**

Đo trên cây làm việc cuối cùng của nhánh `revised-alignment` (máy aarch64, Docker, Foundry 1.11.0 native, gcc).
Container = đúng các lệnh `make test-*` chạy trong image `ecclab/*`; host = `forge test` native và `make test-backend`
(anvil + Postgres thật của stack đang chạy).

| Bộ kiểm thử | Lệnh | Kết quả |
|---|---|---|
| Python fast | `make test-py-c` → `pytest -q lab/tests` | **542 passed / 1 skipped / 5 deselected** (152,13 s) — skip = đo OpenSSL cần image `ecclab/openssl` |
| Python slow | `make test-py-c` → `pytest -q -m slow lab/tests tests/integration` | **6 passed / 2 skipped / 543 deselected** (212,08 s) — 2 skip = `tests/integration/lab-signer-swap/test_onchain_impact.py`: image `ecclab/lab` không có `anvil`/`forge`/`cast` để fixture `lab_chain` tự dựng chain |
| 2 test on-chain (chạy riêng) | cùng image `ecclab/lab`, mount thêm Foundry của host | **2 passed** (3,44 s) trên anvil do fixture tự dựng (không phải chain của stack); lệnh + log thô ở `docs/report/verification/onchain-impact-2026-12-18.txt` |
| `forge test` (Router/Pool/Token/Order, 9 suite) | `make test-sol-c` (forge 1.5.1) · `forge test` (native 1.11.0) | **49 passed** · **47 passed** |
| TS trong container | `make test-ts-c` | DApp **147 test / 29 tệp** + typecheck; backend unit `vitest.nolive.config.ts` **89 test / 11 tệp** + typecheck; `packages/crypto-vectors` **14 test / 2 tệp** · `packages/schemas` **25 test / 2 tệp** |
| Backend live | `make test-backend` (anvil + Postgres) | **180 test / 25 tệp** |
| Smoke on-chain | `make smoke` | `SMOKE OK router=0x5FbDB2315678afecb367f032d93F642f64180aa3 pool=0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9` |
| Vòng lặp đề bài | `make cycle TRACK=D\|E\|F\|G` | **4/4 `fixed_verified`**, `attack_unchanged = true` |
| Stack sống | `make lab-up` + `make verify-images` | 9 container (deployer one-shot `Exited` là đúng), chỉ `edge` publish `127.0.0.1:8443`, `/api/health/ready` → `{"ready":true,"problems":[]}`, `image provenance OK` |

**Vì sao forge báo 49 ở nơi này và 47 ở nơi khác.** Đây là khác biệt **cách đếm**, không phải test bị bỏ: image
`ecclab/foundry` (forge 1.5.1) đếm từng invariant thành một test, còn Foundry 1.11.0 native gộp cả chiến dịch
invariant thành một. `forge test --list` cho **cùng 49 test** (46 unit + 3 invariant, 9 suite) ở cả hai nơi. Vì vậy
tài liệu không dùng con số `48/48` của phiên 16/12 nữa.

**Provenance của image — một lỗi thật của `make lab-up`, đã sửa trong phiên này.** `make verify-images` từng báo
`DRIFT` cho `api`/`relayer`/`indexer` **ngay sau** khi chạy `make lab-up`: lệnh `up -d --build` build **lại** image
`ecclab/backend` (ba service dùng chung một image nên build ba lần) *sau* khi pin đã được ghi, và mỗi lần build
Dockerfile này cho một image id khác — pin mô tả một image không ai chạy. Recipe nay bỏ `--build` ở bước `up` (build
đã xong ở bước trước) và tự gọi `make verify-images` trước khi in `up`, nên sai lệch bị báo ngay lúc dựng stack thay
vì im lặng đến lần kiểm sau. Bảng trên là của lần `make lab-up` cuối cùng, sau khi sửa: cả bốn service `OK`.

**Còn mở ở phiên này:** job `compose-smoke` chưa từng chạy trên runner GitHub; hai test
`tests/integration/lab-signer-swap/test_onchain_impact.py` vẫn skip trong `make test-py-c` vì image `ecclab/lab`
thiếu toolchain Foundry (chúng đã chạy xanh khi mount toolchain của host — xem bảng); `make test-*` trên máy dev vẫn mount cả
repo (CI dùng mount hẹp read-only — `docs/ops/ci.md`).

### Bằng chứng (đo lại 19/12/2026 — số hiện hành)

Bộ canh báo cáo, bộ fast, bộ slow, hai test on-chain và `make test-ts-c` được đo lại trên **cây `d8a0cfc`** (đợt
rà soát độc lập thứ chín; mục 8 của `docs/report/verification/final-tree-guard-2026-12-19.txt`, kèm hash của cây đó)
— đó là nguồn của bảng dưới đây, và `make test-ts-c` chạy lại vì đợt ấy sửa `packages/schemas/cve/cve-dossier.schema.json`.
Lần chạy mới nhất là mục 10 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này): đợt rà soát thứ mười hai sửa mã và corpus, tái sinh `report.md` rồi chạy lại chính
các bộ ấy trên cây đã commit sinh ra `report.md`; số test của cây hiện hành so với bảng được ghi trong chính mục ấy.
Các bộ còn lại giữ số của
lần đo cuối có log thô đã commit trên cây mã `3a86616` (commit bỏ hai dạng hex không tiền tố của phép quét khoá và
siết guard tham chiếu sau đợt rà soát độc lập thứ năm; sau đó còn hai commit mã — `0894981` chỉ sửa
`lab/tests/test_no_dangling_refs.py` và `de9473e` của đợt rà soát thứ bảy — cùng commit đóng đợt tám `03afaeb`) vì
đợt này không đụng tới đầu vào của chúng; các lần chạy lại trước đó trong phiên — `617f636`, `c4700ee`, `de9473e`
(mục 6 của tệp log canh), `3313ad0`, `03afaeb` (mục 7) và `be2f052` — commit chỉ thêm chính mục 7 ấy — vẫn giữ
nguyên số của chúng; bộ bằng chứng `evidence/` đã trích xuất trên `45eb7f4` và tài liệu đã tái sinh (máy
aarch64, Docker, Foundry 1.11.0 native, image `ecclab/foundry` với forge 1.5.1, gcc).
Container = đúng các lệnh `make test-*` chạy trong image `ecclab/*`; host = `forge test` native và `make test-backend`
(anvil + Postgres thật của stack đang chạy). Log thô của lần đo cuối:
`docs/report/verification/final-measurement-2026-12-19.txt`.

| Bộ kiểm thử | Lệnh | Kết quả |
|---|---|---|
| Python fast | `make test-py-c` → `pytest -q lab/tests` | **648 passed / 1 skipped / 5 deselected** (165,25 s) — skip = đo OpenSSL cần image `ecclab/openssl` |
| Python slow | `make test-py-c` → `pytest -q -m slow lab/tests tests/integration` | **6 passed / 2 skipped / 649 deselected** (241,34 s) — 2 skip = `tests/integration/lab-signer-swap/test_onchain_impact.py`: image `ecclab/lab` không có `anvil`/`forge`/`cast` để fixture `lab_chain` tự dựng chain |
| 2 test on-chain (chạy riêng) | cùng image `ecclab/lab`, mount thêm Foundry của host | **2 passed** (4,30 s) trên anvil do fixture tự dựng (không phải chain của stack); lệnh + log thô ở mục 8 của `docs/report/verification/final-tree-guard-2026-12-19.txt`, còn `docs/report/verification/onchain-impact-2026-12-19.txt` là log của lần chạy trên `3a86616` |
| `forge test` (Router/Pool/Token/Order, 9 suite) | `make test-sol-c` (forge 1.5.1) · `forge test` (native 1.11.0) | **53 test pass** · **48 test pass** |
| TS trong container | `make test-ts-c` | DApp **195 test / 32 tệp** + typecheck; backend unit `vitest.nolive.config.ts` **95 test / 11 tệp** + typecheck; `packages/crypto-vectors` **14 test / 2 tệp** · `packages/schemas` **25 test / 2 tệp** |
| Backend live | `make test-backend` (anvil + Postgres) | **191 test / 25 tệp** (95 unit + 96 live) |
| Smoke on-chain | `make smoke` | `SMOKE OK router=0x5FbDB2315678afecb367f032d93F642f64180aa3 pool=0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9` |
| Vòng lặp đề bài | `make cycle TRACK=D\|E\|F\|G` | **4/4 `fixed_verified`**, `attack_unchanged = true` — số của bốn run lúc 03:31 ngày 19/12 trên commit `2b6c806` (`runs/cycles/*-20261219T03*`, bản biên tập trong `evidence/cycles/*-20261219T03*`); **lần đo m7 không chạy lại `make cycle`** |
| Bộ bằng chứng | `evidence/extract_evidence.py` | **49 mục** trong `evidence/index.json` (46 của lần trích xuất, trong đó stdout thô pyca/cryptography 45.0.0 được ghi lại ở đợt 15, + 2 stdout thô OpenPGP.js của đợt 14 + 1 stdout thô pyca/cryptography 46.0.5 của đợt 15; cả bốn tệp stdout thô ấy được lập chỉ mục lại tại chỗ, khoá `incremental_reindex`); `git_commit = 45eb7f4` (lần trích xuất), `source_runs_git_commit = 2b6c806` (commit mà runner ghi lúc chạy; không run nào chạy lại sau đó), `schema_validated = true` |
| Stack sống | `make verify-images` trên stack `ecclab-standard` (không dựng lại) | 9 container (8 đang chạy + `deployer` one-shot `Exited (0)`), chỉ `edge` publish `127.0.0.1:8443`, `/api/health/ready` → `{"ready":true,"problems":[]}`, `image provenance OK` |

**Vì sao forge báo 53 ở nơi này và 48 ở nơi khác.** Vẫn là khác biệt **cách đếm**, không phải test bị bỏ: image
`ecclab/foundry` (forge 1.5.1) đếm từng invariant thành một test, còn Foundry 1.11.0 native gộp cả chiến dịch
invariant thành một. `forge test --list` cho **cùng 53 test** (47 `test_*` + 6 `invariant_*`, 9 suite) ở cả hai nơi.
So với phiên 18/12 (46 unit + 3 invariant ⇒ 47 native / 49 container), phiên này thêm 4 test (1 unit + 3 invariant).

**Còn mở ở phiên này:** job `compose-smoke` chưa từng chạy trên runner GitHub; hai test
`tests/integration/lab-signer-swap/test_onchain_impact.py` vẫn skip trong `make test-py-c` vì image `ecclab/lab`
thiếu toolchain Foundry (chúng đã chạy xanh khi mount toolchain của host — xem bảng); `make test-*` trên máy dev vẫn mount cả
repo (CI dùng mount hẹp read-only — `docs/ops/ci.md`).

Trên CI GitHub (runner `ubuntu-latest`, x86_64 — [run 49802485528](https://github.com/4rtist3/ecc-failure-engineering/actions/runs/49802485528)
trên `main` @ `34dde93`, 16/12/2026) cả ba job xanh: `ops` (compose parse 6 profile + guard mạng/cổng, 5 s),
`containers` (`make images && make test`, 8 ph 26 s), `lab` (`uv sync`, `pnpm install --frozen-lockfile`, `make db-up`,
`make test-host`, `make test-backend`, `make test-chain`, 2 ph 31 s). Số test trên runner không đọc được từ ngoài
(log thô cần quyền admin) — chỉ biết kết quả pass/fail của từng job; test fail thì tên test + dòng lỗi hiện ở annotation.
Hai lỗi khiến CI đỏ trước đó đã sửa: một test giả định host arm64 (khẳng định cứng `host_suitable… is False`), và
`pnpm install --frozen-lockfile` thất bại trên store trống vì pnpm 11 không còn đọc `onlyBuiltDependencies`.

Trên stack sống (`make lab-up` / `make lab-switch`, bind loopback mặc định):

| Kịch bản | Kết quả |
|---|---|
| Đăng nhập JWT ES256 **qua edge thật** (phiên 16/12/2026, script tạm không lưu trong repo; 15 kiểm tra) | **15/15** ở `standard`: replay → 401, chữ ký khóa khác → 401, token người khác → 403 (không IDOR), `alg=none`/`jwk`/đổi `sub` → 401, high-s twin → 401. Ở `G_weak_policy`: high-s twin → **200** (đúng control SEC-V01 bị tắt) |
| Vòng lặp đề bài `cycle` D / E / F / G ¹ | **4/4 `fixed_verified`** — D `recovered→blocked` (111 truy vấn oracle), E `recovered→blocked` (10 chữ ký), F `detected→not_detected` (400 mẫu, probe tổng hợp), G `accepted_invalid→enforced` (6 fixture). Run manifest của mỗi lần chạy và của vòng lặp ghi đúng `curve`/`build` của thứ bị tấn công (ví dụ F: `lab/track_f/probe/probe.c timing.build=vuln → …=fixed`), không còn nhãn chung chung |
| `make lab-up PROFILE=standard` → `make lab-switch PROFILE=G_weak_policy` | **8 service healthy** (deployer `Exited` là đúng: job một lần); `lab-up` 15–48 s; switch **59–60 s** đo trong phiên này (28 s trong audit cùng ngày). Evidence `.tar.gz` + `.sql` và state file thuộc người gọi (không còn file của root). Ở `G_weak_policy`: `enforce_low_s=false`, đúng 1 control tắt (SEC-V01), hai profile không chạy cạnh nhau |
| Cô lập (đo 16/12/2026, trước hardening) | chỉ `edge` publish (`127.0.0.1:8443`, IP riêng của host → connection refused; `EDGE_BIND=0.0.0.0` → client ngoài vào được `:8443`); 4/5 mạng internal, mạng `edge` không-internal (Docker không publish port trên mạng internal) nhưng chỉ chứa `edge-1` và tắt masquerade → **không egress IPv4 nào được route ra ngoài** (api/relayer/indexer/lab-runner/dashboard: `ENETUNREACH`; edge: `curl 1.1.1.1` không phản hồi) — đây là thuộc tính định tuyến của mạng compose, không phải firewall policy của host; api/relayer/lab-runner/dashboard chạy `1001:1001`; đo 16/12 lab-runner còn tới edge qua `front`, từ 17/12 đã bỏ `front` (chỉ còn `lab + rpc`), tới chain qua `rpc`, không resolve được `db`, không có `/secrets`; relayer thấy đúng 1 tệp `relayer.key`; edge không resolve được `db`/`chain` |

¹ chạy trực tiếp `python -m lab.cycle --track X` — đúng lệnh mà `make cycle` gọi; `uv run` không dùng được trên host này.

Lưu ý trung thực về Track F: `cycle` F đo **probe tổng hợp** (`lab/track_f/probe/probe.c`), không phải cặp OpenSSL;
cặp OpenSSL 3.0.15/3.0.16 (CVE-2024-13176) đo riêng bằng `make track-f-openssl` (3000 chữ ký P-521 mỗi bản, ARM
`cntvct_el0` 40 ns/tick, không RDTSC): median **5 157 560 ns vs 5 152 320 ns**, lệch 0,10 %, p10–p90 chồng lấn,
**không phát hiện được khác biệt** (`detectable=false`) — record commit tại
`data/public-corpus/D6/openssl-cve-2024-13176-timing.json`.
