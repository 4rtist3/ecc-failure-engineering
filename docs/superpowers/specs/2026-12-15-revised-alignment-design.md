# Thiết kế: Hệ thống hoàn chỉnh, kiến trúc đầy đủ, bám bản Revised

Ngày: 2026-12-15 · Trạng thái: **đã duyệt** (tác giả, 2026-12-16) · Báo cáo luận văn: **tạm gác** (làm sau, thiết kế riêng)

> Đối chiếu 2026-12-16 (audit độc lập, xem `docs/report/security-architecture.md` §Bằng chứng): các mục tiêu 1–5
> được kiểm chứng trên hệ thống thật — stack compose 8 service, 6 profile/1 control mỗi profile, JWT ES256 qua
> edge (15/15), `cycle` D/E/F/G `fixed_verified`. Điểm đã chỉnh sau audit: mạng `front`/`lab` chuyển thành
> internal (`edge` là mạng không-internal duy nhất và chỉ chứa edge: Docker không publish port trên mạng internal),
> edge chỉ bind loopback, compose đi qua env-file (sudo), nhãn `curve`/`build` trong
> run manifest ghi đúng thứ đã tấn công (F = probe tổng hợp; cặp OpenSSL đo riêng, kết quả null).

## 1. Mục đích

Đồ án cao học Topic 14 dùng cho demo/bảo vệ thạc sĩ. Ưu tiên hiện tại của tác giả: **một hệ thống
hoàn chỉnh với kiến trúc đầy đủ**, mô hình rõ ràng, sát thực tế, đúng `Topic_14_..._Revised.docx`
(bản chuẩn chính; Proposal Format_v2 dùng cho chi tiết hệ thống swap, 5 vùng tin cậy, 7.4–7.11 mà
Revised không mô tả). Repo gọn, học viên khác đọc là hiểu và demo được.

## 2. Mục tiêu / không mục tiêu / phản mục tiêu

**Mục tiêu**
1. Kiến trúc chạy được đủ 5 vùng tin cậy (Proposal §2.1, §7.8) — mỗi vùng có service thật trong compose,
   không còn mạng rỗng hay phụ thuộc tiến trình ngoài compose.
2. Ba ngữ cảnh ECC thật trong cùng hệ thống (yêu cầu cao học Revised §14):
   ví/lệnh swap (secp256k1, EIP-712) · kênh lệnh mã hóa (P-256 ECDH-ES/JWE) · API token (JWT ES256).
3. Một xương sống mô hình (Revised §1):
   `System → Asset/Key → Threat → Requirement → Curve/Algorithm → Implementation → Evidence → Mitigation → Re-test`,
   thể hiện trong `ontology/system.yaml`, README và tab "Kết quả lab".
4. Track A–G gắn đúng thành phần hệ thống; lỗi bật theo profile, **mỗi profile một lỗi**.
5. Repo gọn: bỏ file thừa, bỏ trùng lặp cấu hình.

**Không mục tiêu**: báo cáo luận văn (giai đoạn sau); đổi cây thư mục theo Revised §18 (chỉ thêm bảng
ánh xạ); mở rộng giao diện DApp ngoài đăng nhập JWT; tấn công curve chuẩn đầy đủ (chỉ là negative control).

**Phản mục tiêu**: vỡ test đang xanh; bật đồng thời mọi lỗi; solver đọc ground truth; tuyên bố "chạy
được" cho phần chưa chạy thật; secret thật trong Git.

## 3. Ràng buộc
- **Toàn bộ đồ án chạy trên image Docker** (yêu cầu tác giả). Máy: Linux aarch64, Docker 29.1 +
  Compose 2.40 (user đã vào nhóm `docker`). Mọi toolchain nằm trong image, host không cần cài
  Python/Node/forge/gcc. Image phải build được cho cả `linux/arm64` và `linux/amd64`.
- Giới hạn đo timing: Docker trên aarch64 không có RDTSC; giả lập amd64 bằng QEMU cho số đo vô nghĩa.
  Track F trên máy này dùng bộ đếm ARM (ghi rõ nhãn); đo RDTSC cần chạy cùng image trên host x86_64.
- Không commit/push khi tác giả chưa yêu cầu.

## 4. Các hướng đã cân nhắc

**Tổ chức compose**
1. *(chọn — quyết định của Claude)* **Một bộ service tham số hóa theo profile**: `SWAP_PROFILE` +
   `COMPOSE_PROJECT_NAME=ecclab-<profile>`; mạng, volume, secret, schema DB tự tách theo project.
   Bỏ 3 bản sao api/relayer/indexer trong `profiles.yml`. Lý do: ngắn hơn ~2/3, không thể lẫn profile,
   sửa một chỗ.
2. Giữ 3 bản sao + thêm 4 profile lỗi → 7 bản sao, khó bảo trì.

**JWT** (tác giả chọn): (a) gắn vào sàn swap; không làm service JWT đứng riêng.

## 5. Kiến trúc đích

```
Zone 1  Trình duyệt + ví (DApp)        ──HTTPS 8443──▶ edge (nginx)          [mạng edge]
Zone 2  edge ─▶ api (quote, receiver-key, orders, auth/JWT, history)          [mạng front: edge↔api]
        api ─▶ db ; relayer, indexer ─▶ db                                    [mạng app]
Zone 3  relayer, indexer ─▶ chain (anvil trong compose) ─▶ Router/Pool/Token  [mạng rpc]
        deployer (one-shot): forge script deploy + seed, ghi deployments/*.json
Zone 4  lab-runner ─▶ lab-target (receiver/signer/verifier/timing theo profile) [mạng lab]
        evaluator đọc truth volume riêng; solver không mount truth
Zone 5  db (Postgres) · corpus volume (ro cho runner) · evidence volume ─▶ dashboard chỉ đọc
```
- Chỉ edge publish cổng; chain RPC cho ví demo bind `127.0.0.1`; DB, lab không publish.
- Secret theo service: api → `receiver/`, `jwt/`; relayer → `relayer.key`; không service nào thấy cả bộ.
- Control ID giữ **đúng nghĩa Proposal §7.8**: SEC-L01 nonce/domain ở Router (không bao giờ tắt),
  SEC-C01 TLS + point validation, SEC-S01 secret mount + quyền DB, SEC-E01 manifest + hash + tách ground
  truth. ID mới cho lỗi còn lại: SEC-N01 nonce signer (Track E), SEC-F01 constant-time (Track F),
  SEC-V01 chính sách verifier lệnh + JWT (Track G). Repo hiện dùng SEC-E01 cho nonce và SEC-L01 cho
  low-s → đổi tên toàn bộ (Python, TS, YAML, UI, test, tài liệu).
- Telemetry (Vùng 5): log có cấu trúc (request ID, order hash, tx hash, kết quả kiểm thử) đã lọc secret,
  gom vào evidence volume; service telemetry không mount secret.
- Run manifest ghi image digest của mọi service tham gia (`Service runsImage ImageDigest`).

## 6. Thành phần cần làm

### 6.0 Image và lệnh chạy (mọi thứ trong Docker)
| Image | Nội dung | Dùng cho |
|---|---|---|
| `ecclab/lab` | Python 3.12 + uv + gcc + fpylll | lab-runner, lab-target, evaluator, dashboard, pytest |
| `ecclab/foundry` | foundry chính thức (forge, anvil) + contracts | chain, deployer, `forge test` |
| `ecclab/backend` | Node 22, multi-stage, non-root | api, relayer, indexer, vitest |
| `ecclab/edge` | nginx + bản build DApp tĩnh | edge (Vùng 1–2) |
| `postgres:16-alpine` | DB | Vùng 5 |
- Lệnh giữ đúng tên Proposal §7.11: `make lab-up PROFILE=<p>`, `make seed-demo`, `make smoke`,
  `make run-track TRACK=X PROFILE=<p>`, `make report RUN_ID=…`, `make reset-demo`; thêm
  `make lab-switch PROFILE=<p>` (mục 6.2b), `make cycle TRACK=X`, `make lab-down`.
- `make test` chạy **mọi** bộ test trong container (pytest gồm cả slow, forge, vitest backend + DApp,
  test tích hợp với chain + DB thật) — không còn test bị bỏ qua vì thiếu công cụ.
- CI GitHub dùng cùng các image.

### 6.1 JWT ES256 (Zone 2, ngữ cảnh API token)
- `POST /auth/challenge` → nonce dùng một lần, hạn ngắn; `POST /auth/token` nhận chữ ký EIP-191 của ví,
  trả JWT ES256 (`kid`, `iss`, `aud`, `sub`=address, `exp` ngắn). Khóa ký JWT riêng mục đích
  `api-token-signing`, trong secret mount.
- `GET /wallets/:address/orders` yêu cầu JWT với `sub` = address.
- Verifier strict: ghim `alg=ES256`, `kid` allowlist, curve P-256, kiểm `iss/aud/exp`, chữ ký dạng chuẩn.
  Profile `G_weak_policy` nới verifier JWT có kiểm soát trong lab (lớp lỗi lấy từ Revised §9).
- DApp: nút đăng nhập ký thông điệp, lưu token trong bộ nhớ phiên, gửi kèm khi xem lịch sử.
- D5 thêm ca `scheme=jwt-es256` và trường `library/version`.

### 6.2 Profile cô lập lỗi
`standard`, `fixed`, và 4 profile mỗi cái tắt đúng một control: `D_missing_validation` (SEC-C01),
`E_nonce_bias` (SEC-N01), `F_vulnerable_build` (SEC-F01), `G_weak_policy` (SEC-V01, cả lệnh lẫn JWT).
Thay `vulnerable`. Cập nhật `faults.py`, `faults.ts`, `cycle.py`, Makefile (`make cycle TRACK=X` tự chọn
profile), test. Track C là baseline lab (token dạng JWT ký với k tái dùng; sau xoay `kid` bị từ chối).

### 6.2b Chuyển lỗi khi demo (tác giả chọn: chỉ chuyển tuần tự)
- Không có công tắc lỗi trên DApp; chỉ operator đổi profile lúc dựng môi trường (P§7.4, §7.10).
  Không bật/tắt nóng khi đang chạy. Không chạy song song hai profile.
- `make lab-switch PROFILE=<p>`: (1) xuất bằng chứng profile cũ vào `runs/`; (2) dừng stack cũ;
  (3) khôi phục chain về snapshot sạch, dùng schema DB + khóa + corpus riêng của profile mới; (4) dựng
  stack mới, healthcheck, in `profile=… · control tắt: …`. Mục tiêu dưới ~40 giây.
- Tab "Kết quả lab" (màn hình evaluator, chỉ đọc) luôn hiện dải: profile đang chạy, controlId đang tắt,
  runId, thời điểm thu. DApp người dùng không hiện công tắc.
- Mỗi lỗi thể hiện ở: D → receiver trong api; E → signer ví lab; F → lab-target timing; G → verifier
  lệnh + JWT trong api. `docs/demo/demo-15-20.md` viết theo chuỗi lab-switch này.

### 6.3 Hoàn thiện vùng & sửa lỗi kiến trúc (từ rà soát)
- Thêm service `chain` (anvil), `deployer` (one-shot), `lab-runner`/`lab-target`, `dashboard` vào compose.
- Mạng: `edge`, `front`, `app`, `rpc`, `lab`; tên theo project; DB bỏ `ports:`.
- `trustProxy` một hop + `limit_req` ở nginx; mã lỗi thống nhất sau parse envelope.
- Reconcile xử lý lại lệnh kẹt `received`.
- Dockerfile non-root, multi-stage; `.dockerignore` loại `deploy/certs/`, `.env*`, `runtime/`, `runs/`.

### 6.4 Bổ sung theo Revised (nằm trong hệ thống/lab)
- D1: ca dạy học smooth-order / anomalous / singular / supersingular trên curve rất nhỏ (nhãn riêng).
- D3: bỏ seed sinh khóa khỏi corpus công khai; truth chỉ ở vùng evaluator.
- D7: thêm `precondition`, `root_cause`, `impact`; dossier CVE-2019-9155.
- Track E: bản vá dùng RFC 6979 thật (test vector của RFC).
- Bản quét D (success theo Q) và E (success theo N quanh 60, P-521, nhiều seed, Wilson CI) cùng đồ thị —
  **bắt buộc** (P§5.1.2). Sửa lưới `msb_known/lsb_known` về mức rò ít bit có ý nghĩa.
- Track E đối chiếu solver với `bdd-predicate` và `BreakingECDSAwithLLL` trên cùng dữ liệu tổng hợp
  (cài trong image lab); nếu một công cụ không chạy được thì ghi rõ và REQ để `partial`.
- Track E trên chain (P§7.10): khóa secp256k1 khôi phục được ký lệnh mới (recipient khác), gửi Router,
  kiểm tra số dư đổi trong chain lab; re-test xoay khóa lab + thu hồi allowance cũ (P§7.5).
- Track F: image build OpenSSL bản lỗi và bản vá của CVE-2024-13176 làm adapter đo timing (mức phát hiện
  rò rỉ, trên bộ đếm ARM, nhãn rõ); cùng image chạy RDTSC khi có host x86_64.
- Track G differential đủ node-forge, pyca, OpenSSL, Bouncy Castle trên D5 (N/A khi không hỗ trợ).
- D2 `cpu_cycles`: đo bằng bộ đếm phù hợp trong container (ghi nhãn loại bộ đếm); không có thì `null`.

### 6.5 Mô hình & tài liệu hệ thống
- `ontology/system.yaml`: thêm `SessionToken`, `Zone`, `Control`, chuỗi 9 bước cho mỗi track.
- README viết lại: sơ đồ kiến trúc 5 vùng, bảng Revised → repo, bảng track ↔ thành phần ↔ profile,
  lệnh dựng/demo. Sơ đồ `architecture-zones` sinh lại theo kiến trúc mới.
- `docs/demo/demo-15-20.md` cập nhật theo profile mới + bước đăng nhập JWT.

### 6.6 Dọn repo
Xóa: `Proposal_Master_Topic14_ECC.docx` (trùng byte), `docs/plans/`, `lab/spikes/` (sau khi xác nhận
không còn import), `security-architecture.docx/.pdf` (sinh lại được), 3 bản sao service trong compose;
gom `docs/experiments/Q*.md` thành một file nghiệm thu. Cập nhật mọi tham chiếu.

## 7. Để lại cho builder
Giới hạn đã biết (ghi vào tài liệu, không che): host aarch64 nên không có RDTSC; số đo timing chỉ có
giá trị trên chính host đo. Thư viện JWT phía TS (ưu tiên thứ đã có, ví dụ `jose`); tên file/mạng cụ thể; image anvil (foundry
chính thức); cách lab-runner gọi target; tham số quét D/E.
