# Bản đồ lỗi của hệ thống đang chạy — `SWAP_PROFILE=vulnerable`

Mục tiêu Topic 14: *hệ thống có sẵn lỗi → tự khai thác → chỉnh parameter / vá mã → khai thác lại thất bại.*
Tài liệu này **chỉ chỉ chỗ và cơ chế** để bạn tự tiến hành khai thác và vá lỗi.

---

## 0. Nguyên tắc kích hoạt lỗi

- **Một nguồn chân lý duy nhất:** `deploy/profiles/<profile>.yaml` (`standard`, `vulnerable`, `fixed`).
  Cả backend TypeScript (`services/backend/src/faults.ts:149`) lẫn lab Python (`lab/common/faults.py`)
  đều đọc đúng cùng một file YAML.
- `disabled_controls` trong YAML bị kiểm chéo với các cờ cấu hình lúc khởi động (`services/backend/src/faults.ts:37`, `controlsOff`):
  nếu file khai báo gian dối (tắt control nhưng không liệt kê, hoặc ngược lại), backend từ chối khởi động.
- DApp **không có nút chuyển profile / bật tắt lỗi** (được khóa bởi guard test `lab/tests/test_ops_config.py`).
  Mọi thông tin cấu hình chạy được công bố read-only tại `GET /config` (`services/backend/src/api/routes/config.ts:17`,
  trường `faults` — không chứa bất kỳ khóa bí mật nào).
- Profile `standard` và `fixed` giữ nguyên hành vi **strict** 100% như trước.

---

## 1. Cách khởi chạy hệ thống có lỗi

### Cách A — Chạy trực tiếp trên máy (không cần Docker)

```bash
# 1. Chuỗi anvil (:8545) + deploy & seed contract + Postgres (:55432)
make chain-reset
make db-up    # hoặc pg_ctl trỏ vào Postgres local cổng 55432

# 2. Biến môi trường riêng cho phiên bản vulnerable (tách schema DB và thư mục secrets)
export SWAP_PROFILE=vulnerable
export DATABASE_URL="postgres://ecclab:ecclab@127.0.0.1:55432/ecclab?options=-c%20search_path%3Dvulnlab"
export SECRETS_DIR="$PWD/runtime/vulnlab-secrets"
export PORT=18080
mkdir -p "$SECRETS_DIR"
printf '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a' > "$SECRETS_DIR/relayer.key"
chmod 600 "$SECRETS_DIR/relayer.key"
psql "postgres://ecclab:ecclab@127.0.0.1:55432/ecclab" -qc "CREATE SCHEMA IF NOT EXISTS vulnlab;"

# 3. Khởi động 3 service (3 terminal riêng)
cd services/backend
npx tsx src/main/api.ts
npx tsx src/main/relayer.ts
npx tsx src/main/indexer.ts

# 4. (Tùy chọn) Chạy DApp với ví lab DEV (dùng anvil dev account #1):
cd apps/dapp
VITE_BACKEND_URL="http://127.0.0.1:18080" VITE_DEV_WALLET=1 npx vite --port 5173
```

Kiểm tra hệ thống đang chạy ở chế độ lỗi:

```bash
curl -s http://127.0.0.1:18080/config | jq '{profile, faults}'
```

Chạy thử nhanh toàn luồng (tự dựng chain + 3 service + gửi 1 order qua CLI → `confirmed`, rồi tự dọn):

```bash
SWAP_PROFILE=vulnerable bash scripts/backend/smoke.sh
SWAP_PROFILE=vulnerable bash scripts/e2e/dapp.sh
```

### Cách B — Docker Compose (khi có Docker)

```bash
make lab-up PROFILE=vulnerable     # HTTPS qua edge tại https://127.0.0.1:8443
make lab-up PROFILE=fixed          # bản đối chứng đã vá
```

> **Lưu ý khi thử nghiệm:** Hệ thống `vulnerable` **vẫn swap thành công bình thường** trên happy path
> (người dùng gửi order qua CLI/DApp đều `confirmed`). Các lỗi đều là **lỗi mật mã ẩn**.

---

## 2. Bản đồ chi tiết các chỗ lỗi

| Control | Track | Tham số YAML (`deploy/profiles/vulnerable.yaml`) | Đang sống trong hệ thống thật? | Nằm ở file:dòng |
|---|---|---|---|---|
| **SEC-C01** | Track D | `receiver.validate_point: false` (dòng 9) | **Có** — trên `POST /orders` | `services/backend/src/orders/service.ts:29-31`, `services/backend/src/envelope/decrypt.ts:133-161` |
| **SEC-E01** | Track E | `signer.nonce: msb_zero`, `zero_msb_bits: 8` (dòng 11-12) | **Có** — trong ví lab (CLI + DApp `VITE_DEV_WALLET=1`) | `packages/crypto-vectors/src/signer.ts:96,159`, `services/backend/src/cli/submit.ts:49-54`, `apps/dapp/src/wagmi.ts:32-79` |
| **SEC-L01** | Track G | `verifier.enforce_low_s: false` (dòng 16) | **Có** — ở tầng xác thực order backend (có giới hạn on-chain, xem mục 2.3) | `packages/crypto-vectors/src/policy.ts:24-34`, `services/backend/src/orders/validate.ts:60` |
| **SEC-F01** | Track F | `timing.build: vuln` (dòng 19) | **Lab C probe** (không phải Node backend) | `lab/track_f/probe/` (được công bố qua `/config.faults.timing`) |

---

### 2.1. SEC-C01 — Receiver bỏ kiểm tra điểm trên đường cong P-256 (Invalid-Curve Attack, Track D)

- **Vị trí lỗi:**
  - Chọn nhánh: `services/backend/src/orders/service.ts:29-31` — khi `cfg.faults.receiver.validate_point === false`, chuyển từ `decryptEnvelope` sang `decryptEnvelopeLegacy`.
  - Điểm kiểm tra bị bỏ: `services/backend/src/envelope/decrypt.ts:107` (strict kiểm tra `isOnP256(parsed.epk.x, parsed.epk.y)` → từ chối `epk_point` trước khi đọc khóa) đối chiếu với `services/backend/src/envelope/decrypt.ts:154-157` (`legacyOpen` gọi thẳng `p256EcdhX(d, e.epk.x, e.epk.y)` mà không kiểm tra điểm nằm trên P-256).
  - Phép nhân điểm không phụ thuộc hằng số `b` của P-256: `services/backend/src/envelope/p256.ts` (short Weierstrass `y² = x³ - 3x + b'`, điểm vô cực `O` mã hóa thành 32 byte `0x00`).
  - Khóa công khai + `kid` của receiver lấy tại `GET /receiver-key`.
  - Khóa bí mật thật (để bạn tự kiểm chứng sau khi khai thác) nằm tại `$SECRETS_DIR/receiver/<kid>.jwk` (trường `d`).
- **Oracle quan sát được qua `POST /orders`:**
  1. Gửi JWE có `epk = (x, y)` **nằm trên một đường cong giả** `y² = x³ - 3x + b'` có nhóm con cấp nhỏ `q` (ví dụ điểm cấp 2 `(1, 0)` có `2·P = O`).
  2. Mã hóa bằng `AES-256-GCM` với khóa `CEK = ConcatKDF(Z, "A256GCM", 256)` (`services/backend/src/envelope/decrypt.ts:165`), trong đó `Z` là dự đoán cho `x(d·P)` ứng với một giá trị `r = d mod q`.
  3. **Kể cả khi plaintext chỉ là `{}` (không cần ký order hợp lệ):**
     - Đoán **sai** `Z` → AES-GCM tag sai → `HTTP 400`, `code: "ENVELOPE_REJECTED"`.
     - Đoán **đúng** `Z` → giải mã **qua được AES-GCM** → rơi xuống kiểm tra schema `order-payload` → `HTTP 422`, `code: "ORDER_REJECTED"` (mọi lỗi sau khi parse envelope dùng chung một mã; khác `400 ENVELOPE_REJECTED`) (hoặc `HTTP 202` nếu bọc một order hợp lệ).
  4. Lặp qua nhiều đường cong giả có các ước nguyên tố nhỏ `q_i` (tích `∏ q_i > n_{P-256}`) rồi ghép bằng Định lý Số dư Trung Hoa (CRT) → khôi phục toàn bộ scalar bí mật `d` của receiver (và từ đó giải mã được mọi JWE đã chụp lại trên đường truyền).
- **Cách vá / kiểm chứng lại:**
  - Chuyển `SWAP_PROFILE=fixed` (hoặc đặt `receiver.validate_point: true` + bỏ `SEC-C01` khỏi `disabled_controls` trong YAML, hoặc sửa code luôn gọi `decryptEnvelope` / thêm `isOnP256` trước `p256EcdhX`).
  - Khi đã vá: mọi probe với điểm ngoài đường cong đều trả `400 ENVELOPE_REJECTED` bất kể đoán đúng hay sai `Z`.

---

### 2.2. SEC-E01 — Ví lab ký ECDSA với nonce bị thiên lệch 8 bit cao = 0 (Hidden Number Problem / Lattice, Track E)

- **Vị trí lỗi:**
  - Bộ sinh nonce thiên lệch: `packages/crypto-vectors/src/signer.ts:96` (`biasedNonce(bits)` ép `bits` bit MSB của `k` bằng 0 → `0 < k < 2^{256-bits}`) và `packages/crypto-vectors/src/signer.ts:159` (`signTypedDataWithPolicy`).
  - Đường ký CLI: `services/backend/src/cli/submit.ts:49-54` — đọc `/config.faults.signer`; khi `nonce === "msb_zero"`, ký với `biasedNonce(zero_msb_bits)` thay vì RFC 6979.
  - Đường ký DApp (chế độ ví DEV `VITE_DEV_WALLET=1`): `apps/dapp/src/wagmi.ts:32-79` — connector `labWallet` chặn `eth_signTypedData_v4` cho tài khoản lab #1 (`0x70997970C51812dc3A010C7d01b50e0d17dc79C8`), đọc một lần `/config.faults.signer` và ký cục bộ bằng `signSerializedTypedData` khi profile là `msb_zero`.
- **Chi tiết kỹ thuật quan trọng cho khai thác:**
  - Chữ ký được chuẩn hóa **low-s** (`s <= n/2`) để `SwapRouter` on-chain (dùng OpenZeppelin `ECDSA`) chấp nhận và khớp lệnh thật trên chuỗi.
  - Vì có chuẩn hóa low-s: với mỗi chữ ký `(r, s)` của digest `z`, nonce thực sự `k' = (z + r·d)·s⁻¹ mod n` thỏa **hoặc** `k' < 2^{248}` **hoặc** `n - k' < 2^{248}` (tức `|k'|_centered < 2^{248}`, tương đương bài toán HNP có dấu ±, cần thêm ~1 bit độ lệch hoặc tăng nhẹ số mẫu so với trường hợp không dấu — với 8 bit MSB = 0 trên secp256k1, khoảng ~40–55 mẫu chữ ký kết hợp LLL/BKZ/CVP khôi phục được khóa bí mật `d`).
  - Bạn có thể thu thập mẫu `(digest, r, s)` theo 2 cách thực tế:
    1. Từ các giao dịch `executeSwap(order, signature)` mà relayer phát lên chuỗi anvil (`eth_getTransactionByHash` / giải mã calldata — chữ ký nằm công khai on-chain!).
    2. Hoặc đọc bảng `orders` trong DB sau khi chạy nhiều lần `npx tsx src/cli/main.ts submit ...` (hoặc swap qua DApp).
  - Mục tiêu đối chiếu: khóa bí mật tài khoản nạn nhân #1 là `0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d`.
- **Cách vá / kiểm chứng lại:**
  - Chuyển `SWAP_PROFILE=fixed` (hoặc `signer.nonce: deterministic`, `zero_msb_bits: 0` + bỏ `SEC-E01` khỏi `disabled_controls`).
  - Khi đã vá: CLI và DApp quay về RFC 6979 deterministic nonce (khớp chữ ký viem chuẩn); phân bố MSB của `k` đều và tấn công lattice thất bại.

---

### 2.3. SEC-L01 — Verifier backend bỏ kiểm tra low-s (ECDSA Signature Malleability, Track G)

- **Vị trí lỗi:**
  - Chính sách verify: `packages/crypto-vectors/src/policy.ts:24-34` (`recoverWithPolicy`) — khi `enforce_low_s: false`, bỏ qua dòng kiểm tra `if (s > HALF_N) throw ...`.
  - Điểm gọi tại backend: `services/backend/src/orders/validate.ts:60` — truyền `cfg.faults.verifier` vào `recoverWithPolicy`.
- **Biểu hiện & cách khai thác trên hệ thống đang chạy:**
  1. Lấy một order hợp lệ có chữ ký low-s `(r, s, v)` (`v ∈ {27, 28}`).
  2. Biến đổi thành chữ ký cặp song sinh **high-s** hợp lệ về mặt toán học: `(r, n - s, v == 27 ? 28 : 27)` (không cần khóa bí mật).
  3. Gửi qua `POST /orders`:
     - Trên `SWAP_PROFILE=fixed`: backend trả **`422 ORDER_REJECTED`**.
     - Trên `SWAP_PROFILE=vulnerable`: backend trả **`202 Accepted`**, chấp nhận order ở trạng thái `validated` và đẩy vào hàng đợi `relay_jobs`.
- **Lưu ý trung thực về phạm vi ảnh hưởng (impact):**
  - Tầng backend khóa idempotency theo `orderHash` (EIP-712 digest của order, không phải hash của chữ ký), nên không tạo được hai bản ghi song song cho cùng một order nếu bản low-s đã vào trước; tuy nhiên **nếu kẻ tấn công gửi bản high-s trước** (front-run bản low-s), `orderHash` đó bị "đóng đinh" vào payload mang chữ ký high-s:
    - Ở tầng on-chain, `SwapRouter.sol` dùng OpenZeppelin `ECDSA` (tự động từ chối `s > secp256k1n/2`).
    - Do đó khi relayer mô phỏng (`simulate`), lệnh bị từ chối và đánh dấu `rejected` trong DB — **gây DoS/griefing có chủ đích lên đúng `orderHash` đó** (người dùng gửi lại đúng order với chữ ký low-s thật vẫn bị coi là duplicate của order đã bị `rejected`!) đồng thời đốt chu kỳ xử lý của relayer.
  - Ngoài ra, nếu bạn muốn thử tác động sâu hơn (ví dụ hệ thống khóa theo `sigHash`), cần đánh giá riêng trong bài tập Track G (`lab/track_g/`).
- **Cách vá / kiểm chứng lại:**
  - Chuyển `SWAP_PROFILE=fixed` (hoặc đặt `verifier.enforce_low_s: true` + bỏ `SEC-L01` khỏi `disabled_controls`, hoặc thay `recoverWithPolicy` bằng `recoverStrict`).
  - Khi đã vá: chữ ký high-s bị chặn ngay ở cổng vào `POST /orders` với `422 ORDER_REJECTED`, chưa hề chạm DB hay relayer.

---

### 2.4. SEC-F01 — Nhân vô hướng không hằng thời gian (Timing Side-Channel, Track F)

- **Phạm vi:** Không chạy trong tiến trình Node.js backend (vì V8/JS không cho phép kiểm soát chu kỳ CPU ổn định cho phép nhân điểm hằng thời gian); lỗi nằm ở nhị phân C chuyên biệt trong `lab/track_f/probe/` (`timing.build: vuln` vs `fixed`), được backend công bố trạng thái tại `GET /config` (`faults.timing.build`).
- **Cách thử nghiệm & vá:**
  - Chạy qua runner của lab: `uv run python -m lab.run_track F --profile vulnerable` (rồi đối chứng `--profile fixed`).
  - Kiểm tra mã nguồn C của 2 bản build trong `lab/track_f/probe/` để xem nhánh biến thiên theo bit của scalar (double-and-add không hằng thời gian vs Montgomery ladder / constant-time swap).

---

## 3. Bộ test tự động xác nhận lỗi sống

Các test dưới đây chứng minh lỗi thực sự hoạt động trên hệ thống (và tắt sạch ở `fixed`):

```bash
# Unit test chính sách & bộ ký biased nonce (14 tests)
pnpm --filter @ecclab/crypto-vectors test

# Unit + integration test backend — bao gồm test/faults-live.test.ts chạy trực tiếp
# SEC-C01, SEC-L01, SEC-E01 qua HTTP + Postgres + Anvil thật (117 tests)
pnpm --filter @ecclab/backend test

# Unit test DApp & connector labWallet đọc /config.faults.signer (132 tests)
pnpm --filter @ecclab/dapp test

# Guard test kiến trúc Python (đảm bảo lỗi chỉ đi theo SWAP_PROFILE, DApp không có toggle)
pytest -q lab/tests/test_ops_config.py
```
