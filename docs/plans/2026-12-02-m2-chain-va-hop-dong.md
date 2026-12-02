# M2 — Chain & hợp đồng: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Hai LabToken + Faucet, ConstantProductPool, SwapRouter xác minh EIP-712, toàn bộ ca SC01–SC22 bằng forge test, và script deploy/seed/reset trên anvil có deployment manifest.

**Architecture:** Foundry project `contracts/`. Router triển khai đầu tiên (địa chỉ cố định theo ADR 0002), sau đó token, Faucet, Pool; Router được nối với Pool một lần qua `initialize(pool)`. Pool là ERC20 LP, giữ reserve `uint112`, chỉ Router gọi được `swap`. Router dùng `SwapOrderLib` (M1) + OpenZeppelin `EIP712`, `ECDSA`, `SafeERC20`, `ReentrancyGuard`. Vector quote độc lập sinh bằng Python (không dùng code contract).

**Tech Stack:** Foundry (forge 1.1, anvil), solc 0.8.28, OpenZeppelin Contracts v5.1.0, Python 3.12 (sinh vector), bash.

**Spec:** [01 Đặc tả](../../../proposal/docs/ke_hoach_chi_tiet/01_DAC_TA_HE_THONG.md) §3.1, §4; [03 Kiểm thử](../../../proposal/docs/ke_hoach_chi_tiet/03_KIEM_THU_VA_NGHIEM_THU.md) §1–§2 (SC01–SC22), gate Q1; ADR [0002](../adr/0002-foundry.md), [0004](../adr/0004-order-nonce.md), [0005](../adr/0005-pool-formula.md); gói B01–B07.

## Global Constraints

- Domain EIP-712: name `ECCLabSwapRouter`, version `1`, chainId `31337`; Router là contract đầu tiên deployer (anvil #0) triển khai → `0x5FbDB2315678afecb367f032d93F642f64180aa3`.
- Fee `3/1000`: `amountOut = amountIn*997*reserveOut / (reserveIn*1000 + amountIn*997)`, làm tròn xuống; `amountOut == 0` → revert.
- `MINIMUM_LIQUIDITY = 1000` mint cho `0x000000000000000000000000000000000000dEaD`.
- Reserve kiểu `uint112`; số dư vượt `type(uint112).max` → revert.
- Deadline: hợp lệ khi `block.timestamp <= deadline`.
- Order nonce: `nonces[owner]` tuần tự, tăng trước external call; revert hoàn tác.
- Chữ ký: `ECDSA.tryRecover` (từ chối high-s, sai độ dài); signer phải bằng `order.owner`.
- Token lab: `LBA` 18 decimals, `LBB` 6 decimals; không fee-on-transfer.
- Event `SwapExecuted(bytes32 indexed orderHash, address indexed owner, address indexed recipient, address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut, uint256 orderNonce)`.
- Test âm có giao dịch revert: số dư token, reserve, LP supply, nonce không đổi (03 §1).

## Review Focus

- Swap cùng order hai lần qua hai bytes chữ ký khác nhau (low-s gốc và bản high-s) → lần hai không chuyển token → test `test_replay_with_mutated_signature_bytes` ở Task 5.
- `executeSwap` khi Router chưa `initialize` hoặc `initialize` gọi lần hai/bởi người khác → revert → Task 4.
- Add liquidity tỉ lệ lệch so với reserve → chỉ lấy lượng tối ưu, không nuốt phần dư của LP → Task 3.
- Remove toàn bộ LP của user cuối → MINIMUM_LIQUIDITY vẫn khóa, reserve > 0 → Task 3.
- Reset chain khi deployment manifest cũ còn → manifest được ghi lại theo chain mới, không trộn → Task 6.

---

### Task 1: LabToken + Faucet (B02)

**Files:** Create `contracts/src/LabToken.sol`, `contracts/src/Faucet.sol`; Test `contracts/test/token/LabToken.t.sol`

**Interfaces:**
- Produces: `contract LabToken is ERC20 { constructor(string name, string symbol, uint8 decimals_, address minter); function decimals() view returns (uint8); function mint(address to, uint256 amount) external; address public immutable minter; }` (revert `NotMinter()`); `contract Faucet { constructor(LabToken a, LabToken b, uint256 dripA, uint256 dripB); function drip(address to) external; }` — Faucet là minter của cả hai token.

- [ ] **Step 1: Test.** `test_decimals` (18 và 6); `test_minter_can_mint`; `test_SC22_non_minter_cannot_mint` (expectRevert `NotMinter`, totalSupply không đổi); `test_faucet_drip` (to nhận `dripA`, `dripB`); `test_faucet_is_only_minter_path` (gọi `mint` từ địa chỉ Faucet-không-phải revert).
- [ ] **Step 2:** `forge test --match-path test/token/*` → FAIL (chưa có contract). **Step 3:** Cài. **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(contracts): LabToken and Faucet`.

### Task 2: Vector quote độc lập (B03, SC15, SC16)

**Files:** Create `lab/tools/gen_pool_vectors.py`, `packages/crypto-vectors/pool-quotes.json`; Test `lab/tests/test_pool_vectors.py`, `contracts/test/pool/PoolQuoteVectors.t.sol` (Task 3 làm nó xanh)

**Interfaces:**
- Produces: `lab.tools.gen_pool_vectors.quote_exact_input(amount_in: int, reserve_in: int, reserve_out: int) -> int` (raise `ValueError` khi `amount_in == 0`, reserve 0 hoặc kết quả 0); file `{"fee": {"num": 3, "den": 1000}, "cases": [{"id", "amountIn", "reserveIn", "reserveOut", "amountOut" | null, "expect": "ok" | "revert"}]}` (số là chuỗi thập phân).

- [ ] **Step 1: Test Python.** `test_known_value`: `quote_exact_input(1000, 10**6, 10**6) == 996` ; `test_rounds_down`: so với `Fraction` chính xác, kết quả bằng `floor`; `test_zero_output_raises` (`quote_exact_input(1, 10**18, 1)`); `test_vectors_file_matches`: mọi case `ok` trong JSON bằng hàm; file có ≥ 12 case gồm: cân bằng 18/18, lệch decimals 18→6 và 6→18, amount 1 wei, amount bằng `2**111`, reserve gần `2**112 - 1`, case `revert` cho output 0.
- [ ] **Step 2:** FAIL → **Step 3:** cài hàm bằng `int` thuần (không import gì từ contracts), sinh file `uv run python -m lab.tools.gen_pool_vectors` → **Step 4:** PASS.
- [ ] **Step 5:** Viết `PoolQuoteVectors.t.sol` đọc JSON: mọi case so với `PoolMath.getAmountOut` (case `revert` phải revert); thêm một case end-to-end trên pool thật (add liquidity bằng `deal`, rồi `quoteExactInput` khớp vector). Không thêm hàm test-only vào contract. Chạy → FAIL (chưa có Pool/PoolMath).
- [ ] **Step 6:** Commit `test(pool): independent Python quote vectors`.

### Task 3: ConstantProductPool (B04, SC13, SC15–SC19)

**Files:** Create `contracts/src/libraries/PoolMath.sol`, `contracts/src/ConstantProductPool.sol`; Test `contracts/test/pool/Pool.t.sol`, `contracts/test/pool/PoolQuoteVectors.t.sol`

**Interfaces:**
- Produces: `library PoolMath { function getAmountOut(uint256 amountIn, uint256 reserveIn, uint256 reserveOut) internal pure returns (uint256); }`; `contract ConstantProductPool is ERC20("ECCLab LP", "ECLP"), ReentrancyGuard { constructor(address token0, address token1, address router); address public immutable token0, token1, router; uint256 public constant MINIMUM_LIQUIDITY = 1000; function getReserves() view returns (uint112, uint112); function quoteExactInput(address tokenIn, uint256 amountIn) view returns (uint256); function addLiquidity(uint256 amount0Desired, uint256 amount1Desired, uint256 amount0Min, uint256 amount1Min, address to, uint256 deadline) returns (uint256 amount0, uint256 amount1, uint256 liquidity); function removeLiquidity(uint256 liquidity, uint256 amount0Min, uint256 amount1Min, address to, uint256 deadline) returns (uint256 amount0, uint256 amount1); function swap(address tokenIn, uint256 amountIn, uint256 minAmountOut, address recipient) returns (uint256 amountOut); }` — `swap` yêu cầu `msg.sender == router` và token đã được chuyển vào pool trước (`balanceIn >= reserveIn + amountIn`). Errors: `OnlyRouter, Expired, InvalidToken, InsufficientLiquidity, InsufficientOutput, InsufficientAmount, Overflow`. Events `Mint, Burn, Swap, Sync`.
- Add liquidity lần sau: lấy cặp tối ưu như Uniswap V2 router (`amount1Optimal = amount0Desired*reserve1/reserve0`; nếu > desired thì dùng chiều kia); kiểm `amountXMin`.

- [ ] **Step 1: Test** (`deal` token, prank user): `test_SC13_swap_only_router`; `test_SC17_first_and_second_add` (LP = `isqrt(a0*a1) - 1000`, dead giữ 1000; lần 2 theo `min`); `test_add_uses_optimal_amounts` (lệch tỉ lệ → chỉ trừ lượng tối ưu); `test_SC18_remove_partial_and_full` (output theo công thức, dead vẫn 1000, reserve > 0); `test_SC19_remove_more_than_balance_reverts` và `test_SC19_remove_min_too_high_reverts` (state không đổi); `test_swap_k_not_decreasing`; `test_swap_without_transfer_reverts`; `test_expired_deadline_reverts`; `test_overflow_uint112_reverts`; `test_SC15_SC16_vectors` (file Task 2).
- [ ] **Step 2:** FAIL → **Step 3:** cài (cập nhật reserve = balance sau mỗi thao tác, `nonReentrant` mọi hàm ghi) → **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(contracts): constant-product pool`.

### Task 4: SwapRouter (B05, SC01)

**Files:** Create `contracts/src/SwapRouter.sol`; Test `contracts/test/router/Router.t.sol`, `contracts/test/helpers/OrderSigner.sol`

**Interfaces:**
- Consumes: `SwapOrderLib` (M1), `ConstantProductPool` (Task 3).
- Produces: `contract SwapRouter is EIP712("ECCLabSwapRouter", "1"), ReentrancyGuard { function initialize(address pool) external; function pool() view returns (address); function nonces(address owner) view returns (uint256); function domainSeparator() view returns (bytes32); function orderHash(SwapOrderLib.SwapOrder calldata o) view returns (bytes32); function executeSwap(SwapOrderLib.SwapOrder calldata o, bytes calldata signature) returns (uint256 amountOut); }` — `initialize` chỉ deployer gọi, một lần. Errors: `AlreadyInitialized, NotInitialized, NotDeployer, Expired, InvalidOrder, InvalidPair, InvalidNonce, InvalidSignature`. Thứ tự trong `executeSwap`: kiểm cấu trúc (owner/recipient ≠ 0, amountIn > 0, minAmountOut > 0, tokenIn ≠ tokenOut, cặp thuộc pool) → deadline → nonce → chữ ký → `nonces[owner]++` → `safeTransferFrom(owner, pool, amountIn)` → `pool.swap(...)` → emit.
- `OrderSigner` (test helper): `sign(uint256 pk, SwapOrderLib.SwapOrder memory o, bytes32 domainSeparator) returns (bytes memory)` dùng `vm.sign`.

- [ ] **Step 1: Test.** `test_domain_separator_matches_golden_vector` (Router deploy bằng anvil #0 nonce 0 qua `vm.etch`/`deployCodeTo` tại địa chỉ golden; `orderHash` của case `valid_basic` = digest trong `eip712-swap-order.json`); `test_SC01_happy_path` (một `SwapExecuted` đúng trường, nonce +1, `amountOut >= minOut`, đúng recipient, số dư khớp `PoolMath`); `test_initialize_only_once_by_deployer`; `test_execute_before_initialize_reverts`.
- [ ] **Step 2:** FAIL → **Step 3:** cài → **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(contracts): SwapRouter with EIP-712 orders`.

### Task 5: Security & invariant tests (B06, SC02–SC12, SC14, SC20, SC21)

**Files:** Test `contracts/test/router/RouterSecurity.t.sol`, `contracts/test/security/Reentrancy.t.sol`, `contracts/test/invariants/PoolInvariant.t.sol`, `contracts/test/helpers/ReentrantToken.sol`

- [ ] **Step 1: Test** (mỗi test âm chụp snapshot số dư owner/recipient/pool, reserve, LP supply, nonce trước và assert bằng sau): `test_SC02_replay_same_order`; `test_replay_with_mutated_signature_bytes` (high-s cùng order sau khi order gốc thành công → revert, không chuyển token); `test_SC03_two_orders_same_nonce`; `test_SC04_field_tamper` (8 biến thể, mỗi trường một lần); `test_SC05_wrong_chainid`, `test_SC06_wrong_verifying_contract`, `test_SC07_wrong_name_or_version` (ký với domain sai → `InvalidSignature`); `test_SC08_deadline_boundaries` (`ts = deadline - 1` ok, `= deadline` ok, `= deadline + 1` revert); `test_SC09_zero_recipient_zero_amount_bad_pair`; `test_SC10_insufficient_allowance_or_balance` (nonce không bị tiêu); `test_SC11_min_out_too_high`; `test_SC12_high_s_bad_length_bad_v`; `test_SC14_stale_quote_protected_by_min_out`; `test_SC20_reentrant_token_cannot_reenter` (pool với `ReentrantToken` gọi lại `pool.swap`/`router.executeSwap` trong `transferFrom` → revert `ReentrancyGuardReentrantCall`, state không đổi); `invariant_SC21_k_and_supply` (handler ngẫu nhiên add/swap/remove; assert `reserve0*reserve1` không giảm qua swap, `reserve == balance`, `totalSupply >= MINIMUM_LIQUIDITY` sau lần add đầu, tổng LP = totalSupply).
- [ ] **Step 2:** Chạy. Test nào FAIL do contract sai → sửa contract (systematic-debugging), không sửa test. Test PASS ngay từ đầu là bình thường ở task này vì nó kiểm hành vi đã cài ở Task 3–4; ghi vào ledger các test đã xanh ngay.
- [ ] **Step 3:** `forge test` toàn bộ → PASS; `forge coverage --report summary` ghi % dòng của 4 contract vào ledger.
- [ ] **Step 4:** Commit `test(contracts): SC02-SC21 security and invariant suite`.

### Task 6: Deploy / Seed / Reset trên anvil (B01, B07)

**Files:** Create `contracts/script/Deploy.s.sol`, `contracts/script/Seed.s.sol`, `scripts/chain/up.sh`, `scripts/chain/reset.sh`, `scripts/chain/smoke.sh`, `deployments/.gitkeep`; Modify `Makefile` (thêm `chain-up`, `chain-reset`, `test-chain`), `.gitignore` (`deployments/*.json`)

**Interfaces:**
- Produces: `deployments/31337.json` = `{"chainId": 31337, "deployBlock", "deployer", "router", "pool", "tokenA": {"address", "symbol", "decimals"}, "tokenB": {...}, "faucet", "abiDir": "contracts/out", "gitCommit"}`; `make chain-up` (anvil chạy nền, `--chain-id 31337`, bind `127.0.0.1:8545`, pid ở `runtime/anvil.pid`); `make chain-reset` (dừng anvil, xóa manifest cũ, chạy lại up + deploy + seed); `make test-chain` (chạy smoke).

- [ ] **Step 1:** Viết `smoke.sh` (test tích hợp): reset chain; assert `router == 0x5FbDB2315678afecb367f032d93F642f64180aa3` trong manifest; `cast call router "pool()"` = pool trong manifest; reserves > 0 sau seed; ký một order bằng `cast wallet sign --data` (EIP-712 JSON) với khóa anvil #1, approve, gửi `executeSwap` bằng khóa anvil #2 (relayer giả lập) → event `SwapExecuted` có trong receipt, `nonces(owner) == 1`; gửi lại → revert. Chạy → FAIL (chưa có script).
- [ ] **Step 2:** Cài `Deploy.s.sol` (thứ tự: Router → LBA → LBB → Faucet → Pool → `router.initialize(pool)` → ghi manifest bằng `vm.writeJson`), `Seed.s.sol` (drip cho anvil #1, #2; deployer add liquidity `1_000_000 LBA` / `2_000_000 LBB`), các script bash.
- [ ] **Step 3:** `make test-chain` → PASS; chạy hai lần liên tiếp để chứng minh reset sạch (manifest mới, nonce về 0).
- [ ] **Step 4:** Commit `feat(chain): deploy, seed, reset scripts and smoke test`.

---

**Xong M2 khi:** `make test` (gồm forge, SC01–SC22) và `make test-chain` xanh; ghi gate Q1 (PASS/CONDITIONAL + thiếu gì) vào `docs/experiments/Q1-chain.md`.
