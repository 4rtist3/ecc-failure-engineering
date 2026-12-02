# ADR 0005 — Công thức pool

**Status:** Accepted (2026-12-01)

**Context:** Một cặp token lab, swap exact-input, add/remove liquidity cơ bản; integer arithmetic.

**Decision:**
- Fee `FEE_NUM / FEE_DEN = 3 / 1000`.
- `amountOut = (amountIn * 997 * reserveOut) / (reserveIn * 1000 + amountIn * 997)`, làm tròn xuống.
- Thanh khoản lần đầu: `liquidity = isqrt(amount0 * amount1) - MINIMUM_LIQUIDITY`, `MINIMUM_LIQUIDITY = 1000` mint vĩnh viễn cho `address(0xdead)`.
- Lần sau: `liquidity = min(amount0 * totalSupply / reserve0, amount1 * totalSupply / reserve1)`, làm tròn xuống.
- Burn: `amountX = liquidity * reserveX / totalSupply`, làm tròn xuống. Add/remove có min-amount và deadline.
- Invariant kiểm thử: `reserve0 * reserve1` không giảm sau swap (fee + rounding chỉ làm k tăng).
- Chỉ Router được gọi `swap`.

**Consequences:** Không hỗ trợ token fee-on-transfer/rebasing. Vector quote độc lập (SC15) tính bằng Python, không dùng lại code contract.

**Ghi chú reentrancy (sau review M2):** `nonReentrant` của Pool không được giữ trong lúc Router gọi `transferFrom(owner → pool)`. Nếu callback của token gọi `addLiquidity/removeLiquidity` lúc đó, `_sync` sẽ gộp `amountIn` vào reserve; hàng rào thực sự là kiểm tra `balanceIn >= reserveIn + amountIn` trong `swap()`, khiến cả giao dịch revert `InsufficientInput` (test `test_SC20_reentrant_token_cannot_reenter_pool`).
