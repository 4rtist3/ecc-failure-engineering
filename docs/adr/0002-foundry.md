# ADR 0002 — Foundry và chain cục bộ

**Status:** Accepted (2026-12-01)

**Context:** Cần test contract nhanh, fuzz/invariant (SC21), script deploy/seed và chain local xác định.

**Decision:** Foundry (forge, anvil), solc 0.8.28, OpenZeppelin Contracts v5.1.0, forge-std. Chain anvil chainId 31337. Deployer là account #0 của anvil nên Router triển khai đầu tiên có địa chỉ `0x5FbDB2315678afecb367f032d93F642f64180aa3` — dùng làm verifyingContract trong golden vector.

**Consequences:** Golden vector phụ thuộc thứ tự deploy; nếu Deploy.s.sol đổi thứ tự, phải sinh lại vector. ABI frontend xuất từ `contracts/out/`, không viết tay.
