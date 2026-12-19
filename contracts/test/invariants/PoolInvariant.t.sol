// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ConstantProductPool} from "../../src/ConstantProductPool.sol";
import {LabToken} from "../../src/LabToken.sol";

/// Handler acts as LP, trader and (for its own pool) the Router.
contract PoolHandler is Test {
    ConstantProductPool public pool;
    LabToken public a;
    LabToken public b;
    bool public kDecreased;
    /// Successful `pool.swap` calls (deterministic seed + fuzz). The campaign must prove this is > 0.
    uint256 public swaps;
    /// Successful swaps whose post-state `k` was actually compared against the pre-state `k`.
    uint256 public kChecked;
    /// Successful swaps executed by the deterministic seed, before any fuzzing.
    uint256 public seedSwaps;
    /// Successful swaps driven by the fuzzer.
    uint256 public fuzzSwaps;
    /// Handler `swap()` invocations.
    uint256 public swapCalls;
    /// `pool.swap` reverted: a revert INSIDE the Pool, recorded instead of swallowed.
    uint256 public poolSwapReverts;
    /// Revert in the handler's own funding work (mint/transfer), i.e. the Pool was never called.
    uint256 public handlerSwapReverts;
    /// `pool.addLiquidity` / `pool.removeLiquidity` reverts, recorded for the same reason.
    uint256 public poolAddReverts;
    uint256 public poolRemoveReverts;

    constructor() {
        a = new LabToken("A", "LBA", 18, address(this));
        b = new LabToken("B", "LBB", 6, address(this));
        pool = new ConstantProductPool(address(a), address(b), address(this));
        a.approve(address(pool), type(uint256).max);
        b.approve(address(pool), type(uint256).max);
        a.mint(address(this), 1e24);
        b.mint(address(this), 2e12);
        pool.addLiquidity(1e24, 2e12, 0, 0, address(this), block.timestamp);
        _seedSwap();
    }

    /// @dev Deterministic, always-feasible swap run before the fuzz campaign starts, so that
    ///      "k never decreases on swap" is never asserted over an empty set of swaps.
    ///      Deliberately NOT wrapped in try/catch: if the Pool cannot execute a sane swap the
    ///      constructor reverts and the campaign fails loudly instead of going vacuously green.
    function _seedSwap() internal {
        (uint112 r0, uint112 r1) = pool.getReserves();
        uint256 kBefore = uint256(r0) * uint256(r1);
        uint256 amountIn = uint256(r0) / 100; // 1% of reserve0: always feasible, non-zero output
        a.mint(address(this), amountIn);
        a.transfer(address(pool), amountIn);
        uint256 out = pool.swap(address(a), amountIn, 0, address(this));
        require(out > 0, "seed swap produced no output");
        seedSwaps++;
        swaps++;
        _checkK(kBefore);
    }

    /// @dev Compares the post-swap `k` against `kBefore`; every successful swap must go through here.
    function _checkK(uint256 kBefore) internal {
        (uint112 r0, uint112 r1) = pool.getReserves();
        kChecked++;
        if (uint256(r0) * uint256(r1) < kBefore) kDecreased = true;
    }

    function add(uint256 x, uint256 y) external {
        x = bound(x, 1e6, 1e24);
        y = bound(y, 1e3, 1e12);
        a.mint(address(this), x);
        b.mint(address(this), y);
        try pool.addLiquidity(x, y, 0, 0, address(this), block.timestamp) {} catch {
            poolAddReverts++;
        }
    }

    function remove(uint256 liq) external {
        uint256 bal = pool.balanceOf(address(this));
        if (bal == 0) return;
        liq = bound(liq, 1, bal);
        try pool.removeLiquidity(liq, 0, 0, address(this), block.timestamp) {} catch {
            poolRemoveReverts++;
        }
    }

    function swap(uint256 amountIn, bool aToB) external {
        swapCalls++;
        LabToken tin = aToB ? a : b;
        amountIn = bound(amountIn, 1, aToB ? 1e24 : 1e12);
        (uint112 r0, uint112 r1) = pool.getReserves();
        uint256 kBefore = uint256(r0) * r1;
        // The handler's own funding work is guarded separately from the Pool call, so a revert in
        // the handler is never confused with a revert inside the Pool.
        try tin.mint(address(this), amountIn) {
            try tin.transfer(address(pool), amountIn) {
                try pool.swap(address(tin), amountIn, 0, address(this)) {
                    fuzzSwaps++;
                    swaps++;
                    _checkK(kBefore);
                } catch {
                    // Revert INSIDE the Pool: recorded, never swallowed into a silent no-op.
                    // The transferred tokens stay in the pool until the next sync (donation); invariants still hold.
                    poolSwapReverts++;
                }
            } catch {
                handlerSwapReverts++;
            }
        } catch {
            handlerSwapReverts++;
        }
    }
}

contract PoolInvariantTest is Test {
    address constant DEAD = 0x000000000000000000000000000000000000dEaD;
    /// `contracts/foundry.toml` pins `[invariant] depth = 500` and `setUp` restricts the fuzzer to the handler's
    /// three mutators, so one run makes ~depth/3 = 167 `swap()` attempts: this threshold is always reached
    /// (binomial(500, 1/3): fewer than 100 attempts has probability < 1e-9), which is what makes the assertion
    /// in `invariant_SC21_fuzzed_swaps_reach_the_pool` non-vacuous.
    uint256 constant SWAP_ATTEMPTS_REQUIRED = 100;
    PoolHandler h;

    function setUp() public {
        h = new PoolHandler();
        targetContract(address(h));
        // Only the three mutators are fuzzed. The 13 getters cannot change any state, and a campaign that spent
        // its budget on them would make fewer swap() attempts than SWAP_ATTEMPTS_REQUIRED — the reach-the-pool
        // invariant would then never assert anything.
        bytes4[] memory selectors = new bytes4[](3);
        selectors[0] = PoolHandler.add.selector;
        selectors[1] = PoolHandler.remove.selector;
        selectors[2] = PoolHandler.swap.selector;
        targetSelector(FuzzSelector({ addr: address(h), selectors: selectors }));
    }

    function invariant_SC21_k_never_decreases_on_swap() public view {
        assertFalse(h.kDecreased());
    }

    /// A green campaign in which no Pool swap ever succeeded proves nothing (vacuous pass).
    /// The handler seeds one always-feasible swap, and this assertion makes the claim explicit:
    /// the campaign fails loudly if the successful-swap count is zero.
    function invariant_SC21_campaign_is_not_vacuous() public view {
        assertGt(h.swaps(), 0, "zero successful Pool swaps: campaign is vacuous");
        assertGt(h.kChecked(), 0, "no successful swap had its k compared");
        assertGt(h.seedSwaps(), 0, "deterministic seed swap did not run");
    }

    /// Pool reverts are recorded, never folded into a silent no-op, and every `swap()` call is
    /// classified exactly once as handler-revert, pool-revert or success.
    function invariant_SC21_swap_outcomes_are_accounted() public view {
        assertEq(
            h.swapCalls(),
            h.handlerSwapReverts() + h.fuzzSwaps() + h.poolSwapReverts(),
            "every swap() call must be classified as handler-revert, pool-revert or success"
        );
        assertEq(h.swaps(), h.seedSwaps() + h.fuzzSwaps(), "successful-swap counter mismatch");
        assertEq(h.kChecked(), h.swaps(), "a successful swap skipped the k check");
    }

    /// Forge evaluates invariants after every fuzzed call, so "at the end of the campaign" is
    /// expressed as: once the fuzzer has driven SWAP_ATTEMPTS_REQUIRED swap attempts, at least one of them must
    /// have gone through the Pool. Without this, a campaign in which every fuzzed swap reverted would
    /// still be green on the strength of the seed swap alone.
    function invariant_SC21_fuzzed_swaps_reach_the_pool() public view {
        if (h.swapCalls() < SWAP_ATTEMPTS_REQUIRED) return;
        assertGt(h.fuzzSwaps(), 0, "100 fuzzed swap attempts, none succeeded in the Pool");
    }

    function invariant_SC21_reserves_track_balances() public view {
        ConstantProductPool p = h.pool();
        (uint112 r0, uint112 r1) = p.getReserves();
        assertLe(r0, h.a().balanceOf(address(p)));
        assertLe(r1, h.b().balanceOf(address(p)));
        assertGt(r0, 0);
        assertGt(r1, 0);
    }

    function invariant_SC21_lp_supply_accounted() public view {
        ConstantProductPool p = h.pool();
        assertGe(p.totalSupply(), p.MINIMUM_LIQUIDITY());
        assertEq(p.balanceOf(DEAD), p.MINIMUM_LIQUIDITY());
        assertEq(p.balanceOf(address(h)) + p.balanceOf(DEAD), p.totalSupply());
    }
}
