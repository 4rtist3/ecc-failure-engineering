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
    uint256 public swaps;

    constructor() {
        a = new LabToken("A", "LBA", 18, address(this));
        b = new LabToken("B", "LBB", 6, address(this));
        pool = new ConstantProductPool(address(a), address(b), address(this));
        a.approve(address(pool), type(uint256).max);
        b.approve(address(pool), type(uint256).max);
        a.mint(address(this), 1e24);
        b.mint(address(this), 2e12);
        pool.addLiquidity(1e24, 2e12, 0, 0, address(this), block.timestamp);
    }

    function add(uint256 x, uint256 y) external {
        x = bound(x, 1e6, 1e24);
        y = bound(y, 1e3, 1e12);
        a.mint(address(this), x);
        b.mint(address(this), y);
        try pool.addLiquidity(x, y, 0, 0, address(this), block.timestamp) {} catch {}
    }

    function remove(uint256 liq) external {
        uint256 bal = pool.balanceOf(address(this));
        if (bal == 0) return;
        liq = bound(liq, 1, bal);
        try pool.removeLiquidity(liq, 0, 0, address(this), block.timestamp) {} catch {}
    }

    function swap(uint256 amountIn, bool aToB) external {
        LabToken tin = aToB ? a : b;
        amountIn = bound(amountIn, 1, aToB ? 1e24 : 1e12);
        (uint112 r0, uint112 r1) = pool.getReserves();
        uint256 kBefore = uint256(r0) * r1;
        tin.mint(address(this), amountIn);
        tin.transfer(address(pool), amountIn);
        try pool.swap(address(tin), amountIn, 0, address(this)) {
            swaps++;
            (r0, r1) = pool.getReserves();
            if (uint256(r0) * r1 < kBefore) kDecreased = true;
        } catch {
            // the transferred tokens stay in the pool until the next sync (donation); invariants still hold
        }
    }
}

contract PoolInvariantTest is Test {
    address constant DEAD = 0x000000000000000000000000000000000000dEaD;
    PoolHandler h;

    function setUp() public {
        h = new PoolHandler();
        targetContract(address(h));
    }

    function invariant_SC21_k_never_decreases_on_swap() public view {
        assertFalse(h.kDecreased());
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
