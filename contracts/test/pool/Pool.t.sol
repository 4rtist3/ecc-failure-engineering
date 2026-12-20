// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {ConstantProductPool} from "../../src/ConstantProductPool.sol";
import {PoolMath} from "../../src/libraries/PoolMath.sol";
import {LabToken} from "../../src/LabToken.sol";

contract PoolTest is Test {
    address constant DEAD = 0x000000000000000000000000000000000000dEaD;
    LabToken a;
    LabToken b;
    ConstantProductPool pool;
    address router = makeAddr("router");
    address lp = makeAddr("lp");
    address lp2 = makeAddr("lp2");
    address alice = makeAddr("alice");

    function setUp() public {
        a = new LabToken("A", "LBA", 18, address(this));
        b = new LabToken("B", "LBB", 6, address(this));
        pool = new ConstantProductPool(address(a), address(b), router);
        address[3] memory users = [lp, lp2, alice];
        for (uint256 i = 0; i < 3; i++) {
            a.mint(users[i], 1e30);
            b.mint(users[i], 1e30);
            vm.startPrank(users[i]);
            a.approve(address(pool), type(uint256).max);
            b.approve(address(pool), type(uint256).max);
            vm.stopPrank();
        }
    }

    function _seed(uint256 x, uint256 y) internal returns (uint256 liq) {
        vm.prank(lp);
        (,, liq) = pool.addLiquidity(x, y, 0, 0, lp, block.timestamp);
    }

    function _reserves() internal view returns (uint256 r0, uint256 r1) {
        (uint112 x, uint112 y) = pool.getReserves();
        return (x, y);
    }

    /// @dev The three constructor guards (zero token0, zero token1, token0 == token1) have no other test: every
    /// other `new ConstantProductPool` in the suite uses two distinct non-zero tokens.
    function _expectInvalidToken(address t0, address t1) internal returns (ConstantProductPool) {
        vm.expectRevert(ConstantProductPool.InvalidToken.selector);
        return new ConstantProductPool(t0, t1, router);
    }

    function test_constructor_rejects_zero_or_identical_tokens() public {
        _expectInvalidToken(address(0), address(b));
        _expectInvalidToken(address(a), address(0));
        _expectInvalidToken(address(a), address(a));
    }

    function test_SC13_swap_only_router() public {
        _seed(1e24, 2e12);
        vm.prank(alice);
        a.transfer(address(pool), 1e18);
        vm.prank(alice);
        vm.expectRevert(ConstantProductPool.OnlyRouter.selector);
        pool.swap(address(a), 1e18, 1, alice);
    }

    function test_SC17_first_and_second_add() public {
        uint256 liq = _seed(1e24, 4e12);
        assertEq(liq, Math.sqrt(1e24 * 4e12) - 1000);
        assertEq(pool.balanceOf(DEAD), 1000);
        uint256 supply = pool.totalSupply();
        vm.prank(lp2);
        (uint256 u0, uint256 u1, uint256 liq2) = pool.addLiquidity(1e22, 4e10, 0, 0, lp2, block.timestamp);
        assertEq(u0, 1e22);
        assertEq(u1, 4e10);
        // Pinned, not recomputed with the implementation's own formula: the first add mints
        // sqrt(1e24 * 4e12) - 1000 = 2e18 - 1000 to lp and 1000 to DEAD (totalSupply = 2e18), so the second add
        // mints min(1e22 * 2e18 / 1e24, 4e10 * 2e18 / 4e12) = min(2e16, 2e16) = 20000000000000000. A constant
        // computed from the spec catches a shared misreading (min<->max, floor<->ceil) that the formula cannot.
        assertEq(liq2, 20000000000000000);
    }

    function test_add_uses_optimal_amounts() public {
        _seed(1e24, 2e12);
        uint256 b0 = b.balanceOf(lp2);
        uint256 a0 = a.balanceOf(lp2);
        vm.prank(lp2);
        (uint256 u0, uint256 u1,) = pool.addLiquidity(1e21, 1e12, 0, 0, lp2, block.timestamp);
        assertEq(u0, 1e21);
        assertEq(u1, 2e9); // optimal for 1e21 at price 2e12/1e24
        assertEq(a0 - a.balanceOf(lp2), u0);
        assertEq(b0 - b.balanceOf(lp2), u1);
    }

    function test_add_min_amount_enforced() public {
        _seed(1e24, 2e12);
        vm.prank(lp2);
        vm.expectRevert(ConstantProductPool.InsufficientAmount.selector);
        pool.addLiquidity(1e21, 1e12, 0, 3e9, lp2, block.timestamp);
    }

    function test_SC18_remove_partial_and_full() public {
        uint256 liq = _seed(1e24, 2e12);
        (uint256 r0, uint256 r1) = _reserves();
        uint256 supply = pool.totalSupply();
        vm.prank(lp);
        (uint256 o0, uint256 o1) = pool.removeLiquidity(liq / 2, 0, 0, lp, block.timestamp);
        // Pinned, not recomputed with the implementation's own formula: _seed(1e24, 2e12) mints
        // sqrt(1e24 * 2e12) - 1000 = 1414213562373094048 to lp and 1000 to DEAD, so the burn of
        // liq / 2 = 707106781186547024 against totalSupply = 1414213562373095048 returns
        // 707106781186547024 * 1e24 / 1414213562373095048 = 499999999999999646446609 wei of LBA and
        // 707106781186547024 * 2e12 / 1414213562373095048 = 999999999999 of LBB. Constants computed from the
        // spec catch a shared misreading that an assertion written with the same formula cannot.
        assertEq(supply, 1414213562373095048);
        assertEq(o0, 499999999999999646446609);
        assertEq(o1, 999999999999);
        uint256 rest = pool.balanceOf(lp);
        vm.prank(lp);
        pool.removeLiquidity(rest, 0, 0, lp, block.timestamp);
        assertEq(pool.balanceOf(DEAD), 1000);
        assertEq(pool.totalSupply(), 1000);
        (r0, r1) = _reserves();
        assertGt(r0, 0);
        assertGt(r1, 0);
    }

    function test_SC19_remove_more_than_balance_reverts() public {
        uint256 liq = _seed(1e24, 2e12);
        (uint256 r0, uint256 r1) = _reserves();
        vm.prank(lp);
        vm.expectRevert();
        pool.removeLiquidity(liq + 1, 0, 0, lp, block.timestamp);
        (uint256 s0, uint256 s1) = _reserves();
        assertEq(s0, r0);
        assertEq(s1, r1);
        assertEq(pool.balanceOf(lp), liq);
    }

    function test_SC19_remove_min_too_high_reverts() public {
        uint256 liq = _seed(1e24, 2e12);
        vm.prank(lp);
        vm.expectRevert(ConstantProductPool.InsufficientAmount.selector);
        pool.removeLiquidity(liq, 1e24, 0, lp, block.timestamp);
        assertEq(pool.balanceOf(lp), liq);
    }

    function test_swap_k_not_decreasing() public {
        _seed(1e24, 2e12);
        (uint256 r0, uint256 r1) = _reserves();
        uint256 expected = PoolMath.getAmountOut(1e21, r0, r1);
        vm.prank(alice);
        a.transfer(address(pool), 1e21);
        vm.prank(router);
        uint256 out = pool.swap(address(a), 1e21, expected, alice);
        assertEq(out, expected);
        (uint256 n0, uint256 n1) = _reserves();
        assertGe(n0 * n1, r0 * r1);
        assertEq(n0, a.balanceOf(address(pool)));
        assertEq(n1, b.balanceOf(address(pool)));
    }

    function test_swap_min_out_enforced() public {
        _seed(1e24, 2e12);
        vm.prank(alice);
        a.transfer(address(pool), 1e21);
        (uint256 r0, uint256 r1) = _reserves();
        uint256 expected = PoolMath.getAmountOut(1e21, r0, r1);
        vm.prank(router);
        vm.expectRevert(ConstantProductPool.InsufficientOutput.selector);
        pool.swap(address(a), 1e21, expected + 1, alice);
    }

    function test_swap_without_transfer_reverts() public {
        _seed(1e24, 2e12);
        vm.prank(router);
        vm.expectRevert(ConstantProductPool.InsufficientInput.selector);
        pool.swap(address(a), 1e18, 1, alice);
    }

    function test_swap_invalid_token_reverts() public {
        _seed(1e24, 2e12);
        vm.prank(router);
        vm.expectRevert(ConstantProductPool.InvalidToken.selector);
        pool.swap(address(0xBAD), 1, 1, alice);
    }

    function test_expired_deadline_reverts() public {
        vm.warp(1000);
        vm.prank(lp);
        vm.expectRevert(ConstantProductPool.Expired.selector);
        pool.addLiquidity(1e24, 2e12, 0, 0, lp, 999);
    }

    function test_overflow_uint112_reverts() public {
        uint256 big = uint256(type(uint112).max) + 1;
        a.mint(lp, big);
        vm.prank(lp);
        vm.expectRevert(ConstantProductPool.Overflow.selector);
        pool.addLiquidity(big, 2e12, 0, 0, lp, block.timestamp);
    }

    function test_quote_matches_math() public {
        _seed(1e24, 2e12);
        (uint256 r0, uint256 r1) = _reserves();
        assertEq(pool.quoteExactInput(address(b), 1e6), PoolMath.getAmountOut(1e6, r1, r0));
    }
}
