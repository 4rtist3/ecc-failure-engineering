// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {RouterFixture} from "../helpers/RouterFixture.sol";
import {ReentrantToken} from "../helpers/ReentrantToken.sol";
import {SwapRouter} from "../../src/SwapRouter.sol";
import {ConstantProductPool} from "../../src/ConstantProductPool.sol";
import {SwapOrderLib} from "../../src/libraries/SwapOrderLib.sol";

/// SC20: a token callback cannot re-enter the Router or the Pool.
contract ReentrancyTest is RouterFixture {
    ReentrantToken re;
    SwapRouter router2;
    ConstantProductPool pool2;

    function setUp() public override {
        super.setUp();
        re = new ReentrantToken();
        deployCodeTo("SwapRouter.sol:SwapRouter", address(0xA0A0));
        router2 = SwapRouter(address(0xA0A0));
        pool2 = new ConstantProductPool(address(re), address(b), address(router2));
        router2.initialize(address(pool2));
        re.mint(lp, 1e24);
        b.mint(lp, 2e12);
        vm.startPrank(lp);
        re.approve(address(pool2), type(uint256).max);
        b.approve(address(pool2), type(uint256).max);
        pool2.addLiquidity(1e24, 2e12, 0, 0, lp, block.timestamp);
        vm.stopPrank();
        re.mint(owner, 1e21);
        vm.prank(owner);
        re.approve(address(router2), type(uint256).max);
    }

    function _order2(uint256 amountIn) internal view returns (SwapOrderLib.SwapOrder memory) {
        return SwapOrderLib.SwapOrder(
            owner, address(re), address(b), amountIn, 1, recipient, router2.nonces(owner), block.timestamp + 600
        );
    }

    function _state() internal view returns (bytes32) {
        (uint112 r0, uint112 r1) = pool2.getReserves();
        return keccak256(
            abi.encode(re.balanceOf(owner), b.balanceOf(recipient), r0, r1, pool2.totalSupply(), router2.nonces(owner))
        );
    }

    function test_SC20_reentrant_token_cannot_reenter_router() public {
        SwapOrderLib.SwapOrder memory o = _order2(1e18);
        bytes memory sig = _sign(OWNER_PK, o, router2.domainSeparator());
        SwapOrderLib.SwapOrder memory o2 = _order2(2e18);
        o2.nonce = 1;
        bytes memory sig2 = _sign(OWNER_PK, o2, router2.domainSeparator());
        re.arm(address(router2), abi.encodeCall(SwapRouter.executeSwap, (o2, sig2)));
        bytes32 before = _state();
        vm.prank(relayer);
        vm.expectRevert(ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        router2.executeSwap(o, sig);
        assertEq(_state(), before);
    }

    /// The Pool's guard is NOT held during the Router's transferFrom(owner -> pool). A re-entrant
    /// removeLiquidity there would sync the owner's amountIn into the reserves; the defence is the
    /// pool's `balance >= reserveIn + amountIn` check in swap(), which then reverts with InsufficientInput.
    function test_SC20_reentrant_token_cannot_reenter_pool() public {
        SwapOrderLib.SwapOrder memory o = _order2(1e18);
        bytes memory sig = _sign(OWNER_PK, o, router2.domainSeparator());
        // give the token contract real LP so the re-entrant burn itself succeeds
        vm.prank(lp);
        pool2.transfer(address(re), 1e9);
        re.arm(
            address(pool2),
            abi.encodeCall(ConstantProductPool.removeLiquidity, (1e9, 0, 0, address(re), block.timestamp))
        );
        bytes32 before = _state();
        uint256 reLp = pool2.balanceOf(address(re));
        vm.prank(relayer);
        vm.expectRevert(ConstantProductPool.InsufficientInput.selector);
        router2.executeSwap(o, sig);
        assertEq(_state(), before);
        assertEq(pool2.balanceOf(address(re)), reLp);
    }

    function test_SC20_reentrant_token_cannot_reenter_pool_during_swap_payout() public {
        // swap b -> re: the pool pays out `re`, whose transfer tries to re-enter the pool
        b.mint(owner, 1e8);
        vm.prank(owner);
        b.approve(address(router2), type(uint256).max);
        SwapOrderLib.SwapOrder memory o =
            SwapOrderLib.SwapOrder(owner, address(b), address(re), 1e8, 1, recipient, 0, block.timestamp + 600);
        bytes memory sig = _sign(OWNER_PK, o, router2.domainSeparator());
        re.arm(address(pool2), abi.encodeCall(ConstantProductPool.addLiquidity, (1, 1, 0, 0, owner, block.timestamp)));
        vm.prank(relayer);
        vm.expectRevert(ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        router2.executeSwap(o, sig);
        assertEq(router2.nonces(owner), 0);
    }
}
