// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RouterFixture} from "../helpers/RouterFixture.sol";
import {SwapRouter} from "../../src/SwapRouter.sol";
import {ConstantProductPool} from "../../src/ConstantProductPool.sol";
import {PoolMath} from "../../src/libraries/PoolMath.sol";
import {SwapOrderLib} from "../../src/libraries/SwapOrderLib.sol";

contract RouterTest is RouterFixture {
    event SwapExecuted(
        bytes32 indexed orderHash,
        address indexed owner,
        address indexed recipient,
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 orderNonce
    );

    function test_domain_separator_matches_golden_vector() public view {
        string memory json = vm.readFile("../packages/crypto-vectors/eip712-swap-order.json");
        assertEq(address(router), vm.parseJsonAddress(json, ".domain.verifyingContract"));
        assertEq(router.domainSeparator(), _domain("ECCLabSwapRouter", "1", 31337, GOLDEN_ROUTER));
        SwapOrderLib.SwapOrder memory o = SwapOrderLib.SwapOrder({
            owner: vm.parseJsonAddress(json, ".cases[0].order.owner"),
            tokenIn: vm.parseJsonAddress(json, ".cases[0].order.tokenIn"),
            tokenOut: vm.parseJsonAddress(json, ".cases[0].order.tokenOut"),
            amountIn: vm.parseUint(vm.parseJsonString(json, ".cases[0].order.amountIn")),
            minAmountOut: vm.parseUint(vm.parseJsonString(json, ".cases[0].order.minAmountOut")),
            recipient: vm.parseJsonAddress(json, ".cases[0].order.recipient"),
            nonce: vm.parseUint(vm.parseJsonString(json, ".cases[0].order.nonce")),
            deadline: vm.parseUint(vm.parseJsonString(json, ".cases[0].order.deadline"))
        });
        assertEq(router.orderHash(o), vm.parseJsonBytes32(json, ".cases[0].digest"));
    }

    function test_SC01_happy_path() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        // A real floor taken from the live quote (99% of it) instead of the fixture's `minAmountOut: 1`:
        // PoolMath reverts when out == 0, so with a floor of 1 the assertGe below could never fail and the
        // slippage check would be a tautology.
        o.minAmountOut = pool.quoteExactInput(address(a), 1e18) * 99 / 100;
        bytes memory sig = _sign(o);
        (uint112 r0, uint112 r1) = pool.getReserves();
        uint256 expected = PoolMath.getAmountOut(1e18, r0, r1);
        uint256 ownerA = a.balanceOf(owner);
        vm.expectEmit(true, true, true, true, address(router));
        emit SwapExecuted(router.orderHash(o), owner, recipient, address(a), address(b), 1e18, expected, 0);
        vm.prank(relayer);
        uint256 out = router.executeSwap(o, sig);
        assertEq(out, expected);
        assertGe(out, o.minAmountOut);
        assertEq(router.nonces(owner), 1);
        assertEq(b.balanceOf(recipient), expected);
        assertEq(a.balanceOf(owner), ownerA - 1e18);
        assertEq(a.balanceOf(relayer), 0);
    }

    function test_initialize_only_once_by_deployer() public {
        vm.expectRevert(SwapRouter.AlreadyInitialized.selector);
        router.initialize(address(pool));
        deployCodeTo("SwapRouter.sol:SwapRouter", address(0x1234));
        vm.prank(relayer);
        vm.expectRevert(SwapRouter.NotDeployer.selector);
        SwapRouter(address(0x1234)).initialize(address(pool));
    }

    function test_initialize_rejects_a_pool_wired_to_another_router() public {
        deployCodeTo("SwapRouter.sol:SwapRouter", address(0xBEEF));
        SwapRouter fresh = SwapRouter(address(0xBEEF));
        // `pool` was constructed with the golden Router as its router, so this Router must refuse it:
        // the pool would reject every swap from here (OnlyRouter) — a wiring fault caught at deploy time.
        vm.expectRevert(SwapRouter.PoolRouterMismatch.selector);
        fresh.initialize(address(pool));
        assertEq(fresh.pool(), address(0));
        // A pool constructed for this very Router is accepted.
        ConstantProductPool mine = new ConstantProductPool(address(a), address(b), address(fresh));
        fresh.initialize(address(mine));
        assertEq(fresh.pool(), address(mine));
    }

    function test_initialize_rejects_the_zero_pool() public {
        deployCodeTo("SwapRouter.sol:SwapRouter", address(0xCAFE));
        SwapRouter fresh = SwapRouter(address(0xCAFE));
        // The other three initialize guards (NotDeployer, AlreadyInitialized, PoolRouterMismatch) are covered
        // above; a zero pool would otherwise be wired and only fail at the first swap.
        vm.expectRevert(SwapRouter.InvalidPair.selector);
        fresh.initialize(address(0));
        assertEq(fresh.pool(), address(0));
    }

    function test_execute_before_initialize_reverts() public {
        deployCodeTo("SwapRouter.sol:SwapRouter", address(0x5678));
        SwapRouter fresh = SwapRouter(address(0x5678));
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        bytes memory sig = _sign(OWNER_PK, o, fresh.domainSeparator());
        vm.expectRevert(SwapRouter.NotInitialized.selector);
        fresh.executeSwap(o, sig);
    }
}
