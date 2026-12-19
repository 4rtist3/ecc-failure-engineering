// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RouterFixture} from "../helpers/RouterFixture.sol";
import {SwapRouter} from "../../src/SwapRouter.sol";
import {ConstantProductPool} from "../../src/ConstantProductPool.sol";
import {PoolMath} from "../../src/libraries/PoolMath.sol";
import {SwapOrderLib} from "../../src/libraries/SwapOrderLib.sol";

/// SC02-SC12, SC14. Every negative case asserts token balances, reserves, LP supply and nonce are unchanged.
contract RouterSecurityTest is RouterFixture {
    function _snap() internal view returns (bytes32) {
        (uint112 r0, uint112 r1) = pool.getReserves();
        return keccak256(
            abi.encode(
                a.balanceOf(owner),
                b.balanceOf(owner),
                a.balanceOf(recipient),
                b.balanceOf(recipient),
                a.balanceOf(address(pool)),
                b.balanceOf(address(pool)),
                r0,
                r1,
                pool.totalSupply(),
                router.nonces(owner)
            )
        );
    }

    function _expectRejected(SwapOrderLib.SwapOrder memory o, bytes memory sig, bytes4 err) internal {
        bytes32 before = _snap();
        vm.prank(relayer);
        if (err == bytes4(0)) vm.expectRevert();
        else vm.expectRevert(err);
        router.executeSwap(o, sig);
        assertEq(_snap(), before, "state changed");
    }

    function _copy(SwapOrderLib.SwapOrder memory o) internal pure returns (SwapOrderLib.SwapOrder memory) {
        return SwapOrderLib.SwapOrder(
            o.owner, o.tokenIn, o.tokenOut, o.amountIn, o.minAmountOut, o.recipient, o.nonce, o.deadline
        );
    }

    function _ok(SwapOrderLib.SwapOrder memory o, bytes memory sig) internal returns (uint256) {
        vm.prank(relayer);
        return router.executeSwap(o, sig);
    }

    function test_SC02_replay_same_order() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        bytes memory sig = _sign(o);
        _ok(o, sig);
        _expectRejected(o, sig, SwapRouter.InvalidNonce.selector);
    }

    function test_replay_with_mutated_signature_bytes() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        bytes memory sig = _sign(o);
        _ok(o, sig); // nonce 0 is spent
        // The replay itself: the spent nonce is what rejects it, mutated signature or not.
        _expectRejected(o, _highS(sig), SwapRouter.InvalidNonce.selector);
        // The mutation is not hidden behind that nonce check: on the next (still unspent) nonce the
        // same kind of mutated signature is rejected by the SIGNATURE check, and the nonce stays unspent.
        SwapOrderLib.SwapOrder memory next = _order(1e18); // nonce 1
        bytes memory good = _sign(next);
        _expectRejected(next, _highS(good), SwapRouter.InvalidSignature.selector);
        bytes memory flipped = bytes.concat(good);
        flipped[0] = bytes1(uint8(flipped[0]) ^ 0x01); // one bit of r
        _expectRejected(next, flipped, SwapRouter.InvalidSignature.selector);
        assertEq(router.nonces(owner), 1);
        _ok(next, good); // the untouched signature for the next nonce still works
    }

    function test_SC03_two_orders_same_nonce() public {
        SwapOrderLib.SwapOrder memory o1 = _order(1e18);
        SwapOrderLib.SwapOrder memory o2 = _order(2e18);
        bytes memory s1 = _sign(o1);
        bytes memory s2 = _sign(o2);
        assertTrue(router.orderHash(o1) != router.orderHash(o2));
        _ok(o1, s1);
        _expectRejected(o2, s2, SwapRouter.InvalidNonce.selector);
    }

    function test_SC04_field_tamper() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        bytes memory sig = _sign(o);
        for (uint256 i = 0; i < 8; i++) {
            SwapOrderLib.SwapOrder memory t = _copy(o); // memory structs alias on assignment
            if (i == 0) t.owner = makeAddr("mallory");
            if (i == 1) (t.tokenIn, t.tokenOut) = (o.tokenOut, o.tokenIn);
            if (i == 2) t.tokenOut = address(0xBEEF);
            if (i == 3) t.amountIn = o.amountIn + 1;
            if (i == 4) t.minAmountOut = o.minAmountOut + 1;
            if (i == 5) t.recipient = makeAddr("mallory");
            if (i == 6) t.nonce = o.nonce + 1;
            if (i == 7) t.deadline = o.deadline + 1;
            _expectRejected(t, sig, bytes4(0));
        }
        _ok(o, sig); // the untampered order still works
    }

    function test_SC05_wrong_chainid() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        bytes memory sig = _sign(OWNER_PK, o, _domain("ECCLabSwapRouter", "1", 1, address(router)));
        _expectRejected(o, sig, SwapRouter.InvalidSignature.selector);
    }

    function test_SC06_wrong_verifying_contract() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        bytes memory sig = _sign(OWNER_PK, o, _domain("ECCLabSwapRouter", "1", 31337, address(0xDEAD)));
        _expectRejected(o, sig, SwapRouter.InvalidSignature.selector);
    }

    function test_SC07_wrong_name_or_version() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        _expectRejected(
            o,
            _sign(OWNER_PK, o, _domain("OtherRouter", "1", 31337, address(router))),
            SwapRouter.InvalidSignature.selector
        );
        _expectRejected(
            o,
            _sign(OWNER_PK, o, _domain("ECCLabSwapRouter", "2", 31337, address(router))),
            SwapRouter.InvalidSignature.selector
        );
    }

    function test_SC08_deadline_boundaries() public {
        vm.warp(10_000);
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        o.deadline = 10_001; // ts = deadline - 1
        _ok(o, _sign(o));
        o = _order(1e18);
        o.deadline = 10_000; // ts = deadline
        _ok(o, _sign(o));
        o = _order(1e18);
        o.deadline = 9_999; // ts = deadline + 1
        _expectRejected(o, _sign(o), SwapRouter.Expired.selector);
    }

    function test_SC09_zero_recipient_zero_amount_bad_pair() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        o.recipient = address(0);
        _expectRejected(o, _sign(o), SwapRouter.InvalidOrder.selector);
        o = _order(0);
        _expectRejected(o, _sign(o), SwapRouter.InvalidOrder.selector);
        o = _order(1e18);
        o.tokenOut = address(0xBEEF);
        _expectRejected(o, _sign(o), SwapRouter.InvalidPair.selector);
        o = _order(1e18);
        o.tokenOut = o.tokenIn;
        _expectRejected(o, _sign(o), SwapRouter.InvalidPair.selector);
    }

    function test_SC10_insufficient_allowance_or_balance() public {
        vm.prank(owner);
        a.approve(address(router), 1e17);
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        _expectRejected(o, _sign(o), bytes4(0));
        assertEq(router.nonces(owner), 0);
        vm.prank(owner);
        a.approve(address(router), type(uint256).max);
        o = _order(a.balanceOf(owner) + 1);
        _expectRejected(o, _sign(o), bytes4(0));
        assertEq(router.nonces(owner), 0);
    }

    function test_SC11_min_out_too_high() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        o.minAmountOut = pool.quoteExactInput(address(a), 1e18) + 1;
        _expectRejected(o, _sign(o), ConstantProductPool.InsufficientOutput.selector);
    }

    function test_SC12_high_s_bad_length_bad_v() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        bytes memory sig = _sign(o);
        _expectRejected(o, _highS(sig), SwapRouter.InvalidSignature.selector);
        bytes memory short = new bytes(64);
        for (uint256 i = 0; i < 64; i++) short[i] = sig[i];
        _expectRejected(o, short, SwapRouter.InvalidSignature.selector);
        bytes memory badV = bytes.concat(short, bytes1(uint8(29)));
        _expectRejected(o, badV, SwapRouter.InvalidSignature.selector);
        _ok(o, sig);
    }

    function test_SC14_stale_quote_protected_by_min_out() public {
        SwapOrderLib.SwapOrder memory o = _order(1e20);
        o.minAmountOut = pool.quoteExactInput(address(a), 1e20); // quote taken now
        bytes memory sig = _sign(o);
        // another user moves the price first
        uint256 otherPk = 0xB0B;
        address other = vm.addr(otherPk);
        a.mint(other, 1e22);
        vm.prank(other);
        a.approve(address(router), type(uint256).max);
        SwapOrderLib.SwapOrder memory p =
            SwapOrderLib.SwapOrder(other, address(a), address(b), 1e22, 1, other, 0, block.timestamp + 600);
        _ok(p, _sign(otherPk, p, router.domainSeparator()));
        _expectRejected(o, sig, ConstantProductPool.InsufficientOutput.selector);
    }
}
