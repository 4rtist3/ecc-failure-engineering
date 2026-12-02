// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RouterFixture} from "../helpers/RouterFixture.sol";
import {SwapRouter} from "../../src/SwapRouter.sol";
import {SwapOrderLib} from "../../src/libraries/SwapOrderLib.sol";

/// @notice Track G G04 — on-chain evidence that crypto acceptance != business acceptance.
/// A cryptographically well-formed signature does not create a second state change when the
/// order nonce is spent, when the signature is a malleable high-s twin, or when a signed field
/// or the domain was changed after signing.
contract ReplayTest is RouterFixture {
    function _reserves() internal view returns (uint112 r0, uint112 r1) {
        (r0, r1) = pool.getReserves();
    }

    function test_ReplayUsedOrderReverts_ReservesUnchanged() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        bytes memory sig = _sign(o);
        vm.prank(relayer);
        router.executeSwap(o, sig);
        (uint112 r0, uint112 r1) = _reserves();

        // Replaying the same (order, signature): the nonce is spent.
        vm.prank(relayer);
        vm.expectRevert(SwapRouter.InvalidNonce.selector);
        router.executeSwap(o, sig);

        (uint112 s0, uint112 s1) = _reserves();
        assertEq(s0, r0);
        assertEq(s1, r1);
        assertEq(router.nonces(owner), 1);
    }

    function test_HighSMalleableTwin_NoSecondSwap() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        bytes memory sig = _sign(o);
        bytes memory twin = _highS(sig); // s' = n - s, same order
        (uint112 r0, uint112 r1) = _reserves();

        // Strict low-s policy (OZ tryRecover) rejects the malleable twin outright.
        vm.prank(relayer);
        vm.expectRevert(SwapRouter.InvalidSignature.selector);
        router.executeSwap(o, twin);

        (uint112 s0, uint112 s1) = _reserves();
        assertEq(s0, r0);
        assertEq(s1, r1);
        assertEq(router.nonces(owner), 0);
    }

    function test_MutatedRecipient_InvalidSignature() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        bytes memory sig = _sign(o);
        o.recipient = makeAddr("attacker"); // change a signed field after signing
        (uint112 r0, uint112 r1) = _reserves();

        vm.prank(relayer);
        vm.expectRevert(SwapRouter.InvalidSignature.selector);
        router.executeSwap(o, sig);

        (uint112 s0, uint112 s1) = _reserves();
        assertEq(s0, r0);
        assertEq(s1, r1);
    }

    function test_MutatedDomainChainId_Rejected() public {
        SwapOrderLib.SwapOrder memory o = _order(1e18);
        // Sign under the wrong chainId (1 instead of 31337): valid ECDSA, wrong domain.
        bytes memory sig = _sign(OWNER_PK, o, _domain("ECCLabSwapRouter", "1", 1, GOLDEN_ROUTER));

        vm.prank(relayer);
        vm.expectRevert(SwapRouter.InvalidSignature.selector);
        router.executeSwap(o, sig);
        assertEq(router.nonces(owner), 0);
    }
}
