// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {SwapOrderLib} from "../src/libraries/SwapOrderLib.sol";

contract SwapOrderVectorsTest is Test {
    bytes32 constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    string json;

    function setUp() public {
        json = vm.readFile("../packages/crypto-vectors/eip712-swap-order.json");
    }

    function _domainSeparator() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                keccak256(bytes(vm.parseJsonString(json, ".domain.name"))),
                keccak256(bytes(vm.parseJsonString(json, ".domain.version"))),
                vm.parseJsonUint(json, ".domain.chainId"),
                vm.parseJsonAddress(json, ".domain.verifyingContract")
            )
        );
    }

    function _order(string memory p) internal view returns (SwapOrderLib.SwapOrder memory o) {
        o.owner = vm.parseJsonAddress(json, string.concat(p, ".owner"));
        o.tokenIn = vm.parseJsonAddress(json, string.concat(p, ".tokenIn"));
        o.tokenOut = vm.parseJsonAddress(json, string.concat(p, ".tokenOut"));
        o.amountIn = vm.parseUint(vm.parseJsonString(json, string.concat(p, ".amountIn")));
        o.minAmountOut = vm.parseUint(vm.parseJsonString(json, string.concat(p, ".minAmountOut")));
        o.recipient = vm.parseJsonAddress(json, string.concat(p, ".recipient"));
        o.nonce = vm.parseUint(vm.parseJsonString(json, string.concat(p, ".nonce")));
        o.deadline = vm.parseUint(vm.parseJsonString(json, string.concat(p, ".deadline")));
    }

    function test_vectors() public view {
        bytes32 ds = _domainSeparator();
        for (uint256 i = 0; i < 5; i++) {
            string memory p = string.concat(".cases[", vm.toString(i), "]");
            bytes32 digest = SwapOrderLib.digest(ds, _order(string.concat(p, ".order")));
            assertEq(digest, vm.parseJsonBytes32(json, string.concat(p, ".digest")), "digest");
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".signature"));
            address signer = vm.parseJsonAddress(json, string.concat(p, ".signer"));
            string memory expectKind = vm.parseJsonString(json, string.concat(p, ".expect"));
            (address rec, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, sig);
            if (_eq(expectKind, "valid")) {
                assertEq(uint8(err), uint8(ECDSA.RecoverError.NoError));
                assertEq(rec, signer);
            } else if (_eq(expectKind, "reject_high_s")) {
                assertEq(uint8(err), uint8(ECDSA.RecoverError.InvalidSignatureS));
            } else if (_eq(expectKind, "signer_mismatch")) {
                assertEq(uint8(err), uint8(ECDSA.RecoverError.NoError));
                assertTrue(rec != signer);
            } else {
                revert("unknown expect");
            }
        }
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
