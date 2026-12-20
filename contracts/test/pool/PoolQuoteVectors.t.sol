// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PoolMath} from "../../src/libraries/PoolMath.sol";
import {ConstantProductPool} from "../../src/ConstantProductPool.sol";
import {LabToken} from "../../src/LabToken.sol";

contract PoolMathHarness {
    function getAmountOut(uint256 a, uint256 ri, uint256 ro) external pure returns (uint256) {
        return PoolMath.getAmountOut(a, ri, ro);
    }

    function feeNum() external pure returns (uint256) {
        return PoolMath.FEE_NUM;
    }

    function feeDen() external pure returns (uint256) {
        return PoolMath.FEE_DEN;
    }
}

contract PoolQuoteVectorsTest is Test {
    string json;
    PoolMathHarness h;

    function setUp() public {
        json = vm.readFile("../packages/crypto-vectors/pool-quotes.json");
        h = new PoolMathHarness();
    }

    function _u(string memory path) internal view returns (uint256) {
        return vm.parseUint(vm.parseJsonString(json, path));
    }

    function test_SC15_SC16_vectors_match_pool_math() public {
        uint256 count;
        while (vm.keyExistsJson(json, string.concat(".cases[", vm.toString(count), "]"))) count++;
        assertGe(count, 12);
        for (uint256 i = 0; i < count; i++) {
            string memory p = string.concat(".cases[", vm.toString(i), "]");
            uint256 a = _u(string.concat(p, ".amountIn"));
            uint256 ri = _u(string.concat(p, ".reserveIn"));
            uint256 ro = _u(string.concat(p, ".reserveOut"));
            string memory expectKind = vm.parseJsonString(json, string.concat(p, ".expect"));
            if (keccak256(bytes(expectKind)) == keccak256("ok")) {
                assertEq(
                    h.getAmountOut(a, ri, ro),
                    _u(string.concat(p, ".amountOut")),
                    vm.parseJsonString(json, string.concat(p, ".id"))
                );
            } else {
                vm.expectRevert(PoolMath.InsufficientOutput.selector);
                h.getAmountOut(a, ri, ro);
            }
        }
    }

    /// @notice The fee the vector file declares is the fee PoolMath charges: FEE_NUM/FEE_DEN are internal
    /// constants, so without this the `.fee` block could drift away from the implementation and only be caught
    /// indirectly through the amountOut values.
    function test_fee_block_matches_pool_math() public view {
        assertEq(h.feeNum(), vm.parseJsonUint(json, ".fee.num"), "fee numerator drifted from pool-quotes.json");
        assertEq(h.feeDen(), vm.parseJsonUint(json, ".fee.den"), "fee denominator drifted from pool-quotes.json");
    }

    function test_vector_end_to_end_on_pool() public {
        // case "decimals_18_to_6": reserves 1e24 LBA / 2e12 LBB, amountIn 1e18 LBA
        address minter = address(this);
        LabToken a = new LabToken("A", "LBA", 18, minter);
        LabToken b = new LabToken("B", "LBB", 6, minter);
        ConstantProductPool pool = new ConstantProductPool(address(a), address(b), makeAddr("router"));
        a.mint(address(this), 1e24);
        b.mint(address(this), 2e12);
        a.approve(address(pool), type(uint256).max);
        b.approve(address(pool), type(uint256).max);
        pool.addLiquidity(1e24, 2e12, 0, 0, address(this), block.timestamp);
        uint256 expected = _u(".cases[2].amountOut");
        assertEq(vm.parseJsonString(json, ".cases[2].id"), "decimals_18_to_6");
        assertEq(pool.quoteExactInput(address(a), 1e18), expected);
    }
}
