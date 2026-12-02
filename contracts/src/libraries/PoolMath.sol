// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Exact-input constant-product quote with a 3/1000 fee, rounded down (ADR 0005).
library PoolMath {
    error InsufficientInputAmount();
    error InsufficientLiquidity();
    error InsufficientOutput();

    uint256 internal constant FEE_NUM = 3;
    uint256 internal constant FEE_DEN = 1000;

    function getAmountOut(uint256 amountIn, uint256 reserveIn, uint256 reserveOut) internal pure returns (uint256) {
        if (amountIn == 0) revert InsufficientInputAmount();
        if (reserveIn == 0 || reserveOut == 0) revert InsufficientLiquidity();
        uint256 withFee = amountIn * (FEE_DEN - FEE_NUM);
        uint256 out = (withFee * reserveOut) / (reserveIn * FEE_DEN + withFee);
        if (out == 0) revert InsufficientOutput();
        return out;
    }
}
