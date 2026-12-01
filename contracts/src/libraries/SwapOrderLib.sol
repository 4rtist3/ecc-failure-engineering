// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice EIP-712 encoding of SwapOrder. `nonce` is the Router orderNonce (not gasNonce, not iv).
library SwapOrderLib {
    struct SwapOrder {
        address owner;
        address tokenIn;
        address tokenOut;
        uint256 amountIn;
        uint256 minAmountOut;
        address recipient;
        uint256 nonce;
        uint256 deadline;
    }

    bytes32 internal constant SWAP_ORDER_TYPEHASH = keccak256(
        "SwapOrder(address owner,address tokenIn,address tokenOut,uint256 amountIn,uint256 minAmountOut,address recipient,uint256 nonce,uint256 deadline)"
    );

    function hash(SwapOrder memory o) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                SWAP_ORDER_TYPEHASH,
                o.owner,
                o.tokenIn,
                o.tokenOut,
                o.amountIn,
                o.minAmountOut,
                o.recipient,
                o.nonce,
                o.deadline
            )
        );
    }

    function digest(bytes32 domainSeparator, SwapOrder memory o) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, hash(o)));
    }
}
