// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LabToken} from "./LabToken.sol";

/// @notice Lab-only faucet: anyone may drip fixed amounts of both lab tokens. Never deploy outside the lab chain.
contract Faucet {
    LabToken public immutable tokenA;
    LabToken public immutable tokenB;
    uint256 public immutable dripA;
    uint256 public immutable dripB;

    event Dripped(address indexed to, uint256 amountA, uint256 amountB);

    constructor(LabToken a, LabToken b, uint256 dripA_, uint256 dripB_) {
        tokenA = a;
        tokenB = b;
        dripA = dripA_;
        dripB = dripB_;
    }

    function drip(address to) external {
        tokenA.mint(to, dripA);
        tokenB.mint(to, dripB);
        emit Dripped(to, dripA, dripB);
    }
}
