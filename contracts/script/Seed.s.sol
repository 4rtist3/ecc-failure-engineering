// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {LabToken} from "../src/LabToken.sol";
import {Faucet} from "../src/Faucet.sol";
import {ConstantProductPool} from "../src/ConstantProductPool.sol";

/// Seeds the lab chain: 10 drips to the deployer, liquidity 100_000 LBA / 200_000 LBB, one drip each
/// to anvil accounts #1 and #2 (public dev keys).
contract Seed is Script {
    address constant USER1 = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
    address constant USER2 = 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC;

    function run() external {
        string memory json = vm.readFile(string.concat("../deployments/", vm.toString(block.chainid), ".json"));
        Faucet faucet = Faucet(vm.parseJsonAddress(json, ".faucet"));
        ConstantProductPool pool = ConstantProductPool(vm.parseJsonAddress(json, ".pool"));
        LabToken a = LabToken(vm.parseJsonAddress(json, ".tokenA.address"));
        LabToken b = LabToken(vm.parseJsonAddress(json, ".tokenB.address"));
        vm.startBroadcast();
        (, address deployer,) = vm.readCallers();
        for (uint256 i = 0; i < 10; i++) {
            faucet.drip(deployer);
        }
        a.approve(address(pool), type(uint256).max);
        b.approve(address(pool), type(uint256).max);
        pool.addLiquidity(100_000e18, 200_000e6, 0, 0, deployer, block.timestamp + 600);
        faucet.drip(USER1);
        faucet.drip(USER2);
        vm.stopBroadcast();
    }
}
