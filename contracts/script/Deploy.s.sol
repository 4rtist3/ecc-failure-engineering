// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {SwapRouter} from "../src/SwapRouter.sol";
import {LabToken} from "../src/LabToken.sol";
import {Faucet} from "../src/Faucet.sol";
import {ConstantProductPool} from "../src/ConstantProductPool.sol";

/// Order matters: the Router must be the deployer's first contract (golden EIP-712 address, ADR 0002).
contract Deploy is Script {
    function run() external {
        vm.startBroadcast();
        (, address deployer,) = vm.readCallers();
        require(vm.getNonce(deployer) == 0, "Deploy needs a fresh deployer (nonce 0)");
        SwapRouter router = new SwapRouter();
        address faucetAddr = vm.computeCreateAddress(deployer, vm.getNonce(deployer) + 2);
        LabToken a = new LabToken("Lab Token A", "LBA", 18, faucetAddr);
        LabToken b = new LabToken("Lab Token B", "LBB", 6, faucetAddr);
        Faucet faucet = new Faucet(a, b, 10_000e18, 20_000e6);
        require(address(faucet) == faucetAddr, "faucet address prediction failed");
        ConstantProductPool pool = new ConstantProductPool(address(a), address(b), address(router));
        router.initialize(address(pool));
        vm.stopBroadcast();

        string memory k = "deploy";
        vm.serializeUint(k, "chainId", block.chainid);
        vm.serializeUint(k, "deployBlock", block.number);
        vm.serializeAddress(k, "deployer", deployer);
        vm.serializeAddress(k, "router", address(router));
        vm.serializeAddress(k, "pool", address(pool));
        vm.serializeAddress(k, "faucet", address(faucet));
        vm.serializeString(k, "abiDir", "contracts/out");
        vm.serializeString(k, "tokenA", _token("tokenA", a));
        string memory out = vm.serializeString(k, "tokenB", _token("tokenB", b));
        vm.writeJson(out, string.concat("../deployments/", vm.toString(block.chainid), ".json"));
    }

    function _token(string memory key, LabToken t) internal returns (string memory) {
        vm.serializeAddress(key, "address", address(t));
        vm.serializeString(key, "symbol", t.symbol());
        return vm.serializeUint(key, "decimals", t.decimals());
    }
}
