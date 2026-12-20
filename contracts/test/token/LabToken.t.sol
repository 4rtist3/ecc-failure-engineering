// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC20Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";
import {LabToken} from "../../src/LabToken.sol";
import {Faucet} from "../../src/Faucet.sol";

contract LabTokenTest is Test {
    // Mirrors Faucet.Dripped so the event can be asserted without inheriting the contract.
    event Dripped(address indexed to, uint256 amountA, uint256 amountB);

    LabToken a;
    LabToken b;
    Faucet faucet;
    address minter = makeAddr("minter");
    address user = makeAddr("user");

    function setUp() public {
        // Faucet address is predicted so the tokens can name it as minter.
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 2);
        a = new LabToken("Lab Token A", "LBA", 18, predicted);
        b = new LabToken("Lab Token B", "LBB", 6, predicted);
        faucet = new Faucet(a, b, 1_000e18, 2_000e6);
        assertEq(address(faucet), predicted);
    }

    function test_decimals() public view {
        assertEq(a.decimals(), 18);
        assertEq(b.decimals(), 6);
    }

    function test_minter_can_mint() public {
        LabToken t = new LabToken("T", "T", 18, minter);
        vm.prank(minter);
        t.mint(user, 5);
        assertEq(t.balanceOf(user), 5);
    }

    function test_SC22_non_minter_cannot_mint() public {
        uint256 supply = a.totalSupply();
        vm.prank(user);
        vm.expectRevert(LabToken.NotMinter.selector);
        a.mint(user, 1);
        assertEq(a.totalSupply(), supply);
    }

    function test_faucet_drip() public {
        faucet.drip(user);
        assertEq(a.balanceOf(user), 1_000e18);
        assertEq(b.balanceOf(user), 2_000e6);
    }

    /// @notice The Faucet had only a positive test; the event it is supposed to emit was never asserted.
    function test_faucet_drip_emits_dripped() public {
        vm.expectEmit(true, false, false, true, address(faucet));
        emit Dripped(user, 1_000e18, 2_000e6);
        faucet.drip(user);
    }

    /// @notice A real Faucet negative case: minting to the zero address must revert and mint nothing.
    function test_faucet_drip_to_zero_address_reverts() public {
        uint256 supplyA = a.totalSupply();
        uint256 supplyB = b.totalSupply();
        vm.expectRevert(abi.encodeWithSelector(IERC20Errors.ERC20InvalidReceiver.selector, address(0)));
        faucet.drip(address(0));
        assertEq(a.totalSupply(), supplyA);
        assertEq(b.totalSupply(), supplyB);
    }

    function test_non_minter_cannot_mint_token_b() public {
        vm.prank(address(0xBEEF));
        vm.expectRevert(LabToken.NotMinter.selector);
        b.mint(user, 1);
    }
}
