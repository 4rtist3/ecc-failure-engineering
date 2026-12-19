// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {SwapRouter} from "../../src/SwapRouter.sol";
import {ConstantProductPool} from "../../src/ConstantProductPool.sol";
import {LabToken} from "../../src/LabToken.sol";
import {SwapOrderLib} from "../../src/libraries/SwapOrderLib.sol";

/// @notice Shared setup: Router at the golden-vector address, two lab tokens, a seeded pool,
/// an order owner (key OWNER_PK) who approved the Router, and a separate relayer.
abstract contract RouterFixture is Test {
    address constant GOLDEN_ROUTER = 0x5FbDB2315678afecb367f032d93F642f64180aa3;
    bytes32 constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    uint256 constant OWNER_PK = 0xA11CE;
    uint256 constant N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

    SwapRouter router;
    ConstantProductPool pool;
    LabToken a;
    LabToken b;
    address owner;
    address recipient = makeAddr("recipient");
    address relayer = makeAddr("relayer");
    address lp = makeAddr("lp");

    function setUp() public virtual {
        vm.chainId(31337);
        deployCodeTo("SwapRouter.sol:SwapRouter", GOLDEN_ROUTER);
        router = SwapRouter(GOLDEN_ROUTER);
        a = new LabToken("Lab Token A", "LBA", 18, address(this));
        b = new LabToken("Lab Token B", "LBB", 6, address(this));
        pool = new ConstantProductPool(address(a), address(b), address(router));
        router.initialize(address(pool));
        owner = vm.addr(OWNER_PK);
        a.mint(lp, 1e24);
        b.mint(lp, 2e12);
        vm.startPrank(lp);
        a.approve(address(pool), type(uint256).max);
        b.approve(address(pool), type(uint256).max);
        pool.addLiquidity(1e24, 2e12, 0, 0, lp, block.timestamp);
        vm.stopPrank();
        a.mint(owner, 1e21);
        b.mint(owner, 1e10);
        vm.startPrank(owner);
        a.approve(address(router), type(uint256).max);
        b.approve(address(router), type(uint256).max);
        vm.stopPrank();
    }

    function _order(uint256 amountIn) internal view returns (SwapOrderLib.SwapOrder memory o) {
        o = SwapOrderLib.SwapOrder({
            owner: owner,
            tokenIn: address(a),
            tokenOut: address(b),
            amountIn: amountIn,
            minAmountOut: 1,
            recipient: recipient,
            nonce: router.nonces(owner),
            deadline: block.timestamp + 600
        });
    }

    function _domain(string memory name, string memory version, uint256 chainId, address verifying)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), chainId, verifying)
        );
    }

    function _sign(uint256 pk, SwapOrderLib.SwapOrder memory o, bytes32 ds) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, SwapOrderLib.digest(ds, o));
        return abi.encodePacked(r, s, v);
    }

    function _sign(SwapOrderLib.SwapOrder memory o) internal view returns (bytes memory) {
        return _sign(OWNER_PK, o, router.domainSeparator());
    }

    function _highS(bytes memory sig) internal pure returns (bytes memory) {
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        return abi.encodePacked(r, bytes32(N - uint256(s)), v == 27 ? uint8(28) : uint8(27));
    }
}
