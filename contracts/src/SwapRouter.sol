// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {SwapOrderLib} from "./libraries/SwapOrderLib.sol";
import {ConstantProductPool} from "./ConstantProductPool.sol";

/// @notice Executes EIP-712 signed SwapOrders submitted by any relayer.
/// The Router independently checks structure, pair, deadline, orderNonce and signer (strict low-s);
/// it never trusts the backend. `nonces[owner]` is the orderNonce (ADR 0004), not a gas nonce.
contract SwapRouter is EIP712, ReentrancyGuard {
    using SafeERC20 for IERC20;

    error AlreadyInitialized();
    error NotInitialized();
    error NotDeployer();
    error Expired();
    error InvalidOrder();
    error InvalidPair();
    error InvalidNonce();
    error InvalidSignature();
    error PoolRouterMismatch();

    event Initialized(address indexed pool);
    event SwapExecuted(
        bytes32 indexed orderHash,
        address indexed owner,
        address indexed recipient,
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 orderNonce
    );

    address public immutable deployer;
    ConstantProductPool private _pool;
    mapping(address => uint256) public nonces;

    constructor() EIP712("ECCLabSwapRouter", "1") {
        deployer = msg.sender;
    }

    /// @notice One-time wiring to the pool (the pool needs the Router address at construction).
    function initialize(address pool_) external {
        if (msg.sender != deployer) revert NotDeployer();
        if (address(_pool) != address(0)) revert AlreadyInitialized();
        if (pool_ == address(0)) revert InvalidPair();
        // The pool only accepts `swap` from the router it was constructed with: wiring a pool that
        // trusts somebody else would leave this Router unable to settle, and only a deployment-time
        // check can catch it. A pool that is not a ConstantProductPool reverts here as well.
        if (ConstantProductPool(pool_).router() != address(this)) revert PoolRouterMismatch();
        _pool = ConstantProductPool(pool_);
        emit Initialized(pool_);
    }

    function pool() external view returns (address) {
        return address(_pool);
    }

    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    function orderHash(SwapOrderLib.SwapOrder calldata o) public view returns (bytes32) {
        return _hashTypedDataV4(SwapOrderLib.hash(o));
    }

    function executeSwap(SwapOrderLib.SwapOrder calldata o, bytes calldata signature)
        external
        nonReentrant
        returns (uint256 amountOut)
    {
        ConstantProductPool p = _pool;
        if (address(p) == address(0)) revert NotInitialized();
        (bytes32 h, uint256 orderNonce) = _validate(p, o, signature);
        nonces[o.owner] = orderNonce + 1; // consumed before any external call; a revert restores it
        IERC20(o.tokenIn).safeTransferFrom(o.owner, address(p), o.amountIn);
        amountOut = p.swap(o.tokenIn, o.amountIn, o.minAmountOut, o.recipient);
        emit SwapExecuted(h, o.owner, o.recipient, o.tokenIn, o.tokenOut, o.amountIn, amountOut, orderNonce);
    }

    /// @dev Structure -> pair -> deadline -> nonce -> signature; returns the EIP-712 digest and orderNonce.
    function _validate(ConstantProductPool p, SwapOrderLib.SwapOrder calldata o, bytes calldata signature)
        internal
        view
        returns (bytes32 h, uint256 orderNonce)
    {
        if (o.owner == address(0) || o.recipient == address(0) || o.amountIn == 0 || o.minAmountOut == 0) {
            revert InvalidOrder();
        }
        _checkPair(p, o.tokenIn, o.tokenOut);
        if (block.timestamp > o.deadline) revert Expired();
        orderNonce = nonces[o.owner];
        if (o.nonce != orderNonce) revert InvalidNonce();
        h = orderHash(o);
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(h, signature);
        if (err != ECDSA.RecoverError.NoError || signer != o.owner) revert InvalidSignature();
    }

    function _checkPair(ConstantProductPool p, address tokenIn, address tokenOut) internal view {
        address t0 = p.token0();
        address t1 = p.token1();
        bool ok = (tokenIn == t0 && tokenOut == t1) || (tokenIn == t1 && tokenOut == t0);
        if (!ok) revert InvalidPair();
    }
}
