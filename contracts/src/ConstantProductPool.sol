// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {PoolMath} from "./libraries/PoolMath.sol";

/// @notice One-pair constant-product pool (ADR 0005). The pool itself is the LP token.
/// Only the Router may call `swap`, after transferring `amountIn` of `tokenIn` to the pool.
contract ConstantProductPool is ERC20, ReentrancyGuard {
    using SafeERC20 for IERC20;

    error OnlyRouter();
    error Expired();
    error InvalidToken();
    error InsufficientLiquidity();
    error InsufficientOutput();
    error InsufficientInput();
    error InsufficientAmount();
    error Overflow();

    event Mint(address indexed sender, address indexed to, uint256 amount0, uint256 amount1, uint256 liquidity);
    event Burn(address indexed sender, address indexed to, uint256 amount0, uint256 amount1, uint256 liquidity);
    event Swap(address indexed tokenIn, uint256 amountIn, uint256 amountOut, address indexed recipient);
    event Sync(uint112 reserve0, uint112 reserve1);

    uint256 public constant MINIMUM_LIQUIDITY = 1000;
    address internal constant DEAD = 0x000000000000000000000000000000000000dEaD;

    address public immutable token0;
    address public immutable token1;
    address public immutable router;

    uint112 private reserve0;
    uint112 private reserve1;

    constructor(address token0_, address token1_, address router_) ERC20("ECCLab LP", "ECLP") {
        if (token0_ == address(0) || token1_ == address(0) || token0_ == token1_) revert InvalidToken();
        token0 = token0_;
        token1 = token1_;
        router = router_;
    }

    modifier ensure(uint256 deadline) {
        if (block.timestamp > deadline) revert Expired();
        _;
    }

    function getReserves() public view returns (uint112, uint112) {
        return (reserve0, reserve1);
    }

    function quoteExactInput(address tokenIn, uint256 amountIn) external view returns (uint256) {
        (uint256 rIn, uint256 rOut) = _ordered(tokenIn);
        return PoolMath.getAmountOut(amountIn, rIn, rOut);
    }

    function addLiquidity(
        uint256 amount0Desired,
        uint256 amount1Desired,
        uint256 amount0Min,
        uint256 amount1Min,
        address to,
        uint256 deadline
    ) external nonReentrant ensure(deadline) returns (uint256 amount0, uint256 amount1, uint256 liquidity) {
        (uint256 r0, uint256 r1) = (reserve0, reserve1);
        uint256 supply = totalSupply();
        if (supply == 0) {
            (amount0, amount1) = (amount0Desired, amount1Desired);
        } else {
            uint256 amount1Optimal = (amount0Desired * r1) / r0;
            if (amount1Optimal <= amount1Desired) {
                (amount0, amount1) = (amount0Desired, amount1Optimal);
            } else {
                (amount0, amount1) = ((amount1Desired * r0) / r1, amount1Desired);
            }
        }
        if (amount0 < amount0Min || amount1 < amount1Min) revert InsufficientAmount();

        IERC20(token0).safeTransferFrom(msg.sender, address(this), amount0);
        IERC20(token1).safeTransferFrom(msg.sender, address(this), amount1);

        if (supply == 0) {
            liquidity = Math.sqrt(amount0 * amount1);
            if (liquidity <= MINIMUM_LIQUIDITY) revert InsufficientLiquidity();
            liquidity -= MINIMUM_LIQUIDITY;
            _mint(DEAD, MINIMUM_LIQUIDITY);
        } else {
            liquidity = Math.min((amount0 * supply) / r0, (amount1 * supply) / r1);
        }
        if (liquidity == 0) revert InsufficientLiquidity();
        _mint(to, liquidity);
        _sync();
        emit Mint(msg.sender, to, amount0, amount1, liquidity);
    }

    function removeLiquidity(uint256 liquidity, uint256 amount0Min, uint256 amount1Min, address to, uint256 deadline)
        external
        nonReentrant
        ensure(deadline)
        returns (uint256 amount0, uint256 amount1)
    {
        uint256 supply = totalSupply();
        amount0 = (liquidity * reserve0) / supply;
        amount1 = (liquidity * reserve1) / supply;
        if (amount0 < amount0Min || amount1 < amount1Min) revert InsufficientAmount();
        if (amount0 == 0 && amount1 == 0) revert InsufficientLiquidity();
        _burn(msg.sender, liquidity);
        IERC20(token0).safeTransfer(to, amount0);
        IERC20(token1).safeTransfer(to, amount1);
        _sync();
        emit Burn(msg.sender, to, amount0, amount1, liquidity);
    }

    function swap(address tokenIn, uint256 amountIn, uint256 minAmountOut, address recipient)
        external
        nonReentrant
        returns (uint256 amountOut)
    {
        if (msg.sender != router) revert OnlyRouter();
        (uint256 rIn, uint256 rOut) = _ordered(tokenIn);
        address tokenOut = tokenIn == token0 ? token1 : token0;
        if (IERC20(tokenIn).balanceOf(address(this)) < rIn + amountIn) revert InsufficientInput();
        amountOut = PoolMath.getAmountOut(amountIn, rIn, rOut);
        if (amountOut < minAmountOut) revert InsufficientOutput();
        IERC20(tokenOut).safeTransfer(recipient, amountOut);
        _sync();
        emit Swap(tokenIn, amountIn, amountOut, recipient);
    }

    function _ordered(address tokenIn) internal view returns (uint256 rIn, uint256 rOut) {
        if (tokenIn == token0) return (reserve0, reserve1);
        if (tokenIn == token1) return (reserve1, reserve0);
        revert InvalidToken();
    }

    function _sync() internal {
        uint256 b0 = IERC20(token0).balanceOf(address(this));
        uint256 b1 = IERC20(token1).balanceOf(address(this));
        if (b0 > type(uint112).max || b1 > type(uint112).max) revert Overflow();
        reserve0 = uint112(b0);
        reserve1 = uint112(b1);
        emit Sync(reserve0, reserve1);
    }
}
