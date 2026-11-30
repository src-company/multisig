// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "forge-std/Script.sol";
import {HashSigExecutor} from "../src/mods/HashSigExecutor.sol";

interface ISafeSummoner {
    function create2Deploy(bytes calldata bytecode, bytes32 salt) external payable returns (address);
}

/// @dev Deploys HashSigExecutor through SafeSummoner (CREATE2), the same
/// deployer as the rest of the suite, so the address depends only on the salt
/// and the init code and is the same on every chain.
///
/// The module is experimental and unaudited, so this script refuses any chain
/// other than Sepolia, Base Sepolia and a local node unless ALLOW_MAINNET=true.
///
///   # dry run: prints the address, sends nothing
///   forge script script/DeployHashSigExecutor.s.sol --rpc-url $SEPOLIA_RPC
///
///   # broadcast
///   forge script script/DeployHashSigExecutor.s.sol --rpc-url $SEPOLIA_RPC --broadcast --account <keystore>
///
/// Env:
///   SALT          — bytes32 CREATE2 salt (default: 0)
///   SUMMONER      — deployer address (default: SafeSummoner)
///   ALLOW_MAINNET — set true to deploy outside the testnet allowlist
contract DeployHashSigExecutor is Script {
    address constant SAFE_SUMMONER = 0x00000000004473e1f31C8266612e7FD5504e6f2a;

    error ChainNotAllowed(uint256 chainId);
    error NoSummoner(address summoner);
    error GuardMarkedAddress(address predicted);
    error AddressMismatch(address predicted, address deployed);

    function run() external returns (address module) {
        bytes32 salt = vm.envOr("SALT", bytes32(0));
        address summoner = vm.envOr("SUMMONER", SAFE_SUMMONER);
        checkChain(block.chainid, vm.envOr("ALLOW_MAINNET", false));
        require(summoner.code.length != 0, NoSummoner(summoner));

        bytes memory initCode = type(HashSigExecutor).creationCode;
        module = predict(summoner, salt, initCode);
        checkAddress(module);

        console.log("chain      ", block.chainid);
        console.log("summoner   ", summoner);
        console.logBytes32(salt);
        console.logBytes32(keccak256(initCode));
        console.log("module     ", module);

        if (module.code.length != 0) {
            console.log("already deployed, nothing to do");
            return module;
        }

        vm.startBroadcast();
        address deployed = ISafeSummoner(summoner).create2Deploy(initCode, salt);
        vm.stopBroadcast();
        require(deployed == module, AddressMismatch(module, deployed));
    }

    function predict(address summoner, bytes32 salt, bytes memory initCode) public pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), summoner, salt, keccak256(initCode))))));
    }

    /// @dev Testnets and local only, unless explicitly overridden.
    function checkChain(uint256 chainId, bool allowMainnet) public pure {
        bool testnet = chainId == 11155111 || chainId == 84532 || chainId == 31337;
        require(testnet || allowMainnet, ChainNotAllowed(chainId));
    }

    /// @dev A 0x1111 marker would make the wallet call the module as a guard,
    /// with a signature bundle it does not accept, and brick the wallet.
    function checkAddress(address a) public pure {
        uint160 v = uint160(a);
        require(v >> 144 != 0x1111 && v & 0xFFFF != 0x1111, GuardMarkedAddress(a));
    }
}
