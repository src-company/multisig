// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "forge-std/Script.sol";
import {PQExecutor} from "../src/mods/PQExecutor.sol";
import {WotsXmssVerifier} from "../src/mods/verifiers/WotsXmssVerifier.sol";
import {SlhDsaSha2_128sVerifier} from "../src/mods/verifiers/SlhDsaSha2_128sVerifier.sol";
import {TargetSumXmssVerifier} from "../src/mods/verifiers/TargetSumXmssVerifier.sol";

interface ICreateX {
    function deployCreate3(bytes32 salt, bytes memory initCode) external payable returns (address);
    function computeCreate3Address(bytes32 salt) external view returns (address);
}

/// @dev Deploys PQExecutor and its three verifiers through CreateX CREATE3.
/// Addresses depend only on the deployer and the salt — not on the bytecode —
/// so they stay the same across chains and across audit-driven code changes.
///
/// Every salt is SENDER-BOUND (first 20 bytes = deployer, byte 21 = 0x00):
/// with CREATE3 an open salt would let anyone deploy arbitrary code at the
/// address first. Byte 21 = 0x00 means no chain id in the salt, so the address
/// is the same on every chain — and only this deployer can ever fill it.
///
/// The module is experimental and unaudited: the script refuses chains other
/// than Sepolia, Base Sepolia and a local node unless ALLOW_MAINNET=true.
///
///   # dry run (prints addresses, sends nothing)
///   forge script script/DeployPQ.s.sol --rpc-url $SEPOLIA_RPC --sender $DEPLOYER
///   # broadcast
///   forge script script/DeployPQ.s.sol --rpc-url $SEPOLIA_RPC --broadcast \
///     --account <keystore> --sender $DEPLOYER
///
/// Env:
///   DEPLOYER      — the address the salts are bound to (default: --sender)
///   SALT_EXECUTOR — the mined vanity salt for PQExecutor (default: labelled)
///   EXECUTOR_ADDRESS — an executor already deployed another way (e.g. through
///                   a tokenized vanity address): reused after its code is
///                   checked against this build, and not deployed here
///   ALLOW_MAINNET — set true to deploy outside the testnet allowlist
contract DeployPQ is Script {
    ICreateX constant CREATEX = ICreateX(0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed);

    error ChainNotAllowed(uint256 chainId);
    error NoCreateX();
    error SaltNotSenderBound(bytes32 salt);
    error GuardMarkedAddress(address predicted);
    error AddressMismatch(address predicted, address deployed);
    error StaleDeployment(address at);

    struct Deployment {
        address executor;
        address wots;
        address slhDsa;
        address targetSum;
    }

    function run() external returns (Deployment memory d) {
        checkChain(block.chainid, vm.envOr("ALLOW_MAINNET", false));
        require(address(CREATEX).code.length != 0, NoCreateX());
        address deployer = vm.envOr("DEPLOYER", msg.sender);
        bytes32 executorSalt = vm.envOr("SALT_EXECUTOR", labelSalt(deployer, "PQExecutor v2"));

        address preExecutor = vm.envOr("EXECUTOR_ADDRESS", address(0));
        vm.startBroadcast(deployer);
        if (preExecutor != address(0)) {
            require(
                keccak256(preExecutor.code) == keccak256(type(PQExecutor).runtimeCode), StaleDeployment(preExecutor)
            );
            d.executor = preExecutor;
        } else {
            d.executor =
                _deploy(deployer, executorSalt, type(PQExecutor).creationCode, type(PQExecutor).runtimeCode, true);
        }
        d.wots = _deploy(
            deployer,
            labelSalt(deployer, "WotsXmssVerifier v2"),
            type(WotsXmssVerifier).creationCode,
            type(WotsXmssVerifier).runtimeCode,
            false
        );
        d.slhDsa = _deploy(
            deployer,
            labelSalt(deployer, "SlhDsaSha2_128sVerifier v2"),
            type(SlhDsaSha2_128sVerifier).creationCode,
            type(SlhDsaSha2_128sVerifier).runtimeCode,
            false
        );
        d.targetSum = _deploy(
            deployer,
            labelSalt(deployer, "TargetSumXmssVerifier v2"),
            type(TargetSumXmssVerifier).creationCode,
            type(TargetSumXmssVerifier).runtimeCode,
            false
        );
        vm.stopBroadcast();

        console.log("chain              ", block.chainid);
        console.log("deployer           ", deployer);
        console.log("PQExecutor         ", d.executor);
        console.log("WotsXmssVerifier   ", d.wots);
        console.log("SlhDsa128sVerifier ", d.slhDsa);
        console.log("TargetSumVerifier  ", d.targetSum);
    }

    function _deploy(address deployer, bytes32 salt, bytes memory initCode, bytes memory runtimeCode, bool isExecutor)
        internal
        returns (address a)
    {
        a = predict(deployer, salt);
        if (isExecutor) checkAddress(a);
        if (a.code.length != 0) {
            // CREATE3 addresses don't commit to bytecode, so an older build may
            // already sit here: accept it only if it is exactly this one.
            require(keccak256(a.code) == keccak256(runtimeCode), StaleDeployment(a));
            return a;
        }
        address deployed = CREATEX.deployCreate3(salt, initCode);
        require(deployed == a, AddressMismatch(a, deployed));
    }

    /// @dev The address CreateX gives `salt` from `deployer`: sender-bound,
    /// no chain id, so CreateX guards it as keccak256(abi.encode(deployer, salt)).
    function predict(address deployer, bytes32 salt) public view returns (address) {
        require(address(bytes20(salt)) == deployer && salt[20] == 0x00, SaltNotSenderBound(salt));
        return CREATEX.computeCreate3Address(keccak256(abi.encode(deployer, salt)));
    }

    /// @dev deployer ‖ 0x00 ‖ first 11 bytes of keccak256(label).
    function labelSalt(address deployer, string memory label) public pure returns (bytes32) {
        return bytes32(uint256(uint160(deployer)) << 96 | uint256(keccak256(bytes(label))) >> 168);
    }

    function checkChain(uint256 chainId, bool allowMainnet) public pure {
        bool testnet = chainId == 11155111 || chainId == 84532 || chainId == 31337;
        require(testnet || allowMainnet, ChainNotAllowed(chainId));
    }

    /// @dev A 0x1111 marker would make the wallet call the executor as a guard.
    /// (PQExecutor's constructor refuses it too; this fails before spending gas.)
    function checkAddress(address a) public pure {
        uint160 v = uint160(a);
        require(v >> 144 != 0x1111 && v & 0xFFFF != 0x1111, GuardMarkedAddress(a));
    }
}
