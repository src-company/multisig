// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "forge-std/Test.sol";
import {DeployPQ} from "../script/DeployPQ.s.sol";
import {PQExecutor} from "../src/mods/PQExecutor.sol";
import {IPQVerifier} from "../src/mods/interfaces/IPQVerifier.sol";

/// @dev Runs the deploy script against CreateX's real bytecode
/// (test/fixtures/createx.runtime.hex, identical on Sepolia and mainnet).
contract DeployPQTest is Test {
    address constant CREATEX = 0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed;
    address constant DEPLOYER = 0x3669Adc6C495400c84f9FB7b152c50ffAD9b346f;
    // A salt mined by the off-chain miner for DEPLOYER (3 leading zero bytes).
    bytes32 constant MINED = 0x3669adc6c495400c84f9fb7b152c50ffad9b346f00000000000000d18e3cb093;
    address constant MINED_ADDRESS = 0x000000B0f3BDaD60041f0e88dAeC3d7b6B54f9BB;

    DeployPQ script;

    function setUp() public {
        vm.etch(CREATEX, vm.parseBytes(vm.readFile("test/fixtures/createx.runtime.hex")));
        vm.chainId(11155111);
        script = new DeployPQ();
        vm.setEnv("SALT_EXECUTOR", vm.toString(MINED));
        vm.setEnv("DEPLOYER", vm.toString(DEPLOYER));
    }

    function _run() internal returns (DeployPQ.Deployment memory d) {
        d = script.run();
    }

    /// @dev The executor lands on the mined address regardless of its bytecode.
    function test_deploy_minedExecutorAddress() public {
        DeployPQ.Deployment memory d = _run();
        assertEq(d.executor, MINED_ADDRESS);
        assertGt(d.executor.code.length, 0);
        assertEq(PQExecutor(d.executor).GRACE(), 14 days);
        assertEq(d.executor, script.predict(DEPLOYER, MINED));
    }

    function test_deploy_verifiersLiveAndAnswer() public {
        DeployPQ.Deployment memory d = _run();
        address[3] memory vs = [d.wots, d.slhDsa, d.targetSum];
        for (uint256 i; i < 3; ++i) {
            assertGt(vs[i].code.length, 0);
            (bool ok, uint256 idx) = IPQVerifier(vs[i]).verify("", bytes32(0), "");
            assertFalse(ok);
            assertEq(idx, 0);
        }
        assertEq(d.wots, script.predict(DEPLOYER, script.labelSalt(DEPLOYER, "WotsXmssVerifier v2")));
    }

    /// @dev An executor deployed some other way (a tokenized vanity address) is
    /// reused when its code is this build, and refused otherwise.
    function test_deploy_reusesPreDeployedExecutor() public {
        address pre = address(0xE0E0);
        vm.etch(pre, type(PQExecutor).runtimeCode);
        vm.setEnv("EXECUTOR_ADDRESS", vm.toString(pre));
        DeployPQ.Deployment memory d = _run();
        assertEq(d.executor, pre);
        assertGt(d.slhDsa.code.length, 0);
        vm.etch(pre, hex"6001");
        vm.expectRevert(abi.encodeWithSelector(DeployPQ.StaleDeployment.selector, pre));
        script.run();
        vm.setEnv("EXECUTOR_ADDRESS", "0x0000000000000000000000000000000000000000");
    }

    function test_deploy_idempotent() public {
        DeployPQ.Deployment memory a = _run();
        DeployPQ.Deployment memory b = _run();
        assertEq(a.executor, b.executor);
        assertEq(a.slhDsa, b.slhDsa);
    }

    /// @dev Someone else cannot fill the deployer's addresses: the same salt
    /// from another sender is refused by CreateX's guard (and by the script).
    function test_deploy_saltIsSenderBound() public {
        vm.expectRevert(abi.encodeWithSelector(DeployPQ.SaltNotSenderBound.selector, MINED));
        script.predict(address(0xBAD), MINED);
        vm.prank(address(0xBAD));
        (bool ok,) = CREATEX.call(abi.encodeWithSignature("deployCreate3(bytes32,bytes)", MINED, hex"00"));
        assertFalse(ok);
    }

    function test_deploy_labelSaltShape() public view {
        bytes32 s = script.labelSalt(DEPLOYER, "x");
        assertEq(address(bytes20(s)), DEPLOYER);
        assertEq(s[20], bytes1(0));
    }

    /// @dev A different build already at the address is refused, not accepted.
    function test_deploy_refusesStaleCodeAtAddress() public {
        address predicted = script.predict(DEPLOYER, MINED);
        vm.etch(predicted, hex"00");
        vm.expectRevert(abi.encodeWithSelector(DeployPQ.StaleDeployment.selector, predicted));
        script.run();
    }

    function test_deploy_refusesMainnet() public {
        vm.chainId(1);
        vm.expectRevert(abi.encodeWithSelector(DeployPQ.ChainNotAllowed.selector, 1));
        _run();
    }

    function test_deploy_refusesGuardMarkedAddress() public {
        vm.expectRevert(abi.encodeWithSelector(DeployPQ.GuardMarkedAddress.selector, address(0x1111)));
        script.checkAddress(address(0x1111));
    }
}
