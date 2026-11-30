// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "forge-std/Test.sol";
import "../src/mods/HashSigExecutor.sol";
import {HashSigSigner} from "./HashSigExecutor.t.sol";
import {DeployHashSigExecutor} from "../script/DeployHashSigExecutor.s.sol";
import {WotsXmssVerifier} from "../src/mods/verifiers/WotsXmssVerifier.sol";

/// @dev Exposes signature verification without a wallet behind it.
contract HashSigHarness is HashSigExecutor {
    function verify(bytes32 hash, Sig[] calldata sigs) external {
        _verify(msg.sender, hash, configs[msg.sender].threshold, sigs);
    }
}

/// @dev test/fixtures/hashsig-vector.json is written by the browser signer
/// (dapp/hashsig.js, see test/hashsig.test.js). This checks it from the chain's
/// side: the contract computes the same digests, the Solidity reference signer
/// derives the same key and the same signature, and the verifier accepts it.
contract HashSigVectorsTest is Test {
    using HashSigSigner for HashSigSigner.Signer;

    string json;
    HashSigHarness harness;

    function setUp() public {
        json = vm.readFile("test/fixtures/hashsig-vector.json");
        address module = vm.parseJsonAddress(json, ".exec.module");
        vm.chainId(vm.parseJsonUint(json, ".exec.chainId"));
        vm.etch(module, address(new HashSigHarness()).code);
        harness = HashSigHarness(module);
    }

    function _signer() internal view returns (HashSigSigner.Signer memory) {
        return HashSigSigner.Signer(
            vm.parseJsonBytes32(json, ".secret"),
            vm.parseJsonBytes32(json, ".seed"),
            uint8(vm.parseJsonUint(json, ".height"))
        );
    }

    function _sig() internal view returns (HashSigExecutor.Sig memory s) {
        s.key = vm.parseJsonUint(json, ".sig.key");
        s.leaf = vm.parseJsonUint(json, ".sig.leaf");
        s.r = vm.parseJsonBytes32(json, ".sig.r");
        bytes32[] memory chain = vm.parseJsonBytes32Array(json, ".sig.chain");
        assertEq(chain.length, 67);
        for (uint256 i; i < 67; ++i) {
            s.chain[i] = chain[i];
        }
        s.path = vm.parseJsonBytes32Array(json, ".sig.path");
    }

    function test_vector_executeDigestMatchesContract() public view {
        bytes32 digest = harness.getExecuteHash(
            vm.parseJsonAddress(json, ".exec.multisig"),
            vm.parseJsonAddress(json, ".exec.target"),
            vm.parseJsonUint(json, ".exec.value"),
            vm.parseJsonBytes(json, ".exec.data"),
            uint32(vm.parseJsonUint(json, ".exec.nonce"))
        );
        assertEq(digest, vm.parseJsonBytes32(json, ".digest"));
    }

    function test_vector_cancelDigestMatchesContract() public view {
        bytes32 digest =
            harness.getCancelHash(vm.parseJsonAddress(json, ".exec.multisig"), vm.parseJsonBytes32(json, ".digest"));
        assertEq(digest, vm.parseJsonBytes32(json, ".cancelDigest"));
    }

    function test_vector_cancelWalletDigestMatchesContract() public view {
        bytes32 digest = harness.getCancelWalletHash(
            vm.parseJsonAddress(json, ".exec.multisig"), vm.parseJsonBytes32(json, ".digest")
        );
        assertEq(digest, vm.parseJsonBytes32(json, ".cancelWalletDigest"));
    }

    /// @dev The browser's PQExecutor encodings verify on WotsXmssVerifier.
    function test_vector_pqEncodingVerifies() public {
        WotsXmssVerifier v = new WotsXmssVerifier();
        (bool ok, uint256 leaf) = v.verify(
            vm.parseJsonBytes(json, ".pq.publicKey"),
            vm.parseJsonBytes32(json, ".digest"),
            vm.parseJsonBytes(json, ".pq.signature")
        );
        assertTrue(ok);
        assertEq(leaf, vm.parseJsonUint(json, ".sig.leaf"));
    }

    function test_vector_keyMatchesSolidityReference() public view {
        HashSigExecutor.Key memory k = _signer().publicKey();
        assertEq(k.root, vm.parseJsonBytes32(json, ".root"));
    }

    function test_vector_signatureMatchesSolidityReference() public view {
        HashSigExecutor.Sig memory js = _sig();
        HashSigExecutor.Sig memory sol =
            HashSigSigner.sign(_signer(), js.key, js.leaf, vm.parseJsonBytes32(json, ".digest"));
        assertEq(sol.r, js.r);
        for (uint256 i; i < 67; ++i) {
            assertEq(sol.chain[i], js.chain[i]);
        }
        assertEq(sol.path.length, js.path.length);
        for (uint256 i; i < js.path.length; ++i) {
            assertEq(sol.path[i], js.path[i]);
        }
    }

    function _configure() internal {
        HashSigExecutor.Key[] memory keys = new HashSigExecutor.Key[](1);
        keys[0] = HashSigExecutor.Key(
            vm.parseJsonBytes32(json, ".seed"),
            vm.parseJsonBytes32(json, ".root"),
            uint8(vm.parseJsonUint(json, ".height"))
        );
        harness.configure(keys, 1, 0, new address[](0), 0);
    }

    function test_vector_verifiesOnChain() public {
        _configure();
        HashSigExecutor.Sig[] memory sigs = new HashSigExecutor.Sig[](1);
        sigs[0] = _sig();
        harness.verify(vm.parseJsonBytes32(json, ".digest"), sigs);
        assertTrue(harness.isLeafUsed(vm.parseJsonBytes32(json, ".root"), sigs[0].leaf));
    }

    function test_vector_rejectedForOtherDigest() public {
        _configure();
        HashSigExecutor.Sig[] memory sigs = new HashSigExecutor.Sig[](1);
        sigs[0] = _sig();
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        harness.verify(vm.parseJsonBytes32(json, ".cancelDigest"), sigs);
    }

    /// @dev Heights 0, 1 and 5, at first, middle and last leaves.
    function test_vector_extraShapes() public {
        for (uint256 i; i < 5; ++i) {
            string memory p = string.concat(".extra[", vm.toString(i), "]");
            HashSigSigner.Signer memory k = HashSigSigner.Signer(
                vm.parseJsonBytes32(json, string.concat(p, ".secret")),
                vm.parseJsonBytes32(json, string.concat(p, ".seed")),
                uint8(vm.parseJsonUint(json, string.concat(p, ".height")))
            );
            bytes32 root = vm.parseJsonBytes32(json, string.concat(p, ".root"));
            bytes32 digest = vm.parseJsonBytes32(json, string.concat(p, ".digest"));
            assertEq(k.publicKey().root, root, "root");

            HashSigExecutor.Sig memory js;
            js.key = 0;
            js.leaf = vm.parseJsonUint(json, string.concat(p, ".sig.leaf"));
            js.r = vm.parseJsonBytes32(json, string.concat(p, ".sig.r"));
            bytes32[] memory chain = vm.parseJsonBytes32Array(json, string.concat(p, ".sig.chain"));
            for (uint256 j; j < 67; ++j) {
                js.chain[j] = chain[j];
            }
            js.path = k.height == 0 ? new bytes32[](0) : vm.parseJsonBytes32Array(json, string.concat(p, ".sig.path"));

            HashSigExecutor.Sig memory sol = HashSigSigner.sign(k, 0, js.leaf, digest);
            assertEq(sol.r, js.r, "r");
            assertEq(keccak256(abi.encode(sol.chain)), keccak256(abi.encode(js.chain)), "chain");
            assertEq(keccak256(abi.encode(sol.path)), keccak256(abi.encode(js.path)), "path");

            HashSigExecutor.Key[] memory keys = new HashSigExecutor.Key[](1);
            keys[0] = HashSigExecutor.Key(k.seed, root, k.height);
            harness.configure(keys, 1, 0, new address[](0), 0);
            HashSigExecutor.Sig[] memory sigs = new HashSigExecutor.Sig[](1);
            sigs[0] = js;
            harness.verify(digest, sigs);
            assertTrue(harness.isLeafUsed(root, js.leaf));
        }
    }
}

/// @dev Stands in for SafeSummoner: CREATE2 from its own address.
contract MockSummoner {
    function create2Deploy(bytes calldata bytecode, bytes32 salt) external payable returns (address a) {
        bytes memory code = bytecode;
        assembly ("memory-safe") {
            a := create2(callvalue(), add(code, 0x20), mload(code), salt)
        }
        require(a != address(0));
    }
}

contract DeployHashSigExecutorTest is Test {
    DeployHashSigExecutor script;
    address constant SUMMONER = 0x00000000004473e1f31C8266612e7FD5504e6f2a;

    function setUp() public {
        script = new DeployHashSigExecutor();
        vm.etch(SUMMONER, address(new MockSummoner()).code);
        vm.chainId(11155111);
    }

    function test_deploy_predictedAddress() public {
        address predicted = script.predict(SUMMONER, bytes32(0), type(HashSigExecutor).creationCode);
        address module = script.run();
        assertEq(module, predicted);
        assertGt(module.code.length, 0);
        // It is a working module.
        assertEq(HashSigExecutor(module).DOMAIN_SEPARATOR().length, 32);
    }

    function test_deploy_idempotent() public {
        address first = script.run();
        address second = script.run();
        assertEq(first, second);
    }

    function test_deploy_saltFromEnv() public {
        bytes32 salt = bytes32(uint256(42));
        vm.setEnv("SALT", vm.toString(salt));
        address module = script.run();
        vm.setEnv("SALT", vm.toString(bytes32(0)));
        assertEq(module, script.predict(SUMMONER, salt, type(HashSigExecutor).creationCode));
    }

    function test_deploy_refusesMainnet() public {
        vm.chainId(1);
        vm.expectRevert(abi.encodeWithSelector(DeployHashSigExecutor.ChainNotAllowed.selector, 1));
        script.run();
    }

    function test_deploy_mainnetOverride() public view {
        script.checkChain(1, true);
    }

    function test_deploy_allowsTestnets() public view {
        script.checkChain(11155111, false);
        script.checkChain(84532, false);
        script.checkChain(31337, false);
    }

    function test_deploy_refusesMissingSummoner() public {
        vm.etch(SUMMONER, "");
        vm.expectRevert(abi.encodeWithSelector(DeployHashSigExecutor.NoSummoner.selector, SUMMONER));
        script.run();
    }

    function test_deploy_refusesGuardMarkedAddress() public {
        address pre = address(uint160(0x1111) << 144);
        address post = address(0x1111);
        vm.expectRevert(abi.encodeWithSelector(DeployHashSigExecutor.GuardMarkedAddress.selector, pre));
        script.checkAddress(pre);
        vm.expectRevert(abi.encodeWithSelector(DeployHashSigExecutor.GuardMarkedAddress.selector, post));
        script.checkAddress(post);
        script.checkAddress(address(0xBEEF));
    }
}
