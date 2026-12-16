// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "forge-std/Test.sol";
import {PQExecutor} from "../src/mods/PQExecutor.sol";
import {HashSigExecutor} from "../src/mods/HashSigExecutor.sol";
import {WotsXmssVerifier} from "../src/mods/verifiers/WotsXmssVerifier.sol";
import {SlhDsaSha2_128sVerifier} from "../src/mods/verifiers/SlhDsaSha2_128sVerifier.sol";
import {TargetSumXmssVerifier} from "../src/mods/verifiers/TargetSumXmssVerifier.sol";
import {HashSigSigner} from "./HashSigExecutor.t.sol";
import {TargetSumSigner} from "./TargetSum.t.sol";

/// @dev Exposes the executor's signature check over an arbitrary digest, so
/// signatures made off-chain (noble's SLH-DSA) can be co-verified with ones
/// the Solidity reference signers make for the same digest.
contract PQHarness is PQExecutor {
    function check(bytes32 hash, Sig[] calldata sigs) external {
        _verify(msg.sender, hash, configs[msg.sender].threshold, sigs);
    }
}

/// @dev One wallet, three real schemes — stateful WOTS/XMSS, stateless
/// SLH-DSA-SHA2-128s (FIPS 205, signed by noble), stateful target-sum XMSS —
/// co-signing one digest through PQExecutor's verification path.
contract PQMixedTest is Test {
    using HashSigSigner for HashSigSigner.Signer;

    PQHarness pq;
    WotsXmssVerifier wots;
    SlhDsaSha2_128sVerifier slh;
    TargetSumXmssVerifier ts;

    string json;
    bytes32 digest;
    bytes slhSig;
    bytes slhSigOther;

    HashSigSigner.Signer wSigner;
    TargetSumSigner.Signer tSigner;
    bytes32[][] tTree;

    PQExecutor.KeyInput[3] keys; // sorted by id
    uint8[3] kind; // 0 = WOTS, 1 = SLH-DSA, 2 = target-sum, per sorted position

    function setUp() public {
        pq = new PQHarness();
        wots = new WotsXmssVerifier();
        slh = new SlhDsaSha2_128sVerifier();
        ts = new TargetSumXmssVerifier();

        json = vm.readFile("test/fixtures/slhdsa-noble-sha2-128s.json");
        digest = vm.parseJsonBytes32(json, ".cases[0].digest");
        slhSig = vm.parseJsonBytes(json, ".cases[0].signature");
        slhSigOther = vm.parseJsonBytes(json, ".cases[1].signature");

        wSigner = HashSigSigner.Signer(keccak256("mixed wots s"), keccak256("mixed wots seed"), 3);
        HashSigExecutor.Key memory wk = wSigner.publicKey();
        tSigner = TargetSumSigner.Signer(keccak256("mixed ts s"), keccak256("mixed ts seed"), 3);
        bytes32[][] memory t = TargetSumSigner.tree(tSigner);
        for (uint256 l; l < t.length; ++l) {
            tTree.push(t[l]);
        }

        PQExecutor.KeyInput[3] memory k;
        k[0] = PQExecutor.KeyInput(address(wots), abi.encode(wk.seed, wk.root, wk.height));
        k[1] = PQExecutor.KeyInput(address(slh), vm.parseJsonBytes(json, ".publicKey"));
        k[2] = PQExecutor.KeyInput(
            address(ts), TargetSumSigner.encodePublicKey(tSigner.seed, t[tSigner.height][0], tSigner.height)
        );
        uint8[3] memory kd = [0, 1, 2];
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (_id(k[i]) > _id(k[j])) {
                    (k[i], k[j]) = (k[j], k[i]);
                    (kd[i], kd[j]) = (kd[j], kd[i]);
                }
            }
        }
        for (uint256 i; i < 3; ++i) {
            keys[i] = k[i];
            kind[i] = kd[i];
        }
    }

    function _id(PQExecutor.KeyInput memory k) internal pure returns (bytes32) {
        return keccak256(abi.encode(k.verifier, k.publicKey));
    }

    function _configure(uint16 threshold) internal {
        PQExecutor.KeyInput[] memory list = new PQExecutor.KeyInput[](3);
        for (uint256 i; i < 3; ++i) {
            list[i] = keys[i];
        }
        pq.configure(list, threshold, new address[](0), 0);
    }

    function _sigFor(uint256 position, uint256 leaf, bytes32 d) internal view returns (bytes memory) {
        if (kind[position] == 0) {
            HashSigExecutor.Sig memory s = HashSigSigner.sign(wSigner, 0, leaf, d);
            return abi.encode(s.leaf, s.r, s.chain, s.path);
        }
        if (kind[position] == 1) return slhSig;
        bytes32[][] memory t = new bytes32[][](tTree.length);
        for (uint256 l; l < t.length; ++l) {
            t[l] = tTree[l];
        }
        return TargetSumSigner.encode(TargetSumSigner.signWithTree(tSigner, t, leaf, d));
    }

    function _bundle(uint256 leaf) internal view returns (PQExecutor.Sig[] memory s) {
        s = new PQExecutor.Sig[](3);
        for (uint256 i; i < 3; ++i) {
            s[i] = PQExecutor.Sig(i, _sigFor(i, leaf, digest));
        }
    }

    function test_mixed_threeSchemesCoSign() public {
        _configure(3);
        PQExecutor.Sig[] memory s = _bundle(2);
        uint256 g = gasleft();
        pq.check(digest, s);
        g -= gasleft();
        emit log_named_uint("3-of-3 WOTS + SLH-DSA + target-sum, verification gas", g);

        PQExecutor.Key[] memory stored = pq.getKeys(address(this));
        for (uint256 i; i < 3; ++i) {
            // Stateful keys burned leaf 2; the stateless SLH-DSA key burned nothing.
            assertEq(pq.isUsed(keccak256(stored[i].publicKey), 2), kind[i] != 1);
        }
    }

    function test_mixed_wrongSlhSignatureRefused() public {
        _configure(3);
        PQExecutor.Sig[] memory s = _bundle(1);
        for (uint256 i; i < 3; ++i) {
            if (kind[i] == 1) s[i].signature = slhSigOther; // a valid signature, on another digest
        }
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.check(digest, s);
    }

    /// @dev Replaying the bundle fails on the stateful keys' burned leaves.
    function test_mixed_replayRefused() public {
        _configure(3);
        PQExecutor.Sig[] memory s = _bundle(4);
        pq.check(digest, s);
        vm.expectRevert(PQExecutor.OneTimeUsed.selector);
        pq.check(digest, s);
    }

    /// @dev Any two of three, including SLH-DSA with either stateful scheme.
    function test_mixed_twoOfThreeAnyPair() public {
        _configure(2);
        for (uint256 skip; skip < 3; ++skip) {
            PQExecutor.Sig[] memory s = new PQExecutor.Sig[](2);
            uint256 j;
            for (uint256 i; i < 3; ++i) {
                if (i == skip) continue;
                s[j++] = PQExecutor.Sig(i, _sigFor(i, skip, digest));
            }
            pq.check(digest, s);
        }
    }

    /// @dev The stateless key verifies the same digest again: nothing burned.
    function test_mixed_slhIsStateless() public {
        PQExecutor.KeyInput[] memory one = new PQExecutor.KeyInput[](1);
        uint256 p;
        for (uint256 i; i < 3; ++i) {
            if (kind[i] == 1) p = i;
        }
        one[0] = keys[p];
        pq.configure(one, 1, new address[](0), 0);
        PQExecutor.Sig[] memory s = new PQExecutor.Sig[](1);
        s[0] = PQExecutor.Sig(0, slhSig);
        pq.check(digest, s);
        pq.check(digest, s);
    }
}
