// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {Test} from "forge-std/Test.sol";
import {QuantumCanary} from "../src/mods/QuantumCanary.sol";

/// Challenge points whose discrete logs the test knows, so claims can be made:
/// the secp256k1 target is an address the test holds the key for, and the
/// BN254 point is kBn * G.
contract KnownCanary is QuantumCanary {
    constructor(address secpTarget_, uint256 kBn) QuantumCanary(_stash(secpTarget_, kBn)) {}

    // The base constructor calls _challenge before this constructor's
    // arguments could reach an immutable, so they pass through transient storage.
    function _stash(address a, uint256 b) internal returns (bytes32) {
        assembly {
            tstore(0, a)
            tstore(1, b)
        }
        return bytes32(0);
    }

    function _challenge(bytes32)
        internal
        view
        override
        returns (uint256 sx, uint256 sy, address target, uint256 bx, uint256 by)
    {
        uint256 kBn;
        assembly {
            target := tload(0)
            kBn := tload(1)
        }
        (bx, by) = _ecMul(1, 2, kBn);
        (sx, sy) = (0, 0); // the secp256k1 claim checks the address only
    }
}

contract CanaryTest is Test {
    uint256 constant R2 = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001;
    uint256 constant P2 = 0x30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47;

    QuantumCanary prod;
    address recipient = address(0xBEEF);

    function setUp() public {
        prod = new QuantumCanary(keccak256("multisig.software quantum canary v1"));
    }

    function test_challengePointsAreOnCurveAndDeterministic() public {
        uint256 p1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
        (uint256 sx, uint256 sy) = (prod.secpX(), prod.secpY());
        assertEq(mulmod(sy, sy, p1), addmod(mulmod(mulmod(sx, sx, p1), sx, p1), 7, p1), "secp256k1 point on curve");
        assertEq(sy & 1, 0, "even y");
        assertEq(prod.secpTarget(), address(uint160(uint256(keccak256(abi.encodePacked(sx, sy))))));
        (uint256 bx, uint256 by) = (prod.bnX(), prod.bnY());
        assertEq(mulmod(by, by, P2), addmod(mulmod(mulmod(bx, bx, P2), bx, P2), 3, P2), "bn254 point on curve");
        // The BN254 precompile accepts it as a group element.
        (bool ok,) = address(0x06).staticcall(abi.encode(bx, by, uint256(1), uint256(2)));
        assertTrue(ok);
        // Same seed, same points: anyone can recompute them.
        QuantumCanary again = new QuantumCanary(keccak256("multisig.software quantum canary v1"));
        assertEq(again.secpTarget(), prod.secpTarget());
        assertEq(again.bnX(), bx);
        assertFalse(prod.tripped());
        // Pinned to an independent re-derivation (cast abi-encode + keccak and
        // Python modular arithmetic), so the points can be checked off chain.
        assertEq(sx, 0x8fb47b4fe170dbdcf48d344049201f2f9aac8ddd57b5f6361c8a4212ab99345f);
        assertEq(sy, 0x8be20a41c867501027568f9a210628b20b297638f5956af594a6fc9571c6052e);
        assertEq(bx, 0x1a9a19e72b6cd8918c5319fb53f0c4e5c98270ebcea905b320c4da7ad387e8b);
        assertEq(by, 0x1b1bf35ee9e41cdf7214a104f52df277fa80d41cffddc332e63a562ef6c2abd6);
    }

    function test_fundAndRejectForgedClaims() public {
        prod.fund{value: 1 ether}(0);
        prod.fund{value: 2 ether}(1);
        assertEq(prod.bounty(0), 1 ether);
        assertEq(prod.bounty(1), 2 ether);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(0xA11CE, prod.claimDigest(recipient));
        vm.expectRevert(QuantumCanary.InvalidProof.selector);
        prod.claimSecp256k1(recipient, v, r, s);
        vm.expectRevert(QuantumCanary.InvalidProof.selector);
        prod.claimBn254(recipient, 1, 2, 5);
        vm.expectRevert(QuantumCanary.BadCurve.selector);
        prod.fund{value: 1}(2);
        assertFalse(prod.tripped());
    }

    function test_secpClaimPaysBoundRecipientAndTrips() public {
        uint256 k = 0xC0FFEE;
        address target = vm.addr(k);
        KnownCanary c = new KnownCanary(target, 7);
        assertEq(c.secpTarget(), target);
        c.fund{value: 1 ether}(0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(k, c.claimDigest(recipient));
        // Copying the claim for another recipient fails: the digest binds it.
        vm.expectRevert(QuantumCanary.InvalidProof.selector);
        c.claimSecp256k1(address(0xBAD), v, r, s);
        uint256 g = gasleft();
        c.claimSecp256k1(recipient, v, r, s);
        emit log_named_uint("claimSecp256k1 gas", g - gasleft());
        assertEq(recipient.balance, 1 ether);
        assertTrue(c.tripped());
        assertEq(c.trippedAt(0), block.number);
        assertEq(c.trippedAt(1), 0);
        vm.expectRevert(QuantumCanary.AlreadyTripped.selector);
        c.claimSecp256k1(recipient, v, r, s);
        vm.expectRevert(QuantumCanary.AlreadyTripped.selector);
        c.fund{value: 1}(0);
    }

    function test_bnSchnorrClaimPaysBoundRecipientAndTrips() public {
        uint256 k = 123456789123456789;
        KnownCanary c = new KnownCanary(address(1), k);
        c.fund{value: 3 ether}(1);
        uint256 nonce = 987654321;
        (uint256 rx, uint256 ry) = _mul(1, 2, nonce);
        uint256 e = c.bnChallenge(rx, ry, recipient);
        uint256 z = addmod(nonce, mulmod(e, k, R2), R2);
        // Same proof, different recipient: the challenge differs, so it fails.
        vm.expectRevert(QuantumCanary.InvalidProof.selector);
        c.claimBn254(address(0xBAD), rx, ry, z);
        uint256 g = gasleft();
        c.claimBn254(recipient, rx, ry, z);
        emit log_named_uint("claimBn254 gas", g - gasleft());
        assertEq(recipient.balance, 3 ether);
        assertTrue(c.tripped());
        assertEq(c.trippedAt(1), block.number);
        vm.expectRevert(QuantumCanary.AlreadyTripped.selector);
        c.claimBn254(recipient, rx, ry, z);
    }

    function _mul(uint256 x, uint256 y, uint256 k) internal view returns (uint256, uint256) {
        (bool ok, bytes memory out) = address(0x07).staticcall(abi.encode(x, y, k));
        require(ok);
        return abi.decode(out, (uint256, uint256));
    }
}
