// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "forge-std/Test.sol";
import {SlhDsaSha2_128sVerifier} from "../src/mods/verifiers/SlhDsaSha2_128sVerifier.sol";
import {IPQVerifier, STATELESS} from "../src/mods/interfaces/IPQVerifier.sol";

/// @dev SlhDsaSha2_128sVerifier against two independent references.
///
/// 1. NIST ACVP known answers. test/fixtures/slhdsa-acvp-sha2-128s.json is the
///    SLH-DSA-SHA2-128s subset of usnistgov/ACVP-Server
///    gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json
///    (vsId 53, sha256 a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792,
///    fetched 2026-11-30), with sk and additionalRandomness dropped:
///      - "internal" cases are slh_verify_internal over the message as given;
///      - "external" pure cases are slh_verify with their context string;
///      - the 14 "preHash" (HashSLH-DSA) cases are listed in `skippedPreHash`
///        and not run: pre-hash signing is not something this verifier accepts.
///    It was extracted with:
///      node -e 'const j=require("./internalProjection.json"),cases=[],skipped=[];
///        for(const g of j.testGroups){if(g.parameterSet!=="SLH-DSA-SHA2-128s")continue;
///        for(const t of g.tests){if(g.preHash==="preHash"){skipped.push(t.tcId);continue}
///        cases.push({tcId:t.tcId,iface:g.signatureInterface,testPassed:t.testPassed,
///        reason:t.reason,pk:"0x"+t.pk,message:"0x"+t.message,context:"0x"+(t.context||""),
///        signature:"0x"+t.signature})}}
///        fs.writeFileSync(OUT,JSON.stringify({source:"…",skippedPreHash:skipped,cases},null,1)+"\n")'
///
/// 2. noble. test/fixtures/slhdsa-noble-sha2-128s.json is written by the
///    vendored browser signer (dapp/slhdsa.min.js, see test/slhdsa.test.js):
///    signatures over 32-byte digests that `verify` must accept as they are.
contract SlhDsaTest is Test {
    uint256 constant SIG = 7856;
    uint256 constant FORS = 16; // SIG_FORS offset (after R)
    uint256 constant HT = 2928; // SIG_HT offset
    uint256 constant XMSS = 704; // one hypertree layer: (35 + 9) * 16

    SlhDsaSha2_128sVerifier v;
    string acvp;
    string noble;

    function setUp() public {
        v = new SlhDsaSha2_128sVerifier();
        acvp = vm.readFile("test/fixtures/slhdsa-acvp-sha2-128s.json");
        noble = vm.readFile("test/fixtures/slhdsa-noble-sha2-128s.json");
    }

    // ───────── ACVP ─────────

    function test_acvp_allCases() public view {
        uint256 n;
        uint256 valid;
        uint256 internalCases;
        for (;; ++n) {
            string memory p = string.concat(".cases[", vm.toString(n), "]");
            if (!vm.keyExistsJson(acvp, p)) break;
            uint256 tcId = vm.parseJsonUint(acvp, string.concat(p, ".tcId"));
            bool expected = vm.parseJsonBool(acvp, string.concat(p, ".testPassed"));
            string memory iface = vm.parseJsonString(acvp, string.concat(p, ".iface"));
            bytes memory pk = vm.parseJsonBytes(acvp, string.concat(p, ".pk"));
            bytes memory message = vm.parseJsonBytes(acvp, string.concat(p, ".message"));
            bytes memory sig = vm.parseJsonBytes(acvp, string.concat(p, ".signature"));
            bool got;
            if (keccak256(bytes(iface)) == keccak256("internal")) {
                got = v.verifyInternal(pk, message, sig);
                ++internalCases;
            } else {
                assertEq(iface, "external");
                got = v.slhVerify(pk, message, vm.parseJsonBytes(acvp, string.concat(p, ".context")), sig);
            }
            assertEq(got, expected, string.concat("tcId ", vm.toString(tcId)));
            if (expected) ++valid;
        }
        uint256 skipped = vm.parseJsonUintArray(acvp, ".skippedPreHash").length;
        assertEq(n, 28);
        assertEq(internalCases, 14);
        assertEq(valid, 4);
        assertEq(skipped, 14);
        console.log(
            "ACVP SLH-DSA-SHA2-128s: run %d (internal %d, external pure %d)", n, internalCases, n - internalCases
        );
        console.log("  of which valid %d; skipped %d HashSLH-DSA preHash cases", valid, skipped);
    }

    /// @dev The ACVP valid signatures also fail under the wrong interface:
    /// internal vs pure, and pure with its context dropped.
    function test_acvp_interfacesAreDomainSeparated() public view {
        for (uint256 n; n < 28; ++n) {
            string memory p = string.concat(".cases[", vm.toString(n), "]");
            if (!vm.parseJsonBool(acvp, string.concat(p, ".testPassed"))) continue;
            bytes memory pk = vm.parseJsonBytes(acvp, string.concat(p, ".pk"));
            bytes memory message = vm.parseJsonBytes(acvp, string.concat(p, ".message"));
            bytes memory sig = vm.parseJsonBytes(acvp, string.concat(p, ".signature"));
            if (keccak256(bytes(vm.parseJsonString(acvp, string.concat(p, ".iface")))) == keccak256("internal")) {
                assertFalse(v.slhVerify(pk, message, "", sig));
            } else {
                bytes memory ctx = vm.parseJsonBytes(acvp, string.concat(p, ".context"));
                assertTrue(ctx.length > 0);
                assertFalse(v.verifyInternal(pk, message, sig));
                assertFalse(v.slhVerify(pk, message, "", sig));
                // and slh_verify is slh_verify_internal over 0x00 ‖ |ctx| ‖ ctx ‖ M
                assertTrue(v.verifyInternal(pk, abi.encodePacked(uint8(0), uint8(ctx.length), ctx, message), sig));
            }
        }
    }

    // ───────── noble ─────────

    function _noble(uint256 i) internal view returns (bytes memory pk, bytes32 digest, bytes memory sig) {
        string memory p = string.concat(".cases[", vm.toString(i), "]");
        pk = vm.parseJsonBytes(noble, ".publicKey");
        digest = vm.parseJsonBytes32(noble, string.concat(p, ".digest"));
        sig = vm.parseJsonBytes(noble, string.concat(p, ".signature"));
    }

    function test_noble_verifies() public view {
        for (uint256 i; i < 2; ++i) {
            (bytes memory pk, bytes32 digest, bytes memory sig) = _noble(i);
            assertEq(pk.length, 32);
            assertEq(sig.length, SIG);
            (bool ok, uint256 oneTime) = v.verify(pk, digest, sig);
            assertTrue(ok);
            assertEq(oneTime, STATELESS);
            // `verify` is slh_verify with an empty context over the digest.
            assertTrue(v.slhVerify(pk, abi.encodePacked(digest), "", sig));
            assertTrue(v.verifyInternal(pk, abi.encodePacked(uint16(0), digest), sig));
        }
    }

    function test_noble_rejectsOtherDigest() public view {
        (bytes memory pk, bytes32 digest, bytes memory sig) = _noble(0);
        (, bytes32 other,) = _noble(1);
        _assertRejects(pk, other, sig);
        _assertRejects(pk, digest ^ bytes32(uint256(1)), sig);
        _assertRejects(pk, digest ^ bytes32(uint256(1) << 255), sig);
    }

    function test_gas_verify() public {
        (bytes memory pk, bytes32 digest, bytes memory sig) = _noble(0);
        uint256 g = gasleft();
        (bool ok,) = v.verify(pk, digest, sig);
        g -= gasleft();
        assertTrue(ok);
        emit log_named_uint("SLH-DSA-SHA2-128s verify (excl. calldata)", g);
        emit log_named_uint("verifier runtime bytecode size", address(v).code.length);
    }

    // ───────── negatives: never a revert, always (false, 0) ─────────

    function _assertRejects(bytes memory pk, bytes32 digest, bytes memory sig) internal view {
        (bool success, bytes memory ret) = address(v).staticcall(abi.encodeCall(IPQVerifier.verify, (pk, digest, sig)));
        assertTrue(success, "reverted");
        (bool ok, uint256 oneTime) = abi.decode(ret, (bool, uint256));
        assertFalse(ok);
        assertEq(oneTime, 0);
    }

    function _flipped(bytes memory sig, uint256 at) internal pure returns (bytes memory c) {
        c = bytes.concat(sig);
        c[at] ^= 0x01;
    }

    function test_neg_flipR() public view {
        (bytes memory pk, bytes32 d, bytes memory sig) = _noble(0);
        _assertRejects(pk, d, _flipped(sig, 0));
        _assertRejects(pk, d, _flipped(sig, 15));
    }

    function test_neg_flipFors() public view {
        (bytes memory pk, bytes32 d, bytes memory sig) = _noble(0);
        // first secret value, an auth node of a middle tree, last auth node of the last tree
        _assertRejects(pk, d, _flipped(sig, FORS));
        _assertRejects(pk, d, _flipped(sig, FORS + 7 * 208 + 16 + 5 * 16 + 3));
        _assertRejects(pk, d, _flipped(sig, HT - 1));
    }

    function test_neg_flipEachHypertreeLayer() public view {
        (bytes memory pk, bytes32 d, bytes memory sig) = _noble(0);
        for (uint256 layer; layer < 7; ++layer) {
            uint256 at = HT + layer * XMSS;
            _assertRejects(pk, d, _flipped(sig, at)); // first WOTS chain
            _assertRejects(pk, d, _flipped(sig, at + 34 * 16 + 15)); // last (checksum) chain
            _assertRejects(pk, d, _flipped(sig, at + 35 * 16)); // first auth node
            _assertRejects(pk, d, _flipped(sig, at + XMSS - 1)); // last auth node
        }
    }

    function test_neg_flipPublicKey() public view {
        (bytes memory pk, bytes32 d, bytes memory sig) = _noble(0);
        for (uint256 i; i < 32; i += 5) {
            _assertRejects(_flipped(pk, i), d, sig);
        }
        _assertRejects(_flipped(pk, 31), d, sig);
    }

    function test_neg_wrongLengths() public view {
        (bytes memory pk, bytes32 d, bytes memory sig) = _noble(0);
        _assertRejects(pk, d, "");
        _assertRejects(pk, d, _slice(sig, SIG - 1));
        _assertRejects(pk, d, bytes.concat(sig, hex"00"));
        _assertRejects(pk, d, bytes.concat(sig, sig));
        _assertRejects("", d, sig);
        _assertRejects(_slice(pk, 31), d, sig);
        _assertRejects(bytes.concat(pk, hex"00"), d, sig);
        _assertRejects(bytes.concat(pk, pk), d, sig);

        assertFalse(v.verifyInternal(pk, "", _slice(sig, SIG - 1)));
        assertFalse(v.verifyInternal(_slice(pk, 16), "", sig));
        assertFalse(v.slhVerify(pk, "", "", _slice(sig, 100)));
        assertFalse(v.slhVerify(pk, abi.encodePacked(d), new bytes(256), sig)); // |ctx| > 255
    }

    function test_neg_zeroAndJunk() public view {
        _assertRejects(new bytes(32), bytes32(0), new bytes(SIG));
        bytes memory junk = new bytes(SIG);
        for (uint256 i; i < SIG; i += 32) {
            bytes32 w = keccak256(abi.encode(i));
            assembly {
                mstore(add(add(junk, 0x20), i), w)
            }
        }
        _assertRejects(abi.encodePacked(keccak256("pk")), keccak256("d"), junk);
    }

    function testFuzz_neg_flipAnyByte(uint256 at, uint8 mask) public view {
        (bytes memory pk, bytes32 d, bytes memory sig) = _noble(1);
        at = bound(at, 0, SIG - 1);
        if (mask == 0) mask = 1;
        sig[at] ^= bytes1(mask);
        _assertRejects(pk, d, sig);
    }

    function _slice(bytes memory b, uint256 len) internal pure returns (bytes memory c) {
        c = new bytes(len);
        for (uint256 i; i < len; ++i) {
            c[i] = b[i];
        }
    }
}
