// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "forge-std/Test.sol";
import {TargetSumXmssVerifier} from "../src/mods/verifiers/TargetSumXmssVerifier.sol";
import {IPQVerifier} from "../src/mods/interfaces/IPQVerifier.sol";
import {HashSigExecutor} from "../src/mods/HashSigExecutor.sol";
import {HashSigSigner} from "./HashSigExecutor.t.sol";

/// @dev Reference signer for TargetSumXmssVerifier, written from the spec in
/// the contract header rather than from its assembly.
library TargetSumSigner {
    uint256 constant GRIND_CAP = 100_000;
    uint256 constant TARGET = 480;

    struct Signer {
        bytes32 secret;
        bytes32 seed;
        uint8 height;
    }

    struct Sig {
        uint256 leaf;
        bytes32 r;
        bytes32[64] chain;
        bytes32[] path;
        uint256 counter; // grind iterations; not part of the encoding
    }

    function h3(bytes32 a, bytes32 b, bytes32 c) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b, c));
    }

    function chainAdrs(uint256 leaf, uint256 i, uint256 step) internal pure returns (bytes32) {
        return bytes32((uint256(0x10) << 248) | (leaf << 64) | (i << 16) | step);
    }

    function walk(bytes32 seed, uint256 leaf, uint256 i, uint256 from, uint256 to, bytes32 x)
        internal
        pure
        returns (bytes32)
    {
        for (uint256 s = from; s < to; ++s) {
            x = h3(seed, chainAdrs(leaf, i, s), x);
        }
        return x;
    }

    /// @dev Per-key master: keccak256(secret ‖ seed ‖ height), as dapp/targetsum.js.
    function master(Signer memory k) internal pure returns (bytes32) {
        return h3(k.secret, k.seed, bytes32(uint256(k.height)));
    }

    function secretKey(Signer memory k, uint256 leaf, uint256 i) internal pure returns (bytes32) {
        return h3(master(k), bytes32((uint256(0x21) << 248) | leaf), bytes32(i));
    }

    function randomiser(bytes32 secret, uint256 leaf, bytes32 digest, uint256 counter)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(secret, (uint256(0x22) << 248) | leaf, digest, counter));
    }

    function messageHash(bytes32 r, bytes32 seed, bytes32 root, uint256 leaf, bytes32 digest)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(r, seed, root, leaf, digest));
    }

    function digits(bytes32 md) internal pure returns (uint256[64] memory d) {
        for (uint256 i; i < 64; ++i) {
            d[i] = (uint256(md) >> (252 - 4 * i)) & 15;
        }
    }

    function digitSum(bytes32 md) internal pure returns (uint256 s) {
        uint256[64] memory d = digits(md);
        for (uint256 i; i < 64; ++i) {
            s += d[i];
        }
    }

    function compressLeaf(bytes32 seed, uint256 leaf, bytes32[64] memory ends) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, bytes32((uint256(0x11) << 248) | (leaf << 64)), ends));
    }

    function leafPk(Signer memory k, uint256 leaf) internal pure returns (bytes32) {
        bytes32[64] memory ends;
        for (uint256 i; i < 64; ++i) {
            ends[i] = walk(k.seed, leaf, i, 0, 15, secretKey(k, leaf, i));
        }
        return compressLeaf(k.seed, leaf, ends);
    }

    function node(bytes32 seed, uint256 level, uint256 index, bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, bytes32((uint256(0x12) << 248) | (level << 128) | index), l, r));
    }

    function rootFromPath(bytes32 seed, uint256 index, bytes32 n, bytes32[] memory path)
        internal
        pure
        returns (bytes32)
    {
        for (uint256 l; l < path.length; ++l) {
            uint256 parent = index >> 1;
            n = index & 1 == 0 ? node(seed, l + 1, parent, n, path[l]) : node(seed, l + 1, parent, path[l], n);
            index = parent;
        }
        return n;
    }

    /// @dev Full tree, level 0 = leaves.
    function tree(Signer memory k) internal pure returns (bytes32[][] memory levels) {
        uint256 n = 1 << k.height;
        levels = new bytes32[][](k.height + 1);
        levels[0] = new bytes32[](n);
        for (uint256 j; j < n; ++j) {
            levels[0][j] = leafPk(k, j);
        }
        for (uint256 l = 1; l <= k.height; ++l) {
            n >>= 1;
            levels[l] = new bytes32[](n);
            for (uint256 j; j < n; ++j) {
                levels[l][j] = node(k.seed, l, j, levels[l - 1][2 * j], levels[l - 1][2 * j + 1]);
            }
        }
    }

    function encodePublicKey(bytes32 seed, bytes32 root, uint8 height) internal pure returns (bytes memory) {
        return abi.encode(seed, root, height);
    }

    function encode(Sig memory s) internal pure returns (bytes memory) {
        return abi.encode(s.leaf, s.r, s.chain, s.path);
    }

    /// @dev Grinds the randomiser until the digits sum to the target.
    function grind(bytes32 secret, bytes32 seed, bytes32 root, uint256 leaf, bytes32 digest)
        internal
        pure
        returns (bytes32 r, bytes32 md, uint256 counter)
    {
        for (; counter < GRIND_CAP; ++counter) {
            r = randomiser(secret, leaf, digest, counter);
            md = messageHash(r, seed, root, leaf, digest);
            if (digitSum(md) == TARGET) return (r, md, counter);
        }
        revert("TargetSumSigner: grind cap exceeded");
    }

    /// @dev Signs with a given authentication path (from a full tree, or any
    /// path when the caller only needs the root it implies).
    function signWithPath(Signer memory k, bytes32 root, uint256 leaf, bytes32 digest, bytes32[] memory path)
        internal
        pure
        returns (Sig memory s)
    {
        s.leaf = leaf;
        bytes32 md;
        (s.r, md, s.counter) = grind(master(k), k.seed, root, leaf, digest);
        uint256[64] memory d = digits(md);
        for (uint256 i; i < 64; ++i) {
            s.chain[i] = walk(k.seed, leaf, i, 0, d[i], secretKey(k, leaf, i));
        }
        s.path = path;
    }

    function authPath(bytes32[][] memory t, uint256 leaf) internal pure returns (bytes32[] memory path) {
        uint256 h = t.length - 1;
        path = new bytes32[](h);
        uint256 idx = leaf;
        for (uint256 l; l < h; ++l) {
            path[l] = t[l][idx ^ 1];
            idx >>= 1;
        }
    }

    function signWithTree(Signer memory k, bytes32[][] memory t, uint256 leaf, bytes32 digest)
        internal
        pure
        returns (Sig memory)
    {
        return signWithPath(k, t[k.height][0], leaf, digest, authPath(t, leaf));
    }
}

/// @dev The verifier's spec rendered in plain Solidity, on raw calldata: the
/// differential tests hold the assembly to it on arbitrary inputs.
contract RefTargetSumVerifier {
    function word(bytes calldata b, uint256 i) internal pure returns (bytes32) {
        return bytes32(b[32 * i:32 * i + 32]);
    }

    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig) external pure returns (bool, uint256) {
        if (pk.length != 96) return (false, 0);
        uint256 height = uint256(word(pk, 2));
        if (height > 32) return (false, 0);
        if (sig.length != 32 * (68 + height)) return (false, 0);
        uint256 leaf = uint256(word(sig, 0));
        if (leaf >= 2 ** height) return (false, 0);
        if (uint256(word(sig, 66)) != 32 * 67) return (false, 0);
        if (uint256(word(sig, 67)) != height) return (false, 0);
        return _valid(pk, digest, sig) ? (true, leaf) : (false, 0);
    }

    /// @dev Called once the encoding checks pass.
    function _valid(bytes calldata pk, bytes32 digest, bytes calldata sig) internal pure returns (bool) {
        uint256 leaf = uint256(word(sig, 0));
        bytes32 md = TargetSumSigner.messageHash(word(sig, 1), word(pk, 0), word(pk, 1), leaf, digest);
        if (TargetSumSigner.digitSum(md) != 480) return false;
        bytes32 n = _leaf(word(pk, 0), leaf, md, sig);
        return _root(word(pk, 0), leaf, uint256(word(pk, 2)), n, sig) == word(pk, 1);
    }

    function _leaf(bytes32 seed, uint256 leaf, bytes32 md, bytes calldata sig) internal pure returns (bytes32) {
        uint256[64] memory d = TargetSumSigner.digits(md);
        bytes32[64] memory ends;
        for (uint256 i; i < 64; ++i) {
            ends[i] = TargetSumSigner.walk(seed, leaf, i, d[i], 15, word(sig, 2 + i));
        }
        return TargetSumSigner.compressLeaf(seed, leaf, ends);
    }

    function _root(bytes32 seed, uint256 leaf, uint256 height, bytes32 n, bytes calldata sig)
        internal
        pure
        returns (bytes32)
    {
        bytes32[] memory path = new bytes32[](height);
        for (uint256 l; l < height; ++l) {
            path[l] = word(sig, 68 + l);
        }
        return TargetSumSigner.rootFromPath(seed, leaf, n, path);
    }
}

/// @dev Exposes the assembly internals.
contract TargetSumInternals is TargetSumXmssVerifier {
    function digitSum(bytes32 md) external pure returns (uint256) {
        return _digitSum(md);
    }

    function wotsLeaf(bytes32 seed, uint256 leaf, bytes32 md, bytes32[64] calldata chain)
        external
        pure
        returns (bytes32)
    {
        return _wotsLeaf(seed, leaf, md, chain);
    }

    function merkleRoot(bytes32 seed, uint256 index, bytes32 node, bytes32[] calldata path)
        external
        pure
        returns (bytes32)
    {
        return _merkleRoot(seed, index, node, path);
    }
}

/// @dev HashSigExecutor's verification, minus the leaf burn, for gas comparison.
contract ClassicWotsCheck is HashSigExecutor {
    function check(bytes32 seed, bytes32 root, bytes32 digest, Sig calldata s) external pure returns (bool) {
        bytes32 md = keccak256(abi.encode(s.r, seed, root, s.leaf, digest));
        return _merkleRoot(seed, s.leaf, _wotsLeaf(seed, s.leaf, md, s.chain), s.path) == root;
    }
}

contract TargetSumTest is Test {
    using TargetSumSigner for TargetSumSigner.Signer;

    TargetSumXmssVerifier verifier;

    // A height-3 key and one signature from it, rebuilt in setUp.
    TargetSumSigner.Signer k3;
    bytes pk3;
    bytes sig3;
    bytes32 constant DIGEST = keccak256("target sum digest");
    uint256 constant LEAF = 5;

    function setUp() public {
        verifier = new TargetSumXmssVerifier();
        k3 = _signer(3);
        bytes32[][] memory t = k3.tree();
        pk3 = TargetSumSigner.encodePublicKey(k3.seed, t[3][0], 3);
        sig3 = TargetSumSigner.encode(k3.signWithTree(t, LEAF, DIGEST));
    }

    function _signer(uint8 height) internal pure returns (TargetSumSigner.Signer memory) {
        return TargetSumSigner.Signer(keccak256(abi.encode("ts secret", height)), keccak256(abi.encode("ts seed", height)), height);
    }

    function _accepts(bytes memory pk, bytes32 digest, bytes memory sig, uint256 leaf) internal view {
        (bool ok, uint256 oneTime) = verifier.verify(pk, digest, sig);
        assertTrue(ok, "rejected a valid signature");
        assertEq(oneTime, leaf, "wrong one-time index");
    }

    function _rejects(bytes memory pk, bytes32 digest, bytes memory sig) internal view {
        (bool ok, uint256 oneTime) = verifier.verify(pk, digest, sig);
        assertFalse(ok, "accepted an invalid signature");
        assertEq(oneTime, 0, "nonzero index on failure");
    }

    function _setWord(bytes memory b, uint256 i, bytes32 v) internal pure returns (bytes memory out) {
        out = bytes.concat(b); // copy
        assembly ("memory-safe") {
            mstore(add(add(out, 0x20), shl(5, i)), v)
        }
    }

    function _word(bytes memory b, uint256 i) internal pure returns (bytes32 v) {
        assembly ("memory-safe") {
            v := mload(add(add(b, 0x20), shl(5, i)))
        }
    }

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory) {
        return _setWord(b, i, bytes32(uint256(_word(b, i)) ^ 1));
    }

    function _truncate(bytes memory b, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = b[i];
        }
    }

    // ───────── Round trips ─────────

    function _roundTrip(uint8 height, uint256[] memory leaves) internal view {
        TargetSumSigner.Signer memory k = _signer(height);
        bytes32[][] memory t = k.tree();
        bytes memory pk = TargetSumSigner.encodePublicKey(k.seed, t[height][0], height);
        for (uint256 j; j < leaves.length; ++j) {
            bytes32 digest = keccak256(abi.encode("round trip", height, leaves[j]));
            TargetSumSigner.Sig memory s = k.signWithTree(t, leaves[j], digest);
            assertEq(TargetSumSigner.digitSum(TargetSumSigner.messageHash(s.r, k.seed, t[height][0], s.leaf, digest)), 480);
            bytes memory sig = TargetSumSigner.encode(s);
            assertEq(sig.length, 0x880 + 32 * uint256(height), "signature size");
            _accepts(pk, digest, sig, leaves[j]);
            _rejects(pk, keccak256("another digest"), sig);
        }
    }

    function _leaves(uint256 a, uint256 b, uint256 c) internal pure returns (uint256[] memory l) {
        l = new uint256[](3);
        (l[0], l[1], l[2]) = (a, b, c);
    }

    function test_roundTrip_height0() public view {
        uint256[] memory l = new uint256[](1);
        _roundTrip(0, l);
    }

    function test_roundTrip_height1() public view {
        uint256[] memory l = new uint256[](2);
        l[1] = 1;
        _roundTrip(1, l);
    }

    function test_roundTrip_height3() public view {
        _roundTrip(3, _leaves(0, 5, 7));
    }

    function test_roundTrip_height5() public view {
        _roundTrip(5, _leaves(0, 17, 31));
    }

    function test_roundTrip_maxHeightPath() public view {
        // A height-32 key, only along one leaf's path: the root the path implies.
        TargetSumSigner.Signer memory k = _signer(32);
        bytes32[] memory path = new bytes32[](32);
        for (uint256 i; i < 32; ++i) {
            path[i] = keccak256(abi.encode("sibling", i));
        }
        uint256 leaf = type(uint32).max;
        bytes32 root = TargetSumSigner.rootFromPath(k.seed, leaf, k.leafPk(leaf), path);
        TargetSumSigner.Sig memory s = k.signWithPath(root, leaf, DIGEST, path);
        _accepts(TargetSumSigner.encodePublicKey(k.seed, root, 32), DIGEST, TargetSumSigner.encode(s), leaf);
    }

    function test_publicKeyEncoding() public view {
        assertEq(pk3.length, 96);
        assertEq(_word(pk3, 0), k3.seed);
        assertEq(uint256(_word(pk3, 2)), 3);
        assertEq(uint256(_word(sig3, 0)), LEAF);
        assertEq(uint256(_word(sig3, 66)), 0x860);
        assertEq(uint256(_word(sig3, 67)), 3);
    }

    function test_validSignature() public view {
        _accepts(pk3, DIGEST, sig3, LEAF);
    }

    /// @dev The implementation is stateless: the same signature verifies
    /// again (burning the leaf is the executor's job).
    function test_statelessRepeat() public view {
        _accepts(pk3, DIGEST, sig3, LEAF);
        _accepts(pk3, DIGEST, sig3, LEAF);
    }

    // ───────── Rejections ─────────

    function test_reject_wrongDigest() public view {
        _rejects(pk3, keccak256("other"), sig3);
        _rejects(pk3, bytes32(0), sig3);
    }

    function test_reject_tamperedChain() public view {
        for (uint256 i; i < 64; ++i) {
            _rejects(pk3, DIGEST, _flip(sig3, 2 + i));
        }
    }

    function test_reject_tamperedPath() public view {
        for (uint256 l; l < 3; ++l) {
            _rejects(pk3, DIGEST, _flip(sig3, 68 + l));
        }
    }

    function test_reject_tamperedR() public view {
        _rejects(pk3, DIGEST, _flip(sig3, 1));
        _rejects(pk3, DIGEST, _setWord(sig3, 1, bytes32(0)));
    }

    function test_reject_wrongLeafIndex() public view {
        for (uint256 l; l < 8; ++l) {
            if (l != LEAF) _rejects(pk3, DIGEST, _setWord(sig3, 0, bytes32(l)));
        }
    }

    function test_reject_leafOutOfRange() public view {
        _rejects(pk3, DIGEST, _setWord(sig3, 0, bytes32(uint256(8))));
        _rejects(pk3, DIGEST, _setWord(sig3, 0, bytes32(LEAF + 8))); // same low bits
        _rejects(pk3, DIGEST, _setWord(sig3, 0, bytes32(LEAF | (1 << 255))));
        _rejects(pk3, DIGEST, _setWord(sig3, 0, bytes32(type(uint256).max)));
    }

    function test_reject_otherKey() public view {
        _rejects(_setWord(pk3, 0, keccak256("other seed")), DIGEST, sig3);
        _rejects(_setWord(pk3, 1, keccak256("other root")), DIGEST, sig3);
        bytes32[][] memory t = _signer(3).tree(); // same key: sanity
        assertEq(_word(pk3, 1), t[3][0]);
    }

    function test_reject_badHeight() public view {
        uint256[6] memory hs = [uint256(2), 4, 33, 255, (1 << 8) | 3, type(uint256).max];
        for (uint256 i; i < hs.length; ++i) {
            _rejects(_setWord(pk3, 2, bytes32(hs[i])), DIGEST, sig3);
        }
    }

    function test_reject_publicKeyLength() public view {
        _rejects("", DIGEST, sig3);
        _rejects(_truncate(pk3, 95), DIGEST, sig3);
        _rejects(_truncate(pk3, 64), DIGEST, sig3);
        _rejects(bytes.concat(pk3, hex"00"), DIGEST, sig3);
        _rejects(bytes.concat(pk3, bytes32(0)), DIGEST, sig3);
    }

    function test_reject_signatureLength() public view {
        _rejects(pk3, DIGEST, "");
        _rejects(pk3, DIGEST, _truncate(sig3, sig3.length - 1));
        _rejects(pk3, DIGEST, _truncate(sig3, sig3.length - 32));
        _rejects(pk3, DIGEST, _truncate(sig3, 0x880));
        _rejects(pk3, DIGEST, _truncate(sig3, 64));
        _rejects(pk3, DIGEST, bytes.concat(sig3, hex"00"));
        _rejects(pk3, DIGEST, bytes.concat(sig3, bytes32(0)));
    }

    function test_reject_pathOffset() public view {
        uint256[5] memory offs = [uint256(0), 0x840, 0x861, 0x880, type(uint256).max];
        for (uint256 i; i < offs.length; ++i) {
            _rejects(pk3, DIGEST, _setWord(sig3, 66, bytes32(offs[i])));
        }
    }

    function test_reject_pathLengthWord() public view {
        uint256[5] memory lens = [uint256(0), 2, 4, 1 << 128, type(uint256).max];
        for (uint256 i; i < lens.length; ++i) {
            _rejects(pk3, DIGEST, _setWord(sig3, 67, bytes32(lens[i])));
        }
        // A path one longer, consistently encoded, under a height-3 key.
        bytes memory longer = _setWord(bytes.concat(sig3, bytes32(0)), 67, bytes32(uint256(4)));
        _rejects(pk3, DIGEST, longer);
        // ...and a key claiming height 4 for the height-3 signature.
        _rejects(_setWord(pk3, 2, bytes32(uint256(4))), DIGEST, longer);
    }

    /// @dev A non-canonical encoding of the same signature (path moved one
    /// word later) is refused, though abi.decode would accept it.
    function test_reject_nonCanonicalOffset() public view {
        bytes memory head = _truncate(sig3, 0x860);
        bytes memory moved = bytes.concat(head, bytes32(0), new bytes(sig3.length - 0x860));
        for (uint256 i; i < 4; ++i) {
            moved = _setWord(moved, 68 + i, _word(sig3, 67 + i));
        }
        moved = _setWord(moved, 66, bytes32(uint256(0x880)));
        (uint256 leaf,,, bytes32[] memory path) = abi.decode(moved, (uint256, bytes32, bytes32[64], bytes32[]));
        assertEq(leaf, LEAF);
        assertEq(path.length, 3);
        _rejects(pk3, DIGEST, moved);
    }

    /// @dev Hashing a chain one step forward raises its digit and so the sum:
    /// every such advance, on every chain, must fail.
    function test_reject_anyChainAdvanced() public view {
        bytes32 root = _word(pk3, 1);
        bytes32 md = TargetSumSigner.messageHash(_word(sig3, 1), k3.seed, root, LEAF, DIGEST);
        uint256[64] memory d = TargetSumSigner.digits(md);
        uint256 tried;
        for (uint256 i; i < 64; ++i) {
            if (d[i] == 15) continue;
            bytes32 next = TargetSumSigner.walk(k3.seed, LEAF, i, d[i], d[i] + 1, _word(sig3, 2 + i));
            _rejects(pk3, DIGEST, _setWord(sig3, 2 + i, next));
            ++tried;
        }
        assertGt(tried, 50);
    }

    /// @dev A signature formed honestly but over a digit vector whose sum is
    /// not 480 — chains, leaf and path all consistent — must still fail: the
    /// sum check is the only thing standing between such a vector and a
    /// forgery by hashing forward.
    function test_reject_offTargetSum() public view {
        bytes32[][] memory t = k3.tree();
        bytes32 root = t[3][0];
        uint256 found;
        for (uint256 c; found < 3; ++c) {
            bytes32 r = TargetSumSigner.randomiser(TargetSumSigner.master(k3), LEAF, DIGEST, c);
            bytes32 md = TargetSumSigner.messageHash(r, k3.seed, root, LEAF, DIGEST);
            if (TargetSumSigner.digitSum(md) == 480) continue;
            ++found;
            TargetSumSigner.Sig memory s;
            s.leaf = LEAF;
            s.r = r;
            uint256[64] memory d = TargetSumSigner.digits(md);
            bytes32[64] memory ends;
            for (uint256 i; i < 64; ++i) {
                s.chain[i] = TargetSumSigner.walk(k3.seed, LEAF, i, 0, d[i], k3.secretKey(LEAF, i));
                ends[i] = TargetSumSigner.walk(k3.seed, LEAF, i, d[i], 15, s.chain[i]);
            }
            // Without the sum check this would verify:
            assertEq(TargetSumSigner.compressLeaf(k3.seed, LEAF, ends), t[0][LEAF]);
            s.path = TargetSumSigner.authPath(t, LEAF);
            _rejects(pk3, DIGEST, TargetSumSigner.encode(s));
        }
    }

    /// @dev Fully arbitrary input: never reverts, never accepts.
    function testFuzz_arbitraryInputRejected(bytes calldata pk, bytes32 digest, bytes calldata sig) public view {
        _rejects(pk, digest, sig);
    }

    /// @dev Arbitrary words in well-formed shapes, so parsing passes and the
    /// hot loops run on garbage (when the digit sum happens to hit 480).
    function testFuzz_wellFormedGarbageRejected(bytes32 seed, bytes32 root, uint8 h, bytes32 digest, bytes32 salt)
        public
        view
    {
        uint256 height = h % 33;
        bytes memory pk = abi.encode(seed, root, height);
        bytes32[64] memory chain;
        for (uint256 i; i < 64; ++i) {
            chain[i] = keccak256(abi.encode(salt, i));
        }
        bytes32[] memory path = new bytes32[](height);
        uint256 leaf = height == 0 ? 0 : uint256(salt) % (1 << height);
        // Grind r so the sum check passes and the chains really are walked.
        bytes32 r;
        for (uint256 c;; ++c) {
            r = keccak256(abi.encode(salt, "r", c));
            if (TargetSumSigner.digitSum(TargetSumSigner.messageHash(r, seed, root, leaf, digest)) == 480) break;
        }
        _rejects(pk, digest, abi.encode(leaf, r, chain, path));
    }
}

/// @dev Differential fuzzing: the assembly against plain Solidity, on
/// arbitrary inputs as well as valid ones.
contract TargetSumDifferentialTest is Test {
    TargetSumInternals internals;
    RefTargetSumVerifier ref;

    function setUp() public {
        internals = new TargetSumInternals();
        ref = new RefTargetSumVerifier();
    }

    function testFuzz_digitSumMatchesReference(bytes32 md) public view {
        assertEq(internals.digitSum(md), TargetSumSigner.digitSum(md));
    }

    function test_digitSumExtremes() public view {
        assertEq(internals.digitSum(bytes32(0)), 0);
        assertEq(internals.digitSum(bytes32(type(uint256).max)), 960);
        assertEq(internals.digitSum(bytes32(uint256(0xF) << 252)), 15);
        assertEq(internals.digitSum(bytes32(uint256(0xF))), 15);
        bytes32 half = 0x7878787878787878787878787878787878787878787878787878787878787878;
        assertEq(internals.digitSum(half), 480);
    }

    function _refLeaf(bytes32 seed, uint256 leaf, bytes32 md, bytes32[64] memory chain)
        internal
        pure
        returns (bytes32)
    {
        uint256[64] memory d = TargetSumSigner.digits(md);
        bytes32[64] memory ends;
        for (uint256 i; i < 64; ++i) {
            ends[i] = TargetSumSigner.walk(seed, leaf, i, d[i], 15, chain[i]);
        }
        return TargetSumSigner.compressLeaf(seed, leaf, ends);
    }

    function testFuzz_wotsLeafMatchesReference(bytes32 seed, uint32 leaf, bytes32 md, bytes32[64] calldata chain)
        public
        view
    {
        assertEq(internals.wotsLeaf(seed, leaf, md, chain), _refLeaf(seed, leaf, md, chain));
    }

    function test_wotsLeafExtremeDigests() public view {
        bytes32[64] memory chain;
        for (uint256 i; i < 64; ++i) {
            chain[i] = keccak256(abi.encode(i));
        }
        bytes32[3] memory mds = [bytes32(0), bytes32(type(uint256).max), bytes32(uint256(0xF0F0) << 240)];
        for (uint256 k; k < 3; ++k) {
            assertEq(internals.wotsLeaf("s", 7, mds[k], chain), _refLeaf("s", 7, mds[k], chain));
        }
    }

    function testFuzz_merkleRootMatchesReference(bytes32 seed, uint256 index, bytes32 node, bytes32[] memory path)
        public
        view
    {
        if (path.length > 32) {
            assembly ("memory-safe") {
                mstore(path, 32)
            }
        }
        index = path.length == 0 ? 0 : index % (1 << path.length);
        assertEq(internals.merkleRoot(seed, index, node, path), TargetSumSigner.rootFromPath(seed, index, node, path));
    }

    function _same(bytes memory pk, bytes32 digest, bytes memory sig) internal view returns (bool ok) {
        (bool a, uint256 ai) = internals.verify(pk, digest, sig);
        (bool b, uint256 bi) = ref.verify(pk, digest, sig);
        assertEq(a, b, "ok differs");
        assertEq(ai, bi, "index differs");
        return a;
    }

    function testFuzz_verifyMatchesReference_arbitrary(bytes calldata pk, bytes32 digest, bytes calldata sig)
        public
        view
    {
        _same(pk, digest, sig);
    }

    /// @dev Valid signatures from fuzzed one-time keys under fuzzed paths,
    /// then one fuzzed mutation; both implementations must agree, and the
    /// unmutated signature must verify.
    function testFuzz_verifyMatchesReference_structured(
        bytes32 secret,
        bytes32 seed,
        bytes32 digest,
        uint256 leafSeed,
        uint8 h,
        uint8 mutation,
        uint256 v
    ) public view {
        (bytes memory pk, bytes memory sig) = _build(secret, seed, digest, leafSeed, h % 11);
        mutation %= 8;
        if (mutation == 4) digest = bytes32(uint256(digest) ^ (v | 1));
        else (pk, sig) = _mutate(pk, sig, mutation, v);
        bool ok = _same(pk, digest, sig);
        if (mutation == 0 || mutation == 7) assertTrue(ok, "valid signature rejected");
    }

    function _build(bytes32 secret, bytes32 seed, bytes32 digest, uint256 leafSeed, uint256 height)
        internal
        pure
        returns (bytes memory pk, bytes memory sig)
    {
        TargetSumSigner.Signer memory k = TargetSumSigner.Signer(secret, seed, uint8(height));
        uint256 leaf = leafSeed % (1 << height);
        bytes32[] memory path = new bytes32[](height);
        for (uint256 i; i < height; ++i) {
            path[i] = keccak256(abi.encode(secret, "path", i));
        }
        bytes32 root = TargetSumSigner.rootFromPath(seed, leaf, TargetSumSigner.leafPk(k, leaf), path);
        pk = abi.encode(seed, root, height);
        sig = TargetSumSigner.encode(TargetSumSigner.signWithPath(k, root, leaf, digest, path));
    }

    function _mutate(bytes memory pk, bytes memory sig, uint256 mutation, uint256 v)
        internal
        pure
        returns (bytes memory, bytes memory)
    {
        if (mutation == 1) {
            sig = _xorWord(sig, v % (sig.length / 32), bytes32(v | 1)); // any word
        } else if (mutation == 2) {
            sig = _xorWord(sig, 2 + v % 64, bytes32(uint256(1) << (v % 256))); // one chain bit
        } else if (mutation == 3) {
            pk = _xorWord(pk, v % 3, bytes32(v | 1));
        } else if (mutation == 5) {
            uint256 len = v % (sig.length + 64);
            sig = len <= sig.length ? _cut(sig, len) : bytes.concat(sig, new bytes(len - sig.length));
        } else if (mutation == 6) {
            sig = _xorWord(sig, 0, bytes32((v % 64) + 1)); // leaf index
        }
        return (pk, sig);
    }

    function _xorWord(bytes memory b, uint256 i, bytes32 x) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        assembly ("memory-safe") {
            let p := add(add(out, 0x20), shl(5, i))
            mstore(p, xor(mload(p), x))
        }
    }

    function _cut(bytes memory b, uint256 len) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        assembly ("memory-safe") {
            mstore(out, len)
        }
    }
}

/// @dev Verification gas at a height-10 path, with HashSigExecutor's classic
/// WOTS (checksum) verification at the same height for comparison.
contract TargetSumGasTest is Test {
    using TargetSumSigner for TargetSumSigner.Signer;

    uint256 constant H = 10;
    uint256 constant N = 16;

    function _path(bytes32 salt) internal pure returns (bytes32[] memory path) {
        path = new bytes32[](H);
        for (uint256 i; i < H; ++i) {
            path[i] = keccak256(abi.encode(salt, i));
        }
    }

    struct Stats {
        uint256 lo;
        uint256 hi;
        uint256 total;
        uint256 tries;
        uint256 sigLen;
    }

    function _record(Stats memory st, uint256 g) internal pure {
        st.total += g;
        if (st.lo == 0 || g < st.lo) st.lo = g;
        if (g > st.hi) st.hi = g;
    }

    /// @dev Gas of one STATICCALL with the calldata already in memory, so
    /// the caller's memory growth across iterations is not counted. Includes
    /// the call itself (warm) and ABI decoding, not the
    /// transaction's calldata cost.
    function _staticGas(address to, bytes memory data) internal view returns (uint256 g, bytes memory ret) {
        bool ok;
        bytes32 w0;
        bytes32 w1;
        assembly ("memory-safe") {
            // Return data lands in scratch space, so no memory expansion is timed.
            g := gas()
            ok := staticcall(gas(), to, add(data, 0x20), mload(data), 0, 0x40)
            g := sub(g, gas())
            w0 := mload(0)
            w1 := mload(0x20)
        }
        require(ok);
        ret = abi.encode(w0, w1);
    }

    TargetSumXmssVerifier verifier;
    ClassicWotsCheck classic;
    uint256 constant LEAF = 613;

    function setUp() public {
        verifier = new TargetSumXmssVerifier();
        classic = new ClassicWotsCheck();
    }

    function _tsOnce(TargetSumSigner.Signer memory k, bytes32 root, bytes32[] memory path, uint256 j, Stats memory st)
        internal
        view
    {
        bytes32 digest = keccak256(abi.encode("gas", j));
        TargetSumSigner.Sig memory s = k.signWithPath(root, LEAF, digest, path);
        st.tries += s.counter + 1;
        bytes memory sig = TargetSumSigner.encode(s);
        bytes memory pk = abi.encode(k.seed, root, uint8(H));
        st.sigLen = sig.length;
        (uint256 g, bytes memory ret) = _staticGas(address(verifier), abi.encodeCall(verifier.verify, (pk, digest, sig)));
        (bool ok, uint256 idx) = abi.decode(ret, (bool, uint256));
        assertTrue(ok);
        assertEq(idx, LEAF);
        _record(st, g);
    }

    function test_gas_verifyHeight10() public {
        TargetSumSigner.Signer memory k = TargetSumSigner.Signer("gas secret", "gas seed", uint8(H));
        bytes32[] memory path = _path("ts");
        bytes32 root = TargetSumSigner.rootFromPath(k.seed, LEAF, k.leafPk(LEAF), path);
        assertGt(address(verifier).code.length, 0); // warms the account: every call below is warm
        Stats memory st;
        for (uint256 j; j < N; ++j) {
            _tsOnce(k, root, path, j, st);
        }
        emit log_named_uint("target-sum verify, height 10: mean gas (excl. calldata)", st.total / N);
        emit log_named_uint("target-sum verify, height 10: min gas", st.lo);
        emit log_named_uint("target-sum verify, height 10: max gas", st.hi);
        emit log_named_uint("target-sum signature bytes", st.sigLen);
        emit log_named_uint("target-sum grind tries per signature (x100, mean)", st.tries * 100 / N);
        // Fixed work: messages differ only by memory/stack noise.
        assertLt(st.hi - st.lo, 200);
        assertLt(st.total / N, 140_000);
    }

    function _classicOnce(HashSigSigner.Signer memory k, bytes32 root, bytes32[] memory path, uint256 j, Stats memory st)
        internal
        view
    {
        bytes32 digest = keccak256(abi.encode("gas", j));
        HashSigExecutor.Sig memory s = _classicSign(k, root, LEAF, digest, path);
        st.sigLen = abi.encode(s.leaf, s.r, s.chain, s.path).length;
        (uint256 g, bytes memory ret) = _staticGas(address(classic), abi.encodeCall(classic.check, (k.seed, root, digest, s)));
        assertTrue(abi.decode(ret, (bool)));
        _record(st, g);
    }

    function test_gas_classicWotsHeight10() public {
        HashSigSigner.Signer memory k = HashSigSigner.Signer("gas secret", "gas seed", uint8(H));
        bytes32[] memory path = _path("classic");
        bytes32 root = _classicRoot(k, LEAF, path);
        assertGt(address(classic).code.length, 0);
        Stats memory st;
        for (uint256 j; j < N; ++j) {
            _classicOnce(k, root, path, j, st);
        }
        emit log_named_uint("classic WOTS verify, height 10: mean gas (excl. calldata)", st.total / N);
        emit log_named_uint("classic WOTS verify, height 10: min gas", st.lo);
        emit log_named_uint("classic WOTS verify, height 10: max gas", st.hi);
        emit log_named_uint("classic signature bytes (same layout)", st.sigLen);
    }

    function _classicRoot(HashSigSigner.Signer memory k, uint256 leaf, bytes32[] memory path)
        internal
        pure
        returns (bytes32 n)
    {
        n = HashSigSigner.leafPk(k, leaf);
        uint256 index = leaf;
        for (uint256 l; l < path.length; ++l) {
            uint256 parent = index >> 1;
            n = index & 1 == 0
                ? HashSigSigner.node(k.seed, l + 1, parent, n, path[l])
                : HashSigSigner.node(k.seed, l + 1, parent, path[l], n);
            index = parent;
        }
    }

    function _classicSign(
        HashSigSigner.Signer memory k,
        bytes32 root,
        uint256 leaf,
        bytes32 digest,
        bytes32[] memory path
    ) internal pure returns (HashSigExecutor.Sig memory s) {
        s.leaf = leaf;
        s.r = HashSigSigner.h3(k.secret, bytes32((uint256(2) << 248) | leaf), digest);
        uint256[67] memory d = HashSigSigner.digits(keccak256(abi.encode(s.r, k.seed, root, leaf, digest)));
        for (uint256 i; i < 67; ++i) {
            s.chain[i] = HashSigSigner.walk(k.seed, leaf, i, 0, d[i], HashSigSigner.secretKey(k, leaf, i));
        }
        s.path = path;
    }
}

/// @dev test/fixtures/targetsum-vector.json is written by the browser signer
/// (dapp/targetsum.js, see test/targetsum.test.js). This checks it from the
/// chain's side: the Solidity reference signer derives the same key and the
/// same signature bytes, and the verifier accepts them.
contract TargetSumVectorsTest is Test {
    using TargetSumSigner for TargetSumSigner.Signer;

    string json;
    TargetSumXmssVerifier verifier;

    function setUp() public {
        json = vm.readFile("test/fixtures/targetsum-vector.json");
        verifier = new TargetSumXmssVerifier();
    }

    function _check(string memory p) internal view {
        TargetSumSigner.Signer memory k = TargetSumSigner.Signer(
            vm.parseJsonBytes32(json, string.concat(p, ".secret")),
            vm.parseJsonBytes32(json, string.concat(p, ".seed")),
            uint8(vm.parseJsonUint(json, string.concat(p, ".height")))
        );
        bytes32 digest = vm.parseJsonBytes32(json, string.concat(p, ".digest"));
        uint256 leaf = vm.parseJsonUint(json, string.concat(p, ".sig.leaf"));
        bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".publicKey"));
        bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".signature"));

        bytes32[][] memory t = k.tree();
        assertEq(t[k.height][0], vm.parseJsonBytes32(json, string.concat(p, ".root")), "root");
        assertEq(pk, TargetSumSigner.encodePublicKey(k.seed, t[k.height][0], k.height), "public key bytes");

        TargetSumSigner.Sig memory sol = k.signWithTree(t, leaf, digest);
        assertEq(sol.counter, vm.parseJsonUint(json, string.concat(p, ".counter")), "grind counter");
        assertEq(sol.r, vm.parseJsonBytes32(json, string.concat(p, ".sig.r")), "r");
        bytes32[] memory chain = vm.parseJsonBytes32Array(json, string.concat(p, ".sig.chain"));
        assertEq(chain.length, 64);
        for (uint256 i; i < 64; ++i) {
            assertEq(sol.chain[i], chain[i], "chain");
        }
        assertEq(sig, TargetSumSigner.encode(sol), "signature bytes");

        (bool ok, uint256 oneTime) = verifier.verify(pk, digest, sig);
        assertTrue(ok, "verifier rejects the vector");
        assertEq(oneTime, leaf);
        (ok, oneTime) = verifier.verify(pk, keccak256(abi.encode(digest)), sig);
        assertFalse(ok);
    }

    function test_vector_main() public view {
        _check("");
    }

    function test_vector_extraShapes() public view {
        uint256 n = vm.parseJsonUint(json, ".extraCount");
        assertEq(n, 5);
        for (uint256 i; i < n; ++i) {
            _check(string.concat(".extra[", vm.toString(i), "]"));
        }
    }
}
