// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/// @dev EXPERIMENTAL. XMSS-style hash-based signatures whose one-time keys use
/// a TARGET-SUM Winternitz encoding instead of WOTS's checksum (the
/// incomparable-encoding construction of Drake–Khovratovich–Kudinov–Wagner,
/// "Hash-Based Multi-Signatures for Post-Quantum Ethereum", 2025). Security
/// rests only on keccak256. Stateful: every signature consumes one leaf, which
/// `verify` returns for PQExecutor to burn.
///
/// ── Parameters ──
///   n = 32 bytes, w = 16, v = 64 chains, target sum T = 480 (the mean).
///
/// ── Tweakable hashes (address words are 32-byte big-endian) ──
///   chain step: x' = keccak256(seed ‖ (0x10 << 248 | leaf << 64 | chain << 16 | step) ‖ x)
///               (`step` is the position being left: 0..14)
///   leaf:       L  = keccak256(seed ‖ (0x11 << 248 | leaf << 64) ‖ end_0 ‖ … ‖ end_63)
///   tree node:  N  = keccak256(seed ‖ (0x12 << 248 | level << 128 | index) ‖ left ‖ right)
///               (level 1 = parents of leaves; index = the parent's index)
///   message:    md = keccak256(abi.encode(r, seed, root, leaf, digest))
///
/// The tags 0x10/0x11/0x12 keep every hash apart from HashSigExecutor's
/// (untagged chain steps, 0x01 leaves, 0x02 nodes) and from the signer-side
/// derivations (0x21 secrets, 0x22 randomisers).
///
/// The 64 digits d_i are the big-endian nibbles of md. A signature is valid only
/// if Σ d_i == 480; chain_i is the chain value at position d_i, and the verifier
/// walks each chain to position 15, compresses the 64 ends into the leaf, and
/// climbs the Merkle path to the root. `digest` (the executor's EIP-712 digest)
/// is used as is.
///
/// ── Encodings ──
///   publicKey = abi.encode(bytes32 seed, bytes32 root, uint8 height), height ≤ 32
///   signature = abi.encode(uint256 leaf, bytes32 r, bytes32[64] chain, bytes32[] path)
///               with path.length == height and leaf < 2^height.
/// Both are parsed by hand and only the canonical encoding is accepted: the
/// public key is exactly 96 bytes; the signature is exactly 0x880 + 32·height
/// bytes with the path offset 0x860 and the path length == height. Anything
/// else returns (false, 0) — `abi.decode` would revert instead. On success the
/// result is (true, leaf). (The outer call's own ABI framing of the two `bytes`
/// arguments is decoded by Solidity, which reverts if THAT is malformed; any
/// well-formed call, such as one PQExecutor makes, never reverts here.)
///
/// ── Signer side (not checked here) ──
///   sk(leaf, i) = keccak256(secret ‖ (0x21 << 248 | leaf) ‖ i)
///   r = keccak256(abi.encode(secret, 0x22 << 248 | leaf, digest, counter)),
///   counter = 0, 1, 2, … until the digits of md sum to 480. A random md does so
///   with probability 2^-6.53 (1 in 92.66), so signing grinds ~93 hashes.
///
/// ── Why it is secure ──
/// One signature for leaf i reveals chain_j at position d_j; anyone can hash it
/// forward, so a forger can produce chain values at any positions e with
/// e_j ≥ d_j for every j. Classic WOTS needs a checksum to stop this. Here the
/// encoding itself prevents it: every valid digit vector sums to exactly 480,
/// and two distinct vectors with the same sum are INCOMPARABLE — if e ≥ d
/// componentwise and Σe = Σd then e = d. So the only vector a forger can reach
/// from one signature is the one it already has, and reusing it for a new
/// digest means finding (r', digest') with the same 256-bit md, a keccak256
/// second preimage. Lacking that, a forger must invert a chain step.
/// md binds seed, root and leaf, and every chain/leaf/node hash binds seed and
/// its position, so work against one key, leaf or chain does not carry over
/// to another, and a signature for leaf i cannot verify as leaf j.
///
/// Encoding space: the number of 64-digit base-16 vectors summing to 480 is
///   1249658214952233899242064970775016870482727759282771204970246790203882861040
///   ≈ 2^249.47
/// (2^6.53 short of 2^256: the cost of fixing the sum, paid by the signer's
/// grind, never by the verifier). A forger holding one signature needs an md
/// equal to it: a random try lands on the target sum with probability
/// 2^-6.53 and then on that one vector with 2^-249.47, so 2^-256 in all —
/// about 2^128 under Grover. Without a signature it must invert a chain.
///
/// TWO SIGNATURES FROM ONE LEAF BREAK IT, as with any one-time scheme: with
/// two digit vectors the forger holds every chain at min(d, d'), from which
/// many other sum-480 vectors are reachable. Signers must persist the next
/// leaf before releasing a signature (see dapp/targetsum.js).
///
/// ── Cost ──
/// Verification is always exactly 64·15 − 480 = 480 chain steps, plus the
/// message hash, one 2112-byte leaf hash and `height` node hashes: 80,963 gas
/// for a warm STATICCALL at height 10 (calldata not included), identical for
/// every message. HashSigExecutor's checksum WOTS at the same height averages
/// ~93k and ranges ~86k–101k by message. Signature: 0x880 + 32·height bytes
/// (2496 at height 10, 96 fewer than the 67-chain scheme). Public key: 96 bytes.
contract TargetSumXmssVerifier is IPQVerifier {
    uint256 internal constant W = 16;
    uint256 internal constant CHAINS = 64;
    uint256 internal constant TARGET = 480;
    uint256 internal constant MAX_HEIGHT = 32;

    /// @dev leaf, r, 64 chain words, path offset, path length.
    uint256 internal constant SIG_FIXED = 0x880;
    uint256 internal constant PATH_OFFSET = 0x860;

    /// @dev 96 bytes: seed, root, and a tree height of at most MAX_HEIGHT.
    function validKey(bytes calldata publicKey) external pure returns (bool) {
        return publicKey.length == 96 && uint256(bytes32(publicKey[64:96])) <= MAX_HEIGHT;
    }

    function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature)
        external
        pure
        returns (bool ok, uint256 oneTime)
    {
        if (publicKey.length != 96) return (false, 0);
        bytes32 seed = bytes32(publicKey[0:32]);
        bytes32 root = bytes32(publicKey[32:64]);
        uint256 height = uint256(bytes32(publicKey[64:96]));
        if (height > MAX_HEIGHT) return (false, 0);

        if (signature.length != SIG_FIXED + 32 * height) return (false, 0);
        uint256 leaf = uint256(bytes32(signature[0:32]));
        if (leaf >> height != 0) return (false, 0);
        if (uint256(bytes32(signature[0x840:0x860])) != PATH_OFFSET) return (false, 0);
        if (uint256(bytes32(signature[0x860:0x880])) != height) return (false, 0);

        bytes32 md = keccak256(abi.encode(bytes32(signature[32:64]), seed, root, leaf, digest));
        if (_digitSum(md) != TARGET) return (false, 0);

        bytes32[64] calldata chain;
        bytes32[] calldata path;
        assembly ("memory-safe") {
            chain := add(signature.offset, 0x40)
            path.offset := add(signature.offset, SIG_FIXED)
            path.length := height
        }
        bytes32 node = _wotsLeaf(seed, leaf, md, chain);
        if (_merkleRoot(seed, leaf, node, path) != root) return (false, 0);
        return (true, leaf);
    }

    /// @dev Sum of the 64 nibbles of md, by folding lanes: nibbles into bytes
    /// (≤ 30), bytes into 16-bit lanes (≤ 60), then one multiply sums the 16
    /// lanes into the top lane (≤ 960, so no lane ever carries).
    function _digitSum(bytes32 md) internal pure returns (uint256 s) {
        unchecked {
            uint256 x = uint256(md);
            s = (x & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
                + ((x >> 4) & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f);
            s = (s & 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)
                + ((s >> 8) & 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff);
            s = (s * 0x0001000100010001000100010001000100010001000100010001000100010001) >> 240;
        }
    }

    /// @dev Walks each chain from its signed position d_i to 15 and compresses
    /// the 64 ends into the leaf. Uses memory past the free pointer as scratch.
    function _wotsLeaf(bytes32 seed, uint256 leaf, bytes32 md, bytes32[64] calldata chain)
        internal
        pure
        returns (bytes32 pk)
    {
        assembly ("memory-safe") {
            let m := mload(0x40) // [seed][adrs][x] chain-step input
            let ends := add(m, 0x60) // [seed][adrs][end_0 .. end_63] leaf input
            mstore(m, seed)
            mstore(ends, seed)
            mstore(add(ends, 0x20), or(shl(248, 0x11), shl(64, leaf)))
            let tag := or(shl(248, 0x10), shl(64, leaf))
            let xp := add(m, 0x40)
            for { let i := 0 } lt(i, 64) { i := add(i, 1) } {
                let d := and(shr(sub(252, shl(2, i)), md), 15)
                mstore(xp, calldataload(add(chain, shl(5, i))))
                let base := or(tag, shl(16, i))
                for {} lt(d, 15) { d := add(d, 1) } {
                    mstore(add(m, 0x20), or(base, d))
                    mstore(xp, keccak256(m, 0x60))
                }
                mstore(add(ends, add(0x40, shl(5, i))), mload(xp))
            }
            pk := keccak256(ends, 0x840) // 0x40 + 64 * 0x20
        }
    }

    function _merkleRoot(bytes32 seed, uint256 index, bytes32 node, bytes32[] calldata path)
        internal
        pure
        returns (bytes32)
    {
        assembly ("memory-safe") {
            let m := mload(0x40) // [seed][adrs][left][right]
            mstore(m, seed)
            for { let i := 0 } lt(i, path.length) { i := add(i, 1) } {
                let sib := calldataload(add(path.offset, shl(5, i)))
                let parent := shr(1, index)
                mstore(add(m, 0x20), or(or(shl(248, 0x12), shl(128, add(i, 1))), parent))
                switch and(index, 1)
                case 0 {
                    mstore(add(m, 0x40), node)
                    mstore(add(m, 0x60), sib)
                }
                default {
                    mstore(add(m, 0x40), sib)
                    mstore(add(m, 0x60), node)
                }
                node := keccak256(m, 0x80)
                index := parent
            }
        }
        return node;
    }
}
