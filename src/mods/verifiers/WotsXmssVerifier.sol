// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/// @dev EXPERIMENTAL. Stateful XMSS-style verifier for PQExecutor: the same
/// scheme as HashSigExecutor (WOTS w = 16, 67 chains, keccak256 tweakable
/// hashes, Merkle tree), so dapp/hashsig.js signs for both. See
/// HashSigExecutor for the full spec and security notes; in short:
///
///   chain step:  x' = keccak256(seed ‖ (leaf << 64 | chain << 16 | step) ‖ x)
///   leaf:        L  = keccak256(seed ‖ (1 << 248 | leaf << 64) ‖ end_0 ‖ … ‖ end_66)
///   tree node:   N  = keccak256(seed ‖ (2 << 248 | level << 128 | index) ‖ left ‖ right)
///   message:     md = keccak256(abi.encode(r, seed, root, leaf, digest))
///
/// Encodings (exact; anything else verifies false):
///   publicKey = abi.encode(bytes32 seed, bytes32 root, uint8 height), height ≤ 32
///   signature = abi.encode(uint256 leaf, bytes32 r, bytes32[67] chain, bytes32[] path)
///               with path.length == height and leaf < 2^height
///
/// Returns the leaf as `oneTime`; the executor burns it.
///
/// Domain separation: the chain-step address carries no type byte (it is 0),
/// unlike the leaf (1) and node (2) addresses. Chain steps stay distinct by
/// input length (96 bytes, against 2,208 for leaves and 128 for nodes) and
/// because `leaf < 2^32` keeps the leaf field below the type byte. Kept for
/// compatibility with HashSigExecutor keys; TargetSumXmssVerifier tags all
/// three.
contract WotsXmssVerifier is IPQVerifier {
    uint256 constant MAX_HEIGHT = 32;

    // signature head: leaf, r, chain[67], offset of path = 70 words
    uint256 constant HEAD = 70 * 32;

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
        uint256 height = uint256(bytes32(publicKey[64:96]));
        if (height > MAX_HEIGHT || signature.length != HEAD + 32 + 32 * height) return (false, 0);
        uint256 leaf = uint256(bytes32(signature[0:32]));
        if (leaf >> height != 0) return (false, 0);
        // The path must be where abi.encode puts it, with the length it claims.
        if (uint256(bytes32(signature[HEAD - 32:HEAD])) != HEAD) return (false, 0);
        if (uint256(bytes32(signature[HEAD:HEAD + 32])) != height) return (false, 0);
        if (_root(publicKey, digest, signature, leaf, height) != bytes32(publicKey[32:64])) return (false, 0);
        return (true, leaf);
    }

    /// @dev The Merkle root the signature implies. Lengths are already checked.
    function _root(bytes calldata publicKey, bytes32 digest, bytes calldata signature, uint256 leaf, uint256 height)
        internal
        pure
        returns (bytes32)
    {
        bytes32 seed = bytes32(publicKey[0:32]);
        bytes32 md = keccak256(abi.encode(bytes32(signature[32:64]), seed, bytes32(publicKey[32:64]), leaf, digest));
        uint256 chainOffset;
        uint256 pathOffset;
        assembly ("memory-safe") {
            chainOffset := add(signature.offset, 64)
            pathOffset := add(signature.offset, add(HEAD, 32))
        }
        return _merkleRoot(seed, leaf, _wotsLeaf(seed, leaf, md, chainOffset), pathOffset, height);
    }

    /// @dev As HashSigExecutor._wotsLeaf, reading the 67 chain values from raw
    /// calldata at `chain`.
    function _wotsLeaf(bytes32 seed, uint256 leaf, bytes32 md, uint256 chain) internal pure returns (bytes32 pk) {
        assembly ("memory-safe") {
            let m := mload(0x40) // [seed][adrs][x] chain-step input
            let ends := add(m, 0x60) // [seed][adrs][end_0 .. end_66] leaf input
            mstore(m, seed)
            mstore(ends, seed)
            mstore(add(ends, 0x20), or(shl(248, 1), shl(64, leaf)))
            let csum := 0
            for { let i := 0 } lt(i, 67) { i := add(i, 1) } {
                let d
                switch lt(i, 64)
                case 1 {
                    d := and(shr(sub(252, shl(2, i)), md), 15)
                    csum := add(csum, sub(15, d))
                }
                default { d := and(shr(shl(2, sub(66, i)), csum), 15) }
                let x := calldataload(add(chain, shl(5, i)))
                let base := or(shl(64, leaf), shl(16, i))
                for {} lt(d, 15) { d := add(d, 1) } {
                    mstore(add(m, 0x20), or(base, d))
                    mstore(add(m, 0x40), x)
                    x := keccak256(m, 0x60)
                }
                mstore(add(ends, add(0x40, shl(5, i))), x)
            }
            pk := keccak256(ends, 0x8a0) // 0x40 + 67 * 0x20
        }
    }

    /// @dev As HashSigExecutor._merkleRoot, reading `length` siblings from raw
    /// calldata at `path`.
    function _merkleRoot(bytes32 seed, uint256 index, bytes32 node, uint256 path, uint256 length)
        internal
        pure
        returns (bytes32)
    {
        assembly ("memory-safe") {
            let m := mload(0x40) // [seed][adrs][left][right]
            mstore(m, seed)
            for { let i := 0 } lt(i, length) { i := add(i, 1) } {
                let sib := calldataload(add(path, shl(5, i)))
                let parent := shr(1, index)
                mstore(add(m, 0x20), or(or(shl(248, 2), shl(128, add(i, 1))), parent))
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
