// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {Test, console} from "forge-std/Test.sol";

/// Measures the primitives that dominate an on-chain STARK (FRI) verifier, to
/// estimate what verifying an unwrapped proof on Ethereum would cost. This is a
/// cost probe, not a verifier: it hashes and walks Merkle paths of realistic
/// shape and measures them, nothing more.
///
/// Fit from the measurements: one opened path costs about 452 gas per tree
/// level plus 105 per 32-byte leaf word, plus call overhead. Projected over a
/// FRI proof (three trace commitments of 13/20/4 words, binary folding,
/// multiproofs sharing the top log2(queries) levels, ~0.5M for out-of-domain
/// checks) at ~100-bit conjectured security:
///
///   trace 2^20, blowup  2, 100 queries:  ~9.0M exec, ~650 KB, ~20M total (over the 2^24 cap)
///   trace 2^20, blowup  4,  50 queries:  ~5.5M exec, ~380 KB, ~15-16M total (calldata floor)
///   trace 2^20, blowup  8,  34 queries:  ~4.2M exec, ~280 KB, ~11-12M total
///   trace 2^20, blowup 16,  25 queries:  ~3.7M exec, ~235 KB, ~9-10M total
///
/// Calldata dominates; the EIP-7623 floor (40 gas per byte) applies to proofs
/// this data-heavy. Blobs are no way around it: the EVM reads a blob only through
/// the KZG point-evaluation precompile, which is pairing-based, not post-quantum.
contract StarkCostProbe is Test {
    // A Merkle path check: hash an opened leaf of `width` 32-byte words, then
    // walk `depth` keccak siblings to the root.
    function _path(bytes32[] calldata leaf, bytes32[] calldata sibs, uint256 index) external pure returns (bytes32 h) {
        h = keccak256(abi.encodePacked(leaf));
        for (uint256 i; i != sibs.length; ++i) {
            h = (index >> i) & 1 == 0
                ? keccak256(abi.encodePacked(h, sibs[i]))
                : keccak256(abi.encodePacked(sibs[i], h));
        }
    }

    function _measure(uint256 width, uint256 depth) internal view returns (uint256 gasUsed) {
        bytes32[] memory leaf = new bytes32[](width);
        bytes32[] memory sibs = new bytes32[](depth);
        for (uint256 i; i != width; ++i) {
            leaf[i] = keccak256(abi.encode(i));
        }
        for (uint256 i; i != depth; ++i) {
            sibs[i] = keccak256(abi.encode(i, 1));
        }
        uint256 g = gasleft();
        this._path(leaf, sibs, 0x5A5A5);
        gasUsed = g - gasleft();
    }

    function test_merklePathCosts() public view {
        // Execution gas per opened Merkle path, by leaf width (32-byte words)
        // and tree depth. Calldata is accounted separately below.
        uint256[4] memory widths = [uint256(1), 8, 32, 128];
        uint256[3] memory depths = [uint256(16), uint256(20), uint256(24)];
        for (uint256 a; a < widths.length; ++a) {
            for (uint256 b; b < depths.length; ++b) {
                console.log("width %s depth %s gas %s", widths[a], depths[b], _measure(widths[a], depths[b]));
            }
        }
    }
}
