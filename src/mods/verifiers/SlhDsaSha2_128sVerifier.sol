// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {IPQVerifier, STATELESS} from "../interfaces/IPQVerifier.sol";

/// @dev EXPERIMENTAL on-chain verifier for SLH-DSA-SHA2-128s, the stateless
/// hash-based signature standardised in FIPS 205 (SPHINCS+). Security rests
/// only on SHA-256. Being stateless, a key can sign any number of messages and
/// nothing is burned: `verify` returns `oneTime = STATELESS`.
///
/// Parameters (FIPS 205 Table 2, SLH-DSA-SHA2-128s):
///   n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4 (w = 16), m = 30
///   len = 35 (32 message + 3 checksum chains)
///   public key  = PK.seed ‖ PK.root                       =   32 bytes
///   signature   = R ‖ SIG_FORS ‖ SIG_HT = 16 + 2912 + 4928 = 7856 bytes
///
/// Hash functions, SHA2 instantiation for security category 1 (FIPS 205
/// §11.2.1), with the 22-byte compressed address ADRSc:
///   F, H, T_l(PK.seed, ADRS, M) = Trunc_16(SHA-256(PK.seed ‖ 0^48 ‖ ADRSc ‖ M))
///   H_msg(R, PK.seed, PK.root, M) =
///       MGF1-SHA-256(R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖ PK.root ‖ M), 30)
/// PRF and PRF_msg are signing-only and do not appear here. Every hash is one
/// STATICCALL to the SHA-256 precompile (address 0x02).
///
/// Digest mapping (IPQVerifier): `verify(pk, digest, sig)` is FIPS 205
/// `slh_verify` (pure, empty context) over the 32-byte digest, i.e.
/// `slh_verify_internal` over M' = 0x00 ‖ 0x00 ‖ digest. Any FIPS 205 signer
/// signing the raw 32 bytes with an empty context (e.g. noble's
/// `slh_dsa_sha2_128s.sign(digest, sk)`) produces a signature this accepts.
/// HashSLH-DSA (pre-hash) signatures are not accepted.
///
/// Malformed input never reverts: a public key that is not 32 bytes, a
/// signature that is not 7856 bytes, or a context over 255 bytes returns false.
/// Only running out of gas (inside a precompile call) can revert.
contract SlhDsaSha2_128sVerifier is IPQVerifier {
    uint256 public constant PUBLIC_KEY_BYTES = 32;
    uint256 public constant SIGNATURE_BYTES = 7856;

    /// @dev Refuses to deploy where SHA-256 is not the real precompile: on a
    /// chain where a call to 0x02 succeeds but returns nothing, every hash
    /// would be a no-op and any signature would verify. The assembly checks
    /// each call's return length too; this known answer also covers the
    /// builtin `sha256` used for the message hash.
    constructor() {
        require(sha256("abc") == 0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad);
    }

    /// @inheritdoc IPQVerifier
    function validKey(bytes calldata publicKey) external pure returns (bool) {
        return publicKey.length == PUBLIC_KEY_BYTES;
    }

    /// @inheritdoc IPQVerifier
    function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature)
        external
        view
        returns (bool ok, uint256 oneTime)
    {
        if (publicKey.length != PUBLIC_KEY_BYTES || signature.length != SIGNATURE_BYTES) return (false, 0);
        // M' = toByte(0, 1) ‖ toByte(|ctx| = 0, 1) ‖ digest
        bytes32 inner = sha256(abi.encodePacked(signature[:16], publicKey, uint16(0), digest));
        if (_verify(publicKey, signature, inner)) return (true, STATELESS);
    }

    /// @dev FIPS 205 `slh_verify`: pure SLH-DSA with a context string.
    function slhVerify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata sig)
        external
        view
        returns (bool)
    {
        if (pk.length != PUBLIC_KEY_BYTES || sig.length != SIGNATURE_BYTES || context.length > 255) {
            return false;
        }
        // M' = toByte(0, 1) ‖ toByte(|ctx|, 1) ‖ ctx ‖ M
        return _verifyMessage(pk, sig, abi.encodePacked(uint8(0), uint8(context.length), context, message));
    }

    /// @dev FIPS 205 `slh_verify_internal`, for known-answer tests: `message`
    /// is M itself, with no domain-separation prefix.
    function verifyInternal(bytes calldata pk, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool)
    {
        if (pk.length != PUBLIC_KEY_BYTES || sig.length != SIGNATURE_BYTES) return false;
        return _verifyMessage(pk, sig, message);
    }

    /// @dev slh_verify_internal over M, once lengths are checked.
    function _verifyMessage(bytes calldata pk, bytes calldata sig, bytes memory m) private view returns (bool) {
        return _verify(pk, sig, sha256(abi.encodePacked(sig[:16], pk, m)));
    }

    /// @dev `slh_verify_internal` from the point where the inner H_msg hash
    /// SHA-256(R ‖ PK.seed ‖ PK.root ‖ M) is known. Lengths are checked by the
    /// caller: pk is 32 bytes and sig is 7856.
    ///
    /// Memory (scratch past the free pointer, never allocated):
    ///   a: PK.seed ‖ 0^48 ‖ ADRSc ‖ M1 ‖ M2    F and H input; the running node
    ///      lives at a+86, and every hash writes its output straight back there,
    ///      so a chain step or tree step rewrites only ADRSc and the sibling.
    ///   t: PK.seed ‖ 0^48 ‖ ADRSc ‖ n_0 … n_34 T_l input (FORS roots, WOTS ends).
    /// ADRSc is written as a 32-byte word ending at +86, its top 10 bytes zero,
    /// so it lands on the zero padding and never on the message after it.
    ///
    /// An address is held as a word with ADRSc in its top 22 bytes:
    ///   layer << 248 | tree << 184 | type << 176 | keypair << 144
    ///   | chain/height << 112 | hash/index << 80
    function _verify(bytes calldata pk, bytes calldata sig, bytes32 inner) private view returns (bool) {
        uint256 pkOff;
        uint256 sigOff;
        assembly ("memory-safe") {
            pkOff := pk.offset
            sigOff := sig.offset
        }
        return _core(pkOff, sigOff, inner);
    }

    /// @dev The body of `_verify`, on bare calldata offsets (the stack is tight).
    function _core(uint256 pkOff, uint256 sigOff, bytes32 inner) private view returns (bool ok) {
        assembly ("memory-safe") {
            // Tweakable hash: SHA-256 of buf[0:len] with ADRSc set, into out.
            function th(buf, adrs, len, out) {
                mstore(add(buf, 54), shr(80, adrs))
                // Two statements, not one `and(...)`: Yul evaluates arguments
                // right to left, so returndatasize() would be read first.
                if iszero(staticcall(gas(), 2, buf, len, out, 0x20)) { revert(0, 0) }
                if iszero(eq(returndatasize(), 0x20)) { revert(0, 0) }
            }
            // One Merkle step: the node at buf+86 is joined with the sibling
            // at `sib` in the order `index` dictates (FIPS 205 Alg. 11 / 17).
            function climb(buf, index, sib) {
                switch and(index, 1)
                case 0 { calldatacopy(add(buf, 102), sib, 16) }
                default {
                    mstore(add(buf, 102), mload(add(buf, 86)))
                    calldatacopy(add(buf, 86), sib, 16)
                }
            }

            let a := mload(0x40) // t = a + 0xa0, the running node is at a + 86
            let idxTree
            let idxLeaf
            {
                // H_msg: MGF1-SHA-256(R ‖ PK.seed ‖ inner, 30), one block (counter 0).
                let p := add(a, 0x360)
                calldatacopy(p, sigOff, 16)
                calldatacopy(add(p, 16), pkOff, 16)
                mstore(add(p, 32), inner)
                mstore(add(p, 64), 0)
                if iszero(staticcall(gas(), 2, p, 68, p, 0x20)) { revert(0, 0) }
                if iszero(eq(returndatasize(), 0x20)) { revert(0, 0) }
                let dg := mload(p)
                // digest = md (21 bytes) ‖ idx_tree (7 bytes) ‖ idx_leaf (2 bytes)
                idxTree := and(shr(32, dg), 0x3fffffffffffff) // mod 2^54
                idxLeaf := and(shr(16, dg), 0x1ff) // mod 2^9

                let seed := and(calldataload(pkOff), not(sub(shl(128, 1), 1)))
                mstore(a, seed)
                mstore(add(a, 0x20), 0)
                mstore(add(a, 0xa0), seed)
                mstore(add(a, 0xc0), 0)

                // ── FORS (Alg. 17 fors_pkFromSig) ─ layer 0, tree idx_tree,
                // type FORS_TREE (3), keypair idx_leaf.
                let fAdrs := or(shl(184, idxTree), or(shl(176, 3), shl(144, idxLeaf)))
                let s := add(sigOff, 16)
                for { let i := 0 } lt(i, 14) { i := add(i, 1) } {
                    // indices[i]: the i-th 12-bit chunk of md, most significant first
                    let ti := or(shl(12, i), and(shr(sub(244, mul(12, i)), dg), 0xfff))
                    mstore(add(a, 86), calldataload(s))
                    th(a, or(fAdrs, shl(80, ti)), 102, add(a, 86))
                    s := add(s, 16)
                    for { let j := 1 } lt(j, 13) { j := add(j, 1) } {
                        climb(a, ti, s)
                        ti := shr(1, ti)
                        th(a, or(fAdrs, or(shl(112, j), shl(80, ti))), 118, add(a, 86))
                        s := add(s, 16)
                    }
                    mstore(add(a, add(0xf6, shl(4, i))), mload(add(a, 86))) // t + 86 + 16 i
                }
                // T_k over the 14 roots, type FORS_ROOTS (4): PK_FORS.
                th(add(a, 0xa0), or(shl(184, idxTree), or(shl(176, 4), shl(144, idxLeaf))), 310, add(a, 86))
            }

            // ── Hypertree (Alg. 13 ht_verify), d = 7 XMSS layers ──
            let sp := add(sigOff, 2928) // 16 + 2912
            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                if layer {
                    idxLeaf := and(idxTree, 0x1ff)
                    idxTree := shr(9, idxTree)
                }
                let lay := or(shl(248, layer), shl(184, idxTree))
                {
                    // WOTS+ (Alg. 8 wots_pkFromSig) over the 16-byte node.
                    let m := mload(add(a, 86))
                    let csum := 0
                    for { let i := 0 } lt(i, 32) { i := add(i, 1) } {
                        csum := add(csum, sub(15, and(shr(sub(252, shl(2, i)), m), 0xf)))
                    }
                    let wAdrs := or(lay, shl(144, idxLeaf)) // type WOTS_HASH (0)
                    for { let i := 0 } lt(i, 35) { i := add(i, 1) } {
                        let d
                        switch lt(i, 32)
                        case 1 { d := and(shr(sub(252, shl(2, i)), m), 0xf) }
                        // toByte(csum << 4, 2) read as 3 base-16 digits
                        default { d := and(shr(shl(2, sub(34, i)), csum), 0xf) }
                        mstore(add(a, 86), calldataload(add(sp, shl(4, i))))
                        let cAdrs := or(wAdrs, shl(112, i))
                        for {} lt(d, 15) { d := add(d, 1) } { th(a, or(cAdrs, shl(80, d)), 102, add(a, 86)) }
                        mstore(add(a, add(0xf6, shl(4, i))), mload(add(a, 86)))
                    }
                }
                // T_len over the 35 chain ends, type WOTS_PK (1).
                th(add(a, 0xa0), or(lay, or(shl(176, 1), shl(144, idxLeaf))), 646, add(a, 86)) // 86 + 35 * 16

                // XMSS auth path (Alg. 11 xmss_pkFromSig), type TREE (2).
                {
                    let ap := add(sp, 560) // 35 * 16
                    let ti := idxLeaf
                    let tAdrs := or(lay, shl(176, 2))
                    for { let k := 1 } lt(k, 10) { k := add(k, 1) } {
                        climb(a, ti, ap)
                        ti := shr(1, ti)
                        th(a, or(tAdrs, or(shl(112, k), shl(80, ti))), 118, add(a, 86))
                        ap := add(ap, 16)
                    }
                }
                sp := add(sp, 704) // (35 + 9) * 16
            }
            ok := eq(shr(128, mload(add(a, 86))), shr(128, calldataload(add(pkOff, 16))))
        }
    }
}
