// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

/// @dev A trip-wire for the elliptic-curve assumptions Ethereum leans on.
///
/// Two challenge points, one on each curve that matters most here:
///   - secp256k1: every Ethereum account key and every ECDSA signature;
///   - BN254 (alt_bn128): the pairing curve under Groth16 and KZG verifiers.
/// Each point is hashed onto its curve from a public seed (try-and-increment),
/// so no one, not even the deployer, can know its discrete log. Solving one is
/// evidence that the curve's discrete-log problem has been broken, by a
/// quantum computer or by new mathematics.
///
/// Whoever proves knowledge of a point's discrete log collects that curve's
/// bounty and trips its flag, permanently. Contracts that read `tripped()`
/// (or the per-curve flags) can switch themselves into a post-quantum-only or
/// exit-only mode with no admin key involved.
///
/// Claims are bound to a recipient, so copying a claim out of the mempool
/// pays the original recipient, not the copier:
///   - secp256k1: an ECDSA signature by the challenge key over the recipient,
///     checked with ecrecover;
///   - BN254: a Schnorr proof of knowledge over the recipient, checked with
///     the ecAdd/ecMul precompiles. The scalar itself is never revealed.
///
/// No owner, no upgrade, no pause. Anyone may add to either bounty.
contract QuantumCanary {
    event Funded(uint8 indexed curve, address indexed from, uint256 amount);
    event Tripped(uint8 indexed curve, address indexed recipient, uint256 bounty);

    error BadCurve();
    error AlreadyTripped();
    error InvalidProof();
    error PayoutFailed();

    uint8 public constant SECP256K1 = 0;
    uint8 public constant BN254 = 1;

    // secp256k1: y^2 = x^3 + 7 over P1.
    uint256 internal constant P1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    // BN254 G1: y^2 = x^3 + 3 over P2, group order R2, generator (1, 2).
    uint256 internal constant P2 = 0x30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47;
    uint256 internal constant R2 = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001;

    /// @dev The public seed both points are derived from.
    bytes32 public immutable seed;
    /// @dev secp256k1 challenge point and the Ethereum address it controls.
    uint256 public immutable secpX;
    uint256 public immutable secpY;
    address public immutable secpTarget;
    /// @dev BN254 G1 challenge point.
    uint256 public immutable bnX;
    uint256 public immutable bnY;

    /// @dev Unclaimed bounty per curve, and when (block number) each curve was tripped.
    mapping(uint8 => uint256) public bounty;
    mapping(uint8 => uint256) public trippedAt;

    /// @param seed_ Public seed. Production: a fixed, published string's hash.
    constructor(bytes32 seed_) {
        seed = seed_;
        (secpX, secpY, secpTarget, bnX, bnY) = _challenge(seed_);
    }

    /// @dev The challenge points, hashed onto each curve from the seed. Virtual
    /// only so a test can substitute points whose discrete logs it knows.
    function _challenge(bytes32 seed_)
        internal
        view
        virtual
        returns (uint256 sx, uint256 sy, address target, uint256 bx, uint256 by)
    {
        (sx, sy) = hashToCurve(seed_, "secp256k1", P1, 7);
        (bx, by) = hashToCurve(seed_, "bn254", P2, 3);
        target = address(uint160(uint256(keccak256(abi.encodePacked(sx, sy)))));
    }

    /// @dev True once either curve has been broken.
    function tripped() public view returns (bool) {
        return trippedAt[SECP256K1] != 0 || trippedAt[BN254] != 0;
    }

    function fund(uint8 curve) public payable {
        require(curve <= BN254, BadCurve());
        require(trippedAt[curve] == 0, AlreadyTripped());
        bounty[curve] += msg.value;
        emit Funded(curve, msg.sender, msg.value);
    }

    /// @dev The digest a secp256k1 claim signs: binds the recipient, this
    /// contract and the chain.
    function claimDigest(address recipient) public view returns (bytes32) {
        return keccak256(abi.encode("QuantumCanary.secp256k1", block.chainid, address(this), recipient));
    }

    /// @dev Claim the secp256k1 bounty with an ECDSA signature by the
    /// challenge key over `claimDigest(recipient)`.
    function claimSecp256k1(address recipient, uint8 v, bytes32 r, bytes32 s) public {
        address signer = ecrecover(claimDigest(recipient), v, r, s);
        require(signer != address(0) && signer == secpTarget, InvalidProof());
        _trip(SECP256K1, recipient);
    }

    /// @dev The Schnorr challenge for a BN254 claim with commitment (rx, ry).
    function bnChallenge(uint256 rx, uint256 ry, address recipient) public view returns (uint256) {
        return uint256(
            keccak256(abi.encode("QuantumCanary.bn254", block.chainid, address(this), recipient, rx, ry, bnX, bnY))
        ) % R2;
    }

    /// @dev Claim the BN254 bounty with a Schnorr proof of knowledge of the
    /// challenge point's discrete log k: commitment R = r*G and response
    /// z = r + e*k mod n, where e = bnChallenge(R, recipient). Checks
    /// z*G == R + e*P.
    function claimBn254(address recipient, uint256 rx, uint256 ry, uint256 z) public {
        require(z != 0 && z < R2, InvalidProof());
        uint256 e = bnChallenge(rx, ry, recipient);
        (uint256 lx, uint256 ly) = _ecMul(1, 2, z);
        (uint256 ex, uint256 ey) = _ecMul(bnX, bnY, e);
        (uint256 qx, uint256 qy) = _ecAdd(rx, ry, ex, ey);
        require(lx == qx && ly == qy, InvalidProof());
        _trip(BN254, recipient);
    }

    function _trip(uint8 curve, address recipient) internal {
        require(trippedAt[curve] == 0, AlreadyTripped());
        trippedAt[curve] = block.number;
        uint256 amount = bounty[curve];
        bounty[curve] = 0;
        emit Tripped(curve, recipient, amount);
        if (amount != 0) {
            (bool ok,) = recipient.call{value: amount}("");
            require(ok, PayoutFailed());
        }
    }

    /// @dev Try-and-increment hash to a curve y^2 = x^3 + b over prime p with
    /// p = 3 mod 4 (true of both curves here), choosing the even y. Both
    /// curves have cofactor 1, so every point found is in the group.
    function hashToCurve(bytes32 seed_, string memory tag, uint256 p, uint256 b)
        public
        view
        returns (uint256 x, uint256 y)
    {
        for (uint256 i;; ++i) {
            x = uint256(keccak256(abi.encode("QuantumCanary.point", tag, seed_, i))) % p;
            uint256 rhs = addmod(mulmod(mulmod(x, x, p), x, p), b, p);
            y = _modexp(rhs, (p + 1) / 4, p);
            if (mulmod(y, y, p) == rhs) {
                if (y & 1 == 1) y = p - y;
                return (x, y);
            }
        }
    }

    function _modexp(uint256 base, uint256 e, uint256 m) internal view returns (uint256 r) {
        (bool ok, bytes memory out) =
            address(0x05).staticcall(abi.encodePacked(uint256(32), uint256(32), uint256(32), base, e, m));
        require(ok, InvalidProof());
        r = abi.decode(out, (uint256));
    }

    function _ecAdd(uint256 ax, uint256 ay, uint256 bx, uint256 by) internal view returns (uint256, uint256) {
        (bool ok, bytes memory out) = address(0x06).staticcall(abi.encode(ax, ay, bx, by));
        require(ok && out.length == 64, InvalidProof());
        return abi.decode(out, (uint256, uint256));
    }

    function _ecMul(uint256 ax, uint256 ay, uint256 k) internal view returns (uint256, uint256) {
        (bool ok, bytes memory out) = address(0x07).staticcall(abi.encode(ax, ay, k));
        require(ok && out.length == 64, InvalidProof());
        return abi.decode(out, (uint256, uint256));
    }
}
