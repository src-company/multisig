// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {IMultisig} from "./interfaces/IMultisig.sol";

/// @dev The wallet's own timelock, read here rather than added to IMultisig:
/// editing that shared file would change the metadata, and so the published
/// init code, of modules already deployed from it.
interface IMultisigTimelock {
    function delay() external view returns (uint32);
    function queued(bytes32 txHash) external view returns (uint256);
}

/// @dev EXPERIMENTAL executor module authorising execution with hash-based
/// signatures instead of ECDSA. Security rests only on keccak256 — an
/// assumption the chain already makes — rather than on the elliptic-curve
/// discrete log, which a quantum computer (or an unexpected mathematical
/// advance) would break.
///
/// Scheme: XMSS-style. Each signer holds a Merkle tree of 2^height Winternitz
/// one-time keys (WOTS, w = 16, 67 chains of 32-byte keccak256 values). All
/// hashes are tweaked with the key's public seed and a domain-separating
/// address word, following the SPHINCS+ "simple" construction, so work spent
/// attacking one key, leaf or chain does not carry over to another.
///
///   chain step:  x' = keccak256(seed ‖ (leaf << 64 | chain << 16 | step) ‖ x)
///   leaf:        L  = keccak256(seed ‖ (1 << 248 | leaf << 64) ‖ end_0 ‖ … ‖ end_66)
///   tree node:   N  = keccak256(seed ‖ (2 << 248 | level << 128 | index) ‖ left ‖ right)
///   message:     md = keccak256(abi.encode(r, seed, root, leaf, digest))
///
/// md supplies 64 base-16 digits; a 3-digit checksum of (15 - digit) follows.
///
/// STATEFUL: a leaf must never sign two different messages. The module burns
/// every leaf it verifies, so a burned leaf can never be used again, but it
/// cannot see signatures that never reach the chain. Signers must persist their
/// next leaf index BEFORE releasing a signature, and must treat a leaf as spent
/// once any signature made with it has left the device, whatever the chain says.
///
/// The executor bypasses the wallet's timelock, so execution waits for the
/// LONGER of this module's delay and the wallet's own `delay()` — installing
/// the module never shortens the window the wallet's timelock promises.
/// Cancels are always immediate at threshold: `cancel` for this module's
/// queue, `cancelWallet` for the wallet's own (the module takes the executor
/// slot TimelockExecutor would otherwise hold, so it must provide that brake).
///
/// HYBRID MODE (`ecdsaThreshold != 0`): every action also needs that many ECDSA
/// signatures, from a signer set held HERE, over the same digest. An attacker
/// must then break both schemes — elliptic curves AND this hash-based code —
/// which guards the new code against implementation bugs while ECDSA is still
/// sound. The set lives in the module, not the wallet, so the wallet can be
/// locked down (owners = this module) and still demand both: requiring the
/// wallet's own owners would leave them able to act alone through the wallet.
///
/// Singleton — one deployment serves all multisigs, keyed by msg.sender.
///
/// WARNING: Do NOT deploy at a vanity `0x1111` address (pre/post guard).
contract HashSigExecutor {
    event Configured(address indexed multisig, uint256 keys, uint16 threshold, uint32 delay);
    event HybridConfigured(address indexed multisig, uint256 signers, uint16 ecdsaThreshold);
    event Executed(address indexed multisig, bytes32 indexed hash, uint32 nonce);
    event Queued(address indexed multisig, bytes32 indexed hash, uint256 eta);
    event Cancelled(address indexed multisig, bytes32 indexed hash);
    event WalletCancelled(address indexed multisig, bytes32 indexed txHash);

    error InvalidSig();
    error LeafUsed();
    error InvalidConfig();
    error NotReady(uint256 eta);
    error NotQueued();

    /// @dev One signer's long-term public key. `height` fixes the tree size
    /// (2^height one-time signatures) and the Merkle path length.
    struct Key {
        bytes32 seed;
        bytes32 root;
        uint8 height;
    }

    /// @dev One signer's signature. `key` indexes the wallet's key list; keys
    /// must appear in strictly ascending index order.
    struct Sig {
        uint256 key;
        uint256 leaf;
        bytes32 r;
        bytes32[67] chain;
        bytes32[] path;
    }

    struct Config {
        uint16 threshold;
        uint32 delay;
        uint32 nonce;
        uint16 ecdsaThreshold;
    }

    uint256 constant MAX_HEIGHT = 32;

    /// @dev Bounds the bundle: each signature is ~2.4 KB of calldata and ~115k
    /// gas, so 32 keep a full-threshold transaction under the 128 KB public
    /// mempools relay and far under the per-transaction gas cap. A threshold
    /// no transaction can carry would brick a locked-down wallet.
    uint256 constant MAX_KEYS = 32;

    bytes32 constant EXECUTE_TYPEHASH =
        keccak256("HashSigExecute(address multisig,address target,uint256 value,bytes data,uint32 nonce)");
    bytes32 constant CANCEL_TYPEHASH = keccak256("HashSigCancel(address multisig,bytes32 hash)");
    bytes32 constant CANCEL_WALLET_TYPEHASH = keccak256("HashSigCancelWallet(address multisig,bytes32 txHash)");

    mapping(address multisig => Config) public configs;
    mapping(address multisig => Key[]) internal _keys;
    mapping(address multisig => mapping(bytes32 hash => uint256 eta)) public queued;
    mapping(bytes32 root => mapping(uint256 word => uint256 bits)) internal _used;
    mapping(address multisig => address[]) internal _ecdsaSigners;
    mapping(address multisig => mapping(address signer => bool)) public isEcdsaSigner;

    constructor() payable {}

    // ───────── Configuration (called by the wallet) ─────────

    /// @dev Replaces the caller's key set and, for hybrid mode, its ECDSA
    /// signer set (`ecdsaThreshold` 0 with no signers = hash-only). Roots and
    /// signers must be strictly ascending. The nonce is kept, and entries
    /// already queued are NOT cancelled — cancel them explicitly when rotating
    /// away from a compromised key.
    function configure(
        Key[] calldata keys,
        uint16 threshold,
        uint32 delay,
        address[] calldata ecdsaSigners,
        uint16 ecdsaThreshold
    ) public {
        _setKeys(keys, threshold, delay);
        _setEcdsa(ecdsaSigners, ecdsaThreshold);
    }

    function _setKeys(Key[] calldata keys, uint16 threshold, uint32 delay) internal {
        uint256 len = keys.length;
        require(threshold != 0 && threshold <= len && len <= MAX_KEYS, InvalidConfig());
        delete _keys[msg.sender];
        Key[] storage dst = _keys[msg.sender];
        bytes32 prev;
        for (uint256 i; i != len; ++i) {
            Key calldata k = keys[i];
            require(k.root > prev && k.height <= MAX_HEIGHT, InvalidConfig());
            prev = k.root;
            dst.push(k);
        }
        Config storage c = configs[msg.sender];
        c.threshold = threshold;
        c.delay = delay;
        emit Configured(msg.sender, len, threshold, delay);
    }

    function _setEcdsa(address[] calldata signers, uint16 ecdsaThreshold) internal {
        uint256 len = signers.length;
        require(ecdsaThreshold <= len && len <= MAX_KEYS && (ecdsaThreshold != 0 || len == 0), InvalidConfig());
        address[] storage old = _ecdsaSigners[msg.sender];
        for (uint256 i; i != old.length; ++i) {
            delete isEcdsaSigner[msg.sender][old[i]];
        }
        delete _ecdsaSigners[msg.sender];
        address prev;
        for (uint256 i; i != len; ++i) {
            address a = signers[i];
            require(a > prev, InvalidConfig());
            prev = a;
            isEcdsaSigner[msg.sender][a] = true;
            _ecdsaSigners[msg.sender].push(a);
        }
        configs[msg.sender].ecdsaThreshold = ecdsaThreshold;
        emit HybridConfigured(msg.sender, len, ecdsaThreshold);
    }

    // ───────── Authorised actions ─────────

    /// @dev Verifies `threshold` hash-based signatures (and, in hybrid mode,
    /// `ecdsaThreshold` ECDSA signatures in `ecdsa`) over the module's own
    /// digest at the wallet's module nonce, then executes through the executor
    /// bypass — or queues for the effective delay when there is one.
    function execute(
        address multisig,
        address target,
        uint256 value,
        bytes calldata data,
        Sig[] calldata sigs,
        bytes calldata ecdsa
    ) public {
        uint32 n = _useNonce(multisig);
        bytes32 hash = getExecuteHash(multisig, target, value, data, n);
        _authorize(multisig, hash, sigs, ecdsa);
        _dispatch(multisig, target, value, data, hash, n);
    }

    function _useNonce(address multisig) internal returns (uint32 n) {
        Config storage c = configs[multisig];
        n = c.nonce;
        unchecked {
            c.nonce = n + 1;
        }
    }

    function _dispatch(address multisig, address target, uint256 value, bytes calldata data, bytes32 hash, uint32 n)
        internal
    {
        uint256 delay = effectiveDelay(multisig);
        if (delay == 0) {
            IMultisig(multisig).execute(target, value, data, "");
            emit Executed(multisig, hash, n);
        } else {
            uint256 eta = block.timestamp + delay;
            queued[multisig][hash] = eta;
            emit Queued(multisig, hash, eta);
        }
    }

    /// @dev Permissionless once the queued entry has matured.
    function executeQueued(address multisig, address target, uint256 value, bytes calldata data, uint32 nonce) public {
        bytes32 hash = getExecuteHash(multisig, target, value, data, nonce);
        uint256 eta = queued[multisig][hash];
        require(eta != 0 && block.timestamp >= eta, NotReady(eta));
        delete queued[multisig][hash];
        IMultisig(multisig).execute(target, value, data, "");
        emit Executed(multisig, hash, nonce);
    }

    /// @dev Cancels an entry in this module's queue. Immediate: at threshold
    /// hash-based signatures over a cancel digest, or when called by the
    /// wallet itself. Refuses an entry that is not queued, so a late cancel
    /// fails loudly instead of reading as a success.
    function cancel(address multisig, bytes32 hash, Sig[] calldata sigs, bytes calldata ecdsa) public {
        require(queued[multisig][hash] != 0, NotQueued());
        if (msg.sender != multisig) _authorize(multisig, getCancelHash(multisig, hash), sigs, ecdsa);
        delete queued[multisig][hash];
        emit Cancelled(multisig, hash);
    }

    /// @dev Cancels an entry in the WALLET's own timelock queue, immediately,
    /// at threshold hash-based signatures. Without it the only route to the
    /// wallet's `cancelQueued` would be `execute`, which waits at least the
    /// wallet's delay — so a transaction queued there by the ECDSA owners
    /// (before lockdown, or by whoever holds their keys) would always mature
    /// first. Calls nothing but `cancelQueued`.
    function cancelWallet(address multisig, bytes32 txHash, Sig[] calldata sigs, bytes calldata ecdsa) public {
        require(IMultisigTimelock(multisig).queued(txHash) != 0, NotQueued());
        _authorize(multisig, getCancelWalletHash(multisig, txHash), sigs, ecdsa);
        IMultisig(multisig).execute(multisig, 0, abi.encodeCall(IMultisig.cancelQueued, (txHash)), "");
        emit WalletCancelled(multisig, txHash);
    }

    // ───────── Views ─────────

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("HashSigExecutor"),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
    }

    function getExecuteHash(address multisig, address target, uint256 value, bytes calldata data, uint32 nonce)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                "\x19\x01",
                DOMAIN_SEPARATOR(),
                keccak256(abi.encode(EXECUTE_TYPEHASH, multisig, target, value, keccak256(data), nonce))
            )
        );
    }

    function getCancelHash(address multisig, bytes32 hash) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(CANCEL_TYPEHASH, multisig, hash)))
        );
    }

    /// @dev The delay `execute` applies: the longer of the module's and the wallet's.
    function effectiveDelay(address multisig) public view returns (uint256) {
        uint256 own = configs[multisig].delay;
        uint256 wallet = IMultisigTimelock(multisig).delay();
        return own > wallet ? own : wallet;
    }

    function getCancelWalletHash(address multisig, bytes32 txHash) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "\x19\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(CANCEL_WALLET_TYPEHASH, multisig, txHash))
            )
        );
    }

    function getKeys(address multisig) public view returns (Key[] memory) {
        return _keys[multisig];
    }

    function getEcdsaSigners(address multisig) public view returns (address[] memory) {
        return _ecdsaSigners[multisig];
    }

    /// @dev Whether a leaf has been burned on chain. A false answer does NOT
    /// make a leaf safe to sign with — see the contract note on state.
    function isLeafUsed(bytes32 root, uint256 leaf) public view returns (bool) {
        return _used[root][leaf >> 8] & (1 << (leaf & 0xFF)) != 0;
    }

    // ───────── Verification ─────────

    /// @dev Every action needs the hash-based threshold and, in hybrid mode,
    /// the ECDSA threshold too — cancels included, so an attacker who breaks
    /// only one scheme cannot block honest actions either.
    function _authorize(address multisig, bytes32 hash, Sig[] calldata sigs, bytes calldata ecdsa) internal {
        Config storage c = configs[multisig];
        _verify(multisig, hash, c.threshold, sigs);
        _verifyEcdsa(multisig, hash, c.ecdsaThreshold, ecdsa);
    }

    /// @dev `threshold` 65-byte signatures (r, s, v), strictly ascending by
    /// signer. v = 0 marks the transaction sender as a signer, with the
    /// address in the first word — so a smart account can take part by
    /// submitting. Hash-only wallets must pass empty `ecdsa`.
    function _verifyEcdsa(address multisig, bytes32 hash, uint256 threshold, bytes calldata ecdsa) internal view {
        require(ecdsa.length == threshold * 65, InvalidSig());
        address prev;
        for (uint256 i; i != threshold; ++i) {
            uint256 o = i * 65;
            uint8 v = uint8(ecdsa[o + 64]);
            address signer;
            if (v == 0) {
                signer = address(uint160(uint256(bytes32(ecdsa[o:o + 32]))));
                require(msg.sender == signer, InvalidSig());
            } else {
                signer = ecrecover(hash, v, bytes32(ecdsa[o:o + 32]), bytes32(ecdsa[o + 32:o + 64]));
            }
            require(signer > prev && isEcdsaSigner[multisig][signer], InvalidSig());
            prev = signer;
        }
    }

    function _verify(address multisig, bytes32 hash, uint256 threshold, Sig[] calldata sigs) internal {
        require(threshold != 0 && sigs.length == threshold, InvalidSig());
        Key[] storage keys = _keys[multisig];
        uint256 count = keys.length;
        uint256 next;
        for (uint256 i; i != threshold; ++i) {
            Sig calldata s = sigs[i];
            uint256 ki = s.key;
            require(ki >= next && ki < count, InvalidSig());
            next = ki + 1;
            _check(keys[ki], s, hash);
        }
    }

    /// @dev Burns the signature's leaf, then checks it against the key's root.
    /// A failed check reverts the burn with it.
    function _check(Key storage k, Sig calldata s, bytes32 hash) internal {
        bytes32 root = k.root;
        uint256 leaf = s.leaf;
        uint256 height = k.height;
        require(s.path.length == height && leaf >> height == 0, InvalidSig());
        _burn(root, leaf);
        bytes32 seed = k.seed;
        bytes32 md = keccak256(abi.encode(s.r, seed, root, leaf, hash));
        bytes32 node = _wotsLeaf(seed, leaf, md, s.chain);
        require(_merkleRoot(seed, leaf, node, s.path) == root, InvalidSig());
    }

    function _burn(bytes32 root, uint256 leaf) internal {
        uint256 bit = 1 << (leaf & 0xFF);
        uint256 bits = _used[root][leaf >> 8];
        require(bits & bit == 0, LeafUsed());
        _used[root][leaf >> 8] = bits | bit;
    }

    /// @dev Completes each WOTS chain from the signed position to the end
    /// (position 15) and compresses the 67 endpoints into the leaf.
    function _wotsLeaf(bytes32 seed, uint256 leaf, bytes32 md, bytes32[67] calldata chain)
        internal
        pure
        returns (bytes32 pk)
    {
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
