// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {IMultisig} from "./interfaces/IMultisig.sol";
import {IPQVerifier, STATELESS} from "./interfaces/IPQVerifier.sol";

/// @dev The wallet's own timelock, read here rather than added to IMultisig:
/// editing that shared file would change the metadata, and so the published
/// init code, of modules already deployed from it.
interface IMultisigTimelock {
    function delay() external view returns (uint32);
    function queued(bytes32 txHash) external view returns (uint256);
}

/// @dev EXPERIMENTAL executor module authorising wallet execution with
/// post-quantum signatures through pluggable verifier contracts. Each key
/// names an IPQVerifier and its public key bytes, so one wallet can mix
/// schemes — stateful hash-based (WotsXmssVerifier, TargetSumXmssVerifier),
/// stateless hash-based (SlhDsaSha2_128sVerifier, FIPS 205) — and new schemes
/// need no change here. The successor to HashSigExecutor, with the same
/// composition with the wallet:
///
/// - Execution waits for the LONGER of this module's delay and the wallet's
///   own `delay()`, so installing it never shortens the wallet's timelock.
/// - Cancels are immediate at threshold: `cancel` for this module's queue,
///   `cancelWallet` for the wallet's own (the module takes the executor slot
///   TimelockExecutor would otherwise hold, so it provides that brake).
/// - HYBRID MODE (`ecdsaThreshold != 0`): every action also needs that many
///   ECDSA signatures from a module-held signer set over the same digest, so
///   an attacker must break both elliptic curves and the post-quantum code.
///
/// STATEFUL keys: the verifier returns the one-time index a signature used and
/// this module burns it, per key, so it can never verify again. Signers must
/// still never release two signatures on one index (see dapp/hashsig.js).
/// STATELESS keys (verifier returns STATELESS) burn nothing.
///
/// A verifier has full authority over the keys that name it: the wallet
/// chooses verifiers in `configure`, which is itself threshold-authorised.
///
/// Bundle size: SLH-DSA-SHA2-128s signatures are 7,856 bytes, so keep the
/// threshold of such keys low enough for the whole transaction to stay under
/// the ~128 KB public mempools relay (about 14 of them, less with others).
///
/// Singleton — one deployment serves all multisigs, keyed by msg.sender.
///
/// WARNING: Do NOT deploy at a vanity `0x1111` address (pre/post guard).
contract PQExecutor {
    event Configured(address indexed multisig, uint256 keys, uint16 threshold, uint32 delay);
    event HybridConfigured(address indexed multisig, uint256 signers, uint16 ecdsaThreshold);
    event Executed(address indexed multisig, bytes32 indexed hash, uint32 nonce);
    event Queued(address indexed multisig, bytes32 indexed hash, uint256 eta);
    event Cancelled(address indexed multisig, bytes32 indexed hash);
    event WalletCancelled(address indexed multisig, bytes32 indexed txHash);

    error InvalidSig();
    error OneTimeUsed();
    error InvalidConfig();
    error NotReady(uint256 eta);
    error NotQueued();

    /// @dev One signer's key: the verifier for its scheme and its encoded
    /// public key. `id` = keccak256(abi.encode(verifier, publicKey)) keys the
    /// one-time bitmap and fixes the ordering.
    struct Key {
        address verifier;
        bytes32 id;
        bytes publicKey;
    }

    /// @dev A key as passed to `configure`.
    struct KeyInput {
        address verifier;
        bytes publicKey;
    }

    /// @dev One signer's signature: `key` indexes the wallet's key list
    /// (strictly ascending across a bundle); `signature` is in the format its
    /// verifier documents.
    struct Sig {
        uint256 key;
        bytes signature;
    }

    struct Config {
        uint16 threshold;
        uint32 delay;
        uint32 nonce;
        uint16 ecdsaThreshold;
    }

    /// @dev Bounds per-key storage; the largest built-in public key is 96 bytes.
    uint256 constant MAX_PUBLIC_KEY = 256;

    /// @dev Bounds the bundle. A threshold no transaction can carry would brick
    /// a locked-down wallet; see the note on bundle size above.
    uint256 constant MAX_KEYS = 32;

    bytes32 constant EXECUTE_TYPEHASH =
        keccak256("PQExecute(address multisig,address target,uint256 value,bytes data,uint32 nonce)");
    bytes32 constant CANCEL_TYPEHASH = keccak256("PQCancel(address multisig,bytes32 hash)");
    bytes32 constant CANCEL_WALLET_TYPEHASH = keccak256("PQCancelWallet(address multisig,bytes32 txHash)");

    mapping(address multisig => Config) public configs;
    mapping(address multisig => Key[]) internal _keys;
    mapping(address multisig => mapping(bytes32 hash => uint256 eta)) public queued;
    mapping(bytes32 keyId => mapping(uint256 word => uint256 bits)) internal _used;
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
        KeyInput[] calldata keys,
        uint16 threshold,
        uint32 delay,
        address[] calldata ecdsaSigners,
        uint16 ecdsaThreshold
    ) public {
        _setKeys(keys, threshold, delay);
        _setEcdsa(ecdsaSigners, ecdsaThreshold);
    }

    function _setKeys(KeyInput[] calldata keys, uint16 threshold, uint32 delay) internal {
        uint256 len = keys.length;
        require(threshold != 0 && threshold <= len && len <= MAX_KEYS, InvalidConfig());
        delete _keys[msg.sender];
        Key[] storage dst = _keys[msg.sender];
        bytes32 prev;
        for (uint256 i; i != len; ++i) {
            KeyInput calldata k = keys[i];
            require(k.verifier.code.length != 0 && k.publicKey.length <= MAX_PUBLIC_KEY, InvalidConfig());
            bytes32 id = keccak256(abi.encode(k.verifier, k.publicKey));
            require(id > prev, InvalidConfig());
            prev = id;
            dst.push(Key(k.verifier, id, k.publicKey));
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
                keccak256("PQExecutor"),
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

    /// @dev Whether a stateful key's one-time index has been burned on chain.
    /// A false answer does NOT make an index safe to sign with — signatures
    /// that never reached the chain are invisible here.
    function isUsed(bytes32 id, uint256 index) public view returns (bool) {
        return _used[id][index >> 8] & (1 << (index & 0xFF)) != 0;
    }

    /// @dev The id a key gets: keccak256(abi.encode(verifier, publicKey)).
    function keyId(address verifier, bytes calldata publicKey) public pure returns (bytes32) {
        return keccak256(abi.encode(verifier, publicKey));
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
            _check(keys[ki], s.signature, hash);
        }
    }

    /// @dev Asks the key's verifier (a STATICCALL: it cannot change state),
    /// then burns the one-time index for stateful schemes.
    function _check(Key storage k, bytes calldata signature, bytes32 hash) internal {
        (bool ok, uint256 oneTime) = IPQVerifier(k.verifier).verify(k.publicKey, hash, signature);
        require(ok, InvalidSig());
        if (oneTime != STATELESS) _burn(k.id, oneTime);
    }

    function _burn(bytes32 id, uint256 index) internal {
        uint256 bit = 1 << (index & 0xFF);
        uint256 bits = _used[id][index >> 8];
        require(bits & bit == 0, OneTimeUsed());
        _used[id][index >> 8] = bits | bit;
    }
}
