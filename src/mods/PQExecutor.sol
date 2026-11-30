// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {IMultisig} from "./interfaces/IMultisig.sol";
import {IPQVerifier, STATELESS} from "./interfaces/IPQVerifier.sol";

/// @dev The wallet functions this module reads, declared here rather than
/// added to IMultisig: editing that shared file would change the metadata, and
/// so the published init code, of modules already deployed from it.
interface IMultisigOwners {
    function addOwner(address owner) external payable;
    function removeOwner(address prevOwner, address owner) external payable;
    function setThreshold(uint256 threshold) external payable;
    function batch(address[] calldata targets, uint256[] calldata values, bytes[] calldata datas) external payable;
}

interface IMultisigView {
    function delay() external view returns (uint32);
    function threshold() external view returns (uint16);
    function queued(bytes32 txHash) external view returns (uint256);
    function getOwners() external view returns (address[] memory);
}

/// @dev EXPERIMENTAL executor module authorising wallet execution with
/// post-quantum signatures through pluggable verifier contracts. Each key
/// names an IPQVerifier and its public key bytes, so one wallet can mix
/// schemes — stateless SLH-DSA (FIPS 205), stateful WOTS/XMSS and target-sum
/// XMSS — and new schemes need no change here. Successor to HashSigExecutor,
/// with the findings of its external review addressed (audit/).
///
/// TIMELOCK. The executor bypasses the wallet's timelock, so this module
/// applies it instead: `execute` queues for the wallet's own `delay()`, read
/// at queue time, and a matured entry may be released for GRACE afterwards,
/// then expires. There is no separate module delay to fall out of step with
/// the wallet's (a longer one would let ECDSA owners outrun the signers).
///
/// AUTHORITY. Until the wallet is locked down, its ECDSA owners keep their
/// full authority — after the wallet delay they can reconfigure or remove this
/// module. The post-quantum guarantee is complete only once the module is the
/// wallet's sole owner. `lockWallet` does that IMMEDIATELY at threshold, and
/// the batch cancels clear what the owners queued before it.
///
/// BRAKES, immediate at threshold: `cancel` (this module's queue) and
/// `cancelWallet` (the wallet's own queue), each over a LIST of entries in one
/// bundle; entries already gone are skipped, so one late entry cannot sink the
/// rest, and the bundle always verifies and burns.
///
/// FRESHNESS. Every digest carries the wallet's `epoch`, which `configure`
/// bumps: rotating keys or thresholds kills all outstanding signatures and
/// queued entries signed under the old set. Execute bundles also carry a
/// signed `deadline`.
///
/// HYBRID MODE (`ecdsaThreshold != 0`): every action also needs that many
/// ECDSA signatures from a module-held signer set over the same digest, so an
/// attacker must break both elliptic curves and the post-quantum code.
///
/// STATEFUL keys: the verifier returns the one-time index a signature used and
/// this module burns it, per key, per chain. Signers must still never release
/// two signatures on one index, and must keep ONE counter per key across all
/// chains (see dapp/hashsig.js). STATELESS keys burn nothing.
///
/// A verifier has full authority over the keys that name it: the wallet
/// chooses verifiers in `configure`, which is itself threshold-authorised.
///
/// Bundle size: signatures are verifier-specific — WOTS/XMSS 2,272 + 32·height
/// bytes, SLH-DSA-SHA2-128s 7,856 — and the whole transaction must stay under
/// the ~128 KB public mempools relay, so size thresholds to the schemes used.
///
/// Singleton — one deployment serves all multisigs, keyed by msg.sender.
/// The constructor refuses a `0x1111`-marked (guard) address.
contract PQExecutor {
    event Configured(address indexed multisig, uint256 keys, uint16 threshold, uint32 epoch);
    event HybridConfigured(address indexed multisig, uint256 signers, uint16 ecdsaThreshold);
    event Executed(address indexed multisig, bytes32 indexed hash, uint32 nonce);
    event Queued(address indexed multisig, bytes32 indexed hash, uint256 eta);
    event Cancelled(address indexed multisig, bytes32 indexed hash);
    event WalletCancelled(address indexed multisig, bytes32 indexed txHash);
    event WalletLocked(address indexed multisig, uint256 ownersRemoved);
    event EcdsaApproved(address indexed multisig, address indexed signer, bytes32 indexed hash, bool ok);

    error InvalidSig();
    error OneTimeUsed();
    error InvalidConfig();
    error NotQueued();
    error NotReady(uint256 eta);
    error Expired(uint256 at);
    error StaleEpoch();
    error AlreadyLocked();
    error Delegated();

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
        uint32 nonce;
        uint32 epoch;
        uint16 ecdsaThreshold;
    }

    /// @dev How long a matured queue entry stays releasable.
    uint256 public constant GRACE = 14 days;

    /// @dev Bounds per-key storage; the largest built-in public key is 96 bytes.
    uint256 constant MAX_PUBLIC_KEY = 256;

    /// @dev At most this many keys (and ECDSA signers) per wallet.
    uint256 constant MAX_KEYS = 32;

    /// @dev At most this many post-quantum signatures per bundle. A threshold
    /// no transaction can carry would brick a locked-down wallet: an
    /// SLH-DSA-SHA2-128s signature costs ~1.1M gas with its calldata, and the
    /// per-transaction gas cap is 2^24 (EIP-7825), so 12 leaves headroom for
    /// the rest of the call — and keeps the bundle under the ~128 KB relay limit.
    uint256 constant MAX_THRESHOLD = 12;

    /// @dev The wallet's owner-list sentinel (src/Multisig.sol).
    address constant SENTINEL = address(1);

    bytes32 constant EXECUTE_TYPEHASH = keccak256(
        "PQExecute(address multisig,address target,uint256 value,bytes data,uint32 nonce,uint32 epoch,uint48 deadline)"
    );
    bytes32 constant CANCEL_TYPEHASH = keccak256("PQCancel(address multisig,bytes32[] hashes,uint32 epoch)");
    bytes32 constant CANCEL_WALLET_TYPEHASH =
        keccak256("PQCancelWallet(address multisig,bytes32[] txHashes,uint32 epoch)");
    bytes32 constant LOCK_TYPEHASH = keccak256("PQLockWallet(address multisig,uint32 nonce,uint32 epoch)");

    mapping(address multisig => Config) public configs;
    mapping(address multisig => Key[]) internal _keys;
    mapping(address multisig => mapping(bytes32 hash => uint256 eta)) public queued;
    mapping(bytes32 keyId => mapping(uint256 word => uint256 bits)) internal _used;
    mapping(address multisig => address[]) internal _ecdsaSigners;
    mapping(address multisig => mapping(address signer => bool)) public isEcdsaSigner;
    mapping(address multisig => mapping(address signer => mapping(bytes32 hash => bool))) public ecdsaApproved;

    constructor() payable {
        uint160 a = uint160(address(this));
        require(a >> 144 != 0x1111 && a & 0xFFFF != 0x1111, InvalidConfig());
    }

    // ───────── Configuration (called by the wallet) ─────────

    /// @dev Replaces the caller's key set and, for hybrid mode, its ECDSA
    /// signer set (`ecdsaThreshold` 0 with no signers = hash-only). Key ids
    /// and signers must be strictly ascending. Bumps the epoch, which
    /// invalidates every outstanding signature and queued entry made under the
    /// previous configuration; the nonce is kept.
    function configure(
        KeyInput[] calldata keys,
        uint16 threshold,
        address[] calldata ecdsaSigners,
        uint16 ecdsaThreshold
    ) public {
        _setKeys(keys, threshold);
        _setEcdsa(ecdsaSigners, ecdsaThreshold);
    }

    function _setKeys(KeyInput[] calldata keys, uint16 threshold) internal {
        uint256 len = keys.length;
        require(threshold != 0 && threshold <= len && len <= MAX_KEYS && threshold <= MAX_THRESHOLD, InvalidConfig());
        delete _keys[msg.sender];
        Key[] storage dst = _keys[msg.sender];
        bytes32 prev;
        // One public key may appear once, whatever verifier it names: the same
        // key behind two copies of a verifier would otherwise let one
        // signature fill two slots (and burn two separate bitmaps).
        bytes32[] memory pkHashes = new bytes32[](len);
        for (uint256 i; i != len; ++i) {
            KeyInput calldata k = keys[i];
            require(k.verifier.code.length != 0 && k.publicKey.length <= MAX_PUBLIC_KEY, InvalidConfig());
            bytes32 id = keccak256(abi.encode(k.verifier, k.publicKey));
            require(id > prev, InvalidConfig());
            prev = id;
            bytes32 ph = keccak256(k.publicKey);
            for (uint256 j; j != i; ++j) {
                require(pkHashes[j] != ph, InvalidConfig());
            }
            pkHashes[i] = ph;
            dst.push(Key(k.verifier, id, k.publicKey));
        }
        Config storage c = configs[msg.sender];
        c.threshold = threshold;
        uint32 epoch;
        unchecked {
            epoch = c.epoch + 1;
        }
        c.epoch = epoch;
        emit Configured(msg.sender, len, threshold, epoch);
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

    /// @dev Verifies `threshold` post-quantum signatures (and, in hybrid mode,
    /// `ecdsaThreshold` ECDSA signatures in `ecdsa`) over the execute digest at
    /// the wallet's module nonce and epoch, then executes through the executor
    /// bypass — or, when the wallet has a delay, queues for it.
    function execute(
        address multisig,
        address target,
        uint256 value,
        bytes calldata data,
        uint48 deadline,
        Sig[] calldata sigs,
        bytes calldata ecdsa
    ) public {
        require(block.timestamp <= deadline, Expired(deadline));
        bytes32 hash = _useExecuteHash(multisig, target, value, keccak256(data), deadline);
        _authorize(multisig, hash, sigs, ecdsa);
        _dispatch(multisig, target, value, data, hash);
    }

    /// @dev Consumes the nonce and returns the digest it signs.
    function _useExecuteHash(address multisig, address target, uint256 value, bytes32 dataHash, uint48 deadline)
        internal
        returns (bytes32)
    {
        Config storage c = configs[multisig];
        uint32 n = c.nonce;
        unchecked {
            c.nonce = n + 1;
        }
        return _executeHash(multisig, target, value, dataHash, n, c.epoch, deadline);
    }

    function _useNonce(address multisig) internal returns (uint32 n) {
        Config storage c = configs[multisig];
        n = c.nonce;
        unchecked {
            c.nonce = n + 1;
        }
    }

    function _dispatch(address multisig, address target, uint256 value, bytes calldata data, bytes32 hash) internal {
        uint256 delay = effectiveDelay(multisig);
        if (delay == 0) {
            uint32 n;
            unchecked {
                n = configs[multisig].nonce - 1; // read before the call: it may nest another execute
            }
            IMultisig(multisig).execute(target, value, data, "");
            emit Executed(multisig, hash, n);
        } else {
            uint256 eta = block.timestamp + delay;
            queued[multisig][hash] = eta;
            emit Queued(multisig, hash, eta);
        }
    }

    /// @dev Releases a matured entry: permissionless, from its eta until GRACE
    /// after it, and only while the wallet is still on the epoch it was signed
    /// under. Entries release in any order — put dependent steps in one
    /// entry through the wallet's `batch`.
    function executeQueued(
        address multisig,
        address target,
        uint256 value,
        bytes calldata data,
        uint32 nonce,
        uint32 epoch,
        uint48 deadline
    ) public {
        bytes32 hash = getExecuteHash(multisig, target, value, data, nonce, epoch, deadline);
        uint256 eta = queued[multisig][hash];
        require(eta != 0, NotQueued());
        require(epoch == configs[multisig].epoch, StaleEpoch());
        require(block.timestamp >= eta, NotReady(eta));
        require(block.timestamp <= eta + GRACE, Expired(eta + GRACE));
        delete queued[multisig][hash];
        IMultisig(multisig).execute(target, value, data, "");
        emit Executed(multisig, hash, nonce);
    }

    /// @dev Cancels entries in this module's queue, immediately, at threshold.
    /// Always verifies (and burns); entries already released or cancelled are
    /// skipped. Returns how many were cancelled.
    function cancel(address multisig, bytes32[] calldata hashes, Sig[] calldata sigs, bytes calldata ecdsa)
        public
        returns (uint256 cancelled)
    {
        require(hashes.length != 0, NotQueued());
        _authorize(multisig, getCancelHash(multisig, hashes, configs[multisig].epoch), sigs, ecdsa);
        for (uint256 i; i != hashes.length; ++i) {
            bytes32 h = hashes[i];
            if (queued[multisig][h] != 0) {
                delete queued[multisig][h];
                emit Cancelled(multisig, h);
                ++cancelled;
            }
        }
    }

    /// @dev Cancels entries in the WALLET's own timelock queue, immediately,
    /// at threshold — the brake against transactions the ECDSA owners queued
    /// there (before lockdown, or by whoever holds their keys), which would
    /// otherwise mature before anything routed through `execute`. Many entries
    /// per bundle; ones already gone are skipped. Calls nothing on the wallet
    /// but `cancelQueued` (through one `batch`, which bumps its nonce once).
    function cancelWallet(address multisig, bytes32[] calldata txHashes, Sig[] calldata sigs, bytes calldata ecdsa)
        public
        returns (uint256 cancelled)
    {
        require(txHashes.length != 0, NotQueued());
        _authorize(multisig, getCancelWalletHash(multisig, txHashes, configs[multisig].epoch), sigs, ecdsa);
        uint256 len = txHashes.length;
        bytes[] memory datas = new bytes[](len);
        for (uint256 i; i != len; ++i) {
            bytes32 h = txHashes[i];
            if (IMultisigView(multisig).queued(h) != 0 && !_seen(txHashes, i)) {
                datas[cancelled++] = abi.encodeCall(IMultisig.cancelQueued, (h));
                emit WalletCancelled(multisig, h);
            }
        }
        if (cancelled != 0) _walletBatch(multisig, datas, cancelled);
    }

    /// @dev Locks the wallet down IMMEDIATELY at threshold: this module becomes
    /// its sole owner (threshold 1) and every other owner is removed, so the
    /// wallet's ECDSA path cannot act again. It moves no funds, and anything
    /// that does still waits out the wallet's timelock. Consumes the nonce.
    /// Already-queued wallet entries are not touched — clear them with
    /// `cancelWallet`.
    function lockWallet(address multisig, Sig[] calldata sigs, bytes calldata ecdsa) public {
        uint32 n = _useNonce(multisig);
        _authorize(multisig, getLockHash(multisig, n, configs[multisig].epoch), sigs, ecdsa);
        _lock(multisig);
    }

    /// @dev The same lockdown, called by the wallet on itself — e.g. as the
    /// last step of a batch that installs this module, so the owners removed
    /// are read from live state rather than trusted from the proposal. The
    /// module must already be the wallet's executor.
    function lockSelf() public {
        _lock(msg.sender);
    }

    /// @dev Makes this module the sole owner at threshold 1, removing every
    /// other owner, whether or not it is already one of them. Refuses an
    /// EIP-7702 account (its EOA key would keep control) and a wallet already
    /// in that state.
    function _lock(address multisig) internal {
        require(!_isDelegated(multisig), Delegated());
        address[] memory owners = IMultisigView(multisig).getOwners();
        uint256 len = owners.length;
        bool isOwner = IMultisig(multisig).isOwner(address(this));
        require(!(isOwner && len == 1 && IMultisigView(multisig).threshold() == 1), AlreadyLocked());
        bytes[] memory datas = new bytes[](len + 2);
        uint256 k;
        address prev = SENTINEL;
        if (!isOwner) {
            // addOwner puts this module at the head of the list.
            datas[k++] = abi.encodeCall(IMultisigOwners.addOwner, (address(this)));
            prev = address(this);
        }
        datas[k++] = abi.encodeCall(IMultisigOwners.setThreshold, (1));
        // Remove every other owner in list order; each one's predecessor is
        // the last node kept before it (the sentinel or this module).
        uint256 removed;
        for (uint256 i; i != len; ++i) {
            address o = owners[i];
            if (o == address(this)) {
                prev = o;
            } else {
                datas[k++] = abi.encodeCall(IMultisigOwners.removeOwner, (prev, o));
                ++removed;
            }
        }
        _walletBatch(multisig, datas, k);
        emit WalletLocked(multisig, removed);
    }

    /// @dev EIP-7702 delegated EOAs carry 0xef0100 ‖ delegate as their code.
    function _isDelegated(address a) internal view returns (bool) {
        bytes memory code = a.code;
        return code.length == 23 && code[0] == 0xef && code[1] == 0x01 && code[2] == 0x00;
    }

    /// @dev Whether txHashes[i] already appeared earlier in the list.
    function _seen(bytes32[] calldata txHashes, uint256 i) internal pure returns (bool) {
        for (uint256 j; j != i; ++j) {
            if (txHashes[j] == txHashes[i]) return true;
        }
        return false;
    }

    /// @dev Hybrid mode, for ECDSA signers that cannot sign — smart accounts:
    /// approve a digest on chain, then occupy a v = 0 slot in any bundle
    /// carrying it. Approvals are per wallet and per digest; digests already
    /// bind the nonce, epoch and action, so an approval never outlives them.
    function approveEcdsa(address multisig, bytes32 hash, bool ok) public {
        ecdsaApproved[multisig][msg.sender][hash] = ok;
        emit EcdsaApproved(multisig, msg.sender, hash, ok);
    }

    /// @dev Runs the first `count` calls of `datas` on the wallet itself, in
    /// one `batch`, through the executor bypass.
    function _walletBatch(address multisig, bytes[] memory datas, uint256 count) internal {
        assembly ("memory-safe") {
            mstore(datas, count)
        }
        address[] memory targets = new address[](count);
        for (uint256 i; i != count; ++i) {
            targets[i] = multisig;
        }
        IMultisig(multisig)
            .execute(multisig, 0, abi.encodeCall(IMultisigOwners.batch, (targets, new uint256[](count), datas)), "");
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

    function _typed(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
    }

    function getExecuteHash(
        address multisig,
        address target,
        uint256 value,
        bytes calldata data,
        uint32 nonce,
        uint32 epoch,
        uint48 deadline
    ) public view returns (bytes32) {
        return _executeHash(multisig, target, value, keccak256(data), nonce, epoch, deadline);
    }

    function _executeHash(
        address multisig,
        address target,
        uint256 value,
        bytes32 dataHash,
        uint32 nonce,
        uint32 epoch,
        uint48 deadline
    ) internal view returns (bytes32) {
        return _typed(
            keccak256(abi.encode(EXECUTE_TYPEHASH, multisig, target, value, dataHash, nonce, epoch, deadline))
        );
    }

    function getCancelHash(address multisig, bytes32[] calldata hashes, uint32 epoch) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(CANCEL_TYPEHASH, multisig, keccak256(abi.encodePacked(hashes)), epoch)));
    }

    function getCancelWalletHash(address multisig, bytes32[] calldata txHashes, uint32 epoch)
        public
        view
        returns (bytes32)
    {
        return _typed(
            keccak256(abi.encode(CANCEL_WALLET_TYPEHASH, multisig, keccak256(abi.encodePacked(txHashes)), epoch))
        );
    }

    function getLockHash(address multisig, uint32 nonce, uint32 epoch) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(LOCK_TYPEHASH, multisig, nonce, epoch)));
    }

    /// @dev The delay `execute` applies: the wallet's own, read at queue time.
    function effectiveDelay(address multisig) public view returns (uint256) {
        return IMultisigView(multisig).delay();
    }

    function getKeys(address multisig) public view returns (Key[] memory) {
        return _keys[multisig];
    }

    function getEcdsaSigners(address multisig) public view returns (address[] memory) {
        return _ecdsaSigners[multisig];
    }

    /// @dev Whether a stateful key's one-time index has been burned on THIS
    /// chain. A false answer does NOT make an index safe to sign with —
    /// signatures that never reached the chain are invisible here.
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
    /// signer. v = 0 names a signer by address in the first word; it counts if
    /// that signer is the transaction sender or has approved this digest with
    /// `approveEcdsa` — so any number of smart accounts can take part.
    /// Hash-only wallets must pass empty `ecdsa`.
    function _verifyEcdsa(address multisig, bytes32 hash, uint256 threshold, bytes calldata ecdsa) internal view {
        require(ecdsa.length == threshold * 65, InvalidSig());
        address prev;
        for (uint256 i; i != threshold; ++i) {
            uint256 o = i * 65;
            uint8 v = uint8(ecdsa[o + 64]);
            address signer;
            if (v == 0) {
                signer = address(uint160(uint256(bytes32(ecdsa[o:o + 32]))));
                require(msg.sender == signer || ecdsaApproved[multisig][signer][hash], InvalidSig());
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
