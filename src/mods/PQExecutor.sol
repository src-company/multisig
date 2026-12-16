// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {IMultisig} from "./interfaces/IMultisig.sol";
import {IPQVerifier, STATELESS} from "./interfaces/IPQVerifier.sol";

interface IMultisigOwners {
    function addOwner(address owner) external payable;
    function removeOwner(address prevOwner, address owner) external payable;
    function setThreshold(uint256 threshold) external payable;
    function batch(address[] calldata targets, uint256[] calldata values, bytes[] calldata datas) external payable;
    function approve(bytes32 hash, bool ok) external payable;
}

interface IMultisigView {
    function delay() external view returns (uint32);
    function threshold() external view returns (uint16);
    function queued(bytes32 txHash) external view returns (uint256);
    function getOwners() external view returns (address[] memory);
}

/// @title PQExecutor
/// @notice Executor module that authorizes a Multisig wallet's actions with
/// post-quantum signatures, checked by pluggable verifier contracts. Each key
/// names an `IPQVerifier` and its public key bytes, so one wallet can mix
/// schemes (stateless SLH-DSA, stateful WOTS/XMSS, target-sum XMSS) and new
/// schemes need no change here. A singleton: one deployment serves every
/// wallet, keyed by `msg.sender` for configuration. No owner, no upgrade.
///
/// @dev TIMELOCK. The executor role bypasses the wallet's own timelock, so this
/// module applies it: `execute` queues for the wallet's `delay()`, read at
/// queue time. A matured entry is releasable by anyone until the EARLIER of
/// eta + GRACE and its signed deadline + that delay. `Queued` carries the whole
/// entry, so the logs alone show what will run.
///
/// GAS FLOOR. Every execute signs `minGas`, which the submitter or releaser
/// must supply, so a target that swallows a failing inner call cannot be
/// starved into a partial effect. 0 sets no floor.
///
/// FRESHNESS. Every digest carries the wallet's `epoch`, which `configure` and
/// `deconfigure` bump, and a signed `deadline`. Rotating keys or thresholds, or
/// uninstalling, kills outstanding signatures and queued entries made under the
/// old set. Releases are permissionless, so a queued key rotation takes effect
/// when anyone releases it: release rotations yourselves, with nothing else
/// outstanding.
///
/// AUTHORITY. From install, this module's threshold OUTRANKS the wallet's ECDSA
/// owners: with no delay it can cancel anything they queue (`cancelWallet`) and
/// remove them all (`lockWallet`). Choose the threshold with that in mind. Until
/// the wallet is locked down its owners keep acting through their own timelock,
/// and on a wallet with NO delay they act instantly and can outrun a lock. The
/// post-quantum guarantee is complete only once this module is the wallet's sole
/// owner at threshold 1.
///
/// LOCKDOWN. `lockWallet` (threshold-signed) and `lockSelf` (called by the
/// wallet) make this module the sole owner, cancel the listed entries of the
/// wallet's own queue in the same transaction, and read the wallet back
/// (`LockFailed` if it is not locked). That queue is the sharp edge: the wallet's
/// `executeQueued` checks no owners and never expires, so an entry that survives
/// lockdown (`setExecutor`, `addOwner`, `delegateCall`) can take over or freeze
/// the wallet. List every pending entry (rebuild them from the wallet's `Queued`
/// events) and lock BEFORE a break, not during one. Lists must be strictly
/// ascending, and a bundle is bounded by the per-transaction gas cap. State
/// planted off-list by an earlier wallet `delegateCall` cannot be seen on chain:
/// a lock certifies only wallets that never ran untrusted delegatecall code.
///
/// RECOVERY. Every call into the wallet carries a v = 0 slot naming this module,
/// so as sole owner at threshold 1 it can still act through the wallet's owner
/// path if the executor is ever changed away (through the wallet's timelock when
/// that is non-zero). It follows that changing the executor does NOT revoke this
/// module's keys. To migrate a locked wallet, hand ownership over and disarm
/// this module in the same batch: add the new owner, `setExecutor(newModule)`,
/// remove this module as owner, and call `deconfigure()` here last. A wallet that
/// leaves this module armed can still be moved by the old keys.
///
/// BRAKES, immediate at threshold. `cancel` (this module's queue) and
/// `cancelWallet` (the wallet's queue) each take a LIST of entries and skip ones
/// already gone, so one late entry cannot sink the rest. `cancel` also REVOKES
/// every listed digest that is not queued (a signed bundle nobody has submitted
/// yet), so it can never authorize. Cancels and locks are one-shot (`spent`) and
/// carry a signed deadline. A bundle whose call reverts reverts whole and stays
/// submittable until its deadline: keep deadlines short, or revoke it.
///
/// HYBRID MODE (`ecdsaThreshold != 0`). Every action also needs that many ECDSA
/// signatures from a module-held signer set over the same digest, so an attacker
/// must break both schemes. A signer that cannot sign (a smart account) approves
/// the exact digest with `approveEcdsa`; nothing else stands in for a signature.
///
/// VERIFIERS. A verifier has full authority over the keys that name it.
/// `configure` refuses EIP-7702 delegated verifiers, probes each for a
/// well-formed answer, requires `validKey`, and pins the code hash, which every
/// use re-checks, so a verifier whose code changes stops verifying. Use
/// immutable, non-proxy verifiers.
///
/// ONE-TIME KEYS. A stateful verifier returns the one-time index a signature
/// used, and this module burns it per (verifier, public key), on this chain and
/// deployment, so only signatures that key's own verifier accepts can burn its
/// indexes. Signers must
/// still never sign twice on one index, and must keep ONE counter per key across
/// all chains, verifiers and modules (see dapp/hashsig.js). Stateless keys burn
/// nothing.
///
/// LIMITS. At most MAX_THRESHOLD post-quantum signatures per bundle (sized for
/// the bundled verifiers), and lockdown removes owners in one batch, so very
/// large owner sets cannot be locked in one transaction. Signature sizes are
/// verifier-specific (WOTS/XMSS 2,272 + 32 * height bytes, SLH-DSA-SHA2-128s
/// 7,856), and a transaction must stay under the ~128 KB public mempools relay.
/// A locked wallet has no ERC-1271 owner key: `approveWallet` approves a hash in
/// the wallet's own `approve` registry instead.
///
/// The constructor refuses a `0x1111`-marked (guard) address.
contract PQExecutor {
    event Configured(address indexed multisig, uint256 keys, uint16 threshold, uint32 epoch);
    event HybridConfigured(address indexed multisig, uint256 signers, uint16 ecdsaThreshold);
    event Executed(address indexed multisig, bytes32 indexed hash, uint32 nonce);
    /// @dev Carries the whole entry, so owners and monitors can see from logs
    /// alone what will run on the wallet, and anyone can release it.
    event Queued(
        address indexed multisig,
        bytes32 indexed hash,
        uint256 eta,
        address target,
        uint256 value,
        bytes data,
        uint32 nonce,
        uint32 epoch,
        uint48 deadline,
        uint64 minGas
    );
    event Revoked(address indexed multisig, bytes32 indexed hash);
    event Cancelled(address indexed multisig, bytes32 indexed hash);
    event WalletCancelled(address indexed multisig, bytes32 indexed txHash);
    event WalletLocked(address indexed multisig, uint256 ownersRemoved);
    event WalletApproved(address indexed multisig, bytes32 indexed hash, bool ok);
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
    error NotConfigured();
    error Spent();
    error LowGas();
    error LockFailed();
    error StillLocked();

    /// @dev One signer's key: the verifier for its scheme, its encoded public
    /// key, and the verifier's code hash when configured. `id` =
    /// keccak256(abi.encode(verifier, publicKey)) keys the one-time bitmap and
    /// fixes the ordering.
    struct Key {
        address verifier;
        bytes32 id;
        bytes publicKey;
        bytes32 codehash;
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

    /// @dev How long a matured queue entry stays releasable, at most.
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

    /// @dev secp256k1n / 2: signatures above it are the malleable twin.
    uint256 constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @dev The wallet's owner-list sentinel (src/Multisig.sol).
    address constant SENTINEL = address(1);

    bytes32 constant EXECUTE_TYPEHASH = keccak256(
        "PQExecute(address multisig,address target,uint256 value,bytes data,uint32 nonce,uint32 epoch,uint48 deadline,uint64 minGas)"
    );
    bytes32 constant CANCEL_TYPEHASH =
        keccak256("PQCancel(address multisig,bytes32[] hashes,uint32 epoch,uint48 deadline)");
    bytes32 constant CANCEL_WALLET_TYPEHASH =
        keccak256("PQCancelWallet(address multisig,bytes32[] txHashes,uint32 epoch,uint48 deadline)");
    bytes32 constant LOCK_TYPEHASH =
        keccak256("PQLockWallet(address multisig,bytes32[] txHashes,uint32 epoch,uint48 deadline)");
    bytes32 constant APPROVE_WALLET_TYPEHASH =
        keccak256("PQApproveWallet(address multisig,bytes32 hash,bool ok,uint32 nonce,uint32 epoch,uint48 deadline)");

    mapping(address multisig => Config) public configs;
    mapping(address multisig => Key[]) internal _keys;
    /// @dev eta in the low 64 bits, the last releasable second above them.
    mapping(address multisig => mapping(bytes32 hash => uint256 entry)) internal _queue;
    /// @dev One-time indexes burned, keyed by key id: keccak256(abi.encode(
    /// verifier, publicKey)). The verifier MUST be part of this key. Public keys
    /// are public and anyone can deploy a verifier, so a bitmap shared by public
    /// key alone would let a stranger burn another wallet's one-time indexes.
    mapping(bytes32 keyId => mapping(uint256 word => uint256 bits)) internal _used;
    /// @dev Digests that can never authorise again: one-shot bundles (cancels
    /// and locks) once used, and any bundle a cancel revoked before it ran.
    mapping(address multisig => mapping(bytes32 digest => bool)) public spent;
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
    /// previous configuration; the nonce is kept. Nothing here proves the new
    /// set can sign: a locked wallet should rotate one key at a time.
    function configure(
        KeyInput[] calldata keys,
        uint16 threshold,
        address[] calldata ecdsaSigners,
        uint16 ecdsaThreshold
    ) public {
        require(!_isDelegated(msg.sender), Delegated());
        _setKeys(keys, threshold);
        _setEcdsa(ecdsaSigners, ecdsaThreshold);
    }

    /// @dev Clears the caller's configuration — keys, hybrid signers and both
    /// thresholds — and bumps the epoch, so nothing signed or queued under it
    /// can run if the module is installed again. For a wallet uninstalling
    /// the module; re-install as one batch of [configure(...), setExecutor].
    /// Refused while the caller is locked to this module (it is the executor and
    /// the sole owner): with no keys nobody could ever act for it again. Change
    /// the executor first, in the same batch.
    function deconfigure() public {
        require(!_lockedToThis(msg.sender), StillLocked());
        _clearEcdsa();
        delete _keys[msg.sender];
        Config storage c = configs[msg.sender];
        c.threshold = 0;
        c.ecdsaThreshold = 0;
        uint32 epoch = c.epoch + 1;
        c.epoch = epoch;
        emit Configured(msg.sender, 0, 0, epoch);
        emit HybridConfigured(msg.sender, 0, 0);
    }

    /// @dev Whether `wallet` has this module as executor and as its only owner.
    /// Tolerates callers that are not wallets: anything unreadable is not locked.
    function _lockedToThis(address wallet) internal view returns (bool) {
        (bool ok, bytes memory ret) = wallet.staticcall(abi.encodeWithSignature("executor()"));
        if (!ok || ret.length != 32 || bytes32(ret) != bytes32(uint256(uint160(address(this))))) return false;
        (ok, ret) = wallet.staticcall(abi.encodeCall(IMultisigView.getOwners, ()));
        if (!ok || ret.length != 96) return false;
        (,, bytes32 owner) = abi.decode(ret, (uint256, uint256, bytes32));
        return owner == bytes32(uint256(uint160(address(this))));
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
            require(k.publicKey.length <= MAX_PUBLIC_KEY, InvalidConfig());
            _checkVerifier(k.verifier);
            _checkKey(k.verifier, k.publicKey);
            bytes32 id = keccak256(abi.encode(k.verifier, k.publicKey));
            require(id > prev, InvalidConfig());
            prev = id;
            bytes32 ph = keccak256(k.publicKey);
            for (uint256 j; j != i; ++j) {
                require(pkHashes[j] != ph, InvalidConfig());
            }
            pkHashes[i] = ph;
            dst.push(Key(k.verifier, id, k.publicKey, k.verifier.codehash));
        }
        Config storage c = configs[msg.sender];
        c.threshold = threshold;
        uint32 epoch = c.epoch + 1;
        c.epoch = epoch;
        emit Configured(msg.sender, len, threshold, epoch);
    }

    /// @dev A verifier must be a contract that is not an EIP-7702 delegated
    /// EOA (whose code can change at will), and must answer garbage with a
    /// well-formed (false, 0) — evidence it implements IPQVerifier at all.
    function _checkVerifier(address verifier) internal view {
        require(verifier.code.length != 0 && !_isDelegated(verifier), InvalidConfig());
        (bool ok, bytes memory ret) =
            verifier.staticcall(abi.encodeCall(IPQVerifier.verify, (bytes(""), bytes32(0), bytes(""))));
        require(ok && ret.length == 64, InvalidConfig());
        (bool accepted, uint256 oneTime) = abi.decode(ret, (bool, uint256));
        require(!accepted && oneTime == 0, InvalidConfig());
    }

    /// @dev The verifier must call the key well-formed: a key no signature
    /// could verify against would otherwise count toward the threshold and
    /// could brick a locked wallet.
    function _checkKey(address verifier, bytes calldata publicKey) internal view {
        (bool ok, bytes memory ret) = verifier.staticcall(abi.encodeCall(IPQVerifier.validKey, (publicKey)));
        require(ok && ret.length == 32 && abi.decode(ret, (bool)), InvalidConfig());
    }

    function _setEcdsa(address[] calldata signers, uint16 ecdsaThreshold) internal {
        uint256 len = signers.length;
        require(ecdsaThreshold <= len && len <= MAX_KEYS && (ecdsaThreshold != 0 || len == 0), InvalidConfig());
        _clearEcdsa();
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

    function _clearEcdsa() internal {
        address[] storage old = _ecdsaSigners[msg.sender];
        for (uint256 i; i != old.length; ++i) {
            delete isEcdsaSigner[msg.sender][old[i]];
        }
        delete _ecdsaSigners[msg.sender];
    }

    // ───────── Authorised actions ─────────

    /// @dev Verifies `threshold` post-quantum signatures (and, in hybrid mode,
    /// `ecdsaThreshold` ECDSA signatures in `ecdsa`) over the execute digest at
    /// the wallet's module nonce and epoch, then executes through the executor
    /// bypass — or, when the wallet has a delay, queues for it. `minGas` is
    /// signed: whoever submits or releases must supply at least that much gas
    /// for the call, so a target that swallows a failing inner call cannot be
    /// starved into a partial effect. 0 sets no floor.
    ///
    /// A bundle whose call reverts reverts whole: nothing is consumed, and it
    /// stays submittable until its deadline. Keep deadlines short, or revoke it
    /// with `cancel`.
    function execute(
        address multisig,
        address target,
        uint256 value,
        bytes calldata data,
        uint48 deadline,
        uint64 minGas,
        Sig[] calldata sigs,
        bytes calldata ecdsa
    ) public {
        require(block.timestamp <= deadline, Expired(deadline));
        bytes32 hash = _useExecuteHash(multisig, target, value, keccak256(data), deadline, minGas);
        _authorize(multisig, hash, sigs, ecdsa);
        _dispatch(multisig, target, value, data, hash, deadline, minGas);
    }

    /// @dev Consumes the nonce and returns the digest it signs.
    function _useExecuteHash(
        address multisig,
        address target,
        uint256 value,
        bytes32 dataHash,
        uint48 deadline,
        uint64 minGas
    ) internal returns (bytes32) {
        Config storage c = configs[multisig];
        uint32 n = c.nonce;
        c.nonce = n + 1;
        return _executeHash(multisig, target, value, dataHash, n, c.epoch, deadline, minGas);
    }

    /// @dev Enough gas left that `minGas` reaches the target through the calls
    /// in between (wallet proxy, implementation, target; each keeps back 1/64
    /// under EIP-150), with headroom for the wallet's bookkeeping and for
    /// copying, hashing and expanding memory for `size` bytes of calldata at
    /// each of them.
    function _gasFloor(uint64 minGas, uint256 size) internal view {
        if (minGas == 0) return;
        uint256 w = size / 32 + 1;
        uint256 g = minGas;
        require(gasleft() >= g + g / 12 + 80_000 + 64 * w + w * w / 64, LowGas());
    }

    function _useNonce(address multisig) internal returns (uint32 n) {
        Config storage c = configs[multisig];
        n = c.nonce;
        c.nonce = n + 1;
    }

    function _dispatch(
        address multisig,
        address target,
        uint256 value,
        bytes calldata data,
        bytes32 hash,
        uint48 deadline,
        uint64 minGas
    ) internal {
        uint256 delay = effectiveDelay(multisig);
        if (delay == 0) {
            uint32 n = configs[multisig].nonce - 1; // read before the call: it may nest another execute
            _gasFloor(minGas, data.length);
            _walletExec(multisig, target, value, data);
            emit Executed(multisig, hash, n);
        } else {
            uint256 eta = _enqueue(multisig, hash, delay, deadline);
            _emitQueued(multisig, hash, eta, target, value, data, deadline, minGas);
        }
    }

    /// @dev Queues `hash`, releasable from eta until the earlier of GRACE
    /// after it and the signed deadline plus the delay.
    function _enqueue(address multisig, bytes32 hash, uint256 delay, uint48 deadline) internal returns (uint256 eta) {
        eta = block.timestamp + delay;
        uint256 last = eta + GRACE;
        uint256 byDeadline = uint256(deadline) + delay;
        if (byDeadline < last) last = byDeadline;
        _queue[multisig][hash] = eta | (last << 64);
    }

    function _emitQueued(
        address multisig,
        bytes32 hash,
        uint256 eta,
        address target,
        uint256 value,
        bytes calldata data,
        uint48 deadline,
        uint64 minGas
    ) internal {
        Config storage c = configs[multisig];
        emit Queued(multisig, hash, eta, target, value, data, c.nonce - 1, c.epoch, deadline, minGas);
    }

    /// @dev Releases a matured entry: permissionless, from its eta until the
    /// earlier of GRACE after it and its signed deadline plus the delay it
    /// queued under, and only while the wallet is still on the epoch it was
    /// signed under. Entries release in any order — put dependent steps in one
    /// entry through the wallet's `batch`. Each release bumps the wallet's
    /// nonce, which voids owner-signed wallet transactions at that nonce.
    function executeQueued(
        address multisig,
        address target,
        uint256 value,
        bytes calldata data,
        uint32 nonce,
        uint32 epoch,
        uint48 deadline,
        uint64 minGas
    ) public {
        bytes32 hash = getExecuteHash(multisig, target, value, data, nonce, epoch, deadline, minGas);
        uint256 entry = _queue[multisig][hash];
        require(entry != 0, NotQueued());
        require(epoch == configs[multisig].epoch, StaleEpoch());
        uint256 eta = uint64(entry);
        uint256 last = entry >> 64;
        require(block.timestamp >= eta, NotReady(eta));
        require(block.timestamp <= last, Expired(last));
        delete _queue[multisig][hash];
        _gasFloor(minGas, data.length);
        _walletExec(multisig, target, value, data);
        emit Executed(multisig, hash, nonce);
    }

    /// @dev Cancels entries in this module's queue, immediately, at threshold,
    /// and REVOKES every listed digest that is not queued: a signed execute
    /// bundle nobody has submitted yet, or any other unused bundle of this
    /// wallet, can then never authorise. One-shot, with a signed deadline, so
    /// a leaked cancel cannot be replayed later as a veto. Returns how many
    /// queued entries were cancelled.
    function cancel(
        address multisig,
        bytes32[] calldata hashes,
        uint48 deadline,
        Sig[] calldata sigs,
        bytes calldata ecdsa
    ) public returns (uint256 cancelled) {
        require(hashes.length != 0, NotQueued());
        require(block.timestamp <= deadline, Expired(deadline));
        _authorizeOnce(multisig, _cancelDigest(multisig, hashes, deadline), sigs, ecdsa);
        for (uint256 i; i != hashes.length; ++i) {
            bytes32 h = hashes[i];
            if (_queue[multisig][h] != 0) {
                delete _queue[multisig][h];
                emit Cancelled(multisig, h);
                ++cancelled;
            } else if (!spent[multisig][h]) {
                spent[multisig][h] = true;
                emit Revoked(multisig, h);
            }
        }
    }

    /// @dev Cancels entries in the WALLET's own timelock queue, immediately,
    /// at threshold — the brake against transactions the ECDSA owners queued
    /// there (before lockdown, or by whoever holds their keys), which would
    /// otherwise mature before anything routed through `execute`. Many entries
    /// per bundle, strictly ascending; ones already gone are skipped. Calls
    /// nothing on the wallet but `cancelQueued` (through one `batch`, which
    /// bumps its nonce once).
    function cancelWallet(
        address multisig,
        bytes32[] calldata txHashes,
        uint48 deadline,
        Sig[] calldata sigs,
        bytes calldata ecdsa
    ) public returns (uint256 cancelled) {
        require(txHashes.length != 0, NotQueued());
        require(block.timestamp <= deadline, Expired(deadline));
        _authorizeOnce(multisig, _cancelWalletDigest(multisig, txHashes, deadline), sigs, ecdsa);
        bytes[] memory datas = new bytes[](txHashes.length);
        cancelled = _queueCancels(multisig, txHashes, datas, 0);
        if (cancelled != 0) _walletBatch(multisig, datas, cancelled);
    }

    /// @dev Appends a cancelQueued call to `datas` (from `k`) for each listed
    /// hash still in the wallet's queue. The list must be strictly ascending,
    /// so de-duplication is linear. Returns the new length.
    function _queueCancels(address multisig, bytes32[] calldata txHashes, bytes[] memory datas, uint256 k)
        internal
        returns (uint256)
    {
        bytes32 prev;
        for (uint256 i; i != txHashes.length; ++i) {
            bytes32 h = txHashes[i];
            require(i == 0 || h > prev, InvalidConfig());
            prev = h;
            if (IMultisigView(multisig).queued(h) != 0) {
                datas[k++] = abi.encodeCall(IMultisig.cancelQueued, (h));
                emit WalletCancelled(multisig, h);
            }
        }
        return k;
    }

    /// @dev Locks the wallet down IMMEDIATELY at threshold: this module becomes
    /// its sole owner (threshold 1), every other owner is removed, and every
    /// listed entry still in the wallet's own queue is cancelled — in one
    /// transaction, so the ECDSA path cannot act again and nothing it queued
    /// can follow. It moves no funds, and anything that does still waits out
    /// the wallet's timelock. Does not consume the execute nonce; a published
    /// lock bundle runs once, and only until its deadline (or a configure).
    function lockWallet(
        address multisig,
        bytes32[] calldata txHashes,
        uint48 deadline,
        Sig[] calldata sigs,
        bytes calldata ecdsa
    ) public {
        require(block.timestamp <= deadline, Expired(deadline));
        _authorizeOnce(multisig, _lockDigest(multisig, txHashes, deadline), sigs, ecdsa);
        _lock(multisig, txHashes);
    }

    /// @dev The same lockdown, called by the wallet on itself — e.g. as the
    /// last step of a wallet batch that configures and installs this module,
    /// so the owners removed are read from live state rather than trusted from
    /// the proposal. The module must already be the wallet's executor (in a
    /// factory createWithCalls the factory is executor until the end, so lock
    /// there with a follow-up lockWallet).
    function lockSelf(bytes32[] calldata txHashes) public {
        _lock(msg.sender, txHashes);
    }

    /// @dev Makes this module the sole owner at threshold 1, removing every
    /// other owner, whether or not it is already one of them, and cancels the
    /// listed wallet-queue entries. Refuses a wallet with no configuration
    /// here (it could never act again), an EIP-7702 account (its EOA key would
    /// keep control) and a wallet already in that state.
    function _lock(address multisig, bytes32[] calldata txHashes) internal {
        require(configs[multisig].threshold != 0, NotConfigured());
        require(!_isDelegated(multisig), Delegated());
        address[] memory owners = IMultisigView(multisig).getOwners();
        uint256 len = owners.length;
        bool isOwner = IMultisig(multisig).isOwner(address(this));
        require(!(isOwner && len == 1 && IMultisigView(multisig).threshold() == 1), AlreadyLocked());
        bytes[] memory datas = new bytes[](len + 2 + txHashes.length);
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
        k = _queueCancels(multisig, txHashes, datas, k);
        _walletBatch(multisig, datas, k);
        _checkLocked(multisig, txHashes);
        emit WalletLocked(multisig, removed);
    }

    /// @dev Reads the wallet back after the lock batch: this module the only
    /// listed owner at threshold 1, and none of the listed entries still
    /// queued. Catches a wallet whose fallback swallowed a call. It cannot see
    /// an owner planted off-list, or a queue entry with no Queued event, by an
    /// earlier wallet delegateCall: a lock certifies only wallets that never
    /// ran untrusted delegateCall code.
    function _checkLocked(address multisig, bytes32[] calldata txHashes) internal view {
        address[] memory owners = IMultisigView(multisig).getOwners();
        require(
            owners.length == 1 && owners[0] == address(this) && IMultisigView(multisig).threshold() == 1, LockFailed()
        );
        for (uint256 i; i != txHashes.length; ++i) {
            require(IMultisigView(multisig).queued(txHashes[i]) == 0, LockFailed());
        }
    }

    /// @dev Approves (or revokes) `hash` in the wallet's own `approve`
    /// registry, at threshold — which this module can do as the wallet's
    /// owner. On a locked wallet that is the only way to satisfy ERC-1271
    /// (Multisig.isValidSignature accepts an owner's on-chain approval of the
    /// SafeMessage digest). Consumes the execute nonce.
    function approveWallet(
        address multisig,
        bytes32 hash,
        bool ok,
        uint48 deadline,
        Sig[] calldata sigs,
        bytes calldata ecdsa
    ) public {
        require(block.timestamp <= deadline, Expired(deadline));
        _authorize(multisig, _useApproveHash(multisig, hash, ok, deadline), sigs, ecdsa);
        IMultisigOwners(multisig).approve(hash, ok);
        emit WalletApproved(multisig, hash, ok);
    }

    /// @dev Consumes the nonce and returns the wallet-approval digest it signs.
    function _useApproveHash(address multisig, bytes32 hash, bool ok, uint48 deadline) internal returns (bytes32) {
        uint32 n = _useNonce(multisig);
        return getApproveWalletHash(multisig, hash, ok, n, configs[multisig].epoch, deadline);
    }

    /// @dev EIP-7702 delegated EOAs carry 0xef0100 ‖ delegate as their code.
    function _isDelegated(address a) internal view returns (bool) {
        if (a.code.length != 23) return false;
        bytes memory code = a.code;
        return code[0] == 0xef && code[1] == 0x01 && code[2] == 0x00;
    }

    /// @dev Hybrid mode, for ECDSA signers that cannot sign — smart accounts:
    /// approve a digest on chain, then occupy a v = 0 slot in any bundle
    /// carrying it. Approvals are per wallet and per digest; every digest binds
    /// a deadline, and execute and wallet-approval digests a nonce too, while
    /// cancels and locks are one-shot.
    function approveEcdsa(address multisig, bytes32 hash, bool ok) public {
        ecdsaApproved[multisig][msg.sender][hash] = ok;
        emit EcdsaApproved(multisig, msg.sender, hash, ok);
    }

    /// @dev Calls the wallet. The v = 0 slot naming this module is ignored
    /// while it is the wallet's executor (the bypass skips verification), and
    /// is a valid owner signature once it is the sole owner at threshold 1 —
    /// the recovery path if the wallet's executor is ever changed away.
    function _walletExec(address multisig, address target, uint256 value, bytes memory data) internal {
        IMultisig(multisig)
            .execute(target, value, data, abi.encodePacked(uint256(uint160(address(this))), bytes32(0), uint8(0)));
    }

    /// @dev Runs the first `count` calls of `datas` on the wallet itself, in
    /// one `batch`.
    function _walletBatch(address multisig, bytes[] memory datas, uint256 count) internal {
        assert(count <= datas.length);
        assembly ("memory-safe") {
            mstore(datas, count)
        }
        address[] memory targets = new address[](count);
        for (uint256 i; i != count; ++i) {
            targets[i] = multisig;
        }
        _walletExec(
            multisig, multisig, 0, abi.encodeCall(IMultisigOwners.batch, (targets, new uint256[](count), datas))
        );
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
        uint48 deadline,
        uint64 minGas
    ) public view returns (bytes32) {
        return _executeHash(multisig, target, value, keccak256(data), nonce, epoch, deadline, minGas);
    }

    function _executeHash(
        address multisig,
        address target,
        uint256 value,
        bytes32 dataHash,
        uint32 nonce,
        uint32 epoch,
        uint48 deadline,
        uint64 minGas
    ) internal view returns (bytes32) {
        return _typed(
            keccak256(abi.encode(EXECUTE_TYPEHASH, multisig, target, value, dataHash, nonce, epoch, deadline, minGas))
        );
    }

    function getCancelHash(address multisig, bytes32[] calldata hashes, uint32 epoch, uint48 deadline)
        public
        view
        returns (bytes32)
    {
        return _typed(
            keccak256(abi.encode(CANCEL_TYPEHASH, multisig, keccak256(abi.encodePacked(hashes)), epoch, deadline))
        );
    }

    function getCancelWalletHash(address multisig, bytes32[] calldata txHashes, uint32 epoch, uint48 deadline)
        public
        view
        returns (bytes32)
    {
        return _typed(
            keccak256(
                abi.encode(CANCEL_WALLET_TYPEHASH, multisig, keccak256(abi.encodePacked(txHashes)), epoch, deadline)
            )
        );
    }

    function getLockHash(address multisig, bytes32[] calldata txHashes, uint32 epoch, uint48 deadline)
        public
        view
        returns (bytes32)
    {
        return _typed(
            keccak256(abi.encode(LOCK_TYPEHASH, multisig, keccak256(abi.encodePacked(txHashes)), epoch, deadline))
        );
    }

    function getApproveWalletHash(address multisig, bytes32 hash, bool ok, uint32 nonce, uint32 epoch, uint48 deadline)
        public
        view
        returns (bytes32)
    {
        return _typed(keccak256(abi.encode(APPROVE_WALLET_TYPEHASH, multisig, hash, ok, nonce, epoch, deadline)));
    }

    /// @dev A queued entry's eta, or 0 if it is not queued.
    function queued(address multisig, bytes32 hash) public view returns (uint256) {
        return uint64(_queue[multisig][hash]);
    }

    /// @dev The last second a queued entry may be released, or 0.
    function queuedUntil(address multisig, bytes32 hash) public view returns (uint256) {
        return _queue[multisig][hash] >> 64;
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
    /// only one scheme cannot block honest actions either. The ECDSA half is
    /// checked first: it is a cheap view, and a bad one must not leave
    /// published post-quantum signatures behind on unburned one-time indexes.
    function _authorize(address multisig, bytes32 hash, Sig[] calldata sigs, bytes calldata ecdsa) internal {
        require(!spent[multisig][hash], Spent());
        Config storage c = configs[multisig];
        _verifyEcdsa(multisig, hash, c.ecdsaThreshold, ecdsa);
        _verify(multisig, hash, c.threshold, sigs);
    }

    /// @dev The one-shot digests at the wallet's current epoch.
    function _cancelDigest(address multisig, bytes32[] calldata hashes, uint48 deadline)
        internal
        view
        returns (bytes32)
    {
        return getCancelHash(multisig, hashes, configs[multisig].epoch, deadline);
    }

    function _cancelWalletDigest(address multisig, bytes32[] calldata txHashes, uint48 deadline)
        internal
        view
        returns (bytes32)
    {
        return getCancelWalletHash(multisig, txHashes, configs[multisig].epoch, deadline);
    }

    function _lockDigest(address multisig, bytes32[] calldata txHashes, uint48 deadline)
        internal
        view
        returns (bytes32)
    {
        return getLockHash(multisig, txHashes, configs[multisig].epoch, deadline);
    }

    /// @dev Authorises a one-shot bundle and marks it spent.
    function _authorizeOnce(address multisig, bytes32 hash, Sig[] calldata sigs, bytes calldata ecdsa) internal {
        _authorize(multisig, hash, sigs, ecdsa);
        spent[multisig][hash] = true;
    }

    /// @dev `threshold` 65-byte signatures (r, s, v), strictly ascending by
    /// signer, low-s only. v = 0 names a signer by address in the first word;
    /// it counts only if that signer has approved this exact digest with
    /// `approveEcdsa`, so any number of smart accounts can take part. A signer
    /// contract that forwards arbitrary calls (a multicall, say) can be made to
    /// approve by anyone, which gives its slot away: never register one.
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
                require(ecdsaApproved[multisig][signer][hash], InvalidSig());
            } else {
                bytes32 s = bytes32(ecdsa[o + 32:o + 64]);
                require(uint256(s) <= HALF_N, InvalidSig());
                signer = ecrecover(hash, v, bytes32(ecdsa[o:o + 32]), s);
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

    /// @dev Asks the key's verifier (a STATICCALL: it cannot change state) —
    /// only while its code is still what was configured — then burns the
    /// one-time index for stateful schemes.
    function _check(Key storage k, bytes calldata signature, bytes32 hash) internal {
        address verifier = k.verifier;
        require(verifier.codehash == k.codehash, InvalidSig());
        (bool ok, uint256 oneTime) = IPQVerifier(verifier).verify(k.publicKey, hash, signature);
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
