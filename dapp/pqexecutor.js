// PQExec — client for PQExecutor (src/mods/PQExecutor.sol).
//
// EXPERIMENTAL, like the module. Testnet only until audited.
//
// PQExecutor is the wallet's one executor for every post-quantum scheme: each
// key names a verifier contract and its public-key bytes, and signatures are
// the bytes that verifier documents. This file knows the executor; the
// scheme files sign:
//   dapp/hashsig.js   — WOTS/XMSS (stateful), HashSig.encodePublicKey/encodeSignature
//   dapp/slhdsa.min.js — SLH-DSA-SHA2-128s (stateless, FIPS 205)
//   dapp/targetsum.js  — target-sum Winternitz XMSS (stateful)
//
// THE SAFE DEFAULT. Users should not have to choose schemes. safeDefault*()
// builds the posture we recommend, in one transaction:
//   - one stateless SLH-DSA key per owner (no one-time-key state to lose),
//   - hybrid mode: the owners' existing ECDSA wallets must ALSO sign, so a bug
//     in the new code alone cannot move funds,
//   - lockdown: the executor becomes the wallet's only owner, so the wallet's
//     own ECDSA path cannot bypass any of this,
//   - the wallet's timelock and both immediate cancels, as PQExecutor provides.
// EIP-7702 accounts cannot be locked down (their EOA key stays ECDSA); do not
// offer the upgrade plan to them.
//
// Depends on the vendored viem (ABI encoding, EIP-712 hashing, keccak256) and
// its companion ox global (synchronous signature recovery), loaded before this
// file, and, for packEcdsa, on dapp/hashsig.js.

(function (root) {
  'use strict';

  if (!root.viem || !root.ox) throw new Error('PQExec: load the vendored viem bundle first');
  const viem = root.viem;

  const KEY_TUPLE = '(address verifier, bytes publicKey)';
  const STORED_KEY_TUPLE = '(address verifier, bytes32 id, bytes publicKey, bytes32 codehash)';
  const SIG_TUPLE = '(uint256 key, bytes signature)';

  const ABI = viem.parseAbi([
    'function configure(' + KEY_TUPLE + '[] keys, uint16 threshold, address[] ecdsaSigners, uint16 ecdsaThreshold)',
    'function execute(address multisig, address target, uint256 value, bytes data, uint48 deadline, uint64 minGas, ' + SIG_TUPLE + '[] sigs, bytes ecdsa)',
    'function executeQueued(address multisig, address target, uint256 value, bytes data, uint32 nonce, uint32 epoch, uint48 deadline, uint64 minGas)',
    'function cancel(address multisig, bytes32[] hashes, uint48 deadline, ' + SIG_TUPLE + '[] sigs, bytes ecdsa) returns (uint256)',
    'function cancelWallet(address multisig, bytes32[] txHashes, uint48 deadline, ' + SIG_TUPLE + '[] sigs, bytes ecdsa) returns (uint256)',
    'function spent(address multisig, bytes32 digest) view returns (bool)',
    'function lockWallet(address multisig, bytes32[] txHashes, uint48 deadline, ' + SIG_TUPLE + '[] sigs, bytes ecdsa)',
    'function lockSelf(bytes32[] txHashes)',
    'function deconfigure()',
    'function queuedUntil(address multisig, bytes32 hash) view returns (uint256)',
    'function approveEcdsa(address multisig, bytes32 hash, bool ok)',
    'function ecdsaApproved(address multisig, address signer, bytes32 hash) view returns (bool)',
    'function effectiveDelay(address multisig) view returns (uint256)',
    'function GRACE() view returns (uint256)',
    'function configs(address multisig) view returns (uint16 threshold, uint32 nonce, uint32 epoch, uint16 ecdsaThreshold)',
    'function getKeys(address multisig) view returns (' + STORED_KEY_TUPLE + '[])',
    'function getEcdsaSigners(address multisig) view returns (address[])',
    'function isEcdsaSigner(address multisig, address signer) view returns (bool)',
    'function queued(address multisig, bytes32 hash) view returns (uint256)',
    'function isUsed(bytes32 id, uint256 index) view returns (bool)',
    'function keyId(address verifier, bytes publicKey) pure returns (bytes32)',
    'function getExecuteHash(address multisig, address target, uint256 value, bytes data, uint32 nonce, uint32 epoch, uint48 deadline, uint64 minGas) view returns (bytes32)',
    'function getCancelHash(address multisig, bytes32[] hashes, uint32 epoch, uint48 deadline) view returns (bytes32)',
    'function getCancelWalletHash(address multisig, bytes32[] txHashes, uint32 epoch, uint48 deadline) view returns (bytes32)',
    'function getLockHash(address multisig, bytes32[] txHashes, uint32 epoch, uint48 deadline) view returns (bytes32)',
    'event Configured(address indexed multisig, uint256 keys, uint16 threshold, uint32 epoch)',
    'event HybridConfigured(address indexed multisig, uint256 signers, uint16 ecdsaThreshold)',
    'event Executed(address indexed multisig, bytes32 indexed hash, uint32 nonce)',
    'event Queued(address indexed multisig, bytes32 indexed hash, uint256 eta, address target, uint256 value, bytes data, uint32 nonce, uint32 epoch, uint48 deadline, uint64 minGas)',
    'event Revoked(address indexed multisig, bytes32 indexed hash)',
    'event Cancelled(address indexed multisig, bytes32 indexed hash)',
    'event WalletCancelled(address indexed multisig, bytes32 indexed txHash)',
    'event WalletLocked(address indexed multisig, uint256 ownersRemoved)',
  ]);

  // The wallet functions the plans call (src/Multisig.sol).
  const WALLET_ABI = viem.parseAbi([
    'function batch(address[] targets, uint256[] values, bytes[] datas)',
    'function setExecutor(address executor)',
    'function addOwner(address owner)',
    'function removeOwner(address prevOwner, address owner)',
    'function setThreshold(uint256 threshold)',
    'function cancelQueued(bytes32 hash)',
    'function getOwners() view returns (address[])',
    'function threshold() view returns (uint16)',
    'function delay() view returns (uint32)',
    'function executor() view returns (address)',
  ]);

  const FACTORY_ABI = viem.parseAbi([
    'function createWithCalls(address[] owners, uint32 delay, uint256 threshold, address executor, uint256 salt, address[] targets, uint256[] values, bytes[] datas) returns (address)',
  ]);

  const MAX_KEYS = 32;
  // Post-quantum signatures per bundle (PQExecutor.MAX_THRESHOLD): an SLH-DSA
  // signature costs ~1.1M gas with calldata, and a transaction may use at
  // most 2^24 gas (EIP-7825).
  const MAX_THRESHOLD = 12;

  /** The id PQExecutor gives a key: keccak256(abi.encode(verifier, publicKey)). */
  function keyId(verifier, publicKey) {
    return viem.keccak256(viem.encodeAbiParameters([{ type: 'address' }, { type: 'bytes' }], [verifier, publicKey]));
  }

  /**
   * Orders keys as configure() requires (strictly ascending id) and refuses
   * duplicates. Each input may carry an `owner` label; the result keeps it, and
   * a key's position in the result is the `key` index its signatures use.
   */
  function sortKeys(keys) {
    if (!Array.isArray(keys) || keys.length === 0) throw new Error('PQExec: no keys');
    if (keys.length > MAX_KEYS) throw new Error('PQExec: at most ' + MAX_KEYS + ' keys');
    const out = keys.map((k) => Object.assign({}, k, { id: keyId(k.verifier, k.publicKey) }));
    out.sort((a, b) => (BigInt(a.id) < BigInt(b.id) ? -1 : 1));
    for (let i = 1; i < out.length; i++) if (out[i].id === out[i - 1].id) throw new Error('PQExec: duplicate key');
    return out;
  }

  /** Orders signatures by key index and refuses two from one key. */
  function bundle(sigs) {
    const out = sigs.slice().sort((a, b) => a.key - b.key);
    for (let i = 1; i < out.length; i++) if (out[i].key === out[i - 1].key) throw new Error('PQExec: two signatures from one key');
    return out;
  }

  function sortAddresses(list) {
    const out = list.slice().sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1));
    for (let i = 1; i < out.length; i++) if (BigInt(out[i]) === BigInt(out[i - 1])) throw new Error('PQExec: duplicate signer');
    return out;
  }

  /** configure() calldata, with keys and ECDSA signers put in contract order. */
  function configureData(p) {
    const keys = sortKeys(p.keys);
    const threshold = p.threshold;
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > keys.length) throw new Error('PQExec: bad threshold');
    if (threshold > MAX_THRESHOLD) throw new Error('PQExec: at most ' + MAX_THRESHOLD + ' post-quantum signatures per bundle');
    const signers = p.ecdsaSigners ? sortAddresses(p.ecdsaSigners) : [];
    const et = p.ecdsaThreshold || 0;
    if (et > signers.length || (et === 0 && signers.length) || signers.length > MAX_KEYS) throw new Error('PQExec: bad ECDSA threshold');
    return {
      keys,
      data: viem.encodeFunctionData({ abi: ABI, functionName: 'configure', args: [
        keys.map((k) => ({ verifier: k.verifier, publicKey: k.publicKey })), threshold, signers, et,
      ] }),
    };
  }

  // ── typed data and digests ────────────────────────────────────────────

  function domain(chainId, executor) {
    return { name: 'PQExecutor', version: '1', chainId, verifyingContract: executor };
  }

  // Every digest carries the wallet's epoch (configs().epoch), which
  // configure() bumps, and a deadline (unix seconds). Execute also signs
  // minGas: the gas its call must be given when submitted or released.

  /** { domain, types, primaryType, message } for PQExecutor.execute. */
  function executeTypedData(p) {
    return {
      domain: domain(p.chainId, p.executor),
      types: { PQExecute: [
        { name: 'multisig', type: 'address' }, { name: 'target', type: 'address' },
        { name: 'value', type: 'uint256' }, { name: 'data', type: 'bytes' }, { name: 'nonce', type: 'uint32' },
        { name: 'epoch', type: 'uint32' }, { name: 'deadline', type: 'uint48' }, { name: 'minGas', type: 'uint64' },
      ] },
      primaryType: 'PQExecute',
      message: {
        multisig: p.multisig, target: p.target, value: p.value, data: p.data,
        nonce: p.nonce, epoch: p.epoch, deadline: p.deadline, minGas: p.minGas || 0,
      },
    };
  }

  /** Typed data for PQExecutor.cancel: a list of this module's queue entries. */
  function cancelTypedData(p) {
    return {
      domain: domain(p.chainId, p.executor),
      types: { PQCancel: [
        { name: 'multisig', type: 'address' }, { name: 'hashes', type: 'bytes32[]' }, { name: 'epoch', type: 'uint32' },
        { name: 'deadline', type: 'uint48' },
      ] },
      primaryType: 'PQCancel',
      message: { multisig: p.multisig, hashes: p.hashes, epoch: p.epoch, deadline: p.deadline },
    };
  }

  /** Typed data for PQExecutor.cancelWallet: a list of the wallet's queue entries. */
  function cancelWalletTypedData(p) {
    return {
      domain: domain(p.chainId, p.executor),
      types: { PQCancelWallet: [
        { name: 'multisig', type: 'address' }, { name: 'txHashes', type: 'bytes32[]' }, { name: 'epoch', type: 'uint32' },
        { name: 'deadline', type: 'uint48' },
      ] },
      primaryType: 'PQCancelWallet',
      message: { multisig: p.multisig, txHashes: p.txHashes, epoch: p.epoch, deadline: p.deadline },
    };
  }

  /**
   * Typed data for PQExecutor.lockWallet: immediate lockdown that also cancels
   * the listed wallet-queue entries (strictly ascending). No nonce; a deadline.
   */
  function lockTypedData(p) {
    return {
      domain: domain(p.chainId, p.executor),
      types: { PQLockWallet: [
        { name: 'multisig', type: 'address' }, { name: 'txHashes', type: 'bytes32[]' },
        { name: 'epoch', type: 'uint32' }, { name: 'deadline', type: 'uint48' },
      ] },
      primaryType: 'PQLockWallet',
      message: { multisig: p.multisig, txHashes: p.txHashes, epoch: p.epoch, deadline: p.deadline },
    };
  }

  /** Strictly ascending, de-duplicated copy of a hash list, as the contract requires. */
  function ascending(hashes) {
    const out = [...new Set((hashes || []).map((h) => String(h).toLowerCase()))];
    return out.sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1));
  }

  // Synchronous recovery (viem's is async), so the verifiers below stay plain loops.
  function recoverAddress(digest, signature) {
    return root.ox.Secp256k1.recoverAddress({ payload: digest, signature: root.ox.Signature.fromHex(signature) });
  }

  function hashTyped(t) {
  // viem hashes a `bytes` value that is not hex as its UTF-8 text, and pads an
  // odd-length one, where ethers (and the contracts' callers) refused both. A
  // malformed row must fail to produce a digest, not produce a different one.
  (function walk(type, v) {
    const arr = /^(.*)\[\d*\]$/.exec(type);
    if (arr) return v.forEach((x) => walk(arr[1], x));
    if (type === 'bytes' && !/^0x([0-9a-fA-F]{2})*$/.test(v)) throw new Error('EIP-712 bytes value is not hex');
    for (const f of t.types[type] || []) walk(f.type, v[f.name]);
  })(t.primaryType, t.message);
    return viem.hashTypedData(t);
  }

  // ── the safe default ──────────────────────────────────────────────────

  /**
   * A new wallet, born locked down: its only owner is the executor (threshold
   * 1), the executor is installed, and configure() runs at creation. Every
   * action then needs `threshold` post-quantum signatures AND, in hybrid
   * mode, `ecdsaThreshold` ECDSA signatures from `ecdsaSigners`.
   *
   * p: { factory, executor, keys, threshold, ecdsaSigners, ecdsaThreshold,
   *      walletDelay, caller | salt } — walletDelay is the only timelock;
   *      the salt is bound to `caller` unless given.
   * Returns { to, data, keys } — keys in contract order (signature indexes).
   */
  /**
   * The factory salt. An open salt (top 160 bits zero) makes the wallet
   * address depend on the salt alone, so anyone could take it — on this chain
   * or another — with their own owners. Bind it to the caller instead:
   * caller << 96 | 96 random bits. An explicit p.salt is used as given.
   */
  function walletSalt(p) {
    if (p.salt !== undefined) return p.salt;
    if (!p.caller) throw new Error('PQExec: pass the caller (to bind the salt) or an explicit salt');
    const r = new Uint8Array(12);
    root.crypto.getRandomValues(r);
    let tail = 0n;
    for (const b of r) tail = (tail << 8n) | BigInt(b);
    return (BigInt(p.caller) << 96n) | tail;
  }

  function safeDefaultNewWallet(p) {
    if (!p.ecdsaSigners || !p.ecdsaSigners.length) throw new Error('PQExec: the safe default is hybrid; pass ecdsaSigners');
    const cfg = configureData({
      keys: p.keys, threshold: p.threshold, ecdsaSigners: p.ecdsaSigners, ecdsaThreshold: p.ecdsaThreshold,
    });
    return {
      to: p.factory,
      keys: cfg.keys,
      data: viem.encodeFunctionData({ abi: FACTORY_ABI, functionName: 'createWithCalls', args: [
        [p.executor], p.walletDelay || 0, 1, p.executor, walletSalt(p), [p.executor], [0], [cfg.data],
      ] }),
    };
  }

  /**
   * Moves an existing wallet to the safe default in one batch, to be proposed
   * through the wallet's normal flow (its current owners sign it; it waits out
   * the wallet's timelock like anything else). In order:
   *   configure the executor for this wallet, install it as executor, have it
   *   lock the wallet (lockSelf: sole owner, threshold 1, every other owner
   *   removed — read on chain, not from this proposal), and cancel each
   *   pending entry in the wallet's own queue (executeQueued does not re-check
   *   signatures, so a transaction queued before lockdown would still run).
   *   Entries queued after `pending` was read survive until cancelWallet.
   *
   * Smart-account owners in the hybrid set sign by approving the digest on
   * chain (approveEcdsa) and taking a v = 0 slot.
   *
   * Hybrid defaults to the wallet's current owners and threshold, so the same
   * people keep signing with their existing wallets alongside their new keys.
   *
   * p: { wallet, executor, owners (wallet.getOwners() order), walletThreshold,
   *      keys, threshold, ecdsaSigners?, ecdsaThreshold?, pending? }
   * Returns { to, value, data, keys }.
   */
  function safeDefaultUpgrade(p) {
    const owners = p.owners || [];
    if (!owners.length) throw new Error('PQExec: pass the wallet\'s current owners (wallet.getOwners())');
    if (owners.some((o) => BigInt(o) === BigInt(p.executor))) throw new Error('PQExec: the executor is already an owner');
    const ecdsaSigners = p.ecdsaSigners || owners;
    const ecdsaThreshold = p.ecdsaThreshold || p.walletThreshold;
    if (!ecdsaThreshold) throw new Error('PQExec: the safe default is hybrid; pass walletThreshold or ecdsaThreshold');
    const cfg = configureData({ keys: p.keys, threshold: p.threshold, ecdsaSigners, ecdsaThreshold });
    const targets = [], datas = [];
    const call = (to, data) => { targets.push(to); datas.push(data); };
    call(p.executor, cfg.data);
    call(p.wallet, viem.encodeFunctionData({ abi: WALLET_ABI, functionName: 'setExecutor', args: [p.executor] }));
    // The executor locks the wallet from LIVE state (it reads getOwners()
    // itself), so an owner list left short in this proposal cannot leave
    // anyone behind with sole ECDSA control — and cancels the pending
    // wallet-queue entries in the same call.
    call(p.executor, viem.encodeFunctionData({ abi: ABI, functionName: 'lockSelf', args: [ascending(p.pending)] }));
    return {
      to: p.wallet,
      value: 0,
      keys: cfg.keys,
      data: viem.encodeFunctionData({ abi: WALLET_ABI, functionName: 'batch', args: [targets, targets.map(() => 0), datas] }),
    };
  }

  // ── deployments ───────────────────────────────────────────────────────
  // CreateX CREATE3 addresses (script/DeployPQ.s.sol): deterministic from the
  // deployer and salt, the same on every chain, so they are known before
  // deployment. The interface offers post-quantum features on a chain only
  // when the executor here has code there; until then this is inert.
  // Sepolia: deployed 2026-11-30, code hashes checked against this build.
  const DEPLOYMENTS = {
    // Ethereum and Sepolia: the same PQExecutor and SLH-DSA verifier, at the
    // same addresses (CREATE3), identical bytecode. SLH-DSA is the only scheme
    // this interface offers.
    1: {
      executor: '0x00000030d983b5fB0C3d5A5554C9Ae0E77D95416',
      verifiers: { slhdsa: '0x837022dC1B516D91b3265b98E2d8aD4CF2d37b7a' },
    },
    11155111: {
      executor: '0x00000030d983b5fB0C3d5A5554C9Ae0E77D95416',
      verifiers: { slhdsa: '0x837022dC1B516D91b3265b98E2d8aD4CF2d37b7a' },
    },
  };

  /** The deployment for a chain, or null if post-quantum isn't offered there. */
  function deployment(chainId) {
    const d = DEPLOYMENTS[Number(chainId)];
    return d && d.executor ? d : null;
  }

  // ── key registry ──────────────────────────────────────────────────────
  // Owners publish the hash-based public key they will use (db pq_keys),
  // each with an EIP-712 PQKey attestation signed by their wallet over the
  // vault's own domain. The service checks it on the way in; this file checks
  // it again on the way out, because a key put into an upgrade on the
  // database's word could be an attacker's.

  const PQ_KEY_TYPES = { PQKey: [
    { name: 'vault', type: 'address' }, { name: 'verifier', type: 'address' },
    { name: 'publicKey', type: 'bytes' }, { name: 'issuedAt', type: 'uint64' },
  ] };

  /** Typed data an owner signs to register a key: { domain, types, primaryType, message }. */
  function keyAttestationTypedData(p) {
    const vault = String(p.wallet).toLowerCase();
    return {
      domain: { name: 'Multisig', version: '1', chainId: Number(p.chainId), verifyingContract: vault },
      types: PQ_KEY_TYPES,
      primaryType: 'PQKey',
      message: { vault, verifier: String(p.verifier).toLowerCase(), publicKey: String(p.publicKey).toLowerCase(), issuedAt: p.issuedAt },
    };
  }

  /**
   * Checks one registry row: the attestation recovers to the row's owner, that
   * owner is one of `owners` (read from chain, not the database), and the
   * verifier is one this chain's deployment lists. Returns false, never throws.
   */
  function verifyKeyAttestation(row, ctx) {
    try {
      const allowed = Object.values(ctx.verifiers || {}).map((a) => String(a).toLowerCase());
      const owner = String(row.owner).toLowerCase();
      if (!ctx.owners.some((o) => String(o).toLowerCase() === owner)) return false;
      if (!allowed.includes(String(row.verifier).toLowerCase())) return false;
      const t = keyAttestationTypedData({
        chainId: ctx.chainId, wallet: ctx.wallet, verifier: row.verifier, publicKey: row.public_key, issuedAt: Number(row.issued_at),
      });
      const signer = recoverAddress(hashTyped(t), row.attestation);
      return signer.toLowerCase() === owner;
    } catch (e) {
      return false;
    }
  }

  /**
   * The upgrade a wallet's owners can propose once each has registered a key.
   * Every row is re-verified; it refuses unless EVERY current owner has a valid
   * key, so nobody is silently left out of the post-quantum key set. The
   * post-quantum threshold and the hybrid ECDSA set default to the wallet's own
   * threshold and owners. Returns { plan, keys, missing } — plan is null while
   * any owner is missing.
   */
  function upgradeFromRegistry(p) {
    const d = p.deployment;
    if (!d) throw new Error('PQExec: post-quantum is not offered on this chain');
    const ctx = { chainId: p.chainId, wallet: p.wallet, owners: p.owners, verifiers: d.verifiers };
    const byOwner = {};
    for (const row of p.rows || []) {
      if (verifyKeyAttestation(row, ctx)) byOwner[String(row.owner).toLowerCase()] = row;
    }
    const missing = p.owners.filter((o) => !byOwner[String(o).toLowerCase()]);
    if (missing.length) return { plan: null, keys: [], missing };
    const keys = p.owners.map((o) => {
      const r = byOwner[String(o).toLowerCase()];
      return { verifier: r.verifier, publicKey: r.public_key, owner: String(o).toLowerCase() };
    });
    const plan = safeDefaultUpgrade({
      wallet: p.wallet, executor: d.executor, owners: p.owners, walletThreshold: p.walletThreshold,
      keys, threshold: Math.min(p.walletThreshold, MAX_THRESHOLD), pending: p.pending || [],
    });
    return { plan, keys: plan.keys, missing: [] };
  }

  // ── operating a locked wallet ─────────────────────────────────────────
  // Proposals live in the coordination database (pq_proposals, with
  // pq_signatures), admitted by the service only after it has checked the
  // first signature on chain. None of that is believed here: the digest is
  // recomputed from the row's own fields, and every signature is verified
  // against keys and signers read from the chain before it counts.

  /** Typed data a proposal row signs, from its own fields. ctx: { chainId, executor, multisig }. */
  function proposalTypedData(row, ctx) {
    const base = { chainId: Number(ctx.chainId), executor: ctx.executor, multisig: ctx.multisig, epoch: Number(row.epoch) };
    switch (row.kind) {
      case 'execute':
        return executeTypedData({
          ...base, target: row.target, value: String(row.value), data: row.call_data,
          nonce: Number(row.nonce), deadline: Number(row.deadline), minGas: Number(row.min_gas || 0),
        });
      case 'cancel': return cancelTypedData({ ...base, hashes: row.hashes, deadline: Number(row.deadline) });
      case 'cancelWallet': return cancelWalletTypedData({ ...base, txHashes: row.hashes, deadline: Number(row.deadline) });
      case 'lock': return lockTypedData({ ...base, txHashes: row.hashes || [], deadline: Number(row.deadline) });
      default: throw new Error('PQExec: unknown proposal kind');
    }
  }

  /** The digest a stored proposal row signs, from its own fields. */
  function proposalDigest(row, ctx) {
    return hashTyped(proposalTypedData(row, ctx));
  }

  function bytesOf(h) {
    if (typeof h !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(h)) throw new Error('PQExec: bad hex');
    const b = new Uint8Array((h.length - 2) / 2);
    for (let i = 0; i < b.length; i++) b[i] = parseInt(h.substr(2 + 2 * i, 2), 16);
    return b;
  }

  /**
   * The signatures on a proposal that verify here, against chain state:
   * state = { keys: [{ verifier, id, publicKey }], ecdsaSigners: [address] }.
   * A post-quantum signature counts only for an SLH-DSA key (the scheme this
   * interface signs with), only if its stored signer is that key's id, and
   * only if it verifies; an ECDSA one only if it recovers to its stored signer
   * and that signer is in the on-chain hybrid set. libs = { SlhDsa }, with
   * SlhDsa.ready already awaited: before that, verify throws, which counts
   * every post-quantum signature as unverified.
   * Returns { pq: [{ keyIndex, signature }], ecdsa: [{ signer, signature }] }.
   */
  function verifiedSignatures(sigs, digest, state, dep, libs) {
    const out = { pq: [], ecdsa: [] };
    const slh = String(dep.verifiers.slhdsa).toLowerCase();
    const signers = (state.ecdsaSigners || []).map((a) => String(a).toLowerCase());
    const seenKey = new Set(), seenSigner = new Set();
    for (const s of sigs || []) {
      try {
        if (s.kind === 'pq') {
          const i = Number(s.key_index);
          const k = state.keys[i];
          if (!k || seenKey.has(i)) continue;
          if (String(k.verifier).toLowerCase() !== slh) continue;
          if (String(s.signer).toLowerCase() !== String(k.id).toLowerCase()) continue;
          if (!libs.SlhDsa.verify(bytesOf(k.publicKey), bytesOf(digest), bytesOf(s.signature))) continue;
          seenKey.add(i);
          out.pq.push({ keyIndex: i, signature: s.signature });
        } else if (s.kind === 'ecdsa') {
          const who = recoverAddress(digest, s.signature).toLowerCase();
          if (who !== String(s.signer).toLowerCase() || !signers.includes(who) || seenSigner.has(who)) continue;
          seenSigner.add(who);
          out.ecdsa.push({ signer: who, signature: s.signature });
        }
      } catch (e) { /* an unverifiable signature simply does not count */ }
    }
    return out;
  }

  /**
   * A submittable bundle from verified signatures, or how many are missing.
   * state = { threshold, ecdsaThreshold }. Returns
   * { ready, sigs: [{ key, signature }], ecdsa: hex, needPQ, needECDSA }.
   */
  function bundleFrom(verified, state) {
    const pq = verified.pq.slice().sort((a, b) => a.keyIndex - b.keyIndex).slice(0, Number(state.threshold));
    const ec = verified.ecdsa.slice().sort((a, b) => (BigInt(a.signer) < BigInt(b.signer) ? -1 : 1)).slice(0, Number(state.ecdsaThreshold));
    const needPQ = Math.max(0, Number(state.threshold) - pq.length);
    const needECDSA = Math.max(0, Number(state.ecdsaThreshold) - ec.length);
    return {
      ready: needPQ === 0 && needECDSA === 0,
      sigs: pq.map((x) => ({ key: x.keyIndex, signature: x.signature })),
      ecdsa: ec.length ? root.HashSig.packEcdsa(ec.map((x) => ({ signer: x.signer, signature: x.signature }))) : '0x',
      needPQ, needECDSA,
    };
  }

  /** Calldata to submit a proposal with a ready bundle. */
  function submitData(row, multisig, bundle) {
    switch (row.kind) {
      case 'execute':
        return viem.encodeFunctionData({ abi: ABI, functionName: 'execute', args: [multisig, row.target, String(row.value), row.call_data, Number(row.deadline), Number(row.min_gas || 0), bundle.sigs, bundle.ecdsa] });
      case 'cancel': return viem.encodeFunctionData({ abi: ABI, functionName: 'cancel', args: [multisig, row.hashes, Number(row.deadline), bundle.sigs, bundle.ecdsa] });
      case 'cancelWallet': return viem.encodeFunctionData({ abi: ABI, functionName: 'cancelWallet', args: [multisig, row.hashes, Number(row.deadline), bundle.sigs, bundle.ecdsa] });
      case 'lock': return viem.encodeFunctionData({ abi: ABI, functionName: 'lockWallet', args: [multisig, row.hashes || [], Number(row.deadline), bundle.sigs, bundle.ecdsa] });
      default: throw new Error('PQExec: unknown proposal kind');
    }
  }

  /** Calldata to release a matured execute entry (permissionless). */
  function executeQueuedData(row, multisig) {
    return viem.encodeFunctionData({ abi: ABI, functionName: 'executeQueued', args: [
      multisig, row.target, String(row.value), row.call_data, Number(row.nonce), Number(row.epoch), Number(row.deadline),
      Number(row.min_gas || 0),
    ] });
  }

  root.PQExec = {
    ABI, WALLET_ABI, FACTORY_ABI, MAX_KEYS, MAX_THRESHOLD,
    keyId, sortKeys, bundle, configureData,
    executeTypedData, cancelTypedData, cancelWalletTypedData, lockTypedData,
    executeDigest: (p) => hashTyped(executeTypedData(p)),
    lockDigest: (p) => hashTyped(lockTypedData(p)),
    cancelDigest: (p) => hashTyped(cancelTypedData(p)),
    cancelWalletDigest: (p) => hashTyped(cancelWalletTypedData(p)),
    packEcdsa: (entries) => root.HashSig.packEcdsa(entries),
    safeDefaultNewWallet, safeDefaultUpgrade, walletSalt,
    DEPLOYMENTS, deployment, PQ_KEY_TYPES, keyAttestationTypedData, verifyKeyAttestation, upgradeFromRegistry,
    proposalTypedData, proposalDigest, verifiedSignatures, bundleFrom, submitData, executeQueuedData, ascending,
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
