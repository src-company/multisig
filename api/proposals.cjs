'use strict';

// The same pinned crypto implementation used by the dapp, without an npm install.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createHmac } = require('node:crypto');
const { createServer } = require('node:http');
const context = vm.createContext({ TextEncoder, TextDecoder, Uint8Array });
context.window = context;
vm.runInContext(fs.readFileSync(path.join(__dirname, '../dapp/viem.min.js'), 'utf8'), context);
const { viem, ox } = context;
// The EIP-712 digest, with the primary type found the way ethers found it: the
// one type no other type refers to. Every type set here has exactly one.
function typedHash(domain, types, message) {
  const used = new Set(Object.values(types).flat().map(f => f.type.replace(/(\[\d*\])+$/, '')));
  const roots = Object.keys(types).filter(k => !used.has(k));
  if (roots.length !== 1) throw new Error('EIP-712 types name no single primary type');
  return viem.hashTypedData({ domain, types, primaryType: roots[0], message });
}
// Synchronous, unlike viem's, and checksummed like the dapp's.
function recoverAddress(digest, signature) {
  return viem.getAddress(ox.Secp256k1.recoverAddress({ payload: digest, signature: ox.Signature.fromHex(signature) }));
}
// encode/decode by function name over a parsed ABI, as the call sites read.
function abiCodec(abi) {
  return {
    abi,
    encodeFunctionData: (functionName, args = []) => viem.encodeFunctionData({ abi, functionName, args }),
    decodeFunctionResult: (functionName, data) => {
      const r = viem.decodeFunctionResult({ abi, functionName, data });
      const outs = viem.getAbiItem({ abi, name: functionName }).outputs;
      return outs.length === 1 ? [r] : r;
    },
  };
}
// The same code that makes a handle in the dapp is what checks one here.
const btcContext = vm.createContext({ TextEncoder, TextDecoder, Uint8Array, crypto: globalThis.crypto });
btcContext.globalThis = btcContext;
for (const file of ['btc.min.js', 'bitcoin.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '../dapp', file), 'utf8'), btcContext);
const BitcoinVault = btcContext.BitcoinVault;
const TYPES = { Execute: [
  { name: 'target', type: 'address' }, { name: 'value', type: 'uint256' },
  { name: 'data', type: 'bytes' }, { name: 'nonce', type: 'uint32' },
] };
// Metadata is not a vault operation and must never be confused for one: this is
// a distinct primary type, so an Execute signature can never be replayed as a
// rename and a rename can never be replayed as a transaction. `subject` is the
// owner a label belongs to, or the zero address when the value is a vault name.
const META_TYPES = { Metadata: [
  { name: 'vault', type: 'address' }, { name: 'subject', type: 'address' },
  { name: 'value', type: 'string' }, { name: 'issuedAt', type: 'uint64' },
] };
// Retracting a signature is not a metadata edit and must not share its type: a
// signature over one must never be presentable as the other.
const ACTION_TYPES = { Action: [
  { name: 'vault', type: 'address' }, { name: 'action', type: 'string' },
  { name: 'txHash', type: 'bytes32' }, { name: 'issuedAt', type: 'uint64' },
] };
// Proving an address in order to READ. A fourth primary type, unrelated to any
// vault, so a session signature cannot be presented as an operation on one.
// An owner's claim that a hash-based public key is theirs, for PQExecutor. A
// fourth primary type under the vault's own domain, so it cannot be presented
// as a transaction, a rename or an action, nor any of those as it.
const PQ_KEY_TYPES = { PQKey: [
  { name: 'vault', type: 'address' }, { name: 'verifier', type: 'address' },
  { name: 'publicKey', type: 'bytes' }, { name: 'issuedAt', type: 'uint64' },
] };
const SESSION_TYPES = { Session: [
  { name: 'address', type: 'address' }, { name: 'issuedAt', type: 'uint64' },
] };
// How long a read session lasts. Long enough that an operator is not re-prompted
// while working, short enough that a token lifted off a machine stops being
// useful the same afternoon. It grants reading, never writing: every write is
// verified on its own terms regardless of any session.
const SESSION_TTL_SECONDS = 3600;
const ZERO = '0x0000000000000000000000000000000000000000';
// A signature that never expires is a standing permission to rewrite a label.
// Five minutes is long enough for a hardware wallet to be found and confirmed,
// and short enough that a captured one is worthless by the time it is read. A
// replay inside the window rewrites the same field with the same value.
const META_WINDOW_SECONDS = 300;
const iface = abiCodec(viem.parseAbi([
  'function isOwner(address) view returns (bool)',
  'function approved(address,bytes32) view returns (bool)',
  'function threshold() view returns (uint16)',
  'function ownerCount() view returns (uint16)',
  // Reconciliation reads both of these, and needs both. See verifyReconcile.
  'function nonce() view returns (uint32)',
  'function queued(bytes32) view returns (uint256)',
  // Registration derives the whole vault record from these rather than
  // accepting one. An address with no code answers none of them.
  'function getOwners() view returns (address[])',
  'function delay() view returns (uint32)',
  'function executor() view returns (address)',
  // Confirming an execution reads this out of the receipt. The vault emits it,
  // so it is proof regardless of who sent the transaction or whether it came
  // through an executor module.
  'event ExecutionSuccess(bytes32 indexed txHash, uint256 nonce)',
]));
const EXECUTION_SUCCESS_TOPIC = viem.keccak256(viem.stringToHex('ExecutionSuccess(bytes32,uint256)'));
const BODY_LIMIT = 72 * 1024;
// PostgREST serialises a `numeric` column as a bare JSON number, and a wei
// amount is routinely larger than the 2^53 a double can hold exactly. Response
// .json() rounds it before any of this code sees it, and the rounded figure is
// not a cosmetic difference here: every digest this service rebuilds from a
// stored proposal is rebuilt from its `value`, so a rounded one hashes to a
// different Execute digest than the owner signed over. The signature then
// recovers to a stranger and is refused as not matching its signer — while the
// proposer's own signature, checked at propose time against the exact string in
// the request rather than against the stored row, verified fine. The visible
// symptom was a vault where the first signature stuck and no second one ever
// could, on any proposal whose value exceeded 2^53 wei. A MAX send produces
// exactly such a figure, because it sends the raw balance rather than a rounded
// one.
//
// Quote those two columns before parsing, so they arrive as strings and keep
// every digit. The same regex and the same reasoning as the dapp's pgJson (see
// _PG_BIGNUM in dapp/index.html) — the two have to agree about the digest or
// nothing either of them signs can be checked by the other.
//
// Scoped to the keys that are `numeric` in the schema and to runs of 16+ digits,
// so nothing else in a response is touched. A JSON-RPC reply carries its numbers
// as hex strings and is unaffected.
const PG_BIGNUM = /([{,]\s*)"(value|salt)"(\s*:\s*)(-?\d{16,})(?=\s*[,}])/g;
function parsePgJson(text) {
  return JSON.parse(String(text).replace(PG_BIGNUM, '$1"$2"$3"$4"'));
}
class RequestError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
function check(ok, message) { if (!ok) throw new RequestError(400, message); }
function senderSlot(address) {
  return '0x' + address.slice(2).toLowerCase().padStart(64, '0') + '0'.repeat(64) + '00';
}

// No caller-controlled URLs, owner lists, or JWTs enter this boundary.
async function verifyProposal(input, { getWallet, readVault }) {
  check(input && typeof input === 'object' && !Array.isArray(input), 'Expected a proposal');
  check(typeof input.p_wallet_id === 'string' && /^[0-9a-f-]{36}$/i.test(input.p_wallet_id), 'Invalid wallet id');
  check(Number.isInteger(input.p_chain_id) && input.p_chain_id > 0, 'Invalid chain id');
  check(Number.isInteger(input.p_nonce) && input.p_nonce >= 0 && input.p_nonce <= 2147483647, 'Invalid nonce');
  check(typeof input.p_target === 'string' && /^0x[0-9a-f]{40}$/i.test(input.p_target), 'Invalid target');
  check(typeof input.p_value === 'string' && /^(0|[1-9][0-9]{0,77})$/.test(input.p_value), 'Value must be an integer string');
  check(BigInt(input.p_value) < (1n << 256n), 'Value exceeds uint256');
  check(typeof input.p_call_data === 'string' && /^0x([0-9a-f]{2})*$/i.test(input.p_call_data) && input.p_call_data.length <= 65536, 'Invalid calldata');
  check(typeof input.p_tx_hash === 'string' && /^0x[0-9a-f]{64}$/i.test(input.p_tx_hash), 'Invalid transaction hash');
  check(typeof input.p_proposed_by === 'string' && /^0x[0-9a-f]{40}$/i.test(input.p_proposed_by), 'Invalid proposer');
  check(input.p_description == null || (typeof input.p_description === 'string' && input.p_description.length <= 512), 'Description is too long');
  check(typeof input.p_signature === 'string' && /^0x[0-9a-f]{130}$/i.test(input.p_signature), 'A proposer signature is required');
  const sigType = input.p_sig_type || 'ecdsa';
  check(sigType === 'ecdsa' || sigType === 'approval', 'Unsupported signature type');

  const wallet = await getWallet(input.p_wallet_id);
  check(wallet && wallet.chain_id === input.p_chain_id && /^0x[0-9a-f]{40}$/i.test(wallet.address), 'Wallet or chain does not match');
  const proposer = input.p_proposed_by.toLowerCase();
  const hash = typedHash(
    { name: 'Multisig', version: '1', chainId: wallet.chain_id, verifyingContract: wallet.address.toLowerCase() },
    TYPES,
    { target: input.p_target.toLowerCase(), value: input.p_value, data: input.p_call_data, nonce: input.p_nonce },
  );
  check(hash === input.p_tx_hash.toLowerCase(), 'Transaction hash does not match the proposal');
  if (sigType === 'ecdsa') {
    check(/(1b|1c)$/i.test(input.p_signature), 'Noncanonical signature');
    let recovered;
    try { recovered = recoverAddress(hash, input.p_signature); } catch (_) {}
    check(recovered && recovered.toLowerCase() === proposer, 'Signature does not match the proposer');
  } else {
    // A sender slot alone proves nothing. Only the vault's approved mapping does.
    check(input.p_signature.toLowerCase() === senderSlot(proposer), 'Invalid approval slot');
  }
  const state = await readVault(wallet.chain_id, wallet.address.toLowerCase(), proposer, hash, sigType);
  if (!state.isOwner) throw new RequestError(403, 'Proposer is not a current on-chain owner');
  if (sigType === 'approval' && !state.approved) throw new RequestError(403, 'Transaction has not been approved on chain');
  check(Number.isInteger(input.p_threshold) && input.p_threshold >= state.threshold && input.p_threshold <= state.ownerCount,
    'Invalid proposal threshold');
  return {
    p_wallet_id: input.p_wallet_id, p_chain_id: wallet.chain_id, p_nonce: input.p_nonce,
    p_target: input.p_target.toLowerCase(), p_value: input.p_value, p_call_data: input.p_call_data.toLowerCase(),
    p_tx_hash: hash, p_threshold: input.p_threshold, p_proposed_by: proposer,
    p_description: input.p_description ?? null, p_signature: input.p_signature.toLowerCase(), p_sig_type: sigType,
  };
}

// No caller-controlled URLs, owner lists, or JWTs enter this boundary either.
// The signer is recovered, never supplied, and ownership is settled by the vault.
async function verifyMetadata(input, { getWallet, readOwner }, now = Date.now()) {
  check(input && typeof input === 'object' && !Array.isArray(input), 'Expected a metadata change');
  check(typeof input.wallet_id === 'string' && /^[0-9a-f-]{36}$/i.test(input.wallet_id), 'Invalid wallet id');
  check(input.kind === 'name' || input.kind === 'label', 'Unsupported metadata field');
  check(typeof input.signature === 'string' && /^0x[0-9a-f]{130}$/i.test(input.signature), 'An owner signature is required');
  check(/(1b|1c)$/i.test(input.signature), 'Noncanonical signature');
  check(Number.isInteger(input.issued_at) && input.issued_at > 0, 'Invalid issue time');
  // Both directions. A future timestamp would otherwise buy an unbounded window.
  check(Math.abs(Math.floor(now / 1000) - input.issued_at) <= META_WINDOW_SECONDS, 'Signature has expired');
  // The column ceilings in schema.sql, enforced before the write rather than as
  // a constraint violation the operator would see as a failed save.
  const limit = input.kind === 'name' ? 128 : 64;
  check(typeof input.value === 'string' && input.value.length <= limit, 'Value is too long');
  // A label is written against one owner; a name belongs to the vault itself.
  const subject = input.kind === 'label' ? input.subject : ZERO;
  check(typeof subject === 'string' && /^0x[0-9a-f]{40}$/i.test(subject), 'Invalid subject address');

  const wallet = await getWallet(input.wallet_id);
  check(wallet && /^0x[0-9a-f]{40}$/i.test(wallet.address), 'Wallet does not match');
  const vault = wallet.address.toLowerCase();
  const hash = typedHash(
    { name: 'Multisig', version: '1', chainId: wallet.chain_id, verifyingContract: vault },
    META_TYPES,
    { vault, subject: subject.toLowerCase(), value: input.value, issuedAt: input.issued_at },
  );
  let signer;
  try { signer = recoverAddress(hash, input.signature); } catch (_) {}
  check(signer, 'Signature could not be recovered');
  signer = signer.toLowerCase();

  // The database owner list is not proof; the vault is. Same rule as a proposal.
  if (!await readOwner(wallet.chain_id, vault, signer)) {
    throw new RequestError(403, 'Signer is not a current on-chain owner');
  }

  return input.kind === 'name'
    ? { fn: 'set_wallet_name', args: { p_wallet_id: input.wallet_id, p_name: input.value } }
    : { fn: 'set_owner_label', args: { p_wallet_id: input.wallet_id, p_address: subject.toLowerCase(), p_label: input.value } };
}

// An owner publishing the hash-based public key they will sign with under
// PQExecutor. The signer is recovered from a PQKey attestation and must be a
// current on-chain owner; the row is keyed to that recovered owner, never to a
// supplied one, so nobody can register a key in an owner's name. Clients
// re-verify the stored attestation before using the key, so this is admission
// control, not the boundary.
async function verifyPQKey(input, { getWallet, readOwner }, now = Date.now()) {
  check(input && typeof input === 'object' && !Array.isArray(input), 'Expected a key registration');
  check(typeof input.wallet_id === 'string' && /^[0-9a-f-]{36}$/i.test(input.wallet_id), 'Invalid wallet id');
  check(typeof input.verifier === 'string' && /^0x[0-9a-f]{40}$/i.test(input.verifier), 'Invalid verifier address');
  check(typeof input.public_key === 'string' && /^0x([0-9a-f]{2}){1,256}$/i.test(input.public_key), 'Invalid public key');
  check(typeof input.signature === 'string' && /^0x[0-9a-f]{130}$/i.test(input.signature), 'An owner signature is required');
  check(/(1b|1c)$/i.test(input.signature), 'Noncanonical signature');
  check(Number.isInteger(input.issued_at) && input.issued_at > 0, 'Invalid issue time');
  check(Math.abs(Math.floor(now / 1000) - input.issued_at) <= META_WINDOW_SECONDS, 'Signature has expired');

  const wallet = await getWallet(input.wallet_id);
  check(wallet && /^0x[0-9a-f]{40}$/i.test(wallet.address), 'Wallet does not match');
  const vault = wallet.address.toLowerCase();
  const verifier = input.verifier.toLowerCase();
  const publicKey = input.public_key.toLowerCase();
  const hash = typedHash(
    { name: 'Multisig', version: '1', chainId: wallet.chain_id, verifyingContract: vault },
    PQ_KEY_TYPES,
    { vault, verifier, publicKey, issuedAt: input.issued_at },
  );
  let signer;
  try { signer = recoverAddress(hash, input.signature); } catch (_) {}
  check(signer, 'Signature could not be recovered');
  signer = signer.toLowerCase();
  if (!await readOwner(wallet.chain_id, vault, signer)) {
    throw new RequestError(403, 'Signer is not a current on-chain owner');
  }
  return { fn: 'put_pq_key', args: {
    p_wallet_id: input.wallet_id, p_owner: signer, p_verifier: verifier, p_public_key: publicKey,
    p_issued_at: input.issued_at, p_attestation: input.signature.toLowerCase(),
  } };
}

// ── Post-quantum (PQExecutor) proposals ──────────────────────────────────
//
// The coordination rows for PQExecutor actions: a proposal and the signatures
// collected on it, until enough exist to submit. Each digest is the module's
// own EIP-712 digest (domain PQExecutor/1 at the executor), rebuilt here from
// the exact fields stored, so a row can only ever carry signatures over what
// it says. Every signature is checked against the chain before admission:
// a post-quantum one by the key's own verifier contract, an ECDSA one against
// the module's hybrid signer set. Like every other write here this is
// admission control; the module re-verifies everything at submission.
//
// The four typed-data shapes are dapp/pqexecutor.js's, field for field, and
// test/pqproposals.test.js holds the two to the same digests.
const PQ_EXECUTE_TYPES = { PQExecute: [
  { name: 'multisig', type: 'address' }, { name: 'target', type: 'address' },
  { name: 'value', type: 'uint256' }, { name: 'data', type: 'bytes' }, { name: 'nonce', type: 'uint32' },
  { name: 'epoch', type: 'uint32' }, { name: 'deadline', type: 'uint48' }, { name: 'minGas', type: 'uint64' },
] };
const PQ_CANCEL_TYPES = { PQCancel: [
  { name: 'multisig', type: 'address' }, { name: 'hashes', type: 'bytes32[]' }, { name: 'epoch', type: 'uint32' },
  { name: 'deadline', type: 'uint48' },
] };
const PQ_CANCEL_WALLET_TYPES = { PQCancelWallet: [
  { name: 'multisig', type: 'address' }, { name: 'txHashes', type: 'bytes32[]' }, { name: 'epoch', type: 'uint32' },
  { name: 'deadline', type: 'uint48' },
] };
const PQ_LOCK_TYPES = { PQLockWallet: [
  { name: 'multisig', type: 'address' }, { name: 'txHashes', type: 'bytes32[]' },
  { name: 'epoch', type: 'uint32' }, { name: 'deadline', type: 'uint48' },
] };
// The PQExecutor this service will admit proposals for, per chain. A wallet
// whose executor() is anything else is refused, and nothing it says is used:
// configs and keys are read from the configured address, never from whatever
// the wallet names.
const DEFAULT_PQ_EXECUTORS = { 1: '0x00000030d983b5fB0C3d5A5554C9Ae0E77D95416', 11155111: '0x00000030d983b5fB0C3d5A5554C9Ae0E77D95416' };
// How far ahead of the module's nonce a proposal may sit. A queue of proposals
// is legitimate; an unbounded one is free storage.
const PQ_NONCE_WINDOW = 64;
// The largest signature any verifier is expected to take (an SLH-DSA-128s
// signature is 7,856 bytes); the column allows the same.
const PQ_SIG_MAX_BYTES = 16384;
// /pq-proposal can carry a full 32 KiB calldata (65,536 hex chars) and a
// 16 KiB signature (32,770 hex chars) at once, which the general 72 KiB limit
// does not admit. Only these two routes get the larger limit.
const PQ_BODY_LIMIT = 128 * 1024;
const PQ_ROUTES = ['/pq-proposal', '/pq-signature'];
// Proposal-field names per kind, so a field belonging to another kind is refused.
const PQ_KIND_FIELDS = {
  execute: ['nonce', 'deadline', 'min_gas', 'target', 'value', 'call_data'],
  lock: ['deadline', 'hashes'],
  cancel: ['deadline', 'hashes'],
  cancelWallet: ['deadline', 'hashes'],
};
const PQ_ALL_FIELDS = ['nonce', 'deadline', 'min_gas', 'target', 'value', 'call_data', 'hashes'];
// A signed gas floor above the per-transaction cap (EIP-7825) could never be met.
const PQ_MIN_GAS_MAX = 2 ** 24;
const pqIface = abiCodec(viem.parseAbi([
  'function configs(address multisig) view returns (uint16 threshold, uint32 nonce, uint32 epoch, uint16 ecdsaThreshold)',
  'function getKeys(address multisig) view returns ((address verifier, bytes32 id, bytes publicKey, bytes32 codehash)[])',
  'function isEcdsaSigner(address multisig, address signer) view returns (bool)',
  'function verify(bytes publicKey, bytes32 digest, bytes signature) view returns (bool ok, uint256 oneTime)',
]));

// The proposal fields for one kind, validated and normalised. Used on the
// request (for /pq-proposal) and on the stored row (for /pq-signature), so the
// two are held to one shape. Fields of another kind must be absent (or null).
function pqFields(src) {
  check(Object.hasOwn(PQ_KIND_FIELDS, String(src.kind)), 'Unsupported proposal kind');
  const kind = src.kind;
  const own = PQ_KIND_FIELDS[kind];
  for (const f of PQ_ALL_FIELDS) {
    if (!own.includes(f)) check(src[f] == null, `Unexpected field ${f} for ${kind}`);
  }
  const u32 = v => Number.isInteger(v) && v >= 0 && v <= 2147483647;
  check(u32(src.epoch), 'Invalid epoch');
  const out = { kind, epoch: src.epoch, nonce: null, deadline: null, min_gas: null, target: null, value: null, call_data: null, hashes: null };
  if (kind === 'execute') {
    check(u32(src.nonce), 'Invalid nonce');
    out.nonce = src.nonce;
    const g = src.min_gas == null ? 0 : src.min_gas;
    check(Number.isInteger(g) && g >= 0 && g <= PQ_MIN_GAS_MAX, 'Invalid minimum gas');
    out.min_gas = g;
  }
  // Every kind carries a signed deadline.
  check(Number.isInteger(src.deadline) && src.deadline > 0 && src.deadline < 2 ** 48, 'Invalid deadline');
  out.deadline = src.deadline;
  if (kind === 'execute') {
    check(typeof src.target === 'string' && /^0x[0-9a-f]{40}$/i.test(src.target), 'Invalid target');
    // A decimal string. A stored row's small value can come back from PostgREST
    // as a JSON number (see parsePgJson), which is exact below 2^53.
    const value = typeof src.value === 'number' && Number.isSafeInteger(src.value) && src.value >= 0 && src.fromStore
      ? String(src.value) : src.value;
    check(typeof value === 'string' && /^(0|[1-9][0-9]{0,77})$/.test(value), 'Value must be an integer string');
    check(BigInt(value) < (1n << 256n), 'Value exceeds uint256');
    check(typeof src.call_data === 'string' && /^0x([0-9a-f]{2})*$/i.test(src.call_data) && src.call_data.length <= 65536, 'Invalid calldata');
    Object.assign(out, { target: src.target.toLowerCase(), value, call_data: src.call_data.toLowerCase() });
  }
  if (kind === 'cancel' || kind === 'cancelWallet' || kind === 'lock') {
    // A lock may list no wallet-queue entries; a cancel lists at least one.
    const min = kind === 'lock' ? 0 : 1;
    check(Array.isArray(src.hashes) && src.hashes.length >= min && src.hashes.length <= 64
      && src.hashes.every(h => typeof h === 'string' && /^0x[0-9a-f]{64}$/i.test(h)), 'Invalid hashes');
    out.hashes = src.hashes.map(h => h.toLowerCase());
    // The contract requires the wallet-queue lists strictly ascending.
    if (kind !== 'cancel') {
      for (let i = 1; i < out.hashes.length; i++) {
        check(BigInt(out.hashes[i]) > BigInt(out.hashes[i - 1]), 'Hashes must be strictly ascending');
      }
    }
  }
  return out;
}

// The module's digest for these fields, exactly as dapp/pqexecutor.js builds it.
function pqDigest(f, chainId, executor, multisig) {
  const domain = { name: 'PQExecutor', version: '1', chainId, verifyingContract: executor.toLowerCase() };
  multisig = multisig.toLowerCase();
  switch (f.kind) {
    case 'execute': return typedHash(domain, PQ_EXECUTE_TYPES, {
      multisig, target: f.target, value: f.value, data: f.call_data, nonce: f.nonce, epoch: f.epoch, deadline: f.deadline,
      minGas: f.min_gas });
    case 'cancel': return typedHash(domain, PQ_CANCEL_TYPES, { multisig, hashes: f.hashes, epoch: f.epoch, deadline: f.deadline });
    case 'cancelWallet': return typedHash(domain, PQ_CANCEL_WALLET_TYPES, { multisig, txHashes: f.hashes, epoch: f.epoch, deadline: f.deadline });
    case 'lock': return typedHash(domain, PQ_LOCK_TYPES, { multisig, txHashes: f.hashes, epoch: f.epoch, deadline: f.deadline });
  }
  throw new RequestError(400, 'Unsupported proposal kind');
}

function pqSignatureShape(sig) {
  check(sig && typeof sig === 'object' && !Array.isArray(sig), 'A signature is required');
  if (sig.kind === 'pq') {
    check(Number.isInteger(sig.key_index) && sig.key_index >= 0 && sig.key_index <= 255, 'Invalid key index');
    check(typeof sig.signature === 'string' && /^0x([0-9a-f]{2})+$/i.test(sig.signature)
      && sig.signature.length <= 2 + 2 * PQ_SIG_MAX_BYTES, 'Invalid post-quantum signature');
    return { kind: 'pq', key_index: sig.key_index, signature: sig.signature.toLowerCase() };
  }
  if (sig.kind === 'ecdsa') {
    check(typeof sig.signature === 'string' && /^0x[0-9a-f]{130}$/i.test(sig.signature), 'Invalid ECDSA signature');
    check(/(1b|1c)$/i.test(sig.signature), 'Noncanonical signature');
    return { kind: 'ecdsa', key_index: null, signature: sig.signature.toLowerCase() };
  }
  throw new RequestError(400, 'Unsupported signature kind');
}

// Everything a PQ proposal's admission reads from the chain, and the signature
// check itself. Returns the digest and the signer reference to store: the
// key's id for a post-quantum signature, the recovered address for ECDSA —
// never a supplied one.
async function admitPQ(f, sig, wallet, deps, now) {
  const executors = deps.pqExecutors || DEFAULT_PQ_EXECUTORS;
  const expected = executors[String(wallet.chain_id)];
  if (typeof expected !== 'string' || !/^0x[0-9a-f]{40}$/i.test(expected)) {
    throw new RequestError(403, 'Post-quantum proposals are not offered on this chain');
  }
  const executor = expected.toLowerCase();
  const multisig = wallet.address.toLowerCase();
  // One block: the wallet's executor, and the module's config and keys for it.
  const state = await deps.readPQState(wallet.chain_id, multisig, executor);
  if (String(state.executor || '').toLowerCase() !== executor) {
    throw new RequestError(403, 'The wallet executor is not a configured PQExecutor');
  }
  if (!(state.threshold > 0)) throw new RequestError(409, 'PQExecutor is not configured for this wallet');
  if (f.epoch !== state.epoch) throw new RequestError(409, 'The proposal epoch is not the wallet current epoch');
  if (f.nonce !== null && (f.nonce < state.nonce || f.nonce > state.nonce + PQ_NONCE_WINDOW)) {
    throw new RequestError(409, 'The proposal nonce is outside the wallet nonce window');
  }
  if (f.deadline !== null && f.deadline <= Math.floor(now / 1000)) {
    throw new RequestError(409, 'The proposal deadline has passed');
  }
  const digest = pqDigest(f, wallet.chain_id, executor, multisig);
  if (sig.kind === 'pq') {
    const keys = Array.isArray(state.keys) ? state.keys : [];
    if (sig.key_index >= keys.length) throw new RequestError(403, 'No such post-quantum key for this wallet');
    const key = keys[sig.key_index];
    check(key && /^0x[0-9a-f]{64}$/i.test(key.id || '') && /^0x[0-9a-f]{40}$/i.test(key.verifier || ''), 'Invalid key');
    const ok = await deps.callVerifier(wallet.chain_id, key.verifier, key.publicKey, digest, sig.signature, state.block);
    if (ok !== true) throw new RequestError(403, 'Signature does not verify under that key');
    return { digest, signer: key.id.toLowerCase(), key_index: sig.key_index };
  }
  let recovered;
  try { recovered = recoverAddress(digest, sig.signature); } catch (_) {}
  check(recovered, 'Signature could not be recovered');
  recovered = recovered.toLowerCase();
  if (await deps.readIsEcdsaSigner(wallet.chain_id, executor, multisig, recovered, state.block) !== true) {
    throw new RequestError(403, 'Signer is not in the wallet ECDSA signer set');
  }
  return { digest, signer: recovered, key_index: null };
}

// POST /pq-proposal. The proposal and its first signature, verified together.
// Keys other than the documented ones (a digest, a signer, a function name)
// are never read: the digest is rebuilt, the signer derived, the RPC fixed.
async function verifyPQProposal(input, deps, now = Date.now()) {
  check(input && typeof input === 'object' && !Array.isArray(input), 'Expected a proposal');
  check(typeof input.wallet_id === 'string' && /^[0-9a-f-]{36}$/i.test(input.wallet_id), 'Invalid wallet id');
  const f = pqFields({ ...input, fromStore: false });
  check(input.description == null || (typeof input.description === 'string' && input.description.length <= 256), 'Description is too long');
  const sig = pqSignatureShape(input.signature);

  const wallet = await deps.getWallet(input.wallet_id);
  check(wallet && Number.isInteger(wallet.chain_id) && /^0x[0-9a-f]{40}$/i.test(wallet.address || ''), 'Wallet does not match');
  const { digest, signer, key_index } = await admitPQ(f, sig, wallet, deps, now);
  return { fn: 'put_pq_proposal', args: {
    p_wallet_id: input.wallet_id, p_chain_id: wallet.chain_id, p_kind: f.kind,
    p_nonce: f.nonce, p_epoch: f.epoch, p_deadline: f.deadline, p_min_gas: f.min_gas, p_target: f.target,
    p_value: f.value, p_call_data: f.call_data, p_hashes: f.hashes, p_digest: digest,
    p_description: input.description ?? null,
    p_sig_kind: sig.kind, p_signer: signer, p_key_index: key_index, p_signature: sig.signature,
  } };
}

// POST /pq-signature. Every proposal field comes from the stored row; the
// request contributes the proposal id and the signature, nothing else.
async function verifyPQSignature(input, deps, now = Date.now()) {
  check(input && typeof input === 'object' && !Array.isArray(input), 'Expected a signature');
  check(typeof input.proposal_id === 'string' && /^[0-9a-f-]{36}$/i.test(input.proposal_id), 'Invalid proposal id');
  const sig = pqSignatureShape(input.signature);

  const p = await deps.getPQProposal(input.proposal_id);
  check(p && Number.isInteger(p.chain_id) && /^0x[0-9a-f]{40}$/i.test(p.address || ''), 'Proposal not found');
  let f;
  try { f = pqFields({ ...p, fromStore: true }); } catch (_) { throw new RequestError(409, 'Stored proposal is malformed'); }
  const { digest, signer, key_index } = await admitPQ(f, sig, { chain_id: p.chain_id, address: p.address }, deps, now);
  // The stored digest is the row's identity. One its own fields do not rebuild
  // is a row nobody verified, and lends no authority to a signature.
  if (String(p.digest || '').toLowerCase() !== digest) throw new RequestError(409, 'Stored proposal does not match its digest');
  return { fn: 'put_pq_signature', args: {
    p_proposal_id: input.proposal_id, p_kind: sig.kind, p_signer: signer,
    p_key_index: key_index, p_signature: sig.signature,
  } };
}

// Retracting one's own signature from a live proposal. The signer is recovered,
// never supplied, and the row deleted is the recovered signer's own — so this
// cannot be used to strip a co-signer, which the RPC it replaces allowed.
async function verifyAction(input, { getProposal, readOwner }, now = Date.now()) {
  check(input && typeof input === 'object' && !Array.isArray(input), 'Expected an action');
  check(typeof input.tx_id === 'string' && /^[0-9a-f-]{36}$/i.test(input.tx_id), 'Invalid transaction id');
  check(input.action === 'unsign', 'Unsupported action');
  check(typeof input.signature === 'string' && /^0x[0-9a-f]{130}$/i.test(input.signature), 'An owner signature is required');
  check(/(1b|1c)$/i.test(input.signature), 'Noncanonical signature');
  check(Number.isInteger(input.issued_at) && input.issued_at > 0, 'Invalid issue time');
  check(Math.abs(Math.floor(now / 1000) - input.issued_at) <= META_WINDOW_SECONDS, 'Signature has expired');

  // The vault and the digest come from the stored proposal, not the request, so
  // a signature cannot be aimed at a different vault than the one it names.
  const proposal = await getProposal(input.tx_id);
  check(proposal && /^0x[0-9a-f]{40}$/i.test(proposal.address || ''), 'Proposal not found');
  check(/^0x[0-9a-f]{64}$/i.test(proposal.tx_hash || ''), 'Proposal has no transaction hash');
  const vault = proposal.address.toLowerCase();
  const txHash = proposal.tx_hash.toLowerCase();
  const hash = typedHash(
    { name: 'Multisig', version: '1', chainId: proposal.chain_id, verifyingContract: vault },
    ACTION_TYPES,
    { vault, action: input.action, txHash, issuedAt: input.issued_at },
  );
  let signer;
  try { signer = recoverAddress(hash, input.signature); } catch (_) {}
  check(signer, 'Signature could not be recovered');
  signer = signer.toLowerCase();

  if (!await readOwner(proposal.chain_id, vault, signer)) {
    throw new RequestError(403, 'Signer is not a current on-chain owner');
  }

  return { fn: 'signed_remove_signature', args: { p_tx_id: input.tx_id, p_signer: signer } };
}

// Adding a co-signer's signature. This one needs no wallet prompt of its own:
// the signature IS the credential, and it is already in the request. The digest
// is rebuilt from the stored proposal's own fields rather than read from its
// tx_hash column, so a legacy row carrying a digest nobody verified cannot lend
// its authority to a signature over different terms.
async function verifySignature(input, { getProposal, readVault, readOwner }) {
  check(input && typeof input === 'object' && !Array.isArray(input), 'Expected a signature');
  check(typeof input.tx_id === 'string' && /^[0-9a-f-]{36}$/i.test(input.tx_id), 'Invalid transaction id');
  check(typeof input.signer === 'string' && /^0x[0-9a-f]{40}$/i.test(input.signer), 'Invalid signer');
  check(typeof input.signature === 'string' && /^0x[0-9a-f]{130}$/i.test(input.signature), 'A signature is required');
  const sigType = input.sig_type || 'ecdsa';
  check(sigType === 'ecdsa' || sigType === 'approval', 'Unsupported signature type');

  const p = await getProposal(input.tx_id);
  check(p && /^0x[0-9a-f]{40}$/i.test(p.address || ''), 'Proposal not found');
  // The SQL refuses these too. Refusing here as well keeps the reason specific,
  // and keeps a settled proposal from being reopened by a request that reached
  // the database at all.
  check(['proposed', 'executing', 'queued'].includes(p.status), 'Proposal is no longer open for signatures');
  check(typeof p.target === 'string' && /^0x[0-9a-f]{40}$/i.test(p.target), 'Proposal has no target');
  check(typeof p.call_data === 'string' && /^0x([0-9a-f]{2})*$/i.test(p.call_data), 'Proposal has no calldata');
  check(Number.isInteger(p.nonce) && p.nonce >= 0, 'Proposal has no nonce');
  const value = String(p.value);
  check(/^(0|[1-9][0-9]{0,77})$/.test(value), 'Proposal value is not an integer');

  const vault = p.address.toLowerCase();
  const signer = input.signer.toLowerCase();
  const hash = typedHash(
    { name: 'Multisig', version: '1', chainId: p.chain_id, verifyingContract: vault },
    TYPES,
    { target: p.target.toLowerCase(), value, data: p.call_data.toLowerCase(), nonce: p.nonce },
  );
  if (sigType === 'ecdsa') {
    check(/(1b|1c)$/i.test(input.signature), 'Noncanonical signature');
    let recovered;
    try { recovered = recoverAddress(hash, input.signature); } catch (_) {}
    check(recovered && recovered.toLowerCase() === signer, 'Signature does not match the signer');
  } else {
    check(input.signature.toLowerCase() === senderSlot(signer), 'Invalid approval slot');
  }
  // An ECDSA signature needs one fact: is this address an owner. An approval
  // slot proves nothing by itself and needs the vault's approved mapping too,
  // which has to be read at the same block as the ownership it accompanies.
  if (sigType === 'ecdsa') {
    if (!await readOwner(p.chain_id, vault, signer)) {
      throw new RequestError(403, 'Signer is not a current on-chain owner');
    }
  } else {
    const state = await readVault(p.chain_id, vault, signer, hash, sigType);
    if (!state.isOwner) throw new RequestError(403, 'Signer is not a current on-chain owner');
    if (!state.approved) throw new RequestError(403, 'Transaction has not been approved on chain');
  }

  return { fn: 'signed_add_signature', args: {
    p_tx_id: input.tx_id, p_signer: signer,
    p_signature: input.signature.toLowerCase(), p_sig_type: sigType } };
}

// Retiring a proposal the vault has moved past.
//
// cancel_tx and prune_tx are not owner actions and cannot be made into them: the
// client calls both from reconciliation, writing back what it just read from the
// chain, and loadVaultQueue prunes superseded rows in a loop. A wallet prompt
// there would fire on ordinary page loads.
//
// But what they assert is not an identity claim at all — it is a claim about the
// chain, and the chain can be asked. A proposal whose nonce the vault has
// already consumed can never execute, by anyone, ever. That is checkable without
// knowing who is calling, which is why this endpoint takes no signature and
// still cannot be used to retire a live proposal.
async function verifyReconcile(input, { getProposal, readVaultState }) {
  check(input && typeof input === 'object' && !Array.isArray(input), 'Expected a reconciliation');
  check(typeof input.tx_id === 'string' && /^[0-9a-f-]{36}$/i.test(input.tx_id), 'Invalid transaction id');
  check(input.state === 'cancelled' || input.state === 'stale', 'Unsupported state');

  const p = await getProposal(input.tx_id);
  check(p && /^0x[0-9a-f]{40}$/i.test(p.address || ''), 'Proposal not found');
  check(Number.isInteger(p.nonce) && p.nonce >= 0, 'Proposal has no nonce');
  check(['proposed', 'executing', 'queued'].includes(p.status), 'Proposal is already settled');
  check(typeof p.target === 'string' && /^0x[0-9a-f]{40}$/i.test(p.target), 'Proposal has no target');
  check(typeof p.call_data === 'string' && /^0x([0-9a-f]{2})*$/i.test(p.call_data), 'Proposal has no calldata');
  const value = String(p.value);
  check(/^(0|[1-9][0-9]{0,77})$/.test(value), 'Proposal value is not an integer');

  const vault = p.address.toLowerCase();
  // Rebuilt from the row's own fields, not read from its tx_hash column, so a
  // digest nobody verified cannot be used to ask about a different transaction.
  const hash = typedHash(
    { name: 'Multisig', version: '1', chainId: p.chain_id, verifyingContract: vault },
    TYPES,
    { target: p.target.toLowerCase(), value, data: p.call_data.toLowerCase(), nonce: p.nonce },
  );

  const state = await readVaultState(p.chain_id, vault, hash);
  check(Number.isInteger(state.nonce) && state.nonce >= 0, 'Vault nonce unavailable');

  // Both conditions, and the second is the one that matters.
  //
  // execute() advances the nonce whether it runs the call or queues it, so a
  // queued proposal ALWAYS reads as behind the vault's nonce — and it is still
  // fully executable, by executeQueued, at that original nonce. Retiring on the
  // nonce alone would therefore have retired precisely the live proposals this
  // endpoint exists to protect, and without a signature. The queue mapping is
  // what actually says whether the vault will still honour it.
  if (state.queuedEta !== 0n) {
    throw new RequestError(409, 'That proposal is queued on chain and can still execute');
  }
  if (p.nonce >= state.nonce) {
    throw new RequestError(409, 'That proposal can still execute at the vault current nonce');
  }
  return { fn: 'reconcile_tx', args: { p_tx_id: input.tx_id, p_state: input.state } };
}

// Recording a vault.
//
// register_wallet has to be reachable without proving anything — a vault is
// registered by whoever opens it, who may be reading rather than signing — so it
// could not be signature-gated and was left anonymous. That made it an
// unauthenticated row-creating endpoint on a 256 MB database with no ceiling on
// how many vaults may exist, which is a storage exhaustion attack with a rate
// limit in front of it rather than a defence.
//
// Nothing about a vault needs to be taken on trust, though: every field is
// readable from the contract. The caller now supplies an address and nothing
// else that matters, and an address with no code answers none of these calls, so
// fabricated vaults cannot be recorded at all. What remains registerable is the
// set of genuinely deployed multisigs, which is finite and costs gas to grow.
async function verifyRegistration(input, { readVaultRecord }) {
  check(input && typeof input === 'object' && !Array.isArray(input), 'Expected a registration');
  check(Number.isInteger(input.chain_id) && input.chain_id > 0, 'Invalid chain id');
  check(typeof input.address === 'string' && /^0x[0-9a-f]{40}$/i.test(input.address), 'Invalid vault address');
  check(input.name == null || (typeof input.name === 'string' && input.name.length <= 128), 'Name is too long');
  check(input.labels == null || (Array.isArray(input.labels) && input.labels.length <= 64
    && input.labels.every(l => l == null || (typeof l === 'string' && l.length <= 64))), 'Invalid labels');
  // Informational only, and bounded so they cannot be used as free storage.
  const salt = input.salt == null ? '0' : String(input.salt);
  check(/^(0|[1-9][0-9]{0,77})$/.test(salt), 'Invalid salt');
  const block = Number.isInteger(input.block) && input.block >= 0 ? input.block : 0;
  const tx = typeof input.tx === 'string' && /^0x[0-9a-f]{64}$/i.test(input.tx) ? input.tx.toLowerCase() : '';

  const vault = input.address.toLowerCase();
  const r = await readVaultRecord(input.chain_id, vault);
  check(Array.isArray(r.owners) && r.owners.length > 0, 'No multisig at that address on that chain');
  check(Number.isInteger(r.threshold) && r.threshold > 0, 'No multisig at that address on that chain');

  return { fn: 'register_wallet', args: {
    p_chain_id: input.chain_id, p_address: vault,
    // A real current owner, so register_wallet's own writer test is satisfied by
    // the chain rather than by a claim. Never the caller's address.
    p_deployer: r.owners[0].toLowerCase(),
    p_salt: salt,
    p_owners: r.owners.map(o => o.toLowerCase()),
    p_threshold: r.threshold, p_delay: r.delay, p_executor: r.executor.toLowerCase(),
    p_block: block, p_tx: tx,
    p_name: input.name ?? null, p_labels: input.labels ?? null,
    p_nonce: r.nonce,
  } };
}

// Confirming what the chain did with a proposal.
//
// mark_executed and mark_queued were the last writes taking a caller's address
// and checking it against the owner list. Like reconciliation they are not owner
// actions — the client observes the chain and writes back what it saw — so a
// prompt would be wrong, and like reconciliation what they assert can simply be
// asked of the chain.
//
// The two are checked differently because they claim different things. Queued is
// a question about current state: is this digest in the vault's queue. Executed
// is a question about history, and the vault's own ExecutionSuccess log is what
// answers it — emitted by the vault, so it holds whoever sent the transaction
// and whether it arrived through an executor module. Neither the block, the eta
// nor the transaction hash is taken from the request: they are read back.
async function verifyConfirm(input, { getProposal, readVaultState, readReceipt }) {
  check(input && typeof input === 'object' && !Array.isArray(input), 'Expected a confirmation');
  check(typeof input.tx_id === 'string' && /^[0-9a-f-]{36}$/i.test(input.tx_id), 'Invalid transaction id');
  check(input.state === 'executed' || input.state === 'queued', 'Unsupported state');

  const p = await getProposal(input.tx_id);
  check(p && /^0x[0-9a-f]{40}$/i.test(p.address || ''), 'Proposal not found');
  check(Number.isInteger(p.nonce) && p.nonce >= 0, 'Proposal has no nonce');
  check(typeof p.target === 'string' && /^0x[0-9a-f]{40}$/i.test(p.target), 'Proposal has no target');
  check(typeof p.call_data === 'string' && /^0x([0-9a-f]{2})*$/i.test(p.call_data), 'Proposal has no calldata');
  const value = String(p.value);
  check(/^(0|[1-9][0-9]{0,77})$/.test(value), 'Proposal value is not an integer');

  const vault = p.address.toLowerCase();
  const hash = typedHash(
    { name: 'Multisig', version: '1', chainId: p.chain_id, verifyingContract: vault },
    TYPES,
    { target: p.target.toLowerCase(), value, data: p.call_data.toLowerCase(), nonce: p.nonce },
  );

  if (input.state === 'queued') {
    check(['proposed', 'executing'].includes(p.status), 'Proposal is not awaiting a queue');
    const state = await readVaultState(p.chain_id, vault, hash);
    if (state.queuedEta === 0n) throw new RequestError(409, 'That proposal is not queued on chain');
    // The eta the vault holds, not the one the caller offered.
    return { fn: 'confirm_queued', args: {
      p_tx_id: input.tx_id, p_eta: Number(state.queuedEta),
      p_block: Number.isInteger(input.block) && input.block >= 0 ? input.block : 0,
      p_queue_tx: typeof input.tx === 'string' && /^0x[0-9a-f]{64}$/i.test(input.tx) ? input.tx.toLowerCase() : null,
    } };
  }

  check(['proposed', 'executing', 'queued'].includes(p.status), 'Proposal is already settled');
  check(typeof input.tx === 'string' && /^0x[0-9a-f]{64}$/i.test(input.tx), 'An execution transaction is required');
  const receipt = await readReceipt(p.chain_id, input.tx.toLowerCase());
  if (!receipt) throw new RequestError(409, 'That transaction is not mined');
  if (receipt.status !== 1) throw new RequestError(409, 'That transaction did not succeed');
  // The vault's own log, for this exact digest. A receipt that merely touched
  // the vault proves nothing about which proposal ran.
  const ran = (receipt.logs || []).some(l =>
    String(l.address || '').toLowerCase() === vault &&
    Array.isArray(l.topics) && l.topics.length >= 2 &&
    String(l.topics[0]).toLowerCase() === EXECUTION_SUCCESS_TOPIC.toLowerCase() &&
    String(l.topics[1]).toLowerCase() === hash.toLowerCase());
  if (!ran) throw new RequestError(409, 'That transaction did not execute this proposal');
  return { fn: 'confirm_executed', args: {
    p_tx_id: input.tx_id, p_block: receipt.blockNumber, p_execution_tx: input.tx.toLowerCase() } };
}

// Issuing a read session.
//
// The signature store is the one read that is not already public on chain, and
// SECURITY.md scopes its risk to "anyone reading the signature store": a
// threshold-sized set of signatures can be replayed into the other route,
// imposing the timelock on something that already reached quorum. World-readable
// bytes therefore promote the entire internet into the co-signer row of that
// table.
//
// This does not make the signer list private — who signed is largely inferable
// from on-chain approvals, and the count is what an observer actually wants for
// legitimate reasons. It makes the BYTES require a proven address.
//
// No chain call: whoever signed is who they are, and what they may read is
// decided by the database against the owner rows, not here. That keeps the
// cheapest and most frequent request on this service free of an RPC round trip.
async function verifySession(input, _deps, now = Date.now()) {
  check(input && typeof input === 'object' && !Array.isArray(input), 'Expected a session request');
  check(typeof input.address === 'string' && /^0x[0-9a-f]{40}$/i.test(input.address), 'Invalid address');
  check(typeof input.signature === 'string' && /^0x[0-9a-f]{130}$/i.test(input.signature), 'A signature is required');
  check(/(1b|1c)$/i.test(input.signature), 'Noncanonical signature');
  check(Number.isInteger(input.issued_at) && input.issued_at > 0, 'Invalid issue time');
  check(Math.abs(Math.floor(now / 1000) - input.issued_at) <= META_WINDOW_SECONDS, 'Signature has expired');
  check(Number.isInteger(input.chain_id) && input.chain_id > 0, 'Invalid chain id');

  const address = input.address.toLowerCase();
  const hash = typedHash(
    { name: 'Multisig', version: '1', chainId: input.chain_id },
    SESSION_TYPES,
    { address, issuedAt: input.issued_at },
  );
  let recovered;
  try { recovered = recoverAddress(hash, input.signature); } catch (_) {}
  check(recovered && recovered.toLowerCase() === address, 'Signature does not match the address');
  return address;
}

function serviceToken(secret, role = 'proposal_writer') {
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const data = encode({ alg: 'HS256', typ: 'JWT' }) + '.' + encode({ role, iat: now, exp: now + 30 });
  return data + '.' + createHmac('sha256', secret).update(data).digest('base64url');
}

function dependencies({ postgrestUrl, jwtSecret, rpcUrls, pqExecutors = DEFAULT_PQ_EXECUTORS }, fetcher = fetch) {
  // Closure scope, not a property, and deliberately so: the verifiers destructure
  // these methods out of the object — `const { readVault } = deps` — which
  // detaches them from any `this`. A cache reached through `this` works when the
  // object is called as a method and throws the moment one is passed by name,
  // which is how every one of them is actually used.
  const chainOk = new Set();
  // One message reaches the operator for every way this can fail — a sleeping
  // database, an RPC that rate-limited us, a JWT the storage layer rejected, and
  // a proposal the SQL refused on its merits all read as "unavailable". That is
  // the right answer to give a browser, which must not be told why a write was
  // refused in terms it could probe. It is the wrong answer to give whoever has
  // to fix it, and this service logs nothing, so the only evidence of a failed
  // proposal was the operator's console saying storage was unavailable while
  // storage was up. Say what actually happened, on the server, where it is safe.
  async function json(url, options, what) {
    let response;
    try {
      response = await fetcher(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(10000) });
    } catch (error) {
      console.error(`[${what}] request failed:`, error && error.message);
      throw new RequestError(503, 'Proposal storage or chain verification is unavailable');
    }
    if (!response.ok) {
      // Bounded, and never forwarded to the client — a 4xx body from PostgREST
      // carries the SQL function's own message, which names its checks.
      let body = '';
      try { body = (await response.text()).slice(0, 400); } catch (_) {}
      console.error(`[${what}] HTTP ${response.status}:`, body);
      throw new RequestError(503, 'Proposal storage or chain verification is unavailable');
    }
    // Not response.json(): see parsePgJson. A stored `value` has to survive this
    // parse digit for digit or the digest rebuilt from it is the wrong digest.
    return parsePgJson(await response.text());
  }
  // Verified once per chain per process rather than once per request. The RPC
  // map is read from the environment at startup and cannot change under a
  // running process, so asking every request whether the configured node still
  // serves the chain it served a moment ago bought nothing and cost a round trip
  // on the hot path. Scoped to this closure, so a second set of dependencies —
  // a test's — does not inherit the first one's answers.
  // The one place a verified write reaches PostgREST. The function name comes
  // from a verifier and never from a request, and the role travels with it so a
  // token minted to rename a vault cannot reach the RPC that deletes a
  // signature. Returns void: these RPCs answer 204 with no body.
  async function postRpc(fn, args, role) {
    const response = await fetcher(`${postgrestUrl}/rpc/${fn}`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${serviceToken(jwtSecret, role)}`,
      },
      body: JSON.stringify(args),
    });
    if (!response.ok) {
      let body = '';
      try { body = (await response.text()).slice(0, 400); } catch (_) {}
      console.error(`[${fn}] HTTP ${response.status}:`, body);
      throw new RequestError(503, 'Metadata storage is unavailable');
    }
  }
  async function ensureChain(chainId, rpc) {
    if (chainOk.has(chainId)) return;
    const actual = await rpc('eth_chainId', []);
    if (BigInt(actual) !== BigInt(chainId)) throw new RequestError(503, 'Configured RPC serves the wrong chain');
    chainOk.add(chainId);
  }
  // A JSON-RPC caller for one configured chain. With `soft`, an error the node
  // reports for the call itself (a revert) comes back as null rather than
  // failing the request: for a verifier, a revert is a refusal, not an outage.
  function rpcFor(chainId) {
    const url = rpcUrls[chainId];
    check(url, 'Unsupported chain');
    return async (method, params, soft = false) => {
      const result = await json(url, { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) }, `rpc:${method}:chain${chainId}`);
      if (soft && result.error && (result.error.code === 3 || /revert/i.test(String(result.error.message || '')))) return null;
      if (result.error || result.result === undefined) {
        console.error(`[rpc:${method}:chain${chainId}] node returned:`, JSON.stringify(result).slice(0, 300));
        throw new RequestError(503, 'Chain verification failed');
      }
      return result.result;
    };
  }
  return {
    pqExecutors,
    // The wallet's executor, and PQExecutor's config and keys for the wallet,
    // at one block. The config is read from `executor` — the configured module
    // — never from the address the wallet names, so an arbitrary contract is
    // never asked anything. The block is returned so the signature checks that
    // follow can be asked at the same one.
    async readPQState(chainId, wallet, executor) {
      const rpc = rpcFor(chainId);
      const [, block] = await Promise.all([ensureChain(chainId, rpc), rpc('eth_blockNumber', [])]);
      const call = async (abi, to, name, args) => {
        const raw = await rpc('eth_call', [{ to, data: abi.encodeFunctionData(name, args) }, block], true);
        if (!raw || raw === '0x') return null;
        try { return abi.decodeFunctionResult(name, raw); } catch (_) { return null; }
      };
      const [ex, cfg, keys] = await Promise.all([
        call(iface, wallet, 'executor', []),
        call(pqIface, executor, 'configs', [wallet]),
        call(pqIface, executor, 'getKeys', [wallet]),
      ]);
      return {
        block,
        executor: ex ? String(ex[0]).toLowerCase() : ZERO,
        threshold: cfg ? Number(cfg[0]) : 0, nonce: cfg ? Number(cfg[1]) : 0,
        epoch: cfg ? Number(cfg[2]) : 0, ecdsaThreshold: cfg ? Number(cfg[3]) : 0,
        keys: keys ? Array.from(keys[0]).map(k => ({
          verifier: String(k.verifier).toLowerCase(), id: String(k.id).toLowerCase(), publicKey: String(k.publicKey).toLowerCase(),
        })) : [],
      };
    },
    // The key's own verifier, asked by eth_call. A revert or a malformed
    // answer is a refusal.
    async callVerifier(chainId, verifier, publicKey, digest, signature, block = 'latest') {
      const rpc = rpcFor(chainId);
      await ensureChain(chainId, rpc);
      const raw = await rpc('eth_call', [{ to: verifier,
        data: pqIface.encodeFunctionData('verify', [publicKey, digest, signature]) }, block], true);
      if (!raw || raw === '0x') return false;
      try { return pqIface.decodeFunctionResult('verify', raw)[0] === true; } catch (_) { return false; }
    },
    async readIsEcdsaSigner(chainId, executor, wallet, address, block = 'latest') {
      const rpc = rpcFor(chainId);
      await ensureChain(chainId, rpc);
      const raw = await rpc('eth_call', [{ to: executor,
        data: pqIface.encodeFunctionData('isEcdsaSigner', [wallet, address]) }, block]);
      try { return pqIface.decodeFunctionResult('isEcdsaSigner', raw)[0] === true; } catch (_) { return false; }
    },
    // A stored PQ proposal with its wallet's chain and address, so a
    // co-signature is checked against the row and never against the request.
    async getPQProposal(id) {
      const rows = await json(
        `${postgrestUrl}/pq_proposals?select=kind,nonce,epoch,deadline,min_gas,target,value,call_data,hashes,digest,wallets(chain_id,address)&id=eq.${encodeURIComponent(id)}&limit=1`,
        undefined, 'getPQProposal');
      const row = rows && rows[0];
      if (!row || !row.wallets) return null;
      return {
        kind: row.kind, nonce: row.nonce, epoch: row.epoch, deadline: row.deadline, min_gas: row.min_gas, target: row.target,
        value: row.value, call_data: row.call_data, hashes: row.hashes, digest: row.digest,
        chain_id: row.wallets.chain_id, address: row.wallets.address,
      };
    },
    // Both return a value: the proposal's id, and the signature count.
    async savePQProposal({ fn, args }) {
      return json(`${postgrestUrl}/rpc/${fn}`, { method: 'POST', headers: {
        'Content-Type': 'application/json', Authorization: `Bearer ${serviceToken(jwtSecret, 'proposal_writer')}`,
      }, body: JSON.stringify(args) }, 'savePQProposal');
    },
    async savePQSignature({ fn, args }) {
      return json(`${postgrestUrl}/rpc/${fn}`, { method: 'POST', headers: {
        'Content-Type': 'application/json', Authorization: `Bearer ${serviceToken(jwtSecret, 'proposal_writer')}`,
      }, body: JSON.stringify(args) }, 'savePQSignature');
    },
    async getWallet(id) {
      const rows = await json(`${postgrestUrl}/wallets?select=chain_id,address&id=eq.${encodeURIComponent(id)}&limit=1`, undefined, 'getWallet');
      return rows[0];
    },
    // One eth_call, for the three endpoints whose only question is whether an
    // address is an owner right now.
    //
    // They were routed through readVault, which pins a block and then reads
    // isOwner, threshold and ownerCount together — five round trips for one
    // boolean, on every rename, relabel, unsign and added signature. Each
    // request holds one of thirty-two slots for as long as those take, so the
    // waste was not latency but capacity: this service is now on the path of
    // every write that used to go straight to the database, and it is one
    // instance. Four calls saved is roughly four times the concurrent writes it
    // can carry before it starts refusing them.
    //
    // No block pin, deliberately. A pin makes several reads agree with each
    // other, and there is only one read; 'latest' is the same question asked
    // more cheaply, and ownership can change after any verification anyway —
    // which is why the client re-checks against the chain on every load.
    async readOwner(chainId, address, who) {
      const url = rpcUrls[chainId];
      check(url, 'Unsupported chain');
      const rpc = async (method, params) => {
        const result = await json(url, { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) }, `rpc:${method}:chain${chainId}`);
        if (result.error || result.result === undefined) throw new RequestError(503, 'Chain verification failed');
        return result.result;
      };
      await ensureChain(chainId, rpc);
      const raw = await rpc('eth_call', [{ to: address, data: iface.encodeFunctionData('isOwner', [who]) }, 'latest']);
      try { return Boolean(iface.decodeFunctionResult('isOwner', raw)[0]); } catch (_) { return false; }
    },
    async readVault(chainId, address, proposer, hash, sigType) {
      const url = rpcUrls[chainId];
      check(url, 'Unsupported chain');
      async function rpc(method, params) {
        const result = await json(url, { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) }, `rpc:${method}:chain${chainId}`);
        if (result.error || result.result === undefined) {
          console.error(`[rpc:${method}:chain${chainId}] node returned:`, JSON.stringify(result).slice(0, 300));
          throw new RequestError(503, 'Chain verification failed');
        }
        return result.result;
      }
      // Still pinned to one block: this path reads four things that have to
      // agree with each other, and the chain check is amortised.
      const [, block] = await Promise.all([ensureChain(chainId, rpc), rpc('eth_blockNumber', [])]);
      async function call(name, args = []) {
        const result = await rpc('eth_call', [{ to: address, data: iface.encodeFunctionData(name, args) }, block]);
        return iface.decodeFunctionResult(name, result)[0];
      }
      const [isOwner, threshold, ownerCount, approved] = await Promise.all([
        call('isOwner', [proposer]), call('threshold'), call('ownerCount'),
        sigType === 'approval' ? call('approved', [proposer, hash]) : false,
      ]);
      return { isOwner, threshold: Number(threshold), ownerCount: Number(ownerCount), approved };
    },
    async saveProposal(proposal) {
      return json(`${postgrestUrl}/rpc/propose_tx`, { method: 'POST', headers: {
        'Content-Type': 'application/json', Authorization: `Bearer ${serviceToken(jwtSecret)}`,
      }, body: JSON.stringify(proposal) }, 'saveProposal');
    },
    // The vault a proposal belongs to, so an action's typed data is built from
    // the stored row rather than from anything the request supplied.
    async getProposal(id) {
      const rows = await json(
        `${postgrestUrl}/transactions?select=tx_hash,chain_id,nonce,target,value,call_data,status,wallets(address)&id=eq.${encodeURIComponent(id)}&limit=1`,
        undefined, 'getProposal');
      const row = rows && rows[0];
      if (!row) return null;
      return {
        tx_hash: row.tx_hash, chain_id: row.chain_id, nonce: row.nonce,
        target: row.target, value: row.value, call_data: row.call_data, status: row.status,
        address: row.wallets && row.wallets.address,
      };
    },
    async saveAction({ fn, args }) {
      return postRpc(fn, args, 'action_writer');
    },
    // Returns the resulting signature count, which the dapp shows.
    // One eth_call, no block pin: the question is whether the vault has moved
    // past a nonce, and a slightly stale answer only ever refuses a write that
    // the next page load will ask for again.
    // The vault's nonce and this digest's queue entry, read at the same block so
    // the two cannot disagree about a proposal that queued between them.
    async readVaultState(chainId, address, hash) {
      const url = rpcUrls[chainId];
      check(url, 'Unsupported chain');
      const call = async (data, what) => {
        const result = await json(url, { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call',
            params: [{ to: address, data }, 'latest'] }) }, what);
        if (result.error || result.result === undefined) throw new RequestError(503, 'Chain verification failed');
        return result.result;
      };
      const [nonceRaw, queuedRaw] = await Promise.all([
        call(iface.encodeFunctionData('nonce'), `rpc:nonce:chain${chainId}`),
        call(iface.encodeFunctionData('queued', [hash]), `rpc:queued:chain${chainId}`),
      ]);
      return {
        nonce: Number(iface.decodeFunctionResult('nonce', nonceRaw)[0]),
        queuedEta: BigInt(iface.decodeFunctionResult('queued', queuedRaw)[0]),
      };
    },
    // Every field of a vault, read from the vault, at one block.
    async readVaultRecord(chainId, address) {
      const url = rpcUrls[chainId];
      check(url, 'Unsupported chain');
      const call = async (name, what) => {
        const result = await json(url, { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call',
            params: [{ to: address, data: iface.encodeFunctionData(name) }, 'latest'] }) }, what);
        // An address with no code returns '0x' rather than erroring, and that is
        // the answer this endpoint exists to act on: not a multisig.
        if (result.error || !result.result || result.result === '0x') return null;
        try { return iface.decodeFunctionResult(name, result.result)[0]; } catch (_) { return null; }
      };
      const [owners, threshold, delay, executor, nonce] = await Promise.all([
        call('getOwners', `rpc:getOwners:chain${chainId}`),
        call('threshold', `rpc:threshold:chain${chainId}`),
        call('delay', `rpc:delay:chain${chainId}`),
        call('executor', `rpc:executor:chain${chainId}`),
        call('nonce', `rpc:nonce:chain${chainId}`),
      ]);
      if (!owners || threshold == null) return { owners: null };
      return {
        owners: Array.from(owners), threshold: Number(threshold),
        delay: Number(delay ?? 0), executor: String(executor ?? ZERO),
        nonce: Number(nonce ?? 0),
      };
    },
    async saveRegistration({ fn, args }) {
      return json(`${postgrestUrl}/rpc/${fn}`, { method: 'POST', headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${serviceToken(jwtSecret, 'registry_writer')}`,
      }, body: JSON.stringify(args) }, 'saveRegistration');
    },
    // One call. Receipts are only read to confirm an execution, which happens
    // once per proposal.
    async readReceipt(chainId, txHash) {
      const url = rpcUrls[chainId];
      check(url, 'Unsupported chain');
      const result = await json(url, { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getTransactionReceipt', params: [txHash] }) },
        `rpc:receipt:chain${chainId}`);
      if (result.error) throw new RequestError(503, 'Chain verification failed');
      const r = result.result;
      if (!r) return null;
      return { status: Number(r.status), blockNumber: Number(r.blockNumber), logs: r.logs || [] };
    },
    readerToken(address, exp) {
      const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
      const data = encode({ alg: 'HS256', typ: 'JWT' }) + '.' +
        encode({ role: 'reader', address, iat: Math.floor(Date.now() / 1000), exp });
      return data + '.' + createHmac('sha256', jwtSecret).update(data).digest('base64url');
    },
    async saveConfirm({ fn, args }) {
      return postRpc(fn, args, 'action_writer');
    },
    async saveReconcile({ fn, args }) {
      return postRpc(fn, args, 'action_writer');
    },
    async saveSignature({ fn, args }) {
      return json(`${postgrestUrl}/rpc/${fn}`, { method: 'POST', headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${serviceToken(jwtSecret, 'action_writer')}`,
      }, body: JSON.stringify(args) }, 'saveSignature');
    },
    // The function name is chosen by verifyMetadata/verifyAction, never by the
    // request, so this cannot be steered at another RPC by anything a caller
    // sends. The role travels with it for the same reason: a token minted to
    // rename a vault must not reach the one that deletes a signature.
    async readBtcVaults(address, network) {
      return json(`${postgrestUrl}/rpc/btc_vaults_for`, { method: 'POST', headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${serviceToken(jwtSecret, 'metadata_writer')}`,
      }, body: JSON.stringify({ p_address: address, p_network: network }) }, 'readBtcVaults');
    },
    async readBtcProposal(vault, id) {
      return json(`${postgrestUrl}/rpc/btc_proposal_row`, { method: 'POST', headers: {
        'Content-Type': 'application/json',
      }, body: JSON.stringify({ p_vault: vault, p_id: id }) }, 'readBtcProposal');
    },
    async saveMetadata({ fn, args }, role = 'metadata_writer') {
      return postRpc(fn, args, role);
    },
  };
}

// Checking a Bitcoin write is real work on the one event loop every route shares, and it
// happens before anything proves who is asking, so callers are counted first. The
// database's own rate gates cannot do this: they see only this service.
const BTC_WINDOW_MS = 60000, BTC_PER_WINDOW = 20;
const _btcCalls = new Map();
// The host's edge sets this one itself. Failing that the rightmost forwarded entry, the
// hop it wrote: the leftmost is whatever a caller sent.
const callerOf = req => String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',').pop().trim();
// The PQ routes ask a verifier contract to check a signature before anything
// proves who is asking, and an SLH-DSA verification is a million-gas eth_call.
// Counted per caller, like the Bitcoin routes, so the RPC budget is not one
// caller's to spend.
const PQ_PER_WINDOW = 30;
const _pqCalls = new Map();
function pqRateLimit(req) {
  const ip = callerOf(req);
  const now = Date.now();
  if (_pqCalls.size > 10000) _pqCalls.clear();
  const seen = _pqCalls.get(ip);
  if (!seen || now - seen.at > BTC_WINDOW_MS) { _pqCalls.set(ip, { at: now, n: 1 }); return; }
  if (++seen.n > PQ_PER_WINDOW) throw new RequestError(429, 'Too many requests');
}
function btcRateLimit(req) {
  const ip = callerOf(req);
  const now = Date.now();
  if (_btcCalls.size > 10000) _btcCalls.clear();
  const seen = _btcCalls.get(ip);
  if (!seen || now - seen.at > BTC_WINDOW_MS) { _btcCalls.set(ip, { at: now, n: 1 }); return; }
  if (++seen.n > BTC_PER_WINDOW) throw new RequestError(429, 'Too many requests');
}

// A Bitcoin owner handle. It needs no vault and no session, only its own proof: the
// address it names must have signed the key it carries.
function verifyHandle(input) {
  check(input && typeof input.handle === 'string' && input.handle.length <= 700, 'Invalid handle');
  check(input.network === 'mainnet' || input.network === 'signet', 'Invalid network');
  let owner;
  try { owner = BitcoinVault.decodeOwner(input.handle, input.network); }
  catch (error) { throw new RequestError(403, error.message); }
  if (!owner.proven) throw new RequestError(403, 'A handle must be signed by its Ethereum address');
  const write = { fn: 'put_btc_handle', args: { p_address: owner.evm, p_network: input.network, p_handle: input.handle.trim(), p_key: BitcoinVault.keyId(owner, input.network), p_rank: (owner.possessed ? 2 : 0) + (owner.wallet ? 1 : 0) } };
  if (owner.wallet) write.link = { fn: 'put_btc_wallet_link', args: { p_wallet: owner.wallet, p_network: input.network, p_address: owner.evm } };
  return write;
}

// An owner proving who they are, with the key behind their handle. Returns that owner.
function btcOwner(input, action) {
  check(input && (input.network === 'mainnet' || input.network === 'signet'), 'Invalid network');
  check(typeof input.handle === 'string' && input.handle.length <= 700, 'Invalid handle');
  let owner;
  try { owner = BitcoinVault.decodeOwner(input.handle, input.network); }
  catch (error) { throw new RequestError(403, error.message); }
  if (!owner.proven) throw new RequestError(403, 'A handle must be signed by its Ethereum address');
  if (!BitcoinVault.verifyOwnerAuth(owner, input.network, action(owner), input.at, input.sig)) throw new RequestError(403, 'Signature has expired or does not verify');
  return owner;
}

// The signature checks run in the worker, since one request can name forty owners.
async function saveBitcoinVault(input, who) {
  check(input && typeof input.descriptor === 'string' && input.descriptor.length <= 8000, 'Invalid vault');
  check(input.network === 'mainnet' || input.network === 'signet', 'Invalid network');
  check(typeof input.handle === 'string' && input.handle.length <= 700, 'Invalid handle');
  const handles = Array.isArray(input.handles) ? input.handles.slice(0, 40) : [];
  const { vault, signer, offered } = await inWorker('save', { descriptor: input.descriptor, network: input.network, handle: input.handle, at: input.at, sig: input.sig, handles }, who);
  const row = (address, confirmed) => ({ fn: 'put_btc_vault', args: { p_address: address, p_network: input.network, p_vault: vault, p_descriptor: input.descriptor.trim(), p_confirmed: confirmed, p_at: confirmed ? input.at : null, p_sig: confirmed ? input.sig : null } });
  return [row(signer, true), ...offered.map(a => row(a, false))];
}

// Same rule as an Ethereum proposal: nothing enters the queue without an owner's
// signature. The stored copy is merged here, so two owners signing at once both land.
const { Worker } = require('node:worker_threads');
const WORKER_MS = 3000, WORKER_QUEUE = 4, WORKER_SHARE_MS = 4000;
let _worker = null, _workerId = 0, _running = null;
const _queue = [], _spent = new Map();
// One job at a time, clocked from when it starts, so a job that runs long costs only
// itself. Each caller gets a share of the thread per window, charged by the time their
// jobs took, so nobody keeps it for themselves by sending the slowest thing allowed.
const overShare = who => { const s = _spent.get(who); return !!s && Date.now() - s.at <= BTC_WINDOW_MS && s.ms >= WORKER_SHARE_MS; };
function charge(who, ms) {
  if (!who) return;
  const now = Date.now(), s = _spent.get(who);
  if (_spent.size > 10000) _spent.clear();
  if (!s || now - s.at > BTC_WINDOW_MS) _spent.set(who, { at: now, ms }); else s.ms += ms;
}
function endJob() {
  const job = _running;
  _running = null;
  if (job) { clearTimeout(job.timer); charge(job.who, Date.now() - job.at); }
  return job;
}
function stopWorker() {
  const w = _worker;
  _worker = null;
  w?.terminate();
  endJob()?.no(new RequestError(503, 'Please try again'));
  pump();
}
function pump() {
  if (_running) return;
  // Idle, it must not hold the process open.
  if (!_queue.length) { _worker?.unref(); return; }
  if (!_worker) {
    const w = _worker = new Worker(path.join(__dirname, 'btc-worker.cjs'));
    w.on('message', ({ id, result, error }) => {
      if (id !== _running?.id) return;
      const job = endJob();
      if (error) job.no(new RequestError(403, error)); else job.ok(result);
      pump();
    });
    w.on('error', () => { if (w === _worker) stopWorker(); });
  }
  const job = _running = _queue.shift();
  job.at = Date.now();
  job.timer = setTimeout(stopWorker, WORKER_MS);
  _worker.ref();
  _worker.postMessage({ id: job.id, op: job.op, input: job.input });
}
// The work in its own thread, with a hard stop. Too much at once is refused, not queued.
function inWorker(op, input, who) {
  if (who && overShare(who)) return Promise.reject(new RequestError(429, 'Too many requests'));
  if (_queue.length >= WORKER_QUEUE) return Promise.reject(new RequestError(503, 'Please try again'));
  // Charged a little on the way in, or a burst would all queue before the first job ended.
  charge(who, 500);
  return new Promise((ok, no) => {
    _queue.push({ id: ++_workerId, op, input, who, ok, no });
    pump();
  });
}

async function saveNoteKey(input, who) {
  check(input && (input.network === 'mainnet' || input.network === 'signet'), 'Invalid network');
  check(typeof input.descriptor === 'string' && input.descriptor.length <= 8000, 'Invalid vault');
  check(typeof input.handle === 'string' && input.handle.length <= 700, 'Invalid handle');
  const record = JSON.stringify(input.record ?? null);
  check(input.record && record.length <= 20000, 'Invalid record');
  const { vault } = await inWorker('notekey', { descriptor: input.descriptor, network: input.network, handle: input.handle, at: input.at, sig: input.sig, record: input.record }, who);
  return { fn: 'put_btc_note_key', args: { p_vault: vault, p_network: input.network, p_record: record } };
}

async function saveTacSend(input, who) {
  check(input && (input.network === 'mainnet' || input.network === 'signet'), 'Invalid network');
  check(typeof input.descriptor === 'string' && input.descriptor.length <= 8000, 'Invalid vault');
  check(typeof input.handle === 'string' && input.handle.length <= 700, 'Invalid handle');
  check(/^[0-9a-f]{64}$/.test(String(input.id)), 'Invalid proposal');
  const body = JSON.stringify(input.body ?? null);
  check(input.body && body.length <= 40000, 'Invalid proposal');
  const { vault } = await inWorker('tacsend', { descriptor: input.descriptor, network: input.network, handle: input.handle, at: input.at, sig: input.sig, id: input.id }, who);
  return { fn: 'put_btc_tac_proposal', args: { p_vault: vault, p_id: input.id, p_network: input.network, p_body: body } };
}

async function admitBitcoinProposal(input, deps, who) {
  check(input && typeof input.psbt === 'string' && input.psbt.length <= 72000, 'Invalid proposal');
  check(typeof input.descriptor === 'string' && input.descriptor.length <= 8000, 'Invalid vault');
  check(input.network === 'mainnet' || input.network === 'signet', 'Invalid network');
  const job = { descriptor: input.descriptor, network: input.network, psbt: input.psbt };
  const { vault, id } = await inWorker('admit', job, who);
  let psbt = input.psbt;
  const prior = await deps.readBtcProposal(vault, id);
  // A copy that cannot merge is refused, never stored over what is there: replacing the
  // row would throw away every signature on it.
  if (prior) {
    try { psbt = (await inWorker('merge', { ...job, prior }, who)).psbt; }
    catch (error) {
      if (error.status === 503 || error.status === 429) throw error;
      throw new RequestError(409, 'That copy disagrees with the proposal in the queue');
    }
  }
  return { fn: 'put_btc_proposal', args: { p_vault: vault, p_id: id, p_network: input.network, p_psbt: psbt } };
}

function createHandler(deps, allowedOrigins = []) {
  let active = 0;
  // A slow body holds a slot, so one caller cannot take them all.
  const open = new Map();
  return async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const origin = req.headers.origin;
    if (allowedOrigins.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    }
    if (req.url === '/health' && req.method === 'GET') { res.writeHead(200); res.end('ok'); return; }
    if (!['/proposals', '/metadata', '/pq-key', '/pq-proposal', '/pq-signature', '/action', '/signature', '/reconcile', '/register', '/confirm', '/session', '/handle', '/btc-proposal', '/btc-vault', '/btc-vaults', '/btc-note-key', '/btc-tac-send'].includes(req.url)) { res.writeHead(404); res.end(); return; }
    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
    if (req.method !== 'POST') { res.writeHead(405); res.end(); return; }
    const caller = callerOf(req);
    if (active >= 32 || (open.get(caller) || 0) >= 8) { res.writeHead(503); res.end(); return; }
    active++;
    open.set(caller, (open.get(caller) || 0) + 1);
    try {
      check(/^application\/json(?:;|$)/i.test(req.headers['content-type'] || ''), 'Expected application/json');
      // A post-quantum signature is kilobytes, and a PQ execute can carry it
      // beside a full calldata; only those two routes get the larger limit.
      const limit = PQ_ROUTES.includes(req.url) ? PQ_BODY_LIMIT : BODY_LIMIT;
      if (PQ_ROUTES.includes(req.url)) pqRateLimit(req);
      let size = 0;
      const chunks = [];
      for await (const chunk of req) {
        size += chunk.length;
        if (size > limit) throw new RequestError(413, 'Proposal is too large');
        chunks.push(chunk);
      }
      let input;
      try { input = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
      catch (_) { throw new RequestError(400, 'Invalid JSON'); }
      if (req.url === '/pq-proposal') {
        const id = await deps.savePQProposal(await verifyPQProposal(input, deps));
        if (typeof id !== 'string' || !/^[0-9a-f-]{36}$/i.test(id)) throw new RequestError(503, 'Proposal was not saved');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id }));
        return;
      }
      if (req.url === '/pq-signature') {
        const count = await deps.savePQSignature(await verifyPQSignature(input, deps));
        if (!Number.isInteger(count)) throw new RequestError(503, 'Signature was not saved');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ count }));
        return;
      }
      if (req.url === '/pq-key') {
        await deps.saveMetadata(await verifyPQKey(input, deps));
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.url === '/metadata') {
        await deps.saveMetadata(await verifyMetadata(input, deps));
        res.writeHead(204);
        res.end();
        return;
      }
      if (['/btc-proposal', '/handle', '/btc-vault', '/btc-vaults', '/btc-note-key', '/btc-tac-send'].includes(req.url)) btcRateLimit(req);
      if (req.url === '/btc-tac-send') {
        await deps.saveMetadata(await saveTacSend(input, caller));
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.url === '/btc-note-key') {
        await deps.saveMetadata(await saveNoteKey(input, caller));
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.url === '/btc-vault') {
        for (const write of await saveBitcoinVault(input, caller)) await deps.saveMetadata(write);
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.url === '/btc-vaults') {
        const owner = btcOwner(input, () => 'list');
        const rows = await deps.readBtcVaults(owner.evm, input.network);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(rows));
        return;
      }
      if (req.url === '/btc-proposal') {
        await deps.saveMetadata(await admitBitcoinProposal(input, deps, caller));
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.url === '/handle') {
        const { link, ...write } = verifyHandle(input);
        await deps.saveMetadata(write);
        if (link) await deps.saveMetadata(link);
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.url === '/action') {
        await deps.saveAction(await verifyAction(input, deps));
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.url === '/register') {
        const id = await deps.saveRegistration(await verifyRegistration(input, deps));
        if (typeof id !== 'string' || !/^[0-9a-f-]{36}$/i.test(id)) throw new RequestError(503, 'Vault was not registered');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(id));
        return;
      }
      if (req.url === '/session') {
        const address = await verifySession(input, deps);
        const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
        // A reader token. It carries the proven address and nothing else, and
        // the `reader` role holds SELECT and no write grant at all — so a stolen
        // session cannot be turned into a write even against the vaults it can
        // read.
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ token: deps.readerToken(address, exp), address, exp }));
        return;
      }
      if (req.url === '/confirm') {
        await deps.saveConfirm(await verifyConfirm(input, deps));
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.url === '/reconcile') {
        await deps.saveReconcile(await verifyReconcile(input, deps));
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.url === '/signature') {
        const count = await deps.saveSignature(await verifySignature(input, deps));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(typeof count === 'number' ? count : null));
        return;
      }
      const proposal = await verifyProposal(input, deps);
      const id = await deps.saveProposal(proposal);
      if (typeof id !== 'string' || !/^[0-9a-f-]{36}$/i.test(id)) throw new RequestError(503, 'Proposal was not saved');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(id));
    } catch (error) {
      res.writeHead(error.status || 503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: error.status ? error.message : 'Proposal verification is unavailable' }));
    } finally {
      active--;
      if (open.get(caller) > 1) open.set(caller, open.get(caller) - 1); else open.delete(caller);
    }
  };
}

if (require.main === module) {
  const { PGRST_URL, PGRST_JWT_SECRET, PROPOSAL_RPC_URLS, PROPOSAL_ORIGINS, PQ_EXECUTORS, PORT = '3000' } = process.env;
  if (!PGRST_URL || !PGRST_JWT_SECRET || PGRST_JWT_SECRET.length < 32 || !PROPOSAL_RPC_URLS || !PROPOSAL_ORIGINS)
    throw new Error('Configure PGRST_URL, PGRST_JWT_SECRET, PROPOSAL_RPC_URLS and PROPOSAL_ORIGINS');
  const rpcUrls = JSON.parse(PROPOSAL_RPC_URLS);
  for (const url of [PGRST_URL, ...Object.values(rpcUrls)]) {
    if (!/^https:\/\//.test(url)) throw new Error('Backend URLs must use HTTPS');
  }
  const pqExecutors = PQ_EXECUTORS ? JSON.parse(PQ_EXECUTORS) : DEFAULT_PQ_EXECUTORS;
  for (const a of Object.values(pqExecutors)) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new Error('PQ_EXECUTORS must map chain ids to addresses');
  }
  const server = createServer(createHandler(dependencies({ postgrestUrl: PGRST_URL.replace(/\/$/, ''), jwtSecret: PGRST_JWT_SECRET, rpcUrls, pqExecutors }), PROPOSAL_ORIGINS.split(',')));
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;
  server.listen(Number(PORT), '0.0.0.0');
}

module.exports = { verifyPQKey, PQ_KEY_TYPES, verifyPQProposal, verifyPQSignature, pqDigest, pqIface,
  PQ_EXECUTE_TYPES, PQ_CANCEL_TYPES, PQ_CANCEL_WALLET_TYPES, PQ_LOCK_TYPES, DEFAULT_PQ_EXECUTORS, PQ_BODY_LIMIT, BODY_LIMIT, saveTacSend, saveNoteKey, saveBitcoinVault, btcOwner, admitBitcoinProposal, verifyHandle, verifyProposal, verifyMetadata, verifyAction, verifySignature, verifyReconcile, verifyRegistration, verifyConfirm, verifySession, createHandler, dependencies, serviceToken, senderSlot, viem, ox, typedHash, recoverAddress, TYPES, META_TYPES, ACTION_TYPES, SESSION_TYPES, iface };
