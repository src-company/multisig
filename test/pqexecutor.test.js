// PQExec — the browser client for PQExecutor.
//
//   node --test test/pqexecutor.test.js
//   UPDATE_FIXTURES=1 node --test test/pqexecutor.test.js   (rewrite the plans)
//
// The plans this file builds are what users will sign to make a wallet
// quantum-safe, so they are pinned twice: here against a committed fixture,
// and in test/PQExecutorPlans.t.sol, which rebuilds the same calldata in
// Solidity, requires it byte for byte, and runs the upgrade on a real wallet.

const { test, before } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto, createECDH } = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const FIXTURE = path.join(__dirname, 'fixtures', 'pqexec-plans.json');

const sandbox = { crypto: webcrypto, console };
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
sandbox.TextEncoder = TextEncoder; sandbox.TextDecoder = TextDecoder;
vm.createContext(sandbox);
for (const f of ['viem.min.js', 'hashsig.js', 'pqexecutor.js']) {
  vm.runInContext(fs.readFileSync(path.join(ROOT, 'dapp', f), 'utf8'), sandbox);
}
const { PQExec, viem, ox } = sandbox;
// Calldata decoding by name over a parsed ABI, refusing any other function.
const iface = (abi) => ({
  decodeFunctionData(name, data) { const d = viem.decodeFunctionData({ abi, data }); assert.strictEqual(d.functionName, name); return d.args; },
  parseTransaction({ data }) { const d = viem.decodeFunctionData({ abi, data }); return { name: d.functionName, args: d.args }; },
});
const plain = (v) => JSON.parse(JSON.stringify(v));

const A = (n) => '0x' + n.toString(16).padStart(40, '0');
const SCENARIO = {
  executor: A(0xe0),
  wallet: A(0xb0),
  factory: A(0xf0),
  owners: [A(0x0a), A(0x0b)], // getOwners() order
  walletThreshold: 2,
  keys: [
    { verifier: A(0x101), publicKey: '0x' + '11'.repeat(96), owner: 'alice' },
    { verifier: A(0x102), publicKey: '0x' + '22'.repeat(32), owner: 'bob' },
  ],
  threshold: 2,
  pending: ['0x' + 'cd'.repeat(32)],
  salt: 7,
  walletDelay: 86400,
};

test('keyId matches abi.encode(verifier, publicKey)', () => {
  const k = SCENARIO.keys[0];
  assert.strictEqual(
    PQExec.keyId(k.verifier, k.publicKey),
    viem.keccak256(viem.encodeAbiParameters([{ type: 'address' }, { type: 'bytes' }], [k.verifier, k.publicKey]))
  );
});

test('sortKeys orders by id, keeps labels, refuses duplicates and empties', () => {
  const sorted = PQExec.sortKeys(SCENARIO.keys);
  assert.ok(BigInt(sorted[0].id) < BigInt(sorted[1].id));
  assert.deepStrictEqual(plain(sorted.map((k) => k.owner)).sort(), ['alice', 'bob']);
  assert.throws(() => PQExec.sortKeys([SCENARIO.keys[0], SCENARIO.keys[0]]), /duplicate/);
  assert.throws(() => PQExec.sortKeys([]), /no keys/);
  assert.throws(() => PQExec.sortKeys(Array.from({ length: 33 }, (_, i) => ({ verifier: A(i + 1), publicKey: '0x' }))), /at most 32/);
});

test('configureData validates thresholds', () => {
  const keys = SCENARIO.keys;
  assert.throws(() => PQExec.configureData({ keys, threshold: 0 }), /threshold/);
  assert.throws(() => PQExec.configureData({ keys, threshold: 3 }), /threshold/);
  assert.throws(() => PQExec.configureData({ keys, threshold: 1, ecdsaSigners: [A(1)], ecdsaThreshold: 0 }), /ECDSA/);
  assert.throws(() => PQExec.configureData({ keys, threshold: 1, ecdsaSigners: [A(1)], ecdsaThreshold: 2 }), /ECDSA/);
  assert.throws(() => PQExec.configureData({ keys, threshold: 1, ecdsaSigners: [A(1), A(1)], ecdsaThreshold: 1 }), /duplicate/);
});

test('the safe default is always hybrid', () => {
  assert.throws(() => PQExec.safeDefaultNewWallet({ ...SCENARIO, ecdsaSigners: [] }), /hybrid/);
  assert.throws(() => PQExec.safeDefaultUpgrade({ ...SCENARIO, walletThreshold: 0 }), /hybrid/);
  assert.throws(() => PQExec.safeDefaultUpgrade({ ...SCENARIO, owners: [] }), /owners/);
  assert.throws(() => PQExec.safeDefaultUpgrade({ ...SCENARIO, owners: [SCENARIO.executor] }), /already an owner/);
});

test('upgrade batch: configure, install, then lockSelf with the pending entries — one atomic lock', () => {
  const plan = PQExec.safeDefaultUpgrade({ ...SCENARIO, pending: ['0x' + 'ee'.repeat(32), SCENARIO.pending[0], SCENARIO.pending[0]] });
  assert.strictEqual(plan.to, SCENARIO.wallet);
  const w = iface(PQExec.WALLET_ABI);
  const pq = iface(PQExec.ABI);
  const [targets, values, datas] = w.decodeFunctionData('batch', plan.data);
  assert.strictEqual(targets.length, 3);
  assert.ok(values.every((v) => v === 0n));
  const ex = viem.getAddress(SCENARIO.executor);
  const wa = viem.getAddress(SCENARIO.wallet);
  assert.deepStrictEqual(plain(targets), [ex, wa, ex]);
  const cfg = pq.decodeFunctionData('configure', datas[0]);
  assert.strictEqual(Number(cfg[1]), 2);
  assert.strictEqual(Number(cfg[3]), 2, 'hybrid threshold defaults to the wallet threshold');
  assert.deepStrictEqual(plain(cfg[2].map((a) => a.toLowerCase())), SCENARIO.owners, 'hybrid signers default to the owners');
  assert.strictEqual(w.parseTransaction({ data: datas[1] }).name, 'setExecutor');
  // The owners to remove are read on chain; the pending entries are cancelled
  // in the same call, as a strictly ascending, de-duplicated list.
  const lock = pq.parseTransaction({ data: datas[2] });
  assert.strictEqual(lock.name, 'lockSelf');
  assert.deepStrictEqual(plain(lock.args[0]), [SCENARIO.pending[0], '0x' + 'ee'.repeat(32)]);
});

test('post-quantum threshold is capped so a bundle fits one transaction', () => {
  const keys = Array.from({ length: 13 }, (_, i) => ({ verifier: A(i + 1), publicKey: '0x' + (i + 1).toString(16).padStart(2, '0') }));
  assert.throws(() => PQExec.configureData({ keys, threshold: 13 }), /at most 12/);
  assert.doesNotThrow(() => PQExec.configureData({ keys, threshold: 12 }));
});

test('new-wallet salt is bound to the caller, random below', () => {
  const caller = A(0xc0ffee);
  const a = PQExec.walletSalt({ caller });
  const b = PQExec.walletSalt({ caller });
  assert.strictEqual(a >> 96n, BigInt(caller));
  assert.notStrictEqual(a, b);
  assert.strictEqual(PQExec.walletSalt({ salt: 7 }), 7);
  assert.throws(() => PQExec.walletSalt({}), /caller/);
});

// ── key registry ─────────────────────────────────────────────────────────
// Test-only secp256k1 signer (fixed k = 2), as in test/proposals.test.js.
// NEVER use for a real key.
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hex64 = (x) => x.toString(16).padStart(64, '0');
function pub(key) { const c = createECDH('secp256k1'); c.setPrivateKey(Buffer.from(hex64(key), 'hex')); return c.getPublicKey(); }
function addr(key) { return '0x' + viem.keccak256('0x' + pub(key).subarray(1).toString('hex')).slice(-40); }
function ecsign(hash, key) {
  const point = pub(2n);
  const r = BigInt('0x' + point.subarray(1, 33).toString('hex')) % N;
  let s = ((BigInt(hash) + r * key) * ((N + 1n) / 2n)) % N;
  let parity = point[64] & 1;
  if (s > N / 2n) { s = N - s; parity ^= 1; }
  return '0x' + hex64(r) + hex64(s) + (27 + parity).toString(16);
}

const DEP = { executor: A(0xe0), verifiers: { slhdsa: A(0x5d), wots: A(0x77), targetsum: A(0x75) } };
const WALLET = A(0xb0);
const OWNER_KEYS = [1n, 3n];
const OWNERS = OWNER_KEYS.map(addr);

function row(ownerKey, overrides = {}, signerKey = ownerKey) {
  const r = { owner: addr(ownerKey).toLowerCase(), verifier: DEP.verifiers.slhdsa, public_key: '0x' + ownerKey.toString(16).padStart(2, '0').repeat(32),
    issued_at: 1900000000, ...overrides };
  const t = PQExec.keyAttestationTypedData({ chainId: 11155111, wallet: WALLET, verifier: r.verifier, publicKey: r.public_key, issuedAt: r.issued_at });
  r.attestation = ecsign(viem.hashTypedData(t), signerKey);
  return r;
}
const CTX = { chainId: 11155111, wallet: WALLET, owners: OWNERS, verifiers: DEP.verifiers };

test('key attestations verify only for the owner, the vault, the key and a listed verifier', () => {
  assert.strictEqual(PQExec.verifyKeyAttestation(row(1n), CTX), true);
  // An attestation the owner never signed (signed by another owner, claimed for this one).
  assert.strictEqual(PQExec.verifyKeyAttestation(row(1n, {}, 3n), CTX), false);
  // A non-owner registering their own key.
  assert.strictEqual(PQExec.verifyKeyAttestation(row(5n), CTX), false);
  // A verifier the deployment does not list.
  assert.strictEqual(PQExec.verifyKeyAttestation(row(1n, { verifier: A(0x99) }), CTX), false);
  // The key swapped after signing.
  assert.strictEqual(PQExec.verifyKeyAttestation({ ...row(1n), public_key: '0x' + 'ee'.repeat(32) }, CTX), false);
  // Another vault's attestation.
  assert.strictEqual(PQExec.verifyKeyAttestation(row(1n), { ...CTX, wallet: A(0xb1) }), false);
  // Garbage never throws.
  assert.strictEqual(PQExec.verifyKeyAttestation({ owner: 'x' }, CTX), false);
});

test('the upgrade waits for every owner and uses only verified keys', () => {
  const base = { chainId: 11155111, wallet: WALLET, owners: OWNERS, walletThreshold: 2, deployment: DEP };
  const one = PQExec.upgradeFromRegistry({ ...base, rows: [row(1n)] });
  assert.strictEqual(one.plan, null);
  assert.deepStrictEqual(plain(one.missing), [OWNERS[1]]);
  // A forged row for the missing owner does not count.
  const forged = PQExec.upgradeFromRegistry({ ...base, rows: [row(1n), row(3n, {}, 1n)] });
  assert.strictEqual(forged.plan, null);
  // Everyone registered: the plan is exactly the safe-default upgrade with those keys.
  const ok = PQExec.upgradeFromRegistry({ ...base, rows: [row(1n), row(3n)] });
  assert.ok(ok.plan);
  const expected = PQExec.safeDefaultUpgrade({
    wallet: WALLET, executor: DEP.executor, owners: OWNERS, walletThreshold: 2, threshold: 2,
    keys: OWNER_KEYS.map((k) => ({ verifier: DEP.verifiers.slhdsa, publicKey: row(k).public_key })), pending: [],
  });
  assert.strictEqual(ok.plan.data, expected.data);
  assert.throws(() => PQExec.upgradeFromRegistry({ ...base, deployment: null, rows: [] }), /not offered/);
});

test('post-quantum is live on Ethereum and Sepolia, SLH-DSA only, and inert elsewhere', () => {
  for (const id of [1, 11155111]) {
    const d = PQExec.deployment(id);
    assert.strictEqual(d.executor, '0x00000030d983b5fB0C3d5A5554C9Ae0E77D95416');
    assert.deepStrictEqual(Object.keys(d.verifiers), ['slhdsa']);
  }
  assert.strictEqual(PQExec.deployment(8453), null);
});

// ── operating a locked wallet ────────────────────────────────────────────

vm.runInContext(fs.readFileSync(path.join(ROOT, 'dapp', 'slhdsa.min.js'), 'utf8'), sandbox);
before(() => sandbox.SlhDsa.ready);
const NOBLE = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'slhdsa-noble-sha2-128s.json'), 'utf8'));
const PLANS = JSON.parse(fs.readFileSync(FIXTURE, 'utf8'));

test('proposalDigest reproduces the contract-checked digests for every kind', () => {
  const ctx = { chainId: 31337, executor: SCENARIO.executor, multisig: SCENARIO.wallet };
  const exec = { kind: 'execute', epoch: 2, nonce: 3, deadline: 1900000000, min_gas: 50000, target: A(0xdead), value: '1', call_data: '0x1234' };
  assert.strictEqual(PQExec.proposalDigest(exec, ctx), PLANS.executeDigest);
  // minGas is signed: a different floor is a different digest.
  assert.notStrictEqual(PQExec.proposalDigest({ ...exec, min_gas: 0 }, ctx), PLANS.executeDigest);
  const hashes = SCENARIO.pending.concat([PLANS.executeDigest]);
  assert.strictEqual(PQExec.proposalDigest({ kind: 'cancel', epoch: 2, hashes, deadline: 1900000000 }, ctx), PLANS.cancelDigest);
  assert.strictEqual(PQExec.proposalDigest({ kind: 'cancelWallet', epoch: 2, hashes: SCENARIO.pending, deadline: 1900000000 }, ctx), PLANS.cancelWalletDigest);
  assert.strictEqual(PQExec.proposalDigest({ kind: 'lock', epoch: 2, hashes: SCENARIO.pending, deadline: 1900000000 }, ctx), PLANS.lockDigest);
  assert.throws(() => PQExec.proposalDigest({ kind: 'nope', epoch: 0 }, ctx), /unknown/);
});

test('only genuine signatures from on-chain keys and signers count', () => {
  const digest = NOBLE.cases[0].digest;
  const other = NOBLE.cases[1];
  const keyId = '0x' + '11'.repeat(32);
  const state = {
    keys: [{ verifier: DEP.verifiers.slhdsa, id: keyId, publicKey: NOBLE.publicKey },
           { verifier: DEP.verifiers.wots, id: '0x' + '22'.repeat(32), publicKey: NOBLE.publicKey }],
    ecdsaSigners: [OWNERS[0]],
  };
  const ec = ecsign(digest, 1n);
  const sigs = [
    { kind: 'pq', key_index: 0, signer: keyId, signature: NOBLE.cases[0].signature },          // counts
    { kind: 'pq', key_index: 0, signer: keyId, signature: NOBLE.cases[0].signature },          // duplicate
    { kind: 'pq', key_index: 0, signer: keyId, signature: other.signature },                    // another digest
    { kind: 'pq', key_index: 1, signer: state.keys[1].id, signature: NOBLE.cases[0].signature }, // not an SLH-DSA key
    { kind: 'pq', key_index: 0, signer: '0x' + '99'.repeat(32), signature: NOBLE.cases[0].signature }, // wrong signer id
    { kind: 'pq', key_index: 5, signer: keyId, signature: NOBLE.cases[0].signature },           // no such key
    { kind: 'ecdsa', signer: OWNERS[0].toLowerCase(), signature: ec },                           // counts
    { kind: 'ecdsa', signer: OWNERS[1].toLowerCase(), signature: ecsign(digest, 3n) },           // not in the set
    { kind: 'ecdsa', signer: OWNERS[1].toLowerCase(), signature: ec },                           // claims the wrong signer
    { kind: 'ecdsa', signer: OWNERS[0].toLowerCase(), signature: '0x1234' },                     // garbage
  ];
  const v = PQExec.verifiedSignatures(sigs, digest, state, DEP, { SlhDsa: sandbox.SlhDsa });
  assert.deepStrictEqual(plain(v.pq.map((x) => x.keyIndex)), [0]);
  assert.deepStrictEqual(plain(v.ecdsa.map((x) => x.signer)), [OWNERS[0].toLowerCase()]);
});

test('bundles pick by key index and signer order, and say what is missing', () => {
  const ver = { pq: [{ keyIndex: 2, signature: '0x02' }, { keyIndex: 0, signature: '0x00' }, { keyIndex: 1, signature: '0x01' }],
    ecdsa: [{ signer: OWNERS[1].toLowerCase(), signature: '0x' + '22'.repeat(64) + '1b' }, { signer: OWNERS[0].toLowerCase(), signature: '0x' + '11'.repeat(64) + '1c' }] };
  const b = PQExec.bundleFrom(ver, { threshold: 2, ecdsaThreshold: 2 });
  assert.strictEqual(b.ready, true);
  assert.deepStrictEqual(plain(b.sigs.map((x) => x.key)), [0, 1]);
  const lowFirst = BigInt(OWNERS[0]) < BigInt(OWNERS[1]) ? '11' : '22';
  assert.strictEqual(b.ecdsa.slice(2, 4), lowFirst);
  const short = PQExec.bundleFrom({ pq: ver.pq.slice(0, 1), ecdsa: [] }, { threshold: 2, ecdsaThreshold: 1 });
  assert.deepStrictEqual([short.ready, short.needPQ, short.needECDSA], [false, 1, 1]);
  assert.strictEqual(PQExec.bundleFrom({ pq: ver.pq, ecdsa: [] }, { threshold: 1, ecdsaThreshold: 0 }).ecdsa, '0x');
});

test('submit and release calldata decode back to the proposal', () => {
  const pqi = iface(PQExec.ABI);
  const row = { kind: 'execute', epoch: 2, nonce: 3, deadline: 1900000000, min_gas: 70000, target: A(0xdead), value: '5', call_data: '0x1234' };
  const bundle = { sigs: [{ key: 0, signature: '0xaa' }], ecdsa: '0x' };
  const d = pqi.decodeFunctionData('execute', PQExec.submitData(row, SCENARIO.wallet, bundle));
  assert.strictEqual(d[1].toLowerCase(), row.target);
  assert.strictEqual(d[2], 5n);
  assert.strictEqual(Number(d[4]), row.deadline);
  assert.strictEqual(Number(d[5]), 70000, 'minGas is submitted as signed');
  const q = pqi.decodeFunctionData('executeQueued', PQExec.executeQueuedData(row, SCENARIO.wallet));
  assert.deepStrictEqual([Number(q[4]), Number(q[5]), Number(q[6]), Number(q[7])], [3, 2, 1900000000, 70000]);
  const c = pqi.decodeFunctionData('cancel', PQExec.submitData({ kind: 'cancel', epoch: 2, hashes: SCENARIO.pending, deadline: 1800000000 }, SCENARIO.wallet, bundle));
  assert.deepStrictEqual(plain(c[1]), SCENARIO.pending);
  assert.strictEqual(Number(c[2]), 1800000000);
  const cw = pqi.decodeFunctionData('cancelWallet', PQExec.submitData({ kind: 'cancelWallet', epoch: 2, hashes: SCENARIO.pending, deadline: 1800000000 }, SCENARIO.wallet, bundle));
  assert.strictEqual(Number(cw[2]), 1800000000);
  const l = pqi.decodeFunctionData('lockWallet', PQExec.submitData({ kind: 'lock', epoch: 2, hashes: SCENARIO.pending, deadline: 1900000000 }, SCENARIO.wallet, bundle));
  assert.deepStrictEqual(plain(l[1]), SCENARIO.pending);
  assert.strictEqual(Number(l[2]), 1900000000);
});

function buildPlans() {
  const upgrade = PQExec.safeDefaultUpgrade(SCENARIO);
  const created = PQExec.safeDefaultNewWallet({
    ...SCENARIO, ecdsaSigners: [SCENARIO.owners[1], SCENARIO.owners[0]], ecdsaThreshold: 2,
  });
  const digest = PQExec.executeDigest({
    chainId: 31337, executor: SCENARIO.executor, multisig: SCENARIO.wallet, target: A(0xdead), value: 1, data: '0x1234',
    nonce: 3, epoch: 2, deadline: 1900000000, minGas: 50000,
  });
  const base = { chainId: 31337, executor: SCENARIO.executor, multisig: SCENARIO.wallet, epoch: 2 };
  const cancel = PQExec.cancelDigest({ ...base, hashes: SCENARIO.pending.concat([digest]), deadline: 1900000000 });
  const cancelWallet = PQExec.cancelWalletDigest({ ...base, txHashes: SCENARIO.pending, deadline: 1900000000 });
  const lock = PQExec.lockDigest({ ...base, txHashes: SCENARIO.pending, deadline: 1900000000 });
  return plain({
    note: 'Generated by test/pqexecutor.test.js from dapp/pqexecutor.js; rebuilt in Solidity by test/PQExecutorPlans.t.sol.',
    scenario: SCENARIO,
    sortedKeyIds: upgrade.keys.map((k) => k.id),
    upgrade: upgrade.data,
    newWallet: created.data,
    executeDigest: digest,
    cancelDigest: cancel,
    cancelWalletDigest: cancelWallet,
    lockDigest: lock,
  });
}

test('plans match the committed fixture', () => {
  const text = JSON.stringify(buildPlans(), null, 2) + '\n';
  if (process.env.UPDATE_FIXTURES) fs.writeFileSync(FIXTURE, text);
  assert.strictEqual(fs.readFileSync(FIXTURE, 'utf8'), text, 'run with UPDATE_FIXTURES=1 and re-run forge tests');
});
