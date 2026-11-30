// PQExec — the browser client for PQExecutor.
//
//   node --test test/pqexecutor.test.js
//   UPDATE_FIXTURES=1 node --test test/pqexecutor.test.js   (rewrite the plans)
//
// The plans this file builds are what users will sign to make a wallet
// quantum-safe, so they are pinned twice: here against a committed fixture,
// and in test/PQExecutorPlans.t.sol, which rebuilds the same calldata in
// Solidity, requires it byte for byte, and runs the upgrade on a real wallet.

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const FIXTURE = path.join(__dirname, 'fixtures', 'pqexec-plans.json');

const sandbox = { crypto: webcrypto, console };
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
for (const f of ['ethers.slim.min.js', 'hashsig.js', 'pqexecutor.js']) {
  vm.runInContext(fs.readFileSync(path.join(ROOT, 'dapp', f), 'utf8'), sandbox);
}
const { PQExec, ethers } = sandbox;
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
    ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(['address', 'bytes'], [k.verifier, k.publicKey]))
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

test('upgrade batch: configure, install, lockSelf, cancel pending — in that order', () => {
  const plan = PQExec.safeDefaultUpgrade(SCENARIO);
  assert.strictEqual(plan.to, SCENARIO.wallet);
  const w = new ethers.Interface(PQExec.WALLET_ABI);
  const pq = new ethers.Interface(PQExec.ABI);
  const [targets, values, datas] = w.decodeFunctionData('batch', plan.data);
  assert.strictEqual(targets.length, 3 + SCENARIO.pending.length);
  assert.ok(values.every((v) => v === 0n));
  const ex = ethers.getAddress(SCENARIO.executor);
  const wa = ethers.getAddress(SCENARIO.wallet);
  assert.deepStrictEqual(plain(targets), [ex, wa, ex, wa]);
  const cfg = pq.decodeFunctionData('configure', datas[0]);
  assert.strictEqual(Number(cfg[1]), 2);
  assert.strictEqual(Number(cfg[3]), 2, 'hybrid threshold defaults to the wallet threshold');
  assert.deepStrictEqual(plain(cfg[2].map((a) => a.toLowerCase())), SCENARIO.owners, 'hybrid signers default to the owners');
  assert.strictEqual(w.parseTransaction({ data: datas[1] }).name, 'setExecutor');
  // The owners to remove are read on chain by lockSelf, not listed here.
  assert.strictEqual(pq.parseTransaction({ data: datas[2] }).name, 'lockSelf');
  assert.strictEqual(w.parseTransaction({ data: datas[3] }).name, 'cancelQueued');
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

function buildPlans() {
  const upgrade = PQExec.safeDefaultUpgrade(SCENARIO);
  const created = PQExec.safeDefaultNewWallet({
    ...SCENARIO, ecdsaSigners: [SCENARIO.owners[1], SCENARIO.owners[0]], ecdsaThreshold: 2,
  });
  const digest = PQExec.executeDigest({
    chainId: 31337, executor: SCENARIO.executor, multisig: SCENARIO.wallet, target: A(0xdead), value: 1, data: '0x1234',
    nonce: 3, epoch: 2, deadline: 1900000000,
  });
  const base = { chainId: 31337, executor: SCENARIO.executor, multisig: SCENARIO.wallet, epoch: 2 };
  const cancel = PQExec.cancelDigest({ ...base, hashes: SCENARIO.pending.concat([digest]) });
  const cancelWallet = PQExec.cancelWalletDigest({ ...base, txHashes: SCENARIO.pending });
  const lock = PQExec.lockDigest({ ...base, nonce: 3 });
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
