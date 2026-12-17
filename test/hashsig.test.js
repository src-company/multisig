// HashSig — the browser signer for HashSigExecutor.
//
//   node --test test/hashsig.test.js
//   UPDATE_FIXTURES=1 node --test test/hashsig.test.js   (rewrite the vector)
//
// dapp/hashsig.js runs in a sandbox next to the vendored viem, the way the
// page will load it. Three things are defended here:
//
// 1. Its keccak256 is keccak256. It is hand-written for speed, so it is checked
//    against viem on every input length across several sponge blocks.
// 2. It agrees with the contract. test/fixtures/hashsig-vector.json is
//    regenerated here and must match the committed file byte for byte;
//    test/HashSigVectors.t.sol checks the same file against the Solidity
//    reference signer and the on-chain verifier. Neither side can drift alone.
// 3. A signature never exists before its leaf is persisted. sign() awaits the
//    persist callback first, and a persist that throws leaves no signature.

const { test, beforeEach } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const FIXTURE = path.join(__dirname, 'fixtures', 'hashsig-vector.json');

const sandbox = { crypto: webcrypto, console };
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
sandbox.TextEncoder = TextEncoder; sandbox.TextDecoder = TextDecoder;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'dapp', 'viem.min.js'), 'utf8'), sandbox);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'dapp', 'hashsig.js'), 'utf8'), sandbox);
const { HashSig, viem } = sandbox;

// Plain JSON round-trip strips sandbox-realm prototypes so deepStrictEqual
// compares values, not realms.
const plain = (v) => JSON.parse(JSON.stringify(v));

const id = (s) => viem.keccak256(viem.stringToHex(s));

const KEY = HashSig.generate({ height: 3, secret: id('hashsig vector secret'), seed: id('hashsig vector seed') });
const noop = async () => {};

// Each test starts from KEY's fresh state, which the stale-key guard would
// otherwise (rightly) refuse after the first test signs with it.
beforeEach(() => HashSig._internal.forgetIssued());

function flipHex(h, at) {
  const i = 2 + at;
  return h.slice(0, i) + (h[i] === '0' ? '1' : '0') + h.slice(i + 1);
}

// ── keccak256 ──────────────────────────────────────────────────────────

test('keccak256 matches viem for every length 0..700', () => {
  for (let len = 0; len <= 700; len++) {
    const b = new Uint8Array(len);
    for (let i = 0; i < len; i++) b[i] = (i * 131 + len * 7 + 13) & 0xff;
    assert.strictEqual(HashSig.toHex(HashSig.keccak256(b)), viem.keccak256(HashSig.toHex(b)), 'length ' + len);
  }
});

test('keccak256 matches viem on random 2208-byte leaf inputs', () => {
  for (let k = 0; k < 20; k++) {
    const b = webcrypto.getRandomValues(new Uint8Array(2208));
    assert.strictEqual(HashSig.toHex(HashSig.keccak256(b)), viem.keccak256(HashSig.toHex(b)));
  }
});

test('keccak256 of empty input is the known constant', () => {
  assert.strictEqual(
    HashSig.toHex(HashSig.keccak256(new Uint8Array(0))),
    '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
  );
});

// ── keys ───────────────────────────────────────────────────────────────

test('generate is deterministic given secret and seed', () => {
  const again = HashSig.generate({ height: 3, secret: KEY.secret, seed: KEY.seed });
  assert.strictEqual(again.root, KEY.root);
  assert.strictEqual(KEY.next, 0);
  assert.strictEqual(KEY.tree.length, 4);
  assert.strictEqual(KEY.tree[0].length, 8);
  assert.strictEqual(KEY.tree[3][0], KEY.root);
});

test('generate draws fresh secret and seed when none are given', () => {
  const a = HashSig.generate({ height: 1 });
  const b = HashSig.generate({ height: 1 });
  assert.notStrictEqual(a.secret, b.secret);
  assert.notStrictEqual(a.seed, b.seed);
  assert.notStrictEqual(a.root, b.root);
});

test('generate refuses heights out of range', () => {
  assert.throws(() => HashSig.generate({ height: -1 }));
  assert.throws(() => HashSig.generate({ height: 21 }));
  assert.throws(() => HashSig.generate({ height: 2.5 }));
});

test('key survives a JSON round trip', async () => {
  const stored = JSON.parse(JSON.stringify(KEY));
  const digest = id('json');
  const { sig } = await HashSig.sign(stored, digest, { keyIndex: 0, persist: noop });
  assert.ok(HashSig.verify(HashSig.publicKey(KEY), digest, sig));
});

test('publicKey is the configure tuple and nothing secret', () => {
  assert.deepStrictEqual(plain(HashSig.publicKey(KEY)), { seed: KEY.seed, root: KEY.root, height: 3 });
});

// ── sign / verify ──────────────────────────────────────────────────────

test('every leaf signs and verifies', async () => {
  let key = KEY;
  const pub = HashSig.publicKey(KEY);
  for (let leaf = 0; leaf < 8; leaf++) {
    const digest = id('msg ' + leaf);
    const out = await HashSig.sign(key, digest, { keyIndex: 2, persist: noop, rotation: leaf === 7 });
    assert.strictEqual(out.sig.leaf, leaf);
    assert.strictEqual(out.sig.key, 2);
    assert.strictEqual(out.sig.chain.length, 67);
    assert.strictEqual(out.sig.path.length, 3);
    assert.ok(HashSig.verify(pub, digest, out.sig), 'leaf ' + leaf);
    key = out.key;
  }
  assert.strictEqual(HashSig.remaining(key), 0);
  await assert.rejects(HashSig.sign(key, id('one too many'), { keyIndex: 0, persist: noop, rotation: true }), /exhausted/);
});

test('the last leaves are reserved for rotation', async () => {
  // Height 3: 8 leaves, reserve 1. Height 10: reserve 16.
  assert.strictEqual(HashSig.reserve(KEY), 1);
  assert.strictEqual(HashSig.reserve({ height: 10 }), 16);
  assert.strictEqual(HashSig.reserve({ height: 0 }), 0);
  const nearlyDone = HashSig.skip(KEY, 7);
  assert.deepStrictEqual(plain(HashSig.status(nearlyDone)), { remaining: 1, reserve: 1, low: true, mustRotate: true });
  assert.deepStrictEqual(plain(HashSig.status(KEY)), { remaining: 8, reserve: 1, low: false, mustRotate: false });
  let persisted = false;
  await assert.rejects(
    HashSig.sign(nearlyDone, id('ordinary'), { keyIndex: 0, persist: async () => { persisted = true; } }),
    /rotation reserve/
  );
  assert.strictEqual(persisted, false, 'a refused signature spends no leaf');
  const { sig } = await HashSig.sign(nearlyDone, id('rotate'), { keyIndex: 0, persist: noop, rotation: true });
  assert.strictEqual(sig.leaf, 7);
});

test('a corrupt counter or tree is refused before any leaf is spent', async () => {
  const bad = [
    { ...KEY, next: undefined },
    { ...KEY, next: NaN },
    { ...KEY, next: -1 },
    { ...KEY, next: 2.5 },
    { ...KEY, next: 9 },
    { ...KEY, v: 2 },
    { ...KEY, root: KEY.tree[0][0] },
    { ...KEY, tree: KEY.tree.slice(0, 3) },
    { ...KEY, scheme: 'targetsum' },
  ];
  for (const [i, k] of bad.entries()) {
    let persisted = false;
    await assert.rejects(
      HashSig.sign(k, id('corrupt'), { keyIndex: 0, persist: async () => { persisted = true; } }),
      /corrupt|format|tree|not a WOTS key/,
      'case ' + i
    );
    assert.strictEqual(persisted, false, 'case ' + i);
  }
  await assert.rejects(HashSig.sign(KEY, '0x1234', { keyIndex: 0, persist: noop }), /hex|bytes/);
});

test('a corrupted cached tree is caught by the self-check', async () => {
  const tree = KEY.tree.map((level) => level.slice());
  tree[0][1] = flipHex(tree[0][1], 3); // sibling of leaf 0, used in its path
  await assert.rejects(
    HashSig.sign({ ...KEY, tree }, id('self-check'), { keyIndex: 0, persist: noop }),
    /self-check/
  );
});

test('verify rejects the wrong digest, key, leaf, chain, path and shape', async () => {
  const pub = HashSig.publicKey(KEY);
  const digest = id('tamper');
  const { sig } = await HashSig.sign(HashSig.skip(KEY, 2), digest, { keyIndex: 0, persist: noop });
  assert.ok(HashSig.verify(pub, digest, sig));

  const other = HashSig.generate({ height: 3, secret: id('other'), seed: id('other seed') });
  const bad = [
    [pub, id('different'), sig],
    [HashSig.publicKey(other), digest, sig],
    [pub, digest, { ...sig, leaf: 3 }],
    [pub, digest, { ...sig, leaf: 8 }],
    [pub, digest, { ...sig, leaf: -1 }],
    [pub, digest, { ...sig, r: flipHex(sig.r, 10) }],
    [pub, digest, { ...sig, chain: sig.chain.map((c, i) => (i === 40 ? flipHex(c, 5) : c)) }],
    [pub, digest, { ...sig, chain: sig.chain.slice(0, 66) }],
    [pub, digest, { ...sig, path: sig.path.map((p, i) => (i === 1 ? flipHex(p, 0) : p)) }],
    [pub, digest, { ...sig, path: sig.path.concat([sig.path[0]]) }],
    [pub, digest, { ...sig, chain: 'nope' }],
    [pub, '0x1234', sig],
  ];
  bad.forEach(([p, d, s], i) => assert.strictEqual(HashSig.verify(p, d, s), false, 'case ' + i));
});

test('hashing any chain one step forward is caught', async () => {
  // A forger holding one signature can walk any chain forward, which raises
  // that digit. For a message digit the checksum chains would then have to go
  // down, which needs a preimage; for a checksum digit the leaf no longer
  // matches. Either way, every single-step advance must fail.
  const { walk, digits, messageHash } = HashSig._internal;
  const pub = HashSig.publicKey(KEY);
  const digest = id('advance');
  const { sig } = await HashSig.sign(KEY, digest, { keyIndex: 0, persist: noop });
  const f = (h) => HashSig.fromHex(h, 32);
  const d = digits(messageHash(f(sig.r), f(KEY.seed), f(KEY.root), sig.leaf, f(digest)));
  let tried = 0;
  for (let i = 0; i < 67; i++) {
    if (d[i] === 15) continue;
    const forged = { ...sig, chain: sig.chain.slice() };
    forged.chain[i] = HashSig.toHex(walk(f(KEY.seed), sig.leaf, i, d[i], d[i] + 1, f(sig.chain[i])));
    assert.strictEqual(HashSig.verify(pub, digest, forged), false, 'chain ' + i);
    tried++;
  }
  assert.ok(tried > 50);
});

test('bundle sorts by key index and refuses duplicates', () => {
  const s = (key) => ({ key, leaf: 0, r: '0x', chain: [], path: [] });
  assert.deepStrictEqual(plain(HashSig.bundle([s(2), s(0), s(1)]).map((x) => x.key)), [0, 1, 2]);
  assert.throws(() => HashSig.bundle([s(1), s(1)]), /two signatures/);
});

// ── state ──────────────────────────────────────────────────────────────

test('sign persists the advanced counter before the signature exists', async () => {
  const order = [];
  const out = await HashSig.sign(KEY, id('order'), {
    keyIndex: 0,
    persist: async (k) => {
      order.push('persist:' + k.next);
      await new Promise((r) => setTimeout(r, 5));
      order.push('persisted');
    },
  });
  order.push('signed:' + out.sig.leaf);
  assert.deepStrictEqual(order, ['persist:1', 'persisted', 'signed:0']);
  assert.strictEqual(out.key.next, 1);
  assert.strictEqual(KEY.next, 0, 'input key is not mutated');
});

test('persist receives the expected counter for compare-and-swap', async () => {
  let seen;
  await HashSig.sign(HashSig.skip(KEY, 3), id('cas'), {
    keyIndex: 0,
    persist: async (k, expectedNext) => { seen = [k.next, expectedNext]; },
  });
  assert.deepStrictEqual(seen, [4, 3]);
});

test('overlapping sign calls on one key cannot share a leaf', async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const first = HashSig.sign(KEY, id('one'), { keyIndex: 0, persist: () => gate });
  await assert.rejects(HashSig.sign(KEY, id('two'), { keyIndex: 0, persist: noop }), /stale key/);
  release();
  assert.strictEqual((await first).sig.leaf, 0);
});

test('a stale copy of the key is refused after a later leaf was used', async () => {
  const { key: after } = await HashSig.sign(KEY, id('first'), { keyIndex: 0, persist: noop });
  await assert.rejects(HashSig.sign(KEY, id('second'), { keyIndex: 0, persist: noop }), /stale key/);
  const { sig } = await HashSig.sign(after, id('second'), { keyIndex: 0, persist: noop });
  assert.strictEqual(sig.leaf, 1);
});

test('a failed persist still retires the leaf in this session', async () => {
  await assert.rejects(HashSig.sign(KEY, id('x'), { keyIndex: 0, persist: async () => { throw new Error('quota'); } }), /quota/);
  await assert.rejects(HashSig.sign(KEY, id('y'), { keyIndex: 0, persist: noop }), /stale key/);
});

test('a failing persist yields no signature', async () => {
  await assert.rejects(
    HashSig.sign(KEY, id('fail'), { keyIndex: 0, persist: async () => { throw new Error('disk full'); } }),
    /disk full/
  );
});

test('sign refuses to run without persist or keyIndex', async () => {
  await assert.rejects(HashSig.sign(KEY, id('x'), { keyIndex: 0 }), /persist/);
  await assert.rejects(HashSig.sign(KEY, id('x'), { persist: noop }), /keyIndex/);
  await assert.rejects(HashSig.sign(KEY, id('x')), /persist/);
});

test('syncWithChain jumps past the highest burned leaf in the window', async () => {
  const burned = new Set([1, 4]);
  const synced = await HashSig.syncWithChain(KEY, async (root, leaf) => {
    assert.strictEqual(root, KEY.root);
    return burned.has(leaf);
  });
  assert.strictEqual(synced.next, 5);
  const narrow = await HashSig.syncWithChain(KEY, async (r, leaf) => burned.has(leaf), 3);
  assert.strictEqual(narrow.next, 2);
  const none = await HashSig.syncWithChain(KEY, async () => false);
  assert.strictEqual(none.next, 0);
});

test('skip advances and clamps at capacity', () => {
  assert.strictEqual(HashSig.skip(KEY, 3).next, 3);
  assert.strictEqual(HashSig.skip(KEY, 100).next, 8);
});

test('skip and syncWithChain only ever move the counter forward', async () => {
  const at3 = HashSig.skip(KEY, 3);
  for (const n of [-1, -3, 1.5, NaN, '2']) assert.throws(() => HashSig.skip(at3, n), /non-negative/);
  for (const w of [0, -1, 2.5]) await assert.rejects(HashSig.syncWithChain(KEY, async () => false, w), /window/);
});

test('one secret under two seeds or heights gives unrelated one-time keys', async () => {
  const a = HashSig.generate({ height: 3, secret: KEY.secret, seed: id('another seed') });
  const b = HashSig.generate({ height: 2, secret: KEY.secret, seed: KEY.seed });
  const d = id('reuse');
  const sa = (await HashSig.sign(a, d, { keyIndex: 0, persist: noop })).sig;
  const sk = (await HashSig.sign(KEY, d, { keyIndex: 0, persist: noop })).sig;
  const sb = (await HashSig.sign(b, d, { keyIndex: 0, persist: noop })).sig;
  // Same leaf, same digest: with a shared secret derivation these chains would coincide.
  assert.notDeepStrictEqual(plain(sa.chain), plain(sk.chain));
  assert.notDeepStrictEqual(plain(sb.chain), plain(sk.chain));
});

// ── contract surface ───────────────────────────────────────────────────

test('ABI parses and encodes an execute call with a signature bundle', async () => {
  const abi = viem.parseAbi(HashSig.ABI);
  for (const f of ['configure', 'execute', 'executeQueued', 'cancel', 'cancelWallet', 'effectiveDelay', 'getCancelWalletHash', 'getEcdsaSigners']) {
    assert.ok(viem.getAbiItem({ abi, name: f }), f);
  }
  const { sig } = await HashSig.sign(KEY, id('abi'), { keyIndex: 0, persist: noop });
  const data = viem.encodeFunctionData({ abi, functionName: 'execute', args: [
    '0x000000000000000000000000000000000000bEEF', '0x000000000000000000000000000000000000dEaD', 1n, '0x', [sig], '0x',
  ] });
  assert.match(data, /^0x[0-9a-f]+$/);
  // selector + 5 head words + array + one tuple (4 head words + 67 chain + path)
  assert.ok((data.length - 2) / 2 > 32 * (67 + 3 + 4));
  const cfg = viem.encodeFunctionData({ abi, functionName: 'configure', args: [[HashSig.publicKey(KEY)], 1, 0, [], 0] });
  assert.match(cfg, /^0x/);
});

test('packEcdsa sorts by signer, supports the sender slot and refuses duplicates', () => {
  const lo = '0x00000000000000000000000000000000000000a1';
  const hi = '0x00000000000000000000000000000000000000b2';
  const sig = '0x' + '11'.repeat(64) + '1b';
  const packed = HashSig.packEcdsa([{ signer: hi, signature: sig }, { signer: lo, sender: true }]);
  assert.strictEqual(packed.length, 2 + 2 * 130);
  assert.strictEqual(packed.slice(2, 66), '0'.repeat(62) + 'a1');
  assert.strictEqual(packed.slice(130, 132), '00', 'sender slot has v = 0');
  assert.strictEqual(packed.slice(132), sig.slice(2));
  assert.throws(() => HashSig.packEcdsa([{ signer: lo, signature: sig }, { signer: lo, signature: sig }]), /one signer/);
  assert.throws(() => HashSig.packEcdsa([{ signer: lo, signature: '0x' + '11'.repeat(64) + '00' }]), /reserved/);
  assert.throws(() => HashSig.packEcdsa([{ signer: lo, signature: '0x1234' }]), /65 bytes/);
});

test('typed data hashes to the digest both halves sign', () => {
  const p = { chainId: 1, module: '0x0000000000000000000000000000000000c0ffee', multisig: '0x000000000000000000000000000000000000beef',
    target: '0x000000000000000000000000000000000000dead', value: 1, data: '0x', nonce: 0 };
  const t = HashSig.executeTypedData(p);
  assert.strictEqual(t.primaryType, 'HashSigExecute');
  assert.strictEqual(viem.hashTypedData(t), HashSig.executeDigest(p));
});

// ── cross-implementation vector ────────────────────────────────────────

async function buildVector() {
  const exec = {
    chainId: 31337,
    module: '0x0000000000000000000000000000000000c0ffee',
    multisig: '0x000000000000000000000000000000000000beef',
    target: '0x000000000000000000000000000000000000dead',
    value: 1,
    data: '0x1234',
    nonce: 7,
  };
  const digest = HashSig.executeDigest(exec);
  const cancel = HashSig.cancelDigest({ chainId: exec.chainId, module: exec.module, multisig: exec.multisig, hash: digest });
  const cancelWallet = HashSig.cancelWalletDigest({
    chainId: exec.chainId, module: exec.module, multisig: exec.multisig, txHash: digest,
  });
  const { sig } = await HashSig.sign(HashSig.skip(KEY, 5), digest, { keyIndex: 0, persist: noop });
  // More shapes for the Solidity side to check: a single one-time key, the
  // smallest tree, and a taller one at its first, middle and last leaf.
  const extra = [];
  for (const [height, leaf] of [[0, 0], [1, 1], [5, 0], [5, 17], [5, 31]]) {
    const k = HashSig.generate({ height, secret: id('extra secret ' + height), seed: id('extra seed ' + height) });
    const d = id('extra digest ' + height + ' ' + leaf);
    const out = await HashSig.sign(HashSig.skip(k, leaf), d, { keyIndex: 0, persist: noop, rotation: true });
    extra.push({ secret: k.secret, seed: k.seed, height, root: k.root, digest: d, sig: out.sig });
  }
  return plain({
    note: 'Generated by test/hashsig.test.js from dapp/hashsig.js; checked on chain by test/HashSigVectors.t.sol.',
    secret: KEY.secret,
    seed: KEY.seed,
    height: KEY.height,
    root: KEY.root,
    exec,
    digest,
    cancelDigest: cancel,
    cancelWalletDigest: cancelWallet,
    sig,
    pq: { publicKey: HashSig.encodePublicKey(KEY), signature: HashSig.encodeSignature(sig) },
    extra,
  });
}

test('vector matches the committed fixture', async () => {
  const vector = await buildVector();
  assert.ok(HashSig.verify(HashSig.publicKey(KEY), vector.digest, vector.sig));
  const text = JSON.stringify(vector, null, 2) + '\n';
  if (process.env.UPDATE_FIXTURES) fs.writeFileSync(FIXTURE, text);
  assert.strictEqual(fs.readFileSync(FIXTURE, 'utf8'), text, 'run with UPDATE_FIXTURES=1 and re-run forge tests');
});
