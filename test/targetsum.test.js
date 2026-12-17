// TargetSum — the browser signer for TargetSumXmssVerifier.
//
//   node --test test/targetsum.test.js
//   UPDATE_FIXTURES=1 node --test test/targetsum.test.js   (rewrite the vector)
//
// dapp/targetsum.js runs in a sandbox next to the vendored viem and
// dapp/hashsig.js, the way the page loads them. Defended here:
//
// 1. It agrees with the contract. test/fixtures/targetsum-vector.json is
//    regenerated here and must match the committed file byte for byte;
//    test/TargetSum.t.sol checks the same file against the Solidity reference
//    signer and the on-chain verifier.
// 2. Its byte encodings are the ABI encodings the verifier parses (checked
//    against viem's ABI encoder), and its byte-level verifier refuses the same
//    malformed inputs the contract does.
// 3. A signature never exists before its leaf is persisted, and the rest of
//    hashsig.js's state discipline holds.

const { test, beforeEach } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const FIXTURE = path.join(__dirname, 'fixtures', 'targetsum-vector.json');

const sandbox = { crypto: webcrypto, console };
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
sandbox.TextEncoder = TextEncoder; sandbox.TextDecoder = TextDecoder;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'dapp', 'viem.min.js'), 'utf8'), sandbox);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'dapp', 'hashsig.js'), 'utf8'), sandbox);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'dapp', 'targetsum.js'), 'utf8'), sandbox);
const { TargetSum, HashSig, viem } = sandbox;

const plain = (v) => JSON.parse(JSON.stringify(v));
const id = (s) => viem.keccak256(viem.stringToHex(s));
const coder = { encode: (types, values) => viem.encodeAbiParameters(types.map(type => ({ type })), values) };

const KEY = TargetSum.generate({ height: 3, secret: id('targetsum vector secret'), seed: id('targetsum vector seed') });
const noop = async () => {};

beforeEach(() => TargetSum._internal.forgetIssued());

function flipHex(h, at) {
  const i = 2 + at;
  return h.slice(0, i) + (h[i] === '0' ? '1' : '0') + h.slice(i + 1);
}

// Replaces 32-byte word `i` of a hex byte string.
function setWord(h, i, v) {
  const w = typeof v === 'string' ? v.slice(2).padStart(64, '0') : BigInt(v).toString(16).padStart(64, '0');
  return h.slice(0, 2 + 64 * i) + w + h.slice(2 + 64 * (i + 1));
}

const loads = () => fs.readFileSync(path.join(ROOT, 'dapp', 'targetsum.js'), 'utf8');

test('refuses to load without hashsig.js', () => {
  const bare = { crypto: webcrypto };
  bare.globalThis = bare;
  vm.createContext(bare);
  assert.throws(() => vm.runInContext(loads(), bare), /hashsig\.js/);
});

// ── keys ───────────────────────────────────────────────────────────────

test('generate is deterministic given secret and seed', () => {
  const again = TargetSum.generate({ height: 3, secret: KEY.secret, seed: KEY.seed });
  assert.strictEqual(again.root, KEY.root);
  assert.strictEqual(KEY.scheme, 'targetsum');
  assert.strictEqual(KEY.v, 1);
  assert.strictEqual(KEY.next, 0);
  assert.strictEqual(KEY.tree.length, 4);
  assert.strictEqual(KEY.tree[0].length, 8);
  assert.strictEqual(KEY.tree[3][0], KEY.root);
});

test('a HashSig key with the same secret and seed has a different root', () => {
  const classic = HashSig.generate({ height: 3, secret: KEY.secret, seed: KEY.seed });
  assert.notStrictEqual(classic.root, KEY.root);
});

test('generate draws fresh secret and seed when none are given', () => {
  const a = TargetSum.generate({ height: 1 });
  const b = TargetSum.generate({ height: 1 });
  assert.notStrictEqual(a.secret, b.secret);
  assert.notStrictEqual(a.root, b.root);
});

test('generate refuses heights out of range', () => {
  assert.throws(() => TargetSum.generate({ height: -1 }));
  assert.throws(() => TargetSum.generate({ height: 21 }));
  assert.throws(() => TargetSum.generate({ height: 2.5 }));
});

test('key survives a JSON round trip', async () => {
  const stored = JSON.parse(JSON.stringify(KEY));
  const digest = id('json');
  const { sig } = await TargetSum.sign(stored, digest, { persist: noop });
  assert.ok(TargetSum.verify(TargetSum.publicKey(KEY), digest, sig));
});

test('encodePublicKey is abi.encode(bytes32, bytes32, uint8)', () => {
  const enc = TargetSum.encodePublicKey(KEY);
  assert.strictEqual(enc, coder.encode(['bytes32', 'bytes32', 'uint8'], [KEY.seed, KEY.root, 3]));
  assert.strictEqual((enc.length - 2) / 2, 96);
  assert.ok(!enc.includes(KEY.secret.slice(2)), 'nothing secret');
  assert.throws(() => TargetSum.encodePublicKey({ ...KEY, height: 33 }));
});

// ── sign / verify ──────────────────────────────────────────────────────

test('every leaf signs and verifies, through objects and bytes', async () => {
  let key = KEY;
  const pub = TargetSum.publicKey(KEY);
  const pk = TargetSum.encodePublicKey(KEY);
  for (let leaf = 0; leaf < 8; leaf++) {
    const digest = id('msg ' + leaf);
    const out = await TargetSum.sign(key, digest, { persist: noop, rotation: leaf === 7 });
    assert.strictEqual(out.sig.leaf, leaf);
    assert.strictEqual(out.sig.chain.length, 64);
    assert.strictEqual(out.sig.path.length, 3);
    assert.ok(TargetSum.verify(pub, digest, out.sig), 'leaf ' + leaf);
    assert.deepStrictEqual(plain(TargetSum.verifyEncoded(pk, digest, out.signature)), { ok: true, oneTime: leaf });
    assert.deepStrictEqual(plain(TargetSum.verifyEncoded(pk, id('other'), out.signature)), { ok: false, oneTime: 0 });
    key = out.key;
  }
  assert.strictEqual(TargetSum.remaining(key), 0);
  await assert.rejects(TargetSum.sign(key, id('one too many'), { persist: noop, rotation: true }), /exhausted/);
});

test('encodeSignature is abi.encode(uint256, bytes32, bytes32[64], bytes32[])', async () => {
  const { sig, signature } = await TargetSum.sign(TargetSum.skip(KEY, 5), id('encode'), { persist: noop });
  const expected = coder.encode(['uint256', 'bytes32', 'bytes32[64]', 'bytes32[]'], [sig.leaf, sig.r, sig.chain, sig.path]);
  assert.strictEqual(signature, expected);
  assert.strictEqual(TargetSum.encodeSignature(sig), expected);
  assert.strictEqual((signature.length - 2) / 2, 0x880 + 32 * 3);
  const empty = coder.encode(['uint256', 'bytes32', 'bytes32[64]', 'bytes32[]'], [0, sig.r, sig.chain, []]);
  assert.strictEqual(TargetSum.encodeSignature({ ...sig, leaf: 0, path: [] }), empty);
  assert.throws(() => TargetSum.encodeSignature({ ...sig, chain: sig.chain.slice(1) }));
});

test('every signature hits the target sum exactly', async () => {
  const { digitSum, messageHash } = TargetSum._internal;
  const f = (h) => HashSig.fromHex(h, 32);
  for (let j = 0; j < 4; j++) {
    const digest = id('sum ' + j);
    const { sig } = await TargetSum.sign(TargetSum.skip(KEY, j), digest, { persist: noop });
    assert.strictEqual(digitSum(messageHash(f(sig.r), f(KEY.seed), f(KEY.root), sig.leaf, f(digest))), 480);
  }
});

test('grind statistics: ~93 tries per signature on average', () => {
  const { grind } = TargetSum._internal;
  const f = (h) => HashSig.fromHex(h, 32);
  const n = 300;
  let total = 0, max = 0;
  for (let j = 0; j < n; j++) {
    const { counter } = grind(f(KEY.secret), f(KEY.seed), f(KEY.root), j, f(id('grind ' + j)));
    total += counter + 1;
    max = Math.max(max, counter + 1);
  }
  const mean = total / n;
  // Geometric with p = 1/92.66: the mean of 300 is within ±25% with
  // overwhelming probability.
  assert.ok(mean > 70 && mean < 116, 'mean ' + mean);
  assert.ok(max < 2000, 'max ' + max);
});

test('the last leaves are reserved for rotation', async () => {
  assert.strictEqual(TargetSum.reserve(KEY), 1);
  assert.strictEqual(TargetSum.reserve({ height: 10 }), 16);
  const nearlyDone = TargetSum.skip(KEY, 7);
  assert.deepStrictEqual(plain(TargetSum.status(nearlyDone)), { remaining: 1, reserve: 1, low: true, mustRotate: true });
  let persisted = false;
  await assert.rejects(
    TargetSum.sign(nearlyDone, id('ordinary'), { persist: async () => { persisted = true; } }),
    /rotation reserve/
  );
  assert.strictEqual(persisted, false, 'a refused signature spends no leaf');
  const { sig } = await TargetSum.sign(nearlyDone, id('rotate'), { persist: noop, rotation: true });
  assert.strictEqual(sig.leaf, 7);
});

test('a corrupt counter, tree or foreign key is refused before any leaf is spent', async () => {
  const classic = HashSig.generate({ height: 3, secret: KEY.secret, seed: KEY.seed });
  const bad = [
    { ...KEY, next: undefined },
    { ...KEY, next: NaN },
    { ...KEY, next: -1 },
    { ...KEY, next: 2.5 },
    { ...KEY, next: 9 },
    { ...KEY, v: 2 },
    { ...KEY, scheme: undefined },
    { ...KEY, root: KEY.tree[0][0] },
    { ...KEY, tree: KEY.tree.slice(0, 3) },
    classic,
  ];
  for (const [i, k] of bad.entries()) {
    let persisted = false;
    await assert.rejects(
      TargetSum.sign(k, id('corrupt'), { persist: async () => { persisted = true; } }),
      /corrupt|format|tree/,
      'case ' + i
    );
    assert.strictEqual(persisted, false, 'case ' + i);
  }
  await assert.rejects(TargetSum.sign(KEY, '0x1234', { persist: noop }), /hex|bytes/);
});

test('a corrupted cached tree is caught by the self-check', async () => {
  const tree = KEY.tree.map((level) => level.slice());
  tree[0][1] = flipHex(tree[0][1], 3); // sibling of leaf 0, in its path
  await assert.rejects(TargetSum.sign({ ...KEY, tree }, id('self-check'), { persist: noop }), /self-check/);
});

test('verify rejects the wrong digest, key, leaf, chain, r, path and shape', async () => {
  const pub = TargetSum.publicKey(KEY);
  const digest = id('tamper');
  const { sig } = await TargetSum.sign(TargetSum.skip(KEY, 2), digest, { persist: noop });
  assert.ok(TargetSum.verify(pub, digest, sig));
  const other = TargetSum.generate({ height: 3, secret: id('other'), seed: id('other seed') });
  const bad = [
    [pub, id('different'), sig],
    [TargetSum.publicKey(other), digest, sig],
    [pub, digest, { ...sig, leaf: 3 }],
    [pub, digest, { ...sig, leaf: 8 }],
    [pub, digest, { ...sig, leaf: -1 }],
    [pub, digest, { ...sig, r: flipHex(sig.r, 10) }],
    [pub, digest, { ...sig, chain: sig.chain.map((c, i) => (i === 40 ? flipHex(c, 5) : c)) }],
    [pub, digest, { ...sig, chain: sig.chain.slice(0, 63) }],
    [pub, digest, { ...sig, chain: sig.chain.concat([sig.chain[0]]) }],
    [pub, digest, { ...sig, path: sig.path.map((p, i) => (i === 1 ? flipHex(p, 0) : p)) }],
    [pub, digest, { ...sig, path: sig.path.concat([sig.path[0]]) }],
    [pub, digest, { ...sig, chain: 'nope' }],
    [{ ...pub, height: 33 }, digest, sig],
    [pub, '0x1234', sig],
  ];
  bad.forEach(([p, d, s], i) => assert.strictEqual(TargetSum.verify(p, d, s), false, 'case ' + i));
});

test('verifyEncoded refuses the malformed encodings the contract refuses', async () => {
  const digest = id('encoded');
  const { signature } = await TargetSum.sign(TargetSum.skip(KEY, 5), digest, { persist: noop });
  const pk = TargetSum.encodePublicKey(KEY);
  const ok = { ok: true, oneTime: 5 };
  assert.deepStrictEqual(plain(TargetSum.verifyEncoded(pk, digest, signature)), ok);
  const bad = [
    ['0x', signature],
    [pk.slice(0, -2), signature],
    [pk + '00', signature],
    [setWord(pk, 2, 4), signature],
    [setWord(pk, 2, 33), signature],
    [setWord(pk, 2, (1n << 8n) | 3n), signature],
    [setWord(pk, 0, id('x')), signature],
    [pk, '0x'],
    [pk, signature.slice(0, -2)],
    [pk, signature.slice(0, -64)],
    [pk, signature + '00'],
    [pk, signature + '00'.repeat(32)],
    [pk, setWord(signature, 0, 4)],
    [pk, setWord(signature, 0, 8)],
    [pk, setWord(signature, 0, 13)],
    [pk, setWord(signature, 0, (1n << 255n) | 5n)],
    [pk, setWord(signature, 66, 0x880)],
    [pk, setWord(signature, 66, 0)],
    [pk, setWord(signature, 67, 2)],
    [pk, setWord(signature, 67, 4)],
    [pk, setWord(signature, 1, id('r'))],
    [pk, setWord(signature, 30, id('chain'))],
    [pk, setWord(signature, 69, id('path'))],
    [pk, 'not hex'],
  ];
  for (const [i, [p, s]] of bad.entries()) {
    assert.deepStrictEqual(plain(TargetSum.verifyEncoded(p, digest, s)), { ok: false, oneTime: 0 }, 'case ' + i);
  }
});

test('hashing any chain one step forward is caught', async () => {
  // A forger holding one signature can walk any chain forward, raising that
  // digit and so the sum: no single advance may verify.
  const { walk, digits, messageHash } = TargetSum._internal;
  const pub = TargetSum.publicKey(KEY);
  const digest = id('advance');
  const { sig } = await TargetSum.sign(KEY, digest, { persist: noop });
  const f = (h) => HashSig.fromHex(h, 32);
  const d = digits(messageHash(f(sig.r), f(KEY.seed), f(KEY.root), sig.leaf, f(digest)));
  let tried = 0;
  for (let i = 0; i < 64; i++) {
    if (d[i] === 15) continue;
    const forged = { ...sig, chain: sig.chain.slice() };
    forged.chain[i] = HashSig.toHex(walk(f(KEY.seed), sig.leaf, i, d[i], d[i] + 1, f(sig.chain[i])));
    assert.strictEqual(TargetSum.verify(pub, digest, forged), false, 'chain ' + i);
    tried++;
  }
  assert.ok(tried > 50);
});

// ── state ──────────────────────────────────────────────────────────────

test('sign persists the advanced counter before the signature exists', async () => {
  const order = [];
  const out = await TargetSum.sign(KEY, id('order'), {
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
  await TargetSum.sign(TargetSum.skip(KEY, 3), id('cas'), {
    persist: async (k, expectedNext) => { seen = [k.next, expectedNext]; },
  });
  assert.deepStrictEqual(seen, [4, 3]);
});

test('a compare-and-swap store stops a second tab reusing a leaf', async () => {
  // Two pages share storage but not the in-page guard.
  let stored = JSON.stringify(KEY);
  const persist = async (k, expectedNext) => {
    if (JSON.parse(stored).next !== expectedNext) throw new Error('conflict: counter moved');
    stored = JSON.stringify(k);
  };
  const tabA = JSON.parse(stored);
  const tabB = JSON.parse(stored);
  await TargetSum.sign(tabA, id('tab a'), { persist });
  TargetSum._internal.forgetIssued(); // tab B is another page
  await assert.rejects(TargetSum.sign(tabB, id('tab b'), { persist }), /conflict/);
  assert.strictEqual(JSON.parse(stored).next, 1);
});

test('overlapping sign calls on one key cannot share a leaf', async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const first = TargetSum.sign(KEY, id('one'), { persist: () => gate });
  await assert.rejects(TargetSum.sign(KEY, id('two'), { persist: noop }), /stale key/);
  release();
  assert.strictEqual((await first).sig.leaf, 0);
});

test('a stale copy of the key is refused after a later leaf was used', async () => {
  const { key: after } = await TargetSum.sign(KEY, id('first'), { persist: noop });
  await assert.rejects(TargetSum.sign(KEY, id('second'), { persist: noop }), /stale key/);
  const { sig } = await TargetSum.sign(after, id('second'), { persist: noop });
  assert.strictEqual(sig.leaf, 1);
});

test('a failing persist yields no signature and still retires the leaf', async () => {
  await assert.rejects(TargetSum.sign(KEY, id('x'), { persist: async () => { throw new Error('disk full'); } }), /disk full/);
  await assert.rejects(TargetSum.sign(KEY, id('y'), { persist: noop }), /stale key/);
});

test('sign refuses to run without persist', async () => {
  await assert.rejects(TargetSum.sign(KEY, id('x'), {}), /persist/);
  await assert.rejects(TargetSum.sign(KEY, id('x')), /persist/);
});

test('syncWithChain jumps past the highest burned leaf in the window', async () => {
  const burned = new Set([1, 4]);
  const synced = await TargetSum.syncWithChain(KEY, async (root, leaf) => {
    assert.strictEqual(root, KEY.root);
    return burned.has(leaf);
  });
  assert.strictEqual(synced.next, 5);
  const narrow = await TargetSum.syncWithChain(KEY, async (r, leaf) => burned.has(leaf), 3);
  assert.strictEqual(narrow.next, 2);
});

test('skip advances and clamps at capacity', () => {
  assert.strictEqual(TargetSum.skip(KEY, 3).next, 3);
  assert.strictEqual(TargetSum.skip(KEY, 100).next, 8);
});

test('ABI encodes a verify call', async () => {
  const abi = viem.parseAbi(TargetSum.ABI);
  const { signature } = await TargetSum.sign(KEY, id('abi'), { persist: noop });
  const data = viem.encodeFunctionData({ abi, functionName: 'verify', args: [TargetSum.encodePublicKey(KEY), id('abi'), signature] });
  assert.match(data, /^0x[0-9a-f]+$/);
});

// ── cross-implementation vector ────────────────────────────────────────

async function entry(key, leaf, digest) {
  const out = await TargetSum.sign(TargetSum.skip(key, leaf), digest, { persist: noop, rotation: true });
  return {
    secret: key.secret,
    seed: key.seed,
    height: key.height,
    root: key.root,
    publicKey: TargetSum.encodePublicKey(key),
    digest,
    counter: out.counter,
    sig: out.sig,
    signature: out.signature,
  };
}

async function buildVector() {
  const main = await entry(KEY, 5, id('targetsum vector digest'));
  // A single one-time key, the smallest tree, and a taller one at its first,
  // middle and last leaf.
  const extra = [];
  for (const [height, leaf] of [[0, 0], [1, 1], [5, 0], [5, 17], [5, 31]]) {
    const k = TargetSum.generate({ height, secret: id('ts extra secret ' + height), seed: id('ts extra seed ' + height) });
    extra.push(await entry(k, leaf, id('ts extra digest ' + height + ' ' + leaf)));
  }
  return plain({
    note: 'Generated by test/targetsum.test.js from dapp/targetsum.js; checked on chain by test/TargetSum.t.sol.',
    ...main,
    extraCount: extra.length,
    extra,
  });
}

test('vector matches the committed fixture', async () => {
  const vector = await buildVector();
  assert.deepStrictEqual(plain(TargetSum.verifyEncoded(vector.publicKey, vector.digest, vector.signature)), { ok: true, oneTime: 5 });
  const text = JSON.stringify(vector, null, 2) + '\n';
  if (process.env.UPDATE_FIXTURES) fs.writeFileSync(FIXTURE, text);
  assert.strictEqual(fs.readFileSync(FIXTURE, 'utf8'), text, 'run with UPDATE_FIXTURES=1 and re-run forge tests');
});
