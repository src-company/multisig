// TargetSum — signer and verifier for TargetSumXmssVerifier
// (src/mods/verifiers/TargetSumXmssVerifier.sol).
//
// EXPERIMENTAL, like the contract. Testnet only until both are audited.
// Load dapp/hashsig.js first: this file borrows its keccak256, toHex and fromHex.
//
// XMSS-style, like HashSig, but each one-time key uses a TARGET-SUM Winternitz
// encoding: 64 chains of w = 16, no checksum chains. The signer grinds the
// randomiser until the 64 nibbles of the message hash sum to exactly 480; the
// verifier walks each chain from its digit to 15 (always 480 steps). Every hash
// is tweaked with the key's public seed and an address word:
//
//   chain step:  x' = keccak256(seed ‖ (0x10 << 248 | leaf << 64 | chain << 16 | step) ‖ x)
//   leaf:        L  = keccak256(seed ‖ (0x11 << 248 | leaf << 64) ‖ end_0 ‖ … ‖ end_63)
//   tree node:   N  = keccak256(seed ‖ (0x12 << 248 | level << 128 | index) ‖ left ‖ right)
//   message:     md = keccak256(abi.encode(r, seed, root, leaf, digest))
//
// Signer-side derivation (the contract never sees it; the Solidity reference
// signer in test/TargetSum.t.sol derives the same way, which is what lets
// test/fixtures/targetsum-vector.json be checked from both sides):
//
//   m           = keccak256(secret ‖ seed ‖ height)   (per-key master)
//   sk(leaf, i) = keccak256(m ‖ (0x21 << 248 | leaf) ‖ i)
//   r           = keccak256(abi.encode(m, 0x22 << 248 | leaf, digest, counter))
// Binding the seed and height keeps a reused secret from sharing one-time keys.
//
// for counter = 0, 1, 2, … until the digits sum to 480 (1 in 92.66 do, so ~93
// tries); past GRIND_CAP tries signing fails loudly.
//
// STATE IS THE WHOLE GAME, exactly as in hashsig.js: a leaf that signs two
// different messages lets anyone holding both signatures forge others. sign()
// awaits `persist(updatedKey, expectedNext)` with the advanced counter BEFORE it
// computes the signature, refuses stale or concurrent use within the page, holds
// back a rotation reserve, refuses corrupt keys, and checks every signature
// against the key before returning it.

(function (root) {
  'use strict';

  const HashSig = root.HashSig;
  if (!HashSig || typeof HashSig.keccak256 !== 'function') throw new Error('TargetSum: load hashsig.js first');
  const { keccak256, toHex, fromHex } = HashSig;

  const SCHEME = 'targetsum';
  const W = 16;
  const LEN = 64;
  const TARGET = 480;
  const MAX_HEIGHT = 32;
  const GRIND_CAP = 100000;
  const SIG_FIXED = 0x880; // leaf, r, 64 chain words, path offset, path length
  const PATH_OFFSET = 0x860;

  // ── bytes ─────────────────────────────────────────────────────────────

  function putU32(buf, off, v) {
    buf[off] = v >>> 24;
    buf[off + 1] = (v >>> 16) & 0xff;
    buf[off + 2] = (v >>> 8) & 0xff;
    buf[off + 3] = v & 0xff;
  }

  function randomBytes32() {
    const b = new Uint8Array(32);
    root.crypto.getRandomValues(b);
    return b;
  }

  function eq(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }

  // ── scheme ────────────────────────────────────────────────────────────
  // Address words, big-endian 32 bytes. Byte 0 holds the type tag; leaf << 64
  // lands in bytes 20..23; chain << 16 in byte 29; step in bytes 30..31;
  // level << 128 in bytes 12..15; node index in bytes 28..31.

  const STEP = new Uint8Array(96); // [seed][adrs][x]

  /** Walks chain `i` of `leaf` from position `from` to `to`; returns a new 32-byte value. */
  function walk(seed, leaf, i, from, to, x) {
    STEP.set(seed, 0);
    STEP.fill(0, 32, 64);
    STEP[32] = 0x10;
    putU32(STEP, 52, leaf);
    STEP[61] = i;
    STEP.set(x, 64);
    for (let s = from; s < to; s++) {
      STEP[62] = s >> 8;
      STEP[63] = s & 0xff;
      STEP.set(keccak256(STEP), 64);
    }
    return STEP.slice(64, 96);
  }

  function deriveMaster(secret, seed, height) {
    const b = new Uint8Array(96);
    b.set(secret, 0);
    b.set(seed, 32);
    b[92] = (height >>> 24) & 0xff;
    b[93] = (height >>> 16) & 0xff;
    b[94] = (height >>> 8) & 0xff;
    b[95] = height & 0xff;
    return keccak256(b);
  }

  function secretKey(secret, leaf, i) {
    const b = new Uint8Array(96);
    b.set(secret, 0);
    b[32] = 0x21;
    putU32(b, 60, leaf);
    putU32(b, 92, i);
    return keccak256(b);
  }

  function randomiser(secret, leaf, digest, counter) {
    const b = new Uint8Array(128);
    b.set(secret, 0);
    b[32] = 0x22;
    putU32(b, 60, leaf);
    b.set(digest, 64);
    putU32(b, 124, counter);
    return keccak256(b);
  }

  function messageHash(r, seed, rootHash, leaf, digest) {
    const b = new Uint8Array(160);
    b.set(r, 0);
    b.set(seed, 32);
    b.set(rootHash, 64);
    putU32(b, 124, leaf);
    b.set(digest, 128);
    return keccak256(b);
  }

  function digits(md) {
    const d = new Array(LEN);
    for (let i = 0; i < LEN; i++) d[i] = i & 1 ? md[i >> 1] & 15 : md[i >> 1] >> 4;
    return d;
  }

  function digitSum(md) {
    let s = 0;
    for (let i = 0; i < 32; i++) s += (md[i] >> 4) + (md[i] & 15);
    return s;
  }

  /** Grinds the randomiser; { r, md, counter }. Throws past GRIND_CAP. */
  function grind(secret, seed, rootHash, leaf, digest) {
    for (let counter = 0; counter < GRIND_CAP; counter++) {
      const r = randomiser(secret, leaf, digest, counter);
      const md = messageHash(r, seed, rootHash, leaf, digest);
      if (digitSum(md) === TARGET) return { r, md, counter };
    }
    throw new Error('TargetSum: no randomiser hit the target sum in ' + GRIND_CAP + ' tries');
  }

  function compressLeaf(seed, leaf, ends) {
    const b = new Uint8Array(64 + 32 * LEN);
    b.set(seed, 0);
    b[32] = 0x11;
    putU32(b, 52, leaf);
    for (let i = 0; i < LEN; i++) b.set(ends[i], 64 + 32 * i);
    return keccak256(b);
  }

  function node(seed, level, index, left, right) {
    const b = new Uint8Array(128);
    b.set(seed, 0);
    b[32] = 0x12;
    putU32(b, 44, level);
    putU32(b, 60, index);
    b.set(left, 64);
    b.set(right, 96);
    return keccak256(b);
  }

  function leafPublicKey(secret, seed, leaf) {
    const ends = new Array(LEN);
    for (let i = 0; i < LEN; i++) ends[i] = walk(seed, leaf, i, 0, W - 1, secretKey(secret, leaf, i));
    return compressLeaf(seed, leaf, ends);
  }

  function leafFromSig(seed, leaf, md, chain) {
    const d = digits(md);
    const ends = new Array(LEN);
    for (let i = 0; i < LEN; i++) ends[i] = walk(seed, leaf, i, d[i], W - 1, chain[i]);
    return compressLeaf(seed, leaf, ends);
  }

  function rootFromPath(seed, leaf, nodeHash, path) {
    let idx = leaf;
    let n = nodeHash;
    for (let l = 0; l < path.length; l++) {
      const parent = idx >>> 1;
      n = idx & 1 ? node(seed, l + 1, parent, path[l], n) : node(seed, l + 1, parent, n, path[l]);
      idx = parent;
    }
    return n;
  }

  // ── keys ──────────────────────────────────────────────────────────────
  // A key is a plain JSON object, stored as is:
  //   { v, scheme, height, secret, seed, root, next, tree }
  // Same shape as a HashSig key plus `scheme`, which this file requires so a
  // HashSig key (whose tree is built differently) is refused before any
  // leaf is spent. `tree` is public, cached; `secret` is not.

  function checkHeight(height) {
    if (!Number.isInteger(height) || height < 0 || height > MAX_HEIGHT) throw new Error('TargetSum: height must be 0..' + MAX_HEIGHT);
    if (height > 20) throw new Error('TargetSum: height > 20 is impractical to generate in JavaScript');
  }

  /**
   * Generates a key with 2^height one-time signatures (about as slow as
   * HashSig: height 10 takes seconds, each step up doubles it).
   * opts: { height = 10, secret?, seed?, onProgress?(done, total) }
   */
  function generate(opts) {
    opts = opts || {};
    const height = opts.height === undefined ? 10 : opts.height;
    checkHeight(height);
    const secret = opts.secret ? fromHex(opts.secret, 32) : randomBytes32();
    const seed = opts.seed ? fromHex(opts.seed, 32) : randomBytes32();
    const n = 2 ** height;
    const master = deriveMaster(secret, seed, height);
    let level = new Array(n);
    for (let j = 0; j < n; j++) {
      level[j] = leafPublicKey(master, seed, j);
      if (opts.onProgress) opts.onProgress(j + 1, n);
    }
    const tree = [level.map(toHex)];
    for (let l = 1; l <= height; l++) {
      const up = new Array(level.length / 2);
      for (let j = 0; j < up.length; j++) up[j] = node(seed, l, j, level[2 * j], level[2 * j + 1]);
      tree.push(up.map(toHex));
      level = up;
    }
    return { v: 1, scheme: SCHEME, height, secret: toHex(secret), seed: toHex(seed), root: tree[height][0], next: 0, tree };
  }

  /** { seed, root, height } — nothing secret. */
  function publicKey(key) {
    return { seed: key.seed, root: key.root, height: key.height };
  }

  function word(n) {
    const b = new Uint8Array(32);
    putU32(b, 28, n);
    return b;
  }

  /** abi.encode(bytes32 seed, bytes32 root, uint8 height), as hex: the verifier's publicKey bytes. */
  function encodePublicKey(key) {
    const height = Number(key.height);
    if (!Number.isInteger(height) || height < 0 || height > MAX_HEIGHT) throw new Error('TargetSum: height must be 0..' + MAX_HEIGHT);
    const b = new Uint8Array(96);
    b.set(fromHex(key.seed, 32), 0);
    b.set(fromHex(key.root, 32), 32);
    b.set(word(height), 64);
    return toHex(b);
  }

  /** abi.encode(uint256 leaf, bytes32 r, bytes32[64] chain, bytes32[] path), as hex: the verifier's signature bytes. */
  function encodeSignature(sig) {
    const leaf = sig.leaf;
    if (!Number.isInteger(leaf) || leaf < 0 || leaf > 0xffffffff) throw new Error('TargetSum: bad leaf');
    if (!Array.isArray(sig.chain) || sig.chain.length !== LEN) throw new Error('TargetSum: chain must have ' + LEN + ' entries');
    if (!Array.isArray(sig.path) || sig.path.length > MAX_HEIGHT) throw new Error('TargetSum: bad path');
    const h = sig.path.length;
    const b = new Uint8Array(SIG_FIXED + 32 * h);
    b.set(word(leaf), 0);
    b.set(fromHex(sig.r, 32), 32);
    for (let i = 0; i < LEN; i++) b.set(fromHex(sig.chain[i], 32), 64 + 32 * i);
    b.set(word(PATH_OFFSET), 0x840);
    b.set(word(h), 0x860);
    for (let l = 0; l < h; l++) b.set(fromHex(sig.path[l], 32), SIG_FIXED + 32 * l);
    return toHex(b);
  }

  function remaining(key) {
    return 2 ** key.height - key.next;
  }

  /** Leaves held back for rotating to a new key (as in hashsig.js). */
  function reserve(key) {
    return Math.min(16, Math.floor(2 ** key.height / 8));
  }

  /** { remaining, reserve, low, mustRotate } — for the interface to warn on. */
  function status(key) {
    checkKey(key);
    const r = remaining(key), res = reserve(key);
    return { remaining: r, reserve: res, low: r <= 2 * res, mustRotate: r <= res };
  }

  /** Refuses a key whose state is malformed rather than signing with it. */
  function checkKey(key) {
    if (!key || key.v !== 1 || key.scheme !== SCHEME) throw new Error('TargetSum: unknown key format');
    checkHeight(key.height);
    if (!Number.isInteger(key.next) || key.next < 0 || key.next > 2 ** key.height) {
      throw new Error('TargetSum: key counter is corrupt; restore it, then syncWithChain and skip a margin');
    }
    if (!Array.isArray(key.tree) || key.tree.length !== key.height + 1 || key.tree[key.height][0] !== key.root) {
      throw new Error('TargetSum: key tree does not match its root');
    }
  }

  function signLeaf(key, leaf, digestHex) {
    const seed = fromHex(key.seed, 32);
    const secret = deriveMaster(fromHex(key.secret, 32), seed, key.height);
    const rootHash = fromHex(key.root, 32);
    const digest = fromHex(digestHex, 32);
    const { r, md, counter } = grind(secret, seed, rootHash, leaf, digest);
    const d = digits(md);
    const chain = new Array(LEN);
    for (let i = 0; i < LEN; i++) chain[i] = toHex(walk(seed, leaf, i, 0, d[i], secretKey(secret, leaf, i)));
    const path = new Array(key.height);
    let idx = leaf;
    for (let l = 0; l < key.height; l++) {
      path[l] = key.tree[l][idx ^ 1];
      idx >>>= 1;
    }
    return { sig: { leaf, r: toHex(r), chain, path }, counter };
  }

  // Highest leaf this page has handed out, per key root. Updated synchronously
  // before sign() awaits anything, so two overlapping calls, or a caller that
  // kept a stale copy of the key, cannot both get the same leaf.
  const issued = new Map();

  /**
   * Signs a 32-byte digest with the key's next unused leaf.
   *
   * `persist(updatedKey, expectedNext)` is awaited with the counter already
   * advanced BEFORE the signature is computed. It must store the key durably
   * and throw if it cannot; a throw means no signature was made and the leaf
   * is merely skipped. Storage should compare-and-swap: write only if the
   * stored counter still equals `expectedNext`, and throw otherwise — that
   * stops two tabs from handing out one leaf; within one page, sign() refuses
   * stale or concurrent use itself.
   *
   * The last reserve(key) leaves are for rotation only: pass { rotation: true }
   * when signing the change that moves the wallet to new keys.
   *
   * The signature is verified against the key before it is returned, so a
   * corrupted cached tree fails here rather than on chain.
   * Returns { sig, signature, key: updatedKey, counter } where `signature` is
   * encodeSignature(sig) and `counter` the grind iterations used.
   */
  async function sign(key, digestHex, opts) {
    if (!opts || typeof opts.persist !== 'function') throw new Error('TargetSum: sign() needs a persist callback');
    checkKey(key);
    fromHex(digestHex, 32);
    if (remaining(key) <= 0) throw new Error('TargetSum: key exhausted, rotate to a new key');
    if (remaining(key) <= reserve(key) && !opts.rotation) {
      throw new Error('TargetSum: only the rotation reserve is left; rotate this key (sign the rotation with { rotation: true })');
    }
    if (key.next < (issued.get(key.root) || 0)) {
      throw new Error('TargetSum: stale key; a later leaf was already used in this session, reload the key from storage');
    }
    const leaf = key.next;
    issued.set(key.root, leaf + 1);
    const updated = Object.assign({}, key, { next: leaf + 1 });
    await opts.persist(updated, leaf);
    const { sig, counter } = signLeaf(key, leaf, digestHex);
    // Checked through the exact bytes the contract will parse.
    const signature = encodeSignature(sig);
    const check = verifyEncoded(encodePublicKey(key), digestHex, signature);
    if (!check.ok || check.oneTime !== leaf) {
      throw new Error('TargetSum: self-check failed; the stored key is corrupt');
    }
    return { sig, signature, key: updated, counter };
  }

  /**
   * Moves the counter past every leaf the chain reports burned within
   * `window` leaves of key.next. `isLeafUsed(root, leaf)` may be async.
   * Signatures released but never landed are invisible to it, so after any
   * restore also skip() a generous margin.
   */
  async function syncWithChain(key, isLeafUsed, window) {
    checkKey(key);
    window = window === undefined ? 64 : window;
    if (!Number.isInteger(window) || window < 1) throw new Error('TargetSum: window must be a positive integer');
    const end = Math.min(2 ** key.height, key.next + window);
    let next = key.next;
    for (let leaf = key.next; leaf < end; leaf++) {
      if (await isLeafUsed(key.root, leaf)) next = leaf + 1;
    }
    return Object.assign({}, key, { next });
  }

  /** Burns `n` leaves locally without signing — the safety margin after a restore. */
  function skip(key, n) {
    checkKey(key);
    // Only ever forward: a negative margin would rewind the counter onto spent leaves.
    if (!Number.isInteger(n) || n < 0) throw new Error('TargetSum: skip needs a non-negative integer');
    return Object.assign({}, key, { next: Math.min(2 ** key.height, key.next + n) });
  }

  // ── verification ──────────────────────────────────────────────────────

  /** Off-chain verification. pub: { seed, root, height }; sig as produced by sign(). */
  function verify(pub, digestHex, sig) {
    try {
      const height = Number(pub.height);
      const leaf = Number(sig.leaf);
      if (!Number.isInteger(height) || height < 0 || height > MAX_HEIGHT) return false;
      if (!Number.isInteger(leaf) || leaf < 0 || leaf >= 2 ** height) return false;
      if (!Array.isArray(sig.chain) || sig.chain.length !== LEN) return false;
      if (!Array.isArray(sig.path) || sig.path.length !== height) return false;
      const seed = fromHex(pub.seed, 32);
      const rootHash = fromHex(pub.root, 32);
      const digest = fromHex(digestHex, 32);
      const md = messageHash(fromHex(sig.r, 32), seed, rootHash, leaf, digest);
      if (digitSum(md) !== TARGET) return false;
      const lf = leafFromSig(seed, leaf, md, sig.chain.map((c) => fromHex(c, 32)));
      return eq(rootFromPath(seed, leaf, lf, sig.path.map((p) => fromHex(p, 32))), rootHash);
    } catch (e) {
      return false;
    }
  }

  function readWord(b, off) {
    return b.subarray(off, off + 32);
  }

  /** A word as a Number if it is below 2^32, else -1. */
  function smallWord(w) {
    for (let i = 0; i < 28; i++) if (w[i] !== 0) return -1;
    return ((w[28] << 24) >>> 0) + (w[29] << 16) + (w[30] << 8) + w[31];
  }

  /**
   * Mirror of TargetSumXmssVerifier.verify on the raw byte encodings:
   * { ok, oneTime }, with the same exact length and offset checks.
   */
  function verifyEncoded(publicKeyHex, digestHex, signatureHex) {
    const fail = { ok: false, oneTime: 0 };
    try {
      const pk = fromHex(publicKeyHex);
      const sb = fromHex(signatureHex);
      if (pk.length !== 96) return fail;
      const height = smallWord(readWord(pk, 64));
      if (height < 0 || height > MAX_HEIGHT) return fail;
      if (sb.length !== SIG_FIXED + 32 * height) return fail;
      const leaf = smallWord(readWord(sb, 0));
      if (leaf < 0 || leaf >= 2 ** height) return fail;
      if (smallWord(readWord(sb, 0x840)) !== PATH_OFFSET) return fail;
      if (smallWord(readWord(sb, 0x860)) !== height) return fail;
      const sig = { leaf, r: toHex(readWord(sb, 32)), chain: [], path: [] };
      for (let i = 0; i < LEN; i++) sig.chain.push(toHex(readWord(sb, 64 + 32 * i)));
      for (let l = 0; l < height; l++) sig.path.push(toHex(readWord(sb, SIG_FIXED + 32 * l)));
      const pub = { seed: toHex(readWord(pk, 0)), root: toHex(readWord(pk, 32)), height };
      return verify(pub, digestHex, sig) ? { ok: true, oneTime: leaf } : fail;
    } catch (e) {
      return fail;
    }
  }

  const ABI = [
    'function verify(bytes publicKey, bytes32 digest, bytes signature) view returns (bool ok, uint256 oneTime)',
  ];

  root.TargetSum = {
    SCHEME, W, LEN, TARGET, MAX_HEIGHT, GRIND_CAP, ABI,
    generate, publicKey, encodePublicKey, encodeSignature, remaining, reserve, status,
    sign, syncWithChain, skip, verify, verifyEncoded,
    _internal: { walk, digits, digitSum, messageHash, grind, forgetIssued: () => issued.clear() }, // for tests
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
