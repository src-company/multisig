// HashSig — signer and verifier for HashSigExecutor (src/mods/HashSigExecutor.sol).
//
// EXPERIMENTAL, like the module. Testnet only until both are audited.
//
// The scheme is XMSS-style: a signer holds a Merkle tree of 2^height Winternitz
// one-time keys (w = 16, 67 chains of 32-byte keccak256 values). Every hash is
// tweaked with the key's public seed and an address word, exactly as laid out in
// the contract header:
//
//   chain step:  x' = keccak256(seed ‖ (leaf << 64 | chain << 16 | step) ‖ x)
//   leaf:        L  = keccak256(seed ‖ (1 << 248 | leaf << 64) ‖ end_0 ‖ … ‖ end_66)
//   tree node:   N  = keccak256(seed ‖ (2 << 248 | level << 128 | index) ‖ left ‖ right)
//   message:     md = keccak256(abi.encode(r, seed, root, leaf, digest))
//
// Secret derivation is this file's choice, not the contract's (the contract
// never sees it). From the key's master m = keccak256(secret ‖ seed ‖ height):
// sk(leaf, i) = keccak256(m ‖ (1 << 248 | leaf) ‖ i), and the per-signature
// randomiser r = keccak256(m ‖ (2 << 248 | leaf) ‖ digest).
// The tag bytes keep the two apart: without them a digest equal to a small
// integer would make r a chain secret. The Solidity
// reference signer in test/HashSigExecutor.t.sol derives the same way, which is
// what lets test/fixtures/hashsig-vector.json be checked from both sides.
//
// STATE IS THE WHOLE GAME. A leaf that signs two different messages lets anyone
// holding both signatures forge a third. sign() therefore takes a `persist`
// callback and awaits it with the advanced counter BEFORE it computes the
// signature: if persisting fails, no signature exists. Treat a leaf as spent the
// moment any signature made with it has left the device, whether or not it ever
// lands on chain — the contract burns only the leaves it sees.
//
// keccak256 is implemented here over bytes rather than taken from viem: the
// signer hashes about a million times to build a height-10 tree, and a
// hex-string interface costs roughly ten times the permutation itself. It is
// tested against viem.keccak256 in test/hashsig.test.js. viem is still used,
// lazily, for the EIP-712 digests and the ABI encodings.

(function (root) {
  'use strict';

  // ── keccak256 over bytes ──────────────────────────────────────────────
  // Keccak-f[1600] on 25 64-bit lanes, each held as two 32-bit words (lo at
  // even index, hi at odd) in a Uint32Array that shares its buffer with the
  // byte view the sponge absorbs into. That sharing assumes a little-endian
  // host, which every browser and Node platform in practice is; it is checked.

  if (new Uint8Array(new Uint32Array([1]).buffer)[0] !== 1) throw new Error('HashSig: big-endian host unsupported');

  const RATE = 136;
  const ROT = [];
  const PI = [];
  const IOTA_LO = new Uint32Array(24);
  const IOTA_HI = new Uint32Array(24);
  (function () {
    let x = 1, y = 0, R = 1;
    for (let t = 0; t < 24; t++) {
      [x, y] = [y, (2 * x + 3 * y) % 5];
      PI.push(2 * (5 * y + x));
      ROT.push((((t + 1) * (t + 2)) / 2) % 64);
    }
    for (let round = 0; round < 24; round++) {
      let lo = 0, hi = 0;
      for (let j = 0; j < 7; j++) {
        R = ((R << 1) ^ ((R >> 7) * 0x71)) & 0xff;
        if (R & 2) {
          const bit = (1 << j) - 1;
          if (bit < 32) lo ^= 1 << bit; else hi ^= 1 << (bit - 32);
        }
      }
      IOTA_LO[round] = lo;
      IOTA_HI[round] = hi;
    }
  })();

  const S32 = new Uint32Array(50);
  const S8 = new Uint8Array(S32.buffer);

  // Rho rotations split once: no rotation is 0 or 32, so each is either a
  // plain shift by r (< 32) or a word swap plus a shift by r - 32.
  const RSWAP = ROT.map((r) => r > 32);
  const RSHL = ROT.map((r) => (r > 32 ? r - 32 : r));

  // Theta and chi are written out lane by lane: the loop forms with `% 10`
  // indexing ran several times slower under V8.
  function permute(s) {
    for (let round = 0; round < 24; round++) {
      // theta
      const c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40], c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
      const c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42], c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
      const c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44], c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
      const c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46], c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
      const c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48], c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
      // D[x] = C[x-1] ^ rotl1(C[x+1])
      const d0 = c8 ^ ((c2 << 1) | (c3 >>> 31)), d1 = c9 ^ ((c3 << 1) | (c2 >>> 31));
      const d2 = c0 ^ ((c4 << 1) | (c5 >>> 31)), d3 = c1 ^ ((c5 << 1) | (c4 >>> 31));
      const d4 = c2 ^ ((c6 << 1) | (c7 >>> 31)), d5 = c3 ^ ((c7 << 1) | (c6 >>> 31));
      const d6 = c4 ^ ((c8 << 1) | (c9 >>> 31)), d7 = c5 ^ ((c9 << 1) | (c8 >>> 31));
      const d8 = c6 ^ ((c0 << 1) | (c1 >>> 31)), d9 = c7 ^ ((c1 << 1) | (c0 >>> 31));
      for (let y = 0; y < 50; y += 10) {
        s[y] ^= d0; s[y + 1] ^= d1; s[y + 2] ^= d2; s[y + 3] ^= d3; s[y + 4] ^= d4;
        s[y + 5] ^= d5; s[y + 6] ^= d6; s[y + 7] ^= d7; s[y + 8] ^= d8; s[y + 9] ^= d9;
      }
      // rho + pi
      let curLo = s[2], curHi = s[3];
      for (let t = 0; t < 24; t++) {
        const r = RSHL[t], j = PI[t];
        const a = RSWAP[t] ? curHi : curLo, b = RSWAP[t] ? curLo : curHi;
        curLo = s[j];
        curHi = s[j + 1];
        s[j] = (a << r) | (b >>> (32 - r));
        s[j + 1] = (b << r) | (a >>> (32 - r));
      }
      // chi
      for (let y = 0; y < 50; y += 10) {
        const b0 = s[y], b1 = s[y + 1], b2 = s[y + 2], b3 = s[y + 3], b4 = s[y + 4];
        const b5 = s[y + 5], b6 = s[y + 6], b7 = s[y + 7], b8 = s[y + 8], b9 = s[y + 9];
        s[y] = b0 ^ (~b2 & b4); s[y + 1] = b1 ^ (~b3 & b5);
        s[y + 2] = b2 ^ (~b4 & b6); s[y + 3] = b3 ^ (~b5 & b7);
        s[y + 4] = b4 ^ (~b6 & b8); s[y + 5] = b5 ^ (~b7 & b9);
        s[y + 6] = b6 ^ (~b8 & b0); s[y + 7] = b7 ^ (~b9 & b1);
        s[y + 8] = b8 ^ (~b0 & b2); s[y + 9] = b9 ^ (~b1 & b3);
      }
      // iota
      s[0] ^= IOTA_LO[round];
      s[1] ^= IOTA_HI[round];
    }
  }

  /** keccak256 of `data` (Uint8Array, optionally a [start, end) slice), written to `out` at `outOff`. */
  function keccakInto(data, start, end, out, outOff) {
    S32.fill(0);
    let off = start;
    while (end - off >= RATE) {
      for (let i = 0; i < RATE; i++) S8[i] ^= data[off + i];
      permute(S32);
      off += RATE;
    }
    const rem = end - off;
    for (let i = 0; i < rem; i++) S8[i] ^= data[off + i];
    S8[rem] ^= 0x01;
    S8[RATE - 1] ^= 0x80;
    permute(S32);
    for (let i = 0; i < 32; i++) out[outOff + i] = S8[i];
    return out;
  }

  function keccak256(data) {
    return keccakInto(data, 0, data.length, new Uint8Array(32), 0);
  }

  // ── bytes ─────────────────────────────────────────────────────────────

  const HEX = '0123456789abcdef';

  function toHex(b) {
    let s = '0x';
    for (let i = 0; i < b.length; i++) s += HEX[b[i] >> 4] + HEX[b[i] & 15];
    return s;
  }

  function fromHex(h, len) {
    if (typeof h !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(h)) throw new Error('HashSig: bad hex');
    const b = new Uint8Array((h.length - 2) / 2);
    for (let i = 0; i < b.length; i++) b[i] = parseInt(h.substr(2 + 2 * i, 2), 16);
    if (len !== undefined && b.length !== len) throw new Error('HashSig: expected ' + len + ' bytes');
    return b;
  }

  function putU32(buf, off, v) {
    buf[off] = v >>> 24;
    buf[off + 1] = (v >>> 16) & 0xff;
    buf[off + 2] = (v >>> 8) & 0xff;
    buf[off + 3] = v & 0xff;
  }

  function u256(v) {
    const b = new Uint8Array(32);
    putU32(b, 28, v);
    return b;
  }

  function randomBytes32() {
    const b = new Uint8Array(32);
    root.crypto.getRandomValues(b);
    return b;
  }

  // ── scheme ────────────────────────────────────────────────────────────

  const W = 16;
  const LEN = 67;
  const MAX_HEIGHT = 32;

  // Address words, big-endian 32 bytes. Byte 0 holds the type; leaf << 64
  // lands in bytes 20..23; chain << 16 in byte 29; step in bytes 30..31;
  // level << 128 in bytes 12..15; node index in bytes 28..31.
  const STEP = new Uint8Array(96); // [seed][adrs][x]

  /** Walks chain `i` of `leaf` from position `from` to `to`; returns a new 32-byte value. */
  function walk(seed, leaf, i, from, to, x) {
    STEP.set(seed, 0);
    STEP.fill(0, 32, 64);
    putU32(STEP, 52, leaf);
    STEP[61] = i;
    STEP.set(x, 64);
    for (let s = from; s < to; s++) {
      STEP[62] = s >> 8;
      STEP[63] = s & 0xff;
      keccakInto(STEP, 0, 96, STEP, 64);
    }
    return STEP.slice(64, 96);
  }

  const SK = new Uint8Array(96); // [secret][leaf][i]
  function secretKey(secret, leaf, i) {
    SK.set(secret, 0);
    SK.fill(0, 32, 96);
    SK[32] = 1;
    putU32(SK, 60, leaf);
    putU32(SK, 92, i);
    return keccakInto(SK, 0, 96, new Uint8Array(32), 0);
  }

  /**
   * The per-key master secret every one-time secret derives from:
   * keccak256(secret ‖ seed ‖ height). Binding the seed and height means a
   * secret reused for another key (a new seed, or another height) still gives
   * unrelated one-time keys, instead of sharing them across two counters.
   */
  function deriveMaster(secret, seed, height) {
    const b = new Uint8Array(96);
    b.set(secret, 0);
    b.set(seed, 32);
    putU32(b, 92, height);
    return keccak256(b);
  }

  function randomiser(secret, leaf, digest) {
    const b = new Uint8Array(96);
    b.set(secret, 0);
    b[32] = 2;
    putU32(b, 60, leaf);
    b.set(digest, 64);
    return keccak256(b);
  }

  function digits(md) {
    const d = new Array(LEN);
    let csum = 0;
    for (let i = 0; i < 64; i++) {
      d[i] = i & 1 ? md[i >> 1] & 15 : md[i >> 1] >> 4;
      csum += 15 - d[i];
    }
    d[64] = (csum >> 8) & 15;
    d[65] = (csum >> 4) & 15;
    d[66] = csum & 15;
    return d;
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

  function compressLeaf(seed, leaf, ends) {
    const b = new Uint8Array(64 + 32 * LEN);
    b.set(seed, 0);
    b[32] = 1;
    putU32(b, 52, leaf);
    for (let i = 0; i < LEN; i++) b.set(ends[i], 64 + 32 * i);
    return keccak256(b);
  }

  function node(seed, level, index, left, right) {
    const b = new Uint8Array(128);
    b.set(seed, 0);
    b[32] = 2;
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

  /** Recomputes a leaf from a signature; null if the signature is malformed. */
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

  function eq(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }

  // ── keys ──────────────────────────────────────────────────────────────
  // A key is a plain JSON object so it can be stored as is:
  //   { v, height, secret, seed, root, next, tree }
  // `tree` holds every node, level by level (leaves first), as hex. It is public
  // data, cached so signing does not rebuild the tree. `secret` is not public.

  function checkHeight(height) {
    if (!Number.isInteger(height) || height < 0 || height > MAX_HEIGHT) throw new Error('HashSig: height must be 0..' + MAX_HEIGHT);
    if (height > 20) throw new Error('HashSig: height > 20 is impractical to generate in JavaScript');
  }

  /**
   * Generates a key with 2^height one-time signatures. Height 10 (1024
   * signatures) takes a few seconds; each step up doubles it.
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
    return { v: 1, height, secret: toHex(secret), seed: toHex(seed), root: tree[height][0], next: 0, tree };
  }

  /** The on-chain Key tuple for HashSigExecutor.configure. */
  function publicKey(key) {
    return { seed: key.seed, root: key.root, height: key.height };
  }

  function remaining(key) {
    return 2 ** key.height - key.next;
  }

  /**
   * Leaves held back for rotating to a new key. Rotation itself costs a
   * signature from each of `threshold` signers, and may need a retry or a
   * cancel, so a key must not be allowed to spend its last leaves on ordinary
   * proposals: a locked-down wallet whose keys are all exhausted can never
   * authorise anything again.
   */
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
    if (!key || key.v !== 1) throw new Error('HashSig: unknown key format');
    if (key.scheme !== undefined && key.scheme !== 'wots') throw new Error('HashSig: this is a ' + key.scheme + ' key, not a WOTS key');
    checkHeight(key.height);
    if (!Number.isInteger(key.next) || key.next < 0 || key.next > 2 ** key.height) {
      throw new Error('HashSig: key counter is corrupt; restore it, then syncWithChain and skip a margin');
    }
    if (!Array.isArray(key.tree) || key.tree.length !== key.height + 1 || key.tree[key.height][0] !== key.root) {
      throw new Error('HashSig: key tree does not match its root');
    }
  }

  function signLeaf(key, keyIndex, leaf, digestHex) {
    const seed = fromHex(key.seed, 32);
    const secret = deriveMaster(fromHex(key.secret, 32), seed, key.height);
    const rootHash = fromHex(key.root, 32);
    const digest = fromHex(digestHex, 32);
    const r = randomiser(secret, leaf, digest);
    const d = digits(messageHash(r, seed, rootHash, leaf, digest));
    const chain = new Array(LEN);
    for (let i = 0; i < LEN; i++) chain[i] = toHex(walk(seed, leaf, i, 0, d[i], secretKey(secret, leaf, i)));
    const path = new Array(key.height);
    let idx = leaf;
    for (let l = 0; l < key.height; l++) {
      path[l] = key.tree[l][idx ^ 1];
      idx >>>= 1;
    }
    return { key: keyIndex, leaf, r: toHex(r), chain, path };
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
   * stored counter still equals `expectedNext`, and throw otherwise. That is
   * what stops two tabs or windows from handing out the same leaf; within one
   * page, sign() refuses stale or concurrent use itself.
   *
   * keyIndex is the key's position in the wallet's configured key list.
   * The last reserve(key) leaves are for rotation only: pass { rotation: true }
   * when signing the configure() that moves the wallet to new keys.
   *
   * The signature is checked against the key before it is returned, so a
   * corrupted cached tree fails here rather than on chain.
   * Returns { sig, key: updatedKey }.
   */
  async function sign(key, digestHex, opts) {
    if (!opts || typeof opts.persist !== 'function') throw new Error('HashSig: sign() needs a persist callback');
    if (!Number.isInteger(opts.keyIndex) || opts.keyIndex < 0) throw new Error('HashSig: keyIndex required');
    checkKey(key);
    fromHex(digestHex, 32);
    if (remaining(key) <= 0) throw new Error('HashSig: key exhausted, rotate to a new key');
    if (remaining(key) <= reserve(key) && !opts.rotation) {
      throw new Error('HashSig: only the rotation reserve is left; rotate this key (sign the rotation with { rotation: true })');
    }
    if (key.next < (issued.get(key.root) || 0)) {
      throw new Error('HashSig: stale key; a later leaf was already used in this session, reload the key from storage');
    }
    const leaf = key.next;
    issued.set(key.root, leaf + 1);
    const updated = Object.assign({}, key, { next: leaf + 1 });
    await opts.persist(updated, leaf);
    const sig = signLeaf(key, opts.keyIndex, leaf, digestHex);
    if (!verify(publicKey(key), digestHex, sig)) throw new Error('HashSig: self-check failed; the stored key is corrupt');
    return { sig, key: updated };
  }

  /**
   * Moves the counter forward past every leaf the chain reports burned within
   * `window` leaves of key.next. `isLeafUsed(root, leaf)` may be async (an RPC
   * call to HashSigExecutor.isLeafUsed).
   *
   * This catches a counter restored from an old backup only as far as the
   * chain can see. Signatures that were released but never landed are
   * invisible to it, so after any restore also skip() a generous margin.
   */
  async function syncWithChain(key, isLeafUsed, window) {
    checkKey(key);
    window = window === undefined ? 64 : window;
    if (!Number.isInteger(window) || window < 1) throw new Error('HashSig: window must be a positive integer');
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
    if (!Number.isInteger(n) || n < 0) throw new Error('HashSig: skip needs a non-negative integer');
    return Object.assign({}, key, { next: Math.min(2 ** key.height, key.next + n) });
  }

  // ── verification ──────────────────────────────────────────────────────

  /**
   * Off-chain mirror of HashSigExecutor._check (minus the leaf burn).
   * pub: { seed, root, height } as hex/number; sig as produced by sign().
   */
  function verify(pub, digestHex, sig) {
    try {
      const height = Number(pub.height);
      const leaf = Number(sig.leaf);
      if (!Number.isInteger(leaf) || leaf < 0 || leaf >= 2 ** height) return false;
      if (!Array.isArray(sig.chain) || sig.chain.length !== LEN) return false;
      if (!Array.isArray(sig.path) || sig.path.length !== height) return false;
      const seed = fromHex(pub.seed, 32);
      const rootHash = fromHex(pub.root, 32);
      const digest = fromHex(digestHex, 32);
      const md = messageHash(fromHex(sig.r, 32), seed, rootHash, leaf, digest);
      const lf = leafFromSig(seed, leaf, md, sig.chain.map((c) => fromHex(c, 32)));
      return eq(rootFromPath(seed, leaf, lf, sig.path.map((p) => fromHex(p, 32))), rootHash);
    } catch (e) {
      return false;
    }
  }

  // ── contract surface ──────────────────────────────────────────────────

  const KEY_TUPLE = '(bytes32 seed, bytes32 root, uint8 height)';
  const SIG_TUPLE = '(uint256 key, uint256 leaf, bytes32 r, bytes32[67] chain, bytes32[] path)';

  const ABI = [
    'function configure(' + KEY_TUPLE + '[] keys, uint16 threshold, uint32 delay, address[] ecdsaSigners, uint16 ecdsaThreshold)',
    'function execute(address multisig, address target, uint256 value, bytes data, ' + SIG_TUPLE + '[] sigs, bytes ecdsa)',
    'function executeQueued(address multisig, address target, uint256 value, bytes data, uint32 nonce)',
    'function cancel(address multisig, bytes32 hash, ' + SIG_TUPLE + '[] sigs, bytes ecdsa)',
    'function cancelWallet(address multisig, bytes32 txHash, ' + SIG_TUPLE + '[] sigs, bytes ecdsa)',
    'function effectiveDelay(address multisig) view returns (uint256)',
    'function configs(address multisig) view returns (uint16 threshold, uint32 delay, uint32 nonce, uint16 ecdsaThreshold)',
    'function getKeys(address multisig) view returns (' + KEY_TUPLE + '[])',
    'function getEcdsaSigners(address multisig) view returns (address[])',
    'function isEcdsaSigner(address multisig, address signer) view returns (bool)',
    'function queued(address multisig, bytes32 hash) view returns (uint256)',
    'function isLeafUsed(bytes32 root, uint256 leaf) view returns (bool)',
    'function getExecuteHash(address multisig, address target, uint256 value, bytes data, uint32 nonce) view returns (bytes32)',
    'function getCancelHash(address multisig, bytes32 hash) view returns (bytes32)',
    'function getCancelWalletHash(address multisig, bytes32 txHash) view returns (bytes32)',
    'event Configured(address indexed multisig, uint256 keys, uint16 threshold, uint32 delay)',
    'event HybridConfigured(address indexed multisig, uint256 signers, uint16 ecdsaThreshold)',
    'event Executed(address indexed multisig, bytes32 indexed hash, uint32 nonce)',
    'event Queued(address indexed multisig, bytes32 indexed hash, uint256 eta)',
    'event Cancelled(address indexed multisig, bytes32 indexed hash)',
    'event WalletCancelled(address indexed multisig, bytes32 indexed txHash)',
  ];

  /** Orders signatures by key index, as the contract requires, and rejects duplicates. */
  function bundle(sigs) {
    const out = sigs.slice().sort((a, b) => a.key - b.key);
    for (let i = 1; i < out.length; i++) if (out[i].key === out[i - 1].key) throw new Error('HashSig: two signatures from one key');
    return out;
  }

  /**
   * Packs hybrid-mode ECDSA signatures as the contract reads them: 65 bytes
   * each (r, s, v), strictly ascending by signer address. Each entry is
   * { signer, signature } with a 65-byte hex signature from eth_signTypedData_v4
   * over the same typed data the hash-based signers sign; or { signer, sender:
   * true } for the account that will submit the transaction itself.
   */
  function packEcdsa(entries) {
    const sorted = entries.slice().sort((a, b) => (BigInt(a.signer) < BigInt(b.signer) ? -1 : 1));
    let out = '0x';
    for (let i = 0; i < sorted.length; i++) {
      const e = sorted[i];
      if (i > 0 && BigInt(e.signer) === BigInt(sorted[i - 1].signer)) throw new Error('HashSig: two ECDSA signatures from one signer');
      if (e.sender) {
        out += e.signer.slice(2).toLowerCase().padStart(64, '0') + '00'.repeat(32) + '00';
      } else {
        const b = fromHex(e.signature, 65);
        if (b[64] === 0) throw new Error('HashSig: v = 0 is reserved for the sender slot');
        out += e.signature.slice(2).toLowerCase();
      }
    }
    return out;
  }

  function domain(chainId, module) {
    return { name: 'HashSigExecutor', version: '1', chainId, verifyingContract: module };
  }

  // Typed data for each action: one structure, signed by the hash-based keys
  // (over its digest) and, in hybrid mode, by ordinary wallets through
  // eth_signTypedData_v4 — so both halves provably sign the same thing.

  /** { domain, types, primaryType, message } for HashSigExecutor.execute. */
  function executeTypedData(p) {
    return {
      domain: domain(p.chainId, p.module),
      types: { HashSigExecute: [
        { name: 'multisig', type: 'address' }, { name: 'target', type: 'address' },
        { name: 'value', type: 'uint256' }, { name: 'data', type: 'bytes' }, { name: 'nonce', type: 'uint32' },
      ] },
      primaryType: 'HashSigExecute',
      message: { multisig: p.multisig, target: p.target, value: p.value, data: p.data, nonce: p.nonce },
    };
  }

  /** Typed data for HashSigExecutor.cancel (this module's queue). */
  function cancelTypedData(p) {
    return {
      domain: domain(p.chainId, p.module),
      types: { HashSigCancel: [{ name: 'multisig', type: 'address' }, { name: 'hash', type: 'bytes32' }] },
      primaryType: 'HashSigCancel',
      message: { multisig: p.multisig, hash: p.hash },
    };
  }

  /** Typed data for HashSigExecutor.cancelWallet (the wallet's own queue). */
  function cancelWalletTypedData(p) {
    return {
      domain: domain(p.chainId, p.module),
      types: { HashSigCancelWallet: [{ name: 'multisig', type: 'address' }, { name: 'txHash', type: 'bytes32' }] },
      primaryType: 'HashSigCancelWallet',
      message: { multisig: p.multisig, txHash: p.txHash },
    };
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
    return root.viem.hashTypedData(t);
  }

  /** EIP-712 digest HashSigExecutor.getExecuteHash computes. Needs viem. */
  function executeDigest(p) {
    return hashTyped(executeTypedData(p));
  }

  /** EIP-712 digest HashSigExecutor.getCancelHash computes. Needs viem. */
  function cancelDigest(p) {
    return hashTyped(cancelTypedData(p));
  }

  /** EIP-712 digest HashSigExecutor.getCancelWalletHash computes. Needs viem. */
  function cancelWalletDigest(p) {
    return hashTyped(cancelWalletTypedData(p));
  }

  // PQExecutor encodings for this scheme (src/mods/verifiers/WotsXmssVerifier.sol):
  // the same keys and signatures as HashSigExecutor, as ABI-encoded bytes.

  /** publicKey bytes for a PQExecutor KeyInput: abi.encode(seed, root, uint8 height). */
  function encodePublicKey(key) {
    return root.viem.encodeAbiParameters(root.viem.parseAbiParameters('bytes32, bytes32, uint8'), [key.seed, key.root, key.height]);
  }

  /** signature bytes for a PQExecutor Sig: abi.encode(leaf, r, bytes32[67] chain, bytes32[] path). */
  function encodeSignature(sig) {
    return root.viem.encodeAbiParameters(
      root.viem.parseAbiParameters('uint256, bytes32, bytes32[67], bytes32[]'), [sig.leaf, sig.r, sig.chain, sig.path]
    );
  }

  root.HashSig = {
    W, LEN, MAX_HEIGHT, ABI,
    generate, publicKey, remaining, reserve, status, sign, syncWithChain, skip, verify, bundle,
    packEcdsa, executeTypedData, cancelTypedData, cancelWalletTypedData, encodePublicKey, encodeSignature,
    executeDigest, cancelDigest, cancelWalletDigest,
    keccak256, toHex, fromHex,
    _internal: { walk, digits, messageHash, forgetIssued: () => issued.clear() }, // for tests
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
