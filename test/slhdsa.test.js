// SlhDsa — the vendored SLH-DSA-SHA2-128s signer (dapp/slhdsa.min.js).
//
//   node --test test/slhdsa.test.js
//   UPDATE_FIXTURES=1 node --test test/slhdsa.test.js   (rewrite the fixture)
//
// The bundle runs in a sandbox, the way the page will load it. Two things are
// defended here:
//
// 1. It signs and verifies: a fresh random key round-trips, and a signature
//    stops verifying when the message, the signature or the key changes.
// 2. It agrees with the contract. test/fixtures/slhdsa-noble-sha2-128s.json is
//    regenerated here and must match the committed file byte for byte;
//    test/SlhDsa.t.sol checks the same signatures against
//    SlhDsaSha2_128sVerifier.verify. Neither side can drift alone.
//
// SLH-DSA-128s signing is slow by design (~6 s natively, several times that
// inside a vm context), so this file signs only three times.

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto, createHash } = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const FIXTURE = path.join(__dirname, 'fixtures', 'slhdsa-noble-sha2-128s.json');

const sandbox = { crypto: webcrypto, console };
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'dapp', 'slhdsa.min.js'), 'utf8'), sandbox, { filename: 'slhdsa.min.js' });
const { SlhDsa } = sandbox;

const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const bytes = (h) => new Uint8Array(Buffer.from(h.slice(2), 'hex'));
const sha256 = (s) => new Uint8Array(createHash('sha256').update(s).digest());
const flip = (b, at) => { const c = Uint8Array.from(b); c[at] ^= 1; return c; };

test('exposes the SHA2-128s sizes', () => {
  assert.deepStrictEqual(JSON.parse(JSON.stringify(SlhDsa.lengths)), { publicKey: 32, secretKey: 64, signature: 7856, seed: 48 });
  assert.ok(Object.isFrozen(SlhDsa));
});

test('keygen is deterministic from a 48-byte seed and random without one', () => {
  const seed = webcrypto.getRandomValues(new Uint8Array(48));
  const a = SlhDsa.keygen(seed), b = SlhDsa.keygen(seed);
  assert.strictEqual(hex(a.publicKey), hex(b.publicKey));
  assert.strictEqual(hex(a.secretKey), hex(b.secretKey));
  assert.strictEqual(a.publicKey.length, 32);
  assert.strictEqual(a.secretKey.length, 64);
  // FIPS 205 keygen: SK = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root, PK = PK.seed ‖ PK.root
  assert.strictEqual(hex(a.secretKey.slice(32)), hex(a.publicKey));
  assert.notStrictEqual(hex(SlhDsa.keygen().publicKey), hex(a.publicKey));
});

test('a random key round-trips a randomised signature over a 32-byte digest', () => {
  const { publicKey, secretKey } = SlhDsa.keygen();
  const digest = webcrypto.getRandomValues(new Uint8Array(32));
  const sig = SlhDsa.sign(secretKey, digest);
  assert.strictEqual(sig.length, 7856);
  assert.strictEqual(SlhDsa.verify(publicKey, digest, sig), true);

  assert.strictEqual(SlhDsa.verify(publicKey, flip(digest, 31), sig), false, 'other message');
  for (const at of [0, 16, 2928, 7855]) // R, FORS, first and last hypertree byte
    assert.strictEqual(SlhDsa.verify(publicKey, digest, flip(sig, at)), false, 'sig byte ' + at);
  assert.strictEqual(SlhDsa.verify(flip(publicKey, 0), digest, sig), false, 'PK.seed');
  assert.strictEqual(SlhDsa.verify(flip(publicKey, 31), digest, sig), false, 'PK.root');
  // Wrong lengths are a false, never a throw.
  assert.strictEqual(SlhDsa.verify(publicKey, digest, sig.slice(0, 7855)), false);
  assert.strictEqual(SlhDsa.verify(publicKey.slice(0, 31), digest, sig), false);
  assert.strictEqual(SlhDsa.verify(publicKey, digest, new Uint8Array(0)), false);
});

// ── the fixture the forge test reads ─────────────────────────────────

function buildFixture() {
  // keygen seed = SK.seed ‖ SK.prf ‖ PK.seed, 16 bytes each
  const seed = new Uint8Array(48);
  seed.set(sha256('slhdsa vector seed 0'), 0);
  seed.set(sha256('slhdsa vector seed 1').slice(0, 16), 32);
  const { publicKey, secretKey } = SlhDsa.keygen(seed);
  const cases = [
    { digest: sha256('slhdsa vector digest 0'), extraEntropy: false },
    { digest: sha256('slhdsa vector digest 1'), extraEntropy: sha256('slhdsa vector entropy').slice(0, 16) },
  ].map(({ digest, extraEntropy }) => {
    const signature = SlhDsa.sign(secretKey, digest, extraEntropy);
    assert.strictEqual(SlhDsa.verify(publicKey, digest, signature), true);
    return {
      digest: hex(digest),
      extraEntropy: extraEntropy === false ? 'deterministic' : hex(extraEntropy),
      signature: hex(signature),
    };
  });
  return {
    generator: 'test/slhdsa.test.js with dapp/slhdsa.min.js (@noble/post-quantum 0.7.1 slh_dsa_sha2_128s, pure, empty context)',
    seed: hex(seed),
    publicKey: hex(publicKey),
    cases,
  };
}

test('regenerates the committed noble fixture byte for byte', () => {
  const text = JSON.stringify(buildFixture(), null, 2) + '\n';
  if (process.env.UPDATE_FIXTURES) fs.writeFileSync(FIXTURE, text);
  assert.ok(fs.existsSync(FIXTURE), 'missing fixture; run with UPDATE_FIXTURES=1');
  assert.strictEqual(fs.readFileSync(FIXTURE, 'utf8'), text, 'fixture drifted; run with UPDATE_FIXTURES=1 and commit it');
  const f = JSON.parse(text);
  for (const c of f.cases) assert.strictEqual(SlhDsa.verify(bytes(f.publicKey), bytes(c.digest), bytes(c.signature)), true);
});
