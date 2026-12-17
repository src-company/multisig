// POST /pq-proposal and POST /pq-signature: PQExecutor proposals.
//
//   node --test test/pqproposals.test.js
//
// The digests here are the browser's: every expected digest is built by
// dapp/pqexecutor.js, loaded into a sandbox the way test/pqexecutor.test.js
// loads it, and the service must arrive at the same one from the same fields.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto, createECDH } = require('node:crypto');
const { Readable } = require('node:stream');
const {
  verifyPQProposal, verifyPQSignature, pqDigest, createHandler, dependencies, iface, pqIface,
  DEFAULT_PQ_EXECUTORS, PQ_BODY_LIMIT, BODY_LIMIT, viem,
} = require('../api/proposals.cjs');

const sandbox = { crypto: webcrypto, console };
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
sandbox.TextEncoder = TextEncoder; sandbox.TextDecoder = TextDecoder;
vm.createContext(sandbox);
for (const f of ['viem.min.js', 'hashsig.js', 'pqexecutor.js']) {
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'dapp', f), 'utf8'), sandbox);
}
const { PQExec } = sandbox;

const CHAIN = 1;
const EXECUTOR = DEFAULT_PQ_EXECUTORS[CHAIN]; // checksummed, as a client would pass it
const WALLET_ID = '11111111-1111-4111-8111-111111111111';
const PROPOSAL_ID = '22222222-2222-4222-8222-222222222222';
const VAULT = '0x2222222222222222222222222222222222222222';
const TARGET = '0x3333333333333333333333333333333333333333';
const VERIFIER_A = '0x' + '77'.repeat(20);
const VERIFIER_B = '0x' + '88'.repeat(20);
const PUB_A = '0x' + 'ab'.repeat(32);
const PUB_B = '0x' + 'cd'.repeat(48);
const KEYS = [
  { verifier: VERIFIER_A, id: PQExec.keyId(VERIFIER_A, PUB_A).toLowerCase(), publicKey: PUB_A },
  { verifier: VERIFIER_B, id: PQExec.keyId(VERIFIER_B, PUB_B).toLowerCase(), publicKey: PUB_B },
];
const NOW = Date.now();
const DEADLINE = Math.floor(NOW / 1000) + 3600;
const HASHES = ['0x' + 'c1'.repeat(32), '0x' + 'C2'.repeat(32)];
const SLH_SIG = '0x' + '5a'.repeat(7856); // an SLH-DSA-SHA2-128s signature is 7,856 bytes

// ── ECDSA fixture signer (copied from test/proposals.test.js) ────────────
// Fixed k=2, deliberately confined to these public test keys; NEVER use this
// for a real wallet or production key.
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hex = x => x.toString(16).padStart(64, '0');
function publicKey(key) {
  const curve = createECDH('secp256k1');
  curve.setPrivateKey(Buffer.from(hex(key), 'hex'));
  return curve.getPublicKey();
}
function address(key) { return '0x' + viem.keccak256('0x' + publicKey(key).subarray(1).toString('hex')).slice(-40); }
function sign(hash, key = 1n) {
  const point = publicKey(2n);
  const r = BigInt('0x' + point.subarray(1, 33).toString('hex')) % N;
  let s = ((BigInt(hash) + r * key) * ((N + 1n) / 2n)) % N;
  let parity = point[64] & 1;
  if (s > N / 2n) { s = N - s; parity ^= 1; }
  return '0x' + hex(r) + hex(s) + (27 + parity).toString(16);
}

// ── fixtures ─────────────────────────────────────────────────────────────
const FIELDS = {
  execute: { kind: 'execute', nonce: 5, epoch: 2, deadline: DEADLINE, min_gas: 120000, target: TARGET,
    value: '900719925474099312345', call_data: '0xa9059cbb' + '00'.repeat(64) },
  lock: { kind: 'lock', epoch: 2, deadline: DEADLINE, hashes: [] },
  cancel: { kind: 'cancel', epoch: 2, deadline: DEADLINE, hashes: HASHES },
  cancelWallet: { kind: 'cancelWallet', epoch: 2, deadline: DEADLINE, hashes: HASHES },
};

// The browser's digest for a set of fields.
function clientDigest(f, { chainId = CHAIN, executor = EXECUTOR, multisig = VAULT } = {}) {
  const base = { chainId, executor, multisig };
  switch (f.kind) {
    case 'execute': return PQExec.executeDigest({ ...base, target: f.target, value: f.value, data: f.call_data,
      nonce: f.nonce, epoch: f.epoch, deadline: f.deadline, minGas: f.min_gas || 0 });
    case 'lock': return PQExec.lockDigest({ ...base, txHashes: f.hashes, epoch: f.epoch, deadline: f.deadline });
    case 'cancel': return PQExec.cancelDigest({ ...base, hashes: f.hashes, epoch: f.epoch, deadline: f.deadline });
    case 'cancelWallet': return PQExec.cancelWalletDigest({ ...base, txHashes: f.hashes, epoch: f.epoch, deadline: f.deadline });
  }
}

// Stubbed chain: the verifier accepts exactly `sig` from key `index` over the
// browser's digest for `fields`, and isEcdsaSigner accepts `signers`.
function backend(overrides = {}, { fields = FIELDS.execute, sig = SLH_SIG, index = 1, signers = [address(1n)] } = {}) {
  const calls = { verifier: [], ecdsa: [], state: [], saved: [] };
  const deps = {
    calls,
    getWallet: async () => ({ chain_id: CHAIN, address: VAULT }),
    readPQState: async (chainId, wallet, executor) => {
      calls.state.push({ chainId, wallet, executor });
      return { block: '0x10', executor: EXECUTOR.toLowerCase(), threshold: 2, nonce: 5, epoch: 2, ecdsaThreshold: 1, keys: KEYS };
    },
    callVerifier: async (chainId, verifier, pub, digest, signature, block) => {
      calls.verifier.push({ chainId, verifier, pub, digest, signature, block });
      const k = KEYS[index];
      return verifier === k.verifier && pub === k.publicKey && digest === clientDigest(fields) && signature === sig.toLowerCase();
    },
    readIsEcdsaSigner: async (chainId, executor, wallet, who, block) => {
      calls.ecdsa.push({ chainId, executor, wallet, who, block });
      return signers.includes(who);
    },
    getPQProposal: async () => ({ ...stored(fields), chain_id: CHAIN, address: VAULT }),
    savePQProposal: async write => { calls.saved.push(write); return PROPOSAL_ID; },
    savePQSignature: async write => { calls.saved.push(write); return 2; },
    ...overrides,
  };
  return deps;
}
// The row as PostgREST returns it: absent fields as null.
function stored(f) {
  return { kind: f.kind, nonce: f.nonce ?? null, epoch: f.epoch, deadline: f.deadline ?? null, min_gas: f.min_gas ?? null, target: f.target ?? null,
    value: f.value ?? null, call_data: f.call_data ?? null, hashes: f.hashes ? f.hashes.map(h => h.toLowerCase()) : null,
    digest: clientDigest(f) };
}
const pqSig = (signature = SLH_SIG, key_index = 1) => ({ kind: 'pq', key_index, signature });
const ecdsaSig = (f, key = 1n) => ({ kind: 'ecdsa', signature: sign(clientDigest(f), key) });
const body = (f, signature, extra = {}) => ({ wallet_id: WALLET_ID, ...f, signature, ...extra });

let ipSeq = 0;
async function request(payload, deps, url = '/pq-proposal', headers = {}) {
  const raw = Buffer.from(typeof payload === 'string' ? payload : JSON.stringify(payload));
  const req = Readable.from([raw]);
  // A fresh caller per request, so the per-caller limit does not trip the suite.
  Object.assign(req, { headers: { 'content-type': 'application/json', 'cf-connecting-ip': `10.0.0.${++ipSeq}`, ...headers }, url, method: 'POST' });
  const res = { headers: {}, setHeader(k, v) { this.headers[k] = v; },
    writeHead(status, h) { this.status = status; Object.assign(this.headers, h); },
    end(b = '') { this.body = b; } };
  await createHandler(deps, ['https://app.example'])(req, res);
  return res;
}

// ── digests ──────────────────────────────────────────────────────────────

test('the service digest equals dapp/pqexecutor.js for all four kinds', () => {
  for (const f of Object.values(FIELDS)) {
    const norm = { ...f, hashes: f.hashes && f.hashes.map(h => h.toLowerCase()) };
    assert.equal(pqDigest(norm, CHAIN, EXECUTOR.toLowerCase(), VAULT), clientDigest(f), f.kind);
  }
  // And they are four different digests over the same wallet and epoch.
  assert.equal(new Set(Object.values(FIELDS).map(f => clientDigest(f))).size, 4);
  // cancel and cancelWallet over the same hashes still differ (distinct types).
  assert.notEqual(clientDigest(FIELDS.cancel), clientDigest(FIELDS.cancelWallet));
});

test('the digest binds chain, executor and wallet', () => {
  const f = FIELDS.lock;
  const d = pqDigest(f, CHAIN, EXECUTOR, VAULT);
  assert.notEqual(d, pqDigest(f, 11155111, EXECUTOR, VAULT));
  assert.notEqual(d, pqDigest(f, CHAIN, VERIFIER_A, VAULT));
  assert.notEqual(d, pqDigest(f, CHAIN, EXECUTOR, TARGET));
});

// ── admission ────────────────────────────────────────────────────────────

test('a post-quantum signature admits each kind, with the key id as signer', async () => {
  for (const f of Object.values(FIELDS)) {
    const deps = backend({}, { fields: f });
    const res = await request(body(f, pqSig()), deps);
    assert.equal(res.status, 200, `${f.kind}: ${res.body}`);
    assert.deepEqual(JSON.parse(res.body), { id: PROPOSAL_ID });
    const [{ fn, args }] = deps.calls.saved;
    assert.equal(fn, 'put_pq_proposal');
    assert.equal(args.p_kind, f.kind);
    assert.equal(args.p_digest, clientDigest(f));
    assert.equal(args.p_sig_kind, 'pq');
    assert.equal(args.p_signer, KEYS[1].id);
    assert.equal(args.p_key_index, 1);
    assert.equal(args.p_signature, SLH_SIG);
    assert.equal(args.p_chain_id, CHAIN);
    // The verifier was asked at the block the state was read at.
    assert.equal(deps.calls.verifier[0].block, '0x10');
    // Config was read from the configured executor, not the wallet's word.
    assert.equal(deps.calls.state[0].executor, EXECUTOR.toLowerCase());
  }
});

test('stored fields are normalised and absent ones are null', async () => {
  const deps = backend({}, { fields: FIELDS.cancel });
  await request(body(FIELDS.cancel, pqSig()), deps);
  const { args } = deps.calls.saved[0];
  assert.deepEqual(args.p_hashes, HASHES.map(h => h.toLowerCase()));
  for (const k of ['p_nonce', 'p_min_gas', 'p_target', 'p_value', 'p_call_data']) assert.equal(args[k], null, k);
  assert.equal(args.p_deadline, FIELDS.cancel.deadline, 'a cancel carries its signed deadline');
  const d2 = backend();
  await request(body({ ...FIELDS.execute, target: TARGET.toUpperCase().replace('0X', '0x') }, pqSig(), { description: 'pay rent' }), d2);
  assert.equal(d2.calls.saved[0].args.p_target, TARGET);
  assert.equal(d2.calls.saved[0].args.p_value, FIELDS.execute.value);
  assert.equal(d2.calls.saved[0].args.p_description, 'pay rent');
  assert.equal(d2.calls.saved[0].args.p_hashes, null);
});

test('an ECDSA signature admits each kind, with the recovered address as signer', async () => {
  for (const f of Object.values(FIELDS)) {
    const deps = backend({}, { fields: f });
    const res = await request(body(f, ecdsaSig(f)), deps);
    assert.equal(res.status, 200, `${f.kind}: ${res.body}`);
    const { args } = deps.calls.saved[0];
    assert.equal(args.p_sig_kind, 'ecdsa');
    assert.equal(args.p_signer, address(1n));
    assert.equal(args.p_key_index, null);
    assert.equal(deps.calls.ecdsa[0].who, address(1n));
    assert.equal(deps.calls.ecdsa[0].wallet, VAULT);
    assert.equal(deps.calls.ecdsa[0].executor, EXECUTOR.toLowerCase());
    assert.equal(deps.calls.verifier.length, 0);
  }
});

test('the proposal epoch must be the wallet current epoch', async () => {
  for (const epoch of [1, 3]) {
    const f = { ...FIELDS.lock, epoch };
    const deps = backend({}, { fields: f });
    const res = await request(body(f, pqSig()), deps);
    assert.equal(res.status, 409);
    assert.match(res.body, /epoch/);
    assert.equal(deps.calls.saved.length, 0);
  }
});

test('a nonce behind the module, or more than 64 ahead, is refused', async () => {
  for (const [nonce, status] of [[4, 409], [5, 200], [69, 200], [70, 409]]) {
    for (const kind of ['execute']) {
      const f = { ...FIELDS[kind], nonce };
      const res = await request(body(f, pqSig()), backend({}, { fields: f }));
      assert.equal(res.status, status, `${kind} nonce ${nonce}: ${res.body}`);
    }
  }
});

test('an execute whose deadline has passed is refused', async () => {
  const now = Math.floor(Date.now() / 1000);
  for (const deadline of [now - 1, now]) {
    const f = { ...FIELDS.execute, deadline };
    const res = await request(body(f, pqSig()), backend({}, { fields: f }));
    assert.equal(res.status, 409);
    assert.match(res.body, /deadline/);
  }
});

test('a wallet whose executor is not the configured PQExecutor is refused', async () => {
  const f = FIELDS.execute;
  for (const executor of [VERIFIER_A, '0x0000000000000000000000000000000000000000']) {
    let verified = false;
    const deps = backend({
      readPQState: async () => ({ block: '0x10', executor, threshold: 2, nonce: 5, epoch: 2, ecdsaThreshold: 0, keys: KEYS }),
      callVerifier: async () => { verified = true; return true; },
    });
    const res = await request(body(f, pqSig()), deps);
    assert.equal(res.status, 403);
    assert.match(res.body, /not a configured PQExecutor/);
    assert.equal(verified, false);
  }
  // A chain with no configured executor is refused before any chain read.
  let read = false;
  const other = backend({ getWallet: async () => ({ chain_id: 8453, address: VAULT }), readPQState: async () => { read = true; } });
  assert.equal((await request(body(f, pqSig()), other)).status, 403);
  assert.equal(read, false);
  // An operator-configured map is honoured.
  const custom = backend({ pqExecutors: { [CHAIN]: VERIFIER_B } });
  assert.equal((await request(body(f, pqSig()), custom)).status, 403);
});

test('an unconfigured wallet (threshold 0) is refused', async () => {
  const deps = backend({ readPQState: async () => ({ block: '0x1', executor: EXECUTOR, threshold: 0, nonce: 0, epoch: 0, ecdsaThreshold: 0, keys: [] }) });
  const f = { ...FIELDS.lock, epoch: 0 };
  assert.equal((await request(body(f, pqSig(SLH_SIG, 0)), deps)).status, 409);
});

test('a key index past the wallet keys is refused', async () => {
  const deps = backend();
  const res = await request(body(FIELDS.execute, pqSig(SLH_SIG, 2)), deps);
  assert.equal(res.status, 403);
  assert.match(res.body, /No such post-quantum key/);
  assert.equal(deps.calls.verifier.length, 0);
});

test('a signature the verifier rejects is refused, including one for another key or other fields', async () => {
  // Wrong bytes.
  assert.equal((await request(body(FIELDS.execute, pqSig('0x' + '5b'.repeat(7856))), backend())).status, 403);
  // Right bytes, wrong key.
  assert.equal((await request(body(FIELDS.execute, pqSig(SLH_SIG, 0)), backend())).status, 403);
  // Right bytes and key, over different fields than the request carries.
  const moved = { ...FIELDS.execute, target: VERIFIER_A };
  const res = await request(body(moved, pqSig()), backend({}, { fields: FIELDS.execute }));
  assert.equal(res.status, 403);
  assert.match(res.body, /does not verify/);
});

test('an ECDSA signer outside the hybrid set is refused', async () => {
  const f = FIELDS.lock;
  const deps = backend({}, { fields: f, signers: [address(1n)] });
  const res = await request(body(f, ecdsaSig(f, 3n)), deps);
  assert.equal(res.status, 403);
  assert.match(res.body, /ECDSA signer set/);
  assert.equal(deps.calls.ecdsa[0].who, address(3n));
  // A signature over other fields recovers to a stranger.
  const other = { ...f, deadline: f.deadline + 1 };
  assert.equal((await request(body(other, ecdsaSig(f)), backend({}, { fields: other }))).status, 403);
});

test('a noncanonical v and malformed ECDSA signatures are refused before any read', async () => {
  const f = FIELDS.lock;
  const good = ecdsaSig(f).signature;
  for (const signature of [good.slice(0, -2) + '00', good.slice(0, -2) + '01', good.slice(0, -2), good + '00', 'zz']) {
    let read = false;
    const deps = backend({ readPQState: async () => { read = true; } }, { fields: f });
    const res = await request(body(f, { kind: 'ecdsa', signature }), deps);
    assert.equal(res.status, 400, signature);
    assert.equal(read, false);
  }
});

test('caller-supplied digest, signer, proposer and function name are ignored', async () => {
  const f = FIELDS.execute;
  const deps = backend();
  const res = await request(body(f, { ...pqSig(), signer: address(9n) }, {
    digest: '0x' + '00'.repeat(32), signer: address(9n), proposed_by: address(9n), fn: 'propose_tx',
    chain_id: 1, executor: VERIFIER_A, address: TARGET,
  }), deps);
  assert.equal(res.status, 200, res.body);
  const { fn, args } = deps.calls.saved[0];
  assert.equal(fn, 'put_pq_proposal');
  assert.equal(args.p_digest, clientDigest(f));
  assert.equal(args.p_signer, KEYS[1].id);
  assert.equal(args.p_chain_id, CHAIN);
  assert.equal(deps.calls.state[0].wallet, VAULT);
});

test('fields of another kind, missing fields and bad shapes are refused before any read', async () => {
  const bad = [
    { ...FIELDS.execute, hashes: HASHES },
    { ...FIELDS.lock, nonce: 5 },
    { ...FIELDS.lock, target: TARGET },
    { ...FIELDS.cancel, nonce: 5 },
    { ...FIELDS.cancelWallet, call_data: '0x' },
    { ...FIELDS.execute, call_data: undefined },
    { ...FIELDS.execute, deadline: undefined },
    { ...FIELDS.lock, deadline: undefined },
    { ...FIELDS.lock, hashes: undefined },
    { ...FIELDS.lock, hashes: [HASHES[0], HASHES[0]] },
    { ...FIELDS.cancelWallet, hashes: HASHES.slice().reverse() },
    { ...FIELDS.cancel, hashes: undefined },
    { ...FIELDS.cancel, hashes: [] },
    { ...FIELDS.cancel, hashes: Array(65).fill(HASHES[0]) },
    { ...FIELDS.cancel, hashes: ['0x1234'] },
    { ...FIELDS.execute, value: 5 },
    { ...FIELDS.execute, value: '-1' },
    { ...FIELDS.execute, value: '01' },
    { ...FIELDS.execute, value: (1n << 256n).toString() },
    { ...FIELDS.execute, call_data: '0x123' },
    { ...FIELDS.execute, call_data: '0x' + '00'.repeat(32768) },
    { ...FIELDS.execute, target: '0x1234' },
    { ...FIELDS.execute, deadline: 2 ** 48 },
    { ...FIELDS.execute, deadline: '123' },
    { ...FIELDS.lock, nonce: -1 },
    { ...FIELDS.lock, nonce: 1.5 },
    { ...FIELDS.lock, epoch: undefined },
    { ...FIELDS.lock, kind: 'configure' },
  ];
  for (const f of bad) {
    let read = false;
    const deps = backend({ getWallet: async () => { read = true; } });
    const res = await request(body(f, pqSig()), deps);
    assert.equal(res.status, 400, JSON.stringify(f).slice(0, 120));
    assert.equal(read, false);
  }
  for (const extra of [{ wallet_id: 'nope' }, { description: 'x'.repeat(257) }, { signature: undefined },
    { signature: { kind: 'pq', key_index: -1, signature: SLH_SIG } },
    { signature: { kind: 'pq', key_index: 0, signature: '0x' } },
    { signature: { kind: 'pq', key_index: 0, signature: '0x' + '00'.repeat(16385) } },
    { signature: { kind: 'approval', signature: SLH_SIG } }]) {
    const res = await request({ ...body(FIELDS.lock, pqSig()), ...extra }, backend());
    assert.equal(res.status, 400, JSON.stringify(extra).slice(0, 80));
  }
  // Null for another kind's field is treated as absent.
  const ok = await request(body({ ...FIELDS.lock, nonce: null, target: null }, pqSig()), backend({}, { fields: FIELDS.lock }));
  assert.equal(ok.status, 200, ok.body);
});

test('a 7,856-byte SLH-DSA signature fits the body limit, and so does a full calldata beside a 16 KiB one', async () => {
  const res = await request(body(FIELDS.execute, pqSig()), backend());
  assert.equal(res.status, 200, res.body);
  const big = { ...FIELDS.execute, call_data: '0x' + '00'.repeat(32767) };
  const sig = '0x' + '5a'.repeat(16384);
  const payload = JSON.stringify(body(big, pqSig(sig)));
  assert.ok(payload.length > BODY_LIMIT && payload.length < PQ_BODY_LIMIT);
  assert.equal((await request(payload, backend({}, { fields: big, sig }))).status, 200);
  // /pq-signature carries the same signature.
  const s = await request({ proposal_id: PROPOSAL_ID, signature: pqSig() }, backend(), '/pq-signature');
  assert.equal(s.status, 200, s.body);
  // The larger limit is still a limit, and it is these two routes only.
  assert.equal((await request('x'.repeat(PQ_BODY_LIMIT + 1), backend())).status, 413);
  assert.equal((await request('x'.repeat(BODY_LIMIT + 1), backend(), '/metadata')).status, 413);
  assert.equal((await request('x'.repeat(BODY_LIMIT + 1), backend(), '/proposals')).status, 413);
});

test('both routes answer CORS like the others', async () => {
  const res = await request(body(FIELDS.lock, pqSig()), backend({}, { fields: FIELDS.lock }), '/pq-proposal', { origin: 'https://app.example' });
  assert.equal(res.headers['Access-Control-Allow-Origin'], 'https://app.example');
  const other = await request({}, backend(), '/pq-signature', { origin: 'https://evil.example' });
  assert.equal(other.headers['Access-Control-Allow-Origin'], undefined);
});

test('a storage answer that is not an id or a count fails closed', async () => {
  assert.equal((await request(body(FIELDS.lock, pqSig()), backend({ savePQProposal: async () => null }, { fields: FIELDS.lock }))).status, 503);
  assert.equal((await request({ proposal_id: PROPOSAL_ID, signature: pqSig() }, backend({ savePQSignature: async () => 'two' }), '/pq-signature')).status, 503);
});

// ── /pq-signature ────────────────────────────────────────────────────────

test('a co-signature is verified against the stored row and returns the count', async () => {
  for (const f of Object.values(FIELDS)) {
    const deps = backend({}, { fields: f });
    const res = await request({ proposal_id: PROPOSAL_ID, signature: ecdsaSig(f) }, deps, '/pq-signature');
    assert.equal(res.status, 200, `${f.kind}: ${res.body}`);
    assert.deepEqual(JSON.parse(res.body), { count: 2 });
    assert.deepEqual(deps.calls.saved[0], { fn: 'put_pq_signature', args: {
      p_proposal_id: PROPOSAL_ID, p_kind: 'ecdsa', p_signer: address(1n), p_key_index: null, p_signature: ecdsaSig(f).signature,
    } });
  }
});

test('/pq-signature takes every proposal field from the stored row, never the request', async () => {
  const f = FIELDS.execute;
  const deps = backend({}, { fields: f });
  // The request names other fields, another wallet, a digest and a signer.
  const res = await request({ proposal_id: PROPOSAL_ID, signature: pqSig(), wallet_id: WALLET_ID, kind: 'lock',
    nonce: 9, epoch: 7, target: VERIFIER_A, digest: '0x' + '00'.repeat(32), signer: address(9n), fn: 'put_pq_proposal' },
  deps, '/pq-signature');
  assert.equal(res.status, 200, res.body);
  assert.equal(deps.calls.verifier[0].digest, clientDigest(f));
  assert.equal(deps.calls.saved[0].fn, 'put_pq_signature');
  assert.equal(deps.calls.saved[0].args.p_signer, KEYS[1].id);
  // A signature over the request's fields rather than the row's is refused.
  const lock = { ...FIELDS.lock, nonce: 9, epoch: 2 };
  const res2 = await request({ proposal_id: PROPOSAL_ID, signature: ecdsaSig(lock) }, backend({}, { fields: f }), '/pq-signature');
  assert.equal(res2.status, 403);
});

test('/pq-signature applies the same chain checks to the stored row', async () => {
  const stale = { ...FIELDS.execute, nonce: 4 };
  assert.equal((await request({ proposal_id: PROPOSAL_ID, signature: pqSig() }, backend({}, { fields: stale }), '/pq-signature')).status, 409);
  const oldEpoch = { ...FIELDS.cancel, epoch: 1 };
  assert.equal((await request({ proposal_id: PROPOSAL_ID, signature: pqSig() }, backend({}, { fields: oldEpoch }), '/pq-signature')).status, 409);
  const expired = { ...FIELDS.execute, deadline: Math.floor(Date.now() / 1000) - 10 };
  assert.equal((await request({ proposal_id: PROPOSAL_ID, signature: pqSig() }, backend({}, { fields: expired }), '/pq-signature')).status, 409);
});

test('/pq-signature refuses a missing proposal, a malformed row and a row whose digest its fields do not rebuild', async () => {
  assert.equal((await request({ proposal_id: PROPOSAL_ID, signature: pqSig() }, backend({ getPQProposal: async () => null }), '/pq-signature')).status, 400);
  const malformed = backend({ getPQProposal: async () => ({ ...stored(FIELDS.execute), hashes: HASHES, chain_id: CHAIN, address: VAULT }) });
  assert.equal((await request({ proposal_id: PROPOSAL_ID, signature: pqSig() }, malformed, '/pq-signature')).status, 409);
  const poisoned = backend({ getPQProposal: async () => ({ ...stored(FIELDS.execute), digest: '0x' + '11'.repeat(32), chain_id: CHAIN, address: VAULT }) });
  const res = await request({ proposal_id: PROPOSAL_ID, signature: pqSig() }, poisoned, '/pq-signature');
  assert.equal(res.status, 409);
  assert.match(res.body, /digest/);
  assert.equal((await request({ proposal_id: 'x', signature: pqSig() }, backend(), '/pq-signature')).status, 400);
});

test('a small stored value read back as a JSON number still rebuilds the digest', async () => {
  const f = { ...FIELDS.execute, value: '1000' };
  const deps = backend({ getPQProposal: async () => ({ ...stored(f), value: 1000, chain_id: CHAIN, address: VAULT }) }, { fields: f });
  assert.equal((await request({ proposal_id: PROPOSAL_ID, signature: pqSig() }, deps, '/pq-signature')).status, 200);
  // A request may not send a number: it must be a decimal string.
  await assert.rejects(verifyPQProposal(body({ ...f, value: 1000 }, pqSig()), backend({}, { fields: f }), NOW), /integer string/);
});

// ── the real dependencies, over a stubbed fetch ──────────────────────────

test('readPQState reads executor, configs and keys at one block from the configured executor', async () => {
  const seen = [];
  const coder = { encode: (types, values) => viem.encodeAbiParameters(types.map(type => ({ type })), values) };
  const result_ = (name, values) => viem.encodeAbiParameters(viem.getAbiItem({ abi: pqIface.abi, name }).outputs, values);
  const selector = name => viem.toFunctionSelector(viem.getAbiItem({ abi: pqIface.abi, name }));
  const fetcher = async (url, options) => {
    const { method, params } = JSON.parse(options.body);
    seen.push({ url, method, params });
    let result;
    if (method === 'eth_chainId') result = '0x' + CHAIN.toString(16);
    else if (method === 'eth_blockNumber') result = '0x99';
    else {
      const [{ to, data }] = params;
      if (to === VAULT && data === iface.encodeFunctionData('executor', [])) result = coder.encode(['address'], [EXECUTOR]);
      else if (data === pqIface.encodeFunctionData('configs', [VAULT])) result = result_('configs', [2, 5, 3, 1]);
      else if (data === pqIface.encodeFunctionData('getKeys', [VAULT])) result = result_('getKeys', [KEYS.map(k => ({ verifier: k.verifier, id: k.id, publicKey: k.publicKey, codehash: '0x' + '00'.repeat(32) }))]);
      else if (data.startsWith(selector('verify'))) {
        const [, digest] = viem.decodeFunctionData({ abi: pqIface.abi, data }).args;
        return { ok: true, text: async () => JSON.stringify(digest === '0x' + '00'.repeat(32)
          ? { jsonrpc: '2.0', id: 1, error: { code: 3, message: 'execution reverted' } }
          : { jsonrpc: '2.0', id: 1, result: result_('verify', [digest === '0x' + '11'.repeat(32), 0n]) }) };
      }
      else if (data.startsWith(selector('isEcdsaSigner'))) result = coder.encode(['bool'], [true]);
    }
    return { ok: true, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result }) };
  };
  const deps = dependencies({ postgrestUrl: 'https://db.example', jwtSecret: 's'.repeat(32), rpcUrls: { [CHAIN]: 'https://rpc.example' } }, fetcher);
  const { readPQState, callVerifier, readIsEcdsaSigner } = deps;
  const state = await readPQState(CHAIN, VAULT, EXECUTOR.toLowerCase());
  assert.equal(state.block, '0x99');
  assert.equal(state.executor, EXECUTOR.toLowerCase());
  assert.deepEqual([state.threshold, state.nonce, state.epoch, state.ecdsaThreshold], [2, 5, 3, 1]);
  assert.deepEqual(state.keys, KEYS.map(k => ({ verifier: k.verifier, id: k.id, publicKey: k.publicKey })));
  const calls = seen.filter(s => s.method === 'eth_call');
  assert.equal(calls.length, 3);
  assert.ok(calls.every(c => c.params[1] === '0x99'));
  assert.ok(calls.filter(c => c.params[0].to !== VAULT).every(c => c.params[0].to === EXECUTOR.toLowerCase()));
  assert.ok(seen.every(s => s.url === 'https://rpc.example'));
  assert.equal(await callVerifier(CHAIN, VERIFIER_A, PUB_A, '0x' + '11'.repeat(32), SLH_SIG, '0x99'), true);
  assert.equal(await callVerifier(CHAIN, VERIFIER_A, PUB_A, '0x' + '22'.repeat(32), SLH_SIG), false);
  // A verifier that reverts is a refusal, not an outage.
  assert.equal(await callVerifier(CHAIN, VERIFIER_A, PUB_A, '0x' + '00'.repeat(32), SLH_SIG), false);
  assert.equal(await readIsEcdsaSigner(CHAIN, EXECUTOR, VAULT, address(1n), '0x99'), true);
  assert.equal(deps.pqExecutors, DEFAULT_PQ_EXECUTORS);
  // An unsupported chain is refused.
  await assert.rejects(readPQState(999, VAULT, EXECUTOR), /Unsupported chain/);
});

test('both writes reach their RPC with a proposal_writer token', async () => {
  const seen = [];
  const fetcher = async (url, options) => {
    seen.push({ url, auth: options.headers.Authorization, body: JSON.parse(options.body) });
    return { ok: true, text: async () => JSON.stringify(url.endsWith('put_pq_proposal') ? PROPOSAL_ID : 3) };
  };
  const deps = dependencies({ postgrestUrl: 'https://db.example', jwtSecret: 's'.repeat(32), rpcUrls: {} }, fetcher);
  assert.equal(await deps.savePQProposal({ fn: 'put_pq_proposal', args: { a: 1 } }), PROPOSAL_ID);
  assert.equal(await deps.savePQSignature({ fn: 'put_pq_signature', args: { b: 2 } }), 3);
  assert.deepEqual(seen.map(s => s.url), ['https://db.example/rpc/put_pq_proposal', 'https://db.example/rpc/put_pq_signature']);
  for (const s of seen) {
    const claims = JSON.parse(Buffer.from(s.auth.split(' ')[1].split('.')[1], 'base64url').toString());
    assert.equal(claims.role, 'proposal_writer');
    assert.ok(claims.exp - claims.iat <= 30);
  }
});

test('getPQProposal reads the row with its wallet chain and address', async () => {
  const row = { ...stored(FIELDS.execute), wallets: { chain_id: CHAIN, address: VAULT } };
  let url;
  const fetcher = async u => { url = u; return { ok: true, text: async () => JSON.stringify([row]).replace(`"${FIELDS.execute.value}"`, FIELDS.execute.value) }; };
  const deps = dependencies({ postgrestUrl: 'https://db.example', jwtSecret: 's'.repeat(32), rpcUrls: {} }, fetcher);
  const p = await deps.getPQProposal(PROPOSAL_ID);
  assert.match(url, /^https:\/\/db\.example\/pq_proposals\?select=.*wallets\(chain_id,address\)&id=eq\.22222222/);
  // A value wider than 2^53 survives the read as a string.
  assert.equal(p.value, FIELDS.execute.value);
  assert.equal(p.chain_id, CHAIN);
  assert.equal(p.address, VAULT);
  assert.equal(p.digest, clientDigest(FIELDS.execute));
});

test('verifyPQSignature and verifyPQProposal are usable directly with an injected clock', async () => {
  const f = FIELDS.execute;
  const late = (DEADLINE + 1) * 1000;
  await assert.rejects(verifyPQProposal(body(f, pqSig()), backend(), late), /deadline/);
  await assert.rejects(verifyPQSignature({ proposal_id: PROPOSAL_ID, signature: pqSig() }, backend(), late), /deadline/);
  const w = await verifyPQSignature({ proposal_id: PROPOSAL_ID, signature: pqSig() }, backend(), NOW);
  assert.equal(w.fn, 'put_pq_signature');
});

test('a lock lists ascending wallet-queue entries (possibly none) and carries a deadline', async () => {
  const sorted = HASHES.slice().sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1));
  for (const hashes of [[], sorted]) {
    const f = { ...FIELDS.lock, hashes };
    const res = await request(body(f, pqSig()), backend({}, { fields: f }));
    assert.equal(res.status, 200, res.body);
  }
  const past = { ...FIELDS.lock, deadline: Math.floor(Date.now() / 1000) - 1 };
  assert.equal((await request(body(past, pqSig()), backend({}, { fields: past }))).status, 409);
});

test('minGas is validated and a cancel without a deadline is refused', async () => {
  for (const g of [-1, 1.5, '1000', 2 ** 24 + 1]) {
    const f = { ...FIELDS.execute, min_gas: g };
    const res = await request(body(f, pqSig()), backend({}, { fields: f }));
    assert.equal(res.status, 400, `min_gas ${g}`);
  }
  // Absent means no floor, and is signed as 0.
  const noFloor = { ...FIELDS.execute };
  delete noFloor.min_gas;
  const ok = await request(body(noFloor, pqSig()), backend({}, { fields: { ...noFloor, min_gas: 0 } }));
  assert.equal(ok.status, 200, ok.body);
  for (const kind of ['cancel', 'cancelWallet']) {
    const f = { ...FIELDS[kind] };
    delete f.deadline;
    assert.equal((await request(body(f, pqSig()), backend({}, { fields: FIELDS[kind] }))).status, 400, kind);
  }
  // A cancel may not carry a gas floor.
  const bad = { ...FIELDS.cancel, min_gas: 1 };
  assert.equal((await request(body(bad, pqSig()), backend({}, { fields: bad }))).status, 400);
});
