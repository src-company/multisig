const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createECDH, createHmac } = require('node:crypto');
const { Readable } = require('node:stream');
const { verifyPQKey, PQ_KEY_TYPES, verifyProposal, verifyMetadata, verifyAction, verifySignature, verifyReconcile, verifyRegistration, verifyConfirm, verifySession, createHandler, dependencies, serviceToken, senderSlot, viem, typedHash, TYPES, META_TYPES, ACTION_TYPES, SESSION_TYPES, iface } = require('../api/proposals.cjs');

const WALLET_ID = '11111111-1111-4111-8111-111111111111';
const VAULT = '0x2222222222222222222222222222222222222222';
const TARGET = '0x3333333333333333333333333333333333333333';
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const TX_HASH = '0x' + '5'.repeat(64);
const STORED = { tx_hash: TX_HASH, chain_id: 1, nonce: 7, target: TARGET,
  value: '900719925474099312345', call_data: '0x1234', status: 'proposed', address: VAULT };
// A stubbed Response answers .text(), not .json(), because text is what the
// service actually reads: a numeric `value` wider than 2^53 only survives the
// trip if it is parsed out of the raw body. A stub that hands back a decoded
// object cannot show that, which is how the rounding bug stayed invisible here
// while every real co-signature on a large proposal was being refused.
const reply = body => ({ ok: true, text: async () => JSON.stringify(body) });
const hex = x => x.toString(16).padStart(64, '0');
function publicKey(key) {
  const curve = createECDH('secp256k1');
  curve.setPrivateKey(Buffer.from(hex(key), 'hex'));
  return curve.getPublicKey();
}
// One return value, ABI-encoded the way the vault would answer the call.
const encodeResult = (name, value) => viem.encodeAbiParameters(viem.getAbiItem({ abi: iface.abi, name }).outputs, [value]);
function address(key) { return '0x' + viem.keccak256('0x' + publicKey(key).subarray(1).toString('hex')).slice(-40); }
// Test-only ECDSA fixture signer. Fixed k=2 is deliberately confined to these
// public test keys; NEVER use this helper for a real wallet or production key.
function sign(hash, key = 1n) {
  const point = publicKey(2n);
  const r = BigInt('0x' + point.subarray(1, 33).toString('hex')) % N;
  let s = ((BigInt(hash) + r * key) * ((N + 1n) / 2n)) % N;
  let parity = point[64] & 1;
  if (s > N / 2n) { s = N - s; parity ^= 1; }
  return '0x' + hex(r) + hex(s) + (27 + parity).toString(16);
}
function proposal(overrides = {}, key = 1n) {
  const p = { p_wallet_id: WALLET_ID, p_chain_id: 1, p_nonce: 7,
    p_target: TARGET, p_value: '900719925474099312345', p_call_data: '0x1234',
    p_threshold: 2, p_proposed_by: address(key), p_description: 'test proposal', ...overrides };
  p.p_tx_hash = typedHash({ name: 'Multisig', version: '1', chainId: p.p_chain_id, verifyingContract: VAULT }, TYPES,
    { target: p.p_target, value: p.p_value, data: p.p_call_data, nonce: p.p_nonce });
  p.p_signature = sign(p.p_tx_hash, key);
  return p;
}
function backend(overrides = {}) {
  return { getWallet: async () => ({ chain_id: 1, address: VAULT }),
    readVault: async () => ({ isOwner: true, threshold: 2, ownerCount: 3, approved: false }),
    saveProposal: async () => WALLET_ID, saveMetadata: async () => {}, saveAction: async () => {},
    readOwner: async () => true,
    saveSignature: async () => 2, saveReconcile: async () => {}, readVaultState: async () => ({ nonce: 9, queuedEta: 0n }),
    saveRegistration: async () => WALLET_ID, saveConfirm: async () => {},
    readReceipt: async () => ({ status: 1, blockNumber: 1234, logs: [
      { address: VAULT, topics: [EXEC_TOPIC, storedHash()] } ] }),
    readVaultRecord: async () => ({ owners: [address(1n), address(2n)], threshold: 2, delay: 0, executor: ZERO_ADDR, nonce: 5 }),
    getProposal: async () => ({ ...STORED }), ...overrides };
}
async function request(body, deps = backend(), headers = {}, url = '/proposals', method = 'POST') {
  const req = Readable.from([Buffer.from(typeof body === 'string' ? body : JSON.stringify(body))]);
  Object.assign(req, { headers: { 'content-type': 'application/json', ...headers }, url, method });
  const res = { headers: {}, setHeader(k, v) { this.headers[k] = v; },
    writeHead(status, headers) { this.status = status; Object.assign(this.headers, headers); },
    end(body = '') { this.body = body; } };
  await createHandler(deps, ['https://app.example'])(req, res);
  return res;
}

test('real owner signature is verified and exact normalized payload reaches storage once', async () => {
  const input = proposal();
  let writes = 0;
  const result = await request(input, backend({ saveProposal: async p => {
    writes++;
    assert.equal(p.p_value, input.p_value);
    assert.equal(p.p_tx_hash, input.p_tx_hash);
    assert.equal(p.p_signature, input.p_signature);
    assert.equal(p.p_proposed_by, address(1n));
    assert.equal(p.p_sig_type, 'ecdsa');
    return WALLET_ID;
  } }), { origin: 'https://app.example' });
  assert.equal(result.status, 200);
  assert.equal(writes, 1);
  assert.equal(JSON.parse(result.body), WALLET_ID);
  assert.equal(result.headers['Access-Control-Allow-Origin'], 'https://app.example');
});

test('unsigned, forged, wrong-owner, and malformed signatures never reach storage', async () => {
  const cases = [undefined, '0x', '0x' + '11'.repeat(65), proposal({}, 2n).p_signature,
    proposal().p_signature.slice(0, -2) + '00', proposal().p_signature + '00'];
  for (const p_signature of cases) {
    const result = await request({ ...proposal(), p_signature }, backend({ saveProposal: async () => assert.fail('unauthorized write') }));
    assert.equal(result.status, 400, String(p_signature));
  }
});

test('signature binds target, value, calldata, nonce, chain, vault, and claimed proposer', async () => {
  const base = proposal();
  for (const change of [{ p_target: VAULT }, { p_value: '42' }, { p_call_data: '0x5678' },
    { p_nonce: 8 }, { p_chain_id: 8453 }, { p_proposed_by: address(2n) }]) {
    // Recompute attacker-controlled hash, but keep the original signature.
    const input = { ...proposal(change), p_signature: base.p_signature };
    const result = await request(input, backend({ saveProposal: async () => assert.fail('altered transaction stored') }));
    assert.equal(result.status, 400, JSON.stringify(change));
  }
  const result = await request(base, backend({ getWallet: async () => ({ chain_id: 1, address: TARGET }),
    saveProposal: async () => assert.fail('wrong vault stored') }));
  assert.equal(result.status, 400);
});

test('current chain ownership is required even when supplied database owners claim otherwise', async () => {
  let reads = 0;
  const result = await request({ ...proposal(), owners: [address(1n)], rpcUrl: 'https://attacker.example', role: 'proposal_writer' }, backend({
    readVault: async (chainId, vault, owner, hash) => {
      reads++;
      assert.equal(chainId, 1); assert.equal(vault, VAULT); assert.equal(owner, address(1n));
      assert.equal(hash, proposal().p_tx_hash);
      return { isOwner: false, threshold: 2, ownerCount: 3 };
    }, saveProposal: async () => assert.fail('nonowner stored'),
  }));
  assert.equal(result.status, 403);
  assert.equal(reads, 1);
});

test('approval slot requires actual on-chain approval and preserves contract-owner workflow', async () => {
  const p = proposal();
  p.p_sig_type = 'approval'; p.p_signature = senderSlot(p.p_proposed_by);
  assert.equal((await request(p)).status, 403);
  const good = backend({ readVault: async () => ({ isOwner: true, approved: true, threshold: 2, ownerCount: 3 }) });
  assert.equal((await request(p, good)).status, 200);
  assert.equal((await request({ ...p, p_signature: senderSlot(address(2n)) }, good)).status, 400);
  assert.equal((await request(p, backend({ readVault: async () => ({ isOwner: false, approved: true }) }))).status, 403);
});

test('unanimous acceleration, large integer values, and hex case variants remain valid', async () => {
  const p = proposal({ p_threshold: 3 });
  p.p_target = '0x' + p.p_target.slice(2).toUpperCase();
  p.p_tx_hash = '0x' + p.p_tx_hash.slice(2).toUpperCase();
  p.p_signature = '0x' + p.p_signature.slice(2).toUpperCase();
  const verified = await verifyProposal(p, backend());
  assert.equal(verified.p_threshold, 3);
  assert.equal(verified.p_value, '900719925474099312345');
  assert.equal(verified.p_signature, p.p_signature.toLowerCase());
});

test('backend outages and invalid backend responses fail closed', async () => {
  for (const fn of ['getWallet', 'readVault', 'saveProposal']) {
    const result = await request(proposal(), backend({ [fn]: async () => { throw new Error('secret backend details'); } }));
    assert.equal(result.status, 503);
    assert.doesNotMatch(result.body, /secret/);
  }
  assert.equal((await request(proposal(), backend({ saveProposal: async () => null }))).status, 503);
});

test('invalid request shapes, numeric coercion, unsupported modes and oversized bodies are rejected', async () => {
  for (const p of [null, [], { ...proposal(), p_value: 42 }, { ...proposal(), p_value: '1e5' },
    { ...proposal(), p_nonce: '7' }, { ...proposal(), p_sig_type: 'erc1271' },
    { ...proposal(), p_threshold: 1 }, { ...proposal(), p_threshold: 4 }]) {
    assert.equal((await request(p)).status, 400);
  }
  assert.equal((await request('{')).status, 400);
  assert.equal((await request(' '.repeat(73 * 1024))).status, 413);
  assert.equal((await request(proposal(), backend(), { 'content-type': 'text/plain' })).status, 400);
  assert.equal((await request(proposal(), backend(), {}, '/rpc/propose_tx')).status, 404);
});

test('backend uses configured RPC and one block, validates chain id, and sends JWT only to SQL', async () => {
  const urls = [];
  const secret = 'test-secret-'.repeat(4);
  const deps = dependencies({ postgrestUrl: 'https://db.example', jwtSecret: secret, rpcUrls: { 1: 'https://rpc.example' } }, async (url, options) => {
    urls.push(url);
    if (url.startsWith('https://db.example/wallets')) return reply([{ chain_id: 1, address: VAULT }]);
    if (url.endsWith('/rpc/propose_tx')) {
      assert.match(options.headers.Authorization, /^Bearer /);
      const payload = JSON.parse(options.body);
      assert.equal(payload.p_signature, proposal().p_signature);
      assert.equal(payload.rpcUrl, undefined);
      return reply(WALLET_ID);
    }
    assert.equal(url, 'https://rpc.example');
    assert.equal(options.headers.Authorization, undefined);
    const rpc = JSON.parse(options.body);
    let result;
    if (rpc.method === 'eth_chainId') result = '0x1';
    else if (rpc.method === 'eth_blockNumber') result = '0x123';
    else {
      assert.equal(rpc.params[1], '0x123');
      const call = viem.decodeFunctionData({ abi: iface.abi, data: rpc.params[0].data });
      result = encodeResult(call.functionName, call.functionName === 'isOwner' ? true : call.functionName === 'threshold' ? 2 : 3);
    }
    return reply({ result });
  });
  assert.equal((await request({ ...proposal(), rpcUrl: 'https://attacker.example' }, deps)).status, 200);
  assert.ok(urls.every(url => !url.includes('attacker')));
  const wrong = dependencies({ postgrestUrl: 'https://db.example', jwtSecret: secret, rpcUrls: { 1: 'https://rpc.example' } },
    async () => reply({ result: '0x2' }));
  await assert.rejects(wrong.readVault(1, VAULT, address(1n), proposal().p_tx_hash, 'ecdsa'), /wrong chain/);
  await assert.rejects(wrong.readVault(8453, VAULT, address(1n), proposal().p_tx_hash, 'ecdsa'), /Unsupported chain/);
});

// A wei amount wider than 2^53, read back through the real HTTP boundary.
//
// This is the shape that broke a live vault: the first signature stuck and no
// second one ever could. PostgREST sends a `numeric` column as a bare JSON
// number, so response.json() rounded an exact 880300646278592485 wei to
// ...592500 — fifteen wei, and a completely different Execute digest. The
// proposer never noticed, because verifyProposal hashes the exact string in the
// request; every co-signer was refused, because verifySignature hashes the
// stored row. Both halves are asserted here: the digits survive the parse, and a
// genuine co-signature over them is accepted.
const WIDE_VALUE = '880300646278592485';
function wideDeps(sent) {
  return dependencies({ postgrestUrl: 'https://db.example', jwtSecret: 'k'.repeat(32), rpcUrls: { 1: 'https://rpc.example' } },
    async (url, options) => {
      // Raw text with the value as a BARE number, exactly as PostgREST sends it.
      if (url.startsWith('https://db.example/transactions')) return { ok: true, text: async () =>
        `[{"tx_hash":"${TX_HASH}","chain_id":1,"nonce":7,"target":"${TARGET}","value":${WIDE_VALUE},` +
        `"call_data":"0x1234","status":"proposed","wallets":{"address":"${VAULT}"}}]` };
      if (url.endsWith('/rpc/signed_add_signature')) { sent.push(JSON.parse(options.body)); return reply(2); }
      const rpc = JSON.parse(options.body);
      if (rpc.method === 'eth_chainId') return reply({ result: '0x1' });
      const call = viem.decodeFunctionData({ abi: iface.abi, data: rpc.params[0].data });
      return reply({ result: encodeResult(call.functionName, true) });
    });
}

test('a value wider than 2^53 survives the read, so a co-signer is not refused', async () => {
  const deps = wideDeps([]);
  // Every digit, and as a string — a JS number cannot hold this one.
  const stored = await deps.getProposal('feedb392-54e6-48a8-b211-fff91dd1d2d8');
  assert.equal(String(stored.value), WIDE_VALUE);
  assert.notEqual(String(stored.value), '880300646278592500');

  const sent = [];
  const live = wideDeps(sent);
  const digest = typedHash(
    { name: 'Multisig', version: '1', chainId: 1, verifyingContract: VAULT }, TYPES,
    { target: TARGET, value: WIDE_VALUE, data: '0x1234', nonce: 7 });
  const res = await request({ tx_id: 'feedb392-54e6-48a8-b211-fff91dd1d2d8',
    signer: address(3n), signature: sign(digest, 3n) }, live, {}, '/signature');
  assert.equal(res.status, 200);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].p_signer, address(3n).toLowerCase());

  // And the rounded value is still refused, so this is a check and not a bypass:
  // a signature over ...592500 is a signature over a different transaction.
  const rounded = typedHash(
    { name: 'Multisig', version: '1', chainId: 1, verifyingContract: VAULT }, TYPES,
    { target: TARGET, value: '880300646278592500', data: '0x1234', nonce: 7 });
  assert.notEqual(rounded, digest);
  const bad = await request({ tx_id: 'feedb392-54e6-48a8-b211-fff91dd1d2d8',
    signer: address(3n), signature: sign(rounded, 3n) }, wideDeps([]), {}, '/signature');
  assert.equal(bad.status, 400);
});

test('service token is signed, short-lived, and carries only restricted role', () => {
  const secret = 'test-secret-'.repeat(4);
  const token = serviceToken(secret);
  const [header, payload, sig] = token.split('.');
  assert.equal(sig, createHmac('sha256', secret).update(header + '.' + payload).digest('base64url'));
  const claims = JSON.parse(Buffer.from(payload, 'base64url'));
  assert.equal(claims.role, 'proposal_writer');
  assert.equal(claims.exp - claims.iat, 30);
});

// ── SIGNED METADATA WRITES ────────────────────────────────────────
// A name and a label are the only columns the chain cannot put back, so the
// writes that set them are verified the same way a proposal is: the signer is
// recovered from the signature and confirmed against the vault, never supplied.
const ZERO_ADDR = '0x0000000000000000000000000000000000000000';
const OWNER = '0x4444444444444444444444444444444444444444';
function metaHash(m) {
  const subject = (m.kind === 'label' ? m.subject : ZERO_ADDR).toLowerCase();
  return typedHash(
    { name: 'Multisig', version: '1', chainId: m.chainId ?? 1, verifyingContract: (m.vault ?? VAULT).toLowerCase() },
    META_TYPES,
    { vault: (m.vault ?? VAULT).toLowerCase(), subject, value: m.value, issuedAt: m.issued_at });
}
// Unlike a proposal, a metadata payload carries no separate hash field to
// cross-check — the digest is derived from the payload itself, so the only
// thing standing between a forged signature and a write is the recovered
// address failing isOwner(). A mock that answers true for every signer would
// not model that, and would pass a payload production rejects.
function metaBackend(overrides = {}) {
  return backend({
    readOwner: async (chainId, vault, who) => who === address(1n).toLowerCase(),
    readVault: async (chainId, vault, signer) => ({
      isOwner: signer === address(1n).toLowerCase(), threshold: 2, ownerCount: 3, approved: false,
    }), ...overrides });
}
function metadata(overrides = {}, key = 1n) {
  const m = { wallet_id: WALLET_ID, kind: 'name', subject: ZERO_ADDR, value: 'TREASURY',
    issued_at: Math.floor(Date.now() / 1000), ...overrides };
  m.signature = sign(metaHash(m), key);
  delete m.chainId; delete m.vault;
  return m;
}

test('a signed name and label reach their own RPC with the recovered subject', async () => {
  const calls = [];
  const deps = backend({ saveMetadata: async write => { calls.push(write); } });
  assert.equal((await request(metadata(), deps, {}, '/metadata')).status, 204);
  assert.equal((await request(metadata({ kind: 'label', subject: OWNER, value: 'COLD KEY' }), deps, {}, '/metadata')).status, 204);
  assert.deepEqual(calls[0], { fn: 'set_wallet_name', args: { p_wallet_id: WALLET_ID, p_name: 'TREASURY' } });
  assert.deepEqual(calls[1], { fn: 'set_owner_label',
    args: { p_wallet_id: WALLET_ID, p_address: OWNER.toLowerCase(), p_label: 'COLD KEY' } });
});

test('forged, wrong-key and malformed metadata signatures never reach storage', async () => {
  const cases = [undefined, '0x', '0x' + '11'.repeat(65), metadata({}, 2n).signature,
    metadata().signature.slice(0, -2) + '00', metadata().signature + '00'];
  for (const signature of cases) {
    const result = await request({ ...metadata(), signature },
      metaBackend({ saveMetadata: async () => assert.fail('unauthorized metadata write') }), {}, '/metadata');
    assert.ok(result.status === 400 || result.status === 403, `${signature} -> ${result.status}`);
  }
});

test('a metadata signature binds value, subject, vault and chain', async () => {
  const base = metadata({ kind: 'label', subject: OWNER, value: 'COLD KEY' });
  // Each change re-signs nothing: the original signature is kept, so a payload
  // altered in flight recovers to a different address than the one on chain.
  for (const change of [{ value: 'PWNED' }, { subject: TARGET }, { kind: 'name' }]) {
    const result = await request({ ...base, ...change },
      metaBackend({ saveMetadata: async () => assert.fail('altered metadata stored') }), {}, '/metadata');
    assert.ok(result.status === 400 || result.status === 403, `${JSON.stringify(change)} -> ${result.status}`);
  }
  // A different vault or chain moves the domain, so the same bytes stop matching.
  for (const wallet of [{ chain_id: 1, address: TARGET }, { chain_id: 8453, address: VAULT }]) {
    const result = await request(base, metaBackend({ getWallet: async () => wallet,
      saveMetadata: async () => assert.fail('wrong domain stored') }), {}, '/metadata');
    assert.ok(result.status === 400 || result.status === 403, `${JSON.stringify(wallet)} -> ${result.status}`);
  }
});

test('a metadata signature expires, in both directions', async () => {
  const now = Math.floor(Date.now() / 1000);
  // Well clear of the 300-second edge: signing and the request take real time, and on a
  // slow build machine now + 301 drifted back inside the window and failed the deploy.
  for (const issued_at of [now - 400, now + 400]) {
    const result = await request(metadata({ issued_at }),
      backend({ saveMetadata: async () => assert.fail('stale metadata stored') }), {}, '/metadata');
    assert.equal(result.status, 400, String(issued_at));
  }
  assert.equal((await request(metadata({ issued_at: now - 299 }), backend(), {}, '/metadata')).status, 204);
});

test('current chain ownership gates a metadata write, whatever the database says', async () => {
  const result = await request(metadata(), backend({ readOwner: async () => false,
    readVault: async () => ({ isOwner: false, threshold: 2, ownerCount: 3 }),
    saveMetadata: async () => assert.fail('non-owner wrote metadata') }), {}, '/metadata');
  assert.equal(result.status, 403);
});

test('an Execute signature cannot be replayed as a metadata write', async () => {
  const p = proposal();
  const result = await request({ wallet_id: WALLET_ID, kind: 'name', subject: ZERO_ADDR,
    value: 'TREASURY', issued_at: Math.floor(Date.now() / 1000), signature: p.p_signature },
    metaBackend({ saveMetadata: async () => assert.fail('proposal signature reused as metadata') }), {}, '/metadata');
  assert.ok(result.status === 400 || result.status === 403, String(result.status));
});

test('metadata length ceilings match the columns, and the RPC is never caller-chosen', async () => {
  assert.equal((await request(metadata({ value: 'x'.repeat(129) }), backend(), {}, '/metadata')).status, 400);
  assert.equal((await request(metadata({ kind: 'label', subject: OWNER, value: 'x'.repeat(65) }), backend(), {}, '/metadata')).status, 400);
  assert.equal((await request(metadata({ kind: 'drop_table' }), backend(), {}, '/metadata')).status, 400);
  // A caller-supplied fn is ignored: verifyMetadata returns the name itself.
  const write = await verifyMetadata({ ...metadata(), fn: 'propose_tx' }, backend());
  assert.equal(write.fn, 'set_wallet_name');
});

// ── SIGNED UNSIGN ─────────────────────────────────────────────────
// Withdrawing a signature was reachable by anyone willing to name an owner,
// which is enough to hold a vault below quorum indefinitely. The signer is now
// recovered, and the row removed is that signer's own.
function actionHash(a) {
  return typedHash(
    { name: 'Multisig', version: '1', chainId: a.chainId ?? 1, verifyingContract: (a.vault ?? VAULT).toLowerCase() },
    ACTION_TYPES,
    { vault: (a.vault ?? VAULT).toLowerCase(), action: a.action, txHash: (a.txHash ?? TX_HASH).toLowerCase(), issuedAt: a.issued_at });
}
function action(overrides = {}, key = 1n) {
  const a = { tx_id: WALLET_ID, action: 'unsign', issued_at: Math.floor(Date.now() / 1000), ...overrides };
  a.signature = sign(actionHash({ ...a, txHash: overrides.txHash, vault: overrides.vault, chainId: overrides.chainId }), key);
  delete a.chainId; delete a.vault; delete a.txHash;
  return a;
}
function actionBackend(overrides = {}) {
  return backend({
    readOwner: async (chainId, vault, who) => who === address(1n).toLowerCase(),
    readVault: async (chainId, vault, signer) => ({
      isOwner: signer === address(1n).toLowerCase(), threshold: 2, ownerCount: 3, approved: false,
    }), ...overrides });
}

test('a signed unsign removes only the recovered signer own signature', async () => {
  const calls = [];
  const res = await request(action(), actionBackend({ saveAction: async w => { calls.push(w); } }), {}, '/action');
  assert.equal(res.status, 204);
  assert.deepEqual(calls[0], { fn: 'signed_remove_signature', args: { p_tx_id: WALLET_ID, p_signer: address(1n).toLowerCase() } });
});

test('an unsign cannot be aimed at another owner signature', async () => {
  // There is no field to aim with: p_signer is the recovered address, so a
  // valid signature from key 2 can only ever delete key 2's own row.
  const other = action({}, 2n);
  const res = await request(other, actionBackend({ saveAction: async () => assert.fail('non-owner unsigned') }), {}, '/action');
  assert.equal(res.status, 403);
});

test('forged, malformed and expired unsign requests never reach storage', async () => {
  const now = Math.floor(Date.now() / 1000);
  const cases = [
    { ...action(), signature: '0x' + '11'.repeat(65) },
    { ...action(), signature: undefined },
    { ...action(), action: 'cancel' },
    { ...action(), issued_at: now - 301 },
    { ...action(), issued_at: now + 301 },
    { ...action(), tx_id: 'not-a-uuid' },
  ];
  for (const c of cases) {
    const res = await request(c, actionBackend({ saveAction: async () => assert.fail('bad action stored') }), {}, '/action');
    assert.ok(res.status === 400 || res.status === 403, `${JSON.stringify(c.action || c.issued_at)} -> ${res.status}`);
  }
});

test('an unsign signature is bound to the stored proposal, not the request', async () => {
  // The vault and digest come from getProposal. A proposal stored against a
  // different vault or digest moves the domain, so the same bytes stop matching.
  for (const p of [{ tx_hash: TX_HASH, chain_id: 1, address: TARGET },
                   { tx_hash: '0x' + '6'.repeat(64), chain_id: 1, address: VAULT },
                   { tx_hash: TX_HASH, chain_id: 8453, address: VAULT }]) {
    const res = await request(action(), actionBackend({ getProposal: async () => p,
      saveAction: async () => assert.fail('rebound action stored') }), {}, '/action');
    assert.ok(res.status === 400 || res.status === 403, `${JSON.stringify(p)} -> ${res.status}`);
  }
  const missing = await request(action(), actionBackend({ getProposal: async () => null,
    saveAction: async () => assert.fail('unknown proposal stored') }), {}, '/action');
  assert.equal(missing.status, 400);
});

test('a metadata signature cannot be replayed as an unsign', async () => {
  const m = metadata();
  const res = await request({ tx_id: WALLET_ID, action: 'unsign',
    issued_at: Math.floor(Date.now() / 1000), signature: m.signature },
    actionBackend({ saveAction: async () => assert.fail('metadata signature reused') }), {}, '/action');
  assert.ok(res.status === 400 || res.status === 403, String(res.status));
});

// ── SIGNED ADD-SIGNATURE ──────────────────────────────────────────
// The digest is rebuilt from the stored proposal, so a signature is only
// accepted for the exact terms the row records.
function storedHash(p = STORED) {
  return typedHash(
    { name: 'Multisig', version: '1', chainId: p.chain_id, verifyingContract: p.address.toLowerCase() },
    TYPES,
    { target: p.target.toLowerCase(), value: String(p.value), data: p.call_data.toLowerCase(), nonce: p.nonce });
}
function sigInput(overrides = {}, key = 1n) {
  return { tx_id: WALLET_ID, signer: address(key), signature: sign(storedHash(), key), sig_type: 'ecdsa', ...overrides };
}
function sigBackend(overrides = {}) {
  const owns = a => a === address(1n).toLowerCase() || a === address(2n).toLowerCase();
  return backend({
    readOwner: async (chainId, vault, who) => owns(who),
    readVault: async (chainId, vault, signer) => ({
      isOwner: owns(signer), threshold: 2, ownerCount: 3, approved: false,
    }), ...overrides });
}

test('a signature verified against the stored proposal is written once', async () => {
  const calls = [];
  const res = await request(sigInput(), sigBackend({ saveSignature: async w => { calls.push(w); return 2; } }), {}, '/signature');
  assert.equal(res.status, 200);
  assert.equal(JSON.parse(res.body), 2);
  assert.deepEqual(calls[0], { fn: 'signed_add_signature', args: {
    p_tx_id: WALLET_ID, p_signer: address(1n).toLowerCase(),
    p_signature: sigInput().signature.toLowerCase(), p_sig_type: 'ecdsa' } });
});

test('a signature filed under another owner name is refused', async () => {
  // Key 2's bytes, claimed as key 1. This is exactly what add_signature allowed.
  const forged = { ...sigInput({}, 2n), signer: address(1n) };
  const res = await request(forged, sigBackend({ saveSignature: async () => assert.fail('forged signer stored') }), {}, '/signature');
  assert.equal(res.status, 400);
});

test('a signature over different terms than the stored proposal is refused', async () => {
  const base = sigInput();
  for (const p of [{ ...STORED, target: VAULT }, { ...STORED, value: '42' },
                   { ...STORED, call_data: '0x5678' }, { ...STORED, nonce: 8 },
                   { ...STORED, chain_id: 8453 }, { ...STORED, address: TARGET }]) {
    const res = await request(base, sigBackend({ getProposal: async () => p,
      saveSignature: async () => assert.fail('mismatched terms stored') }), {}, '/signature');
    assert.ok(res.status === 400 || res.status === 403, `${JSON.stringify(p)} -> ${res.status}`);
  }
});

test('a non-owner signature and a settled proposal are both refused', async () => {
  const stranger = await request(sigInput({}, 3n), sigBackend({
    saveSignature: async () => assert.fail('non-owner stored') }), {}, '/signature');
  assert.equal(stranger.status, 403);
  for (const status of ['executed', 'cancelled', 'stale']) {
    const res = await request(sigInput(), sigBackend({ getProposal: async () => ({ ...STORED, status }),
      saveSignature: async () => assert.fail('settled proposal signed') }), {}, '/signature');
    assert.equal(res.status, 400, status);
  }
});

test('an approval slot still needs the vault to say it was approved', async () => {
  const slot = senderSlot(address(1n).toLowerCase());
  const input = { tx_id: WALLET_ID, signer: address(1n), signature: slot, sig_type: 'approval' };
  const denied = await request(input, sigBackend({
    readOwner: async () => assert.fail('approval slot took the cheap ownership path'),
    readVault: async () => ({ isOwner: true, threshold: 2, ownerCount: 3, approved: false }),
    saveSignature: async () => assert.fail('unapproved slot stored') }), {}, '/signature');
  assert.equal(denied.status, 403);
  const ok = await request(input, sigBackend({
    readVault: async () => ({ isOwner: true, threshold: 2, ownerCount: 3, approved: true }) }), {}, '/signature');
  assert.equal(ok.status, 200);
});

// ── CHAIN-VERIFIED RECONCILIATION ─────────────────────────────────
// No signature, and still not forgeable: the vault's nonce decides.
test('a proposal the vault has passed can be retired, in either terminal state', async () => {
  for (const state of ['cancelled', 'stale']) {
    const calls = [];
    // STORED.nonce is 7; the vault is at 9, so this proposal can never execute.
    const res = await request({ tx_id: WALLET_ID, state },
      backend({ saveReconcile: async w => { calls.push(w); } }), {}, '/reconcile');
    assert.equal(res.status, 204, state);
    assert.deepEqual(calls[0], { fn: 'reconcile_tx', args: { p_tx_id: WALLET_ID, p_state: state } });
  }
});

test('a proposal still executable at the vault current nonce is refused', async () => {
  for (const nonce of [7, 6, 0]) {
    const res = await request({ tx_id: WALLET_ID, state: 'cancelled' },
      backend({ readVaultState: async () => ({ nonce, queuedEta: 0n }),
        saveReconcile: async () => assert.fail('live proposal retired') }), {}, '/reconcile');
    assert.equal(res.status, 409, `chain nonce ${nonce}`);
  }
});

// The defect this pair exists for: execute() advances the nonce whether it runs
// the call or queues it, so EVERY queued proposal reads as behind the vault's
// nonce while remaining executable by executeQueued at its original nonce.
// Retiring on the nonce alone retired exactly the live proposals this endpoint
// is meant to protect, and without a signature.
test('a queued proposal is never retired, however far behind its nonce is', async () => {
  for (const nonce of [9, 100, 2 ** 31]) {
    const res = await request({ tx_id: WALLET_ID, state: 'stale' },
      backend({ readVaultState: async () => ({ nonce, queuedEta: 1788900000n }),
        saveReconcile: async () => assert.fail('queued proposal retired') }), {}, '/reconcile');
    assert.equal(res.status, 409, `chain nonce ${nonce}`);
  }
});

test('a matured queue entry that the vault has cleared can be retired', async () => {
  // queued[hash] == 0 and the nonce is behind: it ran, or it was cancelled on
  // chain. Either way nothing will honour it again.
  const calls = [];
  const res = await request({ tx_id: WALLET_ID, state: 'stale' },
    backend({ readVaultState: async () => ({ nonce: 9, queuedEta: 0n }),
      saveReconcile: async w => { calls.push(w); } }), {}, '/reconcile');
  assert.equal(res.status, 204);
  assert.equal(calls.length, 1);
});

test('reconciliation rejects bad shapes, unknown states and settled proposals', async () => {
  const bad = [
    { tx_id: 'nope', state: 'stale' },
    { tx_id: WALLET_ID, state: 'executed' },
    { tx_id: WALLET_ID, state: 'PWNED' },
    { tx_id: WALLET_ID },
    null,
  ];
  for (const b of bad) {
    const res = await request(b, backend({ saveReconcile: async () => assert.fail('bad reconcile stored') }), {}, '/reconcile');
    assert.equal(res.status, 400, JSON.stringify(b));
  }
  for (const status of ['executed', 'cancelled', 'stale']) {
    const res = await request({ tx_id: WALLET_ID, state: 'stale' },
      backend({ getProposal: async () => ({ ...STORED, status }),
        saveReconcile: async () => assert.fail('settled proposal re-retired') }), {}, '/reconcile');
    assert.equal(res.status, 400, status);
  }
});

test('reconciliation fails closed when the chain cannot be read', async () => {
  const res = await request({ tx_id: WALLET_ID, state: 'stale' },
    backend({ readVaultState: async () => { throw new Error('secret rpc detail'); },
      saveReconcile: async () => assert.fail('retired without a chain read') }), {}, '/reconcile');
  assert.equal(res.status, 503);
  assert.doesNotMatch(res.body, /secret/);
});

// ── CHAIN-DERIVED REGISTRATION ────────────────────────────────────
// The caller supplies an address. Everything that describes the vault is read
// from the vault, so a fabricated address cannot be recorded at all — which is
// what takes the storage-exhaustion primitive away.
test('a vault record is built from the chain, not from the request', async () => {
  const calls = [];
  const res = await request({
    chain_id: 1, address: VAULT,
    // All of this is either ignored or bounded. None of it describes the vault.
    owners: [TARGET], threshold: 1, delay: 999, executor: TARGET, nonce: 4242,
    deployer: TARGET, name: 'TREASURY', labels: ['A', 'B'],
  }, backend({ saveRegistration: async w => { calls.push(w); return WALLET_ID; } }), {}, '/register');
  assert.equal(res.status, 200);
  assert.equal(JSON.parse(res.body), WALLET_ID);
  const a = calls[0].args;
  assert.equal(calls[0].fn, 'register_wallet');
  assert.deepEqual(a.p_owners, [address(1n).toLowerCase(), address(2n).toLowerCase()]);
  assert.equal(a.p_threshold, 2);
  assert.equal(a.p_delay, 0);
  assert.equal(a.p_nonce, 5);
  assert.equal(a.p_executor, ZERO_ADDR);
  // The deployer is a real chain owner, never the caller's claim.
  assert.equal(a.p_deployer, address(1n).toLowerCase());
  assert.notEqual(a.p_deployer, TARGET.toLowerCase());
  // Name and labels do pass through: the chain has no opinion about them, and
  // register_wallet only honours them while the vault is first recorded.
  assert.equal(a.p_name, 'TREASURY');
  assert.deepEqual(a.p_labels, ['A', 'B']);
});

test('an address with no multisig on it cannot be registered', async () => {
  for (const record of [{ owners: null }, { owners: [], threshold: 2 },
                        { owners: [address(1n)], threshold: 0 },
                        { owners: [address(1n)], threshold: null }]) {
    const res = await request({ chain_id: 1, address: VAULT },
      backend({ readVaultRecord: async () => record,
        saveRegistration: async () => assert.fail('phantom vault recorded') }), {}, '/register');
    assert.equal(res.status, 400, JSON.stringify(record));
  }
});

test('registration rejects bad shapes and oversized metadata', async () => {
  const bad = [
    { chain_id: 1, address: 'nope' },
    { chain_id: 0, address: VAULT },
    { chain_id: '1', address: VAULT },
    { chain_id: 1, address: VAULT, name: 'x'.repeat(129) },
    { chain_id: 1, address: VAULT, labels: ['x'.repeat(65)] },
    { chain_id: 1, address: VAULT, salt: '-1' },
    null,
  ];
  for (const b of bad) {
    const res = await request(b, backend({ saveRegistration: async () => assert.fail('bad registration stored') }), {}, '/register');
    assert.equal(res.status, 400, JSON.stringify(b));
  }
});

test('registration fails closed when the chain cannot be read', async () => {
  const res = await request({ chain_id: 1, address: VAULT },
    backend({ readVaultRecord: async () => { throw new Error('secret rpc detail'); },
      saveRegistration: async () => assert.fail('recorded without a chain read') }), {}, '/register');
  assert.equal(res.status, 503);
  assert.doesNotMatch(res.body, /secret/);
});

test('dependency methods survive being destructured out of the object', async () => {
  // The verifiers take `{ getWallet, readVault }` and call them by name, which
  // detaches them from the object. Anything reaching shared state through `this`
  // works in a method call and throws the moment it is passed that way — and the
  // only place that shows up is production. Call them exactly as the verifiers do.
  let chainIdCalls = 0;
  const deps = dependencies({ postgrestUrl: 'https://db.example', jwtSecret: 'k'.repeat(32), rpcUrls: { 1: 'https://rpc.example' } },
    async (url, options) => {
      const rpc = JSON.parse(options.body);
      if (rpc.method === 'eth_chainId') { chainIdCalls++; return reply({ result: '0x1' }); }
      if (rpc.method === 'eth_blockNumber') return reply({ result: '0x123' });
      const call = viem.decodeFunctionData({ abi: iface.abi, data: rpc.params[0].data });
      return reply({ result: encodeResult(call.functionName,
        call.functionName === 'isOwner' ? true : call.functionName === 'threshold' ? 2 : 3) });
    });
  const { readOwner, readVault } = deps;
  assert.equal(await readOwner(1, VAULT, address(1n)), true);
  assert.equal((await readVault(1, VAULT, address(1n), TX_HASH, 'ecdsa')).isOwner, true);
  // And the chain is confirmed once, not once per call.
  await readOwner(1, VAULT, address(2n));
  await readOwner(1, VAULT, address(1n));
  assert.equal(chainIdCalls, 1);
});

// ── CHAIN-CONFIRMED STATUS ────────────────────────────────────────
const EXEC_TOPIC = viem.keccak256(viem.stringToHex('ExecutionSuccess(bytes32,uint256)'));
const EXEC_TX = '0x' + '7'.repeat(64);

test('an execution is confirmed by the vault own log, and the block is read back', async () => {
  const calls = [];
  const res = await request({ tx_id: WALLET_ID, state: 'executed', tx: EXEC_TX, block: 1 },
    backend({ saveConfirm: async w => { calls.push(w); } }), {}, '/confirm');
  assert.equal(res.status, 204);
  assert.equal(calls[0].fn, 'confirm_executed');
  assert.equal(calls[0].args.p_execution_tx, EXEC_TX);
  // 1234 from the receipt, not the 1 the caller offered.
  assert.equal(calls[0].args.p_block, 1234);
});

test('a receipt that did not execute this proposal is refused', async () => {
  const other = '0x' + '9'.repeat(64);
  const cases = [
    { status: 1, blockNumber: 5, logs: [] },                                          // no log
    { status: 0, blockNumber: 5, logs: [{ address: VAULT, topics: [EXEC_TOPIC, storedHash()] }] }, // reverted
    { status: 1, blockNumber: 5, logs: [{ address: TARGET, topics: [EXEC_TOPIC, storedHash()] }] },// wrong emitter
    { status: 1, blockNumber: 5, logs: [{ address: VAULT, topics: [EXEC_TOPIC, other] }] },        // wrong digest
    { status: 1, blockNumber: 5, logs: [{ address: VAULT, topics: [other, storedHash()] }] },      // wrong event
    null,                                                                                          // not mined
  ];
  for (const receipt of cases) {
    const res = await request({ tx_id: WALLET_ID, state: 'executed', tx: EXEC_TX },
      backend({ readReceipt: async () => receipt,
        saveConfirm: async () => assert.fail('unproven execution recorded') }), {}, '/confirm');
    assert.equal(res.status, 409, JSON.stringify(receipt));
  }
  // And an execution claim with no transaction to check is not a claim at all.
  const bare = await request({ tx_id: WALLET_ID, state: 'executed' },
    backend({ saveConfirm: async () => assert.fail('execution recorded with no receipt') }), {}, '/confirm');
  assert.equal(bare.status, 400);
});

test('a queue confirmation takes the eta from the vault, not the request', async () => {
  const calls = [];
  const res = await request({ tx_id: WALLET_ID, state: 'queued', eta: 1, block: 2, tx: EXEC_TX },
    backend({ readVaultState: async () => ({ nonce: 9, queuedEta: 1788958355n }),
      saveConfirm: async w => { calls.push(w); } }), {}, '/confirm');
  assert.equal(res.status, 204);
  assert.equal(calls[0].fn, 'confirm_queued');
  assert.equal(calls[0].args.p_eta, 1788958355);
});

test('a proposal the vault has not queued cannot be marked queued', async () => {
  const res = await request({ tx_id: WALLET_ID, state: 'queued' },
    backend({ readVaultState: async () => ({ nonce: 9, queuedEta: 0n }),
      saveConfirm: async () => assert.fail('unqueued proposal marked queued') }), {}, '/confirm');
  assert.equal(res.status, 409);
});

test('confirmation rejects bad shapes and settled proposals', async () => {
  for (const b of [{ tx_id: 'nope', state: 'executed', tx: EXEC_TX }, { tx_id: WALLET_ID, state: 'stale' },
                   { tx_id: WALLET_ID }, null]) {
    const res = await request(b, backend({ saveConfirm: async () => assert.fail('bad confirm stored') }), {}, '/confirm');
    assert.equal(res.status, 400, JSON.stringify(b));
  }
  for (const status of ['executed', 'cancelled', 'stale']) {
    const res = await request({ tx_id: WALLET_ID, state: 'executed', tx: EXEC_TX },
      backend({ getProposal: async () => ({ ...STORED, status }),
        saveConfirm: async () => assert.fail('settled proposal re-confirmed') }), {}, '/confirm');
    assert.equal(res.status, 400, status);
  }
});

// ── READ SESSIONS ─────────────────────────────────────────────────
// A session proves an address in order to read signature bytes. It grants no
// write of any kind, and what it may read is decided by the database's owner
// rows, not by this endpoint.
function sessionHash(a) {
  return typedHash(
    { name: 'Multisig', version: '1', chainId: a.chain_id ?? 1 },
    SESSION_TYPES, { address: a.address.toLowerCase(), issuedAt: a.issued_at });
}
// Real dependencies: minting a session touches neither the chain nor the
// database, so this exercises the actual token rather than a stand-in for it.
function sessionBackend() {
  return dependencies(
    { postgrestUrl: 'https://db.example', jwtSecret: 'session-secret-'.repeat(3), rpcUrls: { 1: 'https://rpc.example' } },
    async () => { throw new Error('a session must not reach the network'); });
}
function sessionInput(overrides = {}, key = 1n) {
  const a = { address: address(key), chain_id: 1, issued_at: Math.floor(Date.now() / 1000), ...overrides };
  a.signature = sign(sessionHash(a), key);
  return a;
}

test('a session is issued to the address that signed, and carries only a reader role', async () => {
  const res = await request(sessionInput(), sessionBackend(), {}, '/session');
  assert.equal(res.status, 200);
  const body = JSON.parse(res.body);
  assert.equal(body.address, address(1n).toLowerCase());
  const claims = JSON.parse(Buffer.from(body.token.split('.')[1], 'base64url').toString());
  assert.equal(claims.role, 'reader');
  assert.equal(claims.address, address(1n).toLowerCase());
  assert.ok(claims.exp > claims.iat, 'expires after it is issued');
  assert.ok(claims.exp - claims.iat <= 3600, 'and not far after');
  // Nothing that could be mistaken for a writer.
  for (const r of ['proposal_writer', 'metadata_writer', 'action_writer', 'registry_writer']) {
    assert.notEqual(claims.role, r);
  }
});

test('a session cannot be minted for an address that did not sign', async () => {
  // Key 2's signature, claiming key 1's address.
  const forged = { ...sessionInput({}, 2n), address: address(1n) };
  assert.equal((await request(forged, sessionBackend(), {}, '/session')).status, 400);
  const cases = [
    { ...sessionInput(), signature: '0x' + '11'.repeat(65) },
    { ...sessionInput(), signature: undefined },
    { ...sessionInput(), address: 'nope' },
    { ...sessionInput(), chain_id: 0 },
    null,
  ];
  for (const c of cases) {
    assert.equal((await request(c, sessionBackend(), {}, '/session')).status, 400, JSON.stringify(c && c.address));
  }
});

test('a session signature expires in both directions', async () => {
  const now = Math.floor(Date.now() / 1000);
  for (const issued_at of [now - 301, now + 301]) {
    assert.equal((await request(sessionInput({ issued_at }), sessionBackend(), {}, '/session')).status, 400, String(issued_at));
  }
  assert.equal((await request(sessionInput({ issued_at: now - 200 }), sessionBackend(), {}, '/session')).status, 200);
});

test('a session signature is not usable as any vault operation', async () => {
  // Same key, same moment — but Session is its own primary type, so the digest
  // differs and none of the operation endpoints will take it.
  const sess = sessionInput();
  const shapes = [
    ['/metadata', { wallet_id: WALLET_ID, kind: 'name', subject: ZERO_ADDR, value: 'X', issued_at: sess.issued_at, signature: sess.signature }],
    ['/action',   { tx_id: WALLET_ID, action: 'unsign', issued_at: sess.issued_at, signature: sess.signature }],
  ];
  for (const [url, body] of shapes) {
    const res = await request(body, metaBackend({
      saveMetadata: async () => assert.fail('session signature used as a write'),
      saveAction: async () => assert.fail('session signature used as a write') }), {}, url);
    assert.ok(res.status === 400 || res.status === 403, `${url} -> ${res.status}`);
  }
});

test('a Bitcoin handle is stored only when its address signed it', async () => {
  const { verifyHandle } = require('../api/proposals.cjs');
  const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
  const c = vm.createContext({ TextEncoder, TextDecoder, Uint8Array, crypto: globalThis.crypto });
  c.globalThis = c;
  for (const f of ['btc.min.js', 'bitcoin.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '../dapp', f), 'utf8'), c);
  const BV = c.BitcoinVault, { secp256k1: s, keccak_256: k, sha256, hex } = c.btc;
  const priv = sha256(new TextEncoder().encode('evm')), pub = s.Point.fromBytes(s.getPublicKey(priv)).toBytes(false);
  const evm = '0x' + hex.encode(k(pub.subarray(1)).subarray(12));
  const sign = t => { const r = s.sign(BV.evmMessageHash(t), priv, { prehash: false, format: 'recovered' }); return '0x' + hex.encode(r.subarray(1)) + (r[0] + 27).toString(16); };
  const { owner } = BV.keyFromSignature('0x' + '1'.repeat(128) + '1b', 'signet');
  const handle = BV.encodeOwner({ network: 'signet', ...owner, evm, proof: sign(BV.bindingMessage('signet', owner)) });
  const write = verifyHandle({ handle, network: 'signet' });
  assert.equal(write.args.p_address, evm);
  assert.equal(write.fn, 'put_btc_handle');
  assert.throws(() => verifyHandle({ handle, network: 'mainnet' }), /another network/);
  assert.throws(() => verifyHandle({ handle: BV.encodeOwner({ network: 'signet', ...owner, evm }), network: 'signet' }), /must be signed/);
  assert.throws(() => verifyHandle({ handle, network: 'testnet' }), /Invalid network/);
  const stranger = '0x' + 'ab'.repeat(20);
  assert.throws(() => verifyHandle({ handle: BV.encodeOwner({ network: 'signet', ...owner, evm: stranger, proof: sign(BV.bindingMessage('signet', owner)) }), network: 'signet' }), /not signed by/);
});

test('a Bitcoin proposal needs an owner signature, and copies merge', async () => {
  const { admitBitcoinProposal } = require('../api/proposals.cjs');
  const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
  const c = vm.createContext({ TextEncoder, TextDecoder, Uint8Array, crypto: globalThis.crypto });
  c.globalThis = c;
  for (const f of ['btc.min.js', 'bitcoin.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '../dapp', f), 'utf8'), c);
  const BV = c.BitcoinVault;
  const seat = n => BV.keyFromSignature('0x' + String(n).repeat(128) + '1b', 'signet');
  const [a, b, x] = [1, 2, 3].map(seat);
  const policy = BV.policyOf({ network: 'signet', paths: [{ threshold: 2, keys: [a.owner, b.owner] }] });
  const psbt = BV.propose({ policy, utxos: [{ txid: '11'.repeat(32), vout: 0, value: 100000, height: 100, branch: 0, index: 0 }], tip: 200, sweep: 'tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c', feeRate: 2 });
  const descriptor = BV.descriptor(policy), input = p => ({ psbt: p, descriptor, network: 'signet' });
  const none = { readBtcProposal: async () => null };
  await assert.rejects(admitBitcoinProposal(input(psbt), none), /owner signature/);
  await assert.rejects(admitBitcoinProposal(input('junk'), none));
  const signedA = BV.sign(psbt, a.signer, policy), first = await admitBitcoinProposal(input(signedA), none);
  assert.equal(first.fn, 'put_btc_proposal');
  assert.equal(first.args.p_id, BV.proposalId(psbt));
  assert.equal(first.args.p_vault, BV.vaultId(policy));
  const second = await admitBitcoinProposal(input(BV.sign(psbt, b.signer, policy)), { readBtcProposal: async () => first.args.p_psbt });
  assert.equal(BV.inspect(second.args.p_psbt, policy).ready, true);
  assert.throws(() => BV.sign(psbt, x.signer, policy), /not an owner/);
});

test('a Bitcoin proposal that cannot merge is refused, not stored over the queue', async () => {
  const { admitBitcoinProposal } = require('../api/proposals.cjs');
  const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
  const c = vm.createContext({ TextEncoder, TextDecoder, Uint8Array, crypto: globalThis.crypto });
  c.globalThis = c;
  for (const f of ['btc.min.js', 'bitcoin.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '../dapp', f), 'utf8'), c);
  const BV = c.BitcoinVault, { Transaction, base64 } = c.btc;
  const seat = n => BV.keyFromSignature('0x' + String(n).repeat(128) + '1b', 'signet');
  const [a, b] = [1, 2].map(seat);
  const policy = BV.policyOf({ network: 'signet', paths: [{ threshold: 2, keys: [a.owner, b.owner] }] });
  const psbt = BV.propose({ policy, utxos: [{ txid: '11'.repeat(32), vout: 0, value: 100000, height: 100, branch: 0, index: 0 }], tip: 200, sweep: 'tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c', feeRate: 2 });
  const src = Transaction.fromPSBT(base64.decode(psbt), { allowUnknownInputs: true }), lie = new Transaction({ version: 2, allowUnknownInputs: true });
  const inp = src.getInput(0);
  lie.addInput({ ...inp, witnessUtxo: { script: inp.witnessUtxo.script, amount: inp.witnessUtxo.amount + 50000n } });
  lie.addOutput(src.getOutput(0));
  const bad = BV.sign(base64.encode(lie.toPSBT()), b.signer, policy);
  await assert.rejects(admitBitcoinProposal({ psbt: bad, descriptor: BV.descriptor(policy), network: 'signet' }, { readBtcProposal: async () => BV.sign(psbt, a.signer, policy) }), e => e.status === 409);
});

test('a vault is confirmed only for the owner who signed, and others are invited', async () => {
  const { saveBitcoinVault, btcOwner } = require('../api/proposals.cjs');
  const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
  const c = vm.createContext({ TextEncoder, TextDecoder, Uint8Array, crypto: globalThis.crypto });
  c.globalThis = c;
  for (const f of ['btc.min.js', 'bitcoin.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '../dapp', f), 'utf8'), c);
  const BV = c.BitcoinVault, { secp256k1: s, keccak_256: k, sha256, hex } = c.btc;
  const person = n => {
    const priv = sha256(new TextEncoder().encode('p' + n)), pub = s.Point.fromBytes(s.getPublicKey(priv)).toBytes(false), evm = '0x' + hex.encode(k(pub.subarray(1)).subarray(12));
    const sign = t => { const r = s.sign(BV.evmMessageHash(t), priv, { prehash: false, format: 'recovered' }); return '0x' + hex.encode(r.subarray(1)) + (r[0] + 27).toString(16); };
    const key = BV.keyFromSignature('0x' + String(n).repeat(128) + '1b', 'signet');
    return { evm, ...key, handle: BV.encodeOwner({ network: 'signet', ...key.owner, evm, proof: sign(BV.bindingMessage('signet', key.owner)) }) };
  };
  const [a, b, x] = [1, 2, 3].map(person);
  const policy = BV.policyOf({ network: 'signet', paths: [{ threshold: 2, keys: [a.owner, b.owner] }] });
  const descriptor = BV.descriptor(policy), action = `save:${BV.vaultId(policy)}`;
  const writes = await saveBitcoinVault({ network: 'signet', descriptor, handle: a.handle, handles: [a.handle, b.handle, x.handle], ...BV.signOwnerAuth(a.signer, 'signet', action) });
  assert.deepEqual(writes.map(w => [w.args.p_address, w.args.p_confirmed]), [[a.evm, true], [b.evm, false]]);
  // A stranger cannot record a vault they are not on, or claim another owner's seat.
  await assert.rejects(saveBitcoinVault({ network: 'signet', descriptor, handle: x.handle, ...BV.signOwnerAuth(x.signer, 'signet', action) }), /not on this vault/);
  await assert.rejects(saveBitcoinVault({ network: 'signet', descriptor, handle: b.handle, ...BV.signOwnerAuth(x.signer, 'signet', action) }), /does not verify/);
  // Reading a list needs that owner's own signature.
  assert.equal(btcOwner({ network: 'signet', handle: a.handle, ...BV.signOwnerAuth(a.signer, 'signet', 'list') }, () => 'list').evm, a.evm);
  assert.throws(() => btcOwner({ network: 'signet', handle: a.handle, ...BV.signOwnerAuth(x.signer, 'signet', 'list') }, () => 'list'), /does not verify/);
});


// ── POST /pq-key ─────────────────────────────────────────────────────────
// An owner publishes the hash-based key they will use under PQExecutor. The
// row must be keyed to the RECOVERED owner and only reach put_pq_key.

const PQ_VERIFIER = '0x' + '77'.repeat(20);
const PQ_PUBLIC_KEY = '0x' + 'ab'.repeat(32);
function pqKeyHash(m) {
  return typedHash(
    { name: 'Multisig', version: '1', chainId: 1, verifyingContract: VAULT.toLowerCase() },
    PQ_KEY_TYPES,
    { vault: VAULT.toLowerCase(), verifier: m.verifier.toLowerCase(), publicKey: m.public_key.toLowerCase(), issuedAt: m.issued_at },
  );
}
function pqKey(overrides = {}, key = 1n) {
  const m = { wallet_id: WALLET_ID, verifier: PQ_VERIFIER, public_key: PQ_PUBLIC_KEY,
    issued_at: Math.floor(Date.now() / 1000), ...overrides };
  m.signature = sign(pqKeyHash(m), key);
  return m;
}

test('a signed PQ key reaches put_pq_key, keyed to the recovered owner', async () => {
  const calls = [];
  const deps = backend({ saveMetadata: async write => { calls.push(write); } });
  // A caller-supplied owner and fn are ignored.
  const body = { ...pqKey(), owner: OWNER, fn: 'propose_tx' };
  assert.equal((await request(body, deps, {}, '/pq-key')).status, 204);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].fn, 'put_pq_key');
  assert.equal(calls[0].args.p_owner, address(1n).toLowerCase());
  assert.equal(calls[0].args.p_public_key, PQ_PUBLIC_KEY);
  assert.equal(calls[0].args.p_verifier, PQ_VERIFIER);
});

test('a PQ key from a non-owner is refused', async () => {
  const deps = backend({ readOwner: async () => false, saveMetadata: async () => { throw new Error('must not write'); } });
  assert.equal((await request(pqKey(), deps, {}, '/pq-key')).status, 403);
});

test('a PQ key attestation is bound to its fields and its time', async () => {
  const deps = backend();
  const now = Date.now();
  await assert.rejects(verifyPQKey(pqKey({ issued_at: Math.floor(now / 1000) - 3600 }), deps, now), /expired/);
  // Swapping the key after signing changes the recovered signer, who is then
  // not an owner in this fixture.
  const swapped = { ...pqKey(), public_key: '0x' + 'cd'.repeat(32) };
  const write = await verifyPQKey(swapped, backend({ readOwner: async (c, v, who) => who === address(1n).toLowerCase() }), now).catch(e => e);
  assert.ok(write instanceof Error);
});

test('malformed PQ key registrations are refused before any read', async () => {
  const deps = backend({ getWallet: async () => { throw new Error('must not read'); } });
  for (const bad of [
    { verifier: 'nope' }, { public_key: '0x' }, { public_key: '0x' + 'ab'.repeat(257) }, { public_key: '0xabc' },
    { wallet_id: 'x' }, { issued_at: 0 },
  ]) {
    await assert.rejects(verifyPQKey({ ...pqKey(), ...bad }, deps), /Invalid|required|expired/);
  }
});
