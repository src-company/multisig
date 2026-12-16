// The QUANTUM admin tab — the dapp side of PQExecutor's key registry and
// upgrade proposal.
//
//   node --test test/pqui.test.js
//
// The functions are lifted out of dapp/index.html by name, the way every other
// suite does it, and run against the real dapp/pqexecutor.js and ethers. What is
// defended: the tab exists only on testnets; a registry row counts only if its
// attestation verifies against the vault's ON-CHAIN owners; the upgrade cancels
// exactly the entries in the wallet's own queue; and the tab never offers the
// upgrade until every owner has a verified key.

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto, createECDH } = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const SRC = fs.readFileSync(path.join(ROOT, 'dapp', 'index.html'), 'utf8');
const LINES = SRC.split('\n');

// Same reader as test/sigs.test.js.
function grab(name) {
  const asConst = LINES.findIndex(l =>
    ['const', 'let'].some(kw => l.startsWith(`${kw} ${name} `) || l.startsWith(`${kw} ${name}=`)));
  if (asConst !== -1) {
    const line = LINES[asConst];
    if (/;\s*(\/\/.*)?$/.test(line)) return line;
    let end = asConst + 1;
    while (end < LINES.length && !/^[}\])]/.test(LINES[end])) end++;
    if (end >= LINES.length) throw new Error(`pqui.test.js: no closing line found for 'const ${name}'.`);
    return LINES.slice(asConst, end + 1).join('\n');
  }
  const start = LINES.findIndex(l => l.startsWith(`function ${name}(`) || l.startsWith(`async function ${name}(`));
  if (start === -1) throw new Error(`pqui.test.js: '${name}' is no longer in dapp/index.html.`);
  const opens = (LINES[start].match(/\{/g) || []).length;
  const closes = (LINES[start].match(/\}/g) || []).length;
  if (opens > 0 && opens === closes) return LINES[start];
  let end = start + 1;
  while (end < LINES.length && !LINES[end].startsWith('}')) end++;
  if (end >= LINES.length) throw new Error(`pqui.test.js: no closing brace found for '${name}'.`);
  return LINES.slice(start, end + 1).join('\n');
}

const sandbox = { crypto: webcrypto, console, setTimeout: () => {}, localStorage: null };
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
for (const f of ['ethers.slim.min.js', 'hashsig.js', 'slhdsa.min.js', 'pqexecutor.js']) {
  vm.runInContext(fs.readFileSync(path.join(ROOT, 'dapp', f), 'utf8'), sandbox);
}
const STORE = {};
vm.runInContext(`
  var S = { chainId: 11155111, pq: {} };
  var you = null;
  function getYou() { return you; }
  function lsGet(k) { return Object.prototype.hasOwnProperty.call(STORE, k) ? STORE[k] : null; }
  function lsSet(k, v) { STORE[k] = v; }
  function render() {}
  function esc(s) { return String(s).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';'); }
  var NETS = [{ name: 'ETHEREUM', id: 1 }, { name: 'SEPOLIA', id: 11155111, test: true }];
  var ethers = globalThis.ethers;
  var CODE = '0x60';
  function makeProvider() { return { getCode: async () => CODE }; }
  var WNS_CHAIN_ID = 1;
  var NOW_AT = 1900000000;
  function NOW() { return NOW_AT; }
`, Object.assign(sandbox, { STORE }));
const NEEDED = ['pqTestnet', 'pqKeySlot', 'pqLocalKey', 'pqVerifiedRows', 'pqPendingWalletEntries', 'renderPQ', 'renderPQOperating', 'pqMyKeyIndex', 'PQ_STATUS',
  'pqPendingSlot', 'pqPendingKey', 'pqAdoptPending', 'pqDeployContext', 'renderCreatePQ', 'deployGasEstimate',
  'fmtDelay', 'fmtEta', 'pqStatusNow', 'PQ_GRACE', 'PQ_EXECUTOR_BY_CHAIN', 'pqLockedVault', 'pqSigLabel', 'pqLastTxLine', 'pqVerifiedCached', 'PQ_VERIFY_CACHE', 'pqCheckBackup', 'pqHexBytes', 'jstr', 'shortAddr'];
vm.runInContext(NEEDED.map(grab).join('\n') + '\n' + NEEDED.map(n => `globalThis.${n} = ${n};`).join('\n'), sandbox);
const { PQExec, ethers } = sandbox;

// Test-only secp256k1 signer (fixed k = 2). NEVER use for a real key.
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hex64 = (x) => x.toString(16).padStart(64, '0');
function pub(key) { const c = createECDH('secp256k1'); c.setPrivateKey(Buffer.from(hex64(key), 'hex')); return c.getPublicKey(); }
function addr(key) { return '0x' + ethers.keccak256('0x' + pub(key).subarray(1).toString('hex')).slice(-40); }
function ecsign(hash, key) {
  const point = pub(2n);
  const r = BigInt('0x' + point.subarray(1, 33).toString('hex')) % N;
  let s = ((BigInt(hash) + r * key) * ((N + 1n) / 2n)) % N;
  let parity = point[64] & 1;
  if (s > N / 2n) { s = N - s; parity ^= 1; }
  return '0x' + hex64(r) + hex64(s) + (27 + parity).toString(16);
}

const A = (n) => '0x' + n.toString(16).padStart(40, '0');
const DEP = { executor: A(0xe0), verifiers: { slhdsa: A(0x5d), wots: A(0x77), targetsum: A(0x75) } };
const VAULT = A(0xb0);
const OWNERS = [addr(1n), addr(3n)];
function row(ownerKey, signerKey = ownerKey) {
  const r = { owner: addr(ownerKey).toLowerCase(), verifier: DEP.verifiers.slhdsa, public_key: '0x' + ownerKey.toString(16).padStart(2, '0') + 'ab'.repeat(31), issued_at: 1900000000 };
  const t = PQExec.keyAttestationTypedData({ chainId: 11155111, wallet: VAULT, verifier: r.verifier, publicKey: r.public_key, issuedAt: r.issued_at });
  r.attestation = ecsign(ethers.TypedDataEncoder.hash(t.domain, t.types, t.message), signerKey);
  return r;
}
function vault(over = {}) {
  return { address: VAULT, dbId: 'id', executor: A(0), threshold: 2n, owners: OWNERS.map((a) => ({ addr: a })), loadedOwners: OWNERS, queue: [], ...over };
}
const key = VAULT.toLowerCase();

test('the QUANTUM tab exists only on testnets', () => {
  assert.strictEqual(sandbox.pqTestnet(11155111), true);
  assert.strictEqual(sandbox.pqTestnet(1), false);
  assert.strictEqual(sandbox.pqTestnet(999), false);
});

test('keys are kept per chain, vault and owner', () => {
  const a = sandbox.pqKeySlot(11155111, VAULT, OWNERS[0]);
  assert.notStrictEqual(a, sandbox.pqKeySlot(1, VAULT, OWNERS[0]));
  assert.notStrictEqual(a, sandbox.pqKeySlot(11155111, A(0xb1), OWNERS[0]));
  assert.strictEqual(a, sandbox.pqKeySlot(11155111, VAULT.toUpperCase().replace('0X', '0x'), OWNERS[0].toUpperCase().replace('0X', '0x')));
  assert.strictEqual(sandbox.pqLocalKey(11155111, VAULT, OWNERS[0]), null);
  STORE[a] = 'not json';
  assert.strictEqual(sandbox.pqLocalKey(11155111, VAULT, OWNERS[0]), null);
  delete STORE[a];
});

test('registry rows count only when attested by an on-chain owner', () => {
  const { rows, byOwner } = sandbox.pqVerifiedRows([row(1n), row(3n, 1n), row(5n)], 11155111, VAULT, OWNERS, DEP);
  assert.strictEqual(rows.length, 1);
  assert.ok(byOwner[OWNERS[0].toLowerCase()]);
  assert.strictEqual(byOwner[OWNERS[1].toLowerCase()], undefined);
});

test('the upgrade cancels exactly the entries in the wallet\'s own queue', () => {
  const v = vault({ queue: [{ txHash: '0x' + '11'.repeat(32), eta: 123 }, { txHash: '0x' + '22'.repeat(32) }, { eta: 5 }] });
  assert.deepStrictEqual([...sandbox.pqPendingWalletEntries(v)], ['0x' + '11'.repeat(32)]);
});

test('the tab is inert until PQExecutor is deployed on the chain', () => {
  sandbox.S.pq = { [key]: { loading: false, dep: null, rows: [] } };
  const html = sandbox.renderPQ(vault(), false);
  assert.match(html, /NOT DEPLOYED ON THIS CHAIN YET/);
  assert.doesNotMatch(html, /PROPOSE/);
});

test('the upgrade is offered only once every owner has a verified key', () => {
  sandbox.S.pq = { [key]: { loading: false, dep: DEP, rows: [row(1n)] } };
  let html = sandbox.renderPQ(vault(), false);
  assert.match(html, /WAITING FOR 1 OWNER KEY/);
  assert.doesNotMatch(html, /doProposePQUpgrade\(\)/);
  sandbox.S.pq = { [key]: { loading: false, dep: DEP, rows: [row(1n), row(3n, 1n)] } }; // a forged row
  html = sandbox.renderPQ(vault(), false);
  assert.match(html, /WAITING FOR 1 OWNER KEY/);
  sandbox.S.pq = { [key]: { loading: false, dep: DEP, rows: [row(1n), row(3n)] } };
  html = sandbox.renderPQ(vault(), false);
  assert.match(html, /doProposePQUpgrade\(\)/);
});

test('a vault on PQExecutor gets the operating view, not the upgrade', () => {
  const state = { threshold: 2, nonce: 0, epoch: 1, ecdsaThreshold: 2, delay: 0,
    keys: [{ verifier: DEP.verifiers.slhdsa, id: '0x' + '11'.repeat(32), publicKey: '0x' + '01'.repeat(32) }],
    ecdsaSigners: OWNERS.map((o) => o.toLowerCase()) };
  sandbox.S.pq = { [key]: { loading: false, dep: DEP, rows: [], op: { state, proposals: [] } } };
  // Installed but not locked: the operating view offers the lock.
  let html = sandbox.renderPQ(vault({ executor: DEP.executor }), false);
  assert.doesNotMatch(html, /doProposePQUpgrade\(\)/);
  assert.match(html, /2 OF 1 POST-QUANTUM SIGNATURES \+ 2 OF 2 WALLET SIGNATURES \(HYBRID\)/);
  assert.match(html, /doPQLock\(\)/);
  assert.match(html, /NO POST-QUANTUM PROPOSALS YET/);
  // Locked: no lock offer; the new-transaction form is there.
  html = sandbox.renderPQ(vault({ executor: DEP.executor, loadedOwners: [DEP.executor] }), false);
  assert.doesNotMatch(html, /doPQLock\(\)/);
  assert.match(html, /PROPOSE AND SIGN/);
});

test('proposal actions follow status, signatures and whether you have signed', () => {
  vm.runInContext(`you = ${JSON.stringify(OWNERS[0])};`, sandbox);
  const myPk = '0x' + '01'.repeat(32);
  STORE[sandbox.pqKeySlot(11155111, VAULT, OWNERS[0])] = JSON.stringify({ publicKey: myPk, secretKey: '0x00' });
  const state = { threshold: 1, nonce: 3, epoch: 1, ecdsaThreshold: 0, delay: 86400,
    keys: [{ verifier: DEP.verifiers.slhdsa, id: '0x' + '11'.repeat(32), publicKey: myPk }], ecdsaSigners: [] };
  const row = (extra) => ({ kind: 'execute', target: A(0xdead), value: '1000000000000000000', call_data: '0x', description: 'pay', ...extra });
  const prop = (status, signed, ready) => ({ row: row(), digest: '0x' + 'aa'.repeat(32), status,
    ver: { pq: signed ? [{ keyIndex: 0, signature: '0x' }] : [], ecdsa: [] }, bundle: { ready } });
  const proposals = [prop('open', false, false), prop('open', true, true), prop('ready', true, true), prop('queued', true, true), prop('closed', true, true), prop('stale', true, true)];
  sandbox.S.pq = { [key]: { loading: false, dep: DEP, rows: [], op: { state, proposals } } };
  // Finished proposals fold away until SHOW OLDER.
  let html = sandbox.renderPQ(vault({ executor: DEP.executor, loadedOwners: [DEP.executor] }), false);
  assert.strictEqual(html.split('<div class="tx">').length - 1, 4);
  assert.match(html, /SHOW 2 OLDER/);
  // Actionable first: the releasable one leads.
  assert.match(html.split('<div class="tx">')[1], /doPQRelease\(2\)/);
  sandbox.S.pqShowOlder = true;
  html = sandbox.renderPQ(vault({ executor: DEP.executor, loadedOwners: [DEP.executor] }), false);
  sandbox.S.pqShowOlder = false;
  // Cards keep their proposal's own index in every action, whatever the order;
  // read each one back by the index it was drawn for.
  const byIndex = {};
  for (const c of html.split('<button class="link-btn"')[0].split('<div class="tx">').slice(1)) {
    const m = c.match(/doPQ\w+\((\d+)\)/);
    byIndex[m ? m[1] : (/DONE/.test(c) ? '4' : '5')] = c;
  }
  const cards = [0, 1, 2, 3, 4, 5].map(i => byIndex[String(i)]);
  assert.strictEqual(Object.keys(byIndex).length, 6);
  assert.match(cards[0], /doPQSign\(0\)/);
  assert.doesNotMatch(cards[0], /doPQSubmit/);
  assert.match(cards[1], /doPQSubmit\(1\)/);
  assert.doesNotMatch(cards[1], /doPQSign/);
  assert.match(cards[2], /doPQRelease\(2\)/);
  assert.match(cards[2], /doPQCancelEntry\(2\)/);
  assert.match(cards[3], /doPQCancelEntry\(3\)/);
  assert.doesNotMatch(cards[3], /doPQRelease/);
  assert.doesNotMatch(cards[4] + cards[5], /onclick/);
  assert.match(cards[0], /SEND 1\.0 ETH TO/);
  delete STORE[sandbox.pqKeySlot(11155111, VAULT, OWNERS[0])];
});

test('your key: create, then register, then registered', () => {
  sandbox.you = OWNERS[0];
  vm.runInContext(`you = ${JSON.stringify(OWNERS[0])};`, sandbox);
  sandbox.S.pq = { [key]: { loading: false, dep: DEP, rows: [] } };
  assert.match(sandbox.renderPQ(vault(), false), /CREATE MY POST-QUANTUM KEY/);
  const r = row(1n);
  STORE[sandbox.pqKeySlot(11155111, VAULT, OWNERS[0])] = JSON.stringify({ publicKey: r.public_key, secretKey: '0x00' });
  assert.match(sandbox.renderPQ(vault(), false), /REGISTER MY KEY/);
  sandbox.S.pq = { [key]: { loading: false, dep: DEP, rows: [r] } };
  const html = sandbox.renderPQ(vault(), false);
  assert.match(html, /STORED IN THIS BROWSER AND REGISTERED/);
  assert.doesNotMatch(html, /REGISTER MY KEY/);
});

// ── create a quantum-safe vault ──────────────────────────────────────────

test('a pending key is filed under a vault once, and never over an existing one', () => {
  const owner = OWNERS[1];
  assert.strictEqual(sandbox.pqAdoptPending(11155111, VAULT, owner), false);
  STORE[sandbox.pqPendingSlot(11155111, owner)] = JSON.stringify({ publicKey: '0x' + '02'.repeat(32), secretKey: '0x01' });
  assert.strictEqual(sandbox.pqAdoptPending(11155111, VAULT, owner), true);
  assert.strictEqual(sandbox.pqLocalKey(11155111, VAULT, owner).publicKey, '0x' + '02'.repeat(32));
  STORE[sandbox.pqPendingSlot(11155111, owner)] = JSON.stringify({ publicKey: '0x' + '03'.repeat(32), secretKey: '0x01' });
  assert.strictEqual(sandbox.pqAdoptPending(11155111, VAULT, owner), false, 'an existing vault key is kept');
  assert.strictEqual(sandbox.pqLocalKey(11155111, VAULT, owner).publicKey, '0x' + '02'.repeat(32));
  delete STORE[sandbox.pqPendingSlot(11155111, owner)];
  delete STORE[sandbox.pqKeySlot(11155111, VAULT, owner)];
});

test('the deploy context needs a key for every owner and builds the hybrid configure', async () => {
  const me = OWNERS[0];
  const co = OWNERS[1];
  const pairs = [{ addr: me, pqKey: '' }, { addr: co, pqKey: '0x' + '0b'.repeat(32) }];
  let r = await sandbox.pqDeployContext(pairs, 2, DEP, 11155111, me);
  assert.strictEqual(r.ok, false);
  assert.match(r.why, /CREATE YOUR POST-QUANTUM KEY/);
  STORE[sandbox.pqPendingSlot(11155111, me)] = JSON.stringify({ publicKey: '0x' + '0a'.repeat(32), secretKey: '0x01' });
  r = await sandbox.pqDeployContext([{ addr: me }, { addr: co, pqKey: 'nope' }], 2, DEP, 11155111, me);
  assert.match(r.why, /EVERY OWNER NEEDS/);
  r = await sandbox.pqDeployContext([{ addr: me }, { addr: co, pqKey: '0x' + '0a'.repeat(32) }], 2, DEP, 11155111, me);
  assert.match(r.why, /SAME POST-QUANTUM KEY/);
  vm.runInContext(`CODE = '0x';`, sandbox);
  r = await sandbox.pqDeployContext(pairs, 2, DEP, 11155111, me);
  assert.match(r.why, /NOT ON THIS CHAIN/);
  vm.runInContext(`CODE = '0x60';`, sandbox);
  r = await sandbox.pqDeployContext(pairs, 2, DEP, 11155111, me);
  assert.strictEqual(r.ok, true);
  assert.strictEqual(r.ctx.executor, DEP.executor);
  const cfg = new ethers.Interface(PQExec.ABI).decodeFunctionData('configure', r.ctx.configure);
  assert.strictEqual(Number(cfg[1]), 2);
  assert.strictEqual(Number(cfg[3]), 2, 'hybrid threshold is the form threshold');
  assert.deepStrictEqual([...cfg[2]].map((a) => a.toLowerCase()).sort(), [me, co].map((a) => a.toLowerCase()).sort());
  assert.deepStrictEqual([...cfg[0]].map((k) => k[1]).sort(), ['0x' + '0a'.repeat(32), '0x' + '0b'.repeat(32)].sort());
  delete STORE[sandbox.pqPendingSlot(11155111, me)];
});

test('the create option appears only on testnets and asks for keys when enabled', () => {
  vm.runInContext(`you = ${JSON.stringify(OWNERS[0])};`, sandbox);
  const form = (net, pq) => ({ net, pq, owners: [{ addr: OWNERS[0] }, { addr: OWNERS[1], pqKey: '' }] });
  // Off Sepolia: a pointer to it, never the form.
  let html = sandbox.renderCreatePQ(form(0, true));
  assert.match(html, /SEPOLIA ONLY/);
  assert.match(html, /USE SEPOLIA/);
  assert.doesNotMatch(html, /cf-pq-|CREATE MY POST-QUANTUM KEY/);
  html = sandbox.renderCreatePQ(form(1, false));
  assert.match(html, /QUANTUM-SAFE/);
  assert.match(html, /SEPOLIA ONLY/);
  assert.doesNotMatch(html, /cf-pq-/);
  html = sandbox.renderCreatePQ(form(1, true));
  assert.match(html, /CREATE MY POST-QUANTUM KEY/);
  assert.match(html, /id="cf-pq-1"/);
  assert.doesNotMatch(html, /id="cf-pq-0"/, 'your own row uses the key in this browser');
  assert.match(html, /PASTE THEIR KEY/);
  html = sandbox.renderCreatePQ({ net: 1, pq: true, owners: [{ addr: OWNERS[0] }, { addr: OWNERS[1], pqKey: '0x12' }] });
  assert.match(html, /INVALID KEY/);
});

test('the gas estimate covers configure on a quantum-safe deploy', () => {
  const base = { resolvedOwners: [DEP.executor], wantForward: false, wns: null };
  const plain = sandbox.deployGasEstimate(base, 11155111);
  const pq = sandbox.deployGasEstimate({ ...base, pq: { keys: ['a', 'b'], signers: ['x', 'y'] } }, 11155111);
  assert.ok(pq > plain + 300000n);
});

test('a queued entry counts down and turns releasable on the clock; open ones say what they need', () => {
  vm.runInContext(`you = ${JSON.stringify(OWNERS[0])}; NOW_AT = 1900000000;`, sandbox);
  const myPk = '0x' + '01'.repeat(32);
  STORE[sandbox.pqKeySlot(11155111, VAULT, OWNERS[0])] = JSON.stringify({ publicKey: myPk, secretKey: '0x00' });
  const state = { threshold: 2, nonce: 0, epoch: 1, ecdsaThreshold: 2, delay: 120,
    keys: [{ verifier: DEP.verifiers.slhdsa, id: '0x' + '11'.repeat(32), publicKey: myPk }], ecdsaSigners: [OWNERS[0].toLowerCase()] };
  const row = { kind: 'execute', target: A(0xdead), value: '1', call_data: '0x' };
  const proposals = [
    { row, digest: '0x' + 'aa'.repeat(32), status: 'queued', eta: 1900000090, ver: { pq: [], ecdsa: [] }, bundle: { ready: true } },
    { row, digest: '0x' + 'bb'.repeat(32), status: 'open', ver: { pq: [{ keyIndex: 0 }], ecdsa: [] }, bundle: { ready: false, needPQ: 1, needECDSA: 2 } },
  ];
  sandbox.S.pq = { [key]: { loading: false, dep: DEP, rows: [], op: { state, proposals } } };
  // Ordering puts actionable proposals first, so find each card by what it is.
  const draw = () => {
    const cs = sandbox.renderPQ(vault({ executor: DEP.executor, loadedOwners: [DEP.executor] }), false).split('<div class="tx">').slice(1);
    return [cs.find(c => /data-pq-eta|doPQRelease|IN TIMELOCK|READY TO RELEASE/.test(c)), cs.find(c => /NEEDS/.test(c))];
  };
  let cards = draw();
  assert.match(cards[0], /IN TIMELOCK/);
  assert.match(cards[0], /data-pq-eta="1900000090">RELEASABLE IN 1M 30S/);
  assert.doesNotMatch(cards[0], /doPQRelease/);
  assert.match(cards[1], /NEEDS 1 MORE PQ \+ 2 MORE WALLET/);
  assert.match(sandbox.renderPQ(vault({ executor: DEP.executor, loadedOwners: [DEP.executor] }), false), /TIMELOCK<\/span><span>2 MINS/);
  vm.runInContext('NOW_AT = 1900000090;', sandbox);
  cards = draw();
  assert.match(cards[0], /READY TO RELEASE/);
  assert.match(cards[0], /doPQRelease\(0\)/);
  delete STORE[sandbox.pqKeySlot(11155111, VAULT, OWNERS[0])];
});

test('a key backup is checked before it is restored', () => {
  const kp = sandbox.SlhDsa.keygen();
  const pk = sandbox.HashSig.toHex(kp.publicKey), sk = sandbox.HashSig.toHex(kp.secretKey);
  const good = { scheme: 'slhdsa-sha2-128s', vault: VAULT, chainId: 11155111, owner: OWNERS[0], publicKey: pk, secretKey: sk };
  const ok = sandbox.pqCheckBackup(good, OWNERS[0].toUpperCase().replace('0X', '0x'));
  assert.strictEqual(ok.ok, true);
  assert.strictEqual(ok.key.publicKey, pk.toLowerCase());
  assert.match(sandbox.pqCheckBackup(good, OWNERS[1]).why, /BELONGS TO/);
  assert.match(sandbox.pqCheckBackup({ ...good, publicKey: '0x' + '00'.repeat(32) }, OWNERS[0]).why, /DO NOT MATCH/);
  assert.match(sandbox.pqCheckBackup({ ...good, secretKey: '0x12' }, OWNERS[0]).why, /NOT A POST-QUANTUM KEY BACKUP/);
  assert.match(sandbox.pqCheckBackup({ ...good, scheme: 'wots' }, OWNERS[0]).why, /UNSUPPORTED/);
  assert.match(sandbox.pqCheckBackup(null, OWNERS[0]).why, /NOT A POST-QUANTUM KEY BACKUP/);
  // A secret key whose public half matches but whose seed is not the key's own does not sign.
  const forged = '0x' + '00'.repeat(32) + sk.slice(66);
  assert.match(sandbox.pqCheckBackup({ ...good, secretKey: forged }, OWNERS[0]).why, /DOES NOT SIGN/);
  assert.strictEqual(sandbox.pqCheckBackup({ ...good, vault: null }, OWNERS[0]).ok, true);
});

test('a vault locked to PQExecutor is recognised from its executor and sole owner', () => {
  for (const [id, d] of Object.entries(PQExec.DEPLOYMENTS)) {
    if (d.executor) assert.strictEqual(sandbox.PQ_EXECUTOR_BY_CHAIN[id], d.executor.toLowerCase());
  }
  const X = PQExec.DEPLOYMENTS[11155111].executor;
  assert.strictEqual(sandbox.pqLockedVault(vault({ executor: X, loadedOwners: [X] })), true);
  assert.strictEqual(sandbox.pqLockedVault(vault({ executor: X })), false); // installed, owners not removed
  assert.strictEqual(sandbox.pqLockedVault(vault({ executor: A(0x99), loadedOwners: [A(0x99)] })), false);
  const v = vault({ executor: X, loadedOwners: [X] });
  sandbox.S.pq = {};
  assert.strictEqual(sandbox.pqSigLabel(v), 'QUANTUM-SAFE');
  sandbox.S.pq = { [key]: { op: { state: { threshold: 2, keys: [1, 2], ecdsaThreshold: 2, ecdsaSigners: [1, 2] } } } };
  assert.strictEqual(sandbox.pqSigLabel(v), '2/2 PQ + 2/2 WALLET');
});

test('the screens route a vault locked to PQExecutor to QUANTUM, using the deployed address', () => {
  for (const [chain, d] of Object.entries(PQExec.DEPLOYMENTS)) {
    if (d.executor) assert.strictEqual(sandbox.PQ_EXECUTOR_BY_CHAIN[chain], d.executor.toLowerCase(), 'routing address matches deployment on ' + chain);
  }
  for (const chain of Object.keys(sandbox.PQ_EXECUTOR_BY_CHAIN)) assert.ok(PQExec.deployment(Number(chain)), 'every routed chain is deployed');
  const X = PQExec.deployment(11155111).executor;
  assert.strictEqual(sandbox.pqLockedVault(vault({ executor: X, loadedOwners: [X] })), true);
  assert.strictEqual(sandbox.pqLockedVault(vault({ executor: X })), false, 'installed but not locked');
  assert.strictEqual(sandbox.pqLockedVault(vault({ executor: A(0x99), loadedOwners: [A(0x99)] })), false, 'another executor');
  sandbox.S.pq = { [key]: { op: { state: { threshold: 2, keys: [1, 2], ecdsaThreshold: 2, ecdsaSigners: [1, 2] } } } };
  assert.strictEqual(sandbox.pqSigLabel(vault()), '2/2 PQ + 2/2 WALLET');
  sandbox.S.pq = {};
  assert.strictEqual(sandbox.pqSigLabel(vault()), 'QUANTUM-SAFE');
});

test('an owner entered as a name is recognised as you once it resolves to your wallet', () => {
  vm.runInContext(`you = ${JSON.stringify(OWNERS[0])};
    var OWNER_NS_CHAIN = 1;
    function previewName(raw) { return raw === 'me.wei' ? { state: 'ok', addr: ${JSON.stringify(OWNERS[0])} } : { state: 'pending' }; }`, sandbox);
  const html = sandbox.renderCreatePQ({ net: 1, pq: true, owners: [{ addr: 'me.wei' }, { addr: 'them.wei' }] });
  assert.match(html, /me\.wei[\s\S]*pq-you/);
  assert.doesNotMatch(html, /id="cf-pq-0"/, 'your own row uses the key in this browser');
  assert.match(html, /id="cf-pq-1"/, 'an unresolved name is still a co-owner to paste a key for');
  vm.runInContext('previewName = undefined;', sandbox);
});

test('the last submit or release is linked to the explorer', () => {
  const h = '0x' + 'ab'.repeat(32);
  sandbox.S.pqLastTx = { hash: h, what: 'RELEASE', chainId: 11155111, state: 'CONFIRMED' };
  vm.runInContext('var CHAINS = { 11155111: { explorer: "https://sepolia.etherscan.io" } };', sandbox);
  assert.match(sandbox.pqLastTxLine(), new RegExp('RELEASE CONFIRMED[\\s\\S]*https://sepolia\\.etherscan\\.io/tx/' + h));
  sandbox.S.pqLastTx = { hash: 'bad', what: 'RELEASE', chainId: 11155111, state: 'SENT' };
  assert.strictEqual(sandbox.pqLastTxLine(), '');
  sandbox.S.pqLastTx = null;
});

test('signature verification is cached on the digest, signatures and key set', () => {
  let calls = 0;
  const real = sandbox.PQExec.verifiedSignatures;
  sandbox.PQExec.verifiedSignatures = () => { calls++; return { pq: [], ecdsa: [] }; };
  const state = { keys: [{ id: '0x01' }], ecdsaSigners: ['0xaa'] };
  const row = { pq_signatures: [{ id: 's1', signature: '0x1234' }] };
  sandbox.PQ_VERIFY_CACHE.clear();
  sandbox.pqVerifiedCached(row, '0xd1', state, DEP);
  sandbox.pqVerifiedCached(row, '0xd1', state, DEP);
  assert.strictEqual(calls, 1, 'a refresh with nothing new verifies nothing');
  sandbox.pqVerifiedCached({ pq_signatures: [...row.pq_signatures, { id: 's2', signature: '0x5678' }] }, '0xd1', state, DEP);
  assert.strictEqual(calls, 2, 'a new signature is verified');
  sandbox.pqVerifiedCached(row, '0xd1', { ...state, keys: [{ id: '0x02' }] }, DEP);
  assert.strictEqual(calls, 3, 'a key rotation re-verifies');
  sandbox.PQExec.verifiedSignatures = real;
});

test('an unsubmitted execute can be revoked, and a released window lapses on the clock', () => {
  vm.runInContext(`you = ${JSON.stringify(OWNERS[0])}; NOW_AT = 1900000000;`, sandbox);
  const myPk = '0x' + '01'.repeat(32);
  STORE[sandbox.pqKeySlot(11155111, VAULT, OWNERS[0])] = JSON.stringify({ publicKey: myPk, secretKey: '0x00' });
  const state = { threshold: 2, nonce: 0, epoch: 1, ecdsaThreshold: 0, delay: 60,
    keys: [{ verifier: DEP.verifiers.slhdsa, id: '0x' + '11'.repeat(32), publicKey: myPk }], ecdsaSigners: [] };
  const row = { kind: 'execute', target: A(0xdead), value: '1', call_data: '0x' };
  const proposals = [
    { row, digest: '0x' + 'aa'.repeat(32), status: 'open', ver: { pq: [{ keyIndex: 0 }], ecdsa: [] }, bundle: { ready: false, needPQ: 1, needECDSA: 0 } },
    { row, digest: '0x' + 'bb'.repeat(32), status: 'queued', eta: 1899999000, until: 1899999500, ver: { pq: [], ecdsa: [] }, bundle: { ready: true } },
    { row, digest: '0x' + 'cc'.repeat(32), status: 'revoked', ver: { pq: [], ecdsa: [] }, bundle: { ready: false } },
  ];
  sandbox.S.pq = { [key]: { loading: false, dep: DEP, rows: [], op: { state, proposals } } };
  sandbox.S.pqShowOlder = true;
  const html = sandbox.renderPQ(vault({ executor: DEP.executor, loadedOwners: [DEP.executor] }), false);
  sandbox.S.pqShowOlder = false;
  assert.match(html, /doPQCancelEntry\(0\)">PROPOSE REVOKE/);
  assert.match(html, /LAPSED \(PAST ITS WINDOW\)/, 'past its signed window, a queued entry lapses');
  assert.doesNotMatch(html, /doPQRelease\(1\)/);
  assert.match(html, /REVOKED/);
  delete STORE[sandbox.pqKeySlot(11155111, VAULT, OWNERS[0])];
});
