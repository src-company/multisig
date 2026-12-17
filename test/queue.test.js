// The queue card — what the dashboard offers an owner standing in front of a
// proposal.
//
//   node --test              (from the repo root; discovers all three suites)
//
// Same shape as names.test.js and deploy.test.js, and lifted the same way: the
// dapp is one HTML file with its script inline, so this reads that file, pulls
// declarations out by name into a sandbox, and stubs only what each one will not
// run without. A missing name throws rather than returning nothing, so a rename
// fails the suite instead of quietly deleting its coverage.
//
// Why a render function is worth a suite of its own. renderDash builds the page
// from a template literal and renderNow assigns the result to #app in one go, so
// a throw anywhere inside it never reaches that assignment: #app keeps whatever
// it held — an empty div on a first paint — and every later render throws in the
// same place. The page is then blank, permanently, and the only report is an
// uncaught error in an animation-frame callback, which is a console line and
// nothing else.
//
// That is not hypothetical. `cannotSign(ct.connectedAddress, …)` shipped in the
// branch that draws SIGN — `ct` is the deploy overlay's context object and has
// never been in scope here — so the first co-signer to open a vault with a
// proposal waiting for them got a blank page. Every existing suite passed: the
// file parses, and nothing else calls renderDash.
//
// So these tests are deliberately unglamorous. They call renderDash for each
// state a queue card can be in and assert it produced the control that state is
// supposed to offer. What they are really asserting is that it returned at all.

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SRC = fs.readFileSync(path.join(__dirname, '..', 'dapp', 'index.html'), 'utf8');
const LINES = SRC.split('\n');

// A `const NAME = ...` one-liner, or a `function NAME(...)` closed by a brace in
// column 0. Kept identical to the other two suites on purpose: three copies of a
// nine-line reader are cheaper than a shared module in a repo that deliberately
// has no build step, and the day they diverge, they diverge loudly.
function grab(name) {
  const asConst = LINES.findIndex(l => l.startsWith(`const ${name} `) || l.startsWith(`const ${name}=`));
  if (asConst !== -1) return LINES[asConst];
  const start = LINES.findIndex(l => l.startsWith(`function ${name}(`) || l.startsWith(`async function ${name}(`));
  if (start === -1) throw new Error(`queue.test.js: '${name}' is no longer in dapp/index.html — it was renamed or removed, and its coverage went with it.`);
  const opens = (LINES[start].match(/\{/g) || []).length;
  const closes = (LINES[start].match(/\}/g) || []).length;
  if (opens > 0 && opens === closes) return LINES[start];
  let end = start + 1;
  while (end < LINES.length && !LINES[end].startsWith('}')) end++;
  if (end >= LINES.length) throw new Error(`queue.test.js: no closing brace found for '${name}'.`);
  return LINES.slice(start, end + 1).join('\n');
}

// The real thing, wherever the answer under test depends on it. txSt is what
// decides which branch renderDash takes, so stubbing it would leave the suite
// asserting against its own idea of the states rather than the app's.
const NEEDED = [
  'renderDash', 'pqLockedVault', 'pqSigLabel', 'PQ_EXECUTOR_BY_CHAIN', 'txSt', 'fmtEta', 'canForwardCancel', 'hasForwarder', 'isCancelTx', 'isOwnerOf',
  'rejectArmKey', 'queueRef',
  'vaultDot', 'ownerIdent', 'thresholdNote', 'delayNote',
  // Not render functions. They are what the submit routes apply to the card
  // between the receipt and the reload, so what they do to a queue is worth
  // pinning on its own — a wrong settle draws a confident lie for the second or
  // two before reloadVault contradicts it.
  'settleExecuted', 'settleQueued', 'settleCancelled',
  // Lifted, not stubbed: whether two digests are the same digest however they
  // are cased is the whole of what settleCancelled decides on, so a copy of it
  // here would be asserting against this suite's idea of the comparison.
  '_sameHash', 'isAddress',
];

const YOU = '0x1111111111111111111111111111111111111111';
const THEM = '0x2222222222222222222222222222222222222222';
const TARGET = '0x3333333333333333333333333333333333333333';
const EXECUTOR = '0x00000000a72A30AdBf38e14d36BCE2610ec3973F';

const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Everything renderDash reaches for and does not need to be real to answer the
// question here: markup helpers, icons, links, and the two sibling renderers it
// composes with. Each returns something inert and identifiable, so a test that
// accidentally asserts against a stub says so.
const sandbox = {
  console,
  S: {
    sel: 0, vaults: [], demoMode: false, chainId: 1, showTx: false, priv: false,
    latestBlock: 0,
  },
  // Module-level `let`s renderDash closes over. Absent from the sandbox they are
  // a ReferenceError, which is the very failure mode this suite exists for — so
  // they are declared, not stubbed away.
  _focusNonce: null,
  _focusVaultAddr: null,
  _rejectArmed: null,
  viem: {
    isAddress: a => /^0x[0-9a-fA-F]{40}$/.test(a || ''),
    zeroAddress: '0x0000000000000000000000000000000000000000',
  },
  esc,
  jstr: s => esc(String(s).replace(/\\/g, '\\\\').replace(/'/g, "\\'")),
  shortAddr: a => (/^0x[0-9a-fA-F]{40}$/.test(a || '') ? a.slice(0, 6) + '…' + a.slice(-4) : (a || '')),
  NOW: () => Math.floor(Date.now() / 1000),
  fmtD: s => `${s}s`,
  getYou: () => sandbox._you,
  _you: YOU,
  // The one under test by proxy: renderDash asks it whether the connected
  // account can produce a signature this vault could verify. It reads the chain,
  // so it answers null (unknown) until something comes back — which is exactly
  // the state a fresh page is in, and the state the crashed line was reached in.
  cannotSign: () => sandbox._cannotSign,
  _cannotSign: false,
  // A wallet flow in flight. guardSubmit sets it and renders, and the card reads
  // it to put its controls out of reach — so renderDash needs it defined for the
  // same reason it needs _cannotSign: it is read on an ordinary draw.
  _submitting: false,
  txKind: () => ({ label: 'ETH TRANSFER', tone: 'value' }),
  tokIcon: () => '',
  pgAttrs: () => '',
  addrLink: a => `<a>${esc(a)}</a>`,
  copyBtn: () => '',
  signerIdentHtml: o => `<span>${esc(o.addr)}</span>`,
  txExplorerLink: () => '',
  // Both outbound links off a queue card are stubbed here for the same reason:
  // what they build is asserted where it is built (decode.test.js), and this
  // suite is asking whether the card draws at all.
  txDecodeLink: () => '',
  renderSlowOutbound: () => '',
  renderBtcMeta: () => '',
  renderBtcBanner: () => '',
  renderBtcTabs: () => '',
  renderTxBuilder: () => '<div id="txb"></div>',
  renderSim: () => '',
  vaultRef: v => v.address,
  appBase: () => 'https://example.test/',
  refHash: (ref, nonce) => '#1/' + ref + (nonce == null ? '' : '/tx/' + nonce),
  nameKindsHint: () => '.eth/.wei',
  // The line under the empty state's LOAD field. It classifies what has been
  // typed there, which is names' business and not this suite's; what is asserted
  // here is that the empty state draws at all.
  loadStatusFor: () => ({ txt: '.eth/.wei', color: 'var(--d)' }),
  chainName: () => 'ETHEREUM',
  isMegaName: () => false,
  isBaseName: () => false,
  selOf: d => (typeof d === 'string' && d.length >= 10 ? d.slice(0, 10) : ''),

  SEL: { cancelQueued: '0xdeadbeef' },
};
vm.createContext(sandbox);
const handOut = NEEDED.map(n => `globalThis[${JSON.stringify(n)}] = ${n};`).join('\n');
vm.runInContext(NEEDED.map(grab).join('\n') + '\n' + handOut, sandbox);
for (const n of NEEDED) {
  if (sandbox[n] === undefined) throw new Error(`queue.test.js: '${n}' lifted as undefined — grab() matched the wrong thing.`);
}
const { renderDash } = sandbox;

// A vault with one proposal in it, in whatever state the test needs.
function vault(tx, over) {
  const v = Object.assign({
    name: 'TREASURY', address: '0x8F3A700c444912532413045090F932634456e7D1',
    chain: 'ETHEREUM', threshold: 2, ownerCount: 2, delay: 86400, nonce: 40,
    executor: EXECUTOR, isTimelockExecutor: true, fastPath: false,
    holdings: [], history: [], codeKind: 'clone',
    owners: [{ addr: YOU, label: '', you: true }, { addr: THEM, label: '', you: false }],
    queue: tx ? [tx] : [],
  }, over || {});
  sandbox.S.vaults = [v];
  sandbox.S.sel = 0;
  return v;
}

const proposal = over => Object.assign({
  nonce: 40, target: TARGET, callData: '0x', rawValue: '1000000000000000000',
  value: '1', token: 'ETH', displayValue: '1', displayToken: 'ETH',
  eta: 0, approvals: { [YOU]: false, [THEM]: false }, txHash: '0x' + 'ab'.repeat(32),
}, over || {});

const draw = () => renderDash(sandbox.S.vaults[sandbox.S.sel], false);

// ── the branch that was blank ─────────────────────────────────────

test('a proposal waiting on your signature draws, and offers to sign it', () => {
  // The regression. This is the ordinary state of every proposal a co-signer is
  // sent a link to, and it threw ReferenceError before renderDash returned a
  // single character — so the assertion that matters most here is simply that
  // the call completes.
  vault(proposal());
  const html = draw();
  assert.match(html, /doSign\(0,'proposal:[^']+'\)/, 'the SIGN button is the whole point of this state');
  assert.match(html, /doApprove\(0,'proposal:[^']+'\)/, 'with the on-chain route offered beside it');
});

test('an account that cannot sign is offered approval instead, and never SIGN', () => {
  // The change the crash arrived in, working as intended: a contract account has
  // no key, so offering it SIGN is offering an action that cannot succeed.
  vault(proposal());
  sandbox._cannotSign = true;
  try {
    const html = draw();
    assert.match(html, /doApprove\(0,'proposal:[^']+'\)/);
    assert.doesNotMatch(html, /doSign\(0,'proposal:[^']+'\)/, 'a contract account has nothing to sign with');
    assert.match(html, /CANNOT SIGN/);
  } finally { sandbox._cannotSign = false; }
});

test('a proposal whose wallet flow is in flight puts its own controls out of reach', () => {
  // The press has to be visible in the frame it happens in. guardSubmit already
  // refused to start a second flow while one was running; what it did not do was
  // say so, so SUBMIT sat there looking untouched for as long as the first round
  // trip took and invited the press again.
  //
  // Asserted on the card rather than on guardSubmit because the card is where it
  // has to show: the buttons keep their places and their handlers, and the class
  // is what takes them out of reach (.tx-foot-act.working, pointer-events:none).
  // Removing or disabling them instead would reshuffle the row under the cursor
  // at the one moment somebody is looking at it.
  vault(proposal({ approvals: { [YOU]: true, [THEM]: true } }));
  const idle = draw();
  assert.match(idle, /class="tx-foot-act"/, 'an idle card carries no working state');
  sandbox._submitting = true;
  try {
    const busy = draw();
    assert.match(busy, /class="tx-foot-act working"/, 'the card says a flow is in flight');
    // Still the same controls, still wired to the same handler.
    assert.match(busy, /doSubmit\(0,'proposal:[^']+'\)/, 'the button stays where it was');
  } finally { sandbox._submitting = false; }
  assert.match(draw(), /class="tx-foot-act"/, 'and the state is left behind when the flow ends');
});

// ── settling a card against the vault's own account of what happened ─────

test('an executed proposal leaves the queue and takes the nonce with it', () => {
  const { settleExecuted } = sandbox;
  const tx = proposal({ nonce: 40 });
  const v = vault(tx, { nonce: 40 });
  settleExecuted(v, tx);
  assert.deepEqual(v.queue, [], 'the proposal is spent \u2014 the vault said ExecutionSuccess for its digest');
  assert.equal(v.nonce, 41, 'executing is what consumes the nonce');
});

test('settling matches the proposal that was submitted, not whichever shares its nonce', () => {
  // A nonce is contested, not owned: two proposals can sit at the same one and
  // only one of them can ever execute. Filtering by nonce would retire both, and
  // the one it should not have retired is still live on chain.
  const { settleExecuted } = sandbox;
  const mine = proposal({ nonce: 40, txHash: '0x' + 'aa'.repeat(32) });
  const theirs = proposal({ nonce: 40, txHash: '0x' + 'bb'.repeat(32) });
  const v = vault(null, { nonce: 40 });
  v.queue = [mine, theirs];
  settleExecuted(v, mine);
  assert.deepEqual(v.queue, [theirs], 'the other proposal at this nonce is left alone');
});

test('a queued proposal keeps its row, gains the eta the vault reported, and still spends the nonce', () => {
  // execute() advances the nonce whether it runs the call or writes the queue
  // entry, so a queued proposal is behind the vault's nonce and fully live — the
  // distinction loadVaultQueue is built around.
  const { settleQueued } = sandbox;
  const tx = proposal({ nonce: 40, eta: 0 });
  const v = vault(tx, { nonce: 40 });
  settleQueued(v, tx, 1791405767, '0x' + 'cd'.repeat(32));
  assert.equal(v.queue.length, 1, 'a queued proposal has not gone anywhere');
  assert.equal(tx.eta, 1791405767, 'and it carries the eta the vault itself reported');
  assert.equal(tx.queueTx, '0x' + 'cd'.repeat(32));
  assert.equal(v.nonce, 41, 'writing the entry is what spent the nonce');
});

test('settling a proposal that is not at the live nonce leaves the nonce alone', () => {
  // executeQueued runs a proposal at its original nonce, long after the vault
  // has moved past it. Advancing on that would invent a nonce the vault never
  // reached, and every companion flow builds against the live one.
  const { settleExecuted } = sandbox;
  const tx = proposal({ nonce: 37 });
  const v = vault(tx, { nonce: 40 });
  settleExecuted(v, tx);
  assert.deepEqual(v.queue, []);
  assert.equal(v.nonce, 40, 'the vault is where it was');
});

test('a cancellation takes its victim off the queue, matched on the digest the vault named', () => {
  // Queued(hash, _, 0) is the vault saying it no longer holds that digest. The
  // cancel proposal and the proposal it killed have to leave together \u2014 settling
  // only the cancel left the dead proposal on screen looking live.
  const { settleCancelled } = sandbox;
  const victim = proposal({ nonce: 40, txHash: '0x' + 'ab'.repeat(32), eta: 123 });
  const other = proposal({ nonce: 41, txHash: '0x' + 'cd'.repeat(32) });
  const v = vault(null, { nonce: 40 });
  v.queue = [victim, other];
  // Cased the other way on purpose: a digest is the same digest however it is
  // spelled, and the vault's log is not obliged to match the row's casing.
  settleCancelled(v, ('0x' + 'AB'.repeat(32)));
  assert.deepEqual(v.queue, [other], 'the cancelled proposal is gone, the unrelated one is not');
  assert.equal(v.nonce, 40, 'a cancellation is not an execution and spends no nonce');
});

test('a cancellation naming a proposal this queue never held changes nothing', () => {
  // A cancel can be aimed at a digest this client has no row for. That is not an
  // error and must not disturb the rows it does have.
  const { settleCancelled } = sandbox;
  const tx = proposal({ nonce: 40, txHash: '0x' + 'ab'.repeat(32) });
  const v = vault(tx, { nonce: 40 });
  settleCancelled(v, '0x' + 'ff'.repeat(32));
  assert.deepEqual(v.queue, [tx]);
  settleCancelled(v, null);
  assert.deepEqual(v.queue, [tx], 'and neither does a cancellation with no hash at all');
});

test('the demo never asks a chain whether the demo account has code', () => {
  // getYou() answers DEMO_YOU there, and there is no chain behind it to ask —
  // cannotSign would fire a getCode against whatever network the app happened to
  // be pointed at, for an address that does not exist on it.
  vault(proposal());
  sandbox.S.demoMode = true;
  let asked = false;
  const real = sandbox.cannotSign;
  sandbox.cannotSign = (...a) => { asked = true; return real(...a); };
  try {
    draw();
    assert.equal(asked, false, 'the demo has no chain to answer this');
  } finally { sandbox.cannotSign = real; sandbox.S.demoMode = false; }
});

// ── every other state a card can be in ────────────────────────────

test('a proposal you have already signed offers only to undo that', () => {
  vault(proposal({ approvals: { [YOU]: true, [THEM]: false } }));
  const html = draw();
  assert.match(html, /doUnsign\(0,'proposal:[^']+'\)/);
  assert.doesNotMatch(html, /doSign\(0,'proposal:[^']+'\)/, 'there is nothing left for you to sign');
});

test('a proposal at quorum is submitted, not signed again', () => {
  vault(proposal({ approvals: { [YOU]: true, [THEM]: true } }));
  const html = draw();
  assert.match(html, /doSubmit\(0,'proposal:[^']+'\)/);
});

test('a matured proposal offers execute, and the cancel it can still be stopped with', () => {
  vault(proposal({ eta: Math.floor(Date.now() / 1000) - 60, approvals: { [YOU]: true, [THEM]: true } }));
  const html = draw();
  assert.match(html, /doExecute\(0,'proposal:[^']+'\)/);
  assert.match(html, /doCancel\(0,'proposal:[^']+'\)/, 'the brake is offered right up to the moment it runs');
});

test('a vault with no executor says so rather than offering a cancel that cannot work', () => {
  // canForwardCancel: a cancel routes through TimelockExecutor.forward(), and a
  // call to an address holding no code does not revert — it mines, reports
  // success, and cancels nothing.
  vault(proposal({ eta: Math.floor(Date.now() / 1000) + 3600, approvals: { [YOU]: true, [THEM]: true } }),
    { executor: sandbox.viem.zeroAddress, isTimelockExecutor: false });
  const html = draw();
  assert.doesNotMatch(html, /doCancel\(0,'proposal:[^']+'\)/);
  assert.match(html, /CANNOT CANCEL/);
});

test('an empty queue is a resting state, not an error', () => {
  vault(null);
  const html = draw();
  assert.match(html, /NO PENDING TRANSACTIONS/);
});

test('no vault at all still draws the page that offers to make one', () => {
  sandbox.S.vaults = [];
  const html = renderDash(null, false);
  assert.match(html, /CREATE VAULT/);
});

// ── the rows below the queue ──────────────────────────────────────

test('every owner is listed, whether or not they have signed', () => {
  vault(proposal({ approvals: { [YOU]: true, [THEM]: false } }));
  const html = draw();
  assert.ok(html.includes(YOU), 'you are in the roster');
  assert.ok(html.includes(THEM), 'and so is the owner being waited on');
  assert.match(html, /1 AWAITING/, 'the owner holding it up is named as such');
});

// ── how many times it asks ────────────────────────────────────────

test('each proposal is judged once per paint, however many owners are looking at it', () => {
  // txSt is a pure function of (proposal, vault) and the vault does not change
  // mid-render, but it was being called from three places: the pass that counts
  // work across every vault, again on the card, and again once per OWNER in the
  // signers roster. That last one is the expensive shape — O(owners x queue)
  // calls, each of which counts signatures with Object.values(approvals) and is
  // therefore itself O(owners), so the roster alone was O(owners squared x
  // queue) on a page that repaints on every poll tick.
  //
  // Counted rather than timed: a timing assertion on a shared runner is a flake,
  // and the claim worth pinning is not "it is fast" but "it does not ask the
  // same question again for every owner".
  const owners = Array.from({ length: 12 }, (_, i) =>
    ({ addr: '0x' + String(i + 1).padStart(40, '0'), label: '', you: i === 0 }));
  const queue = Array.from({ length: 6 }, (_, i) => proposal({
    nonce: 40 + i,
    approvals: Object.fromEntries(owners.map(o => [o.addr, false])),
  }));
  vault(null, { owners, ownerCount: owners.length, threshold: 2, queue });

  const real = sandbox.txSt;
  let calls = 0;
  sandbox.txSt = (tx, v) => { calls++; return real(tx, v); };
  try { draw(); } finally { sandbox.txSt = real; }

  assert.equal(calls, queue.length,
    `txSt ran ${calls} times for ${queue.length} proposals and ${owners.length} owners — the answer is being recomputed per owner`);
});

test('the roster still says which owners the queue is waiting on', () => {
  // The counting test above would also pass if the roster stopped asking
  // altogether, so the thing it optimises has to be asserted separately.
  const A = '0x' + '1'.repeat(40), B = '0x' + '2'.repeat(40);
  const owners = [{ addr: A, label: '', you: true }, { addr: B, label: '', you: false }];
  vault(null, {
    owners, ownerCount: 2, threshold: 2,
    queue: [proposal({ nonce: 40, approvals: { [A]: true, [B]: false } })],
  });
  const html = draw();
  assert.match(html, /1 AWAITING/, 'the owner holding the queue up is no longer named');
  assert.match(html, /1\/1 SIGNED/, 'the owner who has signed lost their standing');
});

test('the reject confirmation is armed per vault, not per nonce', () => {
  // Arming REJECT on one vault's #12 and then pressing REJECT on ANOTHER
  // vault's #12 used to find the guard already armed and fire on the first
  // press, skipping the confirmation entirely and burning a live nonce on a
  // no-op. Every other press-again guard in the app is keyed by identity; this
  // one was keyed on a number two vaults can both have.
  const A = { address: '0xaaaa000000000000000000000000000000000001' };
  const B = { address: '0xbbbb000000000000000000000000000000000002' };
  sandbox.S.vaults = [A, B];
  const kA = sandbox.rejectArmKey(0, 12);
  const kB = sandbox.rejectArmKey(1, 12);
  assert.notEqual(kA, kB, 'the same nonce on two vaults produced one key');
  assert.equal(kA, sandbox.rejectArmKey(0, 12), 'the key must be stable for one vault and nonce');
  assert.notEqual(sandbox.rejectArmKey(0, 12), sandbox.rejectArmKey(0, 13),
    'two nonces on one vault produced one key');
  sandbox.S.vaults = [];
});
