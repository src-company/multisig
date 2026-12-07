'use strict';
// The #<chain>/<vault>/propose/<calls> link: parsed by parseDeepLink, decoded by
// decodeProposeLink. Lifted out of dapp/index.html the way cxargs.test.js does,
// with the shipped ethers bundle, so the address and unit handling under test is
// the browser's.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SRC = fs.readFileSync(path.join(__dirname, '..', 'dapp', 'index.html'), 'utf8');
const LINES = SRC.split('\n');
function grab(name) {
  const asConst = LINES.findIndex(l => l.startsWith(`const ${name} `) || l.startsWith(`const ${name}=`));
  if (asConst !== -1) return LINES[asConst];
  const start = LINES.findIndex(l => l.startsWith(`function ${name}(`));
  if (start === -1) throw new Error(`proposelink.test.js: '${name}' is no longer in dapp/index.html.`);
  let end = start + 1;
  while (end < LINES.length && !LINES[end].startsWith('}')) end++;
  return LINES.slice(start, end + 1).join('\n');
}

const NEEDED = ['WNS_CHAIN_ID', 'WNS_NAME_RE', 'MEGA_CHAIN_ID', 'MEGA_SUFFIX_RE', 'MEGA_NAME_RE',
  'BASE_CHAIN_ID', 'BASE_NAME_RE', 'BASE_LINK_RE', 'PROPOSE_MAX_CALLS', 'parseDeepLink', 'decodeProposeLink'];
const sandbox = {
  console: { ...console, warn() {}, error() {} },
  TextEncoder, TextDecoder, URL, setTimeout, clearTimeout, atob,
  crypto: globalThis.crypto,
  CHAINS: { 1: {}, 8453: {} },
};
sandbox.globalThis = sandbox;
sandbox.window = sandbox;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'dapp', 'ethers.slim.min.js'), 'utf8'), sandbox);
vm.runInContext(NEEDED.map(grab).join('\n') + '\n' + NEEDED.map(n => `globalThis[${JSON.stringify(n)}] = ${n};`).join('\n'), sandbox);
const { parseDeepLink, decodeProposeLink } = sandbox;

const VAULT = '0x2211d1D0020DAEA8039E46Cf1367962070d77DA9';
const TO = '0x000000000000000000000000000000000000dEaD';
const enc = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');

test('a propose segment rides on an address or a name, and cannot share a link with /tx/', () => {
  const p = enc([{ to: TO }]);
  const a = parseDeepLink(`1/${VAULT}/propose/${p}`);
  assert.equal(a.chainId, 1); assert.equal(a.propose, p); assert.equal(a.nonce, null);
  assert.equal(parseDeepLink(`vault.id.wei/propose/${p}`).propose, p);
  assert.equal(parseDeepLink(`1/${VAULT}`).propose, null);
  assert.equal(parseDeepLink(`1/${VAULT}/tx/7`).propose, null);
  assert.equal(parseDeepLink(`1/${VAULT}/tx/7/propose/${p}`), null);
  assert.equal(parseDeepLink(`1/${VAULT}/propose/`), null);
  assert.equal(parseDeepLink(`1/${VAULT}/propose/a+b=`), null, 'base64url only');
});

test('calls decode to checksummed targets, wei as BigInt and lowercase data, with defaults', () => {
  const calls = decodeProposeLink(enc([{ to: TO.toLowerCase(), value: '1000000000000000000', data: '0xA9059CBB' }, { to: TO }]));
  assert.equal(calls.length, 2);
  assert.equal(calls[0].to, TO);
  assert.equal(calls[0].value, 10n ** 18n);
  assert.equal(calls[0].data, '0xa9059cbb');
  assert.equal(calls[1].value, 0n);
  assert.equal(calls[1].data, '0x');
});

test('anything malformed is refused with a reason, never partly filled in', () => {
  const bad = (v, re) => assert.throws(() => decodeProposeLink(typeof v === 'string' ? v : enc(v)), re);
  bad('!!!', /UNREADABLE/);
  bad({ to: TO }, /NO CALLS/);
  bad([], /NO CALLS/);
  bad(Array(65).fill({ to: TO }), /MORE THAN 64/);
  bad([null], /CALL 1 IS NOT AN OBJECT/);
  bad([{ to: '0x1234' }], /CALL 1: TARGET/);
  bad([{ to: TO }, { to: 'vault.eth' }], /CALL 2: TARGET/);
  bad([{ to: TO, value: 1 }], /VALUE/);
  bad([{ to: TO, value: '1.5' }], /VALUE/);
  bad([{ to: TO, value: (1n << 256n).toString() }], /VALUE/);
  bad([{ to: TO, data: '0x123' }], /DATA/);
  bad([{ to: TO, data: 'a9059cbb' }], /DATA/);
});
