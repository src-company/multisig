# Modules

`src/mods/` holds seven module contracts, plus the signature verifiers in `src/mods/verifiers/`. Each is a **singleton**: deployed once,
serving every multisig, with all per-wallet state keyed by `msg.sender`. A wallet
opts in by making itself the caller — through
[`createWithCalls`](deployment.md#deploying-with-module-setup) at birth, or through
`execute` afterwards — and by setting the module as its `executor`.

Only `TimelockExecutor` has a canonical deployment; the others are reference
implementations, meant to be read as patterns and deployed by whoever needs them.

| Module              | Role                                       | Safe/Zodiac equivalent            |
|---------------------|--------------------------------------------|-----------------------------------|
| `TimelockExecutor`  | Executor                                   | — (cancel, forward, accelerate)   |
| `AllowlistGuard`    | Pre-guard (vanity `0x1111` prefix)         | Zodiac TransactionGuard           |
| `SpendingAllowance` | Executor                                   | Safe AllowanceModule              |
| `SocialRecovery`    | Executor                                   | Safe SocialRecoveryModule         |
| `DeadmanSwitch`     | Post-guard + executor (vanity `0x1111` suffix) | Zodiac Dead Man's Switch      |
| `PQExecutor`        | Executor (experimental, post-quantum)      | —                                 |
| `HashSigExecutor`   | Executor (superseded by `PQExecutor`)      | —                                 |

Every one of them holds the [executor's full authority](executor.md#the-bypass)
while installed.

## TimelockExecutor

Live at
[`0x00000000a72A30AdBf38e14d36BCE2610ec3973F`](https://contractscan.xyz/contract/0x00000000a72A30AdBf38e14d36BCE2610ec3973F).
This is the default executor, and the one the [interface](../dapp/overview.md)
installs.

Its design idea is to reuse the wallet's own signatures. It verifies against the
**same EIP-712 `Execute` digest at the wallet's live nonce**, so the signatures a
client already collects for `Multisig.execute()` work here with no new signing UX,
and the choice of route is made at submission time rather than at signing time.

```solidity
forward(address multisig, address target, uint256 value, bytes data, bytes sigs)
```

`forward` counts the signatures it requires, verifies them itself, and then calls
`multisig.execute(target, value, data, "")` — with empty `sigs`, because the wallet
skips verification for its executor. The module enforces its own rules; the wallet
only ever sees a trusted caller.

How many signatures it requires depends on what is being asked:

| Signatures collected           | Action              | Route                                                |
|--------------------------------|---------------------|------------------------------------------------------|
| `threshold`                    | Normal execute      | `Multisig.execute()` — queues under the timelock     |
| `threshold`, targeting `cancelQueued` | Cancel a queued tx | `TimelockExecutor.forward()` — cancels immediately |
| `ownerCount` (all owners)      | Immediate execute   | `TimelockExecutor.forward()` — bypasses the timelock |
| `ownerCount`, targeting `executeQueued` | Accelerate a queued tx | `TimelockExecutor.forward()` — consumes the queued entry |

The asymmetry is deliberate. **Cancel is always available** at threshold: it is a
defensive action, and taking the brake away from a quorum that could have signed
the transaction in the first place buys nothing. **Forward and accelerate require
`enableForward(true)`**, because the timelock is a security boundary and should
only be bypassable when the wallet explicitly opts in.

A useful consequence of verifying at the live nonce: signatures accrue toward the
faster route. Collect `threshold` and a proposal is queueable; if a further owner
signs the same proposal before it is submitted, it becomes instantly executable,
with nobody re-signing.

Two caveats:

- **Where `threshold == ownerCount` there is no escalation.** On a 2-of-2 or 3-of-3
  every quorum is already unanimous, so the same bundle can queue *or* execute
  immediately at the submitter's choice, and the delay becomes the default route
  rather than a guarantee. Legitimate if that is what you want. Cancellation is
  unaffected.
- **A shared digest means a shared bundle.** Because `forward` authorises against
  the wallet's own digest, a bundle collected for one route is valid for the other.
  See [route substitution](security.md#route-substitution).

> **Warning:** do not deploy `TimelockExecutor` at a vanity `0x1111` address. The
> wallet's guard hook would call into it with a signature bundle it does not
> accept, and revert.

## AllowlistGuard

A pre-transaction guard that whitelists `(target, selector)` pairs. Deploy at an
address with a leading `0x1111` so the wallet calls it before execution.

```solidity
set(address target, bytes4 sel, bool ok)     // called by the wallet
```

Three behaviours to know:

- **Calls to the guard itself always pass.** `execute` returns early when
  `target == address(this)`, so owners can still reconfigure the allowlist after
  the guard is active — otherwise activating a guard with an empty allowlist would
  be terminal.
- **Plain ETH transfers need `bytes4(0)` allowlisted.** Empty calldata has no
  selector, and the guard reads it as `bytes4(0)` rather than exempting it.
- Calldata shorter than 4 bytes is likewise treated as `bytes4(0)`.

## SpendingAllowance

An executor that grants one spender a periodic **ETH** allowance, so routine
payments do not need a signature round.

```solidity
configure(address spender, uint128 allowance, uint32 period)   // called by the wallet
spend(address multisig, address to, uint128 amount)            // called by the spender
```

The period is a lazy reset, not a schedule: the first `spend` at or after
`lastReset + period` zeroes the counter and restarts the window from that moment.
`period` must be non-zero. ERC-20 allowances are not covered — this module moves
native ETH only.

## SocialRecovery

An executor with its own guardian set and its own delay, independent of the
wallet's.

```solidity
setDelay(uint32 delay)                       // called by the wallet, first
setGuardian(address guardian, bool active)   // called by the wallet
propose(address multisig, address target, uint256 value, bytes data)   // guardian
finalize(address multisig, address target, uint256 value, bytes data)  // anyone
cancel(address multisig)                                              // guardian
```

Guardians propose an arbitrary call — typically a `batch` that rotates owners —
wait out the module's delay, then finalise. Details worth noting:

- **`setDelay` must come before `setGuardian`.** Activating a guardian requires a
  non-zero delay to already be set, so a guardian can never be added into an
  instant-recovery configuration by accident.
- One proposal at a time per wallet. A new `propose` is refused until the current
  one matures, at which point it replaces it.
- `finalize` is permissionless once mature, but the arguments must hash to the
  pending commitment.
- Any guardian can `cancel`, unilaterally.

## DeadmanSwitch

A post-guard *and* executor that lets a beneficiary sweep the wallet's ETH after a
period of inactivity.

```solidity
configure(address beneficiary, uint256 timeout)   // called by the wallet
claim(address multisig)                           // called by the beneficiary
```

Deploy at an address with a trailing `0x1111`, so every wallet execution calls the
post-hook and resets the heartbeat. `configure` enforces this: it reverts unless
the contract's own address carries the marker, which stops a wallet arming a switch
whose heartbeat will never be fed.

`claim` sweeps the wallet's **entire ETH balance** to the beneficiary and reverts
while the balance is zero. Tokens are not swept.

## PQExecutor

> **Experimental.** Reviewed by AI pipelines; not formally verified.

An executor module that authorizes a wallet's actions with hash-based
(post-quantum) signatures: SLH-DSA-SHA2-128s, FIPS 205. In hybrid mode every
action also needs the owners' ECDSA signatures.

| Contract | Address (Ethereum and Sepolia) |
|---|---|
| `PQExecutor` | `0x00000030d983b5fB0C3d5A5554C9Ae0E77D95416` |
| `SlhDsaSha2_128sVerifier` | `0x837022dC1B516D91b3265b98E2d8aD4CF2d37b7a` |

Built with solc 0.8.39, Osaka, 9,999,999 runs (`FOUNDRY_PROFILE=pq`). Earlier
PQExecutor deployments at other addresses are retired: do not use them.

The contract's NatSpec is the specification, and
[the review response](https://github.com/src-company/multisig/blob/main/audit/report-mythos-pq-round3.md)
records what changed and why. Things to know before using it:

- **Locked means locked.** Once PQExecutor is a wallet's only owner, the wallet
  acts only through it. Switching the executor away without first handing
  ownership to someone else freezes the wallet. A locked wallet cannot produce
  ERC-1271 signatures.
- **Keys live with the signers.** Losing keys below the threshold is
  unrecoverable. Export backups.
- **Upgrade before keys are compromised.** An attacker who already holds an
  unlocked wallet's owner keys can queue transactions ahead of a lock. For
  anything valuable, create a wallet that is locked from birth.
- **Release key rotations yourselves.** Releases are permissionless.
- **Gas.** A 12-signature transfer uses about 13.5M gas, under the 2^24
  per-transaction cap. An *immediate* change that also writes many new keys can
  exceed it (12 post-quantum + 32 ECDSA signatures expanding to 32 keys does):
  give the wallet a timelock so authorization and execution are separate
  transactions, or use a threshold of 11 or less. After Glamsterdam, state gas
  is charged on top, and deployments and configuration need larger gas limits.
- **SLH-DSA only.** The app offers no other scheme. One-time-key schemes need
  signer-side index management and are not recommended.

## HashSigExecutor

> **Superseded by `PQExecutor`.** Kept as the externally reviewed reference;
> it will not be deployed. The sections below describe its behaviour, most of
> which `PQExecutor` shares. The differences are listed above.

> **Experimental.** Not audited and not deployed. Read it as groundwork for
> moving wallets off elliptic curves, not as a module to put funds behind yet.

An executor that authorises execution with **hash-based signatures** in place of
ECDSA. Its security rests only on keccak256, which Ethereum already depends on.
It does not rest on the elliptic-curve discrete log, which a large quantum
computer would break and which an unexpected mathematical advance could weaken.
This follows the Ethereum Foundation's
[PQAI direction](https://blog.ethereum.org/2026/11/23/pqai-0): prefer the most
conservative assumptions, and replace elliptic curves with hash-based
cryptography.

```solidity
configure(Key[] keys, uint16 threshold, uint32 delay,
          address[] ecdsaSigners, uint16 ecdsaThreshold)                    // called by the wallet
execute(address multisig, address target, uint256 value, bytes data, Sig[] sigs, bytes ecdsa)
executeQueued(address multisig, address target, uint256 value, bytes data, uint32 nonce)  // anyone, once mature
cancel(address multisig, bytes32 hash, Sig[] sigs, bytes ecdsa)             // module queue: threshold sigs, or the wallet
cancelWallet(address multisig, bytes32 txHash, Sig[] sigs, bytes ecdsa)     // wallet's own queue: threshold sigs
effectiveDelay(address multisig)                                            // max(module delay, wallet delay)
```

A wallet configures at most 32 keys. Each signature is about 2.4 KB, so a
full-threshold bundle at that size is about 78 KB, under the 128 KB public
mempools relay. A threshold no transaction can carry would brick a locked-down
wallet.

### Scheme

The scheme is XMSS-style. Each signer's public key is a `(seed, root, height)`
triple. `root` is the root of a Merkle tree over `2^height` Winternitz one-time
keys:

- **WOTS, w = 16.** 64 message digits plus a 3-digit checksum make 67 hash
  chains of 15 steps, each value 32 bytes.
- **Tweakable keccak256.** Every hash takes the key's public `seed` and an
  address word that encodes the hash's role, leaf, chain and step. This follows
  the SPHINCS+ "simple" construction: an attacker working on many keys or leaves
  at once gets no advantage.
- **Randomised message hash.** `md = keccak256(abi.encode(r, seed, root, leaf, digest))`.
  `r` is chosen per signature, so the scheme relies on keccak's second-preimage
  resistance, not on its collision resistance.

The exact hash layout is in the contract's header comment. The test suite
includes a reference signer (`HashSigSigner` in `test/HashSigExecutor.t.sol`),
written from that spec independently of the verifier's assembly.

The digest is EIP-712, under the module's own domain (`HashSigExecutor`, version
`1`). It covers the wallet, target, value, data hash and a **per-wallet module
nonce**. It is not the wallet's `Execute` digest: these signatures cannot be
replayed against `Multisig.execute`, and ECDSA bundles cannot be replayed here.
Cancels sign a separate `HashSigCancel(multisig, hash)` digest.

### Signers must keep state

A one-time key that signs two different messages leaks enough of its secret for
an attacker to forge a third. The module does two things about this:

- It **burns every leaf it verifies**, in a bitmap keyed by `root`. A replayed
  bundle, or an honest second message on a used leaf, reverts with `LeafUsed`.
  The bitmap is shared by every wallet that registers the same key, and a failed
  verification burns nothing.
- `isLeafUsed(root, leaf)` exposes the bitmap, so a signer can recover a lost
  counter from the chain. The bitmap is per chain. A key used on several chains
  (the module and wallet have the same address on each) must be checked on all
  of them, and is safer not shared across chains at all.

The module **cannot see signatures that never reached the chain**. If one owner
signs a proposal that another proposal beats to the nonce, that signature is
public but its leaf is unburned. Signing anything else with the same leaf would
then hand out two signatures for it. The signer's rule is therefore:

> Persist the next leaf index **before** releasing a signature. Treat a leaf as
> spent once any signature made with it has left the device, whatever
> `isLeafUsed` says.

### Delay and cancel

An executor bypasses the wallet's own timelock. So that installing this module
never shortens the exit window the timelock promises, `execute` waits for the
**longer** of the module's own delay and the wallet's `delay()`. You can read it
with `effectiveDelay(multisig)`. A module configured with no delay on a wallet
with a two-day timelock still waits two days. When the effective delay is
non-zero, `execute` queues and `executeQueued` runs the call once it matures;
anyone may submit it.

Changing the wallet's delay through the module is itself a queued action. It
waits out the delay in force when it was queued, as it would through the
wallet.

Both cancels are immediate, whatever the delay, and both refuse an entry that
is not queued, so a late cancel fails loudly instead of looking like a success.

- **`cancel`** clears this module's queue. It takes threshold signatures over
  `HashSigCancel`, or a call from the wallet itself.
- **`cancelWallet`** clears the **wallet's own** timelock queue. It takes
  threshold signatures over `HashSigCancelWallet` and calls nothing but the
  wallet's `cancelQueued`.

The module takes the executor slot that `TimelockExecutor` would otherwise hold,
so it has to provide this brake itself. Without it, the only route to
`cancelQueued` would be `execute`, which waits at least the wallet's delay. A
drain queued there by the ECDSA owners, or by whoever holds their keys, would
always mature first (`test_cancelWallet_stopsEcdsaQueuedDrainInTime`).

`configure` keeps the nonce and does **not** clear the queue. When rotating away
from a compromised key, cancel its queued entries explicitly.

Three behaviours match the wallet's own queue and are worth knowing:

- **A failed proposal stays valid until its nonce moves.** If an
  immediately-executed call reverts, the whole transaction reverts, the nonce
  does not advance, and anyone can submit the bundle again later. A queued entry
  whose call reverts stays queued. To retire either, land a different proposal
  at the same nonce, or cancel the queued entry.
- **Queued entries survive uninstalling the module.** Remove the module as
  executor and later reinstall it, and a matured entry from before can run at
  once. `cancel` works while the module is not installed, so clear the queue
  before reinstalling.
- **Two groups that each hold a threshold can cancel each other indefinitely,**
  including each other's key rotations. That is inherent to a single threshold,
  and after lockdown there is no fallback. Choose the threshold accordingly.

Key rotation goes through the module itself: `execute(multisig, module, 0,
configure(...))`. So rotation is subject to the effective delay.

There is no fast path. `TimelockExecutor` lets a unanimous quorum skip the
delay; this module does not. An emergency action waits like any other, and a
dangerous one queued by others is stopped with `cancel`.

### Hybrid mode

With `ecdsaThreshold != 0`, every action also needs that many ECDSA signatures
over the **same digest** as the hash-based signatures. That covers `execute`,
`cancel` and `cancelWallet`. An attacker then has to break both schemes:

- the elliptic curves, which is the quantum risk;
- this hash-based code, which is new code and carries the risk of implementation
  bugs.

So hybrid is never weaker than either scheme alone. It is the recommended
posture for as long as ECDSA is still sound.

- **The ECDSA set lives in the module, not the wallet.** If the module just
  required the wallet's own owners as well, they could still act alone through
  `Multisig.execute`, and there would be no AND at all. A module-held set lets
  the wallet be locked down (below) and still demand both.
- **Signatures are 65 bytes each** (r, s, v), strictly ascending by signer.
  `v = 0` marks the transaction sender, with its address in the first word, so a
  smart account can take part by submitting. Ordinary wallets sign the typed
  data with `eth_signTypedData_v4`. `HashSig.executeTypedData` (and the cancel
  variants) give the structure, and `HashSig.packEcdsa` packs the results.
- **Cancels need both too.** If either scheme alone could cancel, an attacker who
  broke just that one could block honest actions indefinitely.
- **Leaving hybrid mode is a `configure` through the module, so it needs both
  kinds of signature.** Do it if ECDSA ever becomes a liability rather than a
  safeguard. A hash-only wallet (`ecdsaThreshold = 0`) must pass empty `ecdsa`.

The ECDSA set holds at most 32 signers. Hybrid adds about 5k gas per ECDSA
signature.

**Recommended transition posture:** lock the wallet down, and run the module in
hybrid mode. The wallet's own ECDSA owners can then no longer act alone, and no
single broken scheme moves funds (`test_hybrid_withLockdown`).

### Closing the ECDSA path

Installing the module does not by itself make a wallet quantum-safe. The
wallet's ECDSA owners can still sign `Multisig.execute`. To leave hash-based
signatures as the only way in, rotate the owner set to a single address that has
no private key, with threshold 1. The module's own address works. Do this in one
`batch` through the module, and **cancel every entry in the wallet's own queue
in the same batch**:

```solidity
addOwner(module); setThreshold(1); removeOwner(...); removeOwner(...);
cancelQueued(h1); cancelQueued(h2); ...   // every pending wallet-queue entry
```

Entries queued in the wallet *while* the lockdown itself waits out its delay can
be cancelled with `cancelWallet`.

The cancels matter because the wallet's `executeQueued` does not re-check
signatures. A transaction the ECDSA owners queued before lockdown would still run
after it. `test_lockdown_pendingEcdsaQueueSurvivesUnlessCancelled` shows the
hazard and `test_lockdown_cancelsPendingEcdsaQueue` shows the fix.

After lockdown every ECDSA route is closed: `execute` with signatures, `execute`
as sender, `approve`, and ERC-1271 `isValidSignature`
(`test_lockdown_ecdsaPathClosed`). Losing ERC-1271 is the cost: the wallet can
no longer sign off-chain messages such as Permit2-style orders.

Keep that owner set for as long as the module is the executor. Moving the
executor away without restoring real owners in the same batch leaves the wallet
with no working path.

Two limits remain:

- **Address strength.** The keyless owner is an Ethereum address. Forging a key
  for it would take a 160-bit preimage search, about 2^80 quantum work with an
  elliptic-curve multiplication per guess. That is practical safety, but below
  the 128-bit level of the signatures themselves.
- **EIP-7702 accounts cannot be locked down.** The EOA key behind them stays an
  ECDSA key.

### What this does and does not address

The design follows the EF's [PQAI](https://blog.ethereum.org/2026/11/23/pqai-0)
priorities: conservative assumptions, and hash-based cryptography in place of
elliptic curves. Here is how it measures up.

- **Elliptic curves broken by quantum computers or new maths:** addressed for
  this wallet's authorisation, but only after lockdown. Before lockdown, the
  module adds nothing against this threat. Ethereum's consensus signatures are
  out of scope; if they fail, no wallet design helps.
- **Bugs in the new code itself:** hybrid mode means a flaw in the hash-based
  path alone cannot move funds while ECDSA stands.
- **Conservative assumptions:** keccak256 only, with 256-bit chains and
  domain-separated hashes. Two caveats:
  - The construction is custom, built on keccak for gas. It is not standard
    XMSS (RFC 8391) or LMS, which use SHA-256 or SHAKE and have more scrutiny
    behind them.
  - The EIP-712 digest still relies on keccak's collision resistance, as
    Ethereum does throughout.
- **Implementation bugs found faster than review:** partly addressed, and this
  is where most of the remaining risk sits. The verifier is assembly and the
  browser signer has its own keccak. What exists:
  - a written spec;
  - a Solidity reference signer written from it;
  - cross-language test vectors at heights 0, 1, 3 and 5;
  - differential fuzzing of the assembly against plain Solidity on arbitrary
    inputs (`HashSigDifferentialTest`);
  - JS keccak checked against ethers.

  What is still missing: an external audit and formal verification of the
  verifier against its spec. Both are required before mainnet.
- **A migration path users can follow:** in progress. The signer enforces the
  rules below, but the interface and database support do not exist yet.

### Signer rules

`dapp/hashsig.js` enforces what it can:

- **Persist before signing.** `sign` saves the advanced counter before it
  computes anything. `persist(key, expectedNext)` receives the counter it
  expects to replace; storage should compare-and-swap on it, which stops two
  tabs from handing out the same leaf.
- **No stale or concurrent use within a page.** Signing with an old copy of a
  key, or twice at once, is refused.
- **Rotation reserve.** The last `reserve(key)` leaves (16 at height 10) are kept
  for rotation. Ordinary signing stops at the reserve, and the `configure` that
  rotates keys is signed with `{ rotation: true }`. A locked-down wallet whose
  keys are all exhausted can never authorise anything again. `status(key)`
  reports `low` and `mustRotate` for the interface to warn on.
- **Refuse corrupt state.** A key with a malformed counter or a tree that does
  not match its root is refused before any leaf is spent.
- **Self-check.** Every signature is verified before it is returned.

What it cannot enforce:

- **One device per key.** Two copies of a key are two counters. They will
  eventually sign different messages with the same leaf, and anyone holding both
  signatures can forge a third. Never copy a key between devices or browsers;
  give each device its own key in the wallet's key list.
- **Backups go stale.** A restored key may have a counter behind leaves already
  released. After any restore, run `syncWithChain` and then `skip` a generous
  margin.
- **Browser storage is hot storage.** Anything that can run script on the page
  can read the secret.

### Costs

These figures come from `test_gas_twoOfThree`: height 3, 2-of-3, cold storage.

| | |
|---|---|
| Signature size | ~2.4 KB per signer (`67 + 3 + height` words) |
| Module call, 2-of-3 | ~230–270k gas, plus ~39k calldata gas per signature |
| Hybrid, plus 2 ECDSA | ~10k gas more, plus ~2k calldata gas |
| Verification | ~70–85k gas per signature (it varies with the message's digits), plus a 22k SSTORE for the first leaf burned in each 256-leaf bitmap word |
| Key capacity | `2^height` signatures; `height` ≤ 32 |

ECDSA is far cheaper. Expect this route to cost about 4–5× what an ECDSA
`execute` does, which is the price of not depending on elliptic curves.

The module occupies the single executor slot, so it cannot run alongside
`TimelockExecutor` without a router. Do **not** deploy it at a vanity `0x1111`
address.

### Deploying

`script/DeployHashSigExecutor.s.sol` deploys through SafeSummoner, like the rest
of the suite. The address therefore depends only on the salt and the init code,
and is the same on every chain. The script:

- **Refuses mainnet.** It runs only on Sepolia, Base Sepolia and a local node
  unless `ALLOW_MAINNET=true`.
- **Refuses guard-marked addresses.** It will not deploy to a `0x1111`-marked
  address.
- **Is safe to re-run.** If the predicted address already has code, it does
  nothing.

```bash
# dry run: prints the predicted address, sends nothing
forge script script/DeployHashSigExecutor.s.sol --rpc-url $SEPOLIA_RPC
# broadcast
forge script script/DeployHashSigExecutor.s.sol --rpc-url $SEPOLIA_RPC --broadcast --account <keystore>
```

Set `SALT` (bytes32) to choose a different address.

### Signing in the browser

`dapp/hashsig.js` is the browser signer and verifier. It is not wired into the
interface yet. It defines a `HashSig` global next to the vendored ethers:

```js
const key = HashSig.generate({ height: 10 });        // 1024 signatures, ~6 s
HashSig.publicKey(key);                              // { seed, root, height } for configure()
const { sig, key: next } = await HashSig.sign(key, digest, {
  keyIndex,                                          // position in the wallet's key list
  persist: async (k) => save(k),                     // awaited BEFORE the signature exists
});
HashSig.verify(HashSig.publicKey(key), digest, sig); // off-chain mirror of the contract
HashSig.executeDigest({ chainId, module, multisig, target, value, data, nonce });
```

`sign` awaits `persist` with the advanced counter before it computes anything.
If `persist` throws, no signature exists. `syncWithChain` moves the counter
past leaves the chain reports burned. `skip` adds a safety margin after
restoring from a backup.

A key is plain JSON, about 140 KB at height 10. Most of that is the cached
public tree. Its `secret` field is the only secret.

`test/fixtures/hashsig-vector.json` keeps the two implementations in step:

- `test/hashsig.test.js` regenerates it from the JS signer and requires the
  committed file to match.
- `test/HashSigVectors.t.sol` checks it against the contract's digests, against
  the Solidity reference signer, and against the on-chain verifier.

## Reference

Generated per-contract APIs for all of these are in the
[Contract Reference](../reference.md).
