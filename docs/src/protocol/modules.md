# Modules

`src/mods/` holds six module contracts. Each is a **singleton**: deployed once,
serving every multisig, with all per-wallet state keyed by `msg.sender`. A wallet
opts in by making itself the caller — through
[`createWithCalls`](deployment.md#deploying-with-module-setup) at birth, or through
`execute` afterwards — and by setting the module as its `executor`.

Only `TimelockExecutor` has a canonical deployment; the other five are reference
implementations, meant to be read as patterns and deployed by whoever needs them.

| Module              | Role                                       | Safe/Zodiac equivalent            |
|---------------------|--------------------------------------------|-----------------------------------|
| `TimelockExecutor`  | Executor                                   | — (cancel, forward, accelerate)   |
| `AllowlistGuard`    | Pre-guard (vanity `0x1111` prefix)         | Zodiac TransactionGuard           |
| `SpendingAllowance` | Executor                                   | Safe AllowanceModule              |
| `SocialRecovery`    | Executor                                   | Safe SocialRecoveryModule         |
| `DeadmanSwitch`     | Post-guard + executor (vanity `0x1111` suffix) | Zodiac Dead Man's Switch      |
| `HashSigExecutor`   | Executor (experimental)                    | —                                 |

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

## HashSigExecutor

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
configure(Key[] keys, uint16 threshold, uint32 delay)                       // called by the wallet
execute(address multisig, address target, uint256 value, bytes data, Sig[] sigs)
executeQueued(address multisig, address target, uint256 value, bytes data, uint32 nonce)  // anyone, once mature
cancel(address multisig, bytes32 hash, Sig[] sigs)                          // threshold sigs, or the wallet
```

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
  counter from the chain.

The module **cannot see signatures that never reached the chain**. If one owner
signs a proposal that another proposal beats to the nonce, that signature is
public but its leaf is unburned. Signing anything else with the same leaf would
then hand out two signatures for it. The signer's rule is therefore:

> Persist the next leaf index **before** releasing a signature. Treat a leaf as
> spent once any signature made with it has left the device, whatever
> `isLeafUsed` says.

### Delay and cancel

An executor bypasses the wallet's own timelock. To avoid losing that protection,
the module has a delay of its own. With `delay != 0`, `execute` queues and
`executeQueued` runs the call once it matures; anyone may submit it. Set the
module delay at least as long as the wallet's.

`cancel` is immediate and works whatever the delay. It takes threshold
signatures over the cancel digest, or a call from the wallet itself. `configure`
keeps the nonce and does **not** clear the queue. When rotating away from a
compromised key, cancel its queued entries explicitly.

Key rotation goes through the module itself: `execute(multisig, module, 0,
configure(...))`. So rotation is subject to the module delay.

### Closing the ECDSA path

Installing the module does not by itself make a wallet quantum-safe. The
wallet's ECDSA owners can still sign `Multisig.execute`. To leave hash-based
signatures as the only way in, rotate the owner set to a single address that has
no private key, with threshold 1. The module's own address works. Do this in one
`batch` through the module:

```solidity
addOwner(module); setThreshold(1); removeOwner(...); removeOwner(...)
```

Keep that owner set for as long as the module is the executor. Moving the
executor away without restoring real owners in the same batch leaves the wallet
with no working path. EIP-7702 accounts cannot be locked this way, because the
EOA key behind them stays an ECDSA key.

### Costs

These figures come from `test_gas_twoOfThree`: height 3, 2-of-3, cold storage.

| | |
|---|---|
| Signature size | ~2.4 KB per signer (`67 + 3 + height` words) |
| Module call, 2-of-3 | ~232k gas, plus ~39k calldata gas per signature |
| Verification | ~75k gas per signature, plus a 22k SSTORE for the first leaf burned in each 256-leaf bitmap word |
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
