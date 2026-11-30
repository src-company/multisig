# HashSigExecutor Internal Review

**Date:** 2026-11-30
**Target:** `src/mods/HashSigExecutor.sol`, its composition with `src/Multisig.sol`, and the browser signer `dapp/hashsig.js`
**Method:** independent adversarial review by a separate agent with no access to the author's reasoning, following `.claude/skills/solidity-auditor`. Every finding at Medium or above needed a passing proof-of-concept test. The author's own pass on how the module fits the timelock ran alongside it.
**Solidity:** 0.8.34
**Status:** experimental and unaudited. This document is the starting point for external review.

---

## Scope

| File | Description |
|---|---|
| `src/mods/HashSigExecutor.sol` | Singleton executor. A threshold of hash-based signatures authorises wallet calls. XMSS-style: WOTS w=16 under a Merkle tree, keccak256 with SPHINCS+-style tweaks. It has its own queue, two immediate cancels, a per-wallet nonce and a per-root used-leaf bitmap. The verifier is inline assembly. |
| `dapp/hashsig.js` | Browser signer and verifier. It includes a hand-written keccak256 and does the stateful leaf management. |
| `script/DeployHashSigExecutor.s.sol` | SafeSummoner CREATE2 deploy. Refuses mainnet and `0x1111`-marked addresses. |

The design, its threat model and its limits are written up in
[`docs/src/protocol/modules.md`](../docs/src/protocol/modules.md#hashsigexecutor),
including what it does and does not address against the EF's PQAI priorities.

---

## Summary

No signature forgery, replay, or execution below threshold was found. One
Medium, in the module's composition with the wallet's timelock, has been fixed,
along with three Lows and one Info. The remaining findings match how the wallet's
own queue already behaves and are documented rather than changed.

| # | Severity | Title | Status |
|---|---|---|---|
| A-1 | Medium | Installing the module could shorten the wallet's timelock | Fixed |
| R-1 | Medium | The wallet's own queue could not be cancelled in time | Fixed |
| R-2 | Low | `cancel` succeeded on entries that were not queued | Fixed |
| R-3 | Low | A failed bundle stays valid until its nonce moves | Documented |
| R-4 | Low | Queued entries survive uninstalling and reinstalling the module | Documented |
| R-5 | Low | The JS signer could hand out one leaf twice under concurrent or stale use | Fixed |
| R-6 | Low | No cap on keys, so a threshold could exceed what one transaction can carry | Fixed |
| S-1 | Low | The JS signer would sign with leaf `NaN` given a corrupt counter | Fixed |
| I-1 | Info | The leaf bitmap is per chain | Documented |
| I-2 | Info | The JS secret derivation and the randomiser shared one input layout | Fixed |
| I-3 | Info | Lockdown removes ERC-1271 | Documented |
| I-4 | Info | Two groups that each hold a threshold can cancel each other | Documented |

A-1 and S-1 came from the author's pass; the rest came from the independent
review.

---

## Findings

### A-1: Installing the module could shorten the wallet's timelock (Medium, fixed)

The executor bypasses the wallet's timelock, and the module originally applied
only its own delay, which `configure` allowed to be zero. Installing it on a
wallet with a two-day timelock therefore removed the exit window that
stakeholders rely on.

**Fix:** `execute` now waits for the longer of the module's delay and the
wallet's `delay()`, as reported by `effectiveDelay`. The wallet's delay is read
through an interface declared inside the module, not added to `IMultisig.sol`.
Changing that shared file would change the metadata, and so the published init
code, of the already-deployed `TimelockExecutor`.

Tests: `test_timelock_walletDelayApplies`, `test_timelock_longerModuleDelayApplies`,
`test_timelock_walletDelayChangeIsItselfTimelocked`.

### R-1: The wallet's own queue could not be cancelled in time (Medium, fixed)

The module takes the executor slot, which removes `TimelockExecutor`, the
wallet's only immediate cancel. The module's `cancel` touched only its own queue.
The one route left to the wallet's `cancelQueued` (`onlySelf`) went through
`execute`, which waits at least the wallet's delay.

So a drain the ECDSA owners queued in the wallet, before lockdown or by whoever
holds their keys, always matured first. That includes a quantum attacker, the
very threat the module exists for. A-1 made this certain rather than
configuration-dependent.

**Fix:** `cancelWallet(multisig, txHash, sigs)` takes threshold signatures over
its own `HashSigCancelWallet` digest, refuses a hash the wallet has not queued,
and calls only `cancelQueued(txHash)` through the executor bypass.

Test: `test_cancelWallet_stopsEcdsaQueuedDrainInTime`. The reviewer's original
PoC showed the drain landing.

### R-2: `cancel` succeeded on entries that were not queued (Low, fixed)

A late cancel, arriving after `executeQueued`, burned leaves and emitted
`Cancelled` as if it had worked.

**Fix:** both cancels revert with `NotQueued`.

Tests: `test_cancel_revertNotQueued`, `test_cancel_revertAfterExecuted`,
`test_cancelWallet_revertNotQueued`.

### R-3: A failed bundle stays valid until its nonce moves (Low, documented)

If the inner call reverts, the nonce bump and the leaf burns revert with it, and
the digest has no deadline. Signers then move on to new leaves while the old
bundle lingers and can be submitted later. This is standard behaviour for nonce
multisigs, and the wallet's own queue behaves the same way.

Documented with the remedy: land another proposal at the same nonce, or cancel
the queued entry. A `deadline` field was considered and left out, to keep the
module no more complex than the wallet it sits on.

### R-4: Queued entries survive uninstalling and reinstalling the module (Low, documented)

Configuration, nonce and queue persist when the module is removed as executor.
After a reinstall, a matured entry from before can run at once.

Documented: `cancel` works while the module is not installed, so clear the queue
before reinstalling.

### R-5: The JS signer could hand out one leaf twice (Low, fixed)

`sign` read `key.next` from the object it was given. Two overlapping calls, or a
caller holding a stale copy of the key, could both sign with the same leaf. Two
messages on one WOTS leaf allow forgery wherever that leaf has not been burned.

**Fix:**

- `sign` records the highest leaf it has handed out for each key root before it
  awaits anything, and refuses stale or concurrent use.
- `persist(key, expectedNext)` lets storage compare-and-swap, which guards
  against several tabs.
- Tests cover overlapping calls, stale copies and a failed persist.

### R-6: No cap on keys (Low, fixed)

Each signature costs about 2.4 KB of calldata and roughly 115k gas. A large
enough threshold cannot fit in one relayable transaction, which would brick a
locked-down wallet.

**Fix:** at most 32 keys. A full-threshold bundle at that size is about 78 KB,
under the 128 KB public mempools relay.

Test: `test_configure_keyCap`.

### S-1: The JS signer would sign with leaf `NaN` (Low, fixed)

A key with a missing or non-integer counter, such as a truncated backup, passed
the exhaustion check because `NaN <= 0` is false.

**Fix:** keys with a malformed counter or a tree that does not match their root
are refused before any leaf is spent. Every signature is also verified before it
is returned.

### I-1 to I-4 (Info)

- **I-1, documented.** The bitmap is per chain. A key used on several chains
  must be checked on each, and is safer not shared across chains.
- **I-2, fixed.** `sk` and `r` now carry distinct tag bytes. Without them, a
  digest below 67 would have made `r` reveal a chain secret.
- **I-3, documented.** After lockdown the wallet has no ERC-1271. That is safe,
  but it is a lost feature.
- **I-4, documented.** Groups that each hold a threshold can cancel each other
  indefinitely, which is inherent to a single threshold.

---

## Checked and found sound

- **WOTS:** digit extraction, the three-nibble checksum (maximum 960) and chain
  completion match the spec, the Solidity reference signer and the JS signer.
  One signature cannot be advanced into a forgery.
- **Domain separation:**
  - the chain, leaf and node address words carry distinct type bytes;
  - their fields cannot overlap, because the leaf index is below 2^32;
  - the hash inputs have distinct lengths;
  - `md` binds `r`, the seed, the root, the leaf index and the digest.
- **Merkle:** path length must equal height and the leaf index must fit, both
  checked before the burn. Heights 0 and 32 behave correctly.
- **Replay:** EIP-712 binds the chain id, the module and the wallet. Execute,
  cancel and wallet-cancel use distinct typehashes, and none of them is the
  wallet's `Execute`.
- **Leaf burn:**
  - a failed verification reverts the burn;
  - registering a victim's key elsewhere cannot burn their leaves;
  - strictly ascending key indexes stop one signer being counted twice.
- **Nonce, queue and reentrancy:** state is updated before every external call,
  and nothing reachable by reentering needs no signatures.
- **Assembly:** scratch memory above the free pointer is used without bumping
  it, and calldata offsets are correct. Differential fuzzing against a
  plain-Solidity rendering of the spec, 2,000 runs on arbitrary inputs, found no
  divergence (`HashSigDifferentialTest`).
- **Cross-implementation:** `test/fixtures/hashsig-vector.json` is regenerated
  from the JS signer and checked against the contract's digests, the Solidity
  reference signer and the on-chain verifier, at heights 0, 1, 3 and 5.

---

## Added after the internal review: hybrid mode

Hybrid mode (`ecdsaThreshold != 0`) was added after the review above, so it has
not had an independent pass.

- **What it does:** every action (execute and both cancels) also needs a
  threshold of ECDSA signatures over the same EIP-712 digest. They come from a
  signer set held in the module, so the wallet can be locked down and still
  require both.
- **Tests:** `test_hybrid_*`. They cover both halves required, each half alone
  refused, non-member, unsorted, duplicate and wrong-digest ECDSA signatures,
  the `v = 0` sender slot, configuration validation, rotating and leaving the
  ECDSA set, and hybrid combined with lockdown.

## Suggested focus for external review

1. **The assembly verifier** (`_wotsLeaf`, `_merkleRoot`) against the spec in the
   contract header, ideally by formal verification. The EF's PQAI post asks for
   core components to be "formally verified against a spec at the very least".
2. **The custom construction.** It is XMSS-like but not RFC 8391 or LMS. Check
   the tweakable-hash domain separation and the multi-target argument.
3. **Composition with the timelocked wallet:** `effectiveDelay`, both cancel
   paths, the lockdown procedure in the docs, and anything that could leave a
   locked-down wallet unrecoverable.
4. **Hybrid mode** (`_verifyEcdsa`, `_setEcdsa`). It is new since the internal
   review. Check signer-set replacement, the sender slot, and that no action can
   pass with only one scheme.
5. **The browser signer's state handling,** and its hand-written keccak256.
