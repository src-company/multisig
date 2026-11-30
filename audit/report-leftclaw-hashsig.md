# HashSigExecutor: LeftClaw Audit, Findings and Our Response

**Date:** 2026-11-30
**Auditor:** LeftClaw (job 1276, "deep-audit v3": an AI pipeline with checklist and depth passes and reconciliation)
**Report:** [IPFS](https://bafkreia53molsabnek5giohbyhzj6zcm5rahmyysuzg243p5vbeyvt7jqe.ipfs.community.bgipfs.com/)
**Audited:** `HashSigExecutor.sol` from a gist snapshot (`d7423401`). This is the edition before hybrid mode, equivalent to `d693e40` here. `Multisig.sol` @ `e767b88` was read for context only.
**Method, per the report:** source tracing only. No code was compiled or run, so every exploit path below is traced through the source rather than demonstrated.
**Result:** 0 critical, 1 high, 1 medium, 10 low, 7 informational.

The auditor found **no forgery, replay or cross-wallet path** in the signature scheme itself. It re-derived the digits, the checksum, the address packing, domain separation, the Merkle walk, the leaf bitmap and the EIP-712 digests. Every finding concerns the design around the scheme.

## Where the fixes landed

`HashSigExecutor` is not being deployed. It stays in the repo as the reviewed reference, unchanged. Its successor, **`PQExecutor`** (`src/mods/PQExecutor.sol`), reuses the same composition with the wallet and adds pluggable verifiers. It is the module going forward, and the fixes below were made there.

Every finding was traced against `PQExecutor`. Where a fix has a test, the test is named.

## Findings

| # | Severity | Title | Response |
|---|---|---|---|
| H-1 | High | `cancelWallet` cancels one wallet entry per bundle | **Fixed:** batch cancels and an immediate `lockWallet` |
| M-1 | Medium | A module delay above the wallet's, or a wallet delay of zero, lets ECDSA owners outrun the signers | **Fixed:** module delay removed and the wallet-path cancel removed; documented |
| L-1 | Low | Queue entries never expire, and survive rotation and reinstall | **Fixed:** 14-day grace window and an epoch check |
| L-2 | Low | A reverted immediate bundle has no deadline | **Fixed:** signed `deadline` |
| L-3 | Low | Signatures not bound to the key-set version | **Fixed:** `epoch` in every digest, bumped by `configure` |
| L-4 | Low | Signatures published on leaves still reported unused; per-chain state | **Fixed** for cancels; the rest documented |
| L-5 | Low | Module calls bump the shared wallet nonce | Documented |
| L-6 | Low | `configure` accepts key sets that cannot sign or recover | Partly fixed; documented |
| L-7 | Low | Digest does not commit to immediate versus queued | Accepted, with reasoning |
| L-8 | Low | Caller-chosen gas against failure-tolerant targets | Documented |
| L-9 | Low | Only a comment prevents a `0x1111` deployment | **Fixed:** constructor check |
| L-10 | Low | `MAX_KEYS` sizing note understates signature size | **Fixed:** comment rewritten |
| I-1–I-7 | Info | Ordering, eta snapshot, nonce wrap, error naming, pragma, assembly notes, NatSpec | Fixed or documented |

### H-1: one wallet-queue cancel per bundle (fixed)

The attack: someone holding the ECDSA owner keys queues wallet entries for free. The hash signers then cancel them one at a time, spending one-time keys, until the keys run out and the last entry matures. We agree, and the fix has two parts:

- **Batch cancels.** `cancelWallet(multisig, bytes32[] txHashes, …)` cancels any number of entries with one bundle, and skips entries already gone so one late entry cannot sink the rest. `cancel` (the module's own queue) works the same way. (`test_cancelWallet_batch`, `test_cancel_batchSkipsGoneEntries`)
- **Immediate lockdown.** `lockWallet(multisig, sigs, ecdsa)` makes the module the wallet's sole owner, at threshold 1, at once and without waiting for the timelock. That stops new entries at the source. It moves no funds, and anything that does still waits the wallet's delay. (`test_lockWallet_immediate`, `test_lockWallet_refusals`, `test_hybrid_withLockWallet`)

The NatSpec now says plainly that the post-quantum guarantee is complete only once the wallet is locked down.

The safe-default plans (`dapp/pqexecutor.js`) lock down in the same transaction that installs the module, which narrows the exposure window but does not close it:

- the upgrade batch itself waits out the wallet's delay;
- wallet entries queued after the batch's `pending` list was read survive until a `cancelWallet`.

For stateless SLH-DSA keys there are no leaves to exhaust, so the attack reduces to a gas race, which batching resolves.

### M-1: the module delay can subordinate the signers (fixed)

`PQExecutor` has **no module delay**. `execute` queues for the wallet's own `delay()`, so the two can no longer fall out of step.

The signature-free `cancel` route, which let the wallet (and so the ECDSA owners, through it) cancel the module's queue, is removed. (`test_timelock_walletCannotCancelWithoutSignatures`)

The auditor also flagged two things it found undocumented, and both are now documented:

- **Before lockdown, the ECDSA owners keep full authority.** After the wallet delay they can reconfigure or remove the module.
- **A wallet delay of zero gives no exit window.**

"Lockdown" is now defined in code (`lockWallet`) and in the docs.

### L-1: queue entries never expire (fixed)

- **Grace window.** A matured entry can be released for `GRACE` (14 days) and then expires. (`test_grace_matureEntryExpires`)
- **Epoch check.** Entries are signed under an epoch and refuse to run once `configure` has bumped it. (`test_epoch_reconfigureKillsQueuedEntries`)

Together these bound the "stale transfer lands months later" and "revives on reinstall" scenarios.

### L-2: no deadline (fixed)

The execute digest now carries a signed `deadline`, and `execute` refuses bundles past it. (`test_deadline_expiredBundleRefused`)

### L-3: signatures not bound to the key set (fixed)

Every digest (execute, both cancels, lock) carries the wallet's `epoch`, and `configure` bumps it whichever path it arrives by. Signatures gathered under one key set or threshold die when it changes, even when the nonce has not moved. (`test_epoch_reconfigureKillsOutstandingSignatures`)

### L-4: published signatures on unburned leaves (fixed for cancels; documented)

- **Cancels.** Cancels now always verify and burn, then skip missing entries rather than reverting before verification. A late cancel no longer leaves public signatures on unburned leaves. (`test_cancel_lateCancelStillBurns`)
- **What remains:** a reverted immediate `execute`, and a lost nonce race. These are documented under the rule the signers already enforce: treat a leaf as spent once any signature made with it has left the device.
- **Per-chain bitmap.** The bitmap is per chain, so the signer keeps **one counter per key across all chains**. This is now stated in the contract NatSpec and the docs.
- **Chain binding.** The auditor suggests binding the chain id and contract address into the digest. The EIP-712 domain already does.

### L-5: shared wallet nonce (documented)

Releasing a matured entry bumps the wallet nonce, which can invalidate an owner-signed wallet transaction. After lockdown there are no owner-signed wallet transactions, and the grace window bounds how long an entry can be held back. Documented.

### L-6: unusable key sets (partly fixed; documented)

Height and capacity are verifier-specific in `PQExecutor`, so they are enforced where keys are made:

- the browser signers refuse corrupt keys;
- they keep a rotation reserve;
- they warn early through `status()`.

The unbounded module delay is gone with M-1. The safe default avoids leaf budgets entirely with stateless SLH-DSA keys. Threshold equal to key count is documented as fatal on the loss of any key, as it is for the wallet itself.

### L-7: digest does not commit to immediate versus queued (accepted)

With the module delay removed, the delay is the wallet's. Changing it is itself a timelocked action, and the epoch and deadline bound how long a bundle stays usable. We judged a signed `minDelay` not worth another field.

### L-8: gas griefing on failure-tolerant targets (documented)

The wallet's own `batch` reverts on any failure. The risk exists only for external targets that tolerate inner failures (multicall with `allowFailure`, or try/catch). Documented: don't sign those through a queued route.

### L-9: `0x1111` deployment (fixed)

The `PQExecutor` constructor refuses guard-marked addresses (`test_constructor_refusesGuardAddress`). The deploy script checks before spending gas.

### L-10: size note (fixed)

The NatSpec now gives each scheme's signature size: WOTS/XMSS 2,272 + 32·height bytes, SLH-DSA 7,856 bytes. It also states the ~128 KB relay ceiling.

### Informational

- **I-1, ordering:** documented on `executeQueued`. Put dependent steps in one entry.
- **I-2, eta snapshot:** documented as "read at queue time".
- **I-3, nonce wrap:** unreachable; left as is.
- **I-4, error naming:** a missing entry is now `NotQueued`, distinct from `NotReady(eta)`, `Expired` and `StaleEpoch`. (`test_executeQueued_notQueuedIsDistinct`)
- **I-5, floating pragma and payable constructor:** the build pins solc 0.8.34 in `foundry.toml`, matching every contract in the repo. The payable constructor is the repo's gas convention.
- **I-6, assembly:** the WOTS chain-step address has no type tag. Its separation relies on input length and on `leaf < 2^32`. Both hold, and both are now noted in `WotsXmssVerifier`, which also parses its encodings strictly and accepts only the canonical layout. The newer `TargetSumXmssVerifier` tags all three hash types.
- **I-7, NatSpec:** rewritten for the new behaviour.
