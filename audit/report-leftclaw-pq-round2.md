# PQExecutor: LeftClaw Round 2 Audit, Findings and Our Response

**Date:** 2026-11-30
**Auditor:** LeftClaw (job 1277, an AI pipeline with checklist and depth passes and reconciliation)
**Report:** [IPFS](https://bafkreih3gjjpuwt2k6jjomi6dt4jjfldyboifjfn24zhfezy7e2mwbjzk4.ipfs.community.bgipfs.com/)
**Audited:** `PQExecutor.sol` from the audit gist at `1200fd2d`. It differs from `src/mods/PQExecutor.sol` at `aa49b97` only in comments.
**Method, per the report:** source tracing only. The gist ships no tests, and the repo's tests were not run.
**Result:** 0 critical, 0 high, 2 medium, 13 low, 9 informational.

The auditor found **no forgery, replay, cross-wallet or wrong-index acceptance** in the module or its verifier interface. Every finding concerns how the module composes with the wallet's own queue, owner path and lifecycle.

## Summary

Both mediums are fixed. Eleven lows and four informationals are fixed in the contract; the rest are documented in the contract NatSpec and in the module docs. Each fix has a Foundry test, named below (`test/PQExecutor.t.sol`, `test/PQExecutorPlans.t.sol`).

The interface changes that follow from these fixes are:

- the lock bundle's new shape (a signed list of entries and a deadline, with no nonce);
- strictly ascending lists;
- the stored key's pinned code hash.

They are carried through the JS client (`dapp/pqexecutor.js`), the coordination service (`api/proposals.cjs`), the database (`db/schema.sql`) and the dapp.

## Findings

| # | Severity | Title | Response |
|---|---|---|---|
| M-1 | Medium | One surviving wallet-queue entry takes over, bricks or freezes a locked wallet | **Fixed:** lock cancels the listed entries atomically; owner-path recovery slot |
| M-2 | Medium | `cancelWallet` capacity is bounded and quadratic | **Fixed:** linear (strictly ascending lists); bound documented |
| L-1 | Low | Signed deadline limits submission only | **Fixed:** release window ends at `min(eta + GRACE, deadline + delay)` |
| L-2 | Low | Lock bundle has no deadline and shares the execute nonce | **Fixed:** own deadline, no nonce |
| L-3 | Low | `lockSelf` locks a wallet that has no key set | **Fixed:** `NotConfigured` |
| L-4 | Low | No de-configure | **Fixed:** `deconfigure()` |
| L-5 | Low | Caller-chosen gas can starve a failure-tolerant target | Documented |
| L-6 | Low | Permissionless release bumps the wallet nonce | Documented |
| L-7 | Low | Queue-or-execute decided by the live wallet delay | Documented |
| L-8 | Low | One-time index burned before the ECDSA check and the wallet call | **Fixed:** ECDSA checked first; whole transaction reverts on failure |
| L-9 | Low | Hybrid v = 0 slot accepts `msg.sender` for any digest | **Fixed:** approval-only v = 0 slots |
| L-10 | Low | Verifier checked by code length once | **Fixed:** 7702 refusal, probe, pinned code hash re-checked on every use |
| L-11 | Low | `configure` replaces the whole set with no proof it can sign | Documented; mitigated by the probe and the recovery slot |
| L-12 | Low | Locked wallet cannot sign ERC-1271; executor change irreversible | **Fixed:** `approveWallet`; recovery slot |
| L-13 | Low | `_lock` all-or-nothing and linear in owners | Documented |
| I-1 | Info | `lockSelf` cannot run in plain `createWithCalls` | Documented |
| I-2 | Info | Cancel digests have no nonce or deadline; comment inaccurate | Documented; comment corrected |
| I-3 | Info | ECDSA owners have no effective veto over the module queue | Documented (by design) |
| I-4 | Info | EIP-7702 refusal only in `_lock` | **Fixed:** also in `configure` and for verifiers |
| I-5 | Info | `MAX_THRESHOLD` sized for bundled verifiers | Documented |
| I-6 | Info | One-time bitmap keyed by (verifier, key) and deployment | Documented |
| I-7 | Info | `uint32` nonce and epoch increment unchecked | **Fixed:** checked arithmetic |
| I-8 | Info | No low-s check; v = 0 slots ignore 44 bytes | **Fixed:** low-s enforced; v = 0 slots approval-only |
| I-9 | Info | Hygiene | **Partly fixed** |

## Details

### M-1: a surviving wallet-queue entry (fixed)

The wallet's `executeQueued` checks no owners and never expires. Before this fix, locking and then cancelling were separate steps. That left a window, and any entry the signers missed survived the lock. A surviving `setExecutor`, `addOwner` or `delegateCall` entry could then take over or freeze the locked wallet.

The fix has two parts:

- **The lock carries the list.** `lockWallet(multisig, txHashes, deadline, …)` and `lockSelf(txHashes)` now cancel every listed wallet-queue entry in the same batch that makes the module sole owner. The signed digest commits to the list: `PQLockWallet(address multisig,bytes32[] txHashes,uint32 epoch,uint48 deadline)`. The safe-default upgrade plan now emits three calls: `configure`, `setExecutor`, then `lockSelf(pending)`. The dapp builds the pending list from the wallet's `Queued` events.
- **The recovery slot.** Every call the module makes into the wallet carries a v = 0 signature slot naming the module. If an entry still changes the executor away from the module, the module is still the sole owner at threshold 1. It can keep acting through the wallet's owner path, through the wallet timelock if that is non-zero.

Tests: `test_audit2_lockCancelsPendingAtomically`, `test_audit2_recoveryThroughOwnerPath`, `test_audit2_lockListMustAscend`, and the plan tests in `PQExecutorPlans.t.sol`.

The NatSpec now calls the wallet queue "the sharp edge". It tells signers to lock before a break, not during one.

### M-2: cancel capacity (fixed, bound documented)

`cancelWallet` and the lock lists must now be **strictly ascending**. That makes de-duplication linear instead of quadratic. Entries already gone are skipped, so one late entry cannot sink a bundle.

The per-transaction gas cap still bounds one bundle. The docs state that bound and that a lock should come before a flood, not after one.

Test: `test_audit2_cancelWalletListMustAscend`.

### L-1: deadline bounds release (fixed)

The release window for a queued entry is now `[eta, min(eta + GRACE, deadline + delay)]`. Because the window is packed into the queue entry, it costs no extra storage slot, and `queuedUntil(multisig, hash)` exposes it.

Test: `test_audit2_releaseBoundedByDeadline`.

### L-2: lock bundle freshness (fixed)

A lock bundle no longer consumes the execute nonce. A pending lock can no longer be voided by an unrelated execute, and the reverse holds too. The bundle carries its own signed deadline, and the epoch still binds it to the key set.

Test: `test_audit2_lockBundleExpires`.

### L-3 and L-4: lifecycle (fixed)

- **L-3:** locking a wallet with no key set reverts with `NotConfigured`.
- **L-4:** `deconfigure()` clears the keys, the hybrid signers and both thresholds, and bumps the epoch. Nothing signed or queued under the old configuration can revive after a reinstall.

Tests: `test_audit2_lockSelfNeedsConfiguration`, `test_audit2_deconfigure`.

### L-8: burn order (fixed)

`_authorize` now checks the hybrid ECDSA signatures before verifying and burning post-quantum indices. If the ECDSA check fails, or the wallet call reverts, the whole transaction reverts and no index is burned.

A signature that has been published on a leaf that was never burned is still public. Signers must treat every index they have signed with as spent, as documented in `dapp/hashsig.js`.

### L-9 and I-8: v = 0 slots and low-s (fixed)

- **v = 0 slots:** in hybrid mode a v = 0 slot is now approval-only. It counts only if that signer called `approveEcdsa` for the exact digest. Being `msg.sender` no longer stands in for a signature.
- **Low-s:** ECDSA signatures with high s are rejected.

Tests: `test_audit2_senderSlotNeedsApproval`, `test_audit2_highSRejected`.

### L-10 and I-4: verifier and delegation checks (fixed)

`configure` now applies three checks to each verifier:

- it refuses EIP-7702 delegated verifiers;
- it probes each verifier with `verify("", 0, "")` and requires a well-formed `(false, 0)` answer;
- it pins the verifier's code hash in the stored key. Every verification re-checks the hash, so a verifier whose code changes stops verifying instead of changing what it accepts.

`configure` also refuses a delegated caller.

Tests: `test_audit2_verifierCodeChangeStopsVerifying`, `test_audit2_badVerifiersRefused`.

### L-12: ERC-1271 on a locked wallet (fixed)

`approveWallet(multisig, hash, ok, deadline, …)` is threshold-signed and consumes the nonce. It writes to the wallet's own `approve` registry, so the wallet's ERC-1271 check works again after lockdown.

The recovery slot (see M-1) means a signed executor change is no longer a one-way door.

Test: `test_audit2_approveWalletRestoresErc1271`.

### I-7: counters (fixed)

The nonce and epoch increments use checked arithmetic. An overflow reverts instead of wrapping.

### Documented, not changed

- **L-5 (caller-chosen gas).** Anyone may submit or release, and the module does not forward a signed gas amount. A target that swallows inner failures can be starved. Signers should not target failure-tolerant contracts, or should sign calls that check their own success.
- **L-6 (shared wallet nonce).** Releases bump the wallet nonce, which voids owner-signed transactions in flight. On a locked wallet the module is the only owner, so this matters only before lockdown.
- **L-7 (live delay).** The wallet's delay is read at queue time and not signed. Changing it needs the wallet's own timelocked path, which the signers control once the wallet is locked.
- **L-11 (no proof the new set can sign).** The verifier probe catches non-verifiers, but cannot prove that the signers hold the new keys. The NatSpec recommends rotating one key at a time on a locked wallet.
- **L-13 (linear lockdown).** About 8 to 13k gas per owner removed. That is roughly 250 to 300 owners with a 12-signature SLH-DSA bundle, and the low thousands with cheaper verifiers. Documented under LIMITS.
- **I-1.** `lockSelf` needs the module to be the executor first. The safe-default plans order the calls `configure`, `setExecutor`, `lockSelf`.
- **I-2.** Cancels are idempotent and only ever remove entries, so they carry no nonce or deadline. The inaccurate `approveEcdsa` comment was corrected.
- **I-3.** Until lockdown, ECDSA owners keep full authority. That is by design, and stated under AUTHORITY.
- **I-5.** `MAX_THRESHOLD` is 12, sized against the EIP-7825 2^24 gas cap for the bundled verifiers. A costlier scheme needs a lower threshold. Index supply per stateful key is finite and documented.
- **I-6.** One-time bitmaps are per (verifier, public key), per chain and per deployment. Signers must keep one counter per key everywhere.
- **I-9 (hygiene).** Most items were applied. The remaining items are style choices.
