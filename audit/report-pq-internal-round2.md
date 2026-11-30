# PQExecutor and Verifiers: Internal Review, Round 2

**Date:** 2026-11-30
**Target:** branch `pq-executor` @ `f5af5b6`:
- `src/mods/PQExecutor.sol` and its composition with `src/Multisig.sol`;
- the verifiers `SlhDsaSha2_128sVerifier`, `TargetSumXmssVerifier` and `WotsXmssVerifier`;
- the browser code `dapp/pqexecutor.js`, `dapp/hashsig.js`, `dapp/targetsum.js` and `dapp/slhdsa.min.js`;
- `script/DeployPQ.s.sol`.

**Method:** two independent review agents worked in parallel, each with no access to the author's reasoning. One covered the executor and how it composes with the wallet, including the JS plans. The other covered the verifiers and signers. Both followed `.claude/skills/solidity-auditor`. Every finding at Medium or above required a proof-of-concept test that was run. The verifier reviewer also wrote an independent plain-Solidity FIPS 205 verifier from the spec.
**Status:** this is the input to the second external review. Round 1 is in [`report-hashsig-executor.md`](report-hashsig-executor.md) (internal) and [`report-leftclaw-hashsig.md`](report-leftclaw-hashsig.md) (external).

## Summary

Neither reviewer found a forgery, a replay, an execution below threshold, or a signature accepted under the wrong one-time index. Specifically:

- **SLH-DSA:** the independent reference verifier agrees with the on-chain one on all 28 applicable NIST ACVP verdicts and on noble's vectors.
- **Target-sum:** the encoding-space figure (≈2^249.47) and the incomparability argument were confirmed.
- **Round-1 fixes:** the executor reviewer confirmed that each round-1 fix holds, apart from the caveats fixed below.

The one Medium was in the JS upgrade plan, not in the contracts. All findings are fixed.

| # | Severity | Area | Title | Status |
|---|---|---|---|---|
| F-1 | Medium | `pqexecutor.js` + `PQExecutor` | Hybrid defaults freeze wallets with two or more smart-account owners | Fixed |
| F-2 | Low | `pqexecutor.js` | An incomplete owner list in the upgrade plan leaves an ECDSA owner in sole control | Fixed |
| F-3 | Low | `PQExecutor` | `lockWallet` refuses when the module is merely a co-owner | Fixed |
| F-4 | Low | `PQExecutor` | Thresholds up to 32 exceed the 2^24 per-transaction gas cap with SLH-DSA | Fixed |
| F-5 | Low | `pqexecutor.js` | New wallets default to the open salt 0 | Fixed |
| V-1 | Low | `PQExecutor` | One public key under two verifier copies counts twice | Fixed |
| V-2 | Low | signers | One-time secrets do not depend on the seed or height | Fixed |
| V-3 | Low | signers | `skip()` accepts a negative margin | Fixed |
| V-4 | Low | `slhdsa.min.js` | Documented rebuild recipe reported as not reproducing the file | Not reproduced; recipe clarified |
| Info | — | several | Event nonce, duplicate cancels, EIP-7702, deploy idempotency, wording | Fixed or noted |

## Findings

### F-1: hybrid defaults freeze wallets with smart-account owners (Medium, fixed)

The wallet lets contract owners sign by `approve` or by being the sender. The module's hybrid check accepted a contract only in a single `v = 0` slot, and only as `msg.sender`, so at most one contract signer per bundle.

A 2-of-2 wallet owned by two smart accounts, upgraded with the default hybrid set (its owners, at its threshold), could never act again after lockdown. The reviewer's PoC showed every module and wallet path reverting and the funds stuck.

**Fix:**
- **On chain:** `approveEcdsa(multisig, hash, ok)` records a contract signer's approval of one digest for one wallet. A `v = 0` slot counts if that signer is the sender **or** has approved the digest, so any number of contract signers can take part.
- **Tests:** `test_review_twoSmartAccountEcdsaSigners` and `test_review_ecdsaApprovalIsScoped`.

### F-2: incomplete owner list (Low, fixed)

The upgrade plan built its `removeOwner` calls from an `owners` input it trusted. Leaving out the last owner left the wallet with that owner and the module at threshold 1, so the omitted owner kept sole ECDSA control. That is an easy trap for a malicious proposer to set.

**Fix:**
- **`lockSelf()` on the executor:** a wallet calls it on itself to run the same lockdown as `lockWallet`, reading the owners from live state.
- **The upgrade plan** now ends with `lockSelf()` instead of listing owners.
- **Test:** `test_plans_upgradeRemovesEveryLiveOwner`, which uses a 3-owner wallet.

### F-3: `lockWallet` with the module as a co-owner (Low, fixed)

The refusal was "the module is an owner" rather than "the module is the sole owner at threshold 1".

**Fix:** lockdown now refuses only the fully locked state. Otherwise it removes every other owner, working out each removal's predecessor in the live list. (`test_review_lockWalletWithModuleAsCoOwner`)

### F-4: thresholds beyond the per-transaction gas cap (Low, fixed)

An SLH-DSA signature costs about 1.1M gas with its calldata, so a threshold of 16 or more cannot fit under EIP-7825's 2^24 cap, and would brick a locked-down wallet.

**Fix:** `MAX_THRESHOLD = 12` post-quantum signatures per bundle, enforced in `configure` and mirrored in the JS client. The cap is documented with its reasoning. (`test_review_thresholdCapped`)

### F-5: open default salt (Low, fixed)

`safeDefaultNewWallet` defaulted to salt 0. The factory then makes the address depend on the salt alone, so every user would collide, and anyone could take the address on another chain.

**Fix:** the default salt is `caller << 96 | 96 random bits`. The plan requires a caller or an explicit salt.

### V-1: one public key counted twice (Low, fixed)

Key ids include the verifier address, so the same public key behind two copies of a verifier got two ids, and one signature could fill two slots.

**Fix:** `configure` refuses any public key that appears twice, whatever verifier it names. (`test_review_samePublicKeyTwiceRefused`)

### V-2: secrets not bound to the seed (Low, fixed)

Both signers derived one-time secrets from the raw secret alone. Reusing a secret with a new seed, or a different height, therefore shared one-time keys across two counters.

**Fix:**
- **Derivation:** a per-key master `keccak256(secret ‖ seed ‖ height)` now underlies every one-time secret and randomiser, in `hashsig.js`, `targetsum.js` and both Solidity reference signers.
- **Fixtures:** regenerated, and checked from both sides.
- **Test:** "one secret under two seeds or heights gives unrelated one-time keys".

### V-3: negative `skip` (Low, fixed)

**Fix:** `skip` validates the key and requires a non-negative integer, and `syncWithChain` requires a positive window. Both apply in both signers.

### V-4: vendored bundle provenance (Low/Info, not reproduced; recipe clarified)

The reviewer reported that the documented esbuild recipe produced a different file. Re-running it in two fresh directories reproduced the vendored body **byte for byte** (sha256 `dc371a67…2889`, 22,420 bytes). The reviewer had also found the vendored file behaviourally identical to noble.

The header now spells out the `npm init -y` step and the resolved `@noble/hashes` 2.4.0 version, together with its npm integrity hash, so the build is unambiguous.

### Informational

- **Event nonce.** `Executed` now reads the nonce before the external call, so a nested authorised `execute` cannot make the event report the wrong nonce.
- **Duplicate cancels.** Duplicate hashes in a `cancelWallet` list are cancelled and counted once (`test_review_cancelWalletDuplicatesCountOnce`).
- **EIP-7702.** Lockdown refuses EIP-7702 delegated accounts (`test_review_lockRefusesDelegatedAccount`).
- **Deploy idempotency.** The script accepts existing code at a predicted address only if its code hash equals the current build. CREATE3 addresses do not commit to bytecode, so an older build would otherwise be accepted silently (`test_deploy_refusesStaleCodeAtAddress`).
- **Empty cancel lists** still revert before verification. No signatures exist for an empty list in practice, so this is noted rather than changed.
- **A failed `persist`** leaves the in-page guard one leaf ahead of storage until reload. Signing is blocked, but no leaf is ever reused. Noted.
- **Audit-response wording.** The claim in `report-leftclaw-hashsig.md` that the plans close the exposure window entirely is corrected: the window is narrowed, not closed.

## Checked and found sound (summary)

- **Digests and replay:** EIP-712 digests match the JS typed data, and domain, wallet, epoch, nonce and deadline are bound. There is no replay across wallets, chains, actions or epochs, and no confused deputy.
- **Signature counting:** strictly ascending key indexes and ECDSA signers, with exact counts, so malleable signatures cannot count twice and `ecrecover` returning zero is rejected.
- **Burning:** the bitmap is per key id, and there is no way to burn an honest signer's index without a valid action.
- **Queue logic:** epoch, grace and eta all behave correctly. Reentering finds the entry already deleted.
- **After lockdown:** wallet `execute`, `approve` and ERC-1271 are closed.
- **SLH-DSA:**
  - index extraction, ADRS fields and types, the WOTS+ checksum, FORS and the hypertree all follow FIPS 205;
  - every signature byte is consumed;
  - the assembly scratch memory is safe.
- **Target-sum and WOTS:**
  - index binding holds across every leaf, `leaf + 2^h`, foreign paths and heights 0 to 5;
  - parsing accepts only the canonical encoding;
  - the two schemes reject each other's signatures.
- **Signers:**
  - keccak padding edge cases are right;
  - the in-page guard runs before any `await`;
  - the self-checks run on the exact bytes the contracts parse;
  - randomness comes only from `crypto.getRandomValues`.
