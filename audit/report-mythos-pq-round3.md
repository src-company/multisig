# PQExecutor: Second Review with Claude Mythos 5.2, Findings and Our Response

**Date of review:** 2026-12-04
**Response:** 2026-12-16
**Reviewer:** Claude Mythos 5.2 (LeftClaw job 1277, second pass)
**Report:** [gist](https://gist.github.com/clawdbotatg/83a8a4afff99fd0375c021765011288b)
**Reviewed:** `PQExecutor.sol` from the audit gist at `1200fd2d`, which equals `aa49b97` here apart from comments. The three verifiers, `Multisig.sol` and the interfaces were read for context.
**Method, per the review:** three read-only passes:
- a blind audit;
- a check of the original LeftClaw report against the code;
- a review of the verifiers.

Nothing was compiled or run.

**Result:**
- No Critical or High findings.
- No forgery, replay or redirection path, and all three verifiers are sound as written.
- All 24 findings of the original report hold.
- New: three Lows in PQExecutor and one Low in the SLH-DSA verifier.

## Where things stood

The review read the round-1 code. Our round-2 changes ([report-leftclaw-pq-round2.md](report-leftclaw-pq-round2.md)) had already fixed most of what it reconfirms:
- an atomic lock that cancels the wallet's queue;
- `NotConfigured`;
- lock deadlines;
- `deconfigure`;
- verifier code-hash pinning;
- `approveWallet`;
- low-s.

This response covers the rest. Each change has a test in `test/PQExecutor.t.sol` (`test_mythos_*`) or in the JS, service and SQL suites.

## Part 1: blind audit

| # | Finding | Response |
|---|---|---|
| F-1 | One surviving wallet-queue entry takes over, bricks or freezes a locked wallet | **Fixed in round 2:** `lockWallet` and `lockSelf` cancel the listed entries atomically. Lists are strictly ascending, and the recovery slot remains. A wallet-level queue generation would need a new wallet implementation; documented. |
| F-2 | `lockSelf` locks a wallet with no usable keys | **Fixed:** `NotConfigured` (round 2), plus key validation (Part 3 F-4). A proof-of-possession lock is documented, not adopted (see below). |
| F-3 | `_lock` trusts `getOwners()`; a planted owner or queue entry survives | **Fixed in part:** `_lock` now reads the wallet back and reverts with `LockFailed` unless the module is the only listed owner at threshold 1 and no listed entry is still queued. Off-list state planted by an earlier `delegateCall` cannot be detected on chain; documented. |
| F-4 | Lock and cancel digests have no deadline | **Fixed:** locks (round 2), and now both cancel types, carry a signed deadline. All three are one-shot (`spent`). |
| F-5 | (a) A failed immediate execute stays live. (b) Relayers pick the gas. | **(a) Documented:** keep deadlines short, or revoke with `cancel`. **(b) Fixed:** the execute digest signs `minGas`, enforced on immediate execution and on release (`LowGas`). |
| F-6 | `cancel` cannot revoke a bundle that is not queued yet | **Fixed:** `cancel` revokes every listed digest that is not queued (`Revoked`, `spent`). `_authorize` refuses a spent digest, so the bundle can never run, and its nonce is not stuck. |
| F-7 | The module cannot be disarmed | **Fixed in round 2:** `deconfigure()`. |
| Info | Zero-delay wallets; ERC-1271; verifier mutability; wallet nonce bumps; key exhaustion | Documented. ERC-1271 is fixed by `approveWallet`, and verifier mutability by code-hash pinning (both round 2). |

## Part 2: the original report re-checked

| Item | Response |
|---|---|
| Missed 1: anyone can flip the epoch by releasing a matured `configure` entry | **Documented:** release key rotations yourselves, with nothing else outstanding. A named releaser would add a field to every bundle for a timing nuisance that has no theft path. |
| Missed 2: cancel bundles stay armed for hashes not yet queued | **Fixed:** cancels carry a deadline, are one-shot, and revoke unsubmitted hashes. |
| Missed 3: `Queued` exposes only hash and eta | **Fixed:** `Queued` carries target, value, data, nonce, epoch, deadline and `minGas`. |
| L-2 side effect: a lock bundle without a nonce is replayable until its deadline | **Fixed:** locks are one-shot. |
| L-8 side effect: try/catch turns forced failures into a keyless veto | **Not applicable:** we did not adopt try/catch. The ECDSA half is checked first, and a failed call reverts whole. |
| I-3 re-rated Low: the PQ threshold outranks the owners from install | **Documented:** the AUTHORITY section of the contract and the module docs now say so plainly. |
| Overstatements in M-1 and L-12 | Noted. They don't change any fix. |

## Part 3: the verifiers

| # | Finding | Response |
|---|---|---|
| F-1 | SLH-DSA: the SHA-256 precompile's return length is never checked | **Fixed:** each precompile call checks the return length, in a separate statement. The constructor also refuses to deploy unless `sha256("abc")` returns the known answer, which covers the builtin `sha256` too. |
| F-2 | Cancel bundles replayable for the whole epoch | **Fixed:** deadline plus one-shot (see above). |
| F-3 | The burn bitmap is scoped to (verifier, public key) | **Fixed:** burns are keyed by `keccak256(publicKey)`, shared by every verifier copy that names the key. Separate deployments and chains remain separate; documented. |
| F-4 | `configure` accepts keys no verifier will accept | **Fixed:** `IPQVerifier.validKey`, implemented by all three verifiers and required in `configure`. |

## Not adopted, with reasons

- **Proof of possession at lock** (Part 1, F-2 "better"): this would make `lockSelf` require post-quantum signatures under the new keys. The upgrade batch is assembled and signed by the ECDSA owners, so every post-quantum signer would first have to sign a lock digest for an epoch that doesn't exist yet. Key validation, `NotConfigured` and the recovery path cover the brick cases. A wrong-but-well-formed key remains the signers' responsibility.
- **Queue generation in the wallet** (Part 1, F-1 "best"): this needs a new wallet implementation. The atomic lock with a listed cancel is the module-side equivalent.

## Interface changes

These change the signed digests, so dapp, service and database move together:
- **`PQExecute`** gains `uint64 minGas`.
- **`PQCancel` and `PQCancelWallet`** gain `uint48 deadline`.
- **`execute` and `executeQueued`** take `minGas`.
- **`cancel` and `cancelWallet`** take `deadline`.
- **`isUsed`** takes `keccak256(publicKey)`.
- **New:** `spent(multisig, digest)`, `Revoked`, the full `Queued` event, and `IPQVerifier.validKey`.
- **The app:** signs 0 as the gas floor for plain transfers, and the vault's own estimate plus headroom for calls.
- **Database (schema 20261216):** `pq_proposals.min_gas` is added. `put_pq_proposal` requires a deadline on every kind and a gas floor on executes. Old rows are kept.

## Found after deployment

The change for Part 3 F-3 (burns keyed by `keccak256(publicKey)` alone) is
unsafe. Verifiers are permissionless, so anyone can register a victim's public
key under a verifier that accepts anything and burn any index of that key,
permanently freezing a wallet that depends on a stateful key. Confirmed against
the mainnet deployment on a fork. Stateless (SLH-DSA) keys are unaffected.

Response: the app offers SLH-DSA only on mainnet, and the stateful verifiers
must not be used with this deployment. The next executor version must key the
bitmap by (verifier, public key), as v1 did.

## Deployment consequence

The executor and all three verifiers change bytecode. The Sepolia contracts already at their CREATE3 addresses are the previous version, so this version deploys at new addresses.

## Tests

| Suite | Result |
|---|---|
| `forge test` | 556 passed, including 8 `test_mythos_*` tests |
| `node --test` | 705 passed |
| SQL schema tests, plus a migration rehearsal over old-shape rows | passed |
