# PQExecutor: Claude Mythos 5.2 review, and our response

**Review:** [gist](https://gist.github.com/clawdbotatg/83a8a4afff99fd0375c021765011288b), 2026-12-04, of `PQExecutor.sol` at `aa49b97` and the three verifiers. No Critical or High findings.

The rule for this response: do what the review says.

## Blind audit

| Finding | Its recommendation | What we did |
|---|---|---|
| F-1 wallet queue survives a lock | Atomic `lockWallet(multisig, txHashes, ...)`, ascending hashes, document | Done |
| F-2 lock with no keys | Require `threshold != 0` | Done |
| F-3 lock trusts `getOwners()` | Re-read owners, threshold and executor after the batch; document delegatecall | Done |
| F-4 no deadlines | Deadline on lock and cancel digests | Done |
| F-5 relayer controls gas | Signed `minGas` checked before the wallet call; document short deadlines | Done |
| F-6 cannot cancel before queueing | Record cancelled hashes and check them | Done (`spent`) |
| F-7 cannot disarm | Wallet-called disable | Done (`deconfigure`, refused while the wallet is still locked to this module) |

## Re-check of the earlier report

| Finding | Its recommendation | What we did |
|---|---|---|
| Missed 1: anyone picks when a rotation lands | Name a releaser, or document | Documented |
| Missed 2: cancels stay armed | Deadline, or revert | Deadline, and one-shot |
| Missed 3: `Queued` is opaque | Emit the full preimage | Done |
| I-3: PQ threshold outranks owners | State it | Documented |

## Verifiers

| Finding | Its recommendation | What we did |
|---|---|---|
| F-1 SHA-256 return length | Check the length; known-answer check in the constructor | Done |
| F-2 cancel replay | Deadline, or document | Deadline, and one-shot |
| F-3 burn bitmap scope | Key by public key alone, **or document the scope** | Documented. Keying by public key alone is unsafe, because verifiers are permissionless: a stranger could burn another wallet's indexes. There is a regression test. |
| F-4 unusable keys accepted | `validKey` on `IPQVerifier`, required at configure | Done |

## Beyond the review

Relative to the previously deployed executor, two features are removed: the
owner-path recovery slot and `approveWallet`. A locked wallet acts only while
this module is its executor, and cannot produce ERC-1271 signatures.
