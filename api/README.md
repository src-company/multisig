# Signed proposal and metadata admission

New proposals must carry an EIP-712 transaction signature from a current vault
owner. `proposals.cjs` recomputes the digest from the exact submitted transaction
and the registered vault's chain/address, recovers the proposer, and checks
ownership using a server-configured RPC. It never trusts the database owner list.
Smart-account owners may instead use the existing on-chain approval route: the
service checks both current ownership and `approved(owner, digest)` at the same
block before accepting the canonical approval slot.

The service calls PostgREST with a short-lived, server-only JWT for the restricted
`proposal_writer` role. That role can execute only `propose_tx`; it has no direct
table privileges. The RPC stores the proposal and first signature atomically.
Anonymous direct calls and the legacy unsigned RPC are disabled. There is no
SIWE login and no additional wallet prompt for ordinary proposals: the dapp
already signs these transactions.

## Signed metadata writes

A vault name and an owner label are the only two things the coordination
database holds that no later read of the chain can reconstruct. Every other
column is a cache that the next page load re-derives and repairs, so an
anonymous overwrite of one is noise; an overwrite of these two is permanent.

`POST /metadata` takes `{ wallet_id, kind, subject, value, issued_at, signature }`,
where `kind` is `name` or `label` and `subject` is the owner a label belongs to
(the zero address for a name). The service recovers the signer from an EIP-712
`Metadata` signature over the vault's own domain, confirms `isOwner()` against
the vault at the current block, and only then calls `set_wallet_name` or
`set_owner_label` with a `metadata_writer` token. Neither RPC takes a caller
argument; the function name is chosen by the verifier, never by the request.

`Metadata` is a distinct primary type from `Execute`, so a transaction signature
cannot be presented as a rename, or a rename as a transaction. `issued_at` is
bounded to five minutes either side of service time, so a captured signature is
not a standing permission to rewrite a label. A replay inside that window
rewrites the same field with the same value. This costs one wallet prompt per
rename or relabel, which is new: these edits used to be unauthenticated.

## Post-quantum keys

`POST /pq-key` takes `{ wallet_id, verifier, public_key, issued_at, signature }`:
an owner publishing the hash-based public key they will sign with under
`PQExecutor`.

- **What is checked:** the service recovers the signer from an EIP-712 `PQKey`
  signature over the vault's own domain, and confirms `isOwner()` at the
  current block. Only then does it call `put_pq_key` with a `metadata_writer`
  token.
- **Who the row belongs to:** the recovered owner, never a supplied one.
- **Freshness:** `issued_at` is bounded to five minutes either side of service
  time, like metadata. Only a newer attestation replaces an older one.
- **Distinct type:** `PQKey` is a fourth primary type, so it cannot be replayed
  as `Execute`, `Metadata` or `Action`, nor those as it.

The rows are readable by anyone (`pq_keys`). Every client re-verifies the
attestation against the vault's on-chain owners before using a key, so the
service is admission control, not the boundary.

**Deploy order:** apply `schema.sql` and `roles.sql` (schema version
`20261130`), then deploy this service, then the dapp. The dapp's schema check
is a minimum, so applying the database first is safe.

## Post-quantum proposals

Owners of a wallet whose executor is `PQExecutor` coordinate its actions here:
one row per proposal (`pq_proposals`), identified by the module's own EIP-712
digest, and the signatures collected on it (`pq_signatures`) until a bundle
can be submitted. Both tables are readable by anyone, including signature
bytes: the module re-verifies every signature at submission, so the rows are
coordination, never proof. Read them together with
`pq_proposals?select=*,pq_signatures(*)`.

`POST /pq-proposal` takes

```
{ wallet_id, kind, nonce?, epoch, deadline?, target?, value?, call_data?, hashes?, description?,
  signature: { kind: 'pq', key_index, signature } | { kind: 'ecdsa', signature } }
```

and answers `200 {"id": "<uuid>"}`. `POST /pq-signature` takes
`{ proposal_id, signature }` with the same signature shape and answers
`200 {"count": n}`, the proposal's signature count.

| kind | fields | typed data (dapp/pqexecutor.js) |
| --- | --- | --- |
| `execute` | nonce, epoch, deadline, target, value (decimal string), call_data | `PQExecute` |
| `lock` | nonce, epoch | `PQLockWallet` |
| `cancel` | hashes (1–64), epoch | `PQCancel` |
| `cancelWallet` | hashes (1–64), epoch | `PQCancelWallet` |

**What is checked**, for both routes. For `/pq-signature` every proposal field
comes from the stored row and none from the request.

1. Every field's shape for its kind. A field belonging to another kind must be
   absent (or null); a missing one is refused. Other keys, such as a digest,
   a signer or a function name, are never read.
2. The wallet record (chain, address) from the database.
3. At one block: the wallet's `executor()` must be the chain's configured
   PQExecutor (`PQ_EXECUTORS`, a JSON map from chain id to address; default
   `{"11155111":"0x00000000b6283E903Fb49E8734609676d494c2cE"}`). The module's
   `configs(wallet)` and `getKeys(wallet)` are read from that configured
   address, never from whatever the wallet names. The wallet must be
   configured (threshold > 0); `epoch` must be its current epoch; for execute
   and lock, `nonce` must be from the current nonce to 64 past it; for execute,
   `deadline` must be in the future.
4. The digest, rebuilt under `{name: 'PQExecutor', version: '1', chainId,
   verifyingContract: executor}` exactly as `dapp/pqexecutor.js` builds it
   (`test/pqproposals.test.js` checks all four against it).
5. The signature. `pq`: `key_index` must name one of the wallet's keys, and
   that key's verifier must return ok for `verify(publicKey, digest,
   signature)` by `eth_call` at the same block (a revert is a refusal). The
   stored signer is the key's id. `ecdsa`: v must be 27 or 28, the recovered
   address must pass `isEcdsaSigner(wallet, address)` on the module. The
   stored signer is the recovered address.
6. Only then `put_pq_proposal` (the proposal if absent, idempotent on
   `(wallet_id, digest)`, and its first signature, atomically) or
   `put_pq_signature` (one signature; a re-sign by the same signer replaces),
   with a `proposal_writer` token.

Refusals are 400 for shape, 403 for an executor, key or signer that does not
check out, and 409 for a stale epoch, a nonce outside the window, a past
deadline or a stored row that does not rebuild its digest.

These two routes accept bodies up to 128 KiB (an execute may carry a full
32 KiB calldata beside a 16 KiB signature; an SLH-DSA signature is 7,856
bytes); every other route keeps the 72 KiB limit. They are also limited to 30
requests a minute per caller, since an SLH-DSA verification is a million-gas
`eth_call` made before anything proves who is asking. The SQL rate-gates each
wallet's proposals and each proposal's signatures, caps a wallet at 2,000 PQ
proposals and a proposal at 128 signatures.

Like ownership, a verified signature can go stale: a key rotation bumps the
epoch, and a nonce is consumed by execution. Clients still check epoch, nonce
and the key set on chain before assembling a bundle.

**Deploy order:** apply `schema.sql` and then `roles.sql` (schema version
`20261201`), reload the PostgREST schema cache, then deploy this service
(set `PQ_EXECUTORS` if the default is not right), then the dapp.

## Signed unsign

`POST /action` takes `{ tx_id, action: "unsign", issued_at, signature }` and
retracts the caller's own signature from a live proposal. The vault and the
digest are read from the stored proposal, never taken from the request, so a
signature cannot be aimed at a vault it does not name. The service recovers the
signer from an EIP-712 `Action` signature, confirms `isOwner()` on chain, and
calls `signed_remove_signature` with an `action_writer` token.

`Action` is a third primary type alongside `Execute` and `Metadata`, so none of
the three can be replayed as another, and `issued_at` is bounded the same five
minutes either side of service time.

This is stricter than the `remove_signature` it replaces, not merely
authenticated: the row deleted is the recovered signer's own, so no caller can
strip a co-signer's signature. The old RPC allowed exactly that on the strength
of a named owner, which was enough to hold a vault below quorum indefinitely
without ever touching the chain. It is off the anonymous grant list.

## Deployment

1. Deploy `multisig-proposals` from `render.yaml`, keeping the existing dapp until
   the database migration is ready. The service needs Node 22, `PGRST_URL`, the
   same `PGRST_JWT_SECRET` as PostgREST, `PROPOSAL_RPC_URLS` (a JSON map from chain
   IDs to trusted HTTPS RPC URLs), and `PROPOSAL_ORIGINS` (comma-separated dapp
   origins). The Blueprint shares the secret between backend services only.
2. Apply `db/schema.sql`, then `db/roles.sql`, as the database owner. **Both, in
   that order, every time.** `roles.sql` creates `proposal_writer` and
   `metadata_writer` and is what moves the unauthenticated writes off `anon`;
   a database with a current schema and no roles file applied is one where the
   verifier cannot write and the anonymous RPCs still can.

   Apply the whole file. Do not lift individual functions out of it, however
   contained the change looks. The functions are not self-contained: several
   upsert `ON CONFLICT` onto expression indexes defined hundreds of lines above
   them, and PostgreSQL accepts an `ON CONFLICT` whose target index does not
   exist at the time the function is created — it raises `42P10` later, on the
   first row that reaches it. A function installed without its index therefore
   deploys clean and fails on live traffic, and the same trap runs the other
   way: dropping a superseded constraint without installing the function that
   stopped using it breaks a function that was working. `schema.sql` is written
   to be re-applied in full, and re-applying it is cheaper than either.
3. Reload the PostgREST schema cache with `NOTIFY pgrst, 'reload schema';`.
   PostgREST resolves RPCs against a cache built at connection time, so a
   function whose signature changed is invisible — and reported as a missing
   function — until this runs. Adding or replacing a function without it is the
   failure that looks like the service being broken.
4. Deploy the updated dapp promptly. If the service hostname differs, update
   `PROPOSAL_API_URL` and the dapp's CSP `connect-src` before building.
5. Verify an unsigned direct PostgREST proposal is denied, a non-owner signature
   is denied, and an owner-signed proposal appears with its first signature.
   Then verify `rpc/set_owner_label` and `rpc/set_wallet_name` are denied to
   `anon`, and that `rpc/deployment_status` reports `roles_applied` and
   `writes_verified` true with a `schema_version` at or above the
   `REQUIRED_SCHEMA_VERSION` the dapp carries.

This rollout can briefly interrupt proposals between steps 2 and 3; it fails
closed. Rollbacks should keep the restricted grants in place. Re-enabling the
old anonymous proposal endpoint restores the vulnerability.

`GET /health` is a process liveness check, not a database or RPC readiness check.
Requests are bounded to 72 KiB (128 KiB on `/pq-proposal` and `/pq-signature`), 32 simultaneous requests per instance, and timed
backend calls. Existing SQL proposal rate and storage limits still apply.

## Verification and limits

Run `node --test test/proposals.test.js test/pgquery.test.js`, then the full
`node --test` and `node build.js`. Run real database coverage with
`MULTISIG_TEST_PG=1 node --test test/schema.test.js` against a local scratch
PostgreSQL server (see that harness for connection settings).

The RPC provider is trusted for chain identity, ownership, and approval reads;
RPC failures reject admission. Ownership can change after verification, so the
dapp and contract must continue checking current ownership at use/execution.
An existing valid signature can be relayed for its exact transaction; this is
intentional and does not let the relayer forge a different transaction.
Descriptions are unsigned metadata and are not proof of transaction intent.
Legacy rows are not retrospectively authenticated by this migration.

Everything that destroys or attributes is verified: proposal insertion, both
metadata writes, adding a signature, retracting one, and retiring a proposal.
Two verification styles, chosen by what the write actually claims.

**Signature-verified** — the claim is about identity, so a signature settles it.
`propose_tx`, `set_wallet_name`, `set_owner_label`, `signed_remove_signature`
and `signed_add_signature`. Adding a signature costs no extra prompt: the
signature is the credential and is already in the request.

**Chain-verified** — the claim is about the chain, so the chain settles it and no
signature is needed. `reconcile_tx` retires a proposal only when the vault's
nonce is strictly past it, which makes the proposal unexecutable by anyone. This
is what `cancel_tx` and `prune_tx` became: both were called from reconciliation,
where the client writes back what it just read and `loadVaultQueue` prunes
superseded rows in a loop, so a wallet prompt would have fired on ordinary page
loads. A proposal at the current nonce is refused with 409 however it is
described.

`POST /register` records a vault. It is the second chain-verified endpoint and
the one that closes a storage attack rather than a tampering one: registration
cannot require ownership, since a vault is registered by whoever opens it and
that person may be reading rather than signing, so anonymous it was a row-
creating endpoint with no ceiling on how many vaults may exist — exhaustion of a
256 MB database with a rate limit in front of it rather than a defence.

Nothing about a vault has to be taken on trust. The caller sends an address; the
service reads `getOwners()`, `threshold()`, `delay()`, `executor()` and `nonce()`
from the contract and records those. An address with no code answers none of
them, so fabricated vaults cannot be recorded at all, and what stays registerable
is the set of genuinely deployed multisigs — finite, and costing gas to grow. The
deployer passed to `register_wallet` is a real owner read from the chain, never
the caller's claim. Only a name and labels come from the request, and only while
the vault is first recorded.

`POST /confirm` records what the chain did with a proposal. Queued is a question
about current state — is this digest in the vault's queue — so it reads
`queued[digest]` and stores the eta the contract holds, not the one the request
offered. Executed is a question about history, and the vault's own
`ExecutionSuccess` log answers it: the service fetches the receipt, requires a
successful status, and requires that log emitted by the vault for this exact
digest. Since the vault emits it, this holds whoever sent the transaction and
whether it arrived through an executor module. The block is read back off the
receipt. Neither the eta, the block nor the transaction hash is taken on trust.

This replaces `mark_queued` and `mark_executed`, which wrote what the chain had
supposedly done on the strength of a named owner — enough to mark a live proposal
executed and remove it from the queue every co-signer reads.

Still anonymous: `record_approval` and `sync_wallet_state`. Do not describe the
whole database as authenticated. `record_approval` writes a table `anon` cannot
read and the dapp never reads; `sync_wallet_state` rewrites an owner set that the
next page load re-derives from chain and repairs.

## Read sessions

`POST /session` takes `{ address, chain_id, issued_at, signature }`, recovers an
EIP-712 `Session` signature, and returns a JWT carrying the proven address and
the `reader` role. `Session` is a fourth primary type and names no vault, so it
cannot be presented as an operation on one. No chain call: whoever signed is who
they are, and what they may read is decided by the database's owner rows.

What it unlocks is narrow and specific. `signatures` is granted to `anon` **by
column** — everything except `signature` itself — so the signer list and the
count stay public, and the bytes do not. That is the split the threat actually
follows: SECURITY.md scopes the replay residual to "anyone reading the signature
store", because a threshold-sized set of signatures is valid on the other route.
Who signed is largely inferable from on-chain approvals anyway and `tx_summary`
reports the count regardless.

The row policy is the other half, and without it a session would be a bypass
rather than a gate: anyone can sign as themselves, so a proven address sees only
the vaults it co-signs on. No claim at all keeps every row, since the bytes are
already unreachable by column. A writer token carries no address and sees
nothing.

`reader` holds SELECT and no write grant of any kind, so a session lifted off a
machine cannot be turned into a write even against the vaults it can read.

Everything else stays public, deliberately: vault addresses, owner sets,
thresholds, delays, nonces and executed transactions are all readable from the
contracts. Vault names, owner labels and proposal descriptions remain readable
too — privacy rather than integrity, and not addressed here. Neither is a read
flood against a ten-connection pool.

**One dependency this concentrated.** Signing, registration, renaming,
reconciliation and confirmation now pass through this service, where they
previously went straight to PostgREST. It is one instance with a 32-request
ceiling, so its availability is now the availability of every write. That is a
deliberate trade — a tampering surface for an availability dependency — and it
wants a second instance and a failure alarm before it is load-bearing for anyone
else.

What makes that a bounded problem rather than the same one is that every column
those RPCs touch is re-derived from chain on the next load, so the damage is
noise and delay rather than anything permanent — which is exactly the property
names and labels lacked, and why they were moved first. `register_wallet` fills
an absent name or label and never replaces a stored one, so re-registration is
not a way back around this. Keep client signature validation and chain
reconciliation enabled; they are what makes the residual recoverable.

References: [PostgREST 12 authentication](https://docs.postgrest.org/en/v12/references/auth.html),
[Render Blueprint configuration](https://render.com/docs/blueprint-spec).
