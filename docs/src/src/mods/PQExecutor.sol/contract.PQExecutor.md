# PQExecutor
[Git Source](https://github.com/src-company/multisig/blob/main/src/mods/PQExecutor.sol)

Executor module authorizing wallet execution with
post-quantum signatures through pluggable verifier contracts. Each key
names an IPQVerifier and its public key bytes, so one wallet can mix
schemes — stateless SLH-DSA (FIPS 205), stateful WOTS/XMSS and target-sum
XMSS — and new schemes need no change here.
TIMELOCK. The executor bypasses the wallet's timelock, so this module
applies it instead: `execute` queues for the wallet's own `delay()`, read
at queue time. A matured entry may be released until the EARLIER of
eta + GRACE and its signed deadline + that delay, then expires — so the
signed deadline bounds release as well as submission.
AUTHORITY. From the moment it is installed, this module's threshold
OUTRANKS the wallet's ECDSA owners: with no delay it can cancel anything
they queue (`cancelWallet`) and remove them all (`lockWallet`). Choose the
post-quantum threshold with that in mind. Until the wallet is locked down
the owners can still act through their own timelock — reconfigure or
remove this module — and on a wallet with NO delay they act instantly and
can outrun a lock, so the post-quantum guarantee is complete only once the
module is the wallet's sole owner. `lockWallet` (threshold-signed) and
`lockSelf` (called by the wallet) do that immediately, cancel the listed
entries of the wallet's own queue in the same transaction, and read the
result back.
THE WALLET QUEUE IS THE SHARP EDGE. The wallet's `executeQueued` checks no
owners and never expires, so an entry the ECDSA owners queued and that
survives lockdown still runs: `setExecutor`, `addOwner` or `delegateCall`
there can take over or freeze a locked wallet. List every pending entry
when locking (rebuild them from the wallet's Queued events), and lock
BEFORE a break rather than during one — a flood of entries can outrun
`cancelWallet`, whose list must be strictly ascending and is bounded by
the per-transaction gas cap.
RECOVERY PATH. Every call into the wallet carries a v = 0 slot naming this
module, so once it is the sole owner (threshold 1) it can still act through
the wallet's own owner path if the wallet's executor is ever changed away
from it — through the wallet's timelock when that is non-zero. Executor
changes on a locked wallet should still be one batch of
[newModule.configure(...), setExecutor(newModule)].
BRAKES, immediate at threshold: `cancel` (this module's queue) and
`cancelWallet` (the wallet's own queue), each over a LIST of entries in one
bundle; entries already gone are skipped, so one late entry cannot sink the
rest, and the bundle always verifies and burns. `cancel` also REVOKES any
listed digest that is not queued — an execute bundle signed but not yet
submitted, or any other unused bundle of this wallet — so it can never
authorise. Cancels and locks are one-shot and carry a signed deadline.
FRESHNESS. Every digest carries the wallet's `epoch`, which `configure`
and `deconfigure` bump: rotating keys or thresholds kills all outstanding
signatures and queued entries signed under the old set. Every bundle
carries a signed `deadline`. Releases are permissionless, so a queued key
rotation takes effect when ANYONE releases it, within its window: release
rotations yourselves, with nothing else outstanding.
HYBRID MODE (`ecdsaThreshold != 0`): every action also needs that many
ECDSA signatures from a module-held signer set over the same digest, so an
attacker must break both elliptic curves and the post-quantum code. A
signer that cannot sign (a smart account) approves the exact digest with
`approveEcdsa`; nothing else stands in for a signature.
STATEFUL keys: the verifier returns the one-time index a signature used and
this module burns it, per key, per chain, per deployment. Signers must
still never release two signatures on one index, and must keep ONE counter
per key across all chains, verifiers and modules (see dapp/hashsig.js).
STATELESS keys burn nothing.
VERIFIERS. A verifier has full authority over the keys that name it.
`configure` refuses EIP-7702 delegated verifiers, probes each one for a
well-formed answer, and pins its code hash, which every use re-checks — so
a verifier whose code changes stops verifying rather than changing what it
accepts. Use immutable, non-proxy verifiers.
LIMITS. At most MAX_THRESHOLD post-quantum signatures per bundle (sized for
the bundled verifiers; a costlier scheme needs a lower threshold), and
lockdown removes owners in one batch, so very large owner sets cannot be
locked in one transaction. A locked wallet has no ERC-1271 owner key:
`approveWallet` (threshold-signed) approves a hash in the wallet's own
`approve` registry instead.
Bundle size: signatures are verifier-specific — WOTS/XMSS 2,272 + 32·height
bytes, SLH-DSA-SHA2-128s 7,856 — and the whole transaction must stay under
the ~128 KB public mempools relay, so size thresholds to the schemes used.
Singleton — one deployment serves all multisigs, keyed by msg.sender.
The constructor refuses a `0x1111`-marked (guard) address.


## Constants
### GRACE
How long a matured queue entry stays releasable, at most.


```solidity
uint256 public constant GRACE = 14 days
```


### MAX_PUBLIC_KEY
Bounds per-key storage; the largest built-in public key is 96 bytes.


```solidity
uint256 constant MAX_PUBLIC_KEY = 256
```


### MAX_KEYS
At most this many keys (and ECDSA signers) per wallet.


```solidity
uint256 constant MAX_KEYS = 32
```


### MAX_THRESHOLD
At most this many post-quantum signatures per bundle. A threshold
no transaction can carry would brick a locked-down wallet: an
SLH-DSA-SHA2-128s signature costs ~1.1M gas with its calldata, and the
per-transaction gas cap is 2^24 (EIP-7825), so 12 leaves headroom for
the rest of the call — and keeps the bundle under the ~128 KB relay limit.


```solidity
uint256 constant MAX_THRESHOLD = 12
```


### HALF_N
secp256k1n / 2: signatures above it are the malleable twin.


```solidity
uint256 constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
```


### SENTINEL
The wallet's owner-list sentinel (src/Multisig.sol).


```solidity
address constant SENTINEL = address(1)
```


### EXECUTE_TYPEHASH

```solidity
bytes32 constant EXECUTE_TYPEHASH = keccak256(
    "PQExecute(address multisig,address target,uint256 value,bytes data,uint32 nonce,uint32 epoch,uint48 deadline,uint64 minGas)"
)
```


### CANCEL_TYPEHASH

```solidity
bytes32 constant CANCEL_TYPEHASH =
    keccak256("PQCancel(address multisig,bytes32[] hashes,uint32 epoch,uint48 deadline)")
```


### CANCEL_WALLET_TYPEHASH

```solidity
bytes32 constant CANCEL_WALLET_TYPEHASH =
    keccak256("PQCancelWallet(address multisig,bytes32[] txHashes,uint32 epoch,uint48 deadline)")
```


### LOCK_TYPEHASH

```solidity
bytes32 constant LOCK_TYPEHASH =
    keccak256("PQLockWallet(address multisig,bytes32[] txHashes,uint32 epoch,uint48 deadline)")
```


### APPROVE_WALLET_TYPEHASH

```solidity
bytes32 constant APPROVE_WALLET_TYPEHASH =
    keccak256("PQApproveWallet(address multisig,bytes32 hash,bool ok,uint32 nonce,uint32 epoch,uint48 deadline)")
```


## State Variables
### configs

```solidity
mapping(address multisig => Config) public configs
```


### _keys

```solidity
mapping(address multisig => Key[]) internal _keys
```


### _queue
eta in the low 64 bits, the last releasable second above them.


```solidity
mapping(address multisig => mapping(bytes32 hash => uint256 entry)) internal _queue
```


### _used
One-time indexes burned, keyed by keccak256(publicKey) alone, so a
key re-registered under another verifier address shares its bitmap.


```solidity
mapping(bytes32 burnKey => mapping(uint256 word => uint256 bits)) internal _used
```


### spent
Digests that can never authorise again: one-shot bundles (cancels
and locks) once used, and any bundle a cancel revoked before it ran.


```solidity
mapping(address multisig => mapping(bytes32 digest => bool)) public spent
```


### _ecdsaSigners

```solidity
mapping(address multisig => address[]) internal _ecdsaSigners
```


### isEcdsaSigner

```solidity
mapping(address multisig => mapping(address signer => bool)) public isEcdsaSigner
```


### ecdsaApproved

```solidity
mapping(address multisig => mapping(address signer => mapping(bytes32 hash => bool))) public ecdsaApproved
```


## Functions
### constructor


```solidity
constructor() payable;
```

### configure

Replaces the caller's key set and, for hybrid mode, its ECDSA
signer set (`ecdsaThreshold` 0 with no signers = hash-only). Key ids
and signers must be strictly ascending. Bumps the epoch, which
invalidates every outstanding signature and queued entry made under the
previous configuration; the nonce is kept. Nothing here proves the new
set can sign: a locked wallet should rotate one key at a time.


```solidity
function configure(
    KeyInput[] calldata keys,
    uint16 threshold,
    address[] calldata ecdsaSigners,
    uint16 ecdsaThreshold
) public;
```

### deconfigure

Clears the caller's configuration — keys, hybrid signers and both
thresholds — and bumps the epoch, so nothing signed or queued under it
can run if the module is installed again. For a wallet uninstalling
the module; re-install as one batch of [configure(...), setExecutor].


```solidity
function deconfigure() public;
```

### _setKeys


```solidity
function _setKeys(KeyInput[] calldata keys, uint16 threshold) internal;
```

### _checkVerifier

A verifier must be a contract that is not an EIP-7702 delegated
EOA (whose code can change at will), and must answer garbage with a
well-formed (false, 0) — evidence it implements IPQVerifier at all.


```solidity
function _checkVerifier(address verifier) internal view;
```

### _checkKey

The verifier must call the key well-formed: a key no signature
could verify against would otherwise count toward the threshold and
could brick a locked wallet.


```solidity
function _checkKey(address verifier, bytes calldata publicKey) internal view;
```

### _setEcdsa


```solidity
function _setEcdsa(address[] calldata signers, uint16 ecdsaThreshold) internal;
```

### _clearEcdsa


```solidity
function _clearEcdsa() internal;
```

### execute

Verifies `threshold` post-quantum signatures (and, in hybrid mode,
`ecdsaThreshold` ECDSA signatures in `ecdsa`) over the execute digest at
the wallet's module nonce and epoch, then executes through the executor
bypass — or, when the wallet has a delay, queues for it. `minGas` is
signed: whoever submits or releases must supply at least that much gas
for the call, so a target that swallows a failing inner call cannot be
starved into a partial effect. 0 sets no floor.
A bundle whose call reverts reverts whole: nothing is consumed, and it
stays submittable until its deadline. Keep deadlines short, or revoke it
with `cancel`.


```solidity
function execute(
    address multisig,
    address target,
    uint256 value,
    bytes calldata data,
    uint48 deadline,
    uint64 minGas,
    Sig[] calldata sigs,
    bytes calldata ecdsa
) public;
```

### _useExecuteHash

Consumes the nonce and returns the digest it signs.


```solidity
function _useExecuteHash(
    address multisig,
    address target,
    uint256 value,
    bytes32 dataHash,
    uint48 deadline,
    uint64 minGas
) internal returns (bytes32);
```

### _gasFloor

Enough gas left that `minGas` reaches the target through the two
calls in between (each keeps back 1/64 under EIP-150), with headroom
for the wallet's own bookkeeping.


```solidity
function _gasFloor(uint64 minGas) internal view;
```

### _useNonce


```solidity
function _useNonce(address multisig) internal returns (uint32 n);
```

### _dispatch


```solidity
function _dispatch(
    address multisig,
    address target,
    uint256 value,
    bytes calldata data,
    bytes32 hash,
    uint48 deadline,
    uint64 minGas
) internal;
```

### _enqueue

Queues `hash`, releasable from eta until the earlier of GRACE
after it and the signed deadline plus the delay.


```solidity
function _enqueue(address multisig, bytes32 hash, uint256 delay, uint48 deadline) internal returns (uint256 eta);
```

### _emitQueued


```solidity
function _emitQueued(
    address multisig,
    bytes32 hash,
    uint256 eta,
    address target,
    uint256 value,
    bytes calldata data,
    uint48 deadline,
    uint64 minGas
) internal;
```

### executeQueued

Releases a matured entry: permissionless, from its eta until the
earlier of GRACE after it and its signed deadline plus the delay it
queued under, and only while the wallet is still on the epoch it was
signed under. Entries release in any order — put dependent steps in one
entry through the wallet's `batch`. Each release bumps the wallet's
nonce, which voids owner-signed wallet transactions at that nonce.


```solidity
function executeQueued(
    address multisig,
    address target,
    uint256 value,
    bytes calldata data,
    uint32 nonce,
    uint32 epoch,
    uint48 deadline,
    uint64 minGas
) public;
```

### cancel

Cancels entries in this module's queue, immediately, at threshold,
and REVOKES every listed digest that is not queued: a signed execute
bundle nobody has submitted yet, or any other unused bundle of this
wallet, can then never authorise. One-shot, with a signed deadline, so
a leaked cancel cannot be replayed later as a veto. Returns how many
queued entries were cancelled.


```solidity
function cancel(
    address multisig,
    bytes32[] calldata hashes,
    uint48 deadline,
    Sig[] calldata sigs,
    bytes calldata ecdsa
) public returns (uint256 cancelled);
```

### cancelWallet

Cancels entries in the WALLET's own timelock queue, immediately,
at threshold — the brake against transactions the ECDSA owners queued
there (before lockdown, or by whoever holds their keys), which would
otherwise mature before anything routed through `execute`. Many entries
per bundle, strictly ascending; ones already gone are skipped. Calls
nothing on the wallet but `cancelQueued` (through one `batch`, which
bumps its nonce once).


```solidity
function cancelWallet(
    address multisig,
    bytes32[] calldata txHashes,
    uint48 deadline,
    Sig[] calldata sigs,
    bytes calldata ecdsa
) public returns (uint256 cancelled);
```

### _queueCancels

Appends a cancelQueued call to `datas` (from `k`) for each listed
hash still in the wallet's queue. The list must be strictly ascending,
so de-duplication is linear. Returns the new length.


```solidity
function _queueCancels(address multisig, bytes32[] calldata txHashes, bytes[] memory datas, uint256 k)
    internal
    returns (uint256);
```

### lockWallet

Locks the wallet down IMMEDIATELY at threshold: this module becomes
its sole owner (threshold 1), every other owner is removed, and every
listed entry still in the wallet's own queue is cancelled — in one
transaction, so the ECDSA path cannot act again and nothing it queued
can follow. It moves no funds, and anything that does still waits out
the wallet's timelock. Does not consume the execute nonce; a published
lock bundle runs once, and only until its deadline (or a configure).


```solidity
function lockWallet(
    address multisig,
    bytes32[] calldata txHashes,
    uint48 deadline,
    Sig[] calldata sigs,
    bytes calldata ecdsa
) public;
```

### lockSelf

The same lockdown, called by the wallet on itself — e.g. as the
last step of a wallet batch that configures and installs this module,
so the owners removed are read from live state rather than trusted from
the proposal. The module must already be the wallet's executor (in a
factory createWithCalls the factory is executor until the end, so lock
there with a follow-up lockWallet).


```solidity
function lockSelf(bytes32[] calldata txHashes) public;
```

### _lock

Makes this module the sole owner at threshold 1, removing every
other owner, whether or not it is already one of them, and cancels the
listed wallet-queue entries. Refuses a wallet with no configuration
here (it could never act again), an EIP-7702 account (its EOA key would
keep control) and a wallet already in that state.


```solidity
function _lock(address multisig, bytes32[] calldata txHashes) internal;
```

### _checkLocked

Reads the wallet back after the lock batch: this module the only
listed owner at threshold 1, and none of the listed entries still
queued. Catches a wallet whose fallback swallowed a call. It cannot see
an owner planted off-list, or a queue entry with no Queued event, by an
earlier wallet delegateCall: a lock certifies only wallets that never
ran untrusted delegateCall code.


```solidity
function _checkLocked(address multisig, bytes32[] calldata txHashes) internal view;
```

### approveWallet

Approves (or revokes) `hash` in the wallet's own `approve`
registry, at threshold — which this module can do as the wallet's
owner. On a locked wallet that is the only way to satisfy ERC-1271
(Multisig.isValidSignature accepts an owner's on-chain approval of the
SafeMessage digest). Consumes the execute nonce.


```solidity
function approveWallet(
    address multisig,
    bytes32 hash,
    bool ok,
    uint48 deadline,
    Sig[] calldata sigs,
    bytes calldata ecdsa
) public;
```

### _useApproveHash

Consumes the nonce and returns the wallet-approval digest it signs.


```solidity
function _useApproveHash(address multisig, bytes32 hash, bool ok, uint48 deadline) internal returns (bytes32);
```

### _isDelegated

EIP-7702 delegated EOAs carry 0xef0100 ‖ delegate as their code.


```solidity
function _isDelegated(address a) internal view returns (bool);
```

### approveEcdsa

Hybrid mode, for ECDSA signers that cannot sign — smart accounts:
approve a digest on chain, then occupy a v = 0 slot in any bundle
carrying it. Approvals are per wallet and per digest; every digest binds
a deadline, and execute and wallet-approval digests a nonce too, while
cancels and locks are one-shot.


```solidity
function approveEcdsa(address multisig, bytes32 hash, bool ok) public;
```

### _walletExec

Calls the wallet. The v = 0 slot naming this module is ignored
while it is the wallet's executor (the bypass skips verification), and
is a valid owner signature once it is the sole owner at threshold 1 —
the recovery path if the wallet's executor is ever changed away.


```solidity
function _walletExec(address multisig, address target, uint256 value, bytes memory data) internal;
```

### _walletBatch

Runs the first `count` calls of `datas` on the wallet itself, in
one `batch`.


```solidity
function _walletBatch(address multisig, bytes[] memory datas, uint256 count) internal;
```

### DOMAIN_SEPARATOR


```solidity
function DOMAIN_SEPARATOR() public view returns (bytes32);
```

### _typed


```solidity
function _typed(bytes32 structHash) internal view returns (bytes32);
```

### getExecuteHash


```solidity
function getExecuteHash(
    address multisig,
    address target,
    uint256 value,
    bytes calldata data,
    uint32 nonce,
    uint32 epoch,
    uint48 deadline,
    uint64 minGas
) public view returns (bytes32);
```

### _executeHash


```solidity
function _executeHash(
    address multisig,
    address target,
    uint256 value,
    bytes32 dataHash,
    uint32 nonce,
    uint32 epoch,
    uint48 deadline,
    uint64 minGas
) internal view returns (bytes32);
```

### getCancelHash


```solidity
function getCancelHash(address multisig, bytes32[] calldata hashes, uint32 epoch, uint48 deadline)
    public
    view
    returns (bytes32);
```

### getCancelWalletHash


```solidity
function getCancelWalletHash(address multisig, bytes32[] calldata txHashes, uint32 epoch, uint48 deadline)
    public
    view
    returns (bytes32);
```

### getLockHash


```solidity
function getLockHash(address multisig, bytes32[] calldata txHashes, uint32 epoch, uint48 deadline)
    public
    view
    returns (bytes32);
```

### getApproveWalletHash


```solidity
function getApproveWalletHash(address multisig, bytes32 hash, bool ok, uint32 nonce, uint32 epoch, uint48 deadline)
    public
    view
    returns (bytes32);
```

### queued

A queued entry's eta, or 0 if it is not queued.


```solidity
function queued(address multisig, bytes32 hash) public view returns (uint256);
```

### queuedUntil

The last second a queued entry may be released, or 0.


```solidity
function queuedUntil(address multisig, bytes32 hash) public view returns (uint256);
```

### effectiveDelay

The delay `execute` applies: the wallet's own, read at queue time.


```solidity
function effectiveDelay(address multisig) public view returns (uint256);
```

### getKeys


```solidity
function getKeys(address multisig) public view returns (Key[] memory);
```

### getEcdsaSigners


```solidity
function getEcdsaSigners(address multisig) public view returns (address[] memory);
```

### isUsed

Whether a stateful key's one-time index has been burned on THIS
chain. A false answer does NOT make an index safe to sign with —
signatures that never reached the chain are invisible here.
`burnKey` is keccak256(publicKey): the bitmap is shared by every
verifier the same key bytes are registered under.


```solidity
function isUsed(bytes32 burnKey, uint256 index) public view returns (bool);
```

### keyId

The id a key gets: keccak256(abi.encode(verifier, publicKey)).


```solidity
function keyId(address verifier, bytes calldata publicKey) public pure returns (bytes32);
```

### _authorize

Every action needs the hash-based threshold and, in hybrid mode,
the ECDSA threshold too — cancels included, so an attacker who breaks
only one scheme cannot block honest actions either. The ECDSA half is
checked first: it is a cheap view, and a bad one must not leave
published post-quantum signatures behind on unburned one-time indexes.


```solidity
function _authorize(address multisig, bytes32 hash, Sig[] calldata sigs, bytes calldata ecdsa) internal;
```

### _cancelDigest

The one-shot digests at the wallet's current epoch.


```solidity
function _cancelDigest(address multisig, bytes32[] calldata hashes, uint48 deadline)
    internal
    view
    returns (bytes32);
```

### _cancelWalletDigest


```solidity
function _cancelWalletDigest(address multisig, bytes32[] calldata txHashes, uint48 deadline)
    internal
    view
    returns (bytes32);
```

### _lockDigest


```solidity
function _lockDigest(address multisig, bytes32[] calldata txHashes, uint48 deadline)
    internal
    view
    returns (bytes32);
```

### _authorizeOnce

Authorises a one-shot bundle and marks it spent.


```solidity
function _authorizeOnce(address multisig, bytes32 hash, Sig[] calldata sigs, bytes calldata ecdsa) internal;
```

### _verifyEcdsa

`threshold` 65-byte signatures (r, s, v), strictly ascending by
signer, low-s only. v = 0 names a signer by address in the first word;
it counts only if that signer has approved this exact digest with
`approveEcdsa` — so any number of smart accounts can take part, and a
contract signer that forwards arbitrary calls gains nothing.
Hash-only wallets must pass empty `ecdsa`.


```solidity
function _verifyEcdsa(address multisig, bytes32 hash, uint256 threshold, bytes calldata ecdsa) internal view;
```

### _verify


```solidity
function _verify(address multisig, bytes32 hash, uint256 threshold, Sig[] calldata sigs) internal;
```

### _check

Asks the key's verifier (a STATICCALL: it cannot change state) —
only while its code is still what was configured — then burns the
one-time index for stateful schemes.


```solidity
function _check(Key storage k, bytes calldata signature, bytes32 hash) internal;
```

### _burn


```solidity
function _burn(bytes32 burnKey, uint256 index) internal;
```

## Events
### Configured

```solidity
event Configured(address indexed multisig, uint256 keys, uint16 threshold, uint32 epoch);
```

### HybridConfigured

```solidity
event HybridConfigured(address indexed multisig, uint256 signers, uint16 ecdsaThreshold);
```

### Executed

```solidity
event Executed(address indexed multisig, bytes32 indexed hash, uint32 nonce);
```

### Queued
Carries the whole entry, so owners and monitors can see from logs
alone what will run on the wallet, and anyone can release it.


```solidity
event Queued(
    address indexed multisig,
    bytes32 indexed hash,
    uint256 eta,
    address target,
    uint256 value,
    bytes data,
    uint32 nonce,
    uint32 epoch,
    uint48 deadline,
    uint64 minGas
);
```

### Revoked

```solidity
event Revoked(address indexed multisig, bytes32 indexed hash);
```

### Cancelled

```solidity
event Cancelled(address indexed multisig, bytes32 indexed hash);
```

### WalletCancelled

```solidity
event WalletCancelled(address indexed multisig, bytes32 indexed txHash);
```

### WalletLocked

```solidity
event WalletLocked(address indexed multisig, uint256 ownersRemoved);
```

### WalletApproved

```solidity
event WalletApproved(address indexed multisig, bytes32 indexed hash, bool ok);
```

### EcdsaApproved

```solidity
event EcdsaApproved(address indexed multisig, address indexed signer, bytes32 indexed hash, bool ok);
```

## Errors
### InvalidSig

```solidity
error InvalidSig();
```

### OneTimeUsed

```solidity
error OneTimeUsed();
```

### InvalidConfig

```solidity
error InvalidConfig();
```

### NotQueued

```solidity
error NotQueued();
```

### NotReady

```solidity
error NotReady(uint256 eta);
```

### Expired

```solidity
error Expired(uint256 at);
```

### StaleEpoch

```solidity
error StaleEpoch();
```

### AlreadyLocked

```solidity
error AlreadyLocked();
```

### Delegated

```solidity
error Delegated();
```

### NotConfigured

```solidity
error NotConfigured();
```

### Spent

```solidity
error Spent();
```

### LowGas

```solidity
error LowGas();
```

### LockFailed

```solidity
error LockFailed();
```

## Structs
### Key
One signer's key: the verifier for its scheme, its encoded public
key, and the verifier's code hash when configured. `id` =
keccak256(abi.encode(verifier, publicKey)) keys the one-time bitmap and
fixes the ordering.


```solidity
struct Key {
    address verifier;
    bytes32 id;
    bytes publicKey;
    bytes32 codehash;
}
```

### KeyInput
A key as passed to `configure`.


```solidity
struct KeyInput {
    address verifier;
    bytes publicKey;
}
```

### Sig
One signer's signature: `key` indexes the wallet's key list
(strictly ascending across a bundle); `signature` is in the format its
verifier documents.


```solidity
struct Sig {
    uint256 key;
    bytes signature;
}
```

### Config

```solidity
struct Config {
    uint16 threshold;
    uint32 nonce;
    uint32 epoch;
    uint16 ecdsaThreshold;
}
```

