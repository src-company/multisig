# PQExecutor
[Git Source](https://github.com/src-company/multisig/blob/main/src/mods/PQExecutor.sol)

EXPERIMENTAL executor module authorising wallet execution with
post-quantum signatures through pluggable verifier contracts. Each key
names an IPQVerifier and its public key bytes, so one wallet can mix
schemes — stateless SLH-DSA (FIPS 205), stateful WOTS/XMSS and target-sum
XMSS — and new schemes need no change here. Successor to HashSigExecutor,
with the findings of its external review addressed (audit/).
TIMELOCK. The executor bypasses the wallet's timelock, so this module
applies it instead: `execute` queues for the wallet's own `delay()`, read
at queue time, and a matured entry may be released for GRACE afterwards,
then expires. There is no separate module delay to fall out of step with
the wallet's (a longer one would let ECDSA owners outrun the signers).
AUTHORITY. Until the wallet is locked down, its ECDSA owners keep their
full authority — after the wallet delay they can reconfigure or remove this
module. The post-quantum guarantee is complete only once the module is the
wallet's sole owner. `lockWallet` does that IMMEDIATELY at threshold, and
the batch cancels clear what the owners queued before it.
BRAKES, immediate at threshold: `cancel` (this module's queue) and
`cancelWallet` (the wallet's own queue), each over a LIST of entries in one
bundle; entries already gone are skipped, so one late entry cannot sink the
rest, and the bundle always verifies and burns.
FRESHNESS. Every digest carries the wallet's `epoch`, which `configure`
bumps: rotating keys or thresholds kills all outstanding signatures and
queued entries signed under the old set. Execute bundles also carry a
signed `deadline`.
HYBRID MODE (`ecdsaThreshold != 0`): every action also needs that many
ECDSA signatures from a module-held signer set over the same digest, so an
attacker must break both elliptic curves and the post-quantum code.
STATEFUL keys: the verifier returns the one-time index a signature used and
this module burns it, per key, per chain. Signers must still never release
two signatures on one index, and must keep ONE counter per key across all
chains (see dapp/hashsig.js). STATELESS keys burn nothing.
A verifier has full authority over the keys that name it: the wallet
chooses verifiers in `configure`, which is itself threshold-authorised.
Bundle size: signatures are verifier-specific — WOTS/XMSS 2,272 + 32·height
bytes, SLH-DSA-SHA2-128s 7,856 — and the whole transaction must stay under
the ~128 KB public mempools relay, so size thresholds to the schemes used.
Singleton — one deployment serves all multisigs, keyed by msg.sender.
The constructor refuses a `0x1111`-marked (guard) address.


## Constants
### GRACE
How long a matured queue entry stays releasable.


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


### SENTINEL
The wallet's owner-list sentinel (src/Multisig.sol).


```solidity
address constant SENTINEL = address(1)
```


### EXECUTE_TYPEHASH

```solidity
bytes32 constant EXECUTE_TYPEHASH = keccak256(
    "PQExecute(address multisig,address target,uint256 value,bytes data,uint32 nonce,uint32 epoch,uint48 deadline)"
)
```


### CANCEL_TYPEHASH

```solidity
bytes32 constant CANCEL_TYPEHASH = keccak256("PQCancel(address multisig,bytes32[] hashes,uint32 epoch)")
```


### CANCEL_WALLET_TYPEHASH

```solidity
bytes32 constant CANCEL_WALLET_TYPEHASH =
    keccak256("PQCancelWallet(address multisig,bytes32[] txHashes,uint32 epoch)")
```


### LOCK_TYPEHASH

```solidity
bytes32 constant LOCK_TYPEHASH = keccak256("PQLockWallet(address multisig,uint32 nonce,uint32 epoch)")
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


### queued

```solidity
mapping(address multisig => mapping(bytes32 hash => uint256 eta)) public queued
```


### _used

```solidity
mapping(bytes32 keyId => mapping(uint256 word => uint256 bits)) internal _used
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
previous configuration; the nonce is kept.


```solidity
function configure(
    KeyInput[] calldata keys,
    uint16 threshold,
    address[] calldata ecdsaSigners,
    uint16 ecdsaThreshold
) public;
```

### _setKeys


```solidity
function _setKeys(KeyInput[] calldata keys, uint16 threshold) internal;
```

### _setEcdsa


```solidity
function _setEcdsa(address[] calldata signers, uint16 ecdsaThreshold) internal;
```

### execute

Verifies `threshold` post-quantum signatures (and, in hybrid mode,
`ecdsaThreshold` ECDSA signatures in `ecdsa`) over the execute digest at
the wallet's module nonce and epoch, then executes through the executor
bypass — or, when the wallet has a delay, queues for it.


```solidity
function execute(
    address multisig,
    address target,
    uint256 value,
    bytes calldata data,
    uint48 deadline,
    Sig[] calldata sigs,
    bytes calldata ecdsa
) public;
```

### _useExecuteHash

Consumes the nonce and returns the digest it signs.


```solidity
function _useExecuteHash(address multisig, address target, uint256 value, bytes32 dataHash, uint48 deadline)
    internal
    returns (bytes32);
```

### _useNonce


```solidity
function _useNonce(address multisig) internal returns (uint32 n);
```

### _dispatch


```solidity
function _dispatch(address multisig, address target, uint256 value, bytes calldata data, bytes32 hash) internal;
```

### executeQueued

Releases a matured entry: permissionless, from its eta until GRACE
after it, and only while the wallet is still on the epoch it was signed
under. Entries release in any order — put dependent steps in one
entry through the wallet's `batch`.


```solidity
function executeQueued(
    address multisig,
    address target,
    uint256 value,
    bytes calldata data,
    uint32 nonce,
    uint32 epoch,
    uint48 deadline
) public;
```

### cancel

Cancels entries in this module's queue, immediately, at threshold.
Always verifies (and burns); entries already released or cancelled are
skipped. Returns how many were cancelled.


```solidity
function cancel(address multisig, bytes32[] calldata hashes, Sig[] calldata sigs, bytes calldata ecdsa)
    public
    returns (uint256 cancelled);
```

### cancelWallet

Cancels entries in the WALLET's own timelock queue, immediately,
at threshold — the brake against transactions the ECDSA owners queued
there (before lockdown, or by whoever holds their keys), which would
otherwise mature before anything routed through `execute`. Many entries
per bundle; ones already gone are skipped. Calls nothing on the wallet
but `cancelQueued` (through one `batch`, which bumps its nonce once).


```solidity
function cancelWallet(address multisig, bytes32[] calldata txHashes, Sig[] calldata sigs, bytes calldata ecdsa)
    public
    returns (uint256 cancelled);
```

### lockWallet

Locks the wallet down IMMEDIATELY at threshold: this module becomes
its sole owner (threshold 1) and every other owner is removed, so the
wallet's ECDSA path cannot act again. It moves no funds, and anything
that does still waits out the wallet's timelock. Consumes the nonce.
Already-queued wallet entries are not touched — clear them with
`cancelWallet`.


```solidity
function lockWallet(address multisig, Sig[] calldata sigs, bytes calldata ecdsa) public;
```

### lockSelf

The same lockdown, called by the wallet on itself — e.g. as the
last step of a batch that installs this module, so the owners removed
are read from live state rather than trusted from the proposal. The
module must already be the wallet's executor.


```solidity
function lockSelf() public;
```

### _lock

Makes this module the sole owner at threshold 1, removing every
other owner, whether or not it is already one of them. Refuses an
EIP-7702 account (its EOA key would keep control) and a wallet already
in that state.


```solidity
function _lock(address multisig) internal;
```

### _isDelegated

EIP-7702 delegated EOAs carry 0xef0100 ‖ delegate as their code.


```solidity
function _isDelegated(address a) internal view returns (bool);
```

### _seen

Whether txHashes[i] already appeared earlier in the list.


```solidity
function _seen(bytes32[] calldata txHashes, uint256 i) internal pure returns (bool);
```

### approveEcdsa

Hybrid mode, for ECDSA signers that cannot sign — smart accounts:
approve a digest on chain, then occupy a v = 0 slot in any bundle
carrying it. Approvals are per wallet and per digest; digests already
bind the nonce, epoch and action, so an approval never outlives them.


```solidity
function approveEcdsa(address multisig, bytes32 hash, bool ok) public;
```

### _walletBatch

Runs the first `count` calls of `datas` on the wallet itself, in
one `batch`, through the executor bypass.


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
    uint48 deadline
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
    uint48 deadline
) internal view returns (bytes32);
```

### getCancelHash


```solidity
function getCancelHash(address multisig, bytes32[] calldata hashes, uint32 epoch) public view returns (bytes32);
```

### getCancelWalletHash


```solidity
function getCancelWalletHash(address multisig, bytes32[] calldata txHashes, uint32 epoch)
    public
    view
    returns (bytes32);
```

### getLockHash


```solidity
function getLockHash(address multisig, uint32 nonce, uint32 epoch) public view returns (bytes32);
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


```solidity
function isUsed(bytes32 id, uint256 index) public view returns (bool);
```

### keyId

The id a key gets: keccak256(abi.encode(verifier, publicKey)).


```solidity
function keyId(address verifier, bytes calldata publicKey) public pure returns (bytes32);
```

### _authorize

Every action needs the hash-based threshold and, in hybrid mode,
the ECDSA threshold too — cancels included, so an attacker who breaks
only one scheme cannot block honest actions either.


```solidity
function _authorize(address multisig, bytes32 hash, Sig[] calldata sigs, bytes calldata ecdsa) internal;
```

### _verifyEcdsa

`threshold` 65-byte signatures (r, s, v), strictly ascending by
signer. v = 0 names a signer by address in the first word; it counts if
that signer is the transaction sender or has approved this digest with
`approveEcdsa` — so any number of smart accounts can take part.
Hash-only wallets must pass empty `ecdsa`.


```solidity
function _verifyEcdsa(address multisig, bytes32 hash, uint256 threshold, bytes calldata ecdsa) internal view;
```

### _verify


```solidity
function _verify(address multisig, bytes32 hash, uint256 threshold, Sig[] calldata sigs) internal;
```

### _check

Asks the key's verifier (a STATICCALL: it cannot change state),
then burns the one-time index for stateful schemes.


```solidity
function _check(Key storage k, bytes calldata signature, bytes32 hash) internal;
```

### _burn


```solidity
function _burn(bytes32 id, uint256 index) internal;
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

```solidity
event Queued(address indexed multisig, bytes32 indexed hash, uint256 eta);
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

## Structs
### Key
One signer's key: the verifier for its scheme and its encoded
public key. `id` = keccak256(abi.encode(verifier, publicKey)) keys the
one-time bitmap and fixes the ordering.


```solidity
struct Key {
    address verifier;
    bytes32 id;
    bytes publicKey;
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

