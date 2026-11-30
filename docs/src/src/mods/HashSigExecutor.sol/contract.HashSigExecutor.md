# HashSigExecutor
[Git Source](https://github.com/src-company/multisig/blob/main/src/mods/HashSigExecutor.sol)

EXPERIMENTAL executor module authorising execution with hash-based
signatures instead of ECDSA. Security rests only on keccak256 — an
assumption the chain already makes — rather than on the elliptic-curve
discrete log, which a quantum computer (or an unexpected mathematical
advance) would break.
Scheme: XMSS-style. Each signer holds a Merkle tree of 2^height Winternitz
one-time keys (WOTS, w = 16, 67 chains of 32-byte keccak256 values). All
hashes are tweaked with the key's public seed and a domain-separating
address word, following the SPHINCS+ "simple" construction, so work spent
attacking one key, leaf or chain does not carry over to another.
chain step:  x' = keccak256(seed ‖ (leaf << 64 | chain << 16 | step) ‖ x)
leaf:        L  = keccak256(seed ‖ (1 << 248 | leaf << 64) ‖ end_0 ‖ … ‖ end_66)
tree node:   N  = keccak256(seed ‖ (2 << 248 | level << 128 | index) ‖ left ‖ right)
message:     md = keccak256(abi.encode(r, seed, root, leaf, digest))
md supplies 64 base-16 digits; a 3-digit checksum of (15 - digit) follows.
STATEFUL: a leaf must never sign two different messages. The module burns
every leaf it verifies, so a burned leaf can never be used again, but it
cannot see signatures that never reach the chain. Signers must persist their
next leaf index BEFORE releasing a signature, and must treat a leaf as spent
once any signature made with it has left the device, whatever the chain says.
The executor bypasses the wallet's timelock, so execution waits for the
LONGER of this module's delay and the wallet's own `delay()` — installing
the module never shortens the window the wallet's timelock promises.
Cancels are always immediate at threshold: `cancel` for this module's
queue, `cancelWallet` for the wallet's own (the module takes the executor
slot TimelockExecutor would otherwise hold, so it must provide that brake).
HYBRID MODE (`ecdsaThreshold != 0`): every action also needs that many ECDSA
signatures, from a signer set held HERE, over the same digest. An attacker
must then break both schemes — elliptic curves AND this hash-based code —
which guards the new code against implementation bugs while ECDSA is still
sound. The set lives in the module, not the wallet, so the wallet can be
locked down (owners = this module) and still demand both: requiring the
wallet's own owners would leave them able to act alone through the wallet.
Singleton — one deployment serves all multisigs, keyed by msg.sender.
WARNING: Do NOT deploy at a vanity `0x1111` address (pre/post guard).


## Constants
### MAX_HEIGHT

```solidity
uint256 constant MAX_HEIGHT = 32
```


### MAX_KEYS
Bounds the bundle: each signature is ~2.4 KB of calldata and ~115k
gas, so 32 keep a full-threshold transaction under the 128 KB public
mempools relay and far under the per-transaction gas cap. A threshold
no transaction can carry would brick a locked-down wallet.


```solidity
uint256 constant MAX_KEYS = 32
```


### EXECUTE_TYPEHASH

```solidity
bytes32 constant EXECUTE_TYPEHASH =
    keccak256("HashSigExecute(address multisig,address target,uint256 value,bytes data,uint32 nonce)")
```


### CANCEL_TYPEHASH

```solidity
bytes32 constant CANCEL_TYPEHASH = keccak256("HashSigCancel(address multisig,bytes32 hash)")
```


### CANCEL_WALLET_TYPEHASH

```solidity
bytes32 constant CANCEL_WALLET_TYPEHASH = keccak256("HashSigCancelWallet(address multisig,bytes32 txHash)")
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
mapping(bytes32 root => mapping(uint256 word => uint256 bits)) internal _used
```


### _ecdsaSigners

```solidity
mapping(address multisig => address[]) internal _ecdsaSigners
```


### isEcdsaSigner

```solidity
mapping(address multisig => mapping(address signer => bool)) public isEcdsaSigner
```


## Functions
### constructor


```solidity
constructor() payable;
```

### configure

Replaces the caller's key set and, for hybrid mode, its ECDSA
signer set (`ecdsaThreshold` 0 with no signers = hash-only). Roots and
signers must be strictly ascending. The nonce is kept, and entries
already queued are NOT cancelled — cancel them explicitly when rotating
away from a compromised key.


```solidity
function configure(
    Key[] calldata keys,
    uint16 threshold,
    uint32 delay,
    address[] calldata ecdsaSigners,
    uint16 ecdsaThreshold
) public;
```

### _setKeys


```solidity
function _setKeys(Key[] calldata keys, uint16 threshold, uint32 delay) internal;
```

### _setEcdsa


```solidity
function _setEcdsa(address[] calldata signers, uint16 ecdsaThreshold) internal;
```

### execute

Verifies `threshold` hash-based signatures (and, in hybrid mode,
`ecdsaThreshold` ECDSA signatures in `ecdsa`) over the module's own
digest at the wallet's module nonce, then executes through the executor
bypass — or queues for the effective delay when there is one.


```solidity
function execute(
    address multisig,
    address target,
    uint256 value,
    bytes calldata data,
    Sig[] calldata sigs,
    bytes calldata ecdsa
) public;
```

### _useNonce


```solidity
function _useNonce(address multisig) internal returns (uint32 n);
```

### _dispatch


```solidity
function _dispatch(address multisig, address target, uint256 value, bytes calldata data, bytes32 hash, uint32 n)
    internal;
```

### executeQueued

Permissionless once the queued entry has matured.


```solidity
function executeQueued(address multisig, address target, uint256 value, bytes calldata data, uint32 nonce) public;
```

### cancel

Cancels an entry in this module's queue. Immediate: at threshold
hash-based signatures over a cancel digest, or when called by the
wallet itself. Refuses an entry that is not queued, so a late cancel
fails loudly instead of reading as a success.


```solidity
function cancel(address multisig, bytes32 hash, Sig[] calldata sigs, bytes calldata ecdsa) public;
```

### cancelWallet

Cancels an entry in the WALLET's own timelock queue, immediately,
at threshold hash-based signatures. Without it the only route to the
wallet's `cancelQueued` would be `execute`, which waits at least the
wallet's delay — so a transaction queued there by the ECDSA owners
(before lockdown, or by whoever holds their keys) would always mature
first. Calls nothing but `cancelQueued`.


```solidity
function cancelWallet(address multisig, bytes32 txHash, Sig[] calldata sigs, bytes calldata ecdsa) public;
```

### DOMAIN_SEPARATOR


```solidity
function DOMAIN_SEPARATOR() public view returns (bytes32);
```

### getExecuteHash


```solidity
function getExecuteHash(address multisig, address target, uint256 value, bytes calldata data, uint32 nonce)
    public
    view
    returns (bytes32);
```

### getCancelHash


```solidity
function getCancelHash(address multisig, bytes32 hash) public view returns (bytes32);
```

### effectiveDelay

The delay `execute` applies: the longer of the module's and the wallet's.


```solidity
function effectiveDelay(address multisig) public view returns (uint256);
```

### getCancelWalletHash


```solidity
function getCancelWalletHash(address multisig, bytes32 txHash) public view returns (bytes32);
```

### getKeys


```solidity
function getKeys(address multisig) public view returns (Key[] memory);
```

### getEcdsaSigners


```solidity
function getEcdsaSigners(address multisig) public view returns (address[] memory);
```

### isLeafUsed

Whether a leaf has been burned on chain. A false answer does NOT
make a leaf safe to sign with — see the contract note on state.


```solidity
function isLeafUsed(bytes32 root, uint256 leaf) public view returns (bool);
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
signer. v = 0 marks the transaction sender as a signer, with the
address in the first word — so a smart account can take part by
submitting. Hash-only wallets must pass empty `ecdsa`.


```solidity
function _verifyEcdsa(address multisig, bytes32 hash, uint256 threshold, bytes calldata ecdsa) internal view;
```

### _verify


```solidity
function _verify(address multisig, bytes32 hash, uint256 threshold, Sig[] calldata sigs) internal;
```

### _check

Burns the signature's leaf, then checks it against the key's root.
A failed check reverts the burn with it.


```solidity
function _check(Key storage k, Sig calldata s, bytes32 hash) internal;
```

### _burn


```solidity
function _burn(bytes32 root, uint256 leaf) internal;
```

### _wotsLeaf

Completes each WOTS chain from the signed position to the end
(position 15) and compresses the 67 endpoints into the leaf.


```solidity
function _wotsLeaf(bytes32 seed, uint256 leaf, bytes32 md, bytes32[67] calldata chain)
    internal
    pure
    returns (bytes32 pk);
```

### _merkleRoot


```solidity
function _merkleRoot(bytes32 seed, uint256 index, bytes32 node, bytes32[] calldata path)
    internal
    pure
    returns (bytes32);
```

## Events
### Configured

```solidity
event Configured(address indexed multisig, uint256 keys, uint16 threshold, uint32 delay);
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

## Errors
### InvalidSig

```solidity
error InvalidSig();
```

### LeafUsed

```solidity
error LeafUsed();
```

### InvalidConfig

```solidity
error InvalidConfig();
```

### NotReady

```solidity
error NotReady(uint256 eta);
```

### NotQueued

```solidity
error NotQueued();
```

## Structs
### Key
One signer's long-term public key. `height` fixes the tree size
(2^height one-time signatures) and the Merkle path length.


```solidity
struct Key {
    bytes32 seed;
    bytes32 root;
    uint8 height;
}
```

### Sig
One signer's signature. `key` indexes the wallet's key list; keys
must appear in strictly ascending index order.


```solidity
struct Sig {
    uint256 key;
    uint256 leaf;
    bytes32 r;
    bytes32[67] chain;
    bytes32[] path;
}
```

### Config

```solidity
struct Config {
    uint16 threshold;
    uint32 delay;
    uint32 nonce;
    uint16 ecdsaThreshold;
}
```

