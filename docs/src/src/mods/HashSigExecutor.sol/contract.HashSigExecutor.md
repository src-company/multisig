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
Execution honours this module's own delay, not the wallet's (the executor
bypasses the wallet's timelock). Cancel is always immediate at threshold.
Singleton — one deployment serves all multisigs, keyed by msg.sender.
WARNING: Do NOT deploy at a vanity `0x1111` address (pre/post guard).


## Constants
### MAX_HEIGHT

```solidity
uint256 constant MAX_HEIGHT = 32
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


## Functions
### constructor


```solidity
constructor() payable;
```

### configure

Replaces the caller's key set. Roots must be strictly ascending.
The nonce is kept, and entries already queued are NOT cancelled — cancel
them explicitly when rotating away from a compromised key.


```solidity
function configure(Key[] calldata keys, uint16 threshold, uint32 delay) public;
```

### execute

Verifies `threshold` hash-based signatures over the module's own
digest at the wallet's module nonce, then executes through the executor
bypass — or queues for the module delay when one is set.


```solidity
function execute(address multisig, address target, uint256 value, bytes calldata data, Sig[] calldata sigs) public;
```

### executeQueued

Permissionless once the queued entry has matured.


```solidity
function executeQueued(address multisig, address target, uint256 value, bytes calldata data, uint32 nonce) public;
```

### cancel

Cancels a queued entry. Immediate: at threshold hash-based
signatures over a cancel digest, or when called by the wallet itself.


```solidity
function cancel(address multisig, bytes32 hash, Sig[] calldata sigs) public;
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

### getKeys


```solidity
function getKeys(address multisig) public view returns (Key[] memory);
```

### isLeafUsed

Whether a leaf has been burned on chain. A false answer does NOT
make a leaf safe to sign with — see the contract note on state.


```solidity
function isLeafUsed(bytes32 root, uint256 leaf) public view returns (bool);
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
}
```

