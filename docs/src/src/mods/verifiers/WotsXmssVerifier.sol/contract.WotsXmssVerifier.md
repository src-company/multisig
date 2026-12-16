# WotsXmssVerifier
[Git Source](https://github.com/src-company/multisig/blob/main/src/mods/verifiers/WotsXmssVerifier.sol)

**Inherits:**
[IPQVerifier](/src/mods/interfaces/IPQVerifier.sol/interface.IPQVerifier.md)

EXPERIMENTAL. Stateful XMSS-style verifier for PQExecutor: the same
scheme as HashSigExecutor (WOTS w = 16, 67 chains, keccak256 tweakable
hashes, Merkle tree), so dapp/hashsig.js signs for both. See
HashSigExecutor for the full spec and security notes; in short:
chain step:  x' = keccak256(seed ‖ (leaf << 64 | chain << 16 | step) ‖ x)
leaf:        L  = keccak256(seed ‖ (1 << 248 | leaf << 64) ‖ end_0 ‖ … ‖ end_66)
tree node:   N  = keccak256(seed ‖ (2 << 248 | level << 128 | index) ‖ left ‖ right)
message:     md = keccak256(abi.encode(r, seed, root, leaf, digest))
Encodings (exact; anything else verifies false):
publicKey = abi.encode(bytes32 seed, bytes32 root, uint8 height), height ≤ 32
signature = abi.encode(uint256 leaf, bytes32 r, bytes32[67] chain, bytes32[] path)
with path.length == height and leaf < 2^height
Returns the leaf as `oneTime`; the executor burns it.
Domain separation: the chain-step address carries no type byte (it is 0),
unlike the leaf (1) and node (2) addresses. Chain steps stay distinct by
input length (96 bytes, against 2,208 for leaves and 128 for nodes) and
because `leaf < 2^32` keeps the leaf field below the type byte. Kept for
compatibility with HashSigExecutor keys; TargetSumXmssVerifier tags all
three.


## Constants
### MAX_HEIGHT

```solidity
uint256 constant MAX_HEIGHT = 32
```


### HEAD

```solidity
uint256 constant HEAD = 70 * 32
```


## Functions
### validKey

96 bytes: seed, root, and a tree height of at most MAX_HEIGHT.


```solidity
function validKey(bytes calldata publicKey) external pure returns (bool);
```

### verify


```solidity
function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature)
    external
    pure
    returns (bool ok, uint256 oneTime);
```

### _root

The Merkle root the signature implies. Lengths are already checked.


```solidity
function _root(bytes calldata publicKey, bytes32 digest, bytes calldata signature, uint256 leaf, uint256 height)
    internal
    pure
    returns (bytes32);
```

### _wotsLeaf

As HashSigExecutor._wotsLeaf, reading the 67 chain values from raw
calldata at `chain`.


```solidity
function _wotsLeaf(bytes32 seed, uint256 leaf, bytes32 md, uint256 chain) internal pure returns (bytes32 pk);
```

### _merkleRoot

As HashSigExecutor._merkleRoot, reading `length` siblings from raw
calldata at `path`.


```solidity
function _merkleRoot(bytes32 seed, uint256 index, bytes32 node, uint256 path, uint256 length)
    internal
    pure
    returns (bytes32);
```

