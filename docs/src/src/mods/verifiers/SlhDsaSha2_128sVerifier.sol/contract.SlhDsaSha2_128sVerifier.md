# SlhDsaSha2_128sVerifier
[Git Source](https://github.com/src-company/multisig/blob/main/src/mods/verifiers/SlhDsaSha2_128sVerifier.sol)

**Inherits:**
[IPQVerifier](/src/mods/interfaces/IPQVerifier.sol/interface.IPQVerifier.md)

EXPERIMENTAL on-chain verifier for SLH-DSA-SHA2-128s, the stateless
hash-based signature standardised in FIPS 205 (SPHINCS+). Security rests
only on SHA-256. Being stateless, a key can sign any number of messages and
nothing is burned: `verify` returns `oneTime = STATELESS`.
Parameters (FIPS 205 Table 2, SLH-DSA-SHA2-128s):
n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4 (w = 16), m = 30
len = 35 (32 message + 3 checksum chains)
public key  = PK.seed ‖ PK.root                       =   32 bytes
signature   = R ‖ SIG_FORS ‖ SIG_HT = 16 + 2912 + 4928 = 7856 bytes
Hash functions, SHA2 instantiation for security category 1 (FIPS 205
§11.2.1), with the 22-byte compressed address ADRSc:
F, H, T_l(PK.seed, ADRS, M) = Trunc_16(SHA-256(PK.seed ‖ 0^48 ‖ ADRSc ‖ M))
H_msg(R, PK.seed, PK.root, M) =
MGF1-SHA-256(R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖ PK.root ‖ M), 30)
PRF and PRF_msg are signing-only and do not appear here. Every hash is one
STATICCALL to the SHA-256 precompile (address 0x02).
Digest mapping (IPQVerifier): `verify(pk, digest, sig)` is FIPS 205
`slh_verify` (pure, empty context) over the 32-byte digest, i.e.
`slh_verify_internal` over M' = 0x00 ‖ 0x00 ‖ digest. Any FIPS 205 signer
signing the raw 32 bytes with an empty context (e.g. noble's
`slh_dsa_sha2_128s.sign(digest, sk)`) produces a signature this accepts.
HashSLH-DSA (pre-hash) signatures are not accepted.
Malformed input never reverts: a public key that is not 32 bytes, a
signature that is not 7856 bytes, or a context over 255 bytes returns false.
Only running out of gas (inside a precompile call) can revert.


## Constants
### PUBLIC_KEY_BYTES

```solidity
uint256 public constant PUBLIC_KEY_BYTES = 32
```


### SIGNATURE_BYTES

```solidity
uint256 public constant SIGNATURE_BYTES = 7856
```


## Functions
### constructor

Refuses to deploy where SHA-256 is not the real precompile: on a
chain where a call to 0x02 succeeds but returns nothing, every hash
would be a no-op and any signature would verify. The assembly checks
each call's return length too; this known answer also covers the
builtin `sha256` used for the message hash.


```solidity
constructor() ;
```

### validKey


```solidity
function validKey(bytes calldata publicKey) external pure returns (bool);
```

### verify


```solidity
function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature)
    external
    view
    returns (bool ok, uint256 oneTime);
```

### slhVerify

FIPS 205 `slh_verify`: pure SLH-DSA with a context string.


```solidity
function slhVerify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata sig)
    external
    view
    returns (bool);
```

### verifyInternal

FIPS 205 `slh_verify_internal`, for known-answer tests: `message`
is M itself, with no domain-separation prefix.


```solidity
function verifyInternal(bytes calldata pk, bytes calldata message, bytes calldata sig)
    external
    view
    returns (bool);
```

### _verifyMessage

slh_verify_internal over M, once lengths are checked.


```solidity
function _verifyMessage(bytes calldata pk, bytes calldata sig, bytes memory m) private view returns (bool);
```

### _verify

`slh_verify_internal` from the point where the inner H_msg hash
SHA-256(R ‖ PK.seed ‖ PK.root ‖ M) is known. Lengths are checked by the
caller: pk is 32 bytes and sig is 7856.
Memory (scratch past the free pointer, never allocated):
a: PK.seed ‖ 0^48 ‖ ADRSc ‖ M1 ‖ M2    F and H input; the running node
lives at a+86, and every hash writes its output straight back there,
so a chain step or tree step rewrites only ADRSc and the sibling.
t: PK.seed ‖ 0^48 ‖ ADRSc ‖ n_0 … n_34 T_l input (FORS roots, WOTS ends).
ADRSc is written as a 32-byte word ending at +86, its top 10 bytes zero,
so it lands on the zero padding and never on the message after it.
An address is held as a word with ADRSc in its top 22 bytes:
layer << 248 | tree << 184 | type << 176 | keypair << 144
| chain/height << 112 | hash/index << 80


```solidity
function _verify(bytes calldata pk, bytes calldata sig, bytes32 inner) private view returns (bool);
```

### _core

The body of `_verify`, on bare calldata offsets (the stack is tight).


```solidity
function _core(uint256 pkOff, uint256 sigOff, bytes32 inner) private view returns (bool ok);
```

