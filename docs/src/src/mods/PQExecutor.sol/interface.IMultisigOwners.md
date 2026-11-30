# IMultisigOwners
[Git Source](https://github.com/src-company/multisig/blob/main/src/mods/PQExecutor.sol)

The wallet functions this module reads, declared here rather than
added to IMultisig: editing that shared file would change the metadata, and
so the published init code, of modules already deployed from it.


## Functions
### addOwner


```solidity
function addOwner(address owner) external payable;
```

### removeOwner


```solidity
function removeOwner(address prevOwner, address owner) external payable;
```

### setThreshold


```solidity
function setThreshold(uint256 threshold) external payable;
```

### batch


```solidity
function batch(address[] calldata targets, uint256[] calldata values, bytes[] calldata datas) external payable;
```

