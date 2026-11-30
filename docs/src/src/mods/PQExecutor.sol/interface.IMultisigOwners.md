# IMultisigOwners
[Git Source](https://github.com/src-company/multisig/blob/main/src/mods/PQExecutor.sol)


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

### approve


```solidity
function approve(bytes32 hash, bool ok) external payable;
```

