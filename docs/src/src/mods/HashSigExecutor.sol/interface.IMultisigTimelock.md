# IMultisigTimelock
[Git Source](https://github.com/src-company/multisig/blob/main/src/mods/HashSigExecutor.sol)

The wallet's own timelock, read here rather than added to IMultisig:
editing that shared file would change the metadata, and so the published
init code, of modules already deployed from it.


## Functions
### delay


```solidity
function delay() external view returns (uint32);
```

### queued


```solidity
function queued(bytes32 txHash) external view returns (uint256);
```

