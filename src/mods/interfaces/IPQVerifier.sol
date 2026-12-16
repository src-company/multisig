// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

/// @dev A post-quantum signature verifier that PQExecutor delegates to. Each
/// wallet key names its verifier, so schemes can be added without touching the
/// executor. Verifiers are stateless and must be safe to STATICCALL.
///
/// Rules every verifier follows:
/// - `verify` never reverts on malformed input: it returns (false, 0). Only
///   running out of gas may revert.
/// - For a STATEFUL scheme (one-time keys under a tree), `oneTime` is the
///   one-time index the signature consumed, which the executor burns so it can
///   never verify again. It must be bound into the signature: a valid signature
///   for index i must not verify as any other index.
/// - For a STATELESS scheme, `oneTime` is STATELESS and nothing is burned.
/// - `digest` is the executor's 32-byte EIP-712 digest. How a scheme maps it
///   to its own message encoding is the verifier's business and is documented
///   in its header.
/// - `validKey` says whether a public key is well-formed for this scheme, so
///   a key no signature could ever verify against is refused at configure
///   rather than discovered after a lockdown. It proves nothing about who
///   holds the matching secret.
interface IPQVerifier {
    function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature)
        external
        view
        returns (bool ok, uint256 oneTime);

    function validKey(bytes calldata publicKey) external view returns (bool);
}

/// @dev The `oneTime` value a stateless verifier returns.
uint256 constant STATELESS = type(uint256).max;
