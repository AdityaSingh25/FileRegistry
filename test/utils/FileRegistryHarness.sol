// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {FileRegistry} from "src/FileRegistry.sol";

/**
 * Test-only harness exposing the exact EIP-712 digest that register()
 * will verify for a given fileTimestamp and the current nonce of `signer`.
 */
contract FileRegistryHarness is FileRegistry {
    bytes32 private constant FILE_TYPEHASH_H = keccak256(
        "FileProof(bytes32 fileId,bytes32 digest,string uri,uint256 size,uint8 privacyMode,bytes32 prevDigest,uint64 fileTimestamp,uint256 nonce,bytes32 deptId)"
    );

    constructor(address admin) FileRegistry(admin) {}

    function hashToSignWithTs(
        address signer,
        bytes32 fileId,
        bytes32 digest,
        string calldata uri,
        uint256 size,
        uint8 privacyMode,
        bytes32 prevDigest,
        uint64 fileTimestamp,
        bytes32 deptId
    ) external view returns (bytes32) {
        uint256 nonce = nonces[signer];
        bytes32 structHash = keccak256(
            abi.encode(
                FILE_TYPEHASH_H,
                fileId,
                digest,
                keccak256(bytes(uri)),
                size,
                privacyMode,
                prevDigest,
                fileTimestamp,
                nonce,
                deptId
            )
        );
        return _hashTypedDataV4(structHash);
    }
}
