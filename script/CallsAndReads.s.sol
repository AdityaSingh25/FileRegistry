// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Script.sol";
import {console2} from "forge-std/console2.sol";
import {FileRegistry} from "src/FileRegistry.sol";

/* ----------------------------------------------------------------
   Shared helpers (EIP-712 for FileRegistry)
---------------------------------------------------------------- */
library FileProofTypedData {
    // EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
    bytes32 internal constant _DOMAIN_TYPEHASH =
        keccak256(
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
        );
    bytes32 internal constant _NAME_HASH = keccak256(bytes("FileRegistry"));
    bytes32 internal constant _VERSION_HASH = keccak256(bytes("1"));

    // Must match the contract
    bytes32 internal constant FILE_TYPEHASH =
        keccak256(
            "FileProof(bytes32 fileId,bytes32 digest,string uri,uint256 size,uint8 privacyMode,bytes32 prevDigest,uint64 fileTimestamp,uint256 nonce,bytes32 deptId)"
        );

    function domainSeparator(
        uint256 chainId,
        address verifying
    ) internal pure returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    _DOMAIN_TYPEHASH,
                    _NAME_HASH,
                    _VERSION_HASH,
                    chainId,
                    verifying
                )
            );
    }

    function structHash(
        bytes32 fileId,
        bytes32 digest,
        string memory uri,
        uint256 size,
        uint8 privacyMode,
        bytes32 prevDigest,
        uint64 fileTimestamp,
        uint256 nonce,
        bytes32 deptId
    ) internal pure returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    FILE_TYPEHASH,
                    fileId,
                    digest,
                    keccak256(bytes(uri)), // strings/bytes are hashed in EIP-712
                    size,
                    privacyMode,
                    prevDigest,
                    fileTimestamp,
                    nonce,
                    deptId
                )
            );
    }

    function typedDataHash(
        bytes32 domainSep,
        bytes32 structHash_
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSep, structHash_));
    }
}

/* ----------------------------------------------------------------
   Register (works on localhost & Sepolia)
   Strategy:
     - Read versionsCount(fileId).
     - If first version: fileTimestamp = 1.
     - Else: fileTimestamp = latest(fileId).fileTimestamp + 1.
     - Sign with current nonce.
     - Call register(..., fileTimestamp, ...).
---------------------------------------------------------------- */
contract Register is Script {
    using FileProofTypedData for *;

    function run() external {
        // ENV
        uint256 pk = vm.envUint("PRIVATE_KEY"); // must be the UPLOADER (tx sender == signer)
        address registryAdr = vm.envAddress("REGISTRY"); // deployed FileRegistry
        bytes32 fileId = vm.envBytes32("FILE_ID");
        bytes32 digest = vm.envBytes32("DIGEST");
        string memory uri = vm.envString("URI");
        uint256 size = vm.envUint("SIZE");
        uint8 privacyMode = uint8(vm.envUint("PRIVACY_MODE")); // 0/1/2
        bytes32 prevDigest = vm.envBytes32("PREV_DIGEST"); // 0x0 for first version
        bytes32 deptId = vm.envBytes32("DEPT_ID"); // arbitrary dept tag

        FileRegistry reg = FileRegistry(registryAdr);
        address sender = vm.addr(pk);

        // Derive fileTimestamp from chain state (robust on any network)
        uint64 fileTimestamp;
        uint256 nVersions = reg.versionsCount(fileId);
        if (nVersions == 0) {
            fileTimestamp = 1; // always <= block.timestamp
        } else {
            FileRegistry.Version memory lastV = reg.latest(fileId);
            fileTimestamp = lastV.fileTimestamp + 1; // strictly increasing, and very likely <= current block time
        }

        // Current nonce
        uint256 nonce = reg.nonces(sender);

        // Build EIP-712 digest
        bytes32 dsep = FileProofTypedData.domainSeparator(
            block.chainid,
            registryAdr
        );
        bytes32 shash = FileProofTypedData.structHash(
            fileId,
            digest,
            uri,
            size,
            privacyMode,
            prevDigest,
            fileTimestamp,
            nonce,
            deptId
        );
        bytes32 toSign = FileProofTypedData.typedDataHash(dsep, shash);

        // Sign with SAME key you’ll broadcast with
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, toSign);
        bytes memory sig = abi.encodePacked(r, s, v);

        console2.log("Registering as:", sender);
        console2.log("versionsCount (before):", nVersions);
        console2.log("chosen fileTimestamp:", uint256(fileTimestamp));

        vm.startBroadcast(pk);
        reg.register(
            fileId,
            digest,
            uri,
            size,
            privacyMode,
            prevDigest,
            fileTimestamp, // NEW explicit param
            deptId,
            sig
        );
        vm.stopBroadcast();
    }
}

/* ----------------------------------------------------------------
   freeze(fileId)  (AUDITOR_ROLE)
---------------------------------------------------------------- */
contract Freeze is Script {
    function run() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        address registryAdr = vm.envAddress("REGISTRY");
        bytes32 fileId = vm.envBytes32("FILE_ID");

        FileRegistry reg = FileRegistry(registryAdr);

        vm.startBroadcast(pk);
        reg.freeze(fileId);
        vm.stopBroadcast();
    }
}

/* ----------------------------------------------------------------
   revoke(fileId)  (AUDITOR_ROLE)
---------------------------------------------------------------- */
contract Revoke is Script {
    function run() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        address registryAdr = vm.envAddress("REGISTRY");
        bytes32 fileId = vm.envBytes32("FILE_ID");

        FileRegistry reg = FileRegistry(registryAdr);

        vm.startBroadcast(pk);
        reg.revoke(fileId);
        vm.stopBroadcast();
    }
}

/* ----------------------------------------------------------------
   READ: latest(fileId)
---------------------------------------------------------------- */
contract ReadLatest is Script {
    function run() external view {
        address registryAdr = vm.envAddress("REGISTRY");
        bytes32 fileId = vm.envBytes32("FILE_ID");
        FileRegistry reg = FileRegistry(registryAdr);

        try reg.latest(fileId) returns (FileRegistry.Version memory v) {
            console2.log("digest:");
            console2.logBytes32(v.digest);
            console2.log("prevDigest:");
            console2.logBytes32(v.prevDigest);
            console2.log("uriHash:");
            console2.logBytes32(v.uriHash);
            console2.log("size:");
            console2.logUint(v.size);
            console2.log("fileTime:");
            console2.logUint(uint256(v.fileTimestamp));
            console2.log("privacyMode:");
            console2.logUint(uint256(v.privacyMode));
            console2.log("signer:");
            console2.logAddress(v.signer);
            console2.log("frozen:");
            console2.logBool(v.frozen);
        } catch {
            console2.log("No versions for fileId (or call reverted).");
        }
    }
}

/* ----------------------------------------------------------------
   READ: versionsCount(fileId)
---------------------------------------------------------------- */
contract ReadVersionsCount is Script {
    function run() external view {
        address registryAdr = vm.envAddress("REGISTRY");
        bytes32 fileId = vm.envBytes32("FILE_ID");
        FileRegistry reg = FileRegistry(registryAdr);

        uint256 n = reg.versionsCount(fileId);
        console2.log("versionsCount:", n);
    }
}

/* ----------------------------------------------------------------
   READ: versions(fileId, idx) via public getter
---------------------------------------------------------------- */
contract ReadVersionAt is Script {
    function run() external view {
        address registryAdr = vm.envAddress("REGISTRY");
        bytes32 fileId = vm.envBytes32("FILE_ID");
        uint256 idx = vm.envUint("INDEX");
        FileRegistry reg = FileRegistry(registryAdr);

        (
            bytes32 digest,
            bytes32 prevDigest,
            bytes32 uriHash,
            uint256 size,
            uint64 ts,
            uint8 mode,
            address signer,
            bool frozen
        ) = reg.versions(fileId, idx);

        console2.log("Index:");
        console2.logUint(idx);
        console2.log("digest:");
        console2.logBytes32(digest);
        console2.log("prevDigest:");
        console2.logBytes32(prevDigest);
        console2.log("uriHash:");
        console2.logBytes32(uriHash);
        console2.log("size:");
        console2.logUint(size);
        console2.log("fileTime:");
        console2.logUint(uint256(ts));
        console2.log("privacyMode:");
        console2.logUint(uint256(mode));
        console2.log("signer:");
        console2.logAddress(signer);
        console2.log("frozen:");
        console2.logBool(frozen);
    }
}

/* ----------------------------------------------------------------
   READ: revoked(fileId)
---------------------------------------------------------------- */
contract ReadRevoked is Script {
    function run() external view {
        address registryAdr = vm.envAddress("REGISTRY");
        bytes32 fileId = vm.envBytes32("FILE_ID");
        FileRegistry reg = FileRegistry(registryAdr);

        console2.log("revoked:", reg.revoked(fileId));
    }
}

/* ----------------------------------------------------------------
   READ: nonces(signer)
---------------------------------------------------------------- */
contract ReadNonce is Script {
    function run() external view {
        address registryAdr = vm.envAddress("REGISTRY");
        address signer = vm.envAddress("SIGNER");
        FileRegistry reg = FileRegistry(registryAdr);

        console2.log("nonce:", reg.nonces(signer));
    }
}

/* ----------------------------------------------------------------
   READ: hasRole(role, account)
---------------------------------------------------------------- */
contract ReadHasRole is Script {
    function run() external view {
        address registryAdr = vm.envAddress("REGISTRY");
        bytes32 role = vm.envBytes32("ROLE"); // e.g. keccak256("UPLOADER_ROLE")
        address account = vm.envAddress("ACCOUNT");

        FileRegistry reg = FileRegistry(registryAdr);
        console2.log("hasRole:", reg.hasRole(role, account));
    }
}
