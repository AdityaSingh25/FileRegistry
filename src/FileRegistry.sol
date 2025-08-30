// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

contract FileRegistry is AccessControl, EIP712 {
    using ECDSA for bytes32;

    bytes32 public constant UPLOADER_ROLE = keccak256("UPLOADER_ROLE");
    bytes32 public constant AUDITOR_ROLE = keccak256("AUDITOR_ROLE");

    struct Version {
        bytes32 digest;
        bytes32 prevDigest; // 0x0 for first version
        bytes32 uriHash; // keccak256(bytes(uri))
        uint256 size;
        uint64 fileTimestamp; // supplied by caller, checked below
        uint8 privacyMode; // 0=plaintext, 1=ciphertext, 2=salted
        address signer; // uploader (EIP-712 recovered)
        bool frozen;
    }

    mapping(bytes32 => Version[]) public versions;
    mapping(bytes32 => bool) public revoked;
    mapping(address => uint256) public nonces; // per-signer nonces

    // Must match EIP-712 struct used to sign
    bytes32 private constant FILE_TYPEHASH =
        keccak256(
            "FileProof(bytes32 fileId,bytes32 digest,string uri,uint256 size,uint8 privacyMode,bytes32 prevDigest,uint64 fileTimestamp,uint256 nonce,bytes32 deptId)"
        );

    event FileRegistered(
        bytes32 indexed fileId,
        uint256 indexed vIdx,
        bytes32 digest,
        string uri,
        uint8 privacyMode,
        address signer
    );
    event FileFrozen(bytes32 indexed fileId);
    event FileRevoked(bytes32 indexed fileId);

    constructor(address admin) EIP712("FileRegistry", "1") {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPLOADER_ROLE, admin);
        _grantRole(AUDITOR_ROLE, admin);
    }

    /// @notice Register a file version with an off-chain EIP-712 signature.
    /// @dev `fileTimestamp` is part of the signed payload and MUST be provided.
    ///      Contract enforces: not revoked; correct chaining; not frozen;
    ///      signer == msg.sender; `fileTimestamp` <= current block time;
    ///      and strictly increasing vs previous version for this fileId.
    function register(
        bytes32 fileId,
        bytes32 digest,
        string calldata uri,
        uint256 size,
        uint8 privacyMode,
        bytes32 prevDigest,
        uint64 fileTimestamp,
        bytes32 deptId,
        bytes calldata sig
    ) external {
        require(hasRole(UPLOADER_ROLE, _msgSender()), "not uploader");
        require(!revoked[fileId], "revoked");

        // Build the same struct that was signed off-chain.
        uint256 nonce = nonces[_msgSender()];
        bytes32 structHash = keccak256(
            abi.encode(
                FILE_TYPEHASH,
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

        address signer = ECDSA.recover(_hashTypedDataV4(structHash), sig);
        require(signer == _msgSender(), "bad sig");

        // Linkage / freeze checks
        Version[] storage vs = versions[fileId];
        if (vs.length == 0) {
            require(prevDigest == bytes32(0), "prev must be zero");
        } else {
            Version storage last = vs[vs.length - 1];
            require(last.digest == prevDigest, "prev mismatch");
            require(!last.frozen, "frozen");
            // Enforce strictly increasing timestamps per fileId
            require(fileTimestamp > last.fileTimestamp, "ts not increasing");
        }

        // Timestamp sanity: must not be from the future
        require(fileTimestamp <= block.timestamp, "future ts");

        // Increment nonce only after all checks pass
        nonces[_msgSender()]++;

        // Store version
        vs.push(
            Version({
                digest: digest,
                prevDigest: prevDigest,
                uriHash: keccak256(bytes(uri)),
                size: size,
                fileTimestamp: fileTimestamp,
                privacyMode: privacyMode,
                signer: signer,
                frozen: false
            })
        );

        emit FileRegistered(
            fileId,
            vs.length - 1,
            digest,
            uri,
            privacyMode,
            signer
        );
    }

    function freeze(bytes32 fileId) external onlyRole(AUDITOR_ROLE) {
        Version[] storage vs = versions[fileId];
        require(vs.length > 0, "no versions");
        vs[vs.length - 1].frozen = true;
        emit FileFrozen(fileId);
    }

    function revoke(bytes32 fileId) external onlyRole(AUDITOR_ROLE) {
        revoked[fileId] = true;
        emit FileRevoked(fileId);
    }

    function latest(bytes32 fileId) external view returns (Version memory) {
        Version[] storage vs = versions[fileId];
        require(vs.length > 0, "none");
        return vs[vs.length - 1];
    }

    function versionsCount(bytes32 fileId) external view returns (uint256) {
        return versions[fileId].length;
    }
}
