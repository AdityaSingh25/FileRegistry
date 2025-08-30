// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {FileRegistry} from "src/FileRegistry.sol";
import {FileRegistryHarness} from "./utils/FileRegistryHarness.sol";

contract FileRegistryTest is Test {
    FileRegistryHarness internal registry;

    // actors
    uint256 internal uploaderPK;
    address internal uploader;
    uint256 internal auditorPK;
    address internal auditor;
    address internal stranger = address(0xBEEF);

    function setUp() public {
        registry = new FileRegistryHarness(address(this));

        uploaderPK = 0xA11CE;
        uploader = vm.addr(uploaderPK);

        auditorPK = 0xA0D170;
        auditor = vm.addr(auditorPK);

        registry.grantRole(registry.UPLOADER_ROLE(), uploader);
        registry.grantRole(registry.AUDITOR_ROLE(), auditor);
    }

    /*//////////////////////////////////////////////////////////////
                               HELPERS
    //////////////////////////////////////////////////////////////*/

    function _ts() internal view returns (uint64) {
        return uint64(block.timestamp);
    }

    // Sign EXACTLY what the contract will verify given an explicit fileTimestamp.
    // Uses the current nonce of `signer` from storage.
    function _sigWithTs(
        address signer,
        uint256 pk,
        bytes32 fileId,
        bytes32 digest,
        string memory uri,
        uint256 size,
        uint8 privacyMode,
        bytes32 prevDigest,
        uint64 fileTimestamp,
        bytes32 deptId
    ) internal view returns (bytes memory sig, uint256 nonceUsed) {
        nonceUsed = registry.nonces(signer);
        bytes32 toSign = registry.hashToSignWithTs(
            signer,
            fileId,
            digest,
            uri,
            size,
            privacyMode,
            prevDigest,
            fileTimestamp,
            deptId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, toSign);
        sig = abi.encodePacked(r, s, v);
    }

    /*//////////////////////////////////////////////////////////////
                                TESTS
    //////////////////////////////////////////////////////////////*/

    function test_Register_FirstVersion_Succeeds() public {
        vm.warp(1_700_000_000);
        uint64 ts1 = _ts();

        bytes32 fileId = keccak256("file-001");
        bytes32 digest = keccak256("digest-v1");
        string memory uri = "ipfs://cid1";
        bytes32 dept = keccak256("dept-A");

        (bytes memory sig, uint256 startNonce) = _sigWithTs(
            uploader,
            uploaderPK,
            fileId,
            digest,
            uri,
            12345,
            1,
            bytes32(0),
            ts1,
            dept
        );

        vm.expectEmit(true, true, true, true);
        emit FileRegistry.FileRegistered(fileId, 0, digest, uri, 1, uploader);

        vm.prank(uploader);
        registry.register(
            fileId,
            digest,
            uri,
            12345,
            1,
            bytes32(0),
            ts1, // new param
            dept,
            sig
        );

        assertEq(registry.versionsCount(fileId), 1);
        FileRegistry.Version memory v = registry.latest(fileId);
        assertEq(v.digest, digest);
        assertEq(v.prevDigest, bytes32(0));
        assertEq(v.uriHash, keccak256(bytes(uri)));
        assertEq(v.size, 12345);
        assertEq(v.fileTimestamp, ts1);
        assertEq(v.privacyMode, 1);
        assertEq(v.signer, uploader);
        assertEq(v.frozen, false);
        assertEq(registry.nonces(uploader), startNonce + 1);
    }

    function test_Register_SecondVersion_Chained() public {
        vm.warp(1_700_000_000);
        bytes32 fileId = keccak256("file-002");
        bytes32 digest1 = keccak256("digest-v1");
        string memory u1 = "s3://bucket/f1";
        bytes32 deptId = keccak256("dept-B");

        uint64 ts1 = _ts();
        (bytes memory sig1, ) = _sigWithTs(
            uploader,
            uploaderPK,
            fileId,
            digest1,
            u1,
            100,
            0,
            bytes32(0),
            ts1,
            deptId
        );
        vm.prank(uploader);
        registry.register(
            fileId,
            digest1,
            u1,
            100,
            0,
            bytes32(0),
            ts1,
            deptId,
            sig1
        );

        // second version: strictly increasing timestamp and not in the future
        uint64 ts2 = ts1 + 111;
        vm.warp(ts2); // ensure block.timestamp >= ts2

        bytes32 digest2 = keccak256("digest-v2");
        string memory u2 = "s3://bucket/f2";
        (bytes memory sig2, ) = _sigWithTs(
            uploader,
            uploaderPK,
            fileId,
            digest2,
            u2,
            101,
            2,
            digest1,
            ts2,
            deptId
        );
        vm.prank(uploader);
        registry.register(
            fileId,
            digest2,
            u2,
            101,
            2,
            digest1,
            ts2,
            deptId,
            sig2
        );

        assertEq(registry.versionsCount(fileId), 2);
        FileRegistry.Version memory v2 = registry.latest(fileId);
        assertEq(v2.digest, digest2);
        assertEq(v2.prevDigest, digest1);
        assertEq(v2.fileTimestamp, ts2);
    }

    function test_Register_FirstVersionRequiresPrevZero() public {
        vm.warp(1_700_000_000);
        uint64 ts1 = _ts();

        bytes32 fileId = keccak256("file-003");
        bytes32 digest = keccak256("digest-v1");
        bytes32 notZero = keccak256("not-zero");
        bytes32 dept = keccak256("dept");

        (bytes memory sig, ) = _sigWithTs(
            uploader,
            uploaderPK,
            fileId,
            digest,
            "uri",
            10,
            0,
            notZero, // included in signature
            ts1,
            dept
        );

        vm.prank(uploader);
        vm.expectRevert(bytes("prev must be zero"));
        registry.register(
            fileId,
            digest,
            "uri",
            10,
            0,
            notZero,
            ts1,
            dept,
            sig
        );
    }

    function test_Register_PrevMismatchOnUpdate() public {
        vm.warp(1_700_000_000);
        bytes32 fileId = keccak256("file-004");
        bytes32 digest1 = keccak256("d1");
        bytes32 dept = keccak256("dept");

        uint64 ts1 = _ts();
        (bytes memory sig1, ) = _sigWithTs(
            uploader,
            uploaderPK,
            fileId,
            digest1,
            "u1",
            1,
            0,
            bytes32(0),
            ts1,
            dept
        );
        vm.prank(uploader);
        registry.register(
            fileId,
            digest1,
            "u1",
            1,
            0,
            bytes32(0),
            ts1,
            dept,
            sig1
        );

        // bad prevDigest on v2, ts must be > ts1 and <= block.time
        uint64 ts2 = ts1 + 100;
        vm.warp(ts2);

        bytes32 digest2 = keccak256("d2");
        bytes32 wrongPrev = keccak256("wrong-prev");
        (bytes memory sig2, ) = _sigWithTs(
            uploader,
            uploaderPK,
            fileId,
            digest2,
            "u2",
            2,
            0,
            wrongPrev,
            ts2,
            dept
        );
        vm.prank(uploader);
        vm.expectRevert(bytes("prev mismatch"));
        registry.register(
            fileId,
            digest2,
            "u2",
            2,
            0,
            wrongPrev,
            ts2,
            dept,
            sig2
        );

        assertEq(registry.nonces(uploader), 1); // unchanged on revert
    }

    function test_Freeze_BlocksFurtherUpdates() public {
        vm.warp(1_700_000_000);
        bytes32 fileId = keccak256("file-005");
        bytes32 dept = keccak256("dept");

        bytes32 d1 = keccak256("a");
        uint64 ts1 = _ts();
        (bytes memory s1, ) = _sigWithTs(
            uploader,
            uploaderPK,
            fileId,
            d1,
            "u",
            1,
            0,
            bytes32(0),
            ts1,
            dept
        );
        vm.prank(uploader);
        registry.register(fileId, d1, "u", 1, 0, bytes32(0), ts1, dept, s1);

        vm.expectEmit(true, false, false, true);
        emit FileRegistry.FileFrozen(fileId);
        vm.prank(auditor);
        registry.freeze(fileId);

        // attempt v2 after freeze
        uint64 ts2 = ts1 + 10;
        vm.warp(ts2);

        bytes32 d2 = keccak256("b");
        (bytes memory s2, ) = _sigWithTs(
            uploader,
            uploaderPK,
            fileId,
            d2,
            "u2",
            2,
            1,
            d1,
            ts2,
            dept
        );

        vm.prank(uploader);
        vm.expectRevert(bytes("frozen"));
        registry.register(fileId, d2, "u2", 2, 1, d1, ts2, dept, s2);

        assertEq(registry.nonces(uploader), 1);
    }

    function test_Revoke_BlocksAnyRegister() public {
        bytes32 fileId = keccak256("file-006");
        bytes32 dept = keccak256("dept");

        vm.expectEmit(true, false, false, true);
        emit FileRegistry.FileRevoked(fileId);
        vm.prank(auditor);
        registry.revoke(fileId);

        vm.warp(1_700_000_000);
        uint64 ts1 = _ts();
        bytes32 d1 = keccak256("d1");
        (bytes memory s1, ) = _sigWithTs(
            uploader,
            uploaderPK,
            fileId,
            d1,
            "u",
            1,
            0,
            bytes32(0),
            ts1,
            dept
        );

        vm.prank(uploader);
        vm.expectRevert(bytes("revoked"));
        registry.register(fileId, d1, "u", 1, 0, bytes32(0), ts1, dept, s1);

        assertEq(registry.nonces(uploader), 0);
    }

    function test_BadSignature_RevertsAndDoesNotBurnNonce() public {
        vm.warp(1_700_000_000);
        uint64 ts1 = _ts();

        bytes32 fileId = keccak256("file-007");
        bytes32 d1 = keccak256("d1");
        bytes32 dept = keccak256("dept");

        uint256 badPK = 0xBADD; // sign with wrong key
        (bytes memory badSig, uint256 startNonce) = _sigWithTs(
            uploader,
            badPK,
            fileId,
            d1,
            "u",
            1,
            0,
            bytes32(0),
            ts1,
            dept
        );

        vm.prank(uploader);
        vm.expectRevert(bytes("bad sig"));
        registry.register(fileId, d1, "u", 1, 0, bytes32(0), ts1, dept, badSig);

        assertEq(registry.nonces(uploader), startNonce);
    }

    function test_NotUploader_RevertsEarly() public {
        vm.warp(1_700_000_000);
        uint64 ts1 = _ts();

        bytes32 fileId = keccak256("file-008");
        bytes32 d1 = keccak256("d1");

        (bytes memory sig, ) = _sigWithTs(
            stranger, // signer param (irrelevant; reverts before sig check)
            0x5A17,
            fileId,
            d1,
            "uri",
            1,
            0,
            bytes32(0),
            ts1,
            keccak256("dept")
        );

        vm.prank(stranger);
        vm.expectRevert(bytes("not uploader"));
        registry.register(
            fileId,
            d1,
            "uri",
            1,
            0,
            bytes32(0),
            ts1,
            keccak256("dept"),
            sig
        );
    }

    function test_LatestAndCount_View() public {
        vm.warp(1_700_000_000);
        bytes32 fileId = keccak256("file-009");
        bytes32 dept = keccak256("deptZ");

        bytes32 d1 = keccak256("D1");
        uint64 ts1 = _ts();
        (bytes memory s1, ) = _sigWithTs(
            uploader,
            uploaderPK,
            fileId,
            d1,
            "u1",
            10,
            0,
            bytes32(0),
            ts1,
            dept
        );
        vm.prank(uploader);
        registry.register(fileId, d1, "u1", 10, 0, bytes32(0), ts1, dept, s1);

        uint64 ts2 = ts1 + 100;
        vm.warp(ts2);

        bytes32 d2 = keccak256("D2");
        (bytes memory s2, ) = _sigWithTs(
            uploader,
            uploaderPK,
            fileId,
            d2,
            "u2",
            11,
            2,
            d1,
            ts2,
            dept
        );
        vm.prank(uploader);
        registry.register(fileId, d2, "u2", 11, 2, d1, ts2, dept, s2);

        assertEq(registry.versionsCount(fileId), 2);
        FileRegistry.Version memory latest = registry.latest(fileId);
        assertEq(latest.digest, d2);
        assertEq(latest.prevDigest, d1);
        assertEq(latest.uriHash, keccak256(bytes("u2")));
        assertEq(latest.size, 11);
        assertEq(latest.privacyMode, 2);
        assertEq(latest.fileTimestamp, ts2);
    }

    function test_Freeze_NoVersions_Revert() public {
        bytes32 fileId = keccak256("empty-file");
        vm.prank(auditor);
        vm.expectRevert(bytes("no versions"));
        registry.freeze(fileId);
    }
}
