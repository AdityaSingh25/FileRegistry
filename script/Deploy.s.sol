// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script} from "forge-std/Script.sol";
import {console2} from "forge-std/console2.sol";
import {FileRegistry} from "../src/FileRegistry.sol";

contract Deploy is Script {
    function run() external returns (FileRegistry reg) {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(pk);

        address target = 0xd7cE2505848a6dCf77AE9C380220BDE0300c3beC;

        vm.startBroadcast(pk);
        // Deploy with admin = target
        reg = new FileRegistry(target);
        console2.log("Deployed FileRegistry at:", address(reg));

        // Grant all roles to target
        reg.grantRole(reg.DEFAULT_ADMIN_ROLE(), target);
        reg.grantRole(reg.UPLOADER_ROLE(), target);
        reg.grantRole(reg.AUDITOR_ROLE(), target);
        vm.stopBroadcast();

        console2.log(
            "Target has DEFAULT_ADMIN_ROLE:",
            reg.hasRole(reg.DEFAULT_ADMIN_ROLE(), target)
        );
        console2.log(
            "Target has UPLOADER_ROLE   :",
            reg.hasRole(reg.UPLOADER_ROLE(), target)
        );
        console2.log(
            "Target has AUDITOR_ROLE    :",
            reg.hasRole(reg.AUDITOR_ROLE(), target)
        );
    }
}
