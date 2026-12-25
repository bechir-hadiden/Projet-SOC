# Known limitations

## Windows Active Response (netsh) — inconclusive

Active Response configured on the Wazuh Manager side (`location: defined-agent`, `netsh` command) is meant to automatically block a detected RDP brute-force attempt on the Windows agent.

**Issue encountered**: the Windows host (`win10-roberto` / `PC-BECHIR-01`) was joined to an external Active Directory domain (`lab.local`, domain controller `SRV-DC01.lab.local`) used for an unrelated course. That domain's group policy (GPO) enforced NLA (Network Level Authentication) negotiation at the system level, which interfered with RDP brute-force testing independently of the Wazuh configuration.

**Decision**: the external domain was left unmodified (out of scope and outside the lab's control). Active Response remains configured and documented (see `configs/wazuh/ossec.conf`), but its effective triggering on this host could not be conclusively validated.

**Next step**: reproduce this test on an isolated Windows VM, with no external domain membership, to validate the mechanism independently of this constraint.

## Modules not implemented

- **pfSense/OPNsense**: network segmentation (LAN/DMZ zones) not implemented, by choice, prioritizing detection/correlation work over network infrastructure.
- **Dedicated Active Directory**: not implemented in this lab environment (see above regarding the external domain unrelated to this project).
- **SOAR (Shuffle + TheHive)**: not implemented — identified as a future improvement to automate incident response beyond Wazuh's native Active Response.
