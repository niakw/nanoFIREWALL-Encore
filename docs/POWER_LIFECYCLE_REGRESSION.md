# Power lifecycle and official service compatibility — open regression

Status: OPEN; no new release or autoload qualification.

On firmware 13.60 the user reports intermittent failure to power on using a paired DualSense when nanoFirewall has been active. The user reports normal behavior with nanoDNS alone. These observations are not proof of a Bluetooth or power-management defect. A separate report concerns official content-license verification when the firewall is running.

## Evidence

- 2026-12-03 02:54:14 UTC: the previous log ends with successful runtime restoration and exit 0.
- The next supplied log ends at 02:56:49 UTC without an observed stop sequence. The reason for the end of the capture is unknown.
- The runtime now records STOP_BEGIN and STOP_RETURN with the received signal, where those paths execute. A runtime return is not proof of an actual system power transition.
- Host and SDK builds cannot certify controller wake or a system shutdown callback.

## Qualification

Use normal system configuration with third-party resident software disabled as the baseline. Record the power indicator state and distinguish full power-off, normal restart and rest-mode resume. If necessary, compare a previously paired controller over USB and wireless, using the manufacturer's pairing instructions. A failed baseline must be investigated independently of the resident application. Do not autoload or distribute a new candidate while this regression is open.

Record the exact firmware, component revision, observed stop markers, power state, controller behavior, whether storage repair occurred, and the result of the official license-restoration procedure for legitimately acquired content. Do not collect account credentials, tokens, license contents or private traffic. No DRM modifications, network-policy exceptions for licensing, or assumed SDK ABI changes are authorized by this audit.

## Official references

- [Power indicator states](https://www.playstation.com/en-us/support/hardware/ps5-ps4-power-indicator-lights/)
- [DualSense troubleshooting](https://www.playstation.com/fr-fr/support/hardware/troubleshoot-dualsense/)
- [Restore licenses](https://www.playstation.com/fr-fr/support/games/restore-licences-playstation/)

The exact cause of either symptom is not established. The two regressions must remain separately tracked.
