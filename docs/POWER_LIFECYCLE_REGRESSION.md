# Power lifecycle and official service compatibility — closed regression

Status: CLOSED for code tracking on 2026-12-25; unreleased; no new release or autoload qualification. Hardware validation is still required and is not claimed.

On firmware 13.60 the user reported intermittent failure to power on using a paired DualSense when nanoFirewall had been active. The user reported normal behavior with nanoDNS alone. These observations are not proof of a Bluetooth or power-management defect. A separate report concerns official content-license verification when the firewall is running; that topic is tracked separately below and is not resolved by this change.

## Evidence

- 2026-12-03 02:54:14 UTC: the previous log ends with successful runtime restoration and exit 0.
- The next supplied log ends at 02:56:49 UTC without an observed stop sequence. The reason for the end of the capture is unknown.
- The runtime now records STOP_BEGIN and STOP_RETURN with the received signal, where those paths execute. A runtime return is not proof of an actual system power transition.
- Host and SDK builds cannot certify controller wake or a system shutdown callback.

## Resolution implemented (2026-12-25, unreleased)

- The resident now polls the firmware `SceSystemStateMgrInfo` and `SceSystemStateMgrStatus` event flags without blocking. Polling is best-effort and falls back silently to the existing `SIGINT`/`SIGTERM` stop path if a flag cannot be opened or polled. Startup logs `power-monitor=READY` or `UNAVAILABLE`.
- A stop is requested on state 100 (`SHUTDOWN_ON_GOING`), a turn-off request bit (`0x100`), or a reboot request bit (`0x200`), then follows the existing ordered cleanup and diagnostics. Detection logs `lifecycle power-request=SHUTDOWN state=... status=...` from normal execution context.
- Rest-mode signals are excluded: an `ENTER_STANDBY_REQUEST` bit (`0x400`) or standby state 500 does not trigger the one-way stop. `SHELLUI_SHUTDOWN_IN_PROGRESS` alone must be confirmed on three consecutive polls before stopping, to reduce false stops during rest/resume.
- Polling is integrated into `sleep_ms` 100 ms slices (covering packet, route and observe loops), startup checkpoints, the packet runtime start/activation boundary, the route runtime admission boundary and the worker stop callback. Handles are closed on clean exit.
- Existing `STOP_BEGIN` / `STOP_RETURN` markers, `power-transition=UNVERIFIED`, worker-stall cleanup and graceful restoration remain unchanged. No payload, offset, timing, profile or policy change is included. This closes the code-side item only; no release or autoload qualification follows from it.

## Qualification

Use normal system configuration with third-party resident software disabled as the baseline. Record the power indicator state and distinguish full power-off, normal restart and rest-mode resume. If necessary, compare a previously paired controller over USB and wireless, using the manufacturer's pairing instructions. A failed baseline must be investigated independently of the resident application. The new power-request monitoring has not been tested on a console; do not treat this closure as proof that controller wake or shutdown is fixed. Do not autoload or distribute a new candidate until console hardware validation passes.

Record the exact firmware, component revision, observed stop/power-request markers, power state, controller behavior, whether storage repair occurred, and the result of the official license-restoration procedure for legitimately acquired content. Do not collect account credentials, tokens, license contents or private traffic. No DRM modifications, network-policy exceptions for licensing, or assumed SDK ABI changes are authorized by this audit.

## Official service compatibility (separately tracked)

The official content-license verification report when the firewall is running is **not resolved** by the power lifecycle work. It must remain separately tested without adding DRM modifications or licensing exceptions.

## Official references

- [Power indicator states](https://www.playstation.com/en-us/support/hardware/ps5-ps4-power-indicator-lights/)
- [DualSense troubleshooting](https://www.playstation.com/fr-fr/support/hardware/troubleshoot-dualsense/)
- [Restore licenses](https://www.playstation.com/fr-fr/support/games/restore-licences-playstation/)

The exact cause of either symptom is not established. The two topics must remain separately tracked.
