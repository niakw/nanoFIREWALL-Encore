# Installation — nanoFirewall-Encore (PS5 13.60)

## Status and prerequisites
The current package is **v0.1.3 for firmware 13.60**, with new hardware startup/route evidence. Historical v0.1.1 tests remain scoped to that build. Manual console runs validate `no_internet` and the current native-selective `allow_internet_except` path. `block_internet_except`, all-IPFW interception, boot-time autoload lifecycle, physical interface switchover and other firmware versions are not qualified by those runs. The package installs files only and never edits the user's autoload list automatically. nanoDNS is optional.

## Firmware 13.60 validated v0.1.1 release (2026-12-01)

The historical `v0.1.0-13.60-beta.1` prerelease and the broken v0.1.0 startup-admission build are superseded by **v0.1.1**. The v0.1.1 console run established a defaultless baseline, classified already-unroutable IPv6 as fail-closed without aborting the resident, installed two IPv4 `/1` carriers and 5,478 loopback-gateway deny routes through libSceNet, read them back through PF_ROUTE and proved the selected IPv4 path changed from send-success to `ENETUNREACH`. The resident then published `NATIVE_SELECTIVE_V1` and remained active. `block_internet_except` remains console-untested.

**If no_internet does not activate:** `no_internet=NOT_ACTIVE` means the mode did not establish isolation. If failure happens before route mutation, normal Internet may still work. If a delete or restore is ambiguous, nanoFirewall avoids unsafe native network termination and reports that reboot/network reset is required. Do not assume a failed or crashed process continues to enforce kernel IPFW rules. A clean stop restores proven defaults **before** IPFW. Do not replace the running ELF or delete its recovery files while active.

## v0.1.2 maintenance update

The new build includes shutdown cancellation and stop-signal diagnostics. The hardware power-cycle regression remains open. `block_wan` defaults to true; false preserves native routes in the selective default-allow mode. `no_internet` always retains its isolation path. A full console restart is required after changing this startup-only option. Preserving routes does not guarantee official license verification or packet-filter coverage. Keep the resident manual-only until the lifecycle regression is qualified.

## Unreleased ELF-only first-install improvement on `main`

A development-only compatibility path now attempts to create `/data/nanofirewall` and all nine embedded resources even when PS5 rejects directory-relative `*at` calls. It uses no-replace file publication, a recoverable incomplete-install marker and a no-network-mutation exit on compatibility bootstrap failure. **This is not included in the published v0.1.3; its clean-install behavior has not been tested on PS5 hardware.** Keep using the release ZIP for first-time installation. See [ELF-only first-install development notes](ELF_FIRST_INSTALL_COMPAT.md).

## v0.1.3 standalone ELF and safe startup

The release ELF embeds the nine canonical non-executable configuration and database resources of the ZIP, without overwriting existing valid user files. **Observed on PS5 13.60:** the new dirfd bootstrap returns errno 3; with a genuine existing /data/nanofirewall directory and a validated policy, the new fallback preserves and starts the original mode. **A clean first-time ELF-only installation remains unverified: use the full ZIP initially.** The standalone release ELF is byte-identical to the ELF inside its ZIP.

For updates through a custom Payload Manager source and transfer of manual local/ autoload to the repository-managed repo/ slot, see [English migration](PAYLOAD_MANAGER_MIGRATION.md) / [guide français](PAYLOAD_MANAGER_MIGRATION.fr.md). Do not start two firewall residents.

## Files and installation
Extract the archive at the console filesystem root, preserving paths:
```
/data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf
/data/nanofirewall/nanofirewall.ini
/data/nanofirewall/allowlist.ini
/data/nanofirewall/denylist.ini
/data/nanofirewall/allow-ip.db
/data/nanofirewall/deny-ip.db
/data/nanofirewall/allow-official-active.db
/data/nanofirewall/deny-official-active.db
/data/nanofirewall/allow-active.db
/data/nanofirewall/deny-active.db
```
Back up existing INIs and databases before upgrading. Preserve personalized INIs and the local custom/negative-cache databases; they are not packaged. Package extraction may overwrite official NFA1/NFT1 files. A local custom cache automatically invalidates the packaged no-custom NFT1 and causes a local preparation before installation. The console-qualified path is a manual Payload Manager launch. You may configure Payload Manager autoload for normal use, but that boot-time lifecycle is a separate, not-yet-console-qualified deployment path. Do not install probe binaries as resident payloads.

## Recommended automatic boot (user-managed; not part of current console qualification)

After [HARDWARE_FINAL_GATE.md](HARDWARE_FINAL_GATE.md) is complete and autoload is authorized, the preferred setup on firmware 13.60 is:

1. Install **[PS5 WebKit Autoloader](https://github.com/itsPLK/ps5-webkit-autoloader)**. It performs the WebKit exploit/jailbreak flow and can launch **[Payload Manager](https://github.com/itsPLK/ps5-payload-manager)** automatically.
2. Extract nanoFirewall so the ELF remains at the package's default Payload Manager local-library path: `/data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf`.
3. Refresh Payload Manager and add **`local/nanofirewall`** to its **Autoload** list.
4. Put nanoFirewall **first in the Payload Manager boot list**. This is the preferred order because it establishes the available firewall/routing policy as early as possible after the jailbreak and Payload Manager startup, before later resident payloads start making ordinary network connections.
5. If **[nanoDNS-Encore](https://github.com/niakw/nanoDNS-Encore)** is also installed, place it after nanoFirewall. A conservative example is:

```text
local/nanofirewall
!1000
local/nanodns
# other resident payloads...
```

The optional delay separates startup; it is not a security guarantee. nanoFirewall cannot filter traffic that occurs **before** the exploit/jailbreak and payload loader have started it. The two projects remain runtime-independent: nanoFirewall does not require nanoDNS, and nanoDNS can run without nanoFirewall.

Use **one autoload authority** for this entry. If WebKit Autoloader is configured to launch Payload Manager, manage nanoFirewall from Payload Manager's own Autoload tab rather than also adding a duplicate nanoFirewall entry to a separate `/data/ps5_autoloader/autoload.txt`. The nanoFirewall ZIP never overwrites or reorders the user's existing autoload configuration.

After a cold boot, confirm `/data/nanofirewall/nanofirewall.log` shows the expected build and active policy before treating later payloads as protected by nanoFirewall.

## Configuration
```ini
[firewall]
mode=allow_internet_except
block_wan=true
reconcile_ms=250
```
Both `denylist.ini` and `allowlist.ini` accept `domain=` and `cidr=` entries. Commenting or removing an entry changes the selected policy at the next launch. The default allowlist includes the four exact nanoDNS upstream addresses. A new exact hostname absent from official intelligence is resolved once before IPFW activation and cached locally; wildcard strings are not queried directly. LAN scope is detected automatically unless an explicit trusted interface is set. `no_internet` needs no secondary list and grants no public DNS exception; `observe` is read-only; `rules` is the advanced inline IP rule mode. See POLICY_MODES.md.

## Logs and verification
Read `/data/nanofirewall/nanofirewall.log` and `nanofirewall.prev.log`. For list modes, confirm `official-active=HIT` or `PREPARED`, then `active-table=HIT` or `PREPARED`, followed by the native staging/readback sequence and `ipfw=ACTIVE_READBACK_OK`. These messages prove only internal preparation/control-plane consistency. For firmware 13.60 `allow_internet_except`, require `selective-route-fallback=ACTIVE authority=libSceNet`, `split-transport=ACTIVE`, `native-selective=INSTALLED_READBACK_OK`, and the pre/post packet probe transition to a reject errno (`ENETUNREACH` on the validated run). Readback alone is not accepted as filtering proof. A healthy current resident publishes `status.bin` as `VERIFIED` with `NATIVE_SELECTIVE_V1`. Debug IPFW counters remain diagnostic only. Positive custom caches are loaded only for eligible user-owned exact domains and are never shipped over existing local caches.

## Updates and removal
The resident may perform its one-shot qualified HTTPS update check only after the local startup policy is active and verified; any accepted change is persisted for the next start and never changes live IPFW rules. Failure retains the local database. Never assume protection before exploit/payload startup. Stop the resident cleanly before removal or upgrading. Do not remove a running payload's recovery context; follow the hardware gate documentation if restoration fails. nanoDNS is not required, but when both components are autoloaded the recommended order is **nanoFirewall first, nanoDNS second** so the network-policy layer is established before the DNS companion.

Retrieve network-rejected.log as well. In OBSERVE it only records the diagnostic session; no rejection is expected. Future qualified enforcement logs rule-counter deltas, not individual packet endpoints. See STATUS_CONTRACT.md.

## Identifying the running payload
The resident sets its main native thread name to `nanofirewall` via `SYS_thr_set_name` (no kernel patch) and logs its PID and syscall result. The ELF filename remains `nanofirewall.elf`. A viewer displaying only the loader's process command name rather than the thread name may still show `payload.elf`; use the logged PID to distinguish it. Confirm the displayed label on PS5 before relying on it to stop a process.

## Current resident verification
The supplied INI now selects allow_internet_except directly, without an observation override or arm file. Stop the old resident, copy the normal package and launch manually. This is the validated firmware-13.60 manual launch path; autoload startup remains a separate lifecycle qualification. The resident requires the observed single default rule and disabled native firewall, prepares a canonical address table, stages the named table plus fixed rules, verifies and swaps the complete set before enabling native hooks. SIGTERM/SIGINT restores global enable values and owned sets. If forced termination or recovery failure occurs, reboot before relying on networking. Incoming traffic is allowed by default in denylist mode to preserve replies; this is an outbound denylist, not a stateful inbound firewall. Collect `nanofirewall.log` (and `network-rejected.log` when debug is enabled). The native selective packet effect is now validated for the tested IPv4 deny path, but independent external containment is still appropriate when protection is critical because global leak-free coverage is not claimed.
