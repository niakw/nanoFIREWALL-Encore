# Installation — nanoFirewall-Encore (PS5 13.60)

## Status and prerequisites
The current ZIP is a **publicly downloadable manual beta prerelease** for firmware 13.60, not a production-qualified firewall or autoload package. Use a PS5 running the exact target firmware, an already functioning payload loader, and independent WAN containment during qualification. No nanoDNS installation is required. Do not enable autoload or treat successful native calls as proof of packet filtering.

## Firmware 13.60 manual beta (2026-11-29)

The first preview is `v0.1.0-13.60-beta.1` with separate `no_internet` and `allow_internet_except` ZIPs; only `nanofirewall.ini` differs. This is a **prerelease** intended for manual launch, not a production-qualified firewall or autoload installation. A PlayStation page was observed inaccessible in both modes on firmware 13.60, but independent packet-level capture and current-beta interface-switch recovery remain unverified. `block_internet_except` is not being requested as a console test. See [release notes](releases/v0.1.0-13.60-beta.1.md).

**If no_internet does not activate:** `no_internet=NOT_ACTIVE` means the mode did not establish isolation. If failure happens before route mutation, normal Internet may still work. If a delete or restore is ambiguous, nanoFirewall avoids unsafe native network termination and reports that reboot/network reset is required. Do not assume a failed or crashed process continues to enforce kernel IPFW rules. A clean stop restores proven defaults **before** IPFW. Do not replace the running ELF or delete its recovery files while active.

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
Back up existing INIs and databases before upgrading. Preserve personalized INIs and the local custom/negative-cache databases; they are not packaged. Package extraction may overwrite official NFA1/NFT1 files. A local custom cache automatically invalidates the packaged no-custom NFT1 and causes a local preparation before installation. Start the ELF manually through Payload Manager. Do not install probe binaries as resident payloads.

## Configuration
```ini
[firewall]
mode=allow_internet_except
reconcile_ms=250
```
Both `denylist.ini` and `allowlist.ini` accept `domain=` and `cidr=` entries. Commenting or removing an entry changes the selected policy at the next launch. The default allowlist includes the four exact nanoDNS upstream addresses. A new exact hostname absent from official intelligence is resolved once before IPFW activation and cached locally; wildcard strings are not queried directly. LAN scope is detected automatically unless an explicit trusted interface is set. `no_internet` needs no secondary list and grants no public DNS exception; `observe` is read-only; `rules` is the advanced inline IP rule mode. See POLICY_MODES.md.

## Logs and verification
Read /data/nanofirewall/nanofirewall.log and nanofirewall.prev.log. For list modes, confirm `official-active=HIT` or `PREPARED`, then `active-table=HIT` or `PREPARED`, followed by the native staging/readback sequence and `ipfw=ACTIVE_READBACK_OK`. These messages prove only internal preparation/control-plane consistency. During hardware qualification, `debug=1` can produce `HARDWARE_TRAVERSAL_VERIFIED` and `HARDWARE_BLOCK_PATH_VERIFIED` from owned native IPFW counters/O_LOG. Readback alone still does not prove filtering. Positive custom caches are loaded only for eligible user-owned exact domains and are never shipped over existing local caches.

## Updates and removal
The resident may perform its one-shot qualified HTTPS update check only after the local startup policy is active and verified; any accepted change is persisted for the next start and never changes live IPFW rules. Failure retains the local database. Never assume protection before exploit/payload startup. Stop the resident cleanly before removal or upgrading. Do not remove a running payload's recovery context; follow the hardware gate documentation if restoration fails. No DNS payload, configuration or launch order is required.

Retrieve network-rejected.log as well. In OBSERVE it only records the diagnostic session; no rejection is expected. Future qualified enforcement logs rule-counter deltas, not individual packet endpoints. See STATUS_CONTRACT.md.

## Identifying the running payload
The resident sets its main native thread name to `nanofirewall` via `SYS_thr_set_name` (no kernel patch) and logs its PID and syscall result. The ELF filename remains `nanofirewall.elf`. A viewer displaying only the loader's process command name rather than the thread name may still show `payload.elf`; use the logged PID to distinguish it. Confirm the displayed label on PS5 before relying on it to stop a process.

## Manual active resident test (2026-11-28)
The supplied INI now selects allow_internet_except directly, without an observation override or arm file. Stop the old resident, copy the normal package and launch manually. This is a manual 13.60 preview, not qualified for autoload. The resident requires the observed single default rule and disabled native firewall, prepares a canonical address table, stages the named table plus fixed rules, verifies and swaps the complete set before enabling native hooks. SIGTERM/SIGINT restores global enable values and owned sets. If forced termination or recovery failure occurs, reboot before relying on networking. Incoming traffic is allowed by default in denylist mode to preserve replies; this is an outbound denylist, not a stateful inbound firewall. Collect nanofirewall.log and network-rejected.log. Keep independent WAN protection when protection is essential; actual packet effects remain unverified.
