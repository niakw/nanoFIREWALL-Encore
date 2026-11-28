# Installation — nanoFirewall-Encore (PS5 13.60)

## Status and prerequisites
The current ZIP is a manual, read-only qualification candidate, not a production firewall. Use a PS5 running the exact target firmware, an already functioning payload loader, and external network isolation during qualification. No nanoDNS installation is required. Do not enable autoload or change qualification flags to attempt enforcement.

## Files and installation
Extract the archive at the console filesystem root, preserving paths:
```
/data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf
/data/nanofirewall/nanofirewall.ini
/data/nanofirewall/allowlist.ini
/data/nanofirewall/denylist.ini
/data/nanofirewall/allow-ip.db
/data/nanofirewall/deny-ip.db
```
Back up existing INIs and databases before upgrading. Preserve personalized INIs and the two custom databases; package extraction may overwrite official files. Start the ELF manually through Payload Manager. Do not install probe binaries as resident payloads.

## Configuration
```ini
[firewall]
mode=allow_internet_except
qualification_observe=1
reconcile_ms=250
```
The selected denylist contains only domain= entries. For block_internet_except, edit allowlist.ini instead and configure the actual trusted LAN interface. no_internet needs no secondary list but requires trusted LAN configuration. observe is read-only; rules is the advanced inline IP rule mode. See POLICY_MODES.md.

## Logs and verification
Read /data/nanofirewall/nanofirewall.log and nanofirewall.prev.log. Confirm selected-list parse, local database match counts, firmware, and read-only IPFW inventory. OBSERVE is not proof of protection. A qualified future runtime must show verified IPFW state and pass external packet capture, including return traffic. Custom cache files allow-custom-ip.db and deny-custom-ip.db are initialized if absent for selective policies. They are not shipped over existing caches.

## Updates and removal
A future qualified runtime checks GitHub only after the local policy is verified; the native HTTPS gate is currently locked. Failure retains the local database. Never assume protection before exploit/payload startup. Stop the resident cleanly before removal or upgrading. Do not remove a running payload's recovery context; follow the hardware gate documentation if restoration fails. No DNS payload, configuration or launch order is required.

Retrieve network-rejected.log as well. In OBSERVE it only records the diagnostic session; no rejection is expected. Future qualified enforcement logs rule-counter deltas, not individual packet endpoints. See STATUS_CONTRACT.md.

## Identifying the running payload
The resident sets its main native thread name to `nanofirewall` via `SYS_thr_set_name` (no kernel patch) and logs its PID and syscall result. The ELF filename remains `nanofirewall.elf`. A viewer displaying only the loader's process command name rather than the thread name may still show `payload.elf`; use the logged PID to distinguish it. Confirm the displayed label on PS5 before relying on it to stop a process.

## Manual active resident test (2026-11-28)
The supplied INI now selects allow_internet_except directly, without an observation override or arm file. Stop the old resident, copy the normal package and launch manually. This is an unpublished 13.60 test, not qualified for autoload. The resident requires the observed single default rule and disabled native firewall, stages one XADD at a time, verifies and swaps the complete set before enabling native hooks. SIGTERM/SIGINT restores global enable values and owned sets. If forced termination or recovery failure occurs, reboot before relying on networking. Incoming traffic is allowed by default in denylist mode to preserve replies; this is an outbound denylist, not a stateful inbound firewall. Collect nanofirewall.log and network-rejected.log. Keep independent WAN protection when protection is essential; actual packet effects remain unverified.
