# Installation — nanoFirewall-Encore (PS5 13.60)

## First installation with Payload Manager — recommended

**Already have Payload Manager? Do not copy the ZIP or manually install a local ELF first.** Both Encore projects share the same source-managed catalog.

1. In **Payload Manager → Settings → Manage Sources → Add Source**, add **`https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json`**. Alternative mirror: `https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json`. Both provide **nanoFirewall-Encore and nanoDNS-Encore**, so **add only one source**, not both.
2. Refresh, find the distinct **nanoFirewall-Encore** entry and choose **Install**. The official `v0.1.4` release ELF (not the development ELF from `main`) is downloaded into the source-managed `repo/nanofirewall-encore@…` slot. No `local/nanofirewall` slot or manual ZIP is required.
3. **First launch:** the `v0.1.4` release ELF includes all **nine** configuration/database resources and attempts to create `/data/nanofirewall/` and publish missing resources if the directory is initially empty, including an absolute-path fallback for PS5 systems that reject directory-relative `*at` calls. User-owned existing configurations are not overwritten. **This specific empty-directory first-launch behavior is CI-tested but not yet verified on a real PS5.**
4. If the ELF cannot initialize the directory/resources, **do not claim protection is active** and do not repeatedly force-launch or delete an existing configuration. Use the [manual full ZIP fallback](#manual-zip-installation--fallback) with backups. A bootstrap compatibility failure should stop before firewall network mutation.
5. Start only one firewall resident, check `/data/nanofirewall/nanofirewall.log`, selected mode, status, native route readback and packet-effect evidence. **Autoload remains optional and not fully qualified for the hardware power lifecycle**; enable the `repo/nanofirewall-encore@…` entry only after validating your shutdown/startup behavior.

**Source-managed installation is preferred whenever Payload Manager is available.** The source is shared with nanoDNS, but the two apps remain independent; do not autoload a standalone app twice or together with an integration that embeds it. For users migrating from `local/`, see [safe repo/autoload migration](PAYLOAD_MANAGER_MIGRATION.md) ([français](PAYLOAD_MANAGER_MIGRATION.fr.md)).

## Status and prerequisites
The current package is **[v0.1.4](releases/v0.1.4.md) for firmware 13.60**. The HTTPS check has no firmware allowlist. Existing console evidence comes from earlier releases. Historical v0.1.1 tests remain scoped to that build. Manual console runs validate `no_internet` and the current native-selective `allow_internet_except` path. `block_internet_except`, all-IPFW interception, boot-time autoload lifecycle, physical interface switchover and other firmware versions are not qualified by those runs. The package installs files only and never edits the user's autoload list automatically. nanoDNS is optional.

## Firmware 13.60 validated v0.1.1 release (2026-12-01)

The historical `v0.1.0-13.60-beta.1` prerelease and the broken v0.1.0 startup-admission build are superseded by **v0.1.1**. The v0.1.1 console run established a defaultless baseline, classified already-unroutable IPv6 as fail-closed without aborting the resident, installed two IPv4 `/1` carriers and 5,478 loopback-gateway deny routes through libSceNet, read them back through PF_ROUTE and proved the selected IPv4 path changed from send-success to `ENETUNREACH`. The resident then published `NATIVE_SELECTIVE_V1` and remained active. `block_internet_except` remains console-untested.

**If no_internet does not activate:** `no_internet=NOT_ACTIVE` means the mode did not establish isolation. If failure happens before route mutation, normal Internet may still work. If a delete or restore is ambiguous, nanoFirewall avoids unsafe native network termination and reports that reboot/network reset is required. Do not assume a failed or crashed process continues to enforce kernel IPFW rules. A clean stop restores proven defaults **before** IPFW. Do not replace the running ELF or delete its recovery files while active.

## v0.1.2 maintenance update

The new build includes shutdown cancellation and stop-signal diagnostics. The hardware power-cycle regression remains open. `block_wan` defaults to true; false preserves native routes in the selective default-allow mode. `no_internet` always retains its isolation path. A full console restart is required after changing this startup-only option. Preserving routes does not guarantee official license verification or packet-filter coverage. Keep the resident manual-only until the lifecycle regression is qualified.

## v0.1.3 ELF-only first-install asset refresh (9 December 2026)

The original `v0.1.3` **tag and version remain unchanged**, but its downloadable ELF and ZIP were **replaced in place** with the CI-verified source build of commit `99b57170`. Both files now include the absolute-path `/data/nanofirewall` bootstrap, the nine embedded resources and safe interrupted-install recovery; the ZIP contains that same ELF. Previous v0.1.3 asset SHA-256 values are obsolete. See the [refreshed release notes](https://github.com/niakw/nanoFIREWALL-Encore/releases/tag/v0.1.3) and [technical design](ELF_FIRST_INSTALL_COMPAT.md).

**Qualification boundary:** first installation from the ELF alone on a completely empty PS5 has **not** been hardware-verified. Existing console tests of the previous v0.1.3 resident are not proof for this new filesystem initialization path.

## v0.1.3 standalone ELF and safe startup

The refreshed release ELF embeds the nine canonical non-executable resources of the ZIP, preserving existing user files. On firmware 13.60, directory-relative bootstrap previously returned errno 3; the refreshed asset adds a strict absolute-path recovery to create an initially absent runtime directory and resources. **A completely clean ELF-only PS5 installation remains unverified on hardware**, so consult the logs and use the ZIP fallback if bootstrap fails. The release ELF is byte-identical to the ELF inside the refreshed ZIP.

For updates through a custom Payload Manager source and transfer of manual local/ autoload to the repository-managed repo/ slot, see [English migration](PAYLOAD_MANAGER_MIGRATION.md) / [guide français](PAYLOAD_MANAGER_MIGRATION.fr.md). Do not start two firewall residents.

## Manual ZIP installation — fallback

If Payload Manager is not available, cannot fetch the source or if the standalone first-run resource creation fails, use the existing release ZIP and FTP. Stop any running firewall first, back up configurations and **do not automatically enable a second local resident**. This creates a separate `local/nanofirewall` payload, without source-managed updates. Extract the archive at the console filesystem root, preserving paths:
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
2. If Payload Manager is already installed, add the shared JSON source and **Install nanoFirewall-Encore** from the catalog into `repo/nanofirewall-encore@…`; only use a local ELF/ZIP for intentional manual installation.
3. Once qualified on your console, add **`repo/nanofirewall-encore@…`** to Payload Manager's **Autoload** list (or `local/nanofirewall` only for manual installs).
4. Put nanoFirewall **first in the Payload Manager boot list**. This is the preferred order because it establishes the available firewall/routing policy as early as possible after the jailbreak and Payload Manager startup, before later resident payloads start making ordinary network connections.
5. If **[nanoDNS-Encore](https://github.com/niakw/nanoDNS-Encore)** is also installed, place it after nanoFirewall. A conservative example is:

```text
repo/nanofirewall-encore@…
!1000
repo/nanodns-encore@…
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
For builds supporting [updater DNS selection](../README.md#optional-dns-resolver-for-database-updates), the default needs no INI changes. Set `update_dns=nanodns` in the `[firewall]` section of `nanofirewall.ini` only when the local listener will start within the retry window. Remove this key before reverting to a build without the option.

The resident may perform its one-shot qualified HTTPS update check only after the local startup policy is active and verified; any accepted change is persisted for the next start and never changes live IPFW rules. Failure retains the local database. Never assume protection before exploit/payload startup. Stop the resident cleanly before removal or upgrading. Do not remove a running payload's recovery context; follow the hardware gate documentation if restoration fails. nanoDNS is not required, but when both components are autoloaded the recommended order is **nanoFirewall first, nanoDNS second** so the network-policy layer is established before the DNS companion.

Retrieve network-rejected.log as well. In OBSERVE it only records the diagnostic session; no rejection is expected. Future qualified enforcement logs rule-counter deltas, not individual packet endpoints. See STATUS_CONTRACT.md.

## Identifying the running payload
The resident sets its main native thread name to `nanofirewall` via `SYS_thr_set_name` (no kernel patch) and logs its PID and syscall result. The ELF filename remains `nanofirewall.elf`. A viewer displaying only the loader's process command name rather than the thread name may still show `payload.elf`; use the logged PID to distinguish it. Confirm the displayed label on PS5 before relying on it to stop a process.

## Current resident verification
The supplied INI now selects allow_internet_except directly, without an observation override or arm file. Stop the old resident, copy the normal package and launch manually. This is the validated firmware-13.60 manual launch path; autoload startup remains a separate lifecycle qualification. The resident requires the observed single default rule and disabled native firewall, prepares a canonical address table, stages the named table plus fixed rules, verifies and swaps the complete set before enabling native hooks. SIGTERM/SIGINT restores global enable values and owned sets. If forced termination or recovery failure occurs, reboot before relying on networking. Incoming traffic is allowed by default in denylist mode to preserve replies; this is an outbound denylist, not a stateful inbound firewall. Collect `nanofirewall.log` (and `network-rejected.log` when debug is enabled). The native selective packet effect is now validated for the tested IPv4 deny path, but independent external containment is still appropriate when protection is critical because global leak-free coverage is not claimed.
