# nanoFirewall Encore — migrate local autoload to source-managed release updates

**PS5 firmware 13.60.** A manually installed ELF occupies local/nanofirewall. Payload Manager deliberately does not associate it with the repo/nanofirewall-encore@… source-managed slot. Seeing **Install** is expected. [Guide français](PAYLOAD_MANAGER_MIGRATION.fr.md).

## First-time users — install directly from the catalog

If you **already have Payload Manager**, skip the local ZIP/FTP installation. Open **Settings → Manage Sources → Add Source**, add `https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json` (or its `https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json` mirror; **never both**), refresh and choose **Install** on **nanoFirewall-Encore**. It creates `repo/nanofirewall-encore@…` directly and installs the updated stable release ELF, without any local slot or manual-copy step.

On initial launch the ELF attempts to bootstrap `/data/nanofirewall/` and nine embedded resources if the directory is absent; the absolute-path compatibility path is host/SDK CI-tested but **a truly fresh PS5 installation is still unverified on hardware**. If it refuses to initialize, inspect the log and use the full release ZIP as an optional fallback, not an automatic second resident. Check mode/status and test normal restart before enabling autoload. [Full instructions](INSTALL.md).

## Add one stable catalog

Use **Payload Manager → Settings → Manage Sources → Add Source**. Choose **one** feed:

- Primary: https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json
- Mirror: https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json

Both list **nanoDNS and nanoFirewall**. Never add both: source URL is part of a repo slot's identity. Refresh if needed. Install/update URL, version and checksum reference the **official stable release ELF** and SHA-256, not a CI development build.

## Transfer autoload without starting two daemons

1. **Back up** /data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf, /data/nanofirewall/nanofirewall.ini, lists, personalized databases and /data/pldmgr/autoload.txt. Retain the previous ELF.
2. **Disable** local/nanofirewall and any duplicate standalone Firewall autoload. This does **not** stop a process already resident.
3. Select **Install** on the official Firewall catalog card but **do not launch a second instance** while the existing firewall is running; both would contend over IPFW and native routing.
4. Verify the new library slot **repo/nanofirewall-encore@…**. Only this source-bound slot receives future catalog updates.
5. **Only after power-cycle safety has been checked and the residual risk accepted**, enable Autoload for the new repo slot and leave the old local entry disabled. Avoid a concurrent WebKit Autoloader or nanoSUITE integration.
6. Fully power off and boot normally. Check version, selected mode, native route evidence and exactly one daemon in /data/nanofirewall/nanofirewall.log.
7. Optionally remove the old local **slot** after a successful stop/restart. Keep the shared /data/nanofirewall/ settings and logs.

## Updates and rollback

Use **Update** on the repo-managed payload card when a new stable release appears; Payload Manager compares catalog version and SHA-256. This does not update the manual local ELF. Do not start an updated firewall over a running instance.

To roll back, disable repo autoload before re-enabling **one** saved local slot, then cold-reboot. If used together, Firewall before DNS is sensible **only when the boot lifecycle has been validated**. Nothing in Payload Manager protects traffic sent before the exploit and payload loader run.

**Limitations:** the tested PS5 13.60 logs validate startup and the selective native route path, not complete shutdown, rest mode, controller wake, full Sony WAN path interception or other firmware. Leave autoload disabled if in doubt.

See [release notes](releases/v0.1.3.md).
