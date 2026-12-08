# nanoDNS-Encore + nanoFirewall-Encore — official stable Payload Manager feed

**One source installs both applications and tracks published GitHub releases only.**
In Payload Manager, open **Settings → Manage Sources → Add Source** and paste:

`https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json`

Mirror: `https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json`. **Add only one**: source URLs are part of install identity. Refresh the repository cache if the installed version is stale.

Each catalog payload's **`url`, `version` and `checksum` now point to the official stable GitHub release ELF**, using GitHub's release asset SHA-256 digest. `release_version`, `release_url` and `release_elf_url` provide the same official release identity. A successful CI build must **never** replace these fields.

The separately published `payloads/nanodns.elf` and `payloads/nanofirewall.elf` on `main` remain **development/CI candidates**. They are NOT installed or offered as updates by this catalog. Reconciliation checks both releases periodically and rejects missing digests; releases do not change automatically just because `main` changes.

## Moving a manually installed payload to source-managed updates

A manually copied `local/nanodns` **is not equivalent** to source-managed `repo/nanodns-encore@<source-hash>`. The manager intentionally does not auto-link local slots to a remote source. Simply adding the feed shows **Install**.

For nanoFirewall, follow [**French migration**](https://github.com/niakw/nanoFIREWALL-Encore/blob/main/docs/PAYLOAD_MANAGER_MIGRATION.fr.md) or [**English migration**](https://github.com/niakw/nanoFIREWALL-Encore/blob/main/docs/PAYLOAD_MANAGER_MIGRATION.md). For nanoDNS, follow the guide in the DNS repository: [**Payload Manager migration (English)**](https://github.com/niakw/nanoDNS-Encore/blob/main/docs/PAYLOAD_MANAGER_MIGRATION.md) or [**français**](https://github.com/niakw/nanoDNS-Encore/blob/main/docs/PAYLOAD_MANAGER_MIGRATION.fr.md). Back up the ELF/INI and autoload, disable the old local autoload, install from the repository **without launching a second instance**, set the new repo slot to autoload and verify after a full reboot. Only then retire the local slot. The manager does not convert an active local service in-place.

### Safety
One copy of each standalone daemon may run at a time; don't autoload a standalone app and its integration in nanoSUITE simultaneously. A successful CI compilation and an active resident do not establish complete WAN isolation. Check console firmware and release test scope before enabling.
