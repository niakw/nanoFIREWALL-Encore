# Encore payload manager support

The shared custom catalog lists both standalone applications:

`https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json`

Its icon map is `icons.json`, and the repository's `payloads/nanofirewall.elf` tracks the latest successful PS5 `main` CI build. Both independent repositories carry the same two-entry catalog, so **only one** source URL is needed.

This is a **CI candidate**, not an official release or independently hardware-tested update. The firewall is not confirmed protective unless its firmware, route and packet-effect admission checks succeed. A running process is not proof of effective filtering. Review the main README and configuration before enabling autoload.

The ELF is copied from the exact successful build by the read-only-artifact, write-one-ELF workflow `.github/workflows/publish-payloads.yml`; it does not create GitHub releases.

Install ZIPs also include [the direct source and ELF link guide](../link-payload-custom-repo.md) as `data/nanofirewall/link-payload-custom-repo.md`, alongside the existing local-install ELF.

## Automatic cross-repository catalog reconciliation

Both repositories run [`sync-payload-catalog.yml`](../.github/workflows/sync-payload-catalog.yml) on catalog changes, release events and a 15-minute reconciliation schedule. Each repository is authoritative for **its own** CI-built ELF entry (version, URL and SHA-256); the other entry is copied from the owning repository. This prevents either repository from publishing stale information about the other's binary. GitHub's scheduled runs may be delayed, so cross-repository propagation is **eventual**, not a synchronous transaction. No personal access token or manual cross-repository secret is required.

The shared JSON also contains `release_version`, `release_url` and `release_elf_url` for the latest verified stable GitHub release of **each** application. These fields are informational: the normal `url`, `version` and `checksum` still refer exclusively to the latest successful CI **development** ELF on `main`. Do not compare the CI checksum against an official release asset or assume a CI candidate has received hardware qualification. The two catalogs should converge to byte-for-byte identical JSON after reconciliation.
