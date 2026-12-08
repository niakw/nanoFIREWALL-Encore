# Encore payload manager support

The shared custom catalog lists both standalone applications:

`https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json`

Its icon map is `icons.json`, and the repository's `payloads/nanofirewall.elf` tracks the latest successful PS5 `main` CI build. Both independent repositories carry the same two-entry catalog, so **only one** source URL is needed.

This is a **CI candidate**, not an official release or independently hardware-tested update. The firewall is not confirmed protective unless its firmware, route and packet-effect admission checks succeed. A running process is not proof of effective filtering. Review the main README and configuration before enabling autoload.

The ELF is copied from the exact successful build by the read-only-artifact, write-one-ELF workflow `.github/workflows/publish-payloads.yml`; it does not create GitHub releases.

Install ZIPs also include [the direct source and ELF link guide](../link-payload-custom-repo.md) as `data/nanofirewall/link-payload-custom-repo.md`, alongside the existing local-install ELF.
