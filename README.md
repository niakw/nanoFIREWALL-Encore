# nanoFirewall-Encore

Native network isolation research for PS5, initially targeting firmware 13.60. Part of **nanoSuite-Encore**, alongside [nanoDNS-Encore](https://github.com/niakw/nanoDNS-Encore).

**Development status: read-only diagnostic prototype. No enforcement backend, no hardware validation, no production release. Do not autoload the diagnostic ELF.**

## Products

- nanoFirewall-Encore: independent native network isolation component.
- nanoDNS-Encore: independent DNS filtering component, maintained in its own repository.
- nanoSuite-Encore: combined installation ZIP of the exact independently qualified binaries and configurations. Not a third daemon.

See [architecture](docs/ARCHITECTURE.md), [native API audit](docs/NATIVE_API_AUDIT.md), [security model](SECURITY.md), [test plan](docs/TEST_PLAN.md) and [packaging contract](docs/PACKAGING.md).

## Build the diagnostic (not a firewall)

Use ps5-payload-dev/sdk at the revision recorded in docs/NATIVE_API_AUDIT.md. Set PS5_PAYLOAD_SDK to the installed SDK and run make. The diagnostic inventories native symbols without calling undocumented signatures, and probes the availability of IPv4/IPv6 routing snapshots without printing addresses. It writes to stdout and exits. No route mutations or privileged patches are performed. CI builds are not console evidence.

## Scope

After-exploit autoload is the intended eventual installation path. Neither component can promise isolation before exploit or during a failed activation. Strict WAN isolation still requires an independently enforced network boundary.
