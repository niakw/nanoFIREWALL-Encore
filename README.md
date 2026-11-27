# nanoFirewall-Encore

Native network isolation research for PS5, initially targeting firmware 13.60. Part of **nanoSuite-Encore**, alongside [nanoDNS-Encore](https://github.com/niakw/nanoDNS-Encore).

**Development status: read-only console diagnostic plus an offline-tested strict-policy/controller/backend model. There is no live Sony mutation binding, no hardware validation and no production release. Do not autoload the diagnostic ELF.**

## Products

- nanoFirewall-Encore: independent native network isolation component.
- nanoDNS-Encore: independent DNS filtering component, maintained in its own repository.
- nanoSuite-Encore: combined installation ZIP of the exact independently qualified binaries and configurations. Not a third daemon.

See [architecture](docs/ARCHITECTURE.md), [strict enforcement strategy](docs/STRICT_ENFORCEMENT_STRATEGY.md), [offline qualification matrix](docs/OFFLINE_TEST_MATRIX.md), [native API audit](docs/NATIVE_API_AUDIT.md), [autoload contract](docs/AUTOLOAD.md), [nanoSuite status contract](docs/STATUS_CONTRACT.md), [security model](SECURITY.md), [test plan](docs/TEST_PLAN.md) and [packaging contract](docs/PACKAGING.md).

## Build the diagnostic (not a firewall)

Use ps5-payload-dev/sdk at the revision recorded in docs/NATIVE_API_AUDIT.md. Set PS5_PAYLOAD_SDK to the installed SDK and run make. The aggregate diagnostic inventories native symbols without invoking them, reads bounded IPv4/IPv6 PF_ROUTE snapshots, parses them fail-closed, and prints aggregate route counts without addresses. A second `nanofirewall-calibration.elf` is manual-only and read-only: it measures raw default-route getter return codes/output-change booleans without logging gateway bytes. Neither ELF is for autoload. No route mutations or privileged patches are performed. CI builds are not console evidence.

## Scope

After-exploit autoload is the intended eventual installation path. Neither component can promise isolation before exploit or during a failed activation. Current source models **route-level WAN isolation after exploit**, not a universal packet firewall. Before hardware qualification, and for protection before exploit or against paths outside the validated routing model, an independently enforced network boundary remains required.
