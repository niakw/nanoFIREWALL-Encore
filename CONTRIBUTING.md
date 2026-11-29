# Contributing to nanoFirewall Encore

Thank you for helping improve this independent PS5 homebrew project.

## Scope

nanoFirewall Encore is a native IPv4/IPv6 packet-policy and route-containment experiment. The current manually tested firmware is **PS5 13.60**. We prioritize narrowly scoped fixes, reproducible diagnostics and safer shutdown/recovery over speculative kernel patches.

Please open an issue describing the behavior and the relevant source paths before proposing a large architectural change. Avoid hardcoded game-, firmware- or interface-name exceptions unless they are part of a verified ABI contract. The maintained integration branch is **`main`**; maintainers decide when to integrate changes, and no pull request is merged automatically.

## Reproducing an issue

Supply the exact git commit or ELF build SHA, firmware version, selected INI mode, expected behavior and steps. Redact access tokens, public account identifiers, private IP addresses, Wi-Fi network names, personal data and console identifiers from logs before posting. Logs are useful only when the version and scenario are clear; never submit a private network dump publicly.

For a `no_internet` bug, distinguish **failed admission**, **default-route removal failure**, **reconciliation failure**, **clean stop**, **forced stop** and **reboot/network reset**. Do not claim packet-path coverage from IPFW readback or a page failing to load.

## Checks

The repository CI runs Python security/packaging contracts, host sanitizer tests and pinned PS5-SDK native builds. Run at least:

```sh
python3 -m unittest discover -s tests -v
export PS5_PAYLOAD_SDK=/path/to/pinned/sdk
make clean all
```

Runtime changes should include positive and negative cases, especially lifecycle edge cases. A green CI build is not hardware qualification. Do not change native firmware qualification bits without reviewed real-console evidence. Do not enable autoload, publish release binaries or promote `block_internet_except` as console-validated based solely on host tests.

## Reporting security issues

For a vulnerability that could expose private information or make a safety claim false, avoid posting exploit details in a public issue. Follow [SECURITY.md](SECURITY.md) and use the repository's private security-reporting mechanism if available.

## Documentation and accessibility

Keep [README.md](README.md), [architecture](docs/ARCHITECTURE.md), [installation](docs/INSTALL.md), [recovery audit](docs/NETWORK_INTERFACE_AND_ROUTE_RECOVERY_AUDIT_2026-11-29.md), [safety model](SECURITY.md) and [test plan](docs/TEST_PLAN.md) aligned. Write plain-language status and limitations; do not rely only on color, badges or success return codes.
