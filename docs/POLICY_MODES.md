# Policy modes — 2026-11-28

| Mode | WAN default | Installed sidecar | Base |
|---|---|---|---|
| allow_internet_except | allow | denylist.ini | deny-ip.db |
| block_internet_except | deny | allowlist.ini | allow-ip.db |
| no_internet | deny | none | none |
| observe | read-only | none | none |
| rules | explicit | inline rules | none |

Selective sidecars use `[allowlist]` or `[denylist]`; both support repeated `domain=` and explicit `cidr=` entries. CIDRs compile to bidirectional static rules with the list action. The default shipped allowlist includes all four nanoDNS upstreams as exact /32 entries: 76.76.2.0, 76.76.10.0, 94.140.14.140 and 94.140.14.141. Exact names and `*` patterns are accepted; a bare `*` is rejected. Example:
```ini
[denylist]
domain=*playstation*
domain=*.example.com
```
Remove or comment an entry to stop selecting it at the next launch, unless another active selector still selects the same official address. Official bases are generated off-console. A new exact hostname not present as shipped exact inventory may receive a bounded startup-only A/AAAA fill before activation; its cache is source-bound and pruned when the selector is removed. Wildcards select only concrete discovered names and are never synthesized locally. There is no nanoDNS runtime dependency and no live policy mutation.

Default-deny modes automatically preserve only verified private/link-local on-link prefixes when no trusted interface is configured. Explicit trusted interfaces override automatic discovery. No public default route is trusted. If no LAN prefix can be proven, WAN default-deny remains in effect and LAN access may be lost. Advanced rules use explicit default_in/default_out and ordered IP/CIDR/protocol/port/interface rules. The portable ordered-rule limit is 4096. Database-backed generated destinations use a separate canonical table with an 8192-entry software ceiling; this is not a measured PS5 kernel limit. INI/database files remain limited to 256 KiB. Legacy companion metadata in generator inputs is not an installed runtime requirement. The firmware-13.60 v0.1.1 scoped release admits active modes through the same startup-only policy engine. `allow_internet_except` now requires the validated native-selective route authority when IPFW packet interception is not independently qualified: recover owned prior-generation routes, remove `/0`, install owned IPv4 `/1 + /1` carriers, install more-specific loopback deny routes, verify PF_ROUTE readback, and prove a send-success → reject transition. An unqualified IPv6 selective family receives no carrier and remains fail-closed with no `/0`. `block_internet_except` and `rules` are still rejected on an unqualified packet backend rather than silently reinterpreted. No arm file or observation override. Autoload is user-managed and is not part of the current console qualification. Address tables match outbound destination and inbound source without protocol/port constraints. See INSTALL.md and ARCHITECTURE.md for limitations and update ordering.

Public DNS servers are not implicit exceptions in block_internet_except; use a proven LAN resolver or explicitly allow the desired public resolver. In allow_internet_except, the default ALLOW preserves unlisted LAN traffic without placing implicit LAN allows before the deny table.

Advanced mode `rules` supports direction, IP family, address prefixes, TCP/UDP/ICMP and port constraints. Native PS5 numeric interface constraints are currently unsupported and rejected at preflight; they are never ignored. A missing IPv6 enable control is explicitly reported as unknown packet coverage in a manual candidate, not as proof of IPv6 protection.

## Configuration reliability (development)

Full-line and inline `#` / `;` comments, CRLF, a missing final newline and an initial UTF-8 BOM in each INI are supported. Policy parsing remains transactional: malformed rules, contradictory sections and oversized policies are rejected as candidates rather than silently dropping a potentially security-critical rule. Existing accepted policy objects remain unchanged on parse failure. File diagnostics distinguish unsafe/non-regular or empty inputs from oversized inputs and read failures. This is not a guarantee of resident enforcement after a failed startup: `CONFIGURATION_REJECTED` and `filter=NOT_ACTIVE` explicitly mean filtering did not start. Do not treat process presence, a log message or a DNS service as proof of packet filtering. No routing, packet enforcement, domain inventory, resource ceilings, or shutdown semantics are changed by these parser improvements.

## Embedded default safeguard (development, not hardware-qualified)

When the selected configuration/list/database is invalid or unreadable, the standalone payload may select the **existing build-packaged** `allow_internet_except` default instead of discarding protection. It uses the immutable packaged `denylist.ini`, `deny-ip.db`, `deny-official-active.db` and `deny-active.db` bytes, with matching NFA1/NFT1 source and content digests; it does not read or overwrite user policy files for the safeguard. Its table is materialized from verified CIDRs, and optional startup DNS discovery, active-table disk use, source refresh, and GitHub update jobs are disabled in this state. No new endpoint inventory is added. Normal native IPFW/route firmware qualification, readback and packet-effect admission remain mandatory. If resources are missing, malformed, or allocation fails, startup still reports NOT_ACTIVE rather than pretending protection. A default-ALLOW policy only blocks its known destinations: other IP traffic may pass. This does **not** make an invalid config a proven network isolation guarantee, nor prevent failure if log, runtime directory or singleton facilities are unavailable.
