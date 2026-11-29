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

Default-deny modes automatically preserve only verified private/link-local on-link prefixes when no trusted interface is configured. Explicit trusted interfaces override automatic discovery. No public default route is trusted. If no LAN prefix can be proven, WAN default-deny remains in effect and LAN access may be lost. Advanced rules use explicit default_in/default_out and ordered IP/CIDR/protocol/port/interface rules. The portable ordered-rule limit is 4096. Database-backed generated destinations use a separate canonical table with an 8192-entry software ceiling; this is not a measured PS5 kernel limit. INI/database files remain limited to 256 KiB. Legacy companion metadata in generator inputs is not an installed runtime requirement. The unpublished manual resident candidate admits explicit active modes through IPFW without selecting the backend by firmware number; compatibility is gated by runtime native baseline/control/readback checks, while versioned qualification profiles remain evidence metadata. No arm file or observation override. No autoload. Packet effects are not yet certified. Address tables match outbound destination and inbound source without protocol/port constraints. See INSTALL.md and ARCHITECTURE.md for limitations and update ordering.

Public DNS servers are not implicit exceptions in block_internet_except; use a proven LAN resolver or explicitly allow the desired public resolver. In allow_internet_except, the default ALLOW preserves unlisted LAN traffic without placing implicit LAN allows before the deny table.

Advanced mode `rules` supports direction, IP family, address prefixes, TCP/UDP/ICMP and port constraints. Native PS5 numeric interface constraints are currently unsupported and rejected at preflight; they are never ignored. A missing IPv6 enable control is explicitly reported as unknown packet coverage in a manual candidate, not as proof of IPv6 protection.
