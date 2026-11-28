# Policy modes — 2026-11-28

| Mode | WAN default | Installed sidecar | Base |
|---|---|---|---|
| allow_internet_except | allow | denylist.ini | deny-ip.db |
| block_internet_except | deny | allowlist.ini | allow-ip.db |
| no_internet | deny | none | none |
| observe | read-only | none | none |
| rules | explicit | inline rules | none |

Selective sidecars use [allowlist] or [denylist] and repeated domain= entries. The allowlist additionally supports explicit cidr= entries. The default shipped allowlist includes all four nanoDNS upstreams as exact /32 entries: 76.76.2.0, 76.76.10.0, 94.140.14.140 and 94.140.14.141. These are editable static IP permissions in both directions, on all protocols and ports; no implicit DNS exemption. The denylist remains domain-only, with generated address intelligence in its separate database. Exact names and * patterns are accepted; a bare * is rejected. Example:
```ini
[denylist]
domain=*playstation*
domain=*.example.com
```
Remove an entry to stop selecting its addresses at next launch, unless another active selector matches them. Official bases are generated weekly; personalized caches are independent and TTL-bound. Unknown exact domains are resolved using the configured system resolver after verified local enforcement, with a 60-second revalidation interval (not an authoritative DNS TTL). One unfiltered fallback (76.76.2.0) is used only for a missing A/AAAA family, without changing console DNS. The pinned SDK supplies one IPv4 result; the fallback can supply AAAA and bundled IPv6 rules remain intact. Unknown wildcard domains cannot be enumerated. No nanoDNS runtime dependency.

Default-deny modes automatically preserve only verified private/link-local on-link prefixes when no trusted interface is configured. Explicit trusted interfaces override automatic discovery. No public default route is trusted. If no LAN prefix can be proven, WAN default-deny remains in effect and LAN access may be lost. Advanced rules use explicit default_in/default_out and ordered IP/CIDR/protocol/port/interface rules. The portable ordered-rule limit is 4096. Database-backed generated destinations use a separate canonical table with an 8192-entry software ceiling; this is not a measured PS5 kernel limit. INI/database files remain limited to 256 KiB. Legacy companion metadata in generator inputs is not an installed runtime requirement. The unpublished manual 13.60 candidate admits all explicit active modes through IPFW; no arm file or observation override. No autoload. Packet effects are not yet certified. Address tables match outbound destination and inbound source without protocol/port constraints. See INSTALL.md and ARCHITECTURE.md for limitations and update ordering.

Public DNS servers are not implicit exceptions in block_internet_except; use a proven LAN resolver or explicitly allow the desired public resolver. In allow_internet_except, the default ALLOW preserves unlisted LAN traffic without placing implicit LAN allows before the deny table.

Advanced mode `rules` supports direction, IP family, address prefixes, TCP/UDP/ICMP and port constraints. Native PS5 numeric interface constraints are currently unsupported and rejected at preflight; they are never ignored. A missing IPv6 enable control is explicitly reported as unknown packet coverage in a manual candidate, not as proof of IPv6 protection.
