# Architecture decision record — 2026-11-27

## Decision
Prioritize native Sony networking interfaces (libSceNet, libSceNetCtl), not kernel code patches. Start with read-only runtime capability detection. Do not guess function signatures, NIDs, firmware offsets, authorization requirements or semantics. Routing isolation is not equivalent to packet filtering. No runtime mutation until the ABI and restoration contract are evidenced on firmware 13.60.

## Independent components
nanoFirewall-Encore owns route/isolation policy, lifecycle, state, tests and standalone ELF. nanoDNS-Encore owns its current 124 mandatory patterns, resolver and standalone ELF; no duplicated source. nanoSuite-Encore is a packaging product: byte-identical independently released ELFs/INIs, version pair and SHA-256 manifest. No third process or shared writable configuration. Initially keep the suite packaging in this repository; separate distribution repository only if needed.

## Policy modes (design only)
- observe: default diagnostic, no mutations, exits cleanly.
- strict: remove validated routed-WAN paths for IPv4 and IPv6, preserving explicitly identified connected LAN and loopback. No public-DNS exception is created. Reject ambiguous network snapshots. This is a route-isolation policy, not a packet-filter guarantee; on-link destinations inside the preserved connected prefix remain reachable by design.
- allowlist: deferred; explicit destinations only, no automatic IP grants from DNS answers (shared CDNs/rebinding). Requires independently verified enforcement.

Do not treat RFC1918 or ULA prefixes as automatically local: trust only identified directly connected networks and explicitly approved LAN paths. Consider alternative routes, on-link public addresses, multiple interfaces, VPNs, proxies and all routing domains. Default route deletion alone is insufficient.

## Coordination
Both binaries must run independently. No launch order assumption for Payload Manager. Strict mode deliberately makes nanoDNS public upstreams unreachable; DNS must fail normally without crashing or reopening WAN. No automatic downgrade to DNS-only on firewall failure. Eventually publish status locally with explicit states OBSERVE / APPLYING / VERIFIED / DEGRADED / RESTORED, never infer verified state from a successful API return alone. Optional versioned local status handshake; independent default behavior does not require IPC. Do not modify nanoDNS until the contract is stable.

## Lifecycle
The portable controller already models persistent restoration tokens, fail-closed DEGRADED state, explicit restoration and replacement of stale restoration state after simulated route recreation. A future live controller must additionally serialize duplicate instances, bind those semantics to validated native operations, snapshot interfaces, and avoid stale state after real DHCP/RA or interface changes. On ambiguous failure report degraded state; do not silently restore WAN in a requested strict profile. Explicit user-approved recovery procedure is required. Reconcile DHCP renewal, IPv6 RA, Wi-Fi/Ethernet changes, resume and reboot. Do not use forced process kills or persistent kernel hooks. Never claim fail-closed across boot or crashes before external packet evidence. No automatic installation/autoload or release until qualification.

## Release gate
One validated firmware-specific backend; no speculative production switches. SDK and host tests + external packet capture and hardware tests (see TEST_PLAN). Report the difference between route-based isolation and packet-level enforcement.
