# Architecture decision record — 2026-11-27

## Decision
Prioritize native Sony networking interfaces (libSceNet, libSceNetCtl), not kernel code patches. Start with read-only runtime capability detection. Do not guess function signatures, NIDs, firmware offsets, authorization requirements or semantics. Routing isolation is not equivalent to packet filtering. No runtime mutation until the ABI and restoration contract are evidenced on firmware 13.60.

## Independent components
nanoFirewall-Encore owns route/isolation policy, lifecycle, state, tests and standalone ELF. nanoDNS-Encore owns its current 124 mandatory patterns, resolver and standalone ELF; no duplicated source. nanoSuite-Encore is a packaging product: byte-identical independently released ELFs/INIs, version pair and SHA-256 manifest. No third process or shared writable configuration. Initially keep the suite packaging in this repository; separate distribution repository only if needed.

## Policy modes
- `observe`: development/qualification only; no mutations.
- `no_internet` (legacy alias `strict`): deny WAN by default while preserving explicitly trusted/proven LAN. Route-isolation may be used as a fallback backend for this one profile.
- `block_internet_except`: deny WAN by default; explicit IP/CIDR allowlist.
- `allow_internet_except`: allow WAN by default; explicit IP/CIDR denylist. Domain selectors are resolved by nanoFirewall's own local database and the console's system resolver.
- `rules`: advanced ordered rules with explicit default policies, protocol, ports, CIDRs and optional interface selection.

The firewall policy model is backend-independent. A backend must advertise every required capability and a policy is rejected if any rule cannot be represented. nanoFirewall owns its domain selectors and IP materialization; nanoDNS owns only its separate DNS filtering policy.

Do not treat RFC1918 or ULA prefixes as automatically local: trust only identified directly connected networks and explicitly approved LAN paths. Consider alternative routes, on-link public addresses, multiple interfaces, VPNs, proxies and all routing domains. Default route deletion alone is insufficient.

## Coordination
Both binaries must run independently. No launch order assumption for Payload Manager. Strict mode deliberately makes nanoDNS public upstreams unreachable; DNS must fail normally without crashing or reopening WAN. No automatic downgrade to DNS-only on firewall failure. The resident runtime publishes a local boot-bound status record with explicit controller state and route-isolation policy kind; it never infers VERIFIED from a successful native API return alone. nanoDNS does not consume this status contract.

## Lifecycle

The resident runtime core, PS5 snapshot source, singleton lock, atomic boot-bound status writer and qualification-gated Sony adapter are implemented. The runtime continuously rebuilds route/interface/address evidence instead of trusting a stale startup snapshot. It retains opaque restoration tokens in-process, replaces stale tokens when DHCP/RA-style default routes are recreated, and performs a fresh snapshot verification after enforcement.

An observation gap can temporarily move a verified session to DEGRADED and may recover only after a fresh complete snapshot. An ambiguous mutation sets `recovery_compromised` and can never self-promote in the same session. Enforcement/verification failure does not automatically restore WAN. A clean explicit process termination attempts restoration from captured tokens; a crash cannot execute that fail-open path.

The checked-in runtime is still not a production payload: its exact firmware qualification is locked until hardware evidence exists. No automatic installation/autoload or release occurs before qualification.

## Release gate
One validated firmware-specific backend; no speculative production switches. SDK and host tests + external packet capture and hardware tests (see TEST_PLAN). Report the difference between route-based isolation and packet-level enforcement.


## Qualification layers

The live adapter is protected by two separate but composable gates:

1. `native_abi_gate`: firmware 13.60 only; hardware-qualified raw-success contracts for `sceNetInit`, `sceNetTerm` and six default-route Get/Del/Set operations.
2. `qualification_gate`: exact running firmware + native ABI + route snapshot + interface mapping + mutation/restoration evidence. Release additionally requires lifecycle + independent external capture.

The runtime reads the console firmware at runtime and decodes the packed version; it never assumes 13.60 merely because the ELF was built for this project.

## Artifact separation

- diagnostic: read-only aggregate inventory;
- calibration: read-only native lifecycle/getter measurements;
- runtime candidate: resident final architecture, mutation-locked on current main;
- mutation probe: manual one-shot qualification bridge, separately locked and never autoloaded.

This separation prevents a calibration/probe artifact from accidentally becoming the production resident payload.


## Domain databases and startup (2026-11-28)
Three user INIs: global, allowlist, denylist. Installed selective lists contain only `domain=` selectors. Repository intelligence produces `allow-ip.db` and `deny-ip.db`; personalized `allow-custom-ip.db` and `deny-custom-ip.db` are generated on console. DNS observations preserve concrete hostname to IPv4/IPv6 host CIDR; explicitly attributed provider prefixes use provider selectors. Removing a selector removes its contribution unless another active selector matches it.

Preparation is layered and portable. `allow-official-active.db` / `deny-official-active.db` (NFA1) contain the selected, deduplicated and CIDR-compacted official addresses plus selected exact-name metadata, bound by SHA-256 to the exact list and official database bytes. `allow-active.db` / `deny-active.db` (NFT1) contain the final canonical official+persisted-custom destination table, bound to the exact NFA1 bytes and exact custom-cache presence/content. Custom-derived NFT1 snapshots carry the earliest live custom expiry and are rejected at or after that wall-clock time. Fresh packages contain deterministic no-custom NFT1 snapshots; a pre-existing local custom cache changes the identity and forces a local rebuild.

On an unchanged launch, NFA1 is loaded without domain matching/compaction and NFT1 is loaded without official/custom merge or sorting. The runtime still derives trusted LAN exceptions and other small fixed rules from the current PS5 network state; these cannot be persisted safely. The prepared canonical CIDR array is transferred into the IPFW plan by ownership rather than rebuilt into one pseudo-rule per address. The static ordered-rule ceiling remains 4,096; the separate compact CIDR-table software ceiling is 8,192. Neither number is evidence of a PS5 kernel limit.

Startup installs and verifies the local IPFW transaction before any DNS or HTTPS worker starts. The ordered ACTIVE rule chain remains frozen after startup. In allow-internet-except only, a bounded priority worker may re-resolve curated exact CDN hostnames after activation and atomically add exact /32 or /128 entries to the existing DENY table. This is a monotonic restriction: it cannot add ALLOW state, alter defaults, replace rules, or remove existing denies. An independent custom-name worker may still persist next-start cache state without rebuilding the active rule chain. The pinned SDK path uses Sony resolver APIs and a bounded UDP fallback only for missing address-family evidence. A separate HTTPS worker can validate and atomically save a newer official database for the next start. Any source change makes the prepared ACTIVE identity stale; it is rebuilt on the next launch, never adopted live.

No IPC, shared socket, linked nanoDNS code or runtime nanoDNS dependency is introduced. Native IPFW support, hook coverage and actual packet effects remain subject to exact-firmware hardware qualification.


## Limitations
Shared CDN IPs may cause collateral denies or overbroad allows; IP filtering cannot distinguish hostnames sharing an address. Unknown wildcard names and unobserved addresses are not guaranteed covered. Weekly DNS observations can become stale; custom TTL cache is not a guarantee of exhaustive resolution. Return traffic, capacity, lifecycle and TLS negative tests require hardware qualification. No kernel patch or unqualified autoload.

### Routing-domain separation
Packet IPFW scope uses current-context PF_ROUTE and verified interface-address evidence. It does not assert a complete FIB inventory; the route-removal backend still requires a known single FIB. Unknown net.fibs does not by itself prevent IPFW scope preparation. Actual hook coverage and policy enforcement remain hardware qualification requirements.
