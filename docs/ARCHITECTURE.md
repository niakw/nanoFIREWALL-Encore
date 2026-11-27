# Architecture decision record — 2026-11-27

## Decision
Prioritize native Sony networking interfaces (libSceNet, libSceNetCtl), not kernel code patches. Start with read-only runtime capability detection. Do not guess function signatures, NIDs, firmware offsets, authorization requirements or semantics. Routing isolation is not equivalent to packet filtering. No runtime mutation until the ABI and restoration contract are evidenced on firmware 13.60.

## Independent components
nanoFirewall-Encore owns route/isolation policy, lifecycle, state, tests and standalone ELF. nanoDNS-Encore owns its current 124 mandatory patterns, resolver and standalone ELF; no duplicated source. nanoSuite-Encore is a packaging product: byte-identical independently released ELFs/INIs, version pair and SHA-256 manifest. No third process or shared writable configuration. Initially keep the suite packaging in this repository; separate distribution repository only if needed.

## Policy modes
- `observe`: development/qualification only; no mutations.
- `no_internet` (legacy alias `strict`): deny WAN by default while preserving explicitly trusted/proven LAN. Route-isolation may be used as a fallback backend for this one profile.
- `block_internet_except`: deny WAN by default; explicit IP/CIDR allowlist.
- `allow_internet_except`: allow WAN by default; explicit IP/CIDR denylist. In nanoSuite, `companion_dns_profile=nanodns4096` delegates the domain blocklist to nanoDNS-Encore.
- `rules`: advanced ordered rules with explicit default policies, protocol, ports, CIDRs and optional interface selection.

The firewall policy model is backend-independent. A backend must advertise every required capability and a policy is rejected if any rule cannot be represented. Domain names are not converted to permanent firewall IPs; nanoDNS owns name policy, nanoFirewall owns network-flow policy.

Do not treat RFC1918 or ULA prefixes as automatically local: trust only identified directly connected networks and explicitly approved LAN paths. Consider alternative routes, on-link public addresses, multiple interfaces, VPNs, proxies and all routing domains. Default route deletion alone is insufficient.

## Coordination
Both binaries must run independently. No launch order assumption for Payload Manager. Strict mode deliberately makes nanoDNS public upstreams unreachable; DNS must fail normally without crashing or reopening WAN. No automatic downgrade to DNS-only on firewall failure. The resident runtime publishes a local boot-bound status record with explicit controller state and route-isolation policy kind; it never infers VERIFIED from a successful native API return alone. nanoDNS remains independent and does not yet consume this optional status contract.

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

## IP intelligence and nanoDNS overlay

Selective firewall profiles combine two evidence paths rather than pretending DNS names have a permanent one-to-one IP mapping. A scheduled repository refresh maintains currently announced CIDRs for explicitly allowlisted Sony Interactive Entertainment ASNs and stores multi-resolver A/AAAA observations for exact nanoDNS names. ASN prefixes can be compiled into firewall CIDR rules; weekly DNS answers remain observation data only. Wildcards/CDNs continue to be learned at runtime through the TTL-bounded nanoDNS observation bridge. The updater rejects holder mismatches, non-global/non-canonical prefixes, excessive prefix counts and large week-over-week authoritative-prefix churn.
