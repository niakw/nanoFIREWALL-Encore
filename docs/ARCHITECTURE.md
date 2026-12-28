# Architecture decision record — 2026-11-27

## Current scoped release — v0.1.1 — 2026-12-01

The current firmware-13.60 `allow_internet_except` design is **defaultless native selective routing**, not raw PF_ROUTE rule injection. IPFW is staged and read back first. nanoFirewall then recovers owned routes from a prior generation, captures/removes the WAN `/0`, installs two owned IPv4 `/1` carriers through the captured WAN gateway, installs more-specific deny CIDRs through loopback using libSceNet, and uses PF_ROUTE only as independent readback. A send-success → reject transition is mandatory before the path becomes active. If IPv6 selective deny qualification is unavailable, no IPv6 carrier is installed and IPv6 remains fail-closed without a `/0`.

The resident publishes `VERIFIED + NATIVE_SELECTIVE_V1` only while that validated path is active. Clean shutdown removes the owned `/1` carriers first, then the owned deny routes, restores the captured WAN default while IPFW is still active, verifies it, and restores IPFW last. The exact ordering is enforced by host contract tests.


## Historical manual candidate — 2026-11-29

The sections below retain historical 2026-11-27 design decisions. The *current implementation* now performs a read-only network inventory before all modes; native IPFW rules handle selective policies, and `no_internet` uses IPFW plus a Sony native default-route guard. The guard captures a fresh route owner and gateway after Wi-Fi/Ethernet changes, refuses specific gateway escapes/multiple defaults and verifies recovery before IPFW teardown. A residual or compromised route state refuses native termination. See [recovery audit](NETWORK_INTERFACE_AND_ROUTE_RECOVERY_AUDIT_2026-11-29.md).

Limited manual PS5 13.60 tests observed a PlayStation page failing to load in `no_internet` and `allow_internet_except`; attribution to a particular DENY rule, physical switchover restoration, external capture and production qualification are **not established**. The first user-requested distribution is a labeled **manual prerelease**, not a production release. nanoDNS-Encore remains separate and optional for DNS-level hostname filtering.

## Decision
Prioritize native Sony networking interfaces (libSceNet, libSceNetCtl), not kernel code patches. Start with read-only runtime capability detection. Do not guess function signatures, NIDs, firmware offsets, authorization requirements or semantics. Routing isolation is not equivalent to packet filtering. No runtime mutation until the ABI and restoration contract are evidenced on firmware 13.60.

## Independent components
nanoFirewall-Encore owns route/isolation policy, lifecycle, state, tests and standalone ELF. nanoDNS-Encore owns its current 124 mandatory patterns, resolver and standalone ELF; no duplicated source. nanoSuite-Encore is a packaging product: byte-identical independently released ELFs/INIs, version pair and SHA-256 manifest. No third process or shared writable configuration. Initially keep the suite packaging in this repository; separate distribution repository only if needed.

The database updater uses the system resolver unless explicitly configured to query nanoDNS on loopback. It reuses the DNS packet parser without calling the public fallback pool. The updater runs as one startup job with [bounded connection retries](STATUS_CONTRACT.md). Resolver selection does not affect policy materialization.

## Policy modes
- `observe`: development/qualification only; no mutations.
- `no_internet` (legacy alias `strict`): deny WAN by default while preserving explicitly trusted/proven LAN. Route-isolation may be used as a fallback backend for this one profile.
- `block_internet_except`: deny WAN by default; explicit IP/CIDR allowlist.
- `allow_internet_except`: allow WAN by default; explicit IP/CIDR denylist. Domain selectors only select rows from the prepared off-console IP database; nanoFirewall performs no runtime DNS resolution.
- `rules`: advanced ordered rules with explicit default policies, protocol, ports, CIDRs and optional interface selection.

The firewall policy model is backend-independent. A backend must advertise every required capability and a policy is rejected if any rule cannot be represented. nanoFirewall owns its domain selectors and IP materialization; nanoDNS owns only its separate DNS filtering policy.

Do not treat RFC1918 or ULA prefixes as automatically local: trust only identified directly connected networks and explicitly approved LAN paths. Consider alternative routes, on-link public addresses, multiple interfaces, VPNs, proxies and all routing domains. Default route deletion alone is insufficient.

## Coordination
Both binaries must run independently and neither may require the other to start. Once autoload is hardware-authorized, the recommended Payload Manager order is nanoFirewall first and nanoDNS second, so the packet/routing layer comes up before the DNS companion. This is a deployment preference, not a runtime dependency. Strict mode deliberately makes nanoDNS public upstreams unreachable; DNS must fail normally without crashing or reopening WAN. No automatic downgrade to DNS-only on firewall failure. The resident runtime publishes a local boot-bound status record with explicit controller state and assurance kind (`ROUTE_ISOLATION_V1`, `PACKET_FILTER_V1`, or `NATIVE_SELECTIVE_V1`); it never infers VERIFIED from a successful native API return alone. nanoDNS does not consume this status contract.

## Lifecycle

The resident runtime core, PS5 snapshot source, singleton lock, atomic boot-bound status writer and qualification-gated Sony adapter are implemented. The runtime continuously rebuilds route/interface/address evidence instead of trusting a stale startup snapshot. It retains opaque restoration tokens in-process, replaces stale tokens when DHCP/RA-style default routes are recreated, and performs a fresh snapshot verification after enforcement.

An observation gap can temporarily move a verified session to DEGRADED and may recover only after a fresh complete snapshot. An ambiguous mutation sets `recovery_compromised` and can never self-promote in the same session. Enforcement/verification failure does not automatically restore WAN. A clean explicit process termination attempts restoration from captured tokens; a crash cannot execute that fail-open path.

The checked-in runtime corresponds to the scoped firmware-13.60 v0.1.1 release for the manually validated paths. Automatic installation/autoload is still never performed by the package; autoload remains an explicit user-managed Payload Manager choice and its boot-time lifecycle is not part of the current console qualification.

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
Three user INIs: global, allowlist, denylist. Installed selective lists contain `domain=` selectors and may contain explicit `cidr=` policy. Repository intelligence produces `allow-ip.db` and `deny-ip.db` off-console. DNS observations used to build those databases are collection-time evidence only; nanoFirewall performs no per-packet hostname resolution. New exact selectors that are not shipped exact inventory entries and have no current base-IP evidence are eligible for bounded startup fill before the first policy swap and before global IPFW hook activation. They may sit under an official wildcard; wildcard patterns themselves are never synthesized into hostnames. Shipped exact names remain owned by weekly intelligence so the normal profile does not trigger a large boot-time DNS sweep. Explicitly attributed provider prefixes use provider selectors. Removing a selector removes its database contribution unless another active selector matches it.

Preparation is layered and portable. `allow-official-active.db` / `deny-official-active.db` (NFA1) contain the selected, deduplicated and CIDR-compacted official addresses plus selected exact-name metadata, bound by SHA-256 to the exact list and official database bytes. `allow-active.db` / `deny-active.db` (NFT1) contain the final canonical destination table. Mode-specific startup-fill cache files are source-bound into NFT1. Removing or commenting a selected exact name makes its cached rows ineligible on the next launch. Explicit user network additions use `cidr=` in either selective list.

On an unchanged launch, NFA1 is loaded without domain matching/compaction and NFT1 is loaded without official/custom merge or sorting. The runtime still derives trusted LAN exceptions and other small fixed rules from the current PS5 network state; these cannot be persisted safely. The prepared canonical CIDR array is transferred into the IPFW plan by ownership rather than rebuilt into one pseudo-rule per address. The static ordered-rule ceiling remains 4,096; the separate compact CIDR-table software ceiling is 8,192. Neither number is evidence of a PS5 kernel limit.

Active modes accept the native baseline first, construct the policy only in the disabled staging set, verify it, perform one atomic swap into the active set, and then enable the global IPFW hooks before any HTTPS update worker starts. After activation, ACTIVE rules and the IP table are frozen. Bounded exact-name startup fill completes before the swap; the resident loop performs no DNS lookup, hostname discovery or hostname-derived policy mutation. A separate HTTPS worker may validate and atomically save a newer prebuilt IP database for the next start. Any source change makes the prepared ACTIVE identity stale; it is rebuilt on the next launch, never adopted live.

No IPC, shared socket, linked nanoDNS code or runtime nanoDNS dependency is introduced. Native IPFW support, hook coverage and actual packet effects remain subject to exact-firmware hardware qualification.


## Limitations
Shared CDN IPs may cause collateral denies or overbroad allows; IP filtering cannot distinguish hostnames sharing an address. Unknown wildcard names and unobserved addresses are not guaranteed covered. Off-console DNS observations used to prepare IP intelligence can become stale; nanoFirewall does not attempt to repair that at runtime. Return traffic, capacity, lifecycle and TLS negative tests require hardware qualification. No kernel patch or unqualified autoload.

### Routing-domain separation
Packet IPFW scope uses current-context PF_ROUTE and verified interface-address evidence. It does not assert a complete FIB inventory; the route-removal backend still requires a known single FIB. Unknown net.fibs does not by itself prevent IPFW scope preparation. Actual hook coverage and policy enforcement remain hardware qualification requirements.

## IP intelligence observability

The weekly pipeline now emits `publisher-coverage.json` and `shared-ip-report.json`. Publisher coverage measures configured selectors, concrete domains with IP evidence, host CIDRs, provider CIDRs, discovery backlog coverage and verified authoritative ASNs. Shared-IP analysis identifies addresses reused by multiple known domains, addresses spanning multiple publisher groups, and overlap between allow and deny DNS observations. These reports are evidence and do not automatically widen an ASN or CDN range. Wildcard discovery now processes a larger bounded weekly DNS budget and more rotating certificate queries, while ECS collection samples additional geographic client subnets. Dedicated publisher ASNs are still admitted only through explicit holder validation; shared hosting ASNs are not promoted merely because they serve a matching hostname.

## Raw intelligence versus active-table capacity

The textual off-console domain/IP evidence database has a separate 1 MiB ceiling. User INIs, NFA1 and NFT1 snapshots remain capped at 256 KiB. The raw evidence size does not increase the packet table limit: after selector projection and CIDR compaction, at most 8,192 CIDRs may enter the active table. This separation lets discovery retain more hostname-to-IP evidence without widening the installed union or allowing oversized configuration files.

### ASN candidate discovery

The weekly pipeline samples a bounded set of DNS-observed addresses for publisher groups that still have no configured dedicated ASN. RIPEstat network-info and AS overview responses are written to `intel/generated/asn-candidates.json`. This report is evidence only: candidates are never promoted to enforcement automatically. A network enters `asn_prefix_sources` only after an explicit holder rule is configured and the normal RIPE holder plus announced-prefix validation succeeds. Shared cloud/CDN ASNs are therefore not widened merely because they host a matching hostname.

### Discovery capacity policy

Raw intelligence and enforcement capacity are intentionally separate. The weekly discovery budget is 768 concrete DNS candidates plus exact configured names; certificate-mask rotation covers 48 general masks and a separate publisher-priority tier per run. The raw evidence file may grow to 1 MiB, but the PS5 never installs that file directly as packet rules. Selector projection, deduplication and CIDR compaction must still fit the independent 8,192-entry active-table ceiling, and NFA1/NFT1 prepared snapshots keep their smaller bounded format. A refresh that exceeds the effective-table ceiling fails before publication.

### Single raw-database capacity contract

Packaging no longer carries a private copy of the raw IP database byte ceiling. The package builder imports the same `runtime_db_byte_ceiling()` value derived from `NF_DOMAIN_IP_DB_MAX_BYTES` that generation and resident validation use. Changing the bounded evidence capacity therefore cannot silently make CI-generated databases unpackageable while the runtime accepts them.

### Discovery scheduling tiers

The DNS-admission budget is not a single FIFO anymore. Each weekly run reserves bounded capacity for critical console-service masks, then publisher-group masks, then the general wildcard backlog. Unused capacity is redistributed, so the total budget is still fully usable. This prevents a large Sony/Nintendo certificate inventory or an alphabetical backlog from starving other configured publishers while preserving deterministic, bounded collection.

### Prepared-base capacity

NFA1 has an independent compile-time bound derived from the 8,192-CIDR table ceiling plus the 4,096 exact-name inventory and 253-byte domain bound. It is no longer constrained by the unrelated 256 KiB user-INI limit. Resident reads and atomic replacement use this NFA1-specific bound. NFT1 remains a compact CIDR-only artifact and keeps its smaller bound. Exact-name ownership metadata is therefore retained even as off-console intelligence grows.


### Shared-origin guard for ASN candidates

ASN candidate evidence is annotated with the number of publisher groups observed on each sampled IP. If the same IP appears under multiple publisher groups, the candidate is marked `shared-origin-review` and sorted behind non-shared evidence. This remains advisory only; no candidate alters the firewall until it is manually configured with holder validation and subsequently passes the existing RIPE announced-prefix checks.


### Raw DB staging memory

The C selector may temporarily hold more raw CIDR rows than survive canonical compaction. Its staging ceiling is therefore derived from the 1 MiB domain-IP database byte ceiling, not the 256 KiB user-configuration ceiling. The final installed table remains independently capped at 8,192 canonical CIDRs. This prevents a valid evidence database with many duplicate/covered rows from failing before compaction while preserving the native-table safety limit.


### NFA1-to-NFT1 source sizing

NFT1 hashes the complete NFA1 prepared source. Because NFA1 capacity is intentionally independent from the 256 KiB user-INI ceiling, NFT1 source validation accepts up to `NF_ACTIVE_BASE_MAX`. The encoded NFT1 itself remains bounded by `NF_ACTIVE_TABLE_MAX`, and the canonical destination count remains capped at 8,192 CIDRs. This removes an obsolete 256 KiB coupling without enlarging the installed packet table.

### Certificate-discovery backpressure

Certificate Transparency discovery is deliberately source-limited. crt.sh queries run with at most two workers and a bounded two-attempt retry with incremental backoff. The weekly mask schedule is 3 critical masks plus 12 rotating publisher masks and 9 rotating general masks, rather than issuing the entire publisher catalogue in one burst. The 768-name DNS admission budget remains independent and continues draining the persistent historical candidate inventory. Source errors are recorded per mask with attempt counts and never erase prior evidence.


### CT query pacing by publisher

Certificate-transparency discovery no longer tries to query dozens of wildcard selectors for the same public service in one burst. Each configured publisher contributes one active wildcard selector per weekly run, rotating deterministically across that publisher's selectors. A smaller general wildcard rotation runs beside the always-on critical masks. The DNS-validation budget remains 768 candidates, so previously discovered backlog continues to drain quickly, while CT query concurrency is reduced to avoid turning higher query volume into HTTP 429/timeouts. Failed CT queries remain evidence-only failures and never alter enforcement.


### CT hard deadline

crt.sh lookups use a configurable hard deadline (12 seconds in the shipped weekly profile). Retries and backoff remain bounded, and the worker count remains two. This constrains the worst-case external-discovery duration while preserving the 768-candidate DNS validation budget and all enforcement safety gates.


### Runtime deny projection and custom headroom

The off-console observation JSON remains the complete evidence store. The runtime deny database is a deterministic projection capped at 7,680 effective CIDRs, leaving 512 entries of the 8,192-entry software ceiling for locally resolved custom exact domains. Projection priority is: holder-verified provider/ASN prefixes, critical PlayStation/history/seed evidence, explicit exact selectors, configured publisher groups, then general wildcard backlog. Provider-derived effective networks are pinned and a refresh fails rather than dropping them. The weekly pipeline publishes `projection-report.json` with raw/projected counts, retained/dropped priority buckets and a sample of omitted DNS names. This is a runtime-capacity policy only; omitted rows remain in the full off-console evidence JSON and may be reconsidered by later refreshes.


### Startup critical CDN refresh

The off-console intelligence database remains the primary official source. In default-allow deny mode only, a generated bounded list of critical exact official hostnames is additionally resolved once before IPFW activation. Only public A/AAAA addresses are accepted, converted to exact /32 or /128 deny entries, checked against existing CIDR coverage, merged into the prepared table, sorted and deduplicated. This is a monotonic startup restriction: it cannot add ALLOW state, cannot broaden an address beyond the exact DNS answer, and never mutates the table after hooks are enabled. Failure retains the already-verified static deny table.
