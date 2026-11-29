# nanoFirewall-Encore

Native PS5 network firewall research/runtime for exploited consoles, initially targeting firmware **13.60**. The policy engine is designed like a conventional firewall (ordered rules plus default policies); route isolation remains one enforcement backend/profile, not the whole product. Part of **nanoSuite-Encore**, alongside [nanoDNS-Encore](https://github.com/niakw/nanoDNS-Encore).

**Current status (2026-11-29): manual firmware-13.60 console tests confirmed that `no_internet` prevented a PlayStation web page from loading via default-route containment and that `allow_internet_except` also prevented that page from loading while keeping the default routes. This is observed behavior, not independent packet-capture proof of complete packet filtering: the sampled IPFW DENY counters were still zero. Production qualification remains locked. There is no hardware-qualified firewall release or autoload approval. `block_internet_except` remains untested on console.**

## User policy modes

The target product has three configurable production profiles:

1. **NO INTERNET** — default WAN deny while preserving explicitly trusted LAN.
2. **BLOCK INTERNET EXCEPT** — default WAN deny plus configurable `domain=` allowlist; a basic-web starter profile is included.
3. **ALLOW INTERNET EXCEPT** — default WAN allow plus configurable `domain=` denylist; a synchronized profile mirrors the current nanoDNS-Encore `nanodns4096.ini` inventory.

Both installed selective lists accept editable `domain=` and explicit `cidr=` entries; the default allowlist includes the four nanoDNS upstream IPs. Official hostname intelligence is resolved off-console and published as `allow-ip.db` / `deny-ip.db`. A genuinely custom exact hostname with no official base evidence is resolved once, with bounded DNS fallbacks, before IPFW activation and cached into the source-bound NFT1 snapshot; there is no per-packet DNS lookup or hostname-derived live mutation. Wildcards select concrete names discovered by the intelligence pipeline and are never queried as literal hostnames. The advanced `mode=rules` supports ordered IP/CIDR/protocol/port/interface rules with explicit `default_in` / `default_out`. Ordered packet rules are bounded to 4,096 entries. Database-backed generated destinations use a separate canonical IPFW table with an 8,192-entry software ceiling; this is not a qualified PS5 kernel capacity. INI/database files remain bounded to 256 KiB.

See [installation](docs/INSTALL.md), [architecture](docs/ARCHITECTURE.md) and [policy modes](docs/POLICY_MODES.md).

## Products

- **nanoFirewall-Encore** — independent resident firewall payload with pluggable enforcement backends.
- **nanoDNS-Encore** — independent DNS filtering payload, maintained in its own repository.
- **nanoSuite-Encore** — packaging product containing the exact independently qualified nanoFirewall + nanoDNS bytes. It is not a third daemon.

## Current manual network-safety architecture (2026-11-29)

Every mode performs a read-only startup census of **all currently visible interfaces**, assigned IPv4/IPv6 addresses and route types before native mutation. IPFW default and destination-table rules are interface-agnostic (no hardcoded `wlan0`). Five-second read-only topology polling reports changes; the active IPFW policy remains frozen until the next launch.

`no_internet` additionally verifies a single routing domain, captures the exact current default gateway and route interface, removes the IPv4/IPv6 defaults, then checks their absence. During residence it recaptures the newest default gateway on a newly active interface (e.g. Ethernet after Wi-Fi), rather than insisting on the interface active at launch. It **refuses** ambiguous multiple defaults, unknown interface identity and more-specific gateway routes. Recovery tokens are captured before mutation; clean shutdown verifies restoration while IPFW remains enabled. If recovery cannot be demonstrated, IPFW is retained and manual network reset/reboot may be necessary. No code can promise zero-packet-leak continuous confinement during a route recreation race.

These are manually tested or CI-tested properties only. No automatic `block_internet_except` console testing is required by the current user validation plan, and the production release gate is still open.

## What is implemented

The resident path is no longer just a policy model. The primary selective-enforcement design is a qualification-gated **IPFW packet-filter backend**; route isolation remains the independent NO-INTERNET fallback. Implemented pieces include:

- ordered first-match firewall rules with explicit default IN/OUT policies;
- IPv4/IPv6 CIDR, TCP/UDP/ICMP, ports and interface constraints;
- atomic IPFW staging/active-set transactions with binary dump verification;
- bounded domain selectors, editable CIDRs, bundled IP intelligence and persistent NFA1/NFT1 ACTIVE snapshots; startup-only DNS fill is limited to genuinely custom exact hostnames;
- weekly provenance-aware SIE ASN/CIDR intelligence plus an optional multi-resolver /32+/128 preseed profile;

- bounded IPv4/IPv6 `PF_ROUTE` snapshots with explicit FIB handling;
- interface/address discovery without logging IP/gateway bytes;
- explicit trusted-interface + route-prefix/address scope proof;
- fail-closed strict planner;
- persistent restoration tokens and route-recreation reconciliation;
- fresh-snapshot post-mutation verification;
- exact firmware detection from the running console;
- singleton lock and atomic boot-bound status publication;
- a Sony `libSceNet` Get/Del/Set adapter with exact raw-return normalization;
- a two-layer activation gate: complete firmware-13.60 native ABI evidence **and** broader route/lifecycle qualification;
- a resident runtime core with OBSERVE/APPLYING/VERIFYING/VERIFIED/DEGRADED/RESTORED states;
- deterministic standalone candidate packaging and byte-preserving nanoSuite assembly;
- host ASan/UBSan, GCC `-fanalyzer`, malformed-input/property/fault-injection tests, plus pinned PS5-SDK builds.

The production Sony mutation adapter and production IPFW qualification profiles **remain locked**: the checked-in 13.60 evidence IDs/capabilities are not promoted to release-qualified status. A separately gated **manual resident candidate** can now use native IPFW and the dynamically resolved Sony default-route functions in `no_internet` after strict runtime preflight. The manual selective modes use IPFW; they must not claim complete packet or protocol coverage from a successful rule readback or a single page-blocking observation. `block_internet_except` has no console qualification evidence.

## Built artifacts

Running `make` with the pinned PS5 payload SDK builds six deliberately distinct artifacts:

| Artifact | Purpose | Mutates routes? | Autoload now? |
|---|---|---:|---:|
| `nanofirewall-diagnostic.elf` | Aggregate symbols/interfaces/FIB/route diagnostic | No | **No** |
| `nanofirewall-calibration.elf` | Manual read-only native lifecycle/getter calibration | No | **No** |
| `nanofirewall-runtime-candidate.elf` | Manual resident candidate; production qualification remains locked | Manual IPFW + no_internet native route confinement can mutate after preflight | **No** |
| `nanofirewall-mutation-probe-locked.elf` | One-shot Sony default-route qualification bridge | Only after reviewed read-only evidence + one-shot arm file | **Never autoload** |
| `nanofirewall-ipfw-probe.elf` | Read-only IPFW/sysctl/handler capability inventory | No | **No** |
| `nanofirewall-ipfw-control-probe-locked.elf` | One-shot IPFW XADD/XDEL/SET_SWAP/SET_ENABLE control-plane qualification on reserved disabled sets | Only after reviewed read-only IPFW evidence + one-shot arm file | **Never autoload** |

Both mutation/control probes are built only to keep their code compile-checked. They are **not uploaded as installation artifacts** and are excluded from standalone/nanoSuite packaging.

## Safety boundary

Installed manual candidates can select `mode=allow_internet_except`, `no_internet` or `block_internet_except` with explicit configuration. `qualification_observe=1` is legacy metadata and does **not** make an active mode read-only. Production/release qualification remains separately locked. The production Sony route-fallback path requires:

1. the actual running firmware decodes exactly to the qualified firmware;
2. the complete native ABI profile is hardware-qualified;
3. raw success values are known for `sceNetInit`, `sceNetTerm` and all six IPv4/IPv6 default-route Get/Del/Set operations;
4. route snapshot, interface mapping, mutation and restoration capability evidence is present.

A later production **release** additionally requires lifecycle evidence and independent external packet capture.

This prevents SDK stubs, emulator behavior, guessed `0 == success`, another firmware, or a green CI run from enabling the live Sony backend.

## Hardware boundary still open

The remaining work cannot honestly be proven without the user's firmware-13.60 console:

1. run the aggregate/native calibration and read-only IPFW probes while externally isolated;
2. review sanitized evidence and unlock only the matching one-shot qualification profiles;
3. run the Sony route mutation probe for the NO-INTERNET fallback and the IPFW control probe for XADD/XDEL/SET_SWAP/SET_ENABLE semantics;
4. populate exact 13.60 production qualification profiles from observed effects only;
5. validate resident IPFW packet policies: default ALLOW/DENY, rule order, IPv4/IPv6, TCP/UDP, ports, CIDRs, dynamic DNS sets and transaction rollback;
6. validate the route-isolation fallback, lifecycle, duplicate launch, rest/resume and clean stop;
7. capture traffic externally for direct-IP, DNS-bypass, cached-address and selective-policy cases;
8. only then create a hardware-qualified standalone release/attestation and allow nanoSuite assembly.

See [hardware final gate](docs/HARDWARE_FINAL_GATE.md), [test plan](docs/TEST_PLAN.md) and [security model](SECURITY.md).

## Build

Use `ps5-payload-dev/sdk` at the revision pinned in [NATIVE_API_AUDIT.md](docs/NATIVE_API_AUDIT.md):

```sh
export PS5_PAYLOAD_SDK=/path/to/installed/sdk
make clean all
```

The diagnostic/calibration ELFs have CI checks that reject linked route mutators. The runtime candidate intentionally contains dynamically resolved Sony mutator names. Its manual `no_internet` path can call them after the bounded FIB/interface/gateway preflight; the production qualification gate remains locked. Never infer a release qualification from a green build.

## Scope

After-exploit autoload is the intended production installation path **after hardware qualification**. nanoFirewall cannot protect the console before the exploit/payload is active or when activation fails.

The intended production property is a **rule-driven packet firewall** when the IPFW backend is hardware-qualified: ordered ALLOW/DENY rules, explicit defaults, IPv4/IPv6, CIDR, protocol and ports, with independent domain-to-IP materialization and local TTL learning. The older route-isolation path remains a narrower NO-INTERNET fallback. Neither backend may claim protection before exploit/autoload or before independent hardware capture proves its real effects.

See [architecture](docs/ARCHITECTURE.md), [strict enforcement strategy](docs/STRICT_ENFORCEMENT_STRATEGY.md), [offline qualification matrix](docs/OFFLINE_TEST_MATRIX.md), [native API audit](docs/NATIVE_API_AUDIT.md), [autoload contract](docs/AUTOLOAD.md), [status contract](docs/STATUS_CONTRACT.md) and [packaging contract](docs/PACKAGING.md).
