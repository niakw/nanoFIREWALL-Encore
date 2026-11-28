# nanoFirewall-Encore

Native PS5 network firewall research/runtime for exploited consoles, initially targeting firmware **13.60**. The policy engine is designed like a conventional firewall (ordered rules plus default policies); route isolation remains one enforcement backend/profile, not the whole product. Part of **nanoSuite-Encore**, alongside [nanoDNS-Encore](https://github.com/niakw/nanoDNS-Encore).

**Current status (2026-11-27): the software/offline implementation is complete enough for hardware qualification, but the checked-in firmware profile is deliberately mutation-locked. There is no hardware-qualified firewall release yet. Do not autoload any artifact from current `main`.**

## User policy modes

The target product has three configurable production profiles:

1. **NO INTERNET** — default WAN deny while preserving explicitly trusted LAN.
2. **BLOCK INTERNET EXCEPT** — default WAN deny plus configurable `domain=` allowlist; a basic-web starter profile is included.
3. **ALLOW INTERNET EXCEPT** — default WAN allow plus configurable `domain=` denylist; a synchronized profile mirrors the current nanoDNS-Encore `nanodns4096.ini` inventory.

The installed denylist contains domains only; the allowlist accepts domains and explicit CIDRs, including the four default nanoDNS upstream IPs. Local official databases provide IP seeds; unknown exact names use the console's configured system resolver and a short revalidation cache (60 seconds; DNS TTL is unavailable through the pinned SDK). One unfiltered fallback (Control D 76.76.2.0) is queried only for a missing A or AAAA family; no console DNS configuration changes. The pinned PS5 SDK returns one IPv4 address per lookup; the fallback supplies missing families subject to availability and answer TTL. Concrete PlayStation web endpoints are prioritized independently of the weekly base. Wildcards match known names, not arbitrary undiscovered hosts. The advanced `mode=rules` supports ordered IP/CIDR/protocol/port/interface rules with explicit `default_in` / `default_out`. Ordered packet rules are bounded to 4,096 entries. Database-backed generated destinations use a separate canonical IPFW table with an 8,192-entry software ceiling; this is not a qualified PS5 kernel capacity. INI/database files remain bounded to 256 KiB. Official NFA1 and final NFT1 ACTIVE snapshots avoid unchanged-launch selector matching, merge and sorting.

See [installation](docs/INSTALL.md), [architecture](docs/ARCHITECTURE.md) and [policy modes](docs/POLICY_MODES.md).

## Products

- **nanoFirewall-Encore** — independent resident firewall payload with pluggable enforcement backends.
- **nanoDNS-Encore** — independent DNS filtering payload, maintained in its own repository.
- **nanoSuite-Encore** — packaging product containing the exact independently qualified nanoFirewall + nanoDNS bytes. It is not a third daemon.

## What is implemented

The resident path is no longer just a policy model. The primary selective-enforcement design is a qualification-gated **IPFW packet-filter backend**; route isolation remains the independent NO-INTERNET fallback. Implemented pieces include:

- ordered first-match firewall rules with explicit default IN/OUT policies;
- IPv4/IPv6 CIDR, TCP/UDP/ICMP, ports and interface constraints;
- atomic IPFW staging/active-set transactions with binary dump verification;
- bounded domain policy, bundled per-domain IP databases, persistent NFA1/NFT1 prepared ACTIVE snapshots, system-resolver client and bounded personalized caches;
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

The Sony mutation adapter exists, but **cannot bind on current `main`**: the checked-in 13.60 qualification carries no hardware evidence and no enabled capabilities. Selective modes are also activation-locked until their packet-filter/DNS-observation backend is hardware-qualified; the resident refuses them rather than misapplying `NO_INTERNET`.

## Built artifacts

Running `make` with the pinned PS5 payload SDK builds six deliberately distinct artifacts:

| Artifact | Purpose | Mutates routes? | Autoload now? |
|---|---|---:|---:|
| `nanofirewall-diagnostic.elf` | Aggregate symbols/interfaces/FIB/route diagnostic | No | **No** |
| `nanofirewall-calibration.elf` | Manual read-only native lifecycle/getter calibration | No | **No** |
| `nanofirewall-runtime-candidate.elf` | Final resident architecture; current profile is mutation-locked | Gate prevents it | **No** |
| `nanofirewall-mutation-probe-locked.elf` | One-shot Sony default-route qualification bridge | Only after reviewed read-only evidence + one-shot arm file | **Never autoload** |
| `nanofirewall-ipfw-probe.elf` | Read-only IPFW/sysctl/handler capability inventory | No | **No** |
| `nanofirewall-ipfw-control-probe-locked.elf` | One-shot IPFW XADD/XDEL/SET_SWAP/SET_ENABLE control-plane qualification on reserved disabled sets | Only after reviewed read-only IPFW evidence + one-shot arm file | **Never autoload** |

Both mutation/control probes are built only to keep their code compile-checked. They are **not uploaded as installation artifacts** and are excluded from standalone/nanoSuite packaging.

## Safety boundary

Current configuration selects `mode=allow_internet_except` with `qualification_observe=1` (read-only). In strict mode, the resident runtime refuses mutation unless:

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

The diagnostic/calibration ELFs have CI checks that reject linked route mutators. The runtime candidate intentionally contains the dynamically resolved Sony mutator names, but the checked-in qualification gate prevents them from being opened or called.

## Scope

After-exploit autoload is the intended production installation path **after hardware qualification**. nanoFirewall cannot protect the console before the exploit/payload is active or when activation fails.

The intended production property is a **rule-driven packet firewall** when the IPFW backend is hardware-qualified: ordered ALLOW/DENY rules, explicit defaults, IPv4/IPv6, CIDR, protocol and ports, with independent domain-to-IP materialization and local TTL learning. The older route-isolation path remains a narrower NO-INTERNET fallback. Neither backend may claim protection before exploit/autoload or before independent hardware capture proves its real effects.

See [architecture](docs/ARCHITECTURE.md), [strict enforcement strategy](docs/STRICT_ENFORCEMENT_STRATEGY.md), [offline qualification matrix](docs/OFFLINE_TEST_MATRIX.md), [native API audit](docs/NATIVE_API_AUDIT.md), [autoload contract](docs/AUTOLOAD.md), [status contract](docs/STATUS_CONTRACT.md) and [packaging contract](docs/PACKAGING.md).
