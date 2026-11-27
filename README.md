# nanoFirewall-Encore

Native PS5 network firewall research/runtime for exploited consoles, initially targeting firmware **13.60**. The policy engine is designed like a conventional firewall (ordered rules plus default policies); route isolation remains one enforcement backend/profile, not the whole product. Part of **nanoSuite-Encore**, alongside [nanoDNS-Encore](https://github.com/niakw/nanoDNS-Encore).

**Current status (2026-11-27): the software/offline implementation is complete enough for hardware qualification, but the checked-in firmware profile is deliberately mutation-locked. There is no hardware-qualified firewall release yet. Do not autoload any artifact from current `main`.**

## User policy modes

The target product has three configurable production profiles:

1. **NO INTERNET** — default WAN deny while preserving explicitly trusted LAN.
2. **BLOCK INTERNET EXCEPT** — default WAN deny plus configurable `domain=` / `cidr=` allowlist; a basic-web starter profile is included.
3. **ALLOW INTERNET EXCEPT** — default WAN allow plus configurable `domain=` / `cidr=` denylist; a synchronized profile mirrors all 1,719 masks from nanoDNS-Encore `nanodns4096.ini`.

Domain rules are not frozen into static IPs: exact names use TTL-backed dynamic address sets and wildcard allow rules require DNS observation capability. The advanced `mode=rules` supports ordered IP/CIDR/protocol/port/interface rules with explicit `default_in` / `default_out`. Domain and packet-rule stores are bounded to 4,096 entries and the INI to 256 KiB.

See [policy modes](docs/POLICY_MODES.md).

## Products

- **nanoFirewall-Encore** — independent resident firewall payload with pluggable enforcement backends.
- **nanoDNS-Encore** — independent DNS filtering payload, maintained in its own repository.
- **nanoSuite-Encore** — packaging product containing the exact independently qualified nanoFirewall + nanoDNS bytes. It is not a third daemon.

## What is implemented

The resident path is no longer just a policy model:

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

Running `make` with the pinned PS5 payload SDK builds four deliberately distinct artifacts:

| Artifact | Purpose | Mutates routes? | Autoload now? |
|---|---|---:|---:|
| `nanofirewall-diagnostic.elf` | Aggregate symbols/interfaces/FIB/route diagnostic | No | **No** |
| `nanofirewall-calibration.elf` | Manual read-only native lifecycle/getter calibration | No | **No** |
| `nanofirewall-runtime-candidate.elf` | Final resident architecture; current profile is mutation-locked | Gate prevents it | **No** |
| `nanofirewall-mutation-probe-locked.elf` | One-shot hardware qualification bridge | Only after a separately reviewed read-only profile + explicit one-shot arm file | **Never autoload** |

The mutation probe is built to keep it compile-checked, but it is **not uploaded as an installation artifact** and is excluded from standalone/nanoSuite packaging.

## Safety boundary

Current `nanofirewall.ini` defaults to `mode=observe`. In strict mode, the resident runtime refuses mutation unless:

1. the actual running firmware decodes exactly to the qualified firmware;
2. the complete native ABI profile is hardware-qualified;
3. raw success values are known for `sceNetInit`, `sceNetTerm` and all six IPv4/IPv6 default-route Get/Del/Set operations;
4. route snapshot, interface mapping, mutation and restoration capability evidence is present.

A later production **release** additionally requires lifecycle evidence and independent external packet capture.

This prevents SDK stubs, emulator behavior, guessed `0 == success`, another firmware, or a green CI run from enabling the live Sony backend.

## Hardware boundary still open

The remaining work cannot honestly be proven without the user's firmware-13.60 console:

1. run the two read-only probes while externally isolated;
2. review their sanitized outputs and populate the read-only probe profile;
3. run the one-shot mutation probe under independent WAN deny to measure and restore IPv4 then IPv6;
4. encode the exact native ABI evidence into the production qualification profile;
5. validate resident strict mode, DHCP/RA recreation, duplicate launch, rest/resume and clean stop;
6. capture traffic externally to establish the real route-isolation/no-WAN result;
7. only then create a hardware-qualified standalone release/attestation and allow nanoSuite assembly.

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

Its v1 security property is **validated route-level WAN isolation while preserving explicitly proven connected LAN paths**. That is stronger than DNS blocking and covers direct-IP routed traffic, but it is not automatically equivalent to a universal packet firewall: reachable on-link destinations inside a preserved connected prefix remain reachable by design.

See [architecture](docs/ARCHITECTURE.md), [strict enforcement strategy](docs/STRICT_ENFORCEMENT_STRATEGY.md), [offline qualification matrix](docs/OFFLINE_TEST_MATRIX.md), [native API audit](docs/NATIVE_API_AUDIT.md), [autoload contract](docs/AUTOLOAD.md), [status contract](docs/STATUS_CONTRACT.md) and [packaging contract](docs/PACKAGING.md).
