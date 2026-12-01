# Offline qualification matrix

## 2026-12-01 release-preparation additions

The host suite now also locks the `NATIVE_SELECTIVE_V1` status-wire semantic, previous-generation stale-route ownership recovery, the enlarged bounded PF_ROUTE snapshot capacity required by thousands of owned routes, steady-state log throttling, and clean selective teardown ordering. These tests protect source behavior but do not replace the console evidence recorded in `HARDWARE_FINAL_GATE.md`.


Most correctness work can be performed without a PS5. The boundary is explicit: host/CI evidence can prove deterministic code and package properties, but it cannot prove Sony's runtime ABI, permissions or real packet isolation on firmware 13.60.

| Evidence | No console required | What it proves |
|---|---:|---|
| Pinned PS5 SDK build | Yes | Source compiles/links for the target toolchain |
| SDK export/stub audit | Yes | Candidate symbol exists in the SDK snapshot, not its callable ABI |
| Portable policy unit tests | Yes | Strict planner rejects incomplete/ambiguous route inventories |
| ASan/UBSan host execution | Yes | Tested portable paths have no detected sanitizer fault |
| Static diagnostic safety test | Yes | Read-only prototype has no direct route-mutator/network-send calls |
| Packaging tests + SHA-256 | Yes | nanoSuite can preserve exact approved component bytes |
| Bounded PF_ROUTE parser + 20,000-case malformed corpus | Yes | Truncated/unknown synthetic route data is rejected without sanitizer findings |
| Failure/state-machine injection | Yes | Partial application/verification failure enters DEGRADED without silently restoring WAN |
| Persistent restoration-token tests | Yes | Route restoration does not depend on stale snapshot indexes |
| 1,000 route-recreation stress | Yes | Recreated default routes replace stale restoration state without token accumulation |
| Normalized IPv4/IPv6 default-route backend fakes | Yes | Gateway bytes and Sony interface identity survive remove→explicit-restore round trips |
| Live getifaddrs address/prefix evidence | Yes | Address families and contiguous interface prefixes are collected privately; diagnostic emits counts only, no addresses |
| Exact route-prefix/interface-prefix scope matching | Yes | A trusted connected route is rejected when its prefix is broader/different from the actual interface prefix; matching address choice is deterministic |
| Interface name/Sony-id/PF_ROUTE-ifindex bijection tests | Yes | Namespace collisions and missing mappings fail closed |
| Firewall config parser + 20,000 malformed cases | Yes | Unknown/duplicate/embedded-NUL policy cannot silently change strict behavior |
| End-to-end strict pipeline | Yes | Config → identity → local scope/trust → policy → controller → backend reaches VERIFIED only on a complete safe model |
| Fresh-snapshot isolation verifier | Yes | A post-apply snapshot is accepted only with complete active-family inventories, no routed-WAN path, and fully proven local connected paths |
| Private scope-evidence builder | Yes | Connected-route prefix data is correlated with an address on the same trusted route interface without copying address bytes into policy/log structures |
| Raw-route → VERIFIED integration | Yes | Synthetic PF_ROUTE bytes pass through parser → trust → scope evidence → evidence-derived IPv4/IPv6 environment → policy → controller → fresh-snapshot verifier, including explicit restore |
| Environment derivation | Yes | Active IPv4/IPv6 state is derived only after complete route and interface-address snapshots; incomplete evidence or unknown routing-domain count fails closed |
| Boot-bound 64-byte status wire | Yes | Wrong boot, stale heartbeat, dead PID and corruption are rejected; VERIFIED requires an explicit assurance kind, including the native-selective kind |
| Native ABI activation gate | Yes | Partial, guessed or cross-firmware profiles cannot bind the Sony adapter; v1 requires measured sceNetInit/Term plus six default-route operations |
| Runtime firmware decoder | Yes | Packed PS5 version is decoded and exact firmware identity feeds the qualification gate |
| Resident runtime core | Yes | OBSERVE snapshot cycles, strict activation, reconciliation, status failure, observation-gap recovery, compromised-state lockout and explicit restoration are fault-injection tested |
| Qualification-gated Sony adapter | Yes | Dynamic mutator resolution is unreachable until exact firmware/native/broader evidence passes; raw returns are normalized only through the measured ABI profile |
| PS5 resident candidate build | Yes | The complete runtime path compiles/links with the pinned PS5 toolchain while the checked-in profile remains mutation-locked |
| Locked one-shot mutation probe build | Yes | The hardware bridge compiles but its checked-in profile is disabled, requires a consumed arm token and is excluded from install packaging |
| Standalone candidate packager | Yes | Exact ELF/INI bytes are placed at final paths with SHA-256 manifest and forced `hardware_qualified=false`; packaging cannot self-certify |
| Sony function signature/permission | **No** | Requires firmware 13.60 runtime evidence |
| Route mutation side effects | **No** | Requires hardware observation |
| DHCP/RA-style route recreation model | Yes | Controller reconciliation semantics are deterministic offline |
| Real DHCP/RA/resume behavior | **No** | Requires lifecycle tests on hardware |
| Existing socket behavior | **No** | Requires real networking |
| Zero WAN packets / packet-firewall guarantee | **No** | Route isolation alone cannot prove this; requires a stronger enforcement mechanism plus independent external capture |
| Clean shutdown ordering | Yes (code/host) + partial console lifecycle evidence | Contract tests lock carriers → deny routes → default-route restore → IPFW restore; actual forced-stop/power-loss behavior remains hardware-only |
| Autoload/rest/resume/forced-stop stability | **No** | Requires hardware |

The documentation never self-certifies the current HEAD as green. Qualification evidence is the CI run attached to the exact commit: Python contracts, GCC `-fanalyzer`, ASan/UBSan native tests and the pinned PS5 SDK build must all succeed together. The project must never turn an earlier green run into a claim about a later HEAD.

- Strict connected-route preservation now requires route-specific prefix/address correlation on the configured interface; interface name trust alone cannot produce `VERIFIED`.


## Offline completion rule

The software side is considered ready for hardware qualification only when the exact HEAD has one green workflow containing **both** host and PS5 jobs. Earlier green runs do not qualify later commits.

The hardware-only remainder is intentionally narrow: actual firmware ABI/permissions/effects, real lifecycle scheduling, and independent traffic capture. See [HARDWARE_FINAL_GATE.md](HARDWARE_FINAL_GATE.md).
