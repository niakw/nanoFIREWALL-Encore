# Offline qualification matrix

Most correctness work can be performed without a PS5. The boundary is explicit: host/CI evidence can prove deterministic code and package properties, but it cannot prove Sony's runtime ABI, permissions or real packet isolation on firmware 13.60.

| Evidence | No console required | What it proves |
|---|---:|---|
| Pinned PS5 SDK build | Yes | Source compiles/links for the target toolchain |
| SDK export/stub audit | Yes | Candidate symbol exists in the SDK snapshot, not its callable ABI |
| Portable policy unit tests | Yes | Strict planner rejects incomplete/ambiguous route inventories |
| ASan/UBSan host execution | Yes | Tested portable paths have no detected sanitizer fault |
| Static diagnostic safety test | Yes | Read-only prototype has no direct route-mutator/network-send calls |
| Packaging tests + SHA-256 | Yes | nanoSuite can preserve exact approved component bytes |
| Parser corpus/fuzzing (next) | Yes | Malformed/synthetic route data is handled deterministically |
| Failure/state-machine injection (next) | Yes | Controller logic does not report VERIFIED after partial application |
| Sony function signature/permission | **No** | Requires firmware 13.60 runtime evidence |
| Route mutation side effects | **No** | Requires hardware observation |
| DHCP/RA/resume route recreation | **No** | Requires lifecycle tests |
| Existing socket behavior | **No** | Requires real networking |
| Zero WAN packets | **No** | Requires independent external packet capture |
| Shutdown/rest/autoload stability | **No** | Requires hardware |

The project must never turn a green offline matrix into a claim of WAN isolation. A console test should be the final hardware qualification stage, not the place where basic policy bugs are discovered.
