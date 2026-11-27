# Qualification plan

Current stage: **software/offline implementation complete enough for firmware-13.60 hardware qualification**. The resident runtime, snapshot source, controller, exact-restoration backend, qualification-gated Sony adapter and packaging gates are implemented. Hardware evidence is still absent, so the checked-in production qualification remains locked.

## Offline gate — required on the exact HEAD

1. Build all four PS5 targets with the pinned SDK and warnings as errors:
   - read-only diagnostic;
   - read-only calibration;
   - mutation-locked resident candidate;
   - locked manual mutation probe.
2. Keep Python packaging/security contracts, GCC `-fanalyzer`, ASan/UBSan C tests and the pinned PS5 build green on the same commit.
3. Reject incomplete/inconsistent IPv4/IPv6 state, unknown/multiple routing domains, multiple defaults, specific gateway escapes, unsupported families, untrusted connected routes and connected routes without route-prefix/address proof.
4. Never infer LAN safety from RFC1918/ULA alone.
5. Keep diagnostic/calibration free of route-mutator imports/references.
6. Keep the checked-in production qualification and mutation-probe profile disabled.
7. Keep the mutation probe out of standalone/nanoSuite packages and installation artifacts.
8. Keep the bounded PF_ROUTE malformed corpus, policy property matrix, config fuzzing, restoration-token tests, fresh-snapshot verifier, raw-route integration and 1,000 route-recreation stress green.
9. Keep resident runtime fault injection green:
   - OBSERVE executes the real snapshot pipeline and never mutates;
   - unqualified strict mode never calls the backend;
   - transient observation loss can recover only from fresh complete evidence;
   - verification/enforcement failures cannot masquerade as observation recovery;
   - ambiguous mutation remains COMPROMISED;
   - status failure never creates a trustworthy external VERIFIED assertion;
   - explicit restoration preserves/retries tokens correctly.
10. Keep firmware decoding and exact native ABI return normalization tested; no generic `rc == 0` assumption.

See [OFFLINE_TEST_MATRIX.md](OFFLINE_TEST_MATRIX.md).

## Hardware gate — cannot be replaced by CI

Follow [HARDWARE_FINAL_GATE.md](HARDWARE_FINAL_GATE.md) in order.

### 1. Read-only diagnostic

On firmware 13.60 behind an independently enforced WAN deny:

- run `nanofirewall-diagnostic.elf` manually;
- require exact `net.fibs == 1`;
- require explicit-FIB IPv4/IPv6 route snapshots to parse;
- record only sanitized interface/aggregate output;
- verify no network mutation and no lifecycle regression.

### 2. Read-only calibration

Run `nanofirewall-calibration.elf` manually.

Measure sanitized raw behavior for `sceNetInit`, IPv4/IPv6 default-route getters and Sony interface-id mapping. A balanced `sceNetTerm` result may also be recorded when it is safe to interpret the Init result. Do not log gateway bytes.

Review this evidence before enabling the separate mutation-probe profile. That profile deliberately does **not** require Term to be known; the one-shot probe can measure Term after a recognized successful Init, avoiding a qualification loop.

### 3. One-shot mutation qualification

Still under independent WAN deny, run the separately armed manual mutation probe.

It must prove, in sequence:

- exactly one default route exists for the family;
- deletion removes that default;
- exact getter state is retained privately;
- restoration recreates the default and returns the same gateway;
- IPv4 is fully restored before IPv6 starts;
- IPv6 PF_ROUTE index maps uniquely to a Sony interfaceId;
- the one-shot arm file was consumed before mutation;
- raw Del/Set return codes are captured only after their effect is independently observed.

If restoration is not proven, abort immediately and recover externally/reboot.

### 4. Production native profile

Only reviewed hardware evidence may fill the production profile. The v1 ABI gate requires **eight measured operations**:

- `sceNetInit`;
- `sceNetTerm`;
- IPv4 Get/Del/Set default route;
- IPv6 Get/Del/Set default route.

The broader mutation gate also requires exact firmware identity, route-snapshot evidence, interface mapping, mutation and exact-restoration evidence.

### 5. Resident strict mode

With independent containment still active:

- start the resident manually in strict mode;
- require VERIFIED from a fresh post-apply snapshot;
- prove trusted LAN remains reachable;
- test DHCP/RA recreation;
- duplicate launch;
- transient snapshot loss;
- deliberately rejected unsafe route shapes;
- clean explicit stop/restoration;
- crash behavior;
- rest/resume;
- shutdown/power-on.

### 6. Independent traffic capture

Only after the above succeeds, test controlled routed-WAN traffic without the external deny and capture externally:

- IPv4/IPv6 direct-IP TCP/UDP;
- DNS UDP and TCP;
- alternate DNS;
- cached/unknown-host destinations;
- already-open sockets;
- nanoDNS alone, nanoFirewall alone and combined ordering.

The release property is **route-level WAN isolation**, not a universal packet-filter guarantee.

### 7. Release

A production release additionally requires:

- lifecycle evidence → `NF_QUAL_LIFECYCLE`;
- external capture evidence → `NF_QUAL_EXTERNAL_CAPTURE`;
- `nf_qualification_allows_release() == 1`;
- exact standalone ZIP SHA-256;
- hardware qualification attestation for that exact package;
- successful standalone release before nanoSuite assembly.

A green build alone never establishes hardware qualification or pre-exploit protection.
