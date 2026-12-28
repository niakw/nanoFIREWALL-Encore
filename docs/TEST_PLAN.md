# Qualification plan

## Current gate status — 2026-12-01

The firmware-13.60 v0.1.1 release has passed the project gate for the native-selective `allow_internet_except` path: strict stale-route recovery, defaultless baseline, owned IPv4 split transport, 5,478 deny-route readback, send-success → reject packet-effect transition, and sustained resident reconciliation. Earlier console evidence covers `no_internet` blocking. Host/PS5 CI continues to gate every source change.

Still open and therefore **not** implied by the scoped release: `block_internet_except`, global IPFW packet interception, independent external capture/zero-leak claims, physical Wi-Fi/Ethernet switchover, forced process death/power-loss recovery, autoload boot lifecycle and non-13.60 firmware.


Current stage: **scoped firmware-13.60 v0.1.1 release complete**. The resident rule engine, IPFW planning/encoding/transaction backend, route-isolation fallback, native-selective IPv4 path, fail-closed IPv6 family handling, qualification probes and packaging gates are implemented. Console evidence validates the scoped `no_internet` and `allow_internet_except` paths, including the final v0.1.1 clean-start admission case. Independent external capture, global IPFW packet interception, Ethernet/Wi-Fi route-switch recovery, forced process-death/power-loss recovery and autoload lifecycle remain outside the release qualification. No `block_internet_except` console test is planned.

## Additional route-switch regression gate — 2026-11-29

- Compile and run `tests/test_route_preflight.c` under ASan/UBSan. Verify simulated default-owner changes between wlan0 (ifindex 3), wlan1 (ifindex 4), eth0 (ifindex 1) and an unrelated interface without a hardcoded Wi-Fi special case.
- Reject multiple simultaneous defaults, unknown route owner and any specific gateway escape.
- Check the native recovery token is refreshed only after the exact current gateway and interface-owner readback, before deleting the corresponding default. Revalidate route owner name and IPv6 Sony native ID before setting a default on clean shutdown.
- Require all normal host tests and the pinned PS5-SDK build to pass on the exact HEAD; no documentation-only green CI or old artifact can stand in for that.
- No new user console tests for block_internet_except. Hardware qualification for that mode remains unproven.

## Startup updater regression tests

Run `tools/build_bearssl.sh` with the pinned SDK. Its offline HTTPS tests cover response parsing, resolver isolation, delayed retries, cancellation, deadline expiry, blocked answers and a peer closing during TLS. Run the config and policy-file tests for missing, explicit, duplicate and invalid `update_dns` settings.

For a separate integration check, compare an up-to-date database with a stale copy against the published manifest. With a loopback test listener, drop the first query and check for a successful second attempt. Return `0.0.0.0` and check for local retention without a resolver switch. Distinguish host results from console qualification.

## Offline gate — required on the exact HEAD

1. Build all six PS5 targets with the pinned SDK and warnings as errors:
   - read-only diagnostic;
   - read-only calibration;
   - mutation-locked resident candidate;
   - locked Sony route mutation probe;
   - read-only IPFW capability probe;
   - locked IPFW control-plane probe.
2. Keep Python packaging/security contracts, GCC `-fanalyzer`, ASan/UBSan C tests and the pinned PS5 build green on the same commit.
3. Reject incomplete/inconsistent IPv4/IPv6 state, unknown/multiple routing domains, multiple defaults, specific gateway escapes, unsupported families, untrusted connected routes and connected routes without route-prefix/address proof.
4. Never infer LAN safety from RFC1918/ULA alone.
5. Keep diagnostic/calibration free of route-mutator imports/references.
6. Keep the checked-in route/IPFW production qualification and both one-shot probe profiles disabled.
7. Keep both mutation/control probes out of standalone/nanoSuite packages and installation artifacts.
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
11. Keep ordered packet-rule tests green for default IN/OUT actions, IPv4/IPv6 CIDR, protocol, ports, interfaces and first-match semantics.
12. Keep IPFW plan/encoder/request/dump/transaction tests green for XADD batch, XDEL range, SET_ENABLE, SET_SWAP, binary verification and failed-stage rollback.
13. Keep nanoDNS overlay tests green for exact/wildcard domains, replay-checked local feed, A/AAAA/CNAME parsing, TTL expiry, dynamic ALLOW in default-DENY mode and dynamic DENY in default-ALLOW mode.
14. Keep weekly IP-intelligence tests green: explicit SIE ASN holder provenance, canonical global prefixes, churn ceilings, multi-resolver observations and bounded optional /32+/128 preseed.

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

Run `nanofirewall-calibration.elf` and `nanofirewall-ipfw-probe.elf` manually.

Measure sanitized raw behavior for `sceNetInit`, IPv4/IPv6 default-route getters and Sony interface-id mapping. A balanced `sceNetTerm` result may also be recorded when it is safe to interpret the Init result. Do not log gateway bytes.

Review this evidence before enabling the separate mutation-probe profile. That profile deliberately does **not** require Term to be known; the one-shot probe can measure Term after a recognized successful Init, avoiding a qualification loop.

### 3. One-shot control qualification

Still under independent WAN deny, run the separately armed Sony route probe **and** the separately locked IPFW control probe.

The IPFW probe must use only empty reserved sets 29/30, disable them before installing synthetic rules, verify XADD/XDEL/SET_SWAP with fresh binary dumps, exercise SET_ENABLE only while the sets are empty, and restore the exact original enabled-set mask. It proves control-plane semantics only.

For the route probe:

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

### 4. Production route and IPFW profiles

Only reviewed hardware evidence may fill the production profile. The v1 ABI gate requires **eight measured operations**:

- `sceNetInit`;
- `sceNetTerm`;
- IPv4 Get/Del/Set default route;
- IPv6 Get/Del/Set default route.

The broader route gate also requires exact firmware identity, route-snapshot evidence, interface mapping, mutation and exact-restoration evidence.

The IPFW production profile separately requires observed XGET/XADD/XDEL/SET_ENABLE/SET_SWAP behavior plus exact dump verification. Packet-effect capability bits remain unset until external traffic tests prove them.

### 5. Resident packet policy and route fallback

With independent containment still active:

- test `no_internet`, `block_internet_except`, `allow_internet_except` and `rules`;
- prove default ALLOW/DENY, IPv4/IPv6, TCP/UDP, CIDR, port and ordered-rule effects through IPFW;
- prove persisted custom TTL address learning and static IP-intelligence coexistence;
- verify NFA1 source-hash rejection and NFT1 official/custom source-hash, corruption, clock-rollback and expiry rejection;
- verify an unchanged NFT1 launch adopts the canonical table without merge/sort or per-address rule reconstruction;
- test >4,096 compact CIDRs through portable plan/table/XLIST verification while keeping ordered rules capped at 4,096;
- separately start the resident route fallback in strict/no-internet mode;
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

The selective release property is an externally proven **packet-filter policy** for the capabilities actually qualified on 13.60. The route backend has a separate, narrower route-isolation claim.

### 7. Production-security qualification beyond the scoped 13.60 release

A future **production-security attestation** (stronger than the scoped firmware-13.60 project release) additionally requires:

- lifecycle evidence → `NF_QUAL_LIFECYCLE`;
- external capture evidence → `NF_QUAL_EXTERNAL_CAPTURE`;
- `nf_qualification_allows_release() == 1`;
- exact standalone ZIP SHA-256;
- hardware qualification attestation for that exact package;
- successful standalone release before nanoSuite assembly.

A green build alone never establishes hardware qualification or pre-exploit protection.
