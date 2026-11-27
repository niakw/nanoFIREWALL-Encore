# Qualification plan

Current stage: pinned SDK/export audit, read-only bounded route diagnostic, portable strict-policy core, persistent fail-closed controller and normalized default-route backend model. Hardware evidence: none.

## Offline gate — required before any console mutation test

1. Build with the pinned PS5 SDK; the diagnostic and policy core must compile with warnings as errors.
2. Run Python contract/packaging tests and native policy tests under AddressSanitizer + UndefinedBehaviorSanitizer.
3. Reject an incomplete IPv4/IPv6 inventory, untrusted connected paths, connected paths lacking route-specific prefix/address correlation on the trusted interface, multiple routing domains, non-default gateway escape routes and any route the backend cannot prove it owns.
4. Do not infer a trusted LAN from RFC1918/ULA address ranges. Local reachability is explicit configuration/evidence.
5. Static checks must keep the diagnostic free of direct route mutation and packet-send calls.
6. Package assembly must preserve exact independently approved bytes and hashes. A diagnostic build is never eligible for nanoSuite.
7. Keep evidence-derived active-family/environment tests, the bounded PF_ROUTE parser, 20,000-case malformed corpus, exhaustive policy matrix, controller fault injection, exact restoration-token tests, fresh-snapshot isolation verifier, raw-route-to-VERIFIED integration and 1,000 route-recreation stress green before enabling a native mutation binding.
8. A strict enforcement failure must remain DEGRADED without automatic WAN restoration; restoration is an explicit lifecycle/operator action.

See [offline qualification matrix](OFFLINE_TEST_MATRIX.md).

## Hardware gate — cannot be replaced by CI

1. On a console isolated by an external firewall, launch the diagnostic manually and collect sanitized stdout. Require `net.fibs == 1` and successful explicit-FIB IPv4/IPv6 dumps before any later strict-mode mutation test. Then, separately and manually, run `nanofirewall-calibration.elf` to record only raw `sceNetInit`, `sceNetConfigGetDefaultRoute`, `sceNetConfigGetDefaultRoute6`, `sceNetGetNameToIndex(0..9)` and balanced `sceNetTerm` results; it logs no gateway bytes and resolves no mutators. Neither ELF is an autoload candidate. Confirm no network mutation, no outgoing traffic generated, clean exit and no shutdown regression. Compare independent route/interface snapshots.
2. Establish actual typed ABI, return values, authorization and state effects on firmware 13.60 before implementing native route transactions. Populate the mutation ABI profile only from that hardware record; the compiled gate requires exact measured success codes for all IPv4/IPv6 Get/Del/Set default-route operations and rejects partial or cross-firmware evidence.
3. Test reversible changes on a controlled LAN with independent external WAN denial. First prove the narrower property: removal and reconciliation of all routed-WAN paths while the explicitly trusted connected LAN remains usable. Do not label that result a packet firewall.
4. Test IPv4 and IPv6, direct addresses, TCP/UDP, alternate DNS, existing connections, specific routes, multiple interfaces, DHCP/RA reconfiguration, rest/resume, duplicate launch, crash and shutdown. External packet capture is mandatory; use controlled destinations, not Sony endpoints.
5. Test nanoDNS alone, nanoFirewall alone and both in either order. Strict mode must not forward to public upstreams, LAN access must remain intact, and neither daemon may kill the other.
6. Test invalid configuration, stale snapshots, partial application/restoration and explicit recovery. A green build is not a release gate by itself and never establishes pre-exploit protection.
