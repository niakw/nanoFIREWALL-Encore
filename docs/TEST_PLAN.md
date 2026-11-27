# Qualification plan

Current stage: static SDK symbol audit, read-only diagnostic and portable strict-policy core. Hardware evidence: none.

## Offline gate — required before any console mutation test

1. Build with the pinned PS5 SDK; the diagnostic and policy core must compile with warnings as errors.
2. Run Python contract/packaging tests and native policy tests under AddressSanitizer + UndefinedBehaviorSanitizer.
3. Reject an incomplete IPv4/IPv6 inventory, untrusted connected paths, multiple routing domains, non-default gateway escape routes and any route the backend cannot prove it owns.
4. Do not infer a trusted LAN from RFC1918/ULA address ranges. Local reachability is explicit configuration/evidence.
5. Static checks must keep the diagnostic free of direct route mutation and packet-send calls.
6. Package assembly must preserve exact independently approved bytes and hashes. A diagnostic build is never eligible for nanoSuite.
7. Add parser corpus/fuzzing and controller failure injection before enabling a native mutation backend.

See [offline qualification matrix](OFFLINE_TEST_MATRIX.md).

## Hardware gate — cannot be replaced by CI

1. On a console isolated by an external firewall, launch the diagnostic manually and collect sanitized stdout. Confirm no network mutation, no outgoing traffic generated, clean exit and no shutdown regression. Compare independent route/interface snapshots.
2. Establish actual typed ABI, return values, authorization and state effects on firmware 13.60 before implementing native route transactions.
3. Test reversible changes on a controlled LAN with independent external WAN denial.
4. Test IPv4 and IPv6, direct addresses, TCP/UDP, alternate DNS, existing connections, specific routes, multiple interfaces, DHCP/RA reconfiguration, rest/resume, duplicate launch, crash and shutdown. External packet capture is mandatory; use controlled destinations, not Sony endpoints.
5. Test nanoDNS alone, nanoFirewall alone and both in either order. Strict mode must not forward to public upstreams, LAN access must remain intact, and neither daemon may kill the other.
6. Test invalid configuration, stale snapshots, partial application/restoration and explicit recovery. A green build is not a release gate by itself and never establishes pre-exploit protection.
