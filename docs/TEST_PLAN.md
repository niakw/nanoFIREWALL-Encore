# Qualification plan

Current stage: static SDK symbol audit and read-only diagnostic. Hardware evidence: none.

1. Build with pinned SDK; CI checks host packaging tests and ELF build. Never autoload the diagnostic.
2. On a console isolated by an external firewall, launch manually and collect stdout. Confirm no network mutation, no outgoing traffic generated, clean exit and no shutdown regression. Compare independent route and interface snapshots.
3. Establish actual typed ABI, return values, authorization and state effects before implementing native route transactions. Test reversible changes on a controlled LAN, with independent external WAN denial.
4. Test both IPv4 and IPv6, direct addresses, TCP/UDP, alternate DNS, existing connections, specific routes, multiple interfaces, DHCP/RA reconfiguration, rest/resume, duplicate launch, crash and shutdown. External packet capture is mandatory; use controlled destinations, not Sony endpoints.
5. Test nanoDNS alone, firewall alone and both in either order. Strict mode must not forward to public upstreams, LAN access must remain intact, and neither daemon may kill the other.
6. Test invalid configuration, stale snapshots, partial application and restoration, explicit recovery, and package version/hash validation. A green build is not a release gate by itself. Do not claim pre-exploit protection.
