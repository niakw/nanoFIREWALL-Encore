# Security model

nanoFirewall-Encore now contains a complete **offline-tested resident route-isolation architecture**, including a Sony default-route adapter. It is **not yet a hardware-qualified firewall release**. The checked-in firmware-13.60 qualification profile is deliberately locked, so current `main` cannot enable native route mutation.

## Security property

The intended v1 property after exploit/autoload is:

> remove and continuously reconcile all validated routed-WAN paths for IPv4/IPv6 while preserving only explicitly trusted, route-prefix/address-proven connected LAN paths and loopback.

This is deliberately narrower than a universal packet firewall. Directly connected/on-link destinations inside a preserved LAN prefix remain reachable by design. Before hardware evidence, do not claim protection against all direct IP traffic, encrypted DNS, cached addresses, firmware updates or privileged components that can rewrite networking.

The payload cannot enforce anything before the exploit is active, after an activation failure, or while it is not running. A router/external firewall remains the only independent pre-exploit boundary.

## Activation gates

Production route mutation requires all of these to agree on the **actual running firmware**:

- exact firmware identity;
- complete hardware-qualified native ABI profile;
- measured raw success values for `sceNetInit`, `sceNetTerm` and all six IPv4/IPv6 default-route Get/Del/Set calls;
- complete route-snapshot evidence;
- one-to-one Sony-interfaceId/PF_ROUTE-index mapping;
- observed mutation + exact restoration behavior.

The current profile intentionally contains no enabling evidence.

A release requires additional lifecycle and external-capture evidence. CI, SDK stubs, emulator behavior and documentation cannot set those facts.

## Fail-closed behavior

- Unknown/multiple FIBs fail closed.
- Incomplete IPv4/IPv6 inventory fails closed.
- Specific gateway routes and untrusted connected routes fail closed.
- Interface-name trust alone is insufficient; connected prefixes require local-scope proof.
- A route operation with an ambiguous side effect marks recovery compromised.
- Verification failure never automatically restores WAN.
- Observation loss may recover only after a fresh complete snapshot and only when no ambiguous mutation occurred.
- Clean explicit termination may restore captured defaults; a crash has no automatic fail-open restoration path.
- Status publication failure cannot create a VERIFIED claim for external consumers; stale/dead-writer status is rejected.

## Manual mutation probe

The mutation probe is a qualification tool, not an installable product. The checked-in probe profile is disabled. Once read-only evidence is reviewed, the probe additionally requires an exact one-shot arm file and independent external WAN denial. It consumes that arm file before mutation and restores IPv4 completely before attempting IPv6.

The probe is excluded from nanoFirewall/nanoSuite packaging and is not uploaded as an installation artifact.

## Operational rules

- Keep local loader/FTP recovery available during qualification.
- Do not test against real Sony update/PSN endpoints; use controlled destinations.
- Do not log gateway or interface-address bytes.
- Do not enable automatic autoload before [HARDWARE_FINAL_GATE.md](docs/HARDWARE_FINAL_GATE.md) is complete.
- Never transplant a qualification profile across firmware versions.
