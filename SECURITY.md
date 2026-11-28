# Security model

nanoFirewall-Encore contains an offline-tested **rule-driven packet-firewall architecture** plus a narrower independent route-isolation fallback. The primary selective backend targets the PS5's FreeBSD-derived IPFW control plane through bounded, qualification-gated requests; the route backend uses Sony default-route APIs for the NO-INTERNET fallback. It is **not yet a hardware-qualified firewall release**. Both checked-in firmware-13.60 production profiles are deliberately locked.

## Security property

After hardware qualification, the primary intended property is:

> enforce an ordered IPv4/IPv6 packet policy with explicit default ALLOW/DENY actions, CIDR, protocol, ports and interface constraints, while atomically staging/verifying rules before activation.

nanoDNS is a separate companion hostname-policy layer. nanoFirewall does not consume nanoDNS live observations and does not mutate hostname-derived policy after activation. Repository CI builds bounded official IP databases from DNS/ASN evidence; genuinely custom exact hostnames may be resolved once before activation through four bounded fallback resolvers and cached source-bound for that selected list. Wildcard strings are never resolved locally. Observed CDN addresses are never widened into ownership claims. The route backend remains a separate NO-INTERNET fallback and has a narrower security property.

Before hardware evidence, do not claim protection against direct IP traffic, encrypted DNS, cached addresses, firmware updates or privileged components that can rewrite networking.

The payload cannot enforce anything before the exploit is active, after an activation failure, or while it is not running. A router/external firewall remains the only independent pre-exploit boundary.

## Activation gates

**Packet-filter production activation** requires the exact 13.60 IPFW qualification profile: read-only sysctl/handler evidence, XGET/XADD/XDEL/SET_SWAP/SET_ENABLE control-plane effects, exact dump verification, and packet-effect evidence for IPv4/IPv6, protocol/ports, ordering and default policies.

**Route-fallback production activation** separately requires all of these to agree on the **actual running firmware**:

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

## Manual qualification probes

The Sony route mutation probe and IPFW control-plane probe are qualification tools, not installable products. Their checked-in profiles are disabled. Both require reviewed read-only evidence, exact firmware 13.60, independent external WAN denial and a one-shot arm file consumed before mutation.

The IPFW control probe additionally acquires the resident singleton lock, requires dedicated sets 29/30 to be empty, disables those sets before installing two synthetic non-matching rules, verifies XADD/XDEL and SET_SWAP through fresh binary dumps, exercises SET_ENABLE only while the sets are empty, then restores the exact original enabled-set mask. This proves control-plane semantics only; it does **not** prove packet filtering.

Both probes are excluded from nanoFirewall/nanoSuite packaging and are not uploaded as installation artifacts.

## Operational rules

- Keep local loader/FTP recovery available during qualification.
- Do not test against real Sony update/PSN endpoints; use controlled destinations.
- Do not log gateway or interface-address bytes.
- Do not enable automatic autoload before [HARDWARE_FINAL_GATE.md](docs/HARDWARE_FINAL_GATE.md) is complete.
- Never transplant a qualification profile across firmware versions.
