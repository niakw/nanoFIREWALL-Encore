# Security model

## Current firmware-13.60 evidence — 2026-12-01

The current manual resident run validates the native-selective `allow_internet_except` enforcement path on firmware 13.60: stale owned routes were recovered, both WAN defaults were absent, two IPv4 `/1` carriers were active, 5,478 more-specific loopback deny routes were installed and read back, and the selected IPv4 probe changed from send-success to `ENETUNREACH`. The process remained resident through repeated reconciliation. `no_internet` also has earlier user-observed blocking evidence.

This is scoped evidence, not a universal firewall certification. Global IPFW interception, `block_internet_except`, boot-time autoload, physical Wi-Fi/Ethernet switchover, independent external capture and other firmware versions remain outside the qualified scope. The status contract therefore distinguishes `NATIVE_SELECTIVE_V1` from `PACKET_FILTER_V1`.


nanoFirewall-Encore contains an offline-tested **rule-driven packet-firewall architecture** plus independent native route enforcement. On firmware 13.60, the current selective deny path uses IPFW as a staged/readback secondary layer while the validated enforcement authority is libSceNet route mutation with PF_ROUTE readback and packet-effect proof. This remains a scoped release qualification, **not** a global hardware-security certification.

## Historical manual console evidence and outstanding limits (2026-11-29)

The manually installed firmware-13.60 runtime candidate has demonstrated two narrow outcomes: `no_internet` prevented a PlayStation page from loading with default routes removed, and `allow_internet_except` prevented the page from loading while default routes remained. Counter snapshots from the latter have not yet attributed the effect to a particular native IPFW DENY rule. No independent external packet capture or continuous no-leak proof exists. `block_internet_except` has not been tested on console; it must not be marked qualified by analogy.

The shared `PF_ROUTE` + `getifaddrs` inventory covers visible IPv4/IPv6 interfaces, including inactive Ethernet/Wi-Fi devices. The native `no_internet` guard re-reads the **route owner** before every deletion and accepts newly active interfaces if the exact gateway and route owner agree; it is not hardcoded to `wlan0`. Specific gateway escapes, unknown interface ownership and multiple simultaneous defaults refuse enforcement. Connected and neighbor-cache routes are preserved; classifying those entries is not proof that no external traffic can use them. The IPFW backend still requires packet-effect and bypass qualification on the actual console.

**Recovery during a Wi-Fi/Ethernet switch is not yet hardware-qualified.** A gateway token is captured before a native delete, but an external DHCP/RA change may race the observation. IPv4 default restoration has no explicit interface argument through the native API currently used. Verification failure retains IPFW and requires explicit network recovery. No startup or lifecycle code may interpret a successful setter return code alone as restoration proof.

Global packet-filter qualification and autoload lifecycle remain unqualified. Source/CI testing exercises contract invariants and rejects known unsafe states; the current console run additionally proves the native-selective IPv4 packet-effect transition, but does not certify every kernel packet path or a leak-free route transition.

## Shutdown recovery guarantee boundary

The shutdown code distinguishes an **ordinary clean stop** from failed admission or ambiguous containment. A normal stop restores native default routes and verifies the gateway/interface *before* deactivating IPFW. If `removed4`, `removed6` or `compromised` is still set, the native backend explicitly refuses `sceNetTerm` and retains its in-memory restoration data until process exit. The payload reports `no_internet=NOT_ACTIVE` on unproven startup containment. When no native mutation was made, the old WAN route may remain available. On a compromised state, retaining IPFW is only a best effort and does **not** establish a surviving block after process death or OS restart.

The historical first beta was a **GitHub prerelease**. The current scoped firmware-13.60 **v0.1.1 release** preserves and strengthens this shutdown contract; global hardware-security attestation and autoload lifecycle qualification remain separate. Details: [network recovery audit](docs/NETWORK_INTERFACE_AND_ROUTE_RECOVERY_AUDIT_2026-11-29.md).

## Security property

For the currently validated firmware-13.60 selective path, the scoped property is:

> maintain a defaultless native routing baseline, preserve ordinary IPv4 WAN transit through owned split carriers, route selected deny prefixes to loopback, and require independent readback plus packet-effect transition before publishing `NATIVE_SELECTIVE_V1`.

A future globally qualified `PACKET_FILTER_V1` property is stronger and remains separate:

> enforce an ordered IPv4/IPv6 packet policy with explicit default ALLOW/DENY actions, CIDR, protocol, ports and interface constraints, while atomically staging/verifying rules before activation.

nanoDNS is a separate companion hostname-policy layer. nanoFirewall does not consume nanoDNS live observations and does not mutate hostname-derived policy after activation. Repository CI builds bounded official IP databases from DNS/ASN evidence; genuinely custom exact hostnames may be resolved once before activation through four bounded fallback resolvers and cached source-bound for that selected list. Wildcard strings are never resolved locally. Observed CDN addresses are never widened into ownership claims. The route backend remains a separate NO-INTERNET fallback and has a narrower security property.

Outside the explicitly qualified native-selective path, do not infer protection against arbitrary direct-IP traffic, encrypted DNS, cached addresses, firmware updates or privileged components that can rewrite networking.

The payload cannot enforce anything before the exploit is active, after an activation failure, or while it is not running. A router/external firewall remains the only independent pre-exploit boundary.

## Global production-security activation gates

**Packet-filter production activation** requires the exact 13.60 IPFW qualification profile: read-only sysctl/handler evidence, XGET/XADD/XDEL/SET_SWAP/SET_ENABLE control-plane effects, exact dump verification, and packet-effect evidence for IPv4/IPv6, protocol/ports, ordering and default policies.

**Route-fallback production activation** separately requires all of these to agree on the **actual running firmware**:

- exact firmware identity;
- complete hardware-qualified native ABI profile;
- measured raw success values for `sceNetInit`, `sceNetTerm` and all six IPv4/IPv6 default-route Get/Del/Set calls;
- complete route-snapshot evidence;
- one-to-one Sony-interfaceId/PF_ROUTE-index mapping;
- observed mutation + exact restoration behavior.

The global packet-filter qualification profile intentionally remains locked; the scoped native-selective release does not unlock it by analogy.

A **global production-security attestation** requires additional lifecycle and independent external-capture evidence. CI, SDK stubs, emulator behavior and documentation cannot set those facts.

## Fail-closed behavior

- Unknown/multiple FIBs fail closed.
- Incomplete IPv4/IPv6 inventory fails closed.
- Specific gateway routes fail the manual native default-route guard; untrusted connected routes fail the separate portable strict-plan verifier. The manual native guard preserves connected routes and does not certify full local-scope isolation.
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
