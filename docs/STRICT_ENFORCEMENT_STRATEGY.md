# Strict enforcement strategy — decision record 2026-11-27

The goal is routed-WAN isolation while retaining explicitly trusted LAN paths after exploit/autoload. This document separates mechanisms that are attractive in theory from mechanisms safe enough to qualify.

## Candidate mechanisms

| Mechanism | Strength | Evidence / problem | Decision |
|---|---|---|---|
| Native `sceNetConfigGet/Del/SetDefaultRoute*` + complete route inventory + reconciliation | Removes ordinary IPv4/IPv6 WAN egress while preserving connected LAN | Typed public RE evidence exists; real FW 13.60 return semantics and permissions still need measurement | **Primary qualification path** |
| Raw `AF_ROUTE` writes with `RTF_REJECT/RTF_BLACKHOLE` | Could provide stronger kernel route semantics | PS5 exploit chains publicly exercise the AF_ROUTE/route_output surface, including 13.60-era code; hand-built route writes expand risk substantially | **Excluded from first implementation** |
| `sceNetEmulationSet*` | Could theoretically emulate total packet loss | Public reverse-engineering notes model EOPNOTSUPP / “not available on retail units”; not a PS5 measurement | **Do not rely on it** |
| `sceNetConfigRoutingStart/Stop` | Native routing service with rule structures | Argument layouts partly recovered, but rule flags/protocol meaning are unresolved and implementation evidence is insufficient | **Deferred** |
| Stop DHCP / IPv6 address-configuration daemons then delete defaults | Reduces route recreation | Can affect lease/address lifecycle and Stop semantics on current-generation firmware are not measured | **Deferred; never first mutation** |
| More-specific sink routes via normal AddRoute APIs | Could outrank a recreated default | Without reject/blackhole flags they may cause on-link ARP/ND, loops, or be hijacked by a LAN peer | **Rejected for strict mode** |
| Kernel/pfil patch | Potential packet-level enforcement | Higher lifecycle/firmware risk, contrary to native-API-first goal | **Out of scope for v1** |

## Primary v1 model

1. Build complete bounded IPv4 and IPv6 route inventories plus a complete interface-address inventory. Derive active families from those observations; never accept caller-supplied `IPv4 active` / `IPv6 active` as proof. The routing-domain count must also be known. The v1 model supports exactly one FIB; `net.fibs != 1` or an unreadable `net.fibs` is an immediate strict-mode rejection. Route dumps use the explicit 7-element FreeBSD 11.4 MIB including the FIB number.
2. Refuse enforcement if there are unsupported address families, route data contradicts the declared active-family state, unknown routes, untrusted connected paths, connected routes whose parsed prefix is not independently correlated with an address actually assigned to the same trusted route interface, multiple routing domains, multiple defaults per family, or any specific gateway escape. Interface name trust alone is insufficient. Private address bytes are used only to construct route-specific scope evidence and never enter the public policy/log representation.
3. Capture the exact default gateway restoration state before each deletion.
4. Delete the IPv4 and IPv6 default routes through validated native config calls.
5. Verify from a fresh independent route snapshot that no routed WAN path remains. The portable `nf_verify_route_isolated_snapshot()` contract now standardizes this check: `VERIFIED` requires complete active-family inventories, no default/specific/other WAN route, and only connected routes that passed both interface trust and route-specific local-scope evidence.
6. Remain resident and reconcile fresh snapshots. The controller passes the exact route object from each freshly validated snapshot into the backend (never a stale array index). A recreated default route replaces the stale restoration token and is removed again.
7. On ambiguity or failed verification, enter DEGRADED **without automatically restoring WAN**. Native removal results are normalized as success, proven-no-change failure, or ambiguous failure. An ambiguous mutation outcome marks recovery as compromised; the same session can never later claim `RESTORED` or self-promote back to `VERIFIED`. If the backend captured a valid gateway token before the ambiguous native call, that token is retained so explicit recovery can still attempt restoration, but the compromised state remains visible.
8. Restore only through an explicit stop/recovery path, using the latest captured gateway state.

The resident implementation now contains the snapshot preparation pipeline, persistent controller, exact restoration backend, fresh-snapshot verifier, firmware qualification gate and Sony adapter needed for steps 1–8. The checked-in Sony binding remains **activation-locked** pending firmware-13.60 hardware evidence; the missing work is qualification of the native effects/lifecycle, not another offline controller design.

## Important limitation: recreation race

Delete + reconcile is not yet a mathematical “zero packet can ever leave” guarantee. If DHCP/RA or another privileged service recreates a default route, traffic could theoretically use it before the resident monitor removes it. Offline tests can prove state-machine behavior, not the size or absence of this real scheduling window.

Therefore the project must use precise language:

- **route-isolation verified**: route inventory is complete and no external route is present at the verification instant;
- **continuous WAN-deny**: reserved for hardware evidence demonstrating the monitor/lifecycle behavior;
- **strict zero-leak isolation**: requires independent packet-capture evidence and is not claimed by current source.

A later native event source may reduce the reconciliation window, but no event API is accepted merely because its symbol exists. It needs the same firmware-specific qualification.

## Raw route socket safety boundary

Read-only `PF_ROUTE` snapshots through sysctl remain acceptable. The project must not open/write an `AF_ROUTE` socket in the diagnostic or first production backend. Public PS5 exploit code uses that route-output surface; nanoFirewall should not add custom route-message construction until there is a compelling, independently reviewed reason.

## Recovery principle

The firewall must never “repair itself” by silently restoring a WAN route after a strict-mode failure. Captured restoration state exists for explicit operator/lifecycle recovery, not automatic fail-open behavior.
