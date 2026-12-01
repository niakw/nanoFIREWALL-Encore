# Strict enforcement strategy — decision record 2026-11-27

## Superseding selective implementation — 2026-12-01

The current firmware-13.60 `allow_internet_except` path no longer writes deny routes through a raw PF_ROUTE socket and no longer depends on `RTF_REJECT`. The active mutator is libSceNet (`sceNetConfigAddRoute` / `DelRoute` and default-route controls); PF_ROUTE is **readback-only**. The validated IPv4 deny shape is an exact/masked route owned by `lo0` with loopback gateway plus `RTF_GATEWAY|RTF_STATIC`. Ordinary IPv4 Internet reachability is preserved by two owned `/1` carriers through the captured WAN gateway after `/0` removal. More-specific deny routes beat those carriers. The path is admitted only after a live send succeeds before installation and is rejected with a network-unreachable errno afterward.

Unqualified IPv6 selective deny receives no carrier and no default, so it remains fail-closed. Clean shutdown reverses the live setup safely by removing **carriers first, then deny routes**, restoring the original default route(s), and restoring IPFW last. Prior-generation owned native routes are recovered by strict ownership signature before a new session starts.


The goal is routed-WAN isolation while retaining explicitly trusted LAN paths after exploit/autoload. This document separates mechanisms that are attractive in theory from mechanisms safe enough to qualify.

## Historical selective-filter regression observation — 2026-11-29

The console could access a PlayStation legal page with both `1fa3b20d` and the
original `5f7231b3` runtime, despite verified IPFW deny-table installation.
No DENY rule counters were observed; the page's actual remote IP was not
captured. The earlier user-observed page failure is not stable qualification.
Default WAN routes intentionally remain present in `allow_internet_except`;
the current logs do **not** exercise `no_internet`.

Bounded additional official-domain DNS resolution at startup and a
non-fatal diagnostic shadow-cap guard improve coverage without touching IPFW
routing or shutdown. They do **not** prove PS5 Web traffic traverses IPFW.

## Implementation update — 2026-11-29 (manual firmware 13.60)

This decision record predates the **manual dual-containment runtime**. The source now has a separate, bounded native default-route guard in `src/route_containment_ps5.c`, in addition to the original portable strict-plan verifier. Do not treat their assurance levels as identical.

1. On the observed firmware `net.fibs` returns `ENOENT`. The native guard does **not** guess the count: it accepts a missing name only if explicit seven-component `PF_ROUTE` queries prove FIB 0 is readable and both FIB 1 and FIB 32767 fail with `EINVAL`, independently for IPv4 and IPv6. Any ambiguity refuses route mutation.
2. It inventories current route kinds. A default route is admitted only when its *current* interface index is known and unique. On each reconciliation tick a recreated default can belong to `wlan0`, `wlan1`, `eth0`, or another interface: the native gateway getter plus a fresh route-index readback must agree before deleting. The newest recovery token replaces the old one before an effectful delete. Route identity is never inferred from an interface name.
3. A route with `RTF_GATEWAY` more specific than a default is a possible bypass. Manual native confinement now **rejects** snapshots with `GATEWAY_SPECIFIC` entries, rather than logging a warning and claiming isolation. Neighbor-cache `RTF_LLDATA` entries are classified as `OTHER`, not automatically trusted `CONNECTED` routes.
4. Zero or one default per family can be safely considered. Multiple simultaneous defaults remain unsupported by the native API available to this runtime and are rejected, not deleted arbitrarily.
5. The manual route guard preserves connected and `OTHER` routes. Consequently it does **not** claim the full route-scope guarantee of the stricter portable planner or protection against arbitrary on-link/local forwarding. It verifies default removal, absence of known specific gateway escapes and route identity, **not** every possible non-IP or privileged egress path.
6. IPv6 restoration has a native interface-ID argument. IPv4 restoration receives a gateway only, so its interface assignment must be independently verified *after* the call. A failed restoration retains IPFW and indicates explicit network recovery/reboot; a future interface-switch console test is needed to qualify this lifecycle. Do not label the route switch hardware-validated merely because it compiles.
7. Manual console observations remain mixed: `no_internet` prevented a PlayStation page from loading, while later `allow_internet_except` runs showed the page still reachable despite successful IPFW control/readback. Bounded self-probes then showed the outbound traffic bypassing the owned IPFW chain. The manual-unqualified selective path therefore uses PF_ROUTE reject routes as the required enforcement authority while IPFW remains a secondary layer/diagnostic. All firmware production qualification bits remain locked, and `block_internet_except` has not been tested on console.

**Historical clauses below describe the originally proposed strict controller**, not an assertion that every condition is implemented by the manual native guard. No release, autoload or global leak-free claim follows from this addendum.

### Native backend shutdown correction — 2026-11-29

A compromised manual route guard now refuses explicit `sceNetTerm` and context zeroing while its native route recovery obligations remain. Clean shutdown continues to restore and independently verify default routes **before** disabling managed IPFW. Failed startup admission logs `no_internet=NOT_ACTIVE` instead of representing a secure no-Internet state. These are code invariants, **not proof of crash/power-cut recovery** or guaranteed preservation of kernel hooks after process death. The separately labeled manual beta is not a production release.

## Candidate mechanisms

| Mechanism | Strength | Evidence / problem | Decision |
|---|---|---|---|
| Native `sceNetConfigGet/Del/SetDefaultRoute*` + complete route inventory + reconciliation | Removes ordinary IPv4/IPv6 WAN egress while preserving connected LAN | Typed public RE evidence exists; real FW 13.60 return semantics and permissions still need measurement | **Primary qualification path** |
| Raw `PF_ROUTE` writes with owned `RTF_REJECT` routes | Provides destination-prefix rejection independent of the unqualified IPFW egress path | Implemented only for manual-unqualified `allow_internet_except`; exact ownership/readback, rollback, reconciliation and packet-effect transition are mandatory | **Current selective 13.60 qualification path** |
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

## Historical raw-route proposal — superseded

The earlier writable-PF_ROUTE/`RTF_REJECT` proposal is no longer the active implementation. The release-candidate selective path performs native mutations through libSceNet and treats PF_ROUTE as readback-only. Exact ownership, bounded recovery, split-transport verification and packet-effect transition remain mandatory. No arbitrary route flush or generic PF_ROUTE mutation is authorized.

## Recovery principle

The firewall must never “repair itself” by silently restoring a WAN route after a strict-mode failure. Captured restoration state exists for explicit operator/lifecycle recovery, not automatic fail-open behavior.
