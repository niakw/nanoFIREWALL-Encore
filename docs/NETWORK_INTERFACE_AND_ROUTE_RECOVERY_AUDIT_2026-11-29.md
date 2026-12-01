# PS5 network interface and default-route recovery audit — 2026-11-29

## Current selective recovery evidence — 2026-12-01

The `9213574e` console run closed the previous-generation recovery gap. Startup found two stale nanoFirewall-owned loopback-gateway routes, removed both by strict ownership signature, passed the orphan preflight, qualified the IPv4 native loopback deny with a live `ENETUNREACH` transition, removed the WAN `/0`, installed two owned IPv4 `/1` carriers plus 5,478 more-specific deny routes, and remained resident under repeated defaultless reconciliation. IPv6 had no selective carrier and remained fail-closed without a default route.

Clean shutdown ordering is intentionally fail-closed and now source-tested at both levels: `nf_native_selective_route_ps5_restore()` removes **split carriers first, then owned deny routes**; the outer runtime then restores/verifies the captured WAN default route(s), closes the route guard, and only then deactivates/restores IPFW. The same ordering is used in the bounded worker-stall cleanup when route state is still provably recoverable.


Status: **firmware-13.60 release candidate; current native-selective manual path console-validated; physical interface-switch/autoload lifecycle still not qualified**. Global production-security attestation remains separate from the scoped project release.

## Hardware evidence available

The firmware-13.60 console log for commit `5f7231b3` reports four interfaces and 17 IPv4/IPv6 routes:

| Interface | ifindex | UP | IP addresses | Default routes | Gateway-specific routes |
|---|---:|---|---|---|---|
| eth0 | 1 | no | 0 | 0 | 0 |
| lo0 | 2 | yes | IPv4 + IPv6 | 0 | 0 |
| wlan0 | 3 | yes | IPv4 + IPv6 | 1 IPv4 + 1 IPv6 | 0 |
| wlan1 | 4 | no | 0 | 0 | 0 |

This is a **single snapshot**, not proof that Ethernet or secondary Wi-Fi can never acquire routes. The `no_internet` test separately observed default-route removal and a PlayStation page not loading. Later `allow_internet_except` runs proved that IPFW control/readback alone did **not** block the system browser on firmware 13.60; the page remained reachable and the bounded outbound self-probes bypassed the owned IPFW chain. The manual-unqualified selective path therefore uses libSceNet-owned loopback-gateway deny routes with PF_ROUTE **readback only** in addition to staged IPFW. `block_internet_except` has not been tested on console and is not a requested manual test.

## Enforcement pipeline

```text
getifaddrs + PF_ROUTE (read-only startup census, every mode)
  -> interface identities / IPv4 + IPv6 addresses / route kinds
  -> local scope evidence and route ownership by ifindex
  -> policy selection
       observe                     -> no mutation
       allow_internet_except       -> IPFW deny table + native defaultless split transport + owned loopback-gateway deny routes; PF_ROUTE readback only
       block_internet_except       -> IPFW allow table; no selective PF_ROUTE authority claimed (console untested)
       rules                       -> native IPFW plan
       no_internet                 -> IPFW + guarded native default-route removal
  -> 5-second topology inventory poll (read-only)
  -> no_internet-only 250ms route reconciliation / fresh native verification
  -> clean stop: restore routes first, IPFW last
```

The active IPFW policy is frozen after initial activation. A topology change is detected and logged, **not** silently converted into a live IPFW rule mutation. All generated IPFW default/table rules are interface-agnostic; packet interception still requires hardware evidence.

## No-internet route-switch contract (code)

1. A fresh bounded FIB-0 snapshot is taken. If `net.fibs` is absent, the explicit route selector must accept FIB 0 and reject FIB 1 and 32767 with `EINVAL` for **both** families.
2. The native guard recognizes `DEFAULT`, `GATEWAY_SPECIFIC`, `CONNECTED` and link-neighbor `OTHER` routes; it does not automatically trust the latter.
3. Admission refuses multiple defaults, a specific gateway escape, or a default with unknown interface ownership. It never arbitrarily deletes the defaults of `wlan0`, `wlan1` and `eth0` by name.
4. When a new default appears, the native getter + independently read PF_ROUTE ifindex must agree. The live ifindex and interface name are captured together with the newest gateway (and for IPv6, its native interface ID). The recovery token is committed **before** the native delete.
5. Deletion is considered effective only after a new snapshot shows zero defaults. More-specific gateway escapes discovered later degrade the session and retain IPFW rather than silently claiming isolation or auto-restoring WAN.
6. At clean stop, the previously stored route interface must still resolve to the same name. IPv6 must still map to the exact native ID. Route restoration is performed while IPFW is active, followed by independent gateway + route-owner readback. If restoration is not proven, IPFW stays enabled and network recovery/reboot may be necessary.
7. The native IPv4 restore API currently accepts a gateway but no interface selector: its successful raw return is **not** interpreted as proof of correct interface selection.

## Tested in host CI

- New portable C `route_preflight.h` decision function is exercised under ASan/UBSan for switches between sample ifindices 3 (wlan0), 4 (wlan1), 1 (eth0) and an unrelated index.
- Regression cases refuse multiple defaults, specific gateway routes and unknown route owners.
- Python source-contract tests assert fresh capture, order of recovery-token save versus native deletion, interface identity checks before restore, and separation of IPFW policy from route removal.
- PS5-SDK compilation and the rest of the host suite must pass for the **exact HEAD**; a green build is not hardware runtime qualification.

## Remaining limitations / security backlog

| Priority | Open item | Implication |
|---|---|---|
| P1 | Real Wi-Fi/Ethernet mid-session switchover and clean recovery not console-tested | Recovery is code-protected but not yet hardware-verified |
| P1 | Independent IPFW packet-effect attribution / bypass capture | A blocked page is narrower than proof of comprehensive IPv4/IPv6 filtering |
| P1 | Concurrent multiple defaults unsupported by Sony native default-route API | Refuse safely; never claim full isolation |
| P1 | Race between gateway observation, native delete and external DHCP/RA | No provable zero-leak guarantee |
| P2 | Connected/on-link and OTHER routes remain present | Native guard is narrower than the full portable strict-route verifier |
| P2 | Live IPFW policy remains frozen after topology change | Rebuild only through a separately qualified atomic reapply lifecycle |
| P2 | No native interface-specific parameter for IPv4 restore | Require independent post-set route-owner verification |
| P2 | Security alert dashboards (CodeQL / Dependabot) not independently inspected by this audit | Do not claim zero alerts |

## Shutdown-specific code audit

The `no_internet` native guard does not use a firmware shutdown hook or rely on background rescue after process death. Its explicit stop path first drains the update worker, then attempts native IPv4/IPv6 route restoration while managed IPFW rules are still enabled. It verifies each restored gateway and route owner, checks the current interface name and the native IPv6 interface ID, and then restores IPFW.

If preflight fails before any route deletion, it logs `no_internet=NOT_ACTIVE` and may restore the original IPFW state; **Internet can still be reachable**, so this is an **admission failure**, not a secure WAN-deny state. If deletion/reconciliation/restoration is ambiguous, it reports a compromised state and preserves IPFW control wherever possible. `nf_route_containment_ps5_close()` now **refuses `sceNetTerm` and does not zero the in-process tokens** while `removed4`, `removed6` or `compromised` is set. This prevents an explicit unsafe teardown but does **not** guarantee hooks survive OS process death. Reboot or external network reset may be required.

The full no-Internet failure/resume/shutdown matrix is not proved on physical hardware; CI tests verify structure and portable decision cases, not the native kernel's actual failure injection behavior.

The current firmware-13.60 distribution can be a scoped normal release for the validated manual paths. Production-security/nanoSuite attestation, autoload lifecycle, external capture and untested modes still require the additional gates described in [HARDWARE_FINAL_GATE.md](HARDWARE_FINAL_GATE.md).

## Release boundary

Only `main` is used. No additional branch or merge is required for release preparation. The scoped firmware-13.60 release qualification applies to the manually validated `no_internet` and native-selective `allow_internet_except` paths only. `block_internet_except`, autoload lifecycle and other firmware versions remain unqualified.

## Stalled update worker — no_internet shutdown fix (2026-11-30)

Source audit found that the 500 ms worker-stall exit branch restored selective
reject routes but could deactivate IPFW while `no_internet` still had its
IPv4/IPv6 default routes removed. The exceptional shutdown path now restores
and independently closes the `no_internet` route guard **before** IPFW
deactivation. If route ownership/restoration is compromised or the native
close refuses, IPFW is not intentionally disabled; recovery may require a
network reset/reboot. A source-order regression test covers both route guards
and the IPFW-last invariant on the stalled-worker exit. Host tests and SDK
compilation are not evidence of physical-console forced-stall behavior.

## Follow-up — 2026-11-30, defaultless selective interface lifecycle

On firmware 13.60, `no_internet` already established the native mechanism
needed to take ownership of system WAN routing: capture the live default
gateway/interface, delete the IPv4/IPv6 defaults through libSceNet, verify
their absence through PF_ROUTE, recapture defaults recreated after a
Wi-Fi/Ethernet transition, and restore the captured state on shutdown.

`allow_internet_except` now deliberately reuses that route guard instead of
leaving Sony's `/0` routes available as an unowned fallback. Once the
reversible selective-route qualification succeeds, both native defaults are
removed. General Internet transit is reconstructed with two owned `/1`
routes per available family:

- IPv4: `0.0.0.0/1` and `128.0.0.0/1` through the captured IPv4 gateway.
- IPv6: `::/1` and `8000::/1` through the captured IPv6 gateway.

The deny CIDRs are more-specific native loopback routes. Connected LAN routes
remain more specific than the split WAN carriers and are preserved. Therefore
a successfully active selective policy contains **no Sony IPv4 or IPv6
default route**.

The selective reconciliation path deletes any `/0` recreated by DHCP/RA or a
wlan/eth handover. Gateway-specific routes are tolerated only in this
selective path because the native selective backend independently verifies
the exact nanoFirewall-owned `/1` carriers and the deny-route set. The
strict `no_internet` reconciler remains unchanged and still rejects any
gateway-specific escape route.

A topology change causes the current default to be recaptured and removed
before the split transport is rebuilt against the new gateway/interface. No
interface name is hard-coded. An `ifconfig down/up` reset is intentionally
not used: the route state is rebuilt at the native Sony routing layer while
interface addresses and LAN-connected routes remain intact.

Shutdown ordering is explicit and fail-closed: remove split carriers first,
remove selective deny routes, restore the captured Sony defaults, then restore
IPFW. If route ownership/restoration becomes ambiguous, teardown refuses to
reopen the network and requires reboot/network reset.

`block_internet_except` remains unqualified for console testing at this
stage. Its eventual default-deny design can reuse the same defaultless
baseline but should install only explicitly allowed WAN prefixes rather than
the general `/1` carriers.

## Sony native dump observation — 2026-11-30

To avoid repeated blind console tests, the denylist runtime now contains one
bounded read-only libSceNet dump observer. It is intentionally separate from
the historical direct-BPF implementation: direct /dev/bpf access was already
observed unavailable on firmware 13.60.

The observer starts only after selective policy admission, never mutates an
interface or route, and logs only unique remote port-80/443 endpoints plus
active deny-table membership. It is stopped before any selective-route or
IPFW cleanup. The purpose is to distinguish, in one console session, a
destination coverage miss from a networking-context bypass. The dump API's
system-wide coverage on PS5 13.60 is not assumed.


## 2026-12-01 — IPv6 fail-closed selective fallback

The 2e5a0495 console run proved the global IPv4 native loopback route has real
packet effect on firmware 13.60 (exact /32, lo0 ownership, ENETUNREACH), while
the equivalent IPv6 route is non-blocking despite matching route shape.

The selective runtime now treats qualification independently per address
family. Qualified IPv4 receives the owned 0.0.0.0/1 + 128.0.0.0/1 transit and
more-specific IPv4 deny routes. Unqualified IPv6 receives no ::/1 or
8000::/1 transit at all; its Sony IPv6 /0 remains removed and is deleted again
if DHCP/RA recreates it. IPv6 deny CIDRs are therefore not mass-installed when
there is no IPv6 WAN path to protect.

This preserves allow_internet_except semantics on the qualified family while
making the unsupported family fail closed. No unqualified family is allowed
to fall back to a Sony default route.
