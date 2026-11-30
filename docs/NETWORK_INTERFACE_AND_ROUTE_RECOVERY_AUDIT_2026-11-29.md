# PS5 network interface and default-route recovery audit — 2026-11-29

Status: **manual candidate; CI checked; console interface-switch recovery NOT yet qualified**. Production qualification flags are unchanged; no **production release** or autoload. A separately labeled manual beta prerelease is allowed.

## Hardware evidence available

The firmware-13.60 console log for commit `5f7231b3` reports four interfaces and 17 IPv4/IPv6 routes:

| Interface | ifindex | UP | IP addresses | Default routes | Gateway-specific routes |
|---|---:|---|---|---|---|
| eth0 | 1 | no | 0 | 0 | 0 |
| lo0 | 2 | yes | IPv4 + IPv6 | 0 | 0 |
| wlan0 | 3 | yes | IPv4 + IPv6 | 1 IPv4 + 1 IPv6 | 0 |
| wlan1 | 4 | no | 0 | 0 | 0 |

This is a **single snapshot**, not proof that Ethernet or secondary Wi-Fi can never acquire routes. The `no_internet` test separately observed default-route removal and a PlayStation page not loading. Later `allow_internet_except` runs proved that IPFW control/readback alone did **not** block the system browser on firmware 13.60; the page remained reachable and the bounded outbound self-probes bypassed the owned IPFW chain. The manual-unqualified selective path therefore now requires owned PF_ROUTE `RTF_REJECT` routes in addition to IPFW. `block_internet_except` has not been tested on console and is not a requested manual test.

## Enforcement pipeline

```text
getifaddrs + PF_ROUTE (read-only startup census, every mode)
  -> interface identities / IPv4 + IPv6 addresses / route kinds
  -> local scope evidence and route ownership by ifindex
  -> policy selection
       observe                     -> no mutation
       allow_internet_except       -> IPFW deny table + mandatory owned PF_ROUTE RTF_REJECT on manual-unqualified 13.60; default route unchanged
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

## Shutdown-specific code audit — manual beta

The `no_internet` native guard does not use a firmware shutdown hook or rely on background rescue after process death. Its explicit stop path first drains the update worker, then attempts native IPv4/IPv6 route restoration while managed IPFW rules are still enabled. It verifies each restored gateway and route owner, checks the current interface name and the native IPv6 interface ID, and then restores IPFW.

If preflight fails before any route deletion, it logs `no_internet=NOT_ACTIVE` and may restore the original IPFW state; **Internet can still be reachable**, so this is an **admission failure**, not a secure WAN-deny state. If deletion/reconciliation/restoration is ambiguous, it reports a compromised state and preserves IPFW control wherever possible. `nf_route_containment_ps5_close()` now **refuses `sceNetTerm` and does not zero the in-process tokens** while `removed4`, `removed6` or `compromised` is set. This prevents an explicit unsafe teardown but does **not** guarantee hooks survive OS process death. Reboot or external network reset may be required.

The full no-Internet failure/resume/shutdown matrix is not proved on physical hardware; CI tests verify structure and portable decision cases, not the native kernel's actual failure injection behavior.

The user-requested distribution is a labeled **manual beta prerelease only**. Production/nanoSuite/autoload qualification still requires the hardware gates described in [HARDWARE_FINAL_GATE.md](HARDWARE_FINAL_GATE.md).

## Release boundary

Only `main` is used. No additional branch, merge, **hardware-qualified production release** or autoload. The manual beta is explicitly identified as unqualified. The user does not plan to run console tests for `block_internet_except`; no release qualification is inferred for that mode.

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

## Follow-up — 2026-11-30, selective interface lifecycle

On firmware 13.60, `no_internet` uses the independently verified native
default-route getter/delete/set and re-captures the correct interface identity
before deleting recreated IPv4/IPv6 WAN gateways. In contrast,
`allow_internet_except` and `block_internet_except` are selectively routed
and MUST retain WAN defaults and LAN. Deleting defaults or using an unverified
`ifconfig` interface reset would silently turn them into `no_internet`.

The new `allow_internet_except` startup captures fresh interfaces and
addresses before IPFW initialization, again immediately before the atomic
rule swap, and polls them every five seconds while selective reject routes
are active. This independent census does not run the 8,192-entry-limited
full PF_ROUTE inventory after thousands of owned reject routes have been
installed. When interfaces change (wlan0 / wlan1 / eth0 are discovered,
never hardcoded), the runtime logs the new identities and revalidates the
entire owned reject-route set. Routes are explicitly bound to the current
kernel loopback ifindex when created/deleted, not to an assumed active WLAN
or Ethernet index. On failure it preserves existing recovery behavior;
**it does not assert Sony's native browser packet path is covered**.

For `block_internet_except` (default DENY/allowlist), the live interface
inventory now runs before the existing unqualified-IPFW admission refusal.
Its initial interface configuration is **discovered, not rewritten**;
the firmware-13.60 mode remains disabled because a deny-by-default promise
requires real packet-hook proof. Native Sony per-interface route-write
exports have been reported but their ABI and safe restoration semantics
are not verified, so none are invoked. The user will not be asked to
hardware-test `block_internet_except` at this stage.

The logged 2026-11-30 13:09 debug run showed zero DENY and only three
small default-ALLOW IPFW packets while `playstation.com` was still visible.
It did show 11/11 current DNS matches and correct reject-route probes.
This means route-loopback ownership and native-console packet-path
coverage remain separate questions. These changes are preventative
topology correctness, **not** a claimed hardware fix for the Sony page.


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
