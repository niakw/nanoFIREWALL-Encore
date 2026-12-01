# Hardware final gate — firmware 13.60

## Current v0.1.1 release evidence — 2026-12-01

**Final release evidence run:** build `f46893df0efabc1d93ce98b373a76e7d85f320cd`, firmware 13.60, `allow_internet_except`.

Observed sequence:

1. startup found a clean native-selective preflight with one IPv4 default and no usable IPv6 default;
2. the IPv4 pre-probe succeeded while IPv6 returned `ENETUNREACH`; IPv6 was therefore classified `ALREADY_FAIL_CLOSED` and excluded from split transport instead of aborting the resident;
3. IPv4 native qualification produced the expected loopback route shape and changed a live send to `errno=51` (`ENETUNREACH` on this platform), then restored the sample cleanly;
4. the guard removed the IPv4 default; IPv4 and IPv6 both read back with zero `/0` defaults;
5. split transport installed two owned IPv4 `/1` carriers and zero IPv6 carriers;
6. 5,478 IPv4 deny routes were installed with zero raw-negative calls and full readback success;
7. the post-install probe changed from send-success to rejected, so `selective-route-fallback=ACTIVE` was admitted with `NATIVE_SELECTIVE_V1`;
8. the current log contains no `FAILED`, `COMPROMISED`, `resident stopped` or `exit=` marker after activation, and the 64-byte status record decodes as `VERIFIED + NATIVE_SELECTIVE_V1` for the live writer.

Earlier console validation also confirmed the previously reachable PlayStation page was blocked. v0.1.1 keeps that enforcement topology and publishes `VERIFIED + NATIVE_SELECTIVE_V1` after a healthy packet-effect-qualified activation.

**Scoped gate decision:** manual firmware-13.60 `no_internet` and native-selective `allow_internet_except` have sufficient project evidence for a normal scoped release. This does **not** certify `block_internet_except`, global IPFW interception, independent external packet capture, boot-time autoload lifecycle, physical Wi-Fi/Ethernet switchover, forced process death/power loss, or other firmware versions.


This remains the boundary for claims beyond the scoped v0.1.1 release. **Do not interpret the release as global hardware-security, autoload-lifecycle, crash/power-loss or cross-firmware qualification.**

## Selective-mode link-hook candidate — 2026-11-29

FreeBSD IPFW exposes a distinct `net.link.ether.ipfw` pfil hook in addition
to IPv4 and IPv6 L3 hooks. The selective `allow_internet_except` candidate now
requests this L2 hook when the sysctl exists, after recording its original
value. Activation and shutdown use the same bounded enable/restore machinery as
the L3 hooks, so a value changed by nanoFirewall is restored exactly. An absent
L2 sysctl is non-fatal and leaves the prior L3-only behavior. This hook is not
requested by `no_internet`; route containment and its shutdown path are
unchanged.

## Native packet-effect discriminator — 2026-11-29

The manual debug candidate performs at most one IPv4 and one IPv6 UDP
self-probe after activation, each aimed at an already-owned exact DENY shadow
target. For each packet it snapshots three ordered counters: the exact shadow
DENY, the outbound table DENY and the outbound default ALLOW. This classifies
the packet as `SHADOW_DENY`, `TABLE_DENY`, `DEFAULT_ALLOW` or
`NO_OWNED_RULE`. A default-allow increment proves the packet traversed the
owned chain but both address-based deny mechanisms missed it; no owned-rule
increment instead points to output-hook/context bypass. The diagnostic also
records `security.jail.jailed` and best-effort FIB sysctls when present.
Probe counters are immediately rebased so later user-traffic evidence is not
polluted. This is diagnostic-only and does not qualify browser/system-wide
interception.

## Regression evidence update — 2026-11-29, later console sessions

The subsequent `allow_internet_except` sessions on `1fa3b20d` and the original
`5f7231b3` CI rollback both loaded the deny table and reported enabled
IPv4/IPv6 IPFW controls, but the user could still access a PlayStation terms
page. No DENY rule hit was observed and the actual remote IP was not captured.
An earlier observed page failure is therefore **not reproducible evidence**
of effective selective blocking. The selective mode is **NOT QUALIFIED**.
Default routes remain present in this mode by design. These sessions did not
test `no_internet` route isolation and cannot prove its route guard is broken.
Expanded startup hostname coverage alone is not packet-path qualification.
Do not promote the beta as a functional security release.

## Manual evidence update — 2026-11-29

The checked-in **production qualification profile remains locked**, but a distinct manually launched firmware-13.60 resident candidate now runs IPFW and can use native default-route containment for `no_internet`. This does **not** supersede the production release stages below.

The observed firmware has no `net.fibs` sysctl name. The manual native confinement path therefore requires independent seven-element `PF_ROUTE` read-only proof: FIB 0 accessible, FIB 1 and FIB 32767 each rejected with `EINVAL` for IPv4 and IPv6. It must refuse missing or ambiguous proof. The older Stage 1 text requiring literally `net.fibs == 1` is a historical qualification requirement, not the sole current proof path.

Console evidence at this **2026-11-29 historical stage** showed `no_internet` removing observed IPv4/IPv6 defaults and preventing a PlayStation page from opening. Later `allow_internet_except` regressions showed the page reachable despite IPFW table/control readback, and bounded IPv4/IPv6 self-probes did not traverse the owned IPFW chain. IPFW alone was therefore rejected as selective enforcement authority. The then-current experiment used owned PF_ROUTE reject routes plus a pre/post packet-effect transition; that design is superseded by the 2026-12-01 libSceNet native-selective path documented at the top of this file.

The native route guard now also refuses `GATEWAY_SPECIFIC` escape routes and unsafe multiple/unknown defaults. Re-created routes on a different interface are recaptured with their gateway, PF_ROUTE ifindex, interface name and, for IPv6, Sony native interface ID. Restoration verifies these values before and after native setters. Physical Ethernet/Wi-Fi switching and recovery remain untested on console. `block_internet_except` will **not** be requested as an additional user console test; its firmware release qualification remains incomplete.

See [network interface / route recovery audit](NETWORK_INTERFACE_AND_ROUTE_RECOVERY_AUDIT_2026-11-29.md). Do not autoload or publish a hardware-qualified release.

## Stage 0 — external containment

Before any console probe, enforce WAN denial independently of the PS5 payload. Preserve only the LAN path required to deliver payloads and collect logs. The first mutation/control-plane tests must not rely on nanoFirewall itself for containment.

Use controlled endpoints and independent packet capture. Do not probe Sony update/PSN infrastructure.

## Stage 1 — aggregate read-only diagnostic

Run `nanofirewall-diagnostic.elf` manually.

Require:

- real firmware 13.60;
- `net.fibs == 1`;
- bounded explicit-FIB IPv4/IPv6 PF_ROUTE dumps parse;
- interface names/indices identify the intended LAN;
- no address/gateway bytes are logged;
- clean exit/shutdown.

Failure stops route-isolation qualification; IPFW control and packet qualification are independent.

## Stage 2 — read-only native + IPFW calibration

Run both:

- `nanofirewall-calibration.elf`;
- `nanofirewall-ipfw-probe.elf`.

Native evidence must cover sanitized raw behavior for `sceNetInit`, IPv4/IPv6 default-route getters, Sony interface-id mapping and a balanced Term when safe.

IPFW evidence must establish, read-only:

- firewall/one_pass/verbose sysctl readability;
- raw IP socket availability;
- legacy `IP_FW_GET` readability;
- IPFW3 handler discovery;
- presence of XGET, XADD, XDEL, SET_SWAP and SET_ENABLE handlers;
- static-rule dump parsing;
- current enabled-set mask and absence/collision status for reserved sets 29/30.

No mutation occurs in this stage.

## Hardware evidence — 2026-11-28, resident 5144cd4

User console log 08:22:25–08:26:27 UTC: firmware 13.60 raw 0x13600007; denylist parse OK; 1719 selectors and 1457 matched IP rules, no lookup; OBSERVE only, 840+ status ticks. Read-only IPFW sysctls enable and one_pass readable, verbose ENOENT; /dev/pf absent; legacy GET success 56 bytes; IPFW3 SOPT codes 34 entries, object size 16, XGET/XADD/XDEL/SET_SWAP/SET_ENABLE present. The initial ENOMEM size probe is expected negotiation. Actual enable value, handler version/direction, static XGET parser, reserved set occupancy and packet effects remain unproven. net.fibs returns ENOENT; no route snapshot was acquired. Missing sysctl is NOT evidence of one FIB. New read-only probe inventories alternate names and both 6/7-element route MIBs independently; results are diagnostic only and must not bypass the mutation gate. No hardware capabilities/evidence IDs unlocked.

## Stage 3 — one-shot control-plane qualification

Only after Stage 2 is reviewed in source control, keep external WAN denial active and create the exact arm token for each manual probe.

### 3A — Sony route fallback probe

Run `nanofirewall-mutation-probe-locked.elf`.

It must delete and exactly restore IPv4, then IPv6, proving effects independently through fresh route/getter observations. Any unproven restoration stops the test.

### 3B — IPFW control probe

Run `nanofirewall-ipfw-control-probe-locked.elf`.

The separate manual profile is now enabled following reviewed Stage 2 evidence on 2026-11-28. Production stays locked. The manual test requires the global IPv4 IPFW enable to be zero and the single reserved default rule baseline. The probe:

1. verifies exact firmware 13.60 and acquires the resident singleton lock;
2. requires reserved IPFW sets 29/30 to be empty;
3. captures their original enabled-set mask;
4. consumes the one-shot arm token;
5. disables both reserved sets and verifies that state;
6. installs a two-rule IPv4/IPv6 synthetic batch into disabled staging set 29;
7. verifies the exact binary rule representation from a fresh XGET dump;
8. swaps 29 ↔ 30 and back, verifying each result;
9. deletes only the owned staging set and verifies both sets are empty;
10. exercises enable/disable only while both sets are empty;
11. restores and verifies the exact original set-enable mask.

Failure triggers best-effort cleanup under external containment. If cleanup is not proven, keep WAN blocked and reboot/recover IPFW before doing anything else.

**Stage 3B proves control-plane request semantics only. It does not grant packet-effect qualification.**

## Stage 4 — exact production profiles

Production qualification commits may be created only from reviewed hardware evidence.

### Route fallback profile

Require the eight measured native operations:

- Init / Term;
- IPv4 Get / Del / Set default route;
- IPv6 Get / Del / Set default route;

plus PF_ROUTE, FIB and interface-mapping evidence.

### IPFW packet-filter profile

Require confirmed control-plane capabilities for:

- read sysctls;
- legacy GET;
- IPFW3 discovery/XGET;
- XADD batch;
- XDEL range;
- SET_ENABLE;
- SET_SWAP;
- exact post-apply dump verification.

At this stage the control plane may be enabled for controlled packet-effect testing, but release/autoload remains forbidden.

## Stage 5 — packet-policy effect qualification

Still under independently controlled networking, qualify the actual IPFW effects with controlled endpoints and external capture.

Prove individually and in ordered combinations:

- default OUT ALLOW;
- default OUT DENY;
- default IN behavior where testable;
- IPv4 exact IP and CIDR;
- IPv6 exact IP and CIDR;
- TCP;
- UDP;
- source/destination port constraints;
- first-match rule ordering;
- interface constraint where supported;
- atomic staging → verify → swap → active behavior;
- named mixed IPv4/IPv6 table lookup behavior and full table readback;
- representative small, current-profile (~3,373 deny CIDRs) and progressively larger controlled table sizes before any 8,192-capacity claim;
- failed table/rule staging or verification never activates a partial policy;
- rule/table removal and restoration leave no managed objects behind.

Only measured capabilities may be set in `nf_ipfw_qualification_profile`.

## Stage 6 — selective profiles + nanoDNS overlay

Qualify real user modes:

- `no_internet`;
- `block_internet_except`;
- `allow_internet_except`;
- `rules`.

For independent coexistence prove:

- nanoFirewall works with nanoDNS absent;
- nanoDNS works with nanoFirewall absent;
- launch order does not change security claims;
- bundled domain-selector to prebuilt-IP matching works without per-packet DNS lookup;
- custom exact-domain cache rows are source-bound into ACTIVE preparation and are pruned after selector removal/commenting;
- a fresh package consumes its no-custom NFT1 and a second unchanged launch logs `official-active=HIT` and `active-table=HIT` with the same externally observed packet policy;
- off-console A/AAAA intelligence refreshes are packaged only after their provenance/capacity gates pass;
- official off-console IP intelligence plus bounded startup-only custom exact-name fills are the only hostname-derived network state enforced;
- weekly-preseed /32+/128 rules behave only as explicitly selected policy, not as hidden defaults.

## Stage 7 — lifecycle and bypass capture

Test:

- duplicate launch;
- first launch with PREPARED versus unchanged relaunch with HIT;
- clean stop after an NFT1 HIT and after an NFT1 rebuild;
- crash/forced termination during preparation, staging, active residence and shutdown;
- DHCP/RA changes;
- rest/resume;
- shutdown/power-on;
- already-open sockets;
- direct IPv4/IPv6 TCP/UDP;
- ordinary UDP/TCP DNS;
- alternate DNS;
- encrypted/embedded resolver traffic where available;
- cached addresses, custom exact-name add/remove/comment behavior, unknown wildcards and shared CDN addresses.

Independent capture must show the effect actually claimed by each profile. A packet-firewall claim comes from packet evidence, not merely successful IPFW calls.

## Stage 8 — release and nanoSuite

Only after packet effects + lifecycle + external capture:

- set the exact IPFW lifecycle/external-capture qualification bits;
- keep all unrelated firmware profiles locked;
- build the exact standalone candidate ZIP, including its NFA1/NFT1 prepared files;
- attach a hardware qualification attestation to that exact ZIP SHA-256;
- publish nanoFirewall standalone;
- only then allow nanoSuite assembly with an independently qualified nanoDNS package.

The route-fallback qualification may coexist with IPFW qualification, but it does not substitute for packet-filter evidence in selective modes.

Packaging, CI, generated IP intelligence and source review never self-certify hardware qualification.

## Hardware evidence — 2026-11-28 08:49:54 UTC (resident e1ce076)
- IPFW enable=0, one_pass=1; verbose absent. XGET static 80 bytes, counters 104 bytes, both parsed OK. One rule, enabled mask ffffffff, sets 29/30 empty. All five required handlers version 0; dir=0 is not evidence of socket operation direction (FreeBSD releng/11.4 dump_soptcodes does not populate that field).
- Both 6/7 element PF_ROUTE MIB reads succeed: IPv4 2008 bytes, IPv6 3208 bytes; detailed parser returns BAD_NETMASK (10). FIB count unknown, all queried names ENOENT. getifaddrs succeeds: eth0=1, lo0=2, wlan0=3, wlan1=4; five address records. wlan0 is the interface carrying non-loopback IPv4 in this log; do not auto-trust it. OBSERVE rejection journal created normally.
- Authorize only separate one-shot disabled-set control probe (explicit arm token + external WAN denial + freshly verified global enable=0 and single reserved default rule). It never toggles the global enable. Production capability profile remains zero. Cleanup scoped exclusively to sets 29/30, never global rule numbers. Native global enable/disable, IPv6 hooks, return traffic, rule order and independent capture remain separate hardware gates. Runtime refuses packet policy verification if global IPv4 enable is not 1; this is a guard, not implementation of global activation. Route fallback remains unqualified. New route diagnostics log structural metadata only to isolate bad masks.

## Hardware evidence — 2026-11-28 08:59:57 UTC (0643cbb)
Main thread label syscall succeeds, PID 111. XGET static/counters reproduce previous results, global enable remains zero. Two IPv4 and four IPv6 records fail BAD_NETMASK for both MIB variants, flags 0x401 (RTF_UP|RTF_LLDATA), addrs 0x13 (DST|GATEWAY|IFP), AF_LINK gateway and IFP length 56, no netmask. Pinned SDK net/route.h defines RTF_LLDATA/RTF_LLINFO=0x400. Classify this precise shape as OTHER, not CONNECTED; no trusted prefix, no route mutation, strict route fallback still refuses OTHER. Synthetic IPv4/IPv6 regression fixtures added. Hardware parsing after fix remains to be verified. FIB count remains unknown; do not synthesize one FIB. Rejection journal is OBSERVE only, no packet effects tested.

## FIB separation (2026-11-28)
IPFW packet matching operates on packets rather than removing default routes. The native packet collector now uses the demonstrated six-element PF_ROUTE MIB for the current context, then proves local scope against actual interface addresses; it does not require or fabricate net.fibs. The strict route-removal collector retains its original complete FIB gate and refuses unknown count. OBSERVE reports packet-scope status with no policy assurance, not route-isolation success. This does not establish IPFW hook coverage for every routing domain; IPv4/IPv6 effects and bypass testing remain mandatory. The manual control probe writes ipfw-control-probe.log only after obtaining the singleton lock; no global enable mutation, no automatic launch. Use only under external WAN denial.

## Hardware evidence — 2026-11-28 09:10:45–09:13:03 UTC (resident 55664f1)
PS5 13.60 observer: thread naming success PID 114; 1719 deny selectors, 1457 local IP rules, no lookup. IPFW global enable=0, one_pass=1, legacy GET 56 bytes, 34 handlers; XGET static 80 bytes and counter-bearing 104 bytes parse OK, one rule, mask ffffffff, sets 29/30 empty. Both 6/7-element route MIBs parse successfully: IPv4 7 records (2 OTHER), IPv6 10 records (4 OTHER). Current-context packet scope OK: 17 routes, 4 interfaces, 5 addresses, through sequence 520 without snapshot failure. All FIB names remain ENOENT; no complete FIB claim. Rejection journal records OBSERVE_NO_FILTER only. Read-only current-context scope qualification complete for the observed configuration. Next required hardware evidence: separate manual disabled-set control probe from CI 46128730210, artifact 15257226101, after stopping the resident, independently denying WAN while retaining LAN, and creating the exact one-shot arm file. Global activation and packet effects remain untested. No production qualification bits changed.

## User-directed manual active resident (2026-11-28)
The user explicitly requested normal active mode without a separate arm file. Exact firmware 13.60 and outbound denylist only for this unpublished trial. The production evidence profile remains zero; no certified packet-filter status or autoload. Baseline must be single reserved default rule, both available global hooks initially disabled. Native XADD one rule per request (FreeBSD releng/11.4 add_rules rejects count != 1); stage disabled, read back complete set, swap, then activate sysctl hooks and reverify. If IPv6 enable sysctl is absent, coverage is unproven, not assumed. Clean stop restores global state before removing owned rules; if hook restoration fails retain managed rules and require reboot. No arm file used by the normal resident. Incoming default allow preserves existing inbound behavior and return traffic in denylist mode. Other unqualified modes still refused. Actual packet effects and HTTPS remain unqualified.


## Selective PF_ROUTE fallback candidate — 2026-11-29

PS5 firmware 13.60 hardware evidence at build \`38534c78\` showed that
\`net.link.ether.ipfw\` is absent and that bounded IPv4/IPv6 outbound
self-probes touched neither the exact DENY shadow, the table DENY, nor the
outbound default ALLOW rule. The IPFW control plane therefore remains useful
for readback/diagnostics but cannot currently be treated as the selective
egress enforcement authority.

At that historical stage, the candidate added a bounded fallback for
\`allow_internet_except\`: after the self-probe proves missing outbound IPFW
effect, the already-verified deny table is installed as FIB-0
\`RTF_REJECT|RTF_STATIC|RTF_PROTO1\` routes through \`PF_ROUTE\`. The default
route is not changed. Only public canonical CIDRs are admitted; any exact
pre-existing route collision fails the fallback before bulk mutation. Every
created prefix is read back after installation. Shutdown re-reads exact prefix
ownership and deletes only routes still carrying nanoFirewall's reject
ownership flags. A changed or foreign exact route is never deleted
automatically.

This remains a hardware candidate until one console run proves both selective
blocking and complete route restoration.


## PF_ROUTE IPv6 wire-format correction — 2026-11-30

The 2026-11-30 hardware run at `a4376a04` installed exactly 4690
selective reject routes and then failed at runtime table index 4690. Rebuilding
the exact active table from the NFA1 snapshot plus the 25 qualification
targets shows that index 4690 is the first IPv6 entry:
`2001:df0:266::/48`. The backend buffer had room for two aligned
`sockaddr_in6` values plus a fixed tail, while a non-host IPv6 route needs
three aligned sockaddrs (destination, gateway, netmask). The buffer is now
sized explicitly for all three.

FreeBSD route dumps may also trim trailing zero bytes from destination
sockaddrs. The ownership parser now zero-extends compact destinations and
requires the exact loopback gateway in addition to the reject/static/PROTO1
flags before claiming a route as nanoFirewall-owned. Orphaned routes from a
previous interrupted nanoFirewall run are removed and verified before a fresh
transaction.

Finally, selective PF_ROUTE activation is no longer considered effective from
readback alone. The same bounded IPv4 and IPv6 qualification sends used before
fallback are repeated after route installation; both must be rejected before
the fallback is marked ACTIVE.


## Pre-test software audit — 2026-11-30

This section supersedes earlier selective-mode implementation notes where they
describe PF_ROUTE as debug-only or conditional on an IPFW self-probe.

For firmware 13.60 while the versioned IPFW qualification profile remains
unqualified, `allow_internet_except` now has a mandatory, debug-independent
selective authority:

1. The verified canonical deny table is retained as the policy source.
2. PF_ROUTE is opened only after single-FIB scope is proven.
3. Current-policy nanoFirewall reject-route orphans are detected and removed
   before packet-effect baseline measurement; ambiguous/stale ownership is
   fail-closed and marked compromised.
4. IPv4 and IPv6 probe destinations are derived deterministically from the
   actual installed deny CIDR table, not from DNS qualification targets.
5. Before reject routes are installed, every address family represented in the
   table must produce a successful nonblocking UDP send.
6. The full canonical table is installed as owned
   `RTF_REJECT|RTF_STATIC|RTF_PROTO1|RTF_GATEWAY` routes without modifying
   the default route.
7. Exact readback must prove every owned route. Foreign exact collisions,
   ambiguous duplicates, undecodable foreign IP routes, and more-specific
   foreign routes capable of winning longest-prefix match all prevent a
   selective ACTIVE state.
8. The same per-family probes are repeated after installation. Each required
   family must transition from send-success to `EHOSTUNREACH`; readback alone
   cannot mark packet effect ACTIVE.
9. Reconciliation detects removed owned routes and restores them, but refuses
   foreign/ambiguous/more-specific bypass state.
10. Clean shutdown restores owned selective routes before IPFW teardown.
    Stalled update-worker shutdown independently attempts the same network-state
    restoration because the worker owns no firewall state.
11. A clean selective admission failure rolls back the already-committed IPFW
    generation instead of leaving a dirty baseline. Compromised ownership is
    intentionally retained and requires reboot/network reset rather than an
    unsafe automatic cleanup.
12. `block_internet_except` and `rules` are refused before network mutation
    while IPFW packet effects remain unqualified. `no_internet` keeps its
    separate dual-containment route path.

Software/CI status is not hardware qualification. The remaining console gate
is one later run proving: the complete current IPv4+IPv6 reject table installs,
both per-family sends transition to `EHOSTUNREACH`, a denied destination is
unreachable while unrelated Internet remains usable, and clean shutdown removes
all owned reject routes and restores the original IPFW state. Until that evidence
exists, no production qualification bit, autoload approval, or release claim is
authorized.

## Console log — selective preflight failed (2026-11-30 03:45 UTC)

On firmware 13.60, build `f0be104b` loaded and verified 7,698
IPFW table entries, then refused `allow_internet_except` at the first
existing IPv4 PF_ROUTE entry: `offset=0`, `flags=0x803`,
`UNDECODABLE_FOREIGN_IP_ROUTE`. No selective reject routes were installed;
the program logged a successful IPFW rollback and exit 15.
The IPv4 routing dump measured 1,216,920 bytes. That alone does not prove
that the large table consists of owned orphan routes.

A confirmed source defect in `extract_route` rejected full-length BSD
`sockaddr_in` or `sockaddr_in6` destinations and netmasks merely because
zero padding followed the 4- or 16-byte address. The decoder now accepts
compact and zero-padded full structures, but refuses overlong structures
or nonzero trailing bytes. ASan/UBSan host fixtures cover both families and
malformed tails. Actual console routing compatibility and packet blocking
remain unqualified until the next hardware run.

## Bounded startup inventory capacity — 2026-11-30 03:45 log

The same console log proved that the IPv4 dump size was 1,216,920 bytes,
exceeding the old read-only inventory cap of 1 MiB. Thus the `PF_ROUTE
IPv4` inventory failed before parsing; it did not prove that all route
entries were malformed. The old fixed 4,096-entry capacity also fell below
the previously observed 4,690-entry selective route prefix count. The
explicit inventory bounds are now 4 MiB per family and 8,192 entries total,
with the same reject-on-overflow behavior and no route mutation. This
does **not** bypass strict FIB proof or make an incomplete inventory trusted;
it simply allows the observed bounded dump to be examined.

## 2026-11-30 03:55 UTC — stale legacy PF_ROUTE reject routes

Console run `667518671a25c329dcd0eaad4759e9dc5cf82466` confirmed that
the widened inventory and BSD sockaddr parsing now work: 4 interfaces,
5 addresses, **4,707 routes**, with exactly **4,690 IPv4 gateway-specific
routes on `lo0`** plus the previously observed 17 ordinary routes.
After loading 7,698 active CIDRs and enabling the IPFW controls,
`nf_selective_route_ps5_recover_current_orphans` correctly refused an
owned-signature IPv4 `/32` not present in the current policy:
`STALE_OWNED_ROUTE_OUTSIDE_CURRENT_POLICY`. The number strongly matches
the 4,690 routes installed in an earlier failed-generation console trial.
This is evidence of retained old reject routes, **not** an authenticated
historical ownership manifest for every prefix.

Importantly, this refusal occurs during a read-only preflight scan, before
this session issues any PF_ROUTE add/delete. The earlier implementation
marked the entire new session `COMPROMISED` and intentionally left the
newly enabled IPFW hooks/rules in place (exit 16). The read-only decoder
now reports the conflict without marking this new session's routes
compromised. `recover_current_orphans` aborts admission without any
PF_ROUTE mutation; the existing clean-startup rollback path can therefore
remove **only the new session's IPFW hooks/rules**, returning exit 15 when
the readback verifies restoration. Errors after any owned route write
still mark the session compromised and retain its conservative handling.

**No automatic cleanup was added for out-of-policy historical prefixes.**
The ownership signature alone is insufficient to authenticate all 4,690
entries for destructive cleanup. Before another selective console test,
a full PS5 restart is recommended to discard prior kernel routes/hooks.
A clean inventory should be close to 17 routes rather than 4,707.
A host/SDK green build cannot substitute for kernel state proof.

## Scoped stale-route preclean before selective DENY rules — 2026-11-30

Following the user console run showing **4,690** former-generation IPv4
reject routes on `lo0`, a bounded, automatic **historical-owned preclean**
runs once before new selective `PF_ROUTE` DENY routes are created.
It does **not** flush the entire routing table, disable interfaces or
remove PS5-provided loopback/default/LAN routes.

The preclean recognizes only canonical **public** CIDRs with the exact
legacy nanoFirewall route flag whitelist
(`RTF_UP | RTF_REJECT | RTF_STATIC | RTF_PROTO1 | RTF_GATEWAY`,
plus `RTF_HOST` for /32 or /128), exact loopback gateway and the
actual `lo0` kernel interface index. Unknown flags, unknown route
layouts, non-loopback ownership, nonpublic destinations, duplicated
CIDRs or changed readbacks all **refuse** mutation. This multi-factor
signature is a compatibility heuristic, not a cryptographic proof
that a third-party kernel subsystem can never create a matching entry.

Only matching old entries absent from the current policy are planned.
The application takes a second full kernel readback and compares the
exact sorted CIDRs before deletion, uses targeted `RTM_DELETE` messages,
and demands a third fresh readback with **zero stale** entries.
The current-policy orphan cleanup remains separate and guarded.
If any write or final readback fails after mutation, the session becomes
compromised and refuses new enforcement; it does not blindly disable
retained IPFW hooks. The preclean does not assert the network is
isolated; separate before/after packet-effect qualification is still
required.

The original old-generation list was not persisted as an ownership
manifest, so no fully authenticated provenance is available for that
generation. The whitelist is deliberately restrictive and may refuse
some old shapes; that is preferable to deleting system routes.

### Historical cleanup diagnostics correction

The recovered historical route count is propagated to the caller. A later
read-only scan failure does not falsely claim that absolutely no routing
table entries were changed: it reports how many previously owned reject
routes were removed and that no **current-policy** route was mutated yet.

## Final console run — 2026-11-30 04:07 UTC (no further hardware tests tonight)

The user's latest PS5 13.60 run executed exact commit `27c648e8`.
Read-only inventory again found **4,707 routes**, including **4,690 IPv4
`lo0` gateway routes**, and 7,698 refreshed deny CIDRs were staged.
Residual IPFW chain and hooks from the previous compromised run were
positively recognized and successfully reset; the latest run itself
subsequently rolled back IPFW cleanly (exit **15**).

The new historical cleanup aborted before modifying any routes because an
**unowned** (`potential-owner=0`) AF_INET6 (`family=28`) route at byte
**1336** had a full 28-byte sockaddr with nonzero bytes after the 16-byte
IPv6 address. This can represent a legitimate `sin6_scope_id` for a
link-local destination, but the log does not expose the actual address or
scope value, so the precise structure is **not proven** by the log.

The decoder now accepts nonzero scope trailers **only for link-local or
local-scope multicast IPv6 destinations**, which are never owned cleanup
targets. Public IPv6 addresses with nonzero trailers remain refused.
Additionally, the historical cleanup scanner can preserve an undecodable
foreign route untouched when it carries no complete ownership marker,
while still refusing malformed potential-owned routes. Crucially, the
**separate enforcement scan remains strict** about opaque foreign routing
that might bypass deny prefixes. Host fixtures cover the scoped BSD
address shape, bad public scopes and invalid lengths. Hardware activation
and real packet blocking remain unqualified.

## PS5 13.60 console evidence 2026-11-30 12:54:34Z — 7,702 selective routes

Exact commit `c203a451d202ecca4ecff2eb4d7793a8c0077634`,
mode `allow_internet_except`. The console confirmed that stale reject-route
cleanup succeeds: **447 out-of-policy** historical prefixes and
**4,243 current-policy** historical prefixes removed, for **4,690 /
4,690** old IPv4 loopback routes. The two cleanup stages performed their
kernel readbacks successfully, and **7,702 / 7,702** new IPv4/IPv6 reject
prefixes were installed with `INSTALLED_READBACK_OK`.

A UDP `sendto` to an IPv4 and an IPv6 deny target each returned **1**
before the new routes were installed. After exact owned-route readback,
both returned **0**, with `errno=51`. On the FreeBSD errno ABI this is
`ENETUNREACH` (network unreachable); `EHOSTUNREACH` is errno **65**.
FreeBSD RTF_REJECT routing may return either the network or host form,
depending on the matched route and kernel path. The earlier packet-effect
predicate accepted **only** `EHOSTUNREACH`, so it falsely failed the
successful-before / rejected-after sequence, triggered a complete rollback
of **7,702** routes, then returned `exit=15` after restoring the IPFW
startup state.

The new predicate accepts **only ENETUNREACH or EHOSTUNREACH** when all
the existing safeguards remain true: before-probe succeeded for the
same target, after-probe failed, both families had a valid probe target,
and all owned PF_ROUTE reject routes in that historical candidate were installed and confirmed by
kernel readback **before** the after-probe. Zero error, arbitrary socket
errors and failures to probe still reject activation. ASan/UBSan host
fixtures cover both expected errno outcomes and negative cases.

This was strong *deny-target* evidence for that historical candidate, not proof of whole-system packet
interception or of console settings' HTTPS routing. At that stage autoload and a production-security release
were still blocked; see the superseding 2026-12-01 scoped release-candidate decision at the top of this file.
The `no_internet` mode and unrelated routing modes were unchanged.

## 2026-11-30 — denylist interface follow-up

The console debug log on `a20ef1dc` confirmed 7,708 owned reject CIDRs,
11/11 currently resolved PlayStation target IPs covered, zero IPFW DENY
packets and three default-ALLOW packets (92 bytes). The Sony Settings
PlayStation page remained reachable. This is NOT a successful user-visible
selective filter qualification, even though two UDP route probes transitioned
to ENETUNREACH. No DNS/CDN broadening was authorized by this result.

An architecture gap was found: the resident's 5-second selective route
branch skipped interface/address topology refresh, unlike `no_internet`
native default route reconciliation. A bounded getifaddrs-only interface
poll now operates independently of the 8,192 route inventory ceiling and
triggers full owned-route revalidation after changes. Startup captures
the interface map before IPFW and again before rule activation. All own
PF_ROUTE rejects request the discovered `lo0` kernel ifindex explicitly.
No synthetic physical interface reset, no WAN default-route deletion, and
no speculative native Sony `sceNetConfigAddRouteWithInterface` ABI calls.

For `block_internet_except`, read-only interface census now happens before
the unqualified-IPFW gate, but deny-by-default enforcement remains refused.
A real interface rewrite in that mode requires independently verified
packet-hook coverage or a qualified native route ABI with reversible,
interface-scoped enforcement. Nothing here proves that the Sony Settings
browser uses the FreeBSD routing context observed by these probes.


## 2026-11-30 — single-test Sony dump observer

The direct BPF observer is not being re-enabled: the 13.60 console previously
returned ENOENT for the /dev/bpf device path. The next selective denylist
candidate instead attempts the typed libSceNet sceNetDumpCreate/Read/Destroy
API after the IPFW/PF_ROUTE policy is fully admitted. This observer is
read-only and is not enforcement authority.

The observer stores no packet payload. It reports at most 128 unique remote
HTTP/HTTPS/QUIC endpoints (TCP/UDP port 80 or 443), inferred direction, and
whether the remote address is inside the already active deny table. Reads use
the documented nonblocking 0x20 flag and are bounded to four reads per runtime
poll. sceNetDumpDestroy and the matching sceNetTerm run before route/IPFW
teardown. If sceNetDumpCreate is unavailable or refused, the firewall remains
unchanged and logs the raw result.

A Sony-dump MATCH for an outbound destination that remains reachable would be
strong evidence that the selective route/IPFW enforcement context differs
from the system networking path. A MISS would instead identify a concrete
database/endpoint coverage gap. No result from this observer alone proves
system-wide capture coverage.


## 2026-11-30 — native selective-route candidate

The 99f8e420 hardware run proved a strict split between payload-local routing
and the Settings application path: the owned PF_ROUTE reject table blocked the
same-process IPv4/IPv6 probes, while the Settings legal page remained
reachable. The attempted sceNetDump observer was refused by firmware 13.60
(raw 0x80410102), so it supplied no system traffic capture.

The next candidate therefore moves selective route mutation onto libSceNet,
the same Sony control plane whose default-route mutators already demonstrated
whole-system effect in no_internet. PF_ROUTE remains readback/preflight only.

Before mass application, the runtime performs a reversible one-address
qualification per required family: baseline send, native add, independent
PF_ROUTE shape readback, blocked send, native delete, exact absence readback,
then restored send.

For IPv4, public reverse-engineering names the final
sceNetConfigAddRouteWithInterface argument hostRoute/isHost. Independent Sony
implementation evidence shows that this toggles the host-route bit; it is not
a reject flag. The candidate therefore binds the route to the current Sony WAN
interface and uses 127.0.0.1 as the blocking gateway. /32 routes set
hostRoute=1; network prefixes set hostRoute=0. Qualification requires the
expected RTF_GATEWAY/RTF_STATIC shape, the exact current interface index, the
loopback gateway, a real send-to-rejection transition, clean native deletion,
and restored sending. Any failure aborts mass activation.

IPv4 native loopback routes are rebound if the default owner changes between
Wi-Fi and Ethernet. The old native routes are removed and independently
verified absent before the same deny table is installed on the newly mapped
interface. IPv6
uses the native IPv6 route API with loopback gateway and is independently
qualified before use. Native return values are diagnostic only; route
readback and packet transition are the authority.


## 2026-11-30 — dc26c942 hardware result and global-loopback follow-up

The dc26c942 console run rejected the interface-scoped IPv4 candidate before
mass activation. sceNetConfigAddRouteWithInterface returned raw zero for add
and delete, but independent readback showed a shape mismatch, the expected
host bit was absent, and the UDP probe remained sendable. Cleanup was clean
and startup rolled back with exit 15. Therefore interface-scoped loopback
routing is not an enforcement mechanism on this firmware.

The next candidate uses sceNetConfigAddRoute (without an interface argument)
with 127.0.0.1 as gateway. It expects the kernel-selected owner to be lo0 and
keeps the physical WAN context only as topology evidence. A single /32 must
pass add/readback/send-reject/delete/absence/send-restored qualification
before any mass table is installed. Physical wlan/eth changes do not cause
the global deny routes to be rebuilt; they trigger re-verification instead.


## 2026-11-30 — defaultless selective WAN ownership

The selective deny architecture no longer leaves Sony's native IPv4/IPv6
default routes in place during active enforcement. After the one-address
native deny qualification passes, nanoFirewall reuses the same
route-containment backend already validated by `no_internet`: it captures the
current default gateways and interface identities, deletes the Sony `/0`
routes through `sceNetConfigDelDefaultRoute*`, and independently verifies
that both defaults are absent.

Internet reachability is then reconstructed with nanoFirewall-owned split
routes instead of a default route. IPv4 uses `0.0.0.0/1` and
`128.0.0.0/1`; IPv6 uses `::/1` and `8000::/1`, each via the captured
real gateway. Denied CIDRs remain more specific native loopback routes, so
longest-prefix routing selects the deny route before either split carrier.
Connected LAN routes are preserved.

During reconciliation, any Sony `/0` recreated by DHCP/RA or a Wi-Fi/Ethernet
handover is captured and removed again. The owned split carriers are then
reverified or rebuilt against the new gateway/interface. The selective
route-containment variant permits gateway-specific routes only because the
native selective backend independently owns and verifies the exact split
carriers; the strict `no_internet` path continues to reject all such escape
routes.

Cleanup is fail-closed: split `/1` carriers are removed before the selective
deny routes, the captured Sony defaults are restored only after all
nanoFirewall-owned WAN routes are gone, and IPFW state is restored last.


## 2026-12-01 — per-family selective qualification

Hardware commit 2e5a0495 established asymmetric native behavior on firmware
13.60. The IPv4 global-loopback sample read back as an exact /32 owned by lo0
and changed the packet probe to ENETUNREACH. The equivalent IPv6 sample read
back with the expected loopback/static/gateway shape but remained sendable.

Selective admission is therefore per family. A family whose native deny route
passes reversible qualification receives general split-WAN carriers (/1 + /1)
and its more-specific deny routes. A family whose deny route is safely
non-blocking is **not** allowed a WAN carrier at all: its captured Sony /0
remains deleted by the shared route guard. This is fail-closed, not a bypass.

The mass native deny set is filtered to qualified families only. The after-
activation packet transition still includes every family that was active
before startup, so a disabled family must become unreachable because its
default route is absent. If no required family can qualify selective deny, the
candidate refuses activation rather than silently becoming no_internet.
