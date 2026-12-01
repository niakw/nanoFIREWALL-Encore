# Native API audit — 2026-11-27

## Current firmware-13.60 native evidence — 2026-12-01

The original inventory table below is historical and should not be read as the current runtime state. On firmware 13.60, the current candidate has now exercised the native default-route getter/deleter/setter path and the IPv4 AddRoute/DelRoute selective path. The validated selective IPv4 shape is a libSceNet route through loopback, owned by `lo0`, with independent PF_ROUTE readback; a live send changes from success to `ENETUNREACH`. The equivalent IPv6 selective route shape did not block, so IPv6 receives no split carrier and remains fail-closed without `/0`. PF_ROUTE is readback-only in the release-candidate selective path.

Previous-generation recovery also uses the exact native route signature and restores the captured default only when ownership/interface readback is unambiguous. Raw native return values remain diagnostic; readback and packet effect are the authority.


SDK source snapshot: [ps5-payload-dev/sdk @ 4122b714c7e7a9449d403812b9d640bf7a55af3f](https://github.com/ps5-payload-dev/sdk/tree/4122b714c7e7a9449d403812b9d640bf7a55af3f).

| Interface | Source evidence | 13.60 runtime |
|---|---|---|
| sceNetConfigGetDefaultRoute / GetDefaultRoute6 | SDK libSceNet assembly exports | Unknown ABI and permissions |
| sceNetConfigDelDefaultRoute / DelDefaultRoute6 / DelDefaultRouteDev | SDK libSceNet assembly exports | Not invoked; unknown ABI |
| sceNetConfigAddRoute / AddRoute6 / AddRouteWithInterface / DelRoute / DelRoute6 | SDK libSceNet assembly exports | Not invoked; unknown ABI |
| sceNetAllocateAllRouteInfo / sceNetConfigRoutingShowRoutingConfig | SDK libSceNet assembly exports | Not invoked; unknown ABI |
| sceNetConfigGetIfaddr / GetIfaddr6 | SDK libSceNet assembly exports | Not invoked; unknown ABI |
| sceNetCtlInit / GetInfo / GetInfoV6 / Term | SDK libSceNetCtl assembly exports | Not invoked; unknown ABI |
| sysctl CTL_NET / PF_ROUTE / NET_RT_DUMP | SDK FreeBSD headers | Bounded read-only parser implemented; runtime availability on our 13.60 console still unmeasured |

References: [libSceNet stubs](https://github.com/ps5-payload-dev/sdk/blob/4122b714c7e7a9449d403812b9d640bf7a55af3f/sce_stubs/libSceNet.c), [libSceNetCtl stubs](https://github.com/ps5-payload-dev/sdk/blob/4122b714c7e7a9449d403812b9d640bf7a55af3f/sce_stubs/libSceNetCtl.c), [FreeBSD route header](https://github.com/ps5-payload-dev/sdk/blob/4122b714c7e7a9449d403812b9d640bf7a55af3f/include/freebsd/net/route.h). Historical 3.20 export reference: https://github.com/DNNDHH/PS5-3.20_Libs/blob/main/libSceNet.c .

Stubs are link-time symbol declarations, NOT a typed SDK API or proof of access. A dynamic lookup is not proof of callable ABI; missing names may reflect loader/module resolution rather than missing firmware functionality. The prototype performs symbol lookup, address-free interface inventory and bounded read-only PF_ROUTE snapshot parsing; it never calls Sony route mutators, opens a raw route socket, sends network packets, changes routing or logs IP addresses. A successful snapshot parse is diagnostic evidence only, never evidence of isolation.

Next hardware boundary: validate the read-only diagnostic on firmware 13.60, including symbol visibility, interface identity mapping and PF_ROUTE inventory. Live native mutations remain disabled. No hard-coded kernel offsets.


## Manual 13.60 native guard update — 2026-11-29

The original guarded Sony adapter and qualification tables below retain their historical meaning; **production profile enabling flags remain zero**. A separately controlled manual `no_internet` resident candidate now dynamically resolves native Get/Del/Set default-route functions after read-only PF_ROUTE/FIB and interface admission. The observed `net.fibs` name is ENOENT; independent 7-field FIB0/FIB1/invalid-selector probes are used instead of treating ENOENT as one FIB. Get/Del/Set raw return values are diagnostic, with live route snapshots used to verify effects. A restored route requires matching gateway and owner, and IPv6 must still resolve the original native interface ID. Compromised state refuses `sceNetTerm` in the explicit close path.

This **does not** qualify native packet effects, forced termination, reboot persistence or Wi-Fi/Ethernet physical switchover. It is described in [network recovery audit](NETWORK_INTERFACE_AND_ROUTE_RECOVERY_AUDIT_2026-11-29.md).

## Typed ABI evidence update — 2026-11-27

A second independent public source was reviewed: [AnyPS5 libSceNet Net.hpp](https://github.com/boykopovar/AnyPS5/blob/fdf873a7d2a6603333d846c1d84b34a4281a9e4b/core/libs/prx/libSceNet/include/Net.hpp) and its [libSceNet reverse-engineering debt notes](https://github.com/boykopovar/AnyPS5/blob/fdf873a7d2a6603333d846c1d84b34a4281a9e4b/docs/dev/debt/libSceNet.md). This is stronger evidence than untyped SDK stubs, but it is still reverse-engineered public evidence rather than a firmware-13.60 hardware contract.

Recovered prototypes relevant to nanoFirewall include:

```c
int sceNetConfigGetDefaultRoute(uint32_t *gateway);
int sceNetConfigDelDefaultRoute(void);
int sceNetConfigSetDefaultRoute(const uint32_t *gateway);
int sceNetConfigGetDefaultRoute6(NetIpv6Address *gateway);
int sceNetConfigDelDefaultRoute6(void);
int sceNetConfigSetDefaultRoute6(int interfaceId,
                                 const NetIpv6Address *gateway);
int sceNetConfigAddRoute(const uint32_t *destination,
                         const uint32_t *gateway,
                         const uint32_t *netmask,
                         int hostRoute);
int sceNetConfigAddRouteWithInterface(int interfaceId,
                                      const uint32_t *destination,
                                      const uint32_t *gateway,
                                      const uint32_t *netmask,
                                      int hostRoute);
int sceNetConfigDelRoute(const uint32_t *destination,
                         const uint32_t *gateway,
                         const uint32_t *netmask);
int sceNetConfigAddRoute6(const NetIpv6Address *destination,
                          const NetIpv6Address *gateway,
                          uint8_t prefixLength);
int sceNetConfigDelRoute6(const NetIpv6Address *destination,
                          uint8_t prefixLength);
NetRouteInfo *sceNetAllocateAllRouteInfo(int32_t interfaceId, int32_t *count);
NetRouteInfo *sceNetAllocateAllRouteInfo6(int32_t interfaceId, int32_t *count);
int sceNetSysctl(const int *name, uint32_t nameLength,
                 void *oldValue, size_t *oldSize,
                 const void *newValue, size_t newSize);
```

AnyPS5's notes specifically state that `sceNetSysctl` follows the FreeBSD sysctl argument list and that `sceNetConfigGetDefaultRoute` has been read from a console module. They also explicitly warn that the PS5 `NetRouteInfo` record layout/stride remains unresolved and still needs module disassembly plus a payload probe. Therefore nanoFirewall must **not** parse `sceNetAllocateAllRouteInfo*` yet.

### Confidence classification

| Item | Confidence | Use now |
| --- | --- | --- |
| Function names / exports | High (PS5 SDK + independent source) | Build-time inventory |
| `sceNetConfigDelDefaultRoute(void)` / v6 no-arg shape | Medium-high public RE evidence | Compile-only backend prototype; no execution yet |
| IPv4 route add/del pointer arguments | Medium-high public RE evidence | Host model only |
| `sceNetSysctl` FreeBSD-like signature | Medium-high public RE evidence | Candidate read-only console probe |
| `NetIpv6Address` = 16 bytes | Medium-high | Compile-time assertions in future typed adapter |
| PS5 `NetRouteInfo` layout | Unknown | **Do not use** |
| Required auth / permissions on 13.60 | Unknown | Hardware probe required |
| Mutation semantics / DHCP-RA recreation on 13.60 | Unknown | Hardware qualification required |

This evidence narrows the first hardware test to read-only runtime validation and avoids guessing the mutator ABI.


### Restoration implication

The public RE source also exposes `sceNetConfigSetDefaultRoute(const uint32_t*)` and `sceNetConfigSetDefaultRoute6(int, const NetIpv6Address*)`. The current offline backend therefore captures the raw default gateway **before** deletion, stores it in a non-logged opaque restoration token, and requires explicit restoration. IPv6 additionally retains a **Sony native interfaceId**, not the PF_ROUTE `rtm_index`, because the recovered setter takes Sony's interface namespace. Native return-code normalization remains deliberately unimplemented until a read-only 13.60 probe establishes actual behavior.


## Return-value evidence and deliberate non-assumption — 2026-11-27

[AnyPS5 Export.cpp](https://github.com/boykopovar/AnyPS5/blob/fdf873a7d2a6603333d846c1d84b34a4281a9e4b/core/libs/prx/libSceNet/Export.cpp) provides useful modeled behavior for the IPv4 getter:

- `sceNetConfigGetDefaultRoute(uint32_t*)` checks network initialization first.
- Its modeled success return is **1**, not 0.
- No route is modeled as `NET_CONFIG_ERROR_NO_ROUTE = 0x8041130C`.
- Its local `fail(err)` returns `NET_ERROR_BASE | err`; with `NET_ENOTINIT = 200`, the modeled not-initialized result is `0x804101C8`.
- An unreadable guest output pointer is modeled through the network error family.

This is especially important because the same AnyPS5 file still marks `sceNetConfigSetDefaultRoute*` and `sceNetConfigDelDefaultRoute*` as **NotImplemented** and currently returns 0 from those stubs. Therefore **0 from those emulator stubs is not evidence that the real console mutators use 0 as their success result**.

### Consequence for nanoFirewall

The production Sony adapter does not hard-code a generic `rc == 0` success rule. It is implemented behind the firmware qualification gate and normalizes each native operation only against the hardware-qualified ABI profile. Until read-only/mutation evidence exists on firmware 13.60, live route mutation remains disabled.

The first hardware probe should record only sanitized operation/result metadata (function present, raw return code, route-present yes/no, no gateway/address bytes) and compare the read-only getter with an independent PF_ROUTE snapshot. Mutators are a separate, later gate.


## Interface identity namespaces — 2026-11-27

Public libSceNet research distinguishes Sony's small `interfaceId` namespace from the kernel/host interface index. AnyPS5 documents `sceNetGetNameToIndex(uint32_t interfaceId)` as converting a Sony interface id through the same name table used by `sceNetGetIfName`; a payload on firmware 11.60 reportedly obtained a concrete route/host index from Sony id 0. The exact mapping on firmware 13.60 is still unmeasured for this project.

Therefore nanoFirewall now models three separate values:

1. configured interface **name** (for example an observed `eth0`, never blindly assumed);
2. Sony native **interfaceId** used by libSceNet setters;
3. PF_ROUTE **rtm_index** used by route snapshots.

The offline identity layer requires a one-to-one mapping. Duplicate names, duplicate Sony ids, duplicate route indices or a missing mapping fail closed. The IPv6 restoration backend refuses to delete a default route unless `rtm_index -> Sony interfaceId` has been explicitly resolved.

References: [AnyPS5 interface-id notes](https://github.com/boykopovar/AnyPS5/blob/fdf873a7d2a6603333d846c1d84b34a4281a9e4b/docs/dev/debt/libSceNet.md) and [Net exports](https://github.com/boykopovar/AnyPS5/blob/fdf873a7d2a6603333d846c1d84b34a4281a9e4b/core/libs/prx/libSceNet/Export.cpp).

## Boot identity evidence for nanoSuite status

Independent public measurements report that a payload process on firmware **13.60 and 11.60** can read `sysctl {CTL_KERN, KERN_BOOTTIME}` as a stable 16-byte `struct timeval`. nanoFirewall uses that as the boot identity for the implemented resident status contract; the read-only diagnostic intentionally performs no status-file publication.

Reference: [AnyPS5 kern.boottime measurement](https://github.com/boykopovar/AnyPS5/blob/f2cfdecbe3b3a9585391e74d0742035dba2a0092/docs/dev/debt/changes/docs-libkernel-kern-boottime-console-1160.md).


## Manual read-only calibration ELF

`nanofirewall-calibration.elf` is built separately from the aggregate diagnostic. It dynamically resolves only `sceNetInit`, `sceNetTerm`, `sceNetConfigGetDefaultRoute` and `sceNetConfigGetDefaultRoute6`, logs raw return codes plus a boolean indicating whether sentinel output bytes changed, and never logs gateway contents. It also scans Sony interface IDs `0..9` through the read-only `sceNetGetNameToIndex` export and records only the raw integer result, so the first hardware run can compare Sony's interface namespace with the PF_ROUTE indices from the aggregate diagnostic. CI rejects route-mutator imports or string references in this ELF. It is **manual-only, not for autoload**, and still needs firmware 13.60 hardware execution before getter ABI/return semantics are considered measured.


## FIB/routing-domain evidence

The PS5 SDK ships FreeBSD 11.4-era networking headers. FreeBSD 11.4 `netstat` reads `net.fibs` and requests a route dump with a seven-element MIB `{CTL_NET, PF_ROUTE, 0, af, NET_RT_DUMP, 0, fibnum}`. The previous diagnostic used the six-element generic form and therefore could not establish complete multi-FIB coverage. The diagnostic now reads `net.fibs` through `sysctlbyname`; only an exact count of one is considered eligible for the current strict model, and the route dump explicitly supplies FIB 0 as the seventh MIB element. Unknown or multiple FIBs are reported and route-isolation qualification stops. This remains read-only evidence and still requires execution on firmware 13.60.

Reference: FreeBSD 11.4 `usr.bin/netstat/route.c` and the `net.fibs`/setfib contract.


## Independent libSceNet contract evidence

Independent AnyPS5 reverse-engineering provides useful **cross-checks**, not firmware-13.60 qualification:

- `sceNetConfigGetDefaultRoute(uint32_t *gateway)` is typed as a one-pointer IPv4 getter. Its libSceNet module reading records `0x804101C8` before initialization, `0x8041130C` with the output untouched when no route exists, and **return value 1 after writing the gateway dword**. Therefore a generic `0 == success` adapter would be wrong for this getter. nanoFirewall's calibration intentionally records the raw value instead of interpreting it.
- `sceNetConfigSetDefaultRoute(const uint32_t *gateway)` and `sceNetConfigDelDefaultRoute(void)` have recovered typed declarations, but AnyPS5 still marks their behavior unimplemented/unmeasured.
- IPv6 typed declarations are `sceNetConfigGetDefaultRoute6(NetIpv6Address *gateway)`, `sceNetConfigDelDefaultRoute6(void)`, and `sceNetConfigSetDefaultRoute6(int interfaceId, const NetIpv6Address *gateway)`; their console behavior remains unmeasured there.
- AnyPS5 also records a real PS5 11.60 payload result for `sceNetGetNameToIndex(0)`: a positive route/interface index was returned both before and after `sceNetInit`. This supports treating Sony interface ID 0 as valid while keeping route/ifindex 0 as the failure sentinel. It is not evidence for 13.60.

Sources: AnyPS5 `core/libs/prx/libSceNet/include/Net.hpp`, `docs/dev/debt/libSceNet.md`, and `core/libs/tests/GuestSceNet.cpp`. These observations reduce ABI uncertainty but **do not authorize route mutation**. The first firmware-13.60 step remains the manual read-only calibration.


## Mutation activation gate

Current source has a portable `native_abi_gate` that deliberately keeps the Sony mutation backend disabled until a **complete hardware-qualified firmware 13.60 ABI profile** exists. The profile must carry exact measured success return values for `sceNetInit`, `sceNetTerm`, and IPv4/IPv6 Get/Del/Set default-route operations. Partial read-only calibration, guessed `0 == success`, evidence from another firmware, or a profile with any unknown operation fails the gate. No current repository file contains a qualified 13.60 mutation profile.


## Resident adapter implementation boundary — 2026-11-27

The production-side Sony adapter now exists in `src/sony_adapter.c`, but it is not an activation shortcut:

- it opens `libSceNet.sprx` dynamically only after `nf_qualification_allows_mutation()`;
- it resolves `sceNetInit`, `sceNetTerm`, the six default-route Get/Del/Set functions and `sceNetGetNameToIndex`;
- it compares every native result to the exact hardware-qualified `native_abi_gate` profile rather than assuming zero;
- it refuses route operations unless the Sony network lifecycle is initialized;
- IPv6 restoration requires a unique PF_ROUTE-index → Sony-interfaceId mapping;
- clean adapter shutdown requires the measured `sceNetTerm` success result.

The v1 native ABI schema is therefore **eight operations**, not six: Init, Term, and Get/Del/Set for each address family.

The broader `qualification_gate` embeds that native ABI profile and additionally requires exact running firmware, route snapshot, interface mapping, mutation and restoration evidence. The checked-in profile targets 13.60 but has zero enabling capabilities/evidence, so the resident candidate cannot bind this adapter.

## Actual firmware identity

The resident candidate calls the SDK's `kernel_get_fw_version()` and decodes the packed BCD software version at runtime. A build produced for the 13.60 project is not treated as evidence that the console itself is 13.60.

## Manual mutation bridge

`nanofirewall-mutation-probe-locked.elf` is separate from the resident adapter. It exists only to measure the unknown Del/Set effects/raw results under external WAN containment after read-only calibration has been reviewed. Its checked-in read-only evidence profile is disabled, it requires a one-shot arm file that is consumed before mutation, it restores IPv4 before attempting IPv6, and it is excluded from install packaging.

This manual bridge is the mechanism by which hardware observations become a future production ABI profile; it is never itself the production firewall.


### Staged lifecycle qualification

The read-only calibration and mutation probe deliberately split lifecycle evidence. Read-only calibration must establish a recognized `sceNetInit` result plus getter/interface evidence before any mutation probe can be armed. It does **not** require a previously known `sceNetTerm` success value. Once Init has matched the reviewed read-only profile, the one-shot mutation probe can safely perform its balanced `sceNetTerm` call and record that raw result together with Del/Set effects. The production native ABI gate still requires all eight operations; only the *probe prerequisite* is staged to avoid circularity.


## Selective libSceNet route qualification — 2026-11-30

The prior PF_ROUTE selective backend is now retained as a strict historical
orphan/collision preflight, not as the active selective enforcement path.
Firmware 13.60 showed that PF_ROUTE reject entries can block payload-local
send probes without establishing Settings-process coverage.

The libSceNet selective candidate resolves the typed public-research exports
sceNetConfigAddRouteWithInterface, sceNetConfigDelRoute,
sceNetConfigAddRoute6, sceNetConfigDelRoute6, sceNetConfigGetDefaultRoute and
sceNetGetNameToIndex. No raw native return code is accepted as success.
Instead, one IPv4 and one IPv6 host route are added and removed before mass
activation, with PF_ROUTE readback and a send->reject->send transition
required around each mutation.

For IPv4, the final integer is not interpreted as a reject flag. Public
typed signatures call it hostRoute, and independent Sony implementation
evidence constructs the host-route bit when it is non-zero. nanoFirewall
therefore uses hostRoute=1 only for /32 and 0 for network prefixes.

The IPv4 deny route is bound to the currently mapped Sony interface with
127.0.0.1 as its gateway. Admission requires one reversible hardware sample:
independent PF_ROUTE readback must show the expected interface and
RTF_GATEWAY/RTF_STATIC shape, the gateway must be loopback, send must change
from success to a routing rejection, native deletion must remove the exact
route, and sending must recover. The current WAN gateway is retained only as
topology evidence; it is never used as the deny-route gateway.

IPv6 has no recovered reject-flag argument. The candidate therefore uses the
typed add-route6 API with ::1 as gateway and admits it only if independent
readback shows the loopback-gateway route and the sample send transitions to a
routing rejection, followed by clean deletion and restored sending.


## Global selective IPv4 route candidate — 2026-11-30

Hardware dc26c942 established that sceNetConfigAddRouteWithInterface plus a
loopback gateway is non-blocking on firmware 13.60: the native call returned,
but readback shape mismatched and the packet probe remained sendable. The
backend now treats that strategy as disproven.

The follow-up uses the typed sceNetConfigAddRoute(destination, gateway,
netmask, hostRoute) export with gateway 127.0.0.1. The expected PF_ROUTE owner
is lo0, not wlan0/eth0. hostRoute remains 1 only for /32 and 0 for network
prefixes. The strategy is admitted only by a reversible one-address hardware
transition; raw return codes never authorize mass installation.
