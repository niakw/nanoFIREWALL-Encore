# Hardware final gate — firmware 13.60

This is the only remaining qualification boundary after the offline/software gates. **Do not skip stages and do not autoload any current artifact.**

## Stage 0 — external containment

Before any console probe, enforce WAN denial independently of the PS5 payload. Preserve only the LAN path required to deliver payloads/collect logs. The first mutation test must not rely on nanoFirewall itself for containment.

Use controlled test endpoints and independent packet capture. Do not probe Sony update/PSN infrastructure.

## Stage 1 — aggregate read-only diagnostic

Run `nanofirewall-diagnostic.elf` manually.

Required evidence:

- real firmware is 13.60;
- `net.fibs == 1`;
- explicit-FIB IPv4 and IPv6 PF_ROUTE dumps parse successfully;
- interface names/route indices are stable enough to identify the intended LAN interface;
- no address/gateway bytes are printed;
- normal exit and shutdown remain healthy.

Failure at this stage stops qualification.

## Stage 2 — read-only native calibration

Run `nanofirewall-calibration.elf` manually, still under external containment.

Record the sanitized raw results for:

- `sceNetInit`;
- `sceNetConfigGetDefaultRoute`;
- `sceNetConfigGetDefaultRoute6`;
- `sceNetGetNameToIndex` scan;
- `sceNetTerm` only when the read-only calibration can safely balance the observed Init result.

No gateway bytes are accepted into evidence.

The output is reviewed and then, in source control, the **mutation-probe read-only profile** may be enabled for that exact evidence set. Its prerequisites are a recognized Init result, both getter results and interface mapping evidence. `sceNetTerm` is intentionally **not** a prerequisite: when its success value is not already known, the one-shot probe measures it after a recognized successful Init. This avoids a circular qualification requirement. This is not yet production qualification.

## Stage 3 — one-shot mutation probe

Only after Stage 2 has been reviewed:

1. compile the probe with the reviewed read-only profile;
2. keep independent WAN denial active;
3. create the exact one-shot arm file documented by the probe;
4. run `nanofirewall-mutation-probe-locked.elf` manually.

The probe consumes the arm file **before** the first mutation. It then:

- proves exactly one IPv4 and one IPv6 default route before mutation;
- reads both gateways without logging them;
- deletes IPv4 default;
- proves IPv4 default absence;
- restores the exact IPv4 gateway;
- proves the same gateway/default route is back;
- resolves a unique PF_ROUTE-index → Sony-interfaceId mapping for IPv6;
- deletes IPv6 default;
- proves IPv6 default absence;
- restores the exact IPv6 gateway with the resolved Sony interfaceId;
- proves the same IPv6 gateway/default route is back;
- records only raw return codes and boolean effects.

If restoration is not proven, **stop immediately** and recover by reboot/network reset while external containment remains active. Do not continue to the other family.

The observed raw results from Stage 2 + Stage 3 together form the eight-operation native ABI profile: Init, Term and IPv4/IPv6 Get/Del/Set.

## Stage 4 — production qualification profile

A production profile may be committed only when all of the following are true for firmware 13.60:

- exact eight-operation native ABI profile complete;
- read-only route snapshot evidence complete;
- interface mapping evidence complete;
- delete and exact restore behavior observed;
- immutable/non-empty evidence identifier assigned.

At that point `nf_qualification_allows_mutation()` may become true for exactly 13.60. It must remain false for all other firmwares.

## Stage 5 — resident strict-mode qualification

With external WAN denial still active, run the resident candidate manually in strict mode.

Required:

- singleton enforcement;
- OBSERVE/strict configuration parsed correctly;
- IPv4 + IPv6 defaults removed;
- fresh snapshot reaches VERIFIED;
- trusted LAN remains reachable;
- no untrusted connected/specific-gateway path is accepted;
- status heartbeat is current/boot-bound;
- DHCP and IPv6 RA route recreation is reconciled;
- duplicate launch fails safely;
- transient observation failure can recover only via a fresh complete snapshot;
- ambiguous mutation remains DEGRADED/COMPROMISED;
- clean SIGTERM performs explicit exact restoration;
- crash test does not silently reopen WAN;
- shutdown/power-on and rest/resume do not regress the console.

## Stage 6 — independent traffic evidence

Remove the external WAN deny only for the controlled capture phase.

From outside the PS5, prove the expected behavior for:

- IPv4 direct-IP TCP;
- IPv4 direct-IP UDP;
- IPv6 direct-IP TCP/UDP where available;
- ordinary DNS;
- TCP DNS;
- alternate public DNS;
- already-open sockets;
- unknown hostnames/cached addresses;
- nanoDNS alone;
- nanoFirewall alone;
- nanoSuite ordering both ways where meaningful.

The v1 release claim is **route-level WAN isolation**. Do not upgrade that wording to “universal packet firewall” unless packet-level evidence actually supports it.

## Stage 7 — release and nanoSuite

Only after Stage 5 + Stage 6:

- add `NF_QUAL_LIFECYCLE`;
- add `NF_QUAL_EXTERNAL_CAPTURE`;
- require `nf_qualification_allows_release() == 1`;
- build the exact standalone candidate ZIP;
- attach a qualification attestation to that exact ZIP SHA-256;
- publish the standalone nanoFirewall release;
- only then may `assemble_suite.py` accept it alongside an independently qualified nanoDNS package.

Packaging, CI and source review never self-certify hardware qualification.
