<div align="center">

# nanoFirewall Encore
### Native PS5 network firewall · IPv4 + IPv6 · Firmware 13.60

**Control where your console connects. Keep your local network. Make every policy auditable.**

[![PS5 firmware](https://img.shields.io/badge/PS5-13.60-394965)](docs/HARDWARE_FINAL_GATE.md)
[![Build](https://github.com/niakw/nanoFIREWALL-Encore/actions/workflows/diagnostic.yml/badge.svg)](https://github.com/niakw/nanoFIREWALL-Encore/actions/workflows/diagnostic.yml)
[![Release status](https://img.shields.io/badge/Status-Manual_preview-orange)](docs/HARDWARE_FINAL_GATE.md)

[**Installation**](docs/INSTALL.md) · [**Network architecture**](docs/ARCHITECTURE.md) · [**Policy modes**](docs/POLICY_MODES.md) · [**Safety & recovery**](SECURITY.md) · [**Validation**](docs/TEST_PLAN.md)

</div>

---

## Your console. Your network rules.

**nanoFirewall Encore** is a standalone native network policy engine for an exploited PlayStation 5. It brings together **IPv4/IPv6 IPFW packet rules**, an independent **no-Internet route-containment layer**, and a live inventory of the console's network interfaces.

It is built to give console owners a choice: prevent ordinary WAN access, deny selected Internet destinations, allow only selected destinations, or inspect the network without changing it. It does **not** require nanoDNS to run, and it does **not** patch the kernel to implement its route guard.

> **Current release boundary:** firmware **13.60**, beta preview, not a fully hardware-qualified security product. Console tests confirmed the PlayStation web page did not load in `no_internet`; selective enforcement is still awaiting the final current-candidate console proof. Complete packet interception, physical Wi-Fi/Ethernet switchover recovery and other firmware versions are not certified. The package **never edits autoload automatically**. Current hardware qualification remains manual; once the hardware gate authorizes autoload, normal installed use is intended to run through a user-managed autoloader/Payload Manager chain.

## First manual beta · v0.1.0-13.60-beta.1

The initial **PS5 13.60 manual preview** packages `no_internet` and `allow_internet_except` separately. They share one native ELF, with an explicit INI-selected mode. **[GitHub beta release and download](https://github.com/niakw/nanoFIREWALL-Encore/releases/tag/v0.1.0-13.60-beta.1)** · [detailed release notes](docs/releases/v0.1.0-13.60-beta.1.md). **This is a prerelease, not a production or autoload certificate.**

## What it offers

| Feature | What it does |
|---|---|
| **No Internet** | Combines IPFW policy with removal of observed IPv4 and IPv6 default routes, without disabling the entire Wi-Fi/Ethernet interface |
| **Selective blocklist** | Allows ordinary Internet routing while loading selected IPv4/IPv6 deny destinations into IPFW; on current unqualified 13.60 the selective enforcement authority also requires owned `PF_ROUTE` `RTF_REJECT` routes with packet-effect proof |
| **Selective allowlist** | Compiles explicit allowed destinations with a default-deny packet policy; **not tested on a real console** |
| **Advanced rules** | Ordered IP/CIDR, direction, TCP/UDP/ICMP, port and optional interface matching |
| **Network awareness** | Inventories Ethernet, Wi-Fi and loopback interfaces; IPv4/IPv6 addresses and `PF_ROUTE` entries before activation |
| **Network switching** | On `no_internet`, rechecks a recreated default gateway even if its owning interface changes |
| **Lifecycle and diagnostics** | Resident state, bounded logs, IPFW counter evidence, explicit shutdown/recovery checks and boot-bound `status.bin` |
| **Prepared IP intelligence** | Off-console domain-to-IP evidence, bounded custom exact-name startup resolution and source-bound NFA1/NFT1 snapshots |

## How nanoFirewall works

```mermaid
flowchart TD
    A["PS5 interfaces<br/>eth0 · wlan0 · wlan1 · lo0"] --> B["IPv4 / IPv6 network stack"]
    I["Read-only startup inventory<br/>getifaddrs + PF_ROUTE"] --> P["nanoFirewall policy engine"]
    P --> F["Native IPFW packet rules<br/>ALLOW / DENY · CIDR · ports"]
    P --> R["Default-route guard<br/>no_internet only"]
    P --> S["Selective reject routes<br/>allow_internet_except · unqualified 13.60"]
    B -. "Packets that traverse the IPFW hook" .-> F
    B --> RT["Kernel routing table"]
    F -. "Packet verdicts where intercepted" .-> RT
    S -. "Owned RTF_REJECT CIDRs + readback + probe" .-> RT
    R -. "Remove / recheck / restore defaults" .-> RT
    RT --> N["LAN / Internet"]
    D["nanoDNS Encore (optional)<br/>Hostname / DNS-answer layer"] -. "DNS requests handled by nanoDNS" .-> B

    classDef engine fill:#e5edf8,stroke:#4c6b93,color:#15283e
    classDef guard fill:#f0ece4,stroke:#ad823f,color:#3b2a19
    class P,F engine
    class R guard
```

**Multiple enforcement layers:** IPFW provides the native packet-rule plan; `no_internet` independently removes ordinary WAN defaults; and on the current manual-unqualified 13.60 selective path, owned `PF_ROUTE` reject routes are required before `allow_internet_except` may report active packet effect. The route guard operates at the routing level and **does not** individually destroy `wlan0`, `wlan1` or `eth0`. The packet backend is not limited to any one named interface; that does not prove every system packet traverses its hook.

All active modes perform read-only network discovery before applying a policy. A topology inventory runs every five seconds. `no_internet` additionally checks default-route recreation at the configured reconciliation interval. Active IPFW rules stay **frozen after activation**; a topology change alone does not install unreviewed new rules.

## Add a second layer with nanoDNS Encore

**Recommended companion:** [**nanoDNS-Encore**](https://github.com/niakw/nanoDNS-Encore).

nanoFirewall works at the **packet and routing** layers. nanoDNS adds a separate **DNS/hostname-policy** layer for DNS questions that are actually directed to it.

| nanoFirewall Encore | nanoDNS Encore |
|---|---|
| IPFW IPv4/IPv6 packet predicates | DNS hostname masks and answers |
| Default-route confinement in `no_internet` | Local filtering of protected DNS requests |
| Can act on direct IP destinations when IPFW matches | Cannot block direct-IP traffic by itself |
| Does not require DNS traffic to function | Does not remove routes or enforce general packet rules |

Using the two can provide **defense in depth**, not an absolute guarantee. Encrypted DNS, alternate resolvers, privileged network paths and unobserved packet paths need separate verification. In `no_internet`, public DNS upstreams are normally unreachable; nanoDNS must tolerate this without reopening WAN. **Both payloads are independent:** there is no hard runtime dependency or shared daemon. For automatic startup, however, the recommended order is **nanoFirewall first, nanoDNS second**, so the packet/routing policy comes up before the DNS companion.

## Choose a mode

```ini
[firewall]
mode=allow_internet_except
debug=1
reconcile_ms=250
```

| Mode | Default effect | Extra policy |
|---|---|---|
| `no_internet` | Default-route WAN isolation + IPFW | Preserves detected local routes where possible |
| `allow_internet_except` | Default packet ALLOW | `denylist.ini` domains and CIDRs projected to IPFW |
| `block_internet_except` | Default packet DENY | `allowlist.ini` destinations; **console-untested** |
| `rules` | User-selected | Ordered protocol, port, direction and interface rules |
| `observe` | Read-only | Routes, interfaces and capability diagnostics |

Domain selectors are materialized into IP addresses **before** activation. A wildcard is not a real-time per-packet hostname filter. CDN IP rotation, shared hosting and stale observations limit exact domain-level isolation; the next database update is adopted only on a **subsequent launch**.

## Safe startup and shutdown

```text
Startup
  → Read-only interface + IPv4/IPv6 route census
  → Validate native IPFW baseline, stage rules and verify readback
  → no_internet: prove routing scope + capture default gateways
  → Remove defaults and independently verify their absence
  → Monitor default-route recreation (no_internet)

Clean stop
  → Stop and drain background update worker
  → no_internet: restore gateway(s) while IPFW is still active
  → Verify exact gateway, interface and routing state
  → Only then disable/restore managed IPFW state
```

**What happens if `no_internet` cannot block?** It explicitly logs `no_internet=NOT_ACTIVE`, does **not** report a verified isolation state and exits the manual admission path. A failure **before** any route mutation can leave the original Internet connection working. If a native mutation or restoration is ambiguous, the backend refuses unsafe further changes, keeps IPFW state where possible and reports **network reset / reboot required**. This is deliberately not a claim that IPFW remains effective after a crash, forced termination or console power loss.

The guard refuses ambiguous **multiple default routes**, **specific routes via other gateways**, unknown default-route interface identity and invalid routing-domain evidence. A successful shutdown/power-on trial was reported for an earlier manually tested configuration; the latest Ethernet/Wi-Fi switch recovery still needs real hardware validation.

## Recommended boot chain — after hardware qualification

Once [the hardware release gate](docs/HARDWARE_FINAL_GATE.md) authorizes autoload, use **[PS5 WebKit Autoloader](https://github.com/itsPLK/ps5-webkit-autoloader)** together with **[Payload Manager](https://github.com/itsPLK/ps5-payload-manager)** for a persistent jailbroken setup.

WebKit Autoloader supports firmware 3.00–13.60 and can launch Payload Manager automatically. nanoFirewall is packaged directly in Payload Manager's local library at:

```text
/data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf
```

After refreshing Payload Manager, add **`local/nanofirewall`** to its **Autoload** list and place it **first**. This is the preferred order because nanoFirewall should establish its available packet/routing policy as early as possible after the exploit/jailbreak and Payload Manager startup, before other resident payloads begin ordinary network activity.

If nanoDNS-Encore is also installed, use:

```text
local/nanofirewall
!1000
local/nanodns
# other resident payloads...
```

The delay is optional and only separates startup. nanoFirewall cannot protect traffic that occurs before the jailbreak/payload-loader stage. Do not configure the same payload in both Payload Manager autoload and a separate WebKit Autoloader `autoload.txt`; keep one startup authority to avoid duplicate launches.

The ZIP itself remains non-invasive: it installs files but does not create, delete or reorder autoload entries. See the complete [installation guide](docs/INSTALL.md) and [autoload contract](docs/AUTOLOAD.md).

## Install the manual preview

The artifact contains a standalone ELF and its INI/sidecars under their installed filesystem paths:

```text
/data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf
/data/nanofirewall/nanofirewall.ini
/data/nanofirewall/allowlist.ini
/data/nanofirewall/denylist.ini
/data/nanofirewall/*-ip.db
/data/nanofirewall/*-official-active.db
/data/nanofirewall/*-active.db
```

Back up personalized INIs and databases, stop the old instance cleanly and extract at the console filesystem root. During current qualification the payload must be launched manually. After the hardware gate is complete, add **`local/nanofirewall`** to Payload Manager autoload and keep it first in the boot sequence. The preview package does **not** edit `autoload.txt`, install nanoDNS or include unsafe qualification probes. See [installation](docs/INSTALL.md) and [package contract](docs/PACKAGING.md).

## Verified observations vs. open tests

| Evidence | Status |
|---|---|
| Firmware 13.60: manual `no_internet` blocks PlayStation page by observed route removal | **User-observed** |
| Firmware 13.60: manual `allow_internet_except` prevents PlayStation page loading | **User-observed**; exact packet-level cause not yet attributed |
| Linux host contract/fault tests + pinned SDK native build | **CI tested**; see workflow |
| Recreated default route on changed `wlan0`/`wlan1`/`eth0` interface | **Code/host tested**; not reproduced on console |
| `block_internet_except`, prolonged rest/resume, independent external packet capture | **Not console-qualified** |

For the exact proof boundaries see [network recovery audit](docs/NETWORK_INTERFACE_AND_ROUTE_RECOVERY_AUDIT_2026-11-29.md), [security model](SECURITY.md) and [hardware release gate](docs/HARDWARE_FINAL_GATE.md).

## Build and contribute

With the pinned [PS5 SDK](docs/NATIVE_API_AUDIT.md):

```sh
export PS5_PAYLOAD_SDK=/path/to/installed/sdk
make clean all
python3 -m unittest discover -s tests -v
```

Source code, test fixtures, and IP intelligence are organized to keep network mutations reviewable and the runtime compatible with standalone deployment. See [architecture](docs/ARCHITECTURE.md), [contributing](CONTRIBUTING.md), [IP intelligence](intel/README.md) and [security reporting](SECURITY.md).

**Independent, experimental PS5 homebrew.** No affiliation with Sony Interactive Entertainment, PlayStation or any console manufacturer. **No hardware-qualified firewall release** or global zero-leak guarantee is claimed. Use only on systems you control.
