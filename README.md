<div align="center">

# nanoFirewall Encore
### Native PS5 network firewall · IPv4 + IPv6 · Firmware 13.60

**Control where your console connects. Keep your local network. Make every policy auditable.**

[![PS5 firmware](https://img.shields.io/badge/PS5-13.60-394965)](docs/HARDWARE_FINAL_GATE.md)
[![Build](https://github.com/niakw/nanoFIREWALL-Encore/actions/workflows/diagnostic.yml/badge.svg)](https://github.com/niakw/nanoFIREWALL-Encore/actions/workflows/diagnostic.yml)
[![Release status](https://img.shields.io/badge/Stable-v0.1.3-blue)](https://github.com/niakw/nanoFIREWALL-Encore/releases/tag/v0.1.3)

**Get started:** [**Download nanoFirewall**](https://github.com/niakw/nanoFIREWALL-Encore/releases/latest) · [**Install on PS5**](docs/INSTALL.md) · [**Choose a firewall mode**](#choose-a-mode)

**Manage & customize:** [Firewall rules](docs/POLICY_MODES.md) · [Payload Manager updates](docs/PAYLOAD_MANAGER_MIGRATION.md) · [Add nanoDNS protection](#add-a-second-layer-with-nanodns-encore)

</div>

---

> **Recommended for the most comprehensive network protection: nanoFirewall Encore + [nanoDNS-Encore](https://github.com/niakw/nanoDNS-Encore).** Combine packet/routing controls with an independent DNS filtering layer for defense in depth. Neither layer guarantees complete network isolation on its own or in combination.

## Your console. Your network rules.

**nanoFirewall Encore** is a standalone native network policy engine for an exploited PlayStation 5. It brings together **IPv4/IPv6 IPFW packet rules**, an independent **no-Internet route-containment layer**, and a live inventory of the console's network interfaces.

It is built to give console owners a choice: prevent ordinary WAN access, deny selected Internet destinations, allow only selected destinations, or inspect the network without changing it. It does **not** require nanoDNS to run, and it does **not** patch the kernel to implement its route guard.

> **Current release boundary:** firmware **13.60**. Console runs now validate the manual `no_internet` path and the current `allow_internet_except` native-selective path. The latter recovered inherited stale routes, removed both WAN defaults, installed owned `/1 + /1` IPv4 transport plus 5,478 more-specific loopback deny routes, proved a send-success → `ENETUNREACH` transition, and remained resident under reconciliation. This is **not** a global zero-leak or all-IPFW-path certification: `block_internet_except`, independent external packet capture, boot-time autoload lifecycle, physical interface switchover and other firmware versions remain outside the qualified scope. The package never edits autoload automatically.

## Release update · v0.1.3 · firmware 13.60

This release adds self-contained installation resources in the ELF, verified offline IP/database safeguards, safer recovery from malformed configuration, PS5 startup notifications, and a shared **official stable release** Payload Manager catalog for nanoDNS + nanoFirewall. Firmware-13.60 hardware logs validate the startup and native-selective route path after a directory-bootstrap fallback. Complete shutdown, rest mode and controller wake remain unqualified. See [detailed changes](docs/releases/v0.1.3.md), [French notes](docs/releases/v0.1.3.fr.md) and [repository/autoload migration](docs/PAYLOAD_MANAGER_MIGRATION.md) / [en français](docs/PAYLOAD_MANAGER_MIGRATION.fr.md).

## Standalone ELF and installation ZIP

The release ELF embeds the nine canonical non-executable resources also found in the ZIP and never silently replaces personalized files. **On the tested PS5 13.60**, directory-descriptor bootstrap returned errno 3; if a genuine /data/nanofirewall directory and fully validated existing policy are available, the fallback safely continues with that configuration instead of aborting or changing the mode. **Use the full release ZIP for clean first installs, because ELF-only first-install support remains unverified on this console.** **Unreleased development on `main`:** a PS5-compatible absolute-path bootstrap and interrupted-install recovery have been implemented for the *next* candidate; this is not in v0.1.3 and is not yet hardware-validated. [Development details](docs/ELF_FIRST_INSTALL_COMPAT.md). The release ZIP and matching standalone ELF use exactly the same bytes; the separate development ELF on main is not the automatic stable-update channel.

## Firmware compatibility & community testing

**v0.1.1 has been validated on a real PS5 running firmware 13.60.** Other firmware versions are **not claimed compatible or qualified yet**, but test reports from other exploitable/jailbroken PS5 firmware versions are very welcome.

If you test another firmware, please open an issue and include:

- exact PS5 firmware version;
- nanoFirewall mode used;
- whether the payload was launched manually or through autoload;
- active network interface if known;
- `nanofirewall.log` and `nanofirewall.prev.log`;
- `status.bin` when available;
- the observed result: resident stays alive, target blocked/not blocked, clean shutdown/restart behavior.

A successful report on another firmware is useful evidence, but it does not automatically make that firmware qualified until the relevant route, packet-effect and shutdown checks have been reviewed.

## What it offers

| Feature | What it does |
|---|---|
| **No Internet** | Combines IPFW policy with removal of observed IPv4 and IPv6 default routes, without disabling the entire Wi-Fi/Ethernet interface |
| **Selective blocklist** | Allows ordinary IPv4 Internet routing except selected destinations; on firmware 13.60 the validated authority is the native libSceNet route path: defaultless baseline, owned `/1 + /1` transport, more-specific loopback deny routes, PF_ROUTE readback and packet-effect transition proof. IPv6 remains fail-closed when its selective deny primitive is not qualified. |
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
    P --> S["Native selective routes<br/>allow_internet_except · validated 13.60 path"]
    B -. "Packets that traverse the IPFW hook" .-> F
    B --> RT["Kernel routing table"]
    F -. "Packet verdicts where intercepted" .-> RT
    S -. "Owned loopback-gateway CIDRs + readback + probe" .-> RT
    R -. "Remove / recheck / restore defaults" .-> RT
    RT --> N["LAN / Internet"]
    D["nanoDNS Encore (optional)<br/>Hostname / DNS-answer layer"] -. "DNS requests handled by nanoDNS" .-> B

    classDef engine fill:#e5edf8,stroke:#4c6b93,color:#15283e
    classDef guard fill:#f0ece4,stroke:#ad823f,color:#3b2a19
    class P,F engine
    class R guard
```

**Multiple enforcement layers:** IPFW still stages and readbacks the packet-rule plan, but the validated firmware-13.60 `allow_internet_except` authority is the independent native route path. nanoFirewall removes ordinary `/0` defaults, installs owned IPv4 `/1 + /1` carriers through the captured WAN gateway, installs more-specific deny routes through loopback, and proves packet effect before publishing `NATIVE_SELECTIVE_V1`. The route guard does **not** destroy `wlan0`, `wlan1` or `eth0`. IPFW global interception remains a separate, narrower qualification question.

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
block_wan=true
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

### WAN routing compatibility (`block_wan`)

Default: `true` (legacy behavior). In `allow_internet_except`, `false` preserves native WAN routes by skipping the existing selective route-rewrite fallback. Packet-policy behavior and its qualification requirements are unchanged. `no_internet` always uses its existing isolation path even when `block_wan=false`. Other modes are unchanged.

WAN route changes can interfere with legitimate online license verification and prevent a game from starting. Preserving native routes may improve compatibility, but does not guarantee successful verification; use the official PlayStation license and connectivity procedures when required. On firmware without qualified packet interception, route preservation also means no verified WAN isolation. Do not treat a successful startup as proof of filtering or privacy.

**Recommendation:** If you set `block_wan=false`, keep [nanoDNS-Encore](https://github.com/niakw/nanoDNS-Encore) active if you want to retain an independent DNS filtering layer. DNS filtering is not a substitute for packet-level isolation.

**A full console restart is required after changing this option.** It is read only at startup; changing it does not restore routes left by an interrupted older session. Do not autoload while power lifecycle qualification is open.

## Safe startup and shutdown

```text
Startup
  → Read-only interface + IPv4/IPv6 route census
  → Validate IPFW baseline, stage rules and verify readback
  → allow_internet_except: recover prior-generation owned native routes
  → Capture WAN default, remove /0, install owned IPv4 /1 + /1 carriers
  → Install more-specific loopback deny routes and verify readback
  → Require send-success → send-rejected packet-effect transition
  → Remain resident and reconcile recreated defaults / interface changes

Clean stop
  → Stop and drain the update worker
  → Remove owned /1 carriers while IPFW is still active
  → Remove owned selective deny routes while no general WAN transit exists
  → Restore captured WAN default route(s) and verify interface/gateway identity
  → Close route guard only after no recovery obligation remains
  → Disable/restore managed IPFW hooks and sets last
  → Remove status.bin on process exit
```

If any native mutation or restoration becomes ambiguous, nanoFirewall **does not continue a best-effort fail-open cleanup**. It retains the remaining network/firewall state where possible, refuses destructive native teardown, and reports reboot/network reset required. Clean-shutdown ordering is locked by host contract tests.

## Recommended boot chain

For user-managed automatic startup, use **[PS5 WebKit Autoloader](https://github.com/itsPLK/ps5-webkit-autoloader)** together with **[Payload Manager](https://github.com/itsPLK/ps5-payload-manager)**. This boot-time lifecycle is a deployment option, not part of the current console qualification.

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

## Install the current package

**Custom Payload Manager catalog:** The [shared Encore catalog](payloads/payloads.json) lists both nanoFirewall-Encore and nanoDNS-Encore and installs the **latest stable release ELFs** verified by SHA-256. To enable source-managed future updates, add its raw JSON URL in Payload Manager → **Manage Sources** and follow the [safe local-to-repo migration guide](docs/PAYLOAD_MANAGER_MIGRATION.md) ([français](docs/PAYLOAD_MANAGER_MIGRATION.fr.md)). See [catalog usage](payloads/README.md) or [the direct links included with each installer](link-payload-custom-repo.md) before changing autoload. The standalone `payloads/nanofirewall.elf` on `main` is a **development build**, not the stable automatic-update asset. The catalog's `icons.json` provides the app icons.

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

Back up personalized INIs and databases, stop the old instance cleanly and extract at the console filesystem root. The **validated 13.60 evidence is for manual launch**. User-managed Payload Manager autoload is supported as a deployment option but is not itself part of that console qualification. Keep nanoFirewall first if you enable it. The package does **not** edit `autoload.txt`, install nanoDNS or include qualification probes. See [installation](docs/INSTALL.md) and [package contract](docs/PACKAGING.md).

## Verified observations vs. open tests

| Evidence | Status |
|---|---|
| Firmware 13.60: manual `no_internet` blocks PlayStation page by observed route removal | **User-observed** |
| Firmware 13.60: current `allow_internet_except` blocks the tested PlayStation page | **Validated in v0.1.1**; native selective packet-effect transition reached `ENETUNREACH`, 5,478 deny routes read back, resident reconciliation remained active |
| Linux host contract/fault tests + pinned SDK native build | **CI tested**; see workflow |
| Recreated default route on changed `wlan0`/`wlan1`/`eth0` interface | **Code/host tested**; not reproduced on console |
| `block_internet_except`, prolonged rest/resume, independent external packet capture | **Not console-qualified** |

For the exact proof boundaries see [network recovery audit](docs/NETWORK_INTERFACE_AND_ROUTE_RECOVERY_AUDIT_2026-11-29.md), [security model](SECURITY.md) and [hardware release gate](docs/HARDWARE_FINAL_GATE.md).

## Build and contribute

**Technical documentation:** [Network architecture](docs/ARCHITECTURE.md) · [Security & recovery](SECURITY.md) · [Validation plan](docs/TEST_PLAN.md) · [Hardware qualification](docs/HARDWARE_FINAL_GATE.md).

With the pinned [PS5 SDK](docs/NATIVE_API_AUDIT.md):

```sh
export PS5_PAYLOAD_SDK=/path/to/installed/sdk
make clean all
python3 -m unittest discover -s tests -v
```

Source code, test fixtures, and IP intelligence are organized to keep network mutations reviewable and the runtime compatible with standalone deployment. See [architecture](docs/ARCHITECTURE.md), [contributing](CONTRIBUTING.md), [IP intelligence](intel/README.md) and [security reporting](SECURITY.md).

**Independent, experimental PS5 homebrew.** No affiliation with Sony Interactive Entertainment, PlayStation or any console manufacturer. Firmware 13.60 has scoped console evidence for `no_internet` and the native-selective `allow_internet_except` path; **no global zero-leak, all-IPFW-path, autoload-lifecycle or cross-firmware guarantee is claimed**. Use only on systems you control.
