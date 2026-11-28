# nanoFirewall policy modes

nanoFirewall has three user-facing profiles plus a development-only observe mode.

## 1. NO INTERNET

`mode=no_internet`

Default WAN policy: **deny**. Explicitly proven LAN remains reachable. This is the intended safest autoload profile after hardware qualification. It does not rely on domain or IP blocklists.

## 2. BLOCK INTERNET EXCEPT

`mode=block_internet_except`

Default WAN policy: **deny**. `[allowlist]` accepts repeated `domain=...` and canonical `cidr=...` entries. Exact domains can populate a TTL-backed dynamic address set; wildcard domains additionally require DNS observation. CIDRs are direct L3 policy. Advanced protocol/port/interface rules remain available through `mode=rules`.

A website/domain is never frozen into one permanent IP because CDNs, DNS rotation and shared IPs change. The selective-policy core keeps DNS-backed addresses TTL-bound and requires explicit backend capabilities (`DYNAMIC_DNS_SET`, plus `DNS_OBSERVATION` for wildcards). If those capabilities are unavailable, activation fails closed.

## 3. ALLOW INTERNET EXCEPT

`mode=allow_internet_except`

Default WAN policy: **allow**. `[denylist]` accepts repeated `domain=...` and `cidr=...` entries. Domain blocking is paired with nanoDNS-Encore; CIDRs remain direct L3 exclusions.

The profile value:

`companion_dns_profile=nanodns4096`

means nanoSuite must pair the firewall policy with nanoDNS-Encore's `nanodns4096.ini`. The checked-in `profiles/allow-internet-except-nanodns4096.ini` mirrors all **1,719** override masks in order and records the nanoDNS source blob SHA. It does **not** turn hostnames into permanent static IPs.

Current source reference:
- repository: `niakw/nanoDNS-Encore`
- file: `nanodns4096.ini`
- source SHA: recorded in the generated profile header and refreshed automatically by the weekly intelligence workflow
- profile header: 1,719 override entries, capacity target 4,096.

nanoDNS owns domain matching. nanoFirewall owns IP/CIDR/protocol/port/interface enforcement. This preserves the value of both components and blocks direct-IP bypasses only when an IP rule or default policy covers them.

## Advanced rules

`mode=rules` remains available for explicit ordered rules. First matching rule wins, then `default_in` / `default_out`.

Example:

```ini
[firewall]
mode=rules
default_in=deny
default_out=allow

[rules]
rule=deny,out,ipv4,tcp,*,*,203.0.113.0/24,443,*
rule=deny,out,ipv6,any,*,*,2001:db8::/32,*,*
```

The portable engine supports up to 4,096 dynamically allocated rules and a bounded 256 KiB INI. A backend must advertise every capability required by a policy; unsupported rules are rejected fail-closed rather than partially applied.


## INI list syntax

Selective profiles accept repeated entries such as:

```ini
[allowlist]
domain=google.com
domain=*.wikipedia.org
cidr=1.1.1.1/32

[denylist]
domain=*playstation*
domain=*.sony.com
cidr=203.0.113.0/24
```

Domain patterns are normalized to lowercase, deduplicated and bounded to 4,096 entries. The accepted v1 subset matches the current extended nanoDNS inventory: exact hostnames plus `*` wildcards. URLs, paths, a bare global `*`, malformed names and normalized duplicates are rejected.

`tools/import_nanodns_profile.py` deterministically imports the `[overrides]` section of nanoDNS, accepts only `0.0.0.0` block targets, preserves ordering, and refuses unsupported or duplicate masks. The synchronized profile records the current nanoDNS source blob/content hashes in its generated header and contains exactly 1,719 `domain=` entries. The weekly intelligence workflow refreshes that provenance before rebuilding CIDR/DNS-observation profiles.

## Current enforcement boundary

The policy model, parser, rule engine, backend capability compiler, TTL-backed DNS address set and materializer are implemented. **Current `main` still refuses selective modes in the resident payload until a selective PS5 backend is hardware-qualified.** They can never silently fall through to `NO_INTERNET`.

`nanofirewall-ipfw-probe.elf` is a read-only console capability probe for that backend decision. It does not install or remove rules.

## Installed split configuration

The package contains nanofirewall.ini (global mode, companion and timing), allowlist.ini (only [allowlist]) and denylist.ini (only [denylist]). The runtime opens only the list for the selected selective mode; missing, empty, mismatched or malformed selected lists are rejected. no_internet and observe do not load a sidecar. Advanced rules stay inline in the global file. The shipped candidate selects allow_internet_except with qualification_observe=1: it parses the selected policy, reports its counts and then performs explicitly read-only diagnostics. This is NOT enforcement. Setting qualification_observe=0 does not bypass the existing hardware qualification gate. The denylist source includes weekly consensus IP observations with possible shared CDN collateral blocking. The allowlist source is the existing basic web/search profile; users must customize it and configure their actual trusted interface before default-deny operation.

The basic-web allowlist includes the two configured IPv4 public DNS upstream endpoints as exact host routes; no provider ranges are added. The installed files are generated from the checked-in profiles at packaging time; refreshing the GitHub data does not automatically replace existing files on a console.

## Domain-only installed lists (migration)
Installed sidecars now contain only domain= entries; the two bundled domain-IP databases preserve concrete DNS name -> address and explicit Sony/PlayStation selector -> BGP prefix relationships. The resident loads and matches the selected local database before packet-runtime startup, without a network request. Deleting a domain removes its contribution unless another enabled selector matches it. Only multi-resolver DNS observations are seeded. Sony BGP prefixes use explicit selectors, not inferred DNS ownership. The legacy mixed profiles remain generator inputs, not installed lists. Local custom persistence, independent PS5 discovery, verified remote replacement after first enforcement and hardware qualification remain open. The allow database needs its first separate weekly collection; do not mistake an empty seed for complete coverage.

Allow DNS observations use exact roots plus explicit matching web host seeds; a root with no usable DNS answer does not mean the wildcard can be enumerated. Missing consensus names are reported and never converted into broad IP grants.

Local personalized files allow-custom-ip.db and deny-custom-ip.db are initialized only if absent. They are deliberately not overwritten by package installation. Exact custom names without a bundled observation are scheduled for independent dual-resolver A/AAAA discovery only after a successful initial IPFW transaction. DNS work runs in a bounded separate thread, and cached addresses are persisted after a successful subsequent rules transaction. Cache entries are re-matched by exact name at next launch and expire by TTL; unknown wildcard patterns cannot be enumerated by DNS. Shared-IP false positives and actual PS5 packet return-path/firmware behavior remain qualification concerns. The remote HTTPS updater is not implemented by this migration.

### Startup remote update candidate
After verified local packet enforcement, a separate worker checks the small GitHub TSV manifest, compares size AND SHA-256, downloads only the selected base when changed, validates the full bytes, then re-materializes current selectors. The resident applies and verifies the candidate via IPFW staging/swap before atomically persisting the base; on write failure it attempts to restore the previous policy. The custom caches and text lists are never replaced by this operation. HTTPS native transport uses a fixed raw.githubusercontent.com origin, no proxy or redirects, explicit CA roots and strict verification flags, bounded response sizes and timeouts. The exact PS5 13.60 TLS contract is NOT qualified: checked-in https_evidence_id=0 prevents any remote request. Negative hostname/expired/untrusted-certificate tests and actual packet return path must pass before enabling it. No network exception is installed for GitHub; default-deny mode keeps the local base if GitHub is not already reachable. No Internet mode performs no check. Native sources: ps-payload-dev/sdk sample http_get at b70ef546790a289c29f5c949c333254092576bf9, Alembic HTTPS at dd9bc940578f1a347e446d6a7c95c1aca0b035b4; TLS flags remain candidate, not verified Sony 13.60 ABI evidence.
