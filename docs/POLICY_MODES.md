# nanoFirewall policy modes

nanoFirewall has three user-facing profiles plus a development-only observe mode.

## 1. NO INTERNET

`mode=no_internet`

Default WAN policy: **deny**. Explicitly proven LAN remains reachable. This is the intended safest autoload profile after hardware qualification. It does not rely on domain or IP blocklists.

## 2. BLOCK INTERNET EXCEPT

`mode=block_internet_except`

Default WAN policy: **deny**. Destinations in `[allowlist]` are allowed. The simple list syntax accepts canonical IPv4/IPv6 CIDRs. Advanced protocol/port/interface rules remain available through `mode=rules`.

A website/domain cannot be converted safely into one permanent firewall IP because CDNs, DNS rotation and shared IPs change over time. nanoSuite may combine this mode with a DNS-side allow policy, but firewall permission is still determined by the qualified network backend.

## 3. ALLOW INTERNET EXCEPT

`mode=allow_internet_except`

Default WAN policy: **allow**. Destinations in `[denylist]` are denied. For domain blocking, the recommended companion is nanoDNS-Encore.

The profile value:

`companion_dns_profile=nanodns4096`

means nanoSuite should pair the firewall policy with nanoDNS-Encore's `nanodns4096.ini`. It does **not** make nanoFirewall pretend DNS names are static IP addresses.

Current source reference:
- repository: `niakw/nanoDNS-Encore`
- file: `nanodns4096.ini`
- observed source SHA on 2026-11-27: `e18943982073877622ce92767e1dfc20c818814e`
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
