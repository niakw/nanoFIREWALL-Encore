---
name: PS5 firmware / runtime evidence
about: Report sanitized console observations with a specific ELF and firewall policy
title: "[PS5 evidence] "
labels: ''
assignees: ''
---

**Firmware / hardware**
- PS5 system software:
- Build commit (full SHA):
- Manual launch method:
- nanoDNS present? (yes/no/unknown):

**Policy / scenario**
- `mode=`:
- Network interface observed (if known):
- Expected result:
- Actual result:
- Was this a clean stop, forced stop, reboot or network switch?

**Evidence**
Paste only *sanitized* `nanofirewall.log`, `network-rejected.log` and relevant `status.bin` decoding. Remove private network details and identifiers. Do not share exploits, access tokens or account details.

**Qualification boundary**
Confirm whether behavior is observed on real hardware or inferred from CI. Never mark complete hardware packet coverage from a successful rule-installation log alone.
