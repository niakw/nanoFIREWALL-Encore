---
name: Bug report
about: Report a reproducible nanoFirewall crash, networking or recovery defect
title: "[Bug] "
labels: ''
assignees: ''
---

## Environment

- PS5 firmware (e.g. 13.60):
- ELF build SHA:
- Selected `mode=`:
- Launch method: manual / other
- Relevant interface: Ethernet / Wi-Fi / unknown

## Expected versus observed

Describe what you expected and what occurred. Include whether Internet connectivity, LAN access or the console's shutdown/power-on sequence was affected. A website that does not load is not by itself proof of a packet-level DENY.

## Reproduction

1. Preparation (redact private details):
2. Launch and mode:
3. Action or network change:
4. Stop / shutdown / recovery:
5. Observed result:

## Sanitized diagnostics

If available, include pertinent `nanofirewall.log`, `network-rejected.log`, `status.bin` decoded status and the first failing stage. **Do not upload private IPs, passwords, Wi-Fi names, IDs, tokens or personal account information.**

## Recovery outcome

Did an explicit stop restore the default routes? Was reboot/network reset required? Was `no_internet=NOT_ACTIVE` logged? If the console crashed, do not assume native hooks survived the process.
