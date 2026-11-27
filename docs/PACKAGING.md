# Distribution contract

Proposed paths after hardware qualification (not installable from current prototype):

- nanoFirewall standalone: data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf; data/nanofirewall/nanofirewall.ini.
- nanoDNS standalone: existing data/pldmgr/payloads/local/nanodns/nanodns.elf; data/nanodns/nanodns.ini.
- nanoSuite: union of both standalone packages, exact same bytes, no third ELF.

Do not automatically edit Payload Manager's autoload state. Document individual or combined opt-in activation. Source packages must have independent qualification, version identifiers and checksums. **The assembler now refuses to build nanoSuite unless each component has a separate qualification attestation whose component/version/package SHA-256 match exactly and whose `hardware_qualified` field is true with non-empty firmware and evidence references.** Suite assembly validates file sets and supplied SHA-256 digests, rejects duplicate/unexpected paths, traversal and symlinks, never executes input contents and produces a combined archive plus external manifest. Current assembly tool is host-only and does not publish/install anything. Do not assemble an install ZIP from the diagnostic. The attestation is an audit/accident-prevention gate, **not a cryptographic signature**: a malicious privileged actor could forge JSON. Release eligibility remains a human-reviewed evidence gate. Because nanoFirewall has no 13.60 hardware qualification yet, a legitimate production nanoSuite cannot currently be assembled.


## Autoload is outside the archive

nanoSuite never edits Payload Manager state. See [AUTOLOAD.md](AUTOLOAD.md). The reviewed Payload Manager executes entries top-to-bottom but continues after a payload launch failure, so archive installation or sequence completion cannot prove that nanoFirewall is active. Recommended ordering is documented for the user, not injected by the package.
