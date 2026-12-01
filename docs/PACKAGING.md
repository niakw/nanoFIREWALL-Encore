# Distribution contract

## Current firmware-13.60 scoped release boundary — v0.1.1 — 2026-12-01

The exact release package must come from a green **host + PS5** Diagnostic build and contain the ten installation paths listed below with no nested ZIP. Firmware-13.60 console evidence validates manual `no_internet` and the native-selective `allow_internet_except` path. Packaging metadata remains deliberately non-self-certifying: a ZIP cannot turn runtime evidence into a universal security claim. `block_internet_except`, global IPFW interception, autoload lifecycle, physical interface switchover and other firmware versions remain outside the qualified scope.

The final GitHub publication may be a normal release when it clearly states that scope; `hardware_qualified: false` continues to mean **no global hardware-security attestation**, not that the tested 13.60 native-selective path lacks console evidence.

## Standalone nanoFirewall

Final installation paths:

- `data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf`
- `data/nanofirewall/nanofirewall.ini` (global)
- `data/nanofirewall/allowlist.ini` (from basic-web profile, including explicit nanoDNS upstream CIDRs)
- `data/nanofirewall/denylist.ini` (domain-only)
- `data/nanofirewall/allow-ip.db`
- `data/nanofirewall/deny-ip.db`
- `data/nanofirewall/allow-official-active.db`
- `data/nanofirewall/deny-official-active.db`
- `data/nanofirewall/allow-active.db`
- `data/nanofirewall/deny-active.db`

`tools/package_firewall.py` creates a deterministic **candidate** ZIP from an exact ELF + three INIs + two official IP databases. It also precomputes the official NFA1 snapshots and the no-custom NFT1 final ACTIVE tables; local custom cache files are never packaged or overwritten. It verifies regular files, ELF magic, INI shape, size bounds, exact ZIP byte round-trip and emits a SHA-256 manifest.

The packager deliberately writes:

- `candidate_only: true`
- `hardware_qualified: false`

Packaging therefore cannot self-certify a release.

The internal build artifact remains named `nanofirewall-runtime-candidate.elf`; that filename is not a release-state claim. When bound to the exact green v0.1.1 release commit it is the source ELF for the scoped release package, while `hardware_qualified: false` still prevents interpreting the package as a global hardware-security or autoload-lifecycle attestation.

The diagnostic, calibration and mutation-probe ELFs are never valid standalone runtime package inputs for a release.

## Normal v0.1.1 GitHub hotfix workflow

`.github/workflows/publish-release.yml` publishes the normal `v0.1.1` release only after the **exact release commit** on `main` completes the regular Diagnostic build successfully. The workflow re-reads `main`, verifies the release commit subject, downloads that exact run's `nanoFirewall-Encore` artifact, checks the ten-file install tree and the ELF-embedded commit SHA, and creates exactly one deterministic release ZIP without rewriting `nanofirewall.ini`.

The hotfix release is **not** a prerelease. v0.1.1 is the current stable scoped release and v0.1.0 is superseded. It attaches one file, `nanoFirewall-Encore-v0.1.1-PS5-13.60.zip`, and records its SHA-256 inside the release notes. The workflow refuses to overwrite an existing `v0.1.1` release. The scoped qualification limits in `docs/releases/v0.1.1.md` are the published release contract.

## Historical manual beta GitHub prerelease (2026-11-29)

A user-requested, clearly labeled **prerelease** can distribute an unqualified manual candidate **without** a hardware-qualified production attestation. This does not loosen the release/attestation gate below for **production** or nanoSuite assembly.

The one-shot [manual beta workflow](../.github/workflows/publish-manual-beta.yml) only acts after an exact `main` push with release commit subject `release: v0.1.0-13.60-beta.1` passes the regular **host and PS5** Diagnostic build. It downloads that run's install-tree artifact, verifies the 10 expected paths and ELF-embedded HEAD, creates separate `no_internet` and `allow_internet_except` ZIPs differing solely by INI configuration, validates them and attaches SHA256SUMS. The release is marked `prerelease` and explains the outstanding hardware restrictions.

Publishing a manual beta does **not** set `hardware_qualified=true`, qualify `block_internet_except`, enable autoload, assemble nanoSuite or certify full packet-path coverage.

## Qualification attestation

After the exact candidate bytes pass [HARDWARE_FINAL_GATE.md](HARDWARE_FINAL_GATE.md), a separate human-reviewed qualification attestation may bind:

- component = `firewall`;
- exact version;
- exact candidate package SHA-256;
- `hardware_qualified: true`;
- explicit qualified firmware list;
- immutable/non-empty evidence references.

The attestation is an audit/accident-prevention gate, not a cryptographic signature.

## nanoSuite

nanoSuite is the byte-for-byte union of independently qualified standalone components:

- nanoFirewall standalone paths above;
- nanoDNS standalone:
  - `data/pldmgr/payloads/local/nanodns/nanodns.elf`
  - `data/nanodns/nanodns.ini`.

There is no third daemon and no duplicated source.

`tools/assemble_suite.py` refuses to build nanoSuite unless each standalone package has:

- exact expected SHA-256;
- matching component/version identity;
- a separate hardware qualification attestation;
- non-empty firmware and evidence references.

It rejects duplicate/unexpected paths, traversal, symlinks and invalid ELF members, and verifies the output byte-for-byte.

nanoFirewall still lacks a global firmware-13.60 hardware-security attestation covering every supported policy and lifecycle path, so a production-attested nanoSuite **cannot yet be assembled** under the stricter suite attestation contract.

## Files that must never enter a release package

- `nanofirewall-diagnostic.elf`
- `nanofirewall-calibration.elf`
- `nanofirewall-mutation-probe-locked.elf`
- `nanofirewall-ipfw-probe.elf`
- `nanofirewall-ipfw-control-probe-locked.elf`
- any status/lock/log/evidence file
- the one-shot mutation-probe arm file
- hardware qualification source JSON/logs

## Autoload is outside the archive

Neither standalone packaging nor nanoSuite edits Payload Manager state.

The archive must never:

- enable autoload;
- modify `autoload.txt`;
- add/remove/reorder unrelated payloads;
- infer that nanoFirewall is healthy because a file was installed.

See [AUTOLOAD.md](AUTOLOAD.md). Autoload is always an explicit user action; the current console evidence validates manual launch, not the boot-time autoload lifecycle.

Installed sidecars (domain-only denylist and domain/CIDR allowlist) are packaged with allow-ip.db and deny-ip.db. The packaged NFT1 files are valid only for an absent custom cache; an existing local custom cache changes the source identity and forces a local ACTIVE rebuild before startup. The base database is generated from the checked-in observations; no network fetch is performed by packaging. Local custom caches must not be overwritten by a future base update.

## GitHub Actions download

The Diagnostic build publishes exactly one installable artifact, `nanoFirewall-Encore`. GitHub itself creates the download ZIP from the verified `install-tree/` directory. Its root contains only `data/`, with the ten installation files listed above. No inner ZIP, checksum sidecar, standalone ELF, or probe archive is uploaded. The internal deterministic ZIP and manifest remain part of build validation and the standalone packaging CLI contract; probes are still compiled and checked. For firmware-13.60 releases, this artifact is the release payload when it is produced from the exact reviewed HEAD and the release notes preserve the qualified-scope limitations above.
