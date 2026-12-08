# ELF-only first-install compatibility — development on `main`

**Status: unreleased development change, not part of the published v0.1.3.** This document describes the code path only; it is **not** a PS5 hardware certification. The current stable release and Payload Manager catalog still refer to **v0.1.3**. The official general Payload Manager mirror submission remains deferred.

## Why this change exists

On the user's PS5 running firmware **13.60**, the original descriptor-relative bootstrap returned `errno=3` when opening/creating `/data/nanofirewall`. A pre-existing regular directory with a valid user policy then succeeded via the normal absolute file-reading path. Consequently, the ELF contained all nine resources but **could not prove first-install creation on a completely empty console**.

## New startup behavior

1. Try the original strict directory-descriptor bootstrap where `mkdirat/openat/fstatat/linkat` work.
2. If opening the directory through that path fails, verify that `/data` is a real directory, create `/data/nanofirewall` using ordinary `mkdir()` when missing, and verify it is not a symlink.
3. Acquire the existing resident lock **before publishing any resource**. The payload does not edit Payload Manager/autoload.
4. If there are existing user configuration/database/log files, **preserve them**; they are not silently replaced or replenished from an older embedded snapshot.
5. On a genuinely empty directory, publish an `bootstrap-incomplete.state` marker, then the **nine embedded non-executable resources** using `open(O_EXCL|O_NOFOLLOW)`, `fsync`, `link()` without replacement, and `unlink()`. Existing target names are never overwritten.
6. If interrupted after marker creation, check every already-published asset **byte-for-byte against the immutable ELF resources** before resuming missing files. If modified, symlinked or inconsistent, **refuse** rather than overwrite it.
7. Only remove the marker after checking all nine files. If compatibility installation fails, **exit before the firewall mutates IPFW rules or WAN routes**.

This path deliberately **does not** treat a pre-existing, manually damaged installation as empty. A missing database after a previously successful policy load is governed by the existing safeguard/verified-backup logic.

## Validation and known boundaries

The new host regression forces `mkdirat/openat/fstatat/linkat/unlinkat` to fail with `ESRCH`, then covers empty first installation, safe retries after an interrupted publication, fault injection during linking, user-file preservation, corrupt resources and symlinks. The normal host/SDK CI checks still apply.

**Not yet demonstrated on PS5 13.60:** `mkdir` of an absent `/data/nanofirewall`, durable creation/linking of all resources, power-loss interruption during installation, startup behavior with no existing config, and autoloading that new development ELF. The console's filesystem may reject operations that pass host tests.

**Current recommendation for real users:** install the existing **v0.1.3 ZIP** for new systems. Do not copy or promote the development ELF from `main` to the stable source-managed catalog until real hardware evidence is collected and a later release is explicitly approved. Stable versions, tags and download URLs must remain unchanged.

## Future community reports

If someone tests a later candidate on their **own** exploitable PS5, ask for firmware, whether `/data/nanofirewall` was absent/empty, bootstrap log lines, the names of newly created resources, selected firewall mode, any errors, and clean restart/shutdown observations. Do **not** ask anyone to delete a working firewall configuration or disable network safety merely to test the first-install feature.

See [installation](INSTALL.md), [release v0.1.3](releases/v0.1.3.md) and [security model](../SECURITY.md).
