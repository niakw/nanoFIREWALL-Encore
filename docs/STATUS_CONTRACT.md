# nanoSuite firewall status contract — draft v2

This is a **local status-reporting contract**, not an authorization boundary and not yet wired into nanoDNS. Its purpose is to prevent the combined suite from mistaking a stale file for a live verified firewall.

## Why a plain status file is unsafe

Payload Manager continues the autoload sequence after a payload launch failure. A leftover file containing `VERIFIED` could therefore survive a crash/reboot while nanoDNS starts normally.

The contract binds status to:

- schema/version and fixed encoded size;
- the console's current boot identity;
- the live firewall writer PID;
- a monotonic heartbeat timestamp;
- a strictly increasing writer sequence;
- the firewall controller state;
- an explicit assurance/policy kind (`ROUTE_ISOLATION_V1`), so `VERIFIED` cannot be interpreted as a generic packet-firewall guarantee;
- checksum/integrity of the fixed wire record.

A consumer accepts the record only when it belongs to the **current boot**, is younger than its configured maximum age, has a nonzero sequence strictly greater than the last accepted sequence, and the writer PID is still alive. `nf_status_validate()` now requires the previous accepted sequence and rejects replay/equality. It must separately require `state == VERIFIED` **and** `policy_kind == ROUTE_ISOLATION_V1` for a strict-suite display. A VERIFIED record with `NONE`, an unknown policy kind, or a replayed sequence is invalid.

## Boot identity evidence

Public current-generation-console research measured read-only `sysctl {CTL_KERN, KERN_BOOTTIME}` on **firmware 13.60 and 11.60**. It returns a stable 16-byte `struct timeval` for a payload process. Reference: [AnyPS5 kern.boottime console measurement](https://github.com/boykopovar/AnyPS5/blob/f2cfdecbe3b3a9585391e74d0742035dba2a0092/docs/dev/debt/changes/docs-libkernel-kern-boottime-console-1160.md).

This is stronger evidence than an assumed clock, but nanoFirewall will still validate response size/range at runtime.

## Wire format

`src/status_wire.*` serializes a fixed 64-byte little-endian record explicitly; it does not write a C struct directly. Reserved bytes must be zero and the first 60 bytes are protected by CRC32 against torn/corrupt reads.

The record carries boot seconds/useconds, writer PID, controller state, **policy kind**, monotonic milliseconds, sequence and heartbeat interval. Schema version 2 consumes one byte that was reserved in draft v1; all other reserved bytes must remain zero. It deliberately contains **no addresses, routes, domains or secrets**.

CRC32 is corruption detection only. A privileged local process can forge the file; the contract is not designed to defend against a compromised console. Sequence validation detects stale/replayed records from the same boot and writer lifecycle; it is not cryptographic anti-replay against a privileged forger.

## Publication semantics (implemented resident runtime)

The resident runtime implements this contract in `src/ps5_runtime_io.c`: it creates a restrictive temporary regular file, writes exactly 64 bytes, fsyncs, closes, then atomically renames it into `/data/nanofirewall/status.bin`. It publishes state transitions/heartbeats through `runtime_core`, binds the record to `KERN_BOOTTIME` and the live PID, and removes the status file on clean exit after restoration handling.

The read-only diagnostic does not publish status. A consumer must still validate boot/freshness/PID/sequence/policy kind and never trust file existence alone.

## nanoDNS integration

Standalone nanoDNS stays independent. A future opt-in suite mode may read this contract only to **report** firewall state or refuse to call the overall suite “strict”. It must not reinterpret ABSENT/DEGRADED as permission to bypass its own mandatory DNS rules.

No nanoDNS runtime change is made by this draft. `ROUTE_ISOLATION_V1` means the route-level contract documented by nanoFirewall: complete supported routing evidence with no remaining routed-WAN path. It is deliberately **not** a claim that every possible packet to every public/on-link destination is blocked.

## Persistent diagnostic journal

The resident candidate writes UTC-stamped messages to /data/nanofirewall/nanofirewall.log after acquiring its singleton lock. Previous session or size rotation is retained in nanofirewall.prev.log (1 MiB limit per file for new logs). The observer reports read-only IPFW capability discovery, route collection stage errors and periodic status. No address/gateway bytes are printed by these diagnostics. Clean exit preserves logs and removes status.bin. The observer does not enforce rules. Collect both log files before restarting the payload.

## Rejection journal (2026-11-28)
network-rejected.log and network-rejected.prev.log are independent rotating 1 MiB journals. OBSERVE records only a session marker, never a rejection. After verified enforcement, the runtime samples static IPFW3 XGET counters every 5 seconds, validates the active set/plan, and emits DENY_COUNTER for positive deltas of owned DENY rules. Rule source/destination CIDRs, protocol and destination port are selectors, not actual packet endpoints; no individual flow or hostname is inferred. STATS are interval deltas, not lifetime totals. First sample, generation changes, identity changes, counter decreases and failed samples reset the baseline, so counts are lower bounds and can miss traffic between samples/swaps. Logging is not required for enforcement. Counter wire layout follows FreeBSD releng/11.4 sys/netpfil/ipfw/ip_fw_sockopt.c export_rule1 and SDK ip_fw_bcounter (24 bytes). Native counter availability remains to be measured on 13.60; the observer now probes XGET with and without counters, without modifying rules. Individual packet logging is not implemented or assumed available (verbose sysctl returned ENOENT). External capture remains mandatory for qualification.

Startup logs include the main thread naming syscall result and resident PID. The thread label is `nanofirewall`; this is not a claim that every process viewer changes its process-command field.

## 2026-11-28 audit follow-up

Fault exit after activation or ambiguous transaction no longer deliberately disables the hooks and deletes the managed rules. It retains the last kernel state and reports UNKNOWN protection; this is not proof of fail-closed behavior or a substitute for external isolation. Normal requested shutdown retains the original restore contract. Full chain readback rejects foreign rules and enabled staging; accepted/default-allow interval counters are now reported alongside deny counters. Baseline resets still create gaps. The default-allow mode remains selective and cannot guarantee unknown destination isolation. No firmware packet-effect or coexistence qualification has been granted.

## 2026-11-28: shutdown hardening

SIGINT/SIGTERM handlers are installed before admission. Reconciliation sleeps are sliced at 100 ms. A stop prevents new discovery scheduling and requests cooperative worker cancellation; the fallback UDP socket is nonblocking and polls in 100 ms slices. The SDK system resolver itself does not expose a controllable timeout through getaddrinfo. Shutdown therefore waits at most 500 ms per outstanding worker for its completion publication, and joins only after completion. On deadline expiry the process removes its status, closes the IPFW descriptor and journals, retains the last kernel rules/hooks and calls _exit(18), without freeing any live worker state or releasing the singleton prematurely. This is an abnormal stop, not a claim of verified protection. A normal stop still restores the original IPFW state. Native process termination, controller power-on and rest/resume remain hardware-unqualified. HTTPS updates remain disabled by the evidence gate.

## 2026-11-28: hard-lock incident and differential reconciliation

The supplied console trace ended after the set-enable operation preceding XADD. It showed 51 completed full-chain installations in approximately 124 seconds; kernel cause remains unproven. Static rules and fixed default numbers are now installed once; dynamic rules retain stable IDs in a separate number range, deduplicate equivalent addresses, and reconcile in batches of at most 64 changed rules every 10 seconds. No full-set rewrite is permitted once hooks are live. Exact owned-set dynamic deletion and live addition use existing XDEL/XADD wire formats; they are not hardware-qualified. A mismatch or failed delta retains the kernel state and exits without retrying a full installation. Base/route changes that alter the static prefix require restart. Native table ABI and batched multi-rule XADD are not assumed. Counter collection remains interval-based; this candidate is not qualified for autoload or live WAN use.

Counter baselines now follow stable rule number, native rule ID and rule fingerprint across generation changes. Only new/replaced/reset rules are rebased (`rebased_rules`); an initial or invalidated sample still resets the whole baseline. The packet runtime publishes its status every two seconds (immediate on failure), and saves dirty custom caches no more than every 30 seconds. Duplicate dynamic destinations are materialized once. In default-allow/denylist mode only, a discovered deny address is retained locally for at least 120 seconds; this is a conservative retention policy, not an asserted DNS TTL, and may temporarily overblock shared addresses. Allowlist TTLs are never extended.

## Startup remote database reconciliation

After initial local activation and readback, a single worker checks the GitHub manifest once. No retry or periodic remote refresh. Verified changed bytes are parsed with the original INI prefix intact, and the remote database suffix shares the stable mutable ID range with discovered IPs. Read-only preflight precedes adoption. The resident applies bounded delta batches every 10 seconds and persists the downloaded bytes only when the desired plan has converged and readback succeeded. No full-chain rebuild, no permission exception for GitHub, and no rollback to a full chain on persistence failure. DNS discovery pauses until the one-shot fetch and delta finish. A failed download or invalid candidate leaves the old policy; a native delta failure retains the last kernel state as UNKNOWN. Portable BearSSL TLS 1.2 with AEAD suites, explicit certificate roots, hostname and time validation replaces the unqualified SceSSL/HTTP path. The pinned source and generated roots are built in CI; nonblocking sockets use an overall deadline after DNS resolution. Native DNS still has the SDK limitation described above. Hardware packet and lifecycle qualification remain outstanding.

Remote startup checks are admitted only in allow_internet_except and block_internet_except with a loaded database. no_internet, rules and observe never start the fetch worker; the fetch entry point rejects unsupported modes before any network call. No temporary firewall exception is installed for GitHub, so a restrictive allowlist may prevent the update.

## Official versus user-owned domain policy (mandatory)

The shipped exact domain inventory is generated from the two official INI profiles. An exact domain explicitly present in the selected local INI is eligible for custom resolution only if it is absent from that mode's shipped exact inventory and from the matched official DNS database. A shipped domain without an IP observation remains repository-owned. Wildcards are never directly resolved. Explicit new exact names under a wildcard are eligible only if absent from the official exact inventory and DB. No priority exceptions. Cache loading, materialization, scheduling, observation and serialization enforce the same predicate. With zero eligible names neither custom cache is read, created or rewritten, and no local discovery worker starts. Stale official rows in existing custom caches are ignored rather than erased at boot. Existing custom bytes are replaced only after a real custom resolution and when serialized data differs; valid expiry renewal may change bytes. Startup log includes the exact Git commit. Regenerate the inventory with `python3 tools/generate_official_domain_names.py` after modifying shipped profiles; CI checks exact agreement. Remote base check remains once after activation in the two list modes only. No hardware qualification is implied.

The user edits only the selected INI; the custom databases are generated and owned by the local resolver, not manually edited. Removing a shipped exact selector excludes its DNS rows from the local effective base even if a broader wildcard remains. This exclusion is recomputed from the selected INI on each startup and remote base replacement, without altering the verified repository snapshot on disk. A shared address or provider CIDR can still be selected by another retained selector: no automatic IP-wide exception is synthesized. The effective policy, not the raw downloaded database, is the locally personalized view.

## Mandatory superseding contract: startup-only IPFW policy

All earlier live differential-reconciliation descriptions are superseded. The selected INI, official DB and valid custom cache form one startup snapshot, installed before global hooks are activated. Additions and removals of domains, including exclusions from the official database, apply only at the next launch. No INI hot reload. The resident never adds, removes, swaps, or rebuilds IPFW rules while hooks are live. Native backend rejects range mutations and XADD while live; clean shutdown deactivates hooks before restoring original sets. GitHub is checked once after activation, only in list modes; changed verified bytes undergo next-start preflight and are persisted for the next launch, not adopted in memory. The local resolver handles only explicit additional INI domains in either list mode; cache writes prepare the next launch and do not update the running rules. Cache expiration does not remove active rules. For a frozen allowlist, a once-valid IP may remain allowed until restart; expired cached allow entries are excluded at the next launch. Native counter reads are read-only and spaced to 60 seconds; no periodic plan rebuild or route recapture for IPFW reconciliation. Startup capacity and kernel stability remain unqualified.

A deleted INI domain line and a line commented out with `#` are equivalent exclusions at the next launch. Neither is monitored or reloaded during the resident session. Independent retained wildcard/provider selectors or shared IP addresses may still cover the same destination; an IP-wide bypass is never synthesized automatically.

## Immutable ownership and persistent negative cache (supersedes exact-only ownership)

The compiled official mode inventory contains every shipped exact domain AND wildcard, independently of available IP rows. It is generated from the official profiles at build/weekly publication and cannot be altered by the selected local INI or a downloaded IP database. Any exact name matching an official wildcard is repository-owned even when it has no IP. An exact user-added domain is locally resolvable only if neither the immutable inventory nor the selected official IP database identifies it. Local resolution walks the selected INI once per session; a valid positive cache skips the lookup. No loop on cache expiry or failure. A completed unsuccessful attempt is persisted by the resolver in `deny-custom-notfound.db` or `allow-custom-notfound.db` (mode-specific, exact names, no automatic retry on later launches). These records mean no usable public address was obtained, not necessarily authoritative NXDOMAIN; transient failures are also recorded under the no-retry contract. An explicit maintenance reset of the relevant negative cache permits another attempt. A canceled shutdown attempt is not recorded. Malformed/unreadable negative cache or failed persistence disables discovery rather than repeatedly issuing queries. No negative or positive custom cache is created if no eligible domains exist. All changes remain next-start only; no live IPFW mutation.

## Target contract: prepare ACTIVE before launch (supersedes startup materialization)

The next implementation must separate data preparation from kernel installation. This section specifies the target, not completed runtime behavior. As of 792e14c, runtime startup still parses selected INI, matches official DB rows, loads custom IPs, collects route context, compacts CIDRs and builds the IPFW plan. Live mutation is already forbidden.

- Official per-mode domain/IP snapshots, immutable official ownership inventory, selected INIs, positive custom cache and persistent negative cache are preparation inputs only. No official DNS on console, no automatic retries of failed custom lookups, no live rule updates.
- A preparation stage outside the installation path computes the complete selected union, applies INI additions and exclusions (deleted or commented lines), compacts exact CIDR coverage and validates requirements, capacity and provenance. Publish a mode-specific, versioned, integrity-checked ACTIVE file atomically after full validation; incomplete/failed candidates must never replace it. The running session owns an independent frozen plan. Publishing a new ACTIVE file cannot mutate IPFW.
- First installation must ship a prepared default ACTIVE artifact for each supported list mode. A config edit made while the resident is not running must be processed by an explicit preparation stage before its next application; a launch that only consumes ACTIVE cannot also silently honor unprocessed edits. Detect stale or mismatched inputs and report them instead of silently claiming they are applied. Preparation must be possible without entering the native installation path.
- The launcher checks format, mode, integrity, compatibility and relevant LAN/route context, then installs the prepared rule snapshot once. No domain matching, DNS, compaction, merge, GitHub request or custom resolution in the installation stage. Dynamic LAN/interface constraints must have a defined safe binding/validation strategy; do not blindly reuse a stale network-specific plan. Expired allow evidence must not be silently admitted from a stale prepared snapshot. Exact treatment of invalid/stale snapshots must preserve explicit policy semantics and not silently broaden access.
- Installation is one logical transaction, with the global hooks inactive while building the staging set, readback before activation, and no subsequent native rule mutations until clean deactivation/restoration. The current native XADD transport still submits one rule per request; it is not a native multi-rule atomic batch. Native tables or another truly bulk mechanism require exact PS5 ABI and hardware qualification; do not infer that a logical transaction is proof against kernel hangs. No expansion of native capacity without evidence.
- GitHub check remains once after activation only in the two list modes; local preparation consumes the new official data and custom discoveries for the next launch. Changes to INIs during residence are preparation inputs only, not live reload. No network check in no_internet. Tests must demonstrate identical ACTIVE bytes produce the same plan, changed inputs do not change active kernel state, and invalid/partial/mismatched ACTIVE files cannot be installed as valid.

## Implementation increment: prepared official suffix (NFA1)

The ZIP now builds `deny-official-active.db` and `allow-official-active.db` using the same portable C selector and CIDR compactor as the resident. These are not yet the complete ACTIVE policy: they store canonical official address prefixes and exact selected DNS ownership names, with mode/version and SHA-256 bindings to the exact list and source DB bytes and integrity digest for the header/body. They contain no native kernel pointers or LAN assumptions. Valid snapshots avoid official matching and compaction at launch. Changed/missing/invalid snapshots trigger a separate user-space preparation step before any native socket is opened; incomplete candidates are never installed. Resident checks source bytes every 30 seconds in list modes, and after a successful remote base save, and prepares only if a fingerprint differs. Publishing the file cannot mutate IPFW. The current session keeps its original rules. A startup with edits made while the resident was stopped still prepares before installation; the final full ACTIVE contract needs a separate fixed-rule/custom/table artifact, expiry and LAN binding and no native backend reprojection. Hashes are integrity/source consistency, not authentication against a local privileged editor. The raw official database and INIs remain separate.
