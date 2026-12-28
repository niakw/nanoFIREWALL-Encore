# nanoSuite firewall status contract — v2

## 2026-12-01 native-selective assurance update

Schema v2 now defines three explicit VERIFIED assurance kinds:

- `ROUTE_ISOLATION_V1` — total-WAN route-isolation contract;
- `PACKET_FILTER_V1` — hardware-qualified packet-filter contract;
- `NATIVE_SELECTIVE_V1` — firmware-session selective native-route enforcement: defaultless baseline, owned split transport, owned more-specific deny routes, independent readback and packet-effect transition proof.

`NATIVE_SELECTIVE_V1` is deliberately **not** an alias for `PACKET_FILTER_V1`. It says the current resident has proved and is maintaining the native selective route path; it does not claim that every PS5 packet traverses IPFW. If route containment, carrier ownership or native deny reconciliation becomes lost/ambiguous, the runtime publishes `DEGRADED` instead of retaining VERIFIED.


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

A consumer accepts the record only when it belongs to the **current boot**, is younger than its configured maximum age, has a nonzero sequence strictly greater than the last accepted sequence, and the writer PID is still alive. `nf_status_validate()` now requires the previous accepted sequence and rejects replay/equality. A consumer must require `state == VERIFIED` **and** an assurance kind appropriate to the UI/decision it is making. `ROUTE_ISOLATION_V1`, `PACKET_FILTER_V1`, and `NATIVE_SELECTIVE_V1` are distinct claims and must not be silently treated as interchangeable. A VERIFIED record with `NONE`, an unknown policy kind, or a replayed sequence is invalid.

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

No nanoDNS runtime change is made by this draft. `ROUTE_ISOLATION_V1` means the route-level contract documented by nanoFirewall: complete supported routing evidence with no remaining routed-WAN path. `NATIVE_SELECTIVE_V1` instead means the current selective deny route path is active and packet-effect-qualified for its supported family while unqualified families are fail-closed. Neither kind is a claim that every possible privileged/on-link path is blocked.

## Persistent diagnostic journal

The resident runtime writes UTC-stamped messages to /data/nanofirewall/nanofirewall.log after acquiring its singleton lock. Previous session or size rotation is retained in nanofirewall.prev.log (1 MiB limit per file for new logs). The observer reports read-only IPFW capability discovery, route collection stage errors and periodic status. No address/gateway bytes are printed by these diagnostics. Clean exit preserves logs and removes status.bin. The observer does not enforce rules. Collect both log files before restarting the payload.

## Rejection journal (2026-11-28)
network-rejected.log and network-rejected.prev.log are independent rotating 1 MiB journals. OBSERVE records only a session marker, never a rejection. After verified enforcement, the firmware-13.60 scoped release profile samples static IPFW3 XGET counters every 5 seconds; a future globally qualified packet-filter profile may use 60-second steady-state sampling. Every sample validates the active set/plan and emits DENY_COUNTER for positive deltas of owned DENY rules. Rule source/destination CIDRs, protocol and destination port are selectors, not actual packet endpoints; no individual flow or hostname is inferred. STATS are interval deltas, not lifetime totals. First sample, generation changes, identity changes, counter decreases and failed samples reset the baseline, so counts are lower bounds and can miss traffic between samples/swaps. Logging is not required for enforcement. Counter wire layout follows FreeBSD releng/11.4 sys/netpfil/ipfw/ip_fw_sockopt.c export_rule1 and SDK ip_fw_bcounter (24 bytes). Native counter availability remains to be measured on 13.60; the observer now probes XGET with and without counters, without modifying rules. Individual packet logging is not implemented or assumed available (verbose sysctl returned ENOENT). External capture remains mandatory for qualification.

Startup logs include the main thread naming syscall result and resident PID. The thread label is `nanofirewall`; this is not a claim that every process viewer changes its process-command field.

## 2026-11-28 audit follow-up

Fault exit after activation or ambiguous transaction no longer deliberately disables the hooks and deletes the managed rules. It retains the last kernel state and reports UNKNOWN protection; this is not proof of fail-closed behavior or a substitute for external isolation. Normal requested shutdown retains the original restore contract. Full chain readback rejects foreign rules and enabled staging; accepted/default-allow interval counters are now reported alongside deny counters. Baseline resets still create gaps. The default-allow mode remains selective and cannot guarantee unknown destination isolation. No firmware packet-effect or coexistence qualification has been granted.

## 2026-11-28: shutdown hardening

SIGINT/SIGTERM handlers are installed before admission. Reconciliation sleeps are sliced at 100 ms. A stop prevents new discovery scheduling and requests cooperative worker cancellation; the fallback UDP socket is nonblocking and polls in 100 ms slices. The SDK system resolver itself does not expose a controllable timeout through getaddrinfo. Shutdown therefore waits at most 500 ms per outstanding worker for its completion publication, and joins only after completion. On deadline expiry the process removes its status, closes the IPFW descriptor and journals, retains the last kernel rules/hooks and calls _exit(18), without freeing any live worker state or releasing the singleton prematurely. This is an abnormal stop, not a claim of verified protection. A normal stop still restores the original IPFW state. Native process termination, controller power-on and rest/resume remain hardware-unqualified.

## Historical 2026-11-28 hard-lock incident and differential reconciliation — superseded

The following paragraph records the historical live-differential design and is superseded by the later startup-only policy contract and the current native-selective assurance contract below. The supplied console trace ended after the set-enable operation preceding XADD. It showed 51 completed full-chain installations in approximately 124 seconds; kernel cause remains unproven. Static rules and fixed default numbers are now installed once; dynamic rules retain stable IDs in a separate number range, deduplicate equivalent addresses, and reconcile in batches of at most 64 changed rules every 10 seconds. No full-set rewrite is permitted once hooks are live. Exact owned-set dynamic deletion and live addition use existing XDEL/XADD wire formats; they are not hardware-qualified. A mismatch or failed delta retains the kernel state and exits without retrying a full installation. Base/route changes that alter the static prefix require restart. Native table ABI and batched multi-rule XADD are not assumed. Counter collection remains interval-based; this candidate is not qualified for autoload or live WAN use.

Counter baselines now follow stable rule number, native rule ID and rule fingerprint across generation changes. Only new/replaced/reset rules are rebased (`rebased_rules`); an initial or invalidated sample still resets the whole baseline. The packet runtime publishes its status every two seconds (immediate on failure), and saves dirty custom caches no more than every 30 seconds. Duplicate dynamic destinations are materialized once. In default-allow/denylist mode only, a discovered deny address is retained locally for at least 120 seconds; this is a conservative retention policy, not an asserted DNS TTL, and may temporarily overblock shared addresses. Allowlist TTLs are never extended.

## Startup remote database reconciliation

After initial local activation and readback, one worker checks the GitHub manifest at startup. There is no periodic remote refresh. The resident verifies the size and SHA-256 digest of a changed database and runs preflight before saving it for the next launch. A failed download or invalid candidate leaves the local database intact. The running policy stays unchanged. Portable BearSSL TLS 1.2 with AEAD suites, explicit certificate roots, hostname and time validation replaces the unqualified SceSSL/HTTP path. The pinned source and generated roots are built in CI; connection setup, backoff and transfer share a 15-second deadline per file. A blocking system lookup can still overrun this deadline due to the SDK limitation described above. Hardware packet and lifecycle qualification remain outstanding.

The default `update_dns=system` uses the SDK resolver. The optional `update_dns=nanodns` uses only the loopback A-record listener. Temporary system resolution failures (`EAI_AGAIN`), failed local queries and socket or TCP failures allow up to two retries after 2 and 6 seconds. The worker checks for cancellation every 50 ms during backoff. An unusable local address such as `0.0.0.0`, a TLS or HTTP failure, or invalid database content does not trigger a retry.

The `github-check` line summarizes the last resource attempted. It records the resolver, file, final stage, attempt count, first failed stage and final resolver, OS, TLS and HTTP codes. A zero code means no code was recorded. Stage `verify` means transport completed. The separate `github-update` result reports the outcome of validation and persistence.

Remote startup checks are admitted only in allow_internet_except and block_internet_except with a loaded database. no_internet, rules and observe never start the fetch worker; the fetch entry point rejects unsupported modes before any network call. No temporary firewall exception is installed for GitHub, so a restrictive allowlist may prevent the update.

The HTTPS transport has no firmware allowlist. The payload must still start with its SDK and pass the existing runtime checks. For example, the currently pinned SDK does not recognize 14.23. Safeguard mode skips remote updates. Firmware qualification for packet filtering and routing is unchanged.

## Official versus user-owned domain policy (mandatory)

The shipped exact domain inventory is generated from the two official INI profiles. An exact domain explicitly present in the selected local INI is eligible for custom resolution only if it is absent from that mode's shipped exact inventory and from the matched official DNS database. A shipped domain without an IP observation remains repository-owned. Wildcards are never directly resolved. Explicit new exact names under a wildcard are eligible only if absent from the official exact inventory and DB. No priority exceptions. Cache loading, materialization, scheduling, observation and serialization enforce the same predicate. With zero eligible names neither custom cache is read, created or rewritten, and no local discovery worker starts. Stale official rows in existing custom caches are ignored rather than erased at boot. Existing custom bytes are replaced only after a real custom resolution and when serialized data differs; valid expiry renewal may change bytes. Startup log includes the exact Git commit. Regenerate the inventory with `python3 tools/generate_official_domain_names.py` after modifying shipped profiles; CI checks exact agreement. Remote base check remains once after activation in the two list modes only. No hardware qualification is implied.

The user edits only the selected INI; the custom databases are generated and owned by the local resolver, not manually edited. Removing a shipped exact selector excludes its DNS rows from the local effective base even if a broader wildcard remains. This exclusion is recomputed from the selected INI on each startup and remote base replacement, without altering the verified repository snapshot on disk. A shared address or provider CIDR can still be selected by another retained selector: no automatic IP-wide exception is synthesized. The effective policy, not the raw downloaded database, is the locally personalized view.

## Mandatory superseding contract: startup-only IPFW policy

All earlier live differential-reconciliation descriptions are superseded. In every active packet-filter mode, the resident validates the native baseline, constructs the selected startup snapshot in the disabled staging set, verifies it, swaps it into the managed active set, and only then enables the global IPFW hooks. No external update worker starts before this activation point. Additions and removals of domains, including exclusions from the official database, apply only at the next launch. No INI hot reload. After activation, the resident never rebuilds or mutates the active policy. Clean shutdown disables the global hooks before restoring the original managed-set state. GitHub is checked once after activation, only in list modes; changed verified bytes undergo next-start preflight and are persisted for the next launch, not adopted in memory. The local resolver handles only explicit additional INI domains in either list mode; cache writes prepare the next launch and do not update the running rules. Cache expiration does not remove active rules. For a frozen allowlist, a once-valid IP may remain allowed until restart; expired cached allow entries are excluded at the next launch. Native counter reads are read-only. A baseline is captured immediately after verified activation. The manual 13.60 qualification profile then remains at 5-second sampling so short hardware tests are observable; only a future qualified profile returns to 60-second spacing. There is no periodic plan rebuild or route recapture for IPFW reconciliation. Startup capacity and kernel stability remain unqualified.

A deleted INI domain line and a line commented out with `#` are equivalent exclusions at the next launch. Neither is monitored or reloaded during the resident session. Independent retained wildcard/provider selectors or shared IP addresses may still cover the same destination; an IP-wide bypass is never synthesized automatically.

## Immutable ownership and persistent negative cache (supersedes exact-only ownership)

The compiled official mode inventory contains every shipped exact domain AND wildcard, independently of available IP rows. It is generated from the official profiles at build/weekly publication and cannot be altered by the selected local INI or a downloaded IP database. Any exact name matching an official wildcard is repository-owned even when it has no IP. An exact user-added domain is locally resolvable only if neither the immutable inventory nor the selected official IP database identifies it. Local resolution walks the selected INI once per session; a valid positive cache skips the lookup. No loop on cache expiry or failure. A completed unsuccessful attempt is persisted by the resolver in `deny-custom-notfound.db` or `allow-custom-notfound.db` (mode-specific, exact names, no automatic retry on later launches). These records mean no usable public address was obtained, not necessarily authoritative NXDOMAIN; transient failures are also recorded under the no-retry contract. An explicit maintenance reset of the relevant negative cache permits another attempt. A canceled shutdown attempt is not recorded. Malformed/unreadable negative cache or failed persistence disables discovery rather than repeatedly issuing queries. No negative or positive custom cache is created if no eligible domains exist. All changes remain next-start only; no live IPFW mutation.

## Implemented contract: prepared ACTIVE before launch (2026-11-28)

The startup-only contract is now implemented in two portable persistence layers.

- NFA1 (`allow-official-active.db` / `deny-official-active.db`) stores the exact selected official CIDR set plus selected exact-name ownership metadata. It is bound by SHA-256 to the selected INI bytes and official database bytes. A valid HIT performs no domain-to-row matching or CIDR compaction.
- NFT1 (`allow-active.db` / `deny-active.db`) stores the final canonical official + persisted-custom destination table. It is bound to the exact NFA1 bytes and to the exact custom-cache presence/content. If live custom entries contribute, NFT1 carries the earliest expiry and is rejected at or after that time. Corruption, source mismatch, clock rollback, wrong mode or expiry reject the snapshot.
- Fresh candidate packages contain deterministic no-custom NFT1 files. Existing local custom cache bytes are never packaged or overwritten; their presence automatically invalidates a packaged no-custom NFT1 and causes a new local preparation before installation.
- On a valid NFT1 HIT, the runtime does not merge or sort the thousands of official/custom destinations. It adopts the canonical CIDR buffer by ownership. Only current LAN-sensitive exceptions, nanoDNS bootstrap rules where required and explicit static user rules are materialized at launch.
- The ordered-rule software ceiling remains 4,096. The compact CIDR-table software ceiling is independently 8,192. CI exercises >4,096 table entries, but this is not evidence that PS5 firmware 13.60 safely supports 8,192 native entries.
- ACTIVE preparation and atomic file publication occur entirely before native installation or as next-start disk work. Publishing NFA1/NFT1 never mutates live IPFW state. The resident remains STARTUP_ONLY: no add/delete/swap/rebuild after hooks are active.
- A stale/missing/corrupt NFT1 is an optimization miss, not permission to use stale bytes. The runtime rebuilds the canonical table from already validated local official/custom sources before IPFW startup. Failure falls back to the existing in-memory compact preparation path; it never silently adopts an invalid ACTIVE file.
- Network-dependent GitHub/custom discovery remains next-start only. Source changes invalidate the persisted identity; they are not adopted into the active kernel session.

The packaged ACTIVE files contain no native structs, pointers, interface IDs or LAN assumptions. Current LAN/route context is deliberately kept outside the persisted destination table and is revalidated on every launch.


## Prepared snapshot formats

NFA1 and NFT1 are integrity/source-consistency formats, not signatures against a privileged local editor. Both are portable and contain no native IPFW ABI objects. NFA1 is the official-selection cache; NFT1 is the final destination-table cache. The raw INIs, official databases and local custom cache remain the source records used to decide whether a prepared file is current.


## Bidirectional table and hook diagnostics

The compact table is referenced by exactly two native lookup rules (outbound destination and inbound source). Both have no protocol or port selector. Their counters are aggregate IP-table matches, not per-address or per-protocol telemetry. HOOK_CONTROL_READBACK reports each available enable control separately. A missing separate IPv6 sysctl remains UNKNOWN; PACKET_EFFECT_NOT_VERIFIED distinguishes successful kernel readback from proof of intercepted packets. Native interface-constrained advanced rules are rejected before mutation; no silent weakening.

## Rejection journal — raw totals and final sample

DENY_COUNTER lines remain the observed per-rule interval events (table lookups are aggregate, not individual packet capture). STATS includes raw cumulative kernel accepted/blocked totals as well as deltas; DENY_TOTAL explicitly identifies cumulative evidence when a rule is rebased. COUNTER_UNAVAILABLE records failed reads without fabricating zero or rejection events. COUNTER_FINAL samples immediately before clean deactivation and restoration so the last partial interval is not silently dropped. No filtering or rule ordering is changed by these read-only observations.

## Passive traffic observation

The resident attempts read-only BPF taps on addressed, up, non-loopback interfaces; no promiscuous mode or packet injection. The rejection journal records endpoint/protocol/direction, observed plaintext UDP DNS names or bounded DNS response hints, and the expected rule decision from the exact active plan. The tap is not an IPFW verdict channel: `actual=UNKNOWN` is intentional; an outgoing packet with expected BLOCK is a possible bypass, not conclusive proof of transmission. Encrypted DNS, cached names, absent BPF devices and shared IPs limit attribution. No packet payload is written and the trace is bounded; `TRACE_UNAVAILABLE` and `TRACE_LIMIT` distinguish missing coverage. Idle counter intervals are omitted. Native rule installation and filtering are unchanged.

## Debug logging and retention

`[firewall] debug=0` (default, also for older INIs) disables BPF capture and periodic/final counter sampling; lifecycle/error logging remains. `debug=1` enables bounded traffic observations and rejection counters. Restart required. Main current/previous files: 256 KiB each; traffic current/previous: 512 KiB each; combined ceiling 1.5 MiB for these four files. Rotation replaces the previous generation; oversized legacy regular files are pruned at startup, including when debug is off. Symlinks and hardlinks are refused. Existing bounded traffic logs are retained when debug is off. No filtering decisions depend on logging.

DNS_QUERY/DNS_RESPONSE identify observed questions and configured selector matches. DNS_ADDRESS compares each observed answer against the installed IP table and flags DENYLIST_ADDRESS_NOT_IN_ACTIVE_TABLE gaps. No changes to enforcement or implied packet verdict.

## XFIND ABI correction (13.60)

FreeBSD releng/11.4 `sys/netpfil/ipfw/ip_fw_table.c` registers `IP_FW_TABLE_XFIND` at version 0 (XADD and XLIST support version 1). The request and reply verifier now use version 0; the former version 1 yielded EINVAL on console. EINVAL is no longer silently accepted as unsupported. A genuine unsupported-operation error remains explicitly unverified; an invalid/mismatched lookup fails startup verification rather than pretending table membership works. This correction does not by itself establish packet interception. Console log 21:31:39 also establishes BPF device open ENOENT for wlan0 IN/OUT; passive packet capture is unavailable through this device path.

## Native IPFW verdict journal

Debug mode probes read-only kern.msgbuf before staging, then enables textual IPFW logging only if verbose is read back as 1. O_LOG is inserted before the unchanged terminal action, with at most 128 messages per rule and 1024 per session. Rule verification tolerates only bounded mutable log_left. Original verbose is restored on close. Only new owned-rule Deny/Accept messages are copied; ring gaps are explicit. No BPF runtime dependency or unrelated kernel messages. Host is UNKNOWN unless separately proven. Hardware support remains unverified.

## IP-enforcement resident contract

nanoFirewall remains an IP/CIDR firewall: IPFW never evaluates a hostname and the resident loop performs no DNS-driven policy reconciliation. Official selector intelligence is generated off-console into `allow-ip.db` / `deny-ip.db`. Before IPFW activation only, genuinely custom exact selectors without base evidence may receive bounded A/AAAA startup fill into source-bound `allow-custom-ip.db` / `deny-custom-ip.db`; wildcard strings are never queried. After activation the ACTIVE rule chain and IP table are frozen. The one-shot HTTPS database update may save verified official bytes for the next launch but never mutates the live policy.

## Packet-effect evidence markers

`HARDWARE_TRAVERSAL_VERIFIED` is emitted only after an owned IPFW rule has non-zero native counters or a matching owned `O_LOG` verdict. `HARDWARE_BLOCK_PATH_VERIFIED` requires the stronger condition: a native DENY rule counter/log was observed. These are hardware evidence markers, not an automatic firmware qualification flag; the checked-in qualification profile remains locked until evidence is reviewed. Readback/XFIND alone never emits either marker.

## Editable selector startup-fill contract

The selected INI remains authoritative. Both selective lists accept `domain=` and `cidr=`; each CIDR becomes a bidirectional fixed rule with the list action. Any genuinely new exact selected hostname that is not a shipped exact inventory entry and lacks current base-IP evidence is eligible for bounded startup resolution, including a new exact name covered by an official wildcard. Shipped exact names remain off-console intelligence. Wildcard strings themselves are never queried as hostnames. Positive startup-fill rows are cached by exact name and source-bound into NFT1. Removing or commenting the exact selector makes those rows ineligible at the next launch and the rewritten cache prunes them. No DNS-derived policy mutation occurs after IPFW activation.

## Bounded custom DNS fallback

Startup-only custom exact-name fill uses the same four public DNS endpoints explicitly preserved by the bundled firewall policy: 76.76.2.0, 76.76.10.0, 94.140.14.140 and 94.140.14.141. Each resolver attempt is non-blocking and capped at 400 ms per address family; the first validated A/AAAA response wins. Up to eight startup workers may resolve independent custom names. No resolver thread exists after startup and no DNS request is required for an unchanged official-only configuration.

## Selective-list packaging contract

Packaging preserves both `domain=` and `cidr=` records from either selective sidecar. Packaging never converts generated database intelligence into thousands of ordered CIDR lines, but an explicit user/static CIDR is not discarded based on whether the list action is ALLOW or DENY. This matches the runtime parser and bidirectional fixed-rule materializer.

## Hardware packet-evidence summary

Debug qualification records the first owned-rule ALLOW observation and the first owned-rule DENY observation independently, from either validated IPFW counters or native O_LOG evidence. Once both exist in the same resident session it emits `HARDWARE_SAMPLE_ALLOW_AND_BLOCK_VERIFIED`. Shutdown also emits a one-line `HARDWARE_EVIDENCE_SUMMARY`. This proves only that sampled traffic reached both owned action paths; it deliberately reports global hook coverage as `NOT_PROVEN` and does not turn firmware 13.60 into a qualified/autoload profile automatically.

## Single-pass debug qualification helpers

With debug enabled in allow-internet-except, the resident performs two bounded read-mostly diagnostics after verified activation. First, it resolves playstation.com and www.playstation.com through all four configured bounded fallback DNS servers and checks every returned A/AAAA host address with native XFIND against the already-loaded deny table; it logs TARGET_COVERAGE MATCH/MISS and never adds policy. Second, if a matched IPv4 target exists, the payload emits one byte of UDP to port 9 and compares the owned outbound table-lookup rule counter immediately before and after. A positive delta is logged only as PAYLOAD_OUTBOUND_HOOK_OBSERVED: it proves the payload process traversed that owned outbound rule, not that every system process/FIB does. The probe is disabled when debug=0, does not create exceptions, and does not modify the active table or rules.


## 2026-11-29 PS5 13.60 packet-direction correction

The 097c628 hardware run loaded 7,532 CIDRs and found 54.215.187.13 in the native table, but a local UDP probe to that exact address did not increment the OUT lookup rule. The first correction removed O_IN/F_NOT and the hook's outgoing-interface dependency. The 1c679b9 hardware run then proved owned IPFW traversal while the matched target still fell through to default ALLOW. The table rules therefore also remove O_IP_DST_ME/O_IP_SRC_ME preconditions: outbound policy is a direct O_IP_DST_LOOKUP and inbound policy is a direct O_IP_SRC_LOOKUP. The table contains public CIDRs, so local/private endpoints are naturally absent and do not require a separate ME predicate. XFIND ENOENT remains a normal MISS rather than a backend ERROR.


## Startup critical CDN freshness

To close locality gaps demonstrated by www.playstation.com returning Akamai addresses absent from the weekly snapshot, allow_internet_except performs one bounded pre-activation refresh of the generated priority exact deny-host list. Returned public A/AAAA addresses are added as exact host prefixes only if not already covered. The refresh occurs before the prepared table is adopted into the disabled staging set and before global IPFW hook activation. It is DENY-only and no post-activation live mutation follows.
