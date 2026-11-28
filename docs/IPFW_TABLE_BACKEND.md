# IPFW table migration — ABI preparation
Status: native resident candidate integration implemented and host/PS5-build CI validated; packet effects and kernel behavior are not hardware-qualified.

Reference: FreeBSD releng/11.0 sbin/ipfw/{main.c,tables.c,ipfw2.c},
sys/netpfil/ipfw/{ip_fw_table.c,ip_fw_sockopt.c}; pinned PS5 SDK
4122b714c7e7a9449d403812b9d640bf7a55af3f include/freebsd/netinet/ip_fw.h.

The file loader calls ipfw_main for each line. Ordinary XADD accepts only one
rule. TABLE_XADD v1 uses object header + container + N entries, with
IPFW_CTF_ATOMIC and a per-entry result. XCREATE and XDESTROY use SET transport;
XADD and XLIST use GET transport. The named lookup rule requires the
TBLNAME_LIST TLV and O_IP_DST_LOOKUP. A table is mixed IPv4/IPv6 addr:radix.
No numeric kernel index is assumed. A successful syscall alone is insufficient.

The portable projection preserves fixed rules and default order; only the
homogeneous generated OUT/destination/action suffix is converted to table
entries. Mixed actions or other constraints are rejected. The pure SDK
encoders prepare bounded atomic batches (software ceiling 256, not a measured
PS5 limit), validate individual add results, and encode the named lookup rule.
No new kernel calls or automatic hardware tests are introduced by this commit.

Implemented candidate path: full XLIST content verification, name-to-index
binding, table ownership checks, set staging/swap/cleanup ordering, aggregate
reject counters and native transport integration. The generated address suffix
has no per-address IPFW-rule fallback.

Preparation is persisted in two layers: NFA1 for official selector/compaction
and NFT1 for the final official+custom canonical table. NFT1 binds exact source
bytes and custom expiry; an unchanged launch does not redo merge/sort. Fixed
LAN-sensitive rules are still derived at launch. The portable ordered-rule
ceiling remains 4,096 while the compact table software ceiling is 8,192.

Remaining gate: exact-firmware hardware qualification of table operations,
hook coverage, packet effects, capacity margin, rollback and shutdown behavior.
No CI result claims that PS5 supports 8,192 entries or that atomic insertion
eliminates kernel lock risks.

## Native transport integration

Use the existing global table namespace only (`tables_sets=0`, read-only check). Never change it or reuse an existing table. Create a named table once, submit bounded atomic v1 batches, verify the entire table, then install fixed rules and one named lookup in disabled staging. Verify the exported rule and named kernel index before and after swap. On cleanup remove referencing rules before destroying the owned table; do not destroy on staging cleanup after a successful swap. No generated per-address fallback. Native table counters are aggregate; no fabricated per-IP rejection events. This is candidate code, not evidence of firmware support. Prepared ACTIVE persistence is implemented but remains a performance/correctness mechanism, not qualification evidence.

The v1 XADD object header explicitly declares `ntlv.type=IPFW_TABLE_ADDR`: FreeBSD `find_ref_table` checks it against the actual subtype. The table rule carries a named object TLV, not a guessed numeric index. This migration does not change the PS5 native qualification record or permit autoload.


## Firmware 13.60 namespace exposure

The native table path does not write `net.inet.ip.fw.tables_sets`. If the
kernel exposes the sysctl, only `tables_sets=0` is accepted. If the sysctl is
absent, the runtime may continue only through the already-disabled staging
transaction: table create, bounded XADD batches, complete XLIST readback,
named lookup-rule insertion and rule/table verification must all succeed before
the set swap and global firewall activation. A non-zero exposed value is refused.
This treats a hidden sysctl as an unknown interface detail, not as proof of
table support; the native control plane itself remains the qualification gate.


## Native lookup self-test during hardware qualification

XLIST proves that the kernel can export inserted entries, but does not exercise
the address-table lookup callback used by packet filtering. Before activation,
the backend now issues bounded read-only `IP_FW_TABLE_XFIND` requests for
representative IPv4/IPv6 entries. During the current firmware 13.60
investigation it also checks `54.215.187.13/32` when that exact address is
already present in the prepared table. This is evidence-only and never adds,
resolves or persists an address.

The bounded XFIND self-test is repeated after the ruleset swap while global
hooks are still disabled. A failed native lookup aborts activation even if XADD
and XLIST succeeded. This distinguishes "entry can be listed" from
"addr:radix can actually find the key" without local DNS resolution, packet
capture or live rule mutation.


### Firmware 13.60 XFIND behavior

Hardware logs from build `657d353a` show that `IP_FW_TABLE_XFIND` (opcode
106) returns `EINVAL` on firmware 13.60 even after XCREATE, all XADD batches
and a complete XLIST readback succeed. The request layout matches the pinned
SDK and FreeBSD 11.4 userland contract. Therefore XFIND is retained as a
read-only diagnostic only: `EINVAL` is logged as `UNSUPPORTED` and does not
veto activation after a successful full XLIST/readback. Any other XFIND error,
or a successful XFIND whose returned entry does not verify, remains a hard
failure. Packet-effect qualification continues to rely on the installed lookup
rule plus kernel counters.


### Firmware 13.60 direct-match shadow qualification

While firmware 13.60 remains unqualified (evidence_id 0), the manual resident
candidate may install one semantically redundant direct outbound deny rule at
50999 for 54.215.187.13/32, immediately before the table lookup at 51000.
This rule is installed only when that address is already covered by the active
deny table, so it cannot broaden the selected policy. It is not enabled for a
qualified profile.

The purpose is to distinguish packet-path matching from table lookup behavior.
Per-rule reject emission is enabled for compact-table accounting during this
qualification: a hit on rule 50999 proves direct destination matching works; a
hit on 51000 proves the table lookup works; default-allow traffic with neither
hit means the tested packet used a different destination.


### Firmware 13.60 outbound hook probe

The unpublished manual 13.60 qualification candidate also installs rule 50998,
an outbound deny-all rule immediately before the direct 50999 target probe and
the normal 51000 table lookup. This is intentionally disruptive and exists only
while the current profile has evidence_id 0 on firmware 13.60. It is a hardware
qualification probe, not production policy and not an autoload configuration.

If rule 50998 records positive counters, the active IPFW chain sees at least
that outbound traffic. If a browser/network action still succeeds while 50998
is active and its related traffic does not increment 50998, that action is not
traversing the observed IPFW outbound hook/path. The probe performs no hostname
resolution and does not add any address to the policy.
