# IPFW table migration — ABI preparation
Status: offline implementation; not enabled in resident transport.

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

Remaining before replacement: implement and test full XLIST verification,
name-to-index binding in rule dumps, ownership and set-move behavior including
net.inet.ip.fw.tables_sets, rollback and destroy ordering, aggregate reject
counters, actual transport integration and exact firmware qualification.
Prepared ACTIVE file must be a deterministic persisted snapshot with source
fingerprints, no recalc on unchanged launch. Do not silently fall back to
thousands of individual rules if table transport is unavailable.
Do not increase the database capacity ceiling until preparation and installation
capacity are independently verified. No claim that PS5 supports these handlers
or that atomic insertion eliminates kernel lock risks.

## Native transport integration

Use the existing global table namespace only (`tables_sets=0`, read-only check). Never change it or reuse an existing table. Create a named table once, submit bounded atomic v1 batches, verify the entire table, then install fixed rules and one named lookup in disabled staging. Verify the exported rule and named kernel index before and after swap. On cleanup remove referencing rules before destroying the owned table; do not destroy on staging cleanup after a successful swap. No generated per-address fallback. Native table counters are aggregate; no fabricated per-IP rejection events. This is candidate code, not evidence of firmware support. Prepared ACTIVE persistence still pending.

The v1 XADD object header explicitly declares `ntlv.type=IPFW_TABLE_ADDR`: FreeBSD `find_ref_table` checks it against the actual subtype. The table rule carries a named object TLV, not a guessed numeric index. This migration does not change the PS5 native qualification record or permit autoload.
