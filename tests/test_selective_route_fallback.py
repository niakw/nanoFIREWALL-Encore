from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class SelectiveRouteFallbackTests(unittest.TestCase):
    def test_backend_is_owned_reject_only(self):
        c=(ROOT/"src"/"selective_route_ps5.c").read_text()
        h=(ROOT/"src"/"selective_route_ps5.h").read_text()
        self.assertIn("socket(PF_ROUTE, SOCK_RAW, 0)",c)
        self.assertIn("RTF_REJECT | RTF_STATIC | RTF_PROTO1 | RTF_GATEWAY",c)
        self.assertIn("RTA_DST | RTA_GATEWAY",c)
        self.assertIn("3u * (sizeof(struct sockaddr_in6) + sizeof(long))",c)
        self.assertIn("orphan-cleanup=COMPLETE",c)
        self.assertIn("trimming trailing zero",c)
        self.assertIn("INADDR_LOOPBACK",c)
        self.assertIn("in6addr_loopback",c)
        self.assertIn("public_route_target",c)
        self.assertIn("EXACT_ROUTE_NOT_OWNED",c)
        self.assertIn("selective-route=INSTALLED_READBACK_OK",c)
        self.assertIn("packet-effect=PENDING",c)
        self.assertIn("selective-route restore=COMPLETE",c)
        self.assertIn("nf_selective_route_ps5_recover_current_orphans",h)
        self.assertIn("preflight-orphan-cleanup=COMPLETE",c)
        self.assertIn("preflight-orphan-cleanup=CLEAN",c)
        self.assertIn("nf_selective_route_ps5_reconcile",h)
        self.assertIn("NF_ROUTE_STATE_AMBIGUOUS",c)
        self.assertIn("NF_ROUTE_STATE_BYPASS",c)
        self.assertIn("NF_ROUTE_STATE_OWNED_BYPASS",c)
        self.assertIn("MORE_SPECIFIC_FOREIGN_BYPASS",c)
        self.assertIn("OWNED_WITH_MORE_SPECIFIC_BYPASS",c)
        self.assertIn("mark_more_specific_bypass",c)
        self.assertIn("AMBIGUOUS_DUPLICATE",c)
        self.assertIn("FOREIGN_EXACT_ROUTE",c)
        self.assertIn("UNDECODABLE_FOREIGN_IP_ROUTE",c)
        self.assertIn("coverage=UNPROVEN",c)
        self.assertNotIn("skipped-foreign-unparsed",c)
        self.assertIn("UNDECODABLE_OWNED_ROUTE",c)
        self.assertIn("STALE_OWNED_ROUTE_OUTSIDE_CURRENT_POLICY",c)
        self.assertIn("recovery=REBOOT_OR_NETWORK_RESET",c)
        self.assertIn("c->compromised=1",c)
        self.assertIn("PREEXISTING_ROUTE_SCAN",c)
        self.assertIn("reconcile=RESTORED",c)
        self.assertIn("nf_selective_route_ps5_restore",h)
        self.assertIn("default route: never part of selective ownership",c)

    def test_preexisting_stale_route_refusal_does_not_trap_current_ipfw_hooks(self):
        code=(ROOT/"src"/"selective_route_ps5.c").read_text()
        runtime=(ROOT/"src"/"runtime_main.c").read_text()
        scan=code.split("static int scan_owned(",1)[1].split("int nf_selective_route_ps5_open(",1)[0]
        # A read-only scan cannot itself declare our new session mutated.
        self.assertNotIn("c->compromised=1;",scan)
        self.assertIn("STALE_OWNED_ROUTE_OUTSIDE_CURRENT_POLICY",scan)
        self.assertIn("UNDECODABLE_OWNED_ROUTE",scan)
        self.assertIn("current-policy-routes-mutated=0 historical-rejects-removed=%zu",code)
        recover=code.split("int nf_selective_route_ps5_recover_current_orphans(",1)[1].split("int nf_selective_route_ps5_enforce(",1)[0]
        self.assertLess(recover.index("if(scan_owned(c,state)!=0)"),
                        recover.index("if(send_route(c,&c->owned[i],RTM_DELETE)!=0)"))
        self.assertIn("if(!c->compromised)",recover)
        self.assertIn("c->compromised=1",recover)
        # Errors after a route write must still retain compromised state.
        self.assertIn("c->compromised = 1;",code.split("int nf_selective_route_ps5_restore(",1)[1])
        self.assertIn("!selective_routes.compromised",runtime)
        self.assertIn("selective-startup-failure=ROLLED_BACK",runtime)

    def test_historical_clean_is_pre_rule_and_owner_scoped(self):
        code=(ROOT/"src"/"selective_route_ps5.c").read_text()
        guard=(ROOT/"src"/"legacy_route_cleanup_guard.h").read_text()
        workflow=(ROOT/".github"/"workflows"/"diagnostic.yml").read_text()
        self.assertIn('if_nametoindex("lo0")',code)
        self.assertIn("nf_legacy_route_cleanup_allowed",code)
        self.assertIn("public_route_target(&cidr)",code)
        self.assertIn("cidr_find(c,&cidr)<0",code)
        self.assertIn("memcmp(plan,check,count*sizeof(*plan))",code)
        self.assertIn("historical-preclean=COMPLETE",code)
        self.assertIn("historical-preclean foreign-opaque-preserved=%zu",code)
        self.assertIn("if(parsed<0 && !potentially_owned)",code)
        self.assertIn("UNDECODABLE_POTENTIAL_OWNER",code)
        scanner=code.split("static int scan_owned(",1)[1].split("int nf_selective_route_ps5_open(",1)[0]
        self.assertIn("UNDECODABLE_FOREIGN_IP_ROUTE",scanner)
        self.assertNotIn("skipped_nonowner",scanner)
        self.assertIn("stage=HISTORICAL_OWNED_CLEANUP",code)
        self.assertIn("size_t historical_removed=0",code)
        self.assertIn("historical-rejects-removed=%zu",code)
        self.assertIn("if(removed_out)*removed_out=removed",code)
        recovery=code.split("int nf_selective_route_ps5_recover_current_orphans(",1)[1].split("int nf_selective_route_ps5_enforce(",1)[0]
        self.assertLess(recovery.index("cleanup_historical_stale(c,&historical_removed)"),
                        recovery.index("scan_owned(c,state)"))
        self.assertLess(recovery.index("cleanup_historical_stale(c,&historical_removed)"),
                        recovery.index("send_route(c,&c->owned[i],RTM_DELETE)"))
        self.assertIn("c->compromised=1;",code.split("static int cleanup_historical_stale(",1)[1].split("int nf_selective_route_ps5_recover_current_orphans(",1)[0])
        self.assertIn("observed_ifindex != loopback_ifindex",guard)
        self.assertIn("observed_flags & ~allowed_flags",guard)
        self.assertIn("test_legacy_route_cleanup_guard.c",workflow)

    def test_bsd_full_sockaddr_is_zero_padded_not_rejected(self):
        c=(ROOT/"src"/"selective_route_ps5.c").read_text()
        h=(ROOT/"src"/"route_sockaddr_bytes.h").read_text()
        workflow=(ROOT/".github/workflows/diagnostic.yml").read_text()
        self.assertIn('#include "route_sockaddr_bytes.h"',c)
        self.assertEqual(c.count("nf_route_sockaddr_copy_address("),2)
        self.assertIn("dst->sa_len,addr_off",c)
        self.assertIn("mask->sa_len,addr_off",c)
        self.assertIn("NONZERO_OR_OVERSIZE_TRAILER",c)
        self.assertIn("nf_route_sockaddr_copy_ipv6_destination(",c)
        self.assertIn("struct_bytes != address_offset + 20u",h)
        self.assertIn("local_link=",h)
        self.assertIn("local_multicast=",h)
        self.assertIn("sa[address_offset + i] != 0u",h)
        self.assertIn("test_route_sockaddr_bytes.c",workflow)

    def test_runtime_requires_debug_independent_pfroute_packet_transition(self):
        r=(ROOT/"src"/"runtime_main.c").read_text()
        self.assertIn("authority=PF_ROUTE",r)
        self.assertIn("debug-independent=1",r)
        self.assertIn("PRE_BASELINE_ORPHAN_RECOVERY",r)
        self.assertLess(
            r.index("nf_selective_route_ps5_recover_current_orphans("),
            r.index('"BEFORE_REJECT_ROUTES"'))
        self.assertIn("selective_probe_targets_from_table",r)
        self.assertIn("route_probe_targets",r)
        self.assertIn("PROBE_TARGET_SELECTION",r)
        self.assertIn("BEFORE_REJECT_ROUTES",r)
        self.assertIn("AFTER_REJECT_ROUTES",r)
        self.assertIn("selective_probe_transition_ok",r)
        self.assertIn("before->sent4==1",r)
        self.assertIn("after->sent4==0",r)
        self.assertIn("before->sent6==1",r)
        self.assertIn("after->sent6==0",r)
        h=(ROOT/"src"/"selective_probe_errno.h").read_text()
        workflow=(ROOT/".github"/"workflows"/"diagnostic.yml").read_text()
        self.assertIn('#include "selective_probe_errno.h"',r)
        self.assertIn("nf_selective_probe_reject_errno(after->errno4)",r)
        self.assertIn("nf_selective_probe_reject_errno(after->errno6)",r)
        self.assertIn("error_code == EHOSTUNREACH",h)
        self.assertIn("error_code == ENETUNREACH",h)
        self.assertIn("test_selective_probe_errno.c",workflow)
        self.assertIn("whole-system-coverage=UNQUALIFIED",r)
        self.assertIn("packet-effect=TRANSITION_SEND_OK_TO_REJECTED",r)
        self.assertIn("nf_selective_route_ps5_restore(&selective_routes)",r)
        self.assertIn("CONTINUE_WITHOUT_LOCAL_ROUTE_RULES",r)
        self.assertIn("CONTINUE_FILTER_WITHOUT_LOCAL_ROUTE_RULES",r)
        self.assertIn("if(result==NF_PACKET_RUNTIME_OK&&policy->runtime.debug)",r)
        self.assertLess(
            r.index("nf_selective_route_ps5_enforce("),
            r.index("/* Seed counter identities immediately after verified activation. */"))
        self.assertIn("selective-startup-failure=ROLLED_BACK",r)
        rollback=r.split("Selective PF_ROUTE admission happens after the IPFW generation",1)[1]
        self.assertIn("nf_ipfw_backend_ps5_deactivate(&backend)",rollback)
        self.assertIn("nf_packet_runtime_restore(&runtime)",rollback)
        self.assertIn("!selective_routes.compromised",rollback)
        self.assertIn("!runtime.tx_session.recovery_compromised",rollback)

if __name__=="__main__":
    unittest.main()
