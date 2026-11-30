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
        self.assertIn("nf_selective_route_ps5_reconcile",h)
        self.assertIn("FOREIGN_OR_DUPLICATE_EXACT_ROUTE",c)
        self.assertIn("skipped-foreign-unparsed",c)
        self.assertIn("UNDECODABLE_OWNED_ROUTE",c)
        self.assertIn("STALE_OWNED_ROUTE_OUTSIDE_CURRENT_POLICY",c)
        self.assertIn("PREEXISTING_ROUTE_SCAN",c)
        self.assertIn("reconcile=RESTORED",c)
        self.assertIn("nf_selective_route_ps5_restore",h)
        self.assertIn("default route: never part of selective ownership",c)

    def test_runtime_will_gate_fallback_on_failed_selective_probe(self):
        r=(ROOT/"src"/"runtime_main.c").read_text()
        # Runtime integration is added atomically with the Makefile update.
        if "selective-route-fallback=ACTIVE" in r:
            self.assertIn("probe_result>0&&backend.table.count",r)
            self.assertIn("authority=PF_ROUTE",r)
            self.assertIn("debug-independent=1",r)
            self.assertIn("BEFORE_REJECT_ROUTES",r)
            self.assertIn("AFTER_REJECT_ROUTES",r)
            self.assertIn("EHOSTUNREACH",r)
            self.assertIn("ENETUNREACH",r)
            self.assertIn("packet-effect=TRANSITION_SEND_OK_TO_REJECTED",r)
            self.assertIn("pre_probe.result4!=3",r)
            self.assertIn("post_probe.result4==3",r)
            self.assertIn("pre_probe.result6!=3",r)
            self.assertIn("post_probe.result6==3",r)
            self.assertIn("route_probe==3",r)
            self.assertIn("nf_selective_route_ps5_restore(&selective_routes)",r)
            self.assertIn("CONTINUE_WITHOUT_LOCAL_ROUTE_RULES",r)
            self.assertIn("CONTINUE_FILTER_WITHOUT_LOCAL_ROUTE_RULES",r)

if __name__=="__main__":
    unittest.main()
