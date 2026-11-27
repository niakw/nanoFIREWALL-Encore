import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("review",ROOT/"tools"/"review_evidence.py")
review=importlib.util.module_from_spec(spec); spec.loader.exec_module(review)

DIAG="""firmware=13.60 raw=0x13600000 target_13_60=1
routing_domains=1 strict_eligible=1
interface name=lo0 index=1 up=1 loopback=1 point_to_point=0
interface name=eth0 index=7 up=1 loopback=0 point_to_point=0
route_snapshot=IPv4 fib=0 bytes=100 records=4 defaults=1 connected=3 gateway_specific=0 other=0 parse=OK
route_scope=IPv4 connected=3 matchable=3 unmatched=0 addresses_logged=0
route_snapshot=IPv6 fib=0 bytes=120 records=5 defaults=1 connected=4 gateway_specific=0 other=0 parse=OK
route_scope=IPv6 connected=4 matchable=4 unmatched=0 addresses_logged=0
"""
CAL="""firmware=13.60 raw=0x13600000
symbols init=1 term=1 get4=1 get6=1 name_to_index=1 mutators_resolved=0
sceNetInit raw_rc_signed=7 raw_rc_hex=0x00000007
get_default_v4 raw_rc_signed=11 raw_rc_hex=0x0000000b output_changed=1 bytes_logged=0
get_default_v6 raw_rc_signed=21 raw_rc_hex=0x00000015 output_changed=1 bytes_logged=0
"""+"".join(f"name_to_index native_id={i} raw_rc_signed={7 if i==3 else -1} raw_rc_hex={'0x00000007' if i==3 else '0xffffffff'}\n" for i in range(16))+"""sceNetTerm skipped=init-result-not-zero
"""
MUT="""probe=ARMED token=consumed
del4 raw=0x0000000c effect=DEFAULT_REMOVED
set4 raw=0x0000000d restore=PROVEN
del6 raw=0x00000016 effect=DEFAULT_REMOVED
set6 raw=0x00000017 restore=PROVEN
net_init raw=0x00000007 expected=1
get4 raw=0x0000000b expected=1
get6 raw=0x00000015 expected=1
net_term raw=0x00000008 expectation_known=0 match_if_known=1
qualification del4=0x0000000c set4=0x0000000d del6=0x00000016 set6=0x00000017
"""

class EvidenceReviewTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name)
        (self.root/"diag.log").write_text(DIAG)
        (self.root/"cal.log").write_text(CAL)
        (self.root/"mut.log").write_text(MUT)

    def test_readonly_review_never_activates(self):
        obj=review.review_readonly(str(self.root/"diag.log"),str(self.root/"cal.log"))
        self.assertTrue(obj["review_required"])
        self.assertFalse(obj["auto_activates_anything"])
        self.assertTrue(obj["mutation_probe_profile_prerequisites_met"])
        self.assertEqual(obj["native_readonly"]["init_success_raw"],7)
        self.assertEqual(len(obj["native_readonly"]["name_to_index_scan"]),16)

    def test_mutation_review_builds_eight_operation_template_only(self):
        ro=review.review_readonly(str(self.root/"diag.log"),str(self.root/"cal.log"))
        rop=self.root/"readonly.json"; rop.write_text(json.dumps(ro))
        obj=review.review_mutation(str(rop),str(self.root/"mut.log"))
        self.assertTrue(obj["review_required"])
        self.assertFalse(obj["production_release_ready"])
        self.assertEqual(
            obj["native_abi_profile_template"]["success_raw"],
            [7,8,11,12,13,21,22,23])
        self.assertEqual(
            obj["broader_qualification_template"]["release_capabilities_not_yet_proven"],
            ["LIFECYCLE","EXTERNAL_CAPTURE"])

    def test_rejects_mutation_disagreement(self):
        ro=review.review_readonly(str(self.root/"diag.log"),str(self.root/"cal.log"))
        rop=self.root/"readonly.json"; rop.write_text(json.dumps(ro))
        bad=MUT.replace("get4 raw=0x0000000b","get4 raw=0x00000063")
        (self.root/"bad.log").write_text(bad)
        with self.assertRaises(ValueError):
            review.review_mutation(str(rop),str(self.root/"bad.log"))

    def test_rejects_route_escape_in_readonly_evidence(self):
        bad=DIAG.replace("gateway_specific=0","gateway_specific=1",1)
        (self.root/"bad-diag.log").write_text(bad)
        with self.assertRaises(ValueError):
            review.review_readonly(str(self.root/"bad-diag.log"),str(self.root/"cal.log"))

    def test_rejects_unmatched_connected_route_scope(self):
        bad=DIAG.replace(
            "route_scope=IPv6 connected=4 matchable=4 unmatched=0",
            "route_scope=IPv6 connected=4 matchable=3 unmatched=1")
        (self.root/"bad-scope.log").write_text(bad)
        with self.assertRaises(ValueError):
            review.review_readonly(
                str(self.root/"bad-scope.log"), str(self.root/"cal.log"))

if __name__=="__main__":
    unittest.main()
