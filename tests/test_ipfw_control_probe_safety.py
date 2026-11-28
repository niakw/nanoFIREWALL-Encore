from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[1]
SOURCE=(ROOT/"src"/"ipfw_control_probe.c").read_text(encoding="utf-8")
PROFILE=(ROOT/"src"/"ipfw_control_probe_profile.c").read_text(encoding="utf-8")

class IpfwControlProbeSafetyTests(unittest.TestCase):
    def test_manual_probe_has_reviewed_evidence_but_resident_stays_locked(self):
        self.assertRegex(PROFILE,r"\.enabled\s*=\s*1")
        self.assertRegex(PROFILE,r"\.evidence_id\s*=\s*20261128u")
        resident=(ROOT/"src"/"ipfw_qualification.c").read_text(encoding="utf-8")
        self.assertRegex(resident,r"\.evidence_id\s*=\s*0")
        self.assertRegex(resident,r"\.capabilities\s*=\s*0")

    def test_global_disabled_and_default_only_before_arm(self):
        arm=SOURCE.index("arm_file_valid_and_consume()")
        self.assertLess(SOURCE.index("global-ipfw-not-disabled-or-unreadable"),arm)
        self.assertLess(SOURCE.index("unexpected-baseline-rules"),arm)
        self.assertIn("global-enable=0 unchanged",SOURCE)
        self.assertNotIn("nf_ipfw_build_delete_request_ps5",SOURCE)
        self.assertIn("delete_owned_set(fd,NF_IPFW_STAGING_SET)",SOURCE)
        self.assertIn("delete_owned_set(fd,NF_IPFW_ACTIVE_SET)",SOURCE)

    def test_exact_firmware_and_one_shot_arm_are_required(self):
        self.assertIn("ALLOW_IPFW_CONTROL_PROBE_1360",SOURCE)
        self.assertIn("I_UNDERSTAND_IPFW_CONTROL_PROBE_REQUIRES_EXTERNAL_WAN_DENY_1360",SOURCE)
        self.assertIn("nf_ipfw_control_probe_profile_ready",SOURCE)
        self.assertIn("unlink(ARM_PATH)",SOURCE)

    def test_runtime_lock_precedes_arm_and_mutation(self):
        arm=SOURCE.index("arm_file_valid_and_consume()")
        self.assertLess(SOURCE.index("acquire_lock(&lock_fd)"),arm)
        self.assertGreater(SOURCE.index("set_state(fd,managed,0)"),arm)
        self.assertGreater(SOURCE.index("add_plan(fd,&plan)"),arm)
        self.assertGreater(SOURCE.index("swap_sets(fd)"),arm)

    def test_reserved_sets_are_empty_before_arm(self):
        arm=SOURCE.index("arm_file_valid_and_consume()")
        self.assertLess(SOURCE.index("reserved-sets-not-empty"),arm)
        self.assertIn("reserved_sets=29,30",SOURCE)

    def test_rule_install_happens_only_after_disable(self):
        self.assertLess(SOURCE.index("set_state(fd,managed,0)"),
                        SOURCE.index("add_plan(fd,&plan)"))

    def test_cleanup_restores_original_mask(self):
        self.assertIn("best_effort_cleanup",SOURCE)
        self.assertIn("restore_original_mask",SOURCE)
        self.assertIn("enable_mask_restored=1",SOURCE)

    def test_probe_is_separate_and_never_packaged(self):
        suite=(ROOT/"tools"/"assemble_suite.py").read_text(encoding="utf-8")
        fw=(ROOT/"tools"/"package_firewall.py").read_text(encoding="utf-8")
        workflow=(ROOT/".github"/"workflows"/"diagnostic.yml").read_text(encoding="utf-8")
        self.assertNotIn("ipfw-control-probe",suite)
        self.assertNotIn("ipfw_control_probe",suite)
        self.assertNotIn("ipfw-control-probe",fw)
        self.assertEqual(len(re.findall(r"path:\s*[^\n]*nanofirewall-ipfw-control-probe-locked\.elf",workflow)),0)
        self.assertNotIn("manual-disabled-set-control-probe-never-autoload",workflow)
        self.assertEqual(workflow.count("uses: actions/upload-artifact@"),1)
        self.assertIn("path: install-tree/",workflow)

    def test_probe_never_claims_packet_effects(self):
        self.assertIn("packet_effects=NOT_TESTED",SOURCE)
        self.assertNotIn("hardware_qualified = 1",SOURCE)

if __name__=="__main__":
    unittest.main()
