from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]

class MutationProbeSafetyTests(unittest.TestCase):
    def test_checked_in_probe_profile_is_locked(self):
        profile = (ROOT / "src" / "mutation_probe_profile.c").read_text()
        self.assertRegex(profile, r"\.enabled\s*=\s*0")
        self.assertRegex(profile, r"\.evidence_id\s*=\s*0")

    def test_probe_requires_and_consumes_explicit_arm_token(self):
        source = (ROOT / "src" / "mutation_probe.c").read_text()
        self.assertIn("I_UNDERSTAND_EXTERNAL_WAN_DENY_REQUIRED_1360", source)
        consume = source.index("arm_file_valid_and_consume()")
        delete4 = source.index("sceNetConfigDelDefaultRoute()")
        self.assertLess(consume, delete4)
        self.assertIn("return unlink(ARM_PATH)==0 ? 0 : -1", source)

    def test_probe_is_not_a_suite_installable_file(self):
        packaging = (ROOT / "tools" / "assemble_suite.py").read_text()
        self.assertNotIn("mutation-probe", packaging)
        self.assertNotIn("mutation_probe", packaging)

    def test_probe_is_not_uploaded_as_normal_artifact(self):
        workflow = (ROOT / ".github" / "workflows" / "diagnostic.yml").read_text()
        # Building the locked probe is useful; publishing it for installation is not.
        self.assertNotRegex(
            workflow,
            r"path:\s*[^\n]*nanofirewall-mutation-probe-locked\.elf",
        )

    def test_readonly_probes_remain_separate(self):
        workflow = (ROOT / ".github" / "workflows" / "diagnostic.yml").read_text()
        # Probes are compiled and checked, but not offered as downloads.
        self.assertIn("make clean all", workflow)
        self.assertIn("Prove read-only ELFs have no linked network-mutator imports", workflow)
        self.assertEqual(workflow.count("uses: actions/upload-artifact@"), 1)
        upload = workflow.split("uses: actions/upload-artifact@", 1)[1]
        self.assertIn("name: nanoFirewall-Encore", upload)
        self.assertIn("path: install-tree/", upload)
        self.assertNotIn(".zip", upload)
        self.assertNotIn(".elf", upload)
        self.assertIn('--stage-dir "install-tree"', workflow)

    def test_runtime_and_sony_constructor_both_gate_live_mutators(self):
        runtime = (ROOT / "src" / "runtime_main.c").read_text()
        adapter = (ROOT / "src" / "sony_adapter.c").read_text()
        gate = (ROOT / "src" / "qualification_gate.c").read_text()

        self.assertLess(
            runtime.index("nf_qualification_allows_mutation"),
            runtime.index("nf_sony_adapter_open"),
        )
        self.assertLess(
            adapter.index("nf_qualification_allows_mutation"),
            adapter.index('dlopen("libSceNet.sprx"'),
        )
        self.assertIn(".capabilities = 0", gate)
        self.assertIn(".evidence_id = 0", gate)
        self.assertNotIn(".hardware_qualified = 1", gate)

if __name__ == "__main__":
    unittest.main()
