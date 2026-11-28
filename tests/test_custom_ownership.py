from pathlib import Path
import unittest,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from generate_official_domain_names import render
class CustomOwnership(unittest.TestCase):
    def test_catalog_matches_shipped_profiles(self):
        self.assertEqual((ROOT/"src/official_domain_names.inc").read_text(),render())
    def test_scheduler_and_persistence(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        self.assertNotIn("priority_name",s)
        self.assertIn("if(!nf_policy_custom_eligible(runtime->policy,index))continue;",s)
        self.assertIn("int worker_ready=custom_count!=0;",s)
        self.assertIn("build-commit=%s",s)
        io=(ROOT/"src/ps5_runtime_io.c").read_text()
        self.assertNotIn("nf_ps5_prepare_custom_caches",io)
        self.assertIn("if(!nf_policy_custom_count(p))return 0;",io)
        self.assertIn("if(same){free(data);return 0;}",io)
