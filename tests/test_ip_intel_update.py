import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "intel", ROOT / "tools" / "update_ip_intel.py")
intel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(intel)

class IpIntelTests(unittest.TestCase):
    def test_exact_domains_skip_wildcards(self):
        profile = """[firewall]
mode=allow_internet_except
[denylist]
domain=example.com
domain=*.example.net
domain=*sony*
domain=api.playstation.com
"""
        self.assertEqual(
            intel.parse_exact_domains(profile, 10),
            ["example.com", "api.playstation.com"])

    def test_prefix_requires_global_canonical_network(self):
        self.assertEqual(intel.normalized_prefix("160.33.55.0/24"),
                         "160.33.55.0/24")
        with self.assertRaises(ValueError):
            intel.normalized_prefix("192.168.1.0/24")
        with self.assertRaises(ValueError):
            intel.normalized_prefix("160.33.55.1/24")

    def test_churn_gate(self):
        self.assertEqual(intel.churn_ratio(set(), {"1.1.1.0/24"}), 0.0)
        self.assertGreater(
            intel.churn_ratio({"1.1.1.0/24"}, {"2.2.2.0/24"}), 1.0)

    def test_combined_profile_appends_cidrs_to_denylist(self):
        profile = "[firewall]\nmode=allow_internet_except\n[denylist]\ndomain=sony.com\n"
        out = intel.render_combined_profile(
            profile, ["160.33.55.0/24", "2620:106:7080::/48"])
        self.assertIn("domain=sony.com", out)
        self.assertIn("cidr=160.33.55.0/24", out)
        self.assertIn("cidr=2620:106:7080::/48", out)

if __name__ == "__main__":
    unittest.main()
