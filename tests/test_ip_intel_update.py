import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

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

    def test_priority_names_follow_active_wildcards(self):
        profile = "[denylist]\ndomain=*playstation*\n"
        result = intel.add_priority_domains(profile, ["playstation.com", "www.playstation.com", "unrelated.com"])
        self.assertEqual(intel.parse_exact_domains(result, 10), ["playstation.com", "www.playstation.com"])
        self.assertEqual(intel.add_priority_domains(result, ["playstation.com"]), result)
        self.assertEqual(intel.add_priority_domains("[denylist]\ndomain=example.com\n", ["playstation.com"]), "[denylist]\ndomain=example.com\n")

    def test_fetch_json_rejects_zero_attempts(self):
        with self.assertRaises(ValueError):
            intel.fetch_json("https://example.invalid", attempts=0)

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

    def test_consensus_preseed_requires_multiple_resolvers_and_skips_authoritative(self):
        observed = [
            {"domain": "a.example", "addresses": [
                {"address": "203.0.113.10", "resolvers": ["1.1.1.1", "9.9.9.9"]},
                {"address": "198.51.100.2", "resolvers": ["1.1.1.1"]},
                {"address": "160.33.55.4", "resolvers": ["1.1.1.1", "9.9.9.9"]}
            ]}
        ]
        got = intel.consensus_observed_cidrs(
            observed, ["160.33.55.0/24"], 2, 10)
        self.assertEqual(got, ["203.0.113.10/32"])

    def test_ecs_variants_do_not_inflate_resolver_consensus(self):
        labels = [
            "8.8.8.8",
            "https://dns.google/resolve@ecs=90.14.0.0/24",
            "https://dns.google/resolve@ecs=82.64.0.0/24",
        ]
        self.assertEqual(intel.resolver_count(labels), 1)

    def test_ecs_subnets_are_global_ipv4_24s(self):
        import json, ipaddress
        cfg=json.loads((ROOT/"intel"/"sources.json").read_text())
        subnets=cfg["dns_observation"]["ecs_client_subnets"]
        self.assertGreaterEqual(len(subnets), 10)
        for value in subnets:
            net=ipaddress.ip_network(value, strict=True)
            self.assertEqual(net.version,4)
            self.assertEqual(net.prefixlen,24)
            self.assertTrue(net.is_global)

    def test_discovery_budget_and_ecs_are_expanded(self):
        import json
        cfg=json.loads((ROOT/"intel"/"sources.json").read_text())
        d=cfg["dns_observation"]["passive_discovery"]
        self.assertGreaterEqual(d["new_dns_budget"],768)
        self.assertGreaterEqual(d["rotating_queries"],12)
        self.assertGreaterEqual(d["secondary_rotating_queries"],10)
        self.assertLessEqual(d["crt_workers"],2)
        self.assertLessEqual(d["crt_timeout_seconds"],12)\n        self.assertGreaterEqual(len(cfg.get("publisher_groups",[])),10)


    def test_publisher_ct_masks_cover_each_group_without_query_flood(self):
        from datetime import datetime,timezone
        profile="[denylist]\n"+            "domain=*.a.test\n"+            "domain=*.a2.test\n"+            "domain=*.b.test\n"
        groups=[
          {"id":"a","selectors":["*.a.test","*.a2.test"]},
          {"id":"b","selectors":["*.b.test"]},
        ]
        got=intel.publisher_discovery_masks(profile,groups,datetime(2026,11,29,tzinfo=timezone.utc))
        self.assertEqual(len(got),2)
        self.assertIn("*.b.test",got)
        self.assertEqual(len(set(got)),2)

    def test_configured_consensus_evidence_ceiling_tracks_bounded_table_scale(self):
        import json,re
        cfg=json.loads((ROOT/"intel"/"sources.json").read_text())
        header=(ROOT/"src"/"rule_engine.h").read_text()
        match=re.search(r"NF_CIDR_TABLE_MAX_ENTRIES\s+(\d+)u",header)
        self.assertIsNotNone(match)
        self.assertEqual(cfg["safety"]["max_consensus_observed_ips"],int(match.group(1)))

    def test_consensus_preseed_has_hard_ceiling(self):
        observed = [{"domain": "x", "addresses": [
            {"address": "203.0.113.1", "resolvers": ["a", "b"]},
            {"address": "203.0.113.2", "resolvers": ["a", "b"]}
        ]}]
        with self.assertRaises(ValueError):
            intel.consensus_observed_cidrs(observed, [], 2, 1)

    def test_combined_profile_keeps_ip_intelligence_out_of_ordered_rules(self):
        profile = "[firewall]\\nmode=allow_internet_except\\n[denylist]\\ndomain=sony.com\\n"
        out = intel.render_combined_profile(
            profile, ["160.33.55.0/24", "2620:106:7080::/48"])
        self.assertIn("domain=sony.com", out)
        self.assertNotIn("cidr=", out)
        self.assertIn("authoritative_provider_prefixes=2", out)
        preseed = intel.render_combined_profile(
            profile, ["160.33.55.0/24"], ["203.0.113.10/32"])
        self.assertNotIn("cidr=", preseed)
        self.assertIn("consensus_observed_host_prefixes=1", preseed)
        self.assertIn("shared-CDN false positives", preseed)

if __name__ == "__main__":
    unittest.main()

class AsnCandidateDiscoveryTests(unittest.TestCase):
    def test_candidate_origins_are_evidence_only_and_budgeted(self):
        dns=[{"domain":"api.example.test","addresses":[{"address":"8.8.8.8","resolvers":["a"]}]}]
        groups=[{"id":"example","label":"Example","selectors":["*.example.test"]}]
        def fake(url,timeout=20.0,attempts=3):
            if "network-info" in url:
                return {"data":{"prefix":"8.8.8.0/24","asns":[15169]}}
            if "as-overview" in url:
                return {"data":{"holder":"GOOGLE - Google LLC"}}
            raise AssertionError(url)
        with patch.object(intel,"fetch_json",side_effect=fake):
            got=intel.publisher_asn_candidates(dns,groups,[],budget=1,per_group=1)
        self.assertEqual(got["queries_used"],1)
        self.assertEqual(got["publishers"]["example"]["candidates"][0]["asn"],15169)
        self.assertIn("No ASN is enforced",got["note"])

    def test_configured_group_is_not_researched(self):
        dns=[{"domain":"api.example.test","addresses":[{"address":"8.8.8.8","resolvers":["a"]}]}]
        groups=[{"id":"example","label":"Example","selectors":["*.example.test"]}]
        configured=[{"asn":64500,"selectors":["*.example.test"]}]
        with patch.object(intel,"fetch_json",side_effect=AssertionError("network must not be used")):
            got=intel.publisher_asn_candidates(dns,groups,configured,budget=4,per_group=2)
        self.assertNotIn("example",got["publishers"])

    def test_shared_address_candidate_is_flagged_for_review(self):
        dns=[
          {"domain":"api.a.test","addresses":[{"address":"8.8.8.8","resolvers":["x"]}]},
          {"domain":"api.b.test","addresses":[{"address":"8.8.8.8","resolvers":["x"]}]},
        ]
        groups=[
          {"id":"a","label":"A","selectors":["*.a.test"]},
          {"id":"b","label":"B","selectors":["*.b.test"]},
        ]
        def fake(url,timeout=20.0,attempts=3):
            if "network-info" in url:
                return {"data":{"prefix":"8.8.8.0/24","asns":[15169]}}
            if "as-overview" in url:
                return {"data":{"holder":"GOOGLE - Google LLC"}}
            raise AssertionError(url)
        with patch.object(intel,"fetch_json",side_effect=fake):
            got=intel.publisher_asn_candidates(dns,groups,[],budget=2,per_group=1)
        candidate=got["publishers"]["a"]["candidates"][0]
        self.assertTrue(candidate["shared_observation_risk"])
        self.assertEqual(candidate["max_groups_per_sample_ip"],2)
        self.assertEqual(candidate["review_status"],"shared-origin-review")
