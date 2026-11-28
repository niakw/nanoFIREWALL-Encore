from pathlib import Path
import sys
import unittest
from datetime import datetime, timezone
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from domain_ip_database import database, coverage, resolver_count, build
from update_ip_intel import retain_recent_missing
class CoverageTests(unittest.TestCase):
    def test_cdn_divergence_and_allow_independent_votes(self):
        items=[{"domain":"example.com","addresses":[
          {"address":"8.8.8.8","resolvers":["1.1.1.1"]},
          {"address":"8.8.4.4","resolvers":["1.1.1.1","https://cloudflare-dns.com/dns-query"]},
          {"address":"9.9.9.9","resolvers":["1.1.1.1","https://dns.google/dns-query"]}]}]
        deny=database(items,min_resolvers=1)
        allow=database(items)
        self.assertIn(b"8.8.8.8/32",deny)
        self.assertNotIn(b"8.8.4.4/32",allow)
        self.assertIn(b"9.9.9.9/32",allow)
        self.assertEqual(resolver_count(["1.1.1.1","https://cloudflare-dns.com/dns-query"]),1)
        r=coverage("[denylist]\ndomain=example.com\ndomain=*.example.com\ndomain=unknown.example\n",deny)
        self.assertEqual(r["exact_missing"],["unknown.example"])
        self.assertEqual(r["wildcard_without_evidence"],["*.example.com"])
    def test_retention_never_refreshes_old_timestamp(self):
        old={"generated_at":"2026-11-20T00:00:00+00:00","observations":[{"domain":"a.example","addresses":[{"address":"8.8.8.8","resolvers":["a"]}]}]}
        now=datetime(2026,11,28,tzinfo=timezone.utc)
        result=retain_recent_missing({"a.example"},[],old,now)
        self.assertEqual(result[0]["observed_at"],old["generated_at"])
        self.assertTrue(result[0]["retained"])
        self.assertEqual(retain_recent_missing(set(),[],old,now),[])
        self.assertEqual(retain_recent_missing({"a.example"},[],old,datetime(2026,12,10,tzinfo=timezone.utc)),[])
    def test_published_bytes_match_builder(self):
        for name,data in build().items():
            self.assertEqual((ROOT/"intel/generated"/name).read_bytes(),data)
