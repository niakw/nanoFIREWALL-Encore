from pathlib import Path
import json
import sys
import unittest
from datetime import datetime, timezone
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from domain_ip_database import database, coverage, resolver_count, build, effective_cidrs, runtime_cidr_ceiling, runtime_db_byte_ceiling, publisher_coverage, shared_ip_report, project_deny_database
from update_ip_intel import retain_recent_missing, merge_priority_history, deny_extra_hosts
from generate_official_domain_names import render_priority
class CoverageTests(unittest.TestCase):
    def test_bounded_critical_startup_hosts_match_generated_policy(self):
        generated = (ROOT/"src/priority_domain_names.inc").read_text()
        self.assertEqual(generated, render_priority())
        for host in ("legaldoc.dl.playstation.net", "manuals.playstation.net",
                     "doc.dl.playstation.net", "store.playstation.com"):
            self.assertIn('"'+host+'"', generated)
        source = (ROOT/"src/runtime_main.c").read_text()
        self.assertIn("if(!duplicate&&*probe_count<NF_IPFW_QUAL_SHADOW_MAX)", source)
        self.assertNotIn("if(*probe_count>=NF_IPFW_QUAL_SHADOW_MAX)return -1;", source)

    def test_debug_selfprobe_is_bounded_and_rebased(self):
        source = (ROOT/"src/runtime_main.c").read_text()
        self.assertIn("QUALIFICATION_SELFPROBE_SUMMARY", source)
        self.assertIn("security.jail.jailed", source)
        self.assertIn("qualification_selfprobe(&backend,NULL)", source)
        self.assertIn("Debug-only IPFW evidence never controls PF_ROUTE authority.", source)
        self.assertIn('"BEFORE_NATIVE_REJECT_ROUTES"', source)
        self.assertIn('"AFTER_NATIVE_REJECT_ROUTES"', source)
        ipfw_probe=source.split("static int qualification_selfprobe_one",1)[1].split("typedef struct {",1)[0]
        route_probe=source.split("static int selective_send_one",1)[1].split("static int selective_send_probe_targets",1)[0]
        self.assertEqual(ipfw_probe.count("sendto(fd,&payload,sizeof(payload),MSG_DONTWAIT"),2)
        self.assertEqual(route_probe.count("sendto(fd,&payload,sizeof(payload),MSG_DONTWAIT"),2)
        self.assertIn('path=%s verdict=%s', source)
        self.assertIn('"DEFAULT_ALLOW"', source)
        self.assertIn('"TABLE_DENY"', source)
        self.assertIn('"NO_OWNED_RULE"', source)

    def test_runtime_cidr_ceiling_is_shared_with_native_table(self):
        self.assertEqual(runtime_cidr_ceiling(),8192)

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
        self.assertEqual(resolver_count(["8.8.8.8","https://dns.google/resolve@ecs=90.14.0.0/24","https://dns.google/resolve@ecs=82.64.0.0/24"]),1)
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
    def test_priority_history_preserves_rotating_addresses_and_age(self):
        now=datetime(2026,11,28,tzinfo=timezone.utc)
        old={"generated_at":"2026-11-20T00:00:00+00:00","observations":[{"domain":"playstation.com","addresses":[
            {"address":"8.8.8.8","resolvers":["a"]},
            {"address":"8.8.4.4","resolvers":["a"],"observed_at":"2026-11-01T00:00:00+00:00"}]}]}
        fresh=[{"domain":"playstation.com","addresses":[{"address":"9.9.9.9","resolvers":["b"]}]}]
        got=merge_priority_history(fresh,old,{"playstation.com"},now)
        self.assertEqual({a["address"] for a in got[0]["addresses"]},{"8.8.8.8","9.9.9.9"})
        self.assertEqual(next(a for a in got[0]["addresses"] if a["address"]=="8.8.8.8")["observed_at"],old["generated_at"])
    def test_extra_hosts_match_selected_masks_only(self):
        self.assertEqual(deny_extra_hosts("[denylist]\ndomain=*.example.com\ndomain=*playstation*\n",set(),["outside.net","api.playstation.com"],{"example.com"}),["api.playstation.com","www.example.com"])
    def test_provider_ranges_keep_specific_selectors(self):
        data=database([], [{"prefixes":["8.8.8.0/24"],"selectors":["*.example.com"]}],min_resolvers=1)
        self.assertIn(b"provider\t*.example.com\t8.8.8.0/24",data)
        self.assertNotIn(b"*sony*",data)
    def test_raw_database_has_separate_bounded_capacity(self):
        self.assertEqual(runtime_db_byte_ceiling(),1024*1024)

    def test_effective_ceiling_matches_runtime_union_not_raw_rows(self):
        profile="[denylist]\ndomain=*.example.com\n"
        data=database([
          {"domain":"a.example.com","addresses":[{"address":"8.8.8.8","resolvers":["a"]}]},
          {"domain":"b.example.com","addresses":[{"address":"8.8.8.9","resolvers":["a"]}]},
        ],[{"prefixes":["8.8.8.0/24"],"selectors":["*.example.com"]}],min_resolvers=1)
        report=coverage(profile,data)
        self.assertGreater(report["unique_cidrs"],report["effective_cidrs"])
        self.assertEqual([str(x) for x in effective_cidrs(profile,data)],["8.8.8.0/24"])


    def test_projection_preserves_provider_critical_exact_before_general(self):
        profile="[denylist]\n"+            "domain=critical.test\n"+            "domain=exact.test\n"+            "domain=*.pub.test\n"+            "domain=*.general.test\n"
        rows=HEADER=("# nanoFirewall domain-ip v1\n"+
            "provider\t*.pub.test\t9.9.9.0/24\n"+
            "dns\tcritical.test\t8.8.8.1/32\n"+
            "dns\texact.test\t8.8.8.2/32\n"+
            "dns\ta.pub.test\t9.9.9.9/32\n"+
            "dns\ta.general.test\t8.8.8.4/32\n").encode()
        cfg={"safety":{"max_official_effective_cidrs":3},
             "dns_observation":{"priority_exact_domains":["critical.test"]},
             "publisher_groups":[{"id":"pub","selectors":["*.pub.test"]}]}
        projected,report=project_deny_database(profile,rows,cfg,target=3)
        self.assertTrue(report["projected"])
        self.assertEqual(report["projected_effective_cidrs"],3)
        self.assertIn(b"provider\t*.pub.test\t9.9.9.0/24",projected)
        self.assertIn(b"dns\tcritical.test\t8.8.8.1/32",projected)
        self.assertIn(b"dns\texact.test\t8.8.8.2/32",projected)
        self.assertNotIn(b"dns\ta.general.test\t8.8.8.4/32",projected)

    def test_projection_is_deterministic_and_keeps_runtime_headroom(self):
        cfg=json.loads((ROOT/"intel/sources.json").read_text())
        target=cfg["safety"]["max_official_effective_cidrs"]
        self.assertEqual(target,7680)
        self.assertEqual(runtime_cidr_ceiling()-target,512)
        profile="[denylist]\ndomain=*.example.test\n"
        data=("# nanoFirewall domain-ip v1\n"+
              "".join(f"dns\th{i}.example.test\t11.{i}.0.1/32\n" for i in range(6))).encode()
        a,ra=project_deny_database(profile,data,cfg,target=4)
        b,rb=project_deny_database(profile,data,cfg,target=4)
        self.assertEqual(a,b);self.assertEqual(ra,rb)
        self.assertEqual(len(effective_cidrs(profile,a)),4)

    def test_publisher_coverage_and_shared_ip_detection(self):
        groups=[{"id":"a","label":"A","selectors":["*.a.test"]},{"id":"b","label":"B","selectors":["*.b.test"]}]
        deny=database([
          {"domain":"one.a.test","addresses":[{"address":"8.8.8.8","resolvers":["a"]}]},
          {"domain":"two.b.test","addresses":[{"address":"8.8.8.8","resolvers":["a"]}]},
          {"domain":"only.a.test","addresses":[{"address":"9.9.9.9","resolvers":["a"]}]},
        ],min_resolvers=1)
        allow=database([{"domain":"ok.test","addresses":[{"address":"8.8.8.8","resolvers":["a","b"]}]}])
        profile="[denylist]\ndomain=*.a.test\ndomain=*.b.test\n"
        report=publisher_coverage(profile,deny,groups,{"candidates":{"three.a.test":{}}},[])
        self.assertEqual(report["a"]["observed_domains"],2)
        self.assertEqual(report["a"]["discovered_candidates"],1)
        self.assertEqual(report["a"]["configured_wildcard_selectors"],1)
        self.assertEqual(report["a"]["wildcard_selectors_with_evidence"],1)
        self.assertEqual(report["a"]["discovery_pending"],1)
        shared=shared_ip_report(deny,allow,groups)
        self.assertEqual(shared["cross_publisher_ip_count"],1)
        self.assertEqual(shared["allow_deny_overlap_count"],1)
        self.assertEqual(shared["shared_domain_ips"][0]["risk"],"allow-deny-overlap")
        self.assertEqual(shared["max_domains_per_ip"],2)

    def test_main_publishes_coverage_and_shared_ip_reports(self):
        source=(ROOT/"tools"/"domain_ip_database.py").read_text()
        self.assertIn('"publisher-coverage.json"',source)
        self.assertIn('"shared-ip-report.json"',source)
        workflow=(ROOT/".github/workflows/ip-intel-weekly.yml").read_text()
        self.assertIn("intel/generated/publisher-coverage.json",workflow)
        self.assertIn("intel/generated/shared-ip-report.json",workflow)

    def test_published_bytes_match_builder(self):
        for name,data in build().items():
            self.assertEqual((ROOT/"intel/generated"/name).read_bytes(),data)

    def test_packager_does_not_duplicate_database_ceiling(self):
        source=(ROOT/"tools"/"package_firewall.py").read_text()
        self.assertIn("runtime_db_byte_ceiling",source)
        self.assertNotIn("MAX_DB = 512 * 1024",source)

    def test_active_base_capacity_is_independent_from_ini_capacity(self):
        active=(ROOT/"src"/"active_base.h").read_text()
        self.assertIn("NF_CIDR_TABLE_MAX_ENTRIES * 18u",active)
        self.assertIn("NF_DOMAIN_MAX_ENTRIES * (NF_DOMAIN_PATTERN_MAX + 1u)",active)
        self.assertNotIn("#define NF_ACTIVE_BASE_MAX NF_CONFIG_MAX_BYTES",active)
        io=(ROOT/"src"/"ps5_runtime_io.c").read_text()
        self.assertIn("read_active_base_bytes_status",io)
        pack=(ROOT/"tools"/"package_firewall.py").read_text()
        self.assertNotIn('len(data)>MAX_INI',pack)
