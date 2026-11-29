from pathlib import Path
import sys
import unittest
from datetime import datetime,timezone
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import wildcard_discovery as w

class WildcardDiscovery(unittest.TestCase):
    def test_substring_and_suffix_semantics(self):
        match=w.matcher(["*playstation*","*.example.com"])
        self.assertTrue(match("a.playstation.co.jp"))
        self.assertTrue(match("playstation.net"))
        self.assertTrue(match("api.example.com"))
        self.assertFalse(match("example.com"))
        self.assertFalse(match("example.com.other.net"))
        self.assertIsNone(w.normalize_name("*.playstation.com"))
        self.assertIsNone(w.normalize_name("8.8.8.8"))
    def test_queue_and_source_failure(self):
        now=datetime(2026,11,28,tzinfo=timezone.utc)
        cfg={"priority_masks":["*playstation*"],"rotating_queries":0,"new_dns_budget":1,
             "crt_attempts":1}
        profile="[denylist]\ndomain=*playstation*\ndomain=*.example.com\n"
        with patch.object(w,"majestic_names",return_value={"playstation.co.jp","api.example.com"}),patch.object(w,"crt_names",side_effect=OSError("unavailable")):
            selected,report=w.discover(profile,[],{},cfg,now)
            self.assertEqual(selected,["playstation.co.jp"])
            self.assertEqual(report["never_attempted"],1)
            self.assertEqual(report["sources"][-1]["status"],"error")
            selected,next_report=w.discover(profile,[],report,cfg,now)
            # With a one-slot budget explicitly reserved for a critical mask,
            # the critical PlayStation candidate is intentionally retried.
            self.assertEqual(selected,["playstation.co.jp"])
            self.assertEqual(next_report["never_attempted"],1)
    def test_rotation(self):
        masks=["*playstation*","*.a.com","*.b.com","*.c.com","*.d.com","*.e.com"]
        self.assertEqual(w.plan_queries(masks,["*playstation*"],0,1),["*playstation*","*.a.com"])
        self.assertEqual(w.plan_queries(masks,["*playstation*"],1,1),["*playstation*","*.b.com"])
        got=w.plan_queries(masks,["*playstation*"],0,1,["*.c.com","*.d.com"],1)
        self.assertEqual(got[0],"*playstation*")
        self.assertEqual(len(got),3)
        self.assertTrue(got[1] in {"*.c.com","*.d.com"})
        self.assertTrue(got[2] in {"*.a.com","*.b.com","*.e.com"})


    def test_crt_timeout_is_configurable_and_bounded(self):
        now=datetime(2026,11,28,tzinfo=timezone.utc)
        cfg={"priority_masks":["*.example.com"],"rotating_queries":0,
             "new_dns_budget":1,"crt_attempts":1,"crt_timeout_seconds":7}
        profile="[denylist]\ndomain=*.example.com\n"
        seen=[]
        def fake(mask,matches,timeout=30):
            seen.append(timeout)
            return {"api.example.com"}
        with patch.object(w,"majestic_names",return_value=set()),patch.object(w,"crt_names",side_effect=fake):
            selected,_=w.discover(profile,[],{},cfg,now)
        self.assertEqual(selected,["api.example.com"])
        self.assertEqual(seen,[7.0])

    def test_dns_selection_reserves_capacity_for_critical_and_publishers(self):
        now=datetime(2026,11,28,tzinfo=timezone.utc)
        profile="[denylist]\ndomain=*playstation*\ndomain=*.publisher.test\ndomain=*.other.test\n"
        previous={"candidates":{
            "a.playstation.net":{"sources":["old"]},
            "b.playstation.net":{"sources":["old"]},
            "a.publisher.test":{"sources":["old"]},
            "b.publisher.test":{"sources":["old"]},
            "a.other.test":{"sources":["old"]},
            "b.other.test":{"sources":["old"]},
        }}
        cfg={"majestic":False,"priority_masks":["*playstation*"],
             "secondary_priority_masks":["*.publisher.test"],
             "rotating_queries":0,"secondary_rotating_queries":0,
             "new_dns_budget":4,"critical_dns_budget":1,"publisher_dns_budget":2}
        selected,report=w.discover(profile,[],previous,cfg,now)
        self.assertEqual(len(selected),4)
        self.assertEqual(report["selected_critical"],1)
        self.assertEqual(report["selected_publisher"],2)
        self.assertEqual(report["selected_general"],1)

    def test_crt_parallelism_is_bounded_and_deterministic(self):
        source=(ROOT/"tools"/"wildcard_discovery.py").read_text()
        self.assertIn("ThreadPoolExecutor(max_workers=crt_workers)",source)
        self.assertIn("min(2,int(config.get(\"crt_workers\",2))",source)
        self.assertIn("crt_attempts=max(1,min(3",source)
        self.assertIn("time.sleep(crt_backoff*(attempt+1))",source)
        self.assertIn("for mask in queries:",source)

    def test_crt_retry_is_bounded(self):
        now=datetime(2026,11,28,tzinfo=timezone.utc)
        cfg={"majestic":False,"priority_masks":["*.example.com"],"rotating_queries":0,
             "new_dns_budget":1,"crt_workers":1,"crt_attempts":2,"crt_backoff_seconds":0}
        profile="[denylist]\ndomain=*.example.com\n"
        with patch.object(w,"crt_names",side_effect=[OSError("busy"),{"api.example.com"}]) as call:
            selected,report=w.discover(profile,[],{},cfg,now)
        self.assertEqual(call.call_count,2)
        self.assertEqual(selected,["api.example.com"])
        crt=[x for x in report["sources"] if x["source"].startswith("crt.sh:")]
        self.assertEqual(crt[0]["status"],"ok")
        self.assertEqual(crt[0]["attempts"],2)
