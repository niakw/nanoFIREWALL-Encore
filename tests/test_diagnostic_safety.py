from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]

class DiagnosticSafetyTests(unittest.TestCase):
    def test_diagnostic_contains_no_route_mutation_calls(self):
        source = (ROOT / "src" / "diagnostic.c").read_text(encoding="utf-8")
        # Symbol names may appear as strings for dlsym inventory, but the
        # diagnostic must never contain a direct mutating function call.
        forbidden = [
            r"\bsceNetConfig(?:Add|Del|Flush|Down|Set)\w*\s*\(",
            r"\bconnect\s*\(",
            r"\bsend(?:to)?\s*\(",
        ]
        for pattern in forbidden:
            self.assertIsNone(re.search(pattern, source), pattern)

    def test_route_inventory_is_explicitly_fib_aware(self):
        self.assertIn('sysctlbyname("net.fibs"', source := (ROOT / "src" / "diagnostic.c").read_text(encoding="utf-8"))
        self.assertIn("NET_RT_DUMP, 0, fib", source)
        self.assertIn("if (fibs == 1)", source)
        self.assertIn("multiple-routing-domains", source)
        self.assertNotIn("int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0};", source)

    def test_both_route_families_are_observed(self):
        source = (ROOT / "src" / "diagnostic.c").read_text(encoding="utf-8")
        self.assertIn('route_summary(AF_INET, "IPv4", 0)', source)
        self.assertIn('route_summary(AF_INET6, "IPv6", 0)', source)
        self.assertIn("no route changes attempted", source)

    def test_diagnostic_route_output_is_aggregate_only(self):
        source = (ROOT / "src" / "diagnostic.c").read_text(encoding="utf-8")
        self.assertNotIn("inet_ntop", source)
        self.assertNotIn("getnameinfo", source)
        self.assertIn("gateway_specific=%zu", source)
        self.assertIn("MAX_ROUTE_SNAPSHOT_BYTES", source)
        self.assertIn("MAX_ROUTE_RECORDS", source)
        self.assertIn("addresses_logged=0", source)
        self.assertIn("point_to_point=%u", source)

    def test_diagnostic_never_opens_raw_route_socket(self):
        source = (ROOT / "src" / "diagnostic.c").read_text(encoding="utf-8")
        self.assertNotRegex(source, r"\bsocket\s*\([^\n]*AF_ROUTE")
        self.assertNotRegex(source, r"\bsceNetSocket\s*\([^\n]*AF_ROUTE")

    def test_strict_policy_does_not_infer_private_prefixes(self):
        source = (ROOT / "src" / "policy.c").read_text(encoding="utf-8")
        for token in ("10.", "172.16", "192.168", "fc00", "fd00"):
            self.assertNotIn(token, source)

    def test_release_claims_remain_explicitly_scoped(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8").lower()
        security = (ROOT / "SECURITY.md").read_text(encoding="utf-8").lower()
        self.assertIn("no global zero-leak", readme)
        self.assertIn("all-ipfw-path", readme)
        self.assertIn("autoload-lifecycle", readme)
        self.assertIn("block_internet_except", readme)
        self.assertIn("global packet-filter qualification and autoload lifecycle remain unqualified", security)
        self.assertIn("scoped release qualification", security)
        self.assertIn("global hardware-security certification", security)
        self.assertIn("native_selective_v1", security)

if __name__ == "__main__":
    unittest.main()

class EnlargedRouteInventoryBounds(unittest.TestCase):
    def test_ps5_inventory_capacity_covers_observed_large_ipv4_dump(self):
        h=(ROOT/"src"/"ps5_snapshot_source.h").read_text()
        source=(ROOT/"src"/"ps5_snapshot_source.c").read_text()
        self.assertIn("#define NF_PS5_MAX_ROUTES 8192u",h)
        self.assertIn("#define NF_PS5_MAX_ROUTE_DUMP_BYTES (4u * 1024u * 1024u)",h)
        self.assertIn("bytes > NF_PS5_MAX_ROUTE_DUMP_BYTES",source)
        self.assertIn("*total >= NF_PS5_MAX_ROUTES",source)
        self.assertIn("NF_PS5_MAX_ROUTES - *total",source)
        self.assertGreater(4*1024*1024,1216920)
        self.assertGreater(8192,4690)

