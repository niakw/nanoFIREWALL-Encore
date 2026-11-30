from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[1]

class IpfwBackendSafetyTests(unittest.TestCase):
    def test_selective_link_hook_is_bounded_and_restored(self):
        h=(ROOT/"src"/"ipfw_backend_ps5.h").read_text()
        c=(ROOT/"src"/"ipfw_backend_ps5.c").read_text()
        m=(ROOT/"src"/"runtime_main.c").read_text()
        self.assertIn("original_enable[3]",h)
        self.assertIn('"net.link.ether.ipfw"',c)
        self.assertIn("for(unsigned i=0;i<3;++i)if(b->enable_touched[i])",c)
        self.assertIn("nf_ipfw_backend_ps5_request_link_hook",c)
        self.assertIn("policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT",m)
        self.assertIn("link-control=%s",m)
        self.assertIn("baseline=already-enabled-without-owned-chain",c)
        self.assertIn("residual-hooks=RECOVERED",c)
        self.assertIn("for(unsigned i=0;i<3;++i)if(b->enable_touched[i])",c)

    def setUp(self):
        self.source=(ROOT/"src"/"ipfw_backend_ps5.c").read_text(encoding="utf-8")

    def test_open_checks_qualification_before_socket(self):
        gate=self.source.index("nf_ipfw_qualification_allows_runtime")
        sock=self.source.index("socket(AF_INET")
        self.assertLess(gate,sock)
        between=self.source[gate:sock]
        self.assertIn("NF_IPFW_BACKEND_UNQUALIFIED",between)

    def test_runtime_fault_does_not_restore_disabled_firewall(self):
        runtime=(ROOT/"src"/"runtime_main.c").read_text(encoding="utf-8")
        fault=runtime.index("fault-exit: retained kernel rules/hooks")
        restore=runtime.index("nf_ipfw_backend_ps5_deactivate(&backend)",fault)
        self.assertIn("return 16;",runtime[fault:restore])
        self.assertIn("nf_ipfw_dump_owned_chain",self.source)

    def test_current_profile_is_still_locked(self):
        q=(ROOT/"src"/"ipfw_qualification.c").read_text(encoding="utf-8")
        self.assertIn(".evidence_id=0",q.replace(" ",""))
        self.assertIn(".capabilities=0",q.replace(" ",""))

    def test_qualification_shadows_are_bounded_to_existing_deny_targets(self):
        runtime=(ROOT/"src"/"runtime_main.c").read_text(encoding="utf-8")
        header=(ROOT/"src"/"ipfw_backend_ps5.h").read_text(encoding="utf-8")
        self.assertIn("nf_ipfw_backend_ps5_set_qualification_shadows",runtime)
        self.assertIn("NF_IPFW_QUAL_SHADOW_MAX",header)
        self.assertIn("QUALIFICATION_TRAFFIC_BASELINE",runtime)
        self.assertIn("DIRECT_DENY_OBSERVED",runtime)
        self.assertIn("TABLE_DENY_OBSERVED",runtime)
        self.assertIn("DEFAULT_ALLOW_OBSERVED",runtime)
        self.assertIn("NO_RULE_TRAFFIC_OBSERVED",runtime)
        self.assertIn("generated-default-and-table=ANY_INTERFACE",runtime)
        self.assertIn("actual-packet-interception=NOT_PROVEN",runtime)
        wire=(ROOT/"src"/"ipfw_table_wire_ps5.c").read_text()
        generated=wire.split("int nf_ipfw_table_lookup_direction_wire_log(",1)[1].split("int nf_ipfw_table_lookup_direction_wire(",1)[0]
        for predicate in ("O_VIA", "O_RECV", "O_XMIT", "O_IPME", "O_IP_DST_ME", "O_IP_SRC_ME"):
            self.assertNotIn(predicate,generated)
        plan=(ROOT/"src"/"ipfw_plan.c").read_text()
        default_section=plan.split("static nf_ipfw_plan_result compile_default(",1)[1].split("nf_ipfw_plan_result nf_ipfw_plan_build(",1)[0]
        self.assertNotIn("NF_IPFW_OP_INTERFACE",default_section)
        self.assertIn("page-request=NOT_OBSERVED global-hook-coverage=NOT_PROVEN",runtime)
        self.assertIn("global_hook_coverage=NOT_PROVEN",runtime)
        self.assertIn("Counter silence alone does not prove",runtime)
        self.assertIn("cidr_contains_exact",self.source)
        self.assertIn("source=already-covered-table-entry",self.source)
        self.assertIn("backend->table.lookup_number-backend->qualification_shadow_count",self.source)
        self.assertIn("target->family==NF_RULE_AF_IPV6",self.source)
        self.assertNotIn("outbound deny-all",self.source)


    def test_stale_ipfw_recovery_is_owned_bounded_and_fail_closed(self):
        s=self.source
        self.assertIn("residual_rule_looks_owned",s)
        self.assertIn("residual_dump_looks_owned",s)
        self.assertIn("residual_table_probe",s)
        self.assertIn("residual_recover_if_owned",s)
        self.assertIn("NF_IPFW_ACTIVE_SET",s)
        self.assertIn("NF_IPFW_STAGING_SET",s)
        self.assertIn("NF_IPFW_RULE_BASE",s)
        self.assertIn("NF_IPFW_RULE_MAX",s)
        self.assertIn("residual-ipfw=FOREIGN",s)
        self.assertIn("residual-ipfw=RECOVERED",s)
        self.assertIn("residual-table=FOREIGN_OR_UNEXPECTED",s)
        self.assertIn("e==ENOENT||e==ESRCH",s)
        self.assertIn("residual-table=ABSENT",s)
        self.assertIn("baseline=already-enabled-without-owned-chain",s)
        self.assertNotIn("IP_FW_FLUSH",s)
        open_fn=s.split("nf_ipfw_backend_result nf_ipfw_backend_ps5_open(",1)[1]
        self.assertLess(open_fn.index("read_enable(i,&v)"),
                        open_fn.index("residual_recover_if_owned(backend,&initial.dump)"))

    def test_enabled_hook_recovery_requires_table_backed_owned_residual(self):
        s=self.source
        self.assertIn("residual-hooks=RECOVERED l3=DISABLED ownership=TABLE_BACKED_CHAIN",s)
        self.assertIn("enabled-l3-without-table-backed-owned-chain",s)
        self.assertIn("baseline=already-enabled-without-owned-chain",s)
        self.assertIn("baseline=hook-verify-failed",s)
        recover=s.split("static int residual_recover_if_owned",1)[1].split("nf_ipfw_backend_result nf_ipfw_backend_ps5_open",1)[0]
        self.assertIn("!has_rules||!uses_table||!table_exists",recover)
        self.assertIn("write_enable(i,0)",recover)
        open_fn=s.split("nf_ipfw_backend_result nf_ipfw_backend_ps5_open(",1)[1]
        self.assertLess(open_fn.index("get_dump(backend,&initial,0)"),
                        open_fn.index("residual_recover_if_owned(backend,&initial.dump)"))
        self.assertNotIn("baseline=already-enabled; refusing stale cleanup",open_fn)

    def test_mutation_transport_is_confined_to_backend(self):
        for path in (
            ROOT/"src"/"ipfw_encode_ps5.c",
            ROOT/"src"/"ipfw_request_ps5.c",
            ROOT/"src"/"ipfw_dump.c",
            ROOT/"src"/"ipfw_plan.c",
        ):
            source=path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"\bgetsockopt\s*\(",source),str(path))
            self.assertIsNone(re.search(r"\bsetsockopt\s*\(",source),str(path))
            self.assertIsNone(re.search(r"\bsocket\s*\(",source),str(path))

    def test_backend_matches_freebsd_ipfw3_get3_transport(self):
        # FreeBSD ipfw uses do_get3() for XADD and range/set operations
        # because those commands return result data through the same buffer.
        self.assertIn("getsockopt(fd, IPPROTO_IP, IP_FW3",self.source)
        self.assertIn("setsockopt(b->fd,IPPROTO_IP,IP_FW3",self.source)
        self.assertIn('sysctlbyname("net.inet.ip.fw.tables_sets"',self.source)
        self.assertIn("rc!=0&&e==ENOENT",self.source)
        self.assertIn("disabled-staging native readback qualification",self.source)
        self.assertIn("table-load=FAILED reason=",self.source)
        self.assertIn("nf_ipfw_table_add_reply_ok",self.source)
        self.assertIn("nf_ipfw_table_list_reply_ok",self.source)
        self.assertIn("nf_ipfw_table_find_wire",self.source)
        self.assertIn("nf_ipfw_table_find_reply_ok",self.source)
        self.assertIn("table-xfind-selftest=OK",self.source)
        self.assertIn("table-xfind-selftest=UNSUPPORTED; XLIST proves stored entries only",self.source)
        self.assertIn('unsupported=rc!=0&&(e==ENOTSUP||e==EOPNOTSUPP)',self.source)
        self.assertNotIn('unsupported=rc!=0&&e==EINVAL',self.source)
        self.assertIn("table_lookup_ok",self.source)
        self.assertNotIn("qualification-hook-probe=",self.source)
        self.assertNotIn("qualification-shadow=",self.source)
        self.assertNotIn("qualification_shadow_add",self.source)
        self.assertIn("nf_ipfw_table_lookup_direction_wire",self.source)
        self.assertIn("O_IP_SRC_LOOKUP",self.source)
        self.assertIn("O_IP_DST_LOOKUP",self.source)
        self.assertIn("b->table.fixed.count+2",self.source)
        self.assertIn("protocol=ANY ports=ANY",self.source)
        self.assertIn("static int ctl3_get",self.source)
        self.assertNotIn("IP_FW_FLUSH",self.source)
        runtime=(ROOT/"src"/"runtime_main.c").read_text()
        self.assertIn("HARDWARE_TRAVERSAL_VERIFIED",runtime)
        self.assertIn("HARDWARE_BLOCK_PATH_VERIFIED",runtime)
        self.assertIn("IPFW_COUNTERS",runtime)
        self.assertIn("IPFW_O_LOG",runtime)

if __name__=="__main__":
    unittest.main()

    def test_debug_probe_helpers_are_read_only(self):
        s=(ROOT/"src/ipfw_backend_ps5.c").read_text()
        contains=s.split("int nf_ipfw_backend_ps5_table_contains(",1)[1].split("int nf_ipfw_backend_ps5_rule_counter(",1)[0]
        counter=s.split("int nf_ipfw_backend_ps5_rule_counter(",1)[1].split("int nf_ipfw_backend_ps5_reject_sample(",1)[0]
        self.assertIn("table_find_one",contains)
        self.assertIn("get_dump",counter)
        for forbidden in ("setsockopt(","table_set(","tx_add_plan("):
            self.assertNotIn(forbidden,contains)
            self.assertNotIn(forbidden,counter)

    def test_table_lookup_uses_direct_endpoint_without_direction_or_me_gate(self):
        wire=(ROOT/"src/ipfw_table_wire_ps5.c").read_text()
        fn=wire.split("int nf_ipfw_table_lookup_direction_wire_log(",1)[1].split("int nf_ipfw_table_lookup_direction_wire(",1)[0]
        self.assertNotIn("O_IN",fn)
        self.assertNotIn("O_IP_DST_ME",fn)
        self.assertNotIn("O_IP_SRC_ME",fn)
        self.assertIn("O_IP_DST_LOOKUP",fn)
        self.assertIn("O_IP_SRC_LOOKUP",fn)
        self.assertIn("rule->act_ofs=1",fn)

    def test_xfind_enoent_is_miss(self):
        self.assertIn("int absent=rc!=0&&e==ENOENT",self.source)
        self.assertIn('absent?"MISS"',self.source)
        contains=self.source.split("int nf_ipfw_backend_ps5_table_contains(",1)[1].split("int nf_ipfw_backend_ps5_rule_counter(",1)[0]
        self.assertIn("rc==2?0",contains)
