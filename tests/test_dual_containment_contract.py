from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class DualContainmentContractTests(unittest.TestCase):
    def test_no_internet_keeps_ipfw_and_adds_state_verified_route_containment(self):
        runtime=(ROOT/"src/runtime_main.c").read_text()
        route=(ROOT/"src/route_containment_ps5.c").read_text()
        self.assertIn("nf_route_containment_ps5_open(&route_guard)",runtime)
        self.assertIn("nf_route_containment_ps5_enforce(&route_guard)",runtime)
        self.assertIn("no_internet=DUAL_CONTAINMENT IPFW=ACTIVE ROUTE_DEFAULTS=REMOVED status-assurance=ROUTE_ISOLATION_V1",runtime)
        self.assertIn("status_assurance=NF_STATUS_POLICY_ROUTE_ISOLATION_V1",runtime)
        self.assertLess(runtime.index("nf_ipfw_backend_ps5_activate(&backend)"),
                        runtime.index("nf_route_containment_ps5_enforce(&route_guard)"))
        self.assertLess(runtime.index("nf_route_containment_ps5_restore(&route_guard)"),
                        runtime.rindex("nf_ipfw_backend_ps5_deactivate(&backend)"))
        self.assertIn('sysctlbyname("net.fibs"',route)
        self.assertIn("NET_RT_DUMP",route)
        self.assertIn("effect=DEFAULT_REMOVED",route)
        self.assertIn("case NF_ROUTE_GATEWAY_SPECIFIC:++found.gateway_specific;",route)
        self.assertIn("case NF_ROUTE_OTHER:++found.other;",route)
        self.assertIn("route-inventory phase=before family=IPv4",route)
        self.assertIn("route-inventory phase=after family=IPv6",route)
        self.assertIn("#define NF_ROUTE_MAX_DUMP_BYTES (8u*1024u*1024u)",route)
        self.assertIn("#define NF_ROUTE_MAX_ROUTES 65536u",route)
        self.assertIn("WAN_ISOLATION_NOT_PROVEN",route)
        self.assertIn("no claim of all-egress isolation",route)
        self.assertIn("restore-check family=IPv4",route)
        self.assertIn("restore-check family=IPv6",route)
        # All actual default gateways are discovered from FIB 0. A new
        # Wi-Fi/Ethernet default must get an independently checked token
        # even when there was no default in that family at startup.
        self.assertIn("if(capture4(c,before.route_ifindex)!=0)",route)
        self.assertIn("if(capture6(c,before.route_ifindex)!=0)",route)
        self.assertIn("c->route_ifindex4=expected_ifindex;c->initial4=1;",route)
        self.assertIn("c->route_ifindex6=route_ifindex;c->initial6=1;",route)
        self.assertIn("restore-token=REPLACED",route)
        self.assertIn("if_indextoname(ifindex,buffer)",route)
        self.assertIn("multiple-defaults-no-per-interface-API",route)
        self.assertIn("route-interface family=%s ifindex=%u interface=%s type=%s action=INVENTORY_ONLY",route)
        self.assertIn("read_default_state_ex(AF_INET,&v4,1)",route)
        self.assertIn("read_default_state_ex(AF_INET6,&v6,1)",route)
        self.assertIn("if_indextoname(routes[i].interface_id,ifname)",route)
        self.assertIn("return read_default_state_ex(family,state,0);",route)
        self.assertNotIn("before.route_ifindex!=c->route_ifindex4||",route)
        self.assertNotIn("before.route_ifindex!=c->route_ifindex6||",route)

    def test_selective_deny_is_defaultless_and_reuses_no_internet_guard(self):
        runtime=(ROOT/"src/runtime_main.c").read_text()
        route=(ROOT/"src/route_containment_ps5.c").read_text()
        native=(ROOT/"src/native_selective_route_ps5.c").read_text()
        self.assertIn("selective-network-baseline=DEFAULTLESS",runtime)
        self.assertIn("nf_route_containment_ps5_reconcile_defaults_only",runtime)
        self.assertIn("nf_native_selective_route_ps5_sync_split_transport(",runtime)
        self.assertIn("nf_native_selective_route_ps5_recover_previous_generation(",runtime)
        self.assertIn("effective_has4=table_has4&&!inherited_disabled4",runtime)
        self.assertIn("effective_has6=table_has6&&!inherited_disabled6",runtime)
        self.assertIn("split-transport=/1+/1",runtime)
        self.assertIn("default-route-policy=DELETE_RECREATED_/0",runtime)
        self.assertIn("selective-defaultless=OK",route)
        self.assertIn("state=CHANGED",route)
        self.assertIn("selective_log_valid",route)
        self.assertIn("selective_last_gateway4",route)
        self.assertIn("PRESERVE_WHILE_REMOVING_DEFAULT",route)
        self.assertIn("admission==NF_ROUTE_PREFLIGHT_REMOVE",route)
        self.assertIn("NF_STATUS_POLICY_NATIVE_SELECTIVE_V1",runtime)
        self.assertIn("status-assurance=NATIVE_SELECTIVE_V1",runtime)
        self.assertIn(".prefix_length=1",native)
        self.assertIn("default-route=ABSENT split-transport=ACTIVE",native)
        shutdown=runtime.split("shutdown: update worker drained",1)[1]
        self.assertLess(shutdown.index("nf_native_selective_route_ps5_restore(&native_selective)"),
                        shutdown.index("nf_route_containment_ps5_restore(&route_guard)"))
        self.assertLess(shutdown.index("nf_route_containment_ps5_restore(&route_guard)"),
                        shutdown.index("nf_ipfw_backend_ps5_deactivate(&backend)"))

    def test_unqualified_ipv6_has_no_escape_transport(self):
        native=(ROOT/"src"/"native_selective_route_ps5.c").read_text()
        runtime=(ROOT/"src"/"runtime_main.c").read_text()
        self.assertIn("effective6=use6&&s->qualified6",native)
        self.assertIn("family=IPv6 carriers=DISABLED",native)
        sync=native.split("int nf_native_selective_route_ps5_sync_split_transport(",1)[1].split("int nf_native_selective_route_ps5_enforce(",1)[0]
        self.assertLess(sync.index("if(!initial&&!changed)return 0;"),
                        sync.index("split-transport family=IPv6 carriers=DISABLED"))
        self.assertLess(sync.index("if(!initial&&!changed)return 0;"),
                        sync.index("split-transport family=IPv4 carriers=DISABLED"))
        self.assertIn("skipped-ipv6=%zu",native)
        self.assertIn("DEFAULTLESS",runtime)
        self.assertIn("nf_route_containment_ps5_reconcile_defaults_only",runtime)

    def test_failure_proof_and_route_rollback_contract(self):
        route=(ROOT/"src/route_containment_ps5.c").read_text()
        runtime=(ROOT/"src/runtime_main.c").read_text()
        self.assertIn("stage=fib-scope-unproven",route)
        self.assertIn("fib-scope source=PF_ROUTE-selector",route)
        self.assertIn("fib1=rc",route)
        self.assertIn("fib32767=rc",route)
        self.assertIn("rc1==-1&&err1==EINVAL",route)
        self.assertIn("rc_invalid==-1&&err_invalid==EINVAL",route)
        self.assertIn("refusing route mutations",route)
        self.assertIn("stage=sceNetInit",route)
        self.assertIn("st.route_ifindex==c->route_ifindex4",route)
        self.assertIn("st.route_ifindex==c->route_ifindex6",route)
        self.assertIn("stage=module-load",route)
        self.assertIn("stage=symbols",route)
        self.assertIn("stage=dump-size",route)
        self.assertIn("stage=dump-read",route)
        self.assertIn("stage=parse",route)
        self.assertLess(route.index("c->removed4=1;"),route.index("int raw=c->del4();"))
        self.assertLess(route.index("c->removed6=1;"),route.index("int raw=c->del6();"))
        self.assertIn("route-identity-changed",route)
        self.assertIn("nf_ps5_probe_snapshot_readonly(&app->snapshot)",runtime)
        self.assertIn("route-containment recovery=NOT_VERIFIED; IPFW retained",runtime)

    def test_shared_startup_inventory_precedes_every_active_policy(self):
        runtime=(ROOT/"src/runtime_main.c").read_text()
        snapshot=(ROOT/"src/ps5_snapshot_source.c").read_text()
        header=(ROOT/"src/ps5_snapshot_source.h").read_text()
        main=runtime.split("int main(void) {",1)[1]
        self.assertIn("nf_ps5_network_inventory_startup(",main)
        self.assertLess(main.index("nf_ps5_network_inventory_startup("),
                        main.index("run_packet_runtime(&app, &policy, &firmware, safeguard_mode)"))
        self.assertLess(main.index("nf_ps5_network_inventory_startup("),
                        main.index("run_observe_runtime(&app,&policy)"))
        self.assertIn("incomplete-snapshot filter=NOT_ACTIVE no-route-mutation",main)
        self.assertIn("if(inventory_rc!=0&&policy.runtime.mode!=NF_MODE_OBSERVE)",main)
        self.assertIn("nf_ps5_network_inventory_poll(",runtime)
        self.assertIn("next_topology_poll=monotonic_ms()+5000u",runtime)
        self.assertIn("nf_ps5_network_inventory_startup",header)
        self.assertIn("network-inventory phase=%s interfaces=%zu addresses=%zu routes=%zu",snapshot)
        self.assertIn("network-interface phase=%s name=%s ifindex=%u",snapshot)
        self.assertIn("gateway4=%zu gateway6=%zu",snapshot)
        self.assertIn("trusted-lan4=%zu trusted-lan6=%zu",snapshot)
        self.assertIn("source=PF_ROUTE+getifaddrs mutation=NONE",snapshot)
        self.assertIn("active-ipfw-rules=FROZEN",snapshot)
        self.assertIn("network_inventory_signature",snapshot)
        # Pure topology enumeration does not write to the routing table.
        inventory=snapshot.split("static uint64_t inventory_hash_bytes(",1)[1].split("int nf_ps5_verify_route_isolation(",1)[0]
        for unsafe in ("setsockopt(", "sysctlbyname(", "sceNetConfigDel", "socket(AF_ROUTE", "socket(PF_ROUTE"):
            self.assertNotIn(unsafe,inventory)

    def test_switch_recovery_and_gateway_specific_bypass_fail_closed(self):
        route=(ROOT/"src/route_containment_ps5.c").read_text()
        preflight=(ROOT/"src/route_preflight.h").read_text()
        workflow=(ROOT/".github/workflows/diagnostic.yml").read_text()
        self.assertIn('#include "route_preflight.h"',route)
        self.assertIn("NF_ROUTE_PREFLIGHT_ESCAPING_GATEWAY",preflight)
        self.assertIn("NF_ROUTE_PREFLIGHT_MULTIPLE_DEFAULTS",preflight)
        self.assertIn("NF_ROUTE_PREFLIGHT_UNKNOWN_INTERFACE",preflight)
        self.assertIn("if (gateway_specific_count)",preflight)
        self.assertIn("if (default_count > 1u)",preflight)
        self.assertIn("if (!default_ifindex)",preflight)
        self.assertIn(".rtf_lldata=RTF_LLDATA",route)
        self.assertIn(".af_link=AF_LINK",route)
        self.assertIn("nf_route_preflight_check(",route)
        self.assertIn("no-route-mutations",route)
        self.assertIn("no automatic restoration",route)
        self.assertIn("GATEWAY_SPECIFIC_ESCAPE; retaining IPFW",route)
        self.assertIn("v4.gateway_specific==0&&v6.gateway_specific==0",route)
        self.assertIn("if(c->compromised)return -1;",route)
        self.assertIn("tests/test_route_preflight.c",workflow)
        self.assertIn("route_ifname_still_matches(c->route_ifindex4,c->route_ifname4)",route)
        self.assertIn("route_ifname_still_matches(c->route_ifindex6,c->route_ifname6)",route)
        self.assertIn("current_native==c->native6",route)
        self.assertIn("INTERFACE_IDENTITY_CHANGED; no unsafe setter",route)
        self.assertIn("restore-check family=IPv4 raw=0x%08x ifindex=%u interface=%s",route)
        self.assertIn("restore-check family=IPv6 raw=0x%08x ifindex=%u interface=%s",route)
        restore=route.split("int nf_route_containment_ps5_restore(",1)[1].split(
            "int nf_route_containment_ps5_close(",1)[0]
        self.assertLess(restore.index("route_ifname_still_matches(c->route_ifindex6"),
                        restore.index("c->set6("))
        self.assertLess(restore.index("route_ifname_still_matches(c->route_ifindex4"),
                        restore.index("c->set4("))
        header=(ROOT/"src/route_containment_ps5.h").read_text()
        self.assertIn("char route_ifname4[32]",header)
        self.assertIn("char route_ifname6[32]",header)
        # Fresh route interface is recaptured before every native deletion,
        # even when the route token previously belonged to another interface.
        for family in (4,6):
            func=route.split(f"static int remove{family}(",1)[1].split(
                "int nf_route_containment_ps5_",1)[0]
            self.assertIn(f"capture{family}(c,before.route_ifindex)",func)
            self.assertIn(f"c->removed{family}=1;",func)
            self.assertIn(f"c->del{family}();",func)
            self.assertLess(func.index(f"capture{family}(c,before.route_ifindex)"),
                            func.index(f"c->removed{family}=1;"))
            self.assertLess(func.index(f"c->removed{family}=1;"),
                            func.index(f"c->del{family}();"))

    def test_route_containment_is_firmware_agnostic_and_never_writes_pf_route_socket(self):
        route=(ROOT/"src/route_containment_ps5.c").read_text()
        header=(ROOT/"src/route_containment_ps5.h").read_text()
        self.assertNotIn("firmware_major",route)
        self.assertNotIn("firmware_minor",route)
        self.assertNotIn("13.60",route)
        self.assertNotIn("AF_ROUTE",route)
        self.assertNotIn("socket(PF_ROUTE",route)
        self.assertIn("PF_ROUTE state before/after each mutation",header)

if __name__=="__main__":
    unittest.main()
