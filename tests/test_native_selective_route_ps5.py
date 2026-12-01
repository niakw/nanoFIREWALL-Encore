from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class NativeSelectiveRouteContract(unittest.TestCase):
    def test_native_backend_uses_sony_control_and_independent_readback(self):
        c=(ROOT/"src"/"native_selective_route_ps5.c").read_text()
        h=(ROOT/"src"/"native_selective_route_ps5.h").read_text()
        r=(ROOT/"src"/"runtime_main.c").read_text()
        mk=(ROOT/"Makefile").read_text()
        for symbol in ("sceNetConfigAddRoute","sceNetConfigAddRouteWithInterface","sceNetConfigDelRoute",
                       "sceNetConfigAddRoute6","sceNetConfigDelRoute6",
                       "sceNetConfigGetDefaultRoute","sceNetGetNameToIndex"):
            self.assertIn(symbol,c)
        self.assertIn("PF_ROUTE=READBACK_ONLY",c)
        self.assertIn("loopback4_gateway",c)
        self.assertIn("gateway4_loopback",c)
        self.assertIn("int host=c->prefix_length==32u?1:0",c)
        self.assertIn("host-flag-authority=ADVISORY",c)
        self.assertIn("RTF_HOST is",c)
        self.assertIn("ipv4-block-gateway=LOOPBACK",c)
        self.assertIn("strategy=GLOBAL_LOOPBACK",c)
        self.assertIn("ipv4-scope=GLOBAL",c)
        self.assertIn('if_nametoindex("lo0")',c)
        self.assertIn("return s->add4(&dst,&block_gateway,&mask,host)",c)
        self.assertIn("NATIVE_ROUTE_QUALIFY",c)
        self.assertIn("restored-send=%u",c)
        self.assertIn("topology=CHANGED action=REBUILD_DEFAULTLESS_CARRIERS",c)
        self.assertIn("native-selective restore=COMPLETE",c)
        self.assertIn("src/native_selective_route_ps5.c",mk)
        self.assertIn("nf_native_selective_route_ps5_qualify(",h)
        self.assertIn("nf_native_selective_route_ps5_sync_split_transport(",h)
        self.assertIn("nf_native_selective_route_ps5_enforce(",h)
        self.assertIn("transport_active",h)
        self.assertIn("split-transport=ACTIVE",c)
        self.assertIn("carrier_plan",c)
        self.assertIn(".prefix_length=1",c)
        self.assertIn("default-route=ABSENT split-transport=ACTIVE",c)
        self.assertIn("previous-generation-recovery=BEGIN",c)
        self.assertIn("previous-generation-recovery=COMPLETE",c)
        self.assertIn("previous_deny_shape",c)
        self.assertIn("public_target(&r->cidr)",c)
        self.assertIn("wanted_index>=0&&!inherited_owned",c)
        self.assertIn("if(inherited_owned)",c)
        self.assertIn("NF_CIDR_TABLE_MAX_ENTRIES,&stale",c)
        self.assertIn("NF_CIDR_TABLE_MAX_ENTRIES,&residual",c)
        self.assertIn("inherited_carrier_pair",c)
        self.assertIn("sceNetConfigSetDefaultRoute",c)
        self.assertIn("sceNetConfigSetDefaultRoute6",c)
        self.assertIn("nf_native_selective_route_ps5_recover_previous_generation(",h)
        self.assertIn("int dst_zero=1",c)
        self.assertIn("else if(!mask||mask->sa_len==0u)",c)
        self.assertIn("if(!dst_zero)return 1;",c)
        self.assertIn("out->cidr.prefix_length==0u&&dst_zero",c)
        self.assertIn("authority=libSceNet",r)
        self.assertIn("PF_ROUTE=READBACK_ONLY",r)
        self.assertIn("action=DEFAULT_ROUTE_RECAPTURE_AND_SPLIT_REVERIFY",r)

    def test_native_return_codes_are_not_enforcement_authority(self):
        c=(ROOT/"src"/"native_selective_route_ps5.c").read_text()
        self.assertIn("inspect_exact(target,&r,&matches)",c)
        self.assertIn("probe_send(target,&e1)==0",c)
        self.assertIn("verify_owned(s)",c)
        self.assertNotIn("raw_add==0",c)
        self.assertNotIn("raw_del==0",c)
        q4=c.split("static int qualify_one4",1)[1].split("static int qualify_one6",1)[0]
        self.assertNotIn("RTF_REJECT",q4)
        self.assertIn("gateway=LOOPBACK",q4)
        self.assertIn("gateway4_loopback(&r)",q4)
        self.assertNotIn("&&host_flag&&",q4)
        owned=c.split("static int route_owned",1)[1].split("static void mark_bypass",1)[0]
        self.assertNotIn("host_shape",owned)
        self.assertIn("exact /32",owned)

    def test_unqualified_ip_family_is_fail_closed_not_a_startup_abort(self):
        c=(ROOT/"src"/"native_selective_route_ps5.c").read_text()
        r=(ROOT/"src"/"runtime_main.c").read_text()
        self.assertIn("deny=UNQUALIFIED policy=FAIL_CLOSED_WAN_DISABLED",c)
        self.assertIn("carriers=DISABLED reason=DENY_UNQUALIFIED fail-closed=1",c)
        self.assertIn("effective6=use6&&s->qualified6",c)
        self.assertIn("skipped-ipv6=%zu",c)
        self.assertIn("any_qualified",c)
        self.assertIn("selective-network-baseline=DEFAULTLESS",r)
        self.assertIn("route_guard.initial4,route_guard.initial6",r)
        # The after-route probe still requires the originally active family:
        # disabled IPv6 must transition to unreachable because its /0 was removed.
        self.assertIn("effective_has4,effective_has6,&after_route",r)

    def test_shutdown_restores_native_routes_before_ipfw(self):
        r=(ROOT/"src"/"runtime_main.c").read_text()
        block=r.split("shutdown: update worker drained",1)[1]
        self.assertLess(block.index("nf_native_selective_route_ps5_restore(&native_selective)"),
                        block.index("nf_ipfw_backend_ps5_deactivate(&backend)"))
        native=(ROOT/"src"/"native_selective_route_ps5.c").read_text()
        restore=native.split("int nf_native_selective_route_ps5_restore(",1)[1].split(
            "int nf_native_selective_route_ps5_close(",1)[0]
        self.assertLess(restore.index("remove_carriers(ctx)"),
                        restore.index("(void)native_del(s,&s->owned[k])"))

if __name__=="__main__":
    unittest.main()
