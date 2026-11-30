from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class SecurityHardeningContract(unittest.TestCase):
    def test_runtime_io_has_no_path_check_then_reopen_pattern(self):
        s=(ROOT/"src/ps5_runtime_io.c").read_text()
        self.assertNotIn("lstat(",s)
        self.assertIn("open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK)",s)
        self.assertIn("fstat(fd,&st)",s)
        self.assertIn("st.st_nlink!=1",s)
        self.assertIn("read_policy_bytes_status",s)

    def test_unqualified_ipfw_only_active_modes_are_refused_after_readonly_interface_census(self):
        s=(ROOT/"src/runtime_main.c").read_text()
        main=s.split("int main(void) {",1)[1]
        self.assertIn("IPFW_PACKET_EFFECT_UNQUALIFIED",main)
        self.assertIn("NF_MODE_BLOCK_INTERNET_EXCEPT",main)
        self.assertIn("NF_MODE_RULES",main)
        inventory=main.index("nf_ps5_network_inventory_startup(")
        refusal=main.index("IPFW_PACKET_EFFECT_UNQUALIFIED")
        status=main.index("nf_ps5_status_init(")
        self.assertLess(inventory,refusal)
        self.assertLess(refusal,status)
        self.assertIn("interface-baseline=%s",main)
        self.assertIn("filter=NOT_ACTIVE no-network-mutation exit=13",main)
        self.assertIn("return 13;",main[refusal:status])
        self.assertNotIn("nf_ipfw_backend_ps5_open(",main[inventory:refusal])

    def test_sensitive_probe_cleanup_is_not_dead_memset(self):
        for name in ("mutation_probe.c","ipfw_control_probe.c"):
            s=(ROOT/"src"/name).read_text()
            self.assertIn('#include "secure_zero.h"',s)
            self.assertIn("nf_secure_zero(",s)
        ctl=(ROOT/"src/ipfw_control_probe.c").read_text()
        self.assertNotIn("memcmp(data,ARM_TEXT,need)==0;memset",ctl)
        mut=(ROOT/"src/mutation_probe.c").read_text()
        self.assertNotIn("memset(gateway6,0,sizeof",mut)
        self.assertNotIn("memset(sentinel6,0,sizeof",mut)

if __name__=="__main__":
    unittest.main()
