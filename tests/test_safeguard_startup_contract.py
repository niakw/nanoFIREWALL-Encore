from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
class StartupRecoveryContract(unittest.TestCase):
    def test_no_internet_is_sticky_and_missing_db_is_not_reinstalled(self):
        main=(ROOT/"src/runtime_main.c").read_text()
        bootstrap=(ROOT/"src/standalone_bootstrap.c").read_text()
        io=(ROOT/"src/ps5_runtime_io.c").read_text()
        self.assertIn("nf_ps5_safeguard_save_last_mode(policy.runtime.mode)",main)
        self.assertIn("nf_ps5_safeguard_load_last_mode(&last_mode)",main)
        self.assertIn("nf_mode last_mode=NF_MODE_NO_INTERNET",main)
        self.assertIn("last_mode==NF_MODE_ALLOW_INTERNET_EXCEPT",main)
        self.assertIn("config-safeguard=NO_INTERNET",main)
        self.assertIn("mode=no_internet",main)
        self.assertIn("block_wan=true",main)
        self.assertIn("LATEST_DENY_BASE_UNAVAILABLE_OR_INVALID",main)
        self.assertIn('"safeguard-mode.bin"',bootstrap)
        self.assertIn('"nanofirewall.ini"',bootstrap)
        self.assertIn('"deny-ip.db"',bootstrap)
        self.assertIn("fstatat(dirfd,existing[i]",bootstrap)
        self.assertIn("if(errno!=ENOENT)return -1",bootstrap)
        self.assertIn("nf_ps5_safeguard_is_base_verified(",main)
        self.assertIn("nf_standalone_load_safeguard_latest(",main)
        self.assertIn("nf_ps5_read_base(NF_MODE_ALLOW_INTERNET_EXCEPT",main)
        self.assertIn("nf_ps5_safeguard_mark_base_verified(",io)
        self.assertIn("policy->runtime.mode==NF_MODE_RULES",main)
        self.assertIn("policy->skipped_sensitive_lines",main)
        self.assertIn("if(!safeguard_mode&&g_running",main)
        self.assertIn("if(!safeguard_mode&&custom_saved",main)
