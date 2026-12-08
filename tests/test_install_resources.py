from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]

class InstallResourcesTests(unittest.TestCase):
    def test_native_filesystem_contract(self):
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/"test"
            subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror",
                str(ROOT/"src/install_resources.c"),
                str(ROOT/"tests/test_install_resources.c"),"-o",str(out)],check=True)
            subprocess.run([str(out),td],check=True)

    def test_startup_order_and_shared_package_source(self):
        runtime=(ROOT/"src/runtime_main.c").read_text().split("int main(void) {",1)[1]
        self.assertLess(runtime.index("nf_bootstrap_open_dir"),runtime.index("nf_ps5_lock_acquire"))
        self.assertLess(runtime.index("nf_ps5_lock_acquire"),runtime.index("nf_standalone_install_resources"))
        self.assertLess(runtime.index("nf_standalone_install_resources"),runtime.index("nf_ps5_load_policy"))
        bootstrap=runtime.split("int install_result =",1)[1].split("#endif",1)[0]
        self.assertIn("if (install_result < 0)",bootstrap)
        self.assertIn("bootstrap_error = 1;",bootstrap)
        self.assertIn("if (!g_running)",bootstrap)
        self.assertIn("nf_ps5_lock_release(&lock_fd);",bootstrap)
        self.assertIn("return 2;",bootstrap)
        self.assertNotIn("nf_ps5_load_policy",bootstrap)
        self.assertIn("nf_standalone_load_safeguard_latest(",runtime)
        self.assertNotIn("return 0;",bootstrap)
        self.assertNotIn("install_result != 0",bootstrap)
        self.assertIn("bootstrap=installed; continuing normal startup",runtime)
        self.assertIn('lstat("/data", &data_st)',runtime)
        self.assertIn("lstat(NF_PS5_RUNTIME_DIR, &runtime_st)",runtime)
        self.assertIn("if (install_dir >= 0) close(install_dir);",runtime)
        self.assertIn("bootstrap=directory-open-unavailable",runtime)
        self.assertIn("bootstrap=unavailable but existing-policy=VALID",runtime)
        self.assertIn("int disk_ok = nf_ps5_load_policy(NF_PS5_CONFIG_PATH, &policy) == 0;",runtime)
        self.assertNotIn("!bootstrap_error && nf_ps5_load_policy(",runtime)
        self.assertIn("installation_resources(",(ROOT/"tools/embed_install_resources.py").read_text())
        self.assertIn("**installation_resources(",(ROOT/"tools/package_firewall.py").read_text())

if __name__=="__main__":
    unittest.main()
