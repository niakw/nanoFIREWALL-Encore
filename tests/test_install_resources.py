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
        self.assertIn("return install_result > 0 ? 0 : 2;",runtime)
        self.assertIn("installation_resources(",(ROOT/"tools/embed_install_resources.py").read_text())
        self.assertIn("**installation_resources(",(ROOT/"tools/package_firewall.py").read_text())

if __name__=="__main__":
    unittest.main()
