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


    def test_compat_directory_uses_only_opened_descriptor_for_authorization(self):
        # CodeQL cpp/toctou-race-condition (alert #11): checking lstat(dir)
        # before open(dir) permits an attacker to swap the pathname.
        source=(ROOT/"src/install_resources.c").read_text()
        body=source.split("static int compat_open_dir(",1)[1].split("\n}\n",1)[0]
        self.assertNotIn("lstat(",body.split("int fd = open(",1)[0].split("/* CWE-367:",1)[0])
        self.assertIn("open(dir, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)",body)
        self.assertIn("fstat(fd, &actual)",body)
        self.assertIn("S_ISDIR(actual.st_mode)",body)
        self.assertNotIn("expected.st_dev",body)
        self.assertNotIn("expected.st_ino",body)

    def test_ps5_absolute_path_compatibility_and_interrupted_install(self):
        # Emulate the observed errno=3 failure even if the Linux host's
        # directory-relative syscalls work normally.
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/"test-compat"
            subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror",
                str(ROOT/"src/install_resources.c"),
                str(ROOT/"tests/test_install_resources_compat.c"),
                "-o",str(out),
                "-Wl,--wrap=mkdirat","-Wl,--wrap=openat",
                "-Wl,--wrap=fstatat","-Wl,--wrap=linkat",
                "-Wl,--wrap=unlinkat","-Wl,--wrap=link"],check=True)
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
        self.assertIn('nf_bootstrap_prepare_dir_compat("/data", "nanofirewall")',runtime)
        self.assertIn("nf_standalone_install_resources_path(NF_PS5_RUNTIME_DIR)",runtime)
        self.assertIn("if (install_dir >= 0) close(install_dir);",runtime)
        self.assertIn("bootstrap=compat-absolute-path",runtime)
        self.assertIn("bootstrap=compat-install-refused; no network changes",runtime)
        self.assertLess(runtime.index("bootstrap=compat-install-refused"),
                        runtime.index("nf_ps5_load_policy("))
        compat=(ROOT/"src/install_resources.c").read_text().split("/* Path-only fallback",1)[1]
        for unsupported in ("mkdirat(", "openat(", "fstatat(", "linkat(", "unlinkat("):
            self.assertNotIn(unsupported,compat)
        self.assertIn("bootstrap-incomplete.state",compat)
        self.assertIn("link(tmp, dest)",compat)
        self.assertNotIn("rename(",compat)
        self.assertIn("bootstrap=unavailable but existing-policy=VALID",runtime)
        self.assertIn("int disk_ok = nf_ps5_load_policy(NF_PS5_CONFIG_PATH, &policy) == 0;",runtime)
        self.assertNotIn("!bootstrap_error && nf_ps5_load_policy(",runtime)
        self.assertIn("installation_resources(",(ROOT/"tools/embed_install_resources.py").read_text())
        self.assertIn("**installation_resources(",(ROOT/"tools/package_firewall.py").read_text())

if __name__=="__main__":
    unittest.main()
