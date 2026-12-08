import importlib.util
from pathlib import Path
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "package_firewall", ROOT / "tools" / "package_firewall.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class FirewallPackageTests(unittest.TestCase):
    def test_exact_candidate_package(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            elf = root / "runtime.elf"
            ini = root / "nanofirewall.ini"
            out = root / "candidate.zip"
            staged = root / "install-tree"
            elf.write_bytes(b"\x7fELF" + b"x" * 32)
            ini.write_text("[firewall]\nmode=observe\n", encoding="utf-8")
            report = mod.package(str(elf), str(ini), "test", str(out), str(ROOT/"profiles/block-internet-except-basic-web.ini"), str(ROOT/"profiles/allow-internet-except-nanodns4096-plus-weekly-preseed.ini"), stage_dir=str(staged))
            self.assertTrue(report["candidate_only"])
            self.assertFalse(report["hardware_qualified"])
            with zipfile.ZipFile(out) as z:
                self.assertEqual(set(z.namelist()), {mod.ELF_PATH, mod.INI_PATH, mod.ALLOW_PATH, mod.DENY_PATH, "data/nanofirewall/allow-ip.db", "data/nanofirewall/deny-ip.db",
                    "data/nanofirewall/allow-official-active.db", "data/nanofirewall/deny-official-active.db",
                    "data/nanofirewall/allow-active.db", "data/nanofirewall/deny-active.db", mod.LINK_MD_PATH})
                self.assertEqual({p.relative_to(staged).as_posix() for p in staged.rglob("*") if p.is_file()}, set(z.namelist()))
                for name in z.namelist():
                    self.assertEqual((staged/name).read_bytes(), z.read(name))
                self.assertEqual({p.name for p in staged.iterdir()}, {"data"})
                self.assertEqual(z.read(mod.ELF_PATH), elf.read_bytes())
                self.assertEqual(z.read(mod.LINK_MD_PATH), mod.LINK_MD_SOURCE.read_bytes())
                self.assertIn(b"https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json",
                              z.read(mod.LINK_MD_PATH))
                self.assertIn(b"https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json",
                              z.read(mod.LINK_MD_PATH))
                self.assertEqual(z.read(mod.INI_PATH), ini.read_bytes())
                self.assertIn(b"[allowlist]", z.read(mod.ALLOW_PATH))
                self.assertIn(b"[denylist]", z.read(mod.DENY_PATH))
                self.assertNotIn(b"[firewall]", z.read(mod.DENY_PATH))
                self.assertNotIn(b"cidr=", z.read(mod.DENY_PATH))
                self.assertEqual(
                    {line for line in z.read(mod.ALLOW_PATH).splitlines() if line.startswith(b"cidr=")},
                    {b"cidr=76.76.2.0/32", b"cidr=76.76.10.0/32",
                     b"cidr=94.140.14.140/32", b"cidr=94.140.14.141/32"})
                self.assertEqual(z.read(mod.ALLOW_PATH),
                                 mod.list_bytes(str(ROOT/"profiles/block-internet-except-basic-web.ini"), "allowlist"))
                import hashlib
                for mode,path in (("allow",mod.ALLOW_PATH),("deny",mod.DENY_PATH)):
                    prepared=z.read("data/nanofirewall/"+mode+"-official-active.db")
                    self.assertEqual(prepared[:4],b"NFA1")
                    self.assertEqual(prepared[16:48],hashlib.sha256(z.read(path)).digest())
                    self.assertEqual(prepared[48:80],hashlib.sha256(z.read("data/nanofirewall/"+mode+"-ip.db")).digest())
                    self.assertEqual(prepared[80:112],hashlib.sha256(prepared[:80]+prepared[112:]).digest())
                    final=z.read("data/nanofirewall/"+mode+"-active.db")
                    self.assertEqual(final[:4],b"NFT1")
                    self.assertEqual(final[5],0)
                    self.assertEqual(int.from_bytes(final[8:12],"little"),int.from_bytes(prepared[8:12],"little"))
                    self.assertEqual(int.from_bytes(final[12:20],"little"),1767225600)
                    self.assertEqual(int.from_bytes(final[20:28],"little"),0)
                    self.assertEqual(final[28:60],hashlib.sha256(prepared).digest())
                    self.assertEqual(final[60:92],bytes(32))
                    self.assertEqual(final[92:124],hashlib.sha256(final[:92]+final[124:]).digest())
            self.assertTrue(out.with_suffix(".zip.json").exists())
            with self.assertRaises(FileExistsError):
                mod.package(str(elf), str(ini), "test", str(out), str(ROOT/"profiles/block-internet-except-basic-web.ini"), str(ROOT/"profiles/allow-internet-except-nanodns4096-plus-weekly-preseed.ini"))

    def test_list_extraction_preserves_cidr_in_both_selective_modes(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            allow=root/"allow.ini";deny=root/"deny.ini"
            allow.write_text("[firewall]\nmode=block_internet_except\n[allowlist]\ndomain=example.com\ncidr=8.8.8.8/32\n",encoding="utf-8")
            deny.write_text("[firewall]\nmode=allow_internet_except\n[denylist]\ndomain=bad.example\ncidr=9.9.9.9/32\n",encoding="utf-8")
            self.assertIn(b"cidr=8.8.8.8/32",mod.list_bytes(str(allow),"allowlist"))
            self.assertIn(b"cidr=9.9.9.9/32",mod.list_bytes(str(deny),"denylist"))

    def test_rejects_non_elf_or_bad_ini(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            elf = root / "runtime"
            ini = root / "cfg"
            elf.write_bytes(b"not-elf")
            ini.write_text("[firewall]\nmode=observe\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                mod.package(str(elf), str(ini), "x", str(root/"x.zip"), str(ROOT/"profiles/block-internet-except-basic-web.ini"), str(ROOT/"profiles/allow-internet-except-nanodns4096-plus-weekly-preseed.ini"))
            elf.write_bytes(b"\x7fELFtest")
            ini.write_text("wrong=1\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                mod.package(str(elf), str(ini), "x", str(root/"y.zip"), str(ROOT/"profiles/block-internet-except-basic-web.ini"), str(ROOT/"profiles/allow-internet-except-nanodns4096-plus-weekly-preseed.ini"))

if __name__ == "__main__":
    unittest.main()

