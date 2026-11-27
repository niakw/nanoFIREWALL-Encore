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
            elf.write_bytes(b"\x7fELF" + b"x" * 32)
            ini.write_text("[firewall]\nmode=observe\n", encoding="utf-8")
            report = mod.package(str(elf), str(ini), "test", str(out))
            self.assertTrue(report["candidate_only"])
            self.assertFalse(report["hardware_qualified"])
            with zipfile.ZipFile(out) as z:
                self.assertEqual(set(z.namelist()), {mod.ELF_PATH, mod.INI_PATH})
                self.assertEqual(z.read(mod.ELF_PATH), elf.read_bytes())
                self.assertEqual(z.read(mod.INI_PATH), ini.read_bytes())
            self.assertTrue(out.with_suffix(".zip.json").exists())
            with self.assertRaises(FileExistsError):
                mod.package(str(elf), str(ini), "test", str(out))

    def test_rejects_non_elf_or_bad_ini(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            elf = root / "runtime"
            ini = root / "cfg"
            elf.write_bytes(b"not-elf")
            ini.write_text("[firewall]\nmode=observe\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                mod.package(str(elf), str(ini), "x", str(root/"x.zip"))
            elf.write_bytes(b"\x7fELFtest")
            ini.write_text("wrong=1\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                mod.package(str(elf), str(ini), "x", str(root/"y.zip"))

if __name__ == "__main__":
    unittest.main()
