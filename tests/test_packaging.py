import importlib.util
import tempfile
from pathlib import Path
import unittest
import zipfile
import stat

spec = importlib.util.spec_from_file_location("bundle", Path(__file__).resolve().parents[1] / "tools" / "assemble_suite.py")
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)

class PackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def make(self, kind, extra=None, symlink=False):
        path = self.root / (kind + ".zip")
        with zipfile.ZipFile(path, "w") as z:
            for name in sorted(bundle.FILES[kind]):
                entry = zipfile.ZipInfo(name)
                if symlink:
                    entry.create_system = 3
                    entry.external_attr = (stat.S_IFLNK | 0o777) << 16
                z.writestr(entry, b"\x7fELFtest" if name.endswith(".elf") else b"test=1")
            if extra:
                z.writestr(extra, b"x")
        return path, bundle.digest(path.read_bytes())

    def test_exact_union(self):
        fw, fh = self.make("firewall")
        dns, dh = self.make("dns")
        output = self.root / "suite.zip"
        report = bundle.assemble(fw, fh, "test-fw", dns, dh, "test-dns", output)
        with zipfile.ZipFile(output) as z:
            self.assertEqual(set(z.namelist()), bundle.FILES["firewall"] | bundle.FILES["dns"])
            for p in z.namelist():
                self.assertEqual(bundle.digest(z.read(p)), report["files"][p])
        self.assertTrue(output.with_suffix(".zip.json").exists())
        with self.assertRaises(FileExistsError):
            bundle.assemble(fw, fh, "test-fw", dns, dh, "test-dns", output)

    def test_hash_mismatch(self):
        path, _ = self.make("dns")
        with self.assertRaises(ValueError):
            bundle.read_package(path, "0" * 64, "dns")

    def test_unexpected_traversal(self):
        path, sha = self.make("dns", "../bad")
        with self.assertRaises(ValueError):
            bundle.read_package(path, sha, "dns")

    def test_symlink(self):
        path, sha = self.make("firewall", symlink=True)
        with self.assertRaises(ValueError):
            bundle.read_package(path, sha, "firewall")

    def test_duplicate(self):
        path, _ = self.make("dns")
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(path, "a") as z:
                z.writestr(sorted(bundle.FILES["dns"])[0], b"x")
        with self.assertRaises(ValueError):
            bundle.read_package(path, bundle.digest(path.read_bytes()), "dns")

if __name__ == "__main__":
    unittest.main()
