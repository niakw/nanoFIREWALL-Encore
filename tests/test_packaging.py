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

    def attestation(self, kind, version, package_hash, qualified=True):
        import json
        path = self.root / (kind + "-qualification.json")
        path.write_text(json.dumps({
            "schema": 1,
            "component": kind,
            "version": version,
            "package_sha256": package_hash,
            "hardware_qualified": qualified,
            "firmware": ["13.60"],
            "evidence": ["hardware-test-record:test"],
        }), encoding="utf-8")
        return path

    def assemble(self, fw, fh, dns, dh, output):
        return bundle.assemble(
            fw, fh, "test-fw", self.attestation("firewall","test-fw",fh),
            dns, dh, "test-dns", self.attestation("dns","test-dns",dh),
            output)

    def test_exact_union(self):
        fw, fh = self.make("firewall")
        dns, dh = self.make("dns")
        output = self.root / "suite.zip"
        report = self.assemble(fw, fh, dns, dh, output)
        with zipfile.ZipFile(output) as z:
            self.assertEqual(set(z.namelist()), bundle.FILES["firewall"] | bundle.FILES["dns"])
            for p in z.namelist():
                self.assertEqual(bundle.digest(z.read(p)), report["files"][p])
        self.assertTrue(output.with_suffix(".zip.json").exists())
        with self.assertRaises(FileExistsError):
            self.assemble(fw, fh, dns, dh, output)
 
    def test_unqualified_component_cannot_be_assembled(self):
        fw, fh = self.make("firewall")
        dns, dh = self.make("dns")
        output = self.root / "suite.zip"
        bad = self.attestation("firewall","test-fw",fh,qualified=False)
        with self.assertRaisesRegex(ValueError, "hardware qualification required"):
            bundle.assemble(
                fw,fh,"test-fw",bad,
                dns,dh,"test-dns",self.attestation("dns","test-dns",dh),
                output)

    def test_attestation_must_match_exact_package_hash_and_version(self):
        fw, fh = self.make("firewall")
        att = self.attestation("firewall","test-fw","0"*64)
        with self.assertRaisesRegex(ValueError, "qualification hash mismatch"):
            bundle.read_attestation(att,"firewall","test-fw",fh)
        att = self.attestation("firewall","other",fh)
        with self.assertRaisesRegex(ValueError, "qualification identity mismatch"):
            bundle.read_attestation(att,"firewall","test-fw",fh)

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
