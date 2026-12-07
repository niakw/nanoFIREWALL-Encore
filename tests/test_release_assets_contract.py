from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class ReleaseAssetsContract(unittest.TestCase):
    def test_future_assets_share_exact_ci_identity(self):
        w=(ROOT/".github/workflows/publish-release-assets.yml").read_text()
        for token in ("workflow_run.conclusion == 'success'",
                      "workflow_run.event == 'push'",
                      "workflow_run.head_branch == 'main'",
                      "workflow_run.head_repository.full_name == github.repository",
                      'run-id: ${{ github.event.workflow_run.id }}',
                      'assert os.environ["HEAD_SHA"].encode("ascii") in elf',
                      'standalone.write_bytes(elf)',
                      'assert standalone.read_bytes()==elf',
                      'assert set(out.iterdir())=={target,standalone}',
                      'gh release create "$tag"',
                      'release-assets/nanofirewall.elf',
                      'release: v'):
            self.assertIn(token,w)
        self.assertNotIn("--clobber",w)
        self.assertNotIn("actions/checkout",w)
        diagnostic=(ROOT/".github/workflows/diagnostic.yml").read_text()
        self.assertIn("name: nanofirewall-elf",diagnostic)
        self.assertIn("path: install-tree/data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf",diagnostic)

    def test_historical_attachment_has_separate_identity(self):
        w=(ROOT/".github/workflows/attach-v0.1.2-elf.yml").read_text()
        self.assertIn("47721210628",w)
        self.assertIn("8aca154fc2d12cafac65ff67dda0d20d7ef753a2",w)
        self.assertIn("da10e8d1af6481b2faedbfa3f077c967bb01b7d0",w)
        self.assertIn("gh release upload v0.1.2 nanofirewall.elf",w)
        self.assertNotIn("--clobber",w)
        self.assertNotIn("gh release create",w)
        self.assertNotIn("git tag",w)

if __name__=="__main__":
    unittest.main()
