from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class ManualPreviewReleaseSafety(unittest.TestCase):
    def test_only_explicit_manual_beta_after_successful_exact_ci(self):
        p=(ROOT/".github/workflows/publish-manual-beta.yml").read_text()
        self.assertIn('workflows: ["Diagnostic build"]',p)
        for key in ("workflow_run.conclusion == 'success'",
                    "workflow_run.event == 'push'",
                    "workflow_run.head_branch == 'main'",
                    "workflow_run.head_repository.full_name == github.repository",
                    "release: v0.1.0-13.60-beta.1",
                    "workflow_run.head_sha",
                    "repos/$GH_REPO/commits/main",
                    "release-notes.md",
                    "actions/download-artifact@v7",
                    "run-id: ${{ github.event.workflow_run.id }}",
                    "assert set(files)==expected",
                    "assert z.testzip() is None",
                    "--prerelease",
                    "SHA256SUMS.txt",
                    "gh release view"):
            self.assertIn(key,p)
        self.assertNotIn("actions/checkout",p)
        self.assertNotIn("ref: ${{ github.event.workflow_run.head_sha }}",p)
        self.assertNotIn("--latest",p)
        self.assertNotIn("workflow_dispatch:",p)

    def test_historical_beta_and_current_release_scope_are_explicit(self):
        notes=(ROOT/"docs/releases/v0.1.0-13.60-beta.1.md").read_text().lower()
        current=(ROOT/"docs/releases/v0.1.0.md").read_text().lower()
        readme=(ROOT/"README.md").read_text().lower()
        for s in ("historical prerelease", "not a production-qualified firewall",
                  "no autoload", "not tested", "network reset"):
            self.assertIn(s,notes)
        for s in ("validated 13.60 evidence is for manual launch",
                  "nanodns encore", "no global zero-leak"):
            self.assertIn(s,readme)
        for s in ("native_selective_v1", "does **not** claim",
                  "autoload lifecycle", "network reset"):
            self.assertIn(s,current)

if __name__=="__main__":
    unittest.main()
