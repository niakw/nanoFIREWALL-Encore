from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class FinalReleaseSafety(unittest.TestCase):
    def test_final_release_is_exact_ci_gated_single_asset_and_not_prerelease(self):
        p=(ROOT/".github/workflows/publish-release.yml").read_text()
        for token in (
            'workflows: ["Diagnostic build"]',
            "workflow_run.conclusion == 'success'",
            "workflow_run.event == 'push'",
            "workflow_run.head_branch == 'main'",
            "workflow_run.head_repository.full_name == github.repository",
            "release: v0.1.1",
            "workflow_run.head_sha",
            'repos/$GH_REPO/commits/main',
            "docs/releases/v0.1.1.md?ref=$HEAD_SHA",
            "actions/download-artifact@v7",
            "run-id: ${{ github.event.workflow_run.id }}",
            "assert set(files)==expected",
            'assert os.environ["HEAD_SHA"].encode("ascii") in elf',
            "nanoFirewall-Encore-v0.1.1-PS5-13.60.zip",
            "assert not any(n.lower().endswith",
            "assets=list(out.glob",
            "assert assets==[target]",
            "gh release create",
            "--latest",
            "isPrerelease",
            "'.assets | length'",
            "Mark v0.1.0 superseded",
        ):
            self.assertIn(token,p)
        publish=p.split("- name: Publish normal GitHub release",1)[1].split(
            "- name: Mark v0.1.0 superseded",1)[0]
        self.assertNotIn("--prerelease",publish)
        self.assertNotIn("debug=1",p)
        self.assertNotIn("mode=no_internet",p)
        self.assertNotIn("workflow_dispatch:",p)
        self.assertNotIn("actions/checkout",p)

    def test_release_notes_keep_scope_and_shutdown_contract(self):
        n=(ROOT/"docs/releases/v0.1.1.md").read_text().lower()
        for token in (
            "native_selective_v1",
            "route_isolation_v1",
            "does **not** claim",
            "block_internet_except",
            "autoload lifecycle",
            "carriers",
            "deny routes",
            "default-route restoration",
            "ipfw restoration",
            "network reset",
        ):
            self.assertIn(token,n)

if __name__=="__main__":
    unittest.main()
