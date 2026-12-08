"""Exact allowlist for the two public diagnostic build artifacts."""
import re

EXPECTED_UPLOADS = (
    (
        "uses: actions/upload-artifact@v7",
        "with:",
        "name: nanoFirewall-Encore",
        "path: install-tree/",
        "if-no-files-found: error",
    ),
    (
        "name: Expose exact standalone ELF from packaged tree",
        "uses: actions/upload-artifact@v7",
        "with:",
        "name: nanofirewall-elf",
        "path: install-tree/data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf",
        "if-no-files-found: error",
    ),
)

def assert_only_installable_artifacts(test, workflow):
    # Compare complete upload steps, not only their count or substrings.
    # This rejects additional paths, globs, overrides and probe uploads.
    steps = re.split(r"(?m)^      - ", workflow)
    actual = tuple(
        tuple(line.strip() for line in step.splitlines()
              if line.strip() and not line.lstrip().startswith("#"))
        for step in steps if "uses: actions/upload-artifact@" in step
    )
    test.assertEqual(workflow.count("uses: actions/upload-artifact@"), len(EXPECTED_UPLOADS))
    test.assertEqual(actual, EXPECTED_UPLOADS)
