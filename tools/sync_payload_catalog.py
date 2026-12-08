#!/usr/bin/env python3
"""Synchronize the two Payload Manager catalogs against stable GitHub releases.

The PS5 manager installs entries using url/version/checksum (not release_*
metadata). These active fields MUST identify one verified stable asset, never
the development ELF from main. The CI-built ELF remains separate at payloads/.
GitHub's published release asset SHA-256 digest is required (fail closed).
"""
import argparse
import copy
import json
import os
from pathlib import Path
import re
import sys
import urllib.request

REPOS = {
    "nanodns-encore": ("niakw/nanoDNS-Encore", "nanodns.elf"),
    "nanofirewall-encore": ("niakw/nanoFIREWALL-Encore", "nanofirewall.elf"),
}
ORDER = tuple(REPOS)
BY_REPO = {repo: ident for ident, (repo, _) in REPOS.items()}
API = "https://api.github.com"
SOURCE = "https://raw.githubusercontent.com"


def read_json(url):
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": "Encore-payload-catalog-sync"}
    token = os.environ.get("GH_TOKEN", "")
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def entries(document):
    if not isinstance(document, dict) or not isinstance(document.get("payloads"), list):
        raise ValueError("Invalid payload catalog structure")
    listed = document["payloads"]
    if len(listed) != len(ORDER):
        raise ValueError("Unexpected number of payloads")
    by_id = {}
    for entry in listed:
        if not isinstance(entry, dict):
            raise ValueError("Invalid catalog entry")
        ident = entry.get("id")
        if ident not in REPOS or ident in by_id:
            raise ValueError("Unexpected or duplicate payload ID")
        repo, filename = REPOS[ident]
        tag = entry.get("release_version")
        if not isinstance(tag, str) or not re.fullmatch(r"v[0-9][A-Za-z0-9.\-]*", tag):
            raise ValueError(f"Invalid release tag for {ident}")
        stable = f"https://github.com/{repo}/releases/download/{tag}/{filename}"
        if entry.get("filename") != filename or entry.get("url") != stable or entry.get("release_elf_url") != stable:
            raise ValueError(f"Incorrect stable ELF URL for {ident}")
        if entry.get("version") != tag[1:] or "-dev" in tag.lower():
            raise ValueError(f"Catalog exposes a development version for {ident}")
        if not re.fullmatch(r"[a-fA-F0-9]{64}", str(entry.get("checksum", ""))):
            raise ValueError(f"Invalid ELF SHA-256 for {ident}")
        if entry.get("release_url") != f"https://github.com/{repo}/releases/tag/{tag}":
            raise ValueError(f"Incorrect release link for {ident}")
        by_id[ident] = entry
    if set(by_id) != set(ORDER):
        raise ValueError("Incomplete payload catalog")
    return by_id


def release_metadata(ident, release):
    repo, elf = REPOS[ident]
    if not isinstance(release, dict) or release.get("draft") or release.get("prerelease"):
        raise ValueError(f"No stable release for {ident}")
    tag = release.get("tag_name")
    url = release.get("html_url")
    if not isinstance(tag, str) or not re.fullmatch(r"v[0-9][A-Za-z0-9.\-]*", tag) or "-dev" in tag.lower():
        raise ValueError(f"Invalid stable release tag for {ident}")
    if url != f"https://github.com/{repo}/releases/tag/{tag}":
        raise ValueError(f"Unexpected release address for {ident}")
    assets = [asset for asset in release.get("assets", [])
              if isinstance(asset, dict) and asset.get("name") == elf]
    expected_asset = f"https://github.com/{repo}/releases/download/{tag}/{elf}"
    if len(assets) != 1 or assets[0].get("browser_download_url") != expected_asset:
        raise ValueError(f"Missing unique official ELF release asset for {ident}")
    digest = assets[0].get("digest")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise ValueError(f"Missing trustworthy release asset SHA-256 for {ident}")
    published_at = release.get("published_at")
    if not isinstance(published_at, str) or not re.fullmatch(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}T.*", published_at):
        raise ValueError(f"Missing stable publication date for {ident}")
    return {
        "url": expected_asset,
        "version": tag[1:],
        "checksum": digest.split(":", 1)[1],
        "last_update": published_at[:10],
        "release_version": tag,
        "release_url": url,
        "release_elf_url": expected_asset,
    }


def reconcile(local, peer, own_id, releases):
    if own_id not in REPOS:
        raise ValueError("Unknown owning repository")
    local_entries = entries(local)
    peer_entries = entries(peer)
    other_id = next(ident for ident in ORDER if ident != own_id)
    # The DNS repository owns the common catalog header; each repo owns one ELF.
    shared_header = local if own_id == "nanodns-encore" else peer
    result = {key: copy.deepcopy(value) for key, value in shared_header.items()
              if key != "payloads"}
    output = []
    for ident in ORDER:
        item = copy.deepcopy(local_entries[ident] if ident == own_id
                             else peer_entries[ident])
        for old_key in ("release_version", "release_url", "release_elf_url"):
            item.pop(old_key, None)
        item.update(release_metadata(ident, releases[ident]))
        output.append(item)
    result["payloads"] = output
    entries(result)
    return result


def self_test():
    sample = {"name": "Encore", "icons_url": "icons.json", "payloads": [
        {"id": ident, "filename": filename, "version": "0.9",
         "url": f"https://github.com/{repo}/releases/download/v0.9/{filename}",
         "release_version": "v0.9",
         "release_url": f"https://github.com/{repo}/releases/tag/v0.9",
         "release_elf_url": f"https://github.com/{repo}/releases/download/v0.9/{filename}",
         "checksum": "a" * 64}
        for ident, (repo, filename) in REPOS.items()
    ]}
    dns = copy.deepcopy(sample)
    fw = copy.deepcopy(sample)
    dns["payloads"][0]["description"] = "DNS owner"
    fw["payloads"][1]["description"] = "Firewall owner"
    releases = {}
    for ident, (repo, filename) in REPOS.items():
        releases[ident] = {
            "tag_name": "v1.0", "html_url": f"https://github.com/{repo}/releases/tag/v1.0",
            "draft": False, "prerelease": False, "published_at": "2026-12-08T10:00:00Z",
            "assets": [{"name": filename, "browser_download_url":
                        f"https://github.com/{repo}/releases/download/v1.0/{filename}",
                        "digest": "sha256:" + "b" * 64}],
        }
    a = reconcile(dns, fw, "nanodns-encore", releases)
    b = reconcile(fw, dns, "nanofirewall-encore", releases)
    assert a == b, "Reconciliation must be symmetric"
    assert a["payloads"][0]["description"] == "DNS owner"
    assert a["payloads"][1]["description"] == "Firewall owner"
    assert all(item["version"] == "1.0" and item["checksum"] == "b" * 64
               and item["url"] == item["release_elf_url"]
               for item in a["payloads"])
    bad = copy.deepcopy(releases)
    bad["nanodns-encore"]["assets"][0]["digest"] = None
    try:
        reconcile(dns, fw, "nanodns-encore", bad)
    except ValueError:
        pass
    else:
        raise AssertionError("Missing release checksum must fail closed")
    bad_peer = copy.deepcopy(fw)
    bad_peer["payloads"][1]["url"] = "https://example.invalid/evil.elf"
    try:
        reconcile(dns, bad_peer, "nanodns-encore", releases)
    except ValueError:
        pass
    else:
        raise AssertionError("Unexpected peer ELF URL must fail closed")
    print("Release-only symmetric synchronization and SHA-256 guard: OK")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", choices=tuple(BY_REPO))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    if not args.repo:
        parser.error("--repo is required")
    own_id = BY_REPO[args.repo]
    other_id = next(ident for ident in ORDER if ident != own_id)
    peer_repo = REPOS[other_id][0]
    target = Path("payloads/payloads.json")
    original = target.read_text(encoding="utf-8")
    local = json.loads(original)
    peer = read_json(f"{SOURCE}/{peer_repo}/main/payloads/payloads.json")
    releases = {
        ident: read_json(f"{API}/repos/{repo}/releases/latest")
        for ident, (repo, _) in REPOS.items()
    }
    updated = reconcile(local, peer, own_id, releases)
    rendered = json.dumps(updated, ensure_ascii=False, indent=2) + "\n"
    if rendered == original:
        print("Shared catalog already current.")
        return
    staged = target.with_suffix(".json.tmp")
    staged.write_text(rendered, encoding="utf-8")
    os.replace(staged, target)
    print("Catalog reconciled (stable release ELF URL/version/SHA-256 from GitHub for both apps).")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        print(f"Payload catalog sync stopped without publishing: {exc}", file=sys.stderr)
        sys.exit(1)
