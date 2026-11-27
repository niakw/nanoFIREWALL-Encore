#!/usr/bin/env python3
"""Import nanoDNS override masks into nanoFirewall ALLOW_INTERNET_EXCEPT policy.

The generated domain entries remain DNS/hostname policy. This tool never
resolves them to IPs and never claims L3 enforcement for wildcard/CDN names.
"""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path

MAX_DOMAINS = 4096
MAX_PATTERN = 253

def parse_nanodns(text: str) -> list[str]:
    section = ""
    out: list[str] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if section != "overrides":
            continue
        if "=" not in line:
            raise ValueError("malformed nanoDNS override")
        mask, target = (part.strip() for part in line.split("=", 1))
        mask = mask.lower()
        if target != "0.0.0.0":
            raise ValueError(f"unsupported override target for {mask}")
        if (not mask or len(mask) > MAX_PATTERN or mask == "*" or
            mask.startswith(".") or mask.endswith(".") or
            any(not (ch.isalnum() or ch in "._-*") for ch in mask)):
            raise ValueError(f"unsupported domain pattern: {mask}")
        if mask in seen:
            raise ValueError(f"duplicate domain pattern: {mask}")
        seen.add(mask)
        out.append(mask)
        if len(out) > MAX_DOMAINS:
            raise ValueError("too many domain patterns")
    if not out:
        raise ValueError("no overrides found")
    return out

def render(source: bytes, source_name: str, source_sha: str) -> str:
    text = source.decode("utf-8")
    masks = parse_nanodns(text)
    return (
        f"# AUTO-GENERATED companion policy from {source_name}\n"
        f"# Source blob SHA: {source_sha}\n"
        f"# Source content SHA-256: {hashlib.sha256(source).hexdigest()}\n"
        f"# Source override count: {len(masks)}\n"
        "# domain= entries remain DNS/hostname policy and are never converted "
        "to static IPs.\n"
        "[firewall]\n"
        "mode=allow_internet_except\n"
        "companion_dns_profile=nanodns4096\n"
        "reconcile_ms=250\n\n"
        "[denylist]\n" +
        "".join(f"domain={mask}\n" for mask in masks)
    )

def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", required=True)
    p.add_argument("--source-name", required=True)
    p.add_argument("--source-sha", required=True)
    p.add_argument("--output", required=True)
    a = p.parse_args()
    raw = Path(a.input).read_bytes()
    output = Path(a.output)
    if output.exists():
        raise FileExistsError("refusing to overwrite output")
    output.write_text(render(raw, a.source_name, a.source_sha), encoding="utf-8")

if __name__ == "__main__":
    main()
