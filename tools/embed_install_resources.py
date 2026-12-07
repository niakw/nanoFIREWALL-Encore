#!/usr/bin/env python3
"""Generate a deterministic C include from the canonical installation resources."""
import argparse
from pathlib import Path
from package_firewall import installation_resources

ROOT = Path(__file__).resolve().parents[1]
NAMES = ("allowlist.ini", "denylist.ini", "allow-ip.db", "deny-ip.db",
         "allow-official-active.db", "deny-official-active.db",
         "allow-active.db", "deny-active.db", "nanofirewall.ini")

def render(files):
    expected = {"data/nanofirewall/" + n for n in NAMES}
    if set(files) != expected:
        raise ValueError("unexpected installation resources")
    lines = ["/* Generated; do not edit. */"]
    for i, name in enumerate(NAMES):
        data = files["data/nanofirewall/" + name]
        if not data:
            raise ValueError("empty installation resource")
        lines.append(f"static const unsigned char nf_asset_{i}[] = {{")
        for start in range(0, len(data), 24):
            lines.append("    " + ",".join(str(x) for x in data[start:start+24]) + ",")
        lines.append("};")
    lines.append("static const nf_bootstrap_asset nf_embedded_assets[] = {")
    for i, name in enumerate(NAMES):
        lines.append(f'    {{"{name}", nf_asset_{i}, sizeof(nf_asset_{i})}},')
    lines.extend(["};", ""])
    return "\n".join(lines)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    files = installation_resources(
        str(ROOT/"nanofirewall.ini"),
        str(ROOT/"profiles/block-internet-except-basic-web.ini"),
        str(ROOT/"profiles/allow-internet-except-nanodns4096-plus-weekly-preseed.ini"))
    content = render(files).encode("ascii")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists() or args.output.read_bytes() != content:
        tmp = args.output.with_suffix(".tmp")
        tmp.write_bytes(content)
        tmp.replace(args.output)

if __name__ == "__main__":
    main()
