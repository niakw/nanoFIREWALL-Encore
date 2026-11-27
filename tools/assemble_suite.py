#!/usr/bin/env python3
"""Host-only assembly of independently approved installation ZIPs."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import zipfile

FILES = {
    "firewall": {"data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf",
                 "data/nanofirewall/nanofirewall.ini"},
    "dns": {"data/pldmgr/payloads/local/nanodns/nanodns.elf",
            "data/nanodns/nanodns.ini"},
}
MAX_FILE = 32 * 1024 * 1024

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read_package(path, expected_hash, kind):
    raw = Path(path).read_bytes()
    if digest(raw) != expected_hash.lower():
        raise ValueError(f"{kind}: SHA-256 mismatch")
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        if len(infos) != len(FILES[kind]) or {i.filename for i in infos} != FILES[kind]:
            raise ValueError(f"{kind}: unexpected or duplicate paths")
        result = {}
        for i in infos:
            mode = stat.S_IFMT(i.external_attr >> 16)
            if i.is_dir() or mode not in (0, stat.S_IFREG) or not 0 < i.file_size <= MAX_FILE:
                raise ValueError(f"{kind}: invalid file type or size")
            data = z.read(i)
            if i.filename.endswith(".elf") and not data.startswith(b"\x7fELF"):
                raise ValueError(f"{kind}: invalid ELF marker")
            result[i.filename] = data
        return result

def assemble(firewall, firewall_hash, firewall_version, dns, dns_hash, dns_version, output):
    if not firewall_version.strip() or not dns_version.strip():
        raise ValueError("Explicit versions required")
    items = read_package(firewall, firewall_hash, "firewall")
    other = read_package(dns, dns_hash, "dns")
    if items.keys() & other.keys():
        raise ValueError("Path collision")
    items.update(other)
    output = Path(output)
    manifest = output.with_suffix(output.suffix + ".json")
    if output.exists() or manifest.exists():
        raise FileExistsError("Refusing to overwrite an existing artifact")
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as z:
        for path, data in sorted(items.items()):
            entry = zipfile.ZipInfo(path)
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(entry, data)
    with zipfile.ZipFile(output) as z:
        if z.testzip() or any(z.read(p) != data for p, data in items.items()):
            raise ValueError("Output integrity failure")
    report = {"components": {"firewall": {"version": firewall_version, "sha256": firewall_hash.lower()},
                             "dns": {"version": dns_version, "sha256": dns_hash.lower()}},
              "files": {p: digest(d) for p, d in sorted(items.items())},
              "zip_sha256": digest(output.read_bytes()),
              "hardware_qualification": "not established by packaging"}
    with manifest.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2, sort_keys=True)
        f.write("\n")
    return report

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for kind in FILES:
        p.add_argument("--" + kind, required=True)
        p.add_argument("--" + kind + "-sha256", required=True)
        p.add_argument("--" + kind + "-version", required=True)
    p.add_argument("--output", required=True)
    a = p.parse_args()
    assemble(a.firewall, a.firewall_sha256, a.firewall_version,
             a.dns, a.dns_sha256, a.dns_version, a.output)

if __name__ == "__main__":
    main()
