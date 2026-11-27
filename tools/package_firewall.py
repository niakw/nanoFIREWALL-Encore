#!/usr/bin/env python3
"""Build a deterministic nanoFirewall candidate ZIP. Packaging is not qualification."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import zipfile

ELF_PATH = "data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf"
INI_PATH = "data/nanofirewall/nanofirewall.ini"
MAX_ELF = 32 * 1024 * 1024
MAX_INI = 16 * 1024
FIXED_DATE = (2026, 1, 1, 0, 0, 0)

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def regular_bytes(path: str, maximum: int) -> bytes:
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise ValueError(f"{path}: regular file required")
    data = p.read_bytes()
    if not data or len(data) > maximum:
        raise ValueError(f"{path}: invalid size")
    return data

def entry(name: str) -> zipfile.ZipInfo:
    z = zipfile.ZipInfo(name, date_time=FIXED_DATE)
    z.create_system = 3
    z.external_attr = (stat.S_IFREG | 0o644) << 16
    z.compress_type = zipfile.ZIP_DEFLATED
    return z

def package(elf_path: str, ini_path: str, version: str, output: str):
    if not version or not version.strip():
        raise ValueError("explicit version required")
    elf = regular_bytes(elf_path, MAX_ELF)
    ini = regular_bytes(ini_path, MAX_INI)
    if not elf.startswith(b"\x7fELF"):
        raise ValueError("runtime is not an ELF")
    try:
        text = ini.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("INI must be UTF-8") from exc
    if "[firewall]" not in text or "mode=" not in text:
        raise ValueError("INI does not look like nanoFirewall configuration")

    out = Path(output)
    manifest = out.with_suffix(out.suffix + ".json")
    if out.exists() or manifest.exists():
        raise FileExistsError("refusing to overwrite candidate output")

    files = {ELF_PATH: elf, INI_PATH: ini}
    with zipfile.ZipFile(out, "x") as z:
        for name, data in sorted(files.items()):
            z.writestr(entry(name), data)

    with zipfile.ZipFile(out) as z:
        if z.testzip() is not None:
            raise ValueError("ZIP integrity failure")
        if set(z.namelist()) != set(files):
            raise ValueError("ZIP path mismatch")
        for name, data in files.items():
            if z.read(name) != data:
                raise ValueError("ZIP byte mismatch")

    report = {
        "schema": 1,
        "component": "firewall",
        "version": version,
        "candidate_only": True,
        "hardware_qualified": False,
        "files": {name: sha256(data) for name, data in sorted(files.items())},
        "package_sha256": sha256(out.read_bytes()),
    }
    with manifest.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2, sort_keys=True)
        f.write("\n")
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", required=True)
    parser.add_argument("--ini", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    package(args.elf, args.ini, args.version, args.output)

if __name__ == "__main__":
    main()
