#!/usr/bin/env python3
"""Build a deterministic nanoFirewall candidate ZIP. Packaging is not qualification."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import tempfile
import zipfile

ELF_PATH = "data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf"
LINK_MD_PATH = "data/nanofirewall/link-payload-custom-repo.md"
LINK_MD_SOURCE = Path(__file__).resolve().parents[1] / "link-payload-custom-repo.md"
MAX_LINK_MD = 8192
INI_PATH = "data/nanofirewall/nanofirewall.ini"
MAX_ELF = 32 * 1024 * 1024
MAX_INI = 256 * 1024
ALLOW_PATH = "data/nanofirewall/allowlist.ini"
DENY_PATH = "data/nanofirewall/denylist.ini"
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

def list_bytes(path: str, section: str) -> bytes:
    text = regular_bytes(path, MAX_INI).decode("utf-8")
    marker = "[" + section + "]"
    lines = text.splitlines()
    if lines.count(marker) != 1:
        raise ValueError("missing or repeated list section")
    start = lines.index(marker)
    selected = []
    for line in lines[start+1:]:
        stripped = line.strip()
        if stripped.startswith("["):
            raise ValueError("unexpected section after list")
        if stripped and not stripped.startswith(("#", ";")) and not stripped.startswith(("domain=", "cidr=")):
            raise ValueError("unexpected list entry")
        if stripped.startswith(("domain=", "cidr=")):
            selected.append(stripped)
    if not any(line.startswith(("domain=", "cidr=")) for line in selected):
        raise ValueError("empty list")
    header = [line for line in lines[:start] if line.startswith("#")]
    return ("\n".join(header + [marker] + selected) + "\n").encode("utf-8")

def prepare_official_active(files):
    """Build the exact same portable selector/compactor used by PS5."""
    root = Path(__file__).resolve().parents[1]
    sources = ["tools/prepare_active_base.c", "src/active_base.c", "src/active_table.c", "src/config.c",
               "src/rule_engine.c", "src/domain_list.c", "src/policy_file.c",
               "src/policy_split.c", "src/domain_ip_database.c", "src/third_party/sha256/sha256.c"]
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        tool = work / "prepare-active"
        subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        *[str(root/p) for p in sources], "-o", str(tool)], check=True)
        for mode in ("allow", "deny"):
            listing = work / "list.ini"
            database = work / "source.db"
            prepared = work / "official-active.db"
            final = work / "final-active.db"
            listing.write_bytes(files[ALLOW_PATH if mode == "allow" else DENY_PATH])
            database.write_bytes(files["data/nanofirewall/"+mode+"-ip.db"])
            subprocess.run([str(tool), mode, str(listing), str(database),
                            str(prepared), str(final)], check=True)
            data = prepared.read_bytes()
            final_data = final.read_bytes()
            if not data.startswith(b"NFA1"):
                raise ValueError("invalid prepared official snapshot")
            # prepare-active is compiled from the same active_base.h and
            # enforces NF_ACTIVE_BASE_MAX. NFA1 may legitimately exceed an INI.
            if not final_data.startswith(b"NFT1") or len(final_data)>MAX_INI:
                raise ValueError("invalid prepared final snapshot")
            files["data/nanofirewall/"+mode+"-official-active.db"] = data
            files["data/nanofirewall/"+mode+"-active.db"] = final_data

def installation_resources(ini_path, allowlist, denylist):
    """Canonical non-executable resources shared by ZIP and standalone build."""
    ini = regular_bytes(ini_path, MAX_INI)
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from domain_ip_database import build, runtime_db_byte_ceiling
    databases = build()
    max_db = runtime_db_byte_ceiling()
    # A package must contain exactly the published bytes (not a divergent rebuild).
    from domain_ip_database import GENERATED
    for name, data in databases.items():
        if (GENERATED/name).read_bytes()!=data:
            raise ValueError(f"{name}: published database differs from generated observations")
    if any(len(data)>max_db for data in databases.values()):
        raise ValueError("database exceeds runtime byte limit")
    files = {INI_PATH: ini,
             ALLOW_PATH: list_bytes(allowlist, "allowlist"),
             DENY_PATH: list_bytes(denylist, "denylist")}
    files.update({"data/nanofirewall/"+name:data for name,data in databases.items()})
    prepare_official_active(files)
    return files


def package(elf_path: str, ini_path: str, version: str, output: str,
            allowlist: str, denylist: str, stage_dir: str | None = None):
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
    stage = Path(stage_dir) if stage_dir is not None else None
    if stage is not None and (stage.exists() or stage.is_symlink()):
        raise FileExistsError("refusing to overwrite installation tree")

    link_doc = regular_bytes(str(LINK_MD_SOURCE), MAX_LINK_MD)
    if (b"https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json"
            not in link_doc or
        b"https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json"
            not in link_doc):
        raise ValueError("invalid Payload Manager custom repository links")
    files = {ELF_PATH: elf, LINK_MD_PATH: link_doc,
             **installation_resources(ini_path, allowlist, denylist)}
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
    if stage is not None:
        # Stage only the same verified installation members, never the ZIP,
        # manifest, probes or arbitrary files from the runner.
        stage.mkdir(parents=True, exist_ok=False)
        for name, data in sorted(files.items()):
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as f:
                f.write(data)
        staged = {p.relative_to(stage).as_posix(): p.read_bytes()
                  for p in stage.rglob("*") if p.is_file()}
        if staged != files:
            raise ValueError("installation tree byte/path mismatch")
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", required=True)
    parser.add_argument("--ini", required=True)
    parser.add_argument("--allowlist", required=True)
    parser.add_argument("--denylist", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--stage-dir", help="Optional verified flat installation tree for CI artifact upload")
    args = parser.parse_args()
    package(args.elf, args.ini, args.version, args.output, args.allowlist, args.denylist, args.stage_dir)

if __name__ == "__main__":
    main()
