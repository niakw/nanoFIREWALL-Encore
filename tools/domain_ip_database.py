"""Deterministic hostname -> IP/CIDR index; never infer CDN ownership."""
import hashlib
import ipaddress
import json
from pathlib import Path

HEADER = "# nanoFirewall domain-ip v1\n"
ROOT = Path(__file__).resolve().parents[1]
GENERATED = ROOT / "intel/generated"
SIE_SELECTORS = ("*playstation*", "*sony*")

def database(observations, asns=()):
    rows = set()
    for item in observations:
        name = item["domain"].lower().rstrip(".")
        if not name or "*" in name or not all(c.isascii() and (c.isalnum() or c in "._-") for c in name):
            raise ValueError("invalid concrete DNS name")
        for answer in item["addresses"]:
            if len(set(answer["resolvers"])) < 2:
                continue
            ip = ipaddress.ip_address(answer["address"])
            if not ip.is_global:
                raise ValueError("non-global DNS address")
            rows.add(("dns", name, f"{ip}/{ip.max_prefixlen}"))
    for source in asns:
        for prefix in source["prefixes"]:
            net = ipaddress.ip_network(prefix, strict=True)
            if not net.is_global or net.prefixlen == 0:
                raise ValueError("unsafe provider prefix")
            for selector in SIE_SELECTORS:
                rows.add(("provider", selector, str(net)))
    return (HEADER + "".join("\t".join(row)+"\n" for row in sorted(rows))).encode()

def build(directory=GENERATED):
    directory = Path(directory)
    deny = json.loads((directory/"dns-observations.json").read_text())
    asns = json.loads((directory/"asn-prefixes.json").read_text())
    allow_path = directory/"allow-dns-observations.json"
    allow = json.loads(allow_path.read_text()) if allow_path.exists() else {"observations": []}
    return {"deny-ip.db": database(deny["observations"], asns["sources"]),
            "allow-ip.db": database(allow["observations"])}

def main():
    files = build()
    manifest = {"schema": 1, "files": {}}
    for name, data in files.items():
        if len(data)>256*1024:
            raise ValueError("database exceeds runtime byte limit")
        (GENERATED/name).write_bytes(data)
        manifest["files"][name] = {"size":len(data),"sha256":hashlib.sha256(data).hexdigest()}
    (GENERATED/"domain-ip-manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
    wire = "# nanoFirewall domain-ip manifest v1\n" + "".join(f"{name}\t{entry['size']}\t{entry['sha256']}\n" for name,entry in sorted(manifest["files"].items()))
    (GENERATED/"domain-ip-manifest.tsv").write_bytes(wire.encode("ascii"))

if __name__ == "__main__":
    main()
