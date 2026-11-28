"""Deterministic hostname -> IP/CIDR index; never infer CDN ownership."""
import hashlib
import ipaddress
import json
import re
from pathlib import Path

HEADER = "# nanoFirewall domain-ip v1\n"
ROOT = Path(__file__).resolve().parents[1]
GENERATED = ROOT / "intel/generated"
SIE_SELECTORS = ("*playstation*", "*sony*")

def runtime_cidr_ceiling():
    text=(ROOT/"src/rule_engine.h").read_text(encoding="utf-8")
    match=re.search(r"^#define\\s+NF_CIDR_TABLE_MAX_ENTRIES\\s+(\\d+)u?\\s*$",text,re.MULTILINE)
    if not match:
        raise ValueError("runtime CIDR ceiling unavailable")
    return int(match.group(1))

def resolver_count(resolvers):
    # UDP/HTTPS/ECS variants at the same provider are not independent votes.
    groups = {"1.1.1.1":"cloudflare","https://cloudflare-dns.com/dns-query":"cloudflare",
              "8.8.8.8":"google","https://dns.google/dns-query":"google",
              "https://dns.google/resolve":"google",
              "76.76.2.0":"controld","76.76.10.0":"controld",
              "94.140.14.140":"adguard","94.140.14.141":"adguard"}
    normalized = [str(x).split("@ecs=",1)[0] for x in resolvers]
    return len({groups.get(x,x) for x in normalized})

def database(observations, asns=(), min_resolvers=2):
    rows = set()
    for item in observations:
        name = item["domain"].lower().rstrip(".")
        if not name or "*" in name or not all(c.isascii() and (c.isalnum() or c in "._-") for c in name):
            raise ValueError("invalid concrete DNS name")
        for answer in item["addresses"]:
            if resolver_count(answer["resolvers"]) < min_resolvers:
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
            for selector in source.get("selectors", SIE_SELECTORS):
                if not selector or selector=="*" or not all(c.isascii() and (c.isalnum() or c in "._-*") for c in selector):
                    raise ValueError("invalid provider selector")
                rows.add(("provider", selector, str(net)))
    return (HEADER + "".join("\t".join(row)+"\n" for row in sorted(rows))).encode()

def build(directory=GENERATED):
    directory = Path(directory)
    deny = json.loads((directory/"dns-observations.json").read_text())
    asns = json.loads((directory/"asn-prefixes.json").read_text())
    allow_path = directory/"allow-dns-observations.json"
    allow = json.loads(allow_path.read_text()) if allow_path.exists() else {"observations": []}
    return {"deny-ip.db": database(deny["observations"], asns["sources"], min_resolvers=1),
            "allow-ip.db": database(allow["observations"])}

def effective_cidrs(profile, data):
    import fnmatch
    masks={line.split("=",1)[1].strip().lower() for line in profile.splitlines() if line.startswith("domain=")}
    selected=[]
    for kind,name,cidr in (line.split("\t") for line in data.decode().splitlines()[1:] if line):
        if (kind=="provider" and name in masks) or (kind=="dns" and any(fnmatch.fnmatchcase(name,mask) for mask in masks)):
            selected.append(ipaddress.ip_network(cidr,strict=True))
    collapsed=[]
    for version in (4,6):
        collapsed.extend(ipaddress.collapse_addresses(n for n in selected if n.version==version))
    return sorted(collapsed,key=lambda n:(n.version,int(n.network_address),n.prefixlen))

def coverage(profile, data):
    import fnmatch
    masks = sorted({line.split("=",1)[1].strip().lower() for line in profile.splitlines() if line.startswith("domain=")})
    rows = [line.split("\t") for line in data.decode().splitlines()[1:]]
    names = {name for kind,name,cidr in rows if kind == "dns"}
    providers = {name for kind,name,cidr in rows if kind == "provider"}
    exact = [name for name in masks if "*" not in name]
    wild = [name for name in masks if "*" in name]
    return {"exact_total":len(exact),"exact_with_ip":sum(name in names for name in exact),
            "exact_missing":[name for name in exact if name not in names],
            "wildcard_total":len(wild),
            "wildcard_with_concrete_or_provider_evidence":sum(mask in providers or any(fnmatch.fnmatchcase(name,mask) for name in names) for mask in wild),
            "wildcard_without_evidence":[mask for mask in wild if mask not in providers and not any(fnmatch.fnmatchcase(name,mask) for name in names)],
            "unique_cidrs":len({cidr for kind,name,cidr in rows}),
            "effective_cidrs":len(effective_cidrs(profile,data))}

def main():
    files = build()
    reports = {}
    for mode,profile in (("deny","allow-internet-except-nanodns4096-plus-weekly-preseed.ini"),("allow","block-internet-except-basic-web.ini")):
        reports[mode] = coverage((ROOT/"profiles"/profile).read_text(),files[mode+"-ip.db"])
        # The compact destination table is separate from ordered fixed rules.
        # Enforce the exact shared software ceiling from rule_engine.h.
        if reports[mode]["effective_cidrs"] > runtime_cidr_ceiling():
            raise ValueError(mode+" effective IP table ceiling exceeded")
    (GENERATED/"domain-ip-coverage.json").write_text(json.dumps(reports,sort_keys=True,indent=2)+"\n")
    print(json.dumps({mode:{k:v for k,v in report.items() if isinstance(v,int)} for mode,report in reports.items()},sort_keys=True))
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
