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

def runtime_db_byte_ceiling():
    text=(ROOT/"src/domain_ip_database.h").read_text(encoding="utf-8")
    match=re.search(r"^#define\s+NF_DOMAIN_IP_DB_MAX_BYTES\s+\((\d+)u?\s*\*\s*(\d+)u?\)\s*$",text,re.MULTILINE)
    if not match:
        raise ValueError("runtime DB byte ceiling unavailable")
    return int(match.group(1))*int(match.group(2))

def runtime_cidr_ceiling():
    text=(ROOT/"src/rule_engine.h").read_text(encoding="utf-8")
    match=re.search(r"^#define\s+NF_CIDR_TABLE_MAX_ENTRIES\s+(\d+)u?\s*$",text,re.MULTILINE)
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

def _group_domains(rows,group):
    import fnmatch
    selectors=group.get("selectors",[])
    return {name for kind,name,cidr in rows if kind=="dns" and any(fnmatch.fnmatchcase(name,s) for s in selectors)}

def publisher_coverage(profile,data,groups,discovery=None,asn_sources=None):
    import fnmatch
    masks={line.split("=",1)[1].strip().lower() for line in profile.splitlines() if line.startswith("domain=")}
    rows=[line.split("\t") for line in data.decode().splitlines()[1:] if line]
    candidates=(discovery or {}).get("candidates",{})
    def profile_selected(name):
        return any(fnmatch.fnmatchcase(name,mask) for mask in masks)
    out={}
    for group in groups:
        selectors=[s.lower() for s in group.get("selectors",[])]
        def belongs(name):
            return any(fnmatch.fnmatchcase(name,s) for s in selectors)
        domains={name for kind,name,cidr in rows if kind=="dns" and profile_selected(name) and belongs(name)}
        host_cidrs={cidr for kind,name,cidr in rows if kind=="dns" and name in domains}
        provider_cidrs={cidr for kind,name,cidr in rows if kind=="provider" and name in masks and name in selectors}
        discovered={name for name in candidates if profile_selected(name) and belongs(name)}
        discovered_with_ip=discovered & domains
        asns=[]
        for source in asn_sources or []:
            if set(source.get("selectors",[])) & set(selectors):
                asns.append({"asn":source.get("asn"),"holder":source.get("holder"),"prefixes":len(source.get("prefixes",[]))})
        configured=[s for s in selectors if s in masks]
        exact_selectors=[s for s in configured if "*" not in s]
        wildcard_selectors=[s for s in configured if "*" in s]
        exact_with_ip=sum(any(name==s for name in domains) for s in exact_selectors)
        wildcard_with_evidence=sum(
            any(fnmatch.fnmatchcase(name,s) for name in domains) or s in {name for kind,name,cidr in rows if kind=="provider"}
            for s in wildcard_selectors)
        never_attempted=sum(
            name in discovered and not candidates.get(name,{}).get("last_attempt")
            for name in discovered)
        out[group["id"]]={"label":group.get("label",group["id"]),
            "configured_selectors":len(configured),
            "configured_exact_selectors":len(exact_selectors),
            "exact_selectors_with_ip":exact_with_ip,
            "configured_wildcard_selectors":len(wildcard_selectors),
            "wildcard_selectors_with_evidence":wildcard_with_evidence,
            "wildcard_selector_coverage_pct":round(100.0*wildcard_with_evidence/len(wildcard_selectors),2) if wildcard_selectors else None,
            "observed_domains":len(domains),"observed_host_cidrs":len(host_cidrs),
            "provider_cidrs":len(provider_cidrs),"discovered_candidates":len(discovered),
            "discovered_with_ip":len(discovered_with_ip),
            "discovery_pending":len(discovered-discovered_with_ip),
            "discovery_never_attempted":never_attempted,
            "discovery_coverage_pct":round(100.0*len(discovered_with_ip)/len(discovered),2) if discovered else None,
            "authoritative_asns":asns}
    return out

def shared_ip_report(deny_data,allow_data,groups,limit=1000):
    import fnmatch
    def dns_rows(data):
        return [(name,cidr) for kind,name,cidr in (line.split("\t") for line in data.decode().splitlines()[1:] if line) if kind=="dns"]
    reverse={}
    for name,cidr in dns_rows(deny_data):reverse.setdefault(cidr,set()).add(name)
    domain_groups={}
    for cidr,names in reverse.items():
        gs=set()
        for name in names:
            for group in groups:
                if any(fnmatch.fnmatchcase(name,s) for s in group.get("selectors",[])):gs.add(group["id"])
        domain_groups[cidr]=gs
    allow={cidr for name,cidr in dns_rows(allow_data)}
    shared=[]
    for cidr,names in reverse.items():
        if len(names)<=1: continue
        groups_here=sorted(domain_groups[cidr])
        risk="allow-deny-overlap" if cidr in allow else ("cross-publisher" if len(groups_here)>1 else "shared-service")
        shared.append({"cidr":cidr,"domains":sorted(names),"domain_count":len(names),
                       "groups":groups_here,"group_count":len(groups_here),"risk":risk})
    cross=[x for x in shared if x["group_count"]>1]
    overlap=sorted(allow & set(reverse))
    fanout=[x for x in shared if x["domain_count"]>=4]
    per_group={}
    for item in cross:
        for group in item["groups"]: per_group[group]=per_group.get(group,0)+1
    return {"shared_domain_ip_count":len(shared),"cross_publisher_ip_count":len(cross),
            "high_fanout_ip_count":len(fanout),
            "max_domains_per_ip":max((x["domain_count"] for x in shared),default=0),
            "allow_deny_overlap_count":len(overlap),
            "cross_publisher_by_group":dict(sorted(per_group.items())),
            "shared_domain_ips":sorted(shared,key=lambda x:x["cidr"])[:limit],
            "cross_publisher_ips":sorted(cross,key=lambda x:x["cidr"])[:limit],
            "high_fanout_ips":sorted(fanout,key=lambda x:(-x["domain_count"],x["cidr"]))[:limit],
            "allow_deny_overlap":overlap[:limit],
            "truncated":len(shared)>limit or len(cross)>limit or len(fanout)>limit or len(overlap)>limit}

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

    cfg=json.loads((ROOT/"intel/sources.json").read_text())
    discovery_path=GENERATED/"wildcard-discovery.json"
    discovery=json.loads(discovery_path.read_text()) if discovery_path.exists() else {}
    asn_path=GENERATED/"asn-prefixes.json"
    asns=json.loads(asn_path.read_text()).get("sources",[]) if asn_path.exists() else []
    groups=cfg.get("publisher_groups",[])
    deny_profile=(ROOT/"profiles"/"allow-internet-except-nanodns4096-plus-weekly-preseed.ini").read_text()
    publisher=publisher_coverage(deny_profile,files["deny-ip.db"],groups,discovery,asns)
    (GENERATED/"publisher-coverage.json").write_text(json.dumps(publisher,sort_keys=True,indent=2)+"\n")
    shared=shared_ip_report(files["deny-ip.db"],files["allow-ip.db"],groups)
    (GENERATED/"shared-ip-report.json").write_text(json.dumps(shared,sort_keys=True,indent=2)+"\n")

    manifest = {"schema": 1, "files": {}}
    for name, data in files.items():
        if len(data)>runtime_db_byte_ceiling():
            raise ValueError("database exceeds runtime byte limit")
        (GENERATED/name).write_bytes(data)
        manifest["files"][name] = {"size":len(data),"sha256":hashlib.sha256(data).hexdigest()}
    (GENERATED/"domain-ip-manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
    wire = "# nanoFirewall domain-ip manifest v1\n" + "".join(f"{name}\t{entry['size']}\t{entry['sha256']}\n" for name,entry in sorted(manifest["files"].items()))
    (GENERATED/"domain-ip-manifest.tsv").write_bytes(wire.encode("ascii"))

if __name__ == "__main__":
    main()
