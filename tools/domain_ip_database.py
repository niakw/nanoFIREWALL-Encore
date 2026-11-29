"""Deterministic hostname -> IP/CIDR index; never infer CDN ownership."""
import bisect
import fnmatch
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

def _db_rows(data):
    return [tuple(line.split("\t")) for line in data.decode().splitlines()[1:] if line]

def _profile_masks(profile):
    return sorted({line.split("=",1)[1].strip().lower()
                   for line in profile.splitlines() if line.startswith("domain=")})

def _row_selected(kind,name,masks):
    return (kind=="provider" and name in masks) or (
        kind=="dns" and any(fnmatch.fnmatchcase(name,mask) for mask in masks))

def _effective_lookup(effective):
    by_version={}
    for version in (4,6):
        nets=sorted((n for n in effective if n.version==version),
                    key=lambda n:(int(n.network_address),n.prefixlen))
        by_version[version]=(nets,[int(n.network_address) for n in nets])
    def locate(raw):
        nets,starts=by_version[raw.version]
        pos=bisect.bisect_right(starts,int(raw.network_address))-1
        if pos>=0 and raw.subnet_of(nets[pos]):
            return nets[pos]
        raise ValueError("selected CIDR missing from effective projection")
    return locate

def project_deny_database(profile,data,cfg,target=None):
    """Project only the enforceable deny DB; full JSON evidence remains intact."""
    masks=_profile_masks(profile)
    exact={m for m in masks if "*" not in m}
    dns_cfg=cfg.get("dns_observation",{})
    critical_exact={str(x).lower().rstrip(".") for x in dns_cfg.get("priority_exact_domains",[])}
    critical_exact.update(str(x).lower().rstrip(".") for x in dns_cfg.get("deny_seed_hostnames",[]))
    critical_masks=[str(x).lower() for x in dns_cfg.get("history_priority_masks",[])]
    critical_masks += [str(x).lower() for x in dns_cfg.get("passive_discovery",{}).get("priority_masks",[])]
    publisher_masks=[]
    for group in cfg.get("publisher_groups",[]):
        publisher_masks.extend(str(x).lower() for x in group.get("selectors",[]))
    if target is None:
        target=int(cfg.get("safety",{}).get("max_official_effective_cidrs",runtime_cidr_ceiling()))
    hard=runtime_cidr_ceiling()
    if target<1 or target>hard:
        raise ValueError("invalid official projection target")

    rows=_db_rows(data)
    selected=[row for row in rows if _row_selected(row[0],row[1],masks)]
    raw_effective=effective_cidrs(profile,data)
    if len(raw_effective)<=target:
        return data,{
            "schema":1,"projected":False,"hard_ceiling":hard,"official_target":target,
            "custom_headroom":hard-target,"raw_effective_cidrs":len(raw_effective),
            "projected_effective_cidrs":len(raw_effective),"rows_before":len(rows),
            "rows_after":len(rows),"retained_by_priority":{},"dropped_by_priority":{},
            "dropped_dns_domains":0,"dropped_dns_domain_sample":[],
            "evidence_retained_off_console":True}

    locate=_effective_lookup(raw_effective)
    labels=("provider","critical","exact","publisher","general")
    meta={str(net):{"network":net,"priority":len(labels)-1,"pinned":False,"rows":0}
          for net in raw_effective}
    selected_mapping=[]
    def priority(kind,name):
        if kind=="provider":
            return 0
        if name in critical_exact or any(fnmatch.fnmatchcase(name,mask) for mask in critical_masks):
            return 1
        if name in exact:
            return 2
        if any(fnmatch.fnmatchcase(name,mask) for mask in publisher_masks):
            return 3
        return 4
    for row in selected:
        kind,name,cidr=row
        raw=ipaddress.ip_network(cidr,strict=True)
        eff=locate(raw)
        key=str(eff);p=priority(kind,name)
        entry=meta[key]
        entry["priority"]=min(entry["priority"],p)
        entry["pinned"]=entry["pinned"] or kind=="provider"
        entry["rows"]+=1
        selected_mapping.append((row,key))

    pinned=sorted((x for x in meta.values() if x["pinned"]),
                  key=lambda x:(x["priority"],x["network"].version,
                                int(x["network"].network_address),x["network"].prefixlen))
    if len(pinned)>target:
        raise ValueError("verified provider projection alone exceeds official target")
    ordered=sorted(meta.values(),
                   key=lambda x:(not x["pinned"],x["priority"],x["network"].version,
                                 int(x["network"].network_address),x["network"].prefixlen))
    kept_keys={str(x["network"]) for x in ordered[:target]}
    if any(str(x["network"]) not in kept_keys for x in pinned):
        raise ValueError("verified provider projection was dropped")

    selected_keys={row:key for row,key in selected_mapping}
    kept_rows=[]
    dropped_domains=set()
    for row in rows:
        if row not in selected_keys:
            kept_rows.append(row)
            continue
        if selected_keys[row] in kept_keys:
            kept_rows.append(row)
        elif row[0]=="dns":
            dropped_domains.add(row[1])
    projected=(HEADER+"".join("\t".join(row)+"\n" for row in sorted(set(kept_rows)))).encode()
    projected_effective=effective_cidrs(profile,projected)
    if len(projected_effective)>target:
        raise ValueError("projected deny DB still exceeds official target")

    retained={label:0 for label in labels};dropped={label:0 for label in labels}
    for entry in meta.values():
        label=labels[entry["priority"]]
        (retained if str(entry["network"]) in kept_keys else dropped)[label]+=1
    return projected,{
        "schema":1,"projected":True,"hard_ceiling":hard,"official_target":target,
        "custom_headroom":hard-target,"raw_effective_cidrs":len(raw_effective),
        "projected_effective_cidrs":len(projected_effective),
        "rows_before":len(rows),"rows_after":len(kept_rows),
        "retained_by_priority":retained,"dropped_by_priority":dropped,
        "dropped_dns_domains":len(dropped_domains),
        "dropped_dns_domain_sample":sorted(dropped_domains)[:100],
        "evidence_retained_off_console":True}

def build_with_projection(directory=GENERATED):
    directory=Path(directory)
    deny=json.loads((directory/"dns-observations.json").read_text())
    asns=json.loads((directory/"asn-prefixes.json").read_text())
    allow_path=directory/"allow-dns-observations.json"
    allow=json.loads(allow_path.read_text()) if allow_path.exists() else {"observations":[]}
    raw_deny=database(deny["observations"],asns["sources"],min_resolvers=1)
    allow_data=database(allow["observations"])
    cfg=json.loads((ROOT/"intel/sources.json").read_text())
    profile=(ROOT/"profiles"/"allow-internet-except-nanodns4096-plus-weekly-preseed.ini").read_text()
    deny_data,projection=project_deny_database(profile,raw_deny,cfg)
    return {"deny-ip.db":deny_data,"allow-ip.db":allow_data},projection,raw_deny

def build(directory=GENERATED):
    files,_,_=build_with_projection(directory)
    return files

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
    files,projection,raw_deny = build_with_projection()
    reports = {}
    profiles={"deny":"allow-internet-except-nanodns4096-plus-weekly-preseed.ini",
              "allow":"block-internet-except-basic-web.ini"}
    for mode,profile_name in profiles.items():
        profile=(ROOT/"profiles"/profile_name).read_text()
        reports[mode]=coverage(profile,files[mode+"-ip.db"])
        if reports[mode]["effective_cidrs"] > runtime_cidr_ceiling():
            raise ValueError(mode+" effective IP table ceiling exceeded")
    deny_profile=(ROOT/"profiles"/profiles["deny"]).read_text()
    reports["deny"]["raw_effective_cidrs"]=len(effective_cidrs(deny_profile,raw_deny))
    reports["deny"]["official_target"]=projection["official_target"]
    reports["deny"]["custom_headroom"]=projection["custom_headroom"]
    (GENERATED/"domain-ip-coverage.json").write_text(json.dumps(reports,sort_keys=True,indent=2)+"\n")
    (GENERATED/"projection-report.json").write_text(json.dumps(projection,sort_keys=True,indent=2)+"\n")
    print(json.dumps({mode:{k:v for k,v in report.items() if isinstance(v,int)} for mode,report in reports.items()},sort_keys=True))

    cfg=json.loads((ROOT/"intel/sources.json").read_text())
    discovery_path=GENERATED/"wildcard-discovery.json"
    discovery=json.loads(discovery_path.read_text()) if discovery_path.exists() else {}
    asn_path=GENERATED/"asn-prefixes.json"
    asns=json.loads(asn_path.read_text()).get("sources",[]) if asn_path.exists() else []
    groups=cfg.get("publisher_groups",[])
    # Coverage/risk reports use complete off-console evidence, not only the
    # bounded runtime projection.
    publisher=publisher_coverage(deny_profile,raw_deny,groups,discovery,asns)
    (GENERATED/"publisher-coverage.json").write_text(json.dumps(publisher,sort_keys=True,indent=2)+"\n")
    shared=shared_ip_report(raw_deny,files["allow-ip.db"],groups)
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
