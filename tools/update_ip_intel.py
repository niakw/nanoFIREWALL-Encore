#!/usr/bin/env python3
"""Build weekly nanoFirewall IP intelligence.

Authoritative enforcement data comes only from explicitly allowlisted ASN
prefix sources. DNS answers are stored as observations and never widened to
provider/CDN netblocks. Wildcard patterns are not enumerable; concrete matching observations and
verified dedicated prefixes are used. Official domains are never resolved by
the PS5 custom cache.
"""
from __future__ import annotations
import argparse
import concurrent.futures
import hashlib
import ipaddress
import json
from pathlib import Path
import urllib.parse
import urllib.request
import time
from datetime import datetime, timezone
def resolver_count(resolvers):
    # UDP/HTTPS/ECS variants at the same provider are not independent votes.
    groups = {"1.1.1.1":"cloudflare","https://cloudflare-dns.com/dns-query":"cloudflare",
              "8.8.8.8":"google","https://dns.google/dns-query":"google",
              "https://dns.google/resolve":"google",
              "76.76.2.0":"controld","76.76.10.0":"controld",
              "94.140.14.140":"adguard","94.140.14.141":"adguard"}
    normalized = [str(x).split("@ecs=",1)[0] for x in resolvers]
    return len({groups.get(x,x) for x in normalized})


SOURCEAPP = "nanoFirewallEncore"
USER_AGENT = "nanoFirewall-Encore-ip-intel/1"
RIPE = "https://stat.ripe.net/data"

def fetch_json(url: str, timeout: float = 20.0, attempts: int = 3) -> dict:
    if attempts < 1:
        raise ValueError("attempts must be positive")
    last = None
    for attempt in range(attempts):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return json.load(response)
        except (OSError, TimeoutError, ValueError) as exc:
            last = exc
            if attempt + 1 < attempts:
                time.sleep(1.0 + attempt)
    assert last is not None
    raise last

def ripe_url(endpoint: str, **params: object) -> str:
    params["sourceapp"] = SOURCEAPP
    return f"{RIPE}/{endpoint}/data.json?" + urllib.parse.urlencode(params)

def normalized_prefix(text: str) -> str:
    network = ipaddress.ip_network(text, strict=True)
    if not network.is_global:
        raise ValueError(f"non-global prefix from authoritative source: {text}")
    return str(network)

def parse_exact_domains(profile: str, limit: int) -> list[str]:
    section = ""
    domains: list[str] = []
    seen: set[str] = set()
    for raw in profile.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if section not in ("denylist", "allowlist") or not line.startswith("domain="):
            continue
        domain = line.split("=", 1)[1].strip().lower().rstrip(".")
        if "*" in domain or not domain or domain in seen:
            continue
        seen.add(domain)
        domains.append(domain)
        if len(domains) > limit:
            raise ValueError("too many exact domains")
    return domains

def collect_asn(source: dict) -> dict:
    asn = int(source["asn"])
    overview = fetch_json(ripe_url("as-overview", resource=f"AS{asn}"))
    holder = str(overview.get("data", {}).get("holder", ""))
    needles = [str(v).lower() for v in source.get("holder_any", [])]
    exact = {str(v) for v in source.get("holder_exact", [])}
    if not holder or not (holder in exact or
                          any(n in holder.lower() for n in needles)):
        raise ValueError(f"AS{asn} holder mismatch: {holder!r}")

    announced = fetch_json(ripe_url("announced-prefixes", resource=f"AS{asn}"))
    data = announced.get("data", {})
    prefixes = sorted({
        normalized_prefix(item["prefix"])
        for item in data.get("prefixes", [])
        if isinstance(item, dict) and item.get("prefix")
    }, key=lambda x: (ipaddress.ip_network(x).version,
                       int(ipaddress.ip_network(x).network_address),
                       ipaddress.ip_network(x).prefixlen))
    if source.get("required", True) and not prefixes:
        raise ValueError(f"AS{asn} returned no announced prefixes")
    return {
        "asn": asn,
        "holder": holder,
        "prefixes": prefixes,
        "query_starttime": data.get("query_starttime"),
        "query_endtime": data.get("query_endtime"),
        "source": "RIPE NCC RIPEstat announced-prefixes",
        "selectors": source.get("selectors", ["*playstation*", "*sony*"])
    }

def _dns_one(task: tuple[str, str, float]) -> tuple[str, str, list[dict], dict]:
    domain, nameserver, timeout = task
    try:
        import dns.resolver
    except ImportError as exc:
        raise RuntimeError("dnspython is required for DNS observations") from exc

    try:
        resolver = dns.resolver.Resolver(configure=nameserver=="system")
    except dns.exception.DNSException as exc:
        return domain, nameserver, [], {q:type(exc).__name__ for q in ("A","AAAA")}
    if nameserver.startswith("https://"):
        from dns.nameserver import DoHNameserver
        bootstrap = {"https://cloudflare-dns.com/dns-query": "1.1.1.1", "https://dns.google/dns-query": "8.8.8.8"}
        resolver.nameservers = [DoHNameserver(nameserver, bootstrap_address=bootstrap[nameserver])]
    elif nameserver!="system":
        resolver.nameservers = [nameserver]
    resolver.timeout = timeout
    resolver.lifetime = timeout
    found: list[dict] = []
    outcomes = {}
    for qtype in ("A", "AAAA"):
        try:
            answer = resolver.resolve(domain, qtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            outcomes[qtype]="NXDOMAIN";continue
        except dns.resolver.NoAnswer:
            outcomes[qtype]="NOERROR_NODATA";continue
        except dns.resolver.NoNameservers:
            outcomes[qtype]="NO_NAMESERVERS";continue
        except dns.exception.Timeout:
            outcomes[qtype]="TIMEOUT";continue
        except Exception as exc:
            outcomes[qtype]=type(exc).__name__;continue
        if answer.rrset is None:
            outcomes[qtype]="NOERROR_NODATA";continue
        ttl = int(answer.rrset.ttl)
        before=len(found)
        for rr in answer:
            try:
                addr = ipaddress.ip_address(rr.to_text())
            except ValueError:
                continue
            if not addr.is_global:
                continue
            found.append({"address": str(addr), "ttl": ttl, "type": qtype})
        outcomes[qtype]="PUBLIC_ANSWER" if len(found)>before else "NO_PUBLIC_ADDRESS"
    return domain, nameserver, found, outcomes

def _google_ecs_one(task: tuple[str, str, float]) -> tuple[str, str, list[dict], dict]:
    """Resolve A/AAAA through Google DoH JSON with an explicit ECS location.

    This is upstream collection only. ECS variants remain one Google resolver
    vote; they expand CDN edge coverage but never inflate resolver consensus.
    """
    domain, subnet, timeout = task
    network = ipaddress.ip_network(subnet, strict=True)
    if network.version != 4 or network.prefixlen != 24 or not network.is_global:
        raise ValueError(f"invalid ECS subnet: {subnet}")
    label = f"https://dns.google/resolve@ecs={network}"
    found: list[dict] = []
    outcomes = {}
    for qtype, rrtype in (("A",1),("AAAA",28)):
        try:
            params = urllib.parse.urlencode({
                "name": domain,
                "type": qtype,
                "edns_client_subnet": str(network),
            })
            reply = fetch_json("https://dns.google/resolve?" + params, timeout=max(timeout,5.0))
        except Exception as exc:
            outcomes[qtype]=type(exc).__name__
            continue
        if int(reply.get("Status",-1)) != 0:
            outcomes[qtype]=f"DNS_STATUS_{reply.get('Status')}"
            continue
        before=len(found)
        for rr in reply.get("Answer",[]) or []:
            if not isinstance(rr,dict) or int(rr.get("type",-1)) != rrtype:
                continue
            try:
                addr=ipaddress.ip_address(str(rr.get("data","")))
                ttl=int(rr.get("TTL",0))
            except (ValueError,TypeError):
                continue
            if not addr.is_global or ttl < 0:
                continue
            found.append({"address":str(addr),"ttl":ttl,"type":qtype})
        outcomes[qtype]="PUBLIC_ANSWER" if len(found)>before else "NOERROR_NODATA"
    return domain,label,found,outcomes

def collect_dns(domains: list[str], config: dict, audit=None, deny=False) -> list[dict]:
    nameservers = [str(x) for x in config["nameservers"]]
    timeout = float(config.get("timeout_seconds", 2.5))
    tasks = [(d, ns, timeout) for d in domains for ns in nameservers]
    merged: dict[str, dict[str, dict]] = {d: {} for d in domains}

    with concurrent.futures.ThreadPoolExecutor(
            max_workers=int(config.get("workers", 32))) as pool:
        def incorporate(results):
            for domain, nameserver, records, outcomes in results:
                if audit is not None:
                    audit.setdefault(domain,{})[nameserver]=outcomes
                for record in records:
                    address = record["address"]
                    current = merged[domain].setdefault(address, {"address":address,"type":record["type"],"ttl_min":record["ttl"],"ttl_max":record["ttl"],"resolvers":[]})
                    current["ttl_min"] = min(current["ttl_min"],record["ttl"])
                    current["ttl_max"] = max(current["ttl_max"],record["ttl"])
                    if nameserver not in current["resolvers"]:
                        current["resolvers"].append(nameserver)
        incorporate(pool.map(_dns_one, tasks))
        # HTTPS fallback for each missing family or insufficient independent
        # resolver evidence. Avoid treating CDN answer divergence as failure.
        fallback = [str(x) for x in config.get("doh_fallback", [])]
        missing = [d for d in domains if {a["type"] for a in merged[d].values()} != {"A", "AAAA"} or not any(resolver_count(a["resolvers"]) >= 2 for a in merged[d].values())]
        incorporate(pool.map(_dns_one, [(d, ns, max(timeout,5.0)) for d in missing for ns in fallback]))
        if deny:
            # CDN answers depend on resolver/client geography. Enrich only the
            # bounded high-value official host set from the GitHub job using
            # Google DoH ECS; never resolve these on the console.
            ecs_subnets = [str(ipaddress.ip_network(x,strict=True))
                           for x in config.get("ecs_client_subnets",[])]
            ecs_targets = set(config.get("priority_exact_domains",[]))
            selected = [d for d in domains if d in ecs_targets]
            incorporate(pool.map(_google_ecs_one,
                [(d, subnet, max(timeout,5.0)) for d in selected for subnet in ecs_subnets]))
            # The runner system resolver is a final independent transport,
            # not an independent vote for the allowlist.
            incorporate(pool.map(_dns_one, [(d, "system", max(timeout,5.0)) for d in domains if not merged[d]]))

    out = []
    for domain in domains:
        addresses = sorted(merged[domain].values(), key=lambda x: (ipaddress.ip_address(x["address"]).version, int(ipaddress.ip_address(x["address"]))))
        if addresses:
            out.append({"domain": domain, "addresses": addresses})
    return out


def retain_recent_missing(domains, fresh, previous, now, min_resolvers=1, max_days=14):
    """Only retain previously observed addresses for temporarily missing domains.
    Never reset observation age on a failed lookup, nor keep removed selectors."""
    from datetime import timedelta
    selected = {d: item for item in fresh if (d := item["domain"]) in domains and any(resolver_count(a["resolvers"]) >= min_resolvers for a in item["addresses"])}
    for item in selected.values():
        item["observed_at"] = now.isoformat()
    for item in previous.get("observations", []):
        name = item["domain"]
        if name not in domains or name in selected or not any(resolver_count(a["resolvers"]) >= min_resolvers for a in item["addresses"]):
            continue
        stamp = item.get("observed_at", previous.get("generated_at"))
        try:
            age = now - datetime.fromisoformat(stamp)
        except (ValueError, TypeError):
            continue
        if timedelta(0) <= age <= timedelta(days=max_days):
            selected[name] = dict(item, observed_at=stamp, retained=True)
    return [selected[name] for name in sorted(selected)]


def merge_priority_history(fresh, previous, priority, now, max_days=14):
    """Keep rotating CDN IPs for priority deny names with per-IP evidence age."""
    from datetime import timedelta
    by_name = {x["domain"]: x for x in fresh}
    for item in fresh:
        stamp = item.get("observed_at", now.isoformat())
        for answer in item["addresses"]:
            answer.setdefault("observed_at", stamp)
    for old in previous.get("observations", []):
        name = old["domain"]
        if name not in priority or name not in by_name:
            continue
        target = by_name[name]
        known = {a["address"] for a in target["addresses"]}
        for a in old["addresses"]:
            stamp = a.get("observed_at", old.get("observed_at", previous.get("generated_at")))
            try:
                age = now-datetime.fromisoformat(stamp)
            except (ValueError, TypeError):
                continue
            if a["address"] not in known and timedelta(0)<=age<=timedelta(days=max_days):
                target["addresses"].append(dict(a,observed_at=stamp,retained=True))
                known.add(a["address"])
        target["addresses"].sort(key=lambda a:(ipaddress.ip_address(a["address"]).version,int(ipaddress.ip_address(a["address"]))))
    for item in fresh:
        if item["domain"] not in priority:
            continue
        def live(a):
            try:
                age = now-datetime.fromisoformat(a["observed_at"])
                return timedelta(0)<=age<=timedelta(days=max_days)
            except (ValueError, TypeError, KeyError):
                return False
        item["addresses"] = [a for a in item["addresses"] if live(a)]
    return [item for item in fresh if item["addresses"]]

def deny_extra_hosts(profile, exact, configured, missing):
    import fnmatch
    masks = [line.split("=",1)[1].strip() for line in profile.splitlines() if line.startswith("domain=")]
    candidates = set(configured) | {"www."+name for name in missing if not name.startswith("www.")}
    return sorted(name for name in candidates if name not in exact and "*" not in name and any(fnmatch.fnmatchcase(name,m) for m in masks))

def publisher_discovery_masks(profile, groups, now):
    """Choose one active wildcard per publisher group per week.

    This keeps every publisher represented without flooding one public CT
    service with every selector in one run. Selectors rotate within a group.
    """
    active=sorted({line.split("=",1)[1].strip().lower()
                   for line in profile.splitlines()
                   if line.startswith("domain=") and "*" in line})
    active_set=set(active)
    week=int(now.timestamp())//(7*86400)
    selected=[]
    for group in groups:
        candidates=sorted({str(s).lower() for s in group.get("selectors",[])
                           if "*" in str(s) and str(s).lower() in active_set})
        if not candidates:
            continue
        chosen=candidates[week%len(candidates)]
        if chosen not in selected:
            selected.append(chosen)
    return selected

def publisher_asn_candidates(dns_results, groups, configured_sources, budget=48, per_group=4):
    """Evidence-only RIPE origin candidates for groups without a configured dedicated ASN."""
    import fnmatch
    configured={}
    for source in configured_sources:
        for selector in source.get("selectors",["*playstation*","*sony*"]):
            for group in groups:
                if selector in group.get("selectors",[]):
                    configured.setdefault(group["id"],set()).add(int(source["asn"]))
    # Build address -> publisher-group evidence first. A candidate ASN that is
    # seen only through addresses shared by several publishers is especially
    # unsuitable for automatic widening.
    address_groups={}
    for item in dns_results:
        name=str(item.get("domain","")).lower()
        matched={g["id"] for g in groups
                 if any(fnmatch.fnmatchcase(name,str(s).lower()) for s in g.get("selectors",[]))}
        for answer in item.get("addresses",[]):
            address=str(answer.get("address",""))
            if address:
                address_groups.setdefault(address,set()).update(matched)
    remaining=max(0,int(budget))
    out={}
    holder_cache={}
    for group in groups:
        gid=group["id"]
        if configured.get(gid):
            continue
        selectors=[str(x).lower() for x in group.get("selectors",[])]
        samples=[]
        for item in dns_results:
            name=item["domain"].lower()
            if not any(fnmatch.fnmatchcase(name,s) for s in selectors):
                continue
            for answer in item.get("addresses",[]):
                address=str(answer.get("address",""))
                if address and address not in samples:
                    samples.append(address)
                if len(samples)>=int(per_group):
                    break
            if len(samples)>=int(per_group):
                break
        candidates={}
        attempted=0
        for address in samples:
            if remaining<=0:
                break
            remaining-=1
            attempted+=1
            try:
                info=fetch_json(ripe_url("network-info",resource=address))
                data=info.get("data",{})
                prefix=str(data.get("prefix") or "")
                asns=[int(x) for x in data.get("asns",[]) if str(x).isdigit()]
            except (OSError,ValueError,TypeError):
                continue
            for asn in asns:
                if asn not in holder_cache:
                    try:
                        overview=fetch_json(ripe_url("as-overview",resource=f"AS{asn}"))
                        holder_cache[asn]=str(overview.get("data",{}).get("holder",""))
                    except (OSError,ValueError,TypeError):
                        holder_cache[asn]=""
                candidate=candidates.setdefault(asn,{"asn":asn,"holder":holder_cache[asn],"hits":0,
                    "samples":[],"prefixes":[],"shared_sample_ips":[],"max_groups_per_sample_ip":0})
                candidate["hits"]+=1
                if address not in candidate["samples"]:
                    candidate["samples"].append(address)
                group_count=len(address_groups.get(address,set()))
                candidate["max_groups_per_sample_ip"]=max(candidate["max_groups_per_sample_ip"],group_count)
                if group_count>1 and address not in candidate["shared_sample_ips"]:
                    candidate["shared_sample_ips"].append(address)
                if prefix and prefix not in candidate["prefixes"]:
                    candidate["prefixes"].append(prefix)
        for candidate in candidates.values():
            candidate["shared_observation_risk"]=bool(candidate["shared_sample_ips"])
            candidate["review_status"]="shared-origin-review" if candidate["shared_observation_risk"] else "holder-review-required"
        out[gid]={"label":group.get("label",gid),"sampled_ips":attempted,
                  "candidates":sorted(candidates.values(),key=lambda x:(x["shared_observation_risk"],-x["hits"],x["asn"]))}
    return {"query_budget":int(budget),"queries_used":int(budget)-remaining,
            "note":"Evidence only. No ASN is enforced until explicitly configured with holder validation.",
            "publishers":out}

def load_old_prefixes(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {
        line.strip() for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }

def churn_ratio(old: set[str], new: set[str]) -> float:
    if not old:
        return 0.0
    return len(old ^ new) / max(len(old), len(new), 1)

def consensus_observed_cidrs(dns_results: list[dict],
                             authoritative: list[str],
                             min_resolvers: int,
                             limit: int) -> list[str]:
    if min_resolvers < 1 or limit < 0:
        raise ValueError("invalid consensus settings")
    networks = [ipaddress.ip_network(p) for p in authoritative]
    found: set[str] = set()
    for observation in dns_results:
        for item in observation.get("addresses", []):
            if resolver_count(item.get("resolvers", [])) < min_resolvers:
                continue
            address = ipaddress.ip_address(item["address"])
            if any(address.version == network.version and address in network
                   for network in networks):
                continue
            found.add(f"{address}/{32 if address.version == 4 else 128}")
    ordered = sorted(found, key=lambda x: (
        ipaddress.ip_network(x).version,
        int(ipaddress.ip_network(x).network_address)))
    if len(ordered) > limit:
        raise ValueError("consensus observed-IP ceiling exceeded")
    return ordered

def add_priority_domains(profile: str, domains: list[str]) -> str:
    import fnmatch
    masks = [line.split("=", 1)[1].strip() for line in profile.splitlines()
             if line.startswith("domain=")]
    extras = []
    for name in domains:
        if "*" in name or name in masks or name in extras:
            continue
        if any(fnmatch.fnmatchcase(name, mask) for mask in masks):
            extras.append(name)
    if not extras:
        return profile
    return profile.replace("[denylist]\n", "[denylist]\n# Concrete firewall discovery seeds (not additional nanoDNS masks)\n" +
                           "".join(f"domain={name}\n" for name in extras), 1)

def render_combined_profile(base_profile: str,
                            prefixes: list[str],
                            observed: list[str] | None = None) -> str:
    """Keep generated IP intelligence exclusively in the compact *.db table."""
    if "[denylist]" not in base_profile:
        raise ValueError("companion profile has no denylist section")
    text = base_profile.rstrip() + "\n\n"
    text += "# IP intelligence is materialized in deny-ip.db, not duplicated into ordered CIDR rules.\n"
    text += f"# authoritative_provider_prefixes={len(prefixes)}\n"
    if observed is not None:
        text += f"# consensus_observed_host_prefixes={len(observed)}\n"
        text += "# Observation-derived addresses remain database evidence; shared-CDN false positives remain possible.\n"
    return text

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")

def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sources", default="intel/sources.json")
    p.add_argument("--generated-dir", default="intel/generated")
    p.add_argument("--combined-profile",
                   default="profiles/allow-internet-except-nanodns4096-plus-ip-intel.ini")
    p.add_argument("--preseed-profile",
                   default="profiles/allow-internet-except-nanodns4096-plus-weekly-preseed.ini")
    args = p.parse_args()

    sources_path = Path(args.sources)
    cfg = json.loads(sources_path.read_text(encoding="utf-8"))
    if cfg.get("schema") != 1:
        raise ValueError("unsupported sources schema")

    generated = Path(args.generated_dir)
    old_prefix_path = generated / "authoritative-cidrs.txt"
    old_prefixes = load_old_prefixes(old_prefix_path)

    old_asn_path = generated / "asn-prefixes.json"
    previous_asns = {x["asn"]: x for x in json.loads(old_asn_path.read_text()).get("sources", [])} if old_asn_path.exists() else {}
    asn_results = []
    asn_deferred = []
    for source in cfg["asn_prefix_sources"]:
        previous_source = previous_asns.get(int(source["asn"]))
        try:
            result = collect_asn(source)
            if not result["prefixes"]:
                raise ValueError("no announced prefixes")
        except (ValueError,OSError) as exc:
            if source.get("required",True):
                raise
            asn_deferred.append({"asn":source["asn"],"reason":str(exc),"retained":bool(previous_source)})
            print(f"Optional AS{source['asn']} deferred: {exc}")
            if previous_source:
                asn_results.append(previous_source)
            continue
        if previous_source and churn_ratio(set(previous_source["prefixes"]), set(result["prefixes"])) > float(cfg["safety"]["max_authoritative_churn_ratio"]):
            raise ValueError(f"AS{result['asn']} individual prefix churn too large")
        asn_results.append(result)
    authoritative = sorted({
        prefix
        for result in asn_results
        for prefix in result["prefixes"]
    }, key=lambda x: (ipaddress.ip_network(x).version,
                       int(ipaddress.ip_network(x).network_address),
                       ipaddress.ip_network(x).prefixlen))

    safety = cfg["safety"]
    if len(authoritative) > int(safety["max_authoritative_prefixes"]):
        raise ValueError("authoritative prefix ceiling exceeded")
    ratio = churn_ratio(old_prefixes, set(authoritative))
    # New explicitly verified ASNs are a catalog expansion, not churn.
    # Existing sources are checked independently above.

    dns_cfg = cfg["dns_observation"]
    profile_path = Path(dns_cfg["profile"])
    profile = add_priority_domains(profile_path.read_text(encoding="utf-8"), dns_cfg.get("priority_exact_domains", []))
    domains = parse_exact_domains(profile, int(dns_cfg["max_exact_domains"]))
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    previous_path = generated / "dns-observations.json"
    previous = json.loads(previous_path.read_text()) if previous_path.exists() else {}
    deny_audit = {}
    fresh_deny = collect_dns(domains, dns_cfg, audit=deny_audit, deny=True)
    if len(fresh_deny) < int(dns_cfg.get("min_successful_domains", 1)):
        raise ValueError("too few exact domains produced DNS observations")
    extras = deny_extra_hosts(profile, set(domains), dns_cfg.get("deny_seed_hostnames", []), set(domains)-{x["domain"] for x in fresh_deny})
    import fnmatch
    masks = [line.split("=",1)[1].strip() for line in profile.splitlines() if line.startswith("domain=")]
    # Revalidate already admitted concrete wildcard names every week.
    extras = set(extras)|{x["domain"] for x in previous.get("observations", []) if x["domain"] not in domains and any(fnmatch.fnmatchcase(x["domain"],m) for m in masks)}
    discovery_report = None
    if dns_cfg.get("passive_discovery",{}).get("enabled"):
        from wildcard_discovery import discover
        discovery_path = generated / "wildcard-discovery.json"
        prior = json.loads(discovery_path.read_text()) if discovery_path.exists() else {}
        discovery_cfg=dict(dns_cfg["passive_discovery"])
        publisher_masks=publisher_discovery_masks(profile,cfg.get("publisher_groups",[]),now_dt)
        discovery_cfg["secondary_priority_masks"]=publisher_masks
        selected, discovery_report = discover(profile, set(domains)|extras, prior, discovery_cfg, now_dt)
        extras.update(selected)
    fresh_deny += collect_dns(sorted(extras), dns_cfg, audit=deny_audit, deny=True)
    all_names = set(domains)|extras
    dns_results = retain_recent_missing(all_names, fresh_deny, previous, now_dt)
    priority = {name for name in all_names if any(fnmatch.fnmatchcase(name,m) for m in dns_cfg.get("history_priority_masks", []))}
    dns_results = merge_priority_history(dns_results, previous, priority, now_dt)
    required = set(dns_cfg.get("priority_exact_domains", [])) & set(domains)
    if not required <= {x["domain"] for x in dns_results}:
        raise ValueError("critical official DNS coverage missing: " + str(sorted(required - {x["domain"] for x in dns_results})))
    consensus = consensus_observed_cidrs(
        dns_results,
        authoritative,
        int(dns_cfg.get("min_resolver_consensus", 2)),
        int(safety["max_consensus_observed_ips"]))

    allow_profile = Path("profiles/block-internet-except-basic-web.ini").read_text(encoding="utf-8")
    import fnmatch
    allow_patterns = [line.split("=",1)[1].strip().lower()
                      for line in allow_profile.splitlines()
                      if line.strip().startswith("domain=")]
    allow_domains = sorted(set(parse_exact_domains(allow_profile, int(dns_cfg["max_exact_domains"]))) |
                           {name for name in cfg.get("allow_seed_hostnames", [])
                            if any(fnmatch.fnmatchcase(name, pattern) for pattern in allow_patterns)})
    fresh_allow = collect_dns(allow_domains, dns_cfg)
    old_allow_path = generated / "allow-dns-observations.json"
    old_allow = json.loads(old_allow_path.read_text()) if old_allow_path.exists() else {}
    allow_results = retain_recent_missing(set(allow_domains), fresh_allow, old_allow, now_dt, min_resolvers=2)
    usable = {entry["domain"] for entry in allow_results
              if any(resolver_count(answer["resolvers"]) >= 2 for answer in entry["addresses"])}
    missing = sorted(set(allow_domains)-usable)
    print(f"allow DNS consensus: {len(usable)}/{len(allow_domains)}; missing={missing}")
    allow_deferred = len(usable) < int(cfg.get("allow_min_consensus_domains", 4))
    if allow_deferred and not old_allow.get("observations"):
        raise ValueError("no validated allow database available")
    now = now_dt.isoformat()
    generated.mkdir(parents=True, exist_ok=True)

    write_json(generated / "asn-prefixes.json", {
        "schema": 1,
        "generated_at": now,
        "sources": asn_results
    })
    write_json(generated / "dns-observations.json", {
        "schema": 1,
        "generated_at": now,
        "enforcement": "observation-only",
        "note": "Deny database uses the union of verified public DNS answers, not widened CDN ranges. Official data is collected only off-console.",
        "exact_domains_considered": len(domains),
        "domains_with_addresses": len(dns_results),
        "observations": dns_results
    })

    if not allow_deferred:
        write_json(generated / "allow-dns-observations.json", {"schema":1,"generated_at":now,"observations":allow_results,"missing_consensus":missing,"domains_considered":len(allow_domains)})
    else:
        print("Allow refresh deferred: retaining previous validated allow dataset without changing its timestamp")
    if discovery_report is not None:
        resolved = {x["domain"] for x in dns_results}
        discovery_report["selected_with_ip"] = sorted(set(discovery_report["selected_this_run"]) & resolved)
        discovery_report["selected_without_ip"] = sorted(set(discovery_report["selected_this_run"]) - resolved)
        write_json(generated / "wildcard-discovery.json", discovery_report)
    write_json(generated / "unresolved-dns-evidence.json", {"generated_at":now,"domains":{name:deny_audit.get(name,{}) for name in sorted(set(domains)-{x["domain"] for x in fresh_deny})}})
    write_json(generated / "collection-report.json", {"generated_at":now,"deny_fresh":len(fresh_deny),"deny_retained":sorted(x["domain"] for x in dns_results if x.get("retained")),"deny_missing":sorted(set(domains)-{x["domain"] for x in dns_results}),"allow_deferred":allow_deferred,"allow_missing_consensus":missing,"asn_deferred":asn_deferred})
    candidate_cfg=cfg.get("asn_candidate_discovery",{})
    if candidate_cfg.get("enabled",True):
        try:
            candidates=publisher_asn_candidates(
                dns_results,cfg.get("publisher_groups",[]),asn_results,
                int(candidate_cfg.get("ip_query_budget",48)),
                int(candidate_cfg.get("ips_per_publisher",4)))
        except Exception as exc:
            candidates={"error":str(exc)[:300],"note":"Evidence-only ASN candidate discovery failed; enforcement unchanged."}
        write_json(generated / "asn-candidates.json",candidates)

    prefix_text = (
        "# AUTO-GENERATED. Enforceable only because each prefix is originated "
        "by an explicitly allowlisted dedicated network ASN in "
        "intel/sources.json.\n" +
        "\n".join(authoritative) + "\n"
    )
    old_prefix_path.write_text(prefix_text, encoding="utf-8")
    consensus_path = generated / "weekly-consensus-observed-cidrs.txt"
    consensus_text = (
        "# AUTO-GENERATED multi-resolver exact-domain observations. "
        "These are /32 or /128 preseed entries, not ownership claims.\n" +
        "\n".join(consensus) + ("\n" if consensus else "")
    )
    consensus_path.write_text(consensus_text, encoding="utf-8")

    combined = render_combined_profile(profile, authoritative)
    combined_bytes = combined.encode("utf-8")
    if len(combined_bytes) > int(safety["max_generated_profile_bytes"]):
        raise ValueError("combined profile exceeds configured size ceiling")
    combined_path = Path(args.combined_profile)
    combined_path.write_bytes(combined_bytes)

    preseed = render_combined_profile(profile, authoritative, consensus)
    preseed_bytes = preseed.encode("utf-8")
    if len(preseed_bytes) > int(safety["max_preseed_profile_bytes"]):
        raise ValueError("preseed profile exceeds configured size ceiling")
    preseed_path = Path(args.preseed_profile)
    preseed_path.write_bytes(preseed_bytes)

    manifest = {
        "schema": 1,
        "generated_at": now,
        "authoritative_prefix_count": len(authoritative),
        "authoritative_churn_ratio": ratio,
        "exact_domain_count": len(domains),
        "observed_domain_count": len(dns_results),
        "consensus_observed_ip_count": len(consensus),
        "consensus_min_resolvers": int(dns_cfg.get("min_resolver_consensus", 2)),
        "files": {
            str(old_prefix_path): sha(prefix_text.encode()),
            str(generated / "asn-prefixes.json"):
                sha((generated / "asn-prefixes.json").read_bytes()),
            str(generated / "dns-observations.json"):
                sha((generated / "dns-observations.json").read_bytes()),
            str(consensus_path): sha(consensus_text.encode()),
            str(combined_path): sha(combined_bytes),
            str(preseed_path): sha(preseed_bytes)
        }
    }
    write_json(generated / "manifest.json", manifest)

if __name__ == "__main__":
    main()
