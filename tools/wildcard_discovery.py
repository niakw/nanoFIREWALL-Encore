"""Passive public name discovery for an IP denylist, never an ownership claim.

No target port scans, brute-force enumeration or guessed IP ranges. Source
names are candidates only: the normal A/AAAA collector must validate them.
"""
import csv
import concurrent.futures
import fnmatch
import io
import json
import re
import urllib.parse
import urllib.request
import time
from datetime import datetime, timezone

MAJESTIC = "https://downloads.majestic.com/majestic_million.csv"
CRT = "https://crt.sh/"
UA = "nanoFirewall-Encore-ip-intel/1"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")

def normalize_name(raw):
    name = raw.strip().lower().rstrip(".")
    if name.startswith("*."):
        # A wildcard certificate establishes a suffix, not a concrete host.
        return None
    if len(name)>253 or "." not in name or not all(LABEL.fullmatch(x) for x in name.split(".")):
        return None
    if name.rsplit(".",1)[-1].isdigit():
        return None
    return name

def matcher(masks):
    suffixes={m[2:] for m in masks if m.startswith("*.") and "*" not in m[2:]}
    other=[re.compile(fnmatch.translate(m)) for m in masks if "*" in m and not (m.startswith("*.") and "*" not in m[2:])]
    def matches(name):
        parts=name.split(".")
        return any(".".join(parts[i:]) in suffixes for i in range(1,len(parts))) or any(r.fullmatch(name) for r in other)
    return matches

def request(url, timeout=25):
    return urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":UA}),timeout=timeout)

def majestic_names(matches):
    # Majestic Million root domain list, CC BY 3.0; only matching names retained.
    # Read streaming rather than loading the entire list.
    with request(MAJESTIC) as response:
        reader=csv.DictReader(io.TextIOWrapper(response,encoding="utf-8-sig",newline=""))
        if "Domain" not in (reader.fieldnames or []):
            raise ValueError("Majestic CSV has no Domain column")
        names=set()
        for i,row in enumerate(reader):
            if i>=1_000_000:
                break
            name=normalize_name(row.get("Domain") or "")
            if name and matches(name):
                names.add(name)
        return names

def crt_names(mask,matches,timeout=30):
    query=urllib.parse.urlencode({"q":mask.replace("*","%"),"output":"json","exclude":"expired"})
    with request(CRT+"?"+query,timeout=timeout) as response:
        data=response.read(16*1024*1024+1)
    if len(data)>16*1024*1024:
        raise ValueError("certificate response exceeded 16 MiB")
    rows=json.loads(data)
    if not isinstance(rows,list):
        raise ValueError("unexpected certificate response")
    names=set()
    for row in rows:
        if not isinstance(row,dict):
            continue
        for field in ("name_value","common_name"):
            for raw in str(row.get(field,"")).splitlines():
                name=normalize_name(raw)
                if name and matches(name) and fnmatch.fnmatchcase(name,mask):
                    names.add(name)
    return names

def _rotate(items, week, count, salt=0):
    items=sorted(set(items))
    if not items or count<=0:
        return []
    count=min(count,len(items))
    start=((week+salt)*count)%len(items)
    return [items[(start+i)%len(items)] for i in range(count)]

def plan_queries(wildcards, priority, week, per_week, secondary=(), secondary_per_week=0):
    universe=set(wildcards)
    critical=sorted(set(priority)&universe)
    secondary_pool=(set(secondary)&universe)-set(critical)
    secondary_selected=_rotate(secondary_pool,week,secondary_per_week,17)
    rest=universe-set(critical)-set(secondary_pool)
    return critical+secondary_selected+_rotate(rest,week,per_week)

def discover(profile, exact, previous, config, now):
    masks=sorted({line.split("=",1)[1].strip().lower() for line in profile.splitlines() if line.startswith("domain=") and "*" in line})
    matches=matcher(masks)
    exact=set(exact)
    inventory={}
    for name,item in previous.get("candidates",{}).items():
        if normalize_name(name)==name and name not in exact and matches(name):
            inventory[name]=dict(item)
    source_results=[]
    def ingest(source, names):
        n=0
        for name in sorted(names):
            if name in exact or not matches(name):
                continue
            entry=inventory.setdefault(name,{"sources":[],"first_seen":now.isoformat()})
            entry["sources"]=sorted(set(entry["sources"])|{source})
            entry["last_seen"]=now.isoformat()
            n+=1
        source_results.append({"source":source,"status":"ok","matched_names":n})
    if config.get("majestic",True):
        try:
            ingest("Majestic Million (CC BY 3.0)",majestic_names(matches))
        except (OSError,ValueError,csv.Error) as exc:
            source_results.append({"source":"Majestic Million","status":"error","reason":str(exc)[:300]})
    # Weekly rotation plus priority masks every week. Public APIs are bounded;
    # failures are reported and previous candidate evidence is retained.
    week=int(now.timestamp())//(7*86400)
    queries=plan_queries(
        masks,config.get("priority_masks",[]),week,int(config.get("rotating_queries",6)),
        config.get("secondary_priority_masks",[]),
        int(config.get("secondary_rotating_queries",0)))
    crt_workers=max(1,min(2,int(config.get("crt_workers",2)),len(queries) or 1))
    crt_attempts=max(1,min(3,int(config.get("crt_attempts",1))))
    crt_backoff=max(0.0,min(5.0,float(config.get("crt_backoff_seconds",0.0))))
    crt_timeout=max(5.0,min(30.0,float(config.get("crt_timeout_seconds",12.0))))
    def fetch_crt(mask):
        last=None
        for attempt in range(crt_attempts):
            try:
                return mask,crt_names(mask,matches,crt_timeout),None,attempt+1
            except (OSError,ValueError) as exc:
                last=exc
                if attempt+1<crt_attempts and crt_backoff:
                    time.sleep(crt_backoff*(attempt+1))
        return mask,set(),str(last)[:300],crt_attempts
    # Fetch concurrently but ingest in query order so the generated evidence
    # remains deterministic regardless of network completion order.
    if queries:
        with concurrent.futures.ThreadPoolExecutor(max_workers=crt_workers) as pool:
            fetched={mask:(names,error,attempts) for mask,names,error,attempts in pool.map(fetch_crt,queries)}
        for mask in queries:
            names,error,attempts=fetched[mask]
            if error is None:
                before=len(source_results)
                ingest("crt.sh:"+mask,names)
                source_results[before]["attempts"]=attempts
            else:
                source_results.append({"source":"crt.sh:"+mask,"status":"error","reason":error,"attempts":attempts})
    # Do not lose unattempted names; explicitly queue them for future weeks.
    # Revalidation of admitted names is handled by the normal collector.
    limit=int(config.get("new_dns_budget",96))
    critical_masks=config.get("priority_masks",[])
    publisher_masks=config.get("secondary_priority_masks",[])
    def rank(name):
        item=inventory[name]
        return (bool(item.get("last_attempt")),item.get("last_attempt",""),name)
    critical=[name for name in inventory if any(fnmatch.fnmatchcase(name,m) for m in critical_masks)]
    publisher=[name for name in inventory
               if name not in critical and any(fnmatch.fnmatchcase(name,m) for m in publisher_masks)]
    general=[name for name in inventory if name not in critical and name not in publisher]
    # Backward-compatible defaults: without explicit tier quotas, critical
    # masks retain the old behavior and may consume the whole budget.
    critical_default=limit if critical_masks else 0
    critical_budget=min(limit,int(config.get("critical_dns_budget",critical_default)))
    publisher_default=max(0,limit-critical_budget)
    publisher_budget=min(limit-critical_budget,int(config.get("publisher_dns_budget",publisher_default)))
    selected=sorted(critical,key=rank)[:critical_budget]
    selected+=sorted(publisher,key=rank)[:publisher_budget]
    remaining=limit-len(selected)
    selected+=sorted(general,key=rank)[:remaining]
    # If one tier is undersubscribed, consume its unused capacity from all
    # remaining candidates without changing the first-pass tier guarantees.
    if len(selected)<limit:
        chosen=set(selected)
        selected+=sorted((name for name in inventory if name not in chosen),key=rank)[:limit-len(selected)]
    for name in selected:
        inventory[name]["last_attempt"]=now.isoformat()
    queried=[x["source"][7:] for x in source_results if x["source"].startswith("crt.sh:")]
    critical=set(config.get("priority_masks",[]))
    secondary=set(config.get("secondary_priority_masks",[]))
    return selected,{"generated_at":now.isoformat(),"sources":source_results,"candidates":inventory,
                     "discovered_total":len(inventory),"selected_this_run":selected,
                     "never_attempted":sum(not x.get("last_attempt") for x in inventory.values()),
                     "queried_masks":queried,
                     "queried_critical_masks":sum(x in critical for x in queried),
                     "queried_publisher_masks":sum(x in secondary for x in queried),
                     "crt_successes":sum(x.get("status")=="ok" for x in source_results if str(x.get("source","")).startswith("crt.sh:")),
                     "crt_failures":sum(x.get("status")=="error" for x in source_results if str(x.get("source","")).startswith("crt.sh:")),
                     "dns_budget":limit,
                     "selected_critical":sum(any(fnmatch.fnmatchcase(x,m) for m in critical_masks) for x in selected),
                     "selected_publisher":sum(not any(fnmatch.fnmatchcase(x,m) for m in critical_masks) and
                                              any(fnmatch.fnmatchcase(x,m) for m in publisher_masks) for x in selected),
                     "selected_general":sum(not any(fnmatch.fnmatchcase(x,m) for m in critical_masks+publisher_masks) for x in selected)}
