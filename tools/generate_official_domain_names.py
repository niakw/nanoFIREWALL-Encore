from pathlib import Path
import json
import fnmatch
ROOT=Path(__file__).resolve().parents[1]
PROFILES={
    "official_deny_names":"allow-internet-except-nanodns4096-plus-weekly-preseed.ini",
    "official_allow_names":"block-internet-except-basic-web.ini",
}
def priority_names():
    cfg=json.loads((ROOT/"intel/sources.json").read_text())
    dns=cfg.get("dns_observation",{})
    seeds=list(dns.get("priority_exact_domains",[]))+list(dns.get("deny_seed_hostnames",[]))
    profile=(ROOT/"profiles"/PROFILES["official_deny_names"]).read_text()
    masks=[line.strip()[7:].strip().lower() for line in profile.splitlines() if line.strip().startswith("domain=")]
    out=[]
    for raw in seeds:
        name=str(raw).lower().rstrip(".")
        if not name or "*" in name or name in out:
            continue
        if any(fnmatch.fnmatchcase(name,mask) for mask in masks):
            out.append(name)
    return out

def render_priority():
    out=["/* Generated from intel/sources.json priority DNS seeds. Do not edit by hand. */\n",
         "static const char *const nf_priority_deny_names[] = {\n"]
    out.extend("    "+json.dumps(name)+",\n" for name in priority_names())
    out.append("};\n")
    return "".join(out)

def render():
    out=["/* Generated from the shipped policy profiles. Do not edit by hand. */\n"]
    for symbol,path in PROFILES.items():
        names={line.strip()[7:].strip().lower() for line in (ROOT/"profiles"/path).read_text().splitlines() if line.strip().startswith("domain=")}
        out.append("static const char *const "+symbol+"[] = {\n")
        out.extend("    "+json.dumps(n)+",\n" for n in sorted(names))
        out.append("};\n")
    return "".join(out)
if __name__=="__main__":
    (ROOT/"src/official_domain_names.inc").write_text(render())
    (ROOT/"src/priority_domain_names.inc").write_text(render_priority())
