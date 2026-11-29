from pathlib import Path
import json
ROOT=Path(__file__).resolve().parents[1]
PROFILES={
    "official_deny_names":"allow-internet-except-nanodns4096-plus-weekly-preseed.ini",
    "official_allow_names":"block-internet-except-basic-web.ini",
}
# Bounded extra exact hosts, each checked against the shipped deny selectors.
RUNTIME_CRITICAL_DENY_HOSTS = (
    "legaldoc.dl.playstation.net",
    "manuals.playstation.net",
    "doc.dl.playstation.net",
    "store.playstation.com",
)

def render_priority():
    cfg=json.loads((ROOT/"intel/sources.json").read_text())
    deny=(ROOT/"profiles"/PROFILES["official_deny_names"]).read_text()
    masks=[line.strip()[7:].strip().lower() for line in deny.splitlines() if line.strip().startswith("domain=")]
    import fnmatch
    names=[]
    for raw in (*cfg.get("dns_observation",{}).get("priority_exact_domains",[]), *RUNTIME_CRITICAL_DENY_HOSTS):
        name=str(raw).lower().rstrip(".")
        if name and "*" not in name and name not in names and any(fnmatch.fnmatchcase(name,mask) for mask in masks):
            names.append(name)
    out=["/* Generated bounded startup critical deny hosts. Do not edit by hand. */\n",
         "static const char *const nf_priority_deny_names[] = {\n"]
    out.extend("    "+json.dumps(name)+",\n" for name in names)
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
