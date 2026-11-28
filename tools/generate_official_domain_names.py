from pathlib import Path
import json
ROOT=Path(__file__).resolve().parents[1]
PROFILES={
    "official_deny_names":"allow-internet-except-nanodns4096-plus-weekly-preseed.ini",
    "official_allow_names":"block-internet-except-basic-web.ini",
}
def render():
    out=["/* Generated from the shipped policy profiles. Do not edit by hand. */\n"]
    for symbol,path in PROFILES.items():
        names={line.strip()[7:].strip().lower() for line in (ROOT/"profiles"/path).read_text().splitlines() if line.strip().startswith("domain=")}
        out.append("static const char *const "+symbol+"[] = {\n")
        out.extend("    "+json.dumps(n)+",\n" for n in sorted(names) if "*" not in n)
        out.append("};\n")
    return "".join(out)
if __name__=="__main__":
    (ROOT/"src/official_domain_names.inc").write_text(render())
