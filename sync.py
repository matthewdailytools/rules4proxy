"""Build the public data snapshot. No credentials and no production configuration."""
import argparse
import hashlib
import html
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "data"
SOURCES = {
    "voice.json": "https://openai.com/chatgpt-voice.json",
    "gh.json": "https://api.github.com/meta",
    "tg-cidr.txt": "https://core.telegram.org/resources/cidr.txt",
    "security.txt": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt",
    "meet.html": "https://knowledge.workspace.google.com/admin/meet/prepare-your-network-for-meet-meetings-and-live-streams?hl=en",
}
SITES = "youtube google tiktok github meta openai telegram wikipedia".split()
TYPES = {"domain":"DOMAIN", "domain_suffix":"DOMAIN-SUFFIX", "domain_regex":"DOMAIN-REGEX"}
REQUIRED = {"youtube":"googlevideo.com", "google":"google.com", "tiktok":"tiktok.com",
            "github":"github.com", "meta":"whatsapp.com", "openai":"chatgpt.com",
            "telegram":"telegram.org", "wikipedia":"wikipedia.org"}


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def fetch(dst):
    subprocess.run(["git", "clone", "--quiet", "--depth=1",
                    "https://github.com/v2fly/domain-list-community.git", str(dst)], check=True)
    for name, url in SOURCES.items():
        for attempt in range(3):
            try:
                req = urllib.request.Request(url, headers={"User-Agent":"rules4proxy/1.0"})
                with urllib.request.urlopen(req, timeout=45) as response:
                    body = response.read(8000001)
                check(0 < len(body) <= 8000000, "invalid size: "+name)
                (dst/name).write_bytes(body)
                break
            except OSError:
                if attempt == 2:
                    raise
                time.sleep(5)


def domains(base, name, tags=frozenset(), parents=()):
    check(re.fullmatch(r"[a-zA-Z0-9_.!-]+", name) and name not in parents, "invalid include "+name+str(parents))
    f = base/name
    check(f.resolve().parent == base.resolve() and not f.is_symlink(), "invalid path")
    for line in f.read_text(encoding="utf8").splitlines():
        parts = line.split("#")[0].split()
        if not parts:
            continue
        x, attrs = parts[0], set(parts[1:])
        if x.startswith("include:"):
            child = x[8:]
            if child != "youtube":
                yield from domains(base, child, tags | attrs, parents+(name,))
        elif tags <= attrs:
            if x.startswith("regexp:"):
                re.compile(x[7:])
                yield ("domain_regex", x[7:])
            elif x.startswith("keyword:") and (name == "category-ads" or "category-ads" in parents):
                continue  # broad keyword matching is unsuitable for blocking
            else:
                yield ("domain" if x.startswith("full:") else "domain_suffix",
                       x.removeprefix("domain:").removeprefix("full:").lower())


def reduce_domains(rows):
    suffix = {x for k,x in rows if k=="domain_suffix"}
    for k,x in rows:
        if k != "domain_regex":
            check(re.fullmatch(r"[a-z0-9_.-]{1,253}",x), "invalid domain")
            labels = x.split(".")
            if any(".".join(labels[i:]) in suffix for i in range(int(k=="domain_suffix"),len(labels))):
                continue
        yield k,x


def meet_ranges(page):
    plain = " ".join(html.unescape(re.sub("<[^>]*>", " ",page)).split())
    start = plain.find("Workspace IP address ranges")
    end = plain.find("meet.turns.goog", start)
    check(0 <= start < end, "Meet document structure changed")
    return re.findall(r"(?<![\w:])([0-9a-fA-F:.]+/\d{1,3})\b",plain[start:end])


def group(rows, networks=()):
    result = {}
    for k,x in sorted(reduce_domains(set(rows))):
        result.setdefault(k,[]).append(x)
    nets = {ipaddress.ip_network(x) for x in networks}
    for n in sorted(nets,key=lambda x:(x.version,int(x.network_address),x.prefixlen)):
        check(n.is_global and n.prefixlen >= (16 if n.version==4 else 29), "unsafe CIDR")
        result.setdefault("ip_cidr",[]).append(str(n))
    return result


def build(src):
    data = {}
    gh = json.loads((src/"gh.json").read_bytes())
    voice = json.loads((src/"voice.json").read_bytes())["prefixes"]
    check(all(gh[k] for k in ("git","web","api")), "GitHub incomplete")
    check(all(set(p) in ({"ipv4Prefix"},{"ipv6Prefix"}) for p in voice), "voice schema")
    ips = {"google":meet_ranges((src/"meet.html").read_text(encoding="utf8")),
           "github":[v for k in ("git","web","api") for v in gh[k]],
           "openai":[next(iter(p.values())) for p in voice],
           "telegram":(src/"tg-cidr.txt").read_text().split()}
    for name in SITES:
        rows = set(domains(src/"data","wikimedia" if name=="wikipedia" else name))
        if name=="youtube":
            rows.update(("domain",x) for x in ("accounts.google.com oauth2.googleapis.com youtubei.googleapis.com "
                        "youtube.googleapis.com yt3.googleusercontent.com www.gstatic.com fonts.googleapis.com fonts.gstatic.com").split())
        if name=="google":
            rows.add(("domain","i.ytimg.com"))
        data[name] = group(rows,ips.get(name,()))
    data["optional"] = group(({"DOMAIN":"domain","DOMAIN-SUFFIX":"domain_suffix"}[k],v)
        for k,v in re.findall(r"'([^,]+),([^']+)'",(ROOT/"inputs/optional.yaml").read_text()))
    data["ads"] = group(domains(src/"data","category-ads"))
    data["ads_plus"] = group(row for name in ("category-ads-all", "category-ads-and-telemetry")
                             for row in domains(src/"data", name))
    adult = []
    for kind, value in domains(src/"data", "category-porn"):
        # Normalize the start-or-label-boundary prefix for anchored RE2 consumers.
        if kind == "domain_regex" and value.startswith(r"(^|\.)"):
            value = r"^(.*\.)?" + value[6:]
        adult.append((kind, value))
    data["adult"] = group(adult)
    lines = (src/"security.txt").read_text().splitlines()
    check(any("urlhaus.abuse.ch" in line for line in lines[:10]), "unexpected security feed")
    data["security"] = group(("domain",x.strip()) for x in lines if x.strip() and not x.startswith("#"))
    return data


def validate(data, old=None, historic=False):
    required = set(SITES+["ads","security","optional"])
    check(set(data)==required|{"ads_plus","adult"} or (historic and set(data)==required), "wrong groups")
    ends = {}
    for k,v in REQUIRED.items():
        check(v in data[k]["domain_suffix"], "missing "+k)
    for k,minimum in {"openai":100,"google":6,"github":10,"telegram":10}.items():
        check(len(data[k]["ip_cidr"])>=minimum,"missing IPs "+k)
    for k in {"ads","security","ads_plus","adult"} & data.keys():
        check(set(data[k]) <= TYPES.keys(), "domain-only filters")
        hosts = set(data[k].get("domain",[])+data[k].get("domain_suffix",[]))
        check(len(hosts)>=100 and not hosts.intersection(REQUIRED.values()), "bad blocklist "+k)
        check(all("." in x or (k=="adult" and x in ("adult","porn")) for x in hosts), "broad blocklist")
    for code,fields in data.items():
        if old and code in old:
            for field,items in old[code].items():
                n = len(fields.get(field,[]))
                check(len(items)*0.6 <= n <= max(20, len(items)*2), "unusual change "+code+" "+field)
    nets = sorted((n.version,int(n.network_address),int(n.broadcast_address),code)
                  for code,g in data.items() for n in map(ipaddress.ip_network,g.get("ip_cidr",[])))
    for ver,start,end,code in nets:
        check(not any(v==ver and c!=code and last>=start for (v,c),last in ends.items()),"overlapping sites")
        ends[ver,code] = max(end,ends.get((ver,code),-1))


def write(data, revision):
    bundle=OUT/"websites.json"
    validate(data,json.loads(bundle.read_bytes()) if bundle.exists() else None)
    OUT.mkdir(exist_ok=True)
    combined = group(((k,v) for name in SITES for k,items in data[name].items() if k in TYPES for v in items),
                     (v for name in SITES for v in data[name].get("ip_cidr",[])))
    for code,fields in {**data,"all":combined}.items():
        rules = [TYPES[k]+","+x for k,items in fields.items() if k in TYPES for x in items]
        rules.extend(("IP-CIDR6," if ":" in x else "IP-CIDR,")+x+",no-resolve" for x in fields.get("ip_cidr",[]))
        check(all("'" not in x and "\n" not in x for x in rules), "YAML quoting")
        (OUT/(code+".yaml")).write_text("payload:\n"+"".join("  - '"+r+"'\n" for r in sorted(rules)),encoding="utf8")
    body=json.dumps(data,sort_keys=True,separators=(",",":")).encode()
    check(len(body)<4000000,"bundle too large")
    bundle.write_bytes(body)
    manifest=dict(schema=1,sha256=hashlib.sha256(body).hexdigest(),v2fly=revision,
                  counts={k:{f:len(v) for f,v in g.items()} for k,g in data.items()})
    (OUT/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
    print(manifest["counts"])


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--local",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        src=args.local or Path(tmp)/"upstream"
        if not args.local:
            fetch(src)
        revision=subprocess.check_output(["git","-C",str(src),"rev-parse","HEAD"],text=True).strip()
        write(build(src),revision)
