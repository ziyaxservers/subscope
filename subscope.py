#!/usr/bin/env python3
"""subscope - passive subdomain enumeration from public data sources.

Queries several sources in parallel, merges and validates the results,
optionally resolves them and drops wildcard-DNS noise. Standard library only.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import random
import re
import socket
import string
import sys
import time
import urllib.parse
import urllib.request

UA = "subscope/1.0 (+passive recon)"
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def fetch(url: str, timeout: float) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def src_crtsh(domain, timeout):
    data = json.loads(fetch(f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json", timeout))
    for row in data:
        yield from row.get("name_value", "").split("\n")


def src_certspotter(domain, timeout):
    url = f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}&include_subdomains=true&expand=dns_names"
    for row in json.loads(fetch(url, timeout)):
        yield from row.get("dns_names", [])


def src_hackertarget(domain, timeout):
    text = fetch(f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}", timeout)
    if "API count exceeded" in text or text.startswith("error"):
        raise RuntimeError(text.strip()[:80])
    for line in text.splitlines():
        yield line.split(",")[0]


def src_rapiddns(domain, timeout):
    html = fetch(f"https://rapiddns.io/subdomain/{urllib.parse.quote(domain)}?full=1", timeout)
    yield from re.findall(r"<td>([A-Za-z0-9._-]+\." + re.escape(domain) + r")</td>", html)


def src_anubis(domain, timeout):
    yield from json.loads(fetch(f"https://jldc.me/anubis/subdomains/{urllib.parse.quote(domain)}", timeout))


def src_otx(domain, timeout):
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(domain)}/passive_dns"
    data = json.loads(fetch(url, timeout))
    for row in data.get("passive_dns", []):
        name = row.get("hostname")
        if name:
            yield name


SOURCES = {
    "crtsh": src_crtsh,
    "certspotter": src_certspotter,
    "hackertarget": src_hackertarget,
    "rapiddns": src_rapiddns,
    "anubis": src_anubis,
    "otx": src_otx,
}


def normalise(name: str, domain: str) -> str | None:
    name = name.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if not (name == domain or name.endswith("." + domain)):
        return None
    return name if HOST_RE.match(name) else None


def run_source(key, domain, timeout, retries=1):
    for attempt in range(retries + 1):
        start = time.perf_counter()
        try:
            names = {n for raw in SOURCES[key](domain, timeout) if (n := normalise(raw, domain))}
            return key, names, None, time.perf_counter() - start
        except Exception as e:  # network/source errors are reported, not fatal
            err = f"{type(e).__name__}: {e}"
            if attempt < retries:
                time.sleep(1.5)
    return key, set(), err, time.perf_counter() - start


def resolve(name: str) -> list[str]:
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(name, None)})
    except (socket.gaierror, UnicodeError):
        return []


def wildcard_ips(domain: str) -> set[str]:
    junk = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
    return set(resolve(f"{junk}.{domain}"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Passive subdomain enumeration.")
    ap.add_argument("domain")
    ap.add_argument("-s", "--sources", default=",".join(SOURCES), help=f"comma list (default: all: {','.join(SOURCES)})")
    ap.add_argument("-r", "--resolve", action="store_true", help="resolve names and keep only live ones")
    ap.add_argument("-t", "--timeout", type=float, default=25.0)
    ap.add_argument("-w", "--workers", type=int, default=32, help="threads for DNS resolution")
    ap.add_argument("-m", "--match", help="keep only names containing this substring (case-insensitive)")
    ap.add_argument("-o", "--output", help="write .json or .txt")
    args = ap.parse_args(argv)

    domain = args.domain.lower().strip().rstrip(".")
    chosen = [s for s in args.sources.split(",") if s]
    unknown = [s for s in chosen if s not in SOURCES]
    if unknown:
        ap.error(f"unknown source(s): {', '.join(unknown)}")

    found: dict[str, set[str]] = {}
    print(f"[*] {domain}: querying {len(chosen)} source(s)", file=sys.stderr)
    with cf.ThreadPoolExecutor(len(chosen)) as ex:
        for key, names, err, secs in ex.map(lambda k: run_source(k, domain, args.timeout), chosen):
            status = f"error ({err})" if err else f"{len(names)} names"
            print(f"    {key:<13} {status}  [{secs:.1f}s]", file=sys.stderr)
            for n in names:
                found.setdefault(n, set()).add(key)

    if args.match:
        needle = args.match.lower()
        found = {n: s for n, s in found.items() if needle in n}

    records = [{"name": n, "sources": sorted(s)} for n, s in sorted(found.items())]

    if args.resolve and records:
        wild = wildcard_ips(domain)
        if wild:
            print(f"[!] wildcard DNS detected ({', '.join(sorted(wild))}); filtering", file=sys.stderr)
        with cf.ThreadPoolExecutor(args.workers) as ex:
            for rec, ips in zip(records, ex.map(resolve, [r["name"] for r in records])):
                rec["ips"] = ips
        records = [r for r in records if r["ips"] and not set(r["ips"]) <= wild]

    print(f"[+] {len(records)} unique subdomain(s)", file=sys.stderr)
    if args.output and args.output.endswith(".json"):
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump({"domain": domain, "results": records}, f, indent=2)
    else:
        lines = [r["name"] + (f"  {','.join(r['ips'])}" if "ips" in r else "") for r in records]
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        else:
            print("\n".join(lines))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
