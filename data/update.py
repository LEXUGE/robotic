#!/usr/bin/env python3
"""Refresh Anthropic source data and render plaintext/nftables/Cloudflare exports."""

import argparse
import ipaddress
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data/anthropic.json"
SOURCES = {
    "organization": "https://rdap.arin.net/registry/entity/AP-2440",
    "asn": "https://rdap.arin.net/registry/autnum/{asn}",
    "routing": "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}&min_peers_seeing=10",
    "crawlers": "https://claude.com/crawling/bots.json",
    "services": "https://platform.claude.com/docs/en/api/ip-addresses.md",
}


def utc(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def timestamp(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def networks(values):
    result = set()
    for value in values:
        network = ipaddress.ip_network(value, strict=True)
        minimum = 8 if network.version == 4 else 12
        if not network.is_global or network.is_multicast or network.prefixlen < minimum:
            raise ValueError(f"Refusing non-public or overly broad prefix: {value}")
        result.add(network)
    return sorted(result, key=lambda n: (n.version, int(n.network_address), n.prefixlen))


def collapsed(values):
    parsed = networks(values)
    return [
        str(network)
        for version in (4, 6)
        for network in ipaddress.collapse_addresses(n for n in parsed if n.version == version)
    ]


def fetch(url):
    return subprocess.run(
        ["curl", "--fail", "--silent", "--show-error", "--location",
         "--proto", "=https", "--proto-redir", "=https",
         "--connect-timeout", "15", "--max-time", "60", url],
        check=True, capture_output=True, text=True, encoding="utf-8",
    ).stdout


def fetch_json(url):
    return json.loads(fetch(url))


def service_prefixes(markdown):
    section = re.search(
        r"^## Outbound IP addresses\s*\n(.*?)(?=^## |\Z)", markdown, re.M | re.S
    )
    if not section:
        raise ValueError("Service documentation has no Outbound IP addresses section")
    blocks = re.findall(r"^```[^\n]*\n(.*?)^```[ \t]*$", section[1], re.M | re.S)
    values = [line.strip() for block in blocks for line in block.splitlines() if line.strip()]
    if not values:
        raise ValueError("Service documentation supplied no source prefixes")
    return [str(network) for network in networks(values)]


def crawler_prefixes(feed):
    utc(feed["creationTime"])
    values = []
    for entry in feed["prefixes"]:
        if len(entry) != 1 or next(iter(entry)) not in ("ipv4Prefix", "ipv6Prefix"):
            raise ValueError(f"Unexpected crawler prefix entry: {entry}")
        key, value = next(iter(entry.items()))
        if ipaddress.ip_network(value, strict=True).version != int(key[3]):
            raise ValueError(f"Wrong address family in crawler entry: {entry}")
        values.append(value)
    if not values:
        raise ValueError("Crawler feed supplied no prefixes")
    return [str(network) for network in networks(values)]


def refresh():
    organization = fetch_json(SOURCES["organization"])
    asns = set()
    for record in organization["autnums"]:
        if record["startAutnum"] != record["endAutnum"]:
            raise ValueError("Unexpected ASN range in organization record")
        asns.add(record["startAutnum"])
    if organization["handle"] != "AP-2440" or not asns:
        raise ValueError("Missing Anthropic organization/ASN registrations")
    records = []
    for asn in sorted(asns):
        registration = fetch_json(SOURCES["asn"].format(asn=asn))
        registrant = any(
            entity["handle"] == "AP-2440" and "registrant" in entity.get("roles", [])
            for entity in registration["entities"]
        )
        if not registrant or registration["startAutnum"] != asn or registration["endAutnum"] != asn:
            raise ValueError(f"AS{asn} is not registered to Anthropic")
        response = fetch_json(SOURCES["routing"].format(asn=asn))
        if response["status"] != "ok" or response["status_code"] != 200:
            raise ValueError(f"Routing query failed for AS{asn}")
        routing = response["data"]
        if int(routing["resource"]) != asn:
            raise ValueError(f"Routing response does not match AS{asn}")
        observed = min(utc(routing["query_endtime"]), utc(routing["latest_time"]))
        prefixes = [
            entry["prefix"] for entry in routing["prefixes"]
            if any(utc(t["starttime"]) <= observed <= utc(t["endtime"])
                   for t in entry["timelines"])
        ]
        records.append({
            "asn": asn,
            "name": registration["name"],
            "observed_at": timestamp(observed),
            "prefixes": [str(network) for network in networks(prefixes)],
        })
    return {
        "schema_version": 1,
        "updated_at": timestamp(datetime.now(timezone.utc)),
        "sources": SOURCES,
        "routing_min_peers_seeing": 10,
        "asns": records,
        "crawlers": fetch_json(SOURCES["crawlers"]),
        "service_prefixes": service_prefixes(fetch(SOURCES["services"])),
    }


def render(data):
    if data["schema_version"] != 1:
        raise ValueError("Unsupported data schema")
    utc(data["updated_at"])
    asns = [record["asn"] for record in data["asns"]]
    if (not asns or len(set(asns)) != len(asns)
            or any(type(asn) is not int or not 1 <= asn <= 4294967295 for asn in asns)):
        raise ValueError("Expected unique, valid ASN numbers")
    routes = [prefix for record in data["asns"] for prefix in record["prefixes"]]
    if not routes or not data["service_prefixes"]:
        raise ValueError("Refusing an empty routing or service dataset")
    sources = collapsed(crawler_prefixes(data["crawlers"]) + data["service_prefixes"])
    all_prefixes = collapsed(routes + sources)
    sets = []
    for version in (4, 6):
        members = [prefix for prefix in all_prefixes if ipaddress.ip_network(prefix).version == version]
        block = f"    set source_ipv{version} {{\n        type ipv{version}_addr\n        flags interval\n"
        if members:
            block += "        elements = {\n" + ",\n".join("            " + p for p in members) + "\n        }\n"
        sets.append(block + "    }")
    nft = (
        "# Generated from data/anthropic.json; update with data/update.py.\n"
        "# Add first so replacing this table also works on the initial load.\n"
        "add table inet block_anthropic\n"
        "delete table inet block_anthropic\n\n"
        "table inet block_anthropic {\n" + "\n\n".join(sets) + "\n\n"
        "    chain input {\n"
        "        type filter hook input priority -10; policy accept;\n"
        "        ip saddr @source_ipv4 counter drop\n"
        "        ip6 saddr @source_ipv6 counter drop\n"
        "    }\n}\n"
    )
    asn_set = " ".join(str(asn) for asn in sorted(asns))
    rule = (
        "(\n"
        f"  ip.src.asnum in {{{asn_set}}}\n"
        "  or ip.src in $anthropic_sources\n)\n"
    )
    inline = rule.replace("$anthropic_sources", "{\n" + "\n".join("    " + p for p in sources) + "\n  }")
    if len(inline.encode("utf-8")) > 4096:
        print("Inline Cloudflare expression exceeds 4096 bytes; use sources.csv and rule.txt", file=sys.stderr)
    return {
        ROOT / "data/ips.txt": "\n".join(all_prefixes) + "\n",
        ROOT / "anthropic.nft": nft,
        ROOT / "cloudflare/sources.csv": "\n".join(sources) + "\n",
        ROOT / "cloudflare/rule.txt": rule,
        ROOT / "cloudflare/rule-inline.txt": inline,
        **render_gcore(sorted(asns), all_prefixes),
    }


def render_gcore(asns, prefixes):
    """Gcore CDN IP ACL and WAAP rule bodies. CDN ACLs cannot match ASNs, so all prefixes are listed."""
    if len(prefixes) > 600:
        raise ValueError("Gcore CDN ip_address_acl accepts at most 600 entries")
    # policy_type "allow" means: allow everyone except excepted_values.
    acl = {"options": {"ip_address_acl": {
        "enabled": True, "policy_type": "allow", "excepted_values": prefixes,
    }}}
    ranges = [ipaddress.ip_network(prefix) for prefix in prefixes]

    def match(network):
        if network.num_addresses == 1:
            return f"request.ip == '{network.network_address}'"
        return f"request.ip_in_range('{network.network_address}', '{network.broadcast_address}')"

    advanced = {
        "name": "Block Anthropic sources",
        "description": "Generated by robotic data/update.py",
        "enabled": True,
        "phase": "access",
        "action": {"block": {"status_code": 403}},
        "source": " or ".join(
            [f"whois.asn in [{', '.join(str(asn) for asn in asns)}]"] + [match(n) for n in ranges]
        ),
    }
    # Custom rule conditions are ANDed, so each range needs its own rule.
    custom = [{
        "name": "Block Anthropic ASNs",
        "enabled": True,
        "action": {"block": {}},
        "conditions": [{"asn": {"asns": asns}}],
    }] + [{
        "name": f"Block Anthropic range {index:02d}",
        "description": str(network),
        "enabled": True,
        "action": {"block": {}},
        "conditions": [{"ip_range": {
            "lower_bound": str(network.network_address),
            "upper_bound": str(network.broadcast_address),
        }}],
    } for index, network in enumerate(ranges, 1)]

    def dump(value):
        return json.dumps(value, indent=2) + "\n"

    return {
        ROOT / "gcore/cdn-ip-acl.json": dump(acl),
        ROOT / "gcore/waap-advanced-rule.json": dump(advanced),
        ROOT / "gcore/waap-custom-rules.json": dump(custom),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--render", action="store_true", help="regenerate exports from local data without fetching")
    mode.add_argument("--check", action="store_true", help="check local data/export consistency without writing or fetching")
    args = parser.parse_args()
    data = json.loads(DATA.read_text(encoding="utf-8")) if args.render or args.check else refresh()
    outputs = render(data)
    outputs[DATA] = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if args.check:
        stale = [str(path.relative_to(ROOT)) for path, text in outputs.items()
                 if not path.exists() or path.read_text(encoding="utf-8") != text]
        if stale:
            raise ValueError("Files differ from local data: " + ", ".join(stale))
        print("Exports match data/anthropic.json")
        return
    # Complete all fetching and validation before changing checked-in files.
    for path, text in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    print("Updated source data and blocklist exports")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) else str(error)
        sys.exit(f"Update failed: {detail}")
