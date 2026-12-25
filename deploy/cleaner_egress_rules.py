"""Compare nft's installed table with the rules rendered from the host profile."""
from __future__ import annotations

import ipaddress
import re
import subprocess
import sys

_IP = r"(?:\d{1,3}\.){3}\d{1,3}"
_IP_MATCH = re.compile(r"(ip [sd]addr (?:!= )?)(\{[^{}]+\}|" + _IP + r"(?:/\d+)?)")


def _networks(match: re.Match[str]) -> str:
    networks = []
    for token in match[2].strip("{} ").split(","):
        token = token.strip()
        if "-" in token:
            first, last = map(ipaddress.IPv4Address, token.split("-"))
            networks.extend(ipaddress.summarize_address_range(first, last))
        else:
            networks.append(ipaddress.IPv4Network(token))
    return match[1] + ",".join(str(net) for net in ipaddress.collapse_addresses(networks))


def canonical(rules: str) -> list[str]:
    rows = []
    for raw in rules.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = _IP_MATCH.sub(_networks, line)
        line = line.replace("priority filter;", "priority 0;")
        # nft omits redundant protocol matches and may render default values explicitly.
        line = line.replace("meta nfproto ipv6 ip6 saddr", "ip6 saddr")
        line = line.replace(" burst 5 packets", "")
        if line.endswith(' log prefix "cleaner-egress: " level warn'):
            line = line.removesuffix(" level warn")
        line = re.sub(r"\breject with icmpx?(?: type)? port-unreachable$", "reject", line)
        rows.append(line)
    return rows


def matches(expected: str, installed: str) -> bool:
    try:
        return canonical(expected) == canonical(installed)
    except ValueError:
        return False


def ufw_sources(status: str, port: str) -> set[str]:
    rule = re.compile(
        rf"^(?:[0-9a-fA-F.:/]+\s+)?{re.escape(port)}(?:/tcp)?(?:\s+on\s+\S+)?(?:\s+\(v6\))?"
        r"\s+(?:ALLOW|LIMIT)\s+(?!(?:OUT|FWD)\s)(?:IN\s+)?(\S+)(\s+\(v6\))?"
    )
    return {match[1].removesuffix("/32") + (" (v6)" if "(v6)" in match[0] else "")
            for row in status.splitlines() if (match := rule.match(row.strip()))}


def rollback_ufw(port: str, tag: str, networks: list[str]) -> None:
    """Only withdraw rules still carrying this installation's comment."""
    ufw = "/usr/sbin/ufw"
    status = subprocess.check_output([ufw, "status"], env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}, text=True)
    tagged = "\n".join(line for line in status.splitlines() if line.partition("#")[2].strip() == tag)
    current = ufw_sources(tagged, port)
    failed = False
    for network in networks:
        if network.removesuffix("/32") in current:
            result = subprocess.run([ufw, "--force", "delete", "allow", "proto", "tcp", "from", network,
                                     "to", "any", "port", port])
            failed |= result.returncode != 0
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    if sys.argv[1] == "--rollback-ufw":
        rollback_ufw(sys.argv[2], sys.argv[3], sys.argv[4:])
        sys.exit(0)
    if sys.argv[1] == "--ufw":
        for net in sorted(ufw_sources(sys.stdin.read(), sys.argv[2])):
            print(net)
        sys.exit(0)
    sys.exit(0 if matches(*sys.argv[1:]) else 1)
