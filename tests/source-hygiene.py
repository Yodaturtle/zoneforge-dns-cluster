#!/usr/bin/env python3
"""Reject infrastructure-looking IPv4 literals that should not be published as examples."""

from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IPV4_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".zip"}
SKIP_DIRECTORIES = {"node_modules", "dist", ".git"}

DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
# The rule for private networks has private addresses as its subject: the
# networks themselves, tests that prove they are blocked or allowed, and the
# example next to the setting. Nowhere else may they appear.
PRIVATE_NETWORK_FILES = {
    "internal/netguard/netguard.go",
    "internal/netguard/netguard_test.go",
    "internal/app/private_targets_test.go",
    "tests/source-hygiene.py",
    "locales/en.json",
    "locales/de.json",
}
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4")
)

# Addresses just outside two private networks, used once to prove where the
# rule ends.
BOUNDARY_ADDRESSES = {ipaddress.ip_address("172.32.0.1"), ipaddress.ip_address("100.128.0.1")}

TECHNICAL_EXCEPTIONS = {
    ipaddress.ip_address("0.0.0.0"),
    ipaddress.ip_address("9.9.9.9"),
    ipaddress.ip_address("169.254.169.254"),
}


def allowed(address: ipaddress.IPv4Address, relative: str) -> bool:
    if address in TECHNICAL_EXCEPTIONS:
        return True
    if relative in PRIVATE_NETWORK_FILES and (
        address in BOUNDARY_ADDRESSES or any(address in network for network in PRIVATE_NETWORKS)
    ):
        return True
    if address.is_loopback:
        return True
    return any(address in network for network in DOCUMENTATION_NETWORKS)


def scan() -> list[str]:
    problems: list[str] = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix.lower() in SKIP_SUFFIXES:
            continue
        # Third-party and generated code is not subject to this check; without
        # this exception it reports hundreds of addresses from dependencies.
        if SKIP_DIRECTORIES.intersection(path.relative_to(ROOT).parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        for line_number, line in enumerate(text.splitlines(), start=1):
            for match in IPV4_RE.finditer(line):
                try:
                    address = ipaddress.ip_address(match.group(0))
                except ValueError:
                    continue
                relative = path.relative_to(ROOT)
                if isinstance(address, ipaddress.IPv4Address) and not allowed(address, relative.as_posix()):
                    problems.append(f"{relative}:{line_number}: non-documentation IPv4 literal {address}")
    return problems


def main() -> int:
    problems = scan()
    if problems:
        print("Source hygiene problems found:")
        for problem in problems:
            print(f"  {problem}")
        print("Use RFC 5737 documentation addresses for examples instead of deployment-specific IPv4 values.")
        return 1

    print("0 problems found. No deployment-specific IPv4 examples detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
