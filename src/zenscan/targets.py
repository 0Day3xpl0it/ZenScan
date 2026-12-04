"""Target specification parsing."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Callable


MAX_TARGETS = 65536


def _check_size(count: int, spec: str) -> None:
    if count > MAX_TARGETS:
        raise ValueError(f"Target '{spec}' covers {count} addresses; the limit is {MAX_TARGETS}")


def _expand_octet_expr(expr: str) -> list[int]:
    vals: list[int] = []
    for part in expr.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if not (0 <= lo <= hi <= 255):
                raise ValueError(f"Invalid IPv4 octet range: {part}")
            vals.extend(range(lo, hi + 1))
        else:
            v = int(part)
            if not (0 <= v <= 255):
                raise ValueError(f"Invalid IPv4 octet: {part}")
            vals.append(v)
    return vals


def expand_target_spec(spec: str) -> list[tuple[str, str]]:
    """
    Expand a target specification into (display_target, ip_address) pairs.
    Supports single IPv4/IPv6, CIDR, nmap-style octet ranges, and hostnames.
    """
    spec = spec.strip()
    if not spec or spec.startswith("#"):
        return []

    # CIDR
    if "/" in spec:
        net = ipaddress.ip_network(spec, strict=False)
        _check_size(net.num_addresses, spec)
        if net.num_addresses == 1:
            return [(str(net.network_address), str(net.network_address))]
        if net.version == 4 and net.prefixlen <= 30:
            return [(str(ip), str(ip)) for ip in net.hosts()]
        return [(str(ip), str(ip)) for ip in net]

    # Single IP
    try:
        ip = ipaddress.ip_address(spec)
        return [(spec, str(ip))]
    except ValueError:
        pass

    # IPv4 octet range e.g. 192.168.1-3.10,20-25
    octets = spec.split(".")
    if len(octets) == 4 and all(re.fullmatch(r"[0-9,\-]+", o) for o in octets):
        expanded = [_expand_octet_expr(o) for o in octets]
        _check_size(len(expanded[0]) * len(expanded[1]) * len(expanded[2]) * len(expanded[3]), spec)
        results: list[tuple[str, str]] = []
        for a in expanded[0]:
            for b in expanded[1]:
                for c in expanded[2]:
                    for d in expanded[3]:
                        ip_str = f"{a}.{b}.{c}.{d}"
                        results.append((ip_str, ip_str))
        return results

    # Hostname resolution
    try:
        infos = socket.getaddrinfo(spec, None, proto=socket.IPPROTO_TCP)
        seen: list[str] = []
        for info in infos:
            addr = info[4][0]
            if addr not in seen:
                seen.append(addr)
        if seen:
            return [(spec, seen[0])]
    except (socket.gaierror, UnicodeError) as exc:
        raise ValueError(f"Failed to resolve target '{spec}': {exc}") from exc

    raise ValueError(f"Unable to parse target '{spec}'")


def build_exclusion(specs: list[str]) -> Callable[[str], bool]:
    """Return a test for excluded addresses. CIDRs are matched, not expanded."""
    networks = []
    addresses: set[str] = set()
    for spec in (s.strip() for s in specs):
        if "/" in spec:
            networks.append(ipaddress.ip_network(spec, strict=False))
        else:
            addresses.update(ip for _, ip in expand_target_spec(spec))

    def excluded(ip: str) -> bool:
        if ip in addresses:
            return True
        parsed = ipaddress.ip_address(ip)
        return any(parsed in net for net in networks)

    return excluded


def collect_targets(specs: list[str], exclude: list[str]) -> list[tuple[str, str]]:
    """Expand all specs, dropping exclusions and duplicates, within MAX_TARGETS."""
    excluded = build_exclusion(exclude)
    found: dict[str, str] = {}  # ip -> display name, in first-seen order
    for spec in specs:
        for display, ip in expand_target_spec(spec):
            if ip not in found and not excluded(ip):
                found[ip] = display
                if len(found) > MAX_TARGETS:
                    raise ValueError(f"Too many targets; the limit is {MAX_TARGETS}")
    return [(display, ip) for ip, display in found.items()]
