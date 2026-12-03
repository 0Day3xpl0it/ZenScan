"""Command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from datetime import datetime, timezone

from . import __version__
from .output import format_greppable, format_json, format_normal, format_xml
from .ports import parse_port_spec
from .scanner import PymapScanner
from .scripts import resolve_scripts
from .targets import expand_target_spec


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pymap",
        description="pymap - Advanced Asynchronous Python Port & Network Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("targets", nargs="*", help="Target hosts, IPs, CIDRs, or ranges (e.g. 192.168.1.0/24)")
    p.add_argument("-iL", "--input-list", help="Read targets from file")
    p.add_argument("--exclude", help="Comma-separated targets/CIDRs to exclude")

    # Discovery
    p.add_argument("-Pn", action="store_true", help="Skip host discovery; treat all hosts as online")
    p.add_argument("-PS", metavar="PORTS", help="TCP ports used for host discovery (e.g. -PS 22,80,443)")
    p.add_argument("-n", "--no-dns", action="store_true", help="Skip reverse DNS lookups")
    p.add_argument("-sn", action="store_true", help="Ping scan - disable port scan")

    # Scan Techniques
    p.add_argument("-sT", action="store_true", help="TCP Connect scan (default)")
    p.add_argument("-sS", action="store_true", help="TCP SYN stealth scan (raw sockets)")
    p.add_argument("-sU", action="store_true", help="UDP scan")
    p.add_argument("-sF", action="store_true", help="TCP FIN scan (raw sockets)")
    p.add_argument("-sN", action="store_true", help="TCP NULL scan (raw sockets)")
    p.add_argument("-sX", action="store_true", help="TCP Xmas scan (raw sockets)")
    p.add_argument("-sA", action="store_true", help="TCP ACK scan (raw sockets)")
    p.add_argument("-sW", action="store_true", help="TCP Window scan (raw sockets)")

    # Port specification
    p.add_argument("-p", "--ports", help="Port specification (e.g. 22,80,443 or 1-1024 or -)")
    p.add_argument("-F", "--fast", action="store_true", help="Fast mode - scan top 100 ports")
    p.add_argument("--top-ports", type=int, help="Scan <number> most common ports")
    p.add_argument("-r", "--sequential", action="store_true", help="Scan ports sequentially (don't randomize)")

    # Service, OS, Script
    p.add_argument("-sV", "--version-detect", action="store_true", help="Probe open ports for service/version info")
    p.add_argument("-sC", action="store_true", help="Run default built-in scripts")
    p.add_argument("--script", help="Comma-separated scripts or 'default'/'all'")
    p.add_argument("-O", "--os-detect", action="store_true", help="Enable OS detection heuristics")
    p.add_argument("-A", action="store_true", help="Aggressive: enable -O, -sV, and -sC")

    # Timing & Performance
    p.add_argument("-T", type=int, choices=range(0, 6), default=3, help="Timing template (0=paranoid .. 5=insane)")
    p.add_argument("--max-rate", type=float, help="Send packets no faster than <number> per second")
    p.add_argument("--max-retries", type=int, help="Cap number of port scan probe retransmissions")
    p.add_argument("--scan-delay", type=float, help="Adjust delay between probes (seconds)")
    p.add_argument("--randomize-hosts", action="store_true", help="Randomize target host order")
    p.add_argument("-g", "--source-port", type=int, help="Use given source port for raw scans")

    # Output
    p.add_argument("-oN", help="Output scan in normal format to file")
    p.add_argument("-oX", help="Output scan in XML format to file")
    p.add_argument("-oJ", help="Output scan in JSON format to file")
    p.add_argument("-oG", help="Output scan in greppable format to file")
    p.add_argument("--reason", action="store_true", help="Display the reason a port is in a particular state")
    p.add_argument("--open", action="store_true", help="Only show open (or possibly open) ports")
    p.add_argument("-v", "--verbose", action="count", default=0, help="Increase verbosity level")
    p.add_argument("-V", "--version", action="version", version=f"pymap {__version__}")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run_scan(parser, args, argv)
    except (ValueError, OSError) as exc:
        print(f"pymap: error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("pymap: interrupted", file=sys.stderr)
        return 130


def run_scan(parser: argparse.ArgumentParser, args: argparse.Namespace, argv: list[str] | None) -> int:

    raw_targets = list(args.targets)
    if args.input_list:
        with open(args.input_list, "r", encoding="utf-8") as fh:
            raw_targets.extend(line.strip() for line in fh if line.strip() and not line.startswith("#"))

    if not raw_targets:
        parser.print_help()
        return 1

    # Expand targets & exclusions
    excluded_ips: set[str] = set()
    if args.exclude:
        for ex in args.exclude.split(","):
            for _, ip in expand_target_spec(ex):
                excluded_ips.add(ip)

    targets: list[tuple[str, str]] = []
    seen_ips: set[str] = set()
    for t in raw_targets:
        for disp, ip in expand_target_spec(t):
            if ip not in excluded_ips and ip not in seen_ips:
                seen_ips.add(ip)
                targets.append((disp, ip))

    if not targets:
        print("No valid targets remaining after exclusions.", file=sys.stderr)
        return 1

    # Determine scan type
    scan_type = "T"
    for flag, code in (("sS", "S"), ("sF", "F"), ("sN", "N"), ("sX", "X"), ("sA", "A"), ("sW", "W"), ("sT", "T")):
        if getattr(args, flag):
            scan_type = code
            break

    include_tcp = not args.sU or any(getattr(args, f) for f in ("sT", "sS", "sF", "sN", "sX", "sA", "sW"))
    include_udp = args.sU

    port_map = parse_port_spec(
        args.ports,
        top_ports=args.top_ports,
        fast_mode=args.fast,
        include_tcp=include_tcp,
        include_udp=include_udp,
    )

    if args.A:
        args.version_detect = True
        args.os_detect = True
        args.sC = True

    scripts = resolve_scripts(args.script, default_scripts=args.sC)

    scanner = PymapScanner(
        scan_type=scan_type,
        udp_scan=include_udp,
        timing=args.T,
        service_version=args.version_detect,
        os_detect=args.os_detect,
        scripts=scripts,
        skip_discovery=args.Pn,
        ping_only=args.sn,
        max_rate=args.max_rate,
        max_retries=args.max_retries,
        scan_delay=args.scan_delay,
        randomize_ports=not args.sequential,
        randomize_hosts=args.randomize_hosts,
        source_port=args.source_port,
        verbose=args.verbose,
        resolve_dns=not args.no_dns,
        discovery_tcp_ports=parse_port_spec(args.PS)["tcp"] if args.PS else None,
    )

    started_at = datetime.now(timezone.utc)
    t0 = time.monotonic()
    hosts = asyncio.run(scanner.run(targets, port_map))
    elapsed = time.monotonic() - t0
    args_str = " ".join(argv if argv is not None else sys.argv[1:])

    status = 0
    normal_out: str | None = None
    try:
        normal_out = format_normal(
            hosts,
            elapsed,
            args_str,
            show_reason=args.reason,
            open_only=args.open,
            ping_only=args.sn,
            started_at=started_at,
        )
        _safe_print(normal_out)
    except Exception as exc:
        print(f"pymap: could not produce the normal report: {exc}", file=sys.stderr)
        status = 1

    # Each report is written on its own so one failure cannot lose the others
    outputs = (
        (args.oN, lambda: normal_out + "\n"),
        (args.oX, lambda: format_xml(hosts, elapsed, args_str)),
        (args.oJ, lambda: format_json(hosts, elapsed, args_str) + "\n"),
        (args.oG, lambda: format_greppable(hosts) + "\n"),
    )
    for path, render in outputs:
        if not path:
            continue
        try:
            text = render()
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
        except Exception as exc:
            print(f"pymap: could not write {path}: {exc}", file=sys.stderr)
            status = 1
    return status


def _safe_print(text: str) -> None:
    try:
        print(text)
    except UnicodeEncodeError:
        encoding = sys.stdout.encoding or "ascii"
        print(text.encode(encoding, errors="replace").decode(encoding))
