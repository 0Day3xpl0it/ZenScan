"""Normal, JSON, XML and greppable formatters."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from . import __version__
from .models import HostResult
from .text import clean_text, one_line


def format_normal(
    hosts: list[HostResult],
    elapsed: float,
    show_reason: bool = False,
    open_only: bool = False,
    ping_only: bool = False,
    started_at: datetime | None = None,
) -> str:
    lines: list[str] = []
    if started_at is None:
        started_at = datetime.fromtimestamp(
            min((h.start_time for h in hosts), default=datetime.now().timestamp()), timezone.utc
        )
    started = started_at.strftime("%Y-%m-%d %H:%M UTC")
    lines.append(f"Starting ZenScan {__version__} at {started}")

    up_count = 0
    for h in hosts:
        shown = [p for p in h.ports if p.state in {"open", "open|filtered", "unfiltered"}]
        if h.status == "error":
            lines.append(f"\nZenScan scan report for {h.ip}")
            lines.append(f"Could not scan host ({one_line(h.status_reason)}).")
            continue
        if open_only and not ping_only and not shown:
            up_count += h.status != "down"
            continue
        label = f"{one_line(h.hostname)} ({h.ip})" if h.hostname and h.hostname != h.ip else h.ip
        lines.append(f"\nZenScan scan report for {label}")
        if h.status == "down":
            lines.append(f"Host is down ({h.status_reason}).")
            continue
        up_count += 1
        lat_str = f" ({h.latency_ms / 1000:.5f}s latency)" if h.latency_ms is not None else ""
        lines.append(f"Host is up{lat_str}.")
        if ping_only:
            continue

        suppressed = len(h.ports) - len(shown)
        if suppressed > 0:
            lines.append(f"Not shown: {suppressed} closed/filtered ports")

        if shown:
            hdr = f"{'PORT':<11}{'STATE':<15}{'SERVICE':<18}"
            if show_reason:
                hdr += f"{'REASON':<16}"
            hdr += "VERSION"
            lines.append(hdr.rstrip())

            for p in shown:
                port_col = f"{p.port}/{p.proto}"
                svc_col = ("ssl/" + p.service) if (p.tls and not p.service.startswith("ssl") and p.service != "https") else p.service
                row = f"{port_col:<11}{p.state:<15}{one_line(svc_col):<18}"
                if show_reason:
                    row += f"{p.reason:<16}"
                row += one_line(p.version_string)
                lines.append(row.rstrip())

                for sname, sout in p.scripts.items():
                    slines = sout.splitlines()
                    lines.append(f"| {sname}: {slines[0]}")
                    for extra in slines[1:]:
                        lines.append(f"|   {extra}")

        if h.os_guesses:
            lines.append("OS guesses:")
            for g in h.os_guesses:
                lines.append(f"  {g.name} ({g.accuracy}% - {g.evidence})")

    lines.append(
        f"\nZenScan done: {len(hosts)} IP address(es) ({up_count} host(s) up) scanned in {elapsed:.2f} seconds"
    )
    return clean_text("\n".join(lines))


def format_json(hosts: list[HostResult], elapsed: float, args_str: str) -> str:
    payload = {
        "scanner": "zenscan",
        "version": __version__,
        "args": args_str,
        "elapsed_seconds": round(elapsed, 3),
        "hosts": [
            {
                "target": h.target,
                "ip": h.ip,
                "hostname": h.hostname,
                "status": h.status,
                "status_reason": h.status_reason,
                "latency_ms": h.latency_ms,
                "os_guesses": [
                    {"name": g.name, "accuracy": g.accuracy, "evidence": g.evidence}
                    for g in h.os_guesses
                ],
                "ports": [
                    {
                        "port": p.port,
                        "protocol": p.proto,
                        "state": p.state,
                        "reason": p.reason,
                        "service": p.service,
                        "product": p.product,
                        "version": p.version,
                        "extrainfo": p.extrainfo,
                        "tls": p.tls,
                        "rtt_ms": p.rtt_ms,
                        "scripts": p.scripts,
                    }
                    for p in h.ports
                ],
            }
            for h in hosts
        ],
    }
    return json.dumps(_clean_strings(payload), indent=2)


def _clean_strings(value: object) -> object:
    """Apply clean_text to every string, including dictionary keys."""
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, dict):
        return {_clean_strings(k): _clean_strings(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean_strings(v) for v in value]
    return value


def format_xml(hosts: list[HostResult], elapsed: float, args_str: str) -> str:
    root = ET.Element("nmaprun", scanner="zenscan", args=clean_text(args_str), version=__version__)
    for h in hosts:
        host_el = ET.SubElement(root, "host")
        ET.SubElement(host_el, "status", state=h.status, reason=h.status_reason)
        ET.SubElement(host_el, "address", addr=h.ip, addrtype="ipv6" if ":" in h.ip else "ipv4")
        if h.hostname:
            hn_el = ET.SubElement(host_el, "hostnames")
            ET.SubElement(hn_el, "hostname", name=clean_text(h.hostname), type="user")
        ports_el = ET.SubElement(host_el, "ports")
        for p in h.ports:
            p_el = ET.SubElement(ports_el, "port", protocol=p.proto, portid=str(p.port))
            ET.SubElement(p_el, "state", state=p.state, reason=p.reason)
            svc_attrs: dict[str, str] = {"name": clean_text(p.service)}
            if p.product:
                svc_attrs["product"] = clean_text(p.product)
            if p.version:
                svc_attrs["version"] = clean_text(p.version)
            ET.SubElement(p_el, "service", **svc_attrs)
            for sname, sout in p.scripts.items():
                ET.SubElement(p_el, "script", id=sname, output=clean_text(sout))
    runstats = ET.SubElement(root, "runstats")
    ET.SubElement(runstats, "finished", elapsed=f"{elapsed:.2f}")
    # ElementTree keeps newlines inside attributes on every supported Python; minidom does not before 3.13
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True).decode("utf-8") + "\n"


def format_greppable(hosts: list[HostResult]) -> str:
    lines: list[str] = [f"# ZenScan {__version__} greppable output"]
    for h in hosts:
        hn = f" ({one_line(h.hostname)})" if h.hostname else ""
        lines.append(f"Host: {h.ip}{hn}\tStatus: {h.status.capitalize()}")
        open_ports = [p for p in h.ports if p.state in {"open", "open|filtered"}]
        if open_ports:
            p_str = ", ".join(
                f"{p.port}/{p.state}/{p.proto}//{one_line(p.service)}//{one_line(p.version_string)}/"
                for p in open_ports
            )
            lines.append(f"Host: {h.ip}{hn}\tPorts: {p_str}")
    return clean_text("\n".join(lines))
