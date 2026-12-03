"""Port specification parsing."""

from __future__ import annotations

from .services import TOP_PORTS_TCP, TOP_PORTS_UDP


def parse_port_spec(
    port_arg: str | None,
    top_ports: int | None = None,
    fast_mode: bool = False,
    include_tcp: bool = True,
    include_udp: bool = False,
) -> dict[str, list[int]]:
    """Parse nmap-style port specifications into {'tcp': [...], 'udp': [...]}."""
    tcp_ports: set[int] = set()
    udp_ports: set[int] = set()

    if port_arg:
        if port_arg.strip() == "-":
            if include_tcp:
                tcp_ports.update(range(1, 65536))
            if include_udp:
                udp_ports.update(range(1, 65536))
        else:
            current_proto: str | None = None
            for token in port_arg.split(","):
                token = token.strip()
                if not token:
                    continue
                if token.upper().startswith("T:"):
                    current_proto = "tcp"
                    token = token[2:]
                elif token.upper().startswith("U:"):
                    current_proto = "udp"
                    token = token[2:]

                if "-" in token:
                    lo_s, hi_s = token.split("-", 1)
                    lo = int(lo_s) if lo_s else 1
                    hi = int(hi_s) if hi_s else 65535
                    if not (1 <= lo <= hi <= 65535):
                        raise ValueError(f"Invalid port range: {token}")
                    port_range = range(lo, hi + 1)
                else:
                    p = int(token)
                    if not (1 <= p <= 65535):
                        raise ValueError(f"Invalid port number: {p}")
                    port_range = (p,)

                if current_proto == "tcp":
                    tcp_ports.update(port_range)
                elif current_proto == "udp":
                    udp_ports.update(port_range)
                else:
                    if include_tcp:
                        tcp_ports.update(port_range)
                    if include_udp:
                        udp_ports.update(port_range)
    else:
        n = 100 if fast_mode else (top_ports or 100)
        if include_tcp:
            for p, _ in TOP_PORTS_TCP[:n]:
                tcp_ports.add(p)
            # If more were requested than the curated list holds, fill from port 1 upward
            if n > len(TOP_PORTS_TCP):
                for p in range(1, 65536):
                    if len(tcp_ports) >= n:
                        break
                    tcp_ports.add(p)
        if include_udp:
            for p, _ in TOP_PORTS_UDP[:n]:
                udp_ports.add(p)
            # Pad only for an explicit --top-ports; -F and the default stay curated
            if top_ports and not fast_mode and n > len(TOP_PORTS_UDP):
                for p in range(1, 65536):
                    if len(udp_ports) >= n:
                        break
                    udp_ports.add(p)

    return {"tcp": sorted(tcp_ports), "udp": sorted(udp_ports)}
