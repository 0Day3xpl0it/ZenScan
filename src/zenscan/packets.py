"""Raw packet crafting, checksums and privilege checks."""

from __future__ import annotations

import os
import socket
import struct


def is_privileged() -> bool:
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def is_icmp_capable() -> bool:
    if os.name == "nt":
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return is_privileged()


def internet_checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def get_source_ip_for(dest_ip: str) -> str:
    family = socket.AF_INET6 if ":" in dest_ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.connect((dest_ip, 80))
        return s.getsockname()[0]


def build_tcp_segment(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    flags: int,
    seq: int = 0,
    ack: int = 0,
    window: int = 64240,
    mss: int = 1460,
) -> bytes:
    """Build a raw IPv4 TCP segment with pseudo-header checksum."""
    offset_res = (6 << 4) if (flags & 0x02) else (5 << 4)  # 24 bytes with MSS if SYN, else 20
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        offset_res,
        flags,
        window,
        0,
        0,
    )
    options = struct.pack("!BBH", 2, 4, mss) if (flags & 0x02) else b""
    pseudo_hdr = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0,
        socket.IPPROTO_TCP,
        len(tcp_hdr) + len(options),
    )
    csum = internet_checksum(pseudo_hdr + tcp_hdr + options)
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        offset_res,
        flags,
        window,
        csum,
        0,
    )
    return tcp_hdr + options


def build_icmp_echo(ident: int, seq: int = 1, payload: bytes = b"zenscan-ping") -> bytes:
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    csum = internet_checksum(hdr + payload)
    return struct.pack("!BBHHH", 8, 0, csum, ident, seq) + payload
