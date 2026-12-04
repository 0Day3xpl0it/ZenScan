import socket
import struct

from zenscan.packets import build_icmp_echo, build_tcp_segment, internet_checksum


def test_checksum_known_vector():
    assert internet_checksum(bytes.fromhex("0001f203f4f5f6f7")) == 0x220D


def test_tcp_segment_checksum_verifies():
    seg = build_tcp_segment("10.0.0.1", "10.0.0.2", 40000, 80, 0x02)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton("10.0.0.1"), socket.inet_aton("10.0.0.2"), 0, 6, len(seg))
    assert len(seg) == 24
    assert internet_checksum(pseudo + seg) == 0


def test_icmp_echo():
    pkt = build_icmp_echo(0x1234)
    assert pkt[0] == 8 and pkt[4:6] == b"\x12\x34"
    assert internet_checksum(pkt) == 0
