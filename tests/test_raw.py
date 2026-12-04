"""Raw scans: the logic with a fake socket anywhere, and the real thing on Linux as root."""

import asyncio
import os
import queue
import socket
import struct
import sys

import pytest

from zenscan import scanner as scanner_mod
from zenscan.scanner import ZenScanner
from zenscan.timing import AdaptiveRTT


class FakeRawSocket:
    """Answers every probe at once with the given TCP flags."""

    def __init__(self, flags):
        self.flags, self.replies, self.sent, self.read = flags, queue.Queue(), 0, 0
        self.read_before_last_send = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def settimeout(self, value):
        pass

    def sendto(self, segment, address):
        self.sent += 1
        self.read_before_last_send = self.read
        sport, dport = struct.unpack("!HH", segment[:4])
        ip_header = bytes([0x45]) + bytes(7) + bytes([64]) + bytes(11)
        tcp = struct.pack("!HHIIBBHHH", dport, sport, 0, 0, 5 << 4, self.flags, 1024, 0, 0)
        self.replies.put((ip_header + tcp, (address[0], 0)))

    def recvfrom(self, size):
        try:
            item = self.replies.get(timeout=0.05)
        except queue.Empty:
            raise socket.timeout from None
        self.read += 1
        return item


def run_fake(monkeypatch, scan_type, flags, ports, **kwargs):
    s = ZenScanner(resolve_dns=False, **kwargs)
    s.scan_type = scan_type
    fake = FakeRawSocket(flags)
    monkeypatch.setattr(s, "_open_raw_socket", lambda: fake)
    monkeypatch.setattr(scanner_mod, "get_source_ip_for", lambda ip: "127.0.0.1")
    results = asyncio.run(s.scan_tcp_raw("127.0.0.1", ports, AdaptiveRTT(s.profile)))
    return s, fake, results


@pytest.mark.parametrize("scan_type,flags,state", [
    ("S", 0x12, "open"), ("S", 0x14, "closed"), ("F", 0x14, "closed"),
    ("A", 0x04, "unfiltered"), ("W", 0x04, "open"), ("F", 0x10, "open|filtered"),
])
def test_raw_reply_states(monkeypatch, scan_type, flags, state):
    _, _, results = run_fake(monkeypatch, scan_type, flags, [22, 80])
    assert [r.state for r in results] == [state, state]


def test_raw_replies_are_read_while_sending(monkeypatch):
    _, fake, results = run_fake(monkeypatch, "S", 0x12, list(range(1, 41)), scan_delay=0.01)
    assert fake.read_before_last_send > 0
    assert len(results) == 40


def test_raw_probes_obey_the_rate_limit(monkeypatch):
    calls = []
    real = scanner_mod.TokenBucketRateLimiter.acquire

    async def counted(self):
        calls.append(1)
        await real(self)

    monkeypatch.setattr(scanner_mod.TokenBucketRateLimiter, "acquire", counted)
    _, fake, _ = run_fake(monkeypatch, "S", 0x12, [1, 2, 3, 4, 5], max_rate=1000)
    assert (len(calls), fake.sent) == (5, 5)


needs_root_linux = pytest.mark.skipif(
    not (sys.platform.startswith("linux") and os.geteuid() == 0), reason="needs Linux and root"
)


@needs_root_linux
@pytest.mark.parametrize("scan_type,open_state", [("S", "open"), ("F", "open|filtered")])
def test_real_raw_scan_of_many_ports(servers, scan_type, open_state):
    listener = servers["http"]
    ports = sorted(set(range(1, 5001)) | {listener})
    s = ZenScanner(scan_type=scan_type, skip_discovery=True, resolve_dns=False)
    host = asyncio.run(s.run([("127.0.0.1", "127.0.0.1")], {"tcp": ports}))[0]
    states = {p.port: p.state for p in host.ports}
    assert host.status == "up" and states[listener] == open_state
    if scan_type == "S":
        assert "filtered" not in states.values()  # no reply was lost
