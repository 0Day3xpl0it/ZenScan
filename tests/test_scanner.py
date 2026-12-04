import asyncio
import errno
import socket
import threading
import time

import pytest

from pymap import scanner as scanner_mod
from pymap.output import format_normal
from pymap.scanner import PymapScanner
from pymap.timing import TimingProfile


def make(**kwargs):
    s = PymapScanner(skip_discovery=kwargs.pop("skip_discovery", True), resolve_dns=kwargs.pop("resolve_dns", False), **kwargs)
    # Windows takes about 2 s to report a refused connection
    s.profile = TimingProfile("test", 100, 4.0, 4.0, 5.0, 0, 0.0)
    return s


def scan(s, tcp=(), udp=()):
    port_map = {"tcp": list(tcp), "udp": list(udp)}
    return asyncio.run(s.run([("127.0.0.1", "127.0.0.1")], port_map))[0]


def test_open_and_closed(servers, closed_port):
    host = scan(make(), tcp=[servers["http"], closed_port])
    states = {p.port: p.state for p in host.ports}
    assert states == {servers["http"]: "open", closed_port: "closed"}


def test_filtered(monkeypatch):
    async def never(*args, **kwargs):
        await asyncio.sleep(60)

    monkeypatch.setattr(scanner_mod.asyncio, "open_connection", never)
    s = make()
    s.profile = TimingProfile("test", 10, 0.1, 0.1, 0.2, 0, 0.0)
    assert scan(s, tcp=[9]).ports[0].state == "filtered"


def test_version_detection(servers):
    port = scan(make(service_version=True), tcp=[servers["http"]]).ports[0]
    assert (port.service, port.product, port.version) == ("http", "nginx", "1.2.3")


def test_scripts(servers, monkeypatch):
    names = {"http": "http-title", "ftp": "ftp-anon", "redis": "redis-info", "smtp": "smtp-commands"}
    for service, script in names.items():
        monkeypatch.setattr(scanner_mod, "lookup_service", lambda p, proto="tcp", s=service: s)
        port = scan(make(scripts=[script]), tcp=[servers[service]]).ports[0]
        expected = {"http": "Test Page", "ftp": "Anonymous FTP", "redis": "7.0.0", "smtp": "PIPELINING, 8BITMIME"}
        assert expected[service] in port.scripts[script]


def test_banner_script_is_clean(servers):
    port = scan(make(service_version=True, scripts=["banner"]), tcp=[servers["binary"]]).ports[0]
    assert "junk" in port.scripts["banner"]
    assert "\x00" not in port.scripts["banner"]


def test_slow_reverse_dns_does_not_stall(monkeypatch):
    def slow(ip):
        time.sleep(2)
        raise socket.herror

    async def fake_connect(ip, port):
        raise ConnectionRefusedError

    monkeypatch.setattr(scanner_mod.socket, "gethostbyaddr", slow)
    monkeypatch.setattr(scanner_mod.asyncio, "open_connection", fake_connect)
    monkeypatch.setattr(scanner_mod, "is_icmp_capable", lambda: False)
    s = make(skip_discovery=False, resolve_dns=True, ping_only=True, dns_timeout=0.2)
    targets = [(f"127.0.0.{i}", f"127.0.0.{i}") for i in range(1, 51)]
    start = time.monotonic()
    hosts = asyncio.run(s.run(targets, {}))
    assert time.monotonic() - start < 15
    assert all(h.status == "up" and (h.latency_ms or 0) < 500 for h in hosts)


def test_discovery_finds_host(servers):
    s = make(skip_discovery=False, ping_only=True, discovery_tcp_ports=[servers["http"]])
    assert scan(s).status == "up"


def test_overrides_keep_parallelism():
    s = PymapScanner(timing=2, max_retries=5, scan_delay=0)
    assert (s.profile.host_parallelism, s.profile.max_retries) == (8, 5)


def test_udp_open(udp_echo):
    assert scan(make(udp_scan=True), udp=[udp_echo]).ports[0].state == "open"


def test_udp_closed(closed_udp_port):
    state = scan(make(udp_scan=True), udp=[closed_udp_port]).ports[0].state
    assert state == "closed"


def test_discovery_sees_refused_host_on_default_timing(closed_port):
    """A host that only refuses connections is up, even where refusal is slow."""
    s = PymapScanner(ping_only=True, resolve_dns=False, discovery_tcp_ports=[closed_port])
    host = scan(s)
    assert host.status == "up"
    if scanner_mod.REFUSAL_IS_DELAYED and host.status_reason.startswith("reset"):
        assert host.latency_ms is None
    else:
        assert host.latency_ms < 500


def _count_connections(monkeypatch):
    seen = {"open": 0, "peak": 0, "total": 0}

    async def fake_connect(ip, port):
        seen["open"] += 1
        seen["total"] += 1
        seen["peak"] = max(seen["peak"], seen["open"])
        try:
            await asyncio.sleep(0.02)
        finally:
            seen["open"] -= 1
        raise OSError("unreachable")

    monkeypatch.setattr(scanner_mod.asyncio, "open_connection", fake_connect)
    monkeypatch.setattr(scanner_mod, "is_icmp_capable", lambda: False)
    return seen


def test_discovery_respects_socket_cap(monkeypatch):
    seen = _count_connections(monkeypatch)
    s = make(skip_discovery=False, ping_only=True, discovery_tcp_ports=list(range(1, 11)))
    s.profile = TimingProfile("test", 1, 1.0, 1.0, 1.0, 0, 0.0)
    assert scan(s).status == "down"
    assert (seen["peak"], seen["total"]) == (1, 10)


def test_delayed_template_probes_in_sequence(monkeypatch):
    seen = _count_connections(monkeypatch)
    s = make(skip_discovery=False, ping_only=True, discovery_tcp_ports=[1, 2, 3])
    s.profile = TimingProfile("test", 100, 1.0, 1.0, 1.0, 0, 0.05)
    start = time.monotonic()
    scan(s)
    assert (seen["peak"], seen["total"]) == (1, 3)
    assert time.monotonic() - start >= 0.15


def test_queued_reverse_dns_lookups_keep_their_names(monkeypatch):
    def slowish(ip):
        time.sleep(0.2)
        return (f"host-{ip}", [], [ip])

    monkeypatch.setattr(scanner_mod.socket, "gethostbyaddr", slowish)
    s = make(resolve_dns=True, dns_timeout=0.35)

    async def go():
        return await asyncio.gather(*(s.reverse_dns(f"10.0.0.{i}") for i in range(60)))

    assert all(asyncio.run(go()))


def test_scan_delay_spaces_tcp_probes_per_host(monkeypatch):
    times: dict[str, list[float]] = {}

    async def fake_connect(ip, port):
        times.setdefault(ip, []).append(time.monotonic())
        raise ConnectionRefusedError

    monkeypatch.setattr(scanner_mod.asyncio, "open_connection", fake_connect)
    s = make()
    s.profile = TimingProfile("test", 100, 1.0, 1.0, 1.0, 0, 0.1)
    start = time.monotonic()
    asyncio.run(s.run([("a", "127.0.0.1"), ("b", "127.0.0.2")], {"tcp": list(range(1, 6))}))
    for seen in times.values():
        assert len(seen) == 5
        assert min(b - a for a, b in zip(seen, seen[1:])) >= 0.07
    assert time.monotonic() - start < 0.9  # hosts are paced side by side


def test_scan_delay_spaces_udp_probes(udp_echo):
    s = make(udp_scan=True)
    s.profile = TimingProfile("test", 100, 1.0, 1.0, 1.0, 0, 0.1)
    start = time.monotonic()
    ports = scan(s, udp=[udp_echo] * 4).ports
    assert time.monotonic() - start >= 0.35
    assert [p.state for p in ports] == ["open"] * 4


def test_unanswered_reverse_dns_does_not_queue_hosts(monkeypatch):
    release = threading.Event()

    def stuck(ip):
        release.wait(10)
        raise socket.herror

    monkeypatch.setattr(scanner_mod.socket, "gethostbyaddr", stuck)
    s = make(resolve_dns=True, dns_timeout=0.2)

    async def go():
        start = time.monotonic()
        names = await asyncio.gather(*(s.reverse_dns(f"10.0.0.{i}") for i in range(60)))
        elapsed = time.monotonic() - start
        release.set()
        return names, elapsed

    names, elapsed = asyncio.run(go())
    assert names == [""] * 60
    assert elapsed < 1.0


def test_one_failing_host_keeps_the_others(monkeypatch):
    s = make()
    real = s.scan_host

    async def flaky(disp, ip, port_map):
        if ip.endswith(".2"):
            raise OSError("no route")
        return await real(disp, ip, port_map)

    monkeypatch.setattr(s, "scan_host", flaky)
    hosts = asyncio.run(s.run([("a", "127.0.0.1"), ("b", "127.0.0.2")], {}))
    assert [h.status for h in hosts] == ["up", "error"]
    text = format_normal(hosts, 1.0, open_only=True)
    assert "Could not scan host (no route)" in text and "(1 host(s) up)" in text


def test_raw_scan_reports_ipv6_target_as_error():
    s = make()
    s.scan_type, s.use_raw = "F", True
    hosts = asyncio.run(s.run([("::1", "::1")], {"tcp": [80]}))
    assert hosts[0].status == "error" and "IPv4" in hosts[0].status_reason


def test_icmp_ping_obeys_the_rate_limit(monkeypatch):
    calls = []

    def refuse(*args):
        raise OSError("not permitted")

    async def acquire():
        calls.append(1)

    s = make(max_rate=1000)
    monkeypatch.setattr(s.rate_limiter, "acquire", acquire)
    monkeypatch.setattr(scanner_mod, "build_icmp_echo", refuse)
    with pytest.raises(OSError):
        asyncio.run(s._icmp_ping("127.0.0.1", 0.1))
    assert calls == [1]


@pytest.mark.parametrize("failures", [2, 99])
def test_running_out_of_descriptors_is_not_a_network_result(monkeypatch, failures):
    calls = []

    async def fake_connect(ip, port):
        calls.append(port)
        if len(calls) <= failures:
            raise OSError(errno.EMFILE, "Too many open files")
        raise ConnectionRefusedError

    monkeypatch.setattr(scanner_mod.asyncio, "open_connection", fake_connect)
    host = scan(make(), tcp=[80])
    if failures == 2:
        assert [p.state for p in host.ports] == ["closed"]
    else:
        # reported as a failure, not as a filtered port
        assert (host.status, host.ports) == ("error", [])


def test_connection_budget_fits_the_descriptor_limit(monkeypatch):
    class Limit:
        RLIMIT_NOFILE = 7
        RLIM_INFINITY = -1

        @staticmethod
        def getrlimit(which):
            return (256, 4096)

    monkeypatch.setattr(scanner_mod, "resource", Limit)
    assert PymapScanner(timing=4).profile.concurrency == 192
    assert PymapScanner(timing=2).profile.concurrency == 25


@pytest.mark.parametrize("on_linux", [False, True])
def test_raw_scan_needs_linux_and_root(monkeypatch, on_linux):
    monkeypatch.setattr(scanner_mod, "RAW_SUPPORTED", on_linux)
    monkeypatch.setattr(scanner_mod, "is_privileged", lambda: not on_linux)
    with pytest.raises(PermissionError, match="root" if on_linux else "Linux"):
        PymapScanner(scan_type="F")
    assert PymapScanner(scan_type="S").scan_type == "T"
