"""Core asynchronous scanning engine."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import os
import random
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

from .models import HostResult, OSGuess, PortResult
from .packets import build_icmp_echo, build_tcp_segment, get_source_ip_for, is_icmp_capable, is_privileged
from .probes import probe_service, udp_payload_for_port
from .scripts import BUILTIN_SCRIPTS
from .services import lookup_service
from .timing import TIMING_PROFILES, AdaptiveRTT, TimingProfile, TokenBucketRateLimiter

try:
    import resource
except ImportError:  # Windows
    resource = None


# Windows retries a refused connect for about 2 s before reporting it
REFUSAL_IS_DELAYED = os.name == "nt"
MIN_DISCOVERY_TIMEOUT = 2.5 if REFUSAL_IS_DELAYED else 0.0


DNS_WORKERS = 16

RAW_SUPPORTED = sys.platform.startswith("linux")
# Replies from every parallel raw scan queue up here; the default buffer holds only a few hundred
RAW_RECEIVE_BUFFER = 8 * 1024 * 1024
SO_RCVBUFFORCE = getattr(socket, "SO_RCVBUFFORCE", 33)  # Linux: lets root exceed rmem_max

# Errors that say this computer ran out of something. They tell us nothing about the target.
LOCAL_ERRNOS = {
    code
    for name in ("EMFILE", "ENFILE", "ENOBUFS", "ENOMEM", "WSAEMFILE", "WSAENOBUFS")
    if (code := getattr(errno, name, None)) is not None
}
LOCAL_RETRIES = 5
# Descriptors kept free for DNS, reports and the interpreter
SPARE_DESCRIPTORS = 64


def is_local_error(exc: BaseException) -> bool:
    return isinstance(exc, OSError) and exc.errno in LOCAL_ERRNOS


async def retry_local(operation):
    """Await operation(), retrying with a growing pause while a local resource is short."""
    for attempt in range(1, LOCAL_RETRIES):
        try:
            return await operation()
        except OSError as exc:
            if not is_local_error(exc):
                raise
            await asyncio.sleep(0.1 * attempt)
    return await operation()


def descriptor_cap(wanted: int) -> int:
    """Lower the connection budget to what the open-file limit allows."""
    if resource is None:
        return wanted
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    if soft == resource.RLIM_INFINITY:
        return wanted
    return max(1, min(wanted, soft - SPARE_DESCRIPTORS if soft > 2 * SPARE_DESCRIPTORS else soft // 2))


class ZenScanner:
    def __init__(
        self,
        scan_type: str = "T",
        udp_scan: bool = False,
        timing: int = 3,
        service_version: bool = False,
        os_detect: bool = False,
        scripts: list[str] | None = None,
        skip_discovery: bool = False,
        ping_only: bool = False,
        discovery_tcp_ports: list[int] | None = None,
        max_rate: float | None = None,
        max_retries: int | None = None,
        scan_delay: float | None = None,
        randomize_ports: bool = True,
        randomize_hosts: bool = False,
        source_port: int | None = None,
        verbose: int = 0,
        resolve_dns: bool = True,
        dns_timeout: float = 2.0,
    ) -> None:
        self.scan_type = scan_type.upper()
        self.udp_scan = udp_scan
        self.profile = TIMING_PROFILES[timing]
        if max_retries is not None:
            self.profile = replace(self.profile, max_retries=max_retries)
        if scan_delay is not None:
            self.profile = replace(self.profile, scan_delay=scan_delay)
        allowed = descriptor_cap(self.profile.concurrency)
        if allowed < self.profile.concurrency:
            if verbose:
                print(f"[!] Open-file limit: using {allowed} concurrent connections.", file=sys.stderr)
            self.profile = replace(self.profile, concurrency=allowed)
        self.service_version = service_version
        self.os_detect = os_detect
        self.scripts = scripts or []
        self.skip_discovery = skip_discovery
        self.ping_only = ping_only
        self.discovery_tcp_ports = discovery_tcp_ports or [80, 443, 22, 21, 25, 3389]
        self.rate_limiter = TokenBucketRateLimiter(max_rate)
        self.randomize_ports = randomize_ports
        self.randomize_hosts = randomize_hosts
        self.source_port = source_port
        self.verbose = verbose
        self.resolve_dns = resolve_dns
        self.dns_timeout = dns_timeout
        self._dns_pool = ThreadPoolExecutor(max_workers=DNS_WORKERS, thread_name_prefix="zenscan-dns")
        self._dns_slots = asyncio.Semaphore(DNS_WORKERS)
        self._dns_finished = 0
        self._sockets = asyncio.Semaphore(self.profile.concurrency)
        self._pacing: dict[str, tuple[asyncio.Lock, list[float]]] = {}

        # Check privilege for raw-socket scan types
        raw_modes = {"S", "F", "N", "X", "A", "W"}
        self.use_raw = self.scan_type in raw_modes
        if self.use_raw:
            problem = ""
            if not RAW_SUPPORTED:
                # BSD and macOS never deliver TCP replies to raw sockets
                problem = "is only supported on Linux"
            elif not is_privileged():
                problem = "requires root privileges (CAP_NET_RAW)"
            if problem:
                if self.scan_type != "S":
                    raise PermissionError(f"Scan type -s{self.scan_type} {problem}.")
                print(f"[!] TCP SYN scan (-sS) {problem}; falling back to TCP Connect (-sT).", file=sys.stderr)
                self.scan_type = "T"
                self.use_raw = False

    @contextlib.asynccontextmanager
    async def _probe_slot(self, ip: str):
        """Hold a socket slot for one probe, honouring the rate limit and scan delay.

        The delay is the gap between successive probes to the same host. No socket
        slot is held while waiting for it, so a paced host cannot starve others.
        """
        delay = self.profile.scan_delay
        if delay > 0:
            lock, last = self._pacing.setdefault(ip, (asyncio.Lock(), [time.monotonic()]))
            async with lock:
                await asyncio.sleep(max(0.0, last[0] + delay - time.monotonic()))
                await self._take_socket()
                last[0] = time.monotonic()
        else:
            await self._take_socket()
        try:
            yield
        finally:
            self._sockets.release()

    async def _take_socket(self) -> None:
        await self._sockets.acquire()
        try:
            await self.rate_limiter.acquire()
        except BaseException:
            self._sockets.release()
            raise

    async def discover_host(self, ip: str, timeout: float) -> tuple[bool, str, float | None]:
        """Determine if host is up via ICMP (if root) or TCP connect probes."""
        if self.skip_discovery:
            return True, "user-set", None

        # Try ICMP Echo if permitted and IPv4
        if is_icmp_capable() and ":" not in ip:
            try:
                ok, rtt = await self._icmp_ping(ip, timeout)
            except OSError:
                ok, rtt = False, None
            if ok:
                return True, "echo-reply", rtt

        # TCP connect probes across the discovery ports
        tcp_timeout = max(timeout, MIN_DISCOVERY_TIMEOUT)

        async def _tcp_probe(port: int) -> tuple[bool, str, float | None]:
            # Same socket budget, rate limit and pacing as the port scan; time starts after them
            async with self._probe_slot(ip):
                t0 = time.monotonic()
                try:
                    _, writer = await retry_local(
                        lambda: asyncio.wait_for(asyncio.open_connection(ip, port), timeout=tcp_timeout)
                    )
                except ConnectionRefusedError:
                    # RST received -> host is definitely up. On Windows the elapsed
                    # time is mostly the OS retrying, so it is not a latency.
                    rtt = None if REFUSAL_IS_DELAYED else (time.monotonic() - t0) * 1000.0
                    return True, f"reset({port})", rtt
                except (OSError, asyncio.TimeoutError) as exc:
                    if is_local_error(exc):
                        raise
                    return False, "no-response", None
                rtt = (time.monotonic() - t0) * 1000.0
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return True, f"syn-ack({port})", rtt

        # Slow templates (-T0..-T2) probe one port at a time
        if self.profile.scan_delay > 0:
            for port in self.discovery_tcp_ports:
                result = await _tcp_probe(port)
                if result[0]:
                    return result
            return False, "no-response", None

        tasks = [asyncio.create_task(_tcp_probe(p)) for p in self.discovery_tcp_ports]
        try:
            for next_done in asyncio.as_completed(tasks):
                result = await next_done
                if result[0]:
                    return result
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        return False, "no-response", None

    async def _icmp_ping(self, ip: str, timeout: float) -> tuple[bool, float | None]:
        loop = asyncio.get_running_loop()

        def _sync_ping() -> tuple[bool, float | None]:
            ident = os.getpid() & 0xFFFF
            pkt = build_icmp_echo(ident)
            with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
                s.settimeout(timeout)
                t0 = time.monotonic()
                s.sendto(pkt, (ip, 0))
                while time.monotonic() - t0 < timeout:
                    try:
                        data, addr = s.recvfrom(1024)
                    except socket.timeout:
                        return False, None
                    if addr[0] != ip or len(data) < 28:
                        continue
                    ihl = (data[0] & 0x0F) * 4
                    icmp_type, _, _, r_id, _ = struct.unpack("!BBHHH", data[ihl:ihl + 8])
                    if icmp_type == 0 and r_id == ident:
                        return True, (time.monotonic() - t0) * 1000.0
            return False, None

        async with self._probe_slot(ip):
            return await loop.run_in_executor(None, _sync_ping)

    async def scan_tcp_connect(
        self, ip: str, port: int, rtt_est: AdaptiveRTT
    ) -> PortResult:
        service = lookup_service(port, "tcp")
        attempts = self.profile.max_retries + 1
        last_reason = "no-response"

        for _ in range(attempts):
            async with self._probe_slot(ip):
                t0 = time.monotonic()
                writer: asyncio.StreamWriter | None = None
                try:
                    _, writer = await retry_local(
                        lambda: asyncio.wait_for(asyncio.open_connection(ip, port), timeout=rtt_est.timeout)
                    )
                    rtt = (time.monotonic() - t0) * 1000.0
                    rtt_est.update(rtt / 1000.0)
                    return PortResult(
                        port=port,
                        proto="tcp",
                        state="open",
                        reason="syn-ack",
                        service=service,
                        rtt_ms=round(rtt, 2),
                    )
                except ConnectionRefusedError:
                    rtt = (time.monotonic() - t0) * 1000.0
                    rtt_est.update(rtt / 1000.0)
                    return PortResult(
                        port=port,
                        proto="tcp",
                        state="closed",
                        reason="conn-refused",
                        service=service,
                        rtt_ms=round(rtt, 2),
                    )
                except asyncio.TimeoutError:
                    last_reason = "no-response"
                except OSError as exc:
                    if is_local_error(exc):
                        raise
                    last_reason = f"host-unreach({exc.errno})"
                    return PortResult(
                        port=port,
                        proto="tcp",
                        state="filtered",
                        reason=last_reason,
                        service=service,
                    )
                finally:
                    if writer:
                        writer.close()
                        try:
                            await writer.wait_closed()
                        except Exception:
                            pass

        return PortResult(
            port=port,
            proto="tcp",
            state="filtered",
            reason=last_reason,
            service=service,
        )

    def _open_raw_socket(self) -> socket.socket:
        rs = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        try:
            try:
                rs.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, RAW_RECEIVE_BUFFER)
            except OSError:
                rs.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RAW_RECEIVE_BUFFER)
        except OSError:
            rs.close()
            raise
        return rs

    async def scan_tcp_raw(
        self, ip: str, ports: list[int], rtt_est: AdaptiveRTT
    ) -> list[PortResult]:
        """Raw-socket TCP SYN/FIN/NULL/Xmas/ACK/Window scanner (IPv4, privileged)."""
        flag_map = {
            "S": 0x02,  # SYN
            "F": 0x01,  # FIN
            "N": 0x00,  # NULL
            "X": 0x29,  # FIN + PSH + URG
            "A": 0x10,  # ACK
            "W": 0x10,  # ACK (Window)
        }
        flags = flag_map[self.scan_type]
        src_ip = get_source_ip_for(ip)
        sport_base = self.source_port or random.randint(40000, 60000)
        sent: dict[int, tuple[int, float]] = {}  # target port -> (our port, time sent)
        results: dict[int, PortResult] = {}
        wanted = len(set(ports))
        stop = threading.Event()
        failures: list[OSError] = []

        with self._open_raw_socket() as rs:
            rs.settimeout(0.05)

            def receive() -> None:
                try:
                    while not stop.is_set() and len(results) < wanted:
                        try:
                            packet, addr = rs.recvfrom(4096)
                        except socket.timeout:
                            continue
                        result = self._parse_raw_reply(packet, addr[0], ip, sent)
                        if result:
                            results.setdefault(result.port, result)
                except OSError as exc:
                    failures.append(exc)

            async def send(segment: bytes) -> None:
                for _ in range(100):
                    try:
                        rs.sendto(segment, (ip, 0))
                        return
                    except socket.timeout:  # send buffer full
                        await asyncio.sleep(0.01)
                rs.sendto(segment, (ip, 0))

            # Replies are read while probes are still going out, or the buffer overflows
            reader = threading.Thread(target=receive, name="zenscan-raw", daemon=True)
            reader.start()
            try:
                for index, dport in enumerate(ports):
                    sport = self.source_port or (sport_base + (index % 5000))
                    segment = build_tcp_segment(src_ip, ip, sport, dport, flags, seq=random.randint(1, 0xFFFFFFFF))
                    async with self._probe_slot(ip):
                        sent[dport] = (sport, time.monotonic())
                        await retry_local(lambda: send(segment))
                    if index % 64 == 63:
                        await asyncio.sleep(0)  # let other hosts run
                deadline = time.monotonic() + max(rtt_est.timeout, 1.0)
                while reader.is_alive() and time.monotonic() < deadline:
                    await asyncio.sleep(0.02)
            finally:
                stop.set()
                reader.join()

        if failures:
            raise failures[0]
        silent = "open|filtered" if self.scan_type in {"F", "N", "X"} else "filtered"
        for dport in ports:
            if dport not in results:
                results[dport] = PortResult(dport, "tcp", silent, "no-response", lookup_service(dport, "tcp"))
        return list(results.values())

    def _parse_raw_reply(
        self, packet: bytes, source: str, ip: str, sent: dict[int, tuple[int, float]]
    ) -> PortResult | None:
        """Turn one received IPv4 packet into a result, if it answers one of our probes."""
        if source != ip or len(packet) < 40:
            return None
        header = (packet[0] & 0x0F) * 4
        tcp = packet[header:header + 20]
        if len(tcp) < 20:
            return None
        port, our_port, _, _, _, flags, window, _, _ = struct.unpack("!HHIIBBHHH", tcp)
        probe = sent.get(port)
        if probe is None or probe[0] != our_port:
            return None

        reset = bool(flags & 0x04)
        if self.scan_type == "S" and (flags & 0x12) == 0x12:
            # No RST is sent from here: the kernel already resets a connection it did not open
            state, reason = "open", "syn-ack"
        elif not reset:
            return None
        elif self.scan_type == "A":
            state, reason = "unfiltered", "reset"
        elif self.scan_type == "W":
            state, reason = ("open" if window > 0 else "closed"), "reset"
        else:
            state, reason = "closed", "reset"
        rtt = (time.monotonic() - probe[1]) * 1000.0
        return PortResult(
            port, "tcp", state, reason, lookup_service(port, "tcp"),
            rtt_ms=round(rtt, 2), ttl=packet[8], window=window,
        )

    async def scan_udp_port(
        self, ip: str, port: int, rtt_est: AdaptiveRTT
    ) -> PortResult:
        service = lookup_service(port, "udp")
        payload = udp_payload_for_port(port)
        loop = asyncio.get_running_loop()

        def _sync_udp() -> PortResult:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.settimeout(rtt_est.timeout)
                t0 = time.monotonic()
                try:
                    # A connected socket is told about ICMP port-unreachable on every
                    # platform, and only accepts replies from the scanned peer
                    s.connect((ip, port))
                    s.send(payload)
                    data = s.recv(2048)
                    rtt = (time.monotonic() - t0) * 1000.0
                    return PortResult(
                        port=port,
                        proto="udp",
                        state="open",
                        reason="udp-response",
                        service=service,
                        banner=data[:256].decode("utf-8", errors="replace").strip(),
                        rtt_ms=round(rtt, 2),
                    )
                except (ConnectionRefusedError, ConnectionResetError):
                    # Windows reports ICMP port-unreachable as a reset
                    rtt = (time.monotonic() - t0) * 1000.0
                    return PortResult(
                        port=port,
                        proto="udp",
                        state="closed",
                        reason="port-unreach",
                        service=service,
                        rtt_ms=round(rtt, 2),
                    )
                except socket.timeout:
                    return PortResult(
                        port=port,
                        proto="udp",
                        state="open|filtered",
                        reason="no-response",
                        service=service,
                    )
                except OSError as exc:
                    if is_local_error(exc):
                        raise
                    return PortResult(
                        port=port,
                        proto="udp",
                        state="filtered",
                        reason="icmp-unreach",
                        service=service,
                    )

        async with self._probe_slot(ip):
            return await retry_local(lambda: loop.run_in_executor(None, _sync_udp))

    def infer_os(self, ports: list[PortResult]) -> list[OSGuess]:
        guesses: list[OSGuess] = []
        ttls = [p.ttl for p in ports if p.ttl is not None]
        banners = " ".join(p.banner + " " + p.version_string for p in ports).lower()

        if "ubuntu" in banners:
            guesses.append(OSGuess("Linux (Ubuntu)", 92, "Service banner"))
        elif "debian" in banners:
            guesses.append(OSGuess("Linux (Debian)", 92, "Service banner"))
        elif "microsoft-iis" in banners or "ms-wbt-server" in [p.service for p in ports if p.state == "open"]:
            guesses.append(OSGuess("Microsoft Windows", 90, "Service/port fingerprint"))
        elif "darwin" in banners or "macos" in banners:
            guesses.append(OSGuess("Apple macOS", 88, "Service banner"))

        if ttls and not guesses:
            avg_ttl = sum(ttls) / len(ttls)
            if avg_ttl <= 64:
                guesses.append(OSGuess("Linux / Unix / macOS (TTL ~64)", 75, f"Observed TTL={int(avg_ttl)}"))
            elif avg_ttl <= 128:
                guesses.append(OSGuess("Microsoft Windows (TTL ~128)", 75, f"Observed TTL={int(avg_ttl)}"))
            else:
                guesses.append(OSGuess("Cisco IOS / Solaris (TTL ~255)", 70, f"Observed TTL={int(avg_ttl)}"))

        return guesses

    async def _wait_for_dns_slot(self, slots: asyncio.Semaphore) -> bool:
        """Wait in line for a lookup thread, but give up if the resolver is stuck.

        Stuck means that no lookup at all finished during a whole dns_timeout.
        """
        acquire = asyncio.ensure_future(slots.acquire())
        try:
            while True:
                before = self._dns_finished
                done, _ = await asyncio.wait({acquire}, timeout=self.dns_timeout)
                if done:
                    return True
                if self._dns_finished == before:
                    return False
        finally:
            if not acquire.done():
                acquire.cancel()

    async def reverse_dns(self, ip: str) -> str:
        if not self.resolve_dns:
            return ""
        loop = asyncio.get_running_loop()
        # Wait for a free thread first so that queueing does not use up the timeout
        slots = self._dns_slots
        if not await self._wait_for_dns_slot(slots):
            return ""
        lookup = loop.run_in_executor(self._dns_pool, socket.gethostbyaddr, ip)

        def _finished(done: asyncio.Future) -> None:
            self._dns_finished += 1
            slots.release()  # only when the thread is really free again
            if not done.cancelled():
                done.exception()  # mark retrieved if we stopped waiting

        lookup.add_done_callback(_finished)
        try:
            return (await asyncio.wait_for(asyncio.shield(lookup), timeout=self.dns_timeout))[0]
        except (OSError, UnicodeError, asyncio.TimeoutError):
            return ""

    async def scan_host(self, target_display: str, ip: str, port_map: dict[str, list[int]]) -> HostResult:
        host_res = HostResult(target=target_display, ip=ip)
        rtt_est = AdaptiveRTT(self.profile)

        up, reason, latency = await self.discover_host(ip, self.profile.initial_timeout)
        host_res.status = "up" if up else "down"
        host_res.status_reason = reason
        host_res.latency_ms = round(latency, 2) if latency is not None else None
        if latency is not None:
            rtt_est.update(latency / 1000.0)

        hostname = target_display if target_display != ip else ""
        if not hostname and up:
            hostname = await self.reverse_dns(ip)
        host_res.hostname = hostname

        if not up or self.ping_only:
            host_res.end_time = time.time()
            return host_res

        sem = self._sockets
        all_results: list[PortResult] = []

        # TCP Scan
        tcp_ports = list(port_map.get("tcp", []))
        if self.randomize_ports:
            random.shuffle(tcp_ports)

        if tcp_ports:
            use_raw = self.use_raw
            if use_raw and ":" in ip:
                if self.scan_type != "S":
                    raise OSError(f"-s{self.scan_type} supports IPv4 targets only")
                print(f"[!] {ip}: -sS supports IPv4 only; using TCP Connect (-sT).", file=sys.stderr)
                use_raw = False
            if use_raw:
                all_results.extend(await self.scan_tcp_raw(ip, tcp_ports, rtt_est))
            else:
                all_results.extend(
                    await asyncio.gather(*(self.scan_tcp_connect(ip, p, rtt_est) for p in tcp_ports))
                )

        # UDP Scan
        udp_ports = list(port_map.get("udp", []))
        if self.randomize_ports:
            random.shuffle(udp_ports)
        if udp_ports:
            all_results.extend(
                await asyncio.gather(*(self.scan_udp_port(ip, p, rtt_est) for p in udp_ports))
            )

        # Service & Version Detection (-sV) on open TCP ports
        open_tcp = [r for r in all_results if r.proto == "tcp" and r.state == "open"]
        if self.service_version and open_tcp:
            async def _probe(r: PortResult) -> None:
                async with sem:
                    sinfo = await probe_service(ip, r.port, hostname, max(self.profile.initial_timeout, 1.5), r.service)
                    r.service = sinfo["service"]
                    r.product = sinfo["product"]
                    r.version = sinfo["version"]
                    r.extrainfo = sinfo["extrainfo"]
                    r.banner = sinfo["banner"]
                    r.tls = sinfo["tls"]

            await asyncio.gather(*(_probe(r) for r in open_tcp))

        # NSE-style Scripts (--script)
        if self.scripts and open_tcp:
            async def _run_scripts(r: PortResult) -> None:
                for sname in self.scripts:
                    fn, _ = BUILTIN_SCRIPTS[sname]
                    async with sem:
                        out = await fn(ip, r.port, hostname, r, max(self.profile.initial_timeout, 1.5))
                    if out:
                        r.scripts[sname] = out

            await asyncio.gather(*(_run_scripts(r) for r in open_tcp))

        # OS Detection (-O)
        if self.os_detect:
            host_res.os_guesses = self.infer_os(all_results)

        all_results.sort(key=lambda r: (r.proto, r.port))
        host_res.ports = all_results
        host_res.end_time = time.time()
        return host_res

    async def run(self, targets: list[tuple[str, str]], port_map: dict[str, list[int]]) -> list[HostResult]:
        if self.randomize_hosts:
            targets = list(targets)
            random.shuffle(targets)
        self._sockets = asyncio.Semaphore(self.profile.concurrency)
        self._dns_slots = asyncio.Semaphore(DNS_WORKERS)
        self._pacing = {}
        hosts_gate = asyncio.Semaphore(self.profile.host_parallelism)
        done = 0

        async def _one(disp: str, ip: str) -> HostResult:
            nonlocal done
            async with hosts_gate:
                try:
                    result = await self.scan_host(disp, ip, port_map)
                except OSError as exc:
                    print(f"zenscan: could not scan {ip}: {exc}", file=sys.stderr)
                    result = HostResult(target=disp, ip=ip, status="error", status_reason=str(exc))
                    result.end_time = time.time()
            done += 1
            if self.verbose:
                print(f"[{done}/{len(targets)}] {ip} {result.status}", file=sys.stderr)
            return result

        return list(await asyncio.gather(*(_one(disp, ip) for disp, ip in targets)))
