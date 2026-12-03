"""Service/version probes, TLS inspection and UDP payloads."""

from __future__ import annotations

import asyncio
import ssl
import struct
from typing import Any

from . import __version__
from .signatures import match_service_signature


async def probe_service(
    ip: str,
    port: int,
    hostname: str,
    timeout: float,
    default_service: str,
) -> dict[str, Any]:
    """
    Perform active service/version detection + TLS inspection on an open TCP port.
    """
    info: dict[str, Any] = {
        "service": default_service,
        "product": "",
        "version": "",
        "extrainfo": "",
        "banner": "",
        "tls": False,
        "tls_cert": None,
        "http_raw": b"",
    }

    # 1. Try TLS wrap on common TLS ports or if plain probe yields TLS alert
    tls_likely = port in {443, 465, 636, 853, 993, 995, 2376, 5061, 6443, 8443, 9443}
    if tls_likely:
        tls_res = await _probe_tls(ip, port, hostname, timeout)
        if tls_res:
            info.update(tls_res)
            if info["service"] == "unknown":
                info["service"] = "https" if port in {443, 8443, 9443} else "ssl"
            elif info["service"] == "http":
                info["service"] = "https"
            return info

    # 2. Plain TCP connect + passive banner read
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
        banner = b""
        try:
            banner = await asyncio.wait_for(reader.read(2048), timeout=min(0.6, timeout))
        except asyncio.TimeoutError:
            pass

        if banner:
            info["banner"] = banner.decode("utf-8", errors="replace").strip()
            matched = match_service_signature(banner)
            if matched:
                info["service"], info["product"], info["version"] = matched
                return info

        # 3. Active protocol probes when passive banner was empty or unmatched
        probes: list[bytes] = []
        if port in {80, 8000, 8008, 8080, 8081, 8888, 3000, 5000, 9000, 9090, 9200}:
            probes.append(f"GET / HTTP/1.1\r\nHost: {hostname or ip}\r\nConnection: close\r\nUser-Agent: pymap/{__version__}\r\n\r\n".encode())
        elif port == 6379:
            probes.append(b"PING\r\n")
        elif port == 11211:
            probes.append(b"stats\r\n")
        elif port == 5432:
            # PostgreSQL SSLRequest packet
            probes.append(struct.pack("!II", 8, 80877103))
        else:
            # Generic HTTP probe catches most web servers on non-standard ports
            probes.append(f"GET / HTTP/1.1\r\nHost: {hostname or ip}\r\nConnection: close\r\n\r\n".encode())

        for payload in probes:
            writer.write(payload)
            await writer.drain()
            try:
                resp = await asyncio.wait_for(reader.read(4096), timeout=min(1.0, timeout))
            except asyncio.TimeoutError:
                resp = b""
            if resp:
                info["http_raw"] = resp
                if not info["banner"]:
                    info["banner"] = resp[:512].decode("utf-8", errors="replace").strip()
                matched = match_service_signature(resp)
                if matched:
                    info["service"], info["product"], info["version"] = matched
                return info
    except Exception:
        pass
    finally:
        if writer:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    return info


async def _probe_tls(ip: str, port: int, hostname: str, timeout: float) -> dict[str, Any] | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=hostname or None),
            timeout=timeout,
        )
        ssl_obj = writer.get_extra_info("ssl_object")
        cert_info: dict[str, Any] = {}
        if ssl_obj:
            cert_der = ssl_obj.getpeercert(binary_form=True)
            cert_info["cipher"] = ssl_obj.cipher()
            cert_info["tls_version"] = ssl_obj.version()
            if cert_der:
                cert_info["der_len"] = len(cert_der)

        # Try HTTP over TLS
        writer.write(
            f"GET / HTTP/1.1\r\nHost: {hostname or ip}\r\nConnection: close\r\n\r\n".encode()
        )
        await writer.drain()
        resp = b""
        try:
            resp = await asyncio.wait_for(reader.read(4096), timeout=min(1.0, timeout))
        except asyncio.TimeoutError:
            pass

        res: dict[str, Any] = {
            "tls": True,
            "tls_cert": cert_info,
            "http_raw": resp,
            "extrainfo": cert_info.get("tls_version") or "TLS",
        }
        if resp:
            matched = match_service_signature(resp)
            if matched:
                res["service"], res["product"], res["version"] = matched
        return res
    except Exception:
        return None
    finally:
        if writer:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


def udp_payload_for_port(port: int) -> bytes:
    if port == 53:
        # Standard DNS query for version.bind CHAOS TXT
        return (
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x07version\x04bind\x00\x00\x10\x00\x03"
        )
    if port == 123:
        # NTP v3 client mode request
        return b"\x1b" + b"\x00" * 47
    if port == 161:
        # SNMPv1 public GetRequest sysDescr.0
        return (
            b"\x30\x26\x02\x01\x00\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x01"
            b"\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"
        )
    if port == 1900:
        return (
            b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            b"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
        )
    return b"\x00"
