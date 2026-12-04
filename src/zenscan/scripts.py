"""Built-in NSE-style scripts."""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import ssl
import tempfile
from typing import Awaitable, Callable

from .models import PortResult
from .text import clean_text


ScriptFn = Callable[[str, int, str, PortResult, float], Awaitable[str | None]]


async def script_http_title(ip: str, port: int, hostname: str, pr: PortResult, timeout: float) -> str | None:
    if pr.service not in {"http", "https", "http-proxy", "http-alt"} and port not in {80, 443, 8000, 8080, 8443}:
        return None
    ctx = None
    if pr.tls or port in {443, 8443, 9443}:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=(hostname or None) if ctx else None),
            timeout=timeout,
        )
        writer.write(f"GET / HTTP/1.1\r\nHost: {hostname or ip}\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(16384), timeout=timeout)
        m = re.search(rb"<title[^>]*>(.*?)</title>", raw, re.I | re.S)
        if m:
            title = re.sub(rb"\s+", b" ", m.group(1)).decode("utf-8", errors="replace").strip()
            return f"Site doesn't have a title." if not title else f"Title: {title}"
    except Exception:
        return None
    finally:
        if writer:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    return None


async def script_http_headers(ip: str, port: int, hostname: str, pr: PortResult, timeout: float) -> str | None:
    if pr.service not in {"http", "https", "http-proxy", "http-alt"}:
        return None
    ctx = None
    if pr.tls or port in {443, 8443, 9443}:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=(hostname or None) if ctx else None),
            timeout=timeout,
        )
        writer.write(f"HEAD / HTTP/1.1\r\nHost: {hostname or ip}\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        hdr_block = raw.split(b"\r\n\r\n", 1)[0].decode("utf-8", errors="replace")
        lines = [ln.strip() for ln in hdr_block.splitlines()[1:8] if ln.strip()]
        return "\n".join(lines) if lines else None
    except Exception:
        return None
    finally:
        if writer:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def script_banner(ip: str, port: int, hostname: str, pr: PortResult, timeout: float) -> str | None:
    if pr.banner:
        return clean_text(pr.banner.splitlines()[0])[:140] or None
    return None


async def script_ftp_anon(ip: str, port: int, hostname: str, pr: PortResult, timeout: float) -> str | None:
    if pr.service != "ftp" and port != 21:
        return None
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        await asyncio.wait_for(reader.read(1024), timeout=timeout)
        writer.write(b"USER anonymous\r\n")
        await writer.drain()
        r1 = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        if r1.startswith(b"230"):
            return "Anonymous FTP login allowed (FTP code 230)"
        if r1.startswith(b"331"):
            writer.write(b"PASS anonymous@example.com\r\n")
            await writer.drain()
            r2 = await asyncio.wait_for(reader.read(1024), timeout=timeout)
            if r2.startswith(b"230"):
                return "Anonymous FTP login allowed (FTP code 230)"
    except Exception:
        return None
    finally:
        if writer:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    return None


async def script_redis_info(ip: str, port: int, hostname: str, pr: PortResult, timeout: float) -> str | None:
    if pr.service != "redis" and port != 6379:
        return None
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        writer.write(b"INFO server\r\n")
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(2048), timeout=timeout)
        text = raw.decode("utf-8", errors="replace")
        ver = re.search(r"redis_version:([^\r\n]+)", text)
        if ver:
            return f"Redis version: {ver.group(1)}"
        if "NOAUTH" in text:
            return "Authentication required"
    except Exception:
        return None
    finally:
        if writer:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    return None


def _decode_cert(der: bytes) -> dict:
    """Decode a DER certificate with the stdlib's (private) decoder, if present."""
    path = ""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
            path = fh.name
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:
        return {}
    finally:
        if path:
            os.unlink(path)


async def script_ssl_cert(ip: str, port: int, hostname: str, pr: PortResult, timeout: float) -> str | None:
    if not pr.tls and port not in {443, 465, 993, 995, 8443, 9443}:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=hostname or None), timeout=timeout
        )
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        if not der:
            return None
        cert = _decode_cert(der)
        out: list[str] = []
        for key in ("subject", "issuer"):
            if key in cert:
                out.append(f"{key}: " + ", ".join(f"{k}={v}" for rdn in cert[key] for k, v in rdn))
        if "notAfter" in cert:
            out.append(f"expires: {cert['notAfter']}")
        out.append(f"sha256: {hashlib.sha256(der).hexdigest()}")
        return "\n".join(out)
    except Exception:
        return None
    finally:
        if writer:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def script_smtp_commands(ip: str, port: int, hostname: str, pr: PortResult, timeout: float) -> str | None:
    if pr.service not in {"smtp", "submission"} and port not in {25, 587}:
        return None
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        await asyncio.wait_for(reader.readline(), timeout=timeout)
        writer.write(b"EHLO zenscan.local\r\n")
        await writer.drain()
        commands: list[str] = []
        for _ in range(50):
            line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not line.startswith(b"250"):
                break
            commands.append(clean_text(line[4:].decode("utf-8", errors="replace").strip()))
            if line[3:4] == b" ":
                break
        return ", ".join(commands[1:]) or None
    except Exception:
        return None
    finally:
        if writer:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


BUILTIN_SCRIPTS: dict[str, tuple[ScriptFn, bool]] = {
    "http-title": (script_http_title, True),
    "http-headers": (script_http_headers, False),
    "banner": (script_banner, True),
    "ftp-anon": (script_ftp_anon, True),
    "redis-info": (script_redis_info, True),
    "ssl-cert": (script_ssl_cert, True),
    "smtp-commands": (script_smtp_commands, True),
}


def resolve_scripts(script_arg: str | None, default_scripts: bool = False) -> list[str]:
    if default_scripts and not script_arg:
        return [name for name, (_, is_def) in BUILTIN_SCRIPTS.items() if is_def]
    if not script_arg:
        return []
    selected: list[str] = []
    for tok in script_arg.split(","):
        tok = tok.strip()
        if tok == "default":
            selected.extend(name for name, (_, is_def) in BUILTIN_SCRIPTS.items() if is_def)
        elif tok == "all":
            selected.extend(BUILTIN_SCRIPTS.keys())
        elif tok in BUILTIN_SCRIPTS:
            selected.append(tok)
        else:
            raise ValueError(f"Unknown script '{tok}'. Available: {', '.join(BUILTIN_SCRIPTS)}")
    return list(dict.fromkeys(selected))
