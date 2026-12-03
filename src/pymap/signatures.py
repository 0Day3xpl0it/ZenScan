"""Banner signature matching."""

from __future__ import annotations

import re


SERVICE_SIGNATURES: list[tuple[str, re.Pattern[bytes], str, str]] = [
    ("ssh", re.compile(rb"^SSH-([0-9.]+)-OpenSSH[_-]?([^\r\n ]+)", re.I), "OpenSSH", r"\2"),
    ("ssh", re.compile(rb"^SSH-([0-9.]+)-([^\r\n ]+)", re.I), r"\2", r"\1"),
    ("ftp", re.compile(rb"^220[- ].*?vsFTPd\s+([0-9.]+)", re.I), "vsftpd", r"\1"),
    ("ftp", re.compile(rb"^220[- ].*?ProFTPD\s+([0-9.]+)", re.I), "ProFTPD", r"\1"),
    ("ftp", re.compile(rb"^220[- ].*?Pure-FTPd", re.I), "Pure-FTPd", ""),
    ("ftp", re.compile(rb"^220[- ].*FTP", re.I), "FTP", ""),
    ("smtp", re.compile(rb"^220[- ].*?Postfix", re.I), "Postfix smtpd", ""),
    ("smtp", re.compile(rb"^220[- ].*?Exim\s+([0-9.]+)", re.I), "Exim smtpd", r"\1"),
    ("smtp", re.compile(rb"^220[- ].*?(?:ESMTP|SMTP)", re.I), "SMTP", ""),
    ("pop3", re.compile(rb"^\+OK\s+Dovecot", re.I), "Dovecot pop3d", ""),
    ("imap", re.compile(rb"^\* OK.*?Dovecot", re.I), "Dovecot imapd", ""),
    ("http", re.compile(rb"Server:\s*nginx/?([0-9.]+)?", re.I), "nginx", r"\1"),
    ("http", re.compile(rb"Server:\s*Apache/?([0-9.]+)?", re.I), "Apache httpd", r"\1"),
    ("http", re.compile(rb"Server:\s*Microsoft-IIS/([0-9.]+)", re.I), "Microsoft IIS httpd", r"\1"),
    ("http", re.compile(rb"Server:\s*cloudflare", re.I), "Cloudflare", ""),
    ("http", re.compile(rb"Server:\s*([^\r\n]+)", re.I), r"\1", ""),
    ("http", re.compile(rb"^HTTP/1\.[01]\s+\d{3}", re.I), "HTTP", ""),
    ("redis", re.compile(rb"^\+PONG", re.I), "Redis key-value store", ""),
    ("redis", re.compile(rb"^-NOAUTH Authentication required", re.I), "Redis key-value store", ""),
    ("memcached", re.compile(rb"^STAT pid \d+", re.I), "Memcached", ""),
    ("mysql", re.compile(rb"^.\x00\x00\x00\x0a([0-9.]+[^\x00]*)\x00", re.S), "MySQL", r"\1"),
    ("postgresql", re.compile(rb"^[SN]$", re.S), "PostgreSQL DB", ""),
    ("vnc", re.compile(rb"^RFB\s+([0-9]{3}\.[0-9]{3})", re.I), "VNC", r"protocol \1"),
]


def match_service_signature(data: bytes) -> tuple[str, str, str] | None:
    for svc, pat, prod_tmpl, ver_tmpl in SERVICE_SIGNATURES:
        m = pat.search(data)
        if m:
            def _sub(tmpl: str) -> str:
                if not tmpl:
                    return ""
                out = tmpl
                for idx, grp in enumerate(m.groups(), start=1):
                    val = grp.decode("utf-8", errors="replace").strip() if grp else ""
                    out = out.replace(f"\\{idx}", val)
                return out.strip()
            return svc, _sub(prod_tmpl), _sub(ver_tmpl)
    return None
