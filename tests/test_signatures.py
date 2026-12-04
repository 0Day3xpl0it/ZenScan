import pytest

from zenscan.signatures import match_service_signature


@pytest.mark.parametrize("data,expected", [
    (b"SSH-2.0-OpenSSH_9.6\r\n", ("ssh", "OpenSSH", "9.6")),
    (b"220 (vsFTPd 3.0.3)\r\n", ("ftp", "vsftpd", "3.0.3")),
    (b"HTTP/1.1 200 OK\r\nServer: nginx/1.2.3\r\n", ("http", "nginx", "1.2.3")),
    (b"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n", ("http", "Microsoft IIS httpd", "10.0")),
    (b"+PONG\r\n", ("redis", "Redis key-value store", "")),
    (b"RFB 003.008\n", ("vnc", "VNC", "protocol 003.008")),
    (b"J\x00\x00\x00\x0a8.0.36\x00rest", ("mysql", "MySQL", "8.0.36")),
])
def test_signatures(data, expected):
    assert match_service_signature(data) == expected


def test_no_match():
    assert match_service_signature(b"nothing here") is None
