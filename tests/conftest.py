"""Local fake services on 127.0.0.1; no test touches the network."""

import socket
import socketserver
import threading

import pytest


def _serve(handler):
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _handler(greeting=b"", replies=()):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                self.request.settimeout(5)
                if greeting:
                    self.request.sendall(greeting)
                while True:
                    data = self.request.recv(4096)
                    if not data:
                        return
                    for prefix, reply in replies:
                        if data.startswith(prefix):
                            self.request.sendall(reply)
                            if prefix in (b"GET", b"HEAD"):
                                return
                            break
            except OSError:
                pass

    return Handler


PAGE = (b"HTTP/1.1 200 OK\r\nServer: nginx/1.2.3\r\nConnection: close\r\n\r\n"
        b"<html><title>Test Page</title></html>")

SERVICES = {
    "http": _handler(replies=((b"GET", PAGE), (b"HEAD", PAGE))),
    "ftp": _handler(b"220 (vsFTPd 3.0.3)\r\n",
                    ((b"USER", b"331 need password\r\n"), (b"PASS", b"230 ok\r\n"))),
    "redis": _handler(replies=((b"INFO", b"$24\r\nredis_version:7.0.0\r\n\r\n"),)),
    "smtp": _handler(b"220 mail ESMTP Postfix\r\n",
                     ((b"EHLO", b"250-mail\r\n250-PIPELINING\r\n250 8BITMIME\r\n"),)),
    "binary": _handler(b"\x00\x81\x1b\x01junk\r\n"),
}


@pytest.fixture(scope="session")
def servers():
    running = {name: _serve(h) for name, h in SERVICES.items()}
    yield {name: s.server_address[1] for name, s in running.items()}
    for s in running.values():
        s.shutdown()
        s.server_close()


def _free_port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def closed_port():
    return _free_port(socket.SOCK_STREAM)


@pytest.fixture
def closed_udp_port():
    return _free_port(socket.SOCK_DGRAM)


@pytest.fixture
def udp_echo():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(1024)
                sock.sendto(data or b"x", addr)
            except OSError:
                pass

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    yield sock.getsockname()[1]
    stop.set()
    thread.join()
    sock.close()
