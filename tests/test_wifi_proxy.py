import json
from pathlib import Path
import runpy

import pytest

configure = runpy.run_path(str(Path(__file__).parents[1] / "tools/wifi_proxy.py"))["configure"]


class Port:
    def __init__(self, *lines):
        self.lines = iter(lines)
        self.sent = []

    def write(self, data):
        self.sent.append(data)

    def reset_input_buffer(self):
        pass

    def readline(self):
        return next(self.lines)


def test_usb_requires_private_prompt():
    port = Port(b"@error unknown command")
    with pytest.raises(SystemExit):
        configure(port, "test", {"pass": "synthetic"})
    assert port.sent == [b"proxy\r"]


def test_usb_sends_one_non_echoed_record(capsys):
    port = Port(b"gadget>proxy", b"@proxy ready", b"@ok proxy")
    configure(port, "test", {"type": "http", "pass": "synthetic"})
    assert len(port.sent) == 2
    assert json.loads(port.sent[1])["ssid"] == "test"
    assert "synthetic" not in str(capsys.readouterr())


@pytest.fixture(scope="module")
def tunnel_lab(tmp_path_factory):
    import os
    import shutil
    import ssl
    import subprocess
    if os.name != "posix" or not shutil.which("openssl") or not shutil.which("c++"):
        pytest.skip("requires POSIX, OpenSSL and C++17")
    directory = tmp_path_factory.mktemp("proxy")
    src = Path(__file__).parents[1] / "firmware"
    program = directory / "tunnel"
    subprocess.run(["c++", "-std=c++17", "-I", src / "core/include", src / "tests/proxy_socket.cpp",
                    src / "core/src/proxy_tunnel.cpp", src / "core/src/wifi_proxy.cpp",
                    src / "core/src/crypto.cpp", src / "core/src/json.cpp", "-o", program], check=True)
    key, cert = directory / "test.key", directory / "test.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=gadget.test", "-addext", "subjectAltName=DNS:gadget.test",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    return program, server, ssl.create_default_context(cafile=str(cert))


@pytest.mark.parametrize("mode", ["http", "socks5"])
@pytest.mark.parametrize("auth", [False, True])
@pytest.mark.parametrize("valid", [False, True])
def test_tunnel_tls(tunnel_lab, mode, auth, valid):
    """Use the C++ handshake on a socket pair, then verify TLS identity on that same stream."""
    import concurrent.futures
    import socket
    import ssl
    import subprocess
    program, server, client = tunnel_lab

    def serve(peer):
        with peer:
            peer.settimeout(5)

            def exact(n):
                data = b""
                while len(data) < n:
                    chunk = peer.recv(n-len(data))
                    assert chunk
                    data += chunk
                return data

            if mode == "http":
                expected = b"CONNECT gadget.test:443 HTTP/1.1\r\nHost: gadget.test:443\r\n"
                if auth:
                    expected += b"Proxy-Authorization: Basic dTpw\r\n"
                assert exact(len(expected)+2) == expected+b"\r\n"
                peer.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            else:
                method = 2 if auth else 0
                assert exact(3) == bytes([5, 1, method])
                peer.sendall(bytes([5, method]))
                if auth:
                    assert exact(5) == b"\1\1u\1p"
                    peer.sendall(b"\1\0")
                assert exact(18) == b"\5\1\0\3\13gadget.test\1\xbb"
                peer.sendall(bytes([5, 0, 0, 1]) + bytes(6))
            if not valid:
                with pytest.raises((ssl.SSLError, ConnectionError)):
                    server.wrap_socket(peer, server_side=True)
                return
            with server.wrap_socket(peer, server_side=True) as tls:
                assert tls.recv(100) == b"hello"
                tls.sendall(b"welcome")

    sock, peer = socket.socketpair()
    with sock, concurrent.futures.ThreadPoolExecutor(1) as pool:
        pending = pool.submit(serve, peer)
        subprocess.run([program, str(sock.fileno()), mode, str(int(auth))],
                       pass_fds=(sock.fileno(),), timeout=6, check=True)
        sock.settimeout(5)
        if valid:
            with client.wrap_socket(sock, server_hostname="gadget.test") as tls:
                tls.sendall(b"hello")
                assert tls.recv(100) == b"welcome"
        else:
            with pytest.raises(ssl.SSLCertVerificationError):
                client.wrap_socket(sock, server_hostname="wrong.test")
        pending.result(timeout=6)


def test_usb_large_profile_waits_for_chunk_ack():
    port = Port(b"@proxy ready", b"@proxy more", b"@proxy more", b"@proxy more", b"@ok proxy")
    configure(port, "a" * 32, {"host": "x" * 96, "user": "u" * 40, "pass": "p" * 64})
    assert len(port.sent) > 2
    assert all(len(data) <= 96 for data in port.sent[1:])
    assert json.loads(b"".join(port.sent[1:]))["ssid"] == "a" * 32
