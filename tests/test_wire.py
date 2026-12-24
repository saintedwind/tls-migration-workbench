"""Cross-check OpenSSL diagnostics against a live loopback ServerHello."""

import hashlib
import os
import select
import socket
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path

from tls_workbench.runner import HYBRID, command, probe, server


def take(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("Truncated TLS field")
    return data


def number(stream, size=2):
    return int.from_bytes(take(stream, size), "big")


def read_hello(record):
    """Collect a single hello, including a header split across records."""
    message = bytearray()
    while True:
        kind = number(record, 1)
        take(record, 2)  # legacy record version
        payload = take(record, number(record))
        if kind == 20 and not message and payload == b"\x01":
            continue
        if kind != 22 or not payload:
            raise ValueError("Expected handshake data")
        message.extend(payload)
        if len(message) < 4:
            continue
        size = int.from_bytes(message[1:4], "big")
        if message[0] != 2 or size > 65535 + 72 or len(message) > size + 4:
            raise ValueError("Invalid ServerHello framing")
        if len(message) == size + 4:
            return BytesIO(message[4:])


def selected_group(record):
    for _ in range(2):
        hello = read_hello(record)
        take(hello, 2)  # legacy version
        if take(hello, 32) != hashlib.sha256(b"HelloRetryRequest").digest():
            break
    else:
        raise ValueError("Missing final ServerHello")
    take(hello, number(hello, 1))  # session ID echo
    take(hello, 3)  # cipher suite and compression
    length = number(hello)
    extensions = BytesIO(take(hello, length))
    while extensions.tell() < length:
        kind = number(extensions)
        payload = BytesIO(take(extensions, number(extensions)))
        if kind == 51:  # RFC 8446 section 4.2.8
            group = number(payload)
            size = number(payload)
            if not size or len(payload.read()) != size:
                raise ValueError("Invalid server key share length")
            return group
    raise ValueError("Missing server key share")


def fragmented(records):
    """Replay the same plaintext handshake bytes with new record boundaries."""
    source = BytesIO(records)
    replay = BytesIO()
    while source.tell() < len(records):
        header = take(source, 3)
        body = take(source, number(source))
        if header[0] != 22:
            replay.write(header + len(body).to_bytes(2, "big") + body)
            continue
        # Split both the handshake header and the end of the key exchange.
        for chunk in (body[:2], body[2:-1], body[-1:]):
            if chunk:
                replay.write(header + len(chunk).to_bytes(2, "big") + chunk)
    replay.seek(0)
    return replay


def observe(binary, port, offered, cert):
    # Forward one lab connection unchanged. TCP reads may split a TLS record.
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        result = pool.submit(probe, binary, listener.getsockname()[1], offered, cert)
        client, _ = listener.accept()
        with client, socket.create_connection(("127.0.0.1", port), timeout=5) as peer:
            client.settimeout(5)
            targets = {client: peer, peer: client}
            response = BytesIO()
            while True:
                ready, _, _ = select.select(list(targets), [], [], 5)
                if not ready:
                    raise TimeoutError("Loopback relay stalled")
                for source in ready:
                    data = source.recv(16384)
                    if not data:
                        targets[source].shutdown(socket.SHUT_WR)
                        response.seek(0)
                        return result.result(timeout=6), response.getvalue()
                    if source is peer:
                        response.write(data)
                    targets[source].sendall(data)


class WireEvidenceTests(unittest.TestCase):
    def test_group_matches_server_key_share(self):
        binary = os.environ.get("OPENSSL_BIN", "openssl")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cert = root / "cert.pem"
            created = command(binary, [
                "req", "-x509", "-newkey", "rsa:2048", "-noenc",
                "-keyout", str(root / "key.pem"), "-out", str(cert), "-days", "1",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            ])
            self.assertEqual(created.returncode, 0, created.stderr)
            # IANA TLS Supported Groups registry
            names = {29: "X25519", 4588: HYBRID}
            for supported, offered in [
                ("X25519", "X25519"), (HYBRID, HYBRID), ("X25519", HYBRID + ":X25519")
            ]:
                with self.subTest(supported=supported, offered=offered):
                    with server(binary, root, supported) as port:
                        result, records = observe(binary, port, offered, cert)
                    self.assertEqual(result["returncode"], 0, result)
                    self.assertTrue(result["certificate_verified"])
                    group = selected_group(BytesIO(records))
                    self.assertEqual(selected_group(fragmented(records)), group)
                    self.assertEqual(names[group], supported)
                    self.assertEqual(result["negotiated_group"], names[group])
