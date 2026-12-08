"""Real TLS verification with matching hostnames but different trust anchors."""
import os
import tempfile
import unittest
from pathlib import Path

from tls_workbench.runner import HYBRID, command, probe, server


class TrustAnchorTests(unittest.TestCase):
    def test_untrusted_certificate_rejected_with_matching_hostname(self):
        binary = os.environ.get("OPENSSL_BIN", "openssl")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("endpoint", "unrelated"):
                directory = root / name
                directory.mkdir()
                result = command(binary, [
                    "req", "-x509", "-newkey", "rsa:2048", "-noenc",
                    "-keyout", str(directory / "key.pem"),
                    "-out", str(directory / "cert.pem"), "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                ])
                self.assertEqual(result.returncode, 0, result.stderr)
            for group in ("X25519", HYBRID):
                with self.subTest(group=group), server(binary, root / "endpoint", group) as port:
                    rejected = probe(binary, port, group, root / "unrelated" / "cert.pem")
                    self.assertEqual(rejected["status"], "verification_failed", rejected)
                    self.assertFalse(rejected["certificate_verified"])
                    self.assertNotEqual(rejected["returncode"], 0)
                    accepted = probe(binary, port, group, root / "endpoint" / "cert.pem")
                    self.assertTrue(accepted["certificate_verified"], accepted)
                    self.assertEqual(accepted["negotiated_group"], group)
                    self.assertEqual(accepted["returncode"], 0)
