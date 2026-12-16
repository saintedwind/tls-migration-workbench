"""Real TLS verification with matching hostnames and isolated trust and expiry checks."""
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

    def test_expired_certificate_rejected_despite_matching_trust_and_hostname(self):
        binary = os.environ.get("OPENSSL_BIN", "openssl")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cert = root / "cert.pem"
            result = command(binary, [
                "req", "-x509", "-newkey", "rsa:2048", "-noenc",
                "-keyout", str(root / "key.pem"), "-out", str(cert),
                "-not_before", "20200101000000Z", "-not_after", "20200102000000Z",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            ])
            self.assertEqual(result.returncode, 0, result.stderr)

            # Verify the same certificate at noon UTC on 2020-01-01, inside its lifetime.
            control = command(binary, [
                "verify", "-attime", "1577880000", "-CAfile", str(cert),
                "-verify_hostname", "localhost", "-purpose", "sslserver", str(cert),
            ])
            self.assertEqual(control.returncode, 0, control.stderr)

            for group in ("X25519", HYBRID):
                with self.subTest(group=group), server(binary, root, group) as port:
                    rejected = probe(binary, port, group, cert)
                    self.assertEqual(rejected["status"], "verification_failed", rejected)
                    self.assertFalse(rejected["certificate_verified"])
                    self.assertNotEqual(rejected["returncode"], 0)
                    self.assertIn("certificate has expired", rejected["raw"])
