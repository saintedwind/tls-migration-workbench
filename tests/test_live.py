import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from tls_workbench.runner import probe, run_lab, save


class RealTLS(unittest.TestCase):
    def test_migration_matrix(self):
        report = run_lab(os.environ.get("OPENSSL_BIN", "openssl"))
        self.assertTrue(report["passed"], report)
        self.assertEqual(len(report["cases"]), 6)
        self.assertEqual(report["cases"][1]["negotiated_group"], "X25519MLKEM768")
        self.assertFalse(report["cases"][4]["certificate_verified"])
        with tempfile.TemporaryDirectory() as output:
            save(report, Path(output))
            self.assertTrue((Path(output) / "report.html").is_file())

    def test_stalled_peer_is_bounded(self):
        # A real TCP listener accepts a connection but never answers TLS.
        with socket.socket() as listener, tempfile.TemporaryDirectory() as temporary:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(3)
            stop = threading.Event()
            def stall():
                try:
                    connection, _ = listener.accept()
                    with connection:
                        stop.wait(3)
                except OSError:
                    pass
            thread = threading.Thread(target=stall)
            thread.start()
            # Use system trust for this timeout test; no TLS response reaches verification.
            from tls_workbench.runner import command
            binary = os.environ.get("OPENSSL_BIN", "openssl")
            ca = Path(temporary) / "ca.pem"
            key = Path(temporary) / "key.pem"
            created = command(binary, ["req", "-x509", "-newkey", "rsa:2048", "-noenc",
                              "-keyout", str(key), "-out", str(ca), "-days", "1", "-subj", "/CN=localhost"])
            self.assertEqual(created.returncode, 0)
            try:
                result = probe(binary, listener.getsockname()[1], "X25519", ca, timeout=.3)
                self.assertEqual(result["status"], "timeout")
                self.assertLess(result["process_elapsed_ms"], 2500)
            finally:
                stop.set()
                thread.join(4)


if __name__ == "__main__":
    unittest.main()
